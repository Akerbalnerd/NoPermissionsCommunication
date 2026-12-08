mod complete;
mod crypto;
mod store;

use crypto::Keys;
use serde_json::{json, Map, Value};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, IsTerminal, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use store::{arr, gi, gs, Chat, ChatMeta, Member, Msg, Store};

const DEFAULT_UDP: u16 = 47800;
const DEFAULT_TCP: u16 = 47801;
const ONLINE: Duration = Duration::from_secs(12);
const MAX_LINE: u64 = 8 * 1024 * 1024;
const SYNC_HAVE: usize = 500;
const SYNC_CHUNK: usize = 200;

static CONN_SEQ: AtomicU64 = AtomicU64::new(1);

enum Event {
    Udp(Vec<u8>, SocketAddr),
    Conn { id: u64, stream: TcpStream, addr: SocketAddr, dial: Option<SocketAddr> },
    Line(u64, String),
    Closed(u64),
    DialFail(SocketAddr),
    Input(String),
    ChangePass(String, String),
}

struct Peer {
    id: String,
    name: String,
    ip: Option<IpAddr>,
    port: u16,
    last_udp: Option<Instant>,
    last_roster: Option<Instant>,
    first_seen: Instant,
    reachable: bool,
    next_dial: Instant,
    backoff: u64,
}

struct Conn {
    stream: TcpStream,
    addr: SocketAddr,
    peer: Option<String>,
    dial: Option<SocketAddr>,
    created: Instant,
    last_rx: Instant,
}

type Printer = Box<dyn FnMut(String) + Send>;

struct App {
    my_id: String,
    my_name: String,
    keys: Keys,
    profile: PathBuf,
    udp: UdpSocket,
    udp_port: u16,
    tcp_port: u16,
    tx: Sender<Event>,
    peers: HashMap<String, Peer>,
    conns: HashMap<u64, Conn>,
    dialing: HashSet<SocketAddr>,
    statics: Vec<(SocketAddr, Instant)>,
    seen: HashMap<String, Instant>,
    store: Store,
    current: Option<String>,
    last_incoming: Option<String>,
    hinted: Option<String>,
    peer_list: Vec<String>,
    chat_list: Vec<String>,
    dirty: bool,
    last_save: Instant,
    printer: Printer,
    prompt: Arc<Mutex<String>>,
    names: Arc<Mutex<complete::Names>>,
    started: Instant,
    announced: bool,
    last_hello: Instant,
    hello_replied: HashMap<SocketAddr, Instant>,
    warned: HashSet<IpAddr>,
    quit: bool,
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn rand_hex(n: usize) -> String {
    use rand::RngCore;
    let mut b = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn fmt_time(ts: i64) -> String {
    use chrono::TimeZone;
    match chrono::Local.timestamp_millis_opt(ts).single() {
        Some(t) => {
            if t.date_naive() == chrono::Local::now().date_naive() {
                t.format("%H:%M").to_string()
            } else {
                t.format("%d %b %H:%M").to_string()
            }
        }
        None => "--:--".into(),
    }
}

fn expand_path(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Ok(h) = std::env::var("HOME") {
            return Path::new(&h).join(rest);
        }
    }
    PathBuf::from(p)
}

fn parse_addr(s: &str, default_port: u16) -> Option<SocketAddr> {
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Some(a);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, default_port));
    }
    use std::net::ToSocketAddrs;
    let with_port = if s.contains(':') { s.to_string() } else { format!("{}:{}", s, default_port) };
    with_port.to_socket_addrs().ok()?.find(|a| a.is_ipv4())
}

fn run_conn(stream: TcpStream, addr: SocketAddr, dial: Option<SocketAddr>, tx: Sender<Event>) {
    let id = CONN_SEQ.fetch_add(1, Ordering::SeqCst);
    let _ = stream.set_nodelay(true);
    let w = match stream.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let _ = w.set_write_timeout(Some(Duration::from_secs(3)));
    if tx.send(Event::Conn { id, stream: w, addr, dial }).is_err() {
        return;
    }
    let mut r = BufReader::new(stream);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match r.by_ref().take(MAX_LINE).read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(_) => {
                if buf.last() != Some(&b'\n') && buf.len() as u64 >= MAX_LINE {
                    break;
                }
                let s = String::from_utf8_lossy(&buf).trim().to_string();
                if !s.is_empty() && tx.send(Event::Line(id, s)).is_err() {
                    return;
                }
            }
            Err(_) => break,
        }
    }
    let _ = tx.send(Event::Closed(id));
}

fn broadcast_targets(port: u16) -> Vec<SocketAddr> {
    let mut v = vec![SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, port))];
    if let Ok(ifs) = if_addrs::get_if_addrs() {
        for i in ifs {
            if let if_addrs::IfAddr::V4(a) = i.addr {
                if a.ip.is_loopback() {
                    continue;
                }
                let b = a
                    .broadcast
                    .unwrap_or_else(|| Ipv4Addr::from(u32::from(a.ip) | !u32::from(a.netmask)));
                let t = SocketAddr::V4(SocketAddrV4::new(b, port));
                if !v.contains(&t) {
                    v.push(t);
                }
            }
        }
    }
    v
}

fn local_ips() -> Vec<String> {
    if_addrs::get_if_addrs()
        .map(|ifs| {
            ifs.into_iter()
                .filter(|i| !i.is_loopback() && i.ip().is_ipv4())
                .map(|i| i.ip().to_string())
                .collect()
        })
        .unwrap_or_default()
}

impl App {
    fn out<S: Into<String>>(&mut self, s: S) {
        (self.printer)(s.into());
    }

    fn set_prompt(&mut self) {
        let p = match self.current.as_ref().and_then(|c| self.store.chats.get(c)) {
            Some(c) => {
                let mut n: String = c.meta.name.chars().take(24).collect();
                if c.meta.name.chars().count() > 24 {
                    n.push('…');
                }
                format!("[{}] > ", n)
            }
            None => "> ".to_string(),
        };
        *self.prompt.lock().unwrap() = p;
    }

    // ---------- framing ----------

    fn base(&self, t: &str) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("v".into(), json!(1));
        m.insert("t".into(), json!(t));
        m.insert("mid".into(), json!(rand_hex(16)));
        m.insert("from".into(), json!(self.my_id));
        m.insert("fname".into(), json!(self.my_name));
        m.insert("ts".into(), json!(now_ms()));
        m
    }

    fn encode(&self, f: &Map<String, Value>) -> String {
        let mut s = self.keys.seal(&serde_json::to_vec(f).unwrap_or_default());
        s.push('\n');
        s
    }

    fn direct_conn(&self, peer: &str) -> Option<u64> {
        self.conns
            .iter()
            .filter(|(_, c)| c.peer.as_deref() == Some(peer))
            .map(|(id, _)| *id)
            .min()
    }

    fn write_conn(&mut self, id: u64, line: &str) {
        let ok = match self.conns.get_mut(&id) {
            Some(c) => c.stream.write_all(line.as_bytes()).is_ok(),
            None => return,
        };
        if !ok {
            self.close_conn(id);
        }
    }

    fn close_conn(&mut self, id: u64) {
        if let Some(c) = self.conns.remove(&id) {
            let _ = c.stream.shutdown(std::net::Shutdown::Both);
        }
    }

    fn route(&mut self, f: &Map<String, Value>, to: &str, exclude: Option<u64>) {
        let line = self.encode(f);
        if let Some(cid) = self.direct_conn(to) {
            self.write_conn(cid, &line);
            return;
        }
        let ids: Vec<u64> = self
            .conns
            .iter()
            .filter(|(id, c)| c.peer.is_some() && Some(**id) != exclude)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            self.write_conn(id, &line);
        }
    }

    fn send_to(&mut self, to: &str, mut f: Map<String, Value>) {
        f.insert("to".into(), json!(to));
        f.insert("ttl".into(), json!(8));
        if let Some(mid) = f.get("mid").and_then(|m| m.as_str()) {
            self.seen.insert(mid.to_string(), Instant::now());
        }
        self.route(&f, to, None);
    }

    fn send_hello(&mut self, target: Option<SocketAddr>, reply: bool) {
        let mut f = self.base("HELLO");
        f.insert("port".into(), json!(self.tcp_port));
        f.insert("reply".into(), json!(reply));
        let data = format!("LC1:{}", self.keys.seal(&serde_json::to_vec(&f).unwrap_or_default()));
        let targets = match target {
            Some(t) => vec![t],
            None => broadcast_targets(self.udp_port),
        };
        for t in targets {
            let _ = self.udp.send_to(data.as_bytes(), t);
        }
    }

    fn roster_for(&self, exclude: Option<&str>) -> Map<String, Value> {
        let linked = self.linked_set();
        let now = Instant::now();
        let mut peers = Vec::new();
        for p in self.peers.values() {
            if Some(p.id.as_str()) == exclude || !p.reachable {
                continue;
            }
            let age = if linked.contains(&p.id) {
                0
            } else {
                match p.last_roster {
                    Some(t) => now.duration_since(t).as_millis() as i64,
                    None => continue,
                }
            };
            peers.push(json!({
                "id": p.id, "name": p.name,
                "ip": p.ip.map(|i| i.to_string()).unwrap_or_default(),
                "port": p.port, "age": age,
            }));
        }
        let mut f = self.base("ROSTER");
        f.insert("peers".into(), Value::Array(peers));
        f
    }

    fn send_roster(&mut self, cid: u64) {
        let peer = match self.conns.get(&cid).and_then(|c| c.peer.clone()) {
            Some(p) => p,
            None => return,
        };
        let f = self.roster_for(Some(&peer));
        let line = self.encode(&f);
        self.write_conn(cid, &line);
    }

    // ---------- peers ----------

    fn linked_set(&self) -> HashSet<String> {
        self.conns.values().filter_map(|c| c.peer.clone()).collect()
    }

    fn peer_mut(&mut self, id: &str, name: &str) -> &mut Peer {
        let p = self.peers.entry(id.to_string()).or_insert_with(|| Peer {
            id: id.to_string(),
            name: name.to_string(),
            ip: None,
            port: 0,
            last_udp: None,
            last_roster: None,
            first_seen: Instant::now(),
            reachable: false,
            next_dial: Instant::now(),
            backoff: 5,
        });
        if !name.is_empty() {
            p.name = name.to_string();
        }
        p
    }

    fn peer_name(&self, id: &str) -> String {
        if id == self.my_id {
            return self.my_name.clone();
        }
        if let Some(p) = self.peers.get(id) {
            return p.name.clone();
        }
        for c in self.store.chats.values() {
            if let Some(m) = c.meta.members.iter().find(|m| m.id == id) {
                return m.name.clone();
            }
        }
        id.chars().take(6).collect()
    }

    fn is_reachable(&self, id: &str) -> bool {
        self.peers.get(id).map(|p| p.reachable).unwrap_or(false)
    }

    fn update_reach(&mut self) {
        let linked = self.linked_set();
        let mut changes = Vec::new();
        for p in self.peers.values_mut() {
            let r = linked.contains(&p.id) || p.last_roster.map(|t| t.elapsed() < ONLINE).unwrap_or(false);
            if r != p.reachable {
                p.reachable = r;
                changes.push((p.id.clone(), p.name.clone(), r));
            }
        }
        for (id, name, r) in changes {
            if r {
                self.out(format!("* {} is online", name));
                self.sync_with(&id);
            } else {
                self.out(format!("* {} went offline", name));
            }
        }
    }

    fn online_peers(&self) -> Vec<String> {
        let mut v: Vec<&Peer> = self
            .peers
            .values()
            .filter(|p| p.reachable || p.last_udp.map(|t| t.elapsed() < ONLINE).unwrap_or(false))
            .collect();
        v.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then(a.id.cmp(&b.id)));
        v.into_iter().map(|p| p.id.clone()).collect()
    }

    fn dial(&mut self, addr: SocketAddr) {
        if !self.dialing.insert(addr) {
            return;
        }
        let tx = self.tx.clone();
        thread::spawn(move || match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
            Ok(s) => run_conn(s, addr, Some(addr), tx),
            Err(_) => {
                let _ = tx.send(Event::DialFail(addr));
            }
        });
    }

    fn dial_peers(&mut self) {
        let linked = self.linked_set();
        let now = Instant::now();
        let listening = self.tcp_port > 0;
        let mut to_dial = Vec::new();
        for p in self.peers.values_mut() {
            if linked.contains(&p.id) || p.port == 0 || now < p.next_dial {
                continue;
            }
            let fresh = p.last_udp.map(|t| t.elapsed() < ONLINE).unwrap_or(false)
                || p.last_roster.map(|t| t.elapsed() < ONLINE).unwrap_or(false);
            let ip = match p.ip {
                Some(ip) => ip,
                None => continue,
            };
            if !fresh {
                continue;
            }
            let should = self.my_id < p.id || !listening || p.first_seen.elapsed() > Duration::from_secs(6);
            if should {
                to_dial.push(SocketAddr::new(ip, p.port));
                p.next_dial = now + Duration::from_secs(p.backoff);
                p.backoff = (p.backoff * 2).min(60);
            }
        }
        for a in to_dial {
            self.dial(a);
        }
        let mut statics = std::mem::take(&mut self.statics);
        for (addr, next) in statics.iter_mut() {
            let connected = self.conns.values().any(|c| c.dial == Some(*addr) || c.addr == *addr);
            if !connected && now >= *next {
                *next = now + Duration::from_secs(10);
                self.dial(*addr);
            }
        }
        self.statics = statics;
    }

    // ---------- events ----------

    fn handle(&mut self, ev: Event) {
        match ev {
            Event::Udp(data, src) => self.on_udp(&data, src),
            Event::Conn { id, stream, addr, dial } => {
                if let Some(d) = dial {
                    self.dialing.remove(&d);
                }
                let now = Instant::now();
                self.conns.insert(id, Conn { stream, addr, peer: None, dial, created: now, last_rx: now });
                let mut f = self.base("LINK");
                f.insert("port".into(), json!(self.tcp_port));
                let line = self.encode(&f);
                self.write_conn(id, &line);
            }
            Event::Line(id, line) => self.on_line(id, &line),
            Event::Closed(id) => {
                self.conns.remove(&id);
                self.update_reach();
            }
            Event::DialFail(addr) => {
                self.dialing.remove(&addr);
            }
            Event::Input(line) => self.on_input(&line),
            Event::ChangePass(old, new) => self.change_pass(&old, &new),
        }
    }

    fn on_udp(&mut self, data: &[u8], src: SocketAddr) {
        let s = match std::str::from_utf8(data) {
            Ok(s) => s,
            Err(_) => return,
        };
        let body = match s.strip_prefix("LC1:") {
            Some(b) => b,
            None => return,
        };
        let pt = match self.keys.open(body) {
            Some(p) => p,
            None => {
                if self.warned.insert(src.ip()) {
                    self.out(format!("! Ignoring LanChat device at {} (different passphrase?)", src.ip()));
                }
                return;
            }
        };
        let v: Value = match serde_json::from_slice(&pt) {
            Ok(v) => v,
            Err(_) => return,
        };
        if gs(&v, "t") != "HELLO" {
            return;
        }
        let from = gs(&v, "from");
        if from.is_empty() || from == self.my_id {
            return;
        }
        let port = gi(&v, "port") as u16;
        let name = gs(&v, "fname");
        let p = self.peer_mut(&from, &name);
        p.last_udp = Some(Instant::now());
        p.ip = Some(src.ip());
        p.port = port;
        if v.get("reply").and_then(|r| r.as_bool()).unwrap_or(false) {
            let ok = self
                .hello_replied
                .get(&src)
                .map(|t| t.elapsed() > Duration::from_secs(1))
                .unwrap_or(true);
            if ok {
                self.hello_replied.insert(src, Instant::now());
                self.send_hello(Some(src), false);
            }
        }
        self.dial_peers();
    }

    fn on_line(&mut self, cid: u64, line: &str) {
        let pt = match self.keys.open(line) {
            Some(p) => p,
            None => {
                let (ip, linked) = match self.conns.get(&cid) {
                    Some(c) => (c.addr.ip(), c.peer.is_some()),
                    None => return,
                };
                if !linked {
                    if self.warned.insert(ip) {
                        self.out(format!("! Connection from {} rejected (different passphrase?)", ip));
                    }
                    self.close_conn(cid);
                }
                return;
            }
        };
        let mut v: Value = match serde_json::from_slice(&pt) {
            Ok(v) => v,
            Err(_) => return,
        };
        let conn_peer = match self.conns.get_mut(&cid) {
            Some(c) => {
                c.last_rx = Instant::now();
                c.peer.clone()
            }
            None => return,
        };
        let t = gs(&v, "t");
        let from = gs(&v, "from");
        if from.is_empty() {
            return;
        }
        if t == "LINK" {
            self.on_link(cid, &v);
            return;
        }
        if conn_peer.is_none() {
            return;
        }
        if t == "ROSTER" {
            self.on_roster(cid, &v);
            return;
        }
        let mid = gs(&v, "mid");
        if mid.is_empty() || self.seen.contains_key(&mid) {
            return;
        }
        self.seen.insert(mid, Instant::now());
        let to = gs(&v, "to");
        if !to.is_empty() && to != self.my_id {
            let ttl = gi(&v, "ttl") - 1;
            if ttl > 0 {
                v["ttl"] = json!(ttl);
                if let Some(f) = v.as_object() {
                    let f = f.clone();
                    self.route(&f, &to, Some(cid));
                }
            }
            return;
        }
        if from == self.my_id {
            return;
        }
        let fname = gs(&v, "fname");
        if !fname.is_empty() {
            if let Some(p) = self.peers.get_mut(&from) {
                p.name = fname.clone();
            }
        }
        match t.as_str() {
            "CHAT" => {
                if let Some(meta) = v.get("chat").and_then(ChatMeta::from_json) {
                    self.merge_meta(meta, &fname, true);
                }
            }
            "MSG" => self.on_msg(&v, &from, &fname),
            "SYNC" => self.on_sync(&v, &from, &fname),
            "SYNC_DATA" => self.on_sync_data(&v, &fname),
            _ => {}
        }
    }

    fn on_link(&mut self, cid: u64, v: &Value) {
        let from = gs(v, "from");
        if from == self.my_id {
            if let Some(d) = self.conns.get(&cid).and_then(|c| c.dial) {
                self.statics.retain(|(a, _)| *a != d);
            }
            self.close_conn(cid);
            return;
        }
        let addr = match self.conns.get_mut(&cid) {
            Some(c) => {
                c.peer = Some(from.clone());
                c.addr
            }
            None => return,
        };
        let port = gi(v, "port") as u16;
        let name = gs(v, "fname");
        let p = self.peer_mut(&from, &name);
        p.ip = Some(addr.ip());
        p.port = port;
        p.backoff = 5;
        p.next_dial = Instant::now();
        self.send_roster(cid);
        self.update_reach();
    }

    fn on_roster(&mut self, cid: u64, v: &Value) {
        let via = self.conns.get(&cid).and_then(|c| c.peer.clone()).unwrap_or_default();
        let now = Instant::now();
        let entries: Vec<Value> = arr(v, "peers").to_vec();
        for e in entries {
            let id = gs(&e, "id");
            if id.is_empty() || id == self.my_id || id == via {
                continue;
            }
            let age = gi(&e, "age").max(0) as u64;
            let seen_at = match now.checked_sub(Duration::from_millis(age)) {
                Some(t) => t,
                None => continue,
            };
            let name = gs(&e, "name");
            let ip = gs(&e, "ip").parse::<IpAddr>().ok();
            let port = gi(&e, "port") as u16;
            let p = self.peer_mut(&id, &name);
            if p.last_roster.map(|t| t < seen_at).unwrap_or(true) {
                p.last_roster = Some(seen_at);
            }
            if p.ip.is_none() {
                if let Some(ip) = ip {
                    p.ip = Some(ip);
                    p.port = port;
                }
            }
        }
        self.update_reach();
    }

    // ---------- chats ----------

    fn chat_label(&self, id: &str) -> String {
        self.store.chats.get(id).map(|c| c.meta.name.clone()).unwrap_or_else(|| "?".into())
    }

    fn fmt_msg(&self, m: &Msg) -> String {
        let who = if m.from == self.my_id { format!("{} (you)", m.name) } else { m.name.clone() };
        format!("[{}] {}: {}", fmt_time(m.ts), who, m.text)
    }

    /// Called for every incoming message, invite or synced batch. Remembers the chat for
    /// /reply and, if no chat is open, opens this one so that typing replies to it.
    /// Returns true if the chat is the one open now.
    fn note_incoming(&mut self, chat_id: &str) -> bool {
        self.last_incoming = Some(chat_id.to_string());
        if self.current.is_none() && self.store.chats.contains_key(chat_id) {
            self.current = Some(chat_id.to_string());
            self.hinted = None;
            self.set_prompt();
            let label = self.chat_label(chat_id);
            self.out(format!("--- {} --- (opened it for you; type to reply)", label));
        }
        self.current.as_deref() == Some(chat_id)
    }

    /// One reminder per chat that what you type still goes to the open chat.
    fn hint_other_chat(&mut self, chat_id: &str) {
        if self.hinted.as_deref() == Some(chat_id) {
            return;
        }
        self.hinted = Some(chat_id.to_string());
        let cur = self.current.as_deref().map(|c| self.chat_label(c)).unwrap_or_default();
        let label = self.chat_label(chat_id);
        self.out(format!("  (you are typing in '{}'; type /r to reply in '{}')", cur, label));
    }

    fn show_new_msg(&mut self, chat_id: &str, m: &Msg) {
        if self.note_incoming(chat_id) {
            let s = self.fmt_msg(m);
            self.out(s);
        } else {
            if let Some(c) = self.store.chats.get_mut(chat_id) {
                c.unread += 1;
            }
            let s = format!("({}) {}", self.chat_label(chat_id), self.fmt_msg(m));
            self.out(s);
            self.hint_other_chat(chat_id);
        }
    }

    /// Returns true if the chat exists locally afterwards.
    fn merge_meta(&mut self, meta: ChatMeta, from_name: &str, announce: bool) -> bool {
        let me_in = meta.has(&self.my_id);
        if let Some(c) = self.store.chats.get_mut(&meta.id) {
            if meta.mver > c.meta.mver {
                let old: HashSet<String> = c.meta.members.iter().map(|m| m.id.clone()).collect();
                let new: HashSet<String> = meta.members.iter().map(|m| m.id.clone()).collect();
                let joined: Vec<String> =
                    meta.members.iter().filter(|m| !old.contains(&m.id)).map(|m| m.name.clone()).collect();
                let left: Vec<String> =
                    c.meta.members.iter().filter(|m| !new.contains(&m.id)).map(|m| m.name.clone()).collect();
                let renamed = c.meta.name != meta.name && c.meta.mver > 0;
                let placeholder = c.meta.mver == 0;
                let label = meta.name.clone();
                c.meta = meta;
                self.dirty = true;
                if !me_in {
                    let id = c.meta.id.clone();
                    self.store.chats.remove(&id);
                    if self.current.as_deref() == Some(id.as_str()) {
                        self.current = None;
                        self.set_prompt();
                    }
                    return false;
                }
                if announce && !placeholder {
                    if !joined.is_empty() {
                        self.out(format!("* ({}) {} joined", label, joined.join(", ")));
                    }
                    if !left.is_empty() {
                        self.out(format!("* ({}) {} left", label, left.join(", ")));
                    }
                    if renamed {
                        self.out(format!("* chat renamed to '{}'", label));
                    }
                }
                self.set_prompt();
            }
            return true;
        }
        if !me_in {
            return false;
        }
        if let Some(lv) = self.store.left.get(&meta.id) {
            if meta.mver <= *lv {
                return false;
            }
            self.store.left.remove(&meta.id);
        }
        let names: Vec<String> =
            meta.members.iter().filter(|m| m.id != self.my_id).map(|m| m.name.clone()).collect();
        let id = meta.id.clone();
        let label = meta.name.clone();
        self.store.chats.insert(id.clone(), Chat::new(meta));
        self.dirty = true;
        if announce {
            self.out(format!("* {} added you to chat '{}' (with {}).", from_name, label, names.join(", ")));
            if !self.note_incoming(&id) {
                self.hint_other_chat(&id);
            }
        }
        true
    }

    fn on_msg(&mut self, v: &Value, from: &str, fname: &str) {
        let chat_id = gs(v, "chat");
        let msg = match v.get("msg").and_then(Msg::from_json) {
            Some(m) => m,
            None => return,
        };
        if chat_id.is_empty() {
            return;
        }
        if !self.store.chats.contains_key(&chat_id) {
            if self.store.left.contains_key(&chat_id) {
                return;
            }
            let meta = ChatMeta {
                id: chat_id.clone(),
                name: fname.to_string(),
                members: vec![
                    Member { id: from.to_string(), name: fname.to_string() },
                    Member { id: self.my_id.clone(), name: self.my_name.clone() },
                ],
                mver: 0,
            };
            self.store.chats.insert(chat_id.clone(), Chat::new(meta));
            self.send_sync(from, &chat_id);
        }
        let new = self.store.chats.get_mut(&chat_id).map(|c| c.insert(msg.clone())).unwrap_or(false);
        if new {
            self.dirty = true;
            self.show_new_msg(&chat_id, &msg);
        }
    }

    fn send_sync(&mut self, to: &str, chat_id: &str) {
        let (meta, have) = match self.store.chats.get(chat_id) {
            Some(c) => {
                let have: Vec<Value> = c.msgs.iter().rev().take(SYNC_HAVE).map(|m| json!(m.id)).collect();
                (c.meta.to_json(), have)
            }
            None => return,
        };
        let mut f = self.base("SYNC");
        f.insert("chat".into(), meta);
        f.insert("have".into(), Value::Array(have));
        self.send_to(to, f);
    }

    fn sync_with(&mut self, peer: &str) {
        let chats: Vec<String> =
            self.store.chats.values().filter(|c| c.meta.has(peer)).map(|c| c.meta.id.clone()).collect();
        for c in chats {
            self.send_sync(peer, &c);
        }
    }

    fn send_sync_data(&mut self, to: &str, chat_id: &str, msgs: Vec<Msg>) {
        let meta = match self.store.chats.get(chat_id) {
            Some(c) => c.meta.to_json(),
            None => return,
        };
        if msgs.is_empty() {
            let mut f = self.base("SYNC_DATA");
            f.insert("chat".into(), meta);
            f.insert("msgs".into(), json!([]));
            self.send_to(to, f);
            return;
        }
        for chunk in msgs.chunks(SYNC_CHUNK) {
            let mut f = self.base("SYNC_DATA");
            f.insert("chat".into(), meta.clone());
            f.insert("msgs".into(), Value::Array(chunk.iter().map(|m| m.to_json()).collect()));
            self.send_to(to, f);
        }
    }

    fn on_sync(&mut self, v: &Value, from: &str, fname: &str) {
        let meta = match v.get("chat").and_then(ChatMeta::from_json) {
            Some(m) => m,
            None => return,
        };
        let their_mver = meta.mver;
        let chat_id = meta.id.clone();
        if !self.merge_meta(meta, fname, true) {
            return;
        }
        let have: HashSet<String> =
            arr(v, "have").iter().filter_map(|x| x.as_str().map(String::from)).collect();
        let (missing, newer) = match self.store.chats.get(&chat_id) {
            Some(c) => {
                let mut m: Vec<Msg> =
                    c.msgs.iter().rev().filter(|m| !have.contains(&m.id)).take(SYNC_HAVE).cloned().collect();
                m.reverse();
                (m, c.meta.mver > their_mver)
            }
            None => return,
        };
        if !missing.is_empty() || newer {
            self.send_sync_data(from, &chat_id, missing);
        }
    }

    fn on_sync_data(&mut self, v: &Value, fname: &str) {
        let meta = match v.get("chat").and_then(ChatMeta::from_json) {
            Some(m) => m,
            None => return,
        };
        let chat_id = meta.id.clone();
        if !self.merge_meta(meta, fname, true) {
            return;
        }
        let mut new_msgs = Vec::new();
        if let Some(c) = self.store.chats.get_mut(&chat_id) {
            for m in arr(v, "msgs") {
                if let Some(msg) = Msg::from_json(m) {
                    if c.insert(msg.clone()) {
                        new_msgs.push(msg);
                    }
                }
            }
        }
        if new_msgs.is_empty() {
            return;
        }
        self.dirty = true;
        let label = self.chat_label(&chat_id);
        if self.note_incoming(&chat_id) {
            self.out(format!("* synced {} message(s) from {}:", new_msgs.len(), fname));
            for m in &new_msgs {
                let s = self.fmt_msg(m);
                self.out(s);
            }
        } else {
            if let Some(c) = self.store.chats.get_mut(&chat_id) {
                c.unread += new_msgs.len();
            }
            self.out(format!("* {} new message(s) in '{}' (synced from {})", new_msgs.len(), label, fname));
            self.hint_other_chat(&chat_id);
        }
    }

    // ---------- commands ----------

    fn on_input(&mut self, line: &str) {
        let line = line.trim();
        if line.is_empty() {
            return;
        }
        if let Some(cmd) = line.strip_prefix('/') {
            let mut parts = cmd.splitn(2, ' ');
            let c = parts.next().unwrap_or("").to_lowercase();
            let rest = parts.next().unwrap_or("").trim().to_string();
            match c.as_str() {
                "help" | "?" => self.help(),
                "peers" | "list" | "p" => self.list_peers(),
                "chat" | "new" => self.cmd_chat(&rest),
                "add" => self.cmd_add(&rest),
                "chats" | "c" => self.list_chats(),
                "open" | "switch" | "o" => self.cmd_open(&rest),
                "reply" | "r" => match self.last_incoming.clone().filter(|c| self.store.chats.contains_key(c)) {
                    Some(c) => self.open_chat(&c),
                    None => self.out("No messages received yet."),
                },
                "history" | "h" => self.cmd_history(&rest),
                "rename" => self.cmd_rename(&rest),
                "leave" => self.cmd_leave(),
                "close" => {
                    self.current = None;
                    self.set_prompt();
                }
                "connect" => self.cmd_connect(&rest),
                "export" => self.cmd_export(&rest),
                "import" => self.cmd_import(&rest),
                "whoami" => self.cmd_whoami(),
                "passphrase" | "password" => {
                    let p: Vec<&str> = rest.split_whitespace().collect();
                    if p.len() == 2 {
                        self.change_pass(p[0], p[1]);
                    } else {
                        self.out("Type /passphrase on its own and LanChat will ask for the current and new passphrase.");
                    }
                }
                "quit" | "exit" | "q" => self.quit = true,
                _ => self.out("Unknown command. Type /help"),
            }
        } else {
            self.send_text(line);
        }
    }

    fn help(&mut self) {
        self.out(
            "Commands:
  /peers                  list devices on the network (numbered)
  /chat <n|name> ...      start a private chat with one or more peers
  /add <n|name> ...       add peers to the current chat
  /chats                  list your chats (saved history)
  /open <n>               switch to chat n (shows recent history)
  /reply  (or /r)         switch to the chat of the last message you received
  /history [n]            show last n messages of current chat
  /rename <name>          rename current chat
  /leave                  leave current chat (deletes it locally)
  /close                  go back to no chat selected
  /connect <ip[:port]>    manually connect if discovery is blocked
  /export <file> [plain]  back up current chat (encrypted, or plain text)
  /import <file>          restore chats from an encrypted backup
  /passphrase             change the shared passphrase (re-encrypts your history)
  /whoami                 show your name, id and addresses
  /quit                   exit
Anything else you type is sent to the current chat.",
        );
    }

    fn list_peers(&mut self) {
        self.peer_list = self.online_peers();
        if self.peer_list.is_empty() {
            self.out("No other devices found yet - still searching. (Tip: /connect <ip> if discovery is blocked.)");
            return;
        }
        let linked = self.linked_set();
        let mut lines = vec![format!("Devices on this network ({}):", self.peer_list.len())];
        for (i, id) in self.peer_list.iter().enumerate() {
            let p = &self.peers[id];
            let ip = p.ip.map(|i| i.to_string()).unwrap_or_default();
            let status = if linked.contains(id) {
                format!("connected, {}", ip)
            } else if p.reachable {
                "via relay".to_string()
            } else {
                format!("found at {}, connecting...", ip)
            };
            lines.push(format!("  {}. {} ({})", i + 1, p.name, status));
        }
        lines.push("Start a chat with: /chat <number or name> [more...]".into());
        self.out(lines.join("\n"));
    }

    fn resolve_peers(&mut self, args: &str) -> Result<Vec<String>, String> {
        if self.peer_list.is_empty() {
            self.peer_list = self.online_peers();
        }
        let mut out = Vec::new();
        for tok in args.split(|c: char| c == ',' || c.is_whitespace()).filter(|t| !t.is_empty()) {
            let id = if let Ok(n) = tok.parse::<usize>() {
                self.peer_list.get(n.wrapping_sub(1)).cloned()
            } else {
                let online = self.online_peers();
                let lower = tok.to_lowercase();
                online
                    .iter()
                    .find(|id| self.peers[*id].name.to_lowercase() == lower)
                    .or_else(|| online.iter().find(|id| self.peers[*id].name.to_lowercase().starts_with(&lower)))
                    .cloned()
            };
            match id {
                Some(id) => {
                    if !out.contains(&id) {
                        out.push(id)
                    }
                }
                None => return Err(format!("No peer '{}'. Use /peers to see the list.", tok)),
            }
        }
        if out.is_empty() {
            return Err("Usage: give peer numbers or names, e.g. /chat 1 2".into());
        }
        Ok(out)
    }

    fn cmd_chat(&mut self, args: &str) {
        let ids = match self.resolve_peers(args) {
            Ok(i) => i,
            Err(e) => return self.out(e),
        };
        let mut want: HashSet<String> = ids.iter().cloned().collect();
        want.insert(self.my_id.clone());
        if let Some(existing) = self
            .store
            .chats
            .values()
            .find(|c| c.meta.members.iter().map(|m| m.id.clone()).collect::<HashSet<_>>() == want)
            .map(|c| c.meta.id.clone())
        {
            self.out("You already have a chat with exactly these people - opening it.");
            return self.open_chat(&existing);
        }
        let mut members = vec![Member { id: self.my_id.clone(), name: self.my_name.clone() }];
        for id in &ids {
            members.push(Member { id: id.clone(), name: self.peer_name(id) });
        }
        let name = members.iter().map(|m| m.name.clone()).collect::<Vec<_>>().join(", ");
        let meta = ChatMeta { id: rand_hex(16), name: name.clone(), members, mver: now_ms() };
        let id = meta.id.clone();
        self.store.chats.insert(id.clone(), Chat::new(meta));
        self.dirty = true;
        self.broadcast_meta(&id);
        self.current = Some(id);
        self.set_prompt();
        self.refresh_chat_list();
        self.out(format!("Started private chat '{}'. Type a message and press Enter.", name));
    }

    fn broadcast_meta(&mut self, chat_id: &str) {
        let (meta, others) = match self.store.chats.get(chat_id) {
            Some(c) => (
                c.meta.to_json(),
                c.meta.members.iter().filter(|m| m.id != self.my_id).map(|m| m.id.clone()).collect::<Vec<_>>(),
            ),
            None => return,
        };
        for o in others {
            let mut f = self.base("CHAT");
            f.insert("chat".into(), meta.clone());
            self.send_to(&o, f);
        }
    }

    fn need_current(&mut self) -> Option<String> {
        match &self.current {
            Some(c) if self.store.chats.contains_key(c) => Some(c.clone()),
            _ => {
                self.out("No chat open. Use /chat to start one, or /chats then /open <n>.");
                None
            }
        }
    }

    fn cmd_add(&mut self, args: &str) {
        let cur = match self.need_current() {
            Some(c) => c,
            None => return,
        };
        let ids = match self.resolve_peers(args) {
            Ok(i) => i,
            Err(e) => return self.out(e),
        };
        let mut added = Vec::new();
        let names: Vec<(String, String)> = ids.iter().map(|i| (i.clone(), self.peer_name(i))).collect();
        if let Some(c) = self.store.chats.get_mut(&cur) {
            for (id, name) in names {
                if !c.meta.has(&id) {
                    c.meta.members.push(Member { id: id.clone(), name });
                    added.push(id);
                }
            }
            if added.is_empty() {
                return self.out("They are already in this chat.");
            }
            c.meta.mver = now_ms();
        }
        self.dirty = true;
        self.broadcast_meta(&cur);
        let all = self.store.chats.get(&cur).map(|c| c.msgs.clone()).unwrap_or_default();
        for id in &added {
            self.send_sync_data(id, &cur, all.clone());
        }
        let n: Vec<String> = added.iter().map(|i| self.peer_name(i)).collect();
        self.out(format!("Added {} to the chat.", n.join(", ")));
    }

    fn cmd_rename(&mut self, name: &str) {
        let cur = match self.need_current() {
            Some(c) => c,
            None => return,
        };
        if name.is_empty() {
            return self.out("Usage: /rename <new name>");
        }
        if let Some(c) = self.store.chats.get_mut(&cur) {
            c.meta.name = name.to_string();
            c.meta.mver = now_ms();
        }
        self.dirty = true;
        self.broadcast_meta(&cur);
        self.set_prompt();
        self.out(format!("Chat renamed to '{}'.", name));
    }

    fn cmd_leave(&mut self) {
        let cur = match self.need_current() {
            Some(c) => c,
            None => return,
        };
        let my_id = self.my_id.clone();
        let mver = now_ms();
        if let Some(c) = self.store.chats.get_mut(&cur) {
            c.meta.members.retain(|m| m.id != my_id);
            c.meta.mver = mver;
        }
        self.broadcast_meta(&cur);
        let label = self.chat_label(&cur);
        self.store.chats.remove(&cur);
        self.store.left.insert(cur, mver);
        self.current = None;
        self.dirty = true;
        self.set_prompt();
        self.out(format!("You left '{}'.", label));
    }

    fn refresh_chat_list(&mut self) {
        let mut v: Vec<&Chat> = self.store.chats.values().collect();
        v.sort_by(|a, b| b.last_activity().cmp(&a.last_activity()).then(a.meta.id.cmp(&b.meta.id)));
        self.chat_list = v.into_iter().map(|c| c.meta.id.clone()).collect();
    }

    fn list_chats(&mut self) {
        self.refresh_chat_list();
        if self.chat_list.is_empty() {
            return self.out("No chats yet. Use /peers then /chat <n>.");
        }
        let mut lines = vec!["Your chats:".to_string()];
        for (i, id) in self.chat_list.iter().enumerate() {
            let c = &self.store.chats[id];
            let others: Vec<&Member> = c.meta.members.iter().filter(|m| m.id != self.my_id).collect();
            let online = others.iter().filter(|m| self.is_reachable(&m.id)).count();
            let cur = if self.current.as_deref() == Some(id.as_str()) { " *" } else { "" };
            let unread = if c.unread > 0 { format!(", {} unread", c.unread) } else { String::new() };
            lines.push(format!(
                "  {}. {}{} ({} others, {} online, {} msgs{})",
                i + 1,
                c.meta.name,
                cur,
                others.len(),
                online,
                c.msgs.len(),
                unread
            ));
        }
        lines.push("Open one with /open <n>".into());
        self.out(lines.join("\n"));
    }

    fn cmd_open(&mut self, arg: &str) {
        if self.chat_list.is_empty() {
            self.refresh_chat_list();
        }
        let by_num = arg.parse::<usize>().ok().and_then(|n| self.chat_list.get(n.wrapping_sub(1)).cloned());
        let id = match by_num {
            Some(id) if self.store.chats.contains_key(&id) => id,
            _ => {
                let lower = arg.to_lowercase();
                match self
                    .store
                    .chats
                    .values()
                    .find(|c| !lower.is_empty() && c.meta.name.to_lowercase().contains(&lower))
                {
                    Some(c) => c.meta.id.clone(),
                    None => return self.out("No such chat. Use /chats to list them."),
                }
            }
        };
        self.open_chat(&id);
    }

    fn open_chat(&mut self, id: &str) {
        self.current = Some(id.to_string());
        self.hinted = None;
        if let Some(c) = self.store.chats.get_mut(id) {
            c.unread = 0;
        }
        self.set_prompt();
        let label = self.chat_label(id);
        self.out(format!("--- {} ---", label));
        self.show_history(20);
    }

    fn show_history(&mut self, n: usize) {
        let cur = match self.current.clone() {
            Some(c) => c,
            None => return,
        };
        let lines: Vec<String> = match self.store.chats.get(&cur) {
            Some(c) => {
                let skip = c.msgs.len().saturating_sub(n);
                c.msgs[skip..].iter().map(|m| self.fmt_msg(m)).collect()
            }
            None => return,
        };
        if lines.is_empty() {
            self.out("(no messages yet)");
        } else {
            self.out(lines.join("\n"));
        }
    }

    fn cmd_history(&mut self, arg: &str) {
        if self.need_current().is_none() {
            return;
        }
        let n = arg.parse().unwrap_or(50);
        self.show_history(n);
    }

    fn send_text(&mut self, text: &str) {
        let cur = match self.need_current() {
            Some(c) => c,
            None => return,
        };
        let msg = Msg {
            id: rand_hex(16),
            from: self.my_id.clone(),
            name: self.my_name.clone(),
            ts: now_ms(),
            text: text.to_string(),
        };
        let my_id = self.my_id.clone();
        let others: Vec<String> = match self.store.chats.get_mut(&cur) {
            Some(c) => {
                c.insert(msg.clone());
                c.meta.members.iter().filter(|m| m.id != my_id).map(|m| m.id.clone()).collect()
            }
            None => return,
        };
        self.dirty = true;
        let s = self.fmt_msg(&msg);
        self.out(s);
        let mut any_online = false;
        for o in &others {
            any_online |= self.is_reachable(o);
            let mut f = self.base("MSG");
            f.insert("chat".into(), json!(cur));
            f.insert("msg".into(), msg.to_json());
            self.send_to(o, f);
        }
        if !any_online && !others.is_empty() {
            self.out("  (nobody else in this chat is online - saved, will be delivered when they return)");
        }
    }

    fn cmd_connect(&mut self, arg: &str) {
        match parse_addr(arg, DEFAULT_TCP) {
            Some(a) => {
                self.statics.retain(|(x, _)| *x != a);
                self.statics.push((a, Instant::now()));
                self.out(format!("Connecting to {} (will keep retrying)...", a));
                self.dial_peers();
            }
            None => self.out("Usage: /connect <ip>[:port]"),
        }
    }

    fn cmd_whoami(&mut self) {
        let s = format!(
            "You are {} (id {}). IPs: {}. TCP port: {}. UDP port: {}. Profile: {}",
            self.my_name,
            self.my_id,
            local_ips().join(", "),
            if self.tcp_port == 0 { "not listening".to_string() } else { self.tcp_port.to_string() },
            self.udp_port,
            self.profile.display()
        );
        self.out(s);
    }

    fn cmd_export(&mut self, args: &str) {
        let cur = match self.need_current() {
            Some(c) => c,
            None => return,
        };
        let mut parts: Vec<&str> = args.split_whitespace().collect();
        let plain = parts.last().map(|p| p.eq_ignore_ascii_case("plain")).unwrap_or(false);
        if plain {
            parts.pop();
        }
        if parts.is_empty() {
            return self.out("Usage: /export <file> [plain]");
        }
        let path = expand_path(&parts.join(" "));
        let c = &self.store.chats[&cur];
        let data = if plain {
            let mut s = format!("LanChat export: {}\n", c.meta.name);
            for m in &c.msgs {
                s.push_str(&self.fmt_msg(m));
                s.push('\n');
            }
            s
        } else {
            self.keys.seal(&serde_json::to_vec(&Store::chat_to_file(c)).unwrap_or_default())
        };
        match std::fs::write(&path, data) {
            Ok(_) => self.out(format!("Exported to {}", path.display())),
            Err(e) => self.out(format!("Export failed: {}", e)),
        }
    }

    fn cmd_import(&mut self, arg: &str) {
        if arg.is_empty() {
            return self.out("Usage: /import <file>");
        }
        let path = expand_path(arg);
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => return self.out(format!("Can't read {}: {}", path.display(), e)),
        };
        let v: Value = match self.keys.open(&text).and_then(|p| serde_json::from_slice(&p).ok()) {
            Some(v) => v,
            None => return self.out("Can't decrypt that file (different passphrase or not a LanChat backup)."),
        };
        let (chats, _) = Store::parse(&v);
        let (nc, nm) = self.store.merge(chats);
        self.dirty = true;
        self.refresh_chat_list();
        self.out(format!("Imported {} new chat(s), {} new message(s).", nc, nm));
    }

    fn change_pass(&mut self, old: &str, new: &str) {
        if new.is_empty() {
            return self.out("The new passphrase can't be empty.");
        }
        if !Keys::derive(old).same(&self.keys) {
            return self.out("That isn't your current passphrase - nothing changed.");
        }
        self.keys = Keys::derive(new);
        // Links and peers belong to the old passphrase; start discovery again.
        let ids: Vec<u64> = self.conns.keys().copied().collect();
        for id in ids {
            self.close_conn(id);
        }
        let now = Instant::now();
        for p in self.peers.values_mut() {
            p.last_udp = None;
            p.last_roster = None;
            p.reachable = false;
            p.backoff = 5;
            p.next_dial = now;
        }
        self.warned.clear();
        self.hello_replied.clear();
        self.last_hello = now - Duration::from_secs(10);
        self.save();
        self.out(
            "Passphrase changed and history re-encrypted. You will now only see devices that use the \
             new passphrase, so everyone in your group needs to change to it too.",
        );
    }

    // ---------- persistence ----------

    fn save(&mut self) {
        let data = self.keys.seal(&serde_json::to_vec(&self.store.to_json()).unwrap_or_default());
        let tmp = self.profile.join("history.dat.tmp");
        if std::fs::write(&tmp, data).is_ok() {
            let _ = std::fs::rename(&tmp, self.profile.join("history.dat"));
        }
        self.dirty = false;
        self.last_save = Instant::now();
    }

    // ---------- timer ----------

    fn tick(&mut self) {
        let now = Instant::now();
        if now.duration_since(self.last_hello) >= Duration::from_secs(3) {
            self.last_hello = now;
            self.send_hello(None, true);
            let ids: Vec<u64> = self.conns.keys().copied().collect();
            for id in ids {
                self.send_roster(id);
            }
        }
        let stale: Vec<u64> = self
            .conns
            .iter()
            .filter(|(_, c)| {
                (c.peer.is_none() && c.created.elapsed() > Duration::from_secs(10))
                    || c.last_rx.elapsed() > Duration::from_secs(20)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in stale {
            self.close_conn(id);
        }
        self.update_reach();
        self.dial_peers();
        if self.dirty && self.last_save.elapsed() >= Duration::from_secs(1) {
            self.save();
        }
        self.seen.retain(|_, t| t.elapsed() < Duration::from_secs(600));
        {
            let peers: Vec<String> = self.online_peers().iter().map(|id| self.peers[id].name.clone()).collect();
            let chats: Vec<String> = self.store.chats.values().map(|c| c.meta.name.clone()).collect();
            let mut n = self.names.lock().unwrap();
            n.peers = peers;
            n.chats = chats;
        }
        self.hello_replied.retain(|_, t| t.elapsed() < Duration::from_secs(10));
        if !self.announced && self.started.elapsed() >= Duration::from_secs(3) {
            self.announced = true;
            self.list_peers();
            let n = self.store.chats.len();
            if n > 0 {
                self.out(format!("You have {} saved chat(s): /chats to list them.", n));
            }
        }
    }
}

// ---------- startup ----------

struct Args {
    name: Option<String>,
    profile: Option<PathBuf>,
    port: u16,
    udp_port: u16,
    no_listen: bool,
    connect: Vec<String>,
}

fn parse_args() -> Args {
    let mut a = Args {
        name: None,
        profile: None,
        port: DEFAULT_TCP,
        udp_port: DEFAULT_UDP,
        no_listen: false,
        connect: vec![],
    };
    let mut it = std::env::args().skip(1);
    while let Some(x) = it.next() {
        match x.as_str() {
            "--name" => a.name = it.next(),
            "--profile" => a.profile = it.next().map(|p| expand_path(&p)),
            "--port" => a.port = it.next().and_then(|p| p.parse().ok()).unwrap_or(DEFAULT_TCP),
            "--udp-port" => a.udp_port = it.next().and_then(|p| p.parse().ok()).unwrap_or(DEFAULT_UDP),
            "--no-listen" => a.no_listen = true,
            "--connect" => {
                if let Some(c) = it.next() {
                    a.connect.push(c)
                }
            }
            "-h" | "--help" => {
                println!(
                    "lanchat - peer-to-peer LAN terminal chat\n\
                     Options: --name <n> --profile <dir> --port <tcp> --udp-port <udp> --no-listen --connect <ip[:port]>\n\
                     Env: LANCHAT_PASS = passphrase (skips prompt)"
                );
                std::process::exit(0);
            }
            _ => {
                eprintln!("Unknown option {} (try --help)", x);
                std::process::exit(2);
            }
        }
    }
    a
}

fn default_profile() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    if cfg!(target_os = "macos") {
        Path::new(&home).join("Library/Application Support/LanChat")
    } else {
        Path::new(&home).join(".local/share/lanchat")
    }
}

fn read_line(prompt: &str) -> String {
    print!("{}", prompt);
    let _ = std::io::stdout().flush();
    let mut s = String::new();
    let _ = std::io::stdin().read_line(&mut s);
    s.trim().to_string()
}

fn main() {
    let args = parse_args();
    let interactive = std::io::stdin().is_terminal();
    println!("=== LanChat (macOS) - private peer-to-peer chat on your local network ===");

    let profile = args.profile.clone().unwrap_or_else(default_profile);
    if let Err(e) = std::fs::create_dir_all(&profile) {
        eprintln!("Can't create profile folder {}: {}", profile.display(), e);
        std::process::exit(1);
    }
    let pfile = profile.join("profile.json");
    let pv: Value = std::fs::read_to_string(&pfile)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(Value::Null);
    let mut my_id = gs(&pv, "id");
    if my_id.len() != 32 {
        my_id = rand_hex(16);
    }
    let saved_name = gs(&pv, "name");

    let my_name = match args.name.clone() {
        Some(n) => n,
        None => loop {
            let p = if saved_name.is_empty() {
                "Username: ".to_string()
            } else {
                format!("Username [{}]: ", saved_name)
            };
            let n = read_line(&p);
            let n = if n.is_empty() { saved_name.clone() } else { n };
            if !n.is_empty() {
                break n;
            }
        },
    };
    let my_name: String = my_name.chars().filter(|c| !c.is_control()).take(32).collect();

    let hist_path = profile.join("history.dat");
    let env_pass = std::env::var("LANCHAT_PASS").ok().filter(|p| !p.is_empty());
    let (keys, store) = loop {
        let pass = match env_pass.clone() {
            Some(p) => p,
            None => {
                let p = if interactive {
                    rpassword::prompt_password("Shared passphrase (everyone must use the same one): ")
                        .unwrap_or_default()
                } else {
                    read_line("Shared passphrase: ")
                };
                if p.is_empty() {
                    println!("Passphrase can't be empty.");
                    continue;
                }
                p
            }
        };
        let keys = Keys::derive(&pass);
        let mut store = Store::default();
        if let Ok(text) = std::fs::read_to_string(&hist_path) {
            match keys.open(&text).and_then(|p| serde_json::from_slice::<Value>(&p).ok()) {
                Some(v) => {
                    let (chats, left) = Store::parse(&v);
                    store.merge(chats);
                    store.left = left.into_iter().collect();
                }
                None => {
                    println!("That passphrase doesn't unlock your saved history.");
                    if !interactive || env_pass.is_some() {
                        eprintln!("Refusing to overwrite history. Use the right passphrase or a different --profile.");
                        std::process::exit(1);
                    }
                    let a = read_line("(r)etry, or (n)ew empty history (old file kept as history.dat.bak)? [r]: ");
                    if a.eq_ignore_ascii_case("n") {
                        let _ = std::fs::rename(&hist_path, profile.join("history.dat.bak"));
                    } else {
                        continue;
                    }
                }
            }
        }
        break (keys, store);
    };
    let _ = std::fs::write(
        &pfile,
        serde_json::to_string_pretty(&json!({"id": my_id, "name": my_name})).unwrap_or_default(),
    );

    // UDP discovery socket
    let udp = {
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).expect("udp socket");
        let _ = s.set_reuse_address(true);
        #[cfg(unix)]
        let _ = s.set_reuse_port(true);
        let _ = s.set_broadcast(true);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), args.udp_port);
        if let Err(e) = s.bind(&addr.into()) {
            eprintln!("Warning: can't bind UDP {} ({}); discovery limited.", args.udp_port, e);
            let any: SocketAddr = "0.0.0.0:0".parse().unwrap();
            let _ = s.bind(&any.into());
        }
        let u: UdpSocket = s.into();
        u
    };

    let (tx, rx) = channel::<Event>();

    // TCP listener
    let mut tcp_port = 0u16;
    if !args.no_listen {
        for p in args.port..args.port.saturating_add(20) {
            if let Ok(l) = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), p)) {
                tcp_port = p;
                let tx2 = tx.clone();
                thread::spawn(move || {
                    for s in l.incoming().flatten() {
                        let tx3 = tx2.clone();
                        thread::spawn(move || {
                            if let Ok(addr) = s.peer_addr() {
                                run_conn(s, addr, None, tx3)
                            }
                        });
                    }
                });
                break;
            }
        }
        if tcp_port == 0 {
            eprintln!("Warning: couldn't listen on TCP; will only make outgoing connections.");
        }
    }

    {
        let u = udp.try_clone().expect("udp clone");
        let tx2 = tx.clone();
        thread::spawn(move || {
            let mut buf = [0u8; 65536];
            loop {
                match u.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        if tx2.send(Event::Udp(buf[..n].to_vec(), src)).is_err() {
                            break;
                        }
                    }
                    Err(_) => thread::sleep(Duration::from_millis(50)),
                }
            }
        });
    }

    let prompt = Arc::new(Mutex::new("> ".to_string()));
    let names = Arc::new(Mutex::new(complete::Names::default()));
    let printer: Printer;
    if interactive {
        use rustyline::ExternalPrinter;
        let config = rustyline::Config::builder()
            .completion_type(rustyline::CompletionType::List)
            .auto_add_history(false)
            .build();
        let mut rl: rustyline::Editor<complete::LcHelper, rustyline::history::DefaultHistory> =
            rustyline::Editor::with_config(config).expect("terminal");
        rl.set_helper(Some(complete::LcHelper::new(names.clone())));
        let mut ext = rl.create_external_printer().expect("printer");
        printer = Box::new(move |s: String| {
            let _ = ext.print(s);
        });
        let tx2 = tx.clone();
        let pr = prompt.clone();
        thread::spawn(move || loop {
            let p = pr.lock().unwrap().clone();
            match rl.readline(&p) {
                Ok(l) => {
                    // erase the echoed input line; the app prints the formatted message itself
                    print!("\x1b[1A\x1b[2K\r");
                    let _ = std::io::stdout().flush();
                    let lower = l.trim().to_lowercase();
                    if lower == "/passphrase" || lower == "/password" {
                        // Ask here, with hidden input, so passphrases never reach history or the screen.
                        let old = rpassword::prompt_password("Current passphrase: ").unwrap_or_default();
                        let new = rpassword::prompt_password("New passphrase: ").unwrap_or_default();
                        let again = rpassword::prompt_password("New passphrase again: ").unwrap_or_default();
                        if new != again {
                            println!("The new passphrases don't match - nothing changed.");
                        } else if tx2.send(Event::ChangePass(old, new)).is_err() {
                            break;
                        }
                        continue;
                    }
                    if !l.trim().is_empty() && !lower.starts_with("/passphrase") && !lower.starts_with("/password") {
                        let _ = rl.add_history_entry(l.as_str());
                    }
                    if tx2.send(Event::Input(l)).is_err() {
                        break;
                    }
                }
                Err(_) => {
                    let _ = tx2.send(Event::Input("/quit".into()));
                    break;
                }
            }
        });
    } else {
        printer = Box::new(|s: String| {
            println!("{}", s);
            let _ = std::io::stdout().flush();
        });
        let tx2 = tx.clone();
        thread::spawn(move || {
            let stdin = std::io::stdin();
            for l in stdin.lock().lines() {
                match l {
                    Ok(l) => {
                        if tx2.send(Event::Input(l)).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
    }

    let now = Instant::now();
    let mut app = App {
        my_id,
        my_name,
        keys,
        profile,
        udp,
        udp_port: args.udp_port,
        tcp_port,
        tx,
        peers: HashMap::new(),
        conns: HashMap::new(),
        dialing: HashSet::new(),
        statics: Vec::new(),
        seen: HashMap::new(),
        store,
        current: None,
        last_incoming: None,
        hinted: None,
        peer_list: Vec::new(),
        chat_list: Vec::new(),
        dirty: false,
        last_save: now,
        printer,
        prompt,
        names,
        started: now,
        announced: false,
        last_hello: now - Duration::from_secs(10),
        hello_replied: HashMap::new(),
        warned: HashSet::new(),
        quit: false,
    };
    for c in &args.connect {
        app.cmd_connect(c);
    }
    let listen = if tcp_port > 0 { format!("TCP {}", tcp_port) } else { "outgoing only".into() };
    let hello = format!(
        "Hi {}! Your IP(s): {}  ({}, discovery UDP {})\nSearching for other devices... Type /help for commands.",
        app.my_name,
        local_ips().join(", "),
        listen,
        app.udp_port
    );
    app.out(hello);
    app.tick();

    let mut last_tick = Instant::now();
    loop {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(ev) => app.handle(ev),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if last_tick.elapsed() >= Duration::from_secs(1) {
            last_tick = Instant::now();
            app.tick();
        }
        if app.quit {
            break;
        }
    }
    app.save();
    let ids: Vec<u64> = app.conns.keys().copied().collect();
    for id in ids {
        app.close_conn(id);
    }
    app.out("History saved. Bye!");
    thread::sleep(Duration::from_millis(100));
    std::process::exit(0);
}
