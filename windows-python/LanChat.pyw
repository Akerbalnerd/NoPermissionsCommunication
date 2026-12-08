#!/usr/bin/env python3
"""LanChat - private peer-to-peer chat on your local network (Python version).

Speaks the same wire protocol as the macOS Rust app (see ../protocol.md), so
the two can be mixed freely.

* Standard library only: no pip, no install, no admin rights.
* Double-click LanChat.pyw to get a window (no console). If double-clicking
  doesn't work, open this file in IDLE and press F5.
* `--cli` gives a text version with the same /commands as the macOS app.

Options: --name <n> --profile <dir> --port <tcp> --udp-port <udp>
         --listen | --no-listen --connect <ip[:port]> --cli
         On Windows the default is --no-listen (outgoing connections only), which
         never triggers the "allow access" firewall prompt that needs an admin.
Env:     LANCHAT_PASS = passphrase (skips the prompt)
"""

import base64
import binascii
import hashlib
import hmac
import itertools
import json
import os
import queue
import secrets
import socket
import struct
import sys
import threading
import time
import traceback
from datetime import datetime

DEFAULT_UDP = 47800
DEFAULT_TCP = 47801
ONLINE = 12.0
MAX_LINE = 8 * 1024 * 1024
SYNC_HAVE = 500
SYNC_CHUNK = 200
MAX_MSGS = 2000
SALT = b"LanChat/v1"
ITERATIONS = 100_000


# =====================================================================
# AES-256-CBC (pure Python, table based). Used only when the optional
# `cryptography` package isn't installed, which is the normal case on a
# locked-down machine.
# =====================================================================

def _build_tables():
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x2 = (x << 1) ^ (0x11B if x & 0x80 else 0)
        x = x2 ^ x  # multiply by generator 3
    for i in range(255, 512):
        exp[i] = exp[i - 255]

    def mul(a, b):
        return 0 if a == 0 or b == 0 else exp[log[a] + log[b]]

    sbox = [0] * 256
    inv = [0] * 256
    for i in range(256):
        b = 0 if i == 0 else exp[255 - log[i]]
        s = b
        r = b
        for _ in range(4):
            r = ((r << 1) | (r >> 7)) & 0xFF
            s ^= r
        s ^= 0x63
        sbox[i] = s
        inv[s] = i

    def rot(w):
        return ((w >> 8) | (w << 24)) & 0xFFFFFFFF

    te0 = [(mul(s, 2) << 24) | (s << 16) | (s << 8) | mul(s, 3) for s in sbox]
    td0 = [(mul(s, 14) << 24) | (mul(s, 9) << 16) | (mul(s, 13) << 8) | mul(s, 11) for s in inv]
    te1 = [rot(w) for w in te0]
    te2 = [rot(w) for w in te1]
    te3 = [rot(w) for w in te2]
    td1 = [rot(w) for w in td0]
    td2 = [rot(w) for w in td1]
    td3 = [rot(w) for w in td2]
    return sbox, inv, (te0, te1, te2, te3), (td0, td1, td2, td3)


_SBOX, _INV, _TE, _TD = _build_tables()


class _PyAES256:
    ROUNDS = 14

    def __init__(self, key):
        assert len(key) == 32
        S = _SBOX
        w = list(struct.unpack(">8I", key))
        rcon = 1
        for i in range(8, 60):
            t = w[i - 1]
            if i % 8 == 0:
                t = ((t << 8) | (t >> 24)) & 0xFFFFFFFF
                t = (S[t >> 24] << 24) | (S[(t >> 16) & 255] << 16) | (S[(t >> 8) & 255] << 8) | S[t & 255]
                t ^= rcon << 24
                rcon = (rcon << 1) ^ (0x11B if rcon & 0x80 else 0)
            elif i % 8 == 4:
                t = (S[t >> 24] << 24) | (S[(t >> 16) & 255] << 16) | (S[(t >> 8) & 255] << 8) | S[t & 255]
            w.append(w[i - 8] ^ t)
        self.ek = w
        td0, td1, td2, td3 = _TD
        dk = list(w[56:60])
        for r in range(13, 0, -1):
            for x in w[4 * r:4 * r + 4]:
                dk.append(td0[S[x >> 24]] ^ td1[S[(x >> 16) & 255]] ^ td2[S[(x >> 8) & 255]] ^ td3[S[x & 255]])
        dk.extend(w[0:4])
        self.dk = dk

    def _enc(self, s0, s1, s2, s3):
        k = self.ek
        t0_, t1_, t2_, t3_ = _TE
        s0 ^= k[0]
        s1 ^= k[1]
        s2 ^= k[2]
        s3 ^= k[3]
        i = 4
        for _ in range(13):
            a = t0_[s0 >> 24] ^ t1_[(s1 >> 16) & 255] ^ t2_[(s2 >> 8) & 255] ^ t3_[s3 & 255] ^ k[i]
            b = t0_[s1 >> 24] ^ t1_[(s2 >> 16) & 255] ^ t2_[(s3 >> 8) & 255] ^ t3_[s0 & 255] ^ k[i + 1]
            c = t0_[s2 >> 24] ^ t1_[(s3 >> 16) & 255] ^ t2_[(s0 >> 8) & 255] ^ t3_[s1 & 255] ^ k[i + 2]
            d = t0_[s3 >> 24] ^ t1_[(s0 >> 16) & 255] ^ t2_[(s1 >> 8) & 255] ^ t3_[s2 & 255] ^ k[i + 3]
            s0, s1, s2, s3 = a, b, c, d
            i += 4
        S = _SBOX
        return (
            ((S[s0 >> 24] << 24) | (S[(s1 >> 16) & 255] << 16) | (S[(s2 >> 8) & 255] << 8) | S[s3 & 255]) ^ k[56],
            ((S[s1 >> 24] << 24) | (S[(s2 >> 16) & 255] << 16) | (S[(s3 >> 8) & 255] << 8) | S[s0 & 255]) ^ k[57],
            ((S[s2 >> 24] << 24) | (S[(s3 >> 16) & 255] << 16) | (S[(s0 >> 8) & 255] << 8) | S[s1 & 255]) ^ k[58],
            ((S[s3 >> 24] << 24) | (S[(s0 >> 16) & 255] << 16) | (S[(s1 >> 8) & 255] << 8) | S[s2 & 255]) ^ k[59],
        )

    def _dec(self, s0, s1, s2, s3):
        k = self.dk
        t0_, t1_, t2_, t3_ = _TD
        s0 ^= k[0]
        s1 ^= k[1]
        s2 ^= k[2]
        s3 ^= k[3]
        i = 4
        for _ in range(13):
            a = t0_[s0 >> 24] ^ t1_[(s3 >> 16) & 255] ^ t2_[(s2 >> 8) & 255] ^ t3_[s1 & 255] ^ k[i]
            b = t0_[s1 >> 24] ^ t1_[(s0 >> 16) & 255] ^ t2_[(s3 >> 8) & 255] ^ t3_[s2 & 255] ^ k[i + 1]
            c = t0_[s2 >> 24] ^ t1_[(s1 >> 16) & 255] ^ t2_[(s0 >> 8) & 255] ^ t3_[s3 & 255] ^ k[i + 2]
            d = t0_[s3 >> 24] ^ t1_[(s2 >> 16) & 255] ^ t2_[(s1 >> 8) & 255] ^ t3_[s0 & 255] ^ k[i + 3]
            s0, s1, s2, s3 = a, b, c, d
            i += 4
        V = _INV
        return (
            ((V[s0 >> 24] << 24) | (V[(s3 >> 16) & 255] << 16) | (V[(s2 >> 8) & 255] << 8) | V[s1 & 255]) ^ k[56],
            ((V[s1 >> 24] << 24) | (V[(s0 >> 16) & 255] << 16) | (V[(s3 >> 8) & 255] << 8) | V[s2 & 255]) ^ k[57],
            ((V[s2 >> 24] << 24) | (V[(s1 >> 16) & 255] << 16) | (V[(s0 >> 8) & 255] << 8) | V[s3 & 255]) ^ k[58],
            ((V[s3 >> 24] << 24) | (V[(s2 >> 16) & 255] << 16) | (V[(s1 >> 8) & 255] << 8) | V[s0 & 255]) ^ k[59],
        )

    def encrypt_block(self, block):
        return struct.pack(">4I", *self._enc(*struct.unpack(">4I", block)))

    def cbc_encrypt(self, iv, data):
        out = []
        p0, p1, p2, p3 = struct.unpack(">4I", iv)
        unpack = struct.Struct(">4I").unpack_from
        pack = struct.Struct(">4I").pack
        enc = self._enc
        for off in range(0, len(data), 16):
            a, b, c, d = unpack(data, off)
            p0, p1, p2, p3 = enc(a ^ p0, b ^ p1, c ^ p2, d ^ p3)
            out.append(pack(p0, p1, p2, p3))
        return b"".join(out)

    def cbc_decrypt(self, iv, data):
        out = []
        p0, p1, p2, p3 = struct.unpack(">4I", iv)
        unpack = struct.Struct(">4I").unpack_from
        pack = struct.Struct(">4I").pack
        dec = self._dec
        for off in range(0, len(data), 16):
            a, b, c, d = unpack(data, off)
            x0, x1, x2, x3 = dec(a, b, c, d)
            out.append(pack(x0 ^ p0, x1 ^ p1, x2 ^ p2, x3 ^ p3))
            p0, p1, p2, p3 = a, b, c, d
        return b"".join(out)


try:  # Fast path if the optional package happens to be installed.
    from cryptography.hazmat.primitives.ciphers import Cipher as _Cipher, algorithms as _alg, modes as _modes

    class _FastAES256:
        def __init__(self, key):
            self.key = key

        def cbc_encrypt(self, iv, data):
            e = _Cipher(_alg.AES(self.key), _modes.CBC(iv)).encryptor()
            return e.update(data) + e.finalize()

        def cbc_decrypt(self, iv, data):
            d = _Cipher(_alg.AES(self.key), _modes.CBC(iv)).decryptor()
            return d.update(data) + d.finalize()

    AES_BACKEND = "cryptography"
except Exception:  # noqa: BLE001
    _FastAES256 = None
    AES_BACKEND = "pure-python"


class Keys:
    """PBKDF2 key + AES-256-CBC/HMAC-SHA256 sealing, exactly as protocol.md."""

    def __init__(self, passphrase, force_pure=False):
        dk = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), SALT, ITERATIONS, 64)
        self.enc = dk[:32]
        self.mac = dk[32:]
        cls = _PyAES256 if (force_pure or _FastAES256 is None) else _FastAES256
        self.aes = cls(self.enc)

    def seal(self, plaintext):
        iv = secrets.token_bytes(16)
        n = 16 - len(plaintext) % 16
        ct = self.aes.cbc_encrypt(iv, plaintext + bytes([n]) * n)
        tag = hmac.new(self.mac, iv + ct, hashlib.sha256).digest()
        return base64.b64encode(iv + ct + tag).decode("ascii")

    def open(self, sealed):
        try:
            raw = base64.b64decode(sealed.strip(), validate=True)
        except (binascii.Error, ValueError):
            return None
        if len(raw) < 64 or (len(raw) - 48) % 16 != 0:
            return None
        iv, ct, tag = raw[:16], raw[16:-32], raw[-32:]
        if not hmac.compare_digest(hmac.new(self.mac, iv + ct, hashlib.sha256).digest(), tag):
            return None
        pt = self.aes.cbc_decrypt(iv, ct)
        n = pt[-1]
        if n < 1 or n > 16 or pt[-n:] != bytes([n]) * n:
            return None
        return pt[:-n]


# =====================================================================
# Chat store (same JSON shapes as macos/src/store.rs)
# =====================================================================

def gs(v, k):
    x = v.get(k) if isinstance(v, dict) else None
    return x if isinstance(x, str) else ""


def gi(v, k):
    x = v.get(k) if isinstance(v, dict) else None
    if isinstance(x, bool) or x is None:
        return 0
    if isinstance(x, int):
        return x
    if isinstance(x, float):
        try:
            return int(x)
        except (OverflowError, ValueError):
            return 0
    if isinstance(x, str):
        try:
            return int(x.strip())
        except ValueError:
            return 0
    return 0


def arr(v, k):
    x = v.get(k) if isinstance(v, dict) else None
    return x if isinstance(x, list) else []


def now_ms():
    return int(time.time() * 1000)


def rand_hex(n):
    return secrets.token_hex(n)


def fmt_time(ts):
    try:
        t = datetime.fromtimestamp(ts / 1000)
        if t.date() == datetime.now().date():
            return t.strftime("%H:%M")
        return t.strftime("%d %b %H:%M")
    except (OverflowError, OSError, ValueError):
        return "--:--"


class Member:
    __slots__ = ("id", "name")

    def __init__(self, id, name):
        self.id = id
        self.name = name

    def to_json(self):
        return {"id": self.id, "name": self.name}


class Msg:
    __slots__ = ("id", "frm", "name", "ts", "text")

    def __init__(self, id, frm, name, ts, text):
        self.id, self.frm, self.name, self.ts, self.text = id, frm, name, ts, text

    @staticmethod
    def from_json(v):
        if not isinstance(v, dict):
            return None
        m = Msg(gs(v, "id"), gs(v, "from"), gs(v, "name"), gi(v, "ts"), gs(v, "text"))
        return m if m.id else None

    def to_json(self):
        return {"id": self.id, "from": self.frm, "name": self.name, "ts": self.ts, "text": self.text}

    def key(self):
        return (self.ts, self.id)


class ChatMeta:
    def __init__(self, id, name, members, mver):
        self.id, self.name, self.members, self.mver = id, name, members, mver

    @staticmethod
    def from_json(v):
        if not isinstance(v, dict):
            return None
        cid = gs(v, "id")
        if not cid:
            return None
        members = []
        for m in arr(v, "members"):
            mid = gs(m, "id")
            if mid and not any(x.id == mid for x in members):
                members.append(Member(mid, gs(m, "name")))
        return ChatMeta(cid, gs(v, "name"), members, gi(v, "mver"))

    def to_json(self):
        return {"id": self.id, "name": self.name, "members": [m.to_json() for m in self.members], "mver": self.mver}

    def has(self, pid):
        return any(m.id == pid for m in self.members)

    def copy(self):
        return ChatMeta(self.id, self.name, [Member(m.id, m.name) for m in self.members], self.mver)


class Chat:
    def __init__(self, meta):
        self.meta = meta
        self.msgs = []
        self.ids = set()
        self.unread = 0

    def insert(self, m):
        """Returns True if the message was new."""
        if m.id in self.ids:
            return False
        self.ids.add(m.id)
        in_order = not self.msgs or self.msgs[-1].key() <= m.key()
        self.msgs.append(m)
        if not in_order:
            self.msgs.sort(key=Msg.key)
        if len(self.msgs) > MAX_MSGS:
            extra = len(self.msgs) - MAX_MSGS
            for old in self.msgs[:extra]:
                self.ids.discard(old.id)
            del self.msgs[:extra]
        return True

    def last_activity(self):
        return max(self.msgs[-1].ts if self.msgs else 0, self.meta.mver)

    def to_json(self):
        v = self.meta.to_json()
        v["msgs"] = [m.to_json() for m in self.msgs]
        return v


class Store:
    def __init__(self):
        self.chats = {}
        self.left = {}

    def to_json(self):
        return {
            "v": 1,
            "chats": [c.to_json() for c in self.chats.values()],
            "left": [{"id": i, "mver": mv} for i, mv in self.left.items()],
        }

    @staticmethod
    def chat_to_file(chat):
        return {"v": 1, "chats": [chat.to_json()], "left": []}

    @staticmethod
    def parse(v):
        chats = []
        for c in arr(v, "chats"):
            meta = ChatMeta.from_json(c)
            if meta:
                chat = Chat(meta)
                for m in arr(c, "msgs"):
                    msg = Msg.from_json(m)
                    if msg:
                        chat.insert(msg)
                chats.append(chat)
        left = []
        for l in arr(v, "left"):
            lid = gs(l, "id")
            if lid:
                left.append((lid, gi(l, "mver")))
        return chats, left

    def merge(self, chats):
        nc = nm = 0
        for c in chats:
            ex = self.chats.get(c.meta.id)
            if ex is not None:
                if c.meta.mver > ex.meta.mver:
                    ex.meta = c.meta.copy()
                for m in c.msgs:
                    if ex.insert(m):
                        nm += 1
            else:
                nc += 1
                nm += len(c.msgs)
                self.left.pop(c.meta.id, None)
                self.chats[c.meta.id] = c
        return nc, nm


def dumps(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


# =====================================================================
# Networking helpers
# =====================================================================

def local_ips():
    ips = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except OSError:
        pass
    # "Connecting" a UDP socket sends nothing; it just asks the OS which
    # local address it would use for that destination.
    for probe in ("10.255.255.255", "172.31.255.255", "192.168.255.255", "8.8.8.8"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((probe, 9))
            ips.add(s.getsockname()[0])
        except OSError:
            pass
        finally:
            s.close()
    return sorted(ip for ip in ips if not ip.startswith("127.") and ip != "0.0.0.0")


def broadcast_targets(port):
    out = [("255.255.255.255", port)]
    for ip in local_ips():
        a = ip.split(".")
        if len(a) != 4:
            continue
        # The standard library can't read netmasks, so cover the usual /24 and /16.
        for t in ("%s.%s.%s.255" % (a[0], a[1], a[2]), "%s.%s.255.255" % (a[0], a[1])):
            if (t, port) not in out:
                out.append((t, port))
    return out


def parse_addr(s, default_port):
    s = s.strip()
    if not s:
        return None
    host, port = s, default_port
    if s.count(":") == 1:
        host, p = s.split(":")
        try:
            port = int(p)
        except ValueError:
            return None
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return None
    return (infos[0][4][0], port) if infos else None


def expand_path(p):
    return os.path.expandvars(os.path.expanduser(p.strip().strip('"')))


class Peer:
    def __init__(self, pid, name):
        now = time.monotonic()
        self.id = pid
        self.name = name
        self.ip = None
        self.port = 0
        self.last_udp = None
        self.last_roster = None
        self.first_seen = now
        self.reachable = False
        self.next_dial = now
        self.backoff = 5


class Conn:
    def __init__(self, sock, addr, dial):
        now = time.monotonic()
        self.sock = sock
        self.addr = addr
        self.peer = None
        self.dial = dial
        self.created = now
        self.last_rx = now


def _fresh(t, limit=ONLINE):
    return t is not None and time.monotonic() - t < limit


# =====================================================================
# Engine: everything protocol-related runs on one thread, fed by a queue
# (same design as the Rust app).
# =====================================================================

class Engine:
    def __init__(self, my_id, my_name, keys, store, profile, port=DEFAULT_TCP, udp_port=DEFAULT_UDP,
                 no_listen=False, gui=False, sink=None):
        self.my_id = my_id
        self.my_name = my_name
        self.keys = keys
        self.store = store
        self.profile = profile
        self.want_port = port
        self.udp_port = udp_port
        self.no_listen = no_listen
        self.gui = gui
        self.sink = sink or (lambda ev: None)
        self.q = queue.Queue()
        self.tcp_port = 0
        self.udp = None
        self.peers = {}
        self.conns = {}
        self.dialing = set()
        self.statics = []  # [addr, next_try]
        self.seen = {}
        self.current = None
        self.last_incoming = None
        self.hinted = None
        self.peer_list = []
        self.chat_list = []
        self.dirty = False
        self.last_save = time.monotonic()
        self.started = time.monotonic()
        self.announced = False
        self.last_hello = time.monotonic() - 10
        self.hello_replied = {}
        self.warned = set()
        self.quit = False
        self.ui_dirty = True
        self.last_ui = 0.0
        self._seq = itertools.count(1)
        self._bcast = None
        self._bcast_at = 0.0
        self._last_sweep = -1000.0
        self._save_lock = threading.Lock()
        self._save_pending = None
        self._save_cv = threading.Condition()
        self.done = threading.Event()

    # ---------- output ----------

    def out(self, s):
        """A notice for the user (CLI: printed; GUI: activity log)."""
        self.sink(("notice", s))

    def out_cli(self, s):
        """Output that only makes sense in the text UI (the GUI draws it itself)."""
        if not self.gui:
            self.sink(("notice", s))

    # ---------- startup ----------

    def start_network(self):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        except OSError:
            pass
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        try:
            u.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        except OSError:
            pass
        if hasattr(socket, "SIO_UDP_CONNRESET"):
            # Windows: stop ICMP "port unreachable" from breaking recvfrom().
            try:
                u.ioctl(socket.SIO_UDP_CONNRESET, False)
            except (OSError, ValueError):
                pass
        self.udp = u
        if self.no_listen:
            # Outgoing-only: never bind a fixed port or listen, so Windows Firewall never
            # asks for admin permission. The first send auto-binds a random port, and
            # other devices' unicast replies to our HELLOs come back to it (replies to
            # our own traffic are allowed through the firewall).
            self.send_hello(None, True)
        else:
            try:
                u.bind(("", self.udp_port))
            except OSError as e:
                self.out("Warning: can't use UDP port %d (%s); discovery limited." % (self.udp_port, e))
                u.bind(("", 0))
        threading.Thread(target=self._udp_loop, daemon=True).start()

        if not self.no_listen:
            for p in range(self.want_port, min(self.want_port + 20, 65536)):
                try:
                    lst = socket.create_server(("", p), family=socket.AF_INET, backlog=16)
                except OSError:
                    continue
                self.tcp_port = p
                threading.Thread(target=self._accept_loop, args=(lst,), daemon=True).start()
                break
            if self.tcp_port == 0:
                self.out("Warning: couldn't listen on TCP; will only make outgoing connections.")
        threading.Thread(target=self._saver_loop, daemon=True).start()

    def _udp_loop(self):
        while True:
            try:
                data, src = self.udp.recvfrom(65536)
            except OSError:
                time.sleep(0.05)
                continue
            self.q.put(("udp", data, src))

    def _accept_loop(self, lst):
        while True:
            try:
                s, addr = lst.accept()
            except OSError:
                time.sleep(0.2)
                continue
            threading.Thread(target=self._run_conn, args=(s, addr[:2], None), daemon=True).start()

    def _run_conn(self, sock, addr, dial):
        cid = next(self._seq)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        sock.settimeout(3)  # bounds writes; read timeouts are simply retried
        self.q.put(("conn", cid, sock, addr, dial))
        buf = bytearray()
        try:
            while True:
                try:
                    d = sock.recv(65536)
                except socket.timeout:
                    continue
                if not d:
                    break
                start = len(buf)
                buf.extend(d)
                pos = 0
                i = buf.find(b"\n", start)
                while i >= 0:
                    line = bytes(buf[pos:i]).decode("utf-8", "replace").strip()
                    if line:
                        self.q.put(("line", cid, line))
                    pos = i + 1
                    i = buf.find(b"\n", pos)
                if pos:
                    del buf[:pos]
                if len(buf) >= MAX_LINE:
                    break
        except OSError:
            pass
        self.q.put(("closed", cid))

    def _dial_thread(self, addr):
        try:
            s = socket.create_connection(addr, timeout=3)
        except OSError:
            self.q.put(("dialfail", addr))
            return
        self._run_conn(s, addr, addr)

    # ---------- public API (thread-safe: queued onto the engine thread) ----------

    def call(self, fn, *args):
        self.q.put(("call", fn, args))

    def input(self, line):
        self.q.put(("input", line))

    def stop(self):
        self.q.put(("quit",))

    def run(self):
        try:
            if self.tcp_port:
                mode = "TCP %d, discovery UDP %d" % (self.tcp_port, self.udp_port)
            else:
                mode = "outgoing connections only, so no firewall permission is needed"
            self.out("Hi %s! Your IP(s): %s  (%s)" % (self.my_name, ", ".join(local_ips()) or "none found", mode))
            if not self.gui:
                self.out("Searching for other devices... Type /help for commands.")
            self.tick()
            last_tick = time.monotonic()
            while not self.quit:
                try:
                    ev = self.q.get(timeout=0.25)
                except queue.Empty:
                    ev = None
                if ev is not None:
                    try:
                        self.handle(ev)
                    except Exception:  # noqa: BLE001 - never let one bad frame kill the app
                        self.out("! internal error: " + traceback.format_exc().strip().splitlines()[-1])
                if time.monotonic() - last_tick >= 1.0:
                    last_tick = time.monotonic()
                    try:
                        self.tick()
                    except Exception:  # noqa: BLE001
                        self.out("! internal error: " + traceback.format_exc().strip().splitlines()[-1])
                self.emit_state()
        finally:
            self.save(sync=True)
            for cid in list(self.conns):
                self.close_conn(cid)
            self.sink(("bye", None))
            self.done.set()

    # ---------- framing ----------

    def base(self, t):
        return {"v": 1, "t": t, "mid": rand_hex(16), "from": self.my_id, "fname": self.my_name, "ts": now_ms()}

    def encode(self, f):
        return (self.keys.seal(dumps(f)) + "\n").encode("ascii")

    def direct_conn(self, peer):
        ids = [cid for cid, c in self.conns.items() if c.peer == peer]
        return min(ids) if ids else None

    def write_conn(self, cid, line):
        c = self.conns.get(cid)
        if c is None:
            return
        try:
            c.sock.sendall(line)
        except OSError:
            self.close_conn(cid)

    def close_conn(self, cid):
        c = self.conns.pop(cid, None)
        if c is not None:
            try:
                c.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                c.sock.close()
            except OSError:
                pass

    def route(self, f, to, exclude=None):
        line = self.encode(f)
        cid = self.direct_conn(to)
        if cid is not None:
            self.write_conn(cid, line)
            return
        for cid in [i for i, c in self.conns.items() if c.peer is not None and i != exclude]:
            self.write_conn(cid, line)

    def send_to(self, to, f):
        f["to"] = to
        f["ttl"] = 8
        self.seen[f["mid"]] = time.monotonic()
        self.route(f, to)

    def send_hello(self, target, reply):
        f = self.base("HELLO")
        f["port"] = self.tcp_port
        f["reply"] = reply
        data = ("LC1:" + self.keys.seal(dumps(f))).encode("ascii")
        if target is not None:
            targets = [target]
        else:
            if self._bcast is None or time.monotonic() - self._bcast_at > 30:
                self._bcast = broadcast_targets(self.udp_port)
                self._bcast_at = time.monotonic()
            targets = list(self._bcast)
            if self.no_listen:
                # We can't hear other devices' broadcasts, only replies to what we send.
                # Firewalls always let through the reply to a direct (unicast) packet, but
                # some block replies to broadcasts, so also say HELLO directly to known
                # devices and, every 15 s, to every address on our /24 subnet(s).
                extra = {(p.ip, self.udp_port) for p in self.peers.values() if p.ip}
                extra |= {(s[0][0], self.udp_port) for s in self.statics}
                now = time.monotonic()
                if now - self._last_sweep >= 15:
                    self._last_sweep = now
                    mine = set(local_ips())
                    for ip in mine:
                        a = ip.split(".")
                        if len(a) == 4:
                            for h in range(1, 255):
                                t = "%s.%s.%s.%d" % (a[0], a[1], a[2], h)
                                if t not in mine:
                                    extra.add((t, self.udp_port))
                targets += [t for t in extra if t not in targets]
        for t in targets:
            try:
                self.udp.sendto(data, t)
            except OSError:
                pass

    def roster_for(self, exclude):
        linked = self.linked_set()
        now = time.monotonic()
        peers = []
        for p in self.peers.values():
            if p.id == exclude or not p.reachable:
                continue
            if p.id in linked:
                age = 0
            elif p.last_roster is not None:
                age = int((now - p.last_roster) * 1000)
            else:
                continue
            peers.append({"id": p.id, "name": p.name, "ip": p.ip or "", "port": p.port, "age": age})
        f = self.base("ROSTER")
        f["peers"] = peers
        return f

    def send_roster(self, cid):
        c = self.conns.get(cid)
        if c is None or c.peer is None:
            return
        self.write_conn(cid, self.encode(self.roster_for(c.peer)))

    # ---------- peers ----------

    def linked_set(self):
        return {c.peer for c in self.conns.values() if c.peer is not None}

    def peer_mut(self, pid, name):
        p = self.peers.get(pid)
        if p is None:
            p = self.peers[pid] = Peer(pid, name)
        if name:
            p.name = name
        return p

    def peer_name(self, pid):
        if pid == self.my_id:
            return self.my_name
        p = self.peers.get(pid)
        if p is not None:
            return p.name
        for c in self.store.chats.values():
            for m in c.meta.members:
                if m.id == pid:
                    return m.name
        return pid[:6]

    def is_reachable(self, pid):
        p = self.peers.get(pid)
        return bool(p and p.reachable)

    def update_reach(self):
        linked = self.linked_set()
        changes = []
        for p in self.peers.values():
            r = p.id in linked or _fresh(p.last_roster)
            if r != p.reachable:
                p.reachable = r
                changes.append((p.id, p.name, r))
        for pid, name, r in changes:
            self.ui_dirty = True
            if r:
                self.out("* %s is online" % name)
                self.sync_with(pid)
            else:
                self.out("* %s went offline" % name)

    def online_peers(self):
        v = [p for p in self.peers.values() if p.reachable or _fresh(p.last_udp)]
        v.sort(key=lambda p: (p.name.lower(), p.id))
        return [p.id for p in v]

    def dial(self, addr):
        if addr in self.dialing:
            return
        self.dialing.add(addr)
        threading.Thread(target=self._dial_thread, args=(addr,), daemon=True).start()

    def dial_peers(self):
        linked = self.linked_set()
        now = time.monotonic()
        listening = self.tcp_port > 0
        to_dial = []
        for p in self.peers.values():
            if p.id in linked or p.port == 0 or now < p.next_dial or p.ip is None:
                continue
            if not (_fresh(p.last_udp) or _fresh(p.last_roster)):
                continue
            if self.my_id < p.id or not listening or now - p.first_seen > 6:
                to_dial.append((p.ip, p.port))
                p.next_dial = now + p.backoff
                p.backoff = min(p.backoff * 2, 60)
        for a in to_dial:
            self.dial(a)
        for s in self.statics:
            addr, nxt = s
            connected = any(c.dial == addr or c.addr == addr for c in self.conns.values())
            if not connected and now >= nxt:
                s[1] = now + 10
                self.dial(addr)

    # ---------- events ----------

    def handle(self, ev):
        kind = ev[0]
        self.ui_dirty = True
        if kind == "udp":
            self.on_udp(ev[1], ev[2])
        elif kind == "conn":
            _, cid, sock, addr, dial = ev
            if dial is not None:
                self.dialing.discard(dial)
            self.conns[cid] = Conn(sock, addr, dial)
            f = self.base("LINK")
            f["port"] = self.tcp_port
            self.write_conn(cid, self.encode(f))
        elif kind == "line":
            self.on_line(ev[1], ev[2])
        elif kind == "closed":
            self.conns.pop(ev[1], None)
            self.update_reach()
        elif kind == "dialfail":
            self.dialing.discard(ev[1])
        elif kind == "input":
            self.on_input(ev[1])
        elif kind == "call":
            ev[1](*ev[2])
        elif kind == "quit":
            self.quit = True

    def on_udp(self, data, src):
        src = src[:2]
        try:
            s = data.decode("utf-8")
        except UnicodeDecodeError:
            return
        if not s.startswith("LC1:"):
            return
        pt = self.keys.open(s[4:])
        if pt is None:
            if src[0] not in self.warned:
                self.warned.add(src[0])
                self.out("! Ignoring LanChat device at %s (different passphrase?)" % src[0])
            return
        try:
            v = json.loads(pt)
        except ValueError:
            return
        if gs(v, "t") != "HELLO":
            return
        frm = gs(v, "from")
        if not frm or frm == self.my_id:
            return
        p = self.peer_mut(frm, gs(v, "fname"))
        p.last_udp = time.monotonic()
        p.ip = src[0]
        p.port = gi(v, "port") & 0xFFFF
        if v.get("reply") is True:
            t = self.hello_replied.get(src)
            if t is None or time.monotonic() - t > 1:
                self.hello_replied[src] = time.monotonic()
                self.send_hello(src, False)
        self.dial_peers()

    def on_line(self, cid, line):
        pt = self.keys.open(line)
        if pt is None:
            c = self.conns.get(cid)
            if c is None:
                return
            if c.peer is None:
                if c.addr[0] not in self.warned:
                    self.warned.add(c.addr[0])
                    self.out("! Connection from %s rejected (different passphrase?)" % c.addr[0])
                self.close_conn(cid)
            return
        try:
            v = json.loads(pt)
        except ValueError:
            return
        if not isinstance(v, dict):
            return
        c = self.conns.get(cid)
        if c is None:
            return
        c.last_rx = time.monotonic()
        conn_peer = c.peer
        t = gs(v, "t")
        frm = gs(v, "from")
        if not frm:
            return
        if t == "LINK":
            self.on_link(cid, v)
            return
        if conn_peer is None:
            return
        if t == "ROSTER":
            self.on_roster(cid, v)
            return
        mid = gs(v, "mid")
        if not mid or mid in self.seen:
            return
        self.seen[mid] = time.monotonic()
        to = gs(v, "to")
        if to and to != self.my_id:
            ttl = gi(v, "ttl") - 1
            if ttl > 0:
                v["ttl"] = ttl
                self.route(v, to, cid)
            return
        if frm == self.my_id:
            return
        fname = gs(v, "fname")
        if fname and frm in self.peers:
            self.peers[frm].name = fname
        if t == "CHAT":
            meta = ChatMeta.from_json(v.get("chat"))
            if meta:
                self.merge_meta(meta, fname, True)
        elif t == "MSG":
            self.on_msg(v, frm, fname)
        elif t == "SYNC":
            self.on_sync(v, frm, fname)
        elif t == "SYNC_DATA":
            self.on_sync_data(v, fname)

    def on_link(self, cid, v):
        frm = gs(v, "from")
        c = self.conns.get(cid)
        if c is None:
            return
        if frm == self.my_id:
            if c.dial is not None:
                self.statics = [s for s in self.statics if s[0] != c.dial]
            self.close_conn(cid)
            return
        c.peer = frm
        p = self.peer_mut(frm, gs(v, "fname"))
        p.ip = c.addr[0]
        p.port = gi(v, "port") & 0xFFFF
        p.backoff = 5
        p.next_dial = time.monotonic()
        self.send_roster(cid)
        self.update_reach()

    def on_roster(self, cid, v):
        c = self.conns.get(cid)
        via = c.peer if c is not None and c.peer else ""
        now = time.monotonic()
        for e in arr(v, "peers"):
            pid = gs(e, "id")
            if not pid or pid == self.my_id or pid == via:
                continue
            age = max(gi(e, "age"), 0) / 1000.0
            if age > now:
                continue
            seen_at = now - age
            ip = gs(e, "ip")
            try:
                socket.inet_aton(ip)
            except OSError:
                ip = None
            p = self.peer_mut(pid, gs(e, "name"))
            if p.last_roster is None or p.last_roster < seen_at:
                p.last_roster = seen_at
            if p.ip is None and ip:
                p.ip = ip
                p.port = gi(e, "port") & 0xFFFF
        self.update_reach()

    # ---------- chats ----------

    def chat_label(self, cid):
        c = self.store.chats.get(cid)
        return c.meta.name if c else "?"

    def fmt_msg(self, m):
        who = ("%s (you)" % m.name) if m.frm == self.my_id else m.name
        return "[%s] %s: %s" % (fmt_time(m.ts), who, m.text)

    def note_incoming(self, chat_id):
        """Called for every incoming message, invite or synced batch. Remembers the chat for
        /reply and, if no chat is open, opens this one so that typing replies to it.
        Returns True if the chat is the one open now."""
        self.last_incoming = chat_id
        if self.current is None and chat_id in self.store.chats:
            self.current = chat_id
            self.hinted = None
            self.store.chats[chat_id].unread = 0
            self.out_cli("--- %s --- (opened it for you; type to reply)" % self.chat_label(chat_id))
        return self.current == chat_id

    def hint_other_chat(self, chat_id):
        """One reminder per chat that what you type still goes to the open chat."""
        if self.hinted == chat_id:
            return
        self.hinted = chat_id
        if self.gui:
            self.out("  (click '%s' in Chats to reply there)" % self.chat_label(chat_id))
        else:
            self.out("  (you are typing in '%s'; type /r to reply in '%s')" % (
                self.chat_label(self.current) if self.current else "", self.chat_label(chat_id)))

    def show_new_msg(self, chat_id, m):
        if self.note_incoming(chat_id):
            self.out_cli(self.fmt_msg(m))
        else:
            c = self.store.chats.get(chat_id)
            if c is not None:
                c.unread += 1
            self.out("(%s) %s" % (self.chat_label(chat_id), self.fmt_msg(m)))
            self.hint_other_chat(chat_id)
        self.sink(("ping", chat_id))

    def merge_meta(self, meta, from_name, announce):
        """Returns True if the chat exists locally afterwards."""
        me_in = meta.has(self.my_id)
        c = self.store.chats.get(meta.id)
        if c is not None:
            if meta.mver > c.meta.mver:
                old = {m.id for m in c.meta.members}
                new = {m.id for m in meta.members}
                joined = [m.name for m in meta.members if m.id not in old]
                left = [m.name for m in c.meta.members if m.id not in new]
                renamed = c.meta.name != meta.name and c.meta.mver > 0
                placeholder = c.meta.mver == 0
                label = meta.name
                c.meta = meta
                self.dirty = True
                if not me_in:
                    del self.store.chats[meta.id]
                    if self.current == meta.id:
                        self.current = None
                    return False
                if announce and not placeholder:
                    if joined:
                        self.out("* (%s) %s joined" % (label, ", ".join(joined)))
                    if left:
                        self.out("* (%s) %s left" % (label, ", ".join(left)))
                    if renamed:
                        self.out("* chat renamed to '%s'" % label)
            return True
        if not me_in:
            return False
        lv = self.store.left.get(meta.id)
        if lv is not None:
            if meta.mver <= lv:
                return False
            del self.store.left[meta.id]
        names = [m.name for m in meta.members if m.id != self.my_id]
        self.store.chats[meta.id] = Chat(meta)
        self.dirty = True
        if announce:
            self.out("* %s added you to chat '%s' (with %s)." % (from_name, meta.name, ", ".join(names)))
            if not self.note_incoming(meta.id):
                self.hint_other_chat(meta.id)
            self.sink(("ping", meta.id))
        return True

    def on_msg(self, v, frm, fname):
        chat_id = gs(v, "chat")
        msg = Msg.from_json(v.get("msg"))
        if msg is None or not chat_id:
            return
        if chat_id not in self.store.chats:
            if chat_id in self.store.left:
                return
            meta = ChatMeta(chat_id, fname, [Member(frm, fname), Member(self.my_id, self.my_name)], 0)
            self.store.chats[chat_id] = Chat(meta)
            self.send_sync(frm, chat_id)
        c = self.store.chats.get(chat_id)
        if c is not None and c.insert(msg):
            self.dirty = True
            self.show_new_msg(chat_id, msg)

    def send_sync(self, to, chat_id):
        c = self.store.chats.get(chat_id)
        if c is None:
            return
        f = self.base("SYNC")
        f["chat"] = c.meta.to_json()
        f["have"] = [m.id for m in reversed(c.msgs[-SYNC_HAVE:])]
        self.send_to(to, f)

    def sync_with(self, peer):
        for cid in [c.meta.id for c in self.store.chats.values() if c.meta.has(peer)]:
            self.send_sync(peer, cid)

    def send_sync_data(self, to, chat_id, msgs):
        c = self.store.chats.get(chat_id)
        if c is None:
            return
        meta = c.meta.to_json()
        if not msgs:
            f = self.base("SYNC_DATA")
            f["chat"] = meta
            f["msgs"] = []
            self.send_to(to, f)
            return
        for i in range(0, len(msgs), SYNC_CHUNK):
            f = self.base("SYNC_DATA")
            f["chat"] = meta
            f["msgs"] = [m.to_json() for m in msgs[i:i + SYNC_CHUNK]]
            self.send_to(to, f)

    def on_sync(self, v, frm, fname):
        meta = ChatMeta.from_json(v.get("chat"))
        if meta is None:
            return
        their_mver = meta.mver
        chat_id = meta.id
        if not self.merge_meta(meta, fname, True):
            return
        have = {x for x in arr(v, "have") if isinstance(x, str)}
        c = self.store.chats.get(chat_id)
        if c is None:
            return
        missing = []
        for m in reversed(c.msgs):
            if m.id not in have:
                missing.append(m)
                if len(missing) >= SYNC_HAVE:
                    break
        missing.reverse()
        if missing or c.meta.mver > their_mver:
            self.send_sync_data(frm, chat_id, missing)

    def on_sync_data(self, v, fname):
        meta = ChatMeta.from_json(v.get("chat"))
        if meta is None:
            return
        chat_id = meta.id
        if not self.merge_meta(meta, fname, True):
            return
        c = self.store.chats.get(chat_id)
        new_msgs = []
        if c is not None:
            for m in arr(v, "msgs"):
                msg = Msg.from_json(m)
                if msg and c.insert(msg):
                    new_msgs.append(msg)
        if not new_msgs:
            return
        self.dirty = True
        label = self.chat_label(chat_id)
        if self.note_incoming(chat_id):
            self.out_cli("* synced %d message(s) from %s:" % (len(new_msgs), fname))
            for m in new_msgs:
                self.out_cli(self.fmt_msg(m))
        else:
            c.unread += len(new_msgs)
            self.out("* %d new message(s) in '%s' (synced from %s)" % (len(new_msgs), label, fname))
            self.hint_other_chat(chat_id)
            self.sink(("ping", chat_id))

    # ---------- actions (used by both the GUI and /commands) ----------

    def create_chat(self, ids):
        want = set(ids) | {self.my_id}
        for c in self.store.chats.values():
            if {m.id for m in c.meta.members} == want:
                self.out("You already have a chat with exactly these people - opening it.")
                self.open_chat(c.meta.id)
                return
        members = [Member(self.my_id, self.my_name)] + [Member(i, self.peer_name(i)) for i in ids]
        name = ", ".join(m.name for m in members)
        meta = ChatMeta(rand_hex(16), name, members, now_ms())
        self.store.chats[meta.id] = Chat(meta)
        self.dirty = True
        self.broadcast_meta(meta.id)
        self.current = meta.id
        self.refresh_chat_list()
        self.out("Started private chat '%s'." % name + ("" if self.gui else " Type a message and press Enter."))

    def broadcast_meta(self, chat_id):
        c = self.store.chats.get(chat_id)
        if c is None:
            return
        meta = c.meta.to_json()
        for o in [m.id for m in c.meta.members if m.id != self.my_id]:
            f = self.base("CHAT")
            f["chat"] = meta
            self.send_to(o, f)

    def need_current(self):
        if self.current and self.current in self.store.chats:
            return self.current
        self.out("No chat open. Use /chat to start one, or /chats then /open <n>."
                 if not self.gui else "No chat open. Pick one on the left, or start a new one.")
        return None

    def add_members(self, ids):
        cur = self.need_current()
        if cur is None:
            return
        c = self.store.chats[cur]
        added = []
        for i in ids:
            if not c.meta.has(i):
                c.meta.members.append(Member(i, self.peer_name(i)))
                added.append(i)
        if not added:
            self.out("They are already in this chat.")
            return
        c.meta.mver = now_ms()
        self.dirty = True
        self.broadcast_meta(cur)
        for i in added:
            self.send_sync_data(i, cur, list(c.msgs))
        self.out("Added %s to the chat." % ", ".join(self.peer_name(i) for i in added))

    def rename_chat(self, name):
        cur = self.need_current()
        if cur is None:
            return
        name = name.strip()
        if not name:
            self.out("Usage: /rename <new name>")
            return
        c = self.store.chats[cur]
        c.meta.name = name
        c.meta.mver = now_ms()
        self.dirty = True
        self.broadcast_meta(cur)
        self.out("Chat renamed to '%s'." % name)

    def leave_chat(self):
        cur = self.need_current()
        if cur is None:
            return
        mver = now_ms()
        c = self.store.chats[cur]
        c.meta.members = [m for m in c.meta.members if m.id != self.my_id]
        c.meta.mver = mver
        self.broadcast_meta(cur)
        label = c.meta.name
        del self.store.chats[cur]
        self.store.left[cur] = mver
        self.current = None
        self.dirty = True
        self.out("You left '%s'." % label)

    def close_chat(self):
        self.current = None

    def refresh_chat_list(self):
        v = sorted(self.store.chats.values(), key=lambda c: (-c.last_activity(), c.meta.id))
        self.chat_list = [c.meta.id for c in v]

    def open_chat(self, cid):
        if cid not in self.store.chats:
            return
        self.current = cid
        self.hinted = None
        self.store.chats[cid].unread = 0
        self.out_cli("--- %s ---" % self.chat_label(cid))
        self.show_history(20)

    def show_history(self, n):
        c = self.store.chats.get(self.current) if self.current else None
        if c is None:
            return
        lines = [self.fmt_msg(m) for m in c.msgs[-n:]] if n > 0 else []
        self.out_cli("\n".join(lines) if lines else "(no messages yet)")

    def send_text(self, text):
        cur = self.need_current()
        if cur is None:
            return
        c = self.store.chats[cur]
        msg = Msg(rand_hex(16), self.my_id, self.my_name, now_ms(), text)
        c.insert(msg)
        c.unread = 0
        others = [m.id for m in c.meta.members if m.id != self.my_id]
        self.dirty = True
        self.out_cli(self.fmt_msg(msg))
        any_online = False
        for o in others:
            any_online |= self.is_reachable(o)
            f = self.base("MSG")
            f["chat"] = cur
            f["msg"] = msg.to_json()
            self.send_to(o, f)
        if not any_online and others:
            self.out("  (nobody else in this chat is online - saved, will be delivered when they return)")

    def connect(self, arg):
        a = parse_addr(arg, DEFAULT_TCP)
        if a is None:
            self.out("Usage: /connect <ip>[:port]")
            return
        self.statics = [s for s in self.statics if s[0] != a]
        self.statics.append([a, time.monotonic()])
        self.out("Connecting to %s:%d (will keep retrying)..." % a)
        self.dial_peers()

    def whoami(self):
        try:
            uport = self.udp.getsockname()[1]
        except OSError:
            uport = 0
        self.out("You are %s (id %s). IPs: %s. TCP port: %s. UDP port: %s. Profile: %s. AES: %s" % (
            self.my_name, self.my_id, ", ".join(local_ips()),
            self.tcp_port if self.tcp_port else "not listening (outgoing only)",
            uport if self.no_listen else self.udp_port, self.profile, AES_BACKEND))

    def export_chat(self, path, plain):
        cur = self.need_current()
        if cur is None:
            return
        c = self.store.chats[cur]
        if plain:
            data = "LanChat export: %s\n" % c.meta.name + "".join(self.fmt_msg(m) + "\n" for m in c.msgs)
        else:
            data = self.keys.seal(dumps(Store.chat_to_file(c)))
        try:
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(data)
            self.out("Exported to %s" % path)
        except OSError as e:
            self.out("Export failed: %s" % e)

    def import_file(self, path):
        try:
            with open(path, "r", encoding="utf-8-sig") as fh:
                text = fh.read()
        except (OSError, UnicodeDecodeError) as e:
            self.out("Can't read %s: %s" % (path, e))
            return
        pt = self.keys.open(text)
        try:
            v = json.loads(pt) if pt is not None else None
        except ValueError:
            v = None
        if v is None:
            self.out("Can't decrypt that file (different passphrase or not a LanChat backup).")
            return
        chats, _ = Store.parse(v)
        nc, nm = self.store.merge(chats)
        self.dirty = True
        self.refresh_chat_list()
        self.out("Imported %d new chat(s), %d new message(s)." % (nc, nm))

    def change_passphrase(self, old, new):
        if not new:
            self.out("The new passphrase can't be empty.")
            return
        if Keys(old).mac != self.keys.mac:
            self.out("That isn't your current passphrase - nothing changed.")
            return
        self.keys = Keys(new)
        # Links and peers belong to the old passphrase; start discovery again.
        for cid in list(self.conns):
            self.close_conn(cid)
        now = time.monotonic()
        for p in self.peers.values():
            p.last_udp = None
            p.last_roster = None
            p.reachable = False
            p.backoff = 5
            p.next_dial = now
        self.warned.clear()
        self.hello_replied.clear()
        self.last_hello = now - 10
        self.save(sync=True)
        self.out("Passphrase changed and history re-encrypted. You will now only see devices that use the "
                 "new passphrase, so everyone in your group needs to change to it too.")

    # ---------- text commands (same as the macOS app) ----------

    def on_input(self, line):
        line = line.strip()
        if not line:
            return
        if not line.startswith("/"):
            self.send_text(line)
            return
        parts = line[1:].split(" ", 1)
        c = parts[0].lower()
        rest = parts[1].strip() if len(parts) > 1 else ""
        if c in ("help", "?"):
            self.help()
        elif c in ("peers", "list", "p"):
            self.list_peers()
        elif c in ("chat", "new"):
            ids = self.resolve_peers(rest)
            if ids:
                self.create_chat(ids)
                self.show_history(0)
        elif c == "add":
            if self.need_current() is not None:
                ids = self.resolve_peers(rest)
                if ids:
                    self.add_members(ids)
        elif c in ("chats", "c"):
            self.list_chats()
        elif c in ("open", "switch", "o"):
            self.cmd_open(rest)
        elif c in ("reply", "r"):
            if self.last_incoming in self.store.chats:
                self.open_chat(self.last_incoming)
            else:
                self.out("No messages received yet.")
        elif c in ("history", "h"):
            if self.need_current() is not None:
                try:
                    n = int(rest)
                except ValueError:
                    n = 50
                self.show_history(n)
        elif c == "rename":
            self.rename_chat(rest)
        elif c == "leave":
            self.leave_chat()
        elif c == "close":
            self.close_chat()
        elif c == "connect":
            self.connect(rest)
        elif c == "export":
            words = rest.split()
            plain = bool(words) and words[-1].lower() == "plain"
            if plain:
                words.pop()
            if not words:
                self.out("Usage: /export <file> [plain]")
            else:
                self.export_chat(expand_path(" ".join(words)), plain)
        elif c == "import":
            if not rest:
                self.out("Usage: /import <file>")
            else:
                self.import_file(expand_path(rest))
        elif c == "whoami":
            self.whoami()
        elif c in ("passphrase", "password"):
            words = rest.split()
            if len(words) == 2:
                self.change_passphrase(words[0], words[1])
            elif self.gui:
                self.out("Use the 'Change passphrase…' button to change the passphrase.")
            else:
                self.out("Type /passphrase on its own and LanChat will ask for the current and new passphrase.")
        elif c in ("quit", "exit", "q"):
            self.quit = True
        else:
            self.out("Unknown command. Type /help")

    def help(self):
        self.out(
            "Commands:\n"
            "  /peers                  list devices on the network (numbered)\n"
            "  /chat <n|name> ...      start a private chat with one or more peers\n"
            "  /add <n|name> ...       add peers to the current chat\n"
            "  /chats                  list your chats (saved history)\n"
            "  /open <n>               switch to chat n (shows recent history)\n"
            "  /reply  (or /r)         switch to the chat of the last message you received\n"
            "  /history [n]            show last n messages of current chat\n"
            "  /rename <name>          rename current chat\n"
            "  /leave                  leave current chat (deletes it locally)\n"
            "  /close                  go back to no chat selected\n"
            "  /connect <ip[:port]>    manually connect if discovery is blocked\n"
            "  /export <file> [plain]  back up current chat (encrypted, or plain text)\n"
            "  /import <file>          restore chats from an encrypted backup\n"
            "  /passphrase             change the shared passphrase (re-encrypts your history)\n"
            "  /whoami                 show your name, id and addresses\n"
            "  /quit                   exit\n"
            "Anything else you type is sent to the current chat.")

    def peer_status(self, pid, linked):
        p = self.peers[pid]
        if pid in linked:
            return "connected, %s" % (p.ip or "")
        if p.reachable:
            return "via relay"
        return "found at %s, connecting..." % (p.ip or "")

    def list_peers(self):
        self.peer_list = self.online_peers()
        if not self.peer_list:
            self.out("No other devices found yet - still searching. (Tip: /connect <ip> if discovery is blocked.)")
            return
        linked = self.linked_set()
        lines = ["Devices on this network (%d):" % len(self.peer_list)]
        for i, pid in enumerate(self.peer_list):
            lines.append("  %d. %s (%s)" % (i + 1, self.peers[pid].name, self.peer_status(pid, linked)))
        lines.append("Start a chat with: /chat <number or name> [more...]")
        self.out("\n".join(lines))

    def resolve_peers(self, args):
        if not self.peer_list:
            self.peer_list = self.online_peers()
        out = []
        for tok in args.replace(",", " ").split():
            pid = None
            if tok.isdigit():
                n = int(tok)
                if 1 <= n <= len(self.peer_list):
                    pid = self.peer_list[n - 1]
            else:
                online = self.online_peers()
                low = tok.lower()
                pid = next((i for i in online if self.peers[i].name.lower() == low), None) or \
                    next((i for i in online if self.peers[i].name.lower().startswith(low)), None)
            if pid is None:
                self.out("No peer '%s'. Use /peers to see the list." % tok)
                return None
            if pid not in out:
                out.append(pid)
        if not out:
            self.out("Usage: give peer numbers or names, e.g. /chat 1 2")
            return None
        return out

    def list_chats(self):
        self.refresh_chat_list()
        if not self.chat_list:
            self.out("No chats yet. Use /peers then /chat <n>.")
            return
        lines = ["Your chats:"]
        for i, cid in enumerate(self.chat_list):
            c = self.store.chats[cid]
            others = [m for m in c.meta.members if m.id != self.my_id]
            online = sum(1 for m in others if self.is_reachable(m.id))
            cur = " *" if self.current == cid else ""
            unread = (", %d unread" % c.unread) if c.unread else ""
            lines.append("  %d. %s%s (%d others, %d online, %d msgs%s)" % (
                i + 1, c.meta.name, cur, len(others), online, len(c.msgs), unread))
        lines.append("Open one with /open <n>")
        self.out("\n".join(lines))

    def cmd_open(self, arg):
        if not self.chat_list:
            self.refresh_chat_list()
        cid = None
        if arg.isdigit():
            n = int(arg)
            if 1 <= n <= len(self.chat_list) and self.chat_list[n - 1] in self.store.chats:
                cid = self.chat_list[n - 1]
        if cid is None:
            low = arg.lower()
            cid = next((c.meta.id for c in self.store.chats.values() if low and low in c.meta.name.lower()), None)
        if cid is None:
            self.out("No such chat. Use /chats to list them.")
            return
        self.open_chat(cid)

    # ---------- persistence ----------

    def save(self, sync=False):
        data = dumps(self.store.to_json())
        self.dirty = False
        self.last_save = time.monotonic()
        if sync:
            with self._save_cv:
                self._save_pending = None
            self._write_history(data)
        else:
            with self._save_cv:
                self._save_pending = data
                self._save_cv.notify()

    def _saver_loop(self):
        # Encryption runs here so a big history never stalls the chat.
        while True:
            with self._save_cv:
                while self._save_pending is None:
                    self._save_cv.wait()
                data = self._save_pending
                self._save_pending = None
            self._write_history(data)

    def _write_history(self, data):
        with self._save_lock:
            sealed = self.keys.seal(data)
            tmp = os.path.join(self.profile, "history.dat.tmp")
            try:
                with open(tmp, "w", encoding="ascii") as fh:
                    fh.write(sealed)
                os.replace(tmp, os.path.join(self.profile, "history.dat"))
            except OSError as e:
                self.out("! Couldn't save history: %s" % e)

    # ---------- timer ----------

    def tick(self):
        now = time.monotonic()
        if now - self.last_hello >= 3:
            self.last_hello = now
            self.send_hello(None, True)
            for cid in list(self.conns):
                self.send_roster(cid)
        stale = [cid for cid, c in self.conns.items()
                 if (c.peer is None and now - c.created > 10) or now - c.last_rx > 20]
        for cid in stale:
            self.close_conn(cid)
            self.ui_dirty = True
        self.update_reach()
        self.dial_peers()
        if self.dirty and now - self.last_save >= 2:
            self.save()
        self.seen = {k: t for k, t in self.seen.items() if now - t < 600}
        self.hello_replied = {k: t for k, t in self.hello_replied.items() if now - t < 10}
        if not self.announced and now - self.started >= 3:
            self.announced = True
            if not self.gui:
                self.list_peers()
                if self.store.chats:
                    self.out("You have %d saved chat(s): /chats to list them." % len(self.store.chats))
        # Peers silently age out of "online", so refresh the GUI once a second.
        self.ui_dirty = True

    # ---------- GUI snapshot ----------

    def emit_state(self):
        if not self.gui or not self.ui_dirty or time.monotonic() - self.last_ui < 0.15:
            return
        self.ui_dirty = False
        self.last_ui = time.monotonic()
        linked = self.linked_set()
        peers = [(pid, self.peers[pid].name, self.peer_status(pid, linked)) for pid in self.online_peers()]
        self.refresh_chat_list()
        chats = []
        for cid in self.chat_list:
            c = self.store.chats[cid]
            others = [m for m in c.meta.members if m.id != self.my_id]
            online = sum(1 for m in others if self.is_reachable(m.id))
            chats.append((cid, c.meta.name, c.unread, len(others), online))
        cur = self.store.chats.get(self.current) if self.current else None
        snap = {
            "peers": peers,
            "chats": chats,
            "current": cur.meta.id if cur else None,
            "cur_name": cur.meta.name if cur else "",
            "cur_members": [(m.id, m.name, m.id == self.my_id or self.is_reachable(m.id))
                            for m in cur.meta.members] if cur else [],
            "msgs": list(cur.msgs) if cur else [],
        }
        self.sink(("state", snap))


# =====================================================================
# Profile / history loading (shared by GUI and CLI)
# =====================================================================

def default_profile():
    if os.name == "nt":
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
        return os.path.join(base, "LanChat")
    if sys.platform == "darwin":
        return os.path.expanduser("~/Library/Application Support/LanChat")
    return os.path.expanduser("~/.local/share/lanchat")


def load_profile(profile):
    os.makedirs(profile, exist_ok=True)
    try:
        with open(os.path.join(profile, "profile.json"), "r", encoding="utf-8-sig") as fh:
            pv = json.load(fh)
    except (OSError, ValueError):
        pv = {}
    my_id = gs(pv, "id")
    if len(my_id) != 32:
        my_id = rand_hex(16)
    return my_id, gs(pv, "name")


def save_profile(profile, my_id, name):
    try:
        with open(os.path.join(profile, "profile.json"), "w", encoding="utf-8") as fh:
            json.dump({"id": my_id, "name": name}, fh, ensure_ascii=False, indent=2)
    except OSError:
        pass


def load_history(profile, keys):
    """Returns a Store, or None if history.dat exists but this passphrase can't open it."""
    path = os.path.join(profile, "history.dat")
    store = Store()
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            text = fh.read()
    except OSError:
        return store
    pt = keys.open(text)
    try:
        v = json.loads(pt) if pt is not None else None
    except ValueError:
        v = None
    if v is None:
        return None
    chats, left = Store.parse(v)
    store.merge(chats)
    store.left = dict(left)
    return store


def backup_history(profile):
    try:
        os.replace(os.path.join(profile, "history.dat"), os.path.join(profile, "history.dat.bak"))
    except OSError:
        pass


def clean_name(n):
    return "".join(ch for ch in n if ch.isprintable())[:32].strip()


# =====================================================================
# GUI (tkinter, part of the standard Windows Python install)
# =====================================================================

def run_gui(args):
    import tkinter as tk
    from tkinter import ttk, messagebox, simpledialog, filedialog

    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:  # noqa: BLE001
            pass

    profile = args["profile"] or default_profile()
    my_id, saved_name = load_profile(profile)

    root = tk.Tk()
    root.title("LanChat")
    root.geometry("980x640")
    root.minsize(720, 460)
    style = ttk.Style(root)
    if "vista" in style.theme_names():
        style.theme_use("vista")
    base_font = ("Segoe UI", 10) if os.name == "nt" else ("Helvetica", 13)
    bold_font = (base_font[0], base_font[1], "bold")
    small_font = (base_font[0], base_font[1] - 1)

    state = {"engine": None, "snap": None, "rendered": (None, 0, None), "peer_ids": [], "chat_ids": [],
             "closing": False}
    ui_q = queue.Queue()

    # ---------------- login screen ----------------
    login = ttk.Frame(root, padding=30)
    login.pack(fill="both", expand=True)
    ttk.Label(login, text="LanChat", font=(base_font[0], 22, "bold")).pack(anchor="w")
    ttk.Label(login, text="Private chat with devices on this network. Everyone must use the same passphrase.",
              font=base_font).pack(anchor="w", pady=(2, 20))
    form = ttk.Frame(login)
    form.pack(anchor="w")
    ttk.Label(form, text="Username", font=base_font).grid(row=0, column=0, sticky="w", pady=4)
    name_var = tk.StringVar(value=args["name"] or saved_name)
    name_entry = ttk.Entry(form, textvariable=name_var, width=32, font=base_font)
    name_entry.grid(row=0, column=1, padx=10, pady=4)
    ttk.Label(form, text="Passphrase", font=base_font).grid(row=1, column=0, sticky="w", pady=4)
    pass_var = tk.StringVar(value=os.environ.get("LANCHAT_PASS", ""))
    pass_entry = ttk.Entry(form, textvariable=pass_var, show="•", width=32, font=base_font)
    pass_entry.grid(row=1, column=1, padx=10, pady=4)
    listen_var = tk.BooleanVar(value=not args["no_listen"])
    ttk.Checkbutton(form, variable=listen_var,
                    text="Accept incoming connections (Windows may ask for an administrator password)"
                    ).grid(row=2, column=0, columnspan=2, sticky="w", pady=(10, 0))
    login_status = ttk.Label(login, text="", foreground="#b00020", font=base_font)
    start_btn = ttk.Button(login, text="Start")
    start_btn.pack(anchor="w", pady=(16, 6))
    login_status.pack(anchor="w")
    (pass_entry if name_var.get() else name_entry).focus_set()

    # ---------------- main screen ----------------
    main = ttk.Frame(root)
    paned = ttk.PanedWindow(main, orient="horizontal")
    paned.pack(fill="both", expand=True)

    left = ttk.Frame(paned, padding=(8, 8, 4, 8))
    right = ttk.Frame(paned, padding=(4, 8, 8, 8))
    paned.add(left, weight=0)
    paned.add(right, weight=1)

    ttk.Label(left, text="Devices on this network", font=bold_font).pack(anchor="w")
    ttk.Label(left, text="Click to select one or more", font=small_font, foreground="#666").pack(anchor="w")
    peer_box = tk.Listbox(left, selectmode="multiple", height=7, exportselection=False, font=base_font,
                          activestyle="none", width=34)
    peer_box.pack(fill="x", pady=(2, 4))
    pbtns = ttk.Frame(left)
    pbtns.pack(fill="x")
    start_chat_btn = ttk.Button(pbtns, text="Start chat")
    start_chat_btn.pack(side="left")
    add_btn = ttk.Button(pbtns, text="Add to this chat")
    add_btn.pack(side="left", padx=6)

    cframe = ttk.Frame(left)
    cframe.pack(fill="x", pady=(8, 0))
    ttk.Label(cframe, text="IP (if not found):", font=small_font).pack(side="left")
    ip_var = tk.StringVar()
    ip_entry = ttk.Entry(cframe, textvariable=ip_var, width=16, font=small_font)
    ip_entry.pack(side="left", padx=4, fill="x", expand=True)
    connect_btn = ttk.Button(cframe, text="Connect", width=8)
    connect_btn.pack(side="left")

    ttk.Label(left, text="Chats", font=bold_font).pack(anchor="w", pady=(12, 0))
    chat_box = tk.Listbox(left, selectmode="browse", height=8, exportselection=False, font=base_font,
                          activestyle="none")
    chat_box.pack(fill="both", expand=True, pady=(2, 4))

    ttk.Label(left, text="Activity", font=bold_font).pack(anchor="w", pady=(6, 0))
    log = tk.Text(left, height=7, wrap="word", font=small_font, state="disabled", relief="flat",
                  background="#f4f4f4", width=34)
    log.pack(fill="x")
    obtns = ttk.Frame(left)
    obtns.pack(fill="x", pady=(6, 0))
    import_btn = ttk.Button(obtns, text="Import…")
    import_btn.pack(side="left")
    pass_btn = ttk.Button(obtns, text="Change passphrase…")
    pass_btn.pack(side="left", padx=6)
    quit_btn = ttk.Button(obtns, text="Quit LanChat")
    quit_btn.pack(side="right")

    header = ttk.Frame(right)
    header.pack(fill="x")
    chat_title = ttk.Label(header, text="No chat open", font=(base_font[0], base_font[1] + 3, "bold"))
    chat_title.pack(side="left")
    leave_btn = ttk.Button(header, text="Leave")
    leave_btn.pack(side="right")
    rename_btn = ttk.Button(header, text="Rename")
    rename_btn.pack(side="right", padx=4)
    export_btn = ttk.Button(header, text="Export…")
    export_btn.pack(side="right")
    members_lbl = ttk.Label(right, text="", font=small_font, foreground="#555")
    members_lbl.pack(anchor="w", pady=(0, 4))

    tframe = ttk.Frame(right)
    tframe.pack(fill="both", expand=True)
    msgs = tk.Text(tframe, wrap="word", font=base_font, state="disabled", padx=8, pady=6, relief="flat",
                   background="white", spacing1=2, spacing3=2)
    sb = ttk.Scrollbar(tframe, command=msgs.yview)
    msgs.configure(yscrollcommand=sb.set)
    sb.pack(side="right", fill="y")
    msgs.pack(side="left", fill="both", expand=True)
    msgs.tag_configure("time", foreground="#999", font=small_font)
    msgs.tag_configure("me", foreground="#1a56c4", font=bold_font)
    msgs.tag_configure("other", foreground="#1b7f3b", font=bold_font)
    msgs.tag_configure("hint", foreground="#888", font=(base_font[0], base_font[1], "italic"))

    iframe = ttk.Frame(right)
    iframe.pack(fill="x", pady=(6, 0))
    entry_var = tk.StringVar()
    entry = ttk.Entry(iframe, textvariable=entry_var, font=base_font)
    entry.pack(side="left", fill="x", expand=True, ipady=3)
    send_btn = ttk.Button(iframe, text="Send")
    send_btn.pack(side="left", padx=(6, 0))
    status = ttk.Label(main, text="", font=small_font, foreground="#555", padding=(8, 2))
    status.pack(fill="x", side="bottom")

    # ---------------- helpers ----------------
    def eng():
        return state["engine"]

    def add_log(text):
        log.configure(state="normal")
        stamp = datetime.now().strftime("%H:%M ")
        log.insert("end", stamp + text + "\n")
        lines = int(log.index("end-1c").split(".")[0])
        if lines > 400:
            log.delete("1.0", "%d.0" % (lines - 400))
        log.see("end")
        log.configure(state="disabled")

    def render_msgs(snap):
        cur = snap["current"]
        ms = snap["msgs"]
        rcur, rcount, rlast = state["rendered"]
        at_bottom = msgs.yview()[1] > 0.98
        msgs.configure(state="normal")
        if cur != rcur or rcount > len(ms) or (rcount and ms[rcount - 1].id != rlast):
            msgs.delete("1.0", "end")
            rcount = 0
            at_bottom = True
            if cur is None:
                msgs.insert("end", "Select one or more devices on the left and press Start chat,\n"
                                   "or click a chat in the list to open it.", "hint")
            elif not ms:
                msgs.insert("end", "No messages yet. Say hi!", "hint")
        elif rcount == 0 and ms:
            msgs.delete("1.0", "end")
        me = state["my_id"]
        for m in ms[rcount:]:
            msgs.insert("end", fmt_time(m.ts) + "  ", "time")
            msgs.insert("end", m.name + ("" if m.frm != me else " (you)"), "me" if m.frm == me else "other")
            msgs.insert("end", "  " + m.text + "\n")
        msgs.configure(state="disabled")
        if at_bottom:
            msgs.see("end")
        state["rendered"] = (cur, len(ms), ms[-1].id if ms else None)

    def set_listbox(box, ids_key, items):
        """items: list of (id, text). Keeps the selection by id."""
        old_ids = state[ids_key]
        sel = {old_ids[i] for i in box.curselection() if i < len(old_ids)}
        new_ids = [i for i, _ in items]
        texts = [t for _, t in items]
        if new_ids == old_ids and list(box.get(0, "end")) == texts:
            return
        box.delete(0, "end")
        for t in texts:
            box.insert("end", t)
        for idx, i in enumerate(new_ids):
            if i in sel:
                box.selection_set(idx)
        state[ids_key] = new_ids

    def apply_snap(snap):
        state["snap"] = snap
        set_listbox(peer_box, "peer_ids", [(pid, "%s   (%s)" % (n, st)) for pid, n, st in snap["peers"]])
        if not snap["peers"]:
            if peer_box.size() == 0:
                peer_box.insert("end", "Searching…")
                state["peer_ids"] = []
        items = []
        total_unread = 0
        for cid, n, unread, others, online in snap["chats"]:
            total_unread += unread
            dot = "● " if online else "○ "
            items.append((cid, dot + n + ("   (%d new)" % unread if unread else "")))
        set_listbox(chat_box, "chat_ids", items)
        chat_box.selection_clear(0, "end")
        if snap["current"] in state["chat_ids"]:
            chat_box.selection_set(state["chat_ids"].index(snap["current"]))
        root.title(("(%d) " % total_unread if total_unread else "") + "LanChat")
        if snap["current"]:
            chat_title.configure(text=snap["cur_name"])
            members_lbl.configure(text="Members: " + ", ".join(
                n + (" (you)" if mid == state["my_id"] else "" if on else " (offline)")
                for mid, n, on in snap["cur_members"]))
        else:
            chat_title.configure(text="No chat open")
            members_lbl.configure(text="")
        for b in (rename_btn, leave_btn, export_btn, add_btn):
            b.state(["!disabled"] if snap["current"] else ["disabled"])
        render_msgs(snap)

    def poll():
        try:
            while True:
                kind, data = ui_q.get_nowait()
                if kind == "state":
                    apply_snap(data)
                elif kind == "notice":
                    add_log(data)
                elif kind == "ping":
                    try:
                        if root.focus_displayof() is None:
                            root.bell()
                    except (tk.TclError, KeyError):
                        pass
                elif kind == "bye":
                    root.destroy()
                    return
        except queue.Empty:
            pass
        root.after(100, poll)

    def selected_peers():
        return [state["peer_ids"][i] for i in peer_box.curselection() if i < len(state["peer_ids"])]

    # ---------------- actions ----------------
    def do_start(_e=None):
        name = clean_name(name_var.get())
        pw = pass_var.get()
        if not name:
            login_status.configure(text="Please enter a username.")
            return
        if not pw:
            login_status.configure(text="Passphrase can't be empty.")
            return
        login_status.configure(text="Unlocking…", foreground="#555")
        root.update_idletasks()
        keys = Keys(pw)
        store = load_history(profile, keys)
        if store is None:
            ok = messagebox.askyesno(
                "LanChat",
                "That passphrase doesn't unlock your saved history.\n\n"
                "Yes = start with an empty history (the old file is kept as history.dat.bak).\n"
                "No = try another passphrase.")
            if not ok:
                login_status.configure(text="Try again with your usual passphrase.", foreground="#b00020")
                pass_entry.focus_set()
                return
            backup_history(profile)
            store = Store()
        save_profile(profile, my_id, name)
        state["my_id"] = my_id
        e = Engine(my_id, name, keys, store, profile, port=args["port"], udp_port=args["udp_port"],
                   no_listen=not listen_var.get(), gui=True, sink=ui_q.put)
        e.start_network()
        for c in args["connect"]:
            e.connect(c)
        state["engine"] = e
        threading.Thread(target=e.run, daemon=True).start()
        login.pack_forget()
        main.pack(fill="both", expand=True)
        status.configure(text="You: %s   ·   IP: %s   ·   %s   ·   history: %s" % (
            name, ", ".join(local_ips()) or "?",
            ("TCP %d" % e.tcp_port) if e.tcp_port else "outgoing only (no firewall prompt)", profile))
        entry.focus_set()
        root.after(100, poll)

    def do_start_chat():
        ids = selected_peers()
        if not ids:
            messagebox.showinfo("LanChat", "Click one or more devices in the list first.")
            return
        eng().call(eng().create_chat, ids)
        peer_box.selection_clear(0, "end")
        entry.focus_set()

    def do_add():
        ids = selected_peers()
        if not ids:
            messagebox.showinfo("LanChat", "Click the devices to add in the list first.")
            return
        eng().call(eng().add_members, ids)
        peer_box.selection_clear(0, "end")

    def do_connect(_e=None):
        a = ip_var.get().strip()
        if a:
            eng().call(eng().connect, a)
            ip_var.set("")

    def do_open(_e=None):
        sel = chat_box.curselection()
        if sel and sel[0] < len(state["chat_ids"]):
            eng().call(eng().open_chat, state["chat_ids"][sel[0]])
            entry.focus_set()

    def do_send(_e=None):
        text = entry_var.get()
        if not text.strip():
            return
        entry_var.set("")
        eng().input(text)

    def do_rename():
        snap = state["snap"]
        if not snap or not snap["current"]:
            return
        n = simpledialog.askstring("Rename chat", "New name for this chat:", initialvalue=snap["cur_name"],
                                   parent=root)
        if n and n.strip():
            eng().call(eng().rename_chat, n.strip())

    def do_leave():
        snap = state["snap"]
        if not snap or not snap["current"]:
            return
        if messagebox.askyesno("Leave chat", "Leave '%s'? It will be removed from this device." %
                               snap["cur_name"]):
            eng().call(eng().leave_chat)

    def do_export():
        snap = state["snap"]
        if not snap or not snap["current"]:
            return
        path = filedialog.asksaveasfilename(
            title="Export chat", defaultextension=".lanchat",
            filetypes=[("Encrypted backup", "*.lanchat"), ("Readable text", "*.txt")])
        if path:
            eng().call(eng().export_chat, path, path.lower().endswith(".txt"))

    def do_import():
        path = filedialog.askopenfilename(title="Import LanChat backup",
                                          filetypes=[("LanChat backup", "*.lanchat *.dat"), ("All files", "*.*")])
        if path:
            eng().call(eng().import_file, path)

    def do_change_pass():
        old = simpledialog.askstring("Change passphrase", "Current passphrase:", show="•", parent=root)
        if old is None:
            return
        new = simpledialog.askstring("Change passphrase",
                                     "New passphrase.\n\nEveryone you chat with must change to the same new "
                                     "passphrase, or you won't see each other.", show="•", parent=root)
        if not new:
            return
        again = simpledialog.askstring("Change passphrase", "New passphrase again:", show="•", parent=root)
        if again != new:
            messagebox.showerror("Change passphrase", "The new passphrases don't match - nothing changed.")
            return
        eng().call(eng().change_passphrase, old, new)

    def do_quit():
        if state["closing"]:
            return
        state["closing"] = True
        if eng() is None:
            root.destroy()
            return
        add_log("Saving history…")
        eng().stop()
        root.after(4000, root.destroy)  # in case the engine is stuck

    start_btn.configure(command=do_start)
    name_entry.bind("<Return>", lambda e: pass_entry.focus_set())
    pass_entry.bind("<Return>", do_start)
    start_chat_btn.configure(command=do_start_chat)
    add_btn.configure(command=do_add)
    connect_btn.configure(command=do_connect)
    ip_entry.bind("<Return>", do_connect)
    chat_box.bind("<<ListboxSelect>>", do_open)
    send_btn.configure(command=do_send)
    entry.bind("<Return>", do_send)
    rename_btn.configure(command=do_rename)
    leave_btn.configure(command=do_leave)
    export_btn.configure(command=do_export)
    import_btn.configure(command=do_import)
    pass_btn.configure(command=do_change_pass)
    quit_btn.configure(command=do_quit)
    root.protocol("WM_DELETE_WINDOW", do_quit)
    if args["name"] and os.environ.get("LANCHAT_PASS"):
        root.after(50, do_start)
    root.mainloop()
    if eng() is not None and not eng().done.is_set():
        eng().stop()
        eng().done.wait(5)


# =====================================================================
# Text version (--cli)
# =====================================================================

def run_cli(args):
    import getpass

    print("=== LanChat (Python) - private peer-to-peer chat on your local network ===")
    profile = args["profile"] or default_profile()
    my_id, saved_name = load_profile(profile)
    name = args["name"]
    while not name:
        name = input("Username [%s]: " % saved_name if saved_name else "Username: ").strip() or saved_name
    name = clean_name(name)
    env_pass = os.environ.get("LANCHAT_PASS") or None
    interactive = sys.stdin.isatty()
    while True:
        pw = env_pass
        if not pw:
            pw = getpass.getpass("Shared passphrase (everyone must use the same one): ") if interactive \
                else input("Shared passphrase: ")
            if not pw:
                print("Passphrase can't be empty.")
                continue
        keys = Keys(pw)
        store = load_history(profile, keys)
        if store is not None:
            break
        print("That passphrase doesn't unlock your saved history.")
        if env_pass or not interactive:
            print("Refusing to overwrite history. Use the right passphrase or a different --profile.")
            sys.exit(1)
        if input("(r)etry, or (n)ew empty history (old file kept as history.dat.bak)? [r]: ").strip().lower() == "n":
            backup_history(profile)
            store = Store()
            break
    save_profile(profile, my_id, name)

    def sink(ev):
        if ev[0] == "notice":
            print(ev[1], flush=True)

    e = Engine(my_id, name, keys, store, profile, port=args["port"], udp_port=args["udp_port"],
               no_listen=args["no_listen"], gui=False, sink=sink)
    e.start_network()
    for c in args["connect"]:
        e.connect(c)

    def reader():
        try:
            for line in sys.stdin:
                line = line.rstrip("\r\n")
                if interactive and line.strip().lower() in ("/passphrase", "/password"):
                    old = getpass.getpass("Current passphrase: ")
                    new = getpass.getpass("New passphrase: ")
                    if getpass.getpass("New passphrase again: ") != new:
                        print("The new passphrases don't match - nothing changed.")
                    else:
                        e.call(e.change_passphrase, old, new)
                    continue
                e.input(line)
        except (OSError, ValueError):
            pass
        if interactive:
            e.input("/quit")

    threading.Thread(target=reader, daemon=True).start()
    try:
        e.run()
    except KeyboardInterrupt:
        pass
    print("History saved. Bye!")


# =====================================================================
# Entry point
# =====================================================================

def parse_args(argv):
    a = {"name": None, "profile": None, "port": DEFAULT_TCP, "udp_port": DEFAULT_UDP, "no_listen": os.name == "nt",
         "connect": [], "cli": False}
    it = iter(argv)
    for x in it:
        if x == "--name":
            a["name"] = next(it, None)
        elif x == "--profile":
            p = next(it, None)
            a["profile"] = expand_path(p) if p else None
        elif x == "--port":
            try:
                a["port"] = int(next(it, ""))
            except ValueError:
                pass
        elif x == "--udp-port":
            try:
                a["udp_port"] = int(next(it, ""))
            except ValueError:
                pass
        elif x == "--no-listen":
            a["no_listen"] = True
        elif x == "--listen":
            a["no_listen"] = False
        elif x == "--connect":
            c = next(it, None)
            if c:
                a["connect"].append(c)
        elif x == "--cli":
            a["cli"] = True
        elif x in ("-h", "--help"):
            print(__doc__)
            sys.exit(0)
    return a


def _report_crash():
    text = traceback.format_exc()
    try:
        d = default_profile()
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "lanchat-error.txt"), "w", encoding="utf-8") as fh:
            fh.write(text)
    except OSError:
        pass
    try:
        import tkinter as tk
        from tkinter import messagebox
        r = tk.Tk()
        r.withdraw()
        messagebox.showerror("LanChat crashed", text[-1500:])
        r.destroy()
    except Exception:  # noqa: BLE001
        print(text, file=sys.stderr)


def main():
    args = parse_args(sys.argv[1:])
    try:
        if args["cli"]:
            run_cli(args)
        else:
            run_gui(args)
    except SystemExit:
        raise
    except KeyboardInterrupt:
        pass
    except Exception:  # noqa: BLE001
        _report_crash()


if __name__ == "__main__":
    main()
