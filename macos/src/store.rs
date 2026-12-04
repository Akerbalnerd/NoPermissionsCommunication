use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

pub const MAX_MSGS: usize = 2000;

#[derive(Clone, Debug)]
pub struct Member {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct Msg {
    pub id: String,
    pub from: String,
    pub name: String,
    pub ts: i64,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct ChatMeta {
    pub id: String,
    pub name: String,
    pub members: Vec<Member>,
    pub mver: i64,
}

pub struct Chat {
    pub meta: ChatMeta,
    pub msgs: Vec<Msg>,
    pub ids: HashSet<String>,
    pub unread: usize,
}

#[derive(Default)]
pub struct Store {
    pub chats: HashMap<String, Chat>,
    pub left: HashMap<String, i64>,
}

pub fn gs(v: &Value, k: &str) -> String {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
}

pub fn gi(v: &Value, k: &str) -> i64 {
    match v.get(k) {
        Some(x) => x
            .as_i64()
            .or_else(|| x.as_f64().map(|f| f as i64))
            .or_else(|| x.as_str().and_then(|s| s.parse().ok()))
            .unwrap_or(0),
        None => 0,
    }
}

pub fn arr<'a>(v: &'a Value, k: &str) -> &'a [Value] {
    v.get(k).and_then(|x| x.as_array()).map(|a| a.as_slice()).unwrap_or(&[])
}

impl Member {
    pub fn to_json(&self) -> Value {
        json!({"id": self.id, "name": self.name})
    }
}

impl Msg {
    pub fn from_json(v: &Value) -> Option<Msg> {
        let m = Msg {
            id: gs(v, "id"),
            from: gs(v, "from"),
            name: gs(v, "name"),
            ts: gi(v, "ts"),
            text: gs(v, "text"),
        };
        if m.id.is_empty() {
            None
        } else {
            Some(m)
        }
    }
    pub fn to_json(&self) -> Value {
        json!({"id": self.id, "from": self.from, "name": self.name, "ts": self.ts, "text": self.text})
    }
}

impl ChatMeta {
    pub fn from_json(v: &Value) -> Option<ChatMeta> {
        let id = gs(v, "id");
        if id.is_empty() {
            return None;
        }
        let mut members: Vec<Member> = Vec::new();
        for m in arr(v, "members") {
            let mid = gs(m, "id");
            if !mid.is_empty() && !members.iter().any(|x| x.id == mid) {
                members.push(Member { id: mid, name: gs(m, "name") });
            }
        }
        Some(ChatMeta { id, name: gs(v, "name"), members, mver: gi(v, "mver") })
    }
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "members": self.members.iter().map(|m| m.to_json()).collect::<Vec<_>>(),
            "mver": self.mver,
        })
    }
    pub fn has(&self, id: &str) -> bool {
        self.members.iter().any(|m| m.id == id)
    }
}

impl Chat {
    pub fn new(meta: ChatMeta) -> Chat {
        Chat { meta, msgs: Vec::new(), ids: HashSet::new(), unread: 0 }
    }

    /// Returns true if the message was new.
    pub fn insert(&mut self, m: Msg) -> bool {
        if self.ids.contains(&m.id) {
            return false;
        }
        self.ids.insert(m.id.clone());
        let in_order = self.msgs.last().map(|l| (l.ts, &l.id) <= (m.ts, &m.id)).unwrap_or(true);
        self.msgs.push(m);
        if !in_order {
            self.msgs.sort_by(|a, b| (a.ts, &a.id).cmp(&(b.ts, &b.id)));
        }
        if self.msgs.len() > MAX_MSGS {
            let extra = self.msgs.len() - MAX_MSGS;
            for old in self.msgs.drain(..extra) {
                self.ids.remove(&old.id);
            }
        }
        true
    }

    pub fn last_activity(&self) -> i64 {
        self.msgs.last().map(|m| m.ts).unwrap_or(0).max(self.meta.mver)
    }

    pub fn to_json(&self) -> Value {
        let mut v = self.meta.to_json();
        v["msgs"] = Value::Array(self.msgs.iter().map(|m| m.to_json()).collect());
        v
    }
}

impl Store {
    pub fn to_json(&self) -> Value {
        json!({
            "v": 1,
            "chats": self.chats.values().map(|c| c.to_json()).collect::<Vec<_>>(),
            "left": self.left.iter().map(|(id, mver)| json!({"id": id, "mver": mver})).collect::<Vec<_>>(),
        })
    }

    pub fn chat_to_file(chat: &Chat) -> Value {
        json!({"v": 1, "chats": [chat.to_json()], "left": []})
    }

    /// Parse a history/export file. Returns (chats, left).
    pub fn parse(v: &Value) -> (Vec<Chat>, Vec<(String, i64)>) {
        let mut chats = Vec::new();
        for c in arr(v, "chats") {
            if let Some(meta) = ChatMeta::from_json(c) {
                let mut chat = Chat::new(meta);
                for m in arr(c, "msgs") {
                    if let Some(msg) = Msg::from_json(m) {
                        chat.insert(msg);
                    }
                }
                chats.push(chat);
            }
        }
        let left = arr(v, "left")
            .iter()
            .filter_map(|l| {
                let id = gs(l, "id");
                if id.is_empty() {
                    None
                } else {
                    Some((id, gi(l, "mver")))
                }
            })
            .collect();
        (chats, left)
    }

    /// Merge chats (e.g. from an import). Returns (new chats, new messages).
    pub fn merge(&mut self, chats: Vec<Chat>) -> (usize, usize) {
        let (mut nc, mut nm) = (0, 0);
        for c in chats {
            match self.chats.get_mut(&c.meta.id) {
                Some(existing) => {
                    if c.meta.mver > existing.meta.mver {
                        existing.meta = c.meta.clone();
                    }
                    for m in c.msgs {
                        if existing.insert(m) {
                            nm += 1;
                        }
                    }
                }
                None => {
                    nc += 1;
                    nm += c.msgs.len();
                    self.left.remove(&c.meta.id);
                    self.chats.insert(c.meta.id.clone(), c);
                }
            }
        }
        (nc, nm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_ordering() {
        let meta = ChatMeta {
            id: "c1".into(),
            name: "x".into(),
            members: vec![Member { id: "a".into(), name: "A".into() }],
            mver: 5,
        };
        let mut chat = Chat::new(meta);
        for (id, ts) in [("m2", 20), ("m1", 10), ("m2", 20)] {
            chat.insert(Msg { id: id.into(), from: "a".into(), name: "A".into(), ts, text: "t".into() });
        }
        assert_eq!(chat.msgs.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(), ["m1", "m2"]);
        let mut st = Store::default();
        st.chats.insert("c1".into(), chat);
        st.left.insert("c0".into(), 7);
        let (chats, left) = Store::parse(&st.to_json());
        assert_eq!(chats[0].msgs.len(), 2);
        assert_eq!(left, vec![("c0".to_string(), 7)]);
    }

    #[test]
    fn parses_powershell_style_json() {
        // PowerShell may emit numbers as floats/strings and escape characters.
        let v: Value = serde_json::from_str(
            r#"{"chats":[{"id":"c","name":"n\u0027","mver":1.0,"members":[{"id":"a","name":"A"}],
                "msgs":[{"id":"m","from":"a","name":"A","ts":"1700000000000","text":"hi"}]}],"left":null}"#,
        )
        .unwrap();
        let (chats, left) = Store::parse(&v);
        assert_eq!(chats[0].meta.name, "n'");
        assert_eq!(chats[0].msgs[0].ts, 1_700_000_000_000);
        assert!(left.is_empty());
    }
}
