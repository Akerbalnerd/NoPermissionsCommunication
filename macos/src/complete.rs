//! Tab completion and inline hints for the interactive prompt.
//!
//! - `/` + Tab completes command names (a grey hint shows the rest of a unique match).
//! - `/chat`, `/add` + Tab complete names of devices currently online.
//! - `/open` + Tab completes chat names.
//! - `/export`, `/import` + Tab complete file paths.

use rustyline::completion::{Completer, FilenameCompleter, Pair};
use rustyline::highlight::Highlighter;
use rustyline::hint::Hinter;
use rustyline::validate::Validator;
use rustyline::{Context, Helper, Result};
use std::borrow::Cow;
use std::sync::{Arc, Mutex};

pub const COMMANDS: &[&str] = &[
    "/peers", "/chat", "/add", "/chats", "/open", "/reply", "/history", "/rename", "/leave", "/close", "/connect",
    "/export", "/import", "/passphrase", "/whoami", "/help", "/quit",
];

/// Names the app keeps up to date for completion: (online peer names, chat names).
#[derive(Default)]
pub struct Names {
    pub peers: Vec<String>,
    pub chats: Vec<String>,
}

pub struct LcHelper {
    pub names: Arc<Mutex<Names>>,
    files: FilenameCompleter,
}

impl LcHelper {
    pub fn new(names: Arc<Mutex<Names>>) -> Self {
        LcHelper { names, files: FilenameCompleter::new() }
    }
}

fn matching(options: &[String], prefix: &str, suffix: &str) -> Vec<Pair> {
    let p = prefix.to_lowercase();
    let mut out: Vec<Pair> = options
        .iter()
        .filter(|o| o.to_lowercase().starts_with(&p))
        .map(|o| Pair { display: o.clone(), replacement: format!("{}{}", o, suffix) })
        .collect();
    out.sort_by(|a, b| a.display.to_lowercase().cmp(&b.display.to_lowercase()));
    out.dedup_by(|a, b| a.display == b.display);
    out
}

impl Completer for LcHelper {
    type Candidate = Pair;

    fn complete(&self, line: &str, pos: usize, ctx: &Context<'_>) -> Result<(usize, Vec<Pair>)> {
        let before = &line[..pos];
        if !before.starts_with('/') {
            return Ok((pos, vec![]));
        }
        let Some(space) = before.find(' ') else {
            let cmds: Vec<String> = COMMANDS.iter().map(|c| c.to_string()).collect();
            return Ok((0, matching(&cmds, before, " ")));
        };
        let cmd = before[..space].to_lowercase();
        let names = self.names.lock().unwrap();
        match cmd.as_str() {
            "/chat" | "/new" | "/add" => {
                // Complete the word under the cursor; peers are separated by spaces or commas.
                let start = before.rfind(|c: char| c == ' ' || c == ',').map(|i| i + 1).unwrap_or(pos);
                let peers: Vec<String> =
                    names.peers.iter().filter(|n| !n.contains(char::is_whitespace)).cloned().collect();
                Ok((start, matching(&peers, &before[start..], " ")))
            }
            "/open" | "/switch" | "/o" => {
                let start = space + 1;
                Ok((start, matching(&names.chats, before[start..].trim_start(), "")))
            }
            "/export" | "/import" => {
                drop(names);
                self.files.complete(line, pos, ctx)
            }
            _ => Ok((pos, vec![])),
        }
    }
}

impl Hinter for LcHelper {
    type Hint = String;

    fn hint(&self, line: &str, pos: usize, _ctx: &Context<'_>) -> Option<String> {
        if pos < line.len() || !line.starts_with('/') || line.contains(' ') || line.len() < 2 {
            return None;
        }
        let l = line.to_lowercase();
        let mut m = COMMANDS.iter().filter(|c| c.starts_with(&l));
        match (m.next(), m.next()) {
            (Some(c), None) if c.len() > l.len() => Some(c[l.len()..].to_string()),
            _ => None,
        }
    }
}

impl Highlighter for LcHelper {
    fn highlight_hint<'h>(&self, hint: &'h str) -> Cow<'h, str> {
        Cow::Owned(format!("\x1b[90m{}\x1b[0m", hint))
    }
}

impl Validator for LcHelper {}

impl Helper for LcHelper {}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyline::history::DefaultHistory;

    fn helper() -> LcHelper {
        let names = Names { peers: vec!["Alice".into(), "albert".into(), "Bob".into()], chats: vec!["Study group".into()] };
        LcHelper::new(Arc::new(Mutex::new(names)))
    }

    fn comp(h: &LcHelper, line: &str) -> (usize, Vec<String>) {
        let hist = DefaultHistory::new();
        let ctx = Context::new(&hist);
        let (start, v) = h.complete(line, line.len(), &ctx).unwrap();
        (start, v.into_iter().map(|p| p.replacement).collect())
    }

    #[test]
    fn commands_peers_and_chats() {
        let h = helper();
        assert_eq!(comp(&h, "/pa"), (0, vec!["/passphrase ".to_string()]));
        assert_eq!(comp(&h, "/ch").1, vec!["/chat ", "/chats "]);
        assert_eq!(comp(&h, "/chat Bob al"), (10, vec!["albert ".to_string(), "Alice ".to_string()]));
        assert_eq!(comp(&h, "/open st"), (6, vec!["Study group".to_string()]));
        assert!(comp(&h, "hello").1.is_empty());
        let hist = DefaultHistory::new();
        assert_eq!(h.hint("/wh", 3, &Context::new(&hist)), Some("oami".to_string()));
        assert_eq!(h.hint("/c", 2, &Context::new(&hist)), None);
    }
}
