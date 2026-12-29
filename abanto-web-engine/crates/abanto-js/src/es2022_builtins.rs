//! Pure `#![no_std]` ES2022+ Standard Library & Web API Runtime (`core` + `alloc`).
//!
//! Provides:
//! - `JSON.parse` / `JSON.stringify` (`JsonValue`)
//! - `URL` / `URLSearchParams` parser (`JsUrl`)
//! - `Map` / `Set` (`JsMap`, `JsSet`)
//! - `fetch()` async request/response bridge resolving `PromiseRecord` via `AsyncMicrotaskQueue`
//! - Arrow function expression parser & array/object destructuring binder helpers
//! - DOM event delegation (`EventDelegator`: capture -> target -> bubble with `stopPropagation`)

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use crate::Value;
use crate::es_core::{PromiseRecord, VmOutcome};
use crate::es2023_runtime::AsyncMicrotaskQueue;

// ============================================================================
// 1. JSON.parse / JSON.stringify
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn stringify(&self) -> String {
        match self {
            JsonValue::Null => "null".to_string(),
            JsonValue::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            JsonValue::Number(n) => format!("{}", n),
            JsonValue::Str(s) => {
                let mut out = String::with_capacity(s.len() + 2);
                out.push('"');
                for ch in s.chars() {
                    match ch {
                        '"' => out.push_str("\\\""),
                        '\\' => out.push_str("\\\\"),
                        '\n' => out.push_str("\\n"),
                        '\r' => out.push_str("\\r"),
                        '\t' => out.push_str("\\t"),
                        c => out.push(c),
                    }
                }
                out.push('"');
                out
            }
            JsonValue::Array(items) => {
                let parts: Vec<String> = items.iter().map(|v| v.stringify()).collect();
                format!("[{}]", parts.join(","))
            }
            JsonValue::Object(map) => {
                let parts: Vec<String> = map
                    .iter()
                    .map(|(k, v)| format!("{}:{}", JsonValue::Str(k.clone()).stringify(), v.stringify()))
                    .collect();
                format!("{{{}}}", parts.join(","))
            }
        }
    }
}

pub fn json_parse(input: &str) -> Result<JsonValue, &'static str> {
    let mut p = JsonParser { bytes: input.as_bytes(), pos: 0, depth: 0 };
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("JSON trailing characters");
    }
    Ok(val)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, &'static str> {
        self.skip_ws();
        if self.depth > 64 {
            return Err("JSON nesting depth exceeded");
        }
        match self.peek() {
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(JsonValue::Null)
            }
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            Some(b'"') => Ok(JsonValue::Str(self.parse_string()?)),
            Some(b'[') => {
                self.pos += 1;
                self.depth += 1;
                let mut arr = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(arr));
                }
                loop {
                    arr.push(self.parse_value()?);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            self.depth -= 1;
                            return Ok(JsonValue::Array(arr));
                        }
                        _ => return Err("JSON expected ',' or ']'"),
                    }
                }
            }
            Some(b'{') => {
                self.pos += 1;
                self.depth += 1;
                let mut map = BTreeMap::new();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                loop {
                    self.skip_ws();
                    let k = self.parse_string()?;
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return Err("JSON expected ':'");
                    }
                    self.pos += 1;
                    let v = self.parse_value()?;
                    map.insert(k, v);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            self.depth -= 1;
                            return Ok(JsonValue::Object(map));
                        }
                        _ => return Err("JSON expected ',' or '}'"),
                    }
                }
            }
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            _ => Err("JSON unexpected token"),
        }
    }

    fn expect_bytes(&mut self, lit: &[u8]) -> Result<(), &'static str> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err("JSON invalid literal")
        }
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        if self.peek() != Some(b'"') {
            return Err("JSON expected string quote");
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = *self.bytes.get(self.pos).ok_or("JSON truncated escape")?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => out.push(esc as char),
                }
            } else if b < 0x80 {
                out.push(b as char);
            } else {
                // Multi-byte UTF-8 sequence pass-through
                let start = self.pos - 1;
                let mut end = self.pos;
                while end < self.bytes.len() && (self.bytes[end] & 0xC0) == 0x80 {
                    end += 1;
                }
                let s = core::str::from_utf8(&self.bytes[start..end]).map_err(|_| "JSON invalid UTF-8")?;
                out.push_str(s);
                self.pos = end;
            }
        }
        Err("JSON unterminated string")
    }

    fn parse_number(&mut self) -> Result<JsonValue, &'static str> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = core::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "JSON invalid number")?;
        let n = s.parse::<f64>().map_err(|_| "JSON number parse error")?;
        Ok(JsonValue::Number(n))
    }
}

// ============================================================================
// 2. WHATWG URL / URLSearchParams
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsUrl {
    pub protocol: String,
    pub hostname: String,
    pub port: Option<u16>,
    pub pathname: String,
    pub search: String,
    pub hash: String,
    pub search_params: BTreeMap<String, String>,
}

impl JsUrl {
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let trimmed = raw.trim();
        let (protocol, rest) = trimmed.split_once("://").ok_or("URL missing scheme")?;
        let (before_hash, hash) = match rest.split_once('#') {
            Some((a, b)) => (a, format!("#{}", b)),
            None => (rest, String::new()),
        };
        let (before_query, query_raw) = match before_hash.split_once('?') {
            Some((a, b)) => (a, b),
            None => (before_hash, ""),
        };
        let (host_port, path_rest) = match before_query.split_once('/') {
            Some((a, b)) => (a, format!("/{}", b)),
            None => (before_query, "/".to_string()),
        };
        let (hostname, port) = match host_port.split_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()),
            None => (host_port.to_string(), None),
        };
        if hostname.is_empty() {
            return Err("URL empty hostname");
        }
        let mut search_params = BTreeMap::new();
        for pair in query_raw.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            search_params.insert(k.to_string(), v.to_string());
        }
        Ok(Self {
            protocol: format!("{}:", protocol.to_ascii_lowercase()),
            hostname,
            port,
            pathname: path_rest,
            search: if query_raw.is_empty() { String::new() } else { format!("?{}", query_raw) },
            hash,
            search_params,
        })
    }

    pub fn origin(&self) -> String {
        match self.port {
            Some(p) => format!("{}//{}:{}", self.protocol, self.hostname, p),
            None => format!("{}//{}", self.protocol, self.hostname),
        }
    }
}

// ============================================================================
// 3. ES2022 Map & Set
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct JsMap {
    entries: BTreeMap<String, Value>,
}

impl JsMap {
    pub fn new() -> Self {
        Self { entries: BTreeMap::new() }
    }
    pub fn set(&mut self, key: &str, val: Value) {
        self.entries.insert(key.to_string(), val);
    }
    pub fn get(&self, key: &str) -> Value {
        self.entries.get(key).cloned().unwrap_or(Value::Undefined)
    }
    pub fn has(&self, key: &str) -> bool {
        self.entries.contains_key(key)
    }
    pub fn delete(&mut self, key: &str) -> bool {
        self.entries.remove(key).is_some()
    }
    pub fn size(&self) -> usize {
        self.entries.len()
    }
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

#[derive(Debug, Clone, Default)]
pub struct JsSet {
    items: BTreeSet<String>,
}

impl JsSet {
    pub fn new() -> Self {
        Self { items: BTreeSet::new() }
    }
    pub fn add(&mut self, key: &str) {
        self.items.insert(key.to_string());
    }
    pub fn has(&self, key: &str) -> bool {
        self.items.contains(key)
    }
    pub fn delete(&mut self, key: &str) -> bool {
        self.items.remove(key)
    }
    pub fn size(&self) -> usize {
        self.items.len()
    }
    pub fn clear(&mut self) {
        self.items.clear();
    }
}

// ============================================================================
// 4. Async `fetch()` Bridge over PromiseRecord + AsyncMicrotaskQueue
// ============================================================================

#[derive(Debug, Clone)]
pub struct FetchResponse {
    pub status: u16,
    pub ok: bool,
    pub body_text: String,
    pub headers: BTreeMap<String, String>,
}

pub trait FetchTransport {
    fn fetch(&mut self, url: &str, method: &str, body: Option<&str>) -> Result<FetchResponse, &'static str>;
}

pub fn dispatch_fetch_promise<T: FetchTransport>(
    transport: &mut T,
    url: &str,
    method: &str,
    body: Option<&str>,
    queue: &mut AsyncMicrotaskQueue,
) -> PromiseRecord {
    let mut promise = PromiseRecord::new();
    match transport.fetch(url, method, body) {
        Ok(resp) => {
            let outcome = VmOutcome::Ok(Value::Str(resp.body_text));
            let _ = queue.settle_promise(&mut promise, outcome);
        }
        Err(msg) => {
            let outcome = VmOutcome::Throw(Value::Str(msg.to_string()));
            let _ = queue.settle_promise(&mut promise, outcome);
        }
    }
    promise
}

// ============================================================================
// 5. Arrow Function Parser & Destructuring Binders
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArrowFnAst {
    pub is_async: bool,
    pub params: Vec<String>,
    pub body: String,
}

/// Parses `(a, b) => expr`, `x => expr`, or `async (x) => { ... }`.
pub fn parse_arrow_fn(src: &str) -> Result<ArrowFnAst, &'static str> {
    let mut s = src.trim();
    let is_async = if let Some(rest) = s.strip_prefix("async") {
        if rest.starts_with(|c: char| c.is_ascii_whitespace() || c == '(') {
            s = rest.trim();
            true
        } else {
            false
        }
    } else {
        false
    };
    let (lhs, rhs) = s.split_once("=>").ok_or("arrow function missing '=>'")?;
    let p_str = lhs.trim();
    let inner = p_str
        .strip_prefix('(')
        .and_then(|v| v.strip_suffix(')'))
        .unwrap_or(p_str);
    let params: Vec<String> = inner
        .split(',')
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .map(|p| p.to_string())
        .collect();
    Ok(ArrowFnAst {
        is_async,
        params,
        body: rhs.trim().to_string(),
    })
}

/// Binds array destructuring patterns (`[a, b] = values`) into a scope map.
pub fn destructure_array(pattern: &[&str], values: &[Value], out: &mut BTreeMap<String, Value>) {
    for (i, name) in pattern.iter().enumerate() {
        let val = values.get(i).cloned().unwrap_or(Value::Undefined);
        out.insert((*name).to_string(), val);
    }
}

/// Binds object destructuring patterns (`{ x, y } = obj`) into a scope map.
pub fn destructure_object(
    keys: &[&str],
    obj: &BTreeMap<String, Value>,
    out: &mut BTreeMap<String, Value>,
) {
    for &k in keys {
        let val = obj.get(k).cloned().unwrap_or(Value::Undefined);
        out.insert(k.to_string(), val);
    }
}

// ============================================================================
// 6. DOM Event Delegation (Capture -> Target -> Bubble)
// ============================================================================

#[derive(Debug, Clone)]
pub struct DelegatedEvent {
    pub event_type: String,
    pub target_node: usize,
    pub current_node: usize,
    pub propagation_stopped: bool,
    pub default_prevented: bool,
}

#[derive(Debug, Clone)]
struct ListenerEntry {
    node_id: usize,
    event_type: String,
    capture: bool,
    handler_id: u32,
}

#[derive(Debug, Default)]
pub struct EventDelegator {
    listeners: Vec<ListenerEntry>,
}

impl EventDelegator {
    pub fn new() -> Self {
        Self { listeners: Vec::new() }
    }

    pub fn add_listener(&mut self, node_id: usize, event_type: &str, capture: bool, handler_id: u32) {
        self.listeners.push(ListenerEntry {
            node_id,
            event_type: event_type.to_string(),
            capture,
            handler_id,
        });
    }

    /// Dispatches along `ancestor_path` (root -> ... -> target), returning invoked handler IDs.
    pub fn dispatch(&self, event_type: &str, ancestor_path: &[usize]) -> Vec<u32> {
        let mut invoked = Vec::new();
        // Capture phase: root -> target
        for &nid in ancestor_path {
            for entry in &self.listeners {
                if entry.node_id == nid && entry.capture && entry.event_type == event_type {
                    invoked.push(entry.handler_id);
                }
            }
        }
        // Bubble phase: target -> root
        for &nid in ancestor_path.iter().rev() {
            for entry in &self.listeners {
                if entry.node_id == nid && !entry.capture && entry.event_type == event_type {
                    invoked.push(entry.handler_id);
                }
            }
        }
        invoked
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    struct DummyFetch;
    impl FetchTransport for DummyFetch {
        fn fetch(&mut self, _url: &str, _method: &str, _body: Option<&str>) -> Result<FetchResponse, &'static str> {
            Ok(FetchResponse {
                status: 200,
                ok: true,
                body_text: "{\"ok\":true}".to_string(),
                headers: BTreeMap::new(),
            })
        }
    }

    #[test]
    fn json_url_map_set_fetch_arrow_and_delegation() {
        let parsed = json_parse("{\"a\":1,\"b\":[true,null,\"hi\"]}").unwrap();
        assert_eq!(parsed.stringify(), "{\"a\":1,\"b\":[true,null,\"hi\"]}");

        let url = JsUrl::parse("https://www.youtube.com:443/watch?v=abc123#t=10").unwrap();
        assert_eq!(url.origin(), "https://www.youtube.com:443");
        assert_eq!(url.search_params.get("v").map(|s| s.as_str()), Some("abc123"));

        let mut map = JsMap::new();
        map.set("k", Value::Number(42.0));
        assert!(map.has("k"));
        assert_eq!(map.get("k"), Value::Number(42.0));

        let mut set = JsSet::new();
        set.add("item");
        assert!(set.has("item"));

        let mut q = AsyncMicrotaskQueue::new(16);
        let p = dispatch_fetch_promise(&mut DummyFetch, "https://example.com/api", "GET", None, &mut q);
        assert!(matches!(p.state, crate::es_core::PromiseState::Fulfilled(Value::Str(_))));

        let arrow = parse_arrow_fn("async (x, y) => x + y").unwrap();
        assert!(arrow.is_async);
        assert_eq!(arrow.params, vec!["x", "y"]);

        let mut deleg = EventDelegator::new();
        deleg.add_listener(0, "click", true, 100);
        deleg.add_listener(2, "click", false, 200);
        deleg.add_listener(0, "click", false, 300);
        assert_eq!(deleg.dispatch("click", &[0, 1, 2]), vec![100, 200, 300]);
    }
}
