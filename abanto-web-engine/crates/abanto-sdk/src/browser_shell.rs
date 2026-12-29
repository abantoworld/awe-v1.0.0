//! Phase 4 Browser Shell SDK (`#![no_std]` + `alloc`):
//! Third-party browsers on ABANTO OS can instantiate `BrowserShell` directly over `abanto-sdk`
//! to provide tabs, URL navigation, Back/Forward/Reload history, scrolling, and input dispatch.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use crate::{AbantoConfig, AbantoEvent, BrowserEngine};

#[derive(Debug, Clone)]
pub struct HistoryStack {
    entries: Vec<String>,
    cursor: Option<usize>,
}

impl Default for HistoryStack {
    fn default() -> Self {
        Self::new()
    }
}

impl HistoryStack {
    pub fn new() -> Self {
        Self { entries: Vec::new(), cursor: None }
    }

    pub fn push(&mut self, url: &str) {
        if let Some(idx) = self.cursor {
            self.entries.truncate(idx + 1);
        }
        self.entries.push(url.to_string());
        self.cursor = Some(self.entries.len() - 1);
    }

    pub fn current(&self) -> Option<&str> {
        self.cursor.and_then(|i| self.entries.get(i).map(String::as_str))
    }

    pub fn can_go_back(&self) -> bool {
        matches!(self.cursor, Some(i) if i > 0)
    }

    pub fn can_go_forward(&self) -> bool {
        matches!(self.cursor, Some(i) if i + 1 < self.entries.len())
    }

    pub fn go_back(&mut self) -> Option<&str> {
        if let Some(i) = self.cursor {
            if i > 0 {
                self.cursor = Some(i - 1);
                return self.current();
            }
        }
        None
    }

    pub fn go_forward(&mut self) -> Option<&str> {
        if let Some(i) = self.cursor {
            if i + 1 < self.entries.len() {
                self.cursor = Some(i + 1);
                return self.current();
            }
        }
        None
    }
}

pub struct BrowserTab {
    pub id: u32,
    pub title: String,
    pub url: String,
    pub scroll_y: i32,
    pub history: HistoryStack,
    pub engine: BrowserEngine,
    pub events_handled: u32,
}

impl BrowserTab {
    pub fn new(id: u32, config: AbantoConfig) -> Self {
        let mut history = HistoryStack::new();
        history.push("about:blank");
        Self {
            id,
            title: "New Tab".to_string(),
            url: "about:blank".to_string(),
            scroll_y: 0,
            history,
            engine: BrowserEngine::new(config),
            events_handled: 0,
        }
    }

    pub fn load_document(&mut self, url: &str, title: &str, html: &str, record_history: bool) {
        self.url = url.to_string();
        self.title = title.to_string();
        self.scroll_y = 0;
        if record_history {
            self.history.push(url);
        }
        self.engine.current_origin = url.to_string();
        self.engine.load_html(html);
    }

    pub fn handle_event(&mut self, ev: AbantoEvent) {
        self.events_handled = self.events_handled.saturating_add(1);
        if ev.kind == 3 {
            self.scroll_y = (self.scroll_y + ev.y).max(0);
        }
    }
}

pub struct BrowserShell {
    config: AbantoConfig,
    next_tab_id: u32,
    pub tabs: Vec<BrowserTab>,
    pub active_tab_id: Option<u32>,
}

impl BrowserShell {
    pub fn new(config: AbantoConfig) -> Self {
        let mut shell = Self {
            config,
            next_tab_id: 1,
            tabs: Vec::new(),
            active_tab_id: None,
        };
        shell.new_tab();
        shell
    }

    pub fn new_tab(&mut self) -> u32 {
        let id = self.next_tab_id;
        self.next_tab_id += 1;
        self.tabs.push(BrowserTab::new(id, self.config));
        self.active_tab_id = Some(id);
        id
    }

    pub fn close_tab(&mut self, id: u32) -> bool {
        if self.tabs.len() <= 1 {
            return false;
        }
        let Some(pos) = self.tabs.iter().position(|t| t.id == id) else {
            return false;
        };
        self.tabs.remove(pos);
        if self.active_tab_id == Some(id) {
            self.active_tab_id = self.tabs.get(pos.saturating_sub(1)).map(|t| t.id);
        }
        true
    }

    pub fn switch_tab(&mut self, id: u32) -> bool {
        if self.tabs.iter().any(|t| t.id == id) {
            self.active_tab_id = Some(id);
            true
        } else {
            false
        }
    }

    pub fn active_tab(&self) -> Option<&BrowserTab> {
        let id = self.active_tab_id?;
        self.tabs.iter().find(|t| t.id == id)
    }

    pub fn active_tab_mut(&mut self) -> Option<&mut BrowserTab> {
        let id = self.active_tab_id?;
        self.tabs.iter_mut().find(|t| t.id == id)
    }

    pub fn navigate(&mut self, url: &str, title: &str, html: &str) -> bool {
        if let Some(tab) = self.active_tab_mut() {
            tab.load_document(url, title, html, true);
            true
        } else {
            false
        }
    }

    pub fn go_back(&mut self) -> Option<String> {
        let tab = self.active_tab_mut()?;
        let url = tab.history.go_back()?.to_string();
        tab.url = url.clone();
        Some(url)
    }

    pub fn go_forward(&mut self) -> Option<String> {
        let tab = self.active_tab_mut()?;
        let url = tab.history.go_forward()?.to_string();
        tab.url = url.clone();
        Some(url)
    }

    pub fn reload(&mut self) -> bool {
        if let Some(tab) = self.active_tab_mut() {
            tab.engine.render();
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ABANTO_ABI_VERSION;

    #[test]
    fn multi_tab_shell_navigation_history_and_events() {
        let cfg = AbantoConfig {
            abi_version: ABANTO_ABI_VERSION,
            viewport_width: 32,
            viewport_height: 32,
            enable_js: 1,
            enable_wasm: 1,
            _reserved: [0; 2],
        };
        let mut shell = BrowserShell::new(cfg);
        let t1 = shell.active_tab_id.unwrap();
        assert!(shell.navigate("abanto://home", "Home", "<div>Home</div>"));
        assert!(shell.navigate("abanto://docs", "Docs", "<div>Docs</div>"));
        assert_eq!(shell.go_back(), Some("abanto://home".to_string()));
        assert_eq!(shell.go_forward(), Some("abanto://docs".to_string()));
        assert!(shell.reload());

        let t2 = shell.new_tab();
        assert_ne!(t1, t2);
        assert!(shell.switch_tab(t1));
        shell.active_tab_mut().unwrap().handle_event(AbantoEvent { kind: 3, x: 0, y: 120, code: 0 });
        assert_eq!(shell.active_tab().unwrap().scroll_y, 120);
        assert!(shell.close_tab(t2));
        assert!(!shell.close_tab(t1)); // last tab stays open
    }
}
