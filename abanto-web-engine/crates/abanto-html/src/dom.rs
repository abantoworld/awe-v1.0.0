//! Arena-Indexed `#![no_std]` DOM Tree (`Document`, `DomNode`, `Element`, `Text`)
//!
//! Provides Node, Document, Element, Text creation, traversal, selector matching,
//! DOM mutation (with ancestor cycle protection), normalization, and HTML5 §13.3 serialization.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

pub type NodeId = usize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuirksMode {
    NoQuirks,
    Quirks,
    LimitedQuirks,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctypeInfo {
    pub name: String,
    pub public_id: String,
    pub system_id: String,
    pub force_quirks: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub code: &'static str,
    pub offset: usize,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeData {
    Document,
    Doctype(String),
    Element { tag: String, attrs: Vec<Attribute> },
    Text(String),
    Comment(String),
}

#[derive(Debug, Clone)]
pub struct DomNode {
    pub id: NodeId,
    pub data: NodeData,
    pub parent: Option<NodeId>,
    pub children: Vec<NodeId>,
}

pub const DEFAULT_MAX_DOM_NODES: usize = 8_192;
pub const DEFAULT_MAX_DOM_TEXT_BYTES: usize = 512 * 1024;

pub struct Document {
    pub nodes: Vec<DomNode>,
    pub errors: Vec<String>,
    pub parse_errors: Vec<ParseError>,
    pub quirks_mode: QuirksMode,
    pub doctype_info: Option<DoctypeInfo>,
    pub max_nodes: usize,
    pub max_text_bytes: usize,
    pub total_text_bytes: usize,
    pub limit_hit: bool,
}

impl Default for Document {
    fn default() -> Self {
        Self::new()
    }
}

pub fn is_void_element(tag: &str) -> bool {
    matches!(
        tag,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

pub fn is_raw_serialization_element(tag: &str) -> bool {
    matches!(
        tag,
        "style" | "script" | "xmp" | "iframe" | "noembed" | "noframes" | "plaintext" | "noscript"
    )
}

fn escape_html_text(input: &str, out: &mut String) {
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '\u{00A0}' => out.push_str("&nbsp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
}

fn escape_html_attr(input: &str, out: &mut String) {
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '\u{00A0}' => out.push_str("&nbsp;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
}

impl Document {
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MAX_DOM_NODES, DEFAULT_MAX_DOM_TEXT_BYTES)
    }

    pub fn with_limits(max_nodes: usize, max_text_bytes: usize) -> Self {
        Self {
            nodes: vec![DomNode {
                id: 0,
                data: NodeData::Document,
                parent: None,
                children: Vec::new(),
            }],
            errors: Vec::new(),
            parse_errors: Vec::new(),
            quirks_mode: QuirksMode::NoQuirks,
            doctype_info: None,
            max_nodes: max_nodes.max(1),
            max_text_bytes,
            total_text_bytes: 0,
            limit_hit: false,
        }
    }

    pub fn record_parse_error(&mut self, err: ParseError) {
        if err.code != "expected-doctype-but-got-something-else" && self.errors.len() < 512 {
            self.errors
                .push(format!("{}@{}: {}", err.code, err.offset, err.message));
        }
        if self.parse_errors.len() < 512 {
            self.parse_errors.push(err);
        }
    }

    pub fn try_alloc_node(&mut self, data: NodeData) -> Result<NodeId, &'static str> {
        if self.nodes.len() >= self.max_nodes {
            self.limit_hit = true;
            return Err("HTML DOM node budget exceeded");
        }
        let extra_text = match &data {
            NodeData::Text(t) | NodeData::Comment(t) => t.len(),
            _ => 0,
        };
        if self.total_text_bytes.saturating_add(extra_text) > self.max_text_bytes {
            self.limit_hit = true;
            return Err("HTML DOM text byte budget exceeded");
        }
        self.total_text_bytes = self.total_text_bytes.saturating_add(extra_text);
        let id = self.nodes.len();
        self.nodes.push(DomNode {
            id,
            data,
            parent: None,
            children: Vec::new(),
        });
        Ok(id)
    }

    pub fn alloc_node(&mut self, data: NodeData) -> NodeId {
        self.try_alloc_node(data).unwrap_or(0)
    }

    // ---- Creation Helpers (DOM Document interface) ----

    pub fn create_element(&mut self, tag: &str) -> NodeId {
        self.alloc_node(NodeData::Element {
            tag: tag.to_ascii_lowercase(),
            attrs: Vec::new(),
        })
    }

    pub fn create_text_node(&mut self, text: &str) -> NodeId {
        self.alloc_node(NodeData::Text(text.to_string()))
    }

    pub fn create_comment(&mut self, data: &str) -> NodeId {
        self.alloc_node(NodeData::Comment(data.to_string()))
    }

    pub fn create_doctype(&mut self, name: &str) -> NodeId {
        self.alloc_node(NodeData::Doctype(name.to_ascii_lowercase()))
    }

    // ---- Core Tree Mutation (cycle-safe, detaches moved children) ----

    pub fn contains(&self, ancestor: NodeId, descendant: NodeId) -> bool {
        let mut cur = Some(descendant);
        while let Some(nid) = cur {
            if nid == ancestor {
                return true;
            }
            cur = self.nodes.get(nid).and_then(|n| n.parent);
        }
        false
    }

    fn detach_from_parent(&mut self, child: NodeId) {
        let old_parent = self.nodes.get(child).and_then(|n| n.parent);
        if let Some(pid) = old_parent {
            if let Some(p) = self.nodes.get_mut(pid) {
                p.children.retain(|&c| c != child);
            }
        }
        if let Some(c) = self.nodes.get_mut(child) {
            c.parent = None;
        }
    }

    pub fn try_append_child(&mut self, parent: NodeId, child: NodeId) -> Result<NodeId, &'static str> {
        if parent >= self.nodes.len() || child >= self.nodes.len() || child == 0 {
            return Err("invalid node id");
        }
        if self.contains(child, parent) {
            return Err("HierarchyRequestError: ancestor cycle");
        }
        self.detach_from_parent(child);
        if let Some(c) = self.nodes.get_mut(child) {
            c.parent = Some(parent);
        }
        if let Some(p) = self.nodes.get_mut(parent) {
            p.children.push(child);
        }
        Ok(child)
    }

    pub fn append_child(&mut self, parent: NodeId, child: NodeId) {
        let _ = self.try_append_child(parent, child);
    }

    pub fn prepend(&mut self, parent: NodeId, child: NodeId) -> Result<NodeId, &'static str> {
        if parent >= self.nodes.len() || child >= self.nodes.len() || child == 0 {
            return Err("invalid node id");
        }
        if self.contains(child, parent) {
            return Err("HierarchyRequestError: ancestor cycle");
        }
        self.detach_from_parent(child);
        if let Some(c) = self.nodes.get_mut(child) {
            c.parent = Some(parent);
        }
        if let Some(p) = self.nodes.get_mut(parent) {
            p.children.insert(0, child);
        }
        Ok(child)
    }

    pub fn insert_before(
        &mut self,
        parent: NodeId,
        new_child: NodeId,
        ref_child: Option<NodeId>,
    ) -> Result<NodeId, &'static str> {
        let Some(ref_id) = ref_child else {
            return self.try_append_child(parent, new_child);
        };
        if parent >= self.nodes.len() || new_child >= self.nodes.len() || new_child == 0 {
            return Err("invalid node id");
        }
        if self.contains(new_child, parent) {
            return Err("HierarchyRequestError: ancestor cycle");
        }
        if new_child == ref_id {
            return Ok(new_child);
        }
        let has_ref = self
            .nodes
            .get(parent)
            .map(|p| p.children.contains(&ref_id))
            .unwrap_or(false);
        if !has_ref {
            return Err("NotFoundError: reference child not found in parent");
        }
        self.detach_from_parent(new_child);
        let idx = self.nodes[parent]
            .children
            .iter()
            .position(|&c| c == ref_id)
            .unwrap();
        self.nodes[new_child].parent = Some(parent);
        self.nodes[parent].children.insert(idx, new_child);
        Ok(new_child)
    }

    pub fn replace_child(
        &mut self,
        parent: NodeId,
        new_child: NodeId,
        old_child: NodeId,
    ) -> Result<NodeId, &'static str> {
        if parent >= self.nodes.len() || new_child >= self.nodes.len() || new_child == 0 {
            return Err("invalid node id");
        }
        if self.contains(new_child, parent) {
            return Err("HierarchyRequestError: ancestor cycle");
        }
        let has_old = self
            .nodes
            .get(parent)
            .map(|p| p.children.contains(&old_child))
            .unwrap_or(false);
        if !has_old {
            return Err("NotFoundError: old_child not found");
        }
        if new_child == old_child {
            return Ok(old_child);
        }
        self.detach_from_parent(new_child);
        let idx = self.nodes[parent]
            .children
            .iter()
            .position(|&c| c == old_child)
            .unwrap();
        self.nodes[old_child].parent = None;
        self.nodes[new_child].parent = Some(parent);
        self.nodes[parent].children[idx] = new_child;
        Ok(old_child)
    }

    pub fn remove_child(&mut self, parent: NodeId, child: NodeId) -> Option<NodeId> {
        let p = self.nodes.get_mut(parent)?;
        let pos = p.children.iter().position(|&c| c == child)?;
        p.children.remove(pos);
        if let Some(c) = self.nodes.get_mut(child) {
            c.parent = None;
        }
        Some(child)
    }

    pub fn remove(&mut self, id: NodeId) -> Option<NodeId> {
        if id == 0 {
            return None;
        }
        let pid = self.nodes.get(id)?.parent?;
        self.remove_child(pid, id)
    }

    pub fn clone_node(&mut self, id: NodeId, deep: bool) -> Option<NodeId> {
        let data = self.nodes.get(id)?.data.clone();
        if matches!(data, NodeData::Document) {
            return None;
        }
        let cloned = self.alloc_node(data);
        if deep {
            let child_ids = self.nodes[id].children.clone();
            for cid in child_ids {
                if let Some(cc) = self.clone_node(cid, true) {
                    self.append_child(cloned, cc);
                }
            }
        }
        Some(cloned)
    }

    // ---- Document Structural Accessors ----

    pub fn doctype(&self) -> Option<NodeId> {
        self.nodes[0]
            .children
            .iter()
            .copied()
            .find(|&cid| matches!(self.nodes[cid].data, NodeData::Doctype(_)))
    }

    pub fn document_element(&self) -> Option<NodeId> {
        self.nodes[0]
            .children
            .iter()
            .copied()
            .find(|&cid| matches!(self.nodes[cid].data, NodeData::Element { .. }))
    }

    pub fn head(&self) -> Option<NodeId> {
        let root = self.document_element()?;
        self.children(root)
            .iter()
            .copied()
            .find(|&cid| self.tag_name(cid) == Some("head"))
    }

    pub fn body(&self) -> Option<NodeId> {
        let root = self.document_element()?;
        self.children(root)
            .iter()
            .copied()
            .find(|&cid| matches!(self.tag_name(cid), Some("body") | Some("frameset")))
    }

    pub fn title(&self) -> String {
        if let Some(tid) = self.query_by_tag("title").into_iter().next() {
            self.text_content(tid)
        } else {
            String::new()
        }
    }

    // ---- Traversal APIs ----

    pub fn node(&self, id: NodeId) -> Option<&DomNode> {
        self.nodes.get(id)
    }

    pub fn parent(&self, id: NodeId) -> Option<NodeId> {
        self.nodes.get(id).and_then(|n| n.parent)
    }

    pub fn children(&self, id: NodeId) -> &[NodeId] {
        self.nodes.get(id).map(|n| n.children.as_slice()).unwrap_or(&[])
    }

    pub fn first_child(&self, id: NodeId) -> Option<NodeId> {
        self.children(id).first().copied()
    }

    pub fn last_child(&self, id: NodeId) -> Option<NodeId> {
        self.children(id).last().copied()
    }

    pub fn first_element_child(&self, id: NodeId) -> Option<NodeId> {
        self.children(id)
            .iter()
            .copied()
            .find(|&cid| matches!(self.nodes.get(cid).map(|n| &n.data), Some(NodeData::Element { .. })))
    }

    pub fn last_element_child(&self, id: NodeId) -> Option<NodeId> {
        self.children(id)
            .iter()
            .rev()
            .copied()
            .find(|&cid| matches!(self.nodes.get(cid).map(|n| &n.data), Some(NodeData::Element { .. })))
    }

    pub fn previous_sibling(&self, id: NodeId) -> Option<NodeId> {
        let pid = self.parent(id)?;
        let siblings = self.children(pid);
        let pos = siblings.iter().position(|&c| c == id)?;
        pos.checked_sub(1).and_then(|idx| siblings.get(idx).copied())
    }

    pub fn next_sibling(&self, id: NodeId) -> Option<NodeId> {
        let pid = self.parent(id)?;
        let siblings = self.children(pid);
        let pos = siblings.iter().position(|&c| c == id)?;
        siblings.get(pos + 1).copied()
    }

    pub fn previous_element_sibling(&self, id: NodeId) -> Option<NodeId> {
        let mut cur = self.previous_sibling(id);
        while let Some(nid) = cur {
            if matches!(self.nodes.get(nid).map(|n| &n.data), Some(NodeData::Element { .. })) {
                return Some(nid);
            }
            cur = self.previous_sibling(nid);
        }
        None
    }

    pub fn next_element_sibling(&self, id: NodeId) -> Option<NodeId> {
        let mut cur = self.next_sibling(id);
        while let Some(nid) = cur {
            if matches!(self.nodes.get(nid).map(|n| &n.data), Some(NodeData::Element { .. })) {
                return Some(nid);
            }
            cur = self.next_sibling(nid);
        }
        None
    }

    pub fn ancestors(&self, id: NodeId) -> Vec<NodeId> {
        let mut out = Vec::new();
        let mut cur = self.parent(id);
        while let Some(pid) = cur {
            out.push(pid);
            cur = self.parent(pid);
        }
        out
    }

    pub fn descendants(&self, root: NodeId) -> Vec<NodeId> {
        let mut out = Vec::new();
        self.collect_descendants(root, &mut out);
        out
    }

    fn collect_descendants(&self, id: NodeId, out: &mut Vec<NodeId>) {
        for &cid in self.children(id) {
            out.push(cid);
            self.collect_descendants(cid, out);
        }
    }

    // ---- Element & Attribute APIs ----

    pub fn tag_name(&self, id: NodeId) -> Option<&str> {
        match &self.nodes.get(id)?.data {
            NodeData::Element { tag, .. } => Some(tag.as_str()),
            _ => None,
        }
    }

    pub fn attributes(&self, id: NodeId) -> &[Attribute] {
        match self.nodes.get(id).map(|n| &n.data) {
            Some(NodeData::Element { attrs, .. }) => attrs.as_slice(),
            _ => &[],
        }
    }

    pub fn has_attr(&self, id: NodeId, name: &str) -> bool {
        self.attr(id, name).is_some()
    }

    pub fn attr(&self, id: NodeId, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        match &self.nodes.get(id)?.data {
            NodeData::Element { attrs, .. } => attrs
                .iter()
                .find(|a| a.name == name || a.name == lower)
                .map(|a| a.value.as_str()),
            _ => None,
        }
    }

    pub fn set_attr(&mut self, id: NodeId, name: &str, value: &str) {
        let lower = name.to_ascii_lowercase();
        if let Some(node) = self.nodes.get_mut(id) {
            if let NodeData::Element { attrs, .. } = &mut node.data {
                if let Some(existing) = attrs.iter_mut().find(|a| a.name == lower) {
                    existing.value = value.to_string();
                } else {
                    attrs.push(Attribute {
                        name: lower,
                        value: value.to_string(),
                    });
                }
            }
        }
    }

    pub fn remove_attr(&mut self, id: NodeId, name: &str) -> Option<String> {
        let lower = name.to_ascii_lowercase();
        let node = self.nodes.get_mut(id)?;
        if let NodeData::Element { attrs, .. } = &mut node.data {
            let pos = attrs.iter().position(|a| a.name == lower)?;
            Some(attrs.remove(pos).value)
        } else {
            None
        }
    }

    pub fn id_attr(&self, id: NodeId) -> Option<&str> {
        self.attr(id, "id")
    }

    pub fn class_list(&self, id: NodeId) -> Vec<&str> {
        self.attr(id, "class")
            .map(|c| c.split_ascii_whitespace().collect())
            .unwrap_or_default()
    }

    pub fn has_class(&self, id: NodeId, cls: &str) -> bool {
        !cls.is_empty() && self.class_list(id).into_iter().any(|c| c == cls)
    }

    pub fn add_class(&mut self, id: NodeId, cls: &str) -> bool {
        if cls.is_empty() || cls.chars().any(char::is_whitespace) || !matches!(self.nodes.get(id).map(|n| &n.data), Some(NodeData::Element { .. })) {
            return false;
        }
        if self.has_class(id, cls) {
            return true;
        }
        let next = match self.attr(id, "class") {
            Some(existing) if !existing.trim().is_empty() => format!("{} {}", existing.trim(), cls),
            _ => cls.to_string(),
        };
        self.set_attr(id, "class", &next);
        true
    }

    pub fn remove_class(&mut self, id: NodeId, cls: &str) -> bool {
        let Some(existing) = self.attr(id, "class").map(str::to_string) else {
            return false;
        };
        let parts: Vec<&str> = existing
            .split_ascii_whitespace()
            .filter(|&c| c != cls)
            .collect();
        if parts.is_empty() {
            self.remove_attr(id, "class");
        } else {
            self.set_attr(id, "class", &parts.join(" "));
        }
        true
    }

    pub fn toggle_class(&mut self, id: NodeId, cls: &str) -> bool {
        if self.has_class(id, cls) {
            self.remove_class(id, cls);
            false
        } else {
            self.add_class(id, cls)
        }
    }

    // ---- Text Node & Normalization APIs ----

    pub fn text_data(&self, id: NodeId) -> Option<&str> {
        match &self.nodes.get(id)?.data {
            NodeData::Text(t) => Some(t.as_str()),
            _ => None,
        }
    }

    pub fn text_len(&self, id: NodeId) -> usize {
        self.text_data(id).map(|s| s.chars().count()).unwrap_or(0)
    }

    pub fn append_text_data(&mut self, id: NodeId, s: &str) -> bool {
        if self.total_text_bytes.saturating_add(s.len()) > self.max_text_bytes {
            self.limit_hit = true;
            return false;
        }
        if let Some(node) = self.nodes.get_mut(id) {
            if let NodeData::Text(ref mut t) = node.data {
                t.push_str(s);
                self.total_text_bytes = self.total_text_bytes.saturating_add(s.len());
                return true;
            }
        }
        false
    }

    pub fn replace_text_data(
        &mut self,
        id: NodeId,
        char_offset: usize,
        char_count: usize,
        replacement: &str,
    ) -> bool {
        let Some(node) = self.nodes.get_mut(id) else { return false };
        let NodeData::Text(ref mut t) = node.data else { return false };
        let total = t.chars().count();
        if char_offset > total {
            return false;
        }
        let prefix: String = t.chars().take(char_offset).collect();
        let suffix: String = t.chars().skip(char_offset.saturating_add(char_count)).collect();
        *t = format!("{}{}{}", prefix, replacement, suffix);
        true
    }

    pub fn split_text(&mut self, id: NodeId, char_offset: usize) -> Option<NodeId> {
        let existing = self.text_data(id)?.to_string();
        let total = existing.chars().count();
        if char_offset > total {
            return None;
        }
        let left: String = existing.chars().take(char_offset).collect();
        let right: String = existing.chars().skip(char_offset).collect();
        if let NodeData::Text(ref mut t) = self.nodes[id].data {
            *t = left;
        }
        let new_text = self.create_text_node(&right);
        if let Some(pid) = self.parent(id) {
            let next = self.next_sibling(id);
            let _ = self.insert_before(pid, new_text, next);
        }
        Some(new_text)
    }

    /// Merges adjacent Text nodes and removes empty Text nodes inside `root` (DOM Node.normalize()).
    pub fn normalize(&mut self, root: NodeId) {
        let mut idx = 0usize;
        while idx < self.children(root).len() {
            let cid = self.nodes[root].children[idx];
            let is_text = matches!(self.nodes[cid].data, NodeData::Text(_));
            if is_text {
                let text = self.text_data(cid).unwrap_or("").to_string();
                if text.is_empty() {
                    self.remove_child(root, cid);
                    continue;
                }
                while idx + 1 < self.nodes[root].children.len() {
                    let next_id = self.nodes[root].children[idx + 1];
                    if let Some(next_txt) = self.text_data(next_id).map(str::to_string) {
                        self.append_text_data(cid, &next_txt);
                        self.remove_child(root, next_id);
                    } else {
                        break;
                    }
                }
                idx += 1;
            } else {
                self.normalize(cid);
                idx += 1;
            }
        }
    }

    pub fn text_content(&self, id: NodeId) -> String {
        let mut out = String::new();
        self.collect_text(id, &mut out);
        out
    }

    fn collect_text(&self, id: NodeId, out: &mut String) {
        let Some(node) = self.nodes.get(id) else { return };
        match &node.data {
            NodeData::Text(t) => out.push_str(t),
            NodeData::Element { .. } | NodeData::Document => {
                for &cid in &node.children {
                    self.collect_text(cid, out);
                }
            }
            _ => {}
        }
    }

    pub fn set_text_content(&mut self, id: NodeId, text: &str) {
        if id >= self.nodes.len() {
            return;
        }
        if matches!(self.nodes[id].data, NodeData::Text(_) | NodeData::Comment(_)) {
            match &mut self.nodes[id].data {
                NodeData::Text(t) | NodeData::Comment(t) => *t = text.to_string(),
                _ => {}
            }
            return;
        }
        let old_children = core::mem::take(&mut self.nodes[id].children);
        for old_c in old_children {
            if let Some(c) = self.nodes.get_mut(old_c) {
                c.parent = None;
            }
        }
        if !text.is_empty() {
            let tid = self.alloc_node(NodeData::Text(text.to_string()));
            self.append_child(id, tid);
        }
    }

    pub fn set_inner_html(&mut self, id: NodeId, html: &str) -> bool {
        let Some(ctx_tag) = self.tag_name(id).map(str::to_string) else {
            return false;
        };
        let frag = crate::tree_builder::parse_html_fragment(html, &ctx_tag);
        let old_children = core::mem::take(&mut self.nodes[id].children);
        for old_c in old_children {
            if let Some(c) = self.nodes.get_mut(old_c) {
                c.parent = None;
            }
        }
        for &frag_cid in frag.children(0) {
            let cloned = self.import_subtree(&frag, frag_cid);
            self.append_child(id, cloned);
        }
        true
    }

    fn import_subtree(&mut self, src: &Document, src_id: NodeId) -> NodeId {
        let cloned = self.alloc_node(src.nodes[src_id].data.clone());
        for &cid in src.children(src_id) {
            let child_cloned = self.import_subtree(src, cid);
            self.append_child(cloned, child_cloned);
        }
        cloned
    }

    // ---- Queries & Selector Matching ----

    pub fn get_element_by_id(&self, target_id: &str) -> Option<NodeId> {
        self.find_id_dfs(0, target_id)
    }

    fn find_id_dfs(&self, cur: NodeId, target_id: &str) -> Option<NodeId> {
        if self.attr(cur, "id") == Some(target_id) {
            return Some(cur);
        }
        for &cid in self.children(cur) {
            if let Some(found) = self.find_id_dfs(cid, target_id) {
                return Some(found);
            }
        }
        None
    }

    pub fn query_by_tag(&self, tag: &str) -> Vec<NodeId> {
        let lower = tag.to_ascii_lowercase();
        let mut out = Vec::new();
        for id in self.descendants(0) {
            if lower == "*" {
                if matches!(self.nodes[id].data, NodeData::Element { .. }) {
                    out.push(id);
                }
            } else if self.tag_name(id) == Some(lower.as_str()) {
                out.push(id);
            }
        }
        out
    }

    pub fn get_elements_by_tag_name(&self, tag: &str) -> Vec<NodeId> {
        self.query_by_tag(tag)
    }

    pub fn get_elements_by_class_name(&self, classes: &str) -> Vec<NodeId> {
        let required: Vec<&str> = classes.split_ascii_whitespace().collect();
        if required.is_empty() {
            return Vec::new();
        }
        self.descendants(0)
            .into_iter()
            .filter(|&id| required.iter().all(|c| self.has_class(id, c)))
            .collect()
    }

    pub fn matches_simple_selector(&self, id: NodeId, compound: &str) -> bool {
        let Some(tag) = self.tag_name(id) else {
            return false;
        };
        let mut rest = compound.trim();
        if rest.is_empty() {
            return false;
        }
        if rest == "*" {
            return true;
        }

        // Parse optional attribute selectors [attr] / [attr=val] at tail, plus tag / #id / .class
        while !rest.is_empty() {
            if let Some(stripped) = rest.strip_prefix('#') {
                let end = stripped
                    .find(['#', '.', '['])
                    .unwrap_or(stripped.len());
                let want_id = &stripped[..end];
                if want_id.is_empty() || self.attr(id, "id") != Some(want_id) {
                    return false;
                }
                rest = &stripped[end..];
            } else if let Some(stripped) = rest.strip_prefix('.') {
                let end = stripped
                    .find(['#', '.', '['])
                    .unwrap_or(stripped.len());
                let want_cls = &stripped[..end];
                if want_cls.is_empty() || !self.has_class(id, want_cls) {
                    return false;
                }
                rest = &stripped[end..];
            } else if let Some(stripped) = rest.strip_prefix('[') {
                let Some(close) = stripped.find(']') else {
                    return false;
                };
                let expr = &stripped[..close];
                if let Some(eq) = expr.find('=') {
                    let k = expr[..eq].trim();
                    let mut v = expr[eq + 1..].trim();
                    if (v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\'')) {
                        if v.len() >= 2 {
                            v = &v[1..v.len() - 1];
                        }
                    }
                    if self.attr(id, k) != Some(v) {
                        return false;
                    }
                } else if !self.has_attr(id, expr.trim()) {
                    return false;
                }
                rest = &stripped[close + 1..];
            } else {
                let end = rest.find(['#', '.', '[']).unwrap_or(rest.len());
                let want_tag = &rest[..end];
                if want_tag != "*" && !tag.eq_ignore_ascii_case(want_tag) {
                    return false;
                }
                rest = &rest[end..];
            }
        }
        true
    }

    pub fn matches_selector(&self, id: NodeId, selector: &str) -> bool {
        if !matches!(self.nodes.get(id).map(|n| &n.data), Some(NodeData::Element { .. })) {
            return false;
        }
        for raw_branch in selector.split(',') {
            let branch = raw_branch.trim();
            if branch.is_empty() {
                continue;
            }
            if self.matches_complex_selector(id, branch) {
                return true;
            }
        }
        false
    }

    fn matches_complex_selector(&self, id: NodeId, selector: &str) -> bool {
        // Tokenize into compound segments and combinators ('>' or ' ')
        let mut tokens: Vec<&str> = Vec::new();
        for part in selector.split_ascii_whitespace() {
            if part == ">" {
                tokens.push(">");
            } else if part.contains('>') {
                let mut rem = part;
                while let Some(pos) = rem.find('>') {
                    let lhs = rem[..pos].trim();
                    if !lhs.is_empty() {
                        tokens.push(lhs);
                    }
                    tokens.push(">");
                    rem = &rem[pos + 1..];
                }
                if !rem.trim().is_empty() {
                    tokens.push(rem.trim());
                }
            } else {
                tokens.push(part);
            }
        }
        if tokens.is_empty() {
            return false;
        }
        let Some(last) = tokens.last() else { return false };
        if *last == ">" || !self.matches_simple_selector(id, last) {
            return false;
        }
        let mut i = tokens.len() - 1;
        let mut cur = id;
        while i > 0 {
            if tokens[i - 1] == ">" {
                if i < 2 {
                    return false;
                }
                let Some(p) = self.parent(cur) else { return false };
                if !self.matches_simple_selector(p, tokens[i - 2]) {
                    return false;
                }
                cur = p;
                i -= 2;
            } else {
                let want = tokens[i - 1];
                let mut anc = self.parent(cur);
                let mut matched = None;
                while let Some(a) = anc {
                    if self.matches_simple_selector(a, want) {
                        matched = Some(a);
                        break;
                    }
                    anc = self.parent(a);
                }
                let Some(found) = matched else { return false };
                cur = found;
                i -= 1;
            }
        }
        true
    }

    pub fn query_selector(&self, selector: &str) -> Option<NodeId> {
        self.descendants(0)
            .into_iter()
            .find(|&id| self.matches_selector(id, selector))
    }

    pub fn query_selector_all(&self, selector: &str) -> Vec<NodeId> {
        self.descendants(0)
            .into_iter()
            .filter(|&id| self.matches_selector(id, selector))
            .collect()
    }

    pub fn closest(&self, id: NodeId, selector: &str) -> Option<NodeId> {
        let mut cur = Some(id);
        while let Some(nid) = cur {
            if self.matches_selector(nid, selector) {
                return Some(nid);
            }
            cur = self.parent(nid);
        }
        None
    }

    pub fn extract_raw_blocks(&self, tag: &str) -> String {
        let mut chunks = Vec::new();
        for id in self.query_by_tag(tag) {
            chunks.push(self.text_content(id));
        }
        chunks.join("\n")
    }

    // ---- HTML5 §13.3 Serialization ----

    pub fn inner_html(&self, id: NodeId) -> String {
        let mut out = String::new();
        let raw_parent = self.tag_name(id).map(is_raw_serialization_element).unwrap_or(false);
        for &cid in self.children(id) {
            self.serialize_node_into(cid, raw_parent, &mut out);
        }
        out
    }

    pub fn outer_html(&self, id: NodeId) -> String {
        let mut out = String::new();
        self.serialize_node_into(id, false, &mut out);
        out
    }

    pub fn serialize_document(&self) -> String {
        self.outer_html(0)
    }

    fn serialize_node_into(&self, id: NodeId, raw_parent: bool, out: &mut String) {
        let Some(node) = self.nodes.get(id) else { return };
        match &node.data {
            NodeData::Document => {
                for &cid in &node.children {
                    self.serialize_node_into(cid, false, out);
                }
            }
            NodeData::Doctype(name) => {
                out.push_str("<!DOCTYPE ");
                out.push_str(if name.is_empty() { "html" } else { name });
                out.push('>');
            }
            NodeData::Comment(c) => {
                out.push_str("<!--");
                out.push_str(c);
                out.push_str("-->");
            }
            NodeData::Text(t) => {
                if raw_parent {
                    out.push_str(t);
                } else {
                    escape_html_text(t, out);
                }
            }
            NodeData::Element { tag, attrs } => {
                out.push('<');
                out.push_str(tag);
                for attr in attrs {
                    out.push(' ');
                    out.push_str(&attr.name);
                    out.push_str("=\"");
                    escape_html_attr(&attr.value, out);
                    out.push('"');
                }
                out.push('>');
                if !is_void_element(tag) {
                    let child_raw = is_raw_serialization_element(tag);
                    for &cid in &node.children {
                        self.serialize_node_into(cid, child_raw, out);
                    }
                    out.push_str("</");
                    out.push_str(tag);
                    out.push('>');
                }
            }
        }
    }
}
