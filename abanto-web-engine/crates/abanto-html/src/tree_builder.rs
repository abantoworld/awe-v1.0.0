//! WHATWG-Inspired HTML5 Tree Builder & Error Recovery (`#![no_std]`, `core` + `alloc`)
//!
//! Implements HTML5 insertion modes, quirks-mode DOCTYPE classification,
//! implicit `html`/`head`/`body` synthesis, `<p>`/heading/`<li>` auto-closing,
//! active formatting elements with the Adoption Agency Algorithm, table insertion
//! modes with foster parenting, and fragment parsing (`parse_html_fragment`).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::dom::{
    is_void_element, Attribute, DoctypeInfo, Document, NodeData, NodeId, ParseError, QuirksMode,
};
use crate::tokenizer::{Token, Tokenizer, TokenizerState};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertionMode {
    Initial,
    BeforeHtml,
    BeforeHead,
    InHead,
    AfterHead,
    InBody,
    Text,
    InTable,
    InTableBody,
    InRow,
    InCell,
    InCaption,
    AfterBody,
    AfterAfterBody,
}

#[derive(Debug, Clone)]
enum FormattingEntry {
    Marker,
    Element {
        node_id: NodeId,
        tag: String,
        attrs: Vec<Attribute>,
    },
}

fn is_formatting_tag(tag: &str) -> bool {
    matches!(
        tag,
        "a" | "b"
            | "big"
            | "code"
            | "em"
            | "font"
            | "i"
            | "nobr"
            | "s"
            | "small"
            | "strike"
            | "strong"
            | "tt"
            | "u"
    )
}

fn is_special_tag(tag: &str) -> bool {
    matches!(
        tag,
        "address"
            | "applet"
            | "area"
            | "article"
            | "aside"
            | "base"
            | "basefont"
            | "bgsound"
            | "blockquote"
            | "body"
            | "br"
            | "button"
            | "caption"
            | "center"
            | "col"
            | "colgroup"
            | "dd"
            | "details"
            | "dir"
            | "div"
            | "dl"
            | "dt"
            | "embed"
            | "fieldset"
            | "figcaption"
            | "figure"
            | "footer"
            | "form"
            | "frame"
            | "frameset"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "head"
            | "header"
            | "hgroup"
            | "hr"
            | "html"
            | "iframe"
            | "img"
            | "input"
            | "keygen"
            | "li"
            | "link"
            | "listing"
            | "main"
            | "marquee"
            | "menu"
            | "meta"
            | "nav"
            | "noembed"
            | "noframes"
            | "noscript"
            | "object"
            | "ol"
            | "p"
            | "param"
            | "plaintext"
            | "pre"
            | "script"
            | "section"
            | "select"
            | "source"
            | "style"
            | "summary"
            | "table"
            | "tbody"
            | "td"
            | "template"
            | "textarea"
            | "tfoot"
            | "th"
            | "thead"
            | "title"
            | "tr"
            | "track"
            | "ul"
            | "wbr"
            | "xmp"
    )
}

fn is_heading_tag(tag: &str) -> bool {
    matches!(tag, "h1" | "h2" | "h3" | "h4" | "h5" | "h6")
}

fn is_implied_end_tag(tag: &str) -> bool {
    matches!(
        tag,
        "dd" | "dt" | "li" | "optgroup" | "option" | "p" | "rb" | "rp" | "rt" | "rtc"
    )
}

fn is_foster_table_container(tag: &str) -> bool {
    matches!(tag, "table" | "tbody" | "tfoot" | "thead" | "tr")
}

fn is_whitespace_only(s: &str) -> bool {
    s.chars()
        .all(|c| matches!(c, '\t' | '\n' | '\u{000C}' | '\r' | ' '))
}

fn determine_quirks_mode(
    name: Option<&str>,
    public_id: Option<&str>,
    system_id: Option<&str>,
    force_quirks: bool,
) -> QuirksMode {
    if force_quirks {
        return QuirksMode::Quirks;
    }
    if name != Some("html") {
        return QuirksMode::Quirks;
    }
    let pub_lower = public_id.unwrap_or("").to_ascii_lowercase();
    if pub_lower.starts_with("-//w3c//dtd html 4.01 transitional//")
        || pub_lower.starts_with("-//w3c//dtd html 4.0 transitional//")
        || pub_lower.starts_with("-//w3o//dtd w3 html 3.0//")
        || pub_lower.starts_with("-//microsoft//dtd internet explorer")
        || pub_lower.starts_with("-//netscape comm. corp.//dtd html//")
        || pub_lower == "-//w3c//dtd html 3.2 final//"
    {
        if system_id.is_none() {
            return QuirksMode::Quirks;
        }
        return QuirksMode::LimitedQuirks;
    }
    if pub_lower.starts_with("-//w3c//dtd xhtml 1.0 transitional//")
        || pub_lower.starts_with("-//w3c//dtd xhtml 1.0 frameset//")
    {
        return QuirksMode::LimitedQuirks;
    }
    QuirksMode::NoQuirks
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtmlParseLimits {
    pub max_nodes: usize,
    pub max_depth: usize,
    pub max_tokens: usize,
    pub max_text_bytes: usize,
}

impl Default for HtmlParseLimits {
    fn default() -> Self {
        Self {
            max_nodes: 65_536,
            max_depth: 256,
            max_tokens: 262_144,
            max_text_bytes: 8 * 1024 * 1024,
        }
    }
}

pub struct TreeBuilder<'a> {
    tokenizer: Tokenizer<'a>,
    pub doc: Document,
    mode: InsertionMode,
    original_mode: InsertionMode,
    open_elements: Vec<NodeId>,
    active_formatting: Vec<FormattingEntry>,
    head_element: Option<NodeId>,
    form_element: Option<NodeId>,
    frameset_ok: bool,
    foster_parenting: bool,
    fragment_context: Option<String>,
    pending_table_chars: String,
    ignore_next_newline: bool,
    limits: HtmlParseLimits,
    tokens_processed: usize,
    budget_exceeded: Option<&'static str>,
}

impl<'a> TreeBuilder<'a> {
    pub fn new(input: &'a str) -> Self {
        Self::with_limits(input, HtmlParseLimits::default())
    }

    pub fn with_limits(input: &'a str, limits: HtmlParseLimits) -> Self {
        Self {
            tokenizer: Tokenizer::new(input),
            doc: Document::with_limits(limits.max_nodes, limits.max_text_bytes),
            mode: InsertionMode::Initial,
            original_mode: InsertionMode::Initial,
            open_elements: Vec::new(),
            active_formatting: Vec::new(),
            head_element: None,
            form_element: None,
            frameset_ok: true,
            foster_parenting: false,
            fragment_context: None,
            pending_table_chars: String::new(),
            ignore_next_newline: false,
            limits,
            tokens_processed: 0,
            budget_exceeded: None,
        }
    }

    pub fn new_fragment(input: &'a str, context_tag: &str) -> Self {
        let ctx = context_tag.to_ascii_lowercase();
        let mut tb = Self::new(input);
        tb.fragment_context = Some(ctx.clone());

        match ctx.as_str() {
            "title" | "textarea" => {
                tb.tokenizer
                    .set_state_for_raw_element(TokenizerState::Rcdata, "textarea");
                if ctx == "title" {
                    tb.tokenizer
                        .set_state_for_raw_element(TokenizerState::Rcdata, "title");
                }
            }
            "style" | "xmp" | "iframe" | "noembed" | "noframes" | "noscript" => {
                let expected = match ctx.as_str() {
                    "style" => "style",
                    "xmp" => "xmp",
                    "iframe" => "iframe",
                    "noembed" => "noembed",
                    "noframes" => "noframes",
                    _ => "noscript",
                };
                tb.tokenizer
                    .set_state_for_raw_element(TokenizerState::Rawtext, expected);
            }
            "script" => {
                tb.tokenizer
                    .set_state_for_raw_element(TokenizerState::ScriptData, "script");
            }
            "plaintext" => {
                tb.tokenizer
                    .set_state_for_raw_element(TokenizerState::Plaintext, "");
            }
            _ => {}
        }

        let root_html = tb.doc.create_element("html");
        tb.doc.append_child(0, root_html);
        tb.open_elements.push(root_html);
        tb.reset_insertion_mode_for_fragment(&ctx);
        tb
    }

    fn reset_insertion_mode_for_fragment(&mut self, ctx: &str) {
        self.mode = match ctx {
            "tbody" | "thead" | "tfoot" => InsertionMode::InTableBody,
            "tr" => InsertionMode::InRow,
            "td" | "th" => InsertionMode::InCell,
            "caption" => InsertionMode::InCaption,
            "table" => InsertionMode::InTable,
            _ => InsertionMode::InBody,
        };
    }

    fn reset_insertion_mode(&mut self) {
        for idx in (0..self.open_elements.len()).rev() {
            let nid = self.open_elements[idx];
            let last = idx == 0;
            let tag = if last {
                if let Some(ref ctx) = self.fragment_context {
                    ctx.as_str()
                } else {
                    self.doc.tag_name(nid).unwrap_or("")
                }
            } else {
                self.doc.tag_name(nid).unwrap_or("")
            };
            match tag {
                "td" | "th" if !last => {
                    self.mode = InsertionMode::InCell;
                    return;
                }
                "tr" => {
                    self.mode = InsertionMode::InRow;
                    return;
                }
                "tbody" | "thead" | "tfoot" => {
                    self.mode = InsertionMode::InTableBody;
                    return;
                }
                "caption" => {
                    self.mode = InsertionMode::InCaption;
                    return;
                }
                "table" => {
                    self.mode = InsertionMode::InTable;
                    return;
                }
                "head" if !last => {
                    self.mode = InsertionMode::InHead;
                    return;
                }
                "body" => {
                    self.mode = InsertionMode::InBody;
                    return;
                }
                "html" => {
                    self.mode = if self.head_element.is_none() {
                        InsertionMode::BeforeHead
                    } else {
                        InsertionMode::AfterHead
                    };
                    return;
                }
                _ if last => {
                    self.mode = InsertionMode::InBody;
                    return;
                }
                _ => {}
            }
        }
        self.mode = InsertionMode::InBody;
    }

    fn parse_error(&mut self, code: &'static str, msg: &str) {
        self.doc.record_parse_error(ParseError {
            code,
            offset: 0,
            message: msg.to_string(),
        });
    }

    fn current_node(&self) -> Option<NodeId> {
        self.open_elements.last().copied()
    }

    fn current_tag(&self) -> Option<&str> {
        let cur = self.current_node()?;
        self.doc.tag_name(cur)
    }

    fn create_element_with_attrs(&mut self, tag: &str, attrs: Vec<Attribute>) -> NodeId {
        self.doc.alloc_node(NodeData::Element {
            tag: tag.to_string(),
            attrs,
        })
    }

    fn appropriate_insertion_place(&self) -> (NodeId, Option<NodeId>) {
        let target = self.current_node().unwrap_or(0);
        if self.foster_parenting
            && matches!(self.doc.tag_name(target), Some(t) if is_foster_table_container(t))
        {
            // Find last table on stack of open elements
            if let Some(table_pos) = self
                .open_elements
                .iter()
                .rposition(|&id| self.doc.tag_name(id) == Some("table"))
            {
                let table_id = self.open_elements[table_pos];
                if let Some(parent_id) = self.doc.parent(table_id) {
                    return (parent_id, Some(table_id));
                }
                if table_pos > 0 {
                    return (self.open_elements[table_pos - 1], None);
                }
            }
            if let Some(&first) = self.open_elements.first() {
                return (first, None);
            }
        }
        (target, None)
    }

    fn insert_node_at_appropriate_place(&mut self, node_id: NodeId) {
        let (parent, before) = self.appropriate_insertion_place();
        if let Some(ref_id) = before {
            let _ = self.doc.insert_before(parent, node_id, Some(ref_id));
        } else {
            self.doc.append_child(parent, node_id);
        }
    }

    fn insert_element(&mut self, tag: &str, attrs: Vec<Attribute>) -> NodeId {
        if self.open_elements.len() >= self.limits.max_depth {
            self.budget_exceeded.get_or_insert("HTML nesting depth budget exceeded");
            self.parse_error("depth-limit", "HTML open_elements depth cap reached");
            return self.current_node().unwrap_or(0);
        }
        let id = self.create_element_with_attrs(tag, attrs);
        if id == 0 {
            self.budget_exceeded.get_or_insert("HTML node budget exceeded");
            return self.current_node().unwrap_or(0);
        }
        self.insert_node_at_appropriate_place(id);
        self.open_elements.push(id);
        id
    }

    fn insert_void_element(&mut self, tag: &str, attrs: Vec<Attribute>) -> NodeId {
        let id = self.create_element_with_attrs(tag, attrs);
        if id == 0 {
            self.budget_exceeded.get_or_insert("HTML node budget exceeded");
            return 0;
        }
        self.insert_node_at_appropriate_place(id);
        id
    }

    fn insert_text(&mut self, data: &str) {
        if data.is_empty() {
            return;
        }
        let (parent, before) = self.appropriate_insertion_place();
        let prev_sibling = match before {
            Some(ref_id) => self.doc.previous_sibling(ref_id),
            None => self.doc.last_child(parent),
        };
        if let Some(prev_id) = prev_sibling {
            if self.doc.append_text_data(prev_id, data) {
                return;
            }
        }
        let tid = self.doc.create_text_node(data);
        if let Some(ref_id) = before {
            let _ = self.doc.insert_before(parent, tid, Some(ref_id));
        } else {
            self.doc.append_child(parent, tid);
        }
    }

    fn insert_comment(&mut self, data: &str, into_doc_root: bool) {
        let cid = self.doc.create_comment(data);
        if into_doc_root {
            self.doc.append_child(0, cid);
        } else {
            self.insert_node_at_appropriate_place(cid);
        }
    }

    // ---- Scope Predicates (WHATWG §13.2.4.2) ----

    fn has_in_scope_with(&self, target: &str, extra_markers: &[&str]) -> bool {
        for &nid in self.open_elements.iter().rev() {
            let Some(tag) = self.doc.tag_name(nid) else {
                continue;
            };
            if tag == target {
                return true;
            }
            if matches!(
                tag,
                "applet"
                    | "caption"
                    | "html"
                    | "table"
                    | "td"
                    | "th"
                    | "marquee"
                    | "object"
                    | "template"
            ) || extra_markers.contains(&tag)
            {
                return false;
            }
        }
        false
    }

    fn in_scope(&self, target: &str) -> bool {
        self.has_in_scope_with(target, &[])
    }

    fn in_button_scope(&self, target: &str) -> bool {
        self.has_in_scope_with(target, &["button"])
    }

    fn in_list_item_scope(&self, target: &str) -> bool {
        self.has_in_scope_with(target, &["ol", "ul"])
    }

    fn in_table_scope(&self, target: &str) -> bool {
        for &nid in self.open_elements.iter().rev() {
            let Some(tag) = self.doc.tag_name(nid) else {
                continue;
            };
            if tag == target {
                return true;
            }
            if matches!(tag, "html" | "table" | "template") {
                return false;
            }
        }
        false
    }

    fn generate_implied_end_tags(&mut self, except: Option<&str>) {
        while let Some(tag) = self.current_tag() {
            if Some(tag) != except && is_implied_end_tag(tag) {
                self.open_elements.pop();
            } else {
                break;
            }
        }
    }

    fn pop_until(&mut self, tag: &str) {
        while let Some(nid) = self.open_elements.pop() {
            if self.doc.tag_name(nid) == Some(tag) {
                break;
            }
        }
    }

    fn pop_until_any(&mut self, tags: &[&str]) {
        while let Some(nid) = self.open_elements.pop() {
            if let Some(t) = self.doc.tag_name(nid) {
                if tags.contains(&t) {
                    break;
                }
            }
        }
    }

    fn close_p_element(&mut self) {
        self.generate_implied_end_tags(Some("p"));
        if self.current_tag() != Some("p") {
            self.parse_error("unexpected-end-tag", "Unclosed elements inside <p>");
        }
        self.pop_until("p");
    }

    fn close_p_if_in_button_scope(&mut self) {
        if self.in_button_scope("p") {
            self.close_p_element();
        }
    }

    // ---- Active Formatting Elements & Adoption Agency (WHATWG §13.2.6.4.7) ----

    fn push_active_formatting(&mut self, node_id: NodeId, tag: &str, attrs: Vec<Attribute>) {
        let mut match_count = 0usize;
        let mut earliest_idx = None;
        for (i, entry) in self.active_formatting.iter().enumerate().rev() {
            match entry {
                FormattingEntry::Marker => break,
                FormattingEntry::Element {
                    tag: etag,
                    attrs: eattrs,
                    ..
                } => {
                    if etag == tag && eattrs == &attrs {
                        match_count += 1;
                        earliest_idx = Some(i);
                    }
                }
            }
        }
        if match_count >= 3 {
            if let Some(idx) = earliest_idx {
                self.active_formatting.remove(idx);
            }
        }
        self.active_formatting.push(FormattingEntry::Element {
            node_id,
            tag: tag.to_string(),
            attrs,
        });
    }

    fn clear_active_formatting_to_marker(&mut self) {
        while let Some(entry) = self.active_formatting.pop() {
            if matches!(entry, FormattingEntry::Marker) {
                break;
            }
        }
    }

    fn reconstruct_active_formatting_elements(&mut self) {
        if self.active_formatting.is_empty() {
            return;
        }
        if matches!(self.active_formatting.last(), Some(FormattingEntry::Marker)) {
            return;
        }
        if let Some(FormattingEntry::Element { node_id, .. }) = self.active_formatting.last() {
            if self.open_elements.contains(node_id) {
                return;
            }
        }

        let mut entry_idx = self.active_formatting.len() - 1;
        loop {
            if entry_idx == 0 {
                break;
            }
            entry_idx -= 1;
            match &self.active_formatting[entry_idx] {
                FormattingEntry::Marker => {
                    entry_idx += 1;
                    break;
                }
                FormattingEntry::Element { node_id, .. } => {
                    if self.open_elements.contains(node_id) {
                        entry_idx += 1;
                        break;
                    }
                }
            }
        }

        while entry_idx < self.active_formatting.len() {
            let (tag, attrs) = match &self.active_formatting[entry_idx] {
                FormattingEntry::Element { tag, attrs, .. } => (tag.clone(), attrs.clone()),
                FormattingEntry::Marker => {
                    entry_idx += 1;
                    continue;
                }
            };
            let new_id = self.insert_element(&tag, attrs.clone());
            self.active_formatting[entry_idx] = FormattingEntry::Element {
                node_id: new_id,
                tag,
                attrs,
            };
            entry_idx += 1;
        }
    }

    fn run_adoption_agency(&mut self, subject: &str) {
        if self.current_tag() == Some(subject)
            && !self
                .active_formatting
                .iter()
                .any(|e| matches!(e, FormattingEntry::Element { node_id, .. } if Some(*node_id) == self.current_node()))
        {
            self.open_elements.pop();
            return;
        }

        for _outer in 0..8 {
            // 1. Find formatting element after last marker matching subject
            let Some(fmt_idx) = self.active_formatting.iter().enumerate().rev().find_map(|(i, e)| {
                match e {
                    FormattingEntry::Marker => None,
                    FormattingEntry::Element { tag, .. } if tag == subject => Some(i),
                    _ => None,
                }
            }) else {
                // Any other end tag fallback
                self.close_any_other_end_tag(subject);
                return;
            };
            // Ensure no marker lies AFTER fmt_idx
            if self.active_formatting[fmt_idx + 1..]
                .iter()
                .any(|e| matches!(e, FormattingEntry::Marker))
            {
                self.close_any_other_end_tag(subject);
                return;
            }

            let (fmt_node, fmt_tag, fmt_attrs) = match &self.active_formatting[fmt_idx] {
                FormattingEntry::Element {
                    node_id,
                    tag,
                    attrs,
                } => (*node_id, tag.clone(), attrs.clone()),
                FormattingEntry::Marker => return,
            };

            let Some(fmt_stack_pos) = self.open_elements.iter().position(|&id| id == fmt_node) else {
                self.parse_error("adoption-agency", "Formatting element not on open stack");
                self.active_formatting.remove(fmt_idx);
                return;
            };

            if !self.in_scope(&fmt_tag) {
                self.parse_error("adoption-agency", "Formatting element not in scope");
                return;
            }

            if Some(fmt_node) != self.current_node() {
                self.parse_error("adoption-agency", "Misnested formatting end tag recovered");
            }

            // 5. Find furthest block (first special element below fmt_stack_pos)
            let furthest_pos = ((fmt_stack_pos + 1)..self.open_elements.len()).find(|&pos| {
                let id = self.open_elements[pos];
                self.doc
                    .tag_name(id)
                    .map(is_special_tag)
                    .unwrap_or(false)
            });

            let Some(furthest_stack_pos) = furthest_pos else {
                while self.open_elements.len() > fmt_stack_pos {
                    self.open_elements.pop();
                }
                self.active_formatting.remove(fmt_idx);
                return;
            };

            let furthest_block = self.open_elements[furthest_stack_pos];
            let common_ancestor = fmt_stack_pos
                .checked_sub(1)
                .and_then(|p| self.open_elements.get(p).copied())
                .unwrap_or(0);

            let mut bookmark = fmt_idx;
            let mut node_pos = furthest_stack_pos;
            let mut last_node = furthest_block;

            for inner in 1.. {
                node_pos -= 1;
                if node_pos == fmt_stack_pos {
                    break;
                }
                let mut node = self.open_elements[node_pos];
                let node_fmt_idx = self.active_formatting.iter().position(|e| {
                    matches!(e, FormattingEntry::Element { node_id, .. } if *node_id == node)
                });
                let Some(mut n_fmt_idx) = node_fmt_idx else {
                    self.open_elements.remove(node_pos);
                    if node_pos < furthest_stack_pos {
                        // stack shifted left
                    }
                    continue;
                };
                if inner > 3 {
                    self.active_formatting.remove(n_fmt_idx);
                    if n_fmt_idx < bookmark {
                        bookmark = bookmark.saturating_sub(1);
                    }
                    self.open_elements.remove(node_pos);
                    continue;
                }

                let (n_tag, n_attrs) = match &self.active_formatting[n_fmt_idx] {
                    FormattingEntry::Element { tag, attrs, .. } => (tag.clone(), attrs.clone()),
                    FormattingEntry::Marker => continue,
                };
                let replacement = self.create_element_with_attrs(&n_tag, n_attrs.clone());
                self.active_formatting[n_fmt_idx] = FormattingEntry::Element {
                    node_id: replacement,
                    tag: n_tag,
                    attrs: n_attrs,
                };
                self.open_elements[node_pos] = replacement;
                node = replacement;

                if last_node == furthest_block {
                    bookmark = n_fmt_idx + 1;
                }
                let _ = self.doc.try_append_child(node, last_node);
                last_node = node;
                let _ = &mut n_fmt_idx;
            }

            // Re-parent last_node into common_ancestor
            if self
                .doc
                .tag_name(common_ancestor)
                .map(is_foster_table_container)
                .unwrap_or(false)
            {
                let old_foster = self.foster_parenting;
                self.foster_parenting = true;
                self.insert_node_at_appropriate_place(last_node);
                self.foster_parenting = old_foster;
            } else {
                let _ = self.doc.try_append_child(common_ancestor, last_node);
            }

            let new_fmt = self.create_element_with_attrs(&fmt_tag, fmt_attrs.clone());
            let move_children = self.doc.children(furthest_block).to_vec();
            for child in move_children {
                let _ = self.doc.try_append_child(new_fmt, child);
            }
            let _ = self.doc.try_append_child(furthest_block, new_fmt);

            // Remove old fmt_node entry from active formatting & open_elements (subject tag is now closed)
            self.active_formatting.remove(fmt_idx);
            let _ = bookmark;
            if let Some(pos) = self.open_elements.iter().position(|&id| id == fmt_node) {
                self.open_elements.remove(pos);
            }
        }
    }

    fn close_any_other_end_tag(&mut self, name: &str) {
        for idx in (0..self.open_elements.len()).rev() {
            let nid = self.open_elements[idx];
            if self.doc.tag_name(nid) == Some(name) {
                self.generate_implied_end_tags(Some(name));
                if self.current_tag() != Some(name) {
                    self.parse_error("unexpected-end-tag", "Mismatched end tag closed ancestor");
                }
                self.open_elements.truncate(idx);
                return;
            }
            if self.doc.tag_name(nid).map(is_special_tag).unwrap_or(false) {
                self.parse_error("unexpected-end-tag", "End tag blocked by special element");
                return;
            }
        }
    }

    // ---- Main Execution Loop ----

    pub fn run_checked(mut self) -> Result<Document, &'static str> {
        loop {
            let token = self.tokenizer.next_token();
            let is_eof = matches!(token, Token::Eof);
            self.tokens_processed = self.tokens_processed.saturating_add(1);
            if !is_eof && self.tokens_processed > self.limits.max_tokens {
                self.budget_exceeded.get_or_insert("HTML token budget exceeded");
                break;
            }
            self.process_token(token);
            if is_eof {
                break;
            }
        }
        let tok_errs = core::mem::take(&mut self.tokenizer.errors);
        for err in tok_errs {
            self.doc.record_parse_error(err);
        }
        if let Some(ref _ctx) = self.fragment_context {
            if let Some(root_html) = self.open_elements.first().copied() {
                let kids = self.doc.children(root_html).to_vec();
                let _ = self.doc.remove(root_html);
                for cid in kids {
                    self.doc.append_child(0, cid);
                }
            }
        }
        if let Some(reason) = self.budget_exceeded {
            return Err(reason);
        }
        if self.doc.limit_hit {
            return Err("HTML DOM memory limit reached");
        }
        Ok(self.doc)
    }

    pub fn run(mut self) -> Document {
        loop {
            let token = self.tokenizer.next_token();
            let is_eof = matches!(token, Token::Eof);
            self.tokens_processed = self.tokens_processed.saturating_add(1);
            if !is_eof && self.tokens_processed > self.limits.max_tokens {
                self.budget_exceeded.get_or_insert("HTML token budget exceeded");
                break;
            }
            self.process_token(token);
            if is_eof {
                break;
            }
        }
        // Drain tokenizer parse errors into Document.parse_errors & Document.errors
        let tok_errs = core::mem::take(&mut self.tokenizer.errors);
        for err in tok_errs {
            self.doc.record_parse_error(err);
        }
        if let Some(ref _ctx) = self.fragment_context {
            // Promote children of synthetic <html> element directly under Document root (0)
            if let Some(root_html) = self.open_elements.first().copied() {
                let kids = self.doc.children(root_html).to_vec();
                let _ = self.doc.remove(root_html);
                for cid in kids {
                    self.doc.append_child(0, cid);
                }
            }
        }
        self.doc
    }

    fn enter_raw_text_mode(&mut self, tag: &str, attrs: Vec<Attribute>, tok_state: TokenizerState) {
        self.insert_element(tag, attrs);
        let expected: &'static str = match tag {
            "title" => "title",
            "textarea" => "textarea",
            "style" => "style",
            "xmp" => "xmp",
            "iframe" => "iframe",
            "noembed" => "noembed",
            "noframes" => "noframes",
            "noscript" => "noscript",
            "script" => "script",
            _ => "",
        };
        self.tokenizer.set_state_for_raw_element(tok_state, expected);
        self.original_mode = self.mode;
        self.mode = InsertionMode::Text;
    }

    fn process_token(&mut self, token: Token) {
        match self.mode {
            InsertionMode::Initial => self.handle_initial(token),
            InsertionMode::BeforeHtml => self.handle_before_html(token),
            InsertionMode::BeforeHead => self.handle_before_head(token),
            InsertionMode::InHead => self.handle_in_head(token),
            InsertionMode::AfterHead => self.handle_after_head(token),
            InsertionMode::InBody => self.handle_in_body(token),
            InsertionMode::Text => self.handle_text(token),
            InsertionMode::InTable => self.handle_in_table(token),
            InsertionMode::InTableBody => self.handle_in_table_body(token),
            InsertionMode::InRow => self.handle_in_row(token),
            InsertionMode::InCell => self.handle_in_cell(token),
            InsertionMode::InCaption => self.handle_in_caption(token),
            InsertionMode::AfterBody => self.handle_after_body(token),
            InsertionMode::AfterAfterBody => self.handle_after_after_body(token),
        }
    }

    fn handle_initial(&mut self, token: Token) {
        match token {
            Token::Text(ref s) if is_whitespace_only(s) => {}
            Token::Comment(c) => self.insert_comment(&c, true),
            Token::Doctype {
                name,
                public_id,
                system_id,
                force_quirks,
            } => {
                let dname = name.clone().unwrap_or_default();
                let d_id = self.doc.create_doctype(&dname);
                self.doc.append_child(0, d_id);
                self.doc.quirks_mode = determine_quirks_mode(
                    name.as_deref(),
                    public_id.as_deref(),
                    system_id.as_deref(),
                    force_quirks,
                );
                self.doc.doctype_info = Some(DoctypeInfo {
                    name: dname,
                    public_id: public_id.unwrap_or_default(),
                    system_id: system_id.unwrap_or_default(),
                    force_quirks,
                });
                self.mode = InsertionMode::BeforeHtml;
            }
            other => {
                self.parse_error("expected-doctype-but-got-something-else", "Missing DOCTYPE; entering quirks mode");
                self.doc.quirks_mode = QuirksMode::Quirks;
                self.mode = InsertionMode::BeforeHtml;
                self.process_token(other);
            }
        }
    }

    fn handle_before_html(&mut self, token: Token) {
        match token {
            Token::Doctype { .. } => self.parse_error("unexpected-doctype", "Ignored DOCTYPE in BeforeHtml"),
            Token::Comment(c) => self.insert_comment(&c, true),
            Token::Text(ref s) if is_whitespace_only(s) => {}
            Token::StartTag { name, attrs, .. } if name == "html" => {
                let hid = self.create_element_with_attrs("html", attrs);
                self.doc.append_child(0, hid);
                self.open_elements.push(hid);
                self.mode = InsertionMode::BeforeHead;
            }
            Token::EndTag { ref name } if !matches!(name.as_str(), "head" | "body" | "html" | "br") => {
                self.parse_error("unexpected-end-tag", "Ignored end tag in BeforeHtml");
            }
            other => {
                let hid = self.doc.create_element("html");
                self.doc.append_child(0, hid);
                self.open_elements.push(hid);
                self.mode = InsertionMode::BeforeHead;
                self.process_token(other);
            }
        }
    }

    fn handle_before_head(&mut self, token: Token) {
        match token {
            Token::Text(ref s) if is_whitespace_only(s) => {}
            Token::Comment(c) => self.insert_comment(&c, false),
            Token::Doctype { .. } => self.parse_error("unexpected-doctype", "Ignored DOCTYPE in BeforeHead"),
            Token::StartTag { name, attrs, .. } if name == "html" => self.handle_in_body(Token::StartTag {
                name,
                attrs,
                self_closing: false,
            }),
            Token::StartTag { name, attrs, .. } if name == "head" => {
                let hid = self.insert_element("head", attrs);
                self.head_element = Some(hid);
                self.mode = InsertionMode::InHead;
            }
            Token::EndTag { ref name } if !matches!(name.as_str(), "head" | "body" | "html" | "br") => {
                self.parse_error("unexpected-end-tag", "Ignored end tag in BeforeHead");
            }
            other => {
                let hid = self.insert_element("head", Vec::new());
                self.head_element = Some(hid);
                self.mode = InsertionMode::InHead;
                self.process_token(other);
            }
        }
    }

    fn handle_in_head(&mut self, token: Token) {
        match token {
            Token::Text(ref s) if is_whitespace_only(s) => self.insert_text(s),
            Token::Comment(c) => self.insert_comment(&c, false),
            Token::Doctype { .. } => self.parse_error("unexpected-doctype", "Ignored DOCTYPE in InHead"),
            Token::StartTag { name, attrs, .. } if name == "html" => {
                self.handle_in_body(Token::StartTag {
                    name,
                    attrs,
                    self_closing: false,
                });
            }
            Token::StartTag {
                ref name,
                attrs,
                ..
            } if matches!(name.as_str(), "base" | "basefont" | "bgsound" | "link" | "meta") => {
                let tag = name.clone();
                self.insert_void_element(&tag, attrs);
            }
            Token::StartTag { name, attrs, .. } if name == "title" => {
                self.enter_raw_text_mode("title", attrs, TokenizerState::Rcdata);
            }
            Token::StartTag {
                ref name,
                attrs,
                ..
            } if matches!(name.as_str(), "noframes" | "style" | "noscript") => {
                let tag = name.clone();
                self.enter_raw_text_mode(&tag, attrs, TokenizerState::Rawtext);
            }
            Token::StartTag { name, attrs, .. } if name == "script" => {
                self.enter_raw_text_mode("script", attrs, TokenizerState::ScriptData);
            }
            Token::EndTag { ref name } if name == "head" => {
                self.open_elements.pop();
                self.mode = InsertionMode::AfterHead;
            }
            Token::StartTag { ref name, .. } if name == "head" => {
                self.parse_error("unexpected-start-tag", "Duplicate <head> ignored");
            }
            Token::EndTag { ref name } if !matches!(name.as_str(), "body" | "html" | "br") => {
                self.parse_error("unexpected-end-tag", "Ignored end tag in InHead");
            }
            other => {
                self.open_elements.pop();
                self.mode = InsertionMode::AfterHead;
                self.process_token(other);
            }
        }
    }

    fn handle_after_head(&mut self, token: Token) {
        match token {
            Token::Text(ref s) if is_whitespace_only(s) => self.insert_text(s),
            Token::Comment(c) => self.insert_comment(&c, false),
            Token::Doctype { .. } => self.parse_error("unexpected-doctype", "Ignored DOCTYPE in AfterHead"),
            Token::StartTag { name, attrs, .. } if name == "html" => {
                self.handle_in_body(Token::StartTag {
                    name,
                    attrs,
                    self_closing: false,
                });
            }
            Token::StartTag { name, attrs, .. } if name == "body" => {
                self.insert_element("body", attrs);
                self.frameset_ok = false;
                self.mode = InsertionMode::InBody;
            }
            Token::StartTag { name, attrs, .. } if name == "frameset" => {
                self.insert_element("frameset", attrs);
                self.mode = InsertionMode::InBody;
            }
            Token::StartTag { ref name, .. }
                if matches!(
                    name.as_str(),
                    "base" | "basefont" | "bgsound" | "link" | "meta" | "noframes" | "script" | "style" | "title"
                ) =>
            {
                self.parse_error("unexpected-start-tag", "Head-only element found after <head>");
                if let Some(hid) = self.head_element {
                    self.open_elements.push(hid);
                    self.handle_in_head(token);
                    self.open_elements.retain(|&id| id != hid);
                }
            }
            Token::EndTag { ref name } if !matches!(name.as_str(), "body" | "html" | "br") => {
                self.parse_error("unexpected-end-tag", "Ignored end tag in AfterHead");
            }
            other => {
                self.insert_element("body", Vec::new());
                self.mode = InsertionMode::InBody;
                self.process_token(other);
            }
        }
    }

    fn handle_text(&mut self, token: Token) {
        match token {
            Token::Text(mut s) => {
                if self.ignore_next_newline && s.starts_with('\n') {
                    s.remove(0);
                }
                self.ignore_next_newline = false;
                self.insert_text(&s);
            }
            Token::Eof => {
                self.parse_error("eof-in-text", "Unexpected EOF inside raw text element");
                self.open_elements.pop();
                self.mode = self.original_mode;
                self.process_token(Token::Eof);
            }
            Token::EndTag { .. } => {
                self.ignore_next_newline = false;
                self.open_elements.pop();
                self.mode = self.original_mode;
            }
            _ => {}
        }
    }

    fn handle_in_body(&mut self, token: Token) {
        match token {
            Token::Text(mut s) => {
                if self.ignore_next_newline {
                    self.ignore_next_newline = false;
                    if s.starts_with('\n') {
                        s.remove(0);
                    }
                }
                self.reconstruct_active_formatting_elements();
                if !is_whitespace_only(&s) {
                    self.frameset_ok = false;
                }
                self.insert_text(&s);
            }
            Token::Comment(c) => self.insert_comment(&c, false),
            Token::Doctype { .. } => self.parse_error("unexpected-doctype", "Ignored DOCTYPE in body"),
            Token::Eof => {
                if let Some(ref _ctx) = self.fragment_context {
                    return;
                }
                let stray_open = self.open_elements.iter().any(|&id| {
                    !matches!(
                        self.doc.tag_name(id),
                        Some("dd" | "dt" | "li" | "optgroup" | "option" | "p" | "rb" | "rp" | "rt" | "rtc" | "tbody" | "td" | "tfoot" | "th" | "thead" | "tr" | "body" | "html")
                    )
                });
                if stray_open {
                    self.parse_error("eof-with-unclosed-elements", "Unclosed elements at EOF");
                }
            }
            Token::StartTag {
                name,
                attrs,
                self_closing,
            } => self.handle_in_body_start_tag(name, attrs, self_closing),
            Token::EndTag { name } => self.handle_in_body_end_tag(name),
        }
    }

    fn handle_in_body_start_tag(&mut self, name: String, attrs: Vec<Attribute>, self_closing: bool) {
        match name.as_str() {
            "html" => {
                self.parse_error("unexpected-start-tag", "Duplicate <html> merged attrs");
                if let Some(&hid) = self.open_elements.first() {
                    for a in attrs {
                        if !self.doc.has_attr(hid, &a.name) {
                            self.doc.set_attr(hid, &a.name, &a.value);
                        }
                    }
                }
            }
            "base" | "basefont" | "bgsound" | "link" | "meta" | "noframes" | "script" | "style" | "title" => {
                self.handle_in_head(Token::StartTag {
                    name,
                    attrs,
                    self_closing,
                });
            }
            "body" => {
                self.parse_error("unexpected-start-tag", "Duplicate <body> merged attrs");
                if let Some(&bid) = self.open_elements.get(1) {
                    if self.doc.tag_name(bid) == Some("body") {
                        for a in attrs {
                            if !self.doc.has_attr(bid, &a.name) {
                                self.doc.set_attr(bid, &a.name, &a.value);
                            }
                        }
                    }
                }
            }
            "address" | "article" | "aside" | "blockquote" | "center" | "details" | "dialog"
            | "dir" | "div" | "dl" | "fieldset" | "figcaption" | "figure" | "footer"
            | "header" | "hgroup" | "main" | "menu" | "nav" | "ol" | "p" | "section"
            | "summary" | "ul" => {
                self.close_p_if_in_button_scope();
                self.insert_element(&name, attrs);
            }
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                self.close_p_if_in_button_scope();
                if self.current_tag().map(is_heading_tag).unwrap_or(false) {
                    self.parse_error("nested-heading", "Closing previous heading");
                    self.open_elements.pop();
                }
                self.insert_element(&name, attrs);
            }
            "pre" | "listing" => {
                self.close_p_if_in_button_scope();
                self.insert_element(&name, attrs);
                self.ignore_next_newline = true;
                self.frameset_ok = false;
            }
            "form" => {
                if self.form_element.is_some() {
                    self.parse_error("nested-form", "Ignoring nested <form>");
                } else {
                    self.close_p_if_in_button_scope();
                    let fid = self.insert_element("form", attrs);
                    self.form_element = Some(fid);
                }
            }
            "li" => {
                self.frameset_ok = false;
                for idx in (0..self.open_elements.len()).rev() {
                    let nid = self.open_elements[idx];
                    let t = self.doc.tag_name(nid).unwrap_or("");
                    if t == "li" {
                        self.generate_implied_end_tags(Some("li"));
                        if self.current_tag() != Some("li") {
                            self.parse_error("unexpected-start-tag", "Implicitly closing <li>");
                        }
                        self.pop_until("li");
                        break;
                    }
                    if is_special_tag(t) && !matches!(t, "address" | "div" | "p") {
                        break;
                    }
                }
                self.close_p_if_in_button_scope();
                self.insert_element("li", attrs);
            }
            "dd" | "dt" => {
                self.frameset_ok = false;
                for idx in (0..self.open_elements.len()).rev() {
                    let nid = self.open_elements[idx];
                    let t = self.doc.tag_name(nid).unwrap_or("");
                    if t == "dd" || t == "dt" {
                        let target = if t == "dd" { "dd" } else { "dt" };
                        self.generate_implied_end_tags(Some(target));
                        self.pop_until(target);
                        break;
                    }
                    if is_special_tag(t) && !matches!(t, "address" | "div" | "p") {
                        break;
                    }
                }
                self.close_p_if_in_button_scope();
                self.insert_element(&name, attrs);
            }
            "plaintext" => {
                self.close_p_if_in_button_scope();
                self.insert_element("plaintext", attrs);
                self.tokenizer
                    .set_state_for_raw_element(TokenizerState::Plaintext, "");
            }
            "button" => {
                if self.in_scope("button") {
                    self.parse_error("nested-button", "Closing open <button>");
                    self.generate_implied_end_tags(None);
                    self.pop_until("button");
                }
                self.reconstruct_active_formatting_elements();
                self.insert_element("button", attrs);
                self.frameset_ok = false;
            }
            "a" => {
                // If an active 'a' exists after last marker, close via adoption agency
                let has_active_a = self.active_formatting.iter().rev().any(|e| match e {
                    FormattingEntry::Marker => false,
                    FormattingEntry::Element { tag, .. } => tag == "a",
                });
                if has_active_a {
                    self.parse_error("unexpected-start-tag", "Nested <a> triggers adoption agency");
                    self.run_adoption_agency("a");
                    self.active_formatting
                        .retain(|e| !matches!(e, FormattingEntry::Element { tag, .. } if tag == "a"));
                    self.open_elements
                        .retain(|&id| self.doc.tag_name(id) != Some("a"));
                }
                self.reconstruct_active_formatting_elements();
                let aid = self.insert_element("a", attrs.clone());
                self.push_active_formatting(aid, "a", attrs);
            }
            t if is_formatting_tag(t) => {
                self.reconstruct_active_formatting_elements();
                let fid = self.insert_element(t, attrs.clone());
                self.push_active_formatting(fid, t, attrs);
            }
            "nobr" => {
                self.reconstruct_active_formatting_elements();
                if self.in_scope("nobr") {
                    self.parse_error("unexpected-start-tag", "Nested <nobr>");
                    self.run_adoption_agency("nobr");
                    self.reconstruct_active_formatting_elements();
                }
                let nid = self.insert_element("nobr", attrs.clone());
                self.push_active_formatting(nid, "nobr", attrs);
            }
            "table" => {
                if self.doc.quirks_mode != QuirksMode::Quirks {
                    self.close_p_if_in_button_scope();
                }
                self.insert_element("table", attrs);
                self.frameset_ok = false;
                self.mode = InsertionMode::InTable;
            }
            "hr" => {
                self.close_p_if_in_button_scope();
                self.insert_void_element("hr", attrs);
                self.frameset_ok = false;
            }
            "textarea" => {
                self.ignore_next_newline = true;
                self.frameset_ok = false;
                self.enter_raw_text_mode("textarea", attrs, TokenizerState::Rcdata);
            }
            "xmp" => {
                self.close_p_if_in_button_scope();
                self.reconstruct_active_formatting_elements();
                self.frameset_ok = false;
                self.enter_raw_text_mode("xmp", attrs, TokenizerState::Rawtext);
            }
            "iframe" => {
                self.frameset_ok = false;
                self.enter_raw_text_mode("iframe", attrs, TokenizerState::Rawtext);
            }
            "noembed" | "noscript" => {
                self.enter_raw_text_mode(&name, attrs, TokenizerState::Rawtext);
            }
            t if is_void_element(t) => {
                self.reconstruct_active_formatting_elements();
                self.insert_void_element(t, attrs);
                self.frameset_ok = false;
            }
            _ => {
                self.reconstruct_active_formatting_elements();
                self.insert_element(&name, attrs);
            }
        }
    }

    fn handle_in_body_end_tag(&mut self, name: String) {
        match name.as_str() {
            "body" => {
                if !self.in_scope("body") {
                    self.parse_error("unexpected-end-tag", "</body> without open body");
                } else {
                    self.mode = InsertionMode::AfterBody;
                }
            }
            "html" => {
                if !self.in_scope("body") {
                    self.parse_error("unexpected-end-tag", "</html> without body scope");
                } else {
                    self.mode = InsertionMode::AfterBody;
                    self.process_token(Token::EndTag { name });
                }
            }
            "address" | "article" | "aside" | "blockquote" | "button" | "center" | "details"
            | "dialog" | "dir" | "div" | "dl" | "fieldset" | "figcaption" | "figure" | "footer"
            | "header" | "hgroup" | "listing" | "main" | "menu" | "nav" | "ol" | "pre"
            | "section" | "summary" | "ul" => {
                if !self.in_scope(&name) {
                    self.parse_error("unexpected-end-tag", "Stray block end tag");
                } else {
                    self.generate_implied_end_tags(None);
                    if self.current_tag() != Some(name.as_str()) {
                        self.parse_error("unexpected-end-tag", "Mismatched closing tag");
                    }
                    self.pop_until(&name);
                }
            }
            "form" => {
                let node = self.form_element.take();
                if let Some(fid) = node {
                    self.generate_implied_end_tags(None);
                    if self.current_node() != Some(fid) {
                        self.parse_error("unexpected-end-tag", "Mismatched </form>");
                    }
                    self.open_elements.retain(|&id| id != fid);
                } else {
                    self.parse_error("unexpected-end-tag", "Stray </form>");
                }
            }
            "p" => {
                if !self.in_button_scope("p") {
                    self.parse_error("unexpected-end-tag", "Stray </p>; synthesizing empty <p>");
                    self.insert_element("p", Vec::new());
                }
                self.close_p_element();
            }
            "li" => {
                if !self.in_list_item_scope("li") {
                    self.parse_error("unexpected-end-tag", "Stray </li>");
                } else {
                    self.generate_implied_end_tags(Some("li"));
                    self.pop_until("li");
                }
            }
            "dd" | "dt" => {
                if !self.in_scope(&name) {
                    self.parse_error("unexpected-end-tag", "Stray </dd> or </dt>");
                } else {
                    self.generate_implied_end_tags(Some(&name));
                    self.pop_until(&name);
                }
            }
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                let any_h = ["h1", "h2", "h3", "h4", "h5", "h6"]
                    .iter()
                    .any(|h| self.in_scope(h));
                if !any_h {
                    self.parse_error("unexpected-end-tag", "Stray heading end tag");
                } else {
                    self.generate_implied_end_tags(None);
                    self.pop_until_any(&["h1", "h2", "h3", "h4", "h5", "h6"]);
                }
            }
            t if is_formatting_tag(t) => {
                self.run_adoption_agency(t);
            }
            "br" => {
                self.parse_error("unexpected-end-tag", "</br> treated as <br>");
                self.reconstruct_active_formatting_elements();
                self.insert_void_element("br", Vec::new());
            }
            other => {
                self.close_any_other_end_tag(other);
            }
        }
    }

    // ---- Table Modes (InTable, InTableBody, InRow, InCell, InCaption) ----

    fn clear_stack_to_table_context(&mut self) {
        while let Some(tag) = self.current_tag() {
            if matches!(tag, "table" | "template" | "html") {
                break;
            }
            self.open_elements.pop();
        }
    }

    fn clear_stack_to_table_body_context(&mut self) {
        while let Some(tag) = self.current_tag() {
            if matches!(tag, "tbody" | "tfoot" | "thead" | "template" | "html") {
                break;
            }
            self.open_elements.pop();
        }
    }

    fn clear_stack_to_table_row_context(&mut self) {
        while let Some(tag) = self.current_tag() {
            if matches!(tag, "tr" | "template" | "html") {
                break;
            }
            self.open_elements.pop();
        }
    }

    fn handle_in_table(&mut self, token: Token) {
        match token {
            Token::Text(ref s) if is_whitespace_only(s) => {
                self.pending_table_chars.push_str(s);
            }
            Token::Comment(c) => self.insert_comment(&c, false),
            Token::Doctype { .. } => self.parse_error("unexpected-doctype", "Ignored DOCTYPE in table"),
            Token::StartTag { ref name, .. } if name == "caption" => {
                self.clear_stack_to_table_context();
                self.active_formatting.push(FormattingEntry::Marker);
                let Token::StartTag { name, attrs, .. } = token else { unreachable!() };
                self.insert_element(&name, attrs);
                self.mode = InsertionMode::InCaption;
            }
            Token::StartTag { ref name, .. } if matches!(name.as_str(), "tbody" | "tfoot" | "thead") => {
                self.clear_stack_to_table_context();
                let Token::StartTag { name, attrs, .. } = token else { unreachable!() };
                self.insert_element(&name, attrs);
                self.mode = InsertionMode::InTableBody;
            }
            Token::StartTag { ref name, .. } if matches!(name.as_str(), "td" | "th" | "tr") => {
                self.clear_stack_to_table_context();
                self.insert_element("tbody", Vec::new());
                self.mode = InsertionMode::InTableBody;
                self.process_token(token);
            }
            Token::StartTag { ref name, .. } if name == "table" => {
                self.parse_error("unexpected-start-tag", "Nested <table> closes previous");
                if self.in_table_scope("table") {
                    self.pop_until("table");
                    self.reset_insertion_mode();
                    self.process_token(token);
                }
            }
            Token::EndTag { ref name } if name == "table" => {
                if !self.in_table_scope("table") {
                    self.parse_error("unexpected-end-tag", "Stray </table>");
                } else {
                    self.pop_until("table");
                    self.reset_insertion_mode();
                }
            }
            Token::StartTag { ref name, .. } if matches!(name.as_str(), "style" | "script") => {
                self.handle_in_head(token);
            }
            Token::Eof => self.handle_in_body(token),
            other => {
                self.parse_error("foster-parenting", "Non-table token foster-parented out of table");
                self.foster_parenting = true;
                self.handle_in_body(other);
                self.foster_parenting = false;
            }
        }
    }

    fn handle_in_table_body(&mut self, token: Token) {
        match token {
            Token::StartTag { name, attrs, .. } if name == "tr" => {
                self.clear_stack_to_table_body_context();
                self.insert_element("tr", attrs);
                self.mode = InsertionMode::InRow;
            }
            Token::StartTag { ref name, .. } if matches!(name.as_str(), "th" | "td") => {
                self.parse_error("unexpected-start-tag", "Implicit <tr> inserted before cell");
                self.clear_stack_to_table_body_context();
                self.insert_element("tr", Vec::new());
                self.mode = InsertionMode::InRow;
                self.process_token(token);
            }
            Token::EndTag { ref name } if matches!(name.as_str(), "tbody" | "tfoot" | "thead") => {
                if !self.in_table_scope(name) {
                    self.parse_error("unexpected-end-tag", "Stray table section end tag");
                } else {
                    self.clear_stack_to_table_body_context();
                    self.open_elements.pop();
                    self.mode = InsertionMode::InTable;
                }
            }
            Token::StartTag { ref name, .. } if matches!(name.as_str(), "caption" | "tbody" | "tfoot" | "thead") => {
                if !self.in_table_scope("tbody")
                    && !self.in_table_scope("thead")
                    && !self.in_table_scope("tfoot")
                {
                    self.parse_error("unexpected-start-tag", "Ignored table section start");
                } else {
                    self.clear_stack_to_table_body_context();
                    self.open_elements.pop();
                    self.mode = InsertionMode::InTable;
                    self.process_token(token);
                }
            }
            Token::EndTag { ref name } if name == "table" => {
                self.clear_stack_to_table_body_context();
                self.open_elements.pop();
                self.mode = InsertionMode::InTable;
                self.process_token(token);
            }
            other => self.handle_in_table(other),
        }
    }

    fn handle_in_row(&mut self, token: Token) {
        match token {
            Token::StartTag { name, attrs, .. } if matches!(name.as_str(), "th" | "td") => {
                self.clear_stack_to_table_row_context();
                self.insert_element(&name, attrs);
                self.mode = InsertionMode::InCell;
                self.active_formatting.push(FormattingEntry::Marker);
            }
            Token::EndTag { ref name } if name == "tr" => {
                if !self.in_table_scope("tr") {
                    self.parse_error("unexpected-end-tag", "Stray </tr>");
                } else {
                    self.clear_stack_to_table_row_context();
                    self.open_elements.pop();
                    self.mode = InsertionMode::InTableBody;
                }
            }
            Token::StartTag { ref name, .. }
                if matches!(name.as_str(), "caption" | "tbody" | "tfoot" | "thead" | "tr") =>
            {
                if !self.in_table_scope("tr") {
                    self.parse_error("unexpected-start-tag", "Ignored in InRow");
                } else {
                    self.clear_stack_to_table_row_context();
                    self.open_elements.pop();
                    self.mode = InsertionMode::InTableBody;
                    self.process_token(token);
                }
            }
            Token::EndTag { ref name } if name == "table" => {
                if self.in_table_scope("tr") {
                    self.clear_stack_to_table_row_context();
                    self.open_elements.pop();
                    self.mode = InsertionMode::InTableBody;
                    self.process_token(token);
                }
            }
            Token::EndTag { ref name } if matches!(name.as_str(), "tbody" | "tfoot" | "thead") => {
                if self.in_table_scope(name) && self.in_table_scope("tr") {
                    self.clear_stack_to_table_row_context();
                    self.open_elements.pop();
                    self.mode = InsertionMode::InTableBody;
                    self.process_token(token);
                }
            }
            other => self.handle_in_table(other),
        }
    }

    fn close_cell(&mut self) {
        self.generate_implied_end_tags(None);
        if !matches!(self.current_tag(), Some("td" | "th")) {
            self.parse_error("unexpected-end-tag", "Unclosed elements inside table cell");
        }
        self.pop_until_any(&["td", "th"]);
        self.clear_active_formatting_to_marker();
        self.mode = InsertionMode::InRow;
    }

    fn handle_in_cell(&mut self, token: Token) {
        match token {
            Token::EndTag { ref name } if matches!(name.as_str(), "td" | "th") => {
                if !self.in_table_scope(name) {
                    self.parse_error("unexpected-end-tag", "Stray </td> or </th>");
                } else {
                    self.generate_implied_end_tags(None);
                    self.pop_until(name);
                    self.clear_active_formatting_to_marker();
                    self.mode = InsertionMode::InRow;
                }
            }
            Token::StartTag { ref name, .. }
                if matches!(name.as_str(), "caption" | "col" | "colgroup" | "tbody" | "td" | "tfoot" | "th" | "thead" | "tr") =>
            {
                if !self.in_table_scope("td") && !self.in_table_scope("th") {
                    self.parse_error("unexpected-start-tag", "Ignored in InCell without open cell");
                } else {
                    self.close_cell();
                    self.process_token(token);
                }
            }
            Token::EndTag { ref name } if matches!(name.as_str(), "table" | "tbody" | "tfoot" | "thead" | "tr") => {
                if !self.in_table_scope(name) {
                    self.parse_error("unexpected-end-tag", "Stray table end tag inside cell");
                } else {
                    self.close_cell();
                    self.process_token(token);
                }
            }
            other => self.handle_in_body(other),
        }
    }

    fn handle_in_caption(&mut self, token: Token) {
        match token {
            Token::EndTag { ref name } if name == "caption" => {
                if !self.in_table_scope("caption") {
                    self.parse_error("unexpected-end-tag", "Stray </caption>");
                } else {
                    self.generate_implied_end_tags(None);
                    self.pop_until("caption");
                    self.clear_active_formatting_to_marker();
                    self.mode = InsertionMode::InTable;
                }
            }
            Token::StartTag { ref name, .. }
                if matches!(name.as_str(), "caption" | "col" | "colgroup" | "tbody" | "td" | "tfoot" | "th" | "thead" | "tr") =>
            {
                if self.in_table_scope("caption") {
                    self.generate_implied_end_tags(None);
                    self.pop_until("caption");
                    self.clear_active_formatting_to_marker();
                    self.mode = InsertionMode::InTable;
                    self.process_token(token);
                }
            }
            Token::EndTag { ref name } if name == "table" => {
                if self.in_table_scope("caption") {
                    self.generate_implied_end_tags(None);
                    self.pop_until("caption");
                    self.clear_active_formatting_to_marker();
                    self.mode = InsertionMode::InTable;
                    self.process_token(token);
                }
            }
            other => self.handle_in_body(other),
        }
    }

    fn handle_after_body(&mut self, token: Token) {
        match token {
            Token::Text(ref s) if is_whitespace_only(s) => self.handle_in_body(token),
            Token::Comment(c) => {
                if let Some(&hid) = self.open_elements.first() {
                    let cid = self.doc.create_comment(&c);
                    self.doc.append_child(hid, cid);
                }
            }
            Token::EndTag { ref name } if name == "html" => {
                self.mode = InsertionMode::AfterAfterBody;
            }
            Token::Eof => {}
            other => {
                self.parse_error("unexpected-token-after-body", "Reprocessing token in InBody");
                self.mode = InsertionMode::InBody;
                self.process_token(other);
            }
        }
    }

    fn handle_after_after_body(&mut self, token: Token) {
        match token {
            Token::Comment(c) => self.insert_comment(&c, true),
            Token::Text(ref s) if is_whitespace_only(s) => self.handle_in_body(token),
            Token::Eof => {}
            other => {
                self.parse_error("unexpected-token-after-html", "Content after </html> recovered in body");
                self.mode = InsertionMode::InBody;
                self.process_token(other);
            }
        }
    }
}

pub fn parse_html(input: &str) -> Document {
    TreeBuilder::new(input).run()
}

pub fn parse_html_with_limits(input: &str, limits: HtmlParseLimits) -> Result<Document, &'static str> {
    TreeBuilder::with_limits(input, limits).run_checked()
}

pub fn parse_html_fragment(input: &str, context_tag: &str) -> Document {
    TreeBuilder::new_fragment(input, context_tag).run()
}
