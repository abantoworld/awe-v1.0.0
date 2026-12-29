#![no_std]
//! Pure no_std CSS3 Parser, Custom Variables (`--var`), Specificity Cascade & Computed Styles.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use abanto_html::{Document, NodeData, NodeId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Specificity(pub u16, pub u16, pub u16); // (id, class, type)

#[derive(Debug, Clone)]
pub struct Declaration {
    pub property: String,
    pub value: String,
    pub important: bool,
}

#[derive(Debug, Clone)]
pub struct SimpleSelector {
    pub tag: Option<String>,
    pub id: Option<String>,
    pub classes: Vec<String>,
}

impl SimpleSelector {
    pub fn specificity(&self) -> Specificity {
        Specificity(
            u16::from(self.id.is_some()),
            self.classes.len() as u16,
            u16::from(self.tag.is_some()),
        )
    }

    pub fn matches_node(&self, doc: &Document, node_id: NodeId) -> bool {
        let NodeData::Element { ref tag, ref attrs } = doc.nodes[node_id].data else {
            return false;
        };
        if let Some(ref req_tag) = self.tag {
            if req_tag != tag {
                return false;
            }
        }
        if let Some(ref req_id) = self.id {
            if attrs.iter().find(|a| a.name == "id").map(|a| a.value.as_str()) != Some(req_id.as_str()) {
                return false;
            }
        }
        if !self.classes.is_empty() {
            let class_attr = attrs.iter().find(|a| a.name == "class").map(|a| a.value.as_str()).unwrap_or("");
            for c in &self.classes {
                if !class_attr.split_ascii_whitespace().any(|tok| tok == c.as_str()) {
                    return false;
                }
            }
        }
        true
    }
}

#[derive(Debug, Clone)]
pub struct Selector {
    pub parts: Vec<SimpleSelector>, // descendant chain: ["div", ".card", "h1"]
}

impl Selector {
    pub fn specificity(&self) -> Specificity {
        let mut s = Specificity(0, 0, 0);
        for p in &self.parts {
            let ps = p.specificity();
            s.0 += ps.0;
            s.1 += ps.1;
            s.2 += ps.2;
        }
        s
    }

    pub fn matches(&self, doc: &Document, node_id: NodeId) -> bool {
        let Some(last) = self.parts.last() else { return false };
        if !last.matches_node(doc, node_id) {
            return false;
        }
        let mut idx = self.parts.len() - 1;
        let mut ancestor = doc.nodes[node_id].parent;
        while idx > 0 {
            let Some(anc_id) = ancestor else { return false };
            if self.parts[idx - 1].matches_node(doc, anc_id) {
                idx -= 1;
            }
            ancestor = doc.nodes[anc_id].parent;
        }
        true
    }
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub selectors: Vec<Selector>,
    pub declarations: Vec<Declaration>,
    pub order: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayMode {
    Block,
    Inline,
    Flex,
    Grid,
    None,
}

#[derive(Debug, Clone, Copy)]
pub struct ComputedStyle {
    pub display: DisplayMode,
    pub flex_column: bool,
    pub flex_wrap: bool,
    pub flex_grow: f32,
    pub justify_content: u8, // 0=start, 1=center, 2=end, 3=space-between, 4=space-around
    pub align_items: u8,     // 0=stretch, 1=start, 2=center, 3=end
    pub grid_cols: u8,       // parsed repeat/column count for display:grid (0 = auto)
    pub gap_px: f32,
    pub color_argb: u32,
    pub bg_argb: u32,
    pub border_argb: u32,
    pub border_width: f32,
    pub border_radius: f32,
    pub font_size_px: f32,
    pub font_weight: u16,
    pub padding: [f32; 4], // top, right, bottom, left
    pub margin: [f32; 4],
}

impl Default for ComputedStyle {
    fn default() -> Self {
        Self {
            display: DisplayMode::Block,
            flex_column: false,
            flex_wrap: false,
            flex_grow: 0.0,
            justify_content: 0,
            align_items: 0,
            grid_cols: 0,
            gap_px: 0.0,
            color_argb: 0xFF0F172A,
            bg_argb: 0x00000000,
            border_argb: 0xFFCBD5E1,
            border_width: 0.0,
            border_radius: 0.0,
            font_size_px: 14.0,
            font_weight: 400,
            padding: [0.0; 4],
            margin: [0.0; 4],
        }
    }
}

pub fn parse_color(s: &str) -> Option<u32> {
    let v = s.trim().to_ascii_lowercase();
    if let Some(hex) = v.strip_prefix('#') {
        if hex.len() == 6 {
            return u32::from_str_radix(hex, 16).ok().map(|rgb| 0xFF00_0000 | rgb);
        }
        if hex.len() == 3 {
            let mut exp = String::with_capacity(6);
            for c in hex.chars() {
                exp.push(c);
                exp.push(c);
            }
            return u32::from_str_radix(&exp, 16).ok().map(|rgb| 0xFF00_0000 | rgb);
        }
    }
    match v.as_str() {
        "transparent" => Some(0x0000_0000),
        "white" => Some(0xFFFF_FFFF),
        "black" => Some(0xFF00_0000),
        "red" => Some(0xFFDC_2626),
        "blue" => Some(0xFF1D_4ED8),
        "green" => Some(0xFF16_A34A),
        "slate" => Some(0xFF0F_172A),
        _ => None,
    }
}

fn parse_px(raw: &str, font_size: f32) -> Option<f32> {
    let v = raw.trim().to_ascii_lowercase();
    if v == "0" || v == "none" || v == "auto" {
        return Some(0.0);
    }
    if let Some(px) = v.strip_suffix("px") {
        return px.parse::<f32>().ok();
    }
    if let Some(rem) = v.strip_suffix("rem") {
        return rem.parse::<f32>().ok().map(|x| x * 14.0);
    }
    if let Some(em) = v.strip_suffix("em") {
        return em.parse::<f32>().ok().map(|x| x * font_size);
    }
    v.parse::<f32>().ok()
}

fn parse_edges(raw: &str, font_size: f32) -> [f32; 4] {
    let vals: Vec<f32> = raw
        .split_ascii_whitespace()
        .filter_map(|t| parse_px(t, font_size))
        .collect();
    match vals.len() {
        0 => [0.0; 4],
        1 => [vals[0]; 4],
        2 => [vals[0], vals[1], vals[0], vals[1]],
        3 => [vals[0], vals[1], vals[2], vals[1]],
        _ => [vals[0], vals[1], vals[2], vals[3]],
    }
}

fn strip_comments(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut rest = css;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        if let Some(end) = rest[start + 2..].find("*/") {
            rest = &rest[start + 2 + end + 2..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

pub const MAX_CSS_RULES: usize = 32_768;
pub const MAX_CSS_VARS: usize = 4_096;
pub const MAX_STYLE_DEPTH: usize = 256;

pub fn try_parse_stylesheet(css: &str, max_rules: usize) -> Result<Vec<Rule>, &'static str> {
    let clean = strip_comments(css);
    let mut rules = Vec::new();
    let mut rest = clean.as_str();
    let mut order = 0;
    while let Some(open) = rest.find('{') {
        if rules.len() >= max_rules {
            return Err("CSS rule budget exceeded");
        }
        let sel_part = rest[..open].trim();
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('}') else { break };
        let body = after_open[..close].trim();
        rest = &after_open[close + 1..];
        if sel_part.starts_with('@') {
            continue;
        }
        let selectors = sel_part
            .split(',')
            .take(64)
            .map(|s| Selector {
                parts: s.split_ascii_whitespace().take(32).map(parse_simple_selector).collect(),
            })
            .filter(|s| !s.parts.is_empty())
            .collect::<Vec<_>>();

        let mut declarations = Vec::new();
        for decl in body.split(';').take(256) {
            if let Some(colon) = decl.find(':') {
                let property = decl[..colon].trim().to_ascii_lowercase();
                let mut value = decl[colon + 1..].trim();
                let important = value.ends_with("!important");
                if important {
                    value = value[..value.len() - 10].trim();
                }
                if !property.is_empty() && !value.is_empty() {
                    declarations.push(Declaration { property, value: value.to_string(), important });
                }
            }
        }
        if !selectors.is_empty() && !declarations.is_empty() {
            rules.push(Rule { selectors, declarations, order });
            order += 1;
        }
    }
    Ok(rules)
}

pub fn parse_stylesheet(css: &str) -> Vec<Rule> {
    try_parse_stylesheet(css, MAX_CSS_RULES).unwrap_or_default()
}

fn parse_simple_selector(raw: &str) -> SimpleSelector {
    let mut sel = SimpleSelector { tag: None, id: None, classes: Vec::new() };
    let t = raw.trim();
    let bytes = t.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'#' => {
                i += 1;
                let s = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'_') {
                    i += 1;
                }
                sel.id = Some(t[s..i].to_string());
            }
            b'.' => {
                i += 1;
                let s = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'_') {
                    i += 1;
                }
                sel.classes.push(t[s..i].to_string());
            }
            _ => {
                let s = i;
                while i < bytes.len() && bytes[i] != b'#' && bytes[i] != b'.' {
                    i += 1;
                }
                let tok = &t[s..i];
                if !tok.is_empty() && tok != "*" {
                    sel.tag = Some(tok.to_ascii_lowercase());
                }
            }
        }
    }
    sel
}

const UA_STYLES: &str = "
head, style, script, meta, title, link { display: none; }
html, body { display: block; color: #0f172a; background-color: #ffffff; font-size: 14px; }
h1 { display: block; font-size: 24px; font-weight: 700; margin: 0 0 10px 0; }
h2 { display: block; font-size: 18px; font-weight: 600; margin: 10px 0 8px 0; }
p { display: block; font-size: 14px; margin: 0 0 8px 0; }
span, a, strong, em { display: inline; }
";

fn resolve_var<'a>(val: &'a str, vars: &'a BTreeMap<String, String>) -> &'a str {
    let trimmed = val.trim();
    if let Some(inner) = trimmed.strip_prefix("var(").and_then(|s| s.strip_suffix(')')) {
        let name = inner.split(',').next().unwrap_or("").trim();
        if let Some(found) = vars.get(name) {
            return found.as_str();
        }
    }
    trimmed
}

fn apply_decl(style: &mut ComputedStyle, prop: &str, raw_val: &str, vars: &mut BTreeMap<String, String>) {
    if prop.starts_with("--") {
        if vars.len() < MAX_CSS_VARS || vars.contains_key(prop) {
            vars.insert(prop.to_string(), raw_val.to_string());
        }
        return;
    }
    let val = resolve_var(raw_val, vars);
    match prop {
        "display" => style.display = match val {
            "none" => DisplayMode::None,
            "flex" | "inline-flex" => DisplayMode::Flex,
            "grid" | "inline-grid" => DisplayMode::Grid,
            "inline" => DisplayMode::Inline,
            _ => DisplayMode::Block,
        },
        "flex-direction" => style.flex_column = val.starts_with("column"),
        "flex-wrap" => style.flex_wrap = val == "wrap" || val == "wrap-reverse",
        "flex-grow" => {
            if let Ok(g) = val.parse::<f32>() {
                style.flex_grow = g.max(0.0);
            }
        }
        "flex" => {
            if let Some(first) = val.split_ascii_whitespace().next() {
                if let Ok(g) = first.parse::<f32>() {
                    style.flex_grow = g.max(0.0);
                }
            }
        }
        "justify-content" => style.justify_content = match val {
            "center" => 1,
            "flex-end" | "end" | "right" => 2,
            "space-between" => 3,
            "space-around" | "space-evenly" => 4,
            _ => 0,
        },
        "align-items" => style.align_items = match val {
            "flex-start" | "start" => 1,
            "center" => 2,
            "flex-end" | "end" => 3,
            _ => 0,
        },
        "grid-template-columns" => {
            if let Some(inner) = val.strip_prefix("repeat(").and_then(|s| s.split(',').next()) {
                if let Ok(n) = inner.trim().parse::<u8>() {
                    style.grid_cols = n.max(1);
                }
            } else {
                let n = val.split_ascii_whitespace().count();
                if n > 0 {
                    style.grid_cols = n.min(255) as u8;
                }
            }
        }
        "gap" | "column-gap" | "row-gap" => if let Some(px) = parse_px(val.split_ascii_whitespace().next().unwrap_or(val), style.font_size_px) { style.gap_px = px; },
        "color" => if let Some(c) = parse_color(val) { style.color_argb = c; },
        "background" | "background-color" => if let Some(c) = parse_color(val) { style.bg_argb = c; },
        "border-color" => if let Some(c) = parse_color(val) { style.border_argb = c; },
        "border-width" => if let Some(w) = parse_px(val, style.font_size_px) { style.border_width = w; },
        "border-radius" => if let Some(r) = parse_px(val, style.font_size_px) { style.border_radius = r; },
        "border" => {
            if val == "none" {
                style.border_width = 0.0;
            } else {
                let mut parts = val.split_ascii_whitespace();
                if let Some(w) = parts.next().and_then(|s| parse_px(s, style.font_size_px)) {
                    style.border_width = w;
                }
                let _style = parts.next();
                if let Some(c) = parts.next().and_then(parse_color) {
                    style.border_argb = c;
                }
            }
        }
        "font-size" => if let Some(px) = parse_px(val, style.font_size_px) { if px > 0.0 { style.font_size_px = px; } },
        "font-weight" => style.font_weight = if val == "bold" { 700 } else { val.parse().unwrap_or(400) },
        "padding" => style.padding = parse_edges(val, style.font_size_px),
        "margin" => style.margin = parse_edges(val, style.font_size_px),
        "padding-top" => if let Some(px) = parse_px(val, style.font_size_px) { style.padding[0] = px; },
        "padding-right" => if let Some(px) = parse_px(val, style.font_size_px) { style.padding[1] = px; },
        "padding-bottom" => if let Some(px) = parse_px(val, style.font_size_px) { style.padding[2] = px; },
        "padding-left" => if let Some(px) = parse_px(val, style.font_size_px) { style.padding[3] = px; },
        "margin-top" => if let Some(px) = parse_px(val, style.font_size_px) { style.margin[0] = px; },
        "margin-right" => if let Some(px) = parse_px(val, style.font_size_px) { style.margin[1] = px; },
        "margin-bottom" => if let Some(px) = parse_px(val, style.font_size_px) { style.margin[2] = px; },
        "margin-left" => if let Some(px) = parse_px(val, style.font_size_px) { style.margin[3] = px; },
        _ => {}
    }
}

pub fn compute_styles(doc: &Document, author_css: &str) -> BTreeMap<NodeId, ComputedStyle> {
    let mut rules = parse_stylesheet(UA_STYLES);
    let ua_len = rules.len();
    for mut r in parse_stylesheet(author_css) {
        r.order += ua_len;
        rules.push(r);
    }

    let mut styles = BTreeMap::new();
    let mut vars = BTreeMap::new();
    walk_style(doc, 0, 0, ComputedStyle::default(), &rules, &mut vars, &mut styles);
    styles
}

fn walk_style(
    doc: &Document,
    node_id: NodeId,
    depth: usize,
    inherited: ComputedStyle,
    rules: &[Rule],
    vars: &mut BTreeMap<String, String>,
    out: &mut BTreeMap<NodeId, ComputedStyle>,
) {
    if depth > MAX_STYLE_DEPTH || node_id >= doc.nodes.len() {
        return;
    }
    let mut style = ComputedStyle {
        color_argb: inherited.color_argb,
        font_size_px: inherited.font_size_px,
        font_weight: inherited.font_weight,
        ..ComputedStyle::default()
    };

    if matches!(doc.nodes[node_id].data, NodeData::Element { .. }) {
        let mut matched: Vec<(bool, Specificity, usize, &Declaration)> = Vec::new();
        for rule in rules {
            for sel in &rule.selectors {
                if sel.matches(doc, node_id) {
                    let spec = sel.specificity();
                    for decl in &rule.declarations {
                        matched.push((decl.important, spec, rule.order, decl));
                    }
                }
            }
        }
        matched.sort_by_key(|&(imp, spec, ord, _)| (imp, spec, ord));
        for (_, _, _, decl) in matched {
            apply_decl(&mut style, &decl.property, &decl.value, vars);
        }
        if let Some(inline) = doc.attr(node_id, "style") {
            for part in inline.split(';').take(128) {
                if let Some(colon) = part.find(':') {
                    let p = part[..colon].trim().to_ascii_lowercase();
                    let v = part[colon + 1..].trim();
                    apply_decl(&mut style, &p, v, vars);
                }
            }
        }
    }

    out.insert(node_id, style);
    for &cid in &doc.nodes[node_id].children {
        walk_style(doc, cid, depth + 1, style, rules, vars, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abanto_html::parse_html;

    #[test]
    fn resolves_specificity_and_vars() {
        let doc = parse_html("<div class=\"card\" id=\"hero\"><h1>Title</h1></div>");
        let css = "div { --accent: #1d4ed8; color: #111111; } #hero { color: var(--accent); } .card h1 { font-size: 20px; }";
        let styles = compute_styles(&doc, css);
        let hero = doc.get_element_by_id("hero").unwrap();
        assert_eq!(styles[&hero].color_argb, 0xFF1D4ED8);
    }
}
