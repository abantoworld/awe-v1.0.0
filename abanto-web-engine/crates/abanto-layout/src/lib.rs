#![no_std]
//! Pure no_std Block & Flex Layout Solver integrated directly with abanto-html & abanto-css.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use abanto_css::{ComputedStyle, DisplayMode};
use abanto_html::{Document, NodeData, NodeId};

pub mod grid_pos;

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Rect {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl Rect {
    pub fn contains(&self, px: f32, py: f32) -> bool {
        px >= self.x && px <= self.x + self.width && py >= self.y && py <= self.y + self.height
    }
}

#[derive(Debug, Clone)]
pub struct LayoutBox {
    pub node_id: NodeId,
    pub border_box: Rect,
    pub content_box: Rect,
    pub style: ComputedStyle,
    pub text_lines: Vec<String>,
    pub children: Vec<LayoutBox>,
}

impl LayoutBox {
    pub fn hit_test(&self, px: f32, py: f32) -> Option<NodeId> {
        if !self.border_box.contains(px, py) {
            return None;
        }
        for child in self.children.iter().rev() {
            if let Some(hit) = child.hit_test(px, py) {
                return Some(hit);
            }
        }
        Some(self.node_id)
    }
}

fn wrap_text(text: &str, max_w: f32, font_size: f32) -> Vec<String> {
    let char_w = (font_size * 0.56).max(4.0);
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_ascii_whitespace() {
        let next_len = if current.is_empty() {
            word.len()
        } else {
            current.len() + 1 + word.len()
        };
        if (next_len as f32) * char_w <= max_w || current.is_empty() {
            if !current.is_empty() {
                current.push(' ');
            }
            current.push_str(word);
        } else {
            lines.push(current);
            current = word.to_string();
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

pub const MAX_LAYOUT_DEPTH: usize = 128;
pub const MAX_LAYOUT_BOXES: usize = 8_192;

pub fn try_layout_document(
    doc: &Document,
    styles: &BTreeMap<NodeId, ComputedStyle>,
    viewport_width: f32,
    max_depth: usize,
    max_boxes: usize,
) -> Result<LayoutBox, &'static str> {
    let mut box_count = 0usize;
    let mut limit_err: Option<&'static str> = None;
    let root = layout_node_bounded(
        doc,
        styles,
        0,
        0.0,
        0.0,
        viewport_width,
        0,
        max_depth,
        max_boxes,
        &mut box_count,
        &mut limit_err,
    );
    if let Some(err) = limit_err {
        return Err(err);
    }
    Ok(root.unwrap_or(LayoutBox {
        node_id: 0,
        border_box: Rect { x: 0.0, y: 0.0, width: viewport_width, height: 0.0 },
        content_box: Rect { x: 0.0, y: 0.0, width: viewport_width, height: 0.0 },
        style: ComputedStyle::default(),
        text_lines: Vec::new(),
        children: Vec::new(),
    }))
}

pub fn layout_document(
    doc: &Document,
    styles: &BTreeMap<NodeId, ComputedStyle>,
    viewport_width: f32,
) -> LayoutBox {
    let mut box_count = 0usize;
    let mut limit_err: Option<&'static str> = None;
    layout_node_bounded(
        doc,
        styles,
        0,
        0.0,
        0.0,
        viewport_width,
        0,
        MAX_LAYOUT_DEPTH,
        MAX_LAYOUT_BOXES,
        &mut box_count,
        &mut limit_err,
    )
    .unwrap_or(LayoutBox {
        node_id: 0,
        border_box: Rect { x: 0.0, y: 0.0, width: viewport_width, height: 0.0 },
        content_box: Rect { x: 0.0, y: 0.0, width: viewport_width, height: 0.0 },
        style: ComputedStyle::default(),
        text_lines: Vec::new(),
        children: Vec::new(),
    })
}

fn layout_node_bounded(
    doc: &Document,
    styles: &BTreeMap<NodeId, ComputedStyle>,
    node_id: NodeId,
    x: f32,
    y: f32,
    avail_w: f32,
    depth: usize,
    max_depth: usize,
    max_boxes: usize,
    box_count: &mut usize,
    limit_err: &mut Option<&'static str>,
) -> Option<LayoutBox> {
    if depth > max_depth {
        limit_err.get_or_insert("layout recursion depth limit exceeded");
        return None;
    }
    if *box_count >= max_boxes {
        limit_err.get_or_insert("layout box budget exceeded");
        return None;
    }
    let style = *styles.get(&node_id).unwrap_or(&ComputedStyle::default());
    if style.display == DisplayMode::None {
        return None;
    }
    let node = doc.nodes.get(node_id)?;
    if matches!(node.data, NodeData::Comment(_) | NodeData::Doctype(_)) {
        return None;
    }
    *box_count += 1;

    let [mt, mr, _mb, ml] = style.margin;
    let [pt, pr, pb, pl] = style.padding;
    let bw = style.border_width;
    let outer_w = (avail_w - ml - mr).max(0.0);
    let content_x = x + ml + bw + pl;
    let content_y = y + mt + bw + pt;
    let content_w = (outer_w - pl - pr - bw * 2.0).max(0.0);

    let mut children = Vec::new();
    let mut text_lines = Vec::new();
    let mut content_h = 0.0f32;

    let has_elem_children = node
        .children
        .iter()
        .any(|&cid| matches!(doc.nodes[cid].data, NodeData::Element { .. }));

    if matches!(node.data, NodeData::Document) || has_elem_children {
        if style.display == DisplayMode::Flex && !style.flex_column {
            let active: Vec<NodeId> = node
                .children
                .iter()
                .copied()
                .filter(|&cid| {
                    matches!(doc.nodes[cid].data, NodeData::Element { .. })
                        && styles.get(&cid).map(|s| s.display != DisplayMode::None).unwrap_or(true)
                })
                .collect();
            let count = active.len().max(1);
            let total_gap = style.gap_px * (count.saturating_sub(1) as f32);
            let item_w = ((content_w - total_gap) / count as f32).max(20.0);
            let mut cx = content_x;
            let mut max_h = 0.0f32;
            for cid in active {
                if let Some(cbox) = layout_node_bounded(
                    doc, styles, cid, cx, content_y, item_w, depth + 1, max_depth, max_boxes, box_count, limit_err,
                ) {
                    max_h = max_h.max(cbox.border_box.height);
                    cx += item_w + style.gap_px;
                    children.push(cbox);
                }
            }
            content_h = max_h;
        } else {
            let mut cy = content_y;
            for &cid in &node.children {
                if let Some(cbox) = layout_node_bounded(
                    doc, styles, cid, content_x, cy, content_w, depth + 1, max_depth, max_boxes, box_count, limit_err,
                ) {
                    cy = cbox.border_box.y + cbox.border_box.height + cbox.style.margin[2] + style.gap_px;
                    children.push(cbox);
                }
            }
            if !children.is_empty() {
                content_h = (cy - content_y - style.gap_px).max(0.0);
            }
        }
    } else if matches!(node.data, NodeData::Element { .. }) {
        let raw = doc.text_content(node_id);
        text_lines = wrap_text(&raw, content_w, style.font_size_px);
        content_h = (text_lines.len() as f32) * style.font_size_px * 1.45;
    } else if let NodeData::Text(ref t) = node.data {
        let trimmed = t.trim();
        if trimmed.is_empty() {
            return None;
        }
        text_lines = wrap_text(trimmed, content_w, style.font_size_px);
        content_h = (text_lines.len() as f32) * style.font_size_px * 1.45;
    }

    let total_h = content_h + pt + pb + bw * 2.0;
    Some(LayoutBox {
        node_id,
        border_box: Rect { x: x + ml, y: y + mt, width: outer_w, height: total_h },
        content_box: Rect { x: content_x, y: content_y, width: content_w, height: content_h },
        style,
        text_lines,
        children,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use abanto_css::compute_styles;
    use abanto_html::parse_html;

    #[test]
    fn computes_flex_row_and_hit_tests() {
        let doc = parse_html("<div style=\"display:flex;gap:10px\"><p id=\"a\">Left</p><p id=\"b\">Right</p></div>");
        let styles = compute_styles(&doc, "");
        let root = layout_document(&doc, &styles, 410.0);
        let a_id = doc.get_element_by_id("a").unwrap();
        assert_eq!(root.hit_test(50.0, 5.0), Some(a_id));
    }
}
