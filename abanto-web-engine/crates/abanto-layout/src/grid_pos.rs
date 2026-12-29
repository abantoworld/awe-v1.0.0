//! Phase 3 CSS Grid Track Solver, Positioning & Responsive Media Query Evaluator.

use alloc::vec::Vec;
use crate::Rect;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TrackSize {
    Px(f32),
    Percent(f32),
    Fr(f32),
    MinMax(f32, f32),
    Auto,
}

/// Parses CSS `grid-template-columns` / `grid-template-rows` values including
/// `repeat(N, track)`, `minmax(min, max)`, `fr`, `px`, `%`, and `auto`.
pub fn parse_grid_template(spec: &str) -> Vec<TrackSize> {
    let mut out = Vec::new();
    let s = spec.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("repeat(") {
        if let Some(close) = rest.find(')') {
            let inner = &rest[..close];
            let mut parts = inner.splitn(2, ',');
            if let (Some(n_str), Some(t_str)) = (parts.next(), parts.next()) {
                if let Ok(count) = n_str.trim().parse::<usize>() {
                    let track = parse_single_track(t_str.trim());
                    for _ in 0..count.min(64) {
                        out.push(track);
                    }
                    return out;
                }
            }
        }
    }
    for tok in s.split_ascii_whitespace() {
        out.push(parse_single_track(tok));
    }
    out
}

fn parse_single_track(tok: &str) -> TrackSize {
    if let Some(px) = tok.strip_suffix("px").and_then(|v| v.parse::<f32>().ok()) {
        TrackSize::Px(px.max(0.0))
    } else if let Some(pct) = tok.strip_suffix('%').and_then(|v| v.parse::<f32>().ok()) {
        TrackSize::Percent(pct.clamp(0.0, 100.0))
    } else if let Some(fr) = tok.strip_suffix("fr").and_then(|v| v.parse::<f32>().ok()) {
        TrackSize::Fr(fr.max(0.0))
    } else if let Some(inner) = tok.strip_prefix("minmax(").and_then(|v| v.strip_suffix(')')) {
        let mut p = inner.split(',');
        let min_v = p.next().and_then(|x| x.trim().strip_suffix("px")).and_then(|x| x.parse::<f32>().ok()).unwrap_or(0.0);
        let max_v = p.next().and_then(|x| x.trim().strip_suffix("px")).and_then(|x| x.parse::<f32>().ok()).unwrap_or(min_v.max(120.0));
        TrackSize::MinMax(min_v.max(0.0), max_v.max(min_v))
    } else {
        TrackSize::Auto
    }
}

/// Solves 1D CSS Grid column/row track widths across `container_size`.
pub fn solve_grid_tracks(tracks: &[TrackSize], container_size: f32, gap: f32) -> Vec<f32> {
    if tracks.is_empty() {
        return Vec::new();
    }
    let total_gap = gap * (tracks.len().saturating_sub(1) as f32);
    let avail = (container_size - total_gap).max(0.0);
    let mut fixed_sum = 0.0f32;
    let mut fr_sum = 0.0f32;
    let mut auto_count = 0usize;

    for t in tracks {
        match *t {
            TrackSize::Px(p) => fixed_sum += p.max(0.0),
            TrackSize::Percent(pct) => fixed_sum += avail * (pct.clamp(0.0, 100.0) / 100.0),
            TrackSize::MinMax(min_p, _) => fixed_sum += min_p.max(0.0),
            TrackSize::Fr(f) => fr_sum += f.max(0.0),
            TrackSize::Auto => auto_count += 1,
        }
    }

    let rem = (avail - fixed_sum).max(0.0);
    let unit_fr = if fr_sum > 0.0 { rem / fr_sum } else { 0.0 };
    let auto_sz = if fr_sum == 0.0 && auto_count > 0 { rem / auto_count as f32 } else { 0.0 };

    tracks
        .iter()
        .map(|t| match *t {
            TrackSize::Px(p) => p.max(0.0),
            TrackSize::Percent(pct) => avail * (pct.clamp(0.0, 100.0) / 100.0),
            TrackSize::MinMax(min_p, max_p) => {
                if fr_sum == 0.0 && auto_count == 0 {
                    max_p.max(min_p).min(min_p + rem)
                } else {
                    min_p.max(0.0)
                }
            }
            TrackSize::Fr(f) => f.max(0.0) * unit_fr,
            TrackSize::Auto => auto_sz,
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GridPlacement {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub col: usize,
    pub row: usize,
}

/// Solves a 2D CSS Grid placement list given column widths, row heights, and gaps.
pub fn solve_grid_2d(
    col_widths: &[f32],
    row_heights: &[f32],
    origin_x: f32,
    origin_y: f32,
    col_gap: f32,
    row_gap: f32,
    item_count: usize,
) -> Vec<GridPlacement> {
    let cols = col_widths.len().max(1);
    let mut out = Vec::with_capacity(item_count);
    for idx in 0..item_count {
        let col = idx % cols;
        let row = idx / cols;
        let mut x = origin_x;
        for c in 0..col {
            x += col_widths.get(c).copied().unwrap_or(0.0) + col_gap;
        }
        let mut y = origin_y;
        for r in 0..row {
            y += row_heights.get(r).copied().unwrap_or(0.0) + row_gap;
        }
        out.push(GridPlacement {
            x,
            y,
            width: col_widths.get(col).copied().unwrap_or(0.0),
            height: row_heights.get(row).copied().unwrap_or(0.0),
            col,
            row,
        });
    }
    out
}

/// Partitions flexible items into wrapped lines for multi-line Flexbox (`flex-wrap: wrap`).
pub fn partition_flex_lines(item_min_widths: &[f32], container_width: f32, gap: f32, wrap: bool) -> Vec<Vec<usize>> {
    if item_min_widths.is_empty() {
        return Vec::new();
    }
    if !wrap {
        return alloc::vec![(0..item_min_widths.len()).collect()];
    }
    let mut lines: Vec<Vec<usize>> = Vec::new();
    let mut cur: Vec<usize> = Vec::new();
    let mut used_w = 0.0f32;
    for (idx, &w) in item_min_widths.iter().enumerate() {
        let add = if cur.is_empty() { w } else { gap + w };
        if !cur.is_empty() && used_w + add > container_width {
            lines.push(cur);
            cur = alloc::vec![idx];
            used_w = w;
        } else {
            cur.push(idx);
            used_w += add;
        }
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PositionMode {
    Static,
    Relative,
    Absolute,
    Fixed,
}

pub fn apply_positioning(
    mode: PositionMode,
    base: Rect,
    containing: Rect,
    top: Option<f32>,
    left: Option<f32>,
) -> Rect {
    match mode {
        PositionMode::Static => base,
        PositionMode::Relative => Rect {
            x: base.x + left.unwrap_or(0.0),
            y: base.y + top.unwrap_or(0.0),
            ..base
        },
        PositionMode::Absolute | PositionMode::Fixed => Rect {
            x: containing.x + left.unwrap_or(0.0),
            y: containing.y + top.unwrap_or(0.0),
            ..base
        },
    }
}

/// Evaluates basic responsive `@media` width queries (`min-width`/`max-width` in px).
pub fn eval_media_query(query: &str, viewport_width: f32) -> bool {
    let lower = query.to_ascii_lowercase();
    for part in lower.split("and") {
        let t = part.trim().trim_start_matches('(').trim_end_matches(')');
        if let Some(val) = t.strip_prefix("min-width:") {
            if let Ok(px) = val.trim().trim_end_matches("px").parse::<f32>() {
                if viewport_width < px {
                    return false;
                }
            }
        }
        if let Some(val) = t.strip_prefix("max-width:") {
            if let Ok(px) = val.trim().trim_end_matches("px").parse::<f32>() {
                if viewport_width > px {
                    return false;
                }
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn grid_tracks_positioning_and_media_queries() {
        let widths = solve_grid_tracks(&[TrackSize::Px(100.0), TrackSize::Fr(1.0), TrackSize::Fr(2.0)], 420.0, 10.0);
        assert_eq!(widths, vec![100.0, 100.0, 200.0]);
        assert!(eval_media_query("(min-width: 768px) and (max-width: 1440px)", 1280.0));
        assert!(!eval_media_query("(min-width: 768px)", 375.0));
        let abs = apply_positioning(PositionMode::Absolute, Rect { x: 0.0, y: 0.0, width: 50.0, height: 20.0 }, Rect { x: 10.0, y: 15.0, width: 300.0, height: 200.0 }, Some(5.0), Some(8.0));
        assert_eq!((abs.x, abs.y), (18.0, 20.0));
    }
}
