//! Phase 3 CSS Grid Track Solver, Positioning & Responsive Media Query Evaluator.

use alloc::vec::Vec;
use crate::Rect;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TrackSize {
    Px(f32),
    Fr(f32),
    Auto,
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
            TrackSize::Fr(f) => f.max(0.0) * unit_fr,
            TrackSize::Auto => auto_sz,
        })
        .collect()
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
