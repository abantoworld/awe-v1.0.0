//! Phase 4 Tiled Compositor, Layer Sorting & Scroll Viewport Culling (`#![no_std]` + `alloc`).
//! Prepares batched opaque/alpha draw layers compatible with ABANTO Kernel `AsutraCommandRing`
//! without claiming hardware GPU rasterization is finished.

use alloc::vec::Vec;

pub const TILE_SIZE: u32 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompositorRect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScrollViewport {
    pub scroll_x: f32,
    pub scroll_y: f32,
    pub width: u32,
    pub height: u32,
    pub content_height: u32,
}

impl ScrollViewport {
    pub fn scroll_by(&mut self, dx: f32, dy: f32) {
        let max_y = self.content_height.saturating_sub(self.height) as f32;
        self.scroll_x = (self.scroll_x + dx).max(0.0);
        self.scroll_y = (self.scroll_y + dy).clamp(0.0, max_y);
    }

    pub fn is_rect_visible(&self, r: CompositorRect) -> bool {
        let vx0 = self.scroll_x as i32;
        let vy0 = self.scroll_y as i32;
        let vx1 = vx0 + self.width as i32;
        let vy1 = vy0 + self.height as i32;
        let rx1 = r.x + r.width as i32;
        let ry1 = r.y + r.height as i32;
        rx1 > vx0 && r.x < vx1 && ry1 > vy0 && r.y < vy1
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CompositorLayer {
    pub layer_id: u32,
    pub z_index: i32,
    pub bounds: CompositorRect,
    pub opacity: f32,
    pub color_argb: u32,
}

/// Sorts layers back-to-front by `z_index` and filters to layers visible in the scrolled viewport.
pub fn cull_and_sort_layers(layers: &[CompositorLayer], vp: &ScrollViewport) -> Vec<CompositorLayer> {
    let mut visible: Vec<CompositorLayer> = layers
        .iter()
        .copied()
        .filter(|l| l.opacity > 0.0 && vp.is_rect_visible(l.bounds))
        .collect();
    visible.sort_by_key(|l| (l.z_index, l.layer_id));
    visible
}

/// Tracks dirty 256×256 compositor tiles to minimize repaint work during scroll/input.
pub struct TileGrid {
    cols: usize,
    rows: usize,
    dirty: Vec<bool>,
}

impl TileGrid {
    pub fn new(surface_w: u32, surface_h: u32) -> Self {
        let cols = surface_w.div_ceil(TILE_SIZE).max(1) as usize;
        let rows = surface_h.div_ceil(TILE_SIZE).max(1) as usize;
        Self {
            cols,
            rows,
            dirty: alloc::vec![true; cols * rows],
        }
    }

    pub fn mark_dirty_rect(&mut self, r: CompositorRect) {
        if r.width == 0 || r.height == 0 {
            return;
        }
        let x0 = (r.x.max(0) as usize) / (TILE_SIZE as usize);
        let y0 = (r.y.max(0) as usize) / (TILE_SIZE as usize);
        let x1 = (((r.x + r.width as i32).max(0) as usize).saturating_sub(1)) / (TILE_SIZE as usize);
        let y1 = (((r.y + r.height as i32).max(0) as usize).saturating_sub(1)) / (TILE_SIZE as usize);
        for ry in y0..=y1.min(self.rows - 1) {
            for rx in x0..=x1.min(self.cols - 1) {
                self.dirty[ry * self.cols + rx] = true;
            }
        }
    }

    pub fn clear_all(&mut self) {
        for flag in &mut self.dirty {
            *flag = false;
        }
    }

    pub fn dirty_count(&self) -> usize {
        self.dirty.iter().filter(|&&d| d).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn viewport_culling_z_sort_and_dirty_tiles() {
        let mut vp = ScrollViewport {
            scroll_x: 0.0,
            scroll_y: 0.0,
            width: 800,
            height: 600,
            content_height: 2000,
        };
        let layers = [
            CompositorLayer { layer_id: 1, z_index: 2, bounds: CompositorRect { x: 0, y: 100, width: 200, height: 100 }, opacity: 1.0, color_argb: 0xFF11_2233 },
            CompositorLayer { layer_id: 2, z_index: 1, bounds: CompositorRect { x: 0, y: 50, width: 400, height: 120 }, opacity: 1.0, color_argb: 0xFF44_5566 },
            CompositorLayer { layer_id: 3, z_index: 5, bounds: CompositorRect { x: 0, y: 1200, width: 400, height: 100 }, opacity: 1.0, color_argb: 0xFF77_8899 },
        ];
        let v0 = cull_and_sort_layers(&layers, &vp);
        assert_eq!(v0.len(), 2);
        assert_eq!(v0[0].layer_id, 2);
        assert_eq!(v0[1].layer_id, 1);

        vp.scroll_by(0.0, 900.0);
        let v1 = cull_and_sort_layers(&layers, &vp);
        assert_eq!(v1.len(), 1);
        assert_eq!(v1[0].layer_id, 3);

        let mut grid = TileGrid::new(512, 512);
        grid.clear_all();
        assert_eq!(grid.dirty_count(), 0);
        grid.mark_dirty_rect(CompositorRect { x: 10, y: 10, width: 100, height: 100 });
        assert_eq!(grid.dirty_count(), 1);
        grid.mark_dirty_rect(CompositorRect { x: 250, y: 10, width: 20, height: 20 });
        assert_eq!(grid.dirty_count(), 2);
    }
}
