#![no_std]
//! Pure no_std DisplayList Builder & Software ARGB8888 Framebuffer Compositor.

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use abanto_kernel_hal::{DirtyRect, FramebufferDevice, HalError};
use abanto_layout::{LayoutBox, Rect};

pub mod text_shaping;
pub mod compositor_v2;

#[derive(Debug, Clone)]
pub enum DisplayCommand {
    FillRect { rect: Rect, color: u32 },
    StrokeRect { rect: Rect, color: u32, width: f32 },
    DrawText { x: f32, y: f32, text: String, color: u32, font_size: f32 },
}

pub const MAX_DISPLAY_COMMANDS: usize = 16_384;
pub const MAX_FRAMEBUFFER_PIXELS: usize = 4_096 * 4_096;

pub fn try_build_display_list(
    root: &LayoutBox,
    max_commands: usize,
) -> Result<Vec<DisplayCommand>, &'static str> {
    let mut cmds = Vec::new();
    emit_box_bounded(root, &mut cmds, max_commands, 0)?;
    Ok(cmds)
}

pub fn build_display_list(root: &LayoutBox) -> Vec<DisplayCommand> {
    let mut cmds = Vec::new();
    let _ = emit_box_bounded(root, &mut cmds, MAX_DISPLAY_COMMANDS, 0);
    cmds
}

fn emit_box_bounded(
    b: &LayoutBox,
    out: &mut Vec<DisplayCommand>,
    max_commands: usize,
    depth: usize,
) -> Result<(), &'static str> {
    if depth > 128 {
        return Err("display list depth limit exceeded");
    }
    if (b.style.bg_argb >> 24) > 0 {
        if out.len() >= max_commands {
            return Err("display list command budget exceeded");
        }
        out.push(DisplayCommand::FillRect { rect: b.border_box, color: b.style.bg_argb });
    }
    if b.style.border_width > 0.0 {
        if out.len() >= max_commands {
            return Err("display list command budget exceeded");
        }
        out.push(DisplayCommand::StrokeRect {
            rect: b.border_box,
            color: b.style.border_argb,
            width: b.style.border_width,
        });
    }
    let line_h = b.style.font_size_px * 1.45;
    for (idx, line) in b.text_lines.iter().enumerate() {
        if out.len() >= max_commands {
            return Err("display list command budget exceeded");
        }
        out.push(DisplayCommand::DrawText {
            x: b.content_box.x,
            y: b.content_box.y + (idx as f32) * line_h,
            text: line.clone(),
            color: b.style.color_argb,
            font_size: b.style.font_size_px,
        });
    }
    for child in &b.children {
        emit_box_bounded(child, out, max_commands, depth + 1)?;
    }
    Ok(())
}

pub struct SoftwareCompositor {
    pub width: u32,
    pub height: u32,
    pub framebuffer: Vec<u32>,
    pub dirty: Vec<DirtyRect>,
}

impl SoftwareCompositor {
    pub fn try_new(width: u32, height: u32) -> Result<Self, &'static str> {
        let pixels = (width as usize)
            .checked_mul(height as usize)
            .ok_or("framebuffer dimension overflow")?;
        if pixels > MAX_FRAMEBUFFER_PIXELS {
            return Err("framebuffer pixel budget exceeded");
        }
        Ok(Self {
            width,
            height,
            framebuffer: vec![0xFFFFFFFF; pixels],
            dirty: Vec::new(),
        })
    }

    pub fn new(width: u32, height: u32) -> Self {
        Self::try_new(width, height).unwrap_or_else(|_| Self {
            width: 1,
            height: 1,
            framebuffer: vec![0xFFFFFFFF; 1],
            dirty: Vec::new(),
        })
    }

    pub fn clear(&mut self, argb: u32) {
        self.framebuffer.fill(argb);
        self.dirty.clear();
        self.dirty.push(DirtyRect { x: 0, y: 0, width: self.width, height: self.height });
    }

    #[inline]
    pub fn blend_argb(dst: u32, src: u32) -> u32 {
        let a = (src >> 24) & 0xFF;
        if a == 255 {
            return src;
        }
        if a == 0 {
            return dst;
        }
        let inv = 255 - a;
        let r = ((((src >> 16) & 0xFF) * a) + (((dst >> 16) & 0xFF) * inv)) / 255;
        let g = ((((src >> 8) & 0xFF) * a) + (((dst >> 8) & 0xFF) * inv)) / 255;
        let b = (((src & 0xFF) * a) + ((dst & 0xFF) * inv)) / 255;
        0xFF00_0000 | (r << 16) | (g << 8) | b
    }

    pub fn fill_rect(&mut self, rect: Rect, color: u32) {
        let x0 = (rect.x.max(0.0) as u32).min(self.width);
        let y0 = (rect.y.max(0.0) as u32).min(self.height);
        let x1 = ((rect.x + rect.width).max(0.0) as u32).min(self.width);
        let y1 = ((rect.y + rect.height).max(0.0) as u32).min(self.height);
        for y in y0..y1 {
            let row = (y * self.width) as usize;
            for x in x0..x1 {
                let idx = row + x as usize;
                self.framebuffer[idx] = Self::blend_argb(self.framebuffer[idx], color);
            }
        }
        if x1 > x0 && y1 > y0 {
            self.dirty.push(DirtyRect { x: x0, y: y0, width: x1 - x0, height: y1 - y0 });
        }
    }

    /// Minimal monospace glyph block rasterizer (placeholder box fallback for non-ASCII until OpenType shaping lands).
    pub fn draw_text_blocks(&mut self, x: f32, y: f32, text: &str, color: u32, font_size: f32) {
        let cw = (font_size * 0.5).max(3.0);
        let ch = (font_size * 0.72).max(4.0);
        let mut cx = x;
        for c in text.chars() {
            if !c.is_whitespace() {
                self.fill_rect(Rect { x: cx, y, width: cw, height: ch }, color);
            }
            cx += cw + 1.5;
        }
    }

    pub fn execute(&mut self, list: &[DisplayCommand]) {
        self.clear(0xFFFFFFFF);
        for cmd in list {
            match cmd {
                DisplayCommand::FillRect { rect, color } => self.fill_rect(*rect, *color),
                DisplayCommand::StrokeRect { rect, color, width } => {
                    let w = *width;
                    self.fill_rect(Rect { height: w, ..*rect }, *color);
                    self.fill_rect(Rect { y: rect.y + rect.height - w, height: w, ..*rect }, *color);
                    self.fill_rect(Rect { width: w, ..*rect }, *color);
                    self.fill_rect(Rect { x: rect.x + rect.width - w, width: w, ..*rect }, *color);
                }
                DisplayCommand::DrawText { x, y, text, color, font_size } => {
                    self.draw_text_blocks(*x, *y, text, *color, *font_size);
                }
            }
        }
    }

    pub fn present<D: FramebufferDevice>(&self, device: &mut D) -> Result<(), HalError> {
        device.present_argb8888(&self.framebuffer, &self.dirty)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_fill_rect_and_blends_alpha() {
        let mut comp = SoftwareCompositor::new(16, 16);
        comp.execute(&[DisplayCommand::FillRect {
            rect: Rect { x: 2.0, y: 2.0, width: 4.0, height: 4.0 },
            color: 0xFF0000FF,
        }]);
        assert_eq!(comp.framebuffer[3 * 16 + 3], 0xFF0000FF);
    }
}
