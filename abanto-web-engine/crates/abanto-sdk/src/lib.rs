#![no_std]
//! ABANTO Web Engine SDK: Integrated BrowserEngine Pipeline & Stable #[repr(C)] ABI.
//! Connects: abanto-html -> abanto-css -> abanto-layout -> abanto-render -> abanto-js
//!           -> abanto-wasm -> abanto-net -> abanto-runtime -> abanto-media.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use abanto_css::compute_styles;
use abanto_html::{parse_html, Document};
use abanto_js::{OpCode, Value, Vm};
use abanto_layout::layout_document;
use abanto_net::CookieJar;
use abanto_render::{build_display_list, SoftwareCompositor};
use abanto_runtime::{EventLoop, OriginStorage};

pub mod awe_client;
pub mod browser_shell;
pub mod runtime_pipeline;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbantoStatus {
    Ok = 0,
    InvalidHandle = 1,
    InvalidUtf8 = 2,
    HalUnbound = 3,
    OutOfMemory = 4,
    RenderError = 5,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AbantoConfig {
    pub abi_version: u32,
    pub viewport_width: u32,
    pub viewport_height: u32,
    pub enable_js: u8,
    pub enable_wasm: u8,
    pub _reserved: [u8; 2],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AbantoEvent {
    pub kind: u32, // 1=click, 2=keydown, 3=scroll, 4=resize
    pub x: i32,
    pub y: i32,
    pub code: u32,
}

#[repr(C)]
pub struct AbantoEngineHandle {
    pub inner: BrowserEngine,
}

pub struct BrowserEngine {
    pub config: AbantoConfig,
    pub document: Document,
    pub compositor: SoftwareCompositor,
    pub cookies: CookieJar,
    pub storage: OriginStorage,
    pub event_loop: EventLoop,
    pub current_origin: String,
}

impl BrowserEngine {
    pub fn new(config: AbantoConfig) -> Self {
        Self {
            compositor: SoftwareCompositor::new(config.viewport_width.max(1), config.viewport_height.max(1)),
            config,
            document: Document::new(),
            cookies: CookieJar::new(),
            storage: OriginStorage::new(),
            event_loop: EventLoop::new(),
            current_origin: "about:blank".to_string(),
        }
    }

    pub fn load_html(&mut self, html: &str) {
        self.document = parse_html(html);
        self.render();
    }

    pub fn render(&mut self) {
        let css = self.document.extract_raw_blocks("style");
        let styles = compute_styles(&self.document, &css);
        let layout = layout_document(&self.document, &styles, self.config.viewport_width as f32);
        let display_list = build_display_list(&layout);
        self.compositor.execute(&display_list);
    }

    pub fn exec_js_bytecode(&mut self, constants: alloc::vec::Vec<Value>, code: &[OpCode]) -> Result<Value, &'static str> {
        let mut vm = Vm::new(constants, 8);
        vm.run(code)
    }
}

#[repr(C)]
pub struct AbantoAbiVTable {
    pub struct_size: u32,
    pub abi_version: u32,
    pub create: extern "C" fn(config: *const AbantoConfig, out: *mut *mut AbantoEngineHandle) -> AbantoStatus,
    pub load_html: extern "C" fn(handle: *mut AbantoEngineHandle, ptr: *const u8, len: usize) -> AbantoStatus,
    pub render_argb: extern "C" fn(handle: *mut AbantoEngineHandle, out_pixels: *mut u32, len_pixels: usize) -> AbantoStatus,
    pub destroy: extern "C" fn(handle: *mut AbantoEngineHandle) -> AbantoStatus,
}

pub const ABANTO_ABI_VERSION: u32 = 1;

pub extern "C" fn abanto_engine_create(
    config: *const AbantoConfig,
    out: *mut *mut AbantoEngineHandle,
) -> AbantoStatus {
    if config.is_null() || out.is_null() {
        return AbantoStatus::InvalidHandle;
    }
    let cfg = unsafe { *config };
    let handle = Box::new(AbantoEngineHandle { inner: BrowserEngine::new(cfg) });
    unsafe { *out = Box::into_raw(handle); }
    AbantoStatus::Ok
}

pub extern "C" fn abanto_engine_load_html(
    handle: *mut AbantoEngineHandle,
    ptr: *const u8,
    len: usize,
) -> AbantoStatus {
    if handle.is_null() || ptr.is_null() {
        return AbantoStatus::InvalidHandle;
    }
    let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
    let Ok(html) = core::str::from_utf8(bytes) else {
        return AbantoStatus::InvalidUtf8;
    };
    let h = unsafe { &mut *handle };
    h.inner.load_html(html);
    AbantoStatus::Ok
}

pub extern "C" fn abanto_engine_render_argb(
    handle: *mut AbantoEngineHandle,
    out_pixels: *mut u32,
    len_pixels: usize,
) -> AbantoStatus {
    if handle.is_null() || out_pixels.is_null() {
        return AbantoStatus::InvalidHandle;
    }
    let h = unsafe { &mut *handle };
    h.inner.render();
    let count = len_pixels.min(h.inner.compositor.framebuffer.len());
    unsafe {
        core::ptr::copy_nonoverlapping(h.inner.compositor.framebuffer.as_ptr(), out_pixels, count);
    }
    AbantoStatus::Ok
}

pub extern "C" fn abanto_engine_destroy(handle: *mut AbantoEngineHandle) -> AbantoStatus {
    if handle.is_null() {
        return AbantoStatus::InvalidHandle;
    }
    unsafe { drop(Box::from_raw(handle)); }
    AbantoStatus::Ok
}

pub fn get_abi_vtable() -> AbantoAbiVTable {
    AbantoAbiVTable {
        struct_size: core::mem::size_of::<AbantoAbiVTable>() as u32,
        abi_version: ABANTO_ABI_VERSION,
        create: abanto_engine_create,
        load_html: abanto_engine_load_html,
        render_argb: abanto_engine_render_argb,
        destroy: abanto_engine_destroy,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn end_to_end_html_css_layout_render_abi() {
        let cfg = AbantoConfig {
            abi_version: ABANTO_ABI_VERSION,
            viewport_width: 64,
            viewport_height: 64,
            enable_js: 1,
            enable_wasm: 1,
            _reserved: [0; 2],
        };
        let mut handle: *mut AbantoEngineHandle = core::ptr::null_mut();
        assert_eq!(abanto_engine_create(&cfg, &mut handle), AbantoStatus::Ok);
        let page = b"<style>div { background-color: #00ff00; padding: 10px; }</style><div>Hi</div>";
        assert_eq!(abanto_engine_load_html(handle, page.as_ptr(), page.len()), AbantoStatus::Ok);
        let mut buf = alloc::vec![0u32; 64 * 64];
        assert_eq!(abanto_engine_render_argb(handle, buf.as_mut_ptr(), buf.len()), AbantoStatus::Ok);
        assert_eq!(buf[5 * 64 + 5], 0xFF00_FF00);
        assert_eq!(abanto_engine_destroy(handle), AbantoStatus::Ok);
    }
}
