//! Phase 4.3 Runtime Pipeline, JS <-> DOM <-> EventLoop Bridge, and Diagnostics (`#![no_std]` + `alloc`).
//!
//! Provides:
//! - Canonical 12-stage end-to-end navigation trace (honestly reporting `Unsupported`/`NotTested`
//!   for unbound capabilities such as Ring-3 networking or headless GPU presentation).
//! - `IntegratedRuntime` connecting `abanto-html` DOM, `abanto-js` VM/GC/Promise/TryCatch,
//!   `abanto-runtime` `EventLoop`, and event dispatch with document isolation across navigations.
//! - `RuntimeDiagnostics` capturing boot/process logs, network traces, JS exceptions, console logs,
//!   render metrics, memory/GC counters, crashes, and execution timeouts.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use abanto_css::compute_styles;
use abanto_html::{parse_html, Document, NodeId};
use abanto_js::es2023_runtime::{AsyncMicrotaskQueue, DomBridge, TryCatchStack};
use abanto_js::es_core::{GcHeap, GcId, PromiseRecord, VmOutcome};
use abanto_js::{JsHostBridge, OpCode, Value, Vm};
use abanto_kernel_hal::memory_budget::{BudgetError, BudgetProfile, MemoryLedger, SubsystemId};
use abanto_kernel_hal::{DirtyRect, FramebufferDevice, PlatformClock};
use abanto_layout::layout_document;
use abanto_render::{build_display_list, SoftwareCompositor};
use abanto_runtime::EventLoop;

use crate::{AbantoConfig, AbantoEvent, BrowserEngine};

/// Explicit list of ECMAScript features not yet natively executed by the `no_std` Rust VM.
pub const UNSUPPORTED_ES2023_FEATURES: &[&str] = &[
    "full_ecmascript_source_parser_and_ast_compiler",
    "generator_functions_and_async_generators",
    "proxy_and_reflect_traps",
    "bigint_arbitrary_precision",
    "weakref_and_finalization_registry",
    "regexp_unicode_property_escapes_and_lookbehind",
    "sharedarraybuffer_and_atomics",
    "dynamic_es_module_network_import",
    "intl_locale_formatting",
    "shadow_dom_and_web_components",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageStatus {
    Pass,
    Partial,
    Unsupported,
    NotTested,
    Fail,
}

impl StageStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            StageStatus::Pass => "PASS",
            StageStatus::Partial => "PARTIAL",
            StageStatus::Unsupported => "UNSUPPORTED",
            StageStatus::NotTested => "NOT_TESTED",
            StageStatus::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavigationStage {
    UrlInput,
    DnsResolution,
    TcpQuicTransport,
    TlsHandshake,
    HttpExchange,
    HtmlParsing,
    DomConstruction,
    CssStyleCascade,
    LayoutComputation,
    DisplayListGeneration,
    Compositing,
    GpuPresentation,
}

impl NavigationStage {
    pub const ALL: [NavigationStage; 12] = [
        NavigationStage::UrlInput,
        NavigationStage::DnsResolution,
        NavigationStage::TcpQuicTransport,
        NavigationStage::TlsHandshake,
        NavigationStage::HttpExchange,
        NavigationStage::HtmlParsing,
        NavigationStage::DomConstruction,
        NavigationStage::CssStyleCascade,
        NavigationStage::LayoutComputation,
        NavigationStage::DisplayListGeneration,
        NavigationStage::Compositing,
        NavigationStage::GpuPresentation,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            NavigationStage::UrlInput => "url_input",
            NavigationStage::DnsResolution => "dns",
            NavigationStage::TcpQuicTransport => "tcp_quic",
            NavigationStage::TlsHandshake => "tls",
            NavigationStage::HttpExchange => "http",
            NavigationStage::HtmlParsing => "html_parsing",
            NavigationStage::DomConstruction => "dom",
            NavigationStage::CssStyleCascade => "css",
            NavigationStage::LayoutComputation => "layout",
            NavigationStage::DisplayListGeneration => "display_list",
            NavigationStage::Compositing => "compositor",
            NavigationStage::GpuPresentation => "gpu_presentation",
        }
    }
}

#[derive(Debug, Clone)]
pub struct StageRecord {
    pub stage: NavigationStage,
    pub status: StageStatus,
    pub duration_ticks: u64,
    pub bytes: usize,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct NavigationTrace {
    pub url: String,
    pub origin: String,
    pub document_generation: u64,
    pub stages: Vec<StageRecord>,
}

impl NavigationTrace {
    pub fn new(url: &str, origin: &str, document_generation: u64) -> Self {
        Self {
            url: url.to_string(),
            origin: origin.to_string(),
            document_generation,
            stages: Vec::with_capacity(12),
        }
    }

    pub fn record(&mut self, stage: NavigationStage, status: StageStatus, duration_ticks: u64, bytes: usize, detail: &str) {
        self.stages.push(StageRecord {
            stage,
            status,
            duration_ticks,
            bytes,
            detail: detail.to_string(),
        });
    }

    pub fn status_of(&self, stage: NavigationStage) -> Option<StageStatus> {
        self.stages.iter().find(|s| s.stage == stage).map(|s| s.status)
    }

    pub fn count_by_status(&self, status: StageStatus) -> usize {
        self.stages.iter().filter(|s| s.status == status).count()
    }
}

#[derive(Debug, Clone)]
pub struct NetworkTraceEntry {
    pub url: String,
    pub method: String,
    pub protocol: String,
    pub status: StageStatus,
    pub bytes: usize,
    pub note: String,
}

#[derive(Debug, Clone, Default)]
pub struct RenderDiagnostics {
    pub dom_nodes: usize,
    pub style_bytes: usize,
    pub display_commands: usize,
    pub framebuffer_pixels: usize,
    pub dirty_rects: usize,
    pub gpu_presents: u64,
}

#[derive(Debug, Clone, Default)]
pub struct MemoryDiagnostics {
    pub gc_live_objects: usize,
    pub gc_reclaimed_total: usize,
    pub gc_collections: u64,
    pub arena_total_bytes: u64,
    pub arena_used_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct RuntimeDiagnostics {
    pub boot_logs: Vec<String>,
    pub network_traces: Vec<NetworkTraceEntry>,
    pub js_exceptions: Vec<String>,
    pub console_logs: Vec<String>,
    pub crash_reports: Vec<String>,
    pub timeout_reports: Vec<String>,
    pub render: RenderDiagnostics,
    pub memory: MemoryDiagnostics,
}

impl RuntimeDiagnostics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn log_boot(&mut self, msg: &str) {
        if self.boot_logs.len() < 64 {
            self.boot_logs.push(msg.to_string());
        }
    }

    pub fn log_console(&mut self, msg: &str) {
        if self.console_logs.len() < 128 {
            self.console_logs.push(msg.to_string());
        }
    }

    pub fn log_js_exception(&mut self, err: &str) {
        if self.js_exceptions.len() < 64 {
            self.js_exceptions.push(err.to_string());
        }
    }

    pub fn log_timeout(&mut self, msg: &str) {
        if self.timeout_reports.len() < 32 {
            self.timeout_reports.push(msg.to_string());
        }
    }

    pub fn log_crash(&mut self, msg: &str) {
        if self.crash_reports.len() < 32 {
            self.crash_reports.push(msg.to_string());
        }
    }

    pub fn log_network(&mut self, entry: NetworkTraceEntry) {
        if self.network_traces.len() < 64 {
            self.network_traces.push(entry);
        }
    }

    pub fn format_summary(&self) -> String {
        format!(
            "boot={} net={} js_err={} console={} timeout={} crash={} dom={} cmd={} gpu_presents={} gc_live={} gc_reclaimed={}",
            self.boot_logs.len(),
            self.network_traces.len(),
            self.js_exceptions.len(),
            self.console_logs.len(),
            self.timeout_reports.len(),
            self.crash_reports.len(),
            self.render.dom_nodes,
            self.render.display_commands,
            self.render.gpu_presents,
            self.memory.gc_live_objects,
            self.memory.gc_reclaimed_total,
        )
    }
}

/// Extracted URL parts (pure `no_std`, zero regex).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub origin: String,
}

pub fn parse_url(raw: &str) -> Result<ParsedUrl, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty URL");
    }
    if trimmed == "about:blank" {
        return Ok(ParsedUrl {
            scheme: "about".to_string(),
            host: String::new(),
            port: 0,
            path: "blank".to_string(),
            origin: "about:blank".to_string(),
        });
    }
    let (scheme, rest) = trimmed.split_once("://").ok_or("missing URL scheme separator ://")?;
    let scheme_lc = scheme.to_ascii_lowercase();
    let default_port = match scheme_lc.as_str() {
        "http" | "ws" => 80,
        "https" | "wss" => 443,
        "abanto" | "file" => 0,
        _ => return Err("unsupported URL scheme"),
    };
    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() && scheme_lc != "file" {
        return Err("missing host in URL");
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            let parsed_port = p.parse::<u16>().map_err(|_| "invalid port number")?;
            (h.to_ascii_lowercase(), parsed_port)
        }
        None => (authority.to_ascii_lowercase(), default_port),
    };
    let origin = if default_port == 0 {
        format!("{}://{}", scheme_lc, host)
    } else if port == default_port {
        format!("{}://{}", scheme_lc, host)
    } else {
        format!("{}://{}:{}", scheme_lc, host, port)
    };
    Ok(ParsedUrl {
        scheme: scheme_lc,
        host,
        port,
        path: path_part.to_string(),
        origin,
    })
}

/// Describes whether a real transport is bound in the current execution environment.
pub enum NetworkBinding {
    /// No Ring-3 `net_sock_cap` is present in `AppContext` (verified Kernel V8.1 gap).
    UnboundMissingAppContextCap,
    /// Caller supplied already-fetched bytes (e.g., local AFS asset or test fixture).
    SuppliedDocument {
        protocol: &'static str,
        tls_verified: bool,
        html: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomEventKind {
    Click,
    KeyDown,
}

#[derive(Debug, Clone)]
pub struct EventListenerEntry {
    pub node_id: NodeId,
    pub kind: DomEventKind,
    pub mutation_target_id: String,
    pub replacement_text: String,
}

/// Adapter connecting `abanto-js` (`DomBridge` & `JsHostBridge`) directly to `abanto-html::Document`
/// and `RuntimeDiagnostics`.
pub struct DocumentJsBridge<'a> {
    pub document: &'a mut Document,
    pub diagnostics: &'a mut RuntimeDiagnostics,
    pub dom_mutations: usize,
}

impl<'a> DomBridge for DocumentJsBridge<'a> {
    fn query_selector(&self, selector: &str) -> Option<usize> {
        if let Some(id) = selector.strip_prefix('#') {
            return self.document.get_element_by_id(id);
        }
        self.document.query_by_tag(selector).into_iter().next()
    }

    fn get_text_content(&self, node_id: usize) -> Option<String> {
        if node_id < self.document.nodes.len() {
            Some(self.document.text_content(node_id))
        } else {
            None
        }
    }

    fn set_text_content(&mut self, node_id: usize, text: &str) -> bool {
        if node_id < self.document.nodes.len() {
            self.document.set_text_content(node_id, text);
            self.dom_mutations += 1;
            true
        } else {
            false
        }
    }

    fn set_attribute(&mut self, node_id: usize, name: &str, value: &str) -> bool {
        if node_id < self.document.nodes.len() {
            self.document.set_attr(node_id, name, value);
            self.dom_mutations += 1;
            true
        } else {
            false
        }
    }

    fn console_log(&mut self, message: &str) {
        self.diagnostics.log_console(message);
    }
}

impl<'a> JsHostBridge for DocumentJsBridge<'a> {
    fn invoke(&mut self, name: &str, args: &[Value]) -> Result<Value, &'static str> {
        match name {
            "console.log" => {
                let parts: Vec<String> = args.iter().map(Value::to_display_string).collect();
                let line = parts.join(" ");
                self.console_log(&line);
                Ok(Value::Undefined)
            }
            "document.setText" => {
                if args.len() < 2 {
                    return Err("document.setText requires (selector, text)");
                }
                let selector = args[0].to_display_string();
                let text = args[1].to_display_string();
                let Some(nid) = self.query_selector(&selector) else {
                    return Ok(Value::Bool(false));
                };
                Ok(Value::Bool(self.set_text_content(nid, &text)))
            }
            "document.getText" => {
                if args.is_empty() {
                    return Err("document.getText requires (selector)");
                }
                let selector = args[0].to_display_string();
                let Some(nid) = self.query_selector(&selector) else {
                    return Ok(Value::Null);
                };
                Ok(self.get_text_content(nid).map(Value::Str).unwrap_or(Value::Null))
            }
            "document.setAttr" => {
                if args.len() < 3 {
                    return Err("document.setAttr requires (selector, name, value)");
                }
                let selector = args[0].to_display_string();
                let attr = args[1].to_display_string();
                let val = args[2].to_display_string();
                let Some(nid) = self.query_selector(&selector) else {
                    return Ok(Value::Bool(false));
                };
                Ok(Value::Bool(self.set_attribute(nid, &attr, &val)))
            }
            _ => Err("unsupported host API in no_std runtime"),
        }
    }
}

/// Complete integrated browser runtime combining DOM, CSS, Layout, Compositor,
/// JS VM/GC/Promise/TryCatch, EventLoop, document isolation, and diagnostics.
pub struct IntegratedRuntime {
    pub engine: BrowserEngine,
    pub gc_heap: GcHeap,
    pub gc_roots: Vec<GcId>,
    pub microtasks: AsyncMicrotaskQueue,
    pub try_catch: TryCatchStack,
    pub listeners: Vec<EventListenerEntry>,
    pub diagnostics: RuntimeDiagnostics,
    pub memory_ledger: MemoryLedger,
    pub document_generation: u64,
    pub last_trace: Option<NavigationTrace>,
    pub dom_mutations: usize,
    pub last_keydown_code: Option<u32>,
}

impl IntegratedRuntime {
    pub fn new(config: AbantoConfig) -> Self {
        let mut diagnostics = RuntimeDiagnostics::new();
        diagnostics.log_boot("IntegratedRuntime initialized (#![no_std], core + alloc)");
        Self {
            engine: BrowserEngine::new(config),
            gc_heap: GcHeap::new(),
            gc_roots: Vec::new(),
            microtasks: AsyncMicrotaskQueue::new(256),
            try_catch: TryCatchStack::new(),
            listeners: Vec::new(),
            diagnostics,
            memory_ledger: MemoryLedger::new(BudgetProfile::desktop_dynamic_128mib()),
            document_generation: 0,
            last_trace: None,
            dom_mutations: 0,
            last_keydown_code: None,
        }
    }

    pub fn try_budget_alloc(&mut self, sub: SubsystemId, bytes: usize, objects: usize) -> Result<(), BudgetError> {
        self.memory_ledger.try_alloc(sub, bytes, objects)
    }

    /// Executes the full 12-stage navigation trace with strict document isolation
    /// across navigations (clears previous listeners, GC roots, and pending microtasks).
    pub fn navigate<C: PlatformClock, G: FramebufferDevice>(
        &mut self,
        url: &str,
        net: NetworkBinding,
        clock: &C,
        mut gpu: Option<&mut G>,
    ) -> NavigationTrace {
        // Isolate previous document state before loading the next document.
        self.document_generation = self.document_generation.saturating_add(1);
        self.memory_ledger = MemoryLedger::new(BudgetProfile::desktop_dynamic_128mib());
        self.listeners.clear();
        self.gc_roots.clear();
        self.microtasks = AsyncMicrotaskQueue::new(256);
        self.try_catch = TryCatchStack::new();
        self.engine.event_loop = EventLoop::new();
        self.last_keydown_code = None;

        let t0 = clock.monotonic_micros();
        let parsed = match parse_url(url) {
            Ok(p) => p,
            Err(e) => {
                let mut trace = NavigationTrace::new(url, "about:blank", self.document_generation);
                trace.record(NavigationStage::UrlInput, StageStatus::Fail, clock.monotonic_micros().saturating_sub(t0), url.len(), e);
                for stage in &NavigationStage::ALL[1..] {
                    trace.record(*stage, StageStatus::NotTested, 0, 0, "skipped due to invalid URL");
                }
                self.diagnostics.log_js_exception(e);
                self.last_trace = Some(trace.clone());
                return trace;
            }
        };

        self.engine.current_origin = parsed.origin.clone();
        let mut trace = NavigationTrace::new(url, &parsed.origin, self.document_generation);
        trace.record(
            NavigationStage::UrlInput,
            StageStatus::Pass,
            clock.monotonic_micros().saturating_sub(t0),
            url.len(),
            &format!("parsed scheme={} host={} port={} path={}", parsed.scheme, parsed.host, parsed.port, parsed.path),
        );

        let html_source = match net {
            NetworkBinding::UnboundMissingAppContextCap => {
                let gap = "Ring-3 AppContext omits net_sock_cap; kernel net syscalls exist but cannot be authorized for .aep apps";
                trace.record(NavigationStage::DnsResolution, StageStatus::Unsupported, 0, 0, gap);
                trace.record(NavigationStage::TcpQuicTransport, StageStatus::Unsupported, 0, 0, "blocked: missing net_sock_cap in AppContext");
                trace.record(NavigationStage::TlsHandshake, StageStatus::Unsupported, 0, 0, "TLS 1.3 ECDHE/X.509 handshake not wired to Ring-3 socket");
                trace.record(NavigationStage::HttpExchange, StageStatus::Unsupported, 0, 0, "HTTP/1.1, HTTP/2, HTTP/3 live exchange unbound");
                self.diagnostics.log_network(NetworkTraceEntry {
                    url: url.to_string(),
                    method: "GET".to_string(),
                    protocol: "unbound".to_string(),
                    status: StageStatus::Unsupported,
                    bytes: 0,
                    note: gap.to_string(),
                });
                String::new()
            }
            NetworkBinding::SuppliedDocument { protocol, tls_verified, html } => {
                trace.record(NavigationStage::DnsResolution, StageStatus::NotTested, 0, 0, "bypassed: caller supplied local/fixture document bytes");
                trace.record(NavigationStage::TcpQuicTransport, StageStatus::NotTested, 0, 0, "bypassed: caller supplied local/fixture document bytes");
                if parsed.scheme == "https" && !tls_verified {
                    trace.record(NavigationStage::TlsHandshake, StageStatus::NotTested, 0, 0, "no live TLS 1.3 handshake performed");
                } else if tls_verified {
                    trace.record(NavigationStage::TlsHandshake, StageStatus::Pass, 0, 0, "verified by supplied transport");
                } else {
                    trace.record(NavigationStage::TlsHandshake, StageStatus::NotTested, 0, 0, "non-TLS scheme");
                }
                trace.record(
                    NavigationStage::HttpExchange,
                    StageStatus::Partial,
                    0,
                    html.len(),
                    &format!("loaded {} bytes via {} supplied buffer (no live socket)", html.len(), protocol),
                );
                self.diagnostics.log_network(NetworkTraceEntry {
                    url: url.to_string(),
                    method: "GET".to_string(),
                    protocol: protocol.to_string(),
                    status: StageStatus::Partial,
                    bytes: html.len(),
                    note: "supplied document bytes (not live internet fetch)".to_string(),
                });
                html
            }
        };

        if html_source.is_empty() {
            for stage in &NavigationStage::ALL[5..] {
                trace.record(*stage, StageStatus::NotTested, 0, 0, "no HTML payload available");
            }
            self.last_trace = Some(trace.clone());
            return trace;
        }

        // Stage 6: HTML Parsing
        let t_parse = clock.monotonic_micros();
        let _ = self.memory_ledger.try_alloc(SubsystemId::HtmlParser, html_source.len().min(64 * 1024), 1);
        self.engine.document = parse_html(&html_source);
        let parse_dt = clock.monotonic_micros().saturating_sub(t_parse);
        let parse_errors = self.engine.document.errors.len();
        trace.record(
            NavigationStage::HtmlParsing,
            if parse_errors == 0 { StageStatus::Pass } else { StageStatus::Partial },
            parse_dt,
            html_source.len(),
            &format!("parsed {} bytes, {} errors", html_source.len(), parse_errors),
        );

        // Stage 7: DOM Construction
        let dom_nodes = self.engine.document.nodes.len();
        let _ = self.memory_ledger.try_alloc(SubsystemId::Dom, dom_nodes * 64, dom_nodes);
        trace.record(
            NavigationStage::DomConstruction,
            if dom_nodes > 1 { StageStatus::Pass } else { StageStatus::Fail },
            0,
            dom_nodes,
            &format!("arena DOM nodes={}", dom_nodes),
        );

        // Stage 8: CSS Style Cascade
        let t_css = clock.monotonic_micros();
        let css = self.engine.document.extract_raw_blocks("style");
        let _ = self.memory_ledger.try_alloc(SubsystemId::Cssom, css.len(), dom_nodes.min(512));
        let styles = compute_styles(&self.engine.document, &css);
        let css_dt = clock.monotonic_micros().saturating_sub(t_css);
        trace.record(
            NavigationStage::CssStyleCascade,
            StageStatus::Pass,
            css_dt,
            css.len(),
            &format!("computed styles from {} bytes inline CSS", css.len()),
        );

        // Stage 9: Layout Computation
        let t_layout = clock.monotonic_micros();
        let _ = self.memory_ledger.try_alloc(SubsystemId::LayoutEngine, dom_nodes * 96, dom_nodes);
        let layout = layout_document(&self.engine.document, &styles, self.engine.config.viewport_width as f32);
        let layout_dt = clock.monotonic_micros().saturating_sub(t_layout);
        trace.record(
            NavigationStage::LayoutComputation,
            StageStatus::Pass,
            layout_dt,
            0,
            &format!("viewport={}x{}", self.engine.config.viewport_width, self.engine.config.viewport_height),
        );

        // Stage 10: Display List Generation
        let t_dl = clock.monotonic_micros();
        let display_list = build_display_list(&layout);
        let dl_dt = clock.monotonic_micros().saturating_sub(t_dl);
        let dl_len = display_list.len();
        let _ = self.memory_ledger.try_alloc(SubsystemId::DisplayList, dl_len * 48, dl_len);
        trace.record(
            NavigationStage::DisplayListGeneration,
            StageStatus::Pass,
            dl_dt,
            dl_len,
            &format!("emitted {} display commands", dl_len),
        );

        // Stage 11: Compositing
        let t_comp = clock.monotonic_micros();
        self.engine.compositor = SoftwareCompositor::new(
            self.engine.config.viewport_width.max(1),
            self.engine.config.viewport_height.max(1),
        );
        self.engine.compositor.execute(&display_list);
        let comp_dt = clock.monotonic_micros().saturating_sub(t_comp);
        let fb_len = self.engine.compositor.framebuffer.len();
        let dirty_count = self.engine.compositor.dirty.len();
        trace.record(
            NavigationStage::Compositing,
            StageStatus::Pass,
            comp_dt,
            fb_len * 4,
            &format!("composited {} ARGB8888 pixels ({} dirty rects)", fb_len, dirty_count),
        );

        self.diagnostics.render.dom_nodes = dom_nodes;
        self.diagnostics.render.style_bytes = css.len();
        self.diagnostics.render.display_commands = dl_len;
        self.diagnostics.render.framebuffer_pixels = fb_len;
        self.diagnostics.render.dirty_rects = dirty_count;

        // Stage 12: GPU Presentation
        if let Some(fb) = gpu.as_deref_mut() {
            let dirty = [DirtyRect {
                x: 0,
                y: 0,
                width: self.engine.config.viewport_width.max(1),
                height: self.engine.config.viewport_height.max(1),
            }];
            let t_gpu = clock.monotonic_micros();
            match fb.present_argb8888(&self.engine.compositor.framebuffer, &dirty) {
                Ok(()) => {
                    self.diagnostics.render.gpu_presents = self.diagnostics.render.gpu_presents.saturating_add(1);
                    trace.record(
                        NavigationStage::GpuPresentation,
                        StageStatus::Pass,
                        clock.monotonic_micros().saturating_sub(t_gpu),
                        fb_len * 4,
                        "presented ARGB8888 framebuffer via FramebufferDevice",
                    );
                }
                Err(e) => {
                    let msg = format!("GPU present failed: {:?}", e);
                    self.diagnostics.log_crash(&msg);
                    trace.record(NavigationStage::GpuPresentation, StageStatus::Fail, 0, 0, &msg);
                }
            }
        } else {
            trace.record(
                NavigationStage::GpuPresentation,
                StageStatus::NotTested,
                0,
                0,
                "no FramebufferDevice bound (requires QEMU/hardware or AsutraCommandRing)",
            );
        }

        self.last_trace = Some(trace.clone());
        trace
    }

    /// Executes bytecode against the live DOM & console diagnostics, recording errors and timeouts.
    pub fn execute_js(&mut self, constants: Vec<Value>, code: &[OpCode], max_steps: usize) -> Result<Value, &'static str> {
        let mut vm = Vm::new(constants, 16);
        vm.step_limit = max_steps.max(1);
        let mut bridge = DocumentJsBridge {
            document: &mut self.engine.document,
            diagnostics: &mut self.diagnostics,
            dom_mutations: 0,
        };
        let result = vm.run_with_host(code, &mut bridge);
        self.dom_mutations = self.dom_mutations.saturating_add(bridge.dom_mutations);
        match result {
            Ok(v) => {
                for line in vm.output {
                    self.diagnostics.log_console(&line);
                }
                Ok(v)
            }
            Err(err) => {
                if err == "JS step limit exceeded" {
                    self.diagnostics.log_timeout(err);
                } else {
                    self.diagnostics.log_js_exception(err);
                }
                Err(err)
            }
        }
    }

    pub fn register_click_listener(&mut self, target_id: &str, mutation_target_id: &str, replacement_text: &str) -> bool {
        let Some(node_id) = self.engine.document.get_element_by_id(target_id) else {
            return false;
        };
        self.listeners.push(EventListenerEntry {
            node_id,
            kind: DomEventKind::Click,
            mutation_target_id: mutation_target_id.to_string(),
            replacement_text: replacement_text.to_string(),
        });
        true
    }

    pub fn register_keydown_listener(&mut self, target_id: &str, mutation_target_id: &str, replacement_text: &str) -> bool {
        let Some(node_id) = self.engine.document.get_element_by_id(target_id) else {
            return false;
        };
        self.listeners.push(EventListenerEntry {
            node_id,
            kind: DomEventKind::KeyDown,
            mutation_target_id: mutation_target_id.to_string(),
            replacement_text: replacement_text.to_string(),
        });
        true
    }

    /// Dispatches a click or keydown event to registered DOM listeners, mutating the DOM
    /// and re-rendering the compositor when a mutation occurs.
    pub fn dispatch_event(&mut self, event: AbantoEvent, target_id: &str) -> usize {
        let kind = match event.kind {
            1 => DomEventKind::Click,
            2 => {
                self.last_keydown_code = Some(event.code);
                DomEventKind::KeyDown
            }
            _ => return 0,
        };
        let Some(node_id) = self.engine.document.get_element_by_id(target_id) else {
            return 0;
        };
        let matches: Vec<(String, String)> = self
            .listeners
            .iter()
            .filter(|l| l.node_id == node_id && l.kind == kind)
            .map(|l| (l.mutation_target_id.clone(), l.replacement_text.clone()))
            .collect();

        let mut fired = 0usize;
        for (mut_target, text) in matches {
            if let Some(tid) = self.engine.document.get_element_by_id(&mut_target) {
                self.engine.document.set_text_content(tid, &text);
                self.dom_mutations = self.dom_mutations.saturating_add(1);
                self.diagnostics.log_console(&format!("event:{:?} #{} -> #{}='{}'", kind, target_id, mut_target, text));
                fired += 1;
            }
        }
        if fired > 0 {
            self.engine.render();
        }
        fired
    }

    /// Settles a Promise, drains its microtask continuations, and runs one `EventLoop` turn.
    pub fn settle_and_drain_promise<C: PlatformClock>(
        &mut self,
        promise: &mut PromiseRecord,
        outcome: VmOutcome,
        clock: &C,
    ) -> usize {
        let queued = self.microtasks.settle_promise(promise, outcome);
        let mut ran = Vec::new();
        let el = &mut self.engine.event_loop;
        self.microtasks.drain(|cont| {
            el.queue_microtask(cont.task_id as u64);
        });
        self.engine.event_loop.turn(clock, |task_id| {
            ran.push(task_id);
        });
        for id in &ran {
            self.diagnostics.log_console(&format!("microtask:{}", id));
        }
        if queued == 0 && ran.is_empty() {
            0
        } else {
            ran.len()
        }
    }

    pub fn collect_gc(&mut self) -> usize {
        let reclaimed = self.gc_heap.collect(&self.gc_roots);
        self.diagnostics.memory.gc_collections = self.diagnostics.memory.gc_collections.saturating_add(1);
        self.diagnostics.memory.gc_reclaimed_total = self.diagnostics.memory.gc_reclaimed_total.saturating_add(reclaimed);
        self.diagnostics.memory.gc_live_objects = self.gc_heap.live_count();
        reclaimed
    }

    pub fn collect_gc_step(&mut self, work_budget: usize) -> (bool, usize) {
        if self.gc_heap.gc_phase() == abanto_js::es_core::GcPhase::Idle {
            self.gc_heap.start_incremental_gc(&self.gc_roots);
        }
        let (done, reclaimed) = self.gc_heap.step_incremental_gc(work_budget);
        if done {
            self.diagnostics.memory.gc_collections = self.diagnostics.memory.gc_collections.saturating_add(1);
        }
        self.diagnostics.memory.gc_reclaimed_total = self.diagnostics.memory.gc_reclaimed_total.saturating_add(reclaimed);
        self.diagnostics.memory.gc_live_objects = self.gc_heap.live_count();
        (done, reclaimed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abanto_kernel_hal::HalError;
    use alloc::vec;

    struct TestClock(u64);
    impl PlatformClock for TestClock {
        fn monotonic_micros(&self) -> u64 {
            self.0
        }
        fn sleep_micros(&self, _micros: u64) {}
    }

    struct TestFramebuffer {
        presented: bool,
        last_pixel: u32,
        w: u32,
        h: u32,
    }
    impl FramebufferDevice for TestFramebuffer {
        fn dimensions(&self) -> (u32, u32) {
            (self.w, self.h)
        }
        fn stride_pixels(&self) -> u32 {
            self.w
        }
        fn present_argb8888(&mut self, pixels: &[u32], _dirty: &[DirtyRect]) -> Result<(), HalError> {
            self.presented = true;
            self.last_pixel = pixels.get(2 * (self.w as usize) + 2).copied().unwrap_or(0);
            Ok(())
        }
    }

    fn test_cfg() -> AbantoConfig {
        AbantoConfig {
            abi_version: crate::ABANTO_ABI_VERSION,
            viewport_width: 32,
            viewport_height: 32,
            enable_js: 1,
            enable_wasm: 1,
            _reserved: [0; 2],
        }
    }

    #[test]
    fn navigation_trace_honestly_reports_unbound_ring3_network() {
        let mut rt = IntegratedRuntime::new(test_cfg());
        let clock = TestClock(100);
        let trace = rt.navigate::<TestClock, TestFramebuffer>(
            "https://example.org/app",
            NetworkBinding::UnboundMissingAppContextCap,
            &clock,
            None,
        );
        assert_eq!(trace.stages.len(), 12);
        assert_eq!(trace.status_of(NavigationStage::UrlInput), Some(StageStatus::Pass));
        assert_eq!(trace.status_of(NavigationStage::DnsResolution), Some(StageStatus::Unsupported));
        assert_eq!(trace.status_of(NavigationStage::TcpQuicTransport), Some(StageStatus::Unsupported));
        assert_eq!(trace.status_of(NavigationStage::TlsHandshake), Some(StageStatus::Unsupported));
        assert_eq!(trace.status_of(NavigationStage::HttpExchange), Some(StageStatus::Unsupported));
        assert_eq!(trace.status_of(NavigationStage::GpuPresentation), Some(StageStatus::NotTested));
        assert_eq!(rt.diagnostics.network_traces.len(), 1);
    }

    #[test]
    fn end_to_end_12_stage_render_and_gpu_present() {
        let mut rt = IntegratedRuntime::new(test_cfg());
        let clock = TestClock(200);
        let mut fb = TestFramebuffer { presented: false, last_pixel: 0, w: 32, h: 32 };
        let html = "<style>div { background-color: #00aa55; padding: 6px; }</style><div id=\"box\">Hello</div>";
        let trace = rt.navigate(
            "https://local.test/index.html",
            NetworkBinding::SuppliedDocument {
                protocol: "local-fixture",
                tls_verified: false,
                html: html.to_string(),
            },
            &clock,
            Some(&mut fb),
        );
        assert_eq!(trace.stages.len(), 12);
        assert_eq!(trace.status_of(NavigationStage::HtmlParsing), Some(StageStatus::Pass));
        assert_eq!(trace.status_of(NavigationStage::DomConstruction), Some(StageStatus::Pass));
        assert_eq!(trace.status_of(NavigationStage::CssStyleCascade), Some(StageStatus::Pass));
        assert_eq!(trace.status_of(NavigationStage::LayoutComputation), Some(StageStatus::Pass));
        assert_eq!(trace.status_of(NavigationStage::DisplayListGeneration), Some(StageStatus::Pass));
        assert_eq!(trace.status_of(NavigationStage::Compositing), Some(StageStatus::Pass));
        assert_eq!(trace.status_of(NavigationStage::GpuPresentation), Some(StageStatus::Pass));
        assert!(fb.presented);
        assert_eq!(fb.last_pixel, 0xFF00_AA55);
    }

    #[test]
    fn js_dom_mutation_and_event_dispatch_and_isolation() {
        let mut rt = IntegratedRuntime::new(test_cfg());
        let clock = TestClock(300);
        let html = "<div id=\"status\">init</div><button id=\"btn\">Go</button>";
        let _ = rt.navigate::<TestClock, TestFramebuffer>(
            "http://local.test/page1",
            NetworkBinding::SuppliedDocument {
                protocol: "local-fixture",
                tls_verified: false,
                html: html.to_string(),
            },
            &clock,
            None,
        );

        let consts = vec![
            Value::Str("#status".to_string()),
            Value::Str("js-updated".to_string()),
        ];
        let real_code = [
            OpCode::PushConst(0),
            OpCode::PushConst(1),
            OpCode::CallHost("document.setText".to_string(), 2),
            OpCode::Halt,
        ];
        let out = rt.execute_js(consts, &real_code, 64).unwrap();
        assert_eq!(out, Value::Bool(true));
        let status_id = rt.engine.document.get_element_by_id("status").unwrap();
        assert_eq!(rt.engine.document.text_content(status_id), "js-updated");

        assert!(rt.register_click_listener("btn", "status", "clicked"));
        assert!(rt.register_keydown_listener("btn", "status", "keypressed"));
        assert_eq!(
            rt.dispatch_event(AbantoEvent { kind: 1, x: 4, y: 4, code: 0 }, "btn"),
            1
        );
        assert_eq!(rt.engine.document.text_content(status_id), "clicked");
        assert_eq!(
            rt.dispatch_event(AbantoEvent { kind: 2, x: 0, y: 0, code: 13 }, "btn"),
            1
        );
        assert_eq!(rt.engine.document.text_content(status_id), "keypressed");
        assert_eq!(rt.last_keydown_code, Some(13));

        // Navigating clears listeners and increments document generation (isolation).
        let _ = rt.navigate::<TestClock, TestFramebuffer>(
            "http://local.test/page2",
            NetworkBinding::SuppliedDocument {
                protocol: "local-fixture",
                tls_verified: false,
                html: "<div id=\"status\">fresh</div><button id=\"btn\">New</button>".to_string(),
            },
            &clock,
            None,
        );
        assert_eq!(rt.document_generation, 2);
        assert_eq!(rt.listeners.len(), 0);
        assert_eq!(
            rt.dispatch_event(AbantoEvent { kind: 1, x: 4, y: 4, code: 0 }, "btn"),
            0
        );
    }

    #[test]
    fn promise_microtask_drain_timeout_and_gc_diagnostics() {
        let mut rt = IntegratedRuntime::new(test_cfg());
        let clock = TestClock(500);
        let mut p = PromiseRecord::new();
        p.on_fulfilled.push(7);
        p.on_fulfilled.push(9);
        let ran = rt.settle_and_drain_promise(&mut p, VmOutcome::Ok(Value::Number(42.0)), &clock);
        assert_eq!(ran, 2);
        assert!(rt.diagnostics.console_logs.iter().any(|l| l == "microtask:7"));

        // Infinite loop triggers step-limit timeout diagnostic.
        let loop_code = [OpCode::Jump(0)];
        assert_eq!(rt.execute_js(vec![], &loop_code, 10), Err("JS step limit exceeded"));
        assert_eq!(rt.diagnostics.timeout_reports.len(), 1);

        // GC reclaims unreachable object while retaining rooted object.
        let rooted = rt.gc_heap.alloc_object(None);
        let _garbage = rt.gc_heap.alloc_object(None);
        rt.gc_roots.push(rooted);
        let reclaimed = rt.collect_gc();
        assert_eq!(reclaimed, 1);
        assert_eq!(rt.diagnostics.memory.gc_live_objects, 1);
        assert_eq!(rt.diagnostics.memory.gc_reclaimed_total, 1);
    }
}
