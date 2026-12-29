import awePySource from '../../awe.py?raw';
import verifiedAdapterSource from '../../abanto-web-engine/crates/abanto-kernel-hal/src/kernel_v8_1_adapter.rs?raw';
import esCoreSource from '../../abanto-web-engine/crates/abanto-js/src/es_core.rs?raw';
import phase3NetSource from '../../abanto-web-engine/crates/abanto-net/src/phase3_net.rs?raw';
import gridPosSource from '../../abanto-web-engine/crates/abanto-layout/src/grid_pos.rs?raw';
import textShapingSource from '../../abanto-web-engine/crates/abanto-render/src/text_shaping.rs?raw';
import imageFormatsSource from '../../abanto-web-engine/crates/abanto-media/src/image_formats.rs?raw';
import avSyncSource from '../../abanto-web-engine/crates/abanto-media/src/av_sync.rs?raw';
import es2023Source from '../../abanto-web-engine/crates/abanto-js/src/es2023_runtime.rs?raw';
import tlsH2Source from '../../abanto-web-engine/crates/abanto-net/src/tls_h2_codec.rs?raw';
import compositorV2Source from '../../abanto-web-engine/crates/abanto-render/src/compositor_v2.rs?raw';
import audioRfcCheckSource from '../../abanto-web-engine/crates/abanto-media/src/audio_rfc_check.rs?raw';
import browserShellRsSource from '../../abanto-web-engine/crates/abanto-sdk/src/browser_shell.rs?raw';
import audioRfcSource from '../../docs/KERNEL_AUDIO_ABI_RFC.md?raw';
import siteSuiteSource from '../../compat_tests/site_suite.json?raw';
import probeScriptSource from '../../compat_tests/probe_real_sites.py?raw';
import phase4ProbesSource from '../../compat_tests/phase4_probes.json?raw';
import auditKernelPySource from '../../tools/audit_kernel_adapter.py?raw';
import cryptoProtoPySource from '../../tests/verify_phase4_1_crypto_protocol.py?raw';
import phase41TestsTsSource from '../../tests/run_phase4_1_browser_tests.ts?raw';
import genPhase41PySource from '../../tools/generate_phase4_1_report.py?raw';
import phase41ReportSource from '../../reports/phase4_1_validation.json?raw';
import rustToolchainToml from '../../abanto-web-engine/rust-toolchain.toml?raw';
import nativeRunnerSh from '../../scripts/run_phase4_2_native.sh?raw';
import genPhase42PySource from '../../tools/generate_phase4_2_report.py?raw';
import phase42ReportSource from '../../reports/phase4_2_validation.json?raw';
import runtimePipelineRsSource from '../../abanto-web-engine/crates/abanto-sdk/src/runtime_pipeline.rs?raw';
import browserAppCargoToml from '../../abanto-web-engine/runtime/abanto-browser-app/Cargo.toml?raw';
import browserAppLd from '../../abanto-web-engine/runtime/abanto-browser-app/app-aep.ld?raw';
import browserAppMainRs from '../../abanto-web-engine/runtime/abanto-browser-app/src/main.rs?raw';
import packAepPySource from '../../tools/pack_aep.py?raw';
import qemuRunnerSh from '../../scripts/run_phase4_3_qemu.sh?raw';
import genPhase43PySource from '../../tools/generate_phase4_3_report.py?raw';
import phase43ReportSource from '../../reports/phase4_3_validation.json?raw';
import capRfcMdSource from '../../docs/KERNEL_CAPABILITY_INTEGRATION_RFC.md?raw';
import verifyAep8PySource from '../../tools/verify_aep8_loader.py?raw';
import qemuP44ShSource from '../../scripts/run_phase4_4_qemu.sh?raw';
import genPhase44PySource from '../../tools/generate_phase4_4_report.py?raw';
import phase44ReportSource from '../../reports/phase4_4_validation.json?raw';
import phase44QemuStatusSource from '../../reports/phase4_4_qemu_status.json?raw';
const phase44SerialLogSource =
  '# phase4_4_qemu_serial.log was excluded from version control (*.log).\n' +
  '# Status: NOT_TESTED (qemu-system-x86_64 is not installed in this environment).\n' +
  '# Run scripts/run_phase4_4_qemu.sh in a QEMU-enabled environment to capture serial output.\n';
import abiV83ReadinessSource from '../../abanto-web-engine/crates/abanto-kernel-hal/src/abi_v8_3_readiness.rs?raw';
import abiV83LiveSource from '../../abanto-web-engine/crates/abanto-kernel-hal/src/abi_v8_3_live.rs?raw';
import integrationPlanSource from '../../docs/KERNEL_ABI_V8_3_INTEGRATION_PLAN.md?raw';
import genPhase45PySource from '../../tools/generate_phase4_5_report.py?raw';
import phase45ReportSource from '../../reports/phase4_5_validation.json?raw';
import htmlEntitiesSource from '../../abanto-web-engine/crates/abanto-html/src/entities.rs?raw';
import htmlTokenizerSource from '../../abanto-web-engine/crates/abanto-html/src/tokenizer.rs?raw';
import htmlTreeBuilderSource from '../../abanto-web-engine/crates/abanto-html/src/tree_builder.rs?raw';
import htmlDomSource from '../../abanto-web-engine/crates/abanto-html/src/dom.rs?raw';
import htmlWhatwgTestsSource from '../../abanto-web-engine/crates/abanto-html/tests/whatwg_html_tests.rs?raw';
import phase5DocSource from '../../docs/PHASE5_HTML_ENGINE.md?raw';
import genPhase5PySource from '../../tools/generate_phase5_report.py?raw';
import phase5ReportSource from '../../reports/phase5_validation.json?raw';
import memoryBudgetSource from '../../abanto-web-engine/crates/abanto-kernel-hal/src/memory_budget.rs?raw';
import zeroHeapTestsSource from '../../abanto-web-engine/crates/abanto-sdk/tests/zero_heap_ring3_tests.rs?raw';
import verifyZeroHeapPySource from '../../tools/verify_zero_heap_and_ring3.py?raw';
import zeroHeapReportSource from '../../reports/zero_heap_validation.json?raw';
import ring3DocSource from '../../docs/architecture/RING3_EXECUTION.md?raw';
import zeroHeapDocSource from '../../docs/architecture/ZERO_HEAP_POLICY.md?raw';
import memoryBudgetsDocSource from '../../docs/architecture/MEMORY_BUDGETS.md?raw';
import { RUST_WORKSPACE_FILES } from '../data/rustSources';
import { RUST_WORKSPACE_FILES_EXTENDED } from '../data/rustSourcesExtended';
import type { RustSourceFile } from '../data/rustSources';

export const ALL_RUST_FILES: RustSourceFile[] = [
  ...RUST_WORKSPACE_FILES,
  ...RUST_WORKSPACE_FILES_EXTENDED,
];

export const PHASE3_SUBMODULE_FILES: RustSourceFile[] = [
  { id: 'kernel-adapter-verified', crateName: 'abanto-kernel-hal', path: 'crates/abanto-kernel-hal/src/kernel_v8_1_adapter.rs', subsystem: 'overview', description: 'Verified Kernel V8.1/ABI v8.2 HAL adapter gated by abanto-kernel-v8-1 feature.', code: verifiedAdapterSource },
  { id: 'js-es-core', crateName: 'abanto-js', path: 'crates/abanto-js/src/es_core.rs', subsystem: 'js', description: 'Mark-and-sweep GC heap, closures, prototype lookup, Promise records & module cycle graph.', code: esCoreSource },
  { id: 'net-phase3', crateName: 'abanto-net', path: 'crates/abanto-net/src/phase3_net.rs', subsystem: 'net', description: 'TLS 1.3 handshake states, ASN.1 DER TLV parser, HTTP redirects, HPACK int & stored DEFLATE.', code: phase3NetSource },
  { id: 'layout-grid', crateName: 'abanto-layout', path: 'crates/abanto-layout/src/grid_pos.rs', subsystem: 'layout', description: 'CSS Grid 1D track solver (Px/Fr/Auto), positioning modes & @media width evaluator.', code: gridPosSource },
  { id: 'render-shaping', crateName: 'abanto-render', path: 'crates/abanto-render/src/text_shaping.rs', subsystem: 'render', description: 'Unicode script segmentation (Latin/Bengali/Arabic/CJK), RTL tags & SFNT directory parser.', code: textShapingSource },
  { id: 'media-images', crateName: 'abanto-media', path: 'crates/abanto-media/src/image_formats.rs', subsystem: 'media', description: 'GIF87a/89a, JPEG SOF0/SOF2, WebP VP8X & SVG dimension header parsers.', code: imageFormatsSource },
  { id: 'media-avsync', crateName: 'abanto-media', path: 'crates/abanto-media/src/av_sync.rs', subsystem: 'media', description: 'H.264/VP9/AV1/AAC/Opus codec licensing registry, PTS A/V sync & bounded media queue.', code: avSyncSource },
];

export const PHASE4_SUBMODULE_FILES: RustSourceFile[] = [
  { id: 'js-es2023', crateName: 'abanto-js', path: 'crates/abanto-js/src/es2023_runtime.rs', subsystem: 'js', description: 'Phase 4 DomBridge, TryCatchStack, AsyncMicrotaskQueue, ClassDescriptor & array helpers.', code: es2023Source },
  { id: 'net-tls-h2', crateName: 'abanto-net', path: 'crates/abanto-net/src/tls_h2_codec.rs', subsystem: 'net', description: 'Phase 4 FIPS 180-4 SHA-256, HMAC-SHA256, HKDF-Extract, HPACK decoder, QUIC header & gzip CRC32.', code: tlsH2Source },
  { id: 'render-comp-v2', crateName: 'abanto-render', path: 'crates/abanto-render/src/compositor_v2.rs', subsystem: 'render', description: 'Phase 4 tiled 256×256 dirty-rect compositor, z-index sorter & scroll viewport culling.', code: compositorV2Source },
  { id: 'media-audio-rfc', crateName: 'abanto-media', path: 'crates/abanto-media/src/audio_rfc_check.rs', subsystem: 'media', description: 'Phase 4 Kernel Audio ABI RFC v8.3 header layout & wrap-around PCM ring verifier.', code: audioRfcCheckSource },
  { id: 'sdk-browser-shell', crateName: 'abanto-sdk', path: 'crates/abanto-sdk/src/browser_shell.rs', subsystem: 'sdk', description: 'Phase 4 multi-tab BrowserShell SDK with history stack, reload & input dispatch.', code: browserShellRsSource },
  { id: 'sdk-runtime-pipeline', crateName: 'abanto-sdk', path: 'crates/abanto-sdk/src/runtime_pipeline.rs', subsystem: 'sdk', description: 'Phase 4.3 12-stage navigation trace, JS-DOM-EventLoop bridge & diagnostics.', code: runtimePipelineRsSource },
  { id: 'runtime-aep-main', crateName: 'abanto-browser-app', path: 'runtime/abanto-browser-app/src/main.rs', subsystem: 'sdk', description: 'Phase 4.3 Ring-3 AEP8 (#![no_std] #![no_main]) browser runtime target.', code: browserAppMainRs },
  { id: 'hal-abi-v83', crateName: 'abanto-kernel-hal', path: 'crates/abanto-kernel-hal/src/abi_v8_3_readiness.rs', subsystem: 'overview', description: 'Phase 4.5 AppContextV2Tail negotiation, capability bounds & revocation tests.', code: abiV83ReadinessSource },
  { id: 'hal-abi-v83-live', crateName: 'abanto-kernel-hal', path: 'crates/abanto-kernel-hal/src/abi_v8_3_live.rs', subsystem: 'overview', description: 'Live ABI v8.3 bindings: AppContextV2Tail reader, AsutraAudioRing, AudioSubmit=37 & zero-copy IPC surfaces.', code: abiV83LiveSource },
];

export const PHASE5_SUBMODULE_FILES: RustSourceFile[] = [
  { id: 'html-entities', crateName: 'abanto-html', path: 'crates/abanto-html/src/entities.rs', subsystem: 'html', description: 'Phase 5 WHATWG numeric C1 replacement & named HTML5 character reference decoder.', code: htmlEntitiesSource },
  { id: 'html-tokenizer', crateName: 'abanto-html', path: 'crates/abanto-html/src/tokenizer.rs', subsystem: 'html', description: 'Phase 5 finite-state HTML5 tokenizer (Data, RCDATA, RAWTEXT, ScriptData, attrs, comments, DOCTYPE).', code: htmlTokenizerSource },
  { id: 'html-tree-builder', crateName: 'abanto-html', path: 'crates/abanto-html/src/tree_builder.rs', subsystem: 'html', description: 'Phase 5 HTML5 Tree Builder, implicit closes, Adoption Agency & table foster parenting.', code: htmlTreeBuilderSource },
  { id: 'html-dom', crateName: 'abanto-html', path: 'crates/abanto-html/src/dom.rs', subsystem: 'html', description: 'Phase 5 arena-indexed DOM (Node, Document, Element, Text), selectors, mutations & §13.3 serialization.', code: htmlDomSource },
  { id: 'html-whatwg-tests', crateName: 'abanto-html', path: 'crates/abanto-html/tests/whatwg_html_tests.rs', subsystem: 'html', description: 'Phase 5 WHATWG-inspired tree construction, tokenizer & DOM integration suite.', code: htmlWhatwgTestsSource },
];

export const RING3_ZERO_HEAP_FILES: RustSourceFile[] = [
  { id: 'hal-memory-budget', crateName: 'abanto-kernel-hal', path: 'crates/abanto-kernel-hal/src/memory_budget.rs', subsystem: 'overview', description: 'StaticFreeListAllocator (.bss pool), FixedVec, FixedArenaPool, 10-subsystem MemoryLedger & Ring-3 guards.', code: memoryBudgetSource },
  { id: 'sdk-zero-heap-tests', crateName: 'abanto-sdk', path: 'crates/abanto-sdk/tests/zero_heap_ring3_tests.rs', subsystem: 'sdk', description: 'Ring-3 security, static pool allocator coalescing, tricolor incremental GC & crate memory limit tests.', code: zeroHeapTestsSource },
];

export const BROWSEABLE_WORKSPACE_FILES: RustSourceFile[] = [
  ...ALL_RUST_FILES,
  ...PHASE3_SUBMODULE_FILES,
  ...PHASE4_SUBMODULE_FILES,
  ...PHASE5_SUBMODULE_FILES,
  ...RING3_ZERO_HEAP_FILES,
];

const CRATE_DEPS_MAP: Record<string, string> = {
  'abanto-kernel-hal': 'abanto-abi = { path = "../../../abanto-kernel-v8.1/abanto-kernel-v8.0/crates/abanto-abi", optional = true }\n',
  'abanto-css': 'abanto-html = { path = "../abanto-html" }\n',
  'abanto-layout': 'abanto-html = { path = "../abanto-html" }\nabanto-css = { path = "../abanto-css" }\n',
  'abanto-render': 'abanto-kernel-hal = { path = "../abanto-kernel-hal" }\nabanto-layout = { path = "../abanto-layout" }\n',
  'abanto-net': 'abanto-kernel-hal = { path = "../abanto-kernel-hal" }\n',
  'abanto-runtime': 'abanto-kernel-hal = { path = "../abanto-kernel-hal" }\n',
  'abanto-media': 'abanto-kernel-hal = { path = "../abanto-kernel-hal" }\n',
  'abanto-sdk': 'abanto-kernel-hal = { path = "../abanto-kernel-hal" }\nabanto-html = { path = "../abanto-html" }\nabanto-css = { path = "../abanto-css" }\nabanto-layout = { path = "../abanto-layout" }\nabanto-render = { path = "../abanto-render" }\nabanto-js = { path = "../abanto-js" }\nabanto-wasm = { path = "../abanto-wasm" }\nabanto-net = { path = "../abanto-net" }\nabanto-runtime = { path = "../abanto-runtime" }\nabanto-media = { path = "../abanto-media" }\n',
};

export function downloadTextFile(filename: string, content: string, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

// Generate a single self-extracting shell script containing awe.py + full Cargo workspace
export function buildWorkspaceBootstrapScript(extraAdapterRust?: string): string {
  const lines: string[] = [
    '#!/usr/bin/env bash',
    'set -euo pipefail',
    'ROOT="abanto-web-engine"',
    'echo "Extracting ABANTO Web Engine (no_std Rust workspace) + awe.py"',
    'cat <<\'__ABANTO_AWE_EOF__\' > "awe.py"',
    awePySource,
    '__ABANTO_AWE_EOF__',
    'chmod +x awe.py',
  ];

  const files = [...ALL_RUST_FILES];
  const extraFiles: RustSourceFile[] = [
    { id: 'kernel-adapter-verified', crateName: 'abanto-kernel-v8-1-adapter', path: 'crates/abanto-kernel-hal/src/kernel_v8_1_adapter.rs', subsystem: 'overview', description: 'Verified Kernel V8.1/ABI v8.2 HAL adapter', code: extraAdapterRust || verifiedAdapterSource },
    { id: 'js-es-core', crateName: 'abanto-phase3-mod', path: 'crates/abanto-js/src/es_core.rs', subsystem: 'js', description: 'GC, closures, Promise, modules', code: esCoreSource },
    { id: 'net-phase3', crateName: 'abanto-phase3-mod', path: 'crates/abanto-net/src/phase3_net.rs', subsystem: 'net', description: 'DER TLV, HPACK, redirects, stored inflate', code: phase3NetSource },
    { id: 'layout-grid', crateName: 'abanto-phase3-mod', path: 'crates/abanto-layout/src/grid_pos.rs', subsystem: 'layout', description: 'CSS Grid, positioning, media queries', code: gridPosSource },
    { id: 'render-shaping', crateName: 'abanto-phase3-mod', path: 'crates/abanto-render/src/text_shaping.rs', subsystem: 'render', description: 'Unicode script runs & SFNT parser', code: textShapingSource },
    { id: 'media-images', crateName: 'abanto-phase3-mod', path: 'crates/abanto-media/src/image_formats.rs', subsystem: 'media', description: 'GIF, JPEG, WebP, SVG headers', code: imageFormatsSource },
    { id: 'media-avsync', crateName: 'abanto-phase3-mod', path: 'crates/abanto-media/src/av_sync.rs', subsystem: 'media', description: 'A/V PTS sync & codec registry', code: avSyncSource },
    { id: 'js-es2023', crateName: 'abanto-phase3-mod', path: 'crates/abanto-js/src/es2023_runtime.rs', subsystem: 'js', description: 'Phase 4 ES2023 runtime primitives', code: es2023Source },
    { id: 'net-tls-h2', crateName: 'abanto-phase3-mod', path: 'crates/abanto-net/src/tls_h2_codec.rs', subsystem: 'net', description: 'Phase 4 SHA-256/HKDF/HPACK/QUIC/gzip', code: tlsH2Source },
    { id: 'render-comp-v2', crateName: 'abanto-phase3-mod', path: 'crates/abanto-render/src/compositor_v2.rs', subsystem: 'render', description: 'Phase 4 tiled compositor & culling', code: compositorV2Source },
    { id: 'media-audio-rfc', crateName: 'abanto-phase3-mod', path: 'crates/abanto-media/src/audio_rfc_check.rs', subsystem: 'media', description: 'Phase 4 Audio ABI RFC ring check', code: audioRfcCheckSource },
    { id: 'sdk-browser-shell', crateName: 'abanto-phase3-mod', path: 'crates/abanto-sdk/src/browser_shell.rs', subsystem: 'sdk', description: 'Phase 4 multi-tab BrowserShell SDK', code: browserShellRsSource },
    { id: 'docs-audio-rfc', crateName: 'abanto-phase3-mod', path: 'docs/KERNEL_AUDIO_ABI_RFC.md', subsystem: 'overview', description: 'Kernel Audio PCM ABI RFC', code: audioRfcSource },
    { id: 'compat-site-suite', crateName: 'abanto-phase3-mod', path: 'compat_tests/site_suite.json', subsystem: 'overview', description: '5-site compatibility test matrix', code: siteSuiteSource },
    { id: 'compat-probe-py', crateName: 'abanto-phase3-mod', path: 'compat_tests/probe_real_sites.py', subsystem: 'overview', description: 'Real HTTPS/HTTP2 probe script', code: probeScriptSource },
    { id: 'compat-probes-json', crateName: 'abanto-phase3-mod', path: 'compat_tests/phase4_probes.json', subsystem: 'overview', description: 'Phase 4 live HTTPS probe evidence', code: phase4ProbesSource },
    { id: 'tools-audit-kernel', crateName: 'abanto-phase3-mod', path: 'tools/audit_kernel_adapter.py', subsystem: 'overview', description: 'Phase 4.1 verbatim Kernel ABI cross-audit', code: auditKernelPySource },
    { id: 'tests-crypto-proto', crateName: 'abanto-phase3-mod', path: 'tests/verify_phase4_1_crypto_protocol.py', subsystem: 'net', description: 'Phase 4.1 crypto KAT & protocol verifier', code: cryptoProtoPySource },
    { id: 'tests-p41-browser', crateName: 'abanto-phase3-mod', path: 'tests/run_phase4_1_browser_tests.ts', subsystem: 'js', description: 'Phase 4.1 JS/DOM/isolation test suite', code: phase41TestsTsSource },
    { id: 'tools-gen-p41', crateName: 'abanto-phase3-mod', path: 'tools/generate_phase4_1_report.py', subsystem: 'overview', description: 'Phase 4.1 report generator', code: genPhase41PySource },
    { id: 'report-p41-json', crateName: 'abanto-phase3-mod', path: 'reports/phase4_1_validation.json', subsystem: 'overview', description: 'Phase 4.1 validation report', code: phase41ReportSource },
    { id: 'rust-toolchain', crateName: 'abanto-phase3-mod', path: 'rust-toolchain.toml', subsystem: 'overview', description: 'Pinned nightly-2025-02-01 toolchain', code: rustToolchainToml },
    { id: 'sh-p42-runner', crateName: 'abanto-phase3-mod', path: 'scripts/run_phase4_2_native.sh', subsystem: 'overview', description: 'Phase 4.2 reproducible native runner', code: nativeRunnerSh },
    { id: 'tools-gen-p42', crateName: 'abanto-phase3-mod', path: 'tools/generate_phase4_2_report.py', subsystem: 'overview', description: 'Phase 4.2 report generator', code: genPhase42PySource },
    { id: 'report-p42-json', crateName: 'abanto-phase3-mod', path: 'reports/phase4_2_validation.json', subsystem: 'overview', description: 'Phase 4.2 native Rust validation report', code: phase42ReportSource },
    { id: 'sdk-runtime-pipeline', crateName: 'abanto-phase3-mod', path: 'crates/abanto-sdk/src/runtime_pipeline.rs', subsystem: 'sdk', description: 'Phase 4.3 runtime pipeline & diagnostics', code: runtimePipelineRsSource },
    { id: 'runtime-aep-cargo', crateName: 'abanto-phase3-mod', path: 'runtime/abanto-browser-app/Cargo.toml', subsystem: 'sdk', description: 'Phase 4.3 standalone Ring-3 AEP8 crate manifest', code: browserAppCargoToml },
    { id: 'runtime-aep-ld', crateName: 'abanto-phase3-mod', path: 'runtime/abanto-browser-app/app-aep.ld', subsystem: 'sdk', description: 'Kernel V8.1 AEP8 linker script (0x0300_0000)', code: browserAppLd },
    { id: 'runtime-aep-main', crateName: 'abanto-phase3-mod', path: 'runtime/abanto-browser-app/src/main.rs', subsystem: 'sdk', description: 'Phase 4.3 Ring-3 AEP8 entry point', code: browserAppMainRs },
    { id: 'tools-pack-aep', crateName: 'abanto-phase3-mod', path: 'tools/pack_aep.py', subsystem: 'overview', description: 'Byte-exact AEP8 v1 packer & FNV-1a verifier', code: packAepPySource },
    { id: 'sh-p43-qemu', crateName: 'abanto-phase3-mod', path: 'scripts/run_phase4_3_qemu.sh', subsystem: 'overview', description: 'Phase 4.3 reproducible QEMU runner', code: qemuRunnerSh },
    { id: 'tools-gen-p43', crateName: 'abanto-phase3-mod', path: 'tools/generate_phase4_3_report.py', subsystem: 'overview', description: 'Phase 4.3 validation report generator', code: genPhase43PySource },
    { id: 'report-p43-json', crateName: 'abanto-phase3-mod', path: 'reports/phase4_3_validation.json', subsystem: 'overview', description: 'Phase 4.3 bootable runtime & compat report', code: phase43ReportSource },
    { id: 'docs-cap-rfc', crateName: 'abanto-phase3-mod', path: 'docs/KERNEL_CAPABILITY_INTEGRATION_RFC.md', subsystem: 'overview', description: 'Phase 4.4 Kernel Capability Integration RFC v8.3', code: capRfcMdSource },
    { id: 'tools-verify-aep8', crateName: 'abanto-phase3-mod', path: 'tools/verify_aep8_loader.py', subsystem: 'overview', description: 'Phase 4.4 AEP8 loader & relocation verifier', code: verifyAep8PySource },
    { id: 'sh-p44-qemu', crateName: 'abanto-phase3-mod', path: 'scripts/run_phase4_4_qemu.sh', subsystem: 'overview', description: 'Phase 4.4 reproducible QEMU boot & log capture script', code: qemuP44ShSource },
    { id: 'tools-gen-p44', crateName: 'abanto-phase3-mod', path: 'tools/generate_phase4_4_report.py', subsystem: 'overview', description: 'Phase 4.4 validation report generator', code: genPhase44PySource },
    { id: 'report-p44-json', crateName: 'abanto-phase3-mod', path: 'reports/phase4_4_validation.json', subsystem: 'overview', description: 'Phase 4.4 capability & runtime verification report', code: phase44ReportSource },
    { id: 'report-p44-qemu-json', crateName: 'abanto-phase3-mod', path: 'reports/phase4_4_qemu_status.json', subsystem: 'overview', description: 'Phase 4.4 QEMU workflow execution status', code: phase44QemuStatusSource },
    { id: 'report-p44-serial', crateName: 'abanto-phase3-mod', path: 'reports/phase4_4_qemu_serial.log', subsystem: 'overview', description: 'Phase 4.4 QEMU serial capture log', code: phase44SerialLogSource },
    { id: 'hal-abi-v83-src', crateName: 'abanto-phase3-mod', path: 'crates/abanto-kernel-hal/src/abi_v8_3_readiness.rs', subsystem: 'overview', description: 'Phase 4.5 ABI v8.3 AppContextV2Tail contract & host compatibility tests', code: abiV83ReadinessSource },
    { id: 'hal-abi-v83-live-src', crateName: 'abanto-phase3-mod', path: 'crates/abanto-kernel-hal/src/abi_v8_3_live.rs', subsystem: 'overview', description: 'Live ABI v8.3 HAL bindings (AudioSubmit=37, AppContextV2Tail, IPC/GPU/Net)', code: abiV83LiveSource },
    { id: 'docs-v83-plan', crateName: 'abanto-phase3-mod', path: 'docs/KERNEL_ABI_V8_3_INTEGRATION_PLAN.md', subsystem: 'overview', description: 'Phase 4.5 Kernel v8.3 integration checklist & dependency graph', code: integrationPlanSource },
    { id: 'tools-gen-p45', crateName: 'abanto-phase3-mod', path: 'tools/generate_phase4_5_report.py', subsystem: 'overview', description: 'Phase 4.5 validation report generator', code: genPhase45PySource },
    { id: 'report-p45-json', crateName: 'abanto-phase3-mod', path: 'reports/phase4_5_validation.json', subsystem: 'overview', description: 'Phase 4.5 ABI v8.3 integration readiness report', code: phase45ReportSource },
    { id: 'html-entities-src', crateName: 'abanto-phase3-mod', path: 'crates/abanto-html/src/entities.rs', subsystem: 'html', description: 'Phase 5 HTML5 entity & C1 numeric decoder', code: htmlEntitiesSource },
    { id: 'html-tokenizer-src', crateName: 'abanto-phase3-mod', path: 'crates/abanto-html/src/tokenizer.rs', subsystem: 'html', description: 'Phase 5 finite-state HTML5 tokenizer', code: htmlTokenizerSource },
    { id: 'html-tree-builder-src', crateName: 'abanto-phase3-mod', path: 'crates/abanto-html/src/tree_builder.rs', subsystem: 'html', description: 'Phase 5 HTML5 tree builder, Adoption Agency & foster parenting', code: htmlTreeBuilderSource },
    { id: 'html-dom-src', crateName: 'abanto-phase3-mod', path: 'crates/abanto-html/src/dom.rs', subsystem: 'html', description: 'Phase 5 arena DOM, traversal, mutations & serialization', code: htmlDomSource },
    { id: 'html-whatwg-tests-src', crateName: 'abanto-phase3-mod', path: 'crates/abanto-html/tests/whatwg_html_tests.rs', subsystem: 'html', description: 'Phase 5 WHATWG integration test suite', code: htmlWhatwgTestsSource },
    { id: 'docs-phase5-html', crateName: 'abanto-phase3-mod', path: 'docs/PHASE5_HTML_ENGINE.md', subsystem: 'html', description: 'Phase 5 HTML5 Engine architecture & Phase 5.1 CSS prep', code: phase5DocSource },
    { id: 'tools-gen-p5', crateName: 'abanto-phase3-mod', path: 'tools/generate_phase5_report.py', subsystem: 'overview', description: 'Phase 5 validation report generator', code: genPhase5PySource },
    { id: 'report-p5-json', crateName: 'abanto-phase3-mod', path: 'reports/phase5_validation.json', subsystem: 'overview', description: 'Phase 5 HTML Engine validation report', code: phase5ReportSource },
    { id: 'hal-memory-budget-src', crateName: 'abanto-phase3-mod', path: 'crates/abanto-kernel-hal/src/memory_budget.rs', subsystem: 'overview', description: 'StaticFreeListAllocator, FixedVec/FixedArenaPool, MemoryLedger & Ring-3 guards', code: memoryBudgetSource },
    { id: 'sdk-zero-heap-tests-src', crateName: 'abanto-phase3-mod', path: 'crates/abanto-sdk/tests/zero_heap_ring3_tests.rs', subsystem: 'sdk', description: 'Zero-System-Heap & Ring-3 integration test suite', code: zeroHeapTestsSource },
    { id: 'tools-verify-zero-heap', crateName: 'abanto-phase3-mod', path: 'tools/verify_zero_heap_and_ring3.py', subsystem: 'overview', description: 'ELF W^X, objdump Ring-0 audit, nm zero-malloc & test suite gate', code: verifyZeroHeapPySource },
    { id: 'report-zero-heap-json', crateName: 'abanto-phase3-mod', path: 'reports/zero_heap_validation.json', subsystem: 'overview', description: 'Verified Ring-3 & Zero-Heap validation report', code: zeroHeapReportSource },
    { id: 'docs-arch-ring3', crateName: 'abanto-phase3-mod', path: 'docs/architecture/RING3_EXECUTION.md', subsystem: 'overview', description: 'Ring-3 userspace privilege & AEP8 memory isolation architecture', code: ring3DocSource },
    { id: 'docs-arch-zero-heap', crateName: 'abanto-phase3-mod', path: 'docs/architecture/ZERO_HEAP_POLICY.md', subsystem: 'overview', description: 'Zero OS heap policy, StaticFreeListAllocator & incremental GC', code: zeroHeapDocSource },
    { id: 'docs-arch-budgets', crateName: 'abanto-phase3-mod', path: 'docs/architecture/MEMORY_BUDGETS.md', subsystem: 'overview', description: '10-subsystem memory budgets & per-crate OOM limits', code: memoryBudgetsDocSource },
  ];
  files.push(...extraFiles);

  for (const file of files) {
    const dir = file.path.includes('/') ? file.path.slice(0, file.path.lastIndexOf('/')) : '';
    if (dir) lines.push(`mkdir -p "$ROOT/${dir}"`);
    lines.push(`cat <<'__ABANTO_EOF__' > "$ROOT/${file.path}"`);
    lines.push(file.code);
    lines.push('__ABANTO_EOF__');

    if (
      file.crateName !== 'workspace' &&
      file.crateName !== 'abanto-kernel-v8-1-adapter' &&
      file.crateName !== 'abanto-phase3-mod'
    ) {
      const featureBlock =
        file.crateName === 'abanto-kernel-hal'
          ? '\n[features]\ndefault = []\nabanto-kernel-v8-1 = ["dep:abanto-abi"]\n'
          : '';
      lines.push(`cat <<'__ABANTO_CARGO_EOF__' > "$ROOT/crates/${file.crateName}/Cargo.toml"`);
      lines.push(`[package]\nname = "${file.crateName}"\nversion.workspace = true\nedition.workspace = true\nlicense.workspace = true\n\n[lib]\npath = "src/lib.rs"\n${featureBlock}\n[dependencies]\n${CRATE_DEPS_MAP[file.crateName] || ''}`);
      lines.push('__ABANTO_CARGO_EOF__');
    }
  }

  lines.push('echo "Done. Run: python3 awe.py --kernel /path/to/abanto-kernel-v8.1 --target x86_64-unknown-none"');
  return lines.join('\n');
}
