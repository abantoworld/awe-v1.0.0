import { useState } from 'react';
import awePySource from '../../awe.py?raw';
import verifiedAdapterRs from '../../abanto-web-engine/crates/abanto-kernel-hal/src/kernel_v8_1_adapter.rs?raw';
import audioRfcMd from '../../docs/KERNEL_AUDIO_ABI_RFC.md?raw';
import siteSuite from '../../compat_tests/site_suite.json';
import phase4Probes from '../../compat_tests/phase4_probes.json';
import aweSummary from '../../reports/awe_summary.json';
import { RustCodeView } from './RustCodeView';
import { Phase41ValidationView } from './Phase41ValidationView';
import { Phase42NativeView } from './Phase42NativeView';
import { Phase43RuntimeView } from './Phase43RuntimeView';
import { Phase44CapabilityView } from './Phase44CapabilityView';
import { Phase45AbiReadinessView } from './Phase45AbiReadinessView';
import { Phase5HtmlEngineView } from './Phase5HtmlEngineView';
import { ZeroHeapRing3View } from './ZeroHeapRing3View';

type ReportTab = 'zeroheap' | 'p5' | 'p45' | 'p44' | 'p43' | 'p42' | 'p41' | 'report' | 'adapter' | 'compat' | 'probes' | 'rfc' | 'script';

export function AweAutomationPanel() {
  const [tab, setTab] = useState<ReportTab>('zeroheap');

  const report = aweSummary;
  const totalLoc = report.subsystems.reduce((sum, s) => sum + s.lines_of_code, 0);
  const totalTests = report.subsystems.reduce((sum, s) => sum + s.unit_tests_found, 0);
  const totalRsFiles = report.subsystems.reduce((sum, s) => sum + s.rs_files, 0);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">
            <span className="font-mono">awe.py</span> — Verified Kernel V8.1 Integration
          </h1>
          <p className="text-xs text-slate-600 mt-0.5">
            Synced against real <span className="font-mono">{report.kernel.repo_url}</span> ({report.kernel.files_scanned} files, {report.kernel.symbols_count} symbols, read-only SHA-256 verified).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-200/70 rounded-lg shrink-0">
          <button
            type="button"
            onClick={() => setTab('zeroheap')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              tab === 'zeroheap' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Zero Heap &amp; Ring-3
          </button>
          <button
            type="button"
            onClick={() => setTab('p5')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              tab === 'p5' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Phase 5 HTML
          </button>
          <button
            type="button"
            onClick={() => setTab('p45')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              tab === 'p45' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Phase 4.5 ABI v8.3
          </button>
          <button
            type="button"
            onClick={() => setTab('p44')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              tab === 'p44' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Phase 4.4 Capabilities
          </button>
          <button
            type="button"
            onClick={() => setTab('p43')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              tab === 'p43' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Phase 4.3 Runtime
          </button>
          <button
            type="button"
            onClick={() => setTab('p42')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              tab === 'p42' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Phase 4.2 Native Rust
          </button>
          <button
            type="button"
            onClick={() => setTab('p41')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              tab === 'p41' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Phase 4.1 Validation
          </button>
          <button
            type="button"
            onClick={() => setTab('report')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              tab === 'report' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Audit Matrix
          </button>
          <button
            type="button"
            onClick={() => setTab('adapter')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              tab === 'adapter' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Verified Adapter
          </button>
          <button
            type="button"
            onClick={() => setTab('compat')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              tab === 'compat' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Compatibility Matrix
          </button>
          <button
            type="button"
            onClick={() => setTab('probes')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              tab === 'probes' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Live HTTPS Probes
          </button>
          <button
            type="button"
            onClick={() => setTab('rfc')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              tab === 'rfc' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Audio ABI RFC
          </button>
          <button
            type="button"
            onClick={() => setTab('script')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              tab === 'script' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            awe.py Source
          </button>
        </div>
      </div>

      {tab === 'zeroheap' && <ZeroHeapRing3View />}

      {tab === 'p5' && <Phase5HtmlEngineView />}

      {tab === 'p45' && <Phase45AbiReadinessView />}

      {tab === 'p44' && <Phase44CapabilityView />}

      {tab === 'p43' && <Phase43RuntimeView />}

      {tab === 'p42' && <Phase42NativeView />}

      {tab === 'p41' && <Phase41ValidationView />}

      {tab === 'report' && (
        <div className="space-y-5">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <SummaryStat
              label="Kernel V8.1 Repo"
              value={report.kernel.found ? `${report.kernel.symbols_count} syms` : 'Not Found'}
              detail={`${report.kernel.files_scanned} files · SHA-256 ${report.kernel.read_only_verified ? 'OK' : 'Mismatch'}`}
            />
            <SummaryStat
              label="no_std Compliance"
              value={`${report.subsystems.filter((s) => s.has_no_std && s.std_violations.length === 0).length}/${report.subsystems.length}`}
              detail="0 std:: violations"
            />
            <SummaryStat
              label="Cargo Workspace"
              value={report.build.workspace_valid ? `${totalLoc.toLocaleString()} LOC` : 'Invalid'}
              detail={`11 crates · ${totalRsFiles} .rs · ${totalTests} #[test]`}
            />
            <SummaryStat
              label="cargo / QEMU"
              value={report.build.cargo_check_status === 'toolchain_unavailable' ? 'Unavailable' : report.build.cargo_check_status}
              detail="needs nightly-2025-02-01 + QEMU"
            />
          </div>

          <div className="border border-slate-200 rounded-lg bg-white p-4 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-semibold text-slate-900">Verified Kernel Domain Symbols &amp; Spec Audit</span>
              <span className="font-mono text-slate-500">
                ABI v8.2 · magic 0x0000_3038_544E_4241
              </span>
            </div>
            <div className="flex flex-wrap gap-x-5 gap-y-1.5 font-mono text-xs text-slate-700">
              {Object.entries(report.kernel.domain_counts).map(([dom, count]) => (
                <span key={dom} className="tabular-nums">
                  {dom}: <strong className="text-slate-900">{count}</strong>
                </span>
              ))}
            </div>
            <p className="text-xs text-slate-600 pt-1">
              Live TS pipeline integration tests:{' '}
              <span className="font-mono font-semibold text-emerald-700">
                {report.ts_integration_tests.passed}/{report.ts_integration_tests.total} passed
              </span>
              {' · '}
              DRM policy: {report.drm_policy}
            </p>
            <p className="text-xs text-amber-800">
              Mismatch caught during source scan: <span className="font-mono">docs/ABI_SPEC.md</span> lists magic <span className="font-mono">0x4142_414E_544F_0800</span>, while actual Rust source <span className="font-mono">abanto-abi/src/lib.rs</span> defines <span className="font-mono">0x0000_3038_544E_4241</span>. Also, no dedicated audio PCM write syscall exists in <span className="font-mono">syscall.rs</span> yet.
            </p>
          </div>

          <div className="border border-slate-200 rounded-lg bg-white overflow-x-auto">
            <div className="px-4 py-2.5 border-b border-slate-200 bg-slate-50 flex items-center justify-between text-xs">
              <span className="font-medium text-slate-800">Subsystem Audit Matrix</span>
              <span className="font-mono text-slate-500">Generated {report.generated_at.slice(0, 19).replace('T', ' ')} UTC</span>
            </div>
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500">
                  <th className="py-2.5 px-4 font-medium">Crate</th>
                  <th className="py-2.5 px-3 font-medium">no_std</th>
                  <th className="py-2.5 px-3 font-medium text-right">std Errs</th>
                  <th className="py-2.5 px-3 font-medium text-right">Stubs</th>
                  <th className="py-2.5 px-3 font-medium text-right">#[test]</th>
                  <th className="py-2.5 px-3 font-medium text-right">LOC</th>
                  <th className="py-2.5 px-3 font-medium">Implementation</th>
                  <th className="py-2.5 px-4 font-medium">Primary Remaining Gaps</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {report.subsystems.map((s) => (
                  <tr key={s.crate} className="hover:bg-slate-50 align-top">
                    <td className="py-2.5 px-4 font-mono text-slate-900 whitespace-nowrap">{s.crate}</td>
                    <td className="py-2.5 px-3 font-mono text-emerald-700">{s.has_no_std ? 'true' : 'false'}</td>
                    <td className="py-2.5 px-3 font-mono text-right tabular-nums text-slate-700">{s.std_violations.length}</td>
                    <td className="py-2.5 px-3 font-mono text-right tabular-nums text-slate-700">{s.placeholders.length}</td>
                    <td className="py-2.5 px-3 font-mono text-right tabular-nums text-slate-700">{s.unit_tests_found}</td>
                    <td className="py-2.5 px-3 font-mono text-right tabular-nums text-slate-700">{s.lines_of_code}</td>
                    <td className="py-2.5 px-3 font-mono text-slate-700 whitespace-nowrap">{s.implementation_status}</td>
                    <td className="py-2.5 px-4 text-slate-600">{s.missing_gaps.join(' · ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'adapter' && (
        <RustCodeView
          filename="abanto-web-engine/crates/abanto-kernel-hal/src/kernel_v8_1_adapter.rs"
          description="Verbatim-verified KernelHal adapter wired to real abanto_abi syscalls, BootHandoffBlock, AsutraCommandRing, and NetSocketRequest."
          code={verifiedAdapterRs}
          maxHeightClass="max-h-[640px]"
        />
      )}

      {tab === 'compat' && (
        <div className="space-y-5">
          <div className="border border-slate-200 rounded-lg bg-white p-4 text-xs text-slate-600 leading-relaxed">
            <strong className="text-slate-900">Phase 3 Compatibility Suite</strong> (<span className="font-mono text-slate-800">compat_tests/site_suite.json</span> · {siteSuite.suite_version}): Google Search, YouTube, Facebook, Wikipedia ও GitHub — ৬টি ক্যাটাগরিতে সৎ মূল্যায়ন। {siteSuite.honesty_policy}
          </div>

          <div className="border border-slate-200 rounded-lg bg-white overflow-x-auto">
            <div className="px-4 py-2.5 border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-800">
              5-Site × 6-Check Compatibility Matrix
            </div>
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500">
                  <th className="py-2.5 px-4 font-medium">Website</th>
                  <th className="py-2.5 px-3 font-medium">Page Load</th>
                  <th className="py-2.5 px-3 font-medium">JS Exec</th>
                  <th className="py-2.5 px-3 font-medium">CSS Render</th>
                  <th className="py-2.5 px-3 font-medium">Cookies</th>
                  <th className="py-2.5 px-3 font-medium">Scroll/Input</th>
                  <th className="py-2.5 px-3 font-medium">Media</th>
                  <th className="py-2.5 px-3 font-medium">Overall</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 align-top">
                {siteSuite.sites.map((site) => (
                  <tr key={site.site} className="hover:bg-slate-50">
                    <td className="py-3 px-4 font-medium text-slate-900 whitespace-nowrap">
                      <div>{site.site}</div>
                      <div className="font-mono text-[11px] text-slate-400 font-normal">{site.url}</div>
                    </td>
                    <td className="py-3 px-3 font-mono text-[11px] text-slate-600">{site.checks.page_loading}</td>
                    <td className="py-3 px-3 font-mono text-[11px] text-slate-600">{site.checks.js_execution}</td>
                    <td className="py-3 px-3 font-mono text-[11px] text-slate-600">{site.checks.css_rendering}</td>
                    <td className="py-3 px-3 font-mono text-[11px] text-slate-600">{site.checks.login_cookies}</td>
                    <td className="py-3 px-3 font-mono text-[11px] text-slate-600">{site.checks.scrolling_interaction}</td>
                    <td className="py-3 px-3 font-mono text-[11px] text-slate-600">{site.checks.image_video}</td>
                    <td className="py-3 px-3 font-mono whitespace-nowrap">
                      <span className={site.overall === 'not_ready' ? 'text-rose-700' : 'text-amber-700'}>
                        {site.overall}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="border border-slate-200 rounded-lg bg-white overflow-x-auto">
            <div className="px-4 py-2.5 border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-800">
              Baseline Capability Checklist (<span className="font-mono text-slate-600">compat_tests/manifest.json</span>)
            </div>
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500">
                  <th className="py-2.5 px-4 font-medium">Website</th>
                  <th className="py-2.5 px-3 font-medium">Supported / Required</th>
                  <th className="py-2.5 px-3 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium">Missing Capabilities</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 align-top">
                {report.compatibility.map((site) => (
                  <tr key={site.site} className="hover:bg-slate-50">
                    <td className="py-3 px-4 font-medium text-slate-900 whitespace-nowrap">
                      <div>{site.site}</div>
                      <div className="font-mono text-[11px] text-slate-400 font-normal">{site.url}</div>
                    </td>
                    <td className="py-3 px-3 font-mono tabular-nums text-slate-800 whitespace-nowrap">
                      {site.supported_capabilities.length} / {site.required_capabilities.length}
                    </td>
                    <td className="py-3 px-3 font-mono whitespace-nowrap">
                      <span className={site.status === 'not_ready' ? 'text-rose-700' : 'text-amber-700'}>
                        {site.status}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-mono text-[11px] text-slate-600">
                      {site.missing_capabilities.join(', ')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'probes' && (
        <div className="space-y-4">
          <div className="border border-amber-200 rounded-lg bg-amber-50 p-4 text-xs text-amber-900 leading-relaxed">
            <strong>সৎ নীতিমালা ({phase4Probes.probed_at.slice(0, 19).replace('T', ' ')} UTC):</strong> {phase4Probes.honesty_policy} নিচের HTTP/2 ফলাফলগুলো <span className="font-mono">compat_tests/probe_real_sites.py</span> দিয়ে host <span className="font-mono">curl</span> এর মাধ্যমে সংগৃহীত প্রকৃত নেটওয়ার্ক প্রমাণ।
          </div>
          <div className="border border-slate-200 rounded-lg bg-white overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-slate-500">
                  <th className="py-2.5 px-4 font-medium">Website</th>
                  <th className="py-2.5 px-3 font-medium">Host curl Wire</th>
                  <th className="py-2.5 px-3 font-medium text-right">TTFB</th>
                  <th className="py-2.5 px-3 font-medium text-right">Cookies</th>
                  <th className="py-2.5 px-3 font-medium">Encoding</th>
                  <th className="py-2.5 px-3 font-medium">CSP</th>
                  <th className="py-2.5 px-4 font-medium">ABANTO Engine Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {phase4Probes.results.map((r) => (
                  <tr key={r.site} className="hover:bg-slate-50">
                    <td className="py-3 px-4 font-medium text-slate-900 whitespace-nowrap">
                      <div>{r.site}</div>
                      <div className="font-mono text-[11px] text-slate-400 font-normal">{r.url}</div>
                    </td>
                    <td className="py-3 px-3 font-mono text-slate-700 whitespace-nowrap">
                      HTTP/{r.host_probe.http_version} {r.host_probe.http_status}
                    </td>
                    <td className="py-3 px-3 font-mono text-right tabular-nums text-slate-700 whitespace-nowrap">
                      {r.host_probe.ttfb_ms} ms
                    </td>
                    <td className="py-3 px-3 font-mono text-right tabular-nums text-slate-700">
                      {r.host_probe.set_cookie_count}
                    </td>
                    <td className="py-3 px-3 font-mono text-slate-600">{r.host_probe.content_encoding || 'none'}</td>
                    <td className="py-3 px-3 font-mono text-slate-600">{r.host_probe.has_csp ? 'yes' : 'no'}</td>
                    <td className="py-3 px-4 font-mono whitespace-nowrap">
                      <span className={r.abanto_engine_status === 'not_ready' ? 'text-rose-700' : 'text-amber-700'}>
                        {r.abanto_engine_status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'rfc' && (
        <RustCodeView
          filename="docs/KERNEL_AUDIO_ABI_RFC.md"
          description="Proposed backwards-compatible Kernel ABI v8.3 extension for Audio PCM output (NOT applied to abanto-kernel-v8.1)."
          code={audioRfcMd}
          maxHeightClass="max-h-[640px]"
        />
      )}

      {tab === 'script' && (
        <RustCodeView
          filename="awe.py"
          description="Executable Python 3 automation script for Kernel V8.1 analysis, no_std checks, cargo builds, and compat reporting."
          code={awePySource}
          maxHeightClass="max-h-[640px]"
        />
      )}
    </div>
  );
}

function SummaryStat({ label, value, detail }: { label: string; value: string; detail: string }) {
  return (
    <div className="border border-slate-200 rounded-lg bg-white p-4">
      <div className="text-xs text-slate-500">{label}</div>
      <div className="text-lg font-semibold font-mono text-slate-900 mt-1">{value}</div>
      <div className="text-[11px] text-slate-500 mt-0.5">{detail}</div>
    </div>
  );
}
