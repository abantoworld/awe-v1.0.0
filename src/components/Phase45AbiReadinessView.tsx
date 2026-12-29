import { useState } from 'react';
import phase45Report from '../../reports/phase4_5_validation.json';
import planMd from '../../docs/KERNEL_ABI_V8_3_INTEGRATION_PLAN.md?raw';
import audioRfcMd from '../../docs/KERNEL_AUDIO_ABI_RFC.md?raw';

function toneClass(status: string): string {
  switch (status) {
    case 'PASS':
      return 'text-emerald-700 font-semibold';
    case 'PARTIAL':
      return 'text-amber-700 font-semibold';
    case 'NOT_TESTED':
      return 'text-slate-600 font-semibold';
    case 'FAIL':
    case 'UNSUPPORTED':
      return 'text-rose-700 font-semibold';
    default:
      return 'text-slate-700 font-medium';
  }
}

export function Phase45AbiReadinessView() {
  const [docView, setDocView] = useState<'none' | 'plan' | 'audio'>('none');

  const acc = phase45Report.acceptance_breakdown;
  const pres = phase45Report.preservation;
  const tail = phase45Report.app_context_v2_tail_review;
  const net = phase45Report.net_sock_cap_mapping;
  const tests = phase45Report.compatibility_tests;
  const plan = phase45Report.integration_plan;

  const layers = [
    { label: '1. RFC Review', entry: acc.rfc_review },
    { label: '2. Host ABI Tests', entry: acc.host_side_abi_tests },
    { label: '3. Kernel v8.3 Impl', entry: acc.upstream_kernel_v8_3_impl },
    { label: '4. QEMU Runtime', entry: acc.qemu_runtime },
    { label: '5. Real Browser', entry: acc.real_browser_execution },
  ];

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        {layers.map((layer) => (
          <div key={layer.label} className="p-3.5 bg-white border border-slate-200 rounded-lg">
            <div className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
              {layer.label}
            </div>
            <div className={`text-lg font-mono mt-1 ${toneClass(layer.entry.status)}`}>
              {layer.entry.status}
            </div>
            <div className="text-[11px] text-slate-600 mt-1 line-clamp-2" title={layer.entry.detail}>
              {layer.entry.detail}
            </div>
          </div>
        ))}
      </div>

      <div className="p-4 bg-white border border-slate-200 rounded-lg text-xs text-slate-700 flex flex-wrap items-center justify-between gap-3">
        <div>
          <span className="font-semibold text-slate-900">Read-Only Preservation Verified: </span>
          {pres.preserved_crates} no_std crates preserved · Kernel V8.1 untouched (
          <span className="font-mono">{pres.kernel_repo_read_only ? 'read_only=true' : 'dirty'}</span>) ·
          AEP8 format check <span className="font-mono">{pres.aep8_binary_status}</span> ·{' '}
          <span className="font-mono">
            {pres.native_rust_tests.total_passed}/{pres.native_rust_tests.total_passed + pres.native_rust_tests.total_failed}
          </span>{' '}
          Rust tests pass.
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setDocView((v) => (v === 'plan' ? 'none' : 'plan'))}
            className="px-2.5 py-1 text-xs font-medium bg-white border border-slate-300 rounded hover:bg-slate-50 text-slate-800 cursor-pointer"
          >
            {docView === 'plan' ? 'Hide Integration Plan' : 'View Integration Plan'}
          </button>
          <button
            type="button"
            onClick={() => setDocView((v) => (v === 'audio' ? 'none' : 'audio'))}
            className="px-2.5 py-1 text-xs font-medium bg-white border border-slate-300 rounded hover:bg-slate-50 text-slate-800 cursor-pointer"
          >
            {docView === 'audio' ? 'Hide Audio RFC' : 'View Audio PCM RFC'}
          </button>
        </div>
      </div>

      {docView !== 'none' && (
        <section className="bg-[#0b1120] text-slate-200 rounded-lg p-4">
          <pre className="text-[11px] font-mono whitespace-pre-wrap leading-relaxed overflow-x-auto">
            {docView === 'plan' ? planMd : audioRfcMd}
          </pre>
        </section>
      )}

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">
              1. <span className="font-mono">AppContextV2Tail</span> Specification Review
            </h2>
            <p className="text-xs text-slate-600 mt-0.5">
              Legacy {tail.legacy_struct_bytes}B + Tail {tail.tail_struct_bytes}B = {tail.total_context_bytes}B / {tail.context_page_bytes}B page (align {tail.alignment_bytes}B · magic <span className="font-mono">{tail.magic_v2}</span>).
            </p>
          </div>
          <span className="font-mono text-xs text-slate-600">{tail.rfc_doc}</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="text-slate-500 bg-slate-50/50 border-b border-slate-200">
              <tr>
                <th className="px-4 py-2">Audit Dimension</th>
                <th className="px-4 py-2">Status</th>
                <th className="px-4 py-2">Verified Evidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {tail.checks.map((c) => (
                <tr key={c.aspect}>
                  <td className="px-4 py-2 font-medium text-slate-900">{c.aspect}</td>
                  <td className={`px-4 py-2 font-mono ${toneClass(c.status)}`}>{c.status}</td>
                  <td className="px-4 py-2 text-slate-600">{c.evidence}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">
              2. <span className="font-mono">net_sock_cap</span> Complete Interface Mapping
            </h2>
            <p className="text-xs text-slate-600 mt-0.5">{net.reason}</p>
          </div>
          <span className={`font-mono text-xs ${toneClass(net.overall_status)}`}>{net.overall_status}</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="text-slate-500 bg-slate-50/50 border-b border-slate-200">
              <tr>
                <th className="px-4 py-2">Network Surface</th>
                <th className="px-4 py-2">Kernel V8.1</th>
                <th className="px-4 py-2">.aep Readiness</th>
                <th className="px-4 py-2">Findings &amp; Requirements</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {net.matrix.map((row) => (
                <tr key={row.capability}>
                  <td className="px-4 py-2 font-medium text-slate-900">
                    <div>{row.capability}</div>
                    <div className="text-[11px] font-mono text-slate-500">{row.source}</div>
                  </td>
                  <td className={`px-4 py-2 font-mono ${toneClass(row.kernel_support)}`}>{row.kernel_support}</td>
                  <td className={`px-4 py-2 font-mono ${toneClass(row.browser_readiness)}`}>{row.browser_readiness}</td>
                  <td className="px-4 py-2 text-slate-600">{row.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 bg-slate-50">
            <h2 className="text-sm font-semibold text-slate-900">3. Safe Ring-3 IPC, Input &amp; Audio PCM RFCs</h2>
          </div>
          <div className="divide-y divide-slate-100 text-xs">
            {phase45Report.ipc_and_input_specs.map((item) => (
              <div key={item.capability} className="p-4 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono font-semibold text-slate-900">{item.capability}</span>
                  <span className={`font-mono ${toneClass(item.kernel_support)}`}>
                    Kernel: {item.kernel_support} · Spec: {item.readiness_status}
                  </span>
                </div>
                <div className="font-mono text-[11px] text-slate-500">{item.source}</div>
                <p className="text-slate-600">{item.summary}</p>
              </div>
            ))}
            <div className="p-4 space-y-1 bg-slate-50/40">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono font-semibold text-slate-900">audio_cap / AudioSubmit (37)</span>
                <span className={`font-mono ${toneClass(phase45Report.audio_abi_rfc.kernel_status)}`}>
                  Kernel: {phase45Report.audio_abi_rfc.kernel_status} · RFC: {phase45Report.audio_abi_rfc.spec_status}
                </span>
              </div>
              <div className="font-mono text-[11px] text-slate-500">{phase45Report.audio_abi_rfc.rfc_doc}</div>
              <p className="text-slate-600">{phase45Report.audio_abi_rfc.summary}</p>
            </div>
          </div>
        </section>

        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 bg-slate-50 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">4. Host ABI v8.3 Compatibility Tests</h2>
            <span className={`font-mono text-xs ${toneClass(tests.status)}`}>
              {tests.hal_tests.length} HAL tests {tests.status}
            </span>
          </div>
          <div className="divide-y divide-slate-100 text-xs">
            {tests.coverage_matrix.map((row) => (
              <div key={row.scenario} className="px-4 py-2 flex items-center justify-between gap-2">
                <span className="text-slate-800">{row.scenario}</span>
                <span className={`font-mono ${toneClass(row.status)}`}>{row.status}</span>
              </div>
            ))}
          </div>
          <div className="p-3 bg-slate-50 border-t border-slate-200">
            <div className="text-[11px] font-mono text-slate-500 mb-1.5">{tests.module}</div>
            <div className="space-y-1">
              {tests.hal_tests.map((t) => (
                <div key={t.name} className="flex items-center justify-between text-[11px] font-mono">
                  <span className="text-slate-700 truncate pr-2">{t.name}</span>
                  <span className="text-emerald-700 font-semibold shrink-0">{t.status}</span>
                </div>
              ))}
            </div>
          </div>
        </section>
      </div>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 bg-slate-50 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">5. Kernel v8.3 Integration Checklist</h2>
            <p className="text-xs text-slate-600 mt-0.5">
              Dependency order A → B → C → D. Upstream Kernel V8.1 modified: <span className="font-mono">{String(plan.upstream_kernel_modified)}</span>.
            </p>
          </div>
          <span className="font-mono text-xs text-slate-600">{plan.doc}</span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 divide-y md:divide-y-0 md:divide-x divide-slate-200">
          {plan.stages.map((st) => (
            <div key={st.stage} className="p-4 space-y-2 text-xs">
              <div className="font-semibold text-slate-900">{st.stage}</div>
              <div className="flex items-center justify-between text-[11px] font-mono">
                <span className="text-slate-500">{st.owner}</span>
                <span className={toneClass(st.status)}>{st.status}</span>
              </div>
              <ul className="space-y-1.5 text-slate-600 list-disc pl-4">
                {st.items.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
