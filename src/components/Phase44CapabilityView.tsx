import { useState } from 'react';
import phase44Report from '../../reports/phase4_4_validation.json';
import capRfcMd from '../../docs/KERNEL_CAPABILITY_INTEGRATION_RFC.md?raw';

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

export function Phase44CapabilityView() {
  const [showRfc, setShowRfc] = useState(false);

  const pres = phase44Report.preservation;
  const loader = phase44Report.aep8_loader_verification;
  const qemu = phase44Report.qemu_runtime.status_detail;

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          label="Final Acceptance"
          value={phase44Report.final_acceptance_status}
          detail="Requires live Kernel V8.1 QEMU/HW run"
        />
        <MetricCard
          label="AEP8 Loader Format"
          value={loader.binary_checks.status}
          detail="0x0300_0000 static · FNV-1a & exports OK"
        />
        <MetricCard
          label="Rust + Kernel ABI Tests"
          value={`${pres.native_rust_tests.total_passed} / ${pres.native_rust_tests.total_passed + pres.native_rust_tests.total_failed}`}
          detail={`${pres.native_rust_tests.crate_count} crates · abanto-kernel-v8-1 active`}
        />
        <MetricCard
          label="QEMU Kernel Boot"
          value={qemu.status}
          detail={qemu.qemu_installed ? 'Kernel images missing' : 'qemu-system-x86_64 absent'}
        />
      </div>

      <div className="p-4 bg-white border border-slate-200 rounded-lg text-xs text-slate-700 leading-relaxed">
        <span className="font-semibold text-slate-900">Honest Runtime Acceptance Rule: </span>
        {phase44Report.final_acceptance_reason}
      </div>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">1. AEP8 Loader Verification</h2>
            <p className="text-xs text-slate-600 mt-0.5">
              Verified against <span className="font-mono">abanto-abi/src/module_lifecycle.rs</span>, <span className="font-mono">abanto-kernel/src/proc/adm_mgr.rs</span> &amp; <span className="font-mono">domain.rs</span>.
            </p>
          </div>
          <span className="font-mono text-xs text-slate-600">tools/verify_aep8_loader.py</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="text-slate-500 bg-slate-50/50 border-b border-slate-200">
              <tr>
                <th className="px-4 py-2">Verification Check</th>
                <th className="px-4 py-2">Status</th>
                <th className="px-4 py-2">Measured Evidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {loader.binary_checks.checks.map((c) => (
                <tr key={c.check}>
                  <td className="px-4 py-2 font-medium text-slate-900">{c.check}</td>
                  <td className={`px-4 py-2 font-mono ${toneClass(c.status)}`}>{c.status}</td>
                  <td className="px-4 py-2 font-mono text-[11px] text-slate-600">{c.evidence}</td>
                </tr>
              ))}
              {loader.kernel_source_audit.map((a) => (
                <tr key={a.aspect}>
                  <td className="px-4 py-2 font-medium text-slate-900">
                    <div>{a.aspect}</div>
                    <div className="text-[11px] font-mono text-slate-500">{a.kernel_source}</div>
                  </td>
                  <td className={`px-4 py-2 font-mono ${toneClass(a.host_test_status)}`}>{a.host_test_status}</td>
                  <td className="px-4 py-2 text-slate-600">{a.evidence}</td>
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
              2. Missing <span className="font-mono">AppContext</span> Capability Analysis
            </h2>
            <p className="text-xs text-slate-600 mt-0.5">
              Kernel V8.1 repository remains read-only. Required ABI extensions are specified in <span className="font-mono">docs/KERNEL_CAPABILITY_INTEGRATION_RFC.md</span>.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowRfc((v) => !v)}
            className="px-2.5 py-1 text-xs font-medium bg-white border border-slate-300 rounded hover:bg-slate-50 text-slate-800 cursor-pointer"
          >
            {showRfc ? 'Hide RFC v8.3' : 'View RFC v8.3'}
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="text-slate-500 bg-slate-50/50 border-b border-slate-200">
              <tr>
                <th className="px-4 py-2">Capability</th>
                <th className="px-4 py-2">In Kernel Elsewhere?</th>
                <th className="px-4 py-2">In AppContext</th>
                <th className="px-4 py-2">Status</th>
                <th className="px-4 py-2">Blocker &amp; Proposed RFC Change</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {phase44Report.missing_capability_analysis.capabilities.map((cap) => (
                <tr key={cap.capability}>
                  <td className="px-4 py-2 font-mono font-semibold text-slate-900">{cap.capability}</td>
                  <td className="px-4 py-2">
                    <div className="font-mono text-slate-800">{cap.kernel_equivalent_exists ? 'YES' : 'NO'}</div>
                    <div className="text-[11px] font-mono text-slate-500">{cap.kernel_symbol}</div>
                  </td>
                  <td className="px-4 py-2 font-mono text-slate-700">{cap.present_in_app_context ? 'YES' : 'NO'}</td>
                  <td className={`px-4 py-2 font-mono ${toneClass(cap.status)}`}>{cap.status}</td>
                  <td className="px-4 py-2 text-slate-600 space-y-1">
                    <div><span className="font-semibold text-slate-800">Blocker:</span> {cap.blocker}</div>
                    <div><span className="font-semibold text-slate-800">RFC:</span> {cap.rfc_proposal}</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {showRfc && (
          <div className="p-4 bg-[#0b1120] text-slate-200 border-t border-slate-200">
            <pre className="text-[11px] font-mono whitespace-pre-wrap leading-relaxed overflow-x-auto">{capRfcMd}</pre>
          </div>
        )}
      </section>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 bg-slate-50">
          <h2 className="text-sm font-semibold text-slate-900">4. Real Browser Execution Stages (Independent Tracking)</h2>
          <p className="text-xs text-slate-600 mt-0.5">
            Distinguishes live Kernel V8.1 runtime execution (<span className="font-mono">NOT_TESTED</span> / <span className="font-mono">UNSUPPORTED</span>) from host Rust unit tests.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="text-slate-500 bg-slate-50/50 border-b border-slate-200">
              <tr>
                <th className="px-4 py-2">Stage</th>
                <th className="px-4 py-2">Kernel Runtime</th>
                <th className="px-4 py-2">Offline Rust Unit</th>
                <th className="px-4 py-2">Detail</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {phase44Report.browser_execution_stages.map((st) => (
                <tr key={st.stage}>
                  <td className="px-4 py-2 font-medium text-slate-900">{st.stage}</td>
                  <td className={`px-4 py-2 font-mono ${toneClass(st.kernel_runtime_status)}`}>{st.kernel_runtime_status}</td>
                  <td className={`px-4 py-2 font-mono ${toneClass(st.offline_rust_unit_status)}`}>{st.offline_rust_unit_status}</td>
                  <td className="px-4 py-2 text-slate-600">{st.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="bg-[#0b1120] text-slate-200 rounded-lg p-4 space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-semibold text-white">
            3. QEMU Runtime &amp; Serial Log Capture (Status: {qemu.status})
          </h3>
          <span className="font-mono text-[11px] text-slate-400">scripts/run_phase4_4_qemu.sh</span>
        </div>
        <pre className="text-[11px] font-mono overflow-x-auto whitespace-pre-wrap break-all text-slate-300 leading-relaxed">
{`${phase44Report.qemu_runtime.serial_log_excerpt}\n\n# Reproducible QEMU command (run on host with qemu-system-x86_64 and Kernel V8.1 disk images):\n${qemu.reproducible_qemu_command}`}
        </pre>
      </section>
    </div>
  );
}

function MetricCard({ label, value, detail }: { label: string; value: string; detail: string }) {
  return (
    <div className="p-4 bg-white border border-slate-200 rounded-lg">
      <div className="text-[11px] font-medium uppercase tracking-wide text-slate-500">{label}</div>
      <div className="text-xl font-semibold text-slate-900 font-mono tabular-nums mt-1">{value}</div>
      <div className="text-xs text-slate-600 mt-0.5 truncate">{detail}</div>
    </div>
  );
}
