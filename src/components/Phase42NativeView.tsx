import p42 from '../../reports/phase4_2_validation.json';

function badgeTone(status: string): string {
  if (status === 'PASS') return 'text-emerald-700';
  if (status === 'FAIL') return 'text-rose-700';
  return 'text-slate-500';
}

export function Phase42NativeView() {
  const ec = p42.evidence_categories;

  return (
    <div className="space-y-5">
      <div className="border border-slate-200 rounded-lg bg-white p-4 space-y-2 text-xs text-slate-600">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-semibold text-slate-900">
            Phase 4.2 — Native Rust Compiler &amp; Unit Test Evidence ({p42.generated_at.slice(0, 19).replace('T', ' ')} UTC)
          </span>
          <span className="font-mono text-slate-500">{p42.toolchain.pinned_file}</span>
        </div>
        <div className="flex flex-wrap gap-x-5 gap-y-1 font-mono text-[11px] text-slate-700">
          <span>{p42.toolchain.rustc_version}</span>
          <span>{p42.toolchain.cargo_version}</span>
          <span>targets: {p42.toolchain.installed_targets.join(', ')}</span>
        </div>
        <p className="text-slate-500">
          Kernel V8.1 repo read-only SHA-256: <span className="font-mono text-slate-700">{p42.toolchain.kernel_repo_sha256_verified.slice(0, 24)}...</span> (unmodified)
        </p>
      </div>

      {/* Separated Evidence Categories */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <EvidenceCard
          label="Bare-Metal Check"
          status={ec.native_check_baremetal.status}
          detail={`x86_64-unknown-none · exit ${ec.native_check_baremetal.exit_code} · ${ec.native_check_baremetal.warnings_in_engine_crates} warnings`}
        />
        <EvidenceCard
          label="Real Kernel ABI Check"
          status={ec.native_check_kernel_abi.status}
          detail={`abanto-kernel-v8-1 · exit ${ec.native_check_kernel_abi.exit_code} · ${ec.native_check_kernel_abi.warnings_in_engine_crates} engine warns`}
        />
        <EvidenceCard
          label="Native Unit Tests"
          status={ec.native_unit_tests.status}
          detail={`${ec.native_unit_tests.total_passed} passed · ${ec.native_unit_tests.total_failed} failed · ${ec.native_unit_tests.crates_tested} crates`}
        />
        <EvidenceCard
          label="QEMU Runtime"
          status={ec.qemu_runtime.status}
          detail="qemu-system-x86_64 absent"
        />
      </div>

      {/* Per-Crate Native Rust Test Results */}
      <div className="border border-slate-200 rounded-lg bg-white overflow-x-auto">
        <div className="px-4 py-2.5 border-b border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className="font-medium text-slate-800">
            Native <span className="font-mono">cargo test --workspace --lib</span> Results ({ec.native_unit_tests.total_passed} passed)
          </span>
          <span className="font-mono text-slate-500">exit_code={ec.native_unit_tests.exit_code}</span>
        </div>
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2 px-4 font-medium">Crate</th>
              <th className="py-2 px-3 font-medium">Status</th>
              <th className="py-2 px-3 font-medium text-right">Passed</th>
              <th className="py-2 px-4 font-medium">Executed Rust #[test] Functions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 align-top">
            {ec.native_unit_tests.per_crate.map((c) => (
              <tr key={c.crate} className="hover:bg-slate-50">
                <td className="py-2.5 px-4 font-mono text-slate-900 whitespace-nowrap">{c.crate}</td>
                <td className={`py-2.5 px-3 font-mono ${badgeTone(c.status)}`}>{c.status}</td>
                <td className="py-2.5 px-3 font-mono text-right tabular-nums text-slate-700">{c.passed}</td>
                <td className="py-2.5 px-4 font-mono text-[11px] text-slate-600">
                  {c.tests.map((t) => t.name).join(' · ')}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Compiler Excerpt & External Kernel Warning Transparency */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <div className="border border-slate-200 rounded-lg bg-[#0b1120] text-slate-200 p-4 space-y-2">
          <div className="text-xs font-medium text-slate-300">
            Reproducible Native Commands (<span className="font-mono">scripts/run_phase4_2_native.sh</span>)
          </div>
          <pre className="font-mono text-[11px] leading-relaxed text-emerald-300 overflow-x-auto whitespace-pre-wrap">
{`${ec.native_check_baremetal.command}
${ec.native_check_kernel_abi.command}
${ec.native_unit_tests.command}`}
          </pre>
          <div className="text-[11px] text-slate-400 pt-2 border-t border-slate-800">
            Note: External read-only <span className="font-mono">abanto-abi</span> emitted {ec.native_check_kernel_abi.warnings_in_external_abanto_abi} upstream <span className="font-mono">unexpected cfg(kani)</span> warnings; our 11 crates emitted 0 warnings.
          </div>
        </div>

        <div className="border border-slate-200 rounded-lg bg-white p-4 space-y-2">
          <div className="text-xs font-semibold text-slate-900">Explicitly Unsupported / Incomplete</div>
          <ul className="list-disc pl-4 space-y-1 text-xs text-slate-600 leading-relaxed">
            {p42.unsupported_or_incomplete.map((item, i) => (
              <li key={i}>{item}</li>
            ))}
          </ul>
          <p className="text-[11px] text-slate-500 pt-1">
            Static cross-audit and Python KATs remain separated under the <span className="font-medium text-slate-700">Phase 4.1 Validation</span> tab.
          </p>
        </div>
      </div>
    </div>
  );
}

function EvidenceCard({ label, status, detail }: { label: string; status: string; detail: string }) {
  return (
    <div className="border border-slate-200 rounded-lg bg-white p-4">
      <div className="text-xs text-slate-500">{label}</div>
      <div className={`text-lg font-semibold font-mono mt-1 ${badgeTone(status)}`}>{status}</div>
      <div className="text-[11px] text-slate-500 mt-0.5">{detail}</div>
    </div>
  );
}
