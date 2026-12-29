import phase43Report from '../../reports/phase4_3_validation.json';

function statusColor(status: string): string {
  switch (status) {
    case 'PASS':
    case 'VERIFIED':
    case 'PASS_UNIT_TESTS':
      return 'text-emerald-700 font-semibold';
    case 'PARTIAL':
      return 'text-amber-700 font-semibold';
    case 'NOT_TESTED':
    case 'NOT_TESTED_IN_QEMU':
      return 'text-slate-600 font-semibold';
    case 'FAIL':
    case 'NOT_COMPATIBLE':
    case 'UNSUPPORTED':
    case 'UNSUPPORTED_IN_KERNEL':
    case 'MISSING_IN_APPCONTEXT':
      return 'text-rose-700 font-semibold';
    default:
      return 'text-slate-700 font-medium';
  }
}

export function Phase43RuntimeView() {
  const aep = phase43Report.aep8_runtime_target;
  const ws = phase43Report.workspace_preservation;
  const qemu = phase43Report.qemu_and_hardware_verification;

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          label="AEP8 Ring-3 Binary"
          value={aep.status === 'PASS' ? `${(aep.total_size_bytes / 1024).toFixed(1)} KB` : 'FAILED'}
          detail={`${aep.magic} v${aep.version} · entry +${aep.entry_offset} · FNV-1a verified`}
        />
        <MetricCard
          label="Native Rust Tests"
          value={`${ws.native_rust_tests.total_passed} / ${ws.native_rust_tests.total_passed + ws.native_rust_tests.total_failed}`}
          detail={`${ws.native_rust_tests.crate_count} crates · x86_64-unknown-none exit ${ws.cargo_check_kernel_v8_1_exit}`}
        />
        <MetricCard
          label="QEMU Boot Runtime"
          value={qemu.status}
          detail="qemu-system-x86_64 absent in container"
        />
        <MetricCard
          label="Modern Web Compat"
          value="0 / 5"
          detail="HTTP 200 host probes never count as compat"
        />
      </div>

      <div className="p-4 bg-white border border-slate-200 rounded-lg text-xs text-slate-700 leading-relaxed">
        <span className="font-semibold text-slate-900">Evidence Policy: </span>
        {phase43Report.evidence_policy}
      </div>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-slate-900">
            Ring-3 <span className="font-mono">AEP8</span> Artifact & ELF64 Layout
          </h2>
          <span className="font-mono text-xs text-slate-600">{aep.aep_path}</span>
        </div>
        <div className="p-4 grid grid-cols-1 lg:grid-cols-2 gap-4">
          <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs font-mono">
            <dt className="text-slate-500">Format</dt>
            <dd className="text-slate-900 truncate">{aep.format}</dd>
            <dt className="text-slate-500">Base VA</dt>
            <dd className="text-slate-900">{aep.base_va}</dd>
            <dt className="text-slate-500">app_id / app_rev</dt>
            <dd className="text-slate-900">{aep.app_id} / r{aep.app_rev}</dd>
            <dt className="text-slate-500">app_main / app_close</dt>
            <dd className="text-slate-900">+{aep.entry_offset} / +{aep.exit_offset}</dd>
            <dt className="text-slate-500">Payload Size</dt>
            <dd className="text-slate-900 tabular-nums">{aep.payload_size_bytes.toLocaleString()} B</dd>
            <dt className="text-slate-500">FNV-1a 64-bit</dt>
            <dd className="text-slate-900 truncate">{aep.fnv1a_64}</dd>
          </dl>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left font-mono">
              <thead className="text-slate-500 border-b border-slate-200">
                <tr>
                  <th className="py-1.5 pr-3">Section</th>
                  <th className="py-1.5 pr-3">Type</th>
                  <th className="py-1.5 pr-3">VAddr</th>
                  <th className="py-1.5 text-right">Size (B)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {aep.sections.map((s) => (
                  <tr key={s.name}>
                    <td className="py-1.5 pr-3 text-slate-900">{s.name}</td>
                    <td className="py-1.5 pr-3 text-slate-600">{s.type}</td>
                    <td className="py-1.5 pr-3 text-slate-600">{s.vaddr}</td>
                    <td className="py-1.5 text-right tabular-nums text-slate-900">{s.size_bytes.toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 bg-slate-50">
          <h2 className="text-sm font-semibold text-slate-900">
            Verified Kernel V8.1 <span className="font-mono">AppContext</span> Capability Audit
          </h2>
          <p className="text-xs text-slate-600 mt-0.5">
            Exact struct fields inspected from read-only <span className="font-mono">abanto-abi/src/module_lifecycle.rs</span>. Missing capabilities are never invented.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="text-slate-500 bg-slate-50/50 border-b border-slate-200">
              <tr>
                <th className="px-4 py-2">Capability / Field</th>
                <th className="px-4 py-2">In AppContext</th>
                <th className="px-4 py-2">Kernel Syscall Surface</th>
                <th className="px-4 py-2">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {phase43Report.ring3_app_context_audit.map((row) => (
                <tr key={row.field}>
                  <td className="px-4 py-2 font-mono text-slate-900">{row.field}</td>
                  <td className="px-4 py-2 font-mono text-slate-700">{row.present_in_app_context ? 'YES' : 'NO'}</td>
                  <td className="px-4 py-2 text-slate-600">{row.kernel_syscall}</td>
                  <td className={`px-4 py-2 font-mono ${statusColor(row.status)}`}>{row.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 bg-slate-50">
          <h2 className="text-sm font-semibold text-slate-900">12-Stage End-to-End Navigation Trace</h2>
          <p className="text-xs text-slate-600 mt-0.5">
            Separates Ring-3 live internet status from offline supplied-fixture Rust unit tests.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="text-slate-500 bg-slate-50/50 border-b border-slate-200">
              <tr>
                <th className="px-4 py-2 w-10">#</th>
                <th className="px-4 py-2">Stage</th>
                <th className="px-4 py-2">Ring-3 Live</th>
                <th className="px-4 py-2">Rust Fixture Test</th>
                <th className="px-4 py-2">Evidence Note</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {phase43Report.navigation_trace_12_stages.map((st) => (
                <tr key={st.stage}>
                  <td className="px-4 py-2 font-mono text-slate-500 tabular-nums">{st.index}</td>
                  <td className="px-4 py-2 font-mono text-slate-900">{st.stage}</td>
                  <td className={`px-4 py-2 font-mono ${statusColor(st.ring3_live)}`}>{st.ring3_live}</td>
                  <td className={`px-4 py-2 font-mono ${statusColor(st.supplied_fixture_unit_test)}`}>
                    {st.supplied_fixture_unit_test}
                  </td>
                  <td className="px-4 py-2 text-slate-600">{st.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-2">
          <h3 className="text-sm font-semibold text-slate-900">JS ↔ DOM ↔ EventLoop (Rust Unit Verified)</h3>
          <ul className="text-xs text-slate-700 space-y-1.5 list-disc pl-4">
            {phase43Report.js_dom_eventloop_integration.verified_in_native_rust_tests.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-2">
          <h3 className="text-sm font-semibold text-slate-900">Explicitly Unsupported ES2023 Features</h3>
          <ul className="text-xs font-mono text-rose-800 space-y-1">
            {phase43Report.js_dom_eventloop_integration.unsupported_es2023_features.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </div>
      </section>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 bg-slate-50">
          <h2 className="text-sm font-semibold text-slate-900">Independent Website Compatibility Assessment</h2>
          <p className="text-xs text-slate-600 mt-0.5">
            Host <span className="font-mono">curl</span> HTTP 200 reachability is listed separately and never counted as browser compatibility.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="text-slate-500 bg-slate-50/50 border-b border-slate-200">
              <tr>
                <th className="px-3 py-2">Site</th>
                <th className="px-2 py-2">HTML</th>
                <th className="px-2 py-2">CSS</th>
                <th className="px-2 py-2">JS</th>
                <th className="px-2 py-2">Nav</th>
                <th className="px-2 py-2">Interact</th>
                <th className="px-2 py-2">Auth</th>
                <th className="px-2 py-2">Storage</th>
                <th className="px-2 py-2">Media</th>
                <th className="px-3 py-2">Overall</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-mono">
              {phase43Report.website_compatibility.map((s) => (
                <tr key={s.site}>
                  <td className="px-3 py-2 font-sans font-medium text-slate-900">
                    <div>{s.site}</div>
                    <div className="text-[11px] font-normal text-slate-500">{s.host_probe_only}</div>
                  </td>
                  <td className={`px-2 py-2 ${statusColor(s.html)}`}>{s.html}</td>
                  <td className={`px-2 py-2 ${statusColor(s.css)}`}>{s.css}</td>
                  <td className={`px-2 py-2 ${statusColor(s.javascript)}`}>{s.javascript}</td>
                  <td className={`px-2 py-2 ${statusColor(s.navigation)}`}>{s.navigation}</td>
                  <td className={`px-2 py-2 ${statusColor(s.interaction)}`}>{s.interaction}</td>
                  <td className={`px-2 py-2 ${statusColor(s.authentication)}`}>{s.authentication}</td>
                  <td className={`px-2 py-2 ${statusColor(s.storage)}`}>{s.storage}</td>
                  <td className={`px-2 py-2 ${statusColor(s.media)}`}>{s.media}</td>
                  <td className={`px-3 py-2 ${statusColor(s.overall)}`}>{s.overall}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="bg-[#0b1120] text-slate-200 rounded-lg p-4 space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-semibold text-white">Reproducible QEMU & Build Commands (Status: {qemu.status})</h3>
          <span className="font-mono text-[11px] text-slate-400">scripts/run_phase4_3_qemu.sh</span>
        </div>
        <pre className="text-[11px] font-mono overflow-x-auto whitespace-pre-wrap break-all text-slate-300 leading-relaxed">
{`# Build Ring-3 AEP8 binary (static relocation-model, #![no_std])\n${qemu.reproducible_build_command ?? 'bash scripts/run_phase4_3_qemu.sh'}\n\n# Run in QEMU when qemu-system-x86_64 and Kernel V8.1 disk images are present\n${qemu.reproducible_qemu_command ?? 'bash scripts/run_phase4_3_qemu.sh'}`}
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
