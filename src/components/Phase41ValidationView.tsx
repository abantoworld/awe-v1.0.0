import validation from '../../reports/phase4_1_validation.json';

function statusClass(status: string): string {
  switch (status) {
    case 'PASS':
      return 'text-emerald-700';
    case 'PARTIAL':
      return 'text-amber-700';
    case 'FAIL':
    case 'NOT_READY':
    case 'UNSUPPORTED':
      return 'text-rose-700';
    default:
      return 'text-slate-500';
  }
}

export function Phase41ValidationView() {
  return (
    <div className="space-y-5">
      <div className="border border-slate-200 rounded-lg bg-white p-4 text-xs text-slate-600 leading-relaxed space-y-1.5">
        <div className="font-semibold text-slate-900">
          Phase 4.1 — Native Validation &amp; Protocol Verification ({validation.generated_at.slice(0, 19).replace('T', ' ')} UTC)
        </div>
        <p>{validation.acceptance_policy}</p>
        <p className="text-amber-800">
          {validation.crypto_and_protocol.fips_disclaimer}
        </p>
      </div>

      {/* 1. Native Build Validation */}
      <div className="border border-slate-200 rounded-lg bg-white overflow-x-auto">
        <div className="px-4 py-2.5 border-b border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className="font-medium text-slate-800">
            1. Native Build Validation (<span className="font-mono">{validation.native_build.requested_toolchain}</span> · <span className="font-mono">{validation.native_build.requested_target}</span>)
          </span>
          <span className={`font-mono font-medium ${statusClass(validation.native_build.workspace_cargo_check)}`}>
            workspace: {validation.native_build.workspace_cargo_check}
          </span>
        </div>
        <div className="px-4 py-2.5 text-xs text-slate-600 border-b border-slate-100">
          {validation.native_build.reason}
        </div>
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2 px-4 font-medium">Crate</th>
              <th className="py-2 px-3 font-medium">cargo check</th>
              <th className="py-2 px-3 font-medium">cargo test</th>
              <th className="py-2 px-4 font-medium">Note</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {validation.native_build.per_crate.map((c) => (
              <tr key={c.crate}>
                <td className="py-2 px-4 font-mono text-slate-900">{c.crate}</td>
                <td className={`py-2 px-3 font-mono ${statusClass(c.cargo_check)}`}>{c.cargo_check}</td>
                <td className={`py-2 px-3 font-mono ${statusClass(c.cargo_test)}`}>{c.cargo_test}</td>
                <td className="py-2 px-4 text-slate-500">{c.note}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* 2. Cryptographic KAT Vectors */}
      <div className="border border-slate-200 rounded-lg bg-white overflow-x-auto">
        <div className="px-4 py-2.5 border-b border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className="font-medium text-slate-800">2. Cryptographic Known-Answer Vectors</span>
          <span className="font-mono text-amber-800">{validation.crypto_and_protocol.fips_validation_status}</span>
        </div>
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2 px-4 font-medium">Primitive</th>
              <th className="py-2 px-3 font-medium">Vector</th>
              <th className="py-2 px-3 font-medium">Ref KAT</th>
              <th className="py-2 px-3 font-medium">Rust Native</th>
              <th className="py-2 px-4 font-medium">Notes</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 align-top">
            {validation.crypto_and_protocol.crypto_vectors.map((v) => (
              <tr key={`${v.primitive}-${v.vector}`}>
                <td className="py-2 px-4 font-mono text-slate-900 whitespace-nowrap">{v.primitive}</td>
                <td className="py-2 px-3 text-slate-700 whitespace-nowrap">{v.vector}</td>
                <td className={`py-2 px-3 font-mono ${statusClass(v.python_kat_status)}`}>{v.python_kat_status}</td>
                <td className={`py-2 px-3 font-mono ${statusClass(v.rust_native_status)}`}>{v.rust_native_status}</td>
                <td className="py-2 px-4 text-slate-600">{v.note}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* 3. Protocol Verification */}
      <div className="border border-slate-200 rounded-lg bg-white overflow-x-auto">
        <div className="px-4 py-2.5 border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-800">
          3. Wire Protocol &amp; Compression Verification
        </div>
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2 px-4 font-medium">Protocol</th>
              <th className="py-2 px-3 font-medium">Status</th>
              <th className="py-2 px-3 font-medium">Rust Native</th>
              <th className="py-2 px-4 font-medium">Detail</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 align-top">
            {validation.crypto_and_protocol.protocols.map((p) => (
              <tr key={p.protocol}>
                <td className="py-2 px-4 font-medium text-slate-900 whitespace-nowrap">{p.protocol}</td>
                <td className={`py-2 px-3 font-mono ${statusClass(p.status)}`}>{p.status}</td>
                <td className={`py-2 px-3 font-mono ${statusClass(p.rust_native_status)}`}>{p.rust_native_status}</td>
                <td className="py-2 px-4 text-slate-600">{p.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* 4. JS & Browser Isolation Tests */}
      <div className="border border-slate-200 rounded-lg bg-white overflow-x-auto">
        <div className="px-4 py-2.5 border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-800">
          4. JavaScript, DOM &amp; Navigation Context Isolation ({validation.js_and_browser_tests.raw_summary})
        </div>
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2 px-4 font-medium">Test</th>
              <th className="py-2 px-3 font-medium">Category</th>
              <th className="py-2 px-3 font-medium">Status</th>
              <th className="py-2 px-4 font-medium">Evidence</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 align-top">
            {validation.js_and_browser_tests.items.map((t) => (
              <tr key={t.id}>
                <td className="py-2 px-4 font-mono text-slate-900 whitespace-nowrap">{t.id}</td>
                <td className="py-2 px-3 text-slate-600">{t.category}</td>
                <td className={`py-2 px-3 font-mono ${statusClass(t.status)}`}>{t.status}</td>
                <td className="py-2 px-4 text-slate-600">{t.evidence}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* 5. Kernel Adapter Verbatim Audit */}
      <div className="border border-slate-200 rounded-lg bg-white overflow-x-auto">
        <div className="px-4 py-2.5 border-b border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className="font-medium text-slate-800">5. Kernel V8.1 Adapter Verbatim Cross-Audit ({validation.kernel_audit.total_checked} checks)</span>
          <span className={`font-mono ${statusClass(validation.kernel_audit.status)}`}>
            static match: {validation.kernel_audit.status} · mismatches: {validation.kernel_audit.mismatches}
          </span>
        </div>
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2 px-4 font-medium">Symbol</th>
              <th className="py-2 px-3 font-medium">Kernel File</th>
              <th className="py-2 px-3 font-medium">Status</th>
              <th className="py-2 px-4 font-medium">Verified Signature / Finding</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 align-top">
            {validation.kernel_audit.items.map((item) => (
              <tr key={item.symbol}>
                <td className="py-1.5 px-4 font-mono text-slate-900 whitespace-nowrap">{item.symbol}</td>
                <td className="py-1.5 px-3 font-mono text-[11px] text-slate-500 whitespace-nowrap">{item.file}</td>
                <td className={`py-1.5 px-3 font-mono ${statusClass(item.status)}`}>{item.status}</td>
                <td className="py-1.5 px-4 font-mono text-[11px] text-slate-600">{item.evidence}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* 6. 5-Site x 8-Dimension Compatibility */}
      <div className="border border-slate-200 rounded-lg bg-white overflow-x-auto">
        <div className="px-4 py-2.5 border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-800">
          6. Real Website Compatibility (8 Separate Dimensions — HTTP 200 Excluded)
        </div>
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2 px-4 font-medium">Site</th>
              <th className="py-2 px-2 font-medium">HTML</th>
              <th className="py-2 px-2 font-medium">CSS</th>
              <th className="py-2 px-2 font-medium">JS</th>
              <th className="py-2 px-2 font-medium">Nav</th>
              <th className="py-2 px-2 font-medium">Input</th>
              <th className="py-2 px-2 font-medium">Auth</th>
              <th className="py-2 px-2 font-medium">Store</th>
              <th className="py-2 px-2 font-medium">Media</th>
              <th className="py-2 px-3 font-medium">Overall</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {validation.site_compatibility_8d.map((s) => (
              <tr key={s.site}>
                <td className="py-2.5 px-4 font-medium text-slate-900 whitespace-nowrap">
                  <div>{s.site}</div>
                  <div className="font-mono text-[10px] text-slate-400 font-normal">{s.http_probe_only}</div>
                </td>
                <td className={`py-2.5 px-2 font-mono text-[11px] ${statusClass(s.dimensions.html)}`}>{s.dimensions.html}</td>
                <td className={`py-2.5 px-2 font-mono text-[11px] ${statusClass(s.dimensions.css)}`}>{s.dimensions.css}</td>
                <td className={`py-2.5 px-2 font-mono text-[11px] ${statusClass(s.dimensions.javascript)}`}>{s.dimensions.javascript}</td>
                <td className={`py-2.5 px-2 font-mono text-[11px] ${statusClass(s.dimensions.navigation)}`}>{s.dimensions.navigation}</td>
                <td className={`py-2.5 px-2 font-mono text-[11px] ${statusClass(s.dimensions.interaction)}`}>{s.dimensions.interaction}</td>
                <td className={`py-2.5 px-2 font-mono text-[11px] ${statusClass(s.dimensions.authentication)}`}>{s.dimensions.authentication}</td>
                <td className={`py-2.5 px-2 font-mono text-[11px] ${statusClass(s.dimensions.storage)}`}>{s.dimensions.storage}</td>
                <td className={`py-2.5 px-2 font-mono text-[11px] ${statusClass(s.dimensions.media)}`}>{s.dimensions.media}</td>
                <td className={`py-2.5 px-3 font-mono font-medium whitespace-nowrap ${statusClass(s.overall)}`}>{s.overall}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* 7. Reproducible Commands & Known Limitations */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <div className="border border-slate-200 rounded-lg bg-[#0b1120] text-slate-200 p-4 space-y-2">
          <div className="text-xs font-medium text-slate-300">Reproducible Validation Commands</div>
          <pre className="font-mono text-[11px] leading-relaxed text-emerald-300 overflow-x-auto">
            {validation.reproducible_commands.join('\n')}
          </pre>
        </div>
        <div className="border border-slate-200 rounded-lg bg-white p-4 space-y-2">
          <div className="text-xs font-semibold text-slate-900">Known Limitations &amp; Honest Disclaimers</div>
          <ul className="list-disc pl-4 space-y-1 text-xs text-slate-600 leading-relaxed">
            {validation.known_limitations.map((lim, i) => (
              <li key={i}>{lim}</li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}
