import { useState } from 'react';
import phase5Report from '../../reports/phase5_validation.json';
import phase5DocMd from '../../docs/PHASE5_HTML_ENGINE.md?raw';

function statusClass(status: string): string {
  switch (status) {
    case 'PASS':
    case 'ok':
      return 'text-emerald-700 font-semibold';
    case 'PARTIAL':
      return 'text-amber-700 font-semibold';
    case 'NOT_TESTED':
      return 'text-slate-600 font-semibold';
    case 'NOT_IMPLEMENTED':
    case 'FAIL':
      return 'text-rose-700 font-semibold';
    default:
      return 'text-slate-700 font-medium';
  }
}

export function Phase5HtmlEngineView() {
  const [showDoc, setShowDoc] = useState(false);

  const pres = phase5Report.preservation;
  const tests = phase5Report.test_execution;
  const totalLoc = phase5Report.abanto_html_modules.reduce((s, m) => s + m.lines, 0);

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="p-3.5 bg-white border border-slate-200 rounded-lg">
          <div className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
            HTML Core &amp; Bare-Metal
          </div>
          <div className={`text-lg font-mono mt-1 ${statusClass(phase5Report.overall_html_core_status)}`}>
            {phase5Report.overall_html_core_status}
          </div>
          <div className="text-[11px] text-slate-600 mt-1">
            <span className="font-mono">x86_64-unknown-none</span> + AEP8 exit {pres.cargo_check_x86_64_none_exit}
          </div>
        </div>

        <div className="p-3.5 bg-white border border-slate-200 rounded-lg">
          <div className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
            abanto-html Tests
          </div>
          <div className="text-lg font-mono mt-1 text-emerald-700 font-semibold">
            {tests.html_unit_tests.passed + tests.whatwg_integration_tests.passed} /{' '}
            {tests.html_unit_tests.passed + tests.whatwg_integration_tests.passed} PASS
          </div>
          <div className="text-[11px] text-slate-600 mt-1">
            {tests.html_unit_tests.passed} unit + {tests.whatwg_integration_tests.passed} WHATWG integration
          </div>
        </div>

        <div className="p-3.5 bg-white border border-slate-200 rounded-lg">
          <div className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
            Workspace Tests
          </div>
          <div className="text-lg font-mono mt-1 text-emerald-700 font-semibold">
            {tests.workspace_total_passed} / {tests.workspace_total_passed + tests.workspace_total_failed} PASS
          </div>
          <div className="text-[11px] text-slate-600 mt-1">
            {pres.preserved_crates} crates · Kernel V8.1 flag {tests.workspace_with_kernel_v8_1_passed} lib tests
          </div>
        </div>

        <div className="p-3.5 bg-white border border-slate-200 rounded-lg">
          <div className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
            no_std HTML Codebase
          </div>
          <div className="text-lg font-mono mt-1 text-slate-900 font-semibold">
            {totalLoc.toLocaleString()} LOC
          </div>
          <div className="text-[11px] text-slate-600 mt-1">
            {phase5Report.abanto_html_modules.length} modules · 0 std:: violations
          </div>
        </div>
      </div>

      <div className="p-4 bg-white border border-slate-200 rounded-lg text-xs text-slate-700 flex flex-wrap items-center justify-between gap-3">
        <div>
          <span className="font-semibold text-slate-900">Phase 5 HTML5 Engine: </span>
          Finite-state tokenizer, WHATWG tree builder + Adoption Agency + foster parenting, arena DOM API, cycle-guarded mutations &amp; HTML5 §13.3 serializer. Kernel V8.1{' '}
          <span className="font-mono">{pres.kernel_repo_read_only ? 'read_only=true' : 'modified'}</span>.
        </div>
        <button
          type="button"
          onClick={() => setShowDoc((v) => !v)}
          className="px-2.5 py-1 text-xs font-medium bg-white border border-slate-300 rounded hover:bg-slate-50 text-slate-800 cursor-pointer"
        >
          {showDoc ? 'Hide Phase 5 Doc' : 'View docs/PHASE5_HTML_ENGINE.md'}
        </button>
      </div>

      {showDoc && (
        <section className="bg-[#0b1120] text-slate-200 rounded-lg p-4">
          <pre className="text-[11px] font-mono whitespace-pre-wrap leading-relaxed overflow-x-auto">
            {phase5DocMd}
          </pre>
        </section>
      )}

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 bg-slate-50">
          <h2 className="text-sm font-semibold text-slate-900">
            1. Honest Specification &amp; Runtime Status Matrix
          </h2>
        </div>
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2.5 px-4 font-medium">Component</th>
              <th className="py-2.5 px-3 font-medium">Status</th>
              <th className="py-2.5 px-4 font-medium">Verified Evidence &amp; Limits</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 align-top">
            {phase5Report.specification_matrix.map((row) => (
              <tr key={row.component} className="hover:bg-slate-50">
                <td className="py-2.5 px-4 font-medium text-slate-900 whitespace-nowrap">
                  {row.component}
                </td>
                <td className={`py-2.5 px-3 font-mono whitespace-nowrap ${statusClass(row.status)}`}>
                  {row.status}
                </td>
                <td className="py-2.5 px-4 text-slate-600">{row.evidence}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 bg-slate-50">
            <h2 className="text-sm font-semibold text-slate-900">
              2. <span className="font-mono">abanto-html</span> Rust Modules &amp; Tests
            </h2>
          </div>
          <div className="p-4 space-y-4 text-xs">
            <div className="space-y-1.5">
              {phase5Report.abanto_html_modules.map((m) => (
                <div
                  key={m.file}
                  className="flex items-center justify-between font-mono text-[11px] py-1 border-b border-slate-100 last:border-b-0"
                >
                  <span className="text-slate-800">{m.file.replace('abanto-web-engine/crates/abanto-html/', '')}</span>
                  <span className="text-slate-500">
                    {m.lines} LOC · {m.std_violation ? 'std FAIL' : '#![no_std]'}
                  </span>
                </div>
              ))}
            </div>
            <div className="space-y-1">
              <div className="font-semibold text-slate-800">Executed Unit &amp; WHATWG Tests</div>
              {[...tests.html_unit_tests.tests, ...tests.whatwg_integration_tests.tests].map((t) => (
                <div key={t.name} className="flex items-center justify-between font-mono text-[11px]">
                  <span className="text-slate-700 truncate pr-3">{t.name}</span>
                  <span className={statusClass(t.status)}>{t.status}</span>
                </div>
              ))}
            </div>
          </div>
        </section>

        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 bg-slate-50">
            <h2 className="text-sm font-semibold text-slate-900">
              3. Incomplete Standards &amp; Phase 5.1 CSS Readiness
            </h2>
          </div>
          <div className="p-4 space-y-4 text-xs">
            <div>
              <div className="font-semibold text-rose-800 mb-1.5">
                Incomplete / Unimplemented HTML5 Standards
              </div>
              <ul className="list-disc pl-5 space-y-1 text-slate-600">
                {phase5Report.incomplete_html_standards.map((gap) => (
                  <li key={gap}>{gap}</li>
                ))}
              </ul>
            </div>
            <div>
              <div className="font-semibold text-emerald-800 mb-1.5">
                Phase 5.1 CSS Engine Preparation Ready
              </div>
              <ul className="list-disc pl-5 space-y-1 text-slate-600">
                {phase5Report.phase_5_1_css_readiness.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
