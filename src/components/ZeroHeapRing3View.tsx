import { useState } from 'react';
import zeroHeapReport from '../../reports/zero_heap_validation.json';
import ring3DocMd from '../../docs/architecture/RING3_EXECUTION.md?raw';
import zeroHeapDocMd from '../../docs/architecture/ZERO_HEAP_POLICY.md?raw';
import memoryBudgetsDocMd from '../../docs/architecture/MEMORY_BUDGETS.md?raw';

type DocKey = 'none' | 'ring3' | 'zeroheap' | 'budgets';

function formatKiB(bytes: number): string {
  return `${Math.round(bytes / 1024)} KiB`;
}

export function ZeroHeapRing3View() {
  const [activeDoc, setActiveDoc] = useState<DocKey>('none');

  const elf = zeroHeapReport.elf_binary_inspection;
  const ver = zeroHeapReport.verification;
  const honesty = zeroHeapReport.honest_allocation_classification;
  const disasm = elf.disassembly_audit as {
    disassembled?: boolean;
    privileged_instruction_hits?: unknown[];
    syscall_instruction_count?: number;
    text_instruction_count?: number;
    error?: string;
  };
  const aep8 = elf.aep8_metadata as {
    payload_size_bytes?: number;
    fnv1a_64?: string;
  };
  const programHeaders = elf.program_headers as Array<{
    vaddr: string;
    flags: string;
    memsz: number;
    wx_enforced: boolean;
  }>;
  const totalCompactBytes = zeroHeapReport.subsystem_budgets_ring3_compact.reduce(
    (sum, item) => sum + item.budget_bytes,
    0,
  );

  const docContent =
    activeDoc === 'ring3'
      ? ring3DocMd
      : activeDoc === 'zeroheap'
        ? zeroHeapDocMd
        : activeDoc === 'budgets'
          ? memoryBudgetsDocMd
          : '';

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="p-3.5 bg-white border border-slate-200 rounded-lg">
          <div className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
            Ring-3 &amp; Zero-Heap Gate
          </div>
          <div className="text-lg font-mono mt-1 text-emerald-700 font-semibold">
            {zeroHeapReport.overall_status}
          </div>
          <div className="text-[11px] text-slate-600 mt-1">
            {disasm.disassembled ? (
              <>
                <span className="font-mono">{disasm.privileged_instruction_hits?.length ?? 0}</span> Ring-0 opcodes ·{' '}
                <span className="font-mono">{disasm.syscall_instruction_count ?? 0}</span> syscalls
              </>
            ) : (
              <span>ELF disassembly pending native cargo build</span>
            )}
          </div>
        </div>

        <div className="p-3.5 bg-white border border-slate-200 rounded-lg">
          <div className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
            System OS Heap Imports
          </div>
          <div className="text-lg font-mono mt-1 text-emerald-700 font-semibold">
            {elf.symbol_audit.undefined_system_alloc_symbols.length} / ZERO
          </div>
          <div className="text-[11px] text-slate-600 mt-1">
            2 MiB <span className="font-mono">.bss</span> <span className="font-mono">StaticFreeListAllocator</span>
          </div>
        </div>

        <div className="p-3.5 bg-white border border-slate-200 rounded-lg">
          <div className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
            W^X ELF Segments
          </div>
          <div className="text-lg font-mono mt-1 text-slate-900 font-semibold">
            {elf.program_headers.length} PT_LOAD · W^X {elf.wx_segments_enforced ? 'OK' : 'FAIL'}
          </div>
          <div className="text-[11px] text-slate-600 mt-1">
            {typeof aep8.payload_size_bytes === 'number' ? (
              <>
                AEP8 {aep8.payload_size_bytes.toLocaleString()} B · <span className="font-mono">{aep8.fnv1a_64 ?? 'N/A'}</span>
              </>
            ) : (
              <span>AEP8 package not built in this container</span>
            )}
          </div>
        </div>

        <div className="p-3.5 bg-white border border-slate-200 rounded-lg">
          <div className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
            Test Suite &amp; no_std
          </div>
          <div className="text-lg font-mono mt-1 text-emerald-700 font-semibold">
            {ver.workspace_tests_passed + ver.zero_heap_ring3_tests_passed} /{' '}
            {ver.workspace_tests_passed +
              ver.workspace_tests_failed +
              ver.zero_heap_ring3_tests_passed +
              ver.zero_heap_ring3_tests_failed}{' '}
            PASS
          </div>
          <div className="text-[11px] text-slate-600 mt-1">
            {ver.workspace_tests_passed} workspace + {ver.zero_heap_ring3_tests_passed} Ring-3/Zero-Heap · {ver.std_violations_count} std::
          </div>
        </div>
      </div>

      <div className="p-4 bg-white border border-slate-200 rounded-lg space-y-2.5 text-xs text-slate-700">
        <div className="font-semibold text-slate-900">Honest Allocation Classification</div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="p-3 rounded bg-slate-50 border border-slate-200/80">
            <div className="text-[11px] font-semibold text-slate-800 uppercase tracking-wide">System OS Heap</div>
            <div className="mt-1 text-slate-600">{honesty.system_os_heap}</div>
          </div>
          <div className="p-3 rounded bg-slate-50 border border-slate-200/80">
            <div className="text-[11px] font-semibold text-slate-800 uppercase tracking-wide">Rust alloc Crate</div>
            <div className="mt-1 text-slate-600">{honesty.rust_alloc_crate_usage}</div>
          </div>
          <div className="p-3 rounded bg-slate-50 border border-slate-200/80">
            <div className="text-[11px] font-semibold text-slate-800 uppercase tracking-wide">Kernel ABI Boundary</div>
            <div className="mt-1 text-slate-600">{honesty.kernel_syscall_boundary}</div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 pt-1">
          <button
            type="button"
            onClick={() => setActiveDoc((d) => (d === 'ring3' ? 'none' : 'ring3'))}
            className={`px-2.5 py-1 text-xs font-medium border rounded cursor-pointer ${
              activeDoc === 'ring3'
                ? 'bg-slate-900 text-white border-slate-900'
                : 'bg-white text-slate-800 border-slate-300 hover:bg-slate-50'
            }`}
          >
            RING3_EXECUTION.md
          </button>
          <button
            type="button"
            onClick={() => setActiveDoc((d) => (d === 'zeroheap' ? 'none' : 'zeroheap'))}
            className={`px-2.5 py-1 text-xs font-medium border rounded cursor-pointer ${
              activeDoc === 'zeroheap'
                ? 'bg-slate-900 text-white border-slate-900'
                : 'bg-white text-slate-800 border-slate-300 hover:bg-slate-50'
            }`}
          >
            ZERO_HEAP_POLICY.md
          </button>
          <button
            type="button"
            onClick={() => setActiveDoc((d) => (d === 'budgets' ? 'none' : 'budgets'))}
            className={`px-2.5 py-1 text-xs font-medium border rounded cursor-pointer ${
              activeDoc === 'budgets'
                ? 'bg-slate-900 text-white border-slate-900'
                : 'bg-white text-slate-800 border-slate-300 hover:bg-slate-50'
            }`}
          >
            MEMORY_BUDGETS.md
          </button>
        </div>
      </div>

      {activeDoc !== 'none' && (
        <section className="bg-[#0b1120] text-slate-200 rounded-lg p-4">
          <pre className="text-[11px] font-mono whitespace-pre-wrap leading-relaxed overflow-x-auto">
            {docContent}
          </pre>
        </section>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 bg-slate-50 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">
              1. 10-Subsystem Memory Budgets (Compact Ring-3)
            </h2>
            <span className="font-mono text-xs text-slate-600">{formatKiB(totalCompactBytes)} cap</span>
          </div>
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500">
                <th className="py-2 px-4 font-medium">Subsystem</th>
                <th className="py-2 px-3 font-medium text-right">Byte Budget</th>
                <th className="py-2 px-4 font-medium text-right">Object Limit</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {zeroHeapReport.subsystem_budgets_ring3_compact.map((row) => (
                <tr key={row.subsystem} className="hover:bg-slate-50">
                  <td className="py-2 px-4 font-medium text-slate-800">{row.subsystem}</td>
                  <td className="py-2 px-3 font-mono text-right tabular-nums text-slate-700">
                    {formatKiB(row.budget_bytes)}
                  </td>
                  <td className="py-2 px-4 font-mono text-right tabular-nums text-slate-700">
                    {row.object_limit.toLocaleString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>

        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 bg-slate-50 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">
              2. ELF64 W^X Program Headers &amp; Disassembly Audit
            </h2>
            <span className="font-mono text-xs text-emerald-700 font-semibold">
              {typeof disasm.text_instruction_count === 'number'
                ? `${disasm.text_instruction_count.toLocaleString()} insns`
                : 'N/A'}
            </span>
          </div>
          <div className="p-4 space-y-4 text-xs">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500">
                  <th className="py-1.5 pr-3 font-medium">VirtAddr</th>
                  <th className="py-1.5 px-2 font-medium">Flags</th>
                  <th className="py-1.5 px-2 font-medium text-right">MemSz</th>
                  <th className="py-1.5 pl-2 font-medium text-right">W^X</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 font-mono text-[11px]">
                {programHeaders.length > 0 ? (
                  programHeaders.map((ph) => (
                    <tr key={ph.vaddr}>
                      <td className="py-1.5 pr-3 text-slate-800">{ph.vaddr}</td>
                      <td className="py-1.5 px-2 text-slate-700">{ph.flags}</td>
                      <td className="py-1.5 px-2 text-right tabular-nums text-slate-700">
                        {ph.memsz.toLocaleString()} B
                      </td>
                      <td className="py-1.5 pl-2 text-right text-emerald-700 font-semibold">
                        {ph.wx_enforced ? 'PASS' : 'FAIL'}
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={4} className="py-2 text-slate-500">
                      No ELF program headers available until built with cargo.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>

            <div className="space-y-1.5 pt-2 border-t border-slate-100 font-mono text-[11px] text-slate-700">
              <div>
                <span className="text-slate-500">Static .bss pool:</span>{' '}
                <span className="break-all text-slate-900">{elf.symbol_audit.static_bss_pool_symbol}</span>
              </div>
              <div>
                <span className="text-slate-500">RO StackGuard:</span>{' '}
                <span className="break-all text-slate-900">{elf.symbol_audit.stack_guard_symbol}</span>
              </div>
              <div>
                <span className="text-slate-500">Kernel V8.1 Read-Only:</span>{' '}
                <span className="text-emerald-700 font-semibold">
                  {ver.kernel_v8_1_read_only ? 'true' : 'false'}
                </span>
              </div>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
