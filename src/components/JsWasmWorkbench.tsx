import { useMemo, useState } from 'react';
import { Play } from 'lucide-react';
import { executeJs } from '../engine/jsRuntime';
import { bytesToHex, decodeWasmModule, executeWasmExport, getWasmPresets } from '../engine/wasmVm';
import { ALL_RUST_FILES } from '../engine/crateExporter';
import { RustCodeView } from './RustCodeView';

const DEFAULT_JS = `function fibonacci(n) {
  if (n <= 1) {
    return n;
  }
  let a = 0;
  let b = 1;
  let i = 2;
  while (i <= n) {
    let next = a + b;
    a = b;
    b = next;
    i = i + 1;
  }
  return b;
}

let n = 10;
let result = fibonacci(n);
console.log("ABANTO JS Engine (no host eval)");
console.log("fib(" + n + ") =", result);
result;`;

interface JsWasmWorkbenchProps {
  mode: 'js' | 'wasm';
}

export function JsWasmWorkbench({ mode }: JsWasmWorkbenchProps) {
  const [viewMode, setViewMode] = useState<'live' | 'rust'>('live');
  const [jsSource, setJsSource] = useState(DEFAULT_JS);
  const [jsRunTick, setJsRunTick] = useState(0);

  const presets = useMemo(() => getWasmPresets(), []);
  const [selectedPresetId, setSelectedPresetId] = useState(presets[0].id);
  const [arg0, setArg0] = useState(42);
  const [arg1, setArg1] = useState(58);

  const activePreset = useMemo(
    () => presets.find((p) => p.id === selectedPresetId) || presets[0],
    [presets, selectedPresetId]
  );

  const wasmModule = useMemo(() => decodeWasmModule(activePreset.bytes), [activePreset]);
  const wasmResult = useMemo(() => {
    const args = wasmModule.functions[0]?.params === 1 ? [arg0] : [arg0, arg1];
    return executeWasmExport(wasmModule, activePreset.exportName, args);
  }, [wasmModule, activePreset, arg0, arg1]);

  const jsOutput = useMemo(() => {
    void jsRunTick;
    return executeJs(jsSource);
  }, [jsSource, jsRunTick]);

  const rustFile = useMemo(
    () => ALL_RUST_FILES.find((f) => f.subsystem === mode)!,
    [mode]
  );

  const handleSelectPreset = (id: string) => {
    setSelectedPresetId(id);
    const p = presets.find((x) => x.id === id);
    if (p) {
      setArg0(p.defaultArgs[0] ?? 0);
      setArg1(p.defaultArgs[1] ?? 0);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">
            {mode === 'js' ? '04. JavaScript Runtime' : '05. WebAssembly Runtime'}
          </h1>
          <p className="text-xs text-slate-600 mt-0.5">
            {mode === 'js'
              ? 'Custom lexer, recursive-descent parser, and sandboxed AST interpreter (no host eval).'
              : 'Real WASM binary decoder (LEB128 + sections), disassembler, and linear-memory stack VM.'}
          </p>
        </div>
        <div className="flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg shrink-0">
          <button
            type="button"
            onClick={() => setViewMode('live')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              viewMode === 'live' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Live Runtime
          </button>
          <button
            type="button"
            onClick={() => setViewMode('rust')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              viewMode === 'rust' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Rust no_std Source
          </button>
        </div>
      </div>

      {viewMode === 'rust' ? (
        <RustCodeView
          filename={rustFile.path}
          description={rustFile.description}
          code={rustFile.code}
        />
      ) : mode === 'js' ? (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4 items-stretch">
          <div className="border border-slate-200 rounded-lg bg-white overflow-hidden flex flex-col">
            <div className="px-4 py-2 border-b border-slate-200 bg-slate-50 flex items-center justify-between gap-2 text-xs">
              <span className="font-medium text-slate-800">Script Buffer</span>
              <button
                type="button"
                onClick={() => setJsRunTick((t) => t + 1)}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded transition-colors cursor-pointer"
              >
                <Play className="w-3 h-3" />
                <span>Run Script</span>
              </button>
            </div>
            <textarea
              value={jsSource}
              onChange={(e) => setJsSource(e.target.value)}
              spellCheck={false}
              className="flex-1 min-h-[340px] w-full p-4 font-mono text-[12px] leading-relaxed text-slate-100 bg-[#0b1120] resize-none focus:outline-none clean-scroll-dark"
            />
          </div>

          <div className="border border-slate-200 rounded-lg bg-white overflow-hidden flex flex-col">
            <div className="px-4 py-2 border-b border-slate-200 bg-slate-50 flex items-center justify-between text-xs">
              <span className="font-medium text-slate-800">Execution Console</span>
              <span className="font-mono text-slate-500 tabular-nums">
                {jsOutput.tokensCount} tokens · {jsOutput.astCount} stmts · {jsOutput.stepsExecuted} steps
              </span>
            </div>
            <div className="flex-1 p-4 font-mono text-xs space-y-3 bg-[#0b1120] text-slate-200 overflow-auto clean-scroll-dark">
              {jsOutput.error ? (
                <div className="text-rose-400">Error: {jsOutput.error}</div>
              ) : (
                <>
                  <div className="space-y-1">
                    {jsOutput.logs.length > 0 ? (
                      jsOutput.logs.map((line, i) => (
                        <div key={i} className="text-emerald-300">{line}</div>
                      ))
                    ) : (
                      <div className="text-slate-500">No console.log output.</div>
                    )}
                  </div>
                  <div className="pt-3 border-t border-slate-800 text-slate-400">
                    Return value: <span className="text-white font-semibold">{jsOutput.result}</span>
                  </div>
                </>
              )}
            </div>
          </div>
        </div>
      ) : (
        <div className="space-y-4">
          <div className="border border-slate-200 rounded-lg bg-white p-4 flex flex-wrap items-center justify-between gap-4">
            <div className="flex flex-wrap items-center gap-2">
              {presets.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => handleSelectPreset(p.id)}
                  className={`px-3 py-1.5 text-xs font-mono rounded-md border transition-colors cursor-pointer ${
                    activePreset.id === p.id
                      ? 'bg-slate-900 text-white border-slate-900'
                      : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
                  }`}
                >
                  {p.label}
                </button>
              ))}
            </div>
            <div className="flex items-center gap-3 text-xs font-mono">
              <label className="inline-flex items-center gap-1.5 text-slate-600">
                <span>arg0:</span>
                <input
                  type="number"
                  value={arg0}
                  onChange={(e) => setArg0(Number(e.target.value) || 0)}
                  className="w-20 px-2 py-1 border border-slate-200 rounded text-slate-900 tabular-nums"
                />
              </label>
              {wasmModule.functions[0]?.params > 1 && (
                <label className="inline-flex items-center gap-1.5 text-slate-600">
                  <span>arg1:</span>
                  <input
                    type="number"
                    value={arg1}
                    onChange={(e) => setArg1(Number(e.target.value) || 0)}
                    className="w-20 px-2 py-1 border border-slate-200 rounded text-slate-900 tabular-nums"
                  />
                </label>
              )}
              <div className="pl-3 border-l border-slate-200 text-slate-900 font-semibold tabular-nums">
                Result: {wasmResult.error ? 'Trap' : String(wasmResult.returnValue)}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
            <div className="border border-slate-200 rounded-lg bg-white overflow-hidden">
              <div className="px-4 py-2 border-b border-slate-200 bg-slate-50 flex items-center justify-between text-xs">
                <span className="font-medium text-slate-800">Raw Binary ({activePreset.bytes.length} bytes)</span>
                <span className="font-mono text-slate-500">WASM v{wasmModule.version} · {wasmModule.memoryPages} page</span>
              </div>
              <div className="p-4 font-mono text-[11px] leading-relaxed bg-[#0b1120] text-sky-200 break-all">
                {bytesToHex(activePreset.bytes)}
              </div>
              <div className="px-4 py-2 border-y border-slate-200 bg-slate-50 text-xs font-medium text-slate-800">
                Disassembled Opcodes
              </div>
              <div className="p-4 font-mono text-xs bg-white text-slate-800 space-y-1 max-h-[220px] overflow-auto clean-scroll">
                {wasmModule.functions[0]?.disassembly.map((line, i) => (
                  <div key={i}>{line}</div>
                ))}
              </div>
            </div>

            <div className="border border-slate-200 rounded-lg bg-white overflow-hidden flex flex-col">
              <div className="px-4 py-2 border-b border-slate-200 bg-slate-50 flex items-center justify-between text-xs">
                <span className="font-medium text-slate-800">Stack Execution Trace</span>
                <span className="font-mono text-slate-500 tabular-nums">{wasmResult.steps.length} steps shown</span>
              </div>
              <div className="overflow-auto max-h-[260px] flex-1 clean-scroll">
                {wasmResult.error ? (
                  <div className="p-4 text-xs text-rose-700 font-mono">{wasmResult.error}</div>
                ) : (
                  <table className="w-full text-left border-collapse font-mono text-[11px]">
                    <thead>
                      <tr className="border-b border-slate-200 text-slate-500">
                        <th className="py-1.5 px-3 font-medium">PC</th>
                        <th className="py-1.5 px-2 font-medium">Opcode</th>
                        <th className="py-1.5 px-3 font-medium">Stack</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {wasmResult.steps.map((s, idx) => (
                        <tr key={idx}>
                          <td className="py-1 px-3 text-slate-400 tabular-nums">{s.pc.toString(16).padStart(2, '0')}</td>
                          <td className="py-1 px-2 text-slate-800">{s.opcode}</td>
                          <td className="py-1 px-3 text-slate-600">[{s.stack.join(', ')}]</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
              <div className="px-4 py-2 border-t border-slate-200 bg-slate-50 text-xs font-medium text-slate-800">
                Linear Memory [0x00..0x1F]
              </div>
              <div className="p-3 font-mono text-[11px] text-slate-700 bg-white break-all">
                {bytesToHex(wasmResult.memoryPreview)}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
