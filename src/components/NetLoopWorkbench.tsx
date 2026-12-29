import { useMemo, useState } from 'react';
import { StepForward, RotateCcw } from 'lucide-react';
import { buildHttpRequest, encodeWsTextFrame, parseHttpResponse, parseUrl } from '../engine/netProtocol';
import { bytesToHex } from '../engine/wasmVm';
import { createInitialEventLoop, enqueueTask, stepEventLoop } from '../engine/eventLoop';
import { ALL_RUST_FILES } from '../engine/crateExporter';
import { RustCodeView } from './RustCodeView';

const SAMPLE_HTTP_RESPONSE = `HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nTransfer-Encoding: chunked\r\nCache-Control: no-store\r\n\r\n15\r\n<h1>ABANTO Ready</h1>\r\n12\r\n<p>Chunked OK.</p>\r\n0\r\n\r\n`;

interface NetLoopWorkbenchProps {
  mode: 'net' | 'eventloop';
}

export function NetLoopWorkbench({ mode }: NetLoopWorkbenchProps) {
  const [viewMode, setViewMode] = useState<'live' | 'rust'>('live');

  // Net state
  const [urlStr, setUrlStr] = useState('https://example.org:443/index.html?lang=bn');
  const [rawResp, setRawResp] = useState(SAMPLE_HTTP_RESPONSE);
  const [wsPayload, setWsPayload] = useState('hello-abanto-kernel');
  const [wsMask, setWsMask] = useState(true);

  // Event Loop state
  const [loopState, setLoopState] = useState(() => createInitialEventLoop());

  const parsedUrl = useMemo(() => parseUrl(urlStr), [urlStr]);
  const httpReq = useMemo(
    () => buildHttpRequest('GET', urlStr, [['User-Agent', 'ABANTO-WebEngine/0.1'], ['Accept', 'text/html']]),
    [urlStr]
  );
  const parsedResp = useMemo(() => parseHttpResponse(rawResp), [rawResp]);
  const wsFrame = useMemo(() => encodeWsTextFrame(wsPayload, wsMask), [wsPayload, wsMask]);

  const rustFile = useMemo(
    () => ALL_RUST_FILES.find((f) => f.subsystem === mode)!,
    [mode]
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">
            {mode === 'net' ? '07. Fetch, HTTP, HTTPS ও WebSocket' : '08. Event Loop ও Web APIs'}
          </h1>
          <p className="text-xs text-slate-600 mt-0.5">
            {mode === 'net'
              ? 'Real URL parser, HTTP/1.1 builder, chunked response decoder, and RFC 6455 WebSocket frame encoder.'
              : 'Deterministic scheduler modeling macrotasks, high-priority microtasks, timers, and rAF paint turns.'}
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
            Live Workbench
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
      ) : mode === 'net' ? (
        <div className="space-y-5">
          <div className="border border-slate-200 rounded-lg bg-white p-4 space-y-3">
            <label className="block text-xs font-medium text-slate-700">Target URL (RFC 3986)</label>
            <input
              type="text"
              value={urlStr}
              onChange={(e) => setUrlStr(e.target.value)}
              className="w-full px-3 py-2 font-mono text-xs border border-slate-200 rounded-md focus:outline-none focus:border-slate-400"
            />
            {parsedUrl && (
              <div className="text-xs font-mono text-slate-600 flex flex-wrap gap-x-4 gap-y-1">
                <span>scheme: {parsedUrl.scheme}</span>
                <span>host: {parsedUrl.host}</span>
                <span>port: {parsedUrl.port}</span>
                <span>path: {parsedUrl.path}{parsedUrl.query}</span>
                <span>tls: {parsedUrl.tls ? 'required (TLS trait)' : 'plain TCP'}</span>
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
            <div className="border border-slate-200 rounded-lg bg-white overflow-hidden">
              <div className="px-4 py-2 border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-800">
                Serialized HTTP/1.1 Request Wire Bytes
              </div>
              <pre className="p-4 font-mono text-xs text-slate-200 bg-[#0b1120] overflow-auto whitespace-pre-wrap">
                {httpReq || 'Invalid URL'}
              </pre>
            </div>

            <div className="border border-slate-200 rounded-lg bg-white overflow-hidden">
              <div className="px-4 py-2 border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-800 flex items-center justify-between">
                <span>HTTP/1.1 Response Decoder (Chunked supported)</span>
                <span className="font-mono text-slate-600">
                  {parsedResp.error ? 'Parse error' : `${parsedResp.statusCode} ${parsedResp.reason}`}
                </span>
              </div>
              <textarea
                value={rawResp}
                onChange={(e) => setRawResp(e.target.value)}
                className="w-full h-32 p-3 font-mono text-[11px] border-b border-slate-200 focus:outline-none resize-none"
              />
              <div className="p-3 text-xs space-y-1.5">
                <div className="text-slate-500">
                  Headers: {parsedResp.headers.length} · Chunked: {parsedResp.chunked ? 'Yes (decoded below)' : 'No'}
                </div>
                <div className="font-mono text-xs bg-slate-50 border border-slate-200 rounded p-2 text-slate-900">
                  {parsedResp.error || parsedResp.body}
                </div>
              </div>
            </div>
          </div>

          <div className="border border-slate-200 rounded-lg bg-white p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="text-xs font-medium text-slate-800">RFC 6455 WebSocket Frame Encoder</div>
              <label className="inline-flex items-center gap-1.5 text-xs text-slate-600 cursor-pointer">
                <input type="checkbox" checked={wsMask} onChange={(e) => setWsMask(e.target.checked)} />
                <span>Client Mask (RFC 6455 §5.3)</span>
              </label>
            </div>
            <input
              type="text"
              value={wsPayload}
              onChange={(e) => setWsPayload(e.target.value)}
              className="w-full px-3 py-2 font-mono text-xs border border-slate-200 rounded-md focus:outline-none"
            />
            <div className="p-3 bg-[#0b1120] rounded font-mono text-[11px] text-emerald-300 break-all">
              {bytesToHex(wsFrame.rawBytes)}
            </div>
            <div className="text-xs font-mono text-slate-500">
              FIN={wsFrame.fin ? 1 : 0} · opcode=0x01 (text) · payload={wsFrame.payloadLength}B · total={wsFrame.rawBytes.length}B
            </div>
          </div>
        </div>
      ) : (
        <div className="space-y-4">
          <div className="border border-slate-200 rounded-lg bg-white p-4 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setLoopState((s) => enqueueTask(s, 'microtask', `Promise.then(job_${s.nextId})`))}
                className="px-3 py-1.5 text-xs font-medium border border-slate-200 rounded-md hover:bg-slate-50 cursor-pointer"
              >
                + Microtask
              </button>
              <button
                type="button"
                onClick={() => setLoopState((s) => enqueueTask(s, 'macrotask', `ClickEvent_${s.nextId}`))}
                className="px-3 py-1.5 text-xs font-medium border border-slate-200 rounded-md hover:bg-slate-50 cursor-pointer"
              >
                + Macrotask
              </button>
              <button
                type="button"
                onClick={() => setLoopState((s) => enqueueTask(s, 'timer', `setTimeout_${s.nextId}`, 2))}
                className="px-3 py-1.5 text-xs font-medium border border-slate-200 rounded-md hover:bg-slate-50 cursor-pointer"
              >
                + Timer (+2 ticks)
              </button>
              <button
                type="button"
                onClick={() => setLoopState((s) => enqueueTask(s, 'raf', `rAF_repaint_${s.nextId}`))}
                className="px-3 py-1.5 text-xs font-medium border border-slate-200 rounded-md hover:bg-slate-50 cursor-pointer"
              >
                + rAF Paint
              </button>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setLoopState(stepEventLoop)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md cursor-pointer"
              >
                <StepForward className="w-3.5 h-3.5" />
                <span>Step Tick ({loopState.tick})</span>
              </button>
              <button
                type="button"
                onClick={() => setLoopState(createInitialEventLoop())}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-200 text-slate-700 rounded-md hover:bg-slate-50 cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>Reset</span>
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
            <QueueCard title="Macrotasks" items={loopState.macrotasks.map((t) => `#${t.id} ${t.label}`)} />
            <QueueCard title="Microtasks (drained first)" items={loopState.microtasks.map((t) => `#${t.id} ${t.label}`)} />
            <QueueCard title="rAF Paint Queue" items={loopState.rafQueue.map((t) => `#${t.id} ${t.label}`)} />
            <QueueCard title="Timer Wheel" items={loopState.timers.map((t) => `[t=${t.dueTick}] ${t.label}`)} />
          </div>

          <div className="border border-slate-200 rounded-lg bg-[#0b1120] overflow-hidden">
            <div className="px-4 py-2 border-b border-slate-800 bg-slate-900 text-xs font-medium text-slate-200">
              Scheduler Execution Trace
            </div>
            <div className="max-h-[260px] overflow-auto p-4 font-mono text-xs space-y-1 clean-scroll-dark">
              {loopState.logs.map((l, i) => (
                <div key={i} className="text-slate-300">
                  <span className="text-slate-500 tabular-nums">[tick {l.tick}]</span>{' '}
                  <span className="text-sky-300">{l.phase}:</span> {l.message}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function QueueCard({ title, items }: { title: string; items: string[] }) {
  return (
    <div className="border border-slate-200 rounded-lg bg-white p-4 flex flex-col">
      <div className="flex items-center justify-between text-xs font-medium text-slate-800 pb-2 border-b border-slate-100">
        <span>{title}</span>
        <span className="font-mono text-slate-400 tabular-nums">{items.length}</span>
      </div>
      <div className="pt-2 space-y-1.5 font-mono text-[11px] text-slate-600 min-h-[72px]">
        {items.length > 0 ? items.map((item, idx) => (
          <div key={idx} className="truncate">{item}</div>
        )) : (
          <div className="text-slate-400 font-sans">Empty</div>
        )}
      </div>
    </div>
  );
}
