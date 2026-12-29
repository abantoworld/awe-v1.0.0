import { useEffect, useMemo, useRef, useState } from 'react';
import { Volume2 } from 'lucide-react';
import { BITMAP_GLYPHS_5X7, createSampleBmpBytes, decodeBmp, generatePcmSamples } from '../engine/mediaCodecs';
import { ALL_RUST_FILES } from '../engine/crateExporter';
import { RustCodeView } from './RustCodeView';

interface MediaSdkWorkbenchProps {
  mode: 'media' | 'sdk';
}

const ABI_STRUCTS = [
  {
    name: 'AbantoConfig',
    size: 16,
    align: 4,
    fields: [
      { offset: 0, size: 4, name: 'abi_version', type: 'u32' },
      { offset: 4, size: 4, name: 'viewport_width', type: 'u32' },
      { offset: 8, size: 4, name: 'viewport_height', type: 'u32' },
      { offset: 12, size: 1, name: 'enable_js', type: 'u8' },
      { offset: 13, size: 1, name: 'enable_wasm', type: 'u8' },
      { offset: 14, size: 2, name: '_reserved', type: '[u8; 2]' },
    ],
  },
  {
    name: 'AbantoEvent',
    size: 16,
    align: 4,
    fields: [
      { offset: 0, size: 4, name: 'kind', type: 'u32 (1=click,2=key,3=scroll,4=resize)' },
      { offset: 4, size: 4, name: 'x', type: 'i32' },
      { offset: 8, size: 4, name: 'y', type: 'i32' },
      { offset: 12, size: 4, name: 'code', type: 'u32' },
    ],
  },
];

export function MediaSdkWorkbench({ mode }: MediaSdkWorkbenchProps) {
  const [viewMode, setViewMode] = useState<'live' | 'rust'>('live');
  const [glyphChar, setGlyphChar] = useState('A');
  const [waveType, setWaveType] = useState<'sine' | 'square' | 'saw'>('sine');
  const [freqHz, setFreqHz] = useState(440);
  const bmpCanvasRef = useRef<HTMLCanvasElement>(null);

  const bmpSample = useMemo(() => {
    const bytes = createSampleBmpBytes(32, 32);
    return decodeBmp(bytes);
  }, []);

  const pcmSamples = useMemo(() => generatePcmSamples(freqHz, waveType, 180), [freqHz, waveType]);

  useEffect(() => {
    if (mode !== 'media' || viewMode !== 'live') return;
    const canvas = bmpCanvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    const imgData = new ImageData(new Uint8ClampedArray(bmpSample.pixels), bmpSample.width, bmpSample.height);
    ctx.putImageData(imgData, 0, 0);
  }, [bmpSample, mode, viewMode]);

  const handlePlayTone = () => {
    try {
      const AudioCtx = window.AudioContext || (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
      const ctx = new AudioCtx();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = waveType === 'saw' ? 'sawtooth' : waveType;
      osc.frequency.value = freqHz;
      gain.gain.value = 0.08;
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + 0.25);
    } catch {
      // Ignore if audio context blocked
    }
  };

  const rustFile = useMemo(
    () => ALL_RUST_FILES.find((f) => f.subsystem === mode)!,
    [mode]
  );

  const glyphRows = BITMAP_GLYPHS_5X7[glyphChar] || BITMAP_GLYPHS_5X7.A;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">
            {mode === 'media' ? '09. Image, Font, Audio ও Video Support' : '10. Browser Developer SDK ও Stable ABI'}
          </h1>
          <p className="text-xs text-slate-600 mt-0.5">
            {mode === 'media'
              ? 'Real 24-bit BMP binary decoder, embedded 5×7 bitmap glyph rasterizer, and PCM audio generator.'
              : 'Stable #[repr(C)] ABI structs, byte-offset layout, and extern "C" vtable for custom browsers.'}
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
      ) : mode === 'media' ? (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
          {/* BMP Decoder */}
          <div className="border border-slate-200 rounded-lg bg-white p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-900">24-bit BMP Binary Decoder</h2>
            <p className="text-xs text-slate-600">
              Decodes raw <span className="font-mono">BM</span> header + BGR pixel rows straight into RGBA framebuffer bytes.
            </p>
            <div className="flex items-center gap-4 pt-1">
              <canvas
                ref={bmpCanvasRef}
                width={32}
                height={32}
                className="w-28 h-28 border border-slate-200 rounded"
                style={{ imageRendering: 'pixelated' }}
              />
              <div className="text-xs font-mono text-slate-600 space-y-1">
                <div>size: {bmpSample.width}×{bmpSample.height}</div>
                <div>bpp: {bmpSample.bpp}-bit</div>
                <div>bytes: {bmpSample.fileSize}</div>
                <div>magic: 0x42 0x4D</div>
              </div>
            </div>
          </div>

          {/* 5x7 Glyph Rasterizer */}
          <div className="border border-slate-200 rounded-lg bg-white p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-900">5×7 Bitmap Glyph Rasterizer</h2>
            <div className="flex flex-wrap gap-1">
              {Object.keys(BITMAP_GLYPHS_5X7).map((ch) => (
                <button
                  key={ch}
                  type="button"
                  onClick={() => setGlyphChar(ch)}
                  className={`w-7 h-7 text-xs font-mono rounded border cursor-pointer ${
                    glyphChar === ch
                      ? 'bg-slate-900 text-white border-slate-900'
                      : 'border-slate-200 text-slate-700 hover:bg-slate-50'
                  }`}
                >
                  {ch}
                </button>
              ))}
            </div>
            <div className="inline-grid grid-cols-5 gap-1 p-3 bg-slate-50 border border-slate-200 rounded">
              {glyphRows.flatMap((row, rIdx) =>
                row.split('').map((bit, cIdx) => (
                  <div
                    key={`${rIdx}-${cIdx}`}
                    className={`w-5 h-5 rounded-[2px] ${bit === '1' ? 'bg-slate-900' : 'bg-slate-200/70'}`}
                  />
                ))
              )}
            </div>
          </div>

          {/* PCM Audio Mixer */}
          <div className="border border-slate-200 rounded-lg bg-white p-5 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-slate-900">PCM Audio Synth</h2>
              <button
                type="button"
                onClick={handlePlayTone}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded cursor-pointer"
              >
                <Volume2 className="w-3.5 h-3.5" />
                <span>Preview</span>
              </button>
            </div>
            <div className="flex items-center gap-2 text-xs">
              {(['sine', 'square', 'saw'] as const).map((w) => (
                <button
                  key={w}
                  type="button"
                  onClick={() => setWaveType(w)}
                  className={`px-2.5 py-1 rounded border capitalize cursor-pointer ${
                    waveType === w ? 'bg-slate-900 text-white border-slate-900' : 'border-slate-200 text-slate-700'
                  }`}
                >
                  {w}
                </button>
              ))}
              <input
                type="number"
                min={110}
                max={1200}
                value={freqHz}
                onChange={(e) => setFreqHz(Math.max(110, Math.min(1200, Number(e.target.value) || 440)))}
                className="w-20 px-2 py-1 border border-slate-200 rounded font-mono text-xs tabular-nums"
              />
              <span className="text-slate-500">Hz</span>
            </div>
            <svg viewBox="0 0 360 110" className="w-full h-28 border border-slate-200 rounded bg-[#0b1120]">
              <line x1="0" y1="55" x2="360" y2="55" stroke="#334155" strokeWidth="1" />
              <polyline
                fill="none"
                stroke="#38bdf8"
                strokeWidth="2"
                points={pcmSamples.map((s, idx) => `${idx * 2},${55 - s * 40}`).join(' ')}
              />
            </svg>
            <div className="text-xs text-slate-500">
              Video container decoding (e.g. MP4/AV1/VP9) is not yet implemented in pure no_std Rust; AudioSink accepts s16le PCM frames.
            </div>
          </div>
        </div>
      ) : (
        <div className="space-y-4">
          {ABI_STRUCTS.map((st) => (
            <div key={st.name} className="border border-slate-200 rounded-lg bg-white overflow-hidden">
              <div className="px-4 py-2.5 border-b border-slate-200 bg-slate-50 flex items-center justify-between text-xs">
                <span className="font-mono font-semibold text-slate-900">#[repr(C)] struct {st.name}</span>
                <span className="font-mono text-slate-500 tabular-nums">
                  sizeof = {st.name === 'AbantoConfig' ? 16 : st.size} bytes · align = {st.align}
                </span>
              </div>
              <table className="w-full text-left border-collapse font-mono text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="py-2 px-4 font-medium">Offset</th>
                    <th className="py-2 px-3 font-medium">Size</th>
                    <th className="py-2 px-3 font-medium">Field</th>
                    <th className="py-2 px-4 font-medium">Type</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {st.fields.map((f) => (
                    <tr key={f.name} className="hover:bg-slate-50">
                      <td className="py-2 px-4 text-slate-500 tabular-nums">+{f.offset}</td>
                      <td className="py-2 px-3 text-slate-500 tabular-nums">{f.size}B</td>
                      <td className="py-2 px-3 text-slate-900 font-medium">{f.name}</td>
                      <td className="py-2 px-4 text-slate-600">{f.type}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ))}
          <RustCodeView
            filename={rustFile.path}
            description={rustFile.description}
            code={rustFile.code}
            maxHeightClass="max-h-[320px]"
          />
        </div>
      )}
    </div>
  );
}
