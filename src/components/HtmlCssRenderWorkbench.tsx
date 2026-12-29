import { useEffect, useMemo, useRef, useState } from 'react';
import { parseHtml, extractStyleBlocks, type DomNode } from '../engine/htmlParser';
import { computeStyles } from '../engine/cssEngine';
import { computeLayout, buildDisplayList, flattenLayoutBoxes } from '../engine/layoutEngine';
import { ALL_RUST_FILES } from '../engine/crateExporter';
import { RustCodeView } from './RustCodeView';

export const DEFAULT_HTML = `<!DOCTYPE html>
<html>
  <head>
    <title>ABANTO Test Document</title>
    <style>
      body { background-color: #f8fafc; padding: 20px; }
      .card { background-color: #ffffff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 18px; margin-bottom: 14px; }
      .hero { background-color: #0f172a; color: #f8fafc; padding: 22px; border-radius: 8px; margin-bottom: 14px; }
      .hero p { color: #cbd5e1; margin-bottom: 0; }
      .row { display: flex; flex-direction: row; gap: 12px; }
      .col { background-color: #ffffff; border: 1px solid #e2e8f0; border-radius: 6px; padding: 14px; }
      .accent { color: #1d4ed8; font-weight: 600; }
      h1 { font-size: 22px; margin-bottom: 6px; }
      h3 { font-size: 14px; color: #0f172a; margin-bottom: 4px; }
      p { font-size: 13px; color: #334155; }
    </style>
  </head>
  <body>
    <div class="hero">
      <h1>ABANTO Engine Render Surface</h1>
      <p>HTML5 DOM &rarr; CSS Cascade &rarr; Block/Flex Layout &rarr; Canvas Software Rasterizer</p>
    </div>
    <div class="row">
      <div class="col">
        <h3>01. Arena DOM</h3>
        <p>Zero-cycle integer-indexed nodes built strictly with core + alloc.</p>
      </div>
      <div class="col">
        <h3>02. Cascade &amp; Layout</h3>
        <p class="accent">Specificity (id, class, type) resolves directly into box rects.</p>
      </div>
    </div>
    <div class="card">
      <h3>03. Compositor</h3>
      <p>Try editing the HTML or CSS on the left to inspect live DOM nodes, matched rules, layout geometry, and paint commands.</p>
    </div>
  </body>
</html>`;

interface HtmlCssRenderWorkbenchProps {
  activeFocus: 'html' | 'css' | 'layout' | 'render';
  htmlSource: string;
  onChangeHtml: (val: string) => void;
}

export function HtmlCssRenderWorkbench({
  activeFocus,
  htmlSource,
  onChangeHtml,
}: HtmlCssRenderWorkbenchProps) {
  const [viewMode, setViewMode] = useState<'live' | 'rust'>('live');
  const [showOverlay, setShowOverlay] = useState(activeFocus === 'layout');
  const [viewportWidth, setViewportWidth] = useState(560);
  const [selectedNodeId, setSelectedNodeId] = useState<number | null>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    if (activeFocus === 'layout') setShowOverlay(true);
  }, [activeFocus]);

  const parsed = useMemo(() => parseHtml(htmlSource), [htmlSource]);
  const authorCss = useMemo(() => extractStyleBlocks(parsed.nodes), [parsed.nodes]);
  const styleData = useMemo(() => computeStyles(parsed.nodes, authorCss), [parsed.nodes, authorCss]);
  const layoutRoot = useMemo(
    () => computeLayout(parsed.nodes, styleData.styles, viewportWidth),
    [parsed.nodes, styleData.styles, viewportWidth]
  );
  const displayList = useMemo(() => buildDisplayList(layoutRoot), [layoutRoot]);
  const flatBoxes = useMemo(() => flattenLayoutBoxes(layoutRoot), [layoutRoot]);

  const effectiveSelectedId = useMemo(() => {
    if (selectedNodeId !== null && parsed.nodes[selectedNodeId]) return selectedNodeId;
    const firstEl = parsed.nodes.find((n) => n.kind === 'element' && n.tagName === 'div');
    return firstEl?.id ?? parsed.nodes[0]?.id ?? 0;
  }, [selectedNodeId, parsed.nodes]);

  const rustFile = useMemo(
    () => ALL_RUST_FILES.find((f) => f.subsystem === activeFocus) || ALL_RUST_FILES[2],
    [activeFocus]
  );

  // Software rasterizer draw into HTML5 Canvas mirroring abanto-render
  useEffect(() => {
    if (viewMode !== 'live') return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const totalH = Math.max(360, Math.ceil(layoutRoot.rect.height + 24));
    canvas.width = viewportWidth * dpr;
    canvas.height = totalH * dpr;
    canvas.style.width = `${viewportWidth}px`;
    canvas.style.height = `${totalH}px`;

    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, viewportWidth, totalH);

    for (const cmd of displayList) {
      if (cmd.kind === 'fillRect') {
        ctx.fillStyle = cmd.color;
        drawRoundedRect(ctx, cmd.rect.x, cmd.rect.y, cmd.rect.width, cmd.rect.height, cmd.radius);
        ctx.fill();
      } else if (cmd.kind === 'strokeRect') {
        ctx.strokeStyle = cmd.color;
        ctx.lineWidth = cmd.width;
        drawRoundedRect(ctx, cmd.rect.x, cmd.rect.y, cmd.rect.width, cmd.rect.height, cmd.radius);
        ctx.stroke();
      } else if (cmd.kind === 'drawText') {
        ctx.fillStyle = cmd.color;
        ctx.font = `${cmd.fontWeight} ${cmd.fontSize}px "Plus Jakarta Sans", "Noto Sans Bengali", sans-serif`;
        ctx.fillText(cmd.text, cmd.x, cmd.y);
      }
    }

    if (showOverlay) {
      for (const { box } of flatBoxes) {
        if (box.tagName === '#text') continue;
        const isSel = box.nodeId === effectiveSelectedId;
        ctx.strokeStyle = isSel ? '#1d4ed8' : 'rgba(180, 83, 9, 0.45)';
        ctx.lineWidth = isSel ? 1.5 : 1;
        ctx.setLineDash(isSel ? [] : [3, 3]);
        ctx.strokeRect(box.rect.x, box.rect.y, box.rect.width, box.rect.height);
        ctx.setLineDash([]);
        if (isSel) {
          ctx.fillStyle = 'rgba(29, 78, 216, 0.08)';
          ctx.fillRect(box.contentRect.x, box.contentRect.y, box.contentRect.width, box.contentRect.height);
        }
      }
    }
  }, [displayList, flatBoxes, layoutRoot, showOverlay, viewportWidth, viewMode, effectiveSelectedId]);

  const titleMap: Record<typeof activeFocus, { title: string; subtitle: string }> = {
    html: { title: '01. HTML5 Parser ও DOM Engine', subtitle: 'Live tokenizer, character entity decoding, and arena-indexed DOM tree.' },
    css: { title: '02. CSS Parser, Cascade ও Style Engine', subtitle: 'Selector matching, specificity tuple (id, class, type) resolution, and computed styles.' },
    layout: { title: '03. Layout Engine (Block & Flex)', subtitle: 'Exact box-model geometry solver computing content, padding, border, and margin rects.' },
    render: { title: '06. Rendering ও Compositing Engine', subtitle: 'DisplayList command emitter driving a software ARGB framebuffer rasterizer.' },
  };

  const selectedMatches = styleData.matchedRules.get(effectiveSelectedId) || [];
  const selectedStyle = styleData.styles.get(effectiveSelectedId);
  const selectedNode = parsed.nodes[effectiveSelectedId];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">{titleMap[activeFocus].title}</h1>
          <p className="text-xs text-slate-600 mt-0.5">{titleMap[activeFocus].subtitle}</p>
        </div>

        <div className="flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg shrink-0">
          <button
            type="button"
            onClick={() => setViewMode('live')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              viewMode === 'live' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Live Pipeline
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
      ) : (
        <div className="space-y-5">
          {/* HTML + CSS input paired with live software rasterizer */}
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4 items-stretch">
            <div className="border border-slate-200 rounded-lg bg-white overflow-hidden flex flex-col">
              <div className="px-4 py-2 border-b border-slate-200 bg-slate-50 flex items-center justify-between text-xs">
                <span className="font-medium text-slate-800">HTML5 + &lt;style&gt; Source</span>
                <span className="font-mono text-slate-500 tabular-nums">
                  {parsed.tokens.length} tokens · {parsed.nodes.length} nodes · {styleData.rules.length} CSS rules
                </span>
              </div>
              <textarea
                value={htmlSource}
                onChange={(e) => onChangeHtml(e.target.value)}
                spellCheck={false}
                className="flex-1 min-h-[360px] w-full p-4 font-mono text-[12px] leading-relaxed text-slate-100 bg-[#0b1120] resize-none focus:outline-none clean-scroll-dark"
              />
              {parsed.errors.length > 0 && (
                <div className="px-4 py-2 border-t border-amber-200 bg-amber-50 text-xs text-amber-800">
                  Parser diagnostics: {parsed.errors.join(' · ')}
                </div>
              )}
            </div>

            <div className="border border-slate-200 rounded-lg bg-white overflow-hidden flex flex-col">
              <div className="px-4 py-2 border-b border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-medium text-slate-800">Rendered Framebuffer (Canvas 2D)</span>
                <div className="flex items-center gap-3">
                  <label className="inline-flex items-center gap-1.5 text-slate-600 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={showOverlay}
                      onChange={(e) => setShowOverlay(e.target.checked)}
                      className="rounded border-slate-300"
                    />
                    <span>Box Overlay</span>
                  </label>
                  <select
                    value={viewportWidth}
                    onChange={(e) => setViewportWidth(Number(e.target.value))}
                    className="text-xs font-mono border border-slate-200 rounded px-1.5 py-0.5 bg-white text-slate-700"
                  >
                    <option value={380}>380px</option>
                    <option value={480}>480px</option>
                    <option value={560}>560px</option>
                    <option value={640}>640px</option>
                  </select>
                </div>
              </div>
              <div className="flex-1 bg-slate-100 p-4 overflow-auto flex justify-center items-start clean-scroll">
                <div className="border border-slate-300 bg-white overflow-hidden">
                  <canvas ref={canvasRef} className="block" />
                </div>
              </div>
            </div>
          </div>

          {/* Focused inspector panel */}
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
            {/* Arena DOM Tree Inspector */}
            <div className="border border-slate-200 rounded-lg bg-white overflow-hidden">
              <div className="px-4 py-2.5 border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-800 flex items-center justify-between">
                <span>Arena DOM Tree (click any node to inspect cascade)</span>
                <span className="font-mono text-slate-500 tabular-nums">{parsed.nodes.length} nodes</span>
              </div>
              <div className="max-h-[280px] overflow-auto p-3 font-mono text-xs space-y-0.5 clean-scroll">
                <DomTreeRow
                  nodes={parsed.nodes}
                  nodeId={parsed.rootId}
                  depth={0}
                  selectedId={effectiveSelectedId}
                  onSelect={setSelectedNodeId}
                />
              </div>
            </div>

            {/* Right contextual inspector matching activeFocus */}
            {activeFocus === 'css' ? (
              <div className="border border-slate-200 rounded-lg bg-white overflow-hidden">
                <div className="px-4 py-2.5 border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-800 flex items-center justify-between">
                  <span>
                    Cascade &amp; Specificity — node #{effectiveSelectedId} ({selectedNode?.tagName || selectedNode?.kind})
                  </span>
                  <span className="font-mono text-slate-500 tabular-nums">{selectedMatches.length} decls</span>
                </div>
                <div className="max-h-[280px] overflow-auto clean-scroll">
                  <table className="w-full text-left border-collapse text-xs font-mono">
                    <thead>
                      <tr className="border-b border-slate-200 text-slate-500">
                        <th className="py-2 px-3 font-medium">Selector</th>
                        <th className="py-2 px-2 font-medium">Spec</th>
                        <th className="py-2 px-3 font-medium">Declaration</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {selectedMatches.map((m, i) => (
                        <tr key={i} className="hover:bg-slate-50">
                          <td className="py-1.5 px-3 text-slate-700">{m.selector}</td>
                          <td className="py-1.5 px-2 text-slate-500 tabular-nums">({m.specificity.join(',')})</td>
                          <td className="py-1.5 px-3 text-slate-900">
                            {m.property}: {m.value}
                            {m.important ? ' !important' : ''}
                          </td>
                        </tr>
                      ))}
                      {selectedMatches.length === 0 && (
                        <tr>
                          <td colSpan={3} className="py-6 text-center text-slate-500 font-sans">
                            No matched CSS declarations for this node.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            ) : activeFocus === 'render' ? (
              <div className="border border-slate-200 rounded-lg bg-white overflow-hidden">
                <div className="px-4 py-2.5 border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-800 flex items-center justify-between">
                  <span>DisplayList Paint Commands</span>
                  <span className="font-mono text-slate-500 tabular-nums">{displayList.length} commands</span>
                </div>
                <div className="max-h-[280px] overflow-auto clean-scroll">
                  <table className="w-full text-left border-collapse text-xs font-mono">
                    <thead>
                      <tr className="border-b border-slate-200 text-slate-500">
                        <th className="py-2 px-3 font-medium">#</th>
                        <th className="py-2 px-3 font-medium">Command</th>
                        <th className="py-2 px-3 font-medium">Geometry / Payload</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {displayList.map((cmd, idx) => (
                        <tr key={idx} className="hover:bg-slate-50">
                          <td className="py-1.5 px-3 text-slate-400 tabular-nums">{idx}</td>
                          <td className="py-1.5 px-3 text-slate-800">{cmd.kind}</td>
                          <td className="py-1.5 px-3 text-slate-600 truncate max-w-[260px]">
                            {cmd.kind === 'drawText'
                              ? `(${Math.round(cmd.x)},${Math.round(cmd.y)}) "${cmd.text}"`
                              : `${Math.round(cmd.rect.x)},${Math.round(cmd.rect.y)} ${Math.round(cmd.rect.width)}×${Math.round(cmd.rect.height)} ${cmd.color}`}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            ) : (
              <div className="border border-slate-200 rounded-lg bg-white overflow-hidden">
                <div className="px-4 py-2.5 border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-800 flex items-center justify-between">
                  <span>Layout Box Geometry</span>
                  <span className="font-mono text-slate-500 tabular-nums">{flatBoxes.length} boxes</span>
                </div>
                <div className="max-h-[280px] overflow-auto clean-scroll">
                  <table className="w-full text-left border-collapse text-xs font-mono">
                    <thead>
                      <tr className="border-b border-slate-200 text-slate-500">
                        <th className="py-2 px-3 font-medium">Element</th>
                        <th className="py-2 px-2 font-medium text-right">X</th>
                        <th className="py-2 px-2 font-medium text-right">Y</th>
                        <th className="py-2 px-2 font-medium text-right">W</th>
                        <th className="py-2 px-3 font-medium text-right">H</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {flatBoxes.map(({ box, depth }) => (
                        <tr
                          key={`${box.nodeId}-${depth}`}
                          onClick={() => setSelectedNodeId(box.nodeId)}
                          className={`cursor-pointer ${
                            box.nodeId === effectiveSelectedId ? 'bg-slate-100' : 'hover:bg-slate-50'
                          }`}
                        >
                          <td className="py-1.5 px-3 text-slate-800 whitespace-nowrap">
                            {'  '.repeat(Math.min(depth, 4))}
                            {box.tagName}
                          </td>
                          <td className="py-1.5 px-2 text-right tabular-nums text-slate-600">{Math.round(box.rect.x)}</td>
                          <td className="py-1.5 px-2 text-right tabular-nums text-slate-600">{Math.round(box.rect.y)}</td>
                          <td className="py-1.5 px-2 text-right tabular-nums text-slate-600">{Math.round(box.rect.width)}</td>
                          <td className="py-1.5 px-3 text-right tabular-nums text-slate-600">{Math.round(box.rect.height)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>

          {selectedStyle && selectedNode && (
            <div className="border border-slate-200 rounded-lg bg-white px-4 py-3 text-xs text-slate-600 flex flex-wrap gap-x-5 gap-y-1.5 font-mono">
              <span className="font-sans font-medium text-slate-900">
                Computed style #{effectiveSelectedId} ({selectedNode.tagName || selectedNode.kind}):
              </span>
              <span>display: {selectedStyle.display}</span>
              <span>font: {selectedStyle.fontSize}px / {selectedStyle.fontWeight}</span>
              <span>color: {selectedStyle.color}</span>
              <span>bg: {selectedStyle.backgroundColor}</span>
              <span>
                padding: {selectedStyle.paddingTop}/{selectedStyle.paddingRight}/{selectedStyle.paddingBottom}/{selectedStyle.paddingLeft}px
              </span>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function DomTreeRow({
  nodes,
  nodeId,
  depth,
  selectedId,
  onSelect,
}: {
  nodes: DomNode[];
  nodeId: number;
  depth: number;
  selectedId: number;
  onSelect: (id: number) => void;
}) {
  const node = nodes[nodeId];
  if (!node) return null;
  if (node.kind === 'text' && node.text.trim().length === 0) return null;

  const isSelected = node.id === selectedId;
  const label =
    node.kind === 'document'
      ? '#document'
      : node.kind === 'doctype'
      ? node.text
      : node.kind === 'comment'
      ? `<!-- ${node.text.trim().slice(0, 32)} -->`
      : node.kind === 'text'
      ? `"${node.text.trim().slice(0, 44)}${node.text.trim().length > 44 ? '…' : ''}"`
      : `<${node.tagName}${node.attrs.map((a) => ` ${a.name}="${a.value}"`).join('')}>`;

  return (
    <div>
      <button
        type="button"
        onClick={() => onSelect(node.id)}
        style={{ paddingLeft: `${depth * 14 + 8}px` }}
        className={`w-full text-left py-1 pr-2 rounded transition-colors truncate cursor-pointer ${
          isSelected
            ? 'bg-slate-900 text-white'
            : node.kind === 'element'
            ? 'text-slate-800 hover:bg-slate-100'
            : 'text-slate-500 hover:bg-slate-100'
        }`}
      >
        {label}
      </button>
      {node.children.map((cid) => (
        <DomTreeRow
          key={cid}
          nodes={nodes}
          nodeId={cid}
          depth={depth + 1}
          selectedId={selectedId}
          onSelect={onSelect}
        />
      ))}
    </div>
  );
}

function drawRoundedRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number
) {
  const radius = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  if (radius <= 0) {
    ctx.rect(x, y, w, h);
    return;
  }
  ctx.moveTo(x + radius, y);
  ctx.arcTo(x + w, y, x + w, y + h, radius);
  ctx.arcTo(x + w, y + h, x, y + h, radius);
  ctx.arcTo(x, y + h, x, y, radius);
  ctx.arcTo(x, y, x + w, y, radius);
  ctx.closePath();
}
