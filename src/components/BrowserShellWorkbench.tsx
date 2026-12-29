import React, { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowLeft, ArrowRight, Plus, RotateCw, X } from 'lucide-react';
import {
  BUILTIN_PAGES,
  closeTabById,
  createBrowserShell,
  goBackActiveTab,
  goForwardActiveTab,
  hitTestClick,
  navigateActiveTab,
  openNewTab,
  reloadActiveTab,
  renderPageIntoTab,
} from '../engine/browserShellEngine';

const VIEWPORT_W = 760;
const VIEWPORT_H = 420;

export function BrowserShellWorkbench() {
  const [shell, setShell] = useState(() => createBrowserShell('abanto://welcome', VIEWPORT_W));
  const activeTab = useMemo(
    () => shell.tabs.find((t) => t.id === shell.activeTabId) || shell.tabs[0],
    [shell]
  );
  const [addressInput, setAddressInput] = useState(activeTab.url);
  const [sourceDraft, setSourceDraft] = useState(activeTab.html);
  const [showInspector, setShowInspector] = useState(true);
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    setAddressInput(activeTab.url);
    setSourceDraft(activeTab.html);
  }, [activeTab.id, activeTab.url, activeTab.html]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = VIEWPORT_W * dpr;
    canvas.height = VIEWPORT_H * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    ctx.fillStyle = '#f8fafc';
    ctx.fillRect(0, 0, VIEWPORT_W, VIEWPORT_H);

    ctx.save();
    ctx.translate(0, -activeTab.scrollY);
    for (const cmd of activeTab.displayList) {
      if (cmd.kind === 'fillRect') {
        ctx.fillStyle = cmd.color;
        if (cmd.radius > 0 && ctx.roundRect) {
          ctx.beginPath();
          ctx.roundRect(cmd.rect.x, cmd.rect.y, cmd.rect.width, cmd.rect.height, cmd.radius);
          ctx.fill();
        } else {
          ctx.fillRect(cmd.rect.x, cmd.rect.y, cmd.rect.width, cmd.rect.height);
        }
      } else if (cmd.kind === 'strokeRect') {
        ctx.strokeStyle = cmd.color;
        ctx.lineWidth = cmd.width;
        if (cmd.radius > 0 && ctx.roundRect) {
          ctx.beginPath();
          ctx.roundRect(cmd.rect.x, cmd.rect.y, cmd.rect.width, cmd.rect.height, cmd.radius);
          ctx.stroke();
        } else {
          ctx.strokeRect(cmd.rect.x, cmd.rect.y, cmd.rect.width, cmd.rect.height);
        }
      } else if (cmd.kind === 'drawText') {
        ctx.fillStyle = cmd.color;
        ctx.font = `${cmd.fontWeight} ${cmd.fontSize}px "Plus Jakarta Sans", "Noto Sans Bengali", sans-serif`;
        ctx.textBaseline = 'top';
        ctx.fillText(cmd.text, cmd.x, cmd.y);
      }
    }
    ctx.restore();
  }, [activeTab.displayList, activeTab.scrollY]);

  const handleNavigateSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setShell((prev) => navigateActiveTab(prev, addressInput, VIEWPORT_W));
  };

  const handleCanvasClick = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const scaleX = VIEWPORT_W / rect.width;
    const scaleY = VIEWPORT_H / rect.height;
    const x = (e.clientX - rect.left) * scaleX;
    const y = (e.clientY - rect.top) * scaleY;
    const hit = hitTestClick(activeTab, x, y);
    if (hit?.href) {
      setShell((prev) => navigateActiveTab(prev, hit.href!, VIEWPORT_W));
    }
  };

  const handleCanvasWheel = (e: React.WheelEvent<HTMLCanvasElement>) => {
    e.preventDefault();
    setShell((prev) => ({
      ...prev,
      tabs: prev.tabs.map((t) =>
        t.id === prev.activeTabId
          ? { ...t, scrollY: Math.max(0, Math.min(800, t.scrollY + Math.round(e.deltaY * 0.5))) }
          : t
      ),
    }));
  };

  const handleApplySource = () => {
    setShell((prev) => ({
      ...prev,
      tabs: prev.tabs.map((t) =>
        t.id === prev.activeTabId
          ? renderPageIntoTab({ ...t, lastEvent: 'source:re-rendered' }, sourceDraft, VIEWPORT_W)
          : t
      ),
    }));
  };

  const canBack = activeTab.historyIndex > 0;
  const canForward = activeTab.historyIndex < activeTab.history.length - 1;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">
            ABANTO Browser Shell <span className="text-sm font-mono font-normal text-slate-500">Phase 4</span>
          </h1>
          <p className="text-xs text-slate-600 mt-0.5">
            মাল্টি-ট্যাব নেভিগেশন, Back/Forward/Reload, ক্লিকেবল লিংক এবং zero-eval JS execution — সরাসরি <span className="font-mono">abanto-sdk/src/browser_shell.rs</span> আর্কিটেকচার অনুযায়ী।
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowInspector((v) => !v)}
          className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-md cursor-pointer"
        >
          {showInspector ? 'Hide Inspector' : 'Show Inspector'}
        </button>
      </div>

      {/* Browser Chrome Window */}
      <div className="border border-slate-200 rounded-lg bg-white overflow-hidden">
        {/* Tab Bar */}
        <div className="flex items-center gap-1 px-2 pt-2 bg-slate-100 border-b border-slate-200 overflow-x-auto">
          {shell.tabs.map((tab) => {
            const isAct = tab.id === shell.activeTabId;
            return (
              <div
                key={tab.id}
                className={`group flex items-center gap-2 px-3 py-1.5 text-xs rounded-t-md border border-b-0 min-w-[140px] max-w-[220px] cursor-pointer ${
                  isAct
                    ? 'bg-white border-slate-200 text-slate-900 font-medium'
                    : 'bg-slate-200/60 border-transparent text-slate-600 hover:text-slate-900'
                }`}
                onClick={() => setShell((prev) => ({ ...prev, activeTabId: tab.id }))}
              >
                <span className="truncate flex-1">{tab.title}</span>
                {shell.tabs.length > 1 && (
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      setShell((prev) => closeTabById(prev, tab.id));
                    }}
                    className="p-0.5 text-slate-400 hover:text-slate-800 cursor-pointer"
                    aria-label={`Close ${tab.title}`}
                  >
                    <X className="w-3 h-3" />
                  </button>
                )}
              </div>
            );
          })}
          <button
            type="button"
            onClick={() => setShell((prev) => openNewTab(prev, 'abanto://welcome', VIEWPORT_W))}
            className="p-1.5 text-slate-500 hover:text-slate-900 cursor-pointer shrink-0"
            aria-label="New tab"
          >
            <Plus className="w-4 h-4" />
          </button>
        </div>

        {/* Navigation Toolbar */}
        <form
          onSubmit={handleNavigateSubmit}
          className="flex items-center gap-2 px-3 py-2 border-b border-slate-200 bg-white"
        >
          <button
            type="button"
            disabled={!canBack}
            onClick={() => setShell((prev) => goBackActiveTab(prev, VIEWPORT_W))}
            className="p-1.5 rounded text-slate-700 hover:bg-slate-100 disabled:text-slate-300 disabled:hover:bg-transparent cursor-pointer"
            aria-label="Back"
          >
            <ArrowLeft className="w-4 h-4" />
          </button>
          <button
            type="button"
            disabled={!canForward}
            onClick={() => setShell((prev) => goForwardActiveTab(prev, VIEWPORT_W))}
            className="p-1.5 rounded text-slate-700 hover:bg-slate-100 disabled:text-slate-300 disabled:hover:bg-transparent cursor-pointer"
            aria-label="Forward"
          >
            <ArrowRight className="w-4 h-4" />
          </button>
          <button
            type="button"
            onClick={() => setShell((prev) => reloadActiveTab(prev, VIEWPORT_W))}
            className="p-1.5 rounded text-slate-700 hover:bg-slate-100 cursor-pointer"
            aria-label="Reload"
          >
            <RotateCw className="w-3.5 h-3.5" />
          </button>
          <input
            type="text"
            value={addressInput}
            onChange={(e) => setAddressInput(e.target.value)}
            placeholder="abanto://welcome or https://example.com"
            className="flex-1 px-3 py-1.5 text-xs font-mono bg-slate-50 border border-slate-200 rounded-md focus:outline-none focus:ring-1 focus:ring-slate-900"
          />
          <button
            type="submit"
            className="px-3 py-1.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md cursor-pointer"
          >
            Go
          </button>
        </form>

        {/* Quick Bookmarks */}
        <div className="flex flex-wrap items-center gap-3 px-3 py-1.5 border-b border-slate-200 bg-slate-50 text-[11px]">
          {BUILTIN_PAGES.map((p) => (
            <button
              key={p.url}
              type="button"
              onClick={() => setShell((prev) => navigateActiveTab(prev, p.url, VIEWPORT_W))}
              className="font-mono text-slate-600 hover:text-slate-900 underline-offset-2 hover:underline cursor-pointer"
            >
              {p.url}
            </button>
          ))}
        </div>

        {/* Rendered Viewport Canvas */}
        <div className="bg-slate-200/50 p-4 flex justify-center overflow-x-auto">
          <canvas
            ref={canvasRef}
            onClick={handleCanvasClick}
            onWheel={handleCanvasWheel}
            style={{ width: `${VIEWPORT_W}px`, height: `${VIEWPORT_H}px` }}
            className="bg-white border border-slate-300 shadow-sm rounded cursor-pointer max-w-full"
          />
        </div>

        {/* Engine Metrics Strip */}
        <div className="px-4 py-2 border-t border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-3 text-[11px] font-mono text-slate-600">
          <div className="flex flex-wrap gap-4 tabular-nums">
            <span>DOM: <strong className="text-slate-900">{activeTab.domCount}</strong></span>
            <span>Boxes: <strong className="text-slate-900">{activeTab.boxCount}</strong></span>
            <span>Commands: <strong className="text-slate-900">{activeTab.displayList.length}</strong></span>
            <span>Links: <strong className="text-slate-900">{activeTab.hitRegions.length}</strong></span>
            <span>Render: <strong className="text-slate-900">{activeTab.renderMs} ms</strong></span>
            <span>ScrollY: <strong className="text-slate-900">{activeTab.scrollY}px</strong></span>
          </div>
          <span className="text-slate-500">{activeTab.lastEvent}</span>
        </div>
      </div>

      {/* Live Inspector & Source Editor */}
      {showInspector && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          <div className="border border-slate-200 rounded-lg bg-white overflow-hidden flex flex-col">
            <div className="px-4 py-2 border-b border-slate-200 bg-slate-50 flex items-center justify-between text-xs">
              <span className="font-medium text-slate-800">Active Tab HTML / CSS / JS Buffer</span>
              <button
                type="button"
                onClick={handleApplySource}
                className="px-2.5 py-1 text-[11px] font-medium text-white bg-slate-900 hover:bg-slate-800 rounded cursor-pointer"
              >
                Re-render Tab
              </button>
            </div>
            <textarea
              value={sourceDraft}
              onChange={(e) => setSourceDraft(e.target.value)}
              spellCheck={false}
              className="w-full min-h-[200px] p-3 font-mono text-xs leading-relaxed text-slate-800 bg-white resize-y focus:outline-none clean-scroll"
            />
          </div>

          <div className="border border-slate-200 rounded-lg bg-[#0b1120] text-slate-200 overflow-hidden flex flex-col">
            <div className="px-4 py-2 border-b border-slate-800 text-xs font-medium text-slate-300 flex items-center justify-between">
              <span>JS Console &amp; Navigation History</span>
              <span className="font-mono text-[11px] text-slate-400">
                History {activeTab.historyIndex + 1}/{activeTab.history.length}
              </span>
            </div>
            <div className="p-3 font-mono text-xs space-y-1.5 overflow-y-auto max-h-[200px] clean-scroll">
              {activeTab.jsError && (
                <div className="text-rose-400">Error: {activeTab.jsError}</div>
              )}
              {activeTab.consoleLogs.length === 0 ? (
                <div className="text-slate-500">No console output on this page.</div>
              ) : (
                activeTab.consoleLogs.map((log, i) => (
                  <div key={i} className="text-emerald-300">&gt; {log}</div>
                ))
              )}
              <div className="pt-2 mt-2 border-t border-slate-800 text-slate-400">
                Stack: {activeTab.history.map((h, i) => (i === activeTab.historyIndex ? `[${h}]` : h)).join(' → ')}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
