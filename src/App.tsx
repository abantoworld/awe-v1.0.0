import { useEffect, useMemo, useState } from 'react';
import {
  Code2,
  Cpu,
  Download,
  FileCode2,
  Globe,
  Image as ImageIcon,
  Layers,
  LayoutGrid,
  Menu,
  Network,
  Palette,
  ShieldCheck,
  Terminal,
  Timer,
  X,
} from 'lucide-react';
import { OverviewKernelPanel, type SubsystemId } from './components/OverviewKernelPanel';
import { DEFAULT_HTML, HtmlCssRenderWorkbench } from './components/HtmlCssRenderWorkbench';
import { JsWasmWorkbench } from './components/JsWasmWorkbench';
import { NetLoopWorkbench } from './components/NetLoopWorkbench';
import { MediaSdkWorkbench } from './components/MediaSdkWorkbench';
import { AweAutomationPanel } from './components/AweAutomationPanel';
import { BrowserShellWorkbench } from './components/BrowserShellWorkbench';
import { RustCodeView } from './components/RustCodeView';
import { BROWSEABLE_WORKSPACE_FILES, buildWorkspaceBootstrapScript, downloadTextFile } from './engine/crateExporter';
import { analyzeKernelSource } from './engine/kernelAnalyzer';

const NAV_GROUPS: Array<{
  label: string;
  items: Array<{ id: SubsystemId; title: string; icon: typeof ShieldCheck }>;
}> = [
  {
    label: 'Architecture',
    items: [
      { id: 'overview', title: 'Kernel ABI বিশ্লেষণ', icon: ShieldCheck },
      { id: 'browser', title: 'Browser Shell (Phase 4)', icon: Globe },
      { id: 'awe', title: 'awe.py Automation', icon: Terminal },
    ],
  },
  {
    label: 'Rendering Pipeline',
    items: [
      { id: 'html', title: 'HTML5 ও DOM', icon: Code2 },
      { id: 'css', title: 'CSS ও Cascade', icon: Palette },
      { id: 'layout', title: 'Layout Engine', icon: LayoutGrid },
      { id: 'render', title: 'Render ও Compositor', icon: Layers },
    ],
  },
  {
    label: 'Runtime & Network',
    items: [
      { id: 'js', title: 'JavaScript Runtime', icon: Terminal },
      { id: 'wasm', title: 'WebAssembly VM', icon: Cpu },
      { id: 'net', title: 'Fetch, HTTP ও WS', icon: Network },
      { id: 'eventloop', title: 'Event Loop ও Web APIs', icon: Timer },
    ],
  },
  {
    label: 'Media & SDK',
    items: [
      { id: 'media', title: 'Image, Font ও Audio', icon: ImageIcon },
      { id: 'sdk', title: 'Developer SDK ও ABI', icon: Globe },
      { id: 'sources', title: 'All no_std Rust Files', icon: FileCode2 },
    ],
  },
];

const LS_KERNEL_KEY = 'abanto_kernel_source_v1';
const LS_HTML_KEY = 'abanto_html_buffer_v1';

export default function App() {
  const [active, setActive] = useState<SubsystemId>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [kernelSource, setKernelSource] = useState<string>(() => {
    try {
      return localStorage.getItem(LS_KERNEL_KEY) || '';
    } catch {
      return '';
    }
  });
  const [htmlSource, setHtmlSource] = useState<string>(() => {
    try {
      return localStorage.getItem(LS_HTML_KEY) || DEFAULT_HTML;
    } catch {
      return DEFAULT_HTML;
    }
  });
  const [selectedRustFileId, setSelectedRustFileId] = useState<string>(BROWSEABLE_WORKSPACE_FILES[0].id);

  useEffect(() => {
    try {
      localStorage.setItem(LS_KERNEL_KEY, kernelSource);
    } catch {
      // Ignore storage quota issues
    }
  }, [kernelSource]);

  useEffect(() => {
    try {
      localStorage.setItem(LS_HTML_KEY, htmlSource);
    } catch {
      // Ignore storage quota issues
    }
  }, [htmlSource]);

  const activeTitle = useMemo(() => {
    for (const g of NAV_GROUPS) {
      const hit = g.items.find((i) => i.id === active);
      if (hit) return hit.title;
    }
    return 'Overview';
  }, [active]);

  const selectedRustFile = useMemo(
    () => BROWSEABLE_WORKSPACE_FILES.find((f) => f.id === selectedRustFileId) || BROWSEABLE_WORKSPACE_FILES[0],
    [selectedRustFileId]
  );

  const handleExportWorkspace = () => {
    const adapter = kernelSource.trim()
      ? analyzeKernelSource(kernelSource).generatedAdapterRust
      : undefined;
    const script = buildWorkspaceBootstrapScript(adapter);
    downloadTextFile('extract-abanto-web-engine.sh', script, 'text/x-shellscript;charset=utf-8');
  };

  const handleNavigate = (id: SubsystemId) => {
    setActive(id);
    setMobileMenuOpen(false);
  };

  return (
    <div className="min-h-screen flex bg-[#f8fafc] text-slate-900">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-[256px] lg:shrink-0 border-r border-slate-200 bg-white sticky top-0 h-screen">
        <div className="h-14 px-5 flex items-center border-b border-slate-200">
          <button
            type="button"
            onClick={() => handleNavigate('overview')}
            className="text-sm font-semibold tracking-tight text-slate-900 whitespace-nowrap cursor-pointer"
          >
            ABANTO Web Engine
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5 clean-scroll">
          {NAV_GROUPS.map((group) => (
            <div key={group.label}>
              <div className="px-2.5 pb-1.5 text-[11px] font-medium text-slate-400">
                {group.label}
              </div>
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const isActive = active === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => handleNavigate(item.id)}
                      className={`w-full flex items-center gap-2.5 px-2.5 py-2 text-[13px] rounded-md transition-colors text-left whitespace-nowrap cursor-pointer ${
                        isActive
                          ? 'bg-slate-900 text-white font-medium'
                          : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
                      }`}
                    >
                      <Icon className="w-4 h-4 shrink-0" />
                      <span className="truncate">{item.title}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="px-5 py-3.5 border-t border-slate-200 text-[11px] text-slate-500">
          Pure <span className="font-mono text-slate-700">#![no_std]</span> · core + alloc
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-900/40"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative w-64 max-w-[82vw] bg-white h-full border-r border-slate-200 flex flex-col">
            <div className="h-14 px-4 flex items-center justify-between border-b border-slate-200">
              <span className="text-sm font-semibold text-slate-900">ABANTO Web Engine</span>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                className="p-1.5 text-slate-600 hover:text-slate-900 cursor-pointer"
                aria-label="Close navigation"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
              {NAV_GROUPS.map((group) => (
                <div key={group.label}>
                  <div className="px-2.5 pb-1.5 text-[11px] font-medium text-slate-400">
                    {group.label}
                  </div>
                  <div className="space-y-0.5">
                    {group.items.map((item) => {
                      const Icon = item.icon;
                      const isActive = active === item.id;
                      return (
                        <button
                          key={item.id}
                          type="button"
                          onClick={() => handleNavigate(item.id)}
                          className={`w-full flex items-center gap-2.5 px-2.5 py-2 text-[13px] rounded-md text-left cursor-pointer ${
                            isActive
                              ? 'bg-slate-900 text-white font-medium'
                              : 'text-slate-600 hover:bg-slate-100'
                          }`}
                        >
                          <Icon className="w-4 h-4 shrink-0" />
                          <span className="truncate">{item.title}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-14 bg-white border-b border-slate-200 px-4 lg:px-8 flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 -ml-1.5 text-slate-600 hover:text-slate-900 cursor-pointer"
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="text-xs sm:text-sm truncate">
              <span className="text-slate-400">ABANTO Web Engine</span>
              <span className="mx-2 text-slate-300">/</span>
              <span className="font-medium text-slate-900">{activeTitle}</span>
            </div>
          </div>

          <button
            type="button"
            onClick={handleExportWorkspace}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export Crate</span>
          </button>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1380px] w-full mx-auto">
          {active === 'overview' && (
            <OverviewKernelPanel
              kernelSource={kernelSource}
              onChangeKernelSource={setKernelSource}
              onNavigate={handleNavigate}
            />
          )}

          {(active === 'html' || active === 'css' || active === 'layout' || active === 'render') && (
            <HtmlCssRenderWorkbench
              activeFocus={active}
              htmlSource={htmlSource}
              onChangeHtml={setHtmlSource}
            />
          )}

          {(active === 'js' || active === 'wasm') && (
            <JsWasmWorkbench mode={active} />
          )}

          {(active === 'net' || active === 'eventloop') && (
            <NetLoopWorkbench mode={active} />
          )}

          {(active === 'media' || active === 'sdk') && (
            <MediaSdkWorkbench mode={active} />
          )}

          {active === 'browser' && <BrowserShellWorkbench />}

          {active === 'awe' && <AweAutomationPanel />}

          {active === 'sources' && (
            <div className="space-y-5">
              <div>
                <h1 className="text-xl font-semibold text-slate-900">All no_std Rust Workspace Sources</h1>
                <p className="text-xs text-slate-600 mt-0.5">
                  Browse, copy, or download individual crate files — or click <span className="font-medium text-slate-800">Export Crate</span> to save the full self-extracting Cargo workspace script.
                </p>
              </div>
              <div className="grid grid-cols-1 xl:grid-cols-[260px_1fr] gap-4 items-start">
                <div className="border border-slate-200 rounded-lg bg-white overflow-hidden">
                  <div className="px-3.5 py-2.5 border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-700">
                    Workspace Files ({BROWSEABLE_WORKSPACE_FILES.length})
                  </div>
                  <div className="divide-y divide-slate-100 max-h-[680px] overflow-y-auto clean-scroll">
                    {BROWSEABLE_WORKSPACE_FILES.map((file) => (
                      <button
                        key={file.id}
                        type="button"
                        onClick={() => setSelectedRustFileId(file.id)}
                        className={`w-full text-left px-3.5 py-2.5 transition-colors cursor-pointer ${
                          selectedRustFile.id === file.id
                            ? 'bg-slate-900 text-white'
                            : 'hover:bg-slate-50 text-slate-700'
                        }`}
                      >
                        <div className="font-mono text-xs font-medium truncate">{file.crateName}</div>
                        <div
                          className={`font-mono text-[11px] truncate mt-0.5 ${
                            selectedRustFile.id === file.id ? 'text-slate-300' : 'text-slate-400'
                          }`}
                        >
                          {file.path}
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
                <RustCodeView
                  filename={selectedRustFile.path}
                  description={selectedRustFile.description}
                  code={selectedRustFile.code}
                  maxHeightClass="max-h-[680px]"
                />
              </div>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
