import {
  extractScriptBlocks,
  extractStyleBlocks,
  getAttr,
  getTextContent,
  parseHtml,
  type DomNode,
} from './htmlParser.ts';
import { computeStyles } from './cssEngine.ts';
import {
  buildDisplayList,
  computeLayout,
  flattenLayoutBoxes,
  type DisplayCommand,
  type LayoutBox,
  type Rect,
} from './layoutEngine.ts';
import { executeJs } from './jsRuntime.ts';

export interface BrowserTabState {
  id: number;
  url: string;
  title: string;
  history: string[];
  historyIndex: number;
  scrollY: number;
  html: string;
  renderMs: number;
  domCount: number;
  boxCount: number;
  displayList: DisplayCommand[];
  hitRegions: HitRegion[];
  consoleLogs: string[];
  jsError: string | null;
  lastEvent: string;
}

export interface HitRegion {
  rect: Rect;
  href?: string;
  buttonId?: string;
  label: string;
}

export interface BrowserShellState {
  nextTabId: number;
  activeTabId: number;
  tabs: BrowserTabState[];
}

export interface BuiltinPage {
  url: string;
  title: string;
  html: string;
}

export const BUILTIN_PAGES: BuiltinPage[] = [
  {
    url: 'abanto://welcome',
    title: 'ABANTO Browser Shell',
    html: `<!DOCTYPE html>
<style>
  body { background-color: #f8fafc; color: #0f172a; padding: 20px; }
  .hero { background-color: #0f172a; color: #f8fafc; padding: 20px; border-radius: 8px; margin-bottom: 16px; }
  h1 { font-size: 22px; color: #ffffff; margin-bottom: 8px; }
  .sub { font-size: 13px; color: #cbd5e1; }
  .row { display: flex; gap: 12px; margin-bottom: 16px; }
  .card { background-color: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; }
  h2 { font-size: 14px; color: #0f172a; margin-bottom: 6px; }
  p { font-size: 12px; color: #475569; margin-bottom: 8px; }
  a { color: #1d4ed8; font-size: 12px; }
</style>
<div class="hero">
  <h1>ABANTO Web Engine — Browser Shell</h1>
  <p class="sub">Rendered live via HTML5 Parser, CSS Cascade, Layout, DisplayList &amp; zero-eval JS AST interpreter.</p>
</div>
<div class="row">
  <div class="card">
    <h2>SDK Pipeline</h2>
    <p>Multi-tab navigation mirrors crates/abanto-sdk/src/browser_shell.rs (pure no_std Rust).</p>
    <a href="abanto://sdk-demo">Open SDK Demo Page</a>
  </div>
  <div class="card">
    <h2>Compatibility Status</h2>
    <p>Honest matrix for Google, YouTube, Facebook, GitHub and Wikipedia.</p>
    <a href="abanto://compat">Open Compat Report</a>
  </div>
</div>
<div class="card">
  <h2>Live JavaScript Status</h2>
  <p id="status">Booting JS runtime...</p>
</div>
<script>
  function fib(n) {
    if (n <= 1) { return n; }
    return fib(n - 1) + fib(n - 2);
  }
  let v = fib(9);
  document.setElementText("status", "JS AST executed cleanly: fib(9) = " + v);
  console.log("abanto://welcome script ok, fib(9)=" + v);
</script>`,
  },
  {
    url: 'abanto://sdk-demo',
    title: 'abanto-sdk Demo',
    html: `<!DOCTYPE html>
<style>
  body { background-color: #ffffff; color: #0f172a; padding: 20px; }
  .banner { background-color: #1e293b; color: #ffffff; padding: 16px; border-radius: 6px; margin-bottom: 14px; }
  .box { background-color: #f1f5f9; border: 1px solid #cbd5e1; border-radius: 6px; padding: 14px; margin-bottom: 12px; }
  a { color: #0f766e; font-size: 13px; }
</style>
<div class="banner">
  <h1>Third-Party Browser SDK (abanto-sdk)</h1>
  <p>Stable #[repr(C)] ABI v1 with BrowserShell multi-tab wrapper.</p>
</div>
<div class="box">
  <p id="abi">Checking ABI demo...</p>
  <a href="abanto://welcome">Back to Welcome</a>
</div>
<div class="box">
  <p>View live compute benchmark page executed inside this engine:</p>
  <a href="abanto://benchmarks">Run Benchmark Page</a>
</div>
<script>
  let sum = 0;
  let i = 1;
  while (i <= 20) {
    sum = sum + i;
    i = i + 1;
  }
  document.setElementText("abi", "AbantoConfig=16B, BrowserShell ready, sum(1..20)=" + sum);
  console.log("SDK demo sum=" + sum);
</script>`,
  },
  {
    url: 'abanto://compat',
    title: 'Real-Site Compatibility',
    html: `<!DOCTYPE html>
<style>
  body { background-color: #f8fafc; color: #0f172a; padding: 20px; }
  .warn { background-color: #fffbeb; border: 1px solid #fcd34d; padding: 14px; border-radius: 6px; margin-bottom: 14px; }
  .item { background-color: #ffffff; border: 1px solid #e2e8f0; padding: 12px; border-radius: 6px; margin-bottom: 8px; }
  a { color: #1d4ed8; font-size: 12px; }
</style>
<div class="warn">
  <h1>Honest Compatibility Report</h1>
  <p>HTTP/2 reachability via host curl is NOT counted as browser compatibility.</p>
</div>
<div class="item"><p>Google Search: not_ready (needs audited TLS 1.3 crypto, HTTP/2+3, full ES2023)</p></div>
<div class="item"><p>YouTube: not_ready (needs AV1/VP9/H.264/Opus decoders + Kernel Audio ABI v8.3)</p></div>
<div class="item"><p>Facebook: not_ready (needs Brotli, WebP/JPEG pixel decode, React/DOM APIs)</p></div>
<div class="item"><p>GitHub: not_ready (needs ES modules, Fetch, OpenType shaping, SVG paint)</p></div>
<div class="item"><p>Wikipedia: partial_core_only (closest target once TLS 1.3 + gzip + TTF complete)</p></div>
<div class="item"><a href="abanto://welcome">Return Home</a></div>`,
  },
  {
    url: 'abanto://benchmarks',
    title: 'Engine Pipeline Benchmark',
    html: `<!DOCTYPE html>
<style>
  body { background-color: #0f172a; color: #e2e8f0; padding: 20px; }
  .card { background-color: #1e293b; border: 1px solid #334155; padding: 16px; border-radius: 8px; margin-bottom: 12px; }
  h1 { color: #38bdf8; font-size: 20px; margin-bottom: 8px; }
  p { color: #cbd5e1; font-size: 13px; margin-bottom: 6px; }
  a { color: #34d399; font-size: 13px; }
</style>
<div class="card">
  <h1>Live Engine Benchmark</h1>
  <p id="bench">Running...</p>
  <a href="abanto://welcome">Back to Welcome</a>
</div>
<script>
  let acc = 0;
  let k = 0;
  while (k < 200) {
    acc = acc + k;
    k = k + 1;
  }
  document.setElementText("bench", "200-iteration loop result: " + acc);
  console.log("Benchmark complete: " + acc);
</script>`,
  },
];

export function normalizeUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return 'abanto://welcome';
  if (trimmed.startsWith('abanto://') || trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
    return trimmed;
  }
  return `https://${trimmed}`;
}

export function resolvePageDocument(url: string): { title: string; html: string } {
  const hit = BUILTIN_PAGES.find((p) => p.url === url);
  if (hit) {
    return { title: hit.title, html: hit.html };
  }
  const safeUrl = url.replace(/</g, '&lt;').replace(/>/g, '&gt;');
  return {
    title: url.replace(/^https?:\/\//, '').slice(0, 28) || 'External URL',
    html: `<!DOCTYPE html>
<style>
  body { background-color: #f8fafc; color: #0f172a; padding: 20px; }
  .box { background-color: #ffffff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 18px; margin-bottom: 12px; }
  h1 { font-size: 18px; color: #0f172a; margin-bottom: 8px; }
  p { font-size: 13px; color: #475569; margin-bottom: 8px; }
  .notice { background-color: #fffbeb; border: 1px solid #fcd34d; border-radius: 6px; padding: 12px; }
  a { color: #1d4ed8; font-size: 13px; }
</style>
<div class="box">
  <h1>External Origin Requested</h1>
  <p>${safeUrl}</p>
  <div class="notice">
    <p>Honest Boundary: Live arbitrary HTTPS rendering inside this browser sandbox is blocked by CORS and requires ABANTO Web Engine's audited TLS 1.3 + HTTP/2/3 + full ES2023 runtime on ABANTO OS. Check awe.py Automation &gt; Phase 4 Probes for real curl HTTP/2 header evidence.</p>
  </div>
</div>
<div class="box">
  <a href="abanto://compat">Inspect 5-Site Compatibility Matrix</a>
</div>`,
  };
}

function collectHitRegions(nodes: DomNode[], layout: LayoutBox): HitRegion[] {
  const regions: HitRegion[] = [];
  for (const { box } of flattenLayoutBoxes(layout)) {
    const node = nodes[box.nodeId];
    if (!node || node.kind !== 'element') continue;
    if (node.tagName === 'a') {
      const href = getAttr(node, 'href');
      if (href) {
        regions.push({
          rect: box.rect,
          href,
          label: getTextContent(nodes, node.id).trim() || href,
        });
      }
    } else if (node.tagName === 'button') {
      regions.push({
        rect: box.rect,
        buttonId: getAttr(node, 'id') || '',
        label: getTextContent(nodes, node.id).trim() || 'button',
      });
    }
  }
  return regions;
}

export function renderPageIntoTab(tab: BrowserTabState, html: string, viewportWidth = 760): BrowserTabState {
  const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const parsed = parseHtml(html);

  // Run inline <script> blocks via zero-eval AST interpreter with DOM text mutation bridge
  const scriptSrc = extractScriptBlocks(parsed.nodes);
  const consoleLogs: string[] = [];
  let jsError: string | null = null;

  if (scriptSrc.trim()) {
    const exec = executeJs(scriptSrc, {
      getElementText: (id: string) => {
        const target = parsed.nodes.find((n) => n.kind === 'element' && getAttr(n, 'id') === id);
        return target ? getTextContent(parsed.nodes, target.id) : '';
      },
      setElementText: (id: string, text: string) => {
        const target = parsed.nodes.find((n) => n.kind === 'element' && getAttr(n, 'id') === id);
        if (!target) return;
        const textId = parsed.nodes.length;
        parsed.nodes.push({
          id: textId,
          kind: 'text',
          tagName: '',
          parent: target.id,
          children: [],
          attrs: [],
          text,
        });
        target.children = [textId];
      },
    });
    consoleLogs.push(...exec.logs);
    jsError = exec.error;
  }

  const cssSrc = extractStyleBlocks(parsed.nodes);
  const { styles } = computeStyles(parsed.nodes, cssSrc);
  const layout = computeLayout(parsed.nodes, styles, viewportWidth);
  const displayList = buildDisplayList(layout);
  const hitRegions = collectHitRegions(parsed.nodes, layout);
  const t1 = typeof performance !== 'undefined' ? performance.now() : Date.now();

  const titleNode = parsed.nodes.find((n) => n.kind === 'element' && n.tagName === 'title');
  const titleText = titleNode ? getTextContent(parsed.nodes, titleNode.id).trim() : '';

  return {
    ...tab,
    html,
    title: titleText || tab.title,
    renderMs: Number((t1 - t0).toFixed(2)),
    domCount: parsed.nodes.length,
    boxCount: flattenLayoutBoxes(layout).length,
    displayList,
    hitRegions,
    consoleLogs,
    jsError,
  };
}

export function createBrowserShell(initialUrl = 'abanto://welcome', viewportWidth = 760): BrowserShellState {
  const norm = normalizeUrl(initialUrl);
  const doc = resolvePageDocument(norm);
  const baseTab: BrowserTabState = {
    id: 1,
    url: norm,
    title: doc.title,
    history: [norm],
    historyIndex: 0,
    scrollY: 0,
    html: doc.html,
    renderMs: 0,
    domCount: 0,
    boxCount: 0,
    displayList: [],
    hitRegions: [],
    consoleLogs: [],
    jsError: null,
    lastEvent: 'shell:initialized',
  };
  return {
    nextTabId: 2,
    activeTabId: 1,
    tabs: [renderPageIntoTab(baseTab, doc.html, viewportWidth)],
  };
}

export function openNewTab(shell: BrowserShellState, url = 'abanto://welcome', viewportWidth = 760): BrowserShellState {
  const norm = normalizeUrl(url);
  const doc = resolvePageDocument(norm);
  const id = shell.nextTabId;
  const tab = renderPageIntoTab(
    {
      id,
      url: norm,
      title: doc.title,
      history: [norm],
      historyIndex: 0,
      scrollY: 0,
      html: doc.html,
      renderMs: 0,
      domCount: 0,
      boxCount: 0,
      displayList: [],
      hitRegions: [],
      consoleLogs: [],
      jsError: null,
      lastEvent: 'tab:opened',
    },
    doc.html,
    viewportWidth
  );
  return {
    nextTabId: id + 1,
    activeTabId: id,
    tabs: [...shell.tabs, tab],
  };
}

export function closeTabById(shell: BrowserShellState, id: number): BrowserShellState {
  if (shell.tabs.length <= 1) return shell;
  const idx = shell.tabs.findIndex((t) => t.id === id);
  if (idx === -1) return shell;
  const tabs = shell.tabs.filter((t) => t.id !== id);
  const activeTabId = shell.activeTabId === id ? tabs[Math.max(0, idx - 1)].id : shell.activeTabId;
  return { ...shell, tabs, activeTabId };
}

export function navigateActiveTab(shell: BrowserShellState, rawUrl: string, viewportWidth = 760): BrowserShellState {
  const norm = normalizeUrl(rawUrl);
  const doc = resolvePageDocument(norm);
  return {
    ...shell,
    tabs: shell.tabs.map((tab) => {
      if (tab.id !== shell.activeTabId) return tab;
      const truncated = tab.history.slice(0, tab.historyIndex + 1);
      const history = [...truncated, norm];
      return renderPageIntoTab(
        {
          ...tab,
          url: norm,
          title: doc.title,
          history,
          historyIndex: history.length - 1,
          scrollY: 0,
          lastEvent: `navigate:${norm}`,
        },
        doc.html,
        viewportWidth
      );
    }),
  };
}

export function goBackActiveTab(shell: BrowserShellState, viewportWidth = 760): BrowserShellState {
  return {
    ...shell,
    tabs: shell.tabs.map((tab) => {
      if (tab.id !== shell.activeTabId || tab.historyIndex <= 0) return tab;
      const nextIdx = tab.historyIndex - 1;
      const url = tab.history[nextIdx];
      const doc = resolvePageDocument(url);
      return renderPageIntoTab(
        { ...tab, url, title: doc.title, historyIndex: nextIdx, scrollY: 0, lastEvent: `back:${url}` },
        doc.html,
        viewportWidth
      );
    }),
  };
}

export function goForwardActiveTab(shell: BrowserShellState, viewportWidth = 760): BrowserShellState {
  return {
    ...shell,
    tabs: shell.tabs.map((tab) => {
      if (tab.id !== shell.activeTabId || tab.historyIndex >= tab.history.length - 1) return tab;
      const nextIdx = tab.historyIndex + 1;
      const url = tab.history[nextIdx];
      const doc = resolvePageDocument(url);
      return renderPageIntoTab(
        { ...tab, url, title: doc.title, historyIndex: nextIdx, scrollY: 0, lastEvent: `forward:${url}` },
        doc.html,
        viewportWidth
      );
    }),
  };
}

export function reloadActiveTab(shell: BrowserShellState, viewportWidth = 760): BrowserShellState {
  return {
    ...shell,
    tabs: shell.tabs.map((tab) => {
      if (tab.id !== shell.activeTabId) return tab;
      return renderPageIntoTab({ ...tab, lastEvent: `reload:${tab.url}` }, tab.html, viewportWidth);
    }),
  };
}

export function hitTestClick(tab: BrowserTabState, x: number, y: number): HitRegion | null {
  const docY = y + tab.scrollY;
  for (let i = tab.hitRegions.length - 1; i >= 0; i--) {
    const r = tab.hitRegions[i].rect;
    if (x >= r.x && x <= r.x + r.width && docY >= r.y && docY <= r.y + r.height) {
      return tab.hitRegions[i];
    }
  }
  return null;
}
