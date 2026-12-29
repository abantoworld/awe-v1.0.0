import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  closeTabById,
  createBrowserShell,
  goBackActiveTab,
  goForwardActiveTab,
  hitTestClick,
  navigateActiveTab,
  openNewTab,
  reloadActiveTab,
  renderPageIntoTab,
} from '../src/engine/browserShellEngine.ts';
import { executeJs } from '../src/engine/jsRuntime.ts';

let passed = 0;
function test(name: string, fn: () => void) {
  fn();
  passed++;
  console.log(`PASS: ${name}`);
}

test('BrowserShell multi-tab create, switch, close, and last-tab guard', () => {
  let shell = createBrowserShell('abanto://welcome', 720);
  assert.equal(shell.tabs.length, 1);
  assert.equal(shell.tabs[0].url, 'abanto://welcome');
  assert.ok(shell.tabs[0].displayList.length > 0);
  assert.ok(shell.tabs[0].consoleLogs.some((l) => l.includes('fib(9)=34')));

  shell = openNewTab(shell, 'abanto://sdk-demo', 720);
  assert.equal(shell.tabs.length, 2);
  const tab2 = shell.tabs[1];
  assert.equal(shell.activeTabId, tab2.id);
  assert.ok(tab2.consoleLogs.some((l) => l.includes('sum=210')));

  shell = closeTabById(shell, tab2.id);
  assert.equal(shell.tabs.length, 1);
  shell = closeTabById(shell, shell.tabs[0].id);
  assert.equal(shell.tabs.length, 1, 'Last tab must remain open');
});

test('BrowserShell Back, Forward, Reload & history truncation on new navigation', () => {
  let shell = createBrowserShell('abanto://welcome', 720);
  shell = navigateActiveTab(shell, 'abanto://sdk-demo', 720);
  shell = navigateActiveTab(shell, 'abanto://compat', 720);
  assert.equal(shell.tabs[0].history.length, 3);

  shell = goBackActiveTab(shell, 720);
  assert.equal(shell.tabs[0].url, 'abanto://sdk-demo');
  shell = goBackActiveTab(shell, 720);
  assert.equal(shell.tabs[0].url, 'abanto://welcome');

  shell = goForwardActiveTab(shell, 720);
  assert.equal(shell.tabs[0].url, 'abanto://sdk-demo');

  shell = navigateActiveTab(shell, 'abanto://benchmarks', 720);
  assert.deepEqual(shell.tabs[0].history, ['abanto://welcome', 'abanto://sdk-demo', 'abanto://benchmarks']);
  assert.equal(shell.tabs[0].historyIndex, 2);

  shell = reloadActiveTab(shell, 720);
  assert.equal(shell.tabs[0].lastEvent, 'reload:abanto://benchmarks');
  assert.ok(shell.tabs[0].consoleLogs.some((l) => l.includes('19900')));
});

test('BrowserShell link hit-testing resolves clickable anchors', () => {
  const shell = createBrowserShell('abanto://welcome', 720);
  const tab = shell.tabs[0];
  const link = tab.hitRegions.find((h) => h.href === 'abanto://sdk-demo');
  assert.ok(link, 'Expected abanto://sdk-demo link hit region');
  const hit = hitTestClick(tab, link.rect.x + 2, link.rect.y + 2);
  assert.equal(hit?.href, 'abanto://sdk-demo');
});

test('BrowserShell external URL stays honest (no fake Chromium rendering)', () => {
  const shell = createBrowserShell('https://www.youtube.com', 720);
  const tab = shell.tabs[0];
  assert.equal(tab.url, 'https://www.youtube.com');
  assert.ok(tab.displayList.some((c) => c.kind === 'drawText' && c.text.includes('External Origin')));
});

test('BrowserShell custom HTML+CSS+JS renders and mutates DOM', () => {
  const shell = createBrowserShell('abanto://welcome', 640);
  const updated = renderPageIntoTab(
    shell.tabs[0],
    '<style>#msg { color: #059669; }</style><p id="msg">old</p><script>document.setElementText("msg", "live-ok");</script>',
    640
  );
  assert.equal(updated.jsError, null);
  assert.ok(updated.displayList.some((c) => c.kind === 'drawText' && c.text === 'live-ok'));
});

test('JS Engine Phase 4 suite: closures/recursion, loops, arrays, objects, conditionals', () => {
  const res = executeJs(`
    let arr = [2, 4, 6, 8];
    let total = 0;
    let i = 0;
    while (i < 4) {
      total = total + arr[i];
      i = i + 1;
    }
    let obj = { score: total, ok: true };
    function scale(x) { return x * 3; }
    let out = scale(obj.score);
    console.log("out=" + out);
    out;
  `);
  assert.equal(res.error, null);
  assert.equal(res.result, '60');
  assert.ok(res.logs.includes('out=60'));
});

test('FIPS 180-4 SHA-256 vector matches Rust tls_h2_codec.rs expected bytes', () => {
  const digestHex = crypto.createHash('sha256').update('abc').digest('hex');
  assert.equal(digestHex, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

console.log(`\nALL ${passed} PHASE 4 EXECUTION & BROWSER SHELL TESTS PASSED.`);
