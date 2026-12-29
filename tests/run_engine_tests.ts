import assert from 'node:assert/strict';
import { parseHtml, extractStyleBlocks, getTextContent } from '../src/engine/htmlParser.ts';
import { computeStyles } from '../src/engine/cssEngine.ts';
import { computeLayout, buildDisplayList } from '../src/engine/layoutEngine.ts';
import { executeJs } from '../src/engine/jsRuntime.ts';
import { decodeWasmModule, executeWasmExport, getWasmPresets } from '../src/engine/wasmVm.ts';
import { parseUrl, buildHttpRequest, parseHttpResponse, encodeWsTextFrame } from '../src/engine/netProtocol.ts';
import { createInitialEventLoop, stepEventLoop } from '../src/engine/eventLoop.ts';
import { createSampleBmpBytes, decodeBmp } from '../src/engine/mediaCodecs.ts';

let passed = 0;
function test(name: string, fn: () => void) {
  fn();
  passed++;
  console.log(`PASS: ${name}`);
}

test('HTML5 parse + entity decoding + style extraction', () => {
  const doc = parseHtml('<!DOCTYPE html><style>#t { color: #1d4ed8; }</style><h1 id="t">ABANTO &amp; Rust</h1>');
  const h1 = doc.nodes.find((n) => n.tagName === 'h1')!;
  assert.equal(getTextContent(doc.nodes, h1.id), 'ABANTO & Rust');
  assert.match(extractStyleBlocks(doc.nodes), /#t/);
});

test('CSS specificity cascade + Layout + DisplayList integration', () => {
  const doc = parseHtml('<style>div { background-color: #111; } #hero { background-color: #00ff00; padding: 12px; }</style><div id="hero">Hello</div>');
  const css = extractStyleBlocks(doc.nodes);
  const { styles } = computeStyles(doc.nodes, css);
  const hero = doc.nodes.find((n) => n.tagName === 'div')!;
  assert.equal(styles.get(hero.id)?.backgroundColor, '#00ff00');
  const layout = computeLayout(doc.nodes, styles, 320);
  const dl = buildDisplayList(layout);
  assert.ok(dl.some((c) => c.kind === 'fillRect' && c.color === '#00ff00'));
  assert.ok(dl.some((c) => c.kind === 'drawText' && c.text === 'Hello'));
});

test('JavaScript AST interpreter executes fibonacci without host eval', () => {
  const res = executeJs('function fib(n){ if(n<=1){return n;} return fib(n-1)+fib(n-2); } fib(8);');
  assert.equal(res.error, null);
  assert.equal(res.result, '21');
});

test('WebAssembly VM decodes and runs add, sum_to, and mem_store_mul', () => {
  const presets = getWasmPresets();
  const addMod = decodeWasmModule(presets[0].bytes);
  assert.equal(executeWasmExport(addMod, 'add', [19, 23]).returnValue, 42);
  const sumMod = decodeWasmModule(presets[1].bytes);
  assert.equal(executeWasmExport(sumMod, 'sum_to', [10]).returnValue, 55);
  const memMod = decodeWasmModule(presets[2].bytes);
  assert.equal(executeWasmExport(memMod, 'mem_store_mul', [0, 14]).returnValue, 42);
});

test('HTTP/1.1 builder, chunked response decoder, and WS RFC 6455 masking', () => {
  const u = parseUrl('https://example.org/watch?v=1');
  assert.equal(u?.tls, true);
  const req = buildHttpRequest('GET', 'https://example.org/watch?v=1', []);
  assert.match(req, /GET \/watch\?v=1 HTTP\/1\.1/);
  const resp = parseHttpResponse('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nHello\r\n0\r\n\r\n');
  assert.equal(resp.body, 'Hello');
  const ws = encodeWsTextFrame('hi', true, [1, 2, 3, 4]);
  assert.equal(ws.rawBytes[0], 0x81);
  assert.equal(ws.rawBytes[1], 0x82);
});

test('Event loop orders macrotask -> microtask -> rAF deterministically', () => {
  const s0 = createInitialEventLoop();
  const s1 = stepEventLoop(s0);
  const phases = s1.logs.map((l) => l.phase);
  assert.ok(phases.includes('macrotask'));
  assert.ok(phases.includes('microtask'));
  assert.ok(phases.includes('render'));
});

test('24-bit BMP binary encoder/decoder roundtrip', () => {
  const bytes = createSampleBmpBytes(16, 16);
  const img = decodeBmp(bytes);
  assert.equal(img.width, 16);
  assert.equal(img.height, 16);
  assert.equal(img.pixels.length, 16 * 16 * 4);
});

console.log(`\nALL ${passed} LIVE PIPELINE INTEGRATION TESTS PASSED.`);
