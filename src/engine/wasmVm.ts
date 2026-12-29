// ABANTO WebAssembly Binary Decoder & Stack-Machine VM (TypeScript mirror of abanto-wasm `#![no_std]`)

export interface WasmDecodedFunc {
  typeIdx: number;
  params: number;
  locals: number[];
  codeBytes: Uint8Array;
  disassembly: string[];
}

export interface WasmModule {
  version: number;
  types: Array<{ params: number[]; results: number[] }>;
  funcTypeIndices: number[];
  exports: Array<{ name: string; kind: number; index: number }>;
  memoryPages: number;
  functions: WasmDecodedFunc[];
}

export interface WasmTraceStep {
  pc: number;
  opcode: string;
  stack: number[];
  locals: number[];
}

export interface WasmExecResult {
  returnValue: number | null;
  steps: WasmTraceStep[];
  memoryPreview: Uint8Array;
  error: string | null;
}

const VAL_I32 = 0x7f;

function encodeUleb(n: number): number[] {
  const out: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function encodeSleb(n: number): number[] {
  const out: number[] = [];
  let val = n | 0;
  let more = true;
  while (more) {
    let b = val & 0x7f;
    val >>= 7;
    const signBit = (b & 0x40) !== 0;
    if ((val === 0 && !signBit) || (val === -1 && signBit)) {
      more = false;
    } else {
      b |= 0x80;
    }
    out.push(b);
  }
  return out;
}

function encodeStr(s: string): number[] {
  const bytes = Array.from(new TextEncoder().encode(s));
  return [...encodeUleb(bytes.length), ...bytes];
}

function encodeSection(id: number, payload: number[]): number[] {
  return [id, ...encodeUleb(payload.length), ...payload];
}

export interface WasmPreset {
  id: string;
  label: string;
  description: string;
  exportName: string;
  defaultArgs: number[];
  bytes: Uint8Array;
}

function buildModuleBytes(
  params: number[],
  results: number[],
  locals: number[],
  body: number[],
  exportName: string,
  withMemory = true
): Uint8Array {
  const magic = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  const typeSec = encodeSection(1, [
    1,
    0x60,
    ...encodeUleb(params.length), ...params,
    ...encodeUleb(results.length), ...results,
  ]);
  const funcSec = encodeSection(3, [1, 0]);
  const memSec = withMemory ? encodeSection(5, [1, 0x00, 1]) : [];
  const expSec = encodeSection(7, [1, ...encodeStr(exportName), 0x00, 0]);
  const localDecl = locals.length > 0 ? [locals.length, ...locals.flatMap((t) => [1, t])] : [0];
  const funcBody = [...localDecl, ...body, 0x0b];
  const codeSec = encodeSection(10, [1, ...encodeUleb(funcBody.length), ...funcBody]);
  return new Uint8Array([...magic, ...typeSec, ...funcSec, ...memSec, ...expSec, ...codeSec]);
}

export function getWasmPresets(): WasmPreset[] {
  // 1. add(a, b) -> a + b
  const addBytes = buildModuleBytes(
    [VAL_I32, VAL_I32],
    [VAL_I32],
    [],
    [0x20, 0x00, 0x20, 0x01, 0x6a],
    'add'
  );

  // 2. sum_to(n) using loop + local vars + br_if
  const sumBytes = buildModuleBytes(
    [VAL_I32],
    [VAL_I32],
    [VAL_I32, VAL_I32], // local 1: i, local 2: acc
    [
      0x41, ...encodeSleb(1), 0x21, 0x01, // i = 1
      0x41, ...encodeSleb(0), 0x21, 0x02, // acc = 0
      0x03, 0x40,                         // loop
        0x20, 0x02, 0x20, 0x01, 0x6a, 0x21, 0x02, // acc = acc + i
        0x20, 0x01, 0x41, ...encodeSleb(1), 0x6a, 0x21, 0x01, // i = i + 1
        0x20, 0x01, 0x20, 0x00, 0x4c,     // i <= n
        0x0d, 0x00,                       // br_if 0
      0x0b,                               // end loop
      0x20, 0x02,                         // return acc
    ],
    'sum_to'
  );

  // 3. mem_store_mul(addr, val) -> writes val * 3 into linear memory and reads back
  const memBytes = buildModuleBytes(
    [VAL_I32, VAL_I32],
    [VAL_I32],
    [],
    [
      0x20, 0x00,                         // addr
      0x20, 0x01, 0x41, ...encodeSleb(3), 0x6c, // val * 3
      0x36, 0x02, 0x00,                   // i32.store align=2 offset=0
      0x20, 0x00,                         // addr
      0x28, 0x02, 0x00,                   // i32.load align=2 offset=0
    ],
    'mem_store_mul'
  );

  return [
    {
      id: 'add',
      label: 'add(a, b)',
      description: 'Simple two-operand i32 addition exported over ABANTO WASM ABI.',
      exportName: 'add',
      defaultArgs: [42, 58],
      bytes: addBytes,
    },
    {
      id: 'sum_to',
      label: 'sum_to(n)',
      description: 'Iterative loop using locals, i32.le_s, and conditional br_if branch.',
      exportName: 'sum_to',
      defaultArgs: [10],
      bytes: sumBytes,
    },
    {
      id: 'mem_store_mul',
      label: 'mem_store_mul(addr, val)',
      description: 'Writes val * 3 into linear memory via i32.store and reads it back via i32.load.',
      exportName: 'mem_store_mul',
      defaultArgs: [0, 128],
      bytes: memBytes,
    },
  ];
}

class Reader {
  pos = 0;
  bytes: Uint8Array;
  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
  }
  u8(): number {
    if (this.pos >= this.bytes.length) throw new Error('Unexpected EOF in WASM binary');
    return this.bytes[this.pos++];
  }
  uleb(): number {
    let result = 0;
    let shift = 0;
    while (true) {
      const b = this.u8();
      result |= (b & 0x7f) << shift;
      if ((b & 0x80) === 0) return result >>> 0;
      shift += 7;
    }
  }
  sleb(): number {
    let result = 0;
    let shift = 0;
    let b = 0;
    do {
      b = this.u8();
      result |= (b & 0x7f) << shift;
      shift += 7;
    } while ((b & 0x80) !== 0);
    if (shift < 32 && (b & 0x40) !== 0) result |= ~0 << shift;
    return result | 0;
  }
  slice(n: number): Uint8Array {
    if (this.pos + n > this.bytes.length) throw new Error('Slice out of bounds in WASM binary');
    const out = this.bytes.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }
  str(): string {
    const len = this.uleb();
    return new TextDecoder().decode(this.slice(len));
  }
}

export function disassembleCode(code: Uint8Array): string[] {
  const r = new Reader(code);
  const lines: string[] = [];
  while (r.pos < code.length) {
    const pc = r.pos;
    const op = r.u8();
    const hex = pc.toString(16).padStart(2, '0');
    switch (op) {
      case 0x02: { r.u8(); lines.push(`${hex}: block`); break; }
      case 0x03: { r.u8(); lines.push(`${hex}: loop`); break; }
      case 0x0b: lines.push(`${hex}: end`); break;
      case 0x0d: lines.push(`${hex}: br_if ${r.uleb()}`); break;
      case 0x0f: lines.push(`${hex}: return`); break;
      case 0x20: lines.push(`${hex}: local.get ${r.uleb()}`); break;
      case 0x21: lines.push(`${hex}: local.set ${r.uleb()}`); break;
      case 0x28: { const align = r.uleb(); const off = r.uleb(); lines.push(`${hex}: i32.load align=${align} offset=${off}`); break; }
      case 0x36: { const align = r.uleb(); const off = r.uleb(); lines.push(`${hex}: i32.store align=${align} offset=${off}`); break; }
      case 0x41: lines.push(`${hex}: i32.const ${r.sleb()}`); break;
      case 0x46: lines.push(`${hex}: i32.eq`); break;
      case 0x48: lines.push(`${hex}: i32.lt_s`); break;
      case 0x4c: lines.push(`${hex}: i32.le_s`); break;
      case 0x6a: lines.push(`${hex}: i32.add`); break;
      case 0x6b: lines.push(`${hex}: i32.sub`); break;
      case 0x6c: lines.push(`${hex}: i32.mul`); break;
      case 0x6d: lines.push(`${hex}: i32.div_s`); break;
      default: lines.push(`${hex}: op 0x${op.toString(16).padStart(2, '0')}`); break;
    }
  }
  return lines;
}

export function decodeWasmModule(bytes: Uint8Array): WasmModule {
  if (bytes.length < 8) throw new Error('Binary too short for WASM header');
  const magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
  if (magic[0] !== 0x00 || magic[1] !== 0x61 || magic[2] !== 0x73 || magic[3] !== 0x6d) {
    throw new Error('Invalid WASM magic bytes (expected 00 61 73 6d)');
  }
  const version = bytes[4] | (bytes[5] << 8) | (bytes[6] << 16) | (bytes[7] << 24);
  const r = new Reader(bytes);
  r.pos = 8;

  const types: WasmModule['types'] = [];
  const funcTypeIndices: number[] = [];
  const exports: WasmModule['exports'] = [];
  let memoryPages = 1;
  const functions: WasmDecodedFunc[] = [];

  while (r.pos < bytes.length) {
    const secId = r.u8();
    const secSize = r.uleb();
    const secEnd = r.pos + secSize;

    if (secId === 1) {
      const count = r.uleb();
      for (let i = 0; i < count; i++) {
        r.u8(); // 0x60
        const pCount = r.uleb();
        const params: number[] = [];
        for (let p = 0; p < pCount; p++) params.push(r.u8());
        const rCount = r.uleb();
        const results: number[] = [];
        for (let res = 0; res < rCount; res++) results.push(r.u8());
        types.push({ params, results });
      }
    } else if (secId === 3) {
      const count = r.uleb();
      for (let i = 0; i < count; i++) funcTypeIndices.push(r.uleb());
    } else if (secId === 5) {
      const count = r.uleb();
      if (count > 0) {
        const flags = r.u8();
        memoryPages = r.uleb();
        if (flags & 1) r.uleb(); // max
      }
    } else if (secId === 7) {
      const count = r.uleb();
      for (let i = 0; i < count; i++) {
        const name = r.str();
        const kind = r.u8();
        const index = r.uleb();
        exports.push({ name, kind, index });
      }
    } else if (secId === 10) {
      const count = r.uleb();
      for (let i = 0; i < count; i++) {
        const bodySize = r.uleb();
        const bodyEnd = r.pos + bodySize;
        const localGroups = r.uleb();
        const locals: number[] = [];
        for (let g = 0; g < localGroups; g++) {
          const n = r.uleb();
          const t = r.u8();
          for (let k = 0; k < n; k++) locals.push(t);
        }
        const codeBytes = bytes.slice(r.pos, bodyEnd);
        const typeIdx = funcTypeIndices[i] ?? 0;
        functions.push({
          typeIdx,
          params: types[typeIdx]?.params.length ?? 0,
          locals,
          codeBytes,
          disassembly: disassembleCode(codeBytes),
        });
        r.pos = bodyEnd;
      }
    }
    r.pos = secEnd;
  }

  return { version, types, funcTypeIndices, exports, memoryPages, functions };
}

export function executeWasmExport(
  mod: WasmModule,
  exportName: string,
  args: number[]
): WasmExecResult {
  const memory = new Uint8Array(Math.max(1, mod.memoryPages) * 65536);
  const view = new DataView(memory.buffer);
  const steps: WasmTraceStep[] = [];

  try {
    const exp = mod.exports.find((e) => e.name === exportName && e.kind === 0);
    if (!exp) throw new Error(`Export '${exportName}' not found`);
    const func = mod.functions[exp.index];
    if (!func) throw new Error(`Function index ${exp.index} missing`);

    const locals = new Array(func.params + func.locals.length).fill(0);
    args.forEach((a, idx) => {
      if (idx < locals.length) locals[idx] = a | 0;
    });

    const stack: number[] = [];
    const loopStarts: number[] = [];
    const r = new Reader(func.codeBytes);
    const MAX_STEPS = 4000;

    while (r.pos < func.codeBytes.length) {
      if (steps.length > MAX_STEPS) throw new Error('WASM step budget exceeded');
      const pc = r.pos;
      const op = r.u8();
      let label = `0x${op.toString(16)}`;

      switch (op) {
        case 0x03: {
          r.u8();
          loopStarts.push(r.pos);
          label = 'loop';
          break;
        }
        case 0x0b: {
          if (loopStarts.length > 0) loopStarts.pop();
          label = 'end';
          break;
        }
        case 0x0d: {
          const depth = r.uleb();
          const cond = stack.pop() ?? 0;
          label = `br_if ${depth} (cond=${cond})`;
          if (cond !== 0 && loopStarts.length > depth) {
            r.pos = loopStarts[loopStarts.length - 1 - depth];
          }
          break;
        }
        case 0x20: {
          const idx = r.uleb();
          stack.push(locals[idx] ?? 0);
          label = `local.get ${idx}`;
          break;
        }
        case 0x21: {
          const idx = r.uleb();
          locals[idx] = (stack.pop() ?? 0) | 0;
          label = `local.set ${idx}`;
          break;
        }
        case 0x28: {
          r.uleb();
          const offset = r.uleb();
          const addr = ((stack.pop() ?? 0) + offset) >>> 0;
          const val = view.getInt32(addr, true);
          stack.push(val);
          label = `i32.load [${addr}] -> ${val}`;
          break;
        }
        case 0x36: {
          r.uleb();
          const offset = r.uleb();
          const val = stack.pop() ?? 0;
          const addr = ((stack.pop() ?? 0) + offset) >>> 0;
          view.setInt32(addr, val, true);
          label = `i32.store [${addr}] = ${val}`;
          break;
        }
        case 0x41: {
          const val = r.sleb();
          stack.push(val);
          label = `i32.const ${val}`;
          break;
        }
        case 0x46: {
          const b = stack.pop() ?? 0;
          const a = stack.pop() ?? 0;
          stack.push(a === b ? 1 : 0);
          label = 'i32.eq';
          break;
        }
        case 0x48: {
          const b = stack.pop() ?? 0;
          const a = stack.pop() ?? 0;
          stack.push(a < b ? 1 : 0);
          label = 'i32.lt_s';
          break;
        }
        case 0x4c: {
          const b = stack.pop() ?? 0;
          const a = stack.pop() ?? 0;
          stack.push(a <= b ? 1 : 0);
          label = 'i32.le_s';
          break;
        }
        case 0x6a: {
          const b = stack.pop() ?? 0;
          const a = stack.pop() ?? 0;
          stack.push((a + b) | 0);
          label = 'i32.add';
          break;
        }
        case 0x6b: {
          const b = stack.pop() ?? 0;
          const a = stack.pop() ?? 0;
          stack.push((a - b) | 0);
          label = 'i32.sub';
          break;
        }
        case 0x6c: {
          const b = stack.pop() ?? 0;
          const a = stack.pop() ?? 0;
          stack.push(Math.imul(a, b));
          label = 'i32.mul';
          break;
        }
        case 0x6d: {
          const b = stack.pop() ?? 0;
          const a = stack.pop() ?? 0;
          if (b === 0) throw new Error('WASM integer divide by zero trap');
          stack.push((a / b) | 0);
          label = 'i32.div_s';
          break;
        }
        case 0x0f: {
          label = 'return';
          steps.push({ pc, opcode: label, stack: [...stack], locals: [...locals] });
          return {
            returnValue: stack.length > 0 ? stack[stack.length - 1] : null,
            steps,
            memoryPreview: memory.slice(0, 32),
            error: null,
          };
        }
        default:
          throw new Error(`Unsupported opcode 0x${op.toString(16)} at pc=${pc}`);
      }

      if (steps.length < 64) {
        steps.push({ pc, opcode: label, stack: [...stack], locals: [...locals] });
      }
    }

    return {
      returnValue: stack.length > 0 ? stack[stack.length - 1] : null,
      steps,
      memoryPreview: memory.slice(0, 32),
      error: null,
    };
  } catch (err) {
    return {
      returnValue: null,
      steps,
      memoryPreview: memory.slice(0, 32),
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
    .join(' ');
}
