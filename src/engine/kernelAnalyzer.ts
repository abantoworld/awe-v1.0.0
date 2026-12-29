// ABANTO Kernel V8.1 Static Source Analyzer (Extracts REAL symbols only — never invents APIs!)

export type HalDomain = 'memory' | 'net' | 'gpu' | 'ipc' | 'clock' | 'audio';

export interface DiscoveredSymbol {
  name: string;
  kind: 'fn' | 'extern_fn' | 'struct' | 'enum' | 'trait' | 'const';
  line: number;
  signature: string;
  domains: HalDomain[];
}

export interface HalRequirement {
  domain: HalDomain;
  label: string;
  rustTrait: string;
  requiredOps: string[];
  matchedSymbols: DiscoveredSymbol[];
}

export interface KernelAuditReport {
  totalLines: number;
  symbols: DiscoveredSymbol[];
  requirements: HalRequirement[];
  hasGlobalAlloc: boolean;
  hasNoStd: boolean;
  generatedAdapterRust: string;
}

const DOMAIN_KEYWORDS: Record<HalDomain, string[]> = {
  memory: ['alloc', 'dealloc', 'heap', 'page', 'mmap', 'brk', 'slab', 'buddy', 'frame', 'mem'],
  net: ['net', 'tcp', 'udp', 'sock', 'packet', 'eth', 'ip', 'dns', 'tls', 'nic', 'rx', 'tx'],
  gpu: ['gpu', 'fb', 'framebuffer', 'display', 'blit', 'pixel', 'vram', 'gop', 'drm', 'surface', 'swap'],
  ipc: ['ipc', 'channel', 'msg', 'message', 'ring', 'pipe', 'port', 'rpc', 'shm', 'queue', 'send', 'recv'],
  clock: ['clock', 'time', 'timer', 'tick', 'tsc', 'hpet', 'sleep', 'monotonic', 'rtc', 'ns', 'ms'],
  audio: ['audio', 'pcm', 'dac', 'sound', 'mixer', 'codec', 'hda', 'sample', 'speaker'],
};

function classifyDomains(text: string): HalDomain[] {
  const lower = text.toLowerCase();
  const matched: HalDomain[] = [];
  (Object.keys(DOMAIN_KEYWORDS) as HalDomain[]).forEach((domain) => {
    if (DOMAIN_KEYWORDS[domain].some((kw) => lower.includes(kw))) {
      matched.push(domain);
    }
  });
  return matched;
}

export function analyzeKernelSource(source: string): KernelAuditReport {
  const lines = source.split('\n');
  const symbols: DiscoveredSymbol[] = [];
  const hasGlobalAlloc = /GlobalAlloc|global_allocator/.test(source);
  const hasNoStd = /#!\[no_std\]/.test(source);

  lines.forEach((line, idx) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('/*')) return;

    // Rust extern "C" fn
    const extFn = trimmed.match(/(?:pub\s+)?(?:unsafe\s+)?extern\s+"C"\s+fn\s+([a-zA-Z0-9_]+)\s*\(([^)]*)\)/);
    if (extFn) {
      symbols.push({
        name: extFn[1],
        kind: 'extern_fn',
        line: idx + 1,
        signature: trimmed.replace(/\{.*$/, '').trim(),
        domains: classifyDomains(trimmed),
      });
      return;
    }

    // Rust pub fn / fn
    const rustFn = trimmed.match(/^(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?fn\s+([a-zA-Z0-9_]+)\s*(?:<[^>]*>)?\s*\(/);
    if (rustFn) {
      symbols.push({
        name: rustFn[1],
        kind: 'fn',
        line: idx + 1,
        signature: trimmed.replace(/\{.*$/, '').trim(),
        domains: classifyDomains(trimmed),
      });
      return;
    }

    // Rust struct / enum / trait
    const rustType = trimmed.match(/^(?:pub(?:\([^)]*\))?\s+)?(struct|enum|trait)\s+([a-zA-Z0-9_]+)/);
    if (rustType) {
      symbols.push({
        name: rustType[2],
        kind: rustType[1] as 'struct' | 'enum' | 'trait',
        line: idx + 1,
        signature: trimmed.replace(/\{.*$/, '').trim(),
        domains: classifyDomains(trimmed),
      });
      return;
    }

    // C function prototype fallback (for .h / .c headers)
    const cFn = trimmed.match(/^(?:extern\s+)?(?:static\s+)?(?:int|void|u?int\d+_t|size_t|bool|char\*?)\s+([a-zA-Z0-9_]+)\s*\([^;{}]*\)\s*;/);
    if (cFn) {
      symbols.push({
        name: cFn[1],
        kind: 'extern_fn',
        line: idx + 1,
        signature: trimmed,
        domains: classifyDomains(trimmed),
      });
    }
  });

  const defs: Array<{ domain: HalDomain; label: string; rustTrait: string; requiredOps: string[] }> = [
    {
      domain: 'memory',
      label: 'Memory Allocator',
      rustTrait: 'KernelAllocator',
      requiredOps: ['alloc(layout)', 'dealloc(ptr, layout)', 'page_map / heap_stats'],
    },
    {
      domain: 'net',
      label: 'Network Stack',
      rustTrait: 'NetDevice',
      requiredOps: ['connect(host, port)', 'send(buf)', 'recv(buf)', 'close()'],
    },
    {
      domain: 'gpu',
      label: 'GPU / Framebuffer',
      rustTrait: 'FramebufferDevice',
      requiredOps: ['dimensions()', 'present_argb8888(pixels, dirty_rects)'],
    },
    {
      domain: 'ipc',
      label: 'IPC Interface',
      rustTrait: 'IpcChannel',
      requiredOps: ['send_msg(bytes)', 'try_recv_msg(buf)'],
    },
    {
      domain: 'clock',
      label: 'Monotonic Clock',
      rustTrait: 'PlatformClock',
      requiredOps: ['now_micros()', 'sleep_micros(us)'],
    },
    {
      domain: 'audio',
      label: 'Audio Output Sink',
      rustTrait: 'AudioSink',
      requiredOps: ['write_pcm_s16le(samples, sample_rate)'],
    },
  ];

  const requirements: HalRequirement[] = defs.map((d) => ({
    ...d,
    matchedSymbols: symbols.filter((s) => s.domains.includes(d.domain)),
  }));

  const adapterLines: string[] = [
    '//! Auto-generated ABANTO Kernel V8.1 ABI binding draft.',
    '//! ONLY symbols actually extracted from your uploaded source appear below.',
    '//! Missing traits remain unimplemented (`todo!()`) until verified.',
    '#![no_std]',
    'extern crate alloc;',
    '',
    'use abanto_kernel_hal::{AudioSink, FramebufferDevice, IpcChannel, KernelHal, NetDevice, PlatformClock};',
    '',
  ];

  if (symbols.length === 0) {
    adapterLines.push('// No Kernel V8.1 symbols pasted or uploaded yet.');
    adapterLines.push('// Paste ABANTO Kernel V8.1 `.rs`, `.h`, or `.c` source to extract real ABI declarations.');
  } else {
    adapterLines.push('// Discovered external symbols from pasted Kernel source:');
    for (const s of symbols.filter((x) => x.kind === 'extern_fn' || x.kind === 'fn').slice(0, 24)) {
      adapterLines.push(`// line ${s.line}: ${s.signature}`);
    }
    adapterLines.push('');
    adapterLines.push('pub struct AbantoKernelV81Hal;');
    adapterLines.push('');
    for (const req of requirements) {
      adapterLines.push(`// Domain: ${req.label} (${req.matchedSymbols.length} candidate symbol(s) found)`);
      if (req.matchedSymbols.length > 0) {
        for (const m of req.matchedSymbols.slice(0, 4)) {
          adapterLines.push(`//   candidate: ${m.name} (line ${m.line})`);
        }
      } else {
        adapterLines.push('//   NO matching symbol found in supplied source yet.');
      }
    }
    adapterLines.push('');
    adapterLines.push('impl KernelHal for AbantoKernelV81Hal {');
    adapterLines.push('    // Map each trait accessor once the exact ABANTO Kernel V8.1 signatures are verified.');
    adapterLines.push('}');
  }

  return {
    totalLines: source.trim() ? lines.length : 0,
    symbols,
    requirements,
    hasGlobalAlloc,
    hasNoStd,
    generatedAdapterRust: adapterLines.join('\n'),
  };
}
