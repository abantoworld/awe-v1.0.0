// ABANTO Network Protocol Engine: URL Parser, HTTP/1.1 Parser/Builder, RFC 6455 WebSocket Frame Codec

export interface ParsedUrl {
  scheme: string;
  host: string;
  port: number;
  path: string;
  query: string;
  tls: boolean;
}

export function parseUrl(raw: string): ParsedUrl | null {
  const m = raw.trim().match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/:?#]+)(?::(\d+))?([^?#]*)(\?[^#]*)?/);
  if (!m) return null;
  const scheme = m[1].toLowerCase();
  const tls = scheme === 'https' || scheme === 'wss';
  const defaultPort = tls ? 443 : 80;
  return {
    scheme,
    host: m[2],
    port: m[3] ? parseInt(m[3], 10) : defaultPort,
    path: m[4] || '/',
    query: m[5] || '',
    tls,
  };
}

export function buildHttpRequest(method: string, urlStr: string, headers: Array<[string, string]>, body = ''): string {
  const u = parseUrl(urlStr);
  if (!u) return '';
  const target = `${u.path}${u.query}`;
  const lines = [`${method.toUpperCase()} ${target} HTTP/1.1`, `Host: ${u.host}`];
  const hasLen = headers.some(([k]) => k.toLowerCase() === 'content-length');
  for (const [k, v] of headers) {
    if (k.trim()) lines.push(`${k.trim()}: ${v.trim()}`);
  }
  if (body.length > 0 && !hasLen) {
    lines.push(`Content-Length: ${new TextEncoder().encode(body).length}`);
  }
  lines.push('Connection: close');
  return `${lines.join('\r\n')}\r\n\r\n${body}`;
}

export interface ParsedHttpResponse {
  version: string;
  statusCode: number;
  reason: string;
  headers: Array<[string, string]>;
  body: string;
  chunked: boolean;
  error: string | null;
}

export function parseHttpResponse(raw: string): ParsedHttpResponse {
  const norm = raw.replace(/\r\n/g, '\n');
  const sepIdx = norm.indexOf('\n\n');
  const head = sepIdx === -1 ? norm : norm.slice(0, sepIdx);
  const rawBody = sepIdx === -1 ? '' : norm.slice(sepIdx + 2);
  const lines = head.split('\n');
  const statusMatch = (lines[0] || '').match(/^(HTTP\/\d\.\d)\s+(\d{3})\s*(.*)$/);
  if (!statusMatch) {
    return {
      version: '',
      statusCode: 0,
      reason: '',
      headers: [],
      body: '',
      chunked: false,
      error: 'Invalid HTTP status line (expected e.g. HTTP/1.1 200 OK)',
    };
  }
  const headers: Array<[string, string]> = [];
  let chunked = false;
  for (let i = 1; i < lines.length; i++) {
    const colon = lines[i].indexOf(':');
    if (colon === -1) continue;
    const k = lines[i].slice(0, colon).trim();
    const v = lines[i].slice(colon + 1).trim();
    headers.push([k, v]);
    if (k.toLowerCase() === 'transfer-encoding' && v.toLowerCase().includes('chunked')) {
      chunked = true;
    }
  }
  let body = rawBody;
  if (chunked) {
    let cursor = 0;
    let decoded = '';
    while (cursor < rawBody.length) {
      const nl = rawBody.indexOf('\n', cursor);
      if (nl === -1) break;
      const sizeHex = rawBody.slice(cursor, nl).trim();
      const size = parseInt(sizeHex, 16);
      if (!Number.isFinite(size) || size === 0) break;
      decoded += rawBody.slice(nl + 1, nl + 1 + size);
      cursor = nl + 1 + size;
      if (rawBody[cursor] === '\n') cursor++;
    }
    body = decoded;
  }
  return {
    version: statusMatch[1],
    statusCode: parseInt(statusMatch[2], 10),
    reason: statusMatch[3],
    headers,
    body,
    chunked,
    error: null,
  };
}

export interface WsFrameInfo {
  fin: boolean;
  opcode: number;
  masked: boolean;
  maskKey: Uint8Array;
  payloadLength: number;
  rawBytes: Uint8Array;
  decodedText: string;
}

export function encodeWsTextFrame(text: string, mask: boolean, maskKeyBytes = [0x37, 0xfa, 0x21, 0x3d]): WsFrameInfo {
  const payload = new TextEncoder().encode(text);
  const len = payload.length;
  const header: number[] = [0x81]; // FIN=1, opcode=1 (text)
  const maskBit = mask ? 0x80 : 0x00;

  if (len <= 125) {
    header.push(maskBit | len);
  } else if (len <= 65535) {
    header.push(maskBit | 126, (len >> 8) & 0xff, len & 0xff);
  } else {
    throw new Error('Payload > 65535 not needed for interactive demo');
  }

  const maskKey = new Uint8Array(mask ? maskKeyBytes.slice(0, 4) : []);
  if (mask) {
    header.push(...Array.from(maskKey));
  }

  const encodedPayload = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    encodedPayload[i] = mask ? payload[i] ^ maskKey[i % 4] : payload[i];
  }

  const rawBytes = new Uint8Array(header.length + len);
  rawBytes.set(header, 0);
  rawBytes.set(encodedPayload, header.length);

  return {
    fin: true,
    opcode: 1,
    masked: mask,
    maskKey,
    payloadLength: len,
    rawBytes,
    decodedText: text,
  };
}
