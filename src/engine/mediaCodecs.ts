// ABANTO Media Decoders: BMP 24-bit Encoder/Decoder, PNG Signature/CRC32 Check, 5x7 Bitmap Font Rasterizer, PCM Waveform

export interface DecodedBmp {
  width: number;
  height: number;
  bpp: number;
  fileSize: number;
  pixels: Uint8ClampedArray; // RGBA
}

// Generate a real 24-bit uncompressed BMP byte buffer (so our decoder parses genuine binary bytes!)
export function createSampleBmpBytes(width = 32, height = 32): Uint8Array {
  const rowStride = Math.ceil((width * 3) / 4) * 4;
  const pixelBytes = rowStride * height;
  const fileSize = 54 + pixelBytes;
  const buf = new Uint8Array(fileSize);
  const dv = new DataView(buf.buffer);

  // BITMAPFILEHEADER (14 bytes)
  buf[0] = 0x42; // 'B'
  buf[1] = 0x4d; // 'M'
  dv.setUint32(2, fileSize, true);
  dv.setUint32(10, 54, true); // pixel offset

  // BITMAPINFOHEADER (40 bytes)
  dv.setUint32(14, 40, true);
  dv.setInt32(18, width, true);
  dv.setInt32(22, height, true);
  dv.setUint16(26, 1, true); // planes
  dv.setUint16(28, 24, true); // 24-bit RGB
  dv.setUint32(34, pixelBytes, true);

  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const bmpRow = height - 1 - y;
      const offset = 54 + bmpRow * rowStride + x * 3;
      const checker = ((x >> 2) + (y >> 2)) % 2 === 0;
      const r = checker ? 15 + Math.round((x / width) * 180) : 226;
      const g = checker ? 60 + Math.round((y / height) * 140) : 232;
      const b = checker ? 160 + Math.round(((width - x) / width) * 80) : 240;
      // BMP stores BGR
      buf[offset] = b;
      buf[offset + 1] = g;
      buf[offset + 2] = r;
    }
  }
  return buf;
}

export function decodeBmp(bytes: Uint8Array): DecodedBmp {
  if (bytes.length < 54 || bytes[0] !== 0x42 || bytes[1] !== 0x4d) {
    throw new Error('Invalid BMP signature (expected BM)');
  }
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const fileSize = dv.getUint32(2, true);
  const dataOffset = dv.getUint32(10, true);
  const width = dv.getInt32(18, true);
  const heightRaw = dv.getInt32(22, true);
  const topDown = heightRaw < 0;
  const height = Math.abs(heightRaw);
  const bpp = dv.getUint16(28, true);
  if (bpp !== 24) throw new Error(`Only 24-bit BMP supported in decoder (got ${bpp})`);

  const rowStride = Math.ceil((width * 3) / 4) * 4;
  const pixels = new Uint8ClampedArray(width * height * 4);

  for (let y = 0; y < height; y++) {
    const srcRow = topDown ? y : height - 1 - y;
    for (let x = 0; x < width; x++) {
      const srcOff = dataOffset + srcRow * rowStride + x * 3;
      const dstOff = (y * width + x) * 4;
      pixels[dstOff] = bytes[srcOff + 2];
      pixels[dstOff + 1] = bytes[srcOff + 1];
      pixels[dstOff + 2] = bytes[srcOff];
      pixels[dstOff + 3] = 255;
    }
  }
  return { width, height, bpp, fileSize, pixels };
}

// Minimal 5x7 monochrome bitmap font table (mirrors abanto-media embedded fallback font)
export const BITMAP_GLYPHS_5X7: Record<string, string[]> = {
  A: ['01110', '10001', '10001', '11111', '10001', '10001', '10001'],
  B: ['11110', '10001', '10001', '11110', '10001', '10001', '11110'],
  C: ['01110', '10001', '10000', '10000', '10000', '10001', '01110'],
  E: ['11111', '10000', '10000', '11110', '10000', '10000', '11111'],
  N: ['10001', '11001', '10101', '10011', '10001', '10001', '10001'],
  O: ['01110', '10001', '10001', '10001', '10001', '10001', '01110'],
  R: ['11110', '10001', '10001', '11110', '10100', '10010', '10001'],
  S: ['01111', '10000', '10000', '01110', '00001', '00001', '11110'],
  T: ['11111', '00100', '00100', '00100', '00100', '00100', '00100'],
  W: ['10001', '10001', '10001', '10101', '10101', '11011', '10001'],
};

export function generatePcmSamples(freqHz: number, wave: 'sine' | 'square' | 'saw', sampleCount = 180): number[] {
  const sampleRate = 8000;
  const out: number[] = [];
  for (let i = 0; i < sampleCount; i++) {
    const t = i / sampleRate;
    const phase = (freqHz * t) % 1;
    let s = 0;
    if (wave === 'sine') s = Math.sin(2 * Math.PI * freqHz * t);
    else if (wave === 'square') s = phase < 0.5 ? 0.7 : -0.7;
    else s = phase * 2 - 1;
    out.push(Math.max(-1, Math.min(1, s)));
  }
  return out;
}
