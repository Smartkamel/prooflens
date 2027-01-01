import zlib from "node:zlib";
import type {
  BoundingBox,
  ClonePair,
  ForensicSignal,
  PixelForensicsReport
} from "./types.js";

// Standard IJG Q90 luminance quantization table for Error Level Analysis
const Q90_LUMA = [
  3, 2, 2, 3, 5, 8, 10, 12,
  2, 2, 3, 4, 5, 12, 12, 11,
  3, 3, 3, 5, 8, 11, 14, 11,
  3, 3, 4, 6, 10, 17, 16, 12,
  4, 4, 7, 11, 14, 22, 21, 15,
  5, 7, 11, 13, 16, 21, 23, 18,
  10, 13, 16, 17, 21, 24, 24, 20,
  14, 18, 19, 20, 22, 20, 21, 20
];

// Precomputed 8x8 DCT cosine matrix
const COS_TABLE: number[][] = Array.from({ length: 8 }, (_, u) =>
  Array.from({ length: 8 }, (_, x) => Math.cos(((2 * x + 1) * u * Math.PI) / 16))
);
const ALPHA: number[] = Array.from({ length: 8 }, (_, k) =>
  k === 0 ? 1 / Math.SQRT2 : 1
);

// Precomputed CRC32 table for PNG encoding
const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n += 1) {
  let c = n;
  for (let k = 0; k < 8; k += 1) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[n] = c >>> 0;
}

function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i += 1) {
    c = CRC_TABLE[(c ^ bytes[i]!) & 0xff]! ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function writeU32BE(buf: Uint8Array, offset: number, val: number): void {
  buf[offset] = (val >>> 24) & 0xff;
  buf[offset + 1] = (val >>> 16) & 0xff;
  buf[offset + 2] = (val >>> 8) & 0xff;
  buf[offset + 3] = val & 0xff;
}

function readU32BE(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset]! << 24) |
      (bytes[offset + 1]! << 16) |
      (bytes[offset + 2]! << 8) |
      bytes[offset + 3]!) >>>
    0
  );
}

function makePngChunk(type: string, data: Uint8Array): Uint8Array {
  const out = new Uint8Array(12 + data.length);
  writeU32BE(out, 0, data.length);
  out[4] = type.charCodeAt(0);
  out[5] = type.charCodeAt(1);
  out[6] = type.charCodeAt(2);
  out[7] = type.charCodeAt(3);
  out.set(data, 8);
  const crc = crc32(out.subarray(4, 8 + data.length));
  writeU32BE(out, 8 + data.length, crc);
  return out;
}

/**
 * Pure TypeScript zero dependency PNG RGBA encoder (8 bit RGBA + optional tEXt chunks).
 */
export function encodePngRgba(
  width: number,
  height: number,
  rgba: Uint8Array,
  textChunks: Array<{ key: string; value: string }> = []
): Uint8Array {
  const signature = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = new Uint8Array(13);
  writeU32BE(ihdr, 0, width);
  writeU32BE(ihdr, 4, height);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 4;
  const raw = new Uint8Array((stride + 1) * height);
  for (let y = 0; y < height; y += 1) {
    const rowOut = y * (stride + 1);
    raw[rowOut] = 0; // Filter type 0 (None)
    const rowIn = y * stride;
    raw.set(rgba.subarray(rowIn, rowIn + stride), rowOut + 1);
  }
  const compressed = zlib.deflateSync(raw);

  const chunks: Uint8Array[] = [signature, makePngChunk("IHDR", ihdr)];
  for (const tc of textChunks) {
    const keyBuf = Buffer.from(tc.key, "latin1");
    const valBuf = Buffer.from(tc.value, "utf8");
    const payload = new Uint8Array(keyBuf.length + 1 + valBuf.length);
    payload.set(keyBuf, 0);
    payload[keyBuf.length] = 0;
    payload.set(valBuf, keyBuf.length + 1);
    chunks.push(makePngChunk("tEXt", payload));
  }
  chunks.push(makePngChunk("IDAT", new Uint8Array(compressed)));
  chunks.push(makePngChunk("IEND", new Uint8Array(0)));

  const totalLen = chunks.reduce((sum, c) => sum + c.length, 0);
  const finalBuf = new Uint8Array(totalLen);
  let pos = 0;
  for (const c of chunks) {
    finalBuf.set(c, pos);
    pos += c.length;
  }
  return finalBuf;
}

function paethPredictor(a: number, b: number, c: number): number {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

/**
 * Pure TypeScript zero dependency PNG decoder for 8 bit non interlaced PNGs
 * (Grayscale, RGB, Indexed Palette, Gray+Alpha, RGBA). Returns null for unsupported PNG variants.
 */
export function decodePngRgba(
  bytes: Uint8Array
): { width: number; height: number; rgba: Uint8Array } | null {
  if (
    bytes.length < 33 ||
    bytes[0] !== 0x89 ||
    bytes[1] !== 0x50 ||
    bytes[2] !== 0x4e ||
    bytes[3] !== 0x47
  ) {
    return null;
  }

  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  let interlace = 0;
  let palette: Uint8Array | null = null;
  let trns: Uint8Array | null = null;
  const idatParts: Uint8Array[] = [];

  let pos = 8;
  while (pos + 12 <= bytes.length) {
    const len = readU32BE(bytes, pos);
    const type = String.fromCharCode(
      bytes[pos + 4]!,
      bytes[pos + 5]!,
      bytes[pos + 6]!,
      bytes[pos + 7]!
    );
    const dataStart = pos + 8;
    const dataEnd = dataStart + len;
    if (dataEnd + 4 > bytes.length) break;

    if (type === "IHDR" && len >= 13) {
      width = readU32BE(bytes, dataStart);
      height = readU32BE(bytes, dataStart + 4);
      bitDepth = bytes[dataStart + 8]!;
      colorType = bytes[dataStart + 9]!;
      interlace = bytes[dataStart + 12]!;
    } else if (type === "PLTE" && len >= 3 && len % 3 === 0) {
      palette = bytes.subarray(dataStart, dataEnd);
    } else if (type === "tRNS") {
      trns = bytes.subarray(dataStart, dataEnd);
    } else if (type === "IDAT") {
      idatParts.push(bytes.subarray(dataStart, dataEnd));
    } else if (type === "IEND") {
      break;
    }
    pos = dataEnd + 4;
  }

  if (width <= 0 || height <= 0 || width * height > 16_000_000) return null;
  if (bitDepth !== 8 || interlace !== 0) return null;

  let bpp = 0;
  if (colorType === 0) bpp = 1;
  else if (colorType === 2) bpp = 3;
  else if (colorType === 3) {
    if (!palette) return null;
    bpp = 1;
  } else if (colorType === 4) bpp = 2;
  else if (colorType === 6) bpp = 4;
  else return null;

  const totalIdat = idatParts.reduce((sum, p) => sum + p.length, 0);
  const idatBuf = new Uint8Array(totalIdat);
  let off = 0;
  for (const part of idatParts) {
    idatBuf.set(part, off);
    off += part.length;
  }

  const stride = width * bpp;
  const expectedSize = height * (stride + 1);
  let inflated: Buffer;
  try {
    inflated = zlib.inflateSync(idatBuf, { maxOutputLength: expectedSize + 64 });
  } catch {
    return null;
  }

  if (inflated.length < expectedSize) return null;

  const recon = new Uint8Array(height * stride);
  for (let y = 0; y < height; y += 1) {
    const filter = inflated[y * (stride + 1)]!;
    const srcOff = y * (stride + 1) + 1;
    const dstOff = y * stride;
    const prevOff = (y - 1) * stride;

    for (let x = 0; x < stride; x += 1) {
      const rawByte = inflated[srcOff + x]!;
      const left = x >= bpp ? recon[dstOff + x - bpp]! : 0;
      const up = y > 0 ? recon[prevOff + x]! : 0;
      const upLeft = y > 0 && x >= bpp ? recon[prevOff + x - bpp]! : 0;

      let val = rawByte;
      if (filter === 1) val = (rawByte + left) & 0xff;
      else if (filter === 2) val = (rawByte + up) & 0xff;
      else if (filter === 3) val = (rawByte + ((left + up) >>> 1)) & 0xff;
      else if (filter === 4) val = (rawByte + paethPredictor(left, up, upLeft)) & 0xff;
      recon[dstOff + x] = val;
    }
  }

  const rgba = new Uint8Array(width * height * 4);
  for (let i = 0; i < width * height; i += 1) {
    const o = i * 4;
    if (colorType === 6) {
      rgba[o] = recon[o]!;
      rgba[o + 1] = recon[o + 1]!;
      rgba[o + 2] = recon[o + 2]!;
      rgba[o + 3] = recon[o + 3]!;
    } else if (colorType === 2) {
      const s = i * 3;
      rgba[o] = recon[s]!;
      rgba[o + 1] = recon[s + 1]!;
      rgba[o + 2] = recon[s + 2]!;
      rgba[o + 3] = 255;
    } else if (colorType === 3 && palette) {
      const pIdx = recon[i]!;
      const pOff = pIdx * 3;
      rgba[o] = pOff + 2 < palette.length ? palette[pOff]! : 0;
      rgba[o + 1] = pOff + 2 < palette.length ? palette[pOff + 1]! : 0;
      rgba[o + 2] = pOff + 2 < palette.length ? palette[pOff + 2]! : 0;
      rgba[o + 3] = trns && pIdx < trns.length ? trns[pIdx]! : 255;
    } else if (colorType === 0) {
      const g = recon[i]!;
      rgba[o] = g;
      rgba[o + 1] = g;
      rgba[o + 2] = g;
      rgba[o + 3] = 255;
    } else {
      const s = i * 2;
      const g = recon[s]!;
      rgba[o] = g;
      rgba[o + 1] = g;
      rgba[o + 2] = g;
      rgba[o + 3] = recon[s + 1]!;
    }
  }

  return { width, height, rgba };
}

/**
 * Computes true 8x8 2D DCT Q90 round-trip Error Level Analysis error (MAE) for a luminance block.
 */
function blockDctElaError(luma: Float32Array, width: number, bx: number, by: number): number {
  const block = new Float64Array(64);
  for (let y = 0; y < 8; y += 1) {
    const rowOff = (by + y) * width + bx;
    for (let x = 0; x < 8; x += 1) {
      block[y * 8 + x] = luma[rowOff + x]! - 128;
    }
  }

  // Separable 1D DCT along rows then columns
  const tmp = new Float64Array(64);
  for (let y = 0; y < 8; y += 1) {
    for (let u = 0; u < 8; u += 1) {
      const cosU = COS_TABLE[u]!;
      let sum = 0;
      for (let x = 0; x < 8; x += 1) {
        sum += block[y * 8 + x]! * cosU[x]!;
      }
      tmp[y * 8 + u] = 0.5 * ALPHA[u]! * sum;
    }
  }

  const quant = new Float64Array(64);
  for (let v = 0; v < 8; v += 1) {
    const cosV = COS_TABLE[v]!;
    for (let u = 0; u < 8; u += 1) {
      let sum = 0;
      for (let y = 0; y < 8; y += 1) {
        sum += tmp[y * 8 + u]! * cosV[y]!;
      }
      const coeff = 0.5 * ALPHA[v]! * sum;
      const q = Q90_LUMA[v * 8 + u]!;
      quant[v * 8 + u] = Math.round(coeff / q) * q;
    }
  }

  // Inverse separable 2D DCT
  const itmp = new Float64Array(64);
  for (let v = 0; v < 8; v += 1) {
    for (let x = 0; x < 8; x += 1) {
      let sum = 0;
      for (let u = 0; u < 8; u += 1) {
        sum += ALPHA[u]! * quant[v * 8 + u]! * COS_TABLE[u]![x]!;
      }
      itmp[v * 8 + x] = 0.5 * sum;
    }
  }

  let absDiffSum = 0;
  for (let y = 0; y < 8; y += 1) {
    for (let x = 0; x < 8; x += 1) {
      let sum = 0;
      for (let v = 0; v < 8; v += 1) {
        sum += ALPHA[v]! * itmp[v * 8 + x]! * COS_TABLE[v]![y]!;
      }
      const recon = Math.max(-128, Math.min(127, 0.5 * sum));
      absDiffSum += Math.abs(block[y * 8 + x]! - recon);
    }
  }
  return absDiffSum / 64;
}

interface PatchSignature {
  x: number;
  y: number;
  key: string;
  vals: Float32Array;
}

function detectCopyMoveClones(
  luma: Float32Array,
  width: number,
  height: number
): ClonePair[] {
  const patchSize = 16;
  const stride = 8;
  if (width < 48 || height < 48) return [];

  const patches: PatchSignature[] = [];
  for (let y = 0; y <= height - patchSize; y += stride) {
    for (let x = 0; x <= width - patchSize; x += stride) {
      let sum = 0;
      let sumSq = 0;
      const qMeans = [0, 0, 0, 0];
      const qGrad = [0, 0, 0, 0];
      const vals = new Float32Array(64); // 8x8 downsampled 2x2 average

      for (let dy = 0; dy < patchSize; dy += 2) {
        const r0 = (y + dy) * width + x;
        const r1 = (y + dy + 1) * width + x;
        for (let dx = 0; dx < patchSize; dx += 2) {
          const avg =
            (luma[r0 + dx]! +
              luma[r0 + dx + 1]! +
              luma[r1 + dx]! +
              luma[r1 + dx + 1]!) *
            0.25;
          const idx = (dy >> 1) * 8 + (dx >> 1);
          vals[idx] = avg;
          sum += avg;
          sumSq += avg * avg;
          const qIdx = (dy >= 8 ? 2 : 0) + (dx >= 8 ? 1 : 0);
          qMeans[qIdx] = qMeans[qIdx]! + avg;
          const grad =
            Math.abs(luma[r0 + dx]! - luma[r0 + dx + 1]!) +
            Math.abs(luma[r0 + dx]! - luma[r1 + dx]!);
          qGrad[qIdx] = qGrad[qIdx]! + grad;
        }
      }

      const mean = sum / 64;
      const variance = sumSq / 64 - mean * mean;
      // Skip flat / low-texture regions so blank paper or uniform sky never triggers false clones
      if (variance < 64) continue;

      const quantBins = [
        Math.round(qMeans[0]! / 32),
        Math.round(qMeans[1]! / 32),
        Math.round(qMeans[2]! / 32),
        Math.round(qMeans[3]! / 32),
        Math.round(qGrad[0]! / 48),
        Math.round(qGrad[1]! / 48),
        Math.round(qGrad[2]! / 48),
        Math.round(qGrad[3]! / 48)
      ];

      patches.push({
        x,
        y,
        key: quantBins.join(","),
        vals
      });
    }
  }

  // Group by exact quantized key (O(N) hashing + local neighbor verification)
  const buckets = new Map<string, PatchSignature[]>();
  for (const p of patches) {
    const arr = buckets.get(p.key);
    if (arr) arr.push(p);
    else buckets.set(p.key, [p]);
  }

  const rawPairs: ClonePair[] = [];
  for (const group of buckets.values()) {
    if (group.length < 2 || group.length > 24) continue;
    for (let i = 0; i < group.length; i += 1) {
      for (let j = i + 1; j < group.length; j += 1) {
        const a = group[i]!;
        const b = group[j]!;
        const dist = Math.hypot(a.x - b.x, a.y - b.y);
        if (dist < 28) continue;

        let diff = 0;
        for (let k = 0; k < 64; k += 1) {
          diff += Math.abs(a.vals[k]! - b.vals[k]!);
        }
        const mae = diff / 64;
        if (mae <= 1.8) {
          rawPairs.push({
            sourceX: a.x,
            sourceY: a.y,
            targetX: b.x,
            targetY: b.y,
            size: patchSize,
            distancePx: Math.round(dist)
          });
        }
      }
    }
  }

  // Deduplicate spatially adjacent clone pairs (keep representative non-overlapping matches)
  const deduped: ClonePair[] = [];
  for (const pair of rawPairs) {
    const overlaps = deduped.some(
      (existing) =>
        Math.abs(existing.sourceX - pair.sourceX) < 16 &&
        Math.abs(existing.sourceY - pair.sourceY) < 16 &&
        Math.abs(existing.targetX - pair.targetX) < 16 &&
        Math.abs(existing.targetY - pair.targetY) < 16
    );
    if (!overlaps) {
      deduped.push(pair);
      if (deduped.length >= 12) break;
    }
  }

  return deduped;
}

/**
 * Runs pixel level DCT Q90 Error Level Analysis and quantized copy move clone
 * detection on an RGBA image buffer.
 */
export function runPixelForensics(
  width: number,
  height: number,
  rgba: Uint8Array
): PixelForensicsReport {
  if (width < 8 || height < 8 || rgba.length < width * height * 4) {
    return {
      width,
      height,
      blocksAnalyzed: 0,
      medianBlockError: 0,
      maxBlockError: 0,
      p95BlockError: 0,
      outlierBlockCount: 0,
      suspiciousRegions: [],
      clonePairs: [],
      signals: []
    };
  }

  const luma = new Float32Array(width * height);
  for (let i = 0; i < width * height; i += 1) {
    const o = i * 4;
    luma[i] = 0.299 * rgba[o]! + 0.587 * rgba[o + 1]! + 0.114 * rgba[o + 2]!;
  }

  const cols = Math.floor(width / 8);
  const rows = Math.floor(height / 8);
  const blockErrors = new Float64Array(cols * rows);
  const sortedErrors: number[] = [];

  for (let r = 0; r < rows; r += 1) {
    for (let c = 0; c < cols; c += 1) {
      const err = blockDctElaError(luma, width, c * 8, r * 8);
      blockErrors[r * cols + c] = err;
      sortedErrors.push(err);
    }
  }

  sortedErrors.sort((a, b) => a - b);
  const n = sortedErrors.length;
  const medianBlockError = n > 0 ? sortedErrors[Math.floor(n * 0.5)]! : 0;
  const p95BlockError = n > 0 ? sortedErrors[Math.min(n - 1, Math.floor(n * 0.95))]! : 0;
  const maxBlockError = n > 0 ? sortedErrors[n - 1]! : 0;

  // Threshold dynamically anchored to image median ELA level
  const threshold = Math.max(medianBlockError * 2.5 + 1.25, 2.1);
  const isOutlier = new Uint8Array(cols * rows);
  let outlierBlockCount = 0;

  for (let i = 0; i < cols * rows; i += 1) {
    if (blockErrors[i]! >= threshold) {
      isOutlier[i] = 1;
      outlierBlockCount += 1;
    }
  }

  // Group connected outlier blocks into bounding boxes via 8-neighbor BFS
  const visited = new Uint8Array(cols * rows);
  const regions: BoundingBox[] = [];

  for (let r = 0; r < rows; r += 1) {
    for (let c = 0; c < cols; c += 1) {
      const idx = r * cols + c;
      if (!isOutlier[idx] || visited[idx]) continue;

      const queue: Array<[number, number]> = [[r, c]];
      let qHead = 0;
      visited[idx] = 1;
      let minR = r;
      let maxR = r;
      let minC = c;
      let maxC = c;
      let peakErr = blockErrors[idx]!;
      let count = 0;

      while (qHead < queue.length) {
        const [cr, cc] = queue[qHead]!;
        qHead += 1;
        count += 1;
        const e = blockErrors[cr * cols + cc]!;
        if (e > peakErr) peakErr = e;
        if (cr < minR) minR = cr;
        if (cr > maxR) maxR = cr;
        if (cc < minC) minC = cc;
        if (cc > maxC) maxC = cc;

        for (let dr = -1; dr <= 1; dr += 1) {
          for (let dc = -1; dc <= 1; dc += 1) {
            if (dr === 0 && dc === 0) continue;
            const nr = cr + dr;
            const nc = cc + dc;
            if (nr < 0 || nr >= rows || nc < 0 || nc >= cols) continue;
            const nIdx = nr * cols + nc;
            if (isOutlier[nIdx] && !visited[nIdx]) {
              visited[nIdx] = 1;
              queue.push([nr, nc]);
            }
          }
        }
      }

      if (count >= 2) {
        const ratio = medianBlockError > 0.05 ? peakErr / medianBlockError : peakErr;
        regions.push({
          x: minC * 8,
          y: minR * 8,
          width: (maxC - minC + 1) * 8,
          height: (maxR - minR + 1) * 8,
          score: Math.round(ratio * 100) / 100,
          label: `ELA hotspot (${count} blocks, peak ${peakErr.toFixed(2)})`
        });
      }
    }
  }

  regions.sort((a, b) => b.score - a.score);
  const suspiciousRegions = regions.slice(0, 8);
  const clonePairs = detectCopyMoveClones(luma, width, height);
  const signals: ForensicSignal[] = [];

  if (suspiciousRegions.length > 0) {
    const top = suspiciousRegions[0]!;
    const outlierRatio = n > 0 ? outlierBlockCount / n : 0;
    const isLocalized = outlierRatio < 0.35;
    if (isLocalized) {
      signals.push({
        severity: top.score >= 3.5 ? "high" : "medium",
        category: "pixel_ela",
        code: "pixel_ela_outlier_regions",
        title: "Localized Error Level Analysis anomaly detected",
        detail: `Found ${suspiciousRegions.length} localized compression anomaly region(s). Strongest region at (${top.x}, ${top.y}) ${top.width}x${top.height}px (${top.label}).`,
        region: top
      });
    }
  }

  if (clonePairs.length > 0) {
    const first = clonePairs[0]!;
    signals.push({
      severity: clonePairs.length >= 2 ? "high" : "medium",
      category: "clone_move",
      code: "copy_move_clone_detected",
      title: "Duplicated copy move pixel patch detected",
      detail: `Detected ${clonePairs.length} matching textured 16x16 patch pair(s) separated by at least 28px, starting with (${first.sourceX}, ${first.sourceY}) mirrored at (${first.targetX}, ${first.targetY}).`,
      region: {
        x: first.targetX,
        y: first.targetY,
        width: first.size,
        height: first.size,
        score: first.distancePx,
        label: "Copy move clone target"
      }
    });
  }

  return {
    width,
    height,
    blocksAnalyzed: n,
    medianBlockError: Math.round(medianBlockError * 1000) / 1000,
    maxBlockError: Math.round(maxBlockError * 1000) / 1000,
    p95BlockError: Math.round(p95BlockError * 1000) / 1000,
    outlierBlockCount,
    suspiciousRegions,
    clonePairs,
    signals
  };
}

/**
 * Decodes a PNG buffer in pure TypeScript and runs pixel level ELA + copy move analysis.
 */
export function inspectPngPixelForensics(bytes: Uint8Array): PixelForensicsReport | null {
  const decoded = decodePngRgba(bytes);
  if (!decoded) return null;
  return runPixelForensics(decoded.width, decoded.height, decoded.rgba);
}
