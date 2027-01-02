import crypto from "node:crypto";
import zlib from "node:zlib";
import type {
  ExifSummary,
  ForensicSignal,
  ImageProvenanceReport,
  QuantizationInfo,
  StripMetadataResult
} from "./types.js";

// Standard IJG Annex K luminance quantization table (Q=50 baseline, row-major)
const IJG_LUMA_BASE = [
  16, 11, 10, 16, 24, 40, 51, 61,
  12, 12, 14, 19, 26, 58, 60, 55,
  14, 13, 16, 24, 40, 57, 69, 56,
  14, 17, 22, 29, 51, 87, 80, 62,
  18, 22, 37, 56, 68, 109, 103, 77,
  24, 35, 55, 64, 81, 104, 113, 92,
  49, 64, 78, 87, 103, 121, 120, 101,
  72, 92, 95, 98, 112, 100, 103, 99
];

// ITU-T T.81 JPEG DQT zig-zag scan order mapping zig-zag index -> row-major index
const JPEG_ZIGZAG = [
  0, 1, 8, 16, 9, 2, 3, 10,
  17, 24, 32, 25, 18, 11, 4, 5,
  12, 19, 26, 33, 40, 48, 41, 34,
  27, 20, 13, 6, 7, 14, 21, 28,
  35, 42, 49, 56, 57, 50, 43, 36,
  29, 22, 15, 23, 30, 37, 44, 51,
  58, 59, 52, 45, 38, 31, 39, 46,
  53, 60, 61, 54, 47, 55, 62, 63
];

const AI_SIGNATURE_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "IPTC trainedAlgorithmicMedia", regex: /trainedAlgorithmicMedia|compositeWithTrainedAlgorithmicMedia/i },
  { label: "C2PA Digital Source Type AI", regex: /c2pa\.ai_generated|c2pa\.ai_generative_training|digitalSourceType.*algorithmic/i },
  { label: "OpenAI / DALL-E / ChatGPT", regex: /\b(?:DALL[- ]?E|OpenAI|ChatGPT\s+Image|gpt-image-1)\b/i },
  { label: "Google SynthID / Imagen / Gemini", regex: /\b(?:Made with Google AI|Google\s+Imagen|SynthID|Credit:\s*Google\s*AI)\b/i },
  { label: "Adobe Firefly", regex: /\bAdobe\s+Firefly\b/i },
  { label: "Midjourney", regex: /\bMidjourney\b/i },
  { label: "Stable Diffusion / Automatic1111", regex: /(?:Negative prompt:|Steps:\s*\d+,\s*Sampler:|CFG scale:\s*[\d.]+)/i },
  { label: "ComfyUI Workflow Graph", regex: /"class_type"\s*:\s*"KSampler"|"comfyui"/i },
  { label: "Flux / Black Forest Labs", regex: /\b(?:FLUX\.1|Black Forest Labs)\b/i }
];

const EDITOR_SIGNATURE_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "Adobe Photoshop", regex: /\bAdobe\s+Photoshop(?!\s+Lightroom)\b/i },
  { label: "Canva", regex: /\bCanva\b/i },
  { label: "GIMP", regex: /\bGIMP\b/i },
  { label: "Figma", regex: /\bFigma\b/i },
  { label: "Photopea", regex: /\bPhotopea\b/i },
  { label: "Pixelmator / Affinity", regex: /\b(?:Pixelmator|Affinity\s+Photo)\b/i },
  { label: "Adobe Lightroom", regex: /\bAdobe\s+Photoshop\s+Lightroom\b/i },
  { label: "macOS Preview / Snipping", regex: /\b(?:Mac\s+OS\s+X\s+Quartz|Snipping\s+Tool|Greenshot|ShareX)\b/i }
];

export function detectImageFormat(bytes: Uint8Array): "jpeg" | "png" | "webp" | "unknown" {
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return "jpeg";
  }
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    return "png";
  }
  if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return "webp";
  }
  return "unknown";
}

function readU16(bytes: Uint8Array, offset: number, littleEndian: boolean): number {
  const b0 = bytes[offset] ?? 0;
  const b1 = bytes[offset + 1] ?? 0;
  return littleEndian ? b0 | (b1 << 8) : (b0 << 8) | b1;
}

function readU32(bytes: Uint8Array, offset: number, littleEndian: boolean): number {
  const b0 = bytes[offset] ?? 0;
  const b1 = bytes[offset + 1] ?? 0;
  const b2 = bytes[offset + 2] ?? 0;
  const b3 = bytes[offset + 3] ?? 0;
  return littleEndian
    ? (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0
    : ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3) >>> 0;
}

function readAscii(bytes: Uint8Array, start: number, length: number): string {
  const end = Math.min(bytes.length, start + length);
  let out = "";
  for (let i = start; i < end; i += 1) {
    const code = bytes[i] ?? 0;
    if (code === 0) break;
    out += String.fromCharCode(code);
  }
  return out.trim();
}

function readRational(bytes: Uint8Array, offset: number, littleEndian: boolean): number | null {
  if (offset + 8 > bytes.length) return null;
  const num = readU32(bytes, offset, littleEndian);
  const den = readU32(bytes, offset + 4, littleEndian);
  if (den === 0) return null;
  return num / den;
}

function parseTiffExif(tiffBytes: Uint8Array): ExifSummary {
  const summary: ExifSummary = {};
  if (tiffBytes.length < 8) return summary;

  const bo0 = tiffBytes[0];
  const bo1 = tiffBytes[1];
  const littleEndian = bo0 === 0x49 && bo1 === 0x49;
  const bigEndian = bo0 === 0x4d && bo1 === 0x4d;
  if (!littleEndian && !bigEndian) return summary;
  if (readU16(tiffBytes, 2, littleEndian) !== 42) return summary;

  const ifd0Offset = readU32(tiffBytes, 4, littleEndian);
  let exifIfdOffset = 0;
  let gpsIfdOffset = 0;

  const readIfdString = (count: number, valueFieldOffset: number): string => {
    if (count <= 0) return "";
    if (count <= 4) {
      return readAscii(tiffBytes, valueFieldOffset, count);
    }
    const ptr = readU32(tiffBytes, valueFieldOffset, littleEndian);
    if (ptr >= tiffBytes.length) return "";
    return readAscii(tiffBytes, ptr, count);
  };

  const walkIfd = (offset: number, mode: "ifd0" | "exif" | "gps"): void => {
    if (offset <= 0 || offset + 2 > tiffBytes.length) return;
    const entries = readU16(tiffBytes, offset, littleEndian);
    let gpsLatRef = "N";
    let gpsLonRef = "E";
    let gpsLat: number | undefined;
    let gpsLon: number | undefined;

    for (let i = 0; i < entries; i += 1) {
      const entryOff = offset + 2 + i * 12;
      if (entryOff + 12 > tiffBytes.length) break;
      const tag = readU16(tiffBytes, entryOff, littleEndian);
      const type = readU16(tiffBytes, entryOff + 2, littleEndian);
      const count = readU32(tiffBytes, entryOff + 4, littleEndian);
      const valOff = entryOff + 8;

      if (mode === "ifd0") {
        if (tag === 0x010f && type === 2) summary.make = readIfdString(count, valOff);
        else if (tag === 0x0110 && type === 2) summary.model = readIfdString(count, valOff);
        else if (tag === 0x0131 && type === 2) summary.software = readIfdString(count, valOff);
        else if (tag === 0x0132 && type === 2) summary.modifyDate = readIfdString(count, valOff);
        else if (tag === 0x013b && type === 2) summary.artist = readIfdString(count, valOff);
        else if (tag === 0x8769) exifIfdOffset = readU32(tiffBytes, valOff, littleEndian);
        else if (tag === 0x8825) gpsIfdOffset = readU32(tiffBytes, valOff, littleEndian);
      } else if (mode === "exif") {
        if (tag === 0x9003 && type === 2) summary.dateTimeOriginal = readIfdString(count, valOff);
      } else if (mode === "gps") {
        if (tag === 0x0001 && type === 2) gpsLatRef = readIfdString(count, valOff) || "N";
        else if (tag === 0x0003 && type === 2) gpsLonRef = readIfdString(count, valOff) || "E";
        else if ((tag === 0x0002 || tag === 0x0004) && type === 5 && count >= 3) {
          const ptr = readU32(tiffBytes, valOff, littleEndian);
          const d = readRational(tiffBytes, ptr, littleEndian);
          const m = readRational(tiffBytes, ptr + 8, littleEndian);
          const s = readRational(tiffBytes, ptr + 16, littleEndian);
          if (d !== null && m !== null && s !== null) {
            const deg = Math.round((d + m / 60 + s / 3600) * 1_000_000) / 1_000_000;
            if (tag === 0x0002) gpsLat = deg;
            else gpsLon = deg;
          }
        }
      }
    }

    if (mode === "gps") {
      if (gpsLat !== undefined) {
        summary.gpsLatitude = gpsLatRef.toUpperCase() === "S" ? -gpsLat : gpsLat;
      }
      if (gpsLon !== undefined) {
        summary.gpsLongitude = gpsLonRef.toUpperCase() === "W" ? -gpsLon : gpsLon;
      }
    }
  };

  walkIfd(ifd0Offset, "ifd0");
  if (exifIfdOffset > 0) walkIfd(exifIfdOffset, "exif");
  if (gpsIfdOffset > 0) walkIfd(gpsIfdOffset, "gps");
  return summary;
}

function estimateIjgQuality(table: number[]): { quality: number; exactStandard: boolean } {
  if (table.length < 64) return { quality: 85, exactStandard: false };
  let bestQ = 85;
  let bestDiff = Number.POSITIVE_INFINITY;

  for (let q = 1; q <= 100; q += 1) {
    const scale = q < 50 ? Math.floor(5000 / q) : 200 - q * 2;
    let diff = 0;
    for (let i = 0; i < 64; i += 1) {
      const baseVal = IJG_LUMA_BASE[JPEG_ZIGZAG[i]!]!;
      const expected = Math.max(1, Math.min(255, Math.floor((baseVal * scale + 50) / 100)));
      diff += Math.abs((table[i] ?? 0) - expected);
    }
    if (diff < bestDiff) {
      bestDiff = diff;
      bestQ = q;
    }
  }
  return { quality: bestQ, exactStandard: bestDiff <= 4 };
}

function extractC2paClaims(latinText: string): string[] {
  const claims = new Set<string>();
  const patterns = [
    /c2pa\.(?:created|edited|placed|cropped|resized|filtered|color_adjustments|ai_generated|converted)/gi,
    /claim_generator["']?\s*[:=]\s*["']?([^"'\r\n\x00]{3,60})/gi,
    /trainedAlgorithmicMedia|compositeWithTrainedAlgorithmicMedia|digitalCapture/gi
  ];
  for (const re of patterns) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(latinText)) !== null) {
      const val = (m[1] ?? m[0]).trim();
      if (val) claims.add(val);
      if (claims.size >= 12) break;
    }
  }
  return Array.from(claims);
}

export function inspectImageProvenance(bytes: Uint8Array): ImageProvenanceReport {
  const format = detectImageFormat(bytes);
  const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
  let width: number | null = null;
  let height: number | null = null;
  let hasExif = false;
  let hasXmp = false;
  let hasC2pa = false;
  let exif: ExifSummary = {};
  let quantization: QuantizationInfo | undefined;
  const textChunks: Array<{ key: string; preview: string }> = [];
  const textCorpus: string[] = [];

  if (format === "jpeg") {
    let pos = 2;
    let dqtCount = 0;
    let lumaTable: number[] | null = null;
    let subsampling: string | null = null;

    while (pos + 4 <= bytes.length) {
      if (bytes[pos] !== 0xff) {
        pos += 1;
        continue;
      }
      while (pos < bytes.length && bytes[pos] === 0xff) pos += 1;
      if (pos >= bytes.length) break;
      const marker = bytes[pos]!;
      pos += 1;
      if (marker === 0xd9 || marker === 0xda) break; // EOI or SOS
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
      if (pos + 2 > bytes.length) break;
      const segLen = readU16(bytes, pos, false);
      if (segLen < 2 || pos + segLen > bytes.length) break;
      const segData = bytes.subarray(pos + 2, pos + segLen);

      if (marker === 0xe1) {
        const header = readAscii(segData, 0, 35);
        if (header.startsWith("Exif") && segData.length > 6) {
          hasExif = true;
          exif = parseTiffExif(segData.subarray(6));
        } else if (
          header.includes("http://ns.adobe.com/xap/1.0/") ||
          header.includes("http://ns.adobe.com/xmp/extension/")
        ) {
          hasXmp = true;
          const nul = segData.indexOf(0);
          const xmpBytes = nul >= 0 ? segData.subarray(nul + 1) : segData;
          const xmpStr = Buffer.from(xmpBytes).toString("utf8");
          textCorpus.push(xmpStr);
        }
      } else if (marker === 0xeb) {
        // APP11 JUMBF (C2PA container in JPEG)
        const rawLatin = Buffer.from(segData).toString("latin1");
        if (rawLatin.includes("c2pa") || rawLatin.includes("jumb") || rawLatin.includes("jumd")) {
          hasC2pa = true;
          textCorpus.push(rawLatin);
        }
      } else if (marker === 0xed) {
        const rawLatin = Buffer.from(segData).toString("latin1");
        if (rawLatin.includes("Photoshop 3.0") || rawLatin.includes("8BIM")) {
          textCorpus.push("Adobe Photoshop 8BIM");
        }
      } else if (marker === 0xfe) {
        const comment = Buffer.from(segData).toString("utf8").trim();
        if (comment) {
          textChunks.push({ key: "JPEG_COM", preview: comment.slice(0, 180) });
          textCorpus.push(comment);
        }
      } else if (marker === 0xdb) {
        // DQT quantization tables
        let qPos = 0;
        while (qPos < segData.length) {
          const pqTq = segData[qPos]!;
          qPos += 1;
          const precision = pqTq >> 4;
          const tableId = pqTq & 0x0f;
          const elemBytes = precision === 0 ? 1 : 2;
          if (qPos + 64 * elemBytes > segData.length) break;
          dqtCount += 1;
          if (tableId === 0 && !lumaTable) {
            const tbl: number[] = [];
            for (let k = 0; k < 64; k += 1) {
              tbl.push(
                elemBytes === 1
                  ? (segData[qPos + k] ?? 1)
                  : readU16(segData, qPos + k * 2, false)
              );
            }
            lumaTable = tbl;
          }
          qPos += 64 * elemBytes;
        }
      } else if (marker === 0xc0 || marker === 0xc1 || marker === 0xc2) {
        if (segData.length >= 6) {
          height = readU16(segData, 1, false);
          width = readU16(segData, 3, false);
          const comps = segData[5] ?? 0;
          if (comps >= 3 && segData.length >= 9) {
            const samp = segData[7] ?? 0;
            const h = samp >> 4;
            const v = samp & 0x0f;
            if (h === 1 && v === 1) subsampling = "4:4:4";
            else if (h === 2 && v === 2) subsampling = "4:2:0";
            else if (h === 2 && v === 1) subsampling = "4:2:2";
            else subsampling = `${h}x${v}`;
          }
        }
      }

      pos += segLen;
    }

    if (dqtCount > 0) {
      const est = lumaTable ? estimateIjgQuality(lumaTable) : null;
      quantization = {
        tableCount: dqtCount,
        estimatedQuality: est ? est.quality : null,
        standardIjgMatch: est ? est.exactStandard : false,
        subsampling
      };
    }
  } else if (format === "png") {
    let pos = 8;
    while (pos + 12 <= bytes.length) {
      const len = readU32(bytes, pos, false);
      const type = readAscii(bytes, pos + 4, 4);
      const dataStart = pos + 8;
      const dataEnd = dataStart + len;
      if (dataEnd + 4 > bytes.length) break;
      const chunkData = bytes.subarray(dataStart, dataEnd);

      if (type === "IHDR" && chunkData.length >= 8) {
        width = readU32(chunkData, 0, false);
        height = readU32(chunkData, 4, false);
      } else if (type === "eXIf") {
        hasExif = true;
        exif = parseTiffExif(chunkData);
      } else if (type === "caBX" || type === "c2pa") {
        hasC2pa = true;
        textCorpus.push(Buffer.from(chunkData).toString("latin1"));
      } else if (type === "tEXt") {
        const nul = chunkData.indexOf(0);
        if (nul > 0) {
          const key = Buffer.from(chunkData.subarray(0, nul)).toString("latin1");
          const val = Buffer.from(chunkData.subarray(nul + 1)).toString("utf8");
          if (key.includes("XML:com.adobe.xmp")) hasXmp = true;
          textChunks.push({ key, preview: val.slice(0, 180) });
          textCorpus.push(`${key}: ${val}`);
        }
      } else if (type === "iTXt") {
        const nul = chunkData.indexOf(0);
        if (nul > 0 && nul + 3 <= chunkData.length) {
          const key = Buffer.from(chunkData.subarray(0, nul)).toString("latin1");
          const compFlag = chunkData[nul + 1] ?? 0;
          const compMethod = chunkData[nul + 2] ?? 0;
          const langEnd = chunkData.indexOf(0, nul + 3);
          const transEnd = langEnd >= 0 ? chunkData.indexOf(0, langEnd + 1) : -1;
          const textSlice =
            transEnd >= 0 ? chunkData.subarray(transEnd + 1) : chunkData.subarray(nul + 1);
          let val: string | null = null;
          if (compFlag === 1 && compMethod === 0 && transEnd >= 0) {
            try {
              val = zlib
                .inflateSync(textSlice, { maxOutputLength: 4 * 1024 * 1024 })
                .toString("utf8");
            } catch {
              val = null;
            }
          } else {
            val = Buffer.from(textSlice).toString("utf8");
          }
          if (val !== null) {
            if (key.includes("XML:com.adobe.xmp")) hasXmp = true;
            textChunks.push({ key, preview: val.replace(/\0/g, " ").trim().slice(0, 180) });
            textCorpus.push(`${key}: ${val}`);
          }
        }
      } else if (type === "zTXt") {
        const nul = chunkData.indexOf(0);
        if (nul > 0 && nul + 2 < chunkData.length) {
          const key = Buffer.from(chunkData.subarray(0, nul)).toString("latin1");
          try {
            const inflated = zlib
              .inflateSync(chunkData.subarray(nul + 2), { maxOutputLength: 4 * 1024 * 1024 })
              .toString("utf8");
            if (key.includes("XML:com.adobe.xmp")) hasXmp = true;
            textChunks.push({ key, preview: inflated.slice(0, 180) });
            textCorpus.push(`${key}: ${inflated}`);
          } catch {
            // Skip malformed compressed chunk
          }
        }
      } else if (type === "IEND") {
        break;
      }

      pos = dataEnd + 4;
    }
  } else if (format === "webp") {
    let pos = 12;
    while (pos + 8 <= bytes.length) {
      const fourcc = readAscii(bytes, pos, 4);
      const len = readU32(bytes, pos + 4, true);
      const dataStart = pos + 8;
      const dataEnd = Math.min(bytes.length, dataStart + len);
      const chunkData = bytes.subarray(dataStart, dataEnd);

      if (fourcc === "VP8X" && chunkData.length >= 10) {
        width = 1 + (chunkData[4]! | (chunkData[5]! << 8) | (chunkData[6]! << 16));
        height = 1 + (chunkData[7]! | (chunkData[8]! << 8) | (chunkData[9]! << 16));
      } else if (
        fourcc === "VP8 " &&
        width === null &&
        chunkData.length >= 10 &&
        chunkData[3] === 0x9d &&
        chunkData[4] === 0x01 &&
        chunkData[5] === 0x2a
      ) {
        width = readU16(chunkData, 6, true) & 0x3fff;
        height = readU16(chunkData, 8, true) & 0x3fff;
      } else if (fourcc === "VP8L" && width === null && chunkData.length >= 5 && chunkData[0] === 0x2f) {
        const bits = readU32(chunkData, 1, true);
        width = (bits & 0x3fff) + 1;
        height = ((bits >>> 14) & 0x3fff) + 1;
      } else if (fourcc === "EXIF") {
        hasExif = true;
        const startOff = readAscii(chunkData, 0, 4) === "Exif" ? 6 : 0;
        exif = parseTiffExif(chunkData.subarray(startOff));
      } else if (fourcc === "XMP" || fourcc === "XMP ") {
        hasXmp = true;
        textCorpus.push(Buffer.from(chunkData).toString("utf8"));
      } else if (fourcc === "C2PA" || fourcc === "JUMB") {
        hasC2pa = true;
        textCorpus.push(Buffer.from(chunkData).toString("latin1"));
      }
      pos = dataEnd + (len % 2);
    }
  }

  // Fallback raw scan for C2PA JUMBF strings inside embedded metadata
  const combinedCorpus = [
    ...textCorpus,
    exif.make ?? "",
    exif.model ?? "",
    exif.software ?? "",
    exif.artist ?? ""
  ].join("\n");

  if (!hasC2pa && /\bc2pa\.(?:created|edited|assertions|claim)\b/i.test(combinedCorpus)) {
    hasC2pa = true;
  }

  const c2paClaims = hasC2pa ? extractC2paClaims(combinedCorpus) : [];
  const aiIndicators: string[] = [];
  const editorIndicators: string[] = [];
  const cameraAuthenticHints: string[] = [];
  const signals: ForensicSignal[] = [];

  for (const rule of AI_SIGNATURE_PATTERNS) {
    if (rule.regex.test(combinedCorpus)) {
      aiIndicators.push(rule.label);
    }
  }

  for (const rule of EDITOR_SIGNATURE_PATTERNS) {
    if (rule.regex.test(combinedCorpus)) {
      editorIndicators.push(rule.label);
    }
  }

  if (exif.make || exif.model) {
    cameraAuthenticHints.push(`Camera hardware EXIF: ${[exif.make, exif.model].filter(Boolean).join(" ")}`);
  }
  if (exif.dateTimeOriginal) {
    cameraAuthenticHints.push(`Original capture timestamp: ${exif.dateTimeOriginal}`);
  }
  if (quantization?.subsampling === "4:2:0" && exif.make) {
    cameraAuthenticHints.push("4:2:0 chroma subsampling consistent with camera JPEG pipeline");
  }

  if (aiIndicators.length > 0) {
    signals.push({
      severity: "high",
      category: "provenance",
      code: "ai_generator_provenance",
      title: "AI generation signature detected in file metadata",
      detail: `Matched ${aiIndicators.length} AI provenance marker(s): ${aiIndicators.join(", ")}.`
    });
  }

  if (hasC2pa) {
    signals.push({
      severity: aiIndicators.length > 0 ? "medium" : "info",
      category: "provenance",
      code: "c2pa_manifest_present",
      title: "C2PA Content Credentials container present",
      detail:
        c2paClaims.length > 0
          ? `Detected C2PA manifest claims: ${c2paClaims.join(", ")}.`
          : "Detected JUMBF C2PA provenance box inside container."
    });
  }

  if (editorIndicators.length > 0) {
    signals.push({
      severity: "medium",
      category: "provenance",
      code: "editing_software_trace",
      title: "Image editing software trace found",
      detail: `File carries traces of ${editorIndicators.join(", ")}.`
    });
  }

  if (exif.dateTimeOriginal && exif.modifyDate && exif.dateTimeOriginal !== exif.modifyDate) {
    signals.push({
      severity: "medium",
      category: "metadata",
      code: "timestamp_mismatch",
      title: "Capture and modification timestamps differ",
      detail: `DateTimeOriginal (${exif.dateTimeOriginal}) differs from ModifyDate (${exif.modifyDate}), indicating post capture editing or resaving.`
    });
  }

  if (exif.gpsLatitude !== undefined && exif.gpsLongitude !== undefined) {
    signals.push({
      severity: "low",
      category: "metadata",
      code: "gps_location_embedded",
      title: "Exact GPS coordinates embedded in EXIF",
      detail: `Location (${exif.gpsLatitude}, ${exif.gpsLongitude}) is stored inside the image header.`
    });
  }

  if (quantization && !quantization.standardIjgMatch && quantization.estimatedQuality !== null) {
    signals.push({
      severity: "info",
      category: "provenance",
      code: "custom_quantization_table",
      title: "Non standard JPEG quantization table",
      detail: `Closest IJG quality is Q${quantization.estimatedQuality} (${quantization.subsampling ?? "unknown subsampling"}), typical of custom editor or mobile export pipelines.`
    });
  }

  return {
    format,
    width,
    height,
    byteLength: bytes.length,
    sha256,
    hasExif,
    hasXmp,
    hasC2pa,
    c2paClaims,
    aiIndicators,
    editorIndicators,
    cameraAuthenticHints,
    exif,
    ...(quantization ? { quantization } : {}),
    textChunks,
    signals
  };
}

/**
 * Losslessly strips EXIF, GPS, XMP, C2PA, Photoshop, and comment metadata
 * segments from JPEG, PNG, and WebP buffers without recompressing a single pixel.
 */
export function stripImageMetadata(bytes: Uint8Array): StripMetadataResult {
  const format = detectImageFormat(bytes);
  const removedSegments: string[] = [];

  if (format === "jpeg") {
    const kept: Uint8Array[] = [bytes.subarray(0, 2)]; // SOI
    let pos = 2;

    while (pos + 2 <= bytes.length) {
      if (bytes[pos] !== 0xff) {
        kept.push(bytes.subarray(pos));
        break;
      }
      const markerStart = pos;
      while (pos < bytes.length && bytes[pos] === 0xff) pos += 1;
      if (pos >= bytes.length) break;
      const marker = bytes[pos]!;
      pos += 1;

      if (marker === 0xda) {
        // Start of Scan through EOI: copy entropy coded image bytes untouched
        kept.push(bytes.subarray(markerStart));
        break;
      }
      if (marker === 0xd9) {
        kept.push(bytes.subarray(markerStart, pos));
        break;
      }
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
        kept.push(bytes.subarray(markerStart, pos));
        continue;
      }
      if (pos + 2 > bytes.length) break;
      const segLen = readU16(bytes, pos, false);
      const segEnd = pos + segLen;
      if (segLen < 2 || segEnd > bytes.length) {
        kept.push(bytes.subarray(markerStart));
        break;
      }

      const isStrippableApp =
        marker === 0xe1 || // APP1 EXIF / XMP
        (marker >= 0xe3 && marker <= 0xef) || // APP3..APP15 (C2PA APP11, Photoshop APP13, etc.)
        marker === 0xfe; // JPEG COM

      if (isStrippableApp) {
        const label =
          marker === 0xfe
            ? "JPEG_COM"
            : marker === 0xe1
              ? "APP1 (EXIF/XMP)"
              : marker === 0xeb
                ? "APP11 (C2PA/JUMBF)"
                : marker === 0xed
                  ? "APP13 (Photoshop/IPTC)"
                  : `APP${marker - 0xe0}`;
        removedSegments.push(label);
      } else {
        kept.push(bytes.subarray(markerStart, segEnd));
      }
      pos = segEnd;
    }

    const totalLen = kept.reduce((acc, part) => acc + part.length, 0);
    const out = new Uint8Array(totalLen);
    let off = 0;
    for (const part of kept) {
      out.set(part, off);
      off += part.length;
    }
    return {
      format,
      bytes: out,
      removedSegments,
      originalByteLength: bytes.length,
      cleanedByteLength: out.length
    };
  }

  if (format === "png") {
    const STRIP_PNG_CHUNKS = new Set(["eXIf", "tEXt", "zTXt", "iTXt", "caBX", "c2pa", "tIME"]);
    const kept: Uint8Array[] = [bytes.subarray(0, 8)];
    let pos = 8;

    while (pos + 12 <= bytes.length) {
      const len = readU32(bytes, pos, false);
      const type = readAscii(bytes, pos + 4, 4);
      const chunkEnd = pos + 12 + len;
      if (chunkEnd > bytes.length) break;

      if (STRIP_PNG_CHUNKS.has(type)) {
        removedSegments.push(`PNG ${type}`);
      } else {
        kept.push(bytes.subarray(pos, chunkEnd));
      }
      pos = chunkEnd;
      if (type === "IEND") break;
    }

    const totalLen = kept.reduce((acc, part) => acc + part.length, 0);
    const out = new Uint8Array(totalLen);
    let off = 0;
    for (const part of kept) {
      out.set(part, off);
      off += part.length;
    }
    return {
      format,
      bytes: out,
      removedSegments,
      originalByteLength: bytes.length,
      cleanedByteLength: out.length
    };
  }

  if (format === "webp") {
    const STRIP_WEBP_CHUNKS = new Set(["EXIF", "XMP", "XMP ", "C2PA", "JUMB"]);
    const chunks: Uint8Array[] = [];
    let pos = 12;

    while (pos + 8 <= bytes.length) {
      const fourcc = readAscii(bytes, pos, 4);
      const len = readU32(bytes, pos + 4, true);
      const paddedEnd = Math.min(bytes.length, pos + 8 + len + (len % 2));
      if (STRIP_WEBP_CHUNKS.has(fourcc)) {
        removedSegments.push(`WebP ${fourcc.trim()}`);
      } else {
        const copy = new Uint8Array(bytes.subarray(pos, paddedEnd));
        // Clear EXIF (bit 3) and XMP (bit 2) presence flags in VP8X header
        if (fourcc === "VP8X" && copy.length >= 12) {
          copy[8] = copy[8]! & ~0x0c;
        }
        chunks.push(copy);
      }
      pos = paddedEnd;
    }

    const bodyLen = chunks.reduce((acc, c) => acc + c.length, 0);
    const out = new Uint8Array(12 + bodyLen);
    out.set(bytes.subarray(0, 12), 0);
    const riffSize = 4 + bodyLen;
    out[4] = riffSize & 0xff;
    out[5] = (riffSize >>> 8) & 0xff;
    out[6] = (riffSize >>> 16) & 0xff;
    out[7] = (riffSize >>> 24) & 0xff;
    let off = 12;
    for (const c of chunks) {
      out.set(c, off);
      off += c.length;
    }
    return {
      format,
      bytes: out,
      removedSegments,
      originalByteLength: bytes.length,
      cleanedByteLength: out.length
    };
  }

  return {
    format,
    bytes: new Uint8Array(bytes),
    removedSegments,
    originalByteLength: bytes.length,
    cleanedByteLength: bytes.length
  };
}
