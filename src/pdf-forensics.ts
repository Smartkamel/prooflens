import crypto from "node:crypto";
import zlib from "node:zlib";
import type { ForensicSignal, PdfForensicsReport, PdfHiddenTextHit } from "./types.js";

function unescapePdfString(raw: string): string {
  return raw
    .replace(/\\n/g, "\n")
    .replace(/\\r/g, "\r")
    .replace(/\\t/g, "\t")
    .replace(/\\\(/g, "(")
    .replace(/\\\)/g, ")")
    .replace(/\\\\/g, "\\");
}

function extractTextOperators(slice: string): string {
  const parts: string[] = [];
  const tjSingle = /\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj/g;
  let m: RegExpExecArray | null;
  while ((m = tjSingle.exec(slice)) !== null) {
    parts.push(unescapePdfString(m[1] ?? ""));
  }
  const tjArray = /\[([^\]]+)\]\s*TJ/g;
  while ((m = tjArray.exec(slice)) !== null) {
    const inner = m[1] ?? "";
    const strRe = /\(([^()\\]*(?:\\.[^()\\]*)*)\)/g;
    let sm: RegExpExecArray | null;
    while ((sm = strRe.exec(inner)) !== null) {
      parts.push(unescapePdfString(sm[1] ?? ""));
    }
  }
  return parts.join("").replace(/\s+/g, " ").trim();
}

function maskPdfStringLiterals(slice: string): string {
  let out = "";
  let depth = 0;
  let escaped = false;
  for (let i = 0; i < slice.length; i += 1) {
    const ch = slice[i]!;
    if (depth > 0) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === "(") {
        depth += 1;
      } else if (ch === ")") {
        depth -= 1;
      }
      out += " ";
    } else if (ch === "(") {
      depth = 1;
      out += " ";
    } else {
      out += ch;
    }
  }
  return out;
}

function scanPdfContentStream(
  content: string,
  streamIndex: number,
  hits: PdfHiddenTextHit[]
): void {
  // 1. Detect white-on-white or near-white fill color (RGB >= 0.96, Gray >= 0.96, or CMYK <= 0.04)
  const whiteColorRe =
    /(?:^|[\s\r\n])(?:(?:0?\.9[6-9]\d*|1(?:\.0+)?)\s+(?:0?\.9[6-9]\d*|1(?:\.0+)?)\s+(?:0?\.9[6-9]\d*|1(?:\.0+)?)\s+rg|(?:0?\.9[6-9]\d*|1(?:\.0+)?)\s+g|(?:0(?:\.0[0-4]\d*)?)\s+(?:0(?:\.0[0-4]\d*)?)\s+(?:0(?:\.0[0-4]\d*)?)\s+(?:0(?:\.0[0-4]\d*)?)\s+k)(?=[\s\r\n])/g;
  let wm: RegExpExecArray | null;
  while ((wm = whiteColorRe.exec(content)) !== null) {
    const tail = content.slice(wm.index, wm.index + 2000);
    // Mask (...) PDF string literals so words like "grade g" or "401 k" inside text never trigger a color reset
    const maskedAfter = maskPdfStringLiterals(tail.slice(wm[0].length));
    const endColor = maskedAfter.search(/\b(?:rg|g|RG|G|k|K|sc|scn|SC|SCN)\b/);
    const segment = endColor >= 0 ? tail.slice(0, wm[0].length + endColor) : tail;
    const text = extractTextOperators(segment);
    if (text.length >= 4) {
      hits.push({
        kind: "white_on_white",
        streamIndex,
        preview: text.slice(0, 180)
      });
    }
  }

  // 2. Detect PDF invisible text rendering mode (`3 Tr`), stopping at next Tr reset or ET
  const trRe = /(?:^|[\s\r\n])3\s+Tr(?=[\s\r\n])/g;
  let tm: RegExpExecArray | null;
  while ((tm = trRe.exec(content)) !== null) {
    const tail = content.slice(tm.index, tm.index + 2000);
    const maskedAfter = maskPdfStringLiterals(tail.slice(tm[0].length));
    const endTr = maskedAfter.search(/(?:^|[\s\r\n])(?:[0124567]\s+Tr|ET)(?=$|[\s\r\n])/);
    const segment = endTr >= 0 ? tail.slice(0, tm[0].length + endTr) : tail;
    const text = extractTextOperators(segment);
    if (text.length >= 4) {
      hits.push({
        kind: "invisible_render_mode",
        streamIndex,
        preview: text.slice(0, 180)
      });
    }
  }

  // 3. Detect micro-font text (`Tf` size > 0 and <= 1.5pt), stopping at next Tf change or ET
  const tfRe = /\/[A-Za-z0-9_+.-]+\s+(0?\.\d+|1(?:\.[0-5]\d*)?)\s+Tf\b/g;
  let fm: RegExpExecArray | null;
  while ((fm = tfRe.exec(content)) !== null) {
    const size = Number.parseFloat(fm[1] ?? "0");
    if (size > 0 && size <= 1.5) {
      const tail = content.slice(fm.index, fm.index + 2000);
      const maskedAfter = maskPdfStringLiterals(tail.slice(fm[0].length));
      const endTf = maskedAfter.search(
        /(?:\/[A-Za-z0-9_+.-]+\s+[\d.]+\s+Tf\b|(?:^|[\s\r\n])ET(?=$|[\s\r\n]))/
      );
      const segment = endTf >= 0 ? tail.slice(0, fm[0].length + endTf) : tail;
      const text = extractTextOperators(segment);
      if (text.length >= 4) {
        hits.push({
          kind: "micro_font",
          streamIndex,
          preview: `[${size}pt] ${text.slice(0, 165)}`
        });
      }
    }
  }
}

export function isPdfBuffer(bytes: Uint8Array): boolean {
  if (bytes.length < 5) return false;
  return (
    bytes[0] === 0x25 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x44 &&
    bytes[3] === 0x46 &&
    bytes[4] === 0x2d
  );
}

/**
 * Inspects PDF binary structure for incremental save revisions (%%EOF ghost data),
 * metadata mismatches, leaked local filesystem paths, and hidden white-on-white /
 * micro-font / Tr=3 invisible text traps (including inside FlateDecode streams).
 */
export function inspectPdfForensics(bytes: Uint8Array): PdfForensicsReport {
  const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
  const latin = Buffer.from(bytes).toString("latin1");

  const verMatch = /^%PDF-(\d+\.\d+)/.exec(latin);
  const pdfVersion = verMatch ? verMatch[1]! : null;

  const eofMatches = latin.match(/%%EOF/g);
  const revisionCount = eofMatches ? eofMatches.length : 0;
  const hasXmp = latin.includes("<x:xmpmeta") || latin.includes("http://ns.adobe.com/xap/1.0/");

  // Extract /Info dictionary string fields
  const info: Record<string, string> = {};
  const infoKeys = ["Author", "Creator", "Producer", "Title", "Subject", "CreationDate", "ModDate"];
  for (const key of infoKeys) {
    const re = new RegExp(`/${key}\\s*\\(([^()\\\\]*(?:\\\\.[^()\\\\]*)*)\\)`);
    const m = re.exec(latin);
    if (m && m[1]) {
      info[key] = unescapePdfString(m[1]).trim();
    }
  }

  // Scan leaked local OS user paths in PDF metadata / annotations
  const leakedPaths = Array.from(
    new Set(
      (
        latin.match(/(?:[A-Z]:\\Users\\[^\s()<>\\/"']+|\/Users\/[^\s()<>/"']+|\/home\/[^\s()<>/"']+)/g) ??
        []
      ).slice(0, 10)
    )
  );

  // Extract and scan content streams (uncompressed and FlateDecode compressed)
  const hiddenTextHits: PdfHiddenTextHit[] = [];
  let streamsScanned = 0;

  let searchPos = 0;
  while (searchPos < latin.length && streamsScanned < 200) {
    const streamKw = latin.indexOf("stream", searchPos);
    if (streamKw === -1) break;
    // Reject substrings inside "endstream" or ordinary words like "downstream"
    if (streamKw > 0 && !/[\s>\]]/.test(latin[streamKw - 1]!)) {
      searchPos = streamKw + 6;
      continue;
    }
    // Verify preceding dictionary window
    const dictStart = Math.max(0, streamKw - 400);
    const dictSlice = latin.slice(dictStart, streamKw);
    let dataStart = streamKw + 6;
    if (latin[dataStart] === "\r" && latin[dataStart + 1] === "\n") dataStart += 2;
    else if (latin[dataStart] === "\n") dataStart += 1;
    else {
      searchPos = streamKw + 6;
      continue;
    }
    const endStream = latin.indexOf("endstream", dataStart);
    if (endStream === -1) break;
    searchPos = endStream + 9;

    // Trim trailing newline before endstream
    let dataEnd = endStream;
    if (dataEnd > dataStart && bytes[dataEnd - 1] === 0x0a) dataEnd -= 1;
    if (dataEnd > dataStart && bytes[dataEnd - 1] === 0x0d) dataEnd -= 1;
    if (dataEnd <= dataStart || dataEnd - dataStart > 2_000_000) continue;

    // Skip embedded raster image streams
    if (/\/Subtype\s*\/Image\b/.test(dictSlice)) continue;

    const rawSlice = bytes.subarray(dataStart, dataEnd);
    let decodedText: string | null = null;
    if (/\/FlateDecode\b/.test(dictSlice)) {
      try {
        decodedText = zlib
          .inflateSync(rawSlice, { maxOutputLength: 10 * 1024 * 1024 })
          .toString("latin1");
      } catch {
        try {
          decodedText = zlib
            .inflateRawSync(rawSlice, { maxOutputLength: 10 * 1024 * 1024 })
            .toString("latin1");
        } catch {
          decodedText = null;
        }
      }
    } else {
      decodedText = Buffer.from(rawSlice).toString("latin1");
    }

    if (decodedText !== null) {
      streamsScanned += 1;
      scanPdfContentStream(decodedText, streamsScanned, hiddenTextHits);
    }
  }

  const signals: ForensicSignal[] = [];

  if (hiddenTextHits.length > 0) {
    const whiteHits = hiddenTextHits.filter((h) => h.kind === "white_on_white");
    const microHits = hiddenTextHits.filter((h) => h.kind === "micro_font");
    const invHits = hiddenTextHits.filter((h) => h.kind === "invisible_render_mode");

    if (whiteHits.length > 0) {
      signals.push({
        severity: "high",
        category: "pdf_structure",
        code: "pdf_white_on_white_text",
        title: "Hidden white on white text detected inside PDF",
        detail: `Found ${whiteHits.length} near white text block(s): "${whiteHits[0]!.preview}"`
      });
    }
    if (microHits.length > 0) {
      signals.push({
        severity: "high",
        category: "pdf_structure",
        code: "pdf_micro_font_text",
        title: "Microscopic hidden font text detected inside PDF",
        detail: `Found ${microHits.length} sub 1.5pt text block(s): "${microHits[0]!.preview}"`
      });
    }
    if (invHits.length > 0) {
      signals.push({
        severity: "high",
        category: "pdf_structure",
        code: "pdf_invisible_render_mode",
        title: "Invisible PDF text rendering mode (3 Tr) detected",
        detail: `Found ${invHits.length} invisible text block(s): "${invHits[0]!.preview}"`
      });
    }
  }

  if (revisionCount > 1) {
    signals.push({
      severity: "medium",
      category: "pdf_structure",
      code: "pdf_incremental_revisions",
      title: "Multiple incremental PDF save revisions detected",
      detail: `File contains ${revisionCount} %%EOF markers; earlier unredacted text or altered numbers may still exist in prior revisions.`
    });
  }

  if (info["CreationDate"] && info["ModDate"] && info["CreationDate"] !== info["ModDate"]) {
    signals.push({
      severity: "medium",
      category: "metadata",
      code: "pdf_timestamp_mismatch",
      title: "PDF CreationDate and ModDate differ",
      detail: `Document was created ${info["CreationDate"]} and later modified ${info["ModDate"]}.`
    });
  }

  if (leakedPaths.length > 0) {
    signals.push({
      severity: "low",
      category: "metadata",
      code: "pdf_leaked_local_paths",
      title: "Local operating system user path embedded in PDF",
      detail: `Embedded path(s): ${leakedPaths.join(", ")}`
    });
  }

  return {
    byteLength: bytes.length,
    sha256,
    pdfVersion,
    revisionCount,
    hasXmp,
    info,
    leakedPaths,
    streamsScanned,
    hiddenTextHits,
    signals
  };
}
