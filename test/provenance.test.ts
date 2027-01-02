import { describe, expect, test } from "bun:test";
import zlib from "node:zlib";
import { buildDemoAiJpeg, buildDemoReceiptPng } from "../src/demo.js";
import { detectImageFormat, inspectImageProvenance, stripImageMetadata } from "../src/provenance.js";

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

describe("image provenance parser", () => {
  test("extracts C2PA JUMBF and IPTC AI provenance from JPEG", () => {
    const jpg = buildDemoAiJpeg();
    expect(detectImageFormat(jpg)).toBe("jpeg");

    const rep = inspectImageProvenance(jpg);
    expect(rep.format).toBe("jpeg");
    expect(rep.width).toBe(512);
    expect(rep.height).toBe(512);
    expect(rep.hasXmp).toBe(true);
    expect(rep.hasC2pa).toBe(true);
    expect(rep.aiIndicators.some((m) => m.includes("trainedAlgorithmicMedia"))).toBe(true);
    expect(rep.aiIndicators.some((m) => m.includes("OpenAI"))).toBe(true);
    expect(rep.signals.some((s) => s.code === "ai_generator_provenance")).toBe(true);
    expect(rep.signals.some((s) => s.code === "c2pa_manifest_present")).toBe(true);
  });

  test("extracts PNG dimensions and editing software traces from tEXt chunks", () => {
    const png = buildDemoReceiptPng();
    expect(detectImageFormat(png)).toBe("png");

    const rep = inspectImageProvenance(png);
    expect(rep.format).toBe("png");
    expect(rep.width).toBe(320);
    expect(rep.height).toBe(200);
    expect(rep.editorIndicators).toContain("Adobe Photoshop");
    expect(rep.signals.some((s) => s.code === "editing_software_trace")).toBe(true);
  });

  test("detects WebP container with VP8X dimensions and embedded XMP AI marker", () => {
    const vp8x = Buffer.alloc(10);
    const wMinus1 = 800 - 1;
    const hMinus1 = 600 - 1;
    vp8x[4] = wMinus1 & 0xff;
    vp8x[5] = (wMinus1 >> 8) & 0xff;
    vp8x[6] = (wMinus1 >> 16) & 0xff;
    vp8x[7] = hMinus1 & 0xff;
    vp8x[8] = (hMinus1 >> 8) & 0xff;
    vp8x[9] = (hMinus1 >> 16) & 0xff;

    const xmp = Buffer.from("Made with Google AI trainedAlgorithmicMedia", "utf8");
    const paddedXmpLen = xmp.length + (xmp.length % 2);
    const total = 12 + (8 + vp8x.length) + (8 + paddedXmpLen);
    const buf = Buffer.alloc(total);
    buf.write("RIFF", 0, "ascii");
    buf.writeUInt32LE(total - 8, 4);
    buf.write("WEBP", 8, "ascii");
    buf.write("VP8X", 12, "ascii");
    buf.writeUInt32LE(vp8x.length, 16);
    vp8x.copy(buf, 20);
    const xmpOff = 20 + vp8x.length;
    buf.write("XMP ", xmpOff, "ascii");
    buf.writeUInt32LE(xmp.length, xmpOff + 4);
    xmp.copy(buf, xmpOff + 8);

    const rep = inspectImageProvenance(new Uint8Array(buf));
    expect(rep.format).toBe("webp");
    expect(rep.width).toBe(800);
    expect(rep.height).toBe(600);
    expect(rep.hasXmp).toBe(true);
    expect(rep.aiIndicators.length).toBeGreaterThanOrEqual(2);
  });

  test("recognizes standard zig zag IJG Q85 JPEG DQT table without false custom_quantization_table", () => {
    const q = 85;
    const scale = 200 - q * 2;
    const dqtPayload = Buffer.alloc(65);
    dqtPayload[0] = 0x00; // 8-bit precision, tableId 0
    for (let i = 0; i < 64; i += 1) {
      const base = IJG_LUMA_BASE[JPEG_ZIGZAG[i]!]!;
      dqtPayload[1 + i] = Math.max(1, Math.min(255, Math.floor((base * scale + 50) / 100)));
    }
    const dqtSeg = Buffer.alloc(4 + dqtPayload.length);
    dqtSeg[0] = 0xff;
    dqtSeg[1] = 0xdb;
    dqtSeg.writeUInt16BE(dqtPayload.length + 2, 2);
    dqtPayload.copy(dqtSeg, 4);

    const jpg = new Uint8Array(Buffer.concat([Buffer.from([0xff, 0xd8]), dqtSeg, Buffer.from([0xff, 0xd9])]));
    const rep = inspectImageProvenance(jpg);
    expect(rep.quantization?.estimatedQuality).toBe(85);
    expect(rep.quantization?.standardIjgMatch).toBe(true);
    expect(rep.signals.some((s) => s.code === "custom_quantization_table")).toBe(false);
  });

  test("inflates compressed PNG iTXt chunks and avoids Photoshop duplicate on Lightroom exports", () => {
    const xml = "Adobe Photoshop Lightroom Classic trainedAlgorithmicMedia";
    const compressed = zlib.deflateSync(Buffer.from(xml, "utf8"));
    const key = Buffer.from("XML:com.adobe.xmp", "latin1");
    const itxtData = Buffer.concat([key, Buffer.from([0, 1, 0, 0, 0]), compressed]);

    const chunk = (type: string, data: Buffer): Buffer => {
      const out = Buffer.alloc(12 + data.length);
      out.writeUInt32BE(data.length, 0);
      out.write(type, 4, "ascii");
      data.copy(out, 8);
      return out;
    };
    const ihdr = Buffer.alloc(13);
    ihdr.writeUInt32BE(16, 0);
    ihdr.writeUInt32BE(16, 4);
    ihdr[8] = 8;
    ihdr[9] = 6;

    const png = new Uint8Array(
      Buffer.concat([
        Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
        chunk("IHDR", ihdr),
        chunk("iTXt", itxtData),
        chunk("IEND", Buffer.alloc(0))
      ])
    );
    const rep = inspectImageProvenance(png);
    expect(rep.hasXmp).toBe(true);
    expect(rep.aiIndicators.some((m) => m.includes("trainedAlgorithmicMedia"))).toBe(true);
    expect(rep.editorIndicators).toEqual(["Adobe Lightroom"]);
  });

  test("losslessly strips metadata segments from JPEG, PNG, and WebP without altering image headers", () => {
    const aiJpg = buildDemoAiJpeg();
    const strippedJpg = stripImageMetadata(aiJpg);
    expect(strippedJpg.format).toBe("jpeg");
    expect(strippedJpg.removedSegments.length).toBe(2);
    const repJpg = inspectImageProvenance(strippedJpg.bytes);
    expect(repJpg.width).toBe(512);
    expect(repJpg.height).toBe(512);
    expect(repJpg.hasXmp).toBe(false);
    expect(repJpg.hasC2pa).toBe(false);
    expect(repJpg.aiIndicators.length).toBe(0);

    const receiptPng = buildDemoReceiptPng();
    const strippedPng = stripImageMetadata(receiptPng);
    expect(strippedPng.format).toBe("png");
    expect(strippedPng.removedSegments).toEqual(["PNG tEXt", "PNG tEXt"]);
    const repPng = inspectImageProvenance(strippedPng.bytes);
    expect(repPng.width).toBe(320);
    expect(repPng.height).toBe(200);
    expect(repPng.editorIndicators.length).toBe(0);
    expect(repPng.textChunks.length).toBe(0);

    const vp8x = Buffer.alloc(10);
    vp8x[0] = 0x0c; // EXIF + XMP flags set
    vp8x[4] = 99;
    vp8x[7] = 79;
    const xmp = Buffer.from("Made with Google AI", "utf8");
    const paddedXmp = xmp.length + (xmp.length % 2);
    const total = 12 + (8 + vp8x.length) + (8 + paddedXmp);
    const webp = Buffer.alloc(total);
    webp.write("RIFF", 0, "ascii");
    webp.writeUInt32LE(total - 8, 4);
    webp.write("WEBP", 8, "ascii");
    webp.write("VP8X", 12, "ascii");
    webp.writeUInt32LE(vp8x.length, 16);
    vp8x.copy(webp, 20);
    webp.write("XMP ", 30, "ascii");
    webp.writeUInt32LE(xmp.length, 34);
    xmp.copy(webp, 38);

    const strippedWebp = stripImageMetadata(new Uint8Array(webp));
    expect(strippedWebp.format).toBe("webp");
    expect(strippedWebp.removedSegments).toEqual(["WebP XMP"]);
    const repWebp = inspectImageProvenance(strippedWebp.bytes);
    expect(repWebp.width).toBe(100);
    expect(repWebp.height).toBe(80);
    expect(repWebp.hasXmp).toBe(false);
    expect(strippedWebp.bytes[20]! & 0x0c).toBe(0);
  });
});
