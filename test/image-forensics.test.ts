import { describe, expect, test } from "bun:test";
import { buildDemoReceiptPng } from "../src/demo.js";
import {
  decodePngRgba,
  encodePngRgba,
  inspectPngPixelForensics,
  runPixelForensics
} from "../src/image-forensics.js";

describe("pixel level ELA and copy move forensics", () => {
  test("pure TypeScript PNG encoder and decoder round trip exact RGBA bytes", () => {
    const width = 32;
    const height = 24;
    const rgba = new Uint8Array(width * height * 4);
    for (let i = 0; i < width * height; i += 1) {
      rgba[i * 4] = (i * 7) & 0xff;
      rgba[i * 4 + 1] = (i * 13) & 0xff;
      rgba[i * 4 + 2] = (i * 19) & 0xff;
      rgba[i * 4 + 3] = 255;
    }

    const encoded = encodePngRgba(width, height, rgba);
    const decoded = decodePngRgba(encoded);
    expect(decoded).not.toBeNull();
    expect(decoded!.width).toBe(width);
    expect(decoded!.height).toBe(height);
    expect(Buffer.compare(Buffer.from(decoded!.rgba), Buffer.from(rgba))).toBe(0);
  });

  test("detects both localized ELA hotspot and copy move clone in altered demo receipt", () => {
    const png = buildDemoReceiptPng();
    const report = inspectPngPixelForensics(png);
    expect(report).not.toBeNull();
    expect(report!.width).toBe(320);
    expect(report!.height).toBe(200);
    expect(report!.suspiciousRegions.length).toBeGreaterThanOrEqual(1);
    expect(report!.clonePairs.length).toBeGreaterThanOrEqual(1);
    expect(report!.signals.some((s) => s.code === "pixel_ela_outlier_regions")).toBe(true);
    expect(report!.signals.some((s) => s.code === "copy_move_clone_detected")).toBe(true);

    // Confirm the localized ELA hotspot captures the spliced patch near (184, 56)
    const splicedHit = report!.suspiciousRegions.some(
      (r) => r.x <= 200 && r.x + r.width >= 184 && r.y <= 72 && r.y + r.height >= 56
    );
    expect(splicedHit).toBe(true);
  });

  test("clean smooth gradient PNG triggers zero ELA anomalies and zero clone pairs", () => {
    const width = 160;
    const height = 120;
    const rgba = new Uint8Array(width * height * 4);
    for (let y = 0; y < height; y += 1) {
      for (let x = 0; x < width; x += 1) {
        const o = (y * width + x) * 4;
        rgba[o] = 200 + Math.floor((x / width) * 30);
        rgba[o + 1] = 210 + Math.floor((y / height) * 20);
        rgba[o + 2] = 225;
        rgba[o + 3] = 255;
      }
    }

    const report = runPixelForensics(width, height, rgba);
    expect(report.suspiciousRegions.length).toBe(0);
    expect(report.clonePairs.length).toBe(0);
    expect(report.signals.length).toBe(0);
  });
});
