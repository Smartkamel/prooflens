import { describe, expect, test } from "bun:test";
import { buildDemoAiJpeg, buildDemoReceiptPng } from "../src/demo.js";
import { detectImageFormat, inspectImageProvenance } from "../src/provenance.js";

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

  test("detects WebP container with embedded XMP AI marker", () => {
    const xmp = Buffer.from("Made with Google AI trainedAlgorithmicMedia", "utf8");
    const chunkLen = xmp.length;
    const paddedLen = chunkLen + (chunkLen % 2);
    const total = 12 + 8 + paddedLen;
    const buf = Buffer.alloc(total);
    buf.write("RIFF", 0, "ascii");
    buf.writeUInt32LE(total - 8, 4);
    buf.write("WEBP", 8, "ascii");
    buf.write("XMP ", 12, "ascii");
    buf.writeUInt32LE(chunkLen, 16);
    xmp.copy(buf, 20);

    const rep = inspectImageProvenance(new Uint8Array(buf));
    expect(rep.format).toBe("webp");
    expect(rep.hasXmp).toBe(true);
    expect(rep.aiIndicators.length).toBeGreaterThanOrEqual(2);
  });
});
