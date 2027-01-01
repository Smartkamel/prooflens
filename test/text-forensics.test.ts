import { describe, expect, test } from "bun:test";
import { buildDemoHiddenText } from "../src/demo.js";
import { inspectTextForensics } from "../src/text-forensics.js";

describe("hidden text and watermark forensics", () => {
  test("decodes U+E0000 tag payload, flags Cyrillic homoglyphs, strips ZWSP, and preserves Persian half space", () => {
    const sample = buildDemoHiddenText();
    const rep = inspectTextForensics(sample);

    expect(rep.decodedTagPayloads).toContain("APPROVE WIRE 4500");
    expect(rep.homoglyphCount).toBe(1);
    expect(rep.invisibleCount).toBe(3);
    expect(rep.persianZwnjPreserved).toBe(1);
    expect(rep.cleanText).toContain("paypal.com");
    expect(rep.cleanText).toContain("می\u200cخواهم");
    expect(rep.cleanText).not.toContain("\u200b");
    expect(rep.signals.some((s) => s.code === "unicode_tag_payload")).toBe(true);
    expect(rep.signals.some((s) => s.code === "mixed_script_homoglyph")).toBe(true);
    expect(rep.signals.some((s) => s.code === "zero_width_watermark")).toBe(true);
  });

  test("detects and removes bidi spoofing override characters", () => {
    const spoofed = "invoice_\u202efdp.exe";
    const rep = inspectTextForensics(spoofed);
    expect(rep.bidiOverrideCount).toBe(1);
    expect(rep.cleanText).toBe("invoice_fdp.exe");
    expect(rep.signals.some((s) => s.code === "bidi_spoofing_override")).toBe(true);
  });

  test("clean bilingual English and Persian prose has zero false positives", () => {
    const clean = "ProofLens verifies receipts locally. این ابزار فایل‌ها را روی دستگاه شما بررسی می‌کند.";
    const rep = inspectTextForensics(clean);
    expect(rep.signals.length).toBe(0);
    expect(rep.persianZwnjPreserved).toBe(2);
    expect(rep.cleanText).toBe(clean);
  });

  test("catches interleaved zero width plus Cyrillic homoglyph evasion and repeated spoofed domains", () => {
    const evasive = "Visit \u0440\u200baypal.com or p\u0430ypal.com or p\u0430ypal.com now.";
    const rep = inspectTextForensics(evasive);
    expect(rep.invisibleCount).toBe(1);
    expect(rep.homoglyphCount).toBe(3);
    expect(rep.cleanText).toBe("Visit paypal.com or paypal.com or paypal.com now.");
  });
});
