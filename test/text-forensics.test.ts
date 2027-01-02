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

  test("preserves standard emoji presentation selectors and ZWJ sequences while still catching stego", () => {
    const normalEmojis = "Shipped cleanly \u2764\ufe0f \u26a0\ufe0f 1\ufe0f\u20e3 \ud83e\uddd1\u200d\ud83d\udcbb \ud83d\udc68\u200d\ud83d\udc69\u200d\ud83d\udc67\u200d\ud83d\udc66";
    const cleanRep = inspectTextForensics(normalEmojis);
    expect(cleanRep.signals.length).toBe(0);
    expect(cleanRep.variationSelectorCount).toBe(0);
    expect(cleanRep.invisibleCount).toBe(0);
    expect(cleanRep.cleanText).toBe(normalEmojis);

    const stego = "hello\ufe0f world\udb40\udd00\udb40\udd01 pay\u200dpal \u2764\ufe0f\ufe0f";
    const stegoRep = inspectTextForensics(stego);
    expect(stegoRep.variationSelectorCount).toBe(4);
    expect(stegoRep.invisibleCount).toBe(1);
    expect(stegoRep.cleanText).toBe("hello world paypal \u2764\ufe0f");
  });

  test("flags non breaking and narrow spaces near currency amounts at info severity and normalizes on clean", () => {
    const bankLine = "Wire amount: $4\u00a0500.00 (fee 1\u202f00 USD)";
    const rep = inspectTextForensics(bankLine);
    expect(rep.oddWhitespaceCount).toBe(2);
    expect(rep.signals.length).toBe(1);
    expect(rep.signals[0]!.severity).toBe("info");
    expect(rep.signals[0]!.code).toBe("odd_whitespace_near_numbers");
    expect(rep.cleanText).toBe("Wire amount: $4 500.00 (fee 1 00 USD)");
  });
});
