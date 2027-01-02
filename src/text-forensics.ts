import type { ForensicSignal, HiddenCharFinding, TextForensicsReport } from "./types.js";

const ZERO_WIDTH_NAMES: Record<number, string> = {
  0x00ad: "SOFT HYPHEN",
  0x034f: "COMBINING GRAPHEME JOINER",
  0x061c: "ARABIC LETTER MARK",
  0x180e: "MONGOLIAN VOWEL SEPARATOR",
  0x200b: "ZERO WIDTH SPACE",
  0x200c: "ZERO WIDTH NON-JOINER",
  0x200d: "ZERO WIDTH JOINER",
  0x2060: "WORD JOINER",
  0x2061: "FUNCTION APPLICATION",
  0x2062: "INVISIBLE TIMES",
  0x2063: "INVISIBLE SEPARATOR",
  0x2064: "INVISIBLE PLUS",
  0xfeff: "ZERO WIDTH NO-BREAK SPACE (BOM)"
};

const BIDI_OVERRIDE_NAMES: Record<number, string> = {
  0x200e: "LEFT-TO-RIGHT MARK",
  0x200f: "RIGHT-TO-LEFT MARK",
  0x202a: "LEFT-TO-RIGHT EMBEDDING",
  0x202b: "RIGHT-TO-LEFT EMBEDDING",
  0x202c: "POP DIRECTIONAL FORMATTING",
  0x202d: "LEFT-TO-RIGHT OVERRIDE",
  0x202e: "RIGHT-TO-LEFT OVERRIDE",
  0x2066: "LEFT-TO-RIGHT ISOLATE",
  0x2067: "RIGHT-TO-LEFT ISOLATE",
  0x2068: "FIRST STRONG ISOLATE",
  0x2069: "POP DIRECTIONAL ISOLATE"
};

// Confusable Cyrillic & Greek characters frequently used to spoof Latin tokens
const CONFUSABLE_MAP: Record<string, { latin: string; script: string }> = {
  "\u0430": { latin: "a", script: "Cyrillic" },
  "\u0435": { latin: "e", script: "Cyrillic" },
  "\u043e": { latin: "o", script: "Cyrillic" },
  "\u0440": { latin: "p", script: "Cyrillic" },
  "\u0441": { latin: "c", script: "Cyrillic" },
  "\u0443": { latin: "y", script: "Cyrillic" },
  "\u0445": { latin: "x", script: "Cyrillic" },
  "\u0456": { latin: "i", script: "Cyrillic" },
  "\u0455": { latin: "s", script: "Cyrillic" },
  "\u0410": { latin: "A", script: "Cyrillic" },
  "\u0412": { latin: "B", script: "Cyrillic" },
  "\u0415": { latin: "E", script: "Cyrillic" },
  "\u041a": { latin: "K", script: "Cyrillic" },
  "\u041c": { latin: "M", script: "Cyrillic" },
  "\u041d": { latin: "H", script: "Cyrillic" },
  "\u041e": { latin: "O", script: "Cyrillic" },
  "\u0420": { latin: "P", script: "Cyrillic" },
  "\u0421": { latin: "C", script: "Cyrillic" },
  "\u0422": { latin: "T", script: "Cyrillic" },
  "\u0425": { latin: "X", script: "Cyrillic" },
  "\u03b1": { latin: "a", script: "Greek" },
  "\u03bf": { latin: "o", script: "Greek" },
  "\u03c1": { latin: "p", script: "Greek" },
  "\u0391": { latin: "A", script: "Greek" },
  "\u0392": { latin: "B", script: "Greek" },
  "\u0395": { latin: "E", script: "Greek" },
  "\u039f": { latin: "O", script: "Greek" }
};

const ODD_WHITESPACE_NAMES: Record<number, string> = {
  0x00a0: "NO-BREAK SPACE (NBSP)",
  0x2007: "FIGURE SPACE",
  0x202f: "NARROW NO-BREAK SPACE (NNBSP)"
};

function isDigitOrCurrency(cp: number): boolean {
  return (
    (cp >= 0x30 && cp <= 0x39) ||
    cp === 0x24 || // $
    cp === 0x25 || // %
    cp === 0xa3 || // £
    cp === 0xa5 || // ¥
    cp === 0x20ac || // €
    cp === 0x20b9 // ₹
  );
}

function isArabicOrPersianLetter(cp: number): boolean {
  return (
    (cp >= 0x0600 && cp <= 0x06ff) ||
    (cp >= 0x0750 && cp <= 0x077f) ||
    (cp >= 0xfb50 && cp <= 0xfdff) ||
    (cp >= 0xfe70 && cp <= 0xfeff && cp !== 0xfeff)
  );
}

const EXTENDED_PICTOGRAPHIC_RE = /\p{Extended_Pictographic}/u;

function isEmojiPictographic(ch: string): boolean {
  return EXTENDED_PICTOGRAPHIC_RE.test(ch);
}

function isEmojiKeycapBase(cp: number): boolean {
  return (cp >= 0x30 && cp <= 0x39) || cp === 0x23 || cp === 0x2a;
}

function isEmojiZwjLeft(entry: { cp: number; ch: string } | undefined): boolean {
  if (!entry) return false;
  return (
    isEmojiPictographic(entry.ch) ||
    (entry.cp >= 0x1f3fb && entry.cp <= 0x1f3ff) ||
    entry.cp === 0xfe0f ||
    entry.cp === 0x20e3
  );
}

function isEmojiZwjRight(entry: { cp: number; ch: string } | undefined): boolean {
  if (!entry) return false;
  return isEmojiPictographic(entry.ch);
}

function formatCodePoint(cp: number): string {
  return `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
}

function snippetAround(str: string, index: number): string {
  const start = Math.max(0, index - 12);
  const end = Math.min(str.length, index + 14);
  return str.slice(start, end).replace(/\r?\n/g, " ");
}

/**
 * Inspects text for invisible watermarks, zero width characters, Unicode Tag
 * hidden prompt injections (U+E0000..U+E007F), bidi spoofing overrides, variation
 * selector steganography, and mixed script homoglyphs.
 * Respects legitimate Persian/Arabic half space (U+200C) between Arabic/Persian letters.
 */
export function inspectTextForensics(input: string): TextForensicsReport {
  const findings: HiddenCharFinding[] = [];
  const decodedTagPayloads: string[] = [];
  let invisibleCount = 0;
  let persianZwnjPreserved = 0;
  let bidiOverrideCount = 0;
  let unicodeTagCount = 0;
  let variationSelectorCount = 0;
  let oddWhitespaceCount = 0;
  let cleanChars: string[] = [];

  let activeTagBuffer = "";
  const flushTagBuffer = (): void => {
    if (activeTagBuffer.length > 0) {
      decodedTagPayloads.push(activeTagBuffer);
      activeTagBuffer = "";
    }
  };

  let idx = 0;
  const codePoints: Array<{ cp: number; ch: string; offset: number }> = [];
  for (const ch of input) {
    const cp = ch.codePointAt(0) ?? 0;
    codePoints.push({ cp, ch, offset: idx });
    idx += ch.length;
  }

  for (let i = 0; i < codePoints.length; i += 1) {
    const cur = codePoints[i]!;
    const cp = cur.cp;

    // 1. Unicode Tag Block (U+E0000..U+E007F) invisible ASCII payload
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      unicodeTagCount += 1;
      const asciiCode = cp - 0xe0000;
      if (asciiCode >= 0x20 && asciiCode <= 0x7e) {
        activeTagBuffer += String.fromCharCode(asciiCode);
      }
      if (findings.length < 100) {
        findings.push({
          index: cur.offset,
          codePoint: formatCodePoint(cp),
          name: `TAG CHARACTER (${asciiCode >= 0x20 && asciiCode <= 0x7e ? String.fromCharCode(asciiCode) : "CTRL"})`,
          category: "unicode_tag",
          char: cur.ch,
          context: snippetAround(input, cur.offset)
        });
      }
      continue;
    }

    flushTagBuffer();

    // 2. Variation selectors (U+FE00..U+FE0F and U+E0100..U+E01EF)
    // Preserve legitimate single Emoji presentation U+FE0F following an emoji/keycap base
    if ((cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef)) {
      if (cp === 0xfe0f) {
        const prev = codePoints[i - 1];
        const next = codePoints[i + 1];
        const legitimateEmojiVs =
          prev !== undefined &&
          prev.cp !== 0xfe0f &&
          (isEmojiPictographic(prev.ch) || (isEmojiKeycapBase(prev.cp) && next?.cp === 0x20e3));
        if (legitimateEmojiVs) {
          cleanChars.push(cur.ch);
          continue;
        }
      }
      variationSelectorCount += 1;
      if (findings.length < 100) {
        findings.push({
          index: cur.offset,
          codePoint: formatCodePoint(cp),
          name: "VARIATION SELECTOR",
          category: "variation_selector",
          char: cur.ch,
          context: snippetAround(input, cur.offset)
        });
      }
      continue;
    }

    // 3. Bidi overrides / isolates
    if (cp in BIDI_OVERRIDE_NAMES) {
      bidiOverrideCount += 1;
      if (findings.length < 100) {
        findings.push({
          index: cur.offset,
          codePoint: formatCodePoint(cp),
          name: BIDI_OVERRIDE_NAMES[cp]!,
          category: "bidi_override",
          char: cur.ch,
          context: snippetAround(input, cur.offset)
        });
      }
      continue;
    }

    // 4. Zero-width & invisible format characters (script-aware for Persian U+200C and Emoji U+200D)
    if (cp in ZERO_WIDTH_NAMES) {
      if (cp === 0x200c) {
        const prevCp = codePoints[i - 1]?.cp ?? 0;
        const nextCp = codePoints[i + 1]?.cp ?? 0;
        if (isArabicOrPersianLetter(prevCp) && isArabicOrPersianLetter(nextCp)) {
          persianZwnjPreserved += 1;
          cleanChars.push(cur.ch);
          continue;
        }
      }
      if (cp === 0x200d && isEmojiZwjLeft(codePoints[i - 1]) && isEmojiZwjRight(codePoints[i + 1])) {
        cleanChars.push(cur.ch);
        continue;
      }
      invisibleCount += 1;
      if (findings.length < 100) {
        findings.push({
          index: cur.offset,
          codePoint: formatCodePoint(cp),
          name: ZERO_WIDTH_NAMES[cp]!,
          category: "zero_width",
          char: cur.ch,
          context: snippetAround(input, cur.offset)
        });
      }
      continue;
    }

    // 5. Odd Unicode whitespace (NBSP / NNBSP / Figure Space) near digits or currency symbols
    if (cp in ODD_WHITESPACE_NAMES) {
      const prevCp = codePoints[i - 1]?.cp ?? 0;
      const nextCp = codePoints[i + 1]?.cp ?? 0;
      if (isDigitOrCurrency(prevCp) || isDigitOrCurrency(nextCp)) {
        oddWhitespaceCount += 1;
        cleanChars.push(" ");
        continue;
      }
    }

    cleanChars.push(cur.ch);
  }
  flushTagBuffer();

  // 5. Mixed-script homoglyph detection on invisible-stripped text so interleaved
  // zero-width characters (e.g. "\u0440\u200baypal.com") cannot split tokens to evade detection,
  // and exact span slicing replaces every occurrence without substring collisions.
  const strippedText = cleanChars.join("");
  const homoglyphWords: Array<{ word: string; scripts: string[]; index: number }> = [];
  let homoglyphCount = 0;
  const wordRegex = /[\p{L}\p{N}_.-]+/gu;
  const cleanParts: string[] = [];
  let lastCleanIdx = 0;
  let wm: RegExpExecArray | null;

  while ((wm = wordRegex.exec(strippedText)) !== null) {
    const word = wm[0];
    const hasLatin = /[A-Za-z]/.test(word);
    if (!hasLatin) continue;

    const foundScripts = new Set<string>();
    let normalizedWord = "";
    for (const ch of word) {
      const conf = CONFUSABLE_MAP[ch];
      if (conf) {
        foundScripts.add(conf.script);
        homoglyphCount += 1;
        normalizedWord += conf.latin;
        if (findings.length < 100) {
          findings.push({
            index: wm.index,
            codePoint: formatCodePoint(ch.codePointAt(0) ?? 0),
            name: `${conf.script.toUpperCase()} LOOKALIKE FOR "${conf.latin}"`,
            category: "homoglyph",
            char: ch,
            context: word
          });
        }
      } else {
        normalizedWord += ch;
      }
    }

    if (foundScripts.size > 0) {
      homoglyphWords.push({
        word,
        scripts: ["Latin", ...Array.from(foundScripts)],
        index: wm.index
      });
      cleanParts.push(strippedText.slice(lastCleanIdx, wm.index));
      cleanParts.push(normalizedWord);
      lastCleanIdx = wm.index + word.length;
    }
  }
  cleanParts.push(strippedText.slice(lastCleanIdx));
  const cleanText = cleanParts.join("");

  const signals: ForensicSignal[] = [];

  if (unicodeTagCount > 0) {
    signals.push({
      severity: "high",
      category: "hidden_text",
      code: "unicode_tag_payload",
      title: "Hidden Unicode Tag steganography or prompt injection detected",
      detail: `Found ${unicodeTagCount} invisible U+E0000 tag character(s). Decoded hidden payload: "${decodedTagPayloads.join(" | ").slice(0, 180)}"`
    });
  }

  if (bidiOverrideCount > 0) {
    signals.push({
      severity: "high",
      category: "hidden_text",
      code: "bidi_spoofing_override",
      title: "Bidirectional text override characters detected",
      detail: `Found ${bidiOverrideCount} bidi control character(s) capable of reversing visual filename or code order.`
    });
  }

  if (homoglyphCount > 0) {
    signals.push({
      severity: "high",
      category: "hidden_text",
      code: "mixed_script_homoglyph",
      title: "Lookalike Cyrillic or Greek homoglyphs inside Latin words",
      detail: `Detected ${homoglyphCount} spoofed character(s) in ${homoglyphWords.length} word(s): ${homoglyphWords.slice(0, 5).map((w) => `"${w.word}"`).join(", ")}.`
    });
  }

  if (invisibleCount > 0) {
    signals.push({
      severity: invisibleCount >= 3 ? "medium" : "low",
      category: "hidden_text",
      code: "zero_width_watermark",
      title: "Invisible zero width watermark characters detected",
      detail: `Found ${invisibleCount} hidden zero width or formatting character(s) outside valid script orthography.`
    });
  }

  if (variationSelectorCount > 0) {
    signals.push({
      severity: variationSelectorCount >= 4 ? "medium" : "low",
      category: "hidden_text",
      code: "variation_selector_stego",
      title: "Unicode variation selector sequence detected",
      detail: `Found ${variationSelectorCount} variation selector code point(s) often used for invisible text watermarking.`
    });
  }

  if (oddWhitespaceCount > 0) {
    signals.push({
      severity: "info",
      category: "hidden_text",
      code: "odd_whitespace_near_numbers",
      title: "Non standard Unicode space characters found near numbers or amounts",
      detail: `Found ${oddWhitespaceCount} non breaking or figure space character(s) (U+00A0, U+202F, or U+2007) adjacent to digits or currency symbols; normalized to standard ASCII spaces during cleaning.`
    });
  }

  return {
    charLength: input.length,
    invisibleCount,
    persianZwnjPreserved,
    bidiOverrideCount,
    unicodeTagCount,
    decodedTagPayloads,
    variationSelectorCount,
    oddWhitespaceCount,
    homoglyphCount,
    homoglyphWords,
    findings,
    cleanText,
    signals
  };
}
