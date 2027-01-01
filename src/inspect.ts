import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { inspectPngPixelForensics } from "./image-forensics.js";
import { inspectPdfForensics, isPdfBuffer } from "./pdf-forensics.js";
import { detectImageFormat, inspectImageProvenance } from "./provenance.js";
import { inspectTextForensics } from "./text-forensics.js";
import type {
  ForensicSeverity,
  ForensicSignal,
  ForensicVerdict,
  MediaFormat,
  UnifiedForensicReport
} from "./types.js";
import { PROOFLENS_VERSION } from "./version.js";

function computeVerdict(signals: ForensicSignal[]): {
  counts: Record<ForensicSeverity, number>;
  riskScore: number;
  verdict: ForensicVerdict;
} {
  const counts: Record<ForensicSeverity, number> = {
    high: 0,
    medium: 0,
    low: 0,
    info: 0
  };
  for (const s of signals) {
    counts[s.severity] += 1;
  }

  const rawScore = counts.high * 36 + counts.medium * 16 + counts.low * 6;
  const riskScore = Math.min(100, rawScore);

  let verdict: ForensicVerdict = "clean";
  const hasCriticalCode = signals.some(
    (s) =>
      s.code === "ai_generator_provenance" ||
      s.code === "pdf_white_on_white_text" ||
      s.code === "pdf_micro_font_text" ||
      s.code === "pdf_invisible_render_mode" ||
      s.code === "unicode_tag_payload" ||
      s.code === "copy_move_clone_detected" ||
      s.code === "pixel_ela_outlier_regions"
  );

  if (riskScore >= 55 || counts.high >= 2 || (counts.high >= 1 && hasCriticalCode)) {
    verdict = "tampered_or_synthetic";
  } else if (riskScore >= 24 || counts.high >= 1) {
    verdict = "suspicious";
  } else if (riskScore >= 6 || counts.medium >= 1 || counts.low >= 1) {
    verdict = "notice";
  }

  return { counts, riskScore, verdict };
}

function isLikelyUtf8Text(bytes: Uint8Array): boolean {
  if (bytes.length === 0) return true;
  const sampleLen = Math.min(bytes.length, 4096);
  let nonText = 0;
  for (let i = 0; i < sampleLen; i += 1) {
    const b = bytes[i]!;
    if (b === 0) return false;
    if (b < 0x09 || (b > 0x0d && b < 0x20)) nonText += 1;
  }
  return nonText / sampleLen < 0.05;
}

/**
 * Inspects any raw buffer (JPEG, PNG, WebP, PDF, or UTF-8 text) using all
 * matching ProofLens forensic engines.
 */
export function inspectBuffer(bytes: Uint8Array, target = "buffer"): UnifiedForensicReport {
  const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
  const signals: ForensicSignal[] = [];

  if (isPdfBuffer(bytes)) {
    const pdfForensics = inspectPdfForensics(bytes);
    signals.push(...pdfForensics.signals);
    const { counts, riskScore, verdict } = computeVerdict(signals);
    return {
      prooflensVersion: PROOFLENS_VERSION,
      generatedAt: new Date().toISOString(),
      target,
      format: "pdf",
      sha256,
      byteLength: bytes.length,
      verdict,
      riskScore,
      counts,
      pdfForensics,
      signals
    };
  }

  const imgFmt = detectImageFormat(bytes);
  if (imgFmt !== "unknown") {
    const provenance = inspectImageProvenance(bytes);
    signals.push(...provenance.signals);
    const pixelForensics = imgFmt === "png" ? inspectPngPixelForensics(bytes) : null;
    if (pixelForensics) {
      signals.push(...pixelForensics.signals);
    }
    const { counts, riskScore, verdict } = computeVerdict(signals);
    return {
      prooflensVersion: PROOFLENS_VERSION,
      generatedAt: new Date().toISOString(),
      target,
      format: imgFmt,
      sha256,
      byteLength: bytes.length,
      verdict,
      riskScore,
      counts,
      provenance,
      ...(pixelForensics ? { pixelForensics } : {}),
      signals
    };
  }

  if (isLikelyUtf8Text(bytes)) {
    const text = Buffer.from(bytes).toString("utf8");
    const textForensics = inspectTextForensics(text);
    signals.push(...textForensics.signals);
    const { counts, riskScore, verdict } = computeVerdict(signals);
    return {
      prooflensVersion: PROOFLENS_VERSION,
      generatedAt: new Date().toISOString(),
      target,
      format: "text",
      sha256,
      byteLength: bytes.length,
      verdict,
      riskScore,
      counts,
      textForensics,
      signals
    };
  }

  const format: MediaFormat = "unknown";
  const { counts, riskScore, verdict } = computeVerdict(signals);
  return {
    prooflensVersion: PROOFLENS_VERSION,
    generatedAt: new Date().toISOString(),
    target,
    format,
    sha256,
    byteLength: bytes.length,
    verdict,
    riskScore,
    counts,
    signals
  };
}

/**
 * Inspects a local file from disk with zero network transmission.
 */
export function inspectFile(filePath: string): UnifiedForensicReport {
  const resolved = path.resolve(filePath);
  const bytes = fs.readFileSync(resolved);
  return inspectBuffer(new Uint8Array(bytes), path.basename(resolved));
}

/**
 * Inspects a UTF-8 string for invisible watermarks, tag payloads, bidi spoofing,
 * and mixed script homoglyphs.
 */
export function inspectText(input: string, target = "inline-text"): UnifiedForensicReport {
  const bytes = Buffer.from(input, "utf8");
  const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
  const textForensics = inspectTextForensics(input);
  const signals = [...textForensics.signals];
  const { counts, riskScore, verdict } = computeVerdict(signals);
  return {
    prooflensVersion: PROOFLENS_VERSION,
    generatedAt: new Date().toISOString(),
    target,
    format: "text",
    sha256,
    byteLength: bytes.length,
    verdict,
    riskScore,
    counts,
    textForensics,
    signals
  };
}

function verdictLabel(verdict: ForensicVerdict): string {
  if (verdict === "tampered_or_synthetic") return "TAMPERED OR SYNTHETIC";
  if (verdict === "suspicious") return "SUSPICIOUS";
  if (verdict === "notice") return "NOTICE";
  return "CLEAN";
}

export function formatReportTerminal(report: UnifiedForensicReport): string {
  const lines: string[] = [];
  lines.push(`ProofLens v${report.prooflensVersion} | Target: ${report.target}`);
  lines.push(
    `Format: ${report.format.toUpperCase()} | Size: ${report.byteLength} bytes | SHA256: ${report.sha256.slice(0, 16)}...`
  );
  lines.push(
    `Verdict: ${verdictLabel(report.verdict)} | Risk Score: ${report.riskScore}/100 | Findings: ${report.counts.high} high, ${report.counts.medium} medium, ${report.counts.low} low, ${report.counts.info} info`
  );

  if (report.signals.length === 0) {
    lines.push("No tampering, synthetic provenance, or hidden traps detected.");
  } else {
    lines.push("");
    for (const sig of report.signals) {
      lines.push(`[${sig.severity.toUpperCase()}] ${sig.title}`);
      lines.push(`  ${sig.detail}`);
    }
  }

  if (report.textForensics && report.textForensics.persianZwnjPreserved > 0) {
    lines.push(
      `Preserved ${report.textForensics.persianZwnjPreserved} legitimate Persian/Arabic half space character(s).`
    );
  }
  return lines.join("\n");
}

export function formatReportMarkdown(report: UnifiedForensicReport): string {
  const lines: string[] = [];
  lines.push(`## ProofLens Forensic Dossier: \`${report.target}\``);
  lines.push("");
  lines.push("| Field | Value |");
  lines.push("| :--- | :--- |");
  lines.push(`| Verdict | **${verdictLabel(report.verdict)}** (${report.riskScore}/100) |`);
  lines.push(`| Format | \`${report.format}\` |`);
  lines.push(`| Size | ${report.byteLength} bytes |`);
  lines.push(`| SHA256 | \`${report.sha256}\` |`);
  lines.push(
    `| Signals | ${report.counts.high} high, ${report.counts.medium} medium, ${report.counts.low} low, ${report.counts.info} info |`
  );
  lines.push("");

  if (report.signals.length === 0) {
    lines.push("No anomalies or hidden payloads detected.");
  } else {
    lines.push("### Findings");
    lines.push("");
    for (const sig of report.signals) {
      lines.push(`* **${sig.severity.toUpperCase()}** \`${sig.code}\`: ${sig.title}. ${sig.detail}`);
    }
  }
  return lines.join("\n");
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Renders one or more forensic reports into a standalone Daylight Neutral
 * Optical Light Table HTML dossier (zero external network assets).
 */
export function formatReportHtml(reports: UnifiedForensicReport | UnifiedForensicReport[]): string {
  const list = Array.isArray(reports) ? reports : [reports];

  const cards = list
    .map((r) => {
      const badgeClass =
        r.verdict === "tampered_or_synthetic"
          ? "badge-crimson"
          : r.verdict === "suspicious"
            ? "badge-amber"
            : r.verdict === "notice"
              ? "badge-sapphire"
              : "badge-emerald";

      const signalRows =
        r.signals.length === 0
          ? `<p class="clean-note">No tampering, AI provenance markers, or hidden traps detected.</p>`
          : r.signals
              .map(
                (s) => `
              <div class="signal-row sev-${escapeHtml(s.severity)}">
                <div class="signal-head">
                  <span class="sev-pill">${escapeHtml(s.severity.toUpperCase())}</span>
                  <strong>${escapeHtml(s.title)}</strong>
                  <code>${escapeHtml(s.code)}</code>
                </div>
                <p>${escapeHtml(s.detail)}</p>
              </div>`
              )
              .join("");

      const extraMeta: string[] = [];
      if (r.provenance) {
        if (r.provenance.width && r.provenance.height) {
          extraMeta.push(`Dimensions: ${r.provenance.width} x ${r.provenance.height}`);
        }
        if (r.provenance.hasC2pa) extraMeta.push("C2PA Container: Present");
        if (r.provenance.aiIndicators.length > 0) {
          extraMeta.push(`AI Markers: ${r.provenance.aiIndicators.join(", ")}`);
        }
      }
      if (r.pixelForensics) {
        extraMeta.push(
          `ELA Blocks: ${r.pixelForensics.blocksAnalyzed} (median ${r.pixelForensics.medianBlockError}, max ${r.pixelForensics.maxBlockError})`
        );
        extraMeta.push(`Clone Pairs: ${r.pixelForensics.clonePairs.length}`);
      }
      if (r.pdfForensics) {
        extraMeta.push(`PDF Version: ${r.pdfForensics.pdfVersion ?? "unknown"}`);
        extraMeta.push(`Revisions: ${r.pdfForensics.revisionCount}`);
        extraMeta.push(`Hidden Text Hits: ${r.pdfForensics.hiddenTextHits.length}`);
      }
      if (r.textForensics) {
        extraMeta.push(`Hidden Watermarks: ${r.textForensics.invisibleCount}`);
        extraMeta.push(`Tag Payloads: ${r.textForensics.decodedTagPayloads.length}`);
        extraMeta.push(`Homoglyphs: ${r.textForensics.homoglyphCount}`);
        if (r.textForensics.persianZwnjPreserved > 0) {
          extraMeta.push(`Persian Half Spaces Preserved: ${r.textForensics.persianZwnjPreserved}`);
        }
      }

      return `
      <section class="dossier-stage">
        <div class="stage-header">
          <div>
            <h2>${escapeHtml(r.target)}</h2>
            <div class="meta-strip">
              <span>Format: <strong>${escapeHtml(r.format.toUpperCase())}</strong></span>
              <span>Size: <strong>${r.byteLength.toLocaleString("en-US")} bytes</strong></span>
              <span>SHA256: <code>${escapeHtml(r.sha256.slice(0, 16))}</code></span>
            </div>
          </div>
          <div class="verdict-block">
            <span class="verdict-badge ${badgeClass}">${escapeHtml(verdictLabel(r.verdict))}</span>
            <span class="risk-score">Risk ${r.riskScore}/100</span>
          </div>
        </div>
        ${
          extraMeta.length > 0
            ? `<div class="spec-grid">${extraMeta
                .map((m) => `<div class="spec-item">${escapeHtml(m)}</div>`)
                .join("")}</div>`
            : ""
        }
        <div class="signals-list">${signalRows}</div>
      </section>`;
    })
    .join("");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ProofLens Forensic Dossier</title>
  <style>
    :root {
      --canvas: #ECEEF1;
      --stage: #FFFFFF;
      --ink: #171A1F;
      --muted: #4E5866;
      --hairline: #D4DAE3;
      --sapphire: #0F52BA;
      --crimson: #D92D20;
      --crimson-bg: #FEF3F2;
      --amber: #B54708;
      --amber-bg: #FFFAEB;
      --emerald: #067647;
      --emerald-bg: #ECFDF3;
      --sapphire-bg: #EFF6FF;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--canvas);
      color: var(--ink);
      font-family: "Inter", "Segoe UI", system-ui, sans-serif;
      line-height: 1.5;
      padding: 28px 20px 56px;
    }
    .wrap { max-width: 1020px; margin: 0 auto; }
    header.top {
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      border-bottom: 1px solid var(--hairline);
      padding-bottom: 14px;
      margin-bottom: 24px;
    }
    header.top h1 { margin: 0; font-size: 22px; font-weight: 700; letter-spacing: -0.02em; }
    header.top span { color: var(--muted); font-size: 13px; }
    .dossier-stage {
      background: var(--stage);
      border: 1px solid var(--hairline);
      border-radius: 10px;
      padding: 22px 24px;
      margin-bottom: 20px;
      box-shadow: 0 1px 2px rgba(23, 26, 31, 0.04);
    }
    .stage-header {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
      border-bottom: 1px solid var(--hairline);
      padding-bottom: 14px;
      margin-bottom: 14px;
    }
    .stage-header h2 { margin: 0 0 6px; font-size: 18px; font-weight: 650; }
    .meta-strip { display: flex; flex-wrap: wrap; gap: 14px; font-size: 13px; color: var(--muted); }
    .verdict-block { text-align: right; display: flex; flex-direction: column; align-items: flex-end; gap: 4px; }
    .verdict-badge {
      display: inline-block;
      padding: 4px 10px;
      border-radius: 6px;
      font-size: 12px;
      font-weight: 700;
      letter-spacing: 0.02em;
    }
    .badge-crimson { background: var(--crimson-bg); color: var(--crimson); border: 1px solid #FECDCA; }
    .badge-amber { background: var(--amber-bg); color: var(--amber); border: 1px solid #FEDF89; }
    .badge-sapphire { background: var(--sapphire-bg); color: var(--sapphire); border: 1px solid #BFDBFE; }
    .badge-emerald { background: var(--emerald-bg); color: var(--emerald); border: 1px solid #ABEFC6; }
    .risk-score { font-family: "JetBrains Mono", ui-monospace, monospace; font-size: 13px; color: var(--muted); }
    .spec-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 8px;
      margin-bottom: 16px;
    }
    .spec-item {
      background: #F6F8FA;
      border: 1px solid var(--hairline);
      border-radius: 6px;
      padding: 8px 10px;
      font-size: 12.5px;
      color: var(--ink);
    }
    .signal-row {
      border-left: 3px solid var(--hairline);
      padding: 10px 14px;
      margin-bottom: 10px;
      background: #FAFBFC;
      border-radius: 0 6px 6px 0;
    }
    .signal-row.sev-high { border-left-color: var(--crimson); background: var(--crimson-bg); }
    .signal-row.sev-medium { border-left-color: var(--amber); background: var(--amber-bg); }
    .signal-row.sev-low { border-left-color: var(--sapphire); background: var(--sapphire-bg); }
    .signal-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 4px; }
    .sev-pill {
      font-size: 11px;
      font-weight: 700;
      font-family: "JetBrains Mono", ui-monospace, monospace;
      padding: 2px 6px;
      border-radius: 4px;
      background: rgba(23, 26, 31, 0.08);
    }
    .signal-head code { font-size: 12px; color: var(--muted); }
    .signal-row p { margin: 0; font-size: 13.5px; color: var(--ink); }
    .clean-note { color: var(--emerald); font-weight: 600; margin: 6px 0 0; }
  </style>
</head>
<body>
  <div class="wrap">
    <header class="top">
      <h1>ProofLens Forensic Dossier</h1>
      <span>Generated locally with ProofLens v${escapeHtml(PROOFLENS_VERSION)} (zero file uploads)</span>
    </header>
    ${cards}
  </div>
</body>
</html>`;
}
