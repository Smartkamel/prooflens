#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { runDemoSuite } from "./demo.js";
import {
  formatReportHtml,
  formatReportMarkdown,
  formatReportTerminal,
  inspectFile,
  inspectText
} from "./inspect.js";
import { startMcpServer } from "./mcp.js";
import type { ForensicVerdict, UnifiedForensicReport } from "./types.js";
import { PROOFLENS_VERSION } from "./version.js";

function printHelp(): void {
  const help = [
    `ProofLens v${PROOFLENS_VERSION} (100% local media, PDF, and hidden text forensics)`,
    "",
    "Usage:",
    "  prooflens inspect <file> [--json] [--markdown] [--html <out.html>] [--fail-on <notice|suspicious|tampered>]",
    "  prooflens text [file] [--stdin] [--clean] [--json] [--markdown]",
    "  prooflens demo [--html <out.html>] [--json]",
    "  prooflens mcp",
    "  prooflens --version",
    ""
  ].join("\n");
  process.stdout.write(help);
}

const VERDICT_RANK: Record<ForensicVerdict, number> = {
  clean: 0,
  notice: 1,
  suspicious: 2,
  tampered_or_synthetic: 3
};

function shouldFail(report: UnifiedForensicReport, failOn: string | undefined): boolean {
  if (!failOn) return false;
  const normalized = failOn.toLowerCase();
  if (normalized === "notice") return VERDICT_RANK[report.verdict] >= 1;
  if (normalized === "suspicious") return VERDICT_RANK[report.verdict] >= 2;
  if (normalized === "tampered" || normalized === "tampered_or_synthetic") {
    return VERDICT_RANK[report.verdict] >= 3;
  }
  return false;
}

function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return undefined;
}

function readStdinSync(): string {
  return fs.readFileSync(0, "utf8");
}

function main(): void {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    printHelp();
    return;
  }
  if (args.includes("--version") || args.includes("-v")) {
    process.stdout.write(`${PROOFLENS_VERSION}\n`);
    return;
  }

  const cmd = args[0]!;
  const rest = args.slice(1);
  const asJson = rest.includes("--json");
  const asMarkdown = rest.includes("--markdown");
  const htmlOut = getFlagValue(rest, "--html");
  const failOn = getFlagValue(rest, "--fail-on");

  if (cmd === "mcp") {
    startMcpServer();
    return;
  }

  if (cmd === "demo") {
    const reports = runDemoSuite();
    if (htmlOut) {
      fs.writeFileSync(path.resolve(htmlOut), formatReportHtml(reports), "utf8");
    }
    if (asJson) {
      process.stdout.write(`${JSON.stringify(reports, null, 2)}\n`);
      return;
    }
    for (const rep of reports) {
      process.stdout.write(`${formatReportTerminal(rep)}\n\n`);
    }
    if (htmlOut) {
      process.stdout.write(`Wrote HTML dossier to ${path.resolve(htmlOut)}\n`);
    }
    return;
  }

  if (cmd === "inspect") {
    const target = rest.find((a) => !a.startsWith("--"));
    if (!target) {
      process.stderr.write("Error: prooflens inspect requires a file path.\n");
      process.exitCode = 2;
      return;
    }
    if (!fs.existsSync(target)) {
      process.stderr.write(`Error: file not found: ${target}\n`);
      process.exitCode = 2;
      return;
    }
    const report = inspectFile(target);
    if (htmlOut) {
      fs.writeFileSync(path.resolve(htmlOut), formatReportHtml(report), "utf8");
    }
    if (asJson) {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else if (asMarkdown) {
      process.stdout.write(`${formatReportMarkdown(report)}\n`);
    } else {
      process.stdout.write(`${formatReportTerminal(report)}\n`);
      if (htmlOut) {
        process.stdout.write(`\nWrote HTML dossier to ${path.resolve(htmlOut)}\n`);
      }
    }
    if (shouldFail(report, failOn)) {
      process.exitCode = 1;
    }
    return;
  }

  if (cmd === "text") {
    const useStdin = rest.includes("--stdin");
    const wantClean = rest.includes("--clean");
    const fileArg = rest.find((a) => !a.startsWith("--"));
    let inputText = "";
    let label = "stdin";

    if (useStdin || !fileArg) {
      inputText = readStdinSync();
    } else if (fs.existsSync(fileArg)) {
      inputText = fs.readFileSync(fileArg, "utf8");
      label = path.basename(fileArg);
    } else {
      inputText = fileArg;
      label = "inline-text";
    }

    const report = inspectText(inputText, label);
    if (wantClean) {
      process.stdout.write(report.textForensics?.cleanText ?? inputText);
      return;
    }
    if (asJson) {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else if (asMarkdown) {
      process.stdout.write(`${formatReportMarkdown(report)}\n`);
    } else {
      process.stdout.write(`${formatReportTerminal(report)}\n`);
    }
    if (shouldFail(report, failOn)) {
      process.exitCode = 1;
    }
    return;
  }

  process.stderr.write(`Unknown command: ${cmd}\n`);
  printHelp();
  process.exitCode = 2;
}

main();
