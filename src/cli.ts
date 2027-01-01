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
    "  prooflens text [file] [--stdin] [--clean] [--json] [--markdown] [--fail-on <notice|suspicious|tampered>]",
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

const VALID_FAIL_ON = new Set(["notice", "suspicious", "tampered", "tampered_or_synthetic"]);
const VALUE_FLAGS = new Set(["--html", "--fail-on"]);
const BOOLEAN_FLAGS = new Set([
  "--json",
  "--markdown",
  "--stdin",
  "--clean",
  "--help",
  "-h",
  "--version",
  "-v"
]);

interface ParsedCliArgs {
  command: string;
  positionals: string[];
  flags: Map<string, string | boolean>;
}

function parseCliArgs(argv: string[]): ParsedCliArgs {
  const flags = new Map<string, string | boolean>();
  const positionals: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg.startsWith("-")) {
      if (VALUE_FLAGS.has(arg)) {
        const val = argv[i + 1];
        if (!val || val.startsWith("-")) {
          throw new Error(`Flag ${arg} requires a value.`);
        }
        flags.set(arg, val);
        i += 1;
      } else if (BOOLEAN_FLAGS.has(arg)) {
        flags.set(arg, true);
      } else {
        throw new Error(`Unknown flag: ${arg}`);
      }
    } else {
      positionals.push(arg);
    }
  }

  return {
    command: positionals[0] ?? "",
    positionals: positionals.slice(1),
    flags
  };
}

function validateFailOn(raw: string | undefined): string | undefined {
  if (raw === undefined) return undefined;
  const normalized = raw.toLowerCase();
  if (!VALID_FAIL_ON.has(normalized)) {
    throw new Error(
      `Invalid --fail-on threshold "${raw}". Expected notice, suspicious, or tampered.`
    );
  }
  return normalized;
}

function shouldFail(report: UnifiedForensicReport, failOn: string | undefined): boolean {
  if (!failOn) return false;
  if (failOn === "notice") return VERDICT_RANK[report.verdict] >= 1;
  if (failOn === "suspicious") return VERDICT_RANK[report.verdict] >= 2;
  if (failOn === "tampered" || failOn === "tampered_or_synthetic") {
    return VERDICT_RANK[report.verdict] >= 3;
  }
  return false;
}

function readStdinSync(): string {
  return fs.readFileSync(0, "utf8");
}

function main(): void {
  const rawArgs = process.argv.slice(2);
  if (rawArgs.length === 0) {
    printHelp();
    return;
  }

  let parsed: ParsedCliArgs;
  let failOn: string | undefined;
  try {
    parsed = parseCliArgs(rawArgs);
    const rawFailOn = parsed.flags.get("--fail-on");
    failOn = validateFailOn(typeof rawFailOn === "string" ? rawFailOn : undefined);
  } catch (err) {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 2;
    return;
  }

  if (parsed.flags.has("--help") || parsed.flags.has("-h")) {
    printHelp();
    return;
  }
  if (parsed.flags.has("--version") || parsed.flags.has("-v")) {
    process.stdout.write(`${PROOFLENS_VERSION}\n`);
    return;
  }

  const cmd = parsed.command;
  if (!cmd) {
    printHelp();
    return;
  }

  const asJson = parsed.flags.has("--json");
  const asMarkdown = parsed.flags.has("--markdown");
  const rawHtml = parsed.flags.get("--html");
  const htmlOut = typeof rawHtml === "string" ? rawHtml : undefined;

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
    const target = parsed.positionals[0];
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
    const useStdin = parsed.flags.has("--stdin");
    const wantClean = parsed.flags.has("--clean");
    const fileArg = parsed.positionals[0];
    let inputText = "";
    let label = "stdin";

    if (useStdin || !fileArg) {
      if (!useStdin && process.stdin.isTTY) {
        process.stderr.write(
          "Error: prooflens text requires a file path, inline text, or piped stdin.\n"
        );
        process.exitCode = 2;
        return;
      }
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
