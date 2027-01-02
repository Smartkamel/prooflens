import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildDemoHiddenTrapPdf, buildDemoReceiptPng } from "../src/demo.js";
import { PROOFLENS_VERSION } from "../src/version.js";

const CLI_PATH = path.resolve(import.meta.dir, "..", "dist", "cli.js");

function runCli(args: string[], stdin?: string) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    input: stdin,
    encoding: "utf8"
  });
}

describe("CLI and stdio MCP server", () => {
  test("CLI version, demo JSON, and fail-on gate behave deterministically", () => {
    const ver = runCli(["--version"]);
    expect(ver.status).toBe(0);
    expect(ver.stdout.trim()).toBe(PROOFLENS_VERSION);

    const demo = runCli(["demo", "--json"]);
    expect(demo.status).toBe(0);
    const reports = JSON.parse(demo.stdout) as Array<{ target: string; verdict: string }>;
    expect(reports.length).toBe(4);
    expect(reports.every((r) => r.verdict === "tampered_or_synthetic")).toBe(true);

    const tmpPdf = path.join(os.tmpdir(), `prooflens-test-${Date.now()}.pdf`);
    fs.writeFileSync(tmpPdf, buildDemoHiddenTrapPdf());
    try {
      const inspectGate = runCli(["inspect", tmpPdf, "--fail-on", "suspicious", "--json"]);
      expect(inspectGate.status).toBe(1);
      const parsed = JSON.parse(inspectGate.stdout) as { format: string; verdict: string };
      expect(parsed.format).toBe("pdf");
      expect(parsed.verdict).toBe("tampered_or_synthetic");

      const flagsFirst = runCli(["inspect", "--fail-on", "suspicious", "--json", tmpPdf]);
      expect(flagsFirst.status).toBe(1);
      const parsedFirst = JSON.parse(flagsFirst.stdout) as { format: string; verdict: string };
      expect(parsedFirst.format).toBe("pdf");

      const badThreshold = runCli(["inspect", tmpPdf, "--fail-on", "bogus"]);
      expect(badThreshold.status).toBe(2);

      const unknownFlag = runCli(["inspect", tmpPdf, "--not-a-real-flag"]);
      expect(unknownFlag.status).toBe(2);

      const equalsSyntax = runCli(["inspect", "--fail-on=suspicious", "--json", "--", tmpPdf]);
      expect(equalsSyntax.status).toBe(1);
      expect((JSON.parse(equalsSyntax.stdout) as { format: string }).format).toBe("pdf");

      const dirTarget = runCli(["inspect", os.tmpdir()]);
      expect(dirTarget.status).toBe(2);
      expect(dirTarget.stderr).toContain("not a regular file");

      const cleanGate = runCli(["text", "--clean", "--fail-on=suspicious", "p\u0430ypal.com\u200b"]);
      expect(cleanGate.status).toBe(1);
      expect(cleanGate.stdout).toBe("paypal.com");

      const tmpPng = path.join(os.tmpdir(), `prooflens-strip-src-${Date.now()}.png`);
      const tmpOut = path.join(os.tmpdir(), `prooflens-strip-out-${Date.now()}.png`);
      fs.writeFileSync(tmpPng, buildDemoReceiptPng());
      try {
        const stripRes = runCli(["strip", tmpPng, "--out", tmpOut, "--json"]);
        expect(stripRes.status).toBe(0);
        const stripJson = JSON.parse(stripRes.stdout) as { removedSegments: string[]; format: string };
        expect(stripJson.format).toBe("png");
        expect(stripJson.removedSegments.length).toBe(2);
        expect(fs.existsSync(tmpOut)).toBe(true);
      } finally {
        if (fs.existsSync(tmpPng)) fs.unlinkSync(tmpPng);
        if (fs.existsSync(tmpOut)) fs.unlinkSync(tmpOut);
      }
    } finally {
      fs.unlinkSync(tmpPdf);
    }
  });

  test("stdio MCP server handles initialize, tools/list, and all 4 tools over NDJSON", () => {
    const tmpPdf = path.join(os.tmpdir(), `prooflens-mcp-${Date.now()}.pdf`);
    fs.writeFileSync(tmpPdf, buildDemoHiddenTrapPdf());
    const receiptB64 = Buffer.from(buildDemoReceiptPng()).toString("base64");

    const messages = [
      { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
      { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
      {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "clean_hidden_text",
          arguments: { text: "p\u0430ypal.com\u200b می‌خواهم" }
        }
      },
      {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "inspect_media_file",
          arguments: { contentBase64: receiptB64, filename: "receipt.png" }
        }
      },
      {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "inspect_pdf_file",
          arguments: { filePath: tmpPdf }
        }
      }
    ];

    try {
      const res = runCli(["mcp"], messages.map((m) => JSON.stringify(m)).join("\n") + "\n");
      expect(res.status).toBe(0);
      const lines = res.stdout
        .trim()
        .split(/\r?\n/)
        .map((l) => JSON.parse(l) as { id: number; result: Record<string, unknown> });

      expect(lines.length).toBe(5);
      const listResult = lines[1]!.result as {
        tools: Array<{ name: string; inputSchema: { additionalProperties?: boolean } }>;
      };
      expect(listResult.tools.length).toBe(4);
      for (const t of listResult.tools) {
        expect(t.inputSchema.additionalProperties).toBe(false);
      }

      const cleanPayload = JSON.parse(
        ((lines[2]!.result as { content: Array<{ text: string }> }).content[0]!.text)
      ) as { cleanText: string; persianZwnjPreserved: number };
      expect(cleanPayload.cleanText).toBe("paypal.com می‌خواهم");
      expect(cleanPayload.persianZwnjPreserved).toBe(1);

      const mediaPayload = JSON.parse(
        ((lines[3]!.result as { content: Array<{ text: string }> }).content[0]!.text)
      ) as { verdict: string };
      expect(mediaPayload.verdict).toBe("tampered_or_synthetic");

      const pdfPayload = JSON.parse(
        ((lines[4]!.result as { content: Array<{ text: string }> }).content[0]!.text)
      ) as { revisionCount: number; hiddenTextHits: unknown[] };
      expect(pdfPayload.revisionCount).toBe(2);
      expect(pdfPayload.hiddenTextHits.length).toBeGreaterThanOrEqual(2);
    } finally {
      fs.unlinkSync(tmpPdf);
    }
  });

  test("stdio MCP server supports Content-Length framing, protocol negotiation, and parse errors", () => {
    const initBody = JSON.stringify({
      jsonrpc: "2.0",
      id: 8,
      method: "initialize",
      params: { protocolVersion: "2025-03-26" }
    });
    const pingBody = JSON.stringify({ jsonrpc: "2.0", id: 9, method: "ping", params: {} });
    const framed =
      `Content-Length: ${Buffer.byteLength(initBody, "utf8")}\r\n\r\n${initBody}` +
      `Content-Length: ${Buffer.byteLength(pingBody, "utf8")}\n\n${pingBody}`;
    const res = runCli(["mcp"], framed);
    expect(res.status).toBe(0);
    expect(res.stdout).toContain('"protocolVersion":"2025-03-26"');
    expect(res.stdout).toContain('"id":9');

    const badJson = runCli(["mcp"], "{not-valid-json\n");
    expect(badJson.status).toBe(0);
    expect(badJson.stdout).toContain("-32700");
  });
});
