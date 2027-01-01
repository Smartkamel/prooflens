import { inspectBuffer, inspectFile, inspectText } from "./inspect.js";
import { inspectPdfForensics, isPdfBuffer } from "./pdf-forensics.js";
import { inspectTextForensics } from "./text-forensics.js";
import { PROOFLENS_VERSION } from "./version.js";
import fs from "node:fs";

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

const TOOL_DEFINITIONS = [
  {
    name: "inspect_media_file",
    description:
      "Inspect a local photo, screenshot, or PDF for C2PA and AI provenance markers, EXIF metadata, Error Level Analysis tampering regions, copy move clones, and PDF hidden traps.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        filePath: {
          type: "string",
          description: "Absolute or workspace relative path to a local image or PDF file."
        },
        contentBase64: {
          type: "string",
          description: "Optional base64 encoded file bytes when inspecting in memory."
        },
        filename: {
          type: "string",
          description: "Display filename when contentBase64 is provided."
        }
      }
    }
  },
  {
    name: "inspect_pdf_file",
    description:
      "Audit a local PDF file for incremental save revisions, timestamp mismatches, leaked local user paths, and hidden white on white, micro font, or invisible (3 Tr) prompt injection text.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["filePath"],
      properties: {
        filePath: {
          type: "string",
          description: "Path to the local PDF file to inspect."
        }
      }
    }
  },
  {
    name: "scan_hidden_text",
    description:
      "Scan text for invisible zero width watermarks, Unicode Tag hidden payloads (U+E0000..U+E007F), bidi spoofing overrides, variation selectors, and Cyrillic or Greek lookalike homoglyphs while preserving valid Persian and Arabic half spaces.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["text"],
      properties: {
        text: {
          type: "string",
          description: "Text string to inspect for invisible watermarks or hidden traps."
        }
      }
    }
  },
  {
    name: "clean_hidden_text",
    description:
      "Strip invisible zero width watermarks, hidden Unicode Tag payloads, bidi overrides, and mixed script homoglyphs from text while preserving legitimate Persian and Arabic half spaces (U+200C).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["text"],
      properties: {
        text: {
          type: "string",
          description: "Raw text to sanitize."
        }
      }
    }
  }
];

function handleToolCall(
  name: string,
  args: Record<string, unknown>
): { content: Array<{ type: "text"; text: string }>; isError?: boolean } {
  try {
    if (name === "inspect_media_file") {
      const filePath = typeof args["filePath"] === "string" ? args["filePath"] : undefined;
      const contentBase64 =
        typeof args["contentBase64"] === "string" ? args["contentBase64"] : undefined;
      const filename = typeof args["filename"] === "string" ? args["filename"] : "upload.bin";

      if (filePath) {
        const report = inspectFile(filePath);
        return { content: [{ type: "text", text: JSON.stringify(report, null, 2) }] };
      }
      if (contentBase64) {
        const bytes = new Uint8Array(Buffer.from(contentBase64, "base64"));
        const report = inspectBuffer(bytes, filename);
        return { content: [{ type: "text", text: JSON.stringify(report, null, 2) }] };
      }
      return {
        isError: true,
        content: [{ type: "text", text: "Provide either filePath or contentBase64." }]
      };
    }

    if (name === "inspect_pdf_file") {
      const filePath = typeof args["filePath"] === "string" ? args["filePath"] : "";
      if (!filePath) {
        return {
          isError: true,
          content: [{ type: "text", text: "filePath is required." }]
        };
      }
      const bytes = new Uint8Array(fs.readFileSync(filePath));
      if (!isPdfBuffer(bytes)) {
        return {
          isError: true,
          content: [{ type: "text", text: "Target file does not start with a valid %PDF header." }]
        };
      }
      const pdfReport = inspectPdfForensics(bytes);
      return { content: [{ type: "text", text: JSON.stringify(pdfReport, null, 2) }] };
    }

    if (name === "scan_hidden_text") {
      const text = typeof args["text"] === "string" ? args["text"] : "";
      const report = inspectText(text, "mcp-text");
      return { content: [{ type: "text", text: JSON.stringify(report, null, 2) }] };
    }

    if (name === "clean_hidden_text") {
      const text = typeof args["text"] === "string" ? args["text"] : "";
      const result = inspectTextForensics(text);
      const summary = {
        cleanText: result.cleanText,
        removedInvisibleCount: result.invisibleCount,
        removedUnicodeTagCount: result.unicodeTagCount,
        removedBidiOverrideCount: result.bidiOverrideCount,
        removedVariationSelectorCount: result.variationSelectorCount,
        normalizedHomoglyphCount: result.homoglyphCount,
        persianZwnjPreserved: result.persianZwnjPreserved,
        decodedTagPayloads: result.decodedTagPayloads
      };
      return { content: [{ type: "text", text: JSON.stringify(summary, null, 2) }] };
    }

    return {
      isError: true,
      content: [{ type: "text", text: `Unknown tool: ${name}` }]
    };
  } catch (err) {
    return {
      isError: true,
      content: [
        {
          type: "text",
          text: `Tool execution failed: ${err instanceof Error ? err.message : String(err)}`
        }
      ]
    };
  }
}

export function startMcpServer(): void {
  let framing: "unknown" | "content-length" | "ndjson" = "unknown";
  let buffer = Buffer.alloc(0);

  const sendResponse = (payload: Record<string, unknown>): void => {
    const json = JSON.stringify(payload);
    if (framing === "content-length") {
      const len = Buffer.byteLength(json, "utf8");
      process.stdout.write(`Content-Length: ${len}\r\n\r\n${json}`);
    } else {
      process.stdout.write(`${json}\n`);
    }
  };

  const SUPPORTED_PROTOCOLS = new Set(["2024-11-05", "2025-03-26", "2025-06-18"]);
  const MAX_CONTENT_LENGTH = 50 * 1024 * 1024;

  const handleMessage = (raw: string): void => {
    let req: JsonRpcRequest;
    try {
      req = JSON.parse(raw) as JsonRpcRequest;
    } catch {
      sendResponse({
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32700,
          message: "Parse error"
        }
      });
      return;
    }

    const id = req.id;
    const method = req.method ?? "";

    if (method === "notifications/initialized" || id === undefined) {
      return;
    }

    if (method === "initialize") {
      const requested =
        req.params && typeof req.params["protocolVersion"] === "string"
          ? req.params["protocolVersion"]
          : "2024-11-05";
      const negotiated = SUPPORTED_PROTOCOLS.has(requested) ? requested : "2024-11-05";
      sendResponse({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: negotiated,
          capabilities: { tools: {} },
          serverInfo: {
            name: "prooflens",
            version: PROOFLENS_VERSION
          }
        }
      });
      return;
    }

    if (method === "ping") {
      sendResponse({ jsonrpc: "2.0", id, result: {} });
      return;
    }

    if (method === "tools/list") {
      sendResponse({
        jsonrpc: "2.0",
        id,
        result: { tools: TOOL_DEFINITIONS }
      });
      return;
    }

    if (method === "tools/call") {
      const params = req.params ?? {};
      const toolName = typeof params["name"] === "string" ? params["name"] : "";
      const toolArgs =
        params["arguments"] && typeof params["arguments"] === "object"
          ? (params["arguments"] as Record<string, unknown>)
          : {};
      const res = handleToolCall(toolName, toolArgs);
      sendResponse({ jsonrpc: "2.0", id, result: res });
      return;
    }

    sendResponse({
      jsonrpc: "2.0",
      id,
      error: {
        code: -32601,
        message: `Method not found: ${method}`
      }
    });
  };

  process.stdin.on("data", (chunk: Buffer) => {
    buffer = Buffer.concat([buffer, chunk]);

    while (buffer.length > 0) {
      if (framing === "unknown") {
        const preview = buffer.subarray(0, 32).toString("utf8").trimStart();
        if (preview.toLowerCase().startsWith("content-length:")) {
          framing = "content-length";
        } else if (preview.startsWith("{")) {
          framing = "ndjson";
        } else {
          const nl = buffer.indexOf(0x0a);
          if (nl === -1) break;
          buffer = buffer.subarray(nl + 1);
          continue;
        }
      }

      if (framing === "content-length") {
        let sep = buffer.indexOf("\r\n\r\n");
        let sepLen = 4;
        if (sep === -1) {
          sep = buffer.indexOf("\n\n");
          sepLen = 2;
        }
        if (sep === -1) break;
        const headerText = buffer.subarray(0, sep).toString("utf8");
        const m = /content-length:\s*(\d+)/i.exec(headerText);
        if (!m) {
          buffer = buffer.subarray(sep + sepLen);
          continue;
        }
        const bodyLen = Number.parseInt(m[1]!, 10);
        if (!Number.isFinite(bodyLen) || bodyLen < 0 || bodyLen > MAX_CONTENT_LENGTH) {
          buffer = buffer.subarray(sep + sepLen);
          continue;
        }
        const total = sep + sepLen + bodyLen;
        if (buffer.length < total) break;
        const body = buffer.subarray(sep + sepLen, total).toString("utf8");
        buffer = buffer.subarray(total);
        handleMessage(body);
      } else {
        const nl = buffer.indexOf(0x0a);
        if (nl === -1) break;
        const line = buffer.subarray(0, nl).toString("utf8").trim();
        buffer = buffer.subarray(nl + 1);
        if (line.length > 0) handleMessage(line);
      }
    }
  });
}
