# ProofLens

[![CI](https://github.com/Smartkamel/prooflens/actions/workflows/ci.yml/badge.svg)](https://github.com/Smartkamel/prooflens/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/prooflens?color=0F52BA)](https://www.npmjs.com/package/prooflens)
[![ProofLens MCP server](https://glama.ai/mcp/servers/Smartkamel/prooflens/badges/score.svg)](https://glama.ai/mcp/servers/Smartkamel/prooflens)
[![License: MIT](https://img.shields.io/badge/License-MIT-067647.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-0F52BA.svg)](package.json)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-smartkamel-prooflens-9ba38dcb/badge.svg)](https://www.tensorblock.co/mcp/servers/github-smartkamel-prooflens-9ba38dcb)
[![Listed in Awesome MCP Servers](https://sagargupta.online/awesome-mcp-servers/badge.svg)](https://github.com/Sagargupta16/awesome-mcp-servers)


**100% local forensics studio, CLI, SDK, and MCP server for photos, bank receipt screenshots, PDFs, and pasted text.**

ProofLens runs entirely on your own device with zero file uploads and zero runtime npm dependencies. Drop a forwarded payment screenshot, viral image, resume PDF, or suspicious message onto the live browser light table or inspect it from your terminal to uncover edits, AI provenance metadata, hidden PDF instructions, and invisible text traps.

* **Live Browser Studio (GitHub Pages):** [https://smartkamel.github.io/prooflens/](https://smartkamel.github.io/prooflens/)
* **Live Browser Studio (Hugging Face Space):** [https://smartkamel-prooflens.static.hf.space/](https://smartkamel-prooflens.static.hf.space/)

![ProofLens daylight optical light table showcase](docs/prooflens-showcase.png)

## What ProofLens checks locally

| Forensic Engine | Target Formats | What It Detects |
| :--- | :--- | :--- |
| **Pixel ELA and Copy Move** | PNG (CLI & Web), JPEG & WebP (Web Canvas) | Pure TypeScript 8x8 DCT Q90 Error Level Analysis with connected outlier bounding boxes plus quantized 16x16 copy move clone detection for pasted digits or duplicated stamps. |
| **Provenance and Metadata** | JPEG, PNG, WebP | C2PA Content Credentials (`APP11` JUMBF and PNG `caBX`), IPTC `trainedAlgorithmicMedia`, OpenAI, Google SynthID, Adobe Firefly, Midjourney, Stable Diffusion, ComfyUI, Photoshop `8BIM`, EXIF timestamp mismatches, GPS leaks, and IJG JPEG quantization tables. |
| **PDF Structure and Trap Auditor** | PDF (uncompressed and `FlateDecode`) | Incremental `%%EOF` save revision counts, `CreationDate` vs `ModDate` mismatches, leaked local OS user paths, white on white hidden text (`1 1 1 rg` / `1 g`), sub `1.5pt` micro font stuffing, and invisible `3 Tr` text rendering mode. |
| **Hidden Text and Watermark Scanner** | Any UTF8 text, markdown, email, or prompt | Invisible zero width watermarks (`U+200B`, `U+2060`, `U+FEFF`), decoded `U+E0000..U+E007F` Unicode Tag hidden payloads, bidirectional spoofing overrides (`U+202E`), variation selectors, and Cyrillic or Greek lookalike homoglyphs (`pаypal.com`). Preserves legitimate Persian and Arabic half spaces (`U+200C`). |

## Quick start in the browser

Open [smartkamel.github.io/prooflens](https://smartkamel.github.io/prooflens/) in any modern desktop or mobile browser. Nothing leaves your machine:

* Test the **Altered bank receipt** preset and drag the split curtain across the `$4,500.00` transfer amount to compare original pixels against the live Q90 Error Level Analysis thermal map and copy move clone links.
* Switch to **AI portrait with C2PA**, **Hidden trap PDF**, or **Hidden text scanner** to explore all four engines immediately.
* Drop any local `.jpg`, `.png`, `.webp`, `.pdf`, or `.txt` file onto the light table and click **Download HTML dossier** to save an offline report.

## CLI usage

Run the four case local forensic demo and export a standalone HTML report:

```bash
npx prooflens demo --html prooflens-report.html
```

Inspect any local file and optionally gate CI pipelines by verdict (`notice`, `suspicious`, or `tampered`):

```bash
npx prooflens inspect bank-receipt.png --html receipt-dossier.html
npx prooflens inspect resume.pdf --fail-on suspicious
npx prooflens inspect photo.jpg --markdown
npx prooflens inspect photo.jpg --json
```

Scan or clean pasted text from a file or standard input:

```bash
npx prooflens text offer.txt
npx prooflens text offer.txt --clean
```

## TypeScript and JavaScript SDK

```ts
import { inspectFile, inspectText } from "prooflens";

const fileReport = inspectFile("./resume.pdf");
console.log(fileReport.verdict, fileReport.riskScore, fileReport.signals);

const textReport = inspectText("Verify at p\u0430ypal.com\u200b من می‌خواهم");
console.log(textReport.textForensics?.cleanText);
```

## MCP server setup

ProofLens is registered in the Official MCP Registry (`io.github.Smartkamel/prooflens`), verified on [Glama](https://glama.ai/mcp/servers/Smartkamel/prooflens), and ships a zero dependency stdio MCP server supporting both NDJSON and `Content-Length` framing. Add it in one command with Claude Code:

```bash
claude mcp add prooflens -- npx -y prooflens mcp
```

Or add the JSON configuration to Claude Desktop, Cursor, Windsurf, or any MCP client:

```json
{
  "mcpServers": {
    "prooflens": {
      "command": "npx",
      "args": ["-y", "prooflens", "mcp"]
    }
  }
}
```

Exposed strict schema tools:

* `inspect_media_file`: inspect a local photo, screenshot, or PDF by `filePath` or `contentBase64`.
* `inspect_pdf_file`: inspect a local PDF for incremental revisions, leaked paths, and hidden compressed text.
* `scan_hidden_text`: reveal invisible watermarks, decoded Unicode Tag payloads, bidi overrides, and homoglyphs.
* `clean_hidden_text`: sanitize text while preserving legitimate Persian and Arabic half space characters (`U+200C`).

## GitHub Action

Gate pull requests or incoming document uploads automatically in GitHub Actions:

```yaml
- uses: Smartkamel/prooflens@v0
  with:
    path: "./docs/submission.pdf"
    fail-on: "suspicious"
    html-report: "prooflens-report.html"
```

## Development

```bash
npm ci
npm run typecheck
npm run build
bun test
```

## License

MIT License. See [LICENSE](LICENSE).
