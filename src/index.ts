export { PROOFLENS_VERSION } from "./version.js";
export type {
  BoundingBox,
  ClonePair,
  ExifSummary,
  ForensicSeverity,
  ForensicSignal,
  ForensicVerdict,
  HiddenCharFinding,
  ImageProvenanceReport,
  MediaFormat,
  PdfForensicsReport,
  PdfHiddenTextHit,
  PixelForensicsReport,
  QuantizationInfo,
  StripMetadataResult,
  TextForensicsReport,
  UnifiedForensicReport
} from "./types.js";
export { detectImageFormat, inspectImageProvenance, stripImageMetadata } from "./provenance.js";
export {
  decodePngRgba,
  encodePngRgba,
  inspectPngPixelForensics,
  runPixelForensics
} from "./image-forensics.js";
export { inspectPdfForensics, isPdfBuffer } from "./pdf-forensics.js";
export { inspectTextForensics } from "./text-forensics.js";
export {
  formatReportHtml,
  formatReportMarkdown,
  formatReportTerminal,
  inspectBuffer,
  inspectFile,
  inspectText
} from "./inspect.js";
export {
  buildDemoAiJpeg,
  buildDemoHiddenText,
  buildDemoHiddenTrapPdf,
  buildDemoReceiptPng,
  runDemoSuite
} from "./demo.js";
export { startMcpServer } from "./mcp.js";
