export type ForensicSeverity = "high" | "medium" | "low" | "info";

export type ForensicVerdict = "clean" | "notice" | "suspicious" | "tampered_or_synthetic";

export type MediaFormat = "jpeg" | "png" | "webp" | "pdf" | "text" | "unknown";

export interface BoundingBox {
  x: number;
  y: number;
  width: number;
  height: number;
  score: number;
  label: string;
}

export interface ClonePair {
  sourceX: number;
  sourceY: number;
  targetX: number;
  targetY: number;
  size: number;
  distancePx: number;
}

export interface ForensicSignal {
  severity: ForensicSeverity;
  category: "provenance" | "pixel_ela" | "clone_move" | "pdf_structure" | "hidden_text" | "metadata";
  code: string;
  title: string;
  detail: string;
  region?: BoundingBox;
}

export interface ExifSummary {
  make?: string;
  model?: string;
  software?: string;
  artist?: string;
  dateTimeOriginal?: string;
  modifyDate?: string;
  gpsLatitude?: number;
  gpsLongitude?: number;
}

export interface QuantizationInfo {
  tableCount: number;
  estimatedQuality: number | null;
  standardIjgMatch: boolean;
  subsampling: string | null;
}

export interface ImageProvenanceReport {
  format: "jpeg" | "png" | "webp" | "unknown";
  width: number | null;
  height: number | null;
  byteLength: number;
  sha256: string;
  hasExif: boolean;
  hasXmp: boolean;
  hasC2pa: boolean;
  c2paClaims: string[];
  aiIndicators: string[];
  editorIndicators: string[];
  cameraAuthenticHints: string[];
  exif: ExifSummary;
  quantization?: QuantizationInfo;
  textChunks: Array<{ key: string; preview: string }>;
  signals: ForensicSignal[];
}

export interface PixelForensicsReport {
  width: number;
  height: number;
  blocksAnalyzed: number;
  medianBlockError: number;
  maxBlockError: number;
  p95BlockError: number;
  outlierBlockCount: number;
  suspiciousRegions: BoundingBox[];
  clonePairs: ClonePair[];
  signals: ForensicSignal[];
}

export interface PdfHiddenTextHit {
  kind: "white_on_white" | "micro_font" | "invisible_render_mode";
  streamIndex: number;
  preview: string;
}

export interface PdfForensicsReport {
  byteLength: number;
  sha256: string;
  pdfVersion: string | null;
  revisionCount: number;
  hasXmp: boolean;
  info: Record<string, string>;
  leakedPaths: string[];
  streamsScanned: number;
  hiddenTextHits: PdfHiddenTextHit[];
  signals: ForensicSignal[];
}

export interface HiddenCharFinding {
  index: number;
  codePoint: string;
  name: string;
  category: "zero_width" | "bidi_override" | "unicode_tag" | "variation_selector" | "homoglyph";
  char: string;
  context: string;
}

export interface StripMetadataResult {
  format: "jpeg" | "png" | "webp" | "unknown";
  bytes: Uint8Array;
  removedSegments: string[];
  originalByteLength: number;
  cleanedByteLength: number;
}

export interface TextForensicsReport {
  charLength: number;
  invisibleCount: number;
  persianZwnjPreserved: number;
  bidiOverrideCount: number;
  unicodeTagCount: number;
  decodedTagPayloads: string[];
  variationSelectorCount: number;
  oddWhitespaceCount: number;
  homoglyphCount: number;
  homoglyphWords: Array<{ word: string; scripts: string[]; index: number }>;
  findings: HiddenCharFinding[];
  cleanText: string;
  signals: ForensicSignal[];
}

export interface UnifiedForensicReport {
  prooflensVersion: string;
  generatedAt: string;
  target: string;
  format: MediaFormat;
  sha256: string;
  byteLength: number;
  verdict: ForensicVerdict;
  riskScore: number;
  counts: Record<ForensicSeverity, number>;
  provenance?: ImageProvenanceReport;
  pixelForensics?: PixelForensicsReport;
  pdfForensics?: PdfForensicsReport;
  textForensics?: TextForensicsReport;
  signals: ForensicSignal[];
}
