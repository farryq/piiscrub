export {
  scanText,
  scanPath,
  restoreText,
  createRedactionSession,
  buildReport,
  buildDemoReport,
  isValidLuhn,
  isValidIban,
  type RedactionSession,
  type PiiSeverity,
  type PiiKind,
  type ScrubMode,
  type PiiFinding,
  type FileScanResult,
  type ScrubReport,
  type ScanOptions,
  type TextScanOptions,
} from "./scrubber.js";

export { formatTable, formatMarkdown, formatHtml, formatSarif } from "./reporter.js";
export {
  findingFingerprint,
  saveBaseline,
  loadBaseline,
  filterReportWithBaseline,
  loadConfig,
  type PiiscrubConfig,
  type BaselineFile,
} from "./baseline.js";
