import fs from "node:fs";
import path from "node:path";

export type PiiSeverity = "critical" | "high" | "medium";

export type PiiKind =
  | "private_key"
  | "api_key"
  | "jwt"
  | "credit_card"
  | "ssn"
  | "email"
  | "phone"
  | "ipv4";

export interface PiiFinding {
  file: string;
  line: number;
  column: number;
  kind: PiiKind;
  severity: PiiSeverity;
  masked: string;
  placeholder: string;
}

export interface FileScanResult {
  file: string;
  findings: PiiFinding[];
  scrubbedContent?: string;
}

export interface ScrubReport {
  scannedFiles: number;
  filesWithFindings: number;
  totalFindings: number;
  bySeverity: Record<PiiSeverity, number>;
  byKind: Partial<Record<PiiKind, number>>;
  findings: PiiFinding[];
  scrubbedFiles: string[];
}

export interface ScanOptions {
  scrub?: boolean;
  dryRun?: boolean;
  backup?: boolean;
  maxFileBytes?: number;
}

const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  ".next",
  "__pycache__",
  ".venv",
  "venv",
  "coverage",
]);

const SKIP_EXTS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".pdf",
  ".zip",
  ".gz",
  ".tar",
  ".whl",
  ".wasm",
  ".mp3",
  ".mp4",
  ".mov",
  ".woff",
  ".woff2",
  ".ttf",
  ".otf",
  ".exe",
  ".dylib",
  ".so",
  ".bak",
]);

interface DetectorRule {
  kind: PiiKind;
  severity: PiiSeverity;
  placeholder: string;
  regex: RegExp;
  validate?: (match: string) => boolean;
}

export function isValidLuhn(raw: string): boolean {
  const digits = raw.replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  let doubleNext = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = Number(digits[i]);
    if (doubleNext) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    doubleNext = !doubleNext;
  }
  return sum % 10 === 0;
}

function isPublicIpv4(ip: string): boolean {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 169 && b === 254) return false;
  return true;
}

function isValidSsn(ssn: string): boolean {
  const [area, group, serial] = ssn.split("-");
  if (area === "000" || area === "666" || Number(area) >= 900) return false;
  if (group === "00" || serial === "0000") return false;
  return true;
}

function maskValue(raw: string, kind: PiiKind): string {
  if (kind === "private_key") return "-----BEGIN PRIVATE KEY-----...";
  if (raw.length <= 8) return "*".repeat(raw.length);
  return `${raw.slice(0, 4)}***${raw.slice(-3)}`;
}

const RULES: DetectorRule[] = [
  {
    kind: "private_key",
    severity: "critical",
    placeholder: "[REDACTED_PRIVATE_KEY]",
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  },
  {
    kind: "api_key",
    severity: "critical",
    placeholder: "[REDACTED_API_KEY]",
    regex:
      /\b(?:AKIA[0-9A-Z]{16}|sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{15,}|AIza[0-9A-Za-z_-]{35})\b/g,
  },
  {
    kind: "jwt",
    severity: "critical",
    placeholder: "[REDACTED_JWT]",
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    kind: "credit_card",
    severity: "critical",
    placeholder: "[REDACTED_CARD]",
    regex: /\b(?:\d[ -]*?){13,19}\b/g,
    validate: (m) => {
      const trimmed = m.trim();
      if (!/^\d[\d -]+\d$/.test(trimmed)) return false;
      const digits = trimmed.replace(/\D/g, "");
      if (digits.length < 13 || digits.length > 16) return false;
      return isValidLuhn(trimmed);
    },
  },
  {
    kind: "ssn",
    severity: "high",
    placeholder: "[REDACTED_SSN]",
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
    validate: isValidSsn,
  },
  {
    kind: "email",
    severity: "high",
    placeholder: "[REDACTED_EMAIL]",
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  {
    kind: "phone",
    severity: "high",
    placeholder: "[REDACTED_PHONE]",
    regex: /(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b/g,
  },
  {
    kind: "ipv4",
    severity: "medium",
    placeholder: "[REDACTED_IP]",
    regex: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
    validate: isPublicIpv4,
  },
];

function offsetToLineCol(text: string, offset: number): { line: number; column: number } {
  const before = text.slice(0, offset);
  const lines = before.split("\n");
  return {
    line: lines.length,
    column: lines[lines.length - 1].length + 1,
  };
}

export function scanText(
  content: string,
  fileLabel = "<stdin>",
  scrub = false
): FileScanResult {
  interface RawMatch {
    start: number;
    end: number;
    raw: string;
    rule: DetectorRule;
  }

  const rawMatches: RawMatch[] = [];
  for (const rule of RULES) {
    const re = new RegExp(rule.regex.source, rule.regex.flags);
    let m: RegExpExecArray | null;
    while ((m = re.exec(content)) !== null) {
      const value = m[0];
      if (rule.validate && !rule.validate(value)) continue;
      rawMatches.push({
        start: m.index,
        end: m.index + value.length,
        raw: value,
        rule,
      });
      if (m.index === re.lastIndex) re.lastIndex++;
    }
  }

  // Sort by start ascending, then longest match first, and drop overlapping matches
  rawMatches.sort((a, b) => a.start - b.start || b.end - a.end);
  const kept: RawMatch[] = [];
  let cursor = -1;
  for (const item of rawMatches) {
    if (item.start < cursor) continue;
    kept.push(item);
    cursor = item.end;
  }

  const findings: PiiFinding[] = kept.map((item) => {
    const { line, column } = offsetToLineCol(content, item.start);
    return {
      file: fileLabel,
      line,
      column,
      kind: item.rule.kind,
      severity: item.rule.severity,
      masked: maskValue(item.raw, item.rule.kind),
      placeholder: item.rule.placeholder,
    };
  });

  let scrubbedContent: string | undefined;
  if (scrub) {
    let out = "";
    let last = 0;
    for (const item of kept) {
      out += content.slice(last, item.start) + item.rule.placeholder;
      last = item.end;
    }
    out += content.slice(last);
    scrubbedContent = out;
  }

  return { file: fileLabel, findings, scrubbedContent };
}

function collectFiles(targetPath: string, maxFileBytes: number): string[] {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);
  if (stat.isFile()) {
    return stat.size <= maxFileBytes ? [abs] : [];
  }
  const results: string[] = [];
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (SKIP_EXTS.has(ext)) continue;
        try {
          const st = fs.statSync(full);
          if (st.size <= maxFileBytes) results.push(full);
        } catch {
          // ignore unreadable entries
        }
      }
    }
  };
  walk(abs);
  return results.sort();
}

export function buildReport(results: FileScanResult[], scrubbedFiles: string[] = []): ScrubReport {
  const bySeverity: Record<PiiSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
  };
  const byKind: Partial<Record<PiiKind, number>> = {};
  const allFindings: PiiFinding[] = [];
  let filesWithFindings = 0;

  for (const res of results) {
    if (res.findings.length > 0) filesWithFindings++;
    for (const f of res.findings) {
      allFindings.push(f);
      bySeverity[f.severity]++;
      byKind[f.kind] = (byKind[f.kind] ?? 0) + 1;
    }
  }

  return {
    scannedFiles: results.length,
    filesWithFindings,
    totalFindings: allFindings.length,
    bySeverity,
    byKind,
    findings: allFindings,
    scrubbedFiles,
  };
}

export function scanPath(targetPath: string, options: ScanOptions = {}): ScrubReport {
  const maxFileBytes = options.maxFileBytes ?? 5 * 1024 * 1024;
  const files = collectFiles(targetPath, maxFileBytes);
  const baseDir = fs.statSync(path.resolve(targetPath)).isDirectory()
    ? path.resolve(targetPath)
    : path.dirname(path.resolve(targetPath));

  const results: FileScanResult[] = [];
  const scrubbedFiles: string[] = [];

  for (const file of files) {
    const buf = fs.readFileSync(file);
    // Skip binary files containing null bytes
    if (buf.includes(0)) continue;
    const text = buf.toString("utf8");
    const rel = path.relative(baseDir, file) || path.basename(file);
    const res = scanText(text, rel, Boolean(options.scrub));
    results.push(res);

    if (options.scrub && !options.dryRun && res.findings.length > 0 && res.scrubbedContent !== undefined) {
      if (options.backup !== false) {
        fs.writeFileSync(`${file}.piiscrub.bak`, text, "utf8");
      }
      fs.writeFileSync(file, res.scrubbedContent, "utf8");
      scrubbedFiles.push(rel);
    }
  }

  return buildReport(results, scrubbedFiles);
}

export function buildDemoReport(): { report: ScrubReport; sampleRedacted: string } {
  const samplePrompt = [
    `{"user": "alice.chen@acme-corp.example", "phone": "(415) 555-0198", "ssn": "123-45-6789"}`,
    `{"card": "4532-0151-1283-0366", "ip": "203.0.113.42", "key": "sk-proj-DemoKeyABCDEFGHIJKLMNOPQRSTUVWXYZ"}`,
  ].join("\n");

  const res = scanText(samplePrompt, "prompts/support_tickets.jsonl", true);
  return {
    report: buildReport([res], []),
    sampleRedacted: res.scrubbedContent ?? samplePrompt,
  };
}
