import fs from "node:fs";
import path from "node:path";

export type PiiSeverity = "critical" | "high" | "medium";

export type PiiKind =
  | "private_key"
  | "db_uri"
  | "bearer_token"
  | "api_key"
  | "jwt"
  | "credit_card"
  | "iban"
  | "ssn"
  | "email"
  | "phone"
  | "ipv4"
  | "mac_address";

export type ScrubMode = "tag" | "token";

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
  tokenMap?: Record<string, string>;
}

export interface ScrubReport {
  scannedFiles: number;
  filesWithFindings: number;
  totalFindings: number;
  bySeverity: Record<PiiSeverity, number>;
  byKind: Partial<Record<PiiKind, number>>;
  findings: PiiFinding[];
  scrubbedFiles: string[];
  tokenMap?: Record<string, string>;
}

export interface ScanOptions {
  scrub?: boolean;
  mode?: ScrubMode;
  dryRun?: boolean;
  backup?: boolean;
  maxFileBytes?: number;
  ignorePatterns?: string[];
  excludeKinds?: PiiKind[];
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
  tokenPrefix: string;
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

export function isValidIban(raw: string): boolean {
  const clean = raw.replace(/\s+/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) return false;
  const rearranged = clean.slice(4) + clean.slice(0, 4);
  let remainder = 0;
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    const val = code >= 65 && code <= 90 ? String(code - 55) : ch;
    for (const digit of val) {
      remainder = (remainder * 10 + Number(digit)) % 97;
    }
  }
  return remainder === 1;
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
    tokenPrefix: "PRIVATE_KEY",
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  },
  {
    kind: "db_uri",
    severity: "critical",
    placeholder: "[REDACTED_DB_URI]",
    tokenPrefix: "DB_URI",
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s/]+:[^@\s/]+@[^\s"'`<>]+/gi,
  },
  {
    kind: "bearer_token",
    severity: "critical",
    placeholder: "[REDACTED_BEARER]",
    tokenPrefix: "BEARER",
    regex: /\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*/g,
  },
  {
    kind: "api_key",
    severity: "critical",
    placeholder: "[REDACTED_API_KEY]",
    tokenPrefix: "API_KEY",
    regex:
      /\b(?:AKIA[0-9A-Z]{16}|sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{15,}|AIza[0-9A-Za-z_-]{35}|whsec_[A-Za-z0-9]{16,}|npm_[A-Za-z0-9]{20,})\b/g,
  },
  {
    kind: "mac_address",
    severity: "medium",
    placeholder: "[REDACTED_MAC]",
    tokenPrefix: "MAC",
    regex: /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g,
  },
  {
    kind: "jwt",
    severity: "critical",
    placeholder: "[REDACTED_JWT]",
    tokenPrefix: "JWT",
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    kind: "credit_card",
    severity: "critical",
    placeholder: "[REDACTED_CARD]",
    tokenPrefix: "CARD",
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
    kind: "iban",
    severity: "high",
    placeholder: "[REDACTED_IBAN]",
    tokenPrefix: "IBAN",
    regex: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g,
    validate: isValidIban,
  },
  {
    kind: "ssn",
    severity: "high",
    placeholder: "[REDACTED_SSN]",
    tokenPrefix: "SSN",
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
    validate: isValidSsn,
  },
  {
    kind: "email",
    severity: "high",
    placeholder: "[REDACTED_EMAIL]",
    tokenPrefix: "EMAIL",
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  {
    kind: "phone",
    severity: "high",
    placeholder: "[REDACTED_PHONE]",
    tokenPrefix: "PHONE",
    regex: /(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b/g,
  },
  {
    kind: "ipv4",
    severity: "medium",
    placeholder: "[REDACTED_IP]",
    tokenPrefix: "IP",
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

export interface TextScanOptions {
  scrub?: boolean;
  mode?: ScrubMode;
  excludeKinds?: PiiKind[];
  tokenCounter?: Record<string, number>;
  valueToToken?: Map<string, string>;
}

export function scanText(
  content: string,
  fileLabel = "<stdin>",
  scrubOrOpts: boolean | TextScanOptions = false
): FileScanResult {
  const opts: TextScanOptions =
    typeof scrubOrOpts === "boolean" ? { scrub: scrubOrOpts } : scrubOrOpts;
  const scrub = Boolean(opts.scrub);
  const mode: ScrubMode = opts.mode ?? "tag";
  const excluded = new Set(opts.excludeKinds ?? []);
  const counter = opts.tokenCounter ?? {};
  const valueToToken = opts.valueToToken ?? new Map<string, string>();
  const tokenMap: Record<string, string> = {};

  interface RawMatch {
    start: number;
    end: number;
    raw: string;
    rule: DetectorRule;
  }

  const rawMatches: RawMatch[] = [];
  for (const rule of RULES) {
    if (excluded.has(rule.kind)) continue;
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

  rawMatches.sort((a, b) => a.start - b.start || b.end - a.end);
  const kept: RawMatch[] = [];
  let cursor = -1;
  for (const item of rawMatches) {
    if (item.start < cursor) continue;
    kept.push(item);
    cursor = item.end;
  }

  const resolvePlaceholder = (item: RawMatch): string => {
    if (mode === "tag") return item.rule.placeholder;
    const cacheKey = `${item.rule.kind}:${item.raw}`;
    let tok = valueToToken.get(cacheKey);
    if (!tok) {
      counter[item.rule.tokenPrefix] = (counter[item.rule.tokenPrefix] ?? 0) + 1;
      tok = `[${item.rule.tokenPrefix}_${counter[item.rule.tokenPrefix]}]`;
      valueToToken.set(cacheKey, tok);
    }
    tokenMap[tok] = item.raw;
    return tok;
  };

  const placeholders = kept.map(resolvePlaceholder);

  const findings: PiiFinding[] = kept.map((item, idx) => {
    const { line, column } = offsetToLineCol(content, item.start);
    return {
      file: fileLabel,
      line,
      column,
      kind: item.rule.kind,
      severity: item.rule.severity,
      masked: maskValue(item.raw, item.rule.kind),
      placeholder: placeholders[idx],
    };
  });

  let scrubbedContent: string | undefined;
  if (scrub) {
    let out = "";
    let last = 0;
    for (let i = 0; i < kept.length; i++) {
      out += content.slice(last, kept[i].start) + placeholders[i];
      last = kept[i].end;
    }
    out += content.slice(last);
    scrubbedContent = out;
  }

  return {
    file: fileLabel,
    findings,
    scrubbedContent,
    tokenMap: mode === "token" ? tokenMap : undefined,
  };
}

export function restoreText(redacted: string, tokenMap: Record<string, string>): string {
  let out = redacted;
  for (const [token, original] of Object.entries(tokenMap)) {
    out = out.split(token).join(original);
  }
  return out;
}

function loadIgnorePatterns(baseDir: string, extra: string[] = []): string[] {
  const patterns = [...extra];
  const ignoreFile = path.join(baseDir, ".piiscrubignore");
  if (fs.existsSync(ignoreFile) && fs.statSync(ignoreFile).isFile()) {
    const lines = fs.readFileSync(ignoreFile, "utf8").split(/\r?\n/);
    for (const line of lines) {
      const trimmed = line.trim();
      if (trimmed && !trimmed.startsWith("#")) patterns.push(trimmed);
    }
  }
  return patterns;
}

function isIgnored(relPath: string, patterns: string[]): boolean {
  const norm = relPath.replace(/\\/g, "/");
  for (const p of patterns) {
    const clean = p.replace(/\/$/, "");
    if (norm === clean || norm.startsWith(clean + "/") || norm.includes(clean)) {
      return true;
    }
  }
  return false;
}

function collectFiles(targetPath: string, maxFileBytes: number, ignorePatterns: string[]): string[] {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);
  if (stat.isFile()) {
    return stat.size <= maxFileBytes ? [abs] : [];
  }
  const results: string[] = [];
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (SKIP_DIRS.has(entry.name) || entry.name === ".piiscrubignore") continue;
      const full = path.join(dir, entry.name);
      const rel = path.relative(abs, full);
      if (isIgnored(rel, ignorePatterns)) continue;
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

export function buildReport(
  results: FileScanResult[],
  scrubbedFiles: string[] = []
): ScrubReport {
  const bySeverity: Record<PiiSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
  };
  const byKind: Partial<Record<PiiKind, number>> = {};
  const allFindings: PiiFinding[] = [];
  const mergedTokenMap: Record<string, string> = {};
  let filesWithFindings = 0;

  for (const res of results) {
    if (res.findings.length > 0) filesWithFindings++;
    for (const f of res.findings) {
      allFindings.push(f);
      bySeverity[f.severity]++;
      byKind[f.kind] = (byKind[f.kind] ?? 0) + 1;
    }
    if (res.tokenMap) Object.assign(mergedTokenMap, res.tokenMap);
  }

  return {
    scannedFiles: results.length,
    filesWithFindings,
    totalFindings: allFindings.length,
    bySeverity,
    byKind,
    findings: allFindings,
    scrubbedFiles,
    tokenMap: Object.keys(mergedTokenMap).length > 0 ? mergedTokenMap : undefined,
  };
}

export function scanPath(targetPath: string, options: ScanOptions = {}): ScrubReport {
  const maxFileBytes = options.maxFileBytes ?? 5 * 1024 * 1024;
  const abs = path.resolve(targetPath);
  const baseDir = fs.statSync(abs).isDirectory() ? abs : path.dirname(abs);
  const ignorePatterns = loadIgnorePatterns(baseDir, options.ignorePatterns ?? []);
  const files = collectFiles(targetPath, maxFileBytes, ignorePatterns);

  const results: FileScanResult[] = [];
  const scrubbedFiles: string[] = [];
  const tokenCounter: Record<string, number> = {};
  const valueToToken = new Map<string, string>();

  for (const file of files) {
    const buf = fs.readFileSync(file);
    if (buf.includes(0)) continue;
    const text = buf.toString("utf8");
    const rel = path.relative(baseDir, file) || path.basename(file);
    const res = scanText(text, rel, {
      scrub: Boolean(options.scrub),
      mode: options.mode ?? "tag",
      excludeKinds: options.excludeKinds,
      tokenCounter,
      valueToToken,
    });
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

export interface RedactionSession {
  scrub: (text: string) => string;
  restore: (text: string) => string;
  getMapping: () => Record<string, string>;
}

export function createRedactionSession(): RedactionSession {
  const tokenCounter: Record<string, number> = {};
  const valueToToken = new Map<string, string>();
  const tokenMap: Record<string, string> = {};

  return {
    scrub(text: string): string {
      const res = scanText(text, "session", {
        scrub: true,
        mode: "token",
        tokenCounter,
        valueToToken,
      });
      if (res.tokenMap) Object.assign(tokenMap, res.tokenMap);
      return res.scrubbedContent ?? text;
    },
    restore(text: string): string {
      return restoreText(text, tokenMap);
    },
    getMapping(): Record<string, string> {
      return { ...tokenMap };
    },
  };
}

export function buildDemoReport(): { report: ScrubReport; sampleRedacted: string } {
  const samplePrompt = [
    `{"user": "alice.chen@acme-corp.example", "phone": "(415) 555-0198", "ssn": "123-45-6789"}`,
    `{"card": "4532-0151-1283-0366", "ip": "203.0.113.42", "key": "sk-proj-DemoKeyABCDEFGHIJKLMNOPQRSTUVWXYZ"}`,
    `{"db": "postgres://admin:secretpass@db.internal:5432/prod", "iban": "DE89 3704 0044 0532 0130 00"}`,
  ].join("\n");

  const res = scanText(samplePrompt, "prompts/support_tickets.jsonl", { scrub: true, mode: "token" });
  return {
    report: buildReport([res], []),
    sampleRedacted: res.scrubbedContent ?? samplePrompt,
  };
}
