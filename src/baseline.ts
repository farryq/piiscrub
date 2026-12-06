import fs from "node:fs";
import path from "node:path";
import type { PiiFinding, PiiKind, ScrubReport } from "./scrubber.js";

export interface PiiscrubConfig {
  ignorePatterns?: string[];
  excludeKinds?: PiiKind[];
  failOnPii?: boolean;
  failOnCritical?: boolean;
  baseline?: string;
}

export interface BaselineFile {
  version: 1;
  generatedAt: string;
  count: number;
  fingerprints: string[];
}

export function findingFingerprint(f: PiiFinding): string {
  return `${f.file}::${f.kind}::${f.masked}`;
}

export function saveBaseline(destPath: string, findings: PiiFinding[]): BaselineFile {
  const fps = Array.from(new Set(findings.map(findingFingerprint))).sort();
  const payload: BaselineFile = {
    version: 1,
    generatedAt: new Date().toISOString(),
    count: fps.length,
    fingerprints: fps,
  };
  fs.writeFileSync(destPath, JSON.stringify(payload, null, 2) + "\n", "utf8");
  return payload;
}

export function loadBaseline(srcPath: string): Set<string> {
  const raw = JSON.parse(fs.readFileSync(srcPath, "utf8")) as BaselineFile;
  return new Set(Array.isArray(raw.fingerprints) ? raw.fingerprints : []);
}

export function filterReportWithBaseline(
  report: ScrubReport,
  baselineSet: Set<string>
): { report: ScrubReport; suppressedByBaseline: number } {
  const kept: PiiFinding[] = [];
  let suppressedByBaseline = 0;

  for (const f of report.findings) {
    if (baselineSet.has(findingFingerprint(f))) {
      suppressedByBaseline++;
    } else {
      kept.push(f);
    }
  }

  const bySeverity = { critical: 0, high: 0, medium: 0 };
  const byKind: Partial<Record<PiiKind, number>> = {};
  const filesSet = new Set<string>();
  for (const f of kept) {
    bySeverity[f.severity]++;
    byKind[f.kind] = (byKind[f.kind] ?? 0) + 1;
    filesSet.add(f.file);
  }

  return {
    suppressedByBaseline,
    report: {
      ...report,
      filesWithFindings: filesSet.size,
      totalFindings: kept.length,
      bySeverity,
      byKind,
      findings: kept,
    },
  };
}

export function loadConfig(baseDir: string, explicitPath?: string): PiiscrubConfig {
  const candidate = explicitPath
    ? path.resolve(explicitPath)
    : path.join(path.resolve(baseDir), ".piiscrubrc.json");
  if (!fs.existsSync(candidate) || !fs.statSync(candidate).isFile()) return {};
  return JSON.parse(fs.readFileSync(candidate, "utf8")) as PiiscrubConfig;
}
