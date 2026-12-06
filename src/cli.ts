#!/usr/bin/env node
import { execSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import {
  buildDemoReport,
  buildReport,
  restoreText,
  scanPath,
  scanText,
  type PiiKind,
  type ScrubMode,
} from "./scrubber.js";
import {
  filterReportWithBaseline,
  loadBaseline,
  loadConfig,
  saveBaseline,
} from "./baseline.js";
import { formatHtml, formatMarkdown, formatSarif, formatTable } from "./reporter.js";

function printHelp(): void {
  console.log(`
piiscrub v0.3.0 — Zero-dependency local PII & secret scrubber for LLM prompts, datasets & logs

Usage:
  piiscrub [path] [options]
  cat prompts.jsonl | piiscrub --stdin --scrub --mode token --map-out map.json

Options:
  --scrub                  Redact detected PII/secrets in-place (creates *.piiscrub.bak)
  --mode <tag|token>       Redaction style: tag ([REDACTED_EMAIL]) or reversible token ([EMAIL_1])
  --map-out <file>         Write reversible token map JSON (requires --mode token)
  --restore <map.json>     Restore tokenized text back to originals
  --no-backup              Do not write *.piiscrub.bak backup files when scrubbing
  --dry-run                Preview redaction without modifying files
  --ignore <pattern>       Ignore matching file/dir path (repeatable; also reads .piiscrubignore)
  --exclude-kind <list>    Comma-separated detector kinds to skip (e.g. ipv4,phone)
  --config <file>          Path to .piiscrubrc.json config file
  --save-baseline <file>   Save current findings as a baseline JSON file
  --baseline <file>        Only report new findings not present in baseline JSON
  --stdin                  Read text from standard input
  --staged                 Scan only git-staged files (ideal for pre-commit hooks)
  --format <fmt>           Output format: table | json | markdown | html | sarif (default: table)
  --out <file>             Write formatted report to a file
  --fail-on-pii            Exit with code 1 if any PII or secret is detected
  --fail-on-critical       Exit with code 1 if any critical finding is detected
  --demo                   Run a zero-config synthetic demo
  -h, --help               Show this help message
`);
}

function readStdin(): string {
  return fs.readFileSync(0, "utf8");
}

function main(): void {
  const args = process.argv.slice(2);
  if (args.includes("-h") || args.includes("--help")) {
    printHelp();
    process.exit(0);
  }

  let target = ".";
  let scrub = false;
  let mode: ScrubMode = "tag";
  let mapOut: string | undefined;
  let restoreMapPath: string | undefined;
  let noBackup = false;
  let dryRun = false;
  let useStdin = false;
  let useStaged = false;
  let format: "table" | "json" | "markdown" | "html" | "sarif" = "table";
  let outFile: string | undefined;
  let configPath: string | undefined;
  let saveBaselinePath: string | undefined;
  let baselinePath: string | undefined;
  let failOnPii = false;
  let failOnCritical = false;
  let demo = false;
  const ignorePatterns: string[] = [];
  const excludeKinds: PiiKind[] = [];

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--scrub") scrub = true;
    else if (a === "--no-backup") noBackup = true;
    else if (a === "--dry-run") dryRun = true;
    else if (a === "--stdin") useStdin = true;
    else if (a === "--staged") useStaged = true;
    else if (a === "--fail-on-pii") failOnPii = true;
    else if (a === "--fail-on-critical") failOnCritical = true;
    else if (a === "--demo") demo = true;
    else if (a === "--mode" && args[i + 1]) {
      const m = args[++i];
      if (m === "tag" || m === "token") mode = m;
    } else if (a === "--map-out" && args[i + 1]) mapOut = args[++i];
    else if (a === "--restore" && args[i + 1]) restoreMapPath = args[++i];
    else if (a === "--config" && args[i + 1]) configPath = args[++i];
    else if (a === "--save-baseline" && args[i + 1]) saveBaselinePath = args[++i];
    else if (a === "--baseline" && args[i + 1]) baselinePath = args[++i];
    else if (a === "--ignore" && args[i + 1]) ignorePatterns.push(args[++i]);
    else if (a === "--exclude-kind" && args[i + 1]) {
      for (const k of args[++i].split(",")) {
        const clean = k.trim() as PiiKind;
        if (clean) excludeKinds.push(clean);
      }
    } else if (a === "--format" && args[i + 1]) {
      const f = args[++i];
      if (f === "table" || f === "json" || f === "markdown" || f === "html" || f === "sarif") {
        format = f;
      }
    } else if (a === "--out" && args[i + 1]) outFile = args[++i];
    else if (!a.startsWith("-")) target = a;
  }

  const render = (report: ReturnType<typeof buildReport>): string =>
    format === "json"
      ? JSON.stringify(report, null, 2)
      : format === "markdown"
        ? formatMarkdown(report)
        : format === "html"
          ? formatHtml(report)
          : format === "sarif"
            ? formatSarif(report)
            : formatTable(report);

  if (demo) {
    const { report, sampleRedacted } = buildDemoReport();
    if (format === "table") {
      console.log(formatTable(report));
      console.log("  Sample Reversible-Token Redacted Output:");
      for (const line of sampleRedacted.split("\n")) console.log(`    ${line}`);
      console.log("");
    } else {
      console.log(render(report));
    }
    process.exit(0);
  }

  if (restoreMapPath) {
    const map = JSON.parse(fs.readFileSync(restoreMapPath, "utf8")) as Record<string, string>;
    const input = useStdin ? readStdin() : fs.readFileSync(target, "utf8");
    process.stdout.write(restoreText(input, map));
    process.exit(0);
  }

  if (useStdin) {
    const input = readStdin();
    const res = scanText(input, "<stdin>", { scrub, mode, excludeKinds });
    if (mapOut && res.tokenMap) fs.writeFileSync(mapOut, JSON.stringify(res.tokenMap, null, 2), "utf8");
    if (scrub) {
      process.stdout.write(res.scrubbedContent ?? input);
      const report = buildReport([res]);
      if (failOnPii && report.totalFindings > 0) process.exit(1);
      if (failOnCritical && report.bySeverity.critical > 0) process.exit(1);
      process.exit(0);
    }
    const report = buildReport([res]);
    const rendered = render(report);
    if (outFile) fs.writeFileSync(outFile, rendered, "utf8");
    else console.log(rendered);
    if (failOnPii && report.totalFindings > 0) process.exit(1);
    if (failOnCritical && report.bySeverity.critical > 0) process.exit(1);
    process.exit(0);
  }

  if (useStaged) {
    const stagedList = execSync("git diff --cached --name-only --diff-filter=ACM", {
      encoding: "utf8",
    })
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s && fs.existsSync(s));
    const results = [];
    for (const rel of stagedList) {
      const buf = fs.readFileSync(rel);
      if (buf.includes(0)) continue;
      results.push(scanText(buf.toString("utf8"), rel, { scrub: false, excludeKinds }));
    }
    const report = buildReport(results);
    const rendered = render(report);
    if (outFile) fs.writeFileSync(outFile, rendered, "utf8");
    else console.log(rendered);
    if (failOnPii && report.totalFindings > 0) process.exit(1);
    if (failOnCritical && report.bySeverity.critical > 0) process.exit(1);
    process.exit(0);
  }

  const baseDir = fs.statSync(path.resolve(target)).isDirectory()
    ? path.resolve(target)
    : path.dirname(path.resolve(target));
  const cfg = loadConfig(baseDir, configPath);

  let report = scanPath(target, {
    scrub,
    mode,
    dryRun,
    backup: !noBackup,
    ignorePatterns: [...(cfg.ignorePatterns ?? []), ...ignorePatterns],
    excludeKinds: [...(cfg.excludeKinds ?? []), ...excludeKinds],
  });

  if (saveBaselinePath) {
    const saved = saveBaseline(saveBaselinePath, report.findings);
    console.log(`Saved baseline with ${saved.count} finding(s) to ${saveBaselinePath}`);
  }

  const effectiveBaseline = baselinePath ?? cfg.baseline;
  if (effectiveBaseline && fs.existsSync(effectiveBaseline)) {
    const filtered = filterReportWithBaseline(report, loadBaseline(effectiveBaseline));
    report = filtered.report;
  }

  if (mapOut && report.tokenMap) {
    fs.writeFileSync(mapOut, JSON.stringify(report.tokenMap, null, 2), "utf8");
  }

  const rendered = render(report);
  if (outFile) {
    fs.writeFileSync(outFile, rendered, "utf8");
    console.log(`Wrote report to ${outFile}`);
  } else {
    console.log(rendered);
  }

  const effFailPii = failOnPii || Boolean(cfg.failOnPii);
  const effFailCrit = failOnCritical || Boolean(cfg.failOnCritical);
  if (effFailPii && report.totalFindings > 0) process.exit(1);
  if (effFailCrit && report.bySeverity.critical > 0) process.exit(1);
}

main();
