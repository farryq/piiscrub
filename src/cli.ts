#!/usr/bin/env node
import fs from "node:fs";
import { buildDemoReport, buildReport, scanPath, scanText } from "./scrubber.js";
import { formatHtml, formatMarkdown, formatTable } from "./reporter.js";

function printHelp(): void {
  console.log(`
piiscrub — Zero-dependency local PII & secret scrubber for LLM prompts, datasets & logs

Usage:
  piiscrub [path] [options]
  cat prompts.jsonl | piiscrub --stdin --scrub

Options:
  --scrub             Redact detected PII/secrets in-place (creates *.piiscrub.bak)
  --no-backup         Do not write *.piiscrub.bak backup files when scrubbing
  --dry-run           Preview redaction without modifying files
  --stdin             Read text from standard input (prints redacted text when --scrub is set)
  --format <fmt>      Output format: table | json | markdown | html (default: table)
  --out <file>        Write formatted report to a file
  --fail-on-pii       Exit with code 1 if any PII or secret is detected
  --fail-on-critical  Exit with code 1 if any critical finding is detected
  --demo              Run a zero-config synthetic demo
  -h, --help          Show this help message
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
  let noBackup = false;
  let dryRun = false;
  let useStdin = false;
  let format: "table" | "json" | "markdown" | "html" = "table";
  let outFile: string | undefined;
  let failOnPii = false;
  let failOnCritical = false;
  let demo = false;

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--scrub") scrub = true;
    else if (a === "--no-backup") noBackup = true;
    else if (a === "--dry-run") dryRun = true;
    else if (a === "--stdin") useStdin = true;
    else if (a === "--fail-on-pii") failOnPii = true;
    else if (a === "--fail-on-critical") failOnCritical = true;
    else if (a === "--demo") demo = true;
    else if (a === "--format" && args[i + 1]) {
      const f = args[++i];
      if (f === "table" || f === "json" || f === "markdown" || f === "html") format = f;
    } else if (a === "--out" && args[i + 1]) {
      outFile = args[++i];
    } else if (!a.startsWith("-")) {
      target = a;
    }
  }

  if (demo) {
    const { report, sampleRedacted } = buildDemoReport();
    if (format === "json") console.log(JSON.stringify({ report, sampleRedacted }, null, 2));
    else if (format === "markdown") console.log(formatMarkdown(report));
    else if (format === "html") console.log(formatHtml(report));
    else {
      console.log(formatTable(report));
      console.log("  Sample Redacted Output:");
      for (const line of sampleRedacted.split("\n")) {
        console.log(`    ${line}`);
      }
      console.log("");
    }
    process.exit(0);
  }

  if (useStdin) {
    const input = readStdin();
    const res = scanText(input, "<stdin>", scrub);
    if (scrub) {
      process.stdout.write(res.scrubbedContent ?? input);
      const report = buildReport([res]);
      if (failOnPii && report.totalFindings > 0) process.exit(1);
      if (failOnCritical && report.bySeverity.critical > 0) process.exit(1);
      process.exit(0);
    }
    const report = buildReport([res]);
    const rendered =
      format === "json"
        ? JSON.stringify(report, null, 2)
        : format === "markdown"
          ? formatMarkdown(report)
          : format === "html"
            ? formatHtml(report)
            : formatTable(report);
    if (outFile) fs.writeFileSync(outFile, rendered, "utf8");
    else console.log(rendered);

    if (failOnPii && report.totalFindings > 0) process.exit(1);
    if (failOnCritical && report.bySeverity.critical > 0) process.exit(1);
    process.exit(0);
  }

  const report = scanPath(target, {
    scrub,
    dryRun,
    backup: !noBackup,
  });

  const rendered =
    format === "json"
      ? JSON.stringify(report, null, 2)
      : format === "markdown"
        ? formatMarkdown(report)
        : format === "html"
          ? formatHtml(report)
          : formatTable(report);

  if (outFile) {
    fs.writeFileSync(outFile, rendered, "utf8");
    console.log(`Wrote report to ${outFile}`);
  } else {
    console.log(rendered);
  }

  if (failOnPii && report.totalFindings > 0) process.exit(1);
  if (failOnCritical && report.bySeverity.critical > 0) process.exit(1);
}

main();
