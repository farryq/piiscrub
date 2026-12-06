import type { ScrubReport } from "./scrubber.js";

function pad(str: string, width: number): string {
  return str.length >= width ? str.slice(0, width) : str + " ".repeat(width - str.length);
}

export function formatTable(report: ScrubReport): string {
  const lines: string[] = [];
  lines.push("");
  lines.push("  piiscrub v0.2.0 — Local PII & Secret Scrubber");
  lines.push("");
  lines.push(
    `  Files scanned: ${report.scannedFiles} · Files with findings: ${report.filesWithFindings} · Total findings: ${report.totalFindings}`
  );
  lines.push(
    `  Critical: ${report.bySeverity.critical} · High: ${report.bySeverity.high} · Medium: ${report.bySeverity.medium}`
  );

  if (report.findings.length === 0) {
    lines.push("");
    lines.push("  No PII or secrets detected.");
    lines.push("");
    return lines.join("\n");
  }

  const col1 = 10;
  const col2 = 13;
  const col3 = 32;
  const col4 = 24;
  const sep = `├${"─".repeat(col1 + 2)}┼${"─".repeat(col2 + 2)}┼${"─".repeat(col3 + 2)}┼${"─".repeat(col4 + 2)}┤`;
  const top = `┌${"─".repeat(col1 + 2)}┬${"─".repeat(col2 + 2)}┬${"─".repeat(col3 + 2)}┬${"─".repeat(col4 + 2)}┐`;
  const bot = `└${"─".repeat(col1 + 2)}┴${"─".repeat(col2 + 2)}┴${"─".repeat(col3 + 2)}┴${"─".repeat(col4 + 2)}┘`;

  lines.push("");
  lines.push(top);
  lines.push(
    `│ ${pad("Severity", col1)} │ ${pad("Type", col2)} │ ${pad("Location", col3)} │ ${pad("Masked Sample", col4)} │`
  );
  lines.push(sep);

  for (const f of report.findings.slice(0, 50)) {
    const loc = `${f.file}:${f.line}:${f.column}`;
    lines.push(
      `│ ${pad(f.severity.toUpperCase(), col1)} │ ${pad(f.kind, col2)} │ ${pad(loc, col3)} │ ${pad(f.masked, col4)} │`
    );
  }
  lines.push(bot);

  if (report.findings.length > 50) {
    lines.push(`  ... and ${report.findings.length - 50} more findings.`);
  }
  if (report.scrubbedFiles.length > 0) {
    lines.push("");
    lines.push(`  Scrubbed ${report.scrubbedFiles.length} file(s) in-place.`);
  }
  lines.push("");
  return lines.join("\n");
}

export function formatMarkdown(report: ScrubReport): string {
  const lines: string[] = [];
  lines.push("## piiscrub — PII & Secret Audit");
  lines.push("");
  lines.push(
    `- **Files scanned**: ${report.scannedFiles} | **Files with findings**: ${report.filesWithFindings} | **Total findings**: ${report.totalFindings}`
  );
  lines.push(
    `- **Critical**: ${report.bySeverity.critical} | **High**: ${report.bySeverity.high} | **Medium**: ${report.bySeverity.medium}`
  );
  lines.push("");

  if (report.findings.length === 0) {
    lines.push("No PII or secrets detected.");
    return lines.join("\n");
  }

  lines.push("| Severity | Type | Location | Masked | Replacement |");
  lines.push("| --- | --- | --- | --- | --- |");
  for (const f of report.findings) {
    lines.push(
      `| ${f.severity.toUpperCase()} | \`${f.kind}\` | \`${f.file}:${f.line}:${f.column}\` | \`${f.masked}\` | \`${f.placeholder}\` |`
    );
  }
  return lines.join("\n");
}

export function formatSarif(report: ScrubReport): string {
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "piiscrub",
            version: "0.2.0",
            informationUri: "https://github.com/farryq/piiscrub",
          },
        },
        results: report.findings.map((f) => ({
          ruleId: `piiscrub/${f.kind}`,
          level: f.severity === "critical" ? "error" : f.severity === "high" ? "warning" : "note",
          message: {
            text: `Detected ${f.kind} (${f.masked}); recommended replacement: ${f.placeholder}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line, startColumn: f.column },
              },
            },
          ],
        })),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}

function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function formatHtml(report: ScrubReport): string {
  const rows = report.findings
    .map(
      (f) =>
        `<tr><td><span class="badge ${f.severity}">${esc(f.severity.toUpperCase())}</span></td><td><code>${esc(f.kind)}</code></td><td><code>${esc(f.file)}:${f.line}:${f.column}</code></td><td><code>${esc(f.masked)}</code></td><td><code>${esc(f.placeholder)}</code></td></tr>`
    )
    .join("\n");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>piiscrub Audit Report</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px; }
  .card { max-width: 980px; margin: 0 auto; background: #1e293b; border-radius: 12px; padding: 24px; box-shadow: 0 10px 30px rgba(0,0,0,0.35); }
  h1 { margin-top: 0; font-size: 22px; }
  .stats { display: flex; gap: 16px; margin-bottom: 20px; flex-wrap: wrap; }
  .stat { background: #0f172a; padding: 12px 16px; border-radius: 8px; font-size: 14px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 10px; border-bottom: 1px solid #334155; }
  th { color: #94a3b8; font-weight: 600; }
  .badge { padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
  .critical { background: #dc2626; color: #fff; }
  .high { background: #ea580c; color: #fff; }
  .medium { background: #ca8a04; color: #fff; }
  code { background: #0f172a; padding: 2px 5px; border-radius: 4px; }
</style>
</head>
<body>
<div class="card">
  <h1>piiscrub — PII &amp; Secret Audit Report</h1>
  <div class="stats">
    <div class="stat">Files scanned: <strong>${report.scannedFiles}</strong></div>
    <div class="stat">Total findings: <strong>${report.totalFindings}</strong></div>
    <div class="stat">Critical: <strong>${report.bySeverity.critical}</strong></div>
    <div class="stat">High: <strong>${report.bySeverity.high}</strong></div>
    <div class="stat">Medium: <strong>${report.bySeverity.medium}</strong></div>
  </div>
  <table>
    <thead><tr><th>Severity</th><th>Type</th><th>Location</th><th>Masked</th><th>Replacement</th></tr></thead>
    <tbody>${rows || '<tr><td colspan="5">No PII or secrets detected.</td></tr>'}</tbody>
  </table>
</div>
</body>
</html>`;
}
