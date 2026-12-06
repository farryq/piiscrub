import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  buildDemoReport,
  filterReportWithBaseline,
  formatSarif,
  isValidIban,
  isValidLuhn,
  loadBaseline,
  loadConfig,
  restoreText,
  saveBaseline,
  scanPath,
  scanText,
} from "../src/index.js";

describe("piiscrub v0.3.0", () => {
  it("detects emails, phones, SSNs, Luhn cards, IBANs, DB URIs, Bearer tokens, IPs, and API keys", () => {
    const sample = [
      "Contact: jane.doe@example.org or (415) 555-0142",
      "SSN: 213-45-6789 | Card: 4532-0151-1283-0366 | IBAN: DE89 3704 0044 0532 0130 00",
      "DB: postgres://admin:superpass@db.example.com:5432/app",
      "Auth: Bearer eyJhbGciOiJIUzI1NiJ9_abcdefghijklmnopqrstuvwxyz",
      "IP: 198.51.100.77 | Local: 127.0.0.1 | Key: sk-proj-DemoKeyABCDEFGHIJKLMNOPQRSTUVWXYZ",
    ].join("\n");

    const res = scanText(sample, "sample.txt", { scrub: true });
    const kinds = res.findings.map((f) => f.kind);

    expect(kinds).toContain("email");
    expect(kinds).toContain("phone");
    expect(kinds).toContain("ssn");
    expect(kinds).toContain("credit_card");
    expect(kinds).toContain("iban");
    expect(kinds).toContain("db_uri");
    expect(kinds).toContain("bearer_token");
    expect(kinds).toContain("ipv4");
    expect(kinds).toContain("api_key");
    expect(res.findings.filter((f) => f.kind === "ipv4")).toHaveLength(1);
    expect(res.scrubbedContent).toContain("127.0.0.1");
  });

  it("validates Luhn and IBAN mod-97 checksums", () => {
    expect(isValidLuhn("4532-0151-1283-0366")).toBe(true);
    expect(isValidLuhn("4532-0151-1283-0367")).toBe(false);
    expect(isValidIban("DE89 3704 0044 0532 0130 00")).toBe(true);
    expect(isValidIban("DE89 3704 0044 0532 0130 01")).toBe(false);
  });

  it("supports reversible tokenized redaction and lossless restore for LLM round-trips", () => {
    const prompt = "Email alice@example.com twice: alice@example.com, and cc bob@example.com.";
    const res = scanText(prompt, "prompt.txt", { scrub: true, mode: "token" });

    expect(res.scrubbedContent).toBe("Email [EMAIL_1] twice: [EMAIL_1], and cc [EMAIL_2].");
    expect(restoreText(res.scrubbedContent!, res.tokenMap!)).toBe(prompt);
  });

  it("supports baseline save/diff and .piiscrubrc.json config loading", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "piiscrub-v3-"));
    fs.writeFileSync(path.join(tmp, ".piiscrubrc.json"), JSON.stringify({ excludeKinds: ["ipv4"] }), "utf8");
    fs.writeFileSync(path.join(tmp, "a.txt"), "legacy@example.com 203.0.113.1\n", "utf8");

    const cfg = loadConfig(tmp);
    expect(cfg.excludeKinds).toEqual(["ipv4"]);

    const initial = scanPath(tmp, { excludeKinds: cfg.excludeKinds });
    expect(initial.totalFindings).toBe(1);

    const baselineFile = path.join(tmp, "baseline.json");
    saveBaseline(baselineFile, initial.findings);

    fs.writeFileSync(path.join(tmp, "b.txt"), "new_leak@example.com\n", "utf8");
    const next = scanPath(tmp, { excludeKinds: cfg.excludeKinds });
    const diff = filterReportWithBaseline(next, loadBaseline(baselineFile));
    expect(diff.suppressedByBaseline).toBe(1);
    expect(diff.report.totalFindings).toBe(1);
    expect(diff.report.findings[0].file).toBe("b.txt");
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  it("emits valid SARIF 2.1.0 JSON", () => {
    const { report } = buildDemoReport();
    const sarif = JSON.parse(formatSarif(report));
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].tool.driver.name).toBe("piiscrub");
  });
});
