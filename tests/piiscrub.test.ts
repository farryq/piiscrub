import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  buildDemoReport,
  formatSarif,
  isValidIban,
  isValidLuhn,
  restoreText,
  scanPath,
  scanText,
} from "../src/index.js";

describe("piiscrub v0.2.0", () => {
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
    expect(res.tokenMap).toEqual({
      "[EMAIL_1]": "alice@example.com",
      "[EMAIL_2]": "bob@example.com",
    });
    expect(restoreText(res.scrubbedContent!, res.tokenMap!)).toBe(prompt);
  });

  it("respects .piiscrubignore and --exclude-kind", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "piiscrub-ign-"));
    fs.writeFileSync(path.join(tmp, ".piiscrubignore"), "fixtures/\n", "utf8");
    fs.mkdirSync(path.join(tmp, "fixtures"));
    fs.writeFileSync(path.join(tmp, "fixtures", "fake.txt"), "fake@example.com\n", "utf8");
    fs.writeFileSync(path.join(tmp, "live.txt"), "real@example.com 203.0.113.9\n", "utf8");

    const report = scanPath(tmp, { excludeKinds: ["ipv4"] });
    expect(report.scannedFiles).toBe(1);
    expect(report.totalFindings).toBe(1);
    expect(report.findings[0].kind).toBe("email");
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  it("emits valid SARIF 2.1.0 JSON", () => {
    const { report } = buildDemoReport();
    const sarif = JSON.parse(formatSarif(report));
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].tool.driver.name).toBe("piiscrub");
    expect(sarif.runs[0].results.length).toBeGreaterThanOrEqual(7);
  });
});
