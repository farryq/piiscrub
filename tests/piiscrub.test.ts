import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { buildDemoReport, isValidLuhn, scanPath, scanText } from "../src/index.js";

describe("piiscrub", () => {
  it("detects and redacts emails, phones, SSNs, Luhn credit cards, IPs, and API keys", () => {
    const sample = [
      "Contact: jane.doe@example.org or (415) 555-0142",
      "SSN: 213-45-6789 | Card: 4532-0151-1283-0366",
      "IP: 198.51.100.77 | Local: 127.0.0.1 | Key: sk-proj-DemoKeyABCDEFGHIJKLMNOPQRSTUVWXYZ",
    ].join("\n");

    const res = scanText(sample, "sample.txt", true);
    const kinds = res.findings.map((f) => f.kind);

    expect(kinds).toContain("email");
    expect(kinds).toContain("phone");
    expect(kinds).toContain("ssn");
    expect(kinds).toContain("credit_card");
    expect(kinds).toContain("ipv4");
    expect(kinds).toContain("api_key");
    expect(res.findings.filter((f) => f.kind === "ipv4")).toHaveLength(1); // skips 127.0.0.1
    expect(res.scrubbedContent).toContain("[REDACTED_EMAIL]");
    expect(res.scrubbedContent).toContain("[REDACTED_CARD]");
    expect(res.scrubbedContent).toContain("[REDACTED_API_KEY]");
    expect(res.scrubbedContent).toContain("127.0.0.1");
  });

  it("validates Luhn checksum to avoid false-positive numeric IDs", () => {
    expect(isValidLuhn("4532-0151-1283-0366")).toBe(true);
    expect(isValidLuhn("4532-0151-1283-0367")).toBe(false);
  });

  it("scrubs files in-place with backup", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "piiscrub-"));
    const fp = path.join(tmp, "prompts.jsonl");
    fs.writeFileSync(fp, `{"email":"bob@example.com","ssn":"234-56-7890"}\n`, "utf8");

    const report = scanPath(tmp, { scrub: true, backup: true });
    expect(report.totalFindings).toBe(2);
    expect(report.scrubbedFiles).toHaveLength(1);
    expect(fs.existsSync(`${fp}.piiscrub.bak`)).toBe(true);

    const scrubbed = fs.readFileSync(fp, "utf8");
    expect(scrubbed).toContain("[REDACTED_EMAIL]");
    expect(scrubbed).toContain("[REDACTED_SSN]");
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  it("builds demo report cleanly", () => {
    const { report, sampleRedacted } = buildDemoReport();
    expect(report.totalFindings).toBeGreaterThanOrEqual(5);
    expect(sampleRedacted).toContain("[REDACTED_EMAIL]");
  });
});
