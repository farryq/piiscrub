import { describe, expect, it } from "vitest";
import { scanContent } from "../src/scrubber.js";

describe("piiscrub v0.5.0 detectors", () => {
  it("detects and scrubs MAC addresses, Stripe whsec_ secrets, and npm_ tokens", () => {
    const sample = "MAC=AA:BB:CC:DD:EE:FF HOOK=whsec_DemoSecretABCDEFGHIJ TOK=npm_DemoTokenABCDEFGHIJKLMNO";
    const res = scanContent(sample, "log.txt", { scrub: true, mode: "tag" });
    expect(res.findings.some((f) => f.kind === "mac_address")).toBe(true);
    expect(res.findings.filter((f) => f.kind === "api_key").length).toBe(2);
    expect(res.scrubbedContent).toContain("[REDACTED_MAC]");
    expect(res.scrubbedContent).toContain("[REDACTED_API_KEY]");
  });
});
