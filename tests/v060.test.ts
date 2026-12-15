import { describe, expect, it } from "vitest";
import { createRedactionSession } from "../src/index.js";

describe("piiscrub v0.6.0 createRedactionSession", () => {
  it("keeps consistent reversible tokens across turns and restores original values", () => {
    const session = createRedactionSession();
    const s1 = session.scrub("Contact alice@example.com for key review");
    const s2 = session.scrub("Reply to alice@example.com immediately");
    expect(s1).not.toContain("alice@example.com");
    const tokens = Object.keys(session.getMapping());
    expect(tokens).toHaveLength(1);
    expect(s1).toContain(tokens[0]);
    expect(s2).toContain(tokens[0]);
    expect(session.restore(`Sent summary to ${tokens[0]}.`)).toBe("Sent summary to alice@example.com.");
  });
});
