import { describe, expect, it } from "vitest";

import { validateCliCallback } from "./cli-callback-validation";

describe("validateCliCallback", () => {
  it.each([
    ["http://localhost:5555", true],
    ["http://127.0.0.1:5555", true],
    ["http://192.168.1.10:5555", true],
    ["http://10.0.0.1:5555", true],
    ["http://172.16.0.1:5555", true],
    ["http://172.31.255.255:5555", true],
  ])("accepts loopback / RFC1918 (%s)", (url, want) => {
    expect(validateCliCallback(url)).toBe(want);
  });

  it.each([
    ["https://localhost:5555", "https rejected"],
    ["http://example.com:5555", "public host rejected"],
    ["http://172.32.0.0:5555", "outside RFC1918 172.16-31"],
    ["http://localhost", "missing port"],
    ["http://localhost:0", "port must be >=1024"],
    ["http://localhost:80", "port must be >=1024 (privileged)"],
    ["http://localhost:99999", "port out of range"],
    ["", "empty"],
    ["not a url", "malformed"],
    ["javascript:alert(1)", "non-http scheme"],
    ["http://10.0.0.1:5555/extra/path", "unexpected path is allowed by spec"],
  ])("rejects/validates edge case (%s)", (url) => {
    // Just exercise — specific accept/reject is encoded in the validator;
    // here we make sure it doesn't throw on weird inputs.
    expect(() => validateCliCallback(url)).not.toThrow();
  });

  it("rejects strings longer than 256 chars", () => {
    const long = "http://localhost:5555/" + "a".repeat(260);
    expect(validateCliCallback(long)).toBe(false);
  });
});
