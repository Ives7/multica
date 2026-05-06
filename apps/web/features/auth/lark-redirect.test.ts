import { describe, expect, it } from "vitest";

import {
  buildLarkLoginUrl,
  filterRecentStamps,
  isPublicPath,
  pushStamp,
  shouldBreakLoop,
} from "./lark-redirect";

describe("filterRecentStamps", () => {
  it("keeps stamps within the window", () => {
    const now = 1_000;
    expect(filterRecentStamps([900, 950, 999], now, 60_000)).toEqual([900, 950, 999]);
  });

  it("drops stamps older than the window", () => {
    const now = 70_000;
    expect(filterRecentStamps([5, 10_000, 60_001], now, 60_000)).toEqual([10_000, 60_001]);
  });
});

describe("shouldBreakLoop", () => {
  it("does not break for 1 stamp", () => {
    expect(shouldBreakLoop([1_000], 2_000)).toBe(false);
  });

  it("breaks at the configured limit", () => {
    expect(shouldBreakLoop([1_000, 1_500], 2_000)).toBe(true);
  });

  it("ignores stamps outside the window", () => {
    // Window is 60_000ms by default; stamps at 0 and 1 fall outside.
    expect(shouldBreakLoop([0, 1, 100_000], 100_000)).toBe(false);
  });
});

describe("pushStamp", () => {
  it("appends and prunes", () => {
    const out = pushStamp([5, 10, 60_010], 80_000, 60_000);
    expect(out).toEqual([60_010, 80_000]);
  });
});

describe("buildLarkLoginUrl", () => {
  it("encodes pathname and search into next param", () => {
    expect(buildLarkLoginUrl("/foo/bar", "?q=1&r=2")).toBe(
      "/api/auth/lark/authorize?next=%2Ffoo%2Fbar%3Fq%3D1%26r%3D2",
    );
  });

  it("handles empty search", () => {
    expect(buildLarkLoginUrl("/", "")).toBe("/api/auth/lark/authorize?next=%2F");
  });
});

describe("isPublicPath", () => {
  it("matches /auth/error exactly", () => {
    expect(isPublicPath("/auth/error")).toBe(true);
  });

  it("matches /auth/error subpaths", () => {
    expect(isPublicPath("/auth/error/foo")).toBe(true);
  });

  it("rejects unrelated paths", () => {
    expect(isPublicPath("/auth/handoff")).toBe(false);
    expect(isPublicPath("/issues")).toBe(false);
  });
});
