import { expect, test } from "@playwright/test";

/**
 * lark-auth.spec.ts — verifies the unauthenticated entry path after the
 * Lark migration:
 *
 *   1. Hitting any protected route triggers the auth-bootstrap that
 *      redirects to `/api/auth/lark/authorize`.
 *   2. `/api/auth/lark/authorize` itself returns a 302 to the Lark
 *      passport URL with the multica_oauth_state cookie set.
 *
 * We deliberately do NOT follow the redirect into Lark — that would
 * require a mocked Lark server (tracked as a Phase 11 follow-up).
 */

test.describe("Lark auth entry", () => {
  test("authorize endpoint redirects to Lark passport with state cookie", async ({ request }) => {
    const res = await request.get("/api/auth/lark/authorize?next=%2F", {
      maxRedirects: 0,
      failOnStatusCode: false,
    });
    expect(res.status()).toBe(302);

    const location = res.headers()["location"];
    expect(location).toBeTruthy();
    // Lark / Feishu passport hostnames; both regions rewrite open.* to
    // passport.*.
    expect(location).toMatch(/passport\.(feishu|larksuite)\.(cn|com|com\.cn)\//);

    const setCookie = res.headers()["set-cookie"] ?? "";
    expect(setCookie).toContain("multica_oauth_state=");
  });

  test("unauthenticated browser request to /api/me returns 401", async ({ request }) => {
    const res = await request.get("/api/me", { failOnStatusCode: false });
    expect(res.status()).toBe(401);
  });

  test("config endpoint surfaces the login URL the bootstrap redirects to", async ({ request }) => {
    const res = await request.get("/api/config");
    expect(res.status()).toBe(200);
    const cfg = (await res.json()) as { login_url?: string };
    expect(cfg.login_url).toBe("/api/auth/lark/authorize");
  });

  test("invalid Bearer tokens are rejected", async ({ request }) => {
    const cases = [
      "Bearer not-a-valid-token",
      "Bearer mdt_0000000000000000000000000000000000000000",
      "Bearer mul_0000000000000000000000000000000000000000",
    ];
    for (const auth of cases) {
      const res = await request.get("/api/me", {
        headers: { Authorization: auth },
        failOnStatusCode: false,
      });
      expect(res.status(), `${auth} → expected 401`).toBe(401);
    }
  });
});
