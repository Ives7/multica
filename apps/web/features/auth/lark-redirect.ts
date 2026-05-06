/**
 * Loop-broken redirect helper for the global auth-bootstrap.
 *
 * When the API returns 401 we want to send the user to the Lark
 * authorize endpoint, preserving where they were trying to go via
 * `?next=`. But the redirect carries a risk: a misconfigured server (or
 * a tenant rejection that lands the user back on `/`) creates an
 * infinite loop — 401 → /api/auth/lark/authorize → callback fails →
 * 401 → ... — that pegs the device CPU and exfiltrates state cookies
 * to passport.feishu.cn until the browser tab is closed.
 *
 * The fix is the same circuit-breaker pattern g0 uses: stamp the time
 * of every redirect we initiate into sessionStorage, count the stamps
 * inside a sliding 60-second window, and refuse to redirect after the
 * second one. The user gets routed to /auth/error?code=LOGIN_LOOP
 * instead, which the auth-bootstrap whitelists as a public path so it
 * cannot itself loop.
 */

export const STAMPS_KEY = "authRedirectStamps";
const LOOP_WINDOW_MS = 60_000;
const LOOP_LIMIT = 2;

/** Returns the timestamps from `stamps` that fall within the rolling window. */
export function filterRecentStamps(
  stamps: readonly number[],
  now: number,
  windowMs: number = LOOP_WINDOW_MS,
): number[] {
  return stamps.filter((t) => now - t < windowMs);
}

/** True when enough recent stamps have accumulated to trip the breaker. */
export function shouldBreakLoop(
  stamps: readonly number[],
  now: number,
  limit: number = LOOP_LIMIT,
  windowMs: number = LOOP_WINDOW_MS,
): boolean {
  return filterRecentStamps(stamps, now, windowMs).length >= limit;
}

/** Append the current stamp; older stamps outside the window are dropped. */
export function pushStamp(
  stamps: readonly number[],
  now: number,
  windowMs: number = LOOP_WINDOW_MS,
): number[] {
  return [...filterRecentStamps(stamps, now, windowMs), now];
}

export function readStamps(storage: Storage = window.sessionStorage): number[] {
  try {
    const raw = storage.getItem(STAMPS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((x): x is number => typeof x === "number");
  } catch {
    return [];
  }
}

export function writeStamps(
  stamps: readonly number[],
  storage: Storage = window.sessionStorage,
): void {
  storage.setItem(STAMPS_KEY, JSON.stringify(stamps));
}

export function clearStamps(storage: Storage = window.sessionStorage): void {
  storage.removeItem(STAMPS_KEY);
}

/**
 * Build the URL we redirect 401-targets to. The `next` param round-trips
 * the user back to the page they wanted after Lark sign-in succeeds.
 * Encoded with encodeURIComponent so paths with `?` / `&` survive the
 * round-trip; the server re-validates against an allowlist regex
 * before honouring it (see SanitizeNext on the Go side).
 */
export function buildLarkLoginUrl(pathname: string, search: string): string {
  const next = `${pathname}${search}`;
  return `/api/auth/lark/authorize?next=${encodeURIComponent(next)}`;
}

/**
 * Pages that must NOT trigger the Lark redirect on 401. /auth/error is
 * the breaker landing page; /auth/handoff is post-login and protected
 * by its own logic; /api/auth/lark/callback is the OAuth callback
 * itself (the SPA never actually renders it, but listing it here is
 * defense in depth).
 */
export const PUBLIC_PATHS: readonly string[] = [
  "/auth/error",
  "/api/auth/lark/callback",
];

export function isPublicPath(pathname: string): boolean {
  return PUBLIC_PATHS.some((p) => pathname === p || pathname.startsWith(`${p}/`));
}
