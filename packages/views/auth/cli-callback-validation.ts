/**
 * Validate that a `cli_callback` URL is safe to redirect to. The CLI
 * launches a local HTTP server on an ephemeral port and passes its URL
 * via the OAuth state — anything else (an attacker-controlled host, a
 * non-loopback IP, a non-HTTP scheme) would let a malicious page
 * exfiltrate the handoff nonce.
 *
 * Constraints:
 *   - http:// scheme only (https on localhost is operationally absurd)
 *   - hostname is loopback (localhost / 127.0.0.1 / ::1) OR RFC1918
 *     private (10.x, 172.16-31.x, 192.168.x). The private ranges allow
 *     a CLI running on a developer's LAN to receive the callback from
 *     a phone or other device on the same network.
 *   - port must be in [1, 65535]; we additionally cap to >=1024 for
 *     unprivileged-port hygiene.
 */
export function validateCliCallback(raw: string): boolean {
  if (!raw || raw.length > 256) return false;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return false;
  }
  if (url.protocol !== "http:") return false;

  const host = url.hostname;
  if (host === "localhost" || host === "127.0.0.1" || host === "::1") {
    return validatePort(url.port);
  }
  if (isRfc1918(host)) return validatePort(url.port);
  return false;
}

function validatePort(p: string): boolean {
  if (!p) return false;
  const n = Number(p);
  return Number.isInteger(n) && n >= 1024 && n <= 65535;
}

function isRfc1918(host: string): boolean {
  // Strict dotted-quad parse — rejects ambiguous forms like "10.0.0"
  // or IPv6 addresses that would happen to start with "10".
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  const nums = parts.map(Number);
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = nums as [number, number, number, number];
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}
