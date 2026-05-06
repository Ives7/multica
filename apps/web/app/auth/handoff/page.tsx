"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useRef, useState } from "react";

import { validateCliCallback } from "@multica-views/auth/cli-callback-validation";

/**
 * Post-login landing page for the desktop / CLI flows. Already
 * authenticated (sid cookie was set by the OAuth callback) — issues
 * a fresh PAT, stashes it under a one-shot nonce, and forwards the
 * nonce (NOT the PAT) to the native client via either:
 *
 *   - multica://auth/callback?nonce=...  (desktop deep link)
 *   - http://localhost:PORT?nonce=...&state=...  (CLI local server)
 *
 * The PAT itself is fetched server-side by the native client when it
 * POSTs the nonce to /api/handoff/redeem. This is what keeps the PAT
 * out of the browser URL bar / history / deep-link handler logs.
 */
export default function HandoffPage() {
  return (
    <Suspense fallback={<Status text="Preparing handoff..." />}>
      <Inner />
    </Suspense>
  );
}

function Inner() {
  const sp = useSearchParams();
  const platform = sp?.get("platform") ?? "";
  const cliCallback = sp?.get("cli_callback") ?? "";
  const cliState = sp?.get("cli_state") ?? "";
  const [error, setError] = useState<string | null>(null);
  const [showFallback, setShowFallback] = useState(false);
  const triggeredRef = useRef(false);

  // Decide kind from inputs. desktop platform = native deep link;
  // cli_callback presence = CLI local server. Both branches mint a
  // PAT, the only difference is the destination URL.
  const kind: "desktop" | "cli" | null =
    platform === "desktop"
      ? "desktop"
      : cliCallback
        ? "cli"
        : null;

  useEffect(() => {
    if (kind === null) {
      setError("缺少 handoff 类型,无法继续");
      return;
    }
    if (kind === "cli" && !validateCliCallback(cliCallback)) {
      setError("无效的本地回调地址");
      return;
    }
    if (triggeredRef.current) return;
    triggeredRef.current = true;

    (async () => {
      try {
        const { api } = await import("@multica/core/platform");
        const { nonce } = await api.issueHandoffNonce(kind);
        const target =
          kind === "desktop"
            ? `multica://auth/callback?nonce=${encodeURIComponent(nonce)}`
            : `${cliCallback}?nonce=${encodeURIComponent(nonce)}&state=${encodeURIComponent(cliState)}`;
        window.location.href = target;
        // If the deep link / loopback handoff doesn't take effect within
        // 3s (custom-protocol handler not installed, port closed, etc.)
        // surface a manual retry link.
        setTimeout(() => setShowFallback(true), 3000);
      } catch (err) {
        setError(err instanceof Error ? err.message : "颁发 handoff 失败");
      }
    })();
  }, [kind, cliCallback, cliState]);

  if (error) return <Status text={error} />;
  return (
    <Status
      text="正在打开 Multica..."
      footer={
        showFallback ? (
          <button type="button" onClick={() => window.location.reload()}>
            未自动跳转?重新尝试
          </button>
        ) : null
      }
    />
  );
}

function Status({ text, footer }: { text: string; footer?: React.ReactNode }) {
  return (
    <div
      style={{
        minHeight: "100vh",
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        gap: 16,
        padding: 24,
        textAlign: "center",
      }}
    >
      <h1>{text}</h1>
      {footer}
    </div>
  );
}
