"use client";

import { usePathname, useSearchParams } from "next/navigation";
import { type ReactNode, useEffect, useState } from "react";

import { ApiError } from "@multica/core/api/client";
import { useAuthStore } from "@multica/core/auth";

import {
  buildLarkLoginUrl,
  clearStamps,
  isPublicPath,
  pushStamp,
  readStamps,
  shouldBreakLoop,
  writeStamps,
} from "./lark-redirect";

type Status = "unknown" | "ready" | "unavailable" | "network-error";

interface AuthBootstrapProps {
  children: ReactNode;
}

/**
 * Global wrapper that runs `getMe()` on every page load and decides:
 *
 *  - 200      → render children, the SPA is authenticated
 *  - 401      → redirect to Lark authorize (with circuit breaker)
 *  - 503      → render "service unavailable", DO NOT redirect (a Redis
 *               outage would otherwise feed every user into a useless
 *               OAuth round-trip)
 *  - network  → render retry UI, no redirect
 *
 * Public paths (defined in lark-redirect.PUBLIC_PATHS) skip the
 * redirect — they need to render even when the user has no session.
 */
export function AuthBootstrap({ children }: AuthBootstrapProps) {
  const pathname = usePathname() ?? "/";
  const searchParams = useSearchParams();
  const setUser = useAuthStore((s) => s.setUser);
  const [status, setStatus] = useState<Status>("unknown");

  useEffect(() => {
    let cancelled = false;
    const search = searchParams ? `?${searchParams.toString()}` : "";

    (async () => {
      try {
        const { api } = await import("@multica/core/platform");
        const user = await api.getMe();
        if (cancelled) return;
        setUser(user);
        clearStamps();
        setStatus("ready");
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError) {
          if (err.status === 401) {
            if (isPublicPath(pathname)) {
              setStatus("ready");
              return;
            }
            const now = Date.now();
            const stamps = readStamps();
            if (shouldBreakLoop(stamps, now)) {
              window.location.assign("/auth/error?code=LOGIN_LOOP");
              return;
            }
            writeStamps(pushStamp(stamps, now));
            window.location.assign(buildLarkLoginUrl(pathname, search));
            return;
          }
          if (err.status === 503) {
            setStatus("unavailable");
            return;
          }
        }
        // Anything else (transport failure, CORS preflight blocked,
        // server returned a 5xx that wasn't 503): show retry UI but
        // don't redirect — bouncing the user to Lark when the API is
        // generally broken just spawns more failed callbacks.
        setStatus("network-error");
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [pathname, searchParams, setUser]);

  if (status === "unknown") {
    return <BootSkeleton />;
  }
  if (status === "unavailable") {
    return <ServiceUnavailable />;
  }
  if (status === "network-error") {
    return <NetworkError />;
  }
  return <>{children}</>;
}

function BootSkeleton() {
  // Minimal — we only render this for the first ~200ms in the happy
  // path. Anything more elaborate flashes and feels worse than a
  // momentary blank.
  return <div style={{ minHeight: "100vh" }} aria-busy="true" />;
}

function ServiceUnavailable() {
  return (
    <div style={containerStyle}>
      <h1>Service unavailable</h1>
      <p>The session store is not reachable. Please retry in a moment.</p>
      <button type="button" onClick={() => window.location.reload()}>
        Retry
      </button>
    </div>
  );
}

function NetworkError() {
  return (
    <div style={containerStyle}>
      <h1>Network error</h1>
      <p>We couldn’t reach the server. Check your connection and retry.</p>
      <button type="button" onClick={() => window.location.reload()}>
        Retry
      </button>
    </div>
  );
}

const containerStyle: React.CSSProperties = {
  minHeight: "100vh",
  display: "flex",
  flexDirection: "column",
  alignItems: "center",
  justifyContent: "center",
  gap: 12,
  padding: 24,
  textAlign: "center",
};
