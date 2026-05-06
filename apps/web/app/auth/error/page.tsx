"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense } from "react";

import { errorMessage } from "@/features/auth/error-messages";

/**
 * Fallback page for OAuth callback failures and the auth-bootstrap
 * loop-breaker. Reached via 302 from the server-side callback (`code=`
 * carries the failure category) or via window.location.assign from
 * the client-side bootstrap (`code=LOGIN_LOOP`).
 *
 * Listed in lark-redirect.PUBLIC_PATHS so it cannot itself trigger an
 * infinite redirect.
 */
export default function AuthErrorPage() {
  return (
    <Suspense fallback={null}>
      <Inner />
    </Suspense>
  );
}

function Inner() {
  const sp = useSearchParams();
  const code = sp?.get("code") ?? "UNKNOWN";
  return (
    <div style={containerStyle}>
      <h1 style={{ fontSize: 24, marginBottom: 16 }}>登录失败</h1>
      <p style={{ marginBottom: 24, color: "#666" }}>{errorMessage(code)}</p>
      <p style={{ fontSize: 12, color: "#999", marginBottom: 24 }}>
        错误代码: <code>{code}</code>
      </p>
      <Link
        href="/api/auth/lark/authorize"
        style={{
          display: "inline-block",
          padding: "8px 16px",
          background: "#1a73e8",
          color: "#fff",
          textDecoration: "none",
          borderRadius: 4,
        }}
      >
        重新登录
      </Link>
    </div>
  );
}

const containerStyle: React.CSSProperties = {
  minHeight: "100vh",
  display: "flex",
  flexDirection: "column",
  alignItems: "center",
  justifyContent: "center",
  gap: 4,
  padding: 24,
  textAlign: "center",
};
