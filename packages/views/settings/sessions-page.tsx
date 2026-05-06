"use client";

import { useEffect, useState } from "react";

interface Session {
  sid_prefix: string;
  label: string;
  ip: string;
  user_agent: string;
  created_at: string;
  last_seen_at: string;
  is_current: boolean;
}

interface SessionsApi {
  listSessions(): Promise<{ sessions: Session[] }>;
  revokeOtherSessions(): Promise<{ revoked: number }>;
  revokeSession(prefix: string): Promise<void>;
}

interface SessionsPageProps {
  api: SessionsApi;
}

/**
 * Sessions management page — lists every active session for the
 * current user and offers two destructive actions:
 *
 *   - Revoke a single session (by its 8-char prefix; full sid never
 *     reaches the client).
 *   - Revoke all other sessions (preserves the caller's current one).
 *
 * The current session row gets a "current" badge and disables the
 * single-revoke button — to log out of the current device, the user
 * uses the regular logout flow.
 */
export function SessionsPage({ api }: SessionsPageProps) {
  const [sessions, setSessions] = useState<Session[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  async function refresh() {
    setError(null);
    try {
      const { sessions } = await api.listSessions();
      setSessions(sessions);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load sessions");
    }
  }

  useEffect(() => {
    refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function handleRevokeOthers() {
    if (!confirm("登出其他所有设备?")) return;
    setBusy("others");
    try {
      await api.revokeOtherSessions();
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to revoke sessions");
    } finally {
      setBusy(null);
    }
  }

  async function handleRevoke(prefix: string) {
    if (!confirm(`撤销会话 ${prefix}…?`)) return;
    setBusy(prefix);
    try {
      await api.revokeSession(prefix);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to revoke session");
    } finally {
      setBusy(null);
    }
  }

  if (sessions === null && !error) return <div>Loading sessions...</div>;

  return (
    <div style={{ padding: 24 }}>
      <h1>登录会话</h1>
      {error && <p style={{ color: "red" }}>{error}</p>}
      <div style={{ marginBottom: 16 }}>
        <button type="button" onClick={handleRevokeOthers} disabled={busy === "others"}>
          {busy === "others" ? "处理中..." : "登出其他所有设备"}
        </button>
      </div>
      <table style={{ width: "100%", borderCollapse: "collapse" }}>
        <thead>
          <tr>
            <th align="left">设备</th>
            <th align="left">IP</th>
            <th align="left">最后活动</th>
            <th align="left">会话 ID</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {(sessions ?? []).map((s) => (
            <tr key={s.sid_prefix} style={{ borderTop: "1px solid #eee" }}>
              <td style={{ padding: "8px 0" }}>
                {s.label}
                {s.is_current && (
                  <span
                    style={{
                      marginLeft: 8,
                      padding: "2px 6px",
                      background: "#e8f0fe",
                      color: "#1a73e8",
                      borderRadius: 4,
                      fontSize: 12,
                    }}
                  >
                    当前
                  </span>
                )}
              </td>
              <td>{s.ip}</td>
              <td>{new Date(s.last_seen_at).toLocaleString()}</td>
              <td>
                <code>{s.sid_prefix}…</code>
              </td>
              <td>
                {!s.is_current && (
                  <button
                    type="button"
                    onClick={() => handleRevoke(s.sid_prefix)}
                    disabled={busy === s.sid_prefix}
                  >
                    {busy === s.sid_prefix ? "..." : "撤销"}
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
