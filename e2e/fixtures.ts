/**
 * TestApiClient — lightweight API helper for E2E test data setup/teardown.
 *
 * After the Lark migration, the only long-lived user credential the API
 * accepts is a Personal Access Token (Bearer mul_<...>). E2E setup therefore
 * upserts the test user via SQL and mints a PAT directly, bypassing the OAuth
 * round-trip. Browser-side sessions still require a sid cookie; those flows
 * live in lark-auth.spec.ts until a mocked Lark server is wired in.
 */

import "./env";
import { createHash, randomBytes } from "crypto";

import pg from "pg";

const API_BASE =
  process.env.NEXT_PUBLIC_API_URL ||
  `http://localhost:${process.env.PORT || "8080"}`;
const DATABASE_URL =
  process.env.DATABASE_URL ??
  "postgres://multica:multica@localhost:5432/multica?sslmode=disable";

interface TestWorkspace {
  id: string;
  name: string;
  slug: string;
}

function generatePAT(): string {
  return "mul_" + randomBytes(20).toString("hex");
}

function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

export class TestApiClient {
  private token: string | null = null;
  private workspaceSlug: string | null = null;
  private workspaceId: string | null = null;
  private createdIssueIds: string[] = [];

  async login(email: string, name: string) {
    const client = new pg.Client(DATABASE_URL);
    await client.connect();
    try {
      const unionId = `e2e:${email}`;
      const upsert = await client.query<{ id: string }>(
        `
        INSERT INTO "user" (
          name,
          email,
          union_id,
          open_id,
          tenant_key,
          onboarded_at,
          starter_content_state
        )
        VALUES ($1, $2, $3, $4, $5, now(), 'skipped_legacy')
        ON CONFLICT (union_id) DO UPDATE SET
          name = EXCLUDED.name,
          email = EXCLUDED.email,
          open_id = EXCLUDED.open_id,
          tenant_key = EXCLUDED.tenant_key,
          onboarded_at = COALESCE("user".onboarded_at, now()),
          starter_content_state = COALESCE("user".starter_content_state, 'skipped_legacy')
        RETURNING id
        `,
        [name, email, unionId, `open:${email}`, "e2e-tenant"],
      );
      const userId = upsert.rows[0].id;

      await client.query(
        `DELETE FROM personal_access_token WHERE user_id = $1 AND name = 'e2e-pat'`,
        [userId],
      );

      const raw = generatePAT();
      await client.query(
        `
        INSERT INTO personal_access_token (
          user_id,
          name,
          token_hash,
          token_prefix,
          expires_at,
          device_kind
        )
        VALUES ($1, 'e2e-pat', $2, $3, NULL, NULL)
        `,
        [userId, hashToken(raw), raw.slice(0, 8)],
      );

      this.token = raw;
      return { token: raw, user: { id: userId, email, name } };
    } finally {
      await client.end();
    }
  }

  async getWorkspaces(): Promise<TestWorkspace[]> {
    const res = await this.authedFetch("/api/workspaces");
    return res.json();
  }

  setWorkspaceId(id: string) {
    this.workspaceId = id;
  }

  setWorkspaceSlug(slug: string) {
    this.workspaceSlug = slug;
  }

  getWorkspaceSlug() {
    return this.workspaceSlug;
  }

  async ensureWorkspace(name = "E2E Workspace", slug = "e2e-workspace") {
    const workspaces = await this.getWorkspaces();
    const workspace =
      workspaces.find((item) => item.slug === slug) ?? workspaces[0];
    if (workspace) {
      this.workspaceId = workspace.id;
      this.workspaceSlug = workspace.slug;
      return workspace;
    }

    const res = await this.authedFetch("/api/workspaces", {
      method: "POST",
      body: JSON.stringify({ name, slug }),
    });
    if (res.ok) {
      const created = (await res.json()) as TestWorkspace;
      this.workspaceId = created.id;
      this.workspaceSlug = created.slug;
      return created;
    }

    const refreshed = await this.getWorkspaces();
    const created =
      refreshed.find((item) => item.slug === slug) ?? refreshed[0];
    if (created) {
      this.workspaceId = created.id;
      this.workspaceSlug = created.slug;
      return created;
    }

    throw new Error(
      `Failed to ensure workspace ${slug}: ${res.status} ${res.statusText}`,
    );
  }

  async createIssue(title: string, opts?: Record<string, unknown>) {
    const res = await this.authedFetch("/api/issues", {
      method: "POST",
      body: JSON.stringify({ title, ...opts }),
    });
    const issue = await res.json();
    this.createdIssueIds.push(issue.id);
    return issue;
  }

  async deleteIssue(id: string) {
    await this.authedFetch(`/api/issues/${id}`, { method: "DELETE" });
  }

  async cleanup() {
    for (const id of this.createdIssueIds) {
      try {
        await this.deleteIssue(id);
      } catch {
        /* ignore — may already be deleted */
      }
    }
    this.createdIssueIds = [];
  }

  getToken() {
    return this.token;
  }

  private async authedFetch(path: string, init?: RequestInit) {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      ...((init?.headers as Record<string, string>) ?? {}),
    };
    if (this.token) headers["Authorization"] = `Bearer ${this.token}`;
    if (this.workspaceSlug) headers["X-Workspace-Slug"] = this.workspaceSlug;
    else if (this.workspaceId) headers["X-Workspace-ID"] = this.workspaceId;
    return fetch(`${API_BASE}${path}`, { ...init, headers });
  }
}
