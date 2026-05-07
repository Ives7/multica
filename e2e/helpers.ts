import { type Page } from "@playwright/test";
import { TestApiClient } from "./fixtures";

const E2E_WORKER = process.env.TEST_WORKER_INDEX ?? "0";
const DEFAULT_E2E_NAME = "E2E User";
const DEFAULT_E2E_EMAIL = `e2e+worker-${E2E_WORKER}@multica.ai`;
const DEFAULT_E2E_WORKSPACE = `e2e-workspace-${E2E_WORKER}`;

/**
 * Log in as the default E2E user and ensure the workspace exists first.
 * Authenticates via API (send-code → DB read → verify-code), then injects
 * the token before the app boots. WebProviders intentionally keeps a legacy
 * localStorage-token branch for old sessions; E2E uses that branch instead of
 * trying to synthesize an httpOnly cookie.
 *
 * Returns the E2E workspace slug so callers can build workspace-scoped URLs.
 */
export async function loginAsDefault(page: Page): Promise<string> {
  const api = new TestApiClient();
  await api.login(DEFAULT_E2E_EMAIL, DEFAULT_E2E_NAME);
  const workspace = await api.ensureWorkspace(
    "E2E Workspace",
    DEFAULT_E2E_WORKSPACE,
  );

  const token = api.getToken();
  if (!token) throw new Error("E2E login did not return a token");
  await page.addInitScript((t) => {
    localStorage.setItem("multica_token", t);
    localStorage.setItem("multica:chat:isOpen", "false");
  }, token);

  await page.goto(`/${workspace.slug}/issues`);
  await page.waitForURL(new RegExp(`/${workspace.slug}/issues$`), {
    timeout: 10000,
  });
  return workspace.slug;
}

/**
 * Create a TestApiClient logged in as the default E2E user.
 * Call api.cleanup() in afterEach to remove test data created during the test.
 */
export async function createTestApi(): Promise<TestApiClient> {
  const api = new TestApiClient();
  await api.login(DEFAULT_E2E_EMAIL, DEFAULT_E2E_NAME);
  await api.ensureWorkspace("E2E Workspace", DEFAULT_E2E_WORKSPACE);
  return api;
}

export async function openWorkspaceMenu(page: Page) {
  await page
    .getByRole("button")
    .filter({ hasText: /E2E Workspace|Renamed WS/ })
    .first()
    .click();
  // Wait for dropdown to appear
  await page.locator('[class*="popover"]').waitFor({ state: "visible" });
}
