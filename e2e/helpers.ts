import { type Page } from "@playwright/test";

import { TestApiClient } from "./fixtures";

const E2E_WORKER = process.env.TEST_WORKER_INDEX ?? "0";
const DEFAULT_E2E_NAME = "E2E User";
const DEFAULT_E2E_EMAIL = `e2e+worker-${E2E_WORKER}@multica.ai`;
const DEFAULT_E2E_WORKSPACE = `e2e-workspace-${E2E_WORKER}`;

/**
 * Create the default E2E user/workspace through the API helper.
 *
 * Browser-driven flows still require a real Lark OAuth round-trip to mint the
 * HttpOnly multica_auth sid cookie. Those tests remain skipped until the E2E
 * harness has a mocked Lark server; this helper only prepares API fixtures.
 */
export async function loginAsDefault(page: Page): Promise<string> {
  const api = new TestApiClient();
  await api.login(DEFAULT_E2E_EMAIL, DEFAULT_E2E_NAME);
  const workspace = await api.ensureWorkspace(
    "E2E Workspace",
    DEFAULT_E2E_WORKSPACE,
  );

  await page.addInitScript(() => {
    localStorage.setItem("multica:chat:isOpen", "false");
  });
  await page.goto("/");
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
  await page.locator('[class*="popover"]').waitFor({ state: "visible" });
}
