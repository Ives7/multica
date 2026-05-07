import { test, expect } from "@playwright/test";
import { createTestApi, loginAsDefault } from "./helpers";
import type { TestApiClient } from "./fixtures";

// FIXME(lark-auth): browser-driven flow — needs a mocked Lark OAuth
// round-trip to issue a sid cookie. Re-enable after Phase 11.
test.describe.fixme("Comments", () => {
  let api: TestApiClient;

  test.beforeEach(async ({ page }) => {
    api = await createTestApi();
    await loginAsDefault(page);
  });

  test.afterEach(async () => {
    await api.cleanup();
  });

  test("can add a comment on an issue", async ({ page }) => {
    const issue = await api.createIssue("E2E Comment Test " + Date.now());
    await page.reload();
    const issueLink = page.locator(`a[href$="/issues/${issue.id}"]`);
    await expect(issueLink).toBeVisible({ timeout: 5000 });
    await issueLink.click();
    await page.waitForURL(/\/issues\/[\w-]+/);
    await expect(page.locator("text=Properties")).toBeVisible();

    // Type a comment
    const commentText = "E2E comment " + Date.now();
    const commentInput = page.getByRole("textbox", { name: "Leave a comment..." });
    await commentInput.click();
    await page.keyboard.type(commentText);

    // Submit the comment
    const sendButton = page.getByRole("button", { name: "Send comment" });
    await expect(sendButton).toBeEnabled();
    await sendButton.click();

    // Comment should appear in the activity section
    await expect(page.locator(`text=${commentText}`)).toBeVisible({
      timeout: 5000,
    });
  });

  test("comment submit button is disabled when empty", async ({ page }) => {
    const issue = await api.createIssue("E2E Empty Comment Test " + Date.now());
    await page.reload();
    const issueLink = page.locator(`a[href$="/issues/${issue.id}"]`);
    await expect(issueLink).toBeVisible({ timeout: 5000 });
    await issueLink.click();
    await page.waitForURL(/\/issues\/[\w-]+/);
    await expect(page.locator("text=Properties")).toBeVisible();

    // Submit button should be disabled when input is empty
    const submitBtn = page.getByRole("button", { name: "Send comment" });
    await expect(submitBtn).toBeDisabled();
  });
});
