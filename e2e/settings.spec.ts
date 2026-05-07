import { test, expect } from "@playwright/test";
import { loginAsDefault } from "./helpers";

// FIXME(lark-auth): browser-driven flow — needs a mocked Lark OAuth
// round-trip to issue a sid cookie. Re-enable after Phase 11.
test.describe.fixme("Settings", () => {
  test("updating workspace name reflects in sidebar immediately", async ({
    page,
  }) => {
    const workspaceSlug = await loginAsDefault(page);

    // Read the current workspace name from the sidebar
    const sidebarName = page
      .getByRole("button")
      .filter({ hasText: /E2E Workspace|Renamed WS/ })
      .first();
    const originalName = await sidebarName.innerText();

    // Navigate to settings
    await page.goto(`/${workspaceSlug}/settings?tab=workspace`);
    await expect(page.getByRole("heading", { name: "General" })).toBeVisible();

    // Change workspace name
    const nameInput = page.locator('input[type="text"]').first();
    await nameInput.clear();
    const newName = "Renamed WS " + Date.now();
    await nameInput.fill(newName);

    // Save
    await page
      .getByRole("button", { name: "Save" })
      .evaluate((button: HTMLElement) => button.click());

    await expect(page.getByText("Workspace settings saved")).toBeVisible({
      timeout: 5000,
    });

    // Sidebar should reflect the new name WITHOUT page refresh
    await expect(sidebarName).toContainText(newName);

    // Restore original name so other tests aren't affected
    await nameInput.clear();
    await nameInput.fill(originalName.trim());
    await page
      .getByRole("button", { name: "Save" })
      .evaluate((button: HTMLElement) => button.click());
    await expect(page.getByText("Workspace settings saved")).toBeVisible({
      timeout: 5000,
    });
  });
});
