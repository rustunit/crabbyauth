import { expect, test } from "@playwright/test";

test("sign in with Google and see your services", async ({ page }) => {
  // Not signed in: the landing page, then crabbyauth -> (fake) Google -> services.
  await page.goto("/");
  await page.getByRole("link", { name: "Sign in with Google" }).click();
  await expect(page.getByRole("heading", { name: "Your services" })).toBeVisible();
  await expect(page.getByText("Alice Example")).toBeVisible();
  await expect(page.getByRole("link", { name: "Sign out" })).toBeVisible();
  await expect(page.getByRole("link", { name: "crabbyauth on GitHub" })).toHaveAttribute(
    "href",
    "https://github.com/rustunit/crabbyauth",
  );

  const tiles = page.locator("a.svc");
  await expect(tiles).toHaveCount(2);
  await expect(tiles.filter({ hasText: "Grafana" })).toBeVisible();
  // Traefik sits behind forward-auth; its icon still loads through crabbyauth.
  await expect(tiles.filter({ hasText: "Traefik" })).toBeVisible();
  for (const icon of await page.locator("img.svc-icon").all()) {
    await expect.poll(() => icon.evaluate((i: HTMLImageElement) => i.complete && i.naturalWidth > 0)).toBe(true);
  }

  await page.screenshot({ path: "../assets/screenshot.png", fullPage: true });

  // Signing out lands back on the landing page.
  await page.getByRole("link", { name: "Sign out" }).click();
  await expect(page.getByText("You're signed out.")).toBeVisible();
  await expect(page.getByRole("link", { name: "Sign in with Google" })).toBeVisible();
});
