import { expect, test } from "@playwright/test";

test("sign in with Google and see your services", async ({ page }) => {
  // Not signed in: crabbyauth -> (fake) Google -> back to the services page.
  await page.goto("/");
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
});
