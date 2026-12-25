// Visual regression on key motion states (not just the first frame): the chain lit in chapter 2, the replay mid-way with the
// cursor, and the agent map after the run.
import { expect, test } from "@playwright/test";
import { done, ready, state } from "./helpers.ts";

test.use({ reducedMotion: "reduce" }); // states land instantly, so each screenshot is of a settled state

test("intro chain, replay at the cursor, agent map", async ({ page }) => {
  test.skip(process.platform !== "darwin", "Baselines are macOS renders: Linux CI substitutes other system fonts and draws WebGL with software GL, so a few percent of the pixels differ. Run this spec locally on macOS.");
  await ready(page);
  await page.getByLabel("Introduction").evaluate((el) => el.querySelectorAll("[data-chapter]")[2].scrollIntoView());
  await expect.poll(async () => (await state(page)).view).toBe("intro2");
  await page.waitForTimeout(800);
  await expect(page).toHaveScreenshot("intro-chain.png", { mask: [page.locator(".chapter")] });
  await ready(page, "/?run=1&t=2026-10-06T07:50:00Z&rm=1&layer=0");
  await done(page);
  await page.waitForTimeout(1200);
  await expect(page.locator(".timeline")).toHaveScreenshot("replay-cursor.png", { mask: [page.locator(".clock")] });
  await page.getByRole("button", { name: "Agent map" }).click();
  await page.waitForTimeout(500);
  await expect(page.locator(".agentmap svg")).toHaveScreenshot("agent-map.png");
});
