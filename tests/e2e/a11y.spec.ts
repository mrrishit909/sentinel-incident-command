// Reduced motion keeps every fact and task; keyboard alone can run the core flow; the list view replaces the canvas.
import { expect, test } from "@playwright/test";
import { done, ready, state } from "./helpers.ts";

test.use({ reducedMotion: "reduce" });

test("reduced motion: instant states, no travel, same information, same workflow", async ({ page }) => {
  await ready(page);
  expect((await state(page)).reduced).toBe(true);
  await page.getByRole("button", { name: "Run the investigation now" }).click();
  await done(page);
  expect((await state(page)).findings).toBe(13);
  await expect(page.getByRole("button", { name: "Play", exact: true })).toBeDisabled();
  const inspector = page.getByRole("complementary", { name: "Inspector" });
  await expect(inspector).toContainText("unsupported:");
  await page.getByRole("button", { name: "Users & mail" }).click();
  expect((await state(page)).layer).toBe(1);
  await expect(page.getByRole("complementary", { name: "Findings" })).toContainText("13 from");
});

test("keyboard only: run, step findings, layers, agent map, list view, back out", async ({ page }) => {
  await ready(page, "/?enter=1");
  await expect.poll(async () => (await state(page)).view).toBe("explore");
  await page.keyboard.press("i");
  await done(page);
  await page.keyboard.press("]");
  const first = (await state(page)).selectedFinding;
  expect(first).toBeTruthy();
  await page.keyboard.press("]");
  await expect.poll(async () => (await state(page)).selectedFinding).not.toBe(first);
  await page.keyboard.press("3");
  expect((await state(page)).layer).toBe(3);
  await page.keyboard.press("a");
  await expect(page.getByRole("region", { name: "Agent map" })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.keyboard.press("l");
  const list = page.getByRole("main", { name: "List view" });
  await expect(list.getByRole("table").first()).toBeVisible();
  await expect(list).toContainText("Claims and red-team verdicts (9)");
  await expect(list).toContainText("Incident edges in time order (12)");
  await page.keyboard.press("l");
  await page.keyboard.press("Escape");
  await expect.poll(async () => (await state(page)).selectedFinding).toBeNull();
  // every visible button has a name
  const unnamed = await page.locator("button:visible").evaluateAll((bs) => bs.filter((b) => !(b.textContent ?? "").trim() && !b.getAttribute("aria-label")).length);
  expect(unnamed).toBe(0);
  await page.keyboard.press("?");
  await expect(page.getByRole("dialog", { name: "Keyboard" })).toBeVisible();
});
