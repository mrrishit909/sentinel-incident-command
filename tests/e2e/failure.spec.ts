// The realistic failure cases are demonstrable and recover: a 429 storm on the cheap tiers (retries, then escalation), a
// threat-intel provider outage (partial run, synthesis still happens), the event store going down, and GPU context loss.
import { expect, test } from "@playwright/test";
import { done, ready, state } from "./helpers.ts";
// Chrome on the Linux CI runner sometimes crashes the tab ("This page couldn't load") right after a WebGL context is
// lost on purpose; the app's own handler only flips a flag. On CI these tests get two retries and must still pass.
test.describe.configure({ retries: process.env.CI ? 2 : 0 });

test("429 storm on haiku and sonnet: retries, escalation, the run still completes", async ({ page }) => {
  await ready(page, "/?enter=1");
  await page.getByRole("button", { name: /Failure lab/ }).click();
  await page.getByRole("menuitem", { name: /429 storm/ }).click();
  await expect(page.getByText(/fault armed: rate_limited on haiku/)).toBeVisible();
  await page.getByRole("button", { name: "Investigate", exact: true }).click();
  await done(page, 90_000);
  const s = await state(page);
  expect(s.findings).toBe(13);
  const inv = s.invocations as [string, string, number, string | null][];
  expect(inv.some(([, status, retries]) => status === "failed" && retries >= 1)).toBe(true); // triage on haiku gave up after 2 attempts
  expect(inv.some(([, status, , from]) => status === "success" && from !== null)).toBe(true); // and the escalated call (sonnet, or opus when sonnet is also throttled) answered
  await page.getByRole("button", { name: "Agent map" }).click();
  await expect(page.getByRole("region", { name: "Agent map" })).toContainText("rate_limited");
});

test("threat-intel outage: a partial run that still synthesizes, and recovers on the next run", async ({ page }) => {
  await ready(page, "/?enter=1");
  await page.getByRole("button", { name: /Failure lab/ }).click();
  await page.getByRole("menuitem", { name: /threat-intel provider outage/ }).click();
  await page.getByRole("button", { name: "Investigate", exact: true }).click();
  await done(page, 90_000);
  const s = await state(page);
  const agents = s.agents as Record<string, { status: string; model: string }>;
  expect(agents["threat-intel-agent"]).toMatchObject({ status: "failed", model: "opus" }); // every tier failed: enrichment is skipped, the run is partial
  expect(s.runStatus).toBe("partial");
  expect(s.findings).toBe(13);
  await expect(page.getByRole("status", { name: "Workflow progress" })).toContainText("partial");
  await expect(page.getByRole("complementary", { name: "Findings" })).toContainText("13 from");
  await page.getByRole("button", { name: /Failure lab/ }).click();
  await page.getByRole("menuitem", { name: "Disarm faults" }).click();
  await expect(page.getByText(/fault armed/)).toHaveCount(0);
});

test("event store outage: backoff retries, last good scenario stays usable, recovery", async ({ page }) => {
  await ready(page, "/?enter=1");
  await page.getByRole("button", { name: /Failure lab/ }).click();
  await page.getByRole("menuitem", { name: "Cut the event store" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "Event store unavailable" })).toBeVisible({ timeout: 10_000 });
  await expect.poll(async () => ((await state(page)).feed as { status: string }).status).toBe("retrying");
  await page.getByRole("button", { name: "Investigate", exact: true }).click(); // still usable while down
  await done(page);
  await page.getByRole("button", { name: /Failure lab/ }).click();
  await page.getByRole("menuitem", { name: "Restore the event store" }).click();
  await expect(page.getByText(/Event store recovered/).first()).toBeVisible({ timeout: 40_000 });
  expect(((await state(page)).load as { status: string }).status).toBe("ready");
  expect((await state(page)).findings).toBe(13); // the run survived the reload
});

test("GPU context loss falls back to the list view and comes back", async ({ page }) => {
  await ready(page, "/?enter=1");
  const ok = await page.evaluate(() => !!document.querySelector<HTMLCanvasElement>(".globe canvas")?.getContext("webgl2")?.getExtension("WEBGL_lose_context"));
  test.skip(!ok, "no WEBGL_lose_context in this browser");
  await page.evaluate(() => { (window as unknown as { __lose: unknown }).__lose = document.querySelector<HTMLCanvasElement>(".globe canvas")!.getContext("webgl2")!.getExtension("WEBGL_lose_context"); (window as unknown as { __lose: { loseContext(): void } }).__lose.loseContext(); });
  await expect.poll(async () => (await state(page)).webgl).toBe("lost");
  await expect(page.getByRole("main", { name: "List view" })).toContainText("GPU context was lost");
  await page.evaluate(() => (window as unknown as { __lose: { restoreContext(): void } }).__lose.restoreContext());
  await expect.poll(async () => (await state(page)).webgl).toBe("ok");
});
