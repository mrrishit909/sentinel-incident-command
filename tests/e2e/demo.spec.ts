// Blueprint 01, section 17: the demo scenario, end to end, as an analyst would do it.
import { expect, test } from "@playwright/test";
import { done, ready, state } from "./helpers.ts";

test("story -> command center -> parallel investigators -> evidence packet -> replay -> red-team challenge -> approve + export", async ({ page }) => {
  await ready(page);
  // 1. the synthetic scenario is loaded; scrolling the story moves the camera chapter by chapter and lights the chain
  await expect(page.getByRole("heading", { name: /One model should never read everything/ })).toBeVisible();
  await expect(page.getByText(/security events from 6 sources/)).toContainText("1,996");
  const intro = page.getByLabel("Introduction");
  for (const n of [1, 2, 3]) {
    await intro.evaluate((el, k) => el.querySelectorAll("[data-chapter]")[k].scrollIntoView(), n);
    await expect.poll(async () => (await state(page)).view).toBe(`intro${n}`);
  }
  await expect(page.getByText(/tokens instead of/)).toContainText("2,829");
  await page.getByRole("button", { name: "Open the command center" }).click();
  await expect.poll(async () => (await state(page)).view).toBe("explore");

  // 2. run: triage on haiku, four investigators in parallel on sonnet, intel on haiku, synthesis + red team on opus
  await page.getByRole("button", { name: "Investigate", exact: true }).click();
  await expect.poll(async () => (await state(page)).view).toBe("investigating");
  await expect(page.getByRole("status", { name: "Workflow progress" })).toBeVisible();
  await done(page);
  const s = await state(page);
  expect(s.findings).toBe(13); expect(s.claims).toBe(9);
  const agents = s.agents as Record<string, { status: string; model: string; from: string | null }>;
  expect(agents["triage-agent"]).toMatchObject({ status: "done", model: "haiku" });
  for (const a of ["identity-investigator", "endpoint-investigator", "cloud-investigator"]) expect(agents[a]).toMatchObject({ status: "done", model: "sonnet" });
  expect(agents["network-investigator"]).toMatchObject({ status: "done", model: "opus", from: "sonnet" }); // the only escalation
  expect(agents["incident-synthesizer"]).toMatchObject({ status: "done", model: "opus" });
  expect(page.getByRole("status", { name: "Workflow progress" })).toContainText(/complete in .* 13 findings/);

  // 3. inspect the evidence packet of the escalated finding
  await page.getByRole("complementary", { name: "Findings" }).getByRole("button", { name: /large outbound transfer/ }).click();
  const inspector = page.getByRole("complementary", { name: "Inspector" });
  await expect(inspector).toContainText("network-investigator on opus (escalated from sonnet)");
  await expect(inspector).toContainText("4.83 GB");
  await expect(inspector).toContainText("Evidence (1)");
  await expect.poll(() => page.url()).toContain("f=large-transfer");

  // 4. replay chronologically with the time cursor
  await inspector.getByRole("button", { name: "← all findings" }).click();
  await page.getByRole("button", { name: "Start of incident" }).click();
  await expect(page.getByText(/of 12 incident edges lit/)).toContainText("0 of 12");
  await page.getByRole("button", { name: "Play", exact: true }).click();
  await expect(page.getByText(/of 12 incident edges lit/)).toContainText("12 of 12", { timeout: 30_000 });

  // 5. the red team challenged the exfiltration claim: volume and timing, not content
  await expect(inspector).toContainText("Claims and the red-team verdict");
  const challenges = s.challenges as { verdict: string; missingEvidence: string[] }[];
  expect(challenges.filter((c) => c.verdict !== "supported")).toHaveLength(1);
  expect(challenges.find((c) => c.verdict === "unsupported")!.missingEvidence).toEqual(["cloud.GetObject"]);
  await expect(inspector).toContainText("unsupported:");
  await expect(inspector).toContainText("object-level access logs");

  // 6. the agent map shows the routing and the cost; the cost dashboard aggregates it
  await page.getByRole("button", { name: "Agent map" }).click();
  const map = page.getByRole("region", { name: "Agent map" });
  await expect(map).toContainText("9 calls");
  await expect(map.locator("tr.esc")).toContainText("escalated from sonnet");
  await page.getByRole("button", { name: "Costs" }).click();
  await expect(page.getByRole("region", { name: "Cost dashboard" })).toContainText("cost per run");
  await expect(page.getByRole("region", { name: "Cost dashboard" })).toContainText("1 S→O");
  await page.getByRole("button", { name: "Costs" }).click();

  // 7. approve: blocked until the unsupported claim is acknowledged, then the plan is exported
  await inspector.getByRole("button", { name: /Approve and export \(1 challenged\)/ }).click();
  const dialog = page.getByRole("dialog", { name: "Approve the incident summary" });
  await dialog.getByRole("button", { name: "Approve and export" }).click();
  await expect(dialog.getByRole("alert")).toContainText("unsupported");
  await dialog.getByRole("checkbox").check();
  await dialog.getByRole("button", { name: "Approve and export" }).click();
  await expect(inspector).toContainText("Approved by sandbox-analyst");
  const href = await inspector.getByRole("link", { name: "Download the remediation plan" }).getAttribute("href");
  const md = decodeURIComponent(href!.split(",")[1]);
  expect(md).toContain("# Account takeover of maria.nguyen");
  expect(md).toContain("**unsupported**");
  expect(md).toContain("1. Deactivate access key AKIA-SYNTHETIC-0001");
  await expect.poll(async () => (await state(page)).view).toBe("approved");

  // the deep link restores the run, the selection and the replay time
  await ready(page, "/?run=1&f=mfa-fatigue&t=2026-10-06T07:44:00Z&layer=1&rm=1");
  await done(page);
  await expect.poll(async () => (await state(page)).selectedFinding).toMatch(/^mfa-fatigue/);
  expect((await state(page)).layer).toBe(1);
  await expect(page.getByRole("complementary", { name: "Inspector" })).toContainText("mfa fatigue");
});
