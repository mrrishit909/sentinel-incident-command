import { expect, type Page } from "@playwright/test";

export const state = (page: Page) => page.evaluate(() => {
  const h = (window as unknown as { __sentinel?: { state: () => Record<string, unknown> } }).__sentinel;
  if (!h) return { view: null, load: { status: "booting" } } as Record<string, unknown>;
  const s = h.state();
  const agents = s.agents as Record<string, { status: string; model: string; escalatedFrom?: string }>;
  return { view: s.view, load: s.load, runStatus: (s.result as { status: string } | null)?.status ?? null, feed: s.feed, stage: s.stage, findings: (s.findings as unknown[]).length, claims: (s.synthesis as { claims: unknown[] } | null)?.claims.length ?? 0, challenges: s.challenges, agents: Object.fromEntries(Object.entries(agents).map(([k, v]) => [k, { status: v.status, model: v.model, from: v.escalatedFrom ?? null }])), invocations: (s.invocations as { model_alias: string; status: string; retry_count: number; escalated_from: string | null }[]).map((i) => [i.model_alias, i.status, i.retry_count, i.escalated_from]), selectedFinding: s.selectedFinding, cursor: s.cursor, reduced: s.reduced, listView: s.listView, webgl: s.webgl, approval: s.approval ? { by: (s.approval as { approvedBy: string }).approvedBy } : null, layer: s.layer, panel: s.panel, faults: s.faults };
});
export async function ready(page: Page, url = "/") {
  await page.goto(url);
  await expect.poll(async () => (await state(page)).load, { timeout: 30_000 }).toMatchObject({ status: "ready" });
}
export async function done(page: Page, timeout = 60_000) {
  await expect.poll(async () => (await state(page)).stage, { timeout }).toBe("done");
}
