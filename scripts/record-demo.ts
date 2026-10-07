// Records the demo scenario as a captioned video (docs/video/demo.webm; convert with ffmpeg to mp4). Drives the static export
// served by scripts/serve.ts on :8539 (BASE env to match). Captions are an overlay injected for the recording only.
import { chromium, type Page } from "@playwright/test";
import { mkdirSync, renameSync } from "node:fs";

const url = process.env.URL ?? "http://127.0.0.1:8539/";
const browser = await chromium.launch({ channel: "chrome", headless: process.env.HEADFUL !== "1", args: ["--use-angle=metal", "--enable-gpu", "--ignore-gpu-blocklist", "--enable-unsafe-swiftshader"] });
mkdirSync("docs/video", { recursive: true });
const ctx = await browser.newContext({ viewport: { width: 1280, height: 720 }, recordVideo: { dir: "docs/video", size: { width: 1280, height: 720 } } });
const page = await ctx.newPage();
const wait = (ms: number) => page.waitForTimeout(ms);
async function caption(p: Page, text: string, ms = 3500) {
  await p.evaluate((t) => {
    let el = document.getElementById("rec-caption");
    if (!el) { el = document.createElement("div"); el.id = "rec-caption"; el.style.cssText = "position:fixed;left:50%;bottom:118px;transform:translateX(-50%);z-index:99;max-width:820px;padding:10px 16px;border-radius:10px;background:rgba(3,5,10,.88);border:1px solid #5ef2c2;color:#e6ebf2;font:15px/1.4 system-ui;text-align:center;pointer-events:none"; document.body.appendChild(el); }
    el.textContent = t;
  }, text);
  await wait(ms);
}
type S = { load: { status: string }; stage: string; view: string };
const st = () => page.evaluate(() => (window as unknown as { __sentinel: { state: () => S } }).__sentinel.state());

await page.goto(url);
await page.waitForFunction(() => (window as unknown as { __sentinel?: { state: () => { load: { status: string } } } }).__sentinel?.state().load.status === "ready", null, { timeout: 60_000 });
await caption(page, "SENTINEL: a cyber incident investigation command center where specialized agents reconstruct the incident, and one model never reads everything.", 5500);
const intro = page.getByLabel("Introduction");
const scroll = async (n: number) => { for (let i = 0; i < n; i++) { await intro.evaluate((el) => el.scrollBy(0, 70)); await wait(110); } };
await caption(page, "1,996 synthetic events from 6 sources over 48 hours. Normal traffic moves along the layers: users, endpoints, cloud, network.", 200);
await scroll(36); await wait(3000);
await caption(page, "As you scroll, a suspicious event enters: a macro invoice from a 9-day-old lookalike domain, then PowerShell, then the cloud.", 200);
await scroll(26); await wait(3500);
await caption(page, "The raw window is 148,392 tokens. Triage keeps 29 alerts; the strongest model will see 2,829 tokens of findings, 52× less.", 200);
await scroll(26); await wait(3500);
await page.getByRole("button", { name: "Open the command center" }).click();
await caption(page, "The story hands over to the command center: same topology, now with findings, inspector and the replay timeline.", 4000);
await page.getByRole("button", { name: "Investigate", exact: true }).click();
await caption(page, "Triage runs on the cheap tier. Then four investigators work their own alert buckets in parallel: evidence packets flow to each workspace.", 6000);
await page.getByRole("button", { name: "Agent map" }).click();
await caption(page, "The agent map shows routing live: haiku for triage and intel, sonnet for the investigators, opus only for synthesis and the red team.", 6000);
await page.waitForFunction(() => (window as unknown as { __sentinel: { state: () => S } }).__sentinel.state().stage === "done", null, { timeout: 90_000 });
await caption(page, "One escalation: the network investigator was only 55% sure about a 4.83 GB transfer, so that one subproblem (894 tokens) went to opus and came back at 86%.", 7000);
await page.getByRole("button", { name: "Agent map" }).click();
await page.getByRole("complementary", { name: "Findings" }).getByRole("button", { name: /large outbound transfer/ }).click();
await caption(page, "An evidence packet: the finding, its agent and model, the tokens and cost of the call, and the events behind it.", 6000);
await page.getByRole("button", { name: "← all findings" }).click();
await page.getByRole("button", { name: "Start of incident" }).click();
await page.getByRole("button", { name: "Play", exact: true }).click();
await caption(page, "Replay: the incident edges light chronologically as the time cursor moves, from the lure at 06:00 to the transfer at 08:05.", 9000);
await page.getByRole("button", { name: "Pause", exact: true }).click();
await page.getByRole("complementary", { name: "Inspector" }).evaluate((el) => el.scrollTo({ top: 420, behavior: "smooth" }));
await caption(page, "The synthesizer claims customer data was exfiltrated. The red team marks it unsupported: a 4.83 GB flow shows volume and timing, not content.", 7500);
await caption(page, "It names the evidence to fetch: object-level access logs for the bucket during the transfer window. Logging for that bucket was off.", 6000);
await page.getByRole("button", { name: "Costs" }).click();
await caption(page, "Costs: $0.59 per run at list prices, 1 escalation in 8 agents, retry waste and cache hits, and the cost/latency Pareto per call.", 6500);
await page.getByRole("button", { name: "Costs" }).click();
await page.getByRole("complementary", { name: "Inspector" }).evaluate((el) => el.scrollTo({ top: 9999, behavior: "smooth" }));
await page.getByRole("button", { name: /Approve and export/ }).click();
await caption(page, "Approval is a human gate. It refuses until the unsupported claim is acknowledged, then exports the remediation plan with the flag and the evidence request.", 6000);
await page.getByRole("dialog").getByRole("checkbox").check();
await page.getByRole("dialog").getByRole("button", { name: "Approve and export" }).click();
await caption(page, "Approved: priority-1 actions first (deactivate the key, revoke sessions, isolate the laptop). In Docker this writes the audit log.", 6000);
await page.getByRole("button", { name: /Failure lab/ }).click();
await page.getByRole("menuitem", { name: /429 storm/ }).click();
await page.getByRole("button", { name: "Run again" }).click();
await page.getByRole("button", { name: "Agent map" }).click();
await caption(page, "Failure: a 429 storm on the cheap tiers. Retries with backoff, then the narrow subproblem escalates one tier; the run still completes.", 9000);
await page.waitForFunction(() => (window as unknown as { __sentinel: { state: () => S } }).__sentinel.state().stage === "done", null, { timeout: 90_000 });
await caption(page, "Same findings, more cost: the dashboard shows the retry waste and the escalation rate.", 4500);
await page.keyboard.press("l");
await caption(page, "Every fact is also in tables: the list view works without WebGL or motion.", 4500);
await page.keyboard.press("l");
await page.getByRole("button", { name: "Reduced motion" }).click();
await caption(page, "Reduced motion: camera travel, packets and replay become instant state changes; information and tasks stay the same.", 4500);
await caption(page, "Synthetic data, simulated models, real routing. Code, tests and the write-up: mrrishit909/sentinel-incident-command.", 4500);
console.log(JSON.stringify(await page.evaluate(() => (window as unknown as { __sentinel: { telemetry: () => unknown } }).__sentinel.telemetry())));
const v = page.video();
await ctx.close();
await browser.close();
if (v) renameSync(await v.path(), "docs/video/demo.webm");
console.log("wrote docs/video/demo.webm");
