// Synthetic data generator: writes data/fixtures/{scenario,provenance,cost-baseline}.json. Deterministic for a seed.
// The cost baseline is the invocation ledger of one clean run; the token/cost regression test compares against it.
import { mkdirSync, writeFileSync } from "node:fs";
import { generateScenario, investigate, SCENARIO_VERSION, WORKFLOW_VERSION } from "../../packages/domain/src/index.ts";
import { summarize } from "../../packages/agents/src/index.ts";

const seed = Number(process.env.SEED ?? 7);
const out = new URL("../fixtures/", import.meta.url);
mkdirSync(out, { recursive: true });
const sc = generateScenario(seed);
writeFileSync(new URL("scenario.json", out), JSON.stringify(sc));
let t = 0;
const run = await investigate(sc, { runId: "baseline-run-0001", latencyScale: 0, now: () => (t += 1000) });
const summary = summarize(run.invocations);
writeFileSync(new URL("cost-baseline.json", out), JSON.stringify({ workflow: WORKFLOW_VERSION, scenario: SCENARIO_VERSION, seed, totalCostUsd: summary.totalCostUsd, byAgent: summary.byAgent.map((a) => ({ agent: a.agent, model: a.model, calls: a.calls, inputTokens: a.inputTokens, outputTokens: a.outputTokens, costUsd: a.costUsd })), escalations: summary.escalations, rawEventTokens: run.rawEventTokens, synthesisInputTokens: run.synthesisInputTokens, findings: run.findings.length, claims: run.synthesis.claims.length, challenged: run.challenges.filter((c) => c.verdict !== "supported").length }, null, 1));
writeFileSync(new URL("provenance.json", out), JSON.stringify({
  generated: new Date().toISOString(), seed, scenario: SCENARIO_VERSION, workflow: WORKFLOW_VERSION,
  note: "Everything in scenario.json is synthetic: the organization, people, hosts, cloud resources, domains and addresses are invented; attacker addresses use documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). No model is called: agents are deterministic analyzers charged simulated tokens at the configured price table.",
  counts: { entities: sc.entities.length, events: sc.events.length, plantedChain: sc.planted.eventIds.length },
}, null, 1));
console.log(JSON.stringify({ msg: "generated", entities: sc.entities.length, events: sc.events.length, findings: run.findings.length, claims: run.synthesis.claims.length, challenged: run.challenges.filter((c) => c.verdict !== "supported").map((c) => c.claimId), costUsd: summary.totalCostUsd, escalations: summary.escalations, synthesisTokens: run.synthesisInputTokens, rawTokens: run.rawEventTokens }));
