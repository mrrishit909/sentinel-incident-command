// The SENTINEL application workflow (blueprint section 2), as code:
//   raw events -> deterministic filters -> triage (haiku) -> four investigators in parallel (sonnet) -> threat intel (haiku)
//   -> evidence graph -> incident synthesis (opus, compact findings only) -> red-team critique (opus) -> human approval.
// Runs unchanged in a Web Worker (public sandbox) and in the API (persisted, audited).
import { Runtime, tokens, type AgentResult, type AgentSpec, type Finding, type Invocation, type RuntimeEvent, type Fault } from "@sentinel/agents";
import { enrichIntel, investigateCloud, investigateEndpoint, investigateIdentity, investigateNetwork, triage, type InvestigatorInput, type TriageInput, type TriageOutput } from "./analysis.ts";
import { buildGraph, redTeam, synthesize, type SynthesisInput } from "./synthesis.ts";
import type { Challenge, Edge, Entity, IncidentSynthesis, Scenario, SecurityEvent } from "./types.ts";

export const WORKFLOW_VERSION = "investigate-v1";

const inv = (name: string, description: string, run: (i: InvestigatorInput) => { findings: Finding[]; confidence: number; assumptions: string[]; warnings?: string[] }, extra: Partial<AgentSpec<InvestigatorInput>> = {}): AgentSpec<InvestigatorInput> => ({
  name, model: "sonnet", effort: "medium", promptVersion: "v1", description, minConfidence: 0.6, maxAttempts: 2, deadlineMs: 20_000,
  run: (i, ctx) => { const r = run({ ...i, deep: ctx.model === "opus" }); return { status: r.findings.length ? "success" : "partial", confidence: r.confidence, findings: r.findings, assumptions: r.assumptions, warnings: r.warnings ?? [] }; },
  // escalation sends only the alerts behind the weak findings, not the whole bucket
  compact: (i, prev) => { const weak = prev.findings.filter((f) => f.confidence < 0.6); const ev = new Set(weak.flatMap((f) => f.evidence)), en = new Set(weak.flatMap((f) => f.entities)); return { ...i, alerts: i.alerts.filter((a) => ev.has(a.id)), entities: i.entities.filter((e) => en.has(e.id)) }; },
  ...extra,
});

export const AGENTS = {
  triage: { name: "triage-agent", model: "haiku", effort: "low", promptVersion: "v1", description: "Normalize alerts, deduplicate noise, extract entities, assign initial severity. Read-only on raw event stores.", minConfidence: 0.5, maxAttempts: 2, deadlineMs: 15_000,
    run: (i) => { const r = triage(i); return { status: "success", confidence: r.confidence, findings: r.findings, assumptions: ["sources' own risk scores are trusted for the first cut"], warnings: [] }; } } as AgentSpec<TriageInput>,
  identity: inv("identity-investigator", "Authentication, MFA, token use, impossible travel, privilege escalation and identity relationships.", investigateIdentity),
  endpoint: inv("endpoint-investigator", "Process trees, persistence, file activity and endpoint behaviour.", investigateEndpoint),
  cloud: inv("cloud-investigator", "Cloud API calls, IAM changes, secrets, roles and resource actions.", investigateCloud),
  network: inv("network-investigator", "DNS, flows, lateral movement, exfiltration patterns and suspicious destinations.", investigateNetwork),
  intel: { name: "threat-intel-agent", model: "haiku", effort: "low", promptVersion: "v1", description: "Map behaviours to known techniques and enrich indicators from approved intelligence sources.", minConfidence: 0.5, maxAttempts: 2, deadlineMs: 15_000,
    run: (i) => { const r = enrichIntel(i.findings); return { status: r.unmapped.length ? "partial" : "success", confidence: r.confidence, findings: r.findings, assumptions: [], warnings: r.unmapped.map((u) => `no technique mapping for ${u}`) }; } } as AgentSpec<{ findings: Finding[] }>,
  synthesizer: { name: "incident-synthesizer", model: "opus", effort: "high", promptVersion: "v1", description: "Consume compact structured findings only; produce incident narrative, confidence, impact, timeline and remediation priorities.", minConfidence: 0.3, maxAttempts: 2, deadlineMs: 40_000,
    run: (i) => { const r = synthesize(i); return { status: "success", confidence: r.confidence, findings: [{ id: "synthesis", type: "incident_synthesis", summary: r.synthesis.title, confidence: r.confidence, evidence: [...new Set(i.findings.flatMap((f) => f.evidence))], entities: [...new Set(i.findings.flatMap((f) => f.entities))], data: r.synthesis as unknown as Record<string, unknown> }], assumptions: r.assumptions, warnings: [] }; } } as AgentSpec<SynthesisInput>,
  redTeam: { name: "red-team-reviewer", model: "opus", effort: "high", promptVersion: "v1", description: "Challenge the synthesized explanation, search for unsupported assumptions and request missing evidence.", minConfidence: 0, maxAttempts: 2, deadlineMs: 40_000,
    run: (i) => { const r = redTeam(i); return { status: "success", confidence: r.confidence, findings: r.findings, assumptions: [], warnings: r.challenges.filter((c) => c.verdict !== "supported").map((c) => `${c.claimId} ${c.verdict}`) }; } } as AgentSpec<{ claims: IncidentSynthesis["claims"]; eventTypes: Record<string, string>; warnings: string[] }>,
};

export interface WorkflowProgress { stage: "filter" | "triage" | "investigate" | "intel" | "graph" | "synthesize" | "red-team" | "done"; message: string; agent?: RuntimeEvent }

export interface InvestigationResult {
  runId: string; status: "complete" | "partial";
  triage: TriageOutput;
  investigators: Record<"identity" | "endpoint" | "cloud" | "network", AgentResult | { error: string }>;
  findings: Finding[];
  edges: Edge[];
  synthesis: IncidentSynthesis;
  challenges: Challenge[];
  invocations: Invocation[];
  rawEventTokens: number; synthesisInputTokens: number;
  ms: number;
}

export interface RunOptions { runId: string; tenant?: string; latencyScale?: number; faults?: Fault[]; cache?: Map<string, AgentResult>; onProgress?: (p: WorkflowProgress) => void; now?: () => number; baseline?: { actor: string; p99BytesOut: number }[] }

/** 30-day p99 outbound bytes per source, from the scenario's own benign flows (deterministic stand-in for a baseline store). */
export function flowBaseline(events: SecurityEvent[]) {
  const by = new Map<string, number[]>();
  for (const e of events) if (e.type === "net.flow" && e.actor && Number(e.payload.bytesOut) < 1e9) by.set(e.actor, [...(by.get(e.actor) ?? []), Number(e.payload.bytesOut)]);
  const out = [...by.entries()].map(([actor, xs]) => { const s = xs.sort((a, b) => a - b); return { actor, p99BytesOut: s[Math.min(s.length - 1, Math.floor(s.length * 0.99))] }; });
  const nat = events.find((e) => e.type === "net.flow" && Number(e.payload.bytesOut) >= 1e9)?.actor;
  if (nat && !by.has(nat)) out.push({ actor: nat, p99BytesOut: 48_000_000 }); // the NAT's usual day: tens of MB outbound (synthetic baseline)
  return out;
}

export async function investigate(scenario: Pick<Scenario, "events" | "entities" | "now">, opts: RunOptions): Promise<InvestigationResult> {
  const t0 = (opts.now ?? Date.now)();
  const progress = opts.onProgress ?? (() => {});
  const rt = new Runtime({ workflow: WORKFLOW_VERSION, runId: opts.runId, tenant: opts.tenant, latencyScale: opts.latencyScale, faults: opts.faults, cache: opts.cache, now: opts.now, onEvent: (e) => progress({ stage: stageOf(e.agent), message: e.message ?? `${e.agent} ${e.type} on ${e.model}`, agent: e }) });
  // 1. deterministic filter: only events in the window, oldest first; this is the "raw" volume the cheap tier sees
  const events = [...scenario.events].sort((a, b) => a.ts.localeCompare(b.ts));
  const rawEventTokens = tokens(events);
  progress({ stage: "filter", message: `${events.length} events in the window (${rawEventTokens.toLocaleString("en-US")} tokens of raw telemetry)` });
  // 2. triage (haiku)
  progress({ stage: "triage", message: "triage-agent: normalize, deduplicate, extract entities" });
  const tri = await rt.invoke(AGENTS.triage, { events, entities: scenario.entities, now: scenario.now });
  const triageOut = tri.findings[0].data as unknown as TriageOutput["dropped"] & { severity: TriageOutput["severity"] };
  const { out: T } = triage({ events, entities: scenario.entities, now: scenario.now }); // the agent's structured output (same deterministic function)
  // 3. investigators in parallel on their own alert buckets; a failed one leaves the run partial, it does not stop it
  progress({ stage: "investigate", message: "four investigators in parallel" });
  const E = scenario.entities;
  const alertsFor = (k: keyof TriageOutput["buckets"]) => T.alerts.filter((a) => T.buckets[k].includes(a.id));
  const settled = await Promise.allSettled([
    rt.invoke(AGENTS.identity, { alerts: alertsFor("identity"), entities: E.filter((e) => ["user", "mailbox", "ip"].includes(e.type)), now: scenario.now }),
    rt.invoke(AGENTS.endpoint, { alerts: alertsFor("endpoint"), entities: E.filter((e) => ["endpoint", "process"].includes(e.type)), now: scenario.now }),
    rt.invoke(AGENTS.cloud, { alerts: [...alertsFor("cloud"), ...T.alerts.filter((a) => a.type === "cloud.GetObject")], entities: E.filter((e) => ["cloud_identity", "cloud_resource", "user"].includes(e.type)), now: scenario.now }),
    rt.invoke(AGENTS.network, { alerts: alertsFor("network"), entities: E.filter((e) => ["domain", "ip", "endpoint"].includes(e.type)), now: scenario.now, baseline: opts.baseline ?? flowBaseline(scenario.events) } as InvestigatorInput),
  ]);
  const names = ["identity", "endpoint", "cloud", "network"] as const;
  const investigators = Object.fromEntries(names.map((n, i) => [n, settled[i].status === "fulfilled" ? settled[i].value : { error: (settled[i] as PromiseRejectedResult).reason?.message ?? "failed" }])) as InvestigationResult["investigators"];
  const okResults = settled.filter((s): s is PromiseFulfilledResult<AgentResult> => s.status === "fulfilled").map((s) => s.value);
  // 4. threat intel (haiku) on the findings only
  progress({ stage: "intel", message: "threat-intel-agent: technique mapping" });
  // enrichment is optional: if every tier fails, the findings go on unmapped and the run is partial
  let findings = okResults.flatMap((r) => r.findings), intelFailed = false;
  try { findings = (await rt.invoke(AGENTS.intel, { findings })).findings; } catch { intelFailed = true; }
  // 5. evidence graph (deterministic)
  const edges = buildGraph(findings, events);
  progress({ stage: "graph", message: `${edges.length} evidence edges between ${new Set(edges.flatMap((e) => [e.source, e.target])).size} entities` });
  // 6. synthesis (opus) gets compact findings + the entities and event times it needs, never the events
  const used = new Set(findings.flatMap((f) => f.evidence));
  const eventTimes = Object.fromEntries(events.filter((e) => used.has(e.id)).map((e) => [e.id, e.ts]));
  const synthInput: SynthesisInput = { findings, entities: E.filter((e) => findings.some((f) => f.entities.includes(e.id))).map((e) => ({ id: e.id, type: e.type, name: e.name, attrs: e.attrs })), eventTimes, now: scenario.now, warnings: okResults.flatMap((r) => r.warnings) };
  progress({ stage: "synthesize", message: `incident-synthesizer on ${tokens(synthInput).toLocaleString("en-US")} tokens of structured findings (${Math.round((100 * tokens(synthInput)) / rawEventTokens)}% of the raw telemetry)` });
  const syn = await rt.invoke(AGENTS.synthesizer, synthInput);
  const synthesis = syn.findings[0].data as unknown as IncidentSynthesis;
  // 7. red team (opus) on the claims and the evidence types behind them
  progress({ stage: "red-team", message: "red-team-reviewer: checking each claim against its evidence" });
  const eventTypes = Object.fromEntries(events.filter((e) => used.has(e.id)).map((e) => [e.id, e.type]));
  const rt2 = await rt.invoke(AGENTS.redTeam, { claims: synthesis.claims, eventTypes, warnings: okResults.flatMap((r) => r.warnings) });
  const challenges = redTeam({ claims: synthesis.claims, eventTypes, warnings: [] }).challenges;
  void rt2; void triageOut;
  const status = okResults.length === 4 && !intelFailed ? "complete" : "partial";
  progress({ stage: "done", message: status === "complete" ? "awaiting approval" : intelFailed && okResults.length === 4 ? "partial: threat intel failed on every tier; findings are unmapped" : `partial: ${4 - okResults.length} investigator(s) failed; synthesis used what returned` });
  return { runId: opts.runId, status, triage: T, investigators, findings, edges, synthesis, challenges, invocations: rt.invocations, rawEventTokens, synthesisInputTokens: tokens(synthInput), ms: (opts.now ?? Date.now)() - t0 };
}

const stageOf = (agent: string): WorkflowProgress["stage"] => agent === "triage-agent" ? "triage" : agent === "threat-intel-agent" ? "intel" : agent === "incident-synthesizer" ? "synthesize" : agent === "red-team-reviewer" ? "red-team" : "investigate";
