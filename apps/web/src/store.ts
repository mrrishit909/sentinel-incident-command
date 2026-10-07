// Application state (the source of truth). The scene reads from here; nothing in the scene writes business state except
// through these actions.
import { useSyncExternalStore } from "react";
import type { Challenge, Edge, Entity, IncidentSynthesis, InvestigationResult, Scenario, SecurityEvent, WorkflowProgress } from "@sentinel/domain";
import type { Fault, Finding, Invocation, RuntimeEvent } from "@sentinel/agents";
import { next, type JourneyEvent, type View } from "./journey.ts";
import { makeProvider, withRetry, type Approval, type DataProvider } from "./provider.ts";

export interface AgentState { name: string; model: "haiku" | "sonnet" | "opus"; status: "idle" | "running" | "retrying" | "escalated" | "done" | "failed" | "cache"; attempt: number; message?: string; invocation?: Invocation; escalatedFrom?: "haiku" | "sonnet" | "opus" }
export type Stage = WorkflowProgress["stage"] | "idle";

export interface AppState {
  view: View;
  scenario: Scenario | null;
  byId: Map<string, Entity>;
  eventById: Map<string, SecurityEvent>;
  load: { status: "idle" | "loading" | "ready" | "error"; message?: string; workerMs?: number };
  feed: { status: "ok" | "down" | "retrying" | "recovered"; attempt: number; waitMs: number; lastGood: number | null; message?: string };
  stage: Stage;
  stageLog: { stage: Stage; message: string; at: number }[];
  agents: Record<string, AgentState>;
  result: InvestigationResult | null;
  findings: Finding[];
  edges: Edge[];
  synthesis: IncidentSynthesis | null;
  challenges: Challenge[];
  invocations: Invocation[];
  runs: Invocation[][];                  // every run this session, for the cost dashboard
  approval: Approval | null;
  runError: string | null;
  window: { start: number; end: number; now: number };
  cursor: number;                        // replay time (ms); edges whose firstSeen <= cursor are lit
  playing: boolean;
  speed: number;
  layer: number | null;                  // camera layer (null = overview)
  selectedFinding: string | null;
  selectedEntity: string | null;
  panel: "agents" | "costs" | null;
  listView: boolean;
  reduced: boolean;
  motionPaused: boolean;
  hud: boolean;
  palette: boolean;
  approveOpen: boolean;
  help: boolean;
  stress: boolean;
  faults: Fault[];
  webgl: "ok" | "lost" | "unsupported";
  announce: string;
}

const initial: AppState = {
  view: "intro0", scenario: null, byId: new Map(), eventById: new Map(), load: { status: "idle" }, feed: { status: "ok", attempt: 0, waitMs: 0, lastGood: null },
  stage: "idle", stageLog: [], agents: {}, result: null, findings: [], edges: [], synthesis: null, challenges: [], invocations: [], runs: [], approval: null, runError: null,
  window: { start: 0, end: 0, now: 0 }, cursor: 0, playing: false, speed: 600, layer: null, selectedFinding: null, selectedEntity: null, panel: null,
  listView: false, reduced: false, motionPaused: false, hud: false, palette: false, approveOpen: false, help: false, stress: false, faults: [], webgl: "ok", announce: "",
};

let state: AppState = initial;
const subs = new Set<() => void>();
export const get = () => state;
export function set(patch: Partial<AppState> | ((s: AppState) => Partial<AppState>)) {
  state = { ...state, ...(typeof patch === "function" ? patch(state) : patch) };
  for (const s of subs) s();
}
export function useApp<T>(sel: (s: AppState) => T): T {
  return useSyncExternalStore((cb) => { subs.add(cb); return () => subs.delete(cb); }, () => sel(state), () => sel(initial));
}
export const provider: DataProvider = makeProvider();
export function send(e: JourneyEvent) { set((s) => ({ view: next(s.view, e) })); }
export const say = (announce: string) => set({ announce });

/** The replay clock as rendered (advanced per frame while playing); the store's cursor follows it a few times a second. */
export const clock = { t: 0, lastSync: 0 };
export function jump(t: number) {
  const w = state.window;
  clock.t = w.end ? Math.max(w.start, Math.min(w.end, t)) : t;
  set({ cursor: clock.t });
}

export const AGENT_ORDER = ["triage-agent", "identity-investigator", "endpoint-investigator", "cloud-investigator", "network-investigator", "threat-intel-agent", "incident-synthesizer", "red-team-reviewer"] as const;
const DEFAULT_MODEL: Record<string, AgentState["model"]> = { "triage-agent": "haiku", "identity-investigator": "sonnet", "endpoint-investigator": "sonnet", "cloud-investigator": "sonnet", "network-investigator": "sonnet", "threat-intel-agent": "haiku", "incident-synthesizer": "opus", "red-team-reviewer": "opus" };
const idleAgents = () => Object.fromEntries(AGENT_ORDER.map((n) => [n, { name: n, model: DEFAULT_MODEL[n], status: "idle", attempt: 0 } as AgentState]));

/** Load (or reload) the scenario through the provider, retrying with backoff when the event store is down. */
export async function loadScenario() {
  const first = state.scenario === null;
  set({ load: { status: "loading" } });
  try {
    const sc = await withRetry(() => provider.loadScenario(), (attempt, ms, err) => {
      set((s) => ({ feed: { ...s.feed, status: "retrying", attempt, waitMs: ms, message: err.message } }));
      say(`Event store unavailable. Retrying in ${Math.round(ms / 1000)} seconds.`);
    }, first ? 6 : 8);
    const start = Date.parse(sc.start), end = Date.parse(sc.end), now = Date.parse(sc.now);
    const recovered = state.feed.status === "retrying" || state.feed.status === "down";
    set({ scenario: sc, byId: new Map(sc.entities.map((e) => [e.id, e])), eventById: new Map(sc.events.map((e) => [e.id, e])), window: { start, end, now }, load: { status: "ready" }, feed: { status: recovered ? "recovered" : "ok", attempt: 0, waitMs: 0, lastGood: Date.now() }, agents: state.result ? state.agents : idleAgents() });
    if (!clock.t) jump(now);
    if (recovered) say(`Event store recovered: ${sc.events.length.toLocaleString("en-US")} events refreshed.`);
  } catch (e) {
    set((s) => ({ load: { status: s.scenario ? "ready" : "error", message: (e as Error).message }, feed: { ...s.feed, status: "down", message: (e as Error).message } }));
    say("Event store is down. Showing the last good scenario.");
  }
}

function onAgent(e: RuntimeEvent) {
  set((s) => {
    const a = { ...(s.agents[e.agent] ?? { name: e.agent, model: e.model, status: "idle", attempt: 0 }) } as AgentState;
    a.model = e.model; a.attempt = e.attempt; a.message = e.message;
    if (e.type === "start") a.status = "running";
    if (e.type === "retry") a.status = "retrying";
    if (e.type === "escalate") { a.status = "escalated"; a.escalatedFrom = s.agents[e.agent]?.model; a.model = e.model; }
    if (e.type === "done") { a.status = "done"; a.invocation = e.invocation; }
    if (e.type === "failed") { a.status = "failed"; a.invocation = e.invocation; }
    if (e.type === "cache") { a.status = "cache"; a.invocation = e.invocation; }
    return { agents: { ...s.agents, [e.agent]: a } };
  });
}

export async function runInvestigation() {
  if (!state.scenario || state.stage !== "idle" && state.stage !== "done") return;
  send({ type: "RUN" });
  set({ stage: "filter", stageLog: [], agents: idleAgents(), result: null, findings: [], edges: [], synthesis: null, challenges: [], invocations: [], approval: null, runError: null, selectedFinding: null, playing: false });
  say("Investigation started: triage, then four investigators in parallel.");
  try {
    const r = await provider.investigate(state.faults, (p) => {
      set((s) => ({ stage: p.stage, stageLog: p.agent ? s.stageLog : [...s.stageLog, { stage: p.stage, message: p.message, at: Date.now() }] }));
      if (p.agent) onAgent(p.agent);
    });
    set((s) => ({ result: r, findings: r.findings, edges: r.edges, synthesis: r.synthesis, challenges: r.challenges, invocations: r.invocations, runs: [...s.runs, r.invocations], stage: "done" }));
    send({ type: "DONE" });
    jump(state.window.now);
    const bad = r.challenges.filter((c) => c.verdict !== "supported").length;
    say(`Investigation ${r.status}: ${r.findings.length} findings, ${r.synthesis.claims.length} claims, ${bad} challenged by the red team. Severity ${r.synthesis.severity}.`);
  } catch (e) {
    set({ runError: (e as Error).message, stage: "idle" });
    send({ type: "RESET" });
    say(`Investigation failed: ${(e as Error).message}`);
  }
}

export function selectFinding(id: string | null) {
  if (!id) { set({ selectedFinding: null }); return; }
  const f = state.findings.find((x) => x.id === id || x.id.startsWith(id));
  if (!f) return;
  const first = f.evidence.map((e) => state.eventById.get(e)?.ts).filter(Boolean).sort()[0];
  const layer = f.entities.map((e) => state.byId.get(e)?.layer).find((l) => l !== undefined);
  set({ selectedFinding: f.id, selectedEntity: null, layer: layer === undefined ? null : layer + 1, playing: false });
  if (first) jump(Date.parse(first) + 1000);
  say(`${f.type.replace(/_/g, " ")}, confidence ${Math.round(f.confidence * 100)} percent: ${f.summary}`);
}
export function selectEntity(id: string | null) {
  if (!id) { set({ selectedEntity: null }); return; }
  const e = state.byId.get(id) ?? [...state.byId.values()].find((x) => x.id.startsWith(id));
  if (!e) return;
  set({ selectedEntity: e.id, selectedFinding: null, layer: e.layer + 1 });
  say(`Selected ${e.name}, ${e.type.replace(/_/g, " ")}.`);
}

export async function approve(note: string, acceptUnsupported: boolean) {
  if (!state.synthesis) return;
  const unsupported = state.challenges.filter((c) => c.verdict === "unsupported");
  if (unsupported.length && !acceptUnsupported) throw new Error(`${unsupported.length} claim${unsupported.length > 1 ? "s are" : " is"} unsupported; acknowledge to approve with them flagged`);
  const a = await provider.approve(state.synthesis, state.challenges, note, acceptUnsupported);
  set({ approval: a, approveOpen: false });
  send({ type: "APPROVE" });
  say(`Incident approved by ${a.approvedBy}. Remediation plan exported, ${a.planMarkdown.split("\n").length} lines.`);
}

export function setFault(kind: "rate-limit-storm" | "intel-outage" | "opus-timeout" | null) {
  if (kind === "rate-limit-storm") set({ faults: [{ code: "rate_limited", model: "haiku", remaining: 2 }, { code: "rate_limited", model: "sonnet", remaining: 3 }] });
  else if (kind === "intel-outage") set({ faults: [{ code: "provider_error", agent: "threat-intel-agent", remaining: 20 }] });
  else if (kind === "opus-timeout") set({ faults: [{ code: "timeout", model: "opus", remaining: 1 }] });
  else set({ faults: [] });
}
export function setStress(on: boolean) { set({ stress: on }); }
