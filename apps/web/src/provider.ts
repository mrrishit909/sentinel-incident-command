// Data providers. The public sandbox uses StaticProvider (bundled synthetic scenario, workflow in a Web Worker); the Docker
// stack builds the web app with NEXT_PUBLIC_API_URL and uses ApiProvider (the real API runs the workflow, persists it, and
// streams progress over a WebSocket). Both can be told to fail (the "event store outage" scenario) so the recovery path is
// demonstrable without breaking anything real.
import type { Challenge, IncidentSynthesis, InvestigationResult, Scenario, WorkflowProgress } from "@sentinel/domain";
import { remediationMarkdown } from "@sentinel/domain";
import type { Fault } from "@sentinel/agents";
import { traceparent } from "@sentinel/telemetry";
import { SentinelClient } from "@sentinel/sdk";
import { InvestigationClient } from "./worker/client.ts";

export class FeedError extends Error { status: number; constructor(status: number, msg: string) { super(msg); this.status = status; } }
export interface Approval { approvedBy: string; at: string; planMarkdown: string; planHash: string; mode: "simulated" | "api" }

export interface DataProvider {
  readonly kind: "static" | "api";
  feedDown: boolean;
  loadScenario(): Promise<Scenario & { incidentId?: string | null }>;
  investigate(faults: Fault[], onProgress: (p: WorkflowProgress) => void): Promise<InvestigationResult>;
  approve(synthesis: IncidentSynthesis, challenges: Challenge[], note: string, acceptUnsupported: boolean): Promise<Approval>;
}

const base = process.env.NEXT_PUBLIC_BASE_PATH ?? "";
async function getJson<T>(url: string, init?: RequestInit): Promise<T> {
  const r = await fetch(url, { ...init, headers: { traceparent: traceparent(), ...(init?.headers ?? {}) } });
  if (!r.ok) { let msg = `${r.status} ${r.statusText}`; try { const b = await r.json(); msg = b?.error?.message ?? msg; } catch { /* not json */ } throw new FeedError(r.status, msg); }
  return r.json() as Promise<T>;
}
const hex8 = () => Array.from(crypto.getRandomValues(new Uint8Array(4)), (b) => b.toString(16).padStart(2, "0")).join("");

export class StaticProvider implements DataProvider {
  readonly kind = "static" as const;
  feedDown = false;
  worker: InvestigationClient | null = null;
  async loadScenario() {
    if (this.feedDown) { await new Promise((r) => setTimeout(r, 400)); throw new FeedError(503, "event store unavailable (simulated outage)"); }
    const sc = await getJson<Scenario>(`${base}/data/scenario.json`);
    this.worker?.terminate();
    this.worker = new InvestigationClient({ type: "init", scenario: sc, extra: 0 });
    await this.worker.ready;
    return sc;
  }
  async investigate(faults: Fault[], onProgress: (p: WorkflowProgress) => void) {
    if (!this.worker) throw new Error("scenario not loaded");
    const m = await this.worker.investigate({ runId: `sandbox-${hex8()}-${hex8()}`, faults, latencyScale: 0.6 }, onProgress);
    return m.result;
  }
  async approve(synthesis: IncidentSynthesis, challenges: Challenge[], note: string) {
    const at = new Date().toISOString();
    const md = remediationMarkdown(synthesis, challenges, "sandbox-analyst", at) + (note ? `\n\nNote: ${note}\n` : "");
    const hash = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(md))), (b) => b.toString(16).padStart(2, "0")).join("");
    return { approvedBy: "sandbox-analyst", at, planMarkdown: md, planHash: hash, mode: "simulated" as const };
  }
}

export class ApiProvider implements DataProvider {
  readonly kind = "api" as const;
  feedDown = false;
  private client: SentinelClient;
  private incident: string | null = null;
  constructor(url: string, token: string) { this.client = new SentinelClient(url, token); }
  async loadScenario() {
    const s = await this.client.scenario(this.feedDown);
    this.incident = s.incidentId;
    return { version: "scenario-v1", seed: 0, tenant: s.tenant, start: s.start, end: s.end, now: s.now, entities: s.entities, events: s.events, planted: { label: "", eventIds: [], omitted: "" }, incidentId: s.incidentId };
  }
  async investigate(faults: Fault[], onProgress: (p: WorkflowProgress) => void) {
    if (!this.incident) throw new Error("no incident");
    const stop = this.client.stream(this.incident, (m) => { const x = m as { type: string } & WorkflowProgress; if (x.type === "progress") onProgress({ stage: x.stage, message: x.message, agent: x.agent }); });
    try {
      const r = await this.client.investigate(this.incident, faults);
      const t = await this.client.timeline(this.incident), g = await this.client.graph(this.incident);
      const findings = t.findings.filter((f) => !String(f.type).includes("claim")).map((f) => ({ id: String(f.findingKey ?? f.id), type: String(f.type), summary: String(f.summary), confidence: Number(f.confidence), evidence: f.evidence as string[], entities: (f.entities ?? []) as string[], data: (f.data ?? {}) as Record<string, unknown>, technique: (f.technique as string) ?? undefined }));
      return { runId: r.runId, status: r.status, triage: { alerts: [], dropped: r.triage, entities: [], severity: r.synthesis.severity, buckets: { identity: [], endpoint: [], cloud: [], network: [] } }, investigators: { identity: { error: "" }, endpoint: { error: "" }, cloud: { error: "" }, network: { error: "" } }, findings, edges: g.edges, synthesis: r.synthesis, challenges: r.challenges, invocations: r.invocations, rawEventTokens: r.rawEventTokens, synthesisInputTokens: r.synthesisInputTokens, ms: r.ms } as InvestigationResult;
    } finally { stop(); }
  }
  async approve(_s: IncidentSynthesis, _c: Challenge[], note: string, acceptUnsupported: boolean) {
    if (!this.incident) throw new Error("no incident");
    const r = await this.client.approve(this.incident, { note, acceptUnsupported });
    return { ...r, mode: "api" as const };
  }
}

export function makeProvider(): DataProvider {
  const api = process.env.NEXT_PUBLIC_API_URL;
  return api ? new ApiProvider(api, process.env.NEXT_PUBLIC_DEMO_TOKEN ?? "northwind-analyst-demo") : new StaticProvider();
}

/** Retry with exponential backoff; reports each wait so the UI can show it. */
export async function withRetry<T>(fn: () => Promise<T>, onWait: (attempt: number, ms: number, err: Error) => void, max = 6): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try { return await fn(); } catch (e) {
      if (attempt >= max) throw e;
      const ms = Math.min(16000, 1000 * 2 ** (attempt - 1));
      onWait(attempt, ms, e as Error);
      await new Promise((r) => setTimeout(r, ms));
    }
  }
}
