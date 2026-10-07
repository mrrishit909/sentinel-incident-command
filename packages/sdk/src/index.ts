// Typed client for the SENTINEL API (shapes match docs/openapi.json). Adds the bearer token, a W3C traceparent per call, an
// Idempotency-Key on every mutation, follows nextCursor pagination, and turns error bodies into ApiError.
import type { Challenge, Edge, Entity, IncidentSynthesis, SecurityEvent } from "@sentinel/domain";
import type { CostSummary, Fault, Invocation } from "@sentinel/agents";

export class ApiError extends Error {
  status: number; code: string; traceId?: string;
  constructor(status: number, code: string, message: string, traceId?: string) { super(message); this.status = status; this.code = code; this.traceId = traceId; }
}
export interface Incident { id: string; title: string; status: "open" | "investigating" | "challenged" | "approved" | "closed"; severity: string | null; openedAt: string | null; closedAt: string | null; lastRunId: string | null; synthesis: IncidentSynthesis | null; review: Challenge[] | null; approval: { approvedBy: string; at: string; planHash: string } | null }
export interface InvestigateResponse { runId: string; status: "complete" | "partial"; findings: number; claims: number; challenged: number; costUsd: number; escalations: CostSummary["escalations"]; rawEventTokens: number; synthesisInputTokens: number; synthesis: IncidentSynthesis; challenges: Challenge[]; invocations: Invocation[]; triage: { duplicates: number; belowThreshold: number; kept: number; total: number }; ms: number }

const hex = (n: number) => Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => b.toString(16).padStart(2, "0")).join("");

export class SentinelClient {
  private base: string; private token?: string;
  constructor(base: string, token?: string) { this.base = base.replace(/\/$/, ""); this.token = token; }

  private async req<T>(method: string, path: string, body?: unknown, idempotencyKey?: string): Promise<T> {
    const headers: Record<string, string> = { traceparent: `00-${hex(16)}-${hex(8)}-01` };
    if (this.token) headers.authorization = `Bearer ${this.token}`;
    if (body !== undefined) headers["content-type"] = "application/json";
    if (method !== "GET") headers["idempotency-key"] = idempotencyKey ?? crypto.randomUUID();
    const r = await fetch(this.base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    const j = r.status === 204 ? null : await r.json().catch(() => null);
    if (!r.ok) throw new ApiError(r.status, j?.error?.code ?? "http_error", j?.error?.message ?? r.statusText, j?.error?.traceId);
    return j as T;
  }
  scenario(simulateOutage = false) { return this.req<{ entities: Entity[]; events: SecurityEvent[]; start: string; end: string; now: string; tenant: { slug: string; name: string }; incidentId: string | null }>("GET", `/v1/scenario${simulateOutage ? "?simulate=outage" : ""}`); }
  incidents(q: { status?: string; limit?: number; cursor?: string } = {}) { return this.req<{ items: Incident[]; nextCursor: string | null }>("GET", `/v1/incidents?${new URLSearchParams(Object.entries(q).filter(([, v]) => v !== undefined).map(([k, v]) => [k, String(v)]))}`); }
  async *allIncidents() { let cursor: string | undefined; do { const p = await this.incidents({ limit: 200, cursor }); yield* p.items; cursor = p.nextCursor ?? undefined; } while (cursor); }
  incident(id: string) { return this.req<Incident>("GET", `/v1/incidents/${id}`); }
  open(title: string, idempotencyKey?: string) { return this.req<Incident>("POST", "/v1/incidents", { title }, idempotencyKey); }
  ingest(events: SecurityEvent[], idempotencyKey?: string) { return this.req<{ accepted: number; duplicates: number }>("POST", "/v1/events/batch", { events }, idempotencyKey); }
  graph(id: string) { return this.req<{ entities: Entity[]; edges: Edge[] }>("GET", `/v1/incidents/${id}/graph`); }
  timeline(id: string) { return this.req<{ findings: Record<string, unknown>[]; events: SecurityEvent[] }>("GET", `/v1/incidents/${id}/timeline`); }
  investigate(id: string, faults: Fault[] = [], idempotencyKey?: string) { return this.req<InvestigateResponse>("POST", `/v1/incidents/${id}/investigate`, { faults }, idempotencyKey); }
  challenge(id: string, idempotencyKey?: string) { return this.req<{ challenges: Challenge[]; unsupported: number }>("POST", `/v1/incidents/${id}/challenge`, {}, idempotencyKey); }
  approve(id: string, body: { note?: string; acceptUnsupported?: boolean } = {}, idempotencyKey?: string) { return this.req<{ status: string; approvedBy: string; at: string; planMarkdown: string; planHash: string }>("POST", `/v1/incidents/${id}/approve`, body, idempotencyKey); }
  agentMap(id: string) { return this.req<{ runId: string | null; invocations: Invocation[]; summary: CostSummary }>("GET", `/v1/incidents/${id}/agent-map`); }
  costs() { return this.req<CostSummary>("GET", "/v1/costs"); }
  /** Live workflow progress for an incident. */
  stream(id: string, onMessage: (m: unknown) => void) { const ws = new WebSocket(`${this.base.replace(/^http/, "ws")}/v1/incidents/${id}/stream`); ws.onmessage = (e) => onMessage(JSON.parse(String(e.data))); return () => ws.close(); }
}
