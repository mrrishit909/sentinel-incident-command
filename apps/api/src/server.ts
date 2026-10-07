// SENTINEL API (one Fastify process standing in for the blueprint's gateway, ingestion, workflow/orchestrator, investigator and
// identity services; see README "Not built" for why it is one process). The multi-agent workflow runs in-process through
// packages/domain + packages/agents and persists findings, edges and Appendix C agent_invocations per tenant.
import Fastify, { type FastifyReply, type FastifyRequest } from "fastify";
import websocket from "@fastify/websocket";
import swagger from "@fastify/swagger";
import { randomBytes } from "node:crypto";
import { AGENT_RESULT_SCHEMA, summarize, type Fault, type Invocation } from "../../../packages/agents/src/index.ts";
import { investigate, redTeam, remediationMarkdown, uuidFor, type Challenge, type Entity, type IncidentSynthesis, type SecurityEvent, type WorkflowProgress } from "../../../packages/domain/src/index.ts";
import { audit, canonical, pool, sha256, withTenant } from "./db.ts";

interface Auth { org: string; slug: string; role: "viewer" | "operator" | "admin"; label: string }
declare module "fastify" { interface FastifyRequest { auth?: Auth; traceId: string; t0: bigint } }

class ApiError extends Error {
  status: number; code: string; details?: unknown;
  constructor(status: number, code: string, message: string, details?: unknown) { super(message); this.status = status; this.code = code; this.details = details; }
}

const Err = { type: "object", properties: { error: { type: "object", properties: { code: { type: "string" }, message: { type: "string" }, traceId: { type: "string" }, details: {} }, required: ["code", "message"] } }, required: ["error"] };
const Any = { type: "object", additionalProperties: true };
const Page = (item: object) => ({ type: "object", required: ["items"], properties: { items: { type: "array", items: item }, nextCursor: { type: ["string", "null"] } } });
const Incident = { type: "object", required: ["id", "title", "status"], properties: { id: { type: "string", format: "uuid" }, title: { type: "string" }, status: { type: "string", enum: ["open", "investigating", "challenged", "approved", "closed"] }, severity: { type: ["string", "null"] }, openedAt: { type: ["string", "null"] }, closedAt: { type: ["string", "null"] }, lastRunId: { type: ["string", "null"] }, synthesis: { type: ["object", "null"], additionalProperties: true }, review: { type: ["array", "null"], items: Any }, approval: { type: ["object", "null"], additionalProperties: true } } };
const EventS = { type: "object", required: ["id", "ts", "type", "source", "payload"], properties: { id: { type: "string" }, ts: { type: "string", format: "date-time" }, type: { type: "string", maxLength: 64 }, source: { type: "string", enum: ["email-gateway", "idp", "edr", "cloudtrail", "dns", "netflow"] }, actor: { type: ["string", "null"] }, target: { type: ["string", "null"] }, payload: { type: "object", additionalProperties: true }, risk: { type: "number", minimum: 0, maximum: 1 } } };
const idemHeader = { type: "object", properties: { "idempotency-key": { type: "string", minLength: 8, maxLength: 128 } }, required: ["idempotency-key"] };
const sec = [{ bearer: [] }];
const uuidish = (s: string) => /^[0-9a-f-]{8,36}$/.test(s);

/** Simple token bucket per credential (or IP for anonymous calls). Headers follow the IETF RateLimit draft names. */
function limiter(capacity: number, perSec: number) {
  const b = new Map<string, { tokens: number; at: number }>();
  return (key: string) => {
    const now = Date.now(), s = b.get(key) ?? { tokens: capacity, at: now };
    s.tokens = Math.min(capacity, s.tokens + ((now - s.at) / 1000) * perSec); s.at = now;
    const ok = s.tokens >= 1;
    if (ok) s.tokens -= 1;
    b.set(key, s);
    return { ok, remaining: Math.floor(s.tokens), resetS: Math.ceil((capacity - s.tokens) / perSec) };
  };
}

const rowToIncident = (x: Record<string, unknown>) => ({ id: x.id, title: x.title, status: x.status, severity: x.severity ?? null, openedAt: x.opened_at ? new Date(x.opened_at as string).toISOString() : null, closedAt: x.closed_at ? new Date(x.closed_at as string).toISOString() : null, lastRunId: x.last_run_id ?? null, synthesis: x.synthesis ?? null, review: x.review ?? null, approval: x.approval ?? null });
const rowToEvent = (x: Record<string, unknown>): SecurityEvent => ({ id: x.id as string, ts: new Date(x.ts as string).toISOString(), type: x.event_type as string, source: x.source as SecurityEvent["source"], actor: (x.actor_entity_id as string) ?? null, target: (x.target_entity_id as string) ?? null, payload: x.payload as SecurityEvent["payload"], risk: Number(x.risk_score) });
const rowToEntity = (x: Record<string, unknown>): Entity => ({ id: x.id as string, type: x.entity_type as Entity["type"], key: x.external_key as string, name: x.display_name as string, attrs: (x.attributes ?? {}) as Entity["attrs"], layer: Number(x.layer) as Entity["layer"] });

export async function build(opts: { rateLimit?: number; logger?: boolean; latencyScale?: number } = {}) {
  const app = Fastify({ logger: opts.logger ?? true, genReqId: () => randomBytes(8).toString("hex"), bodyLimit: 4 * 1024 * 1024 });
  const limit = limiter(opts.rateLimit ?? 120, (opts.rateLimit ?? 120) / 60);
  const metrics = new Map<string, { n: number; errors: number; lat: number[] }>();
  const streams = new Map<string, Set<(m: unknown) => void>>(); // incident id -> websocket senders
  let wsClients = 0;

  await app.register(swagger, {
    openapi: { openapi: "3.1.0", info: { title: "SENTINEL API", version: "1.0.0", description: "Cyber incident investigation API on a synthetic scenario. Mutations need an Idempotency-Key header. Errors are {error:{code,message,traceId}}. Lists are paginated with ?limit and ?cursor (nextCursor). Model calls are simulated (deterministic analyzers charged tokens at a price table); the routing, escalation and telemetry are real." },
      components: { securitySchemes: { bearer: { type: "http", scheme: "bearer" } }, schemas: { AgentResult: AGENT_RESULT_SCHEMA as unknown as object } }, servers: [{ url: "http://localhost:8530" }] },
  });
  await app.register(websocket);

  // ---- cross-cutting: trace context, auth, rate limit, CORS, security headers, metrics ----
  app.addHook("onRequest", async (req, reply) => {
    req.t0 = process.hrtime.bigint();
    const m = /^00-([0-9a-f]{32})-([0-9a-f]{16})-0[01]$/.exec(String(req.headers.traceparent ?? ""));
    req.traceId = m ? m[1] : randomBytes(16).toString("hex");
    reply.header("traceparent", `00-${req.traceId}-${randomBytes(8).toString("hex")}-01`);
    reply.header("x-content-type-options", "nosniff").header("referrer-policy", "no-referrer").header("cache-control", "no-store");
    const origin = String(req.headers.origin ?? "");
    const allowed = (process.env.CORS_ORIGINS ?? "http://localhost:8531,http://127.0.0.1:8531,http://localhost:3000").split(",");
    if (allowed.includes(origin)) reply.header("access-control-allow-origin", origin).header("vary", "origin").header("access-control-allow-headers", "authorization,content-type,idempotency-key,traceparent").header("access-control-expose-headers", "traceparent,ratelimit-limit,ratelimit-remaining,ratelimit-reset");
    if (req.method === "OPTIONS") return reply.code(204).send();
    const h = String(req.headers.authorization ?? "");
    if (h.startsWith("Bearer ")) {
      const r = await pool.query("SELECT t.role, t.label, o.id, o.slug FROM api_tokens t JOIN organizations o ON o.id = t.organization_id WHERE t.token_sha256 = $1", [sha256(h.slice(7))]);
      if (!r.rows[0]) throw new ApiError(401, "unauthenticated", "unknown token");
      req.auth = { org: r.rows[0].id, slug: r.rows[0].slug, role: r.rows[0].role, label: r.rows[0].label };
    }
    const rl = limit(req.auth?.label ?? req.ip);
    reply.header("ratelimit-limit", opts.rateLimit ?? 120).header("ratelimit-remaining", rl.remaining).header("ratelimit-reset", rl.resetS);
    if (!rl.ok) { reply.header("retry-after", rl.resetS); throw new ApiError(429, "rate_limited", "too many requests"); }
  });
  app.addHook("onResponse", async (req, reply) => {
    const route = `${req.method} ${req.routeOptions.url ?? "unmatched"}`;
    const m = metrics.get(route) ?? { n: 0, errors: 0, lat: [] };
    m.n++; if (reply.statusCode >= 500) m.errors++;
    m.lat.push(Number(process.hrtime.bigint() - req.t0) / 1e6); if (m.lat.length > 2000) m.lat.shift();
    metrics.set(route, m);
    req.log.info({ traceId: req.traceId, route, status: reply.statusCode, tenant: req.auth?.slug }, "request");
  });
  app.setErrorHandler((e: Error & { statusCode?: number; validation?: unknown }, req, reply) => {
    if (e instanceof ApiError) return reply.code(e.status).send({ error: { code: e.code, message: e.message, traceId: req.traceId, details: e.details } });
    if (e.validation) return reply.code(400).send({ error: { code: "invalid_request", message: e.message, traceId: req.traceId } });
    req.log.error({ err: e, traceId: req.traceId }, "unhandled");
    return reply.code(e.statusCode && e.statusCode < 500 ? e.statusCode : 500).send({ error: { code: "internal", message: e.statusCode && e.statusCode < 500 ? e.message : "internal error", traceId: req.traceId } });
  });

  const need = (req: FastifyRequest, role?: "operator"): Auth => {
    if (!req.auth) throw new ApiError(401, "unauthenticated", "Bearer token required");
    if (role && req.auth.role === "viewer") throw new ApiError(403, "forbidden", "viewer tokens cannot change anything");
    return req.auth;
  };
  /** Idempotency: same key + same body replays the stored response; same key + different body is a conflict. */
  async function idempotent(req: FastifyRequest, reply: FastifyReply, run: () => Promise<{ status: number; body: unknown }>) {
    const a = need(req, "operator");
    const key = String(req.headers["idempotency-key"]);
    const hash = sha256(JSON.stringify(req.body ?? null));
    const prior = await withTenant(a.org, (c) => c.query("SELECT request_sha256, status, response FROM idempotency_keys WHERE key = $1", [key]));
    if (prior.rows[0]) {
      if (prior.rows[0].request_sha256 !== hash) throw new ApiError(409, "idempotency_conflict", "this Idempotency-Key was used with a different request");
      return reply.code(prior.rows[0].status).header("idempotent-replayed", "true").send(prior.rows[0].response);
    }
    const out = await run();
    await withTenant(a.org, (c) => c.query("INSERT INTO idempotency_keys (tenant_id, key, method, path, request_sha256, status, response) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING", [a.org, key, req.method, req.url, hash, out.status, out.body]));
    return reply.code(out.status).send(out.body);
  }
  const getIncident = async (org: string, id: string) => {
    if (!uuidish(id)) throw new ApiError(400, "invalid_request", "bad id");
    const r = await withTenant(org, (c) => c.query("SELECT * FROM incidents WHERE id::text LIKE $1 || '%' LIMIT 2", [id]));
    if (r.rows.length !== 1) throw new ApiError(404, "not_found", `no incident ${id}`); // another tenant's rows are invisible, so they 404 too
    return r.rows[0] as Record<string, unknown>;
  };
  const loadTenantData = async (org: string) => withTenant(org, async (c) => ({
    events: (await c.query("SELECT * FROM security_events ORDER BY ts, id")).rows.map(rowToEvent),
    entities: (await c.query("SELECT * FROM entities")).rows.map(rowToEntity),
  }));
  const publish = (incident: string, m: unknown) => { for (const s of streams.get(incident) ?? []) s(m); };

  // ---- routes ----
  app.get("/healthz", { schema: { hide: true } }, async () => { await pool.query("SELECT 1"); return { ok: true }; });
  app.get("/openapi.json", { schema: { hide: true } }, async () => app.swagger());
  app.get("/metrics", { schema: { hide: true } }, async (_, reply) => {
    const q = (a: number[], p: number) => { const s = [...a].sort((x, y) => x - y); return s.length ? s[Math.min(s.length - 1, Math.floor(p * s.length))] : 0; };
    const lines = ["# TYPE sentinel_requests_total counter", "# TYPE sentinel_request_errors_total counter", "# TYPE sentinel_request_latency_ms summary"];
    for (const [r, m] of metrics) { const l = `route="${r}"`; lines.push(`sentinel_requests_total{${l}} ${m.n}`, `sentinel_request_errors_total{${l}} ${m.errors}`); for (const p of [0.5, 0.95, 0.99]) lines.push(`sentinel_request_latency_ms{${l},quantile="${p}"} ${q(m.lat, p).toFixed(2)}`); }
    lines.push(`sentinel_db_pool_total ${pool.totalCount}`, `sentinel_db_pool_idle ${pool.idleCount}`, `sentinel_ws_subscriptions ${wsClients}`);
    return reply.type("text/plain; version=0.0.4").send(lines.join("\n") + "\n");
  });

  app.get("/v1/scenario", { schema: { tags: ["events"], security: sec, summary: "The tenant's entities and events in the window, in the shape the web app loads", querystring: { type: "object", properties: { simulate: { type: "string", enum: ["outage"] } } }, response: { 200: Any, 401: Err, 503: Err } } }, async (req) => {
    const a = need(req);
    if ((req.query as { simulate?: string }).simulate === "outage" || process.env.FAIL_INTEL === "1") throw new ApiError(503, "feed_unavailable", "event store unavailable (simulated outage)");
    const d = await loadTenantData(a.org);
    const inc = await withTenant(a.org, (c) => c.query("SELECT id FROM incidents ORDER BY opened_at DESC LIMIT 1"));
    return { version: "scenario-v1", tenant: { slug: a.slug, name: a.slug }, start: d.events[0]?.ts ?? null, end: d.events.at(-1)?.ts ?? null, now: d.events.at(-1)?.ts ?? null, entities: d.entities, events: d.events, incidentId: inc.rows[0]?.id ?? null };
  });

  app.post("/v1/events/batch", { schema: { tags: ["events"], security: sec, summary: "Ingest up to 5,000 events (idempotent per key)", headers: idemHeader, body: { type: "object", required: ["events"], properties: { events: { type: "array", minItems: 1, maxItems: 5000, items: EventS } } }, response: { 202: { type: "object", properties: { accepted: { type: "integer" }, duplicates: { type: "integer" } } }, 400: Err, 401: Err, 403: Err, 409: Err } } }, async (req, reply) =>
    idempotent(req, reply, async () => {
      const a = need(req, "operator");
      const evs = (req.body as { events: SecurityEvent[] }).events;
      let accepted = 0;
      await withTenant(a.org, async (c) => {
        for (const e of evs) {
          const r = await c.query("INSERT INTO security_events (id, tenant_id, event_type, source, ts, actor_entity_id, target_entity_id, payload, risk_score) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (id) DO NOTHING",
            [uuidish(e.id) && e.id.length === 36 ? e.id : uuidFor(7, Number.parseInt(sha256(e.id).slice(0, 7), 16)), a.org, e.type, e.source, e.ts, e.actor && uuidish(e.actor) ? e.actor : null, e.target && uuidish(e.target) ? e.target : null, e.payload, e.risk ?? 0]);
          accepted += r.rowCount ?? 0;
        }
        await audit(c, a.org, a.label, "events.ingest", null, { received: evs.length, accepted }, req.traceId);
      });
      return { status: 202, body: { accepted, duplicates: evs.length - accepted } };
    }));

  app.post("/v1/incidents", { schema: { tags: ["incidents"], security: sec, headers: idemHeader, body: { type: "object", required: ["title"], properties: { title: { type: "string", minLength: 3, maxLength: 200 }, openedAt: { type: "string", format: "date-time" } } }, response: { 201: Incident, 400: Err, 401: Err, 403: Err, 409: Err } } }, async (req, reply) =>
    idempotent(req, reply, async () => {
      const a = need(req, "operator");
      const b = req.body as { title: string; openedAt?: string };
      const id = uuidFor(8, Number.parseInt(sha256(a.org + String(req.headers["idempotency-key"])).slice(0, 7), 16));
      const r = await withTenant(a.org, async (c) => { const x = await c.query("INSERT INTO incidents (id, tenant_id, title, status, opened_at, created_by) VALUES ($1,$2,$3,'open',$4,$5) RETURNING *", [id, a.org, b.title, b.openedAt ?? new Date().toISOString(), a.label]); await audit(c, a.org, a.label, "incident.open", id, { title: b.title }, req.traceId); return x.rows[0]; });
      return { status: 201, body: rowToIncident(r) };
    }));

  app.get("/v1/incidents", { schema: { tags: ["incidents"], security: sec, querystring: { type: "object", properties: { status: { type: "string" }, limit: { type: "integer", minimum: 1, maximum: 200, default: 50 }, cursor: { type: "string" } } }, response: { 200: Page(Incident), 401: Err } } }, async (req) => {
    const a = need(req);
    const q = req.query as { status?: string; limit: number; cursor?: string };
    const after = q.cursor ? Buffer.from(q.cursor, "base64url").toString() : "9999-12-31T00:00:00Z";
    const r = await withTenant(a.org, (c) => c.query("SELECT * FROM incidents WHERE opened_at < $1 AND ($2::text IS NULL OR status = $2) ORDER BY opened_at DESC LIMIT $3", [after, q.status ?? null, q.limit + 1]));
    const items = r.rows.slice(0, q.limit).map(rowToIncident);
    return { items, nextCursor: r.rows.length > q.limit ? Buffer.from(items.at(-1)!.openedAt as string).toString("base64url") : null };
  });
  app.get("/v1/incidents/:id", { schema: { tags: ["incidents"], security: sec, params: { type: "object", properties: { id: { type: "string" } } }, response: { 200: Incident, 401: Err, 404: Err } } }, async (req) => rowToIncident(await getIncident(need(req).org, (req.params as { id: string }).id)));

  app.get("/v1/incidents/:id/graph", { schema: { tags: ["incidents"], security: sec, summary: "Entities and evidence edges of the incident", params: { type: "object", properties: { id: { type: "string" } } }, response: { 200: { type: "object", properties: { entities: { type: "array", items: Any }, edges: { type: "array", items: Any } } }, 401: Err, 404: Err } } }, async (req) => {
    const a = need(req); const inc = await getIncident(a.org, (req.params as { id: string }).id);
    return withTenant(a.org, async (c) => {
      const edges = (await c.query("SELECT * FROM incident_edges WHERE incident_id = $1 ORDER BY first_seen", [inc.id])).rows.map((x) => ({ source: x.source_entity_id, target: x.target_entity_id, relation: x.relation_type, firstSeen: new Date(x.first_seen).toISOString(), lastSeen: new Date(x.last_seen).toISOString(), confidence: Number(x.confidence), evidence: x.evidence_event_ids }));
      const ids = [...new Set(edges.flatMap((e) => [e.source, e.target]))];
      const entities = ids.length ? (await c.query("SELECT * FROM entities WHERE id = ANY($1::uuid[])", [ids])).rows.map(rowToEntity) : [];
      return { entities, edges };
    });
  });
  app.get("/v1/incidents/:id/timeline", { schema: { tags: ["incidents"], security: sec, summary: "Findings in evidence-time order with their events", params: { type: "object", properties: { id: { type: "string" } } }, response: { 200: { type: "object", properties: { findings: { type: "array", items: Any }, events: { type: "array", items: Any } } }, 401: Err, 404: Err } } }, async (req) => {
    const a = need(req); const inc = await getIncident(a.org, (req.params as { id: string }).id);
    return withTenant(a.org, async (c) => {
      const findings = (await c.query("SELECT * FROM findings WHERE incident_id = $1 AND run_id = $2 ORDER BY created_at, id", [inc.id, inc.last_run_id])).rows.map((x) => ({ id: x.id, agent: x.agent_name, type: x.finding_type, confidence: Number(x.confidence), summary: x.summary, evidence: x.evidence_event_ids, ...(x.structured_output as object) }));
      const ids = [...new Set(findings.flatMap((f) => f.evidence as string[]))];
      const events = ids.length ? (await c.query("SELECT * FROM security_events WHERE id = ANY($1::uuid[]) ORDER BY ts", [ids])).rows.map(rowToEvent) : [];
      return { findings, events };
    });
  });

  app.post("/v1/incidents/:id/investigate", { schema: { tags: ["workflow"], security: sec, summary: "Run the multi-agent investigation (triage -> 4 investigators -> intel -> synthesis -> red team); persists findings, edges and agent_invocations", headers: idemHeader, params: { type: "object", properties: { id: { type: "string" } } }, body: { type: "object", properties: { faults: { type: "array", maxItems: 8, items: { type: "object", required: ["code", "remaining"], properties: { code: { type: "string", enum: ["rate_limited", "provider_error", "timeout"] }, model: { type: "string", enum: ["haiku", "sonnet", "opus"] }, agent: { type: "string" }, remaining: { type: "integer", minimum: 1, maximum: 100 } } } } } }, response: { 201: { type: "object", additionalProperties: true, properties: { runId: { type: "string" }, status: { type: "string" }, findings: { type: "integer" }, claims: { type: "integer" }, challenged: { type: "integer" }, costUsd: { type: "number" }, escalations: Any, synthesis: Any, challenges: { type: "array", items: Any }, invocations: { type: "array", items: Any } } }, 400: Err, 401: Err, 403: Err, 404: Err, 409: Err } } }, async (req, reply) =>
    idempotent(req, reply, async () => {
      const a = need(req, "operator");
      const inc = await getIncident(a.org, (req.params as { id: string }).id);
      const faults = ((req.body ?? {}) as { faults?: Fault[] }).faults ?? [];
      const data = await loadTenantData(a.org);
      const runId = uuidFor(6, Number.parseInt(sha256(String(req.headers["idempotency-key"]) + a.org).slice(0, 7), 16));
      await withTenant(a.org, (c) => c.query("UPDATE incidents SET status = 'investigating', last_run_id = $2, updated_at = now() WHERE id = $1", [inc.id, runId]));
      publish(inc.id as string, { type: "status", status: "investigating", runId });
      const res = await investigate({ events: data.events, entities: data.entities, now: data.events.at(-1)?.ts ?? new Date().toISOString() }, { runId, tenant: a.org, latencyScale: opts.latencyScale ?? 0.05, faults, onProgress: (p: WorkflowProgress) => publish(inc.id as string, { type: "progress", ...p }) });
      await withTenant(a.org, async (c) => {
        for (const f of res.findings) await c.query("INSERT INTO findings (id, tenant_id, incident_id, run_id, agent_name, finding_type, confidence, summary, evidence_event_ids, structured_output) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
          [uuidFor(5, Number.parseInt(sha256(runId + f.id).slice(0, 7), 16)), a.org, inc.id, runId, f.id.startsWith("challenge") ? "red-team-reviewer" : agentFor(f.type), f.type, f.confidence, f.summary, f.evidence, { entities: f.entities, data: f.data, technique: f.technique ?? null, findingKey: f.id }]);
        for (const e of res.edges) await c.query("INSERT INTO incident_edges (incident_id, tenant_id, source_entity_id, target_entity_id, relation_type, first_seen, last_seen, confidence, evidence_event_ids) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (incident_id, source_entity_id, target_entity_id, relation_type) DO UPDATE SET last_seen = EXCLUDED.last_seen, confidence = EXCLUDED.confidence, evidence_event_ids = EXCLUDED.evidence_event_ids",
          [inc.id, a.org, e.source, e.target, e.relation, e.firstSeen, e.lastSeen, e.confidence, e.evidence]);
        for (const i of res.invocations) await c.query("INSERT INTO agent_invocations (id, tenant_id, workflow_name, workflow_run_id, agent_name, model_alias, effort, prompt_version, started_at, completed_at, input_tokens, output_tokens, estimated_cost_usd, latency_ms, retry_count, status, error_code, result_hash, escalated_from) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)",
          [uuidFor(4, Number.parseInt(sha256(i.id).slice(0, 7), 16)), a.org, i.workflow_name, runId, i.agent_name, i.model_alias, i.effort, i.prompt_version, i.started_at, i.completed_at, i.input_tokens, i.output_tokens, i.estimated_cost_usd, i.latency_ms, i.retry_count, i.status, i.error_code, i.result_hash, i.escalated_from]);
        await c.query("UPDATE incidents SET status = 'investigating', severity = $2, synthesis = $3, review = $4, updated_at = now() WHERE id = $1", [inc.id, res.synthesis.severity, res.synthesis, JSON.stringify(res.challenges)]);
        await audit(c, a.org, a.label, "incident.investigate", inc.id as string, { runId, status: res.status, findings: res.findings.length, costUsd: summarize(res.invocations).totalCostUsd, synthesisHash: sha256(canonical(res.synthesis)) }, req.traceId);
      });
      const s = summarize(res.invocations);
      publish(inc.id as string, { type: "status", status: "done", runId, workflow: res.status });
      return { status: 201, body: { runId, status: res.status, findings: res.findings.length, claims: res.synthesis.claims.length, challenged: res.challenges.filter((c) => c.verdict !== "supported").length, costUsd: s.totalCostUsd, escalations: s.escalations, rawEventTokens: res.rawEventTokens, synthesisInputTokens: res.synthesisInputTokens, synthesis: res.synthesis, challenges: res.challenges, invocations: res.invocations, triage: res.triage.dropped, ms: res.ms } };
    }));

  app.post("/v1/incidents/:id/challenge", { schema: { tags: ["workflow"], security: sec, summary: "Re-run the red-team review of the stored synthesis (a critic step that can be repeated)", headers: idemHeader, params: { type: "object", properties: { id: { type: "string" } } }, response: { 201: { type: "object", properties: { challenges: { type: "array", items: Any }, unsupported: { type: "integer" } } }, 400: Err, 401: Err, 403: Err, 404: Err, 409: Err } } }, async (req, reply) =>
    idempotent(req, reply, async () => {
      const a = need(req, "operator");
      const inc = await getIncident(a.org, (req.params as { id: string }).id);
      const syn = inc.synthesis as IncidentSynthesis | null;
      if (!syn) throw new ApiError(409, "not_investigated", "run the investigation first");
      const ids = [...new Set(syn.claims.flatMap((c) => c.evidence))];
      const types = await withTenant(a.org, async (c) => Object.fromEntries((await c.query("SELECT id, event_type FROM security_events WHERE id = ANY($1::uuid[])", [ids])).rows.map((x) => [x.id, x.event_type])));
      const r = redTeam({ claims: syn.claims, eventTypes: types, warnings: [] });
      await withTenant(a.org, async (c) => { await c.query("UPDATE incidents SET status = 'challenged', review = $2, updated_at = now() WHERE id = $1", [inc.id, JSON.stringify(r.challenges)]); await audit(c, a.org, a.label, "incident.challenge", inc.id as string, { unsupported: r.challenges.filter((x) => x.verdict !== "supported").length }, req.traceId); });
      return { status: 201, body: { challenges: r.challenges, unsupported: r.challenges.filter((x) => x.verdict !== "supported").length } };
    }));

  app.post("/v1/incidents/:id/approve", { schema: { tags: ["workflow"], security: sec, summary: "Human approval gate: records who approved and returns the remediation plan (markdown)", headers: idemHeader, params: { type: "object", properties: { id: { type: "string" } } }, body: { type: "object", properties: { note: { type: "string", maxLength: 500 }, acceptUnsupported: { type: "boolean" } } }, response: { 201: { type: "object", properties: { status: { type: "string" }, approvedBy: { type: "string" }, at: { type: "string" }, planMarkdown: { type: "string" }, planHash: { type: "string" } } }, 400: Err, 401: Err, 403: Err, 404: Err, 409: Err } } }, async (req, reply) =>
    idempotent(req, reply, async () => {
      const a = need(req, "operator");
      const inc = await getIncident(a.org, (req.params as { id: string }).id);
      const syn = inc.synthesis as IncidentSynthesis | null, review = (inc.review ?? []) as Challenge[];
      const b = (req.body ?? {}) as { note?: string; acceptUnsupported?: boolean };
      if (!syn) throw new ApiError(409, "not_investigated", "run the investigation first");
      if (review.some((c) => c.verdict === "unsupported") && !b.acceptUnsupported) throw new ApiError(409, "unsupported_claims", "the red team marked claims unsupported; approve with acceptUnsupported=true to proceed with them flagged", { claims: review.filter((c) => c.verdict === "unsupported").map((c) => c.claimId) });
      const at = new Date().toISOString();
      const md = remediationMarkdown(syn, review, a.label, at);
      const approval = { approvedBy: a.label, at, note: b.note ?? null, planHash: sha256(md), acceptedUnsupported: review.filter((c) => c.verdict === "unsupported").map((c) => c.claimId) };
      await withTenant(a.org, async (c) => { await c.query("UPDATE incidents SET status = 'approved', approval = $2, updated_at = now() WHERE id = $1", [inc.id, approval]); await audit(c, a.org, a.label, "incident.approve", inc.id as string, approval, req.traceId); });
      return { status: 201, body: { status: "approved", approvedBy: a.label, at, planMarkdown: md, planHash: approval.planHash } };
    }));

  app.get("/v1/incidents/:id/agent-map", { schema: { tags: ["workflow"], security: sec, summary: "Which agents ran for the last run, on which model, why they escalated, and what it cost", params: { type: "object", properties: { id: { type: "string" } } }, response: { 200: { type: "object", properties: { runId: { type: ["string", "null"] }, invocations: { type: "array", items: Any }, summary: Any } }, 401: Err, 404: Err } } }, async (req) => {
    const a = need(req); const inc = await getIncident(a.org, (req.params as { id: string }).id);
    const rows = inc.last_run_id ? await withTenant(a.org, (c) => c.query("SELECT * FROM agent_invocations WHERE workflow_run_id = $1 ORDER BY started_at, id", [inc.last_run_id])) : { rows: [] };
    const inv = rows.rows.map(rowToInvocation);
    return { runId: inc.last_run_id ?? null, invocations: inv, summary: summarize(inv) };
  });
  app.get("/v1/costs", { schema: { tags: ["workflow"], security: sec, summary: "Appendix C dashboards across the tenant's runs: cost per run, tokens by agent/model, escalation rate, retry waste, cache", response: { 200: Any, 401: Err } } }, async (req) => {
    const a = need(req);
    const rows = await withTenant(a.org, (c) => c.query("SELECT * FROM agent_invocations ORDER BY started_at, id"));
    return summarize(rows.rows.map(rowToInvocation));
  });

  app.get("/v1/audit", { schema: { tags: ["admin"], security: sec, response: { 200: { type: "object", properties: { items: { type: "array", items: Any }, chainValid: { type: "boolean" } } }, 401: Err } } }, async (req) => {
    const a = need(req);
    const r = await withTenant(a.org, (c) => c.query("SELECT tenant_id, actor, action, target, detail, prev_hash, hash, at FROM audit_log ORDER BY id"));
    let prev = "genesis", ok = true;
    for (const x of r.rows) { if (x.prev_hash !== prev || sha256(prev + canonical({ tenant: x.tenant_id, actor: x.actor, action: x.action, target: x.target, detail: x.detail })) !== x.hash) ok = false; prev = x.hash; }
    return { items: r.rows.map((x) => ({ actor: x.actor, action: x.action, target: x.target, at: x.at })), chainValid: ok };
  });

  app.post("/v1/telemetry", { schema: { hide: true } }, async (req, reply) => {
    const body = typeof req.body === "string" ? JSON.parse(req.body) : req.body;
    if (!body || typeof body !== "object") throw new ApiError(400, "invalid_request", "telemetry sample must be an object");
    await pool.query("INSERT INTO client_telemetry (sample) VALUES ($1)", [body]);
    return reply.code(204).send();
  });

  // live workflow progress for one incident: the server pushes stage/agent events while an investigation runs
  app.get("/v1/incidents/:id/stream", { websocket: true, schema: { hide: true } }, (socket, req) => {
    const id = (req.params as { id: string }).id;
    wsClients++;
    const send = (m: unknown) => { try { socket.send(JSON.stringify(m)); } catch { /* closed */ } };
    const set = streams.get(id) ?? new Set(); set.add(send); streams.set(id, set);
    send({ type: "hello", incident: id });
    socket.on("close", () => { set.delete(send); wsClients--; });
  });
  return app;
}

const rowToInvocation = (x: Record<string, unknown>): Invocation => ({ id: x.id as string, tenant_id: x.tenant_id as string, workflow_name: x.workflow_name as string, workflow_run_id: x.workflow_run_id as string, agent_name: x.agent_name as string, model_alias: x.model_alias as Invocation["model_alias"], effort: x.effort as Invocation["effort"], prompt_version: x.prompt_version as string, started_at: new Date(x.started_at as string).toISOString(), completed_at: new Date(x.completed_at as string).toISOString(), input_tokens: Number(x.input_tokens), output_tokens: Number(x.output_tokens), estimated_cost_usd: Number(x.estimated_cost_usd), latency_ms: Number(x.latency_ms), retry_count: Number(x.retry_count), status: x.status as Invocation["status"], error_code: (x.error_code as string) ?? null, result_hash: (x.result_hash as string) ?? null, escalated_from: (x.escalated_from as Invocation["escalated_from"]) ?? null });
const agentFor = (type: string) => /mfa|travel|lure|password/.test(type) ? "identity-investigator" : /office|persistence|lsass/.test(type) ? "endpoint-investigator" : /key|privilege|storage/.test(type) ? "cloud-investigator" : /domain|ip|transfer/.test(type) ? "network-investigator" : "incident-synthesizer";
