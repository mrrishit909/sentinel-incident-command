// API contract, authorization matrix, tenant isolation, idempotency, rate limits, the workflow through the API with
// persisted Appendix C telemetry, chaos faults, the approval gate, and the WebSocket progress stream. Every 2xx/4xx body is
// validated against the OpenAPI document the server publishes.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Ajv } from "ajv";
import pg from "pg";
import WebSocket from "ws";
import { migrate } from "../src/migrate.ts";
import { DEMO_INCIDENT, seed } from "../src/seed.ts";
import { build } from "../src/server.ts";
import { pool } from "../src/db.ts";

type App = Awaited<ReturnType<typeof build>>;
let app: App;
let spec: { paths: Record<string, Record<string, { responses: Record<string, { content?: { "application/json"?: { schema: object } } }> }>> };
const ajv = new Ajv({ strict: false, allErrors: true });
ajv.addFormat("uuid", /^[0-9a-f-]{36}$/).addFormat("date-time", (s: string) => !Number.isNaN(Date.parse(s)));
const OP = { authorization: "Bearer northwind-analyst-demo" }, VIEW = { authorization: "Bearer northwind-viewer-demo" }, OTHER = { authorization: "Bearer halvard-analyst-demo" };
const INC = DEMO_INCIDENT;

async function call(method: "GET" | "POST", url: string, headers: Record<string, string> = {}, body?: unknown, route?: string) {
  const r = await app.inject({ method, url, headers: body ? { "content-type": "application/json", ...headers } : headers, payload: body ? JSON.stringify(body) : undefined });
  const path = route ?? url.split("?")[0];
  const schema = spec.paths[path]?.[method.toLowerCase()]?.responses?.[String(r.statusCode)]?.content?.["application/json"]?.schema;
  if (schema && r.headers["content-type"]?.toString().includes("json")) {
    const ok = ajv.validate(schema, r.json());
    if (!ok) throw new Error(`${method} ${url} ${r.statusCode} does not match its OpenAPI schema: ${ajv.errorsText()}`);
  }
  return r;
}
const INV = (id: string, key: string, h = OP, body?: unknown) => call("POST", `/v1/incidents/${id}/investigate`, { ...h, "idempotency-key": key }, body ?? {}, "/v1/incidents/{id}/investigate");

beforeAll(async () => {
  await migrate();
  await seed(undefined, true);
  app = await build({ logger: false, rateLimit: 60, latencyScale: 0 });
  await app.ready();
  spec = app.swagger() as unknown as typeof spec;
}, 120_000);
afterAll(async () => { await app.close(); await pool.end(); });

describe("OpenAPI document", () => {
  it("is 3.1, covers the blueprint's contract and publishes the agent contract schema", () => {
    const s = app.swagger() as { openapi: string; paths: Record<string, unknown>; components: { schemas: Record<string, unknown> } };
    expect(s.openapi).toBe("3.1.0");
    for (const p of ["/v1/incidents", "/v1/events/batch", "/v1/incidents/{id}", "/v1/incidents/{id}/graph", "/v1/incidents/{id}/timeline", "/v1/incidents/{id}/investigate", "/v1/incidents/{id}/challenge", "/v1/incidents/{id}/approve", "/v1/incidents/{id}/agent-map", "/v1/costs"]) expect(Object.keys(s.paths)).toContain(p);
    expect(s.components.schemas.AgentResult).toBeTruthy();
  });
});

describe("authorization matrix and tenant isolation", () => {
  it("needs a token; unknown tokens are rejected; viewers read but cannot change", async () => {
    expect((await call("GET", "/v1/incidents")).statusCode).toBe(401);
    expect((await call("GET", "/v1/incidents", { authorization: "Bearer nope" })).statusCode).toBe(401);
    const r = await call("GET", "/v1/incidents", VIEW);
    expect(r.json().items).toHaveLength(1);
    expect(r.json().items[0].id).toBe(INC);
    expect((await INV(INC, "viewer-run-0001", VIEW)).statusCode).toBe(403);
  });
  it("another tenant cannot see, investigate or guess Northwind's incident, events or costs", async () => {
    expect((await call("GET", "/v1/incidents", OTHER)).json().items).toHaveLength(0);
    expect((await call("GET", `/v1/incidents/${INC}`, OTHER, undefined, "/v1/incidents/{id}")).statusCode).toBe(404);
    expect((await call("GET", `/v1/incidents/${INC.slice(0, 8)}`, OTHER, undefined, "/v1/incidents/{id}")).statusCode).toBe(404);
    expect((await INV(INC, "tenant-escape-1", OTHER)).statusCode).toBe(404);
    expect((await call("GET", "/v1/scenario", OTHER)).json().events).toHaveLength(0);
    expect((await call("GET", "/v1/costs", OTHER)).json().invocations).toBe(0);
  });
  it("row-level security holds for a WHERE-less query and a cross-tenant insert, with an empty app.tenant", async () => {
    const c = new pg.Client({ connectionString: process.env.DATABASE_URL ?? "postgresql://sentinel_app:app-dev-only@127.0.0.1:55530/sentinel" });
    await c.connect();
    expect((await c.query("SELECT count(*)::int n FROM security_events")).rows[0].n).toBe(0);
    await c.query("BEGIN"); await c.query("SELECT set_config('app.tenant', (SELECT id::text FROM organizations WHERE slug = 'northwind'), true)"); await c.query("COMMIT");
    expect((await c.query("SELECT current_setting('app.tenant', true) s")).rows[0].s).toBe("");
    expect((await c.query("SELECT count(*)::int n FROM security_events")).rows[0].n).toBe(0);
    const halvard = (await c.query("SELECT id FROM organizations WHERE slug = 'halvard'")).rows[0].id;
    await c.query("BEGIN"); await c.query("SELECT set_config('app.tenant', $1, true)", [halvard]);
    expect((await c.query("SELECT count(*)::int n FROM agent_invocations")).rows[0].n).toBe(0);
    await expect(c.query("INSERT INTO incidents (id, tenant_id, title, status) SELECT gen_random_uuid(), id, 'x', 'open' FROM organizations WHERE slug = 'northwind'")).rejects.toThrow(/row-level security/);
    await c.query("ROLLBACK"); await c.end();
  });
});

describe("the workflow through the API", () => {
  it("investigates the seeded incident: routes by tier, escalates once, persists findings, edges and Appendix C rows", async () => {
    const r = await INV(INC, "run-key-0001");
    expect(r.statusCode).toBe(201);
    const b = r.json();
    expect(b).toMatchObject({ status: "complete", findings: 13, claims: 9, challenged: 1 });
    expect(b.costUsd).toBeLessThan(1);
    expect(b.escalations).toEqual({ haikuToSonnet: 0, sonnetToOpus: 1, rate: 0.125 });
    expect(b.synthesisInputTokens).toBeLessThan(b.rawEventTokens * 0.03);
    const inc = (await call("GET", `/v1/incidents/${INC}`, OP, undefined, "/v1/incidents/{id}")).json();
    expect(inc).toMatchObject({ status: "investigating", severity: "critical", lastRunId: b.runId });
    expect(inc.synthesis.claims).toHaveLength(9);
    const g = (await call("GET", `/v1/incidents/${INC}/graph`, OP, undefined, "/v1/incidents/{id}/graph")).json();
    expect(g.edges.length).toBeGreaterThan(8); expect(g.entities.length).toBeGreaterThan(8);
    const t = (await call("GET", `/v1/incidents/${INC}/timeline`, OP, undefined, "/v1/incidents/{id}/timeline")).json();
    expect(t.findings).toHaveLength(13); expect(t.events.length).toBeGreaterThan(20);
    const m = (await call("GET", `/v1/incidents/${INC}/agent-map`, OP, undefined, "/v1/incidents/{id}/agent-map")).json();
    expect(m.runId).toBe(b.runId);
    expect(m.invocations.map((i: { agent_name: string; model_alias: string }) => `${i.agent_name}@${i.model_alias}`)).toEqual(["triage-agent@haiku", "identity-investigator@sonnet", "endpoint-investigator@sonnet", "cloud-investigator@sonnet", "network-investigator@sonnet", "network-investigator@opus", "threat-intel-agent@haiku", "incident-synthesizer@opus", "red-team-reviewer@opus"]);
    expect(m.summary.totalCostUsd).toBeCloseTo(b.costUsd, 5);
    const costs = (await call("GET", "/v1/costs", OP)).json();
    expect(costs.runs).toBe(1); expect(costs.byModel.opus.calls).toBe(3);
    // viewers see the result too; another tenant sees nothing
    expect((await call("GET", `/v1/incidents/${INC}/agent-map`, VIEW, undefined, "/v1/incidents/{id}/agent-map")).json().invocations).toHaveLength(9);
    expect((await call("GET", `/v1/incidents/${INC}/agent-map`, OTHER, undefined, "/v1/incidents/{id}/agent-map")).statusCode).toBe(404);
  });
  it("requires an Idempotency-Key, replays the same request, rejects a reused key with a different body", async () => {
    expect((await call("POST", `/v1/incidents/${INC}/investigate`, OP, {}, "/v1/incidents/{id}/investigate")).statusCode).toBe(400);
    const again = await INV(INC, "run-key-0001");
    expect(again.statusCode).toBe(201); expect(again.headers["idempotent-replayed"]).toBe("true");
    expect((await INV(INC, "run-key-0001", OP, { faults: [{ code: "timeout", remaining: 1 }] })).statusCode).toBe(409);
    // the replay did not add a second run
    expect((await call("GET", "/v1/costs", OP)).json().runs).toBe(1);
  });
  it("chaos through the API: a provider outage on one investigator gives a partial run that still synthesizes", async () => {
    const r = await INV(INC, "run-key-chaos-1", OP, { faults: [{ code: "provider_error", agent: "cloud-investigator", remaining: 50 }] });
    expect(r.statusCode).toBe(201);
    expect(r.json().status).toBe("partial");
    expect(r.json().findings).toBeLessThan(13);
    const m = (await call("GET", `/v1/incidents/${INC}/agent-map`, OP, undefined, "/v1/incidents/{id}/agent-map")).json();
    expect(m.invocations.filter((i: { agent_name: string; status: string }) => i.agent_name === "cloud-investigator").every((i: { status: string }) => i.status === "failed")).toBe(true);
    expect(m.summary.retries.byError.provider_error).toBeGreaterThanOrEqual(2);
    // back to a clean run for the rest of the suite
    expect((await INV(INC, "run-key-0002")).json().status).toBe("complete");
  });
  it("the red team can be re-run; approval is gated on unsupported claims; the plan is exported and audited", async () => {
    const ch = await call("POST", `/v1/incidents/${INC}/challenge`, { ...OP, "idempotency-key": "challenge-0001" }, {}, "/v1/incidents/{id}/challenge");
    expect(ch.statusCode).toBe(201);
    expect(ch.json().unsupported).toBe(1);
    expect(ch.json().challenges.find((c: { verdict: string }) => c.verdict === "unsupported").missingEvidence).toEqual(["cloud.GetObject"]);
    const blocked = await call("POST", `/v1/incidents/${INC}/approve`, { ...OP, "idempotency-key": "approve-0001" }, {}, "/v1/incidents/{id}/approve");
    expect(blocked.statusCode).toBe(409); expect(blocked.json().error.code).toBe("unsupported_claims");
    expect((await call("POST", `/v1/incidents/${INC}/approve`, { ...VIEW, "idempotency-key": "approve-0002" }, { acceptUnsupported: true }, "/v1/incidents/{id}/approve")).statusCode).toBe(403);
    const ok = await call("POST", `/v1/incidents/${INC}/approve`, { ...OP, "idempotency-key": "approve-0003" }, { acceptUnsupported: true, note: "exfil claim flagged; bucket logs requested" }, "/v1/incidents/{id}/approve");
    expect(ok.statusCode).toBe(201);
    expect(ok.json().planMarkdown).toContain("**unsupported**");
    expect(ok.json().planMarkdown).toContain("1. Deactivate access key AKIA-SYNTHETIC-0001");
    expect((await call("GET", `/v1/incidents/${INC}`, OP, undefined, "/v1/incidents/{id}")).json().status).toBe("approved");
    const audit = (await call("GET", "/v1/audit", OP)).json();
    expect(audit.chainValid).toBe(true);
    expect(audit.items.map((i: { action: string }) => i.action)).toEqual(expect.arrayContaining(["incident.investigate", "incident.challenge", "incident.approve"]));
    expect((await call("GET", "/v1/audit", OTHER)).json().items).toHaveLength(0);
  });
  it("opens incidents and ingests events idempotently; a malformed event is refused", async () => {
    const r = await call("POST", "/v1/incidents", { ...OP, "idempotency-key": "open-0001" }, { title: "Second synthetic incident" });
    expect(r.statusCode).toBe(201); expect(r.json().status).toBe("open");
    const evs = [{ id: "ext-1", ts: "2026-10-06T10:00:00Z", type: "idp.login", source: "idp", actor: null, target: null, payload: { result: "failure" }, risk: 0.2 }];
    const a = await call("POST", "/v1/events/batch", { ...OP, "idempotency-key": "batch-0001" }, { events: evs });
    expect(a.statusCode).toBe(202); expect(a.json()).toEqual({ accepted: 1, duplicates: 0 });
    const b = await call("POST", "/v1/events/batch", { ...OP, "idempotency-key": "batch-0002" }, { events: evs });
    expect(b.json()).toEqual({ accepted: 0, duplicates: 1 });
    expect((await call("POST", "/v1/events/batch", { ...OP, "idempotency-key": "batch-0003" }, { events: [{ id: "x", ts: "2026-10-06T10:00:00Z", type: "idp.login", source: "carrier-pigeon", payload: {}, risk: 2 }] })).statusCode).toBe(400);
    expect((await call("GET", "/v1/incidents?limit=1", OP, undefined, "/v1/incidents")).json().nextCursor).toBeTruthy();
  });
  it("simulated outage of the event store is a structured 503; trace ids propagate; 429 carries RateLimit headers", async () => {
    const o = await call("GET", "/v1/scenario?simulate=outage", { ...OP, traceparent: "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01" }, undefined, "/v1/scenario");
    expect(o.statusCode).toBe(503); expect(o.json().error).toMatchObject({ code: "feed_unavailable", traceId: "0123456789abcdef0123456789abcdef" });
    expect(o.headers.traceparent).toMatch(/^00-0123456789abcdef0123456789abcdef-/);
    let last = 200, limited = false;
    for (let i = 0; i < 80 && !limited; i++) { const r = await app.inject({ method: "GET", url: "/healthz", headers: { authorization: "Bearer halvard-analyst-demo" } }); last = r.statusCode; if (last === 429) { limited = true; expect(r.headers["retry-after"]).toBeTruthy(); expect(r.headers["ratelimit-remaining"]).toBe("0"); } }
    expect(limited).toBe(true);
  });
  it("streams workflow progress over the WebSocket while an investigation runs", async () => {
    await app.listen({ port: 0, host: "127.0.0.1" });
    const addr = app.server.address() as { port: number };
    const ws = new WebSocket(`ws://127.0.0.1:${addr.port}/v1/incidents/${INC}/stream`);
    const msgs: { type: string; stage?: string }[] = [];
    ws.on("message", (m) => msgs.push(JSON.parse(String(m))));
    await new Promise<void>((ok) => { ws.on("open", () => ok()); });
    await expect.poll(() => msgs.length).toBeGreaterThan(0);
    await INV(INC, "run-key-ws-0001");
    await new Promise((r) => setTimeout(r, 100));
    ws.close();
    expect(msgs[0]).toEqual({ type: "hello", incident: INC });
    expect(msgs.filter((m) => m.type === "progress").map((m) => m.stage)).toEqual(expect.arrayContaining(["filter", "triage", "investigate", "synthesize", "red-team", "done"]));
    expect(msgs.at(-1)).toMatchObject({ type: "status", status: "done" });
  });
});
