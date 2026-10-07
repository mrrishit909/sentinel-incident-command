// Loads the synthetic scenario (data/fixtures, made by data/simulators/generate.ts) into Postgres as the owner. Idempotent:
// `make reset` truncates first. Demo tokens are local-only and printed in the README.
import { readFileSync } from "node:fs";
import pg from "pg";
import { uuidFor, type Scenario } from "../../../packages/domain/src/index.ts";
import { sha256 } from "./db.ts";

export const ORGS = [
  { id: uuidFor(9, 1), slug: "northwind", name: "Northwind Logistics (synthetic)", plan: "enterprise" },
  { id: uuidFor(9, 2), slug: "halvard", name: "Halvard Freight (synthetic)", plan: "operator_pro" },
] as const;
export const TOKENS = [
  { token: "northwind-analyst-demo", org: "northwind", role: "operator" },
  { token: "northwind-viewer-demo", org: "northwind", role: "viewer" },
  { token: "halvard-analyst-demo", org: "halvard", role: "operator" },
] as const;
export const DEMO_INCIDENT = uuidFor(8, 1);

export async function seed(url = process.env.OWNER_DATABASE_URL ?? "postgresql://sentinel:owner-dev-only@127.0.0.1:55530/sentinel", reset = false) {
  const sc: Scenario = JSON.parse(readFileSync(new URL("../../../data/fixtures/scenario.json", import.meta.url), "utf8"));
  const c = new pg.Client({ connectionString: url });
  await c.connect();
  await c.query("BEGIN");
  if (reset) await c.query("TRUNCATE incident_edges, findings, agent_invocations, security_events, entities, incidents, api_tokens, idempotency_keys, audit_log, client_telemetry, organizations CASCADE");
  const have = (await c.query("SELECT count(*)::int AS n FROM security_events")).rows[0].n;
  if (have > 0 && !reset) { await c.query("ROLLBACK"); await c.end(); console.log(JSON.stringify({ msg: "already seeded", events: have })); return; }
  for (const o of ORGS) await c.query("INSERT INTO organizations (id, slug, name, plan) VALUES ($1,$2,$3,$4)", [o.id, o.slug, o.name, o.plan]);
  for (const t of TOKENS) await c.query("INSERT INTO api_tokens (token_sha256, organization_id, role, label) VALUES ($1,$2,$3,$4)", [sha256(t.token), ORGS.find((o) => o.slug === t.org)!.id, t.role, t.token]);
  const tenant = ORGS[0].id;
  const E = sc.entities;
  await c.query(`INSERT INTO entities (id, tenant_id, entity_type, external_key, display_name, attributes, layer)
    SELECT u.id, $1, u.t, u.k, u.n, u.a::jsonb, u.l FROM unnest($2::uuid[], $3::text[], $4::text[], $5::text[], $6::text[], $7::int[]) AS u(id, t, k, n, a, l)`,
    [tenant, E.map((e) => e.id), E.map((e) => e.type), E.map((e) => e.key), E.map((e) => e.name), E.map((e) => JSON.stringify(e.attrs)), E.map((e) => e.layer)]);
  for (let k = 0; k < sc.events.length; k += 1000) {
    const ch = sc.events.slice(k, k + 1000);
    await c.query(`INSERT INTO security_events (id, tenant_id, event_type, source, ts, actor_entity_id, target_entity_id, payload, risk_score)
      SELECT u.id, $1, u.t, u.s, u.ts::timestamptz, u.a, u.g, u.p::jsonb, u.r FROM unnest($2::uuid[], $3::text[], $4::text[], $5::text[], $6::uuid[], $7::uuid[], $8::text[], $9::float8[]) AS u(id, t, s, ts, a, g, p, r)`,
      [tenant, ch.map((e) => e.id), ch.map((e) => e.type), ch.map((e) => e.source), ch.map((e) => e.ts), ch.map((e) => e.actor), ch.map((e) => e.target), ch.map((e) => JSON.stringify(e.payload)), ch.map((e) => e.risk)]);
  }
  await c.query("INSERT INTO incidents (id, tenant_id, title, status, opened_at, created_by) VALUES ($1,$2,$3,'open',$4,'seed')", [DEMO_INCIDENT, tenant, "Suspicious MFA activity and cloud key creation (synthetic)", sc.now]);
  await c.query("COMMIT");
  await c.end();
  console.log(JSON.stringify({ msg: "seeded", entities: E.length, events: sc.events.length, incident: DEMO_INCIDENT }));
}

if (import.meta.url === `file://${process.argv[1]}`) await seed(undefined, process.argv.includes("--reset"));
