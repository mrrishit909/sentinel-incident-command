-- SENTINEL domain tables (blueprint 01 section 7) plus Appendix C agent telemetry, with tenant_id, audit timestamps and
-- row-level security on everything that belongs to one organization.
CREATE TABLE incidents (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES organizations(id),
  title TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('open','investigating','challenged','approved','closed')),
  severity TEXT CHECK (severity IN ('critical','high','medium','low')),
  opened_at TIMESTAMPTZ,
  closed_at TIMESTAMPTZ,
  synthesis JSONB,                 -- (+) the synthesizer's structured report
  review JSONB,                    -- (+) red-team challenges
  approval JSONB,                  -- (+) who approved, when, exported plan hash
  last_run_id UUID,                -- (+)
  created_by TEXT, updated_at TIMESTAMPTZ DEFAULT now(),
  created_at TIMESTAMPTZ DEFAULT now()
);
CREATE INDEX incidents_tenant_opened ON incidents (tenant_id, opened_at DESC);

CREATE TABLE entities (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES organizations(id),
  entity_type TEXT NOT NULL,
  external_key TEXT,
  display_name TEXT,
  attributes JSONB,
  layer INT,                       -- (+) rendering layer 0..3
  UNIQUE(tenant_id, entity_type, external_key)
);

CREATE TABLE security_events (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES organizations(id),
  event_type TEXT NOT NULL,
  source TEXT NOT NULL,
  ts TIMESTAMPTZ NOT NULL,
  actor_entity_id UUID REFERENCES entities(id),
  target_entity_id UUID REFERENCES entities(id),
  payload JSONB NOT NULL,
  risk_score DOUBLE PRECISION,
  ingested_at TIMESTAMPTZ DEFAULT now()
);
CREATE INDEX security_events_tenant_ts ON security_events (tenant_id, ts);

CREATE TABLE findings (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES organizations(id),   -- (+)
  incident_id UUID REFERENCES incidents(id),
  run_id UUID,                                            -- (+)
  agent_name TEXT NOT NULL,
  finding_type TEXT NOT NULL,
  confidence DOUBLE PRECISION,
  summary TEXT NOT NULL,
  evidence_event_ids UUID[] NOT NULL,
  structured_output JSONB NOT NULL,
  created_at TIMESTAMPTZ DEFAULT now()
);
CREATE INDEX findings_incident ON findings (incident_id);

CREATE TABLE incident_edges (
  incident_id UUID REFERENCES incidents(id),
  tenant_id UUID NOT NULL REFERENCES organizations(id),   -- (+)
  source_entity_id UUID REFERENCES entities(id),
  target_entity_id UUID REFERENCES entities(id),
  relation_type TEXT NOT NULL,
  first_seen TIMESTAMPTZ,
  last_seen TIMESTAMPTZ,
  confidence DOUBLE PRECISION,
  evidence_event_ids UUID[],                              -- (+)
  PRIMARY KEY(incident_id, source_entity_id, target_entity_id, relation_type)
);

-- Appendix C, as written
CREATE TABLE agent_invocations (
  id UUID PRIMARY KEY,
  tenant_id UUID,
  workflow_name TEXT NOT NULL,
  workflow_run_id UUID NOT NULL,
  agent_name TEXT NOT NULL,
  model_alias TEXT NOT NULL,
  effort TEXT,
  prompt_version TEXT,
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  input_tokens BIGINT,
  output_tokens BIGINT,
  estimated_cost_usd NUMERIC,
  latency_ms BIGINT,
  retry_count INT DEFAULT 0,
  status TEXT,
  error_code TEXT,
  result_hash TEXT,
  escalated_from TEXT                                     -- (+) model alias this call was escalated from
);
CREATE INDEX idx_agent_invocations_run ON agent_invocations(workflow_run_id, started_at);
CREATE INDEX idx_agent_invocations_cost ON agent_invocations(agent_name, model_alias, started_at);

CREATE TABLE client_telemetry (                            -- (+) browser Web Vitals / FPS samples
  id BIGSERIAL PRIMARY KEY, at TIMESTAMPTZ DEFAULT now(), sample JSONB NOT NULL
);

-- row-level security: the API connects as sentinel_app (not the owner) and sets app.tenant per transaction
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_app') THEN CREATE ROLE sentinel_app LOGIN PASSWORD 'app-dev-only'; END IF;
END $$;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO sentinel_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO sentinel_app;
REVOKE UPDATE, DELETE ON audit_log FROM sentinel_app;
REVOKE UPDATE, DELETE ON agent_invocations FROM sentinel_app;
DO $$ DECLARE t TEXT; BEGIN
  FOREACH t IN ARRAY ARRAY['incidents','entities','security_events','findings','incident_edges','agent_invocations','audit_log','idempotency_keys'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON %I USING (tenant_id = NULLIF(current_setting(''app.tenant'', true), '''')::uuid) WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant'', true), '''')::uuid)', t);
  END LOOP;
END $$;
