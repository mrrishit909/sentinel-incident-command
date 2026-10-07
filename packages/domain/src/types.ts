export type EntityType = "user" | "endpoint" | "process" | "cloud_identity" | "cloud_resource" | "domain" | "ip" | "mailbox";
export interface Entity { id: string; type: EntityType; key: string; name: string; attrs: Record<string, string | number | boolean>; layer: 0 | 1 | 2 | 3 }

export type Source = "email-gateway" | "idp" | "edr" | "cloudtrail" | "dns" | "netflow";
export interface SecurityEvent {
  id: string;
  ts: string;            // ISO
  type: string;          // e.g. "idp.login", "edr.process_start", "cloud.CreateAccessKey"
  source: Source;
  actor: string | null;  // entity id
  target: string | null; // entity id
  payload: Record<string, string | number | boolean | null>;
  risk: number;          // 0..1 from the source's own scoring
}

export interface Scenario {
  version: string;
  seed: number;
  tenant: { slug: string; name: string };
  start: string; end: string; now: string;
  entities: Entity[];
  events: SecurityEvent[];
  /** the planted chain, by event id, in order (for tests and the recording; the agents never read it) */
  planted: { label: string; eventIds: string[]; omitted: string };
}

export interface Edge { source: string; target: string; relation: string; firstSeen: string; lastSeen: string; confidence: number; evidence: string[] }

export interface Claim { id: string; kind: string; text: string; evidence: string[]; basis: string[]; findingIds: string[] }

export interface Remediation { priority: 1 | 2 | 3; action: string; owner: string; reason: string; findingIds: string[] }

export interface IncidentSynthesis {
  title: string;
  severity: "critical" | "high" | "medium" | "low";
  confidence: number;
  narrative: string[];
  claims: Claim[];
  timeline: { ts: string; text: string; eventId: string; findingId: string }[];
  impact: { users: number; endpoints: number; cloudIdentities: number; cloudResources: number; techniques: string[] };
  remediation: Remediation[];
}

export interface Challenge { claimId: string; verdict: "supported" | "unsupported" | "weak"; reason: string; missingEvidence: string[]; request: string }
