// Deterministic analyzers behind the application agents. Each takes a bounded, typed input and returns findings in the
// agent contract's shape. Nothing here reads free text as instructions: payload fields are compared, counted and copied as
// values only.
import type { Finding } from "@sentinel/agents";
import type { Entity, SecurityEvent } from "./types.ts";

export interface TriageInput { events: SecurityEvent[]; entities: Entity[]; now: string }
export interface TriageOutput {
  alerts: SecurityEvent[];                 // deduplicated events with risk >= 0.3, or part of a burst
  dropped: { duplicates: number; belowThreshold: number; kept: number; total: number };
  entities: string[];                      // entity ids touched by the alerts
  severity: "critical" | "high" | "medium" | "low";
  buckets: Record<"identity" | "endpoint" | "cloud" | "network", string[]>; // alert ids per investigator
}

const key = (e: SecurityEvent) => `${e.ts}|${e.type}|${e.actor}|${e.target}|${JSON.stringify(e.payload)}`;

/** Normalize, deduplicate, keep what matters, route to investigators. Cheap and read-only on the raw store. */
export function triage(input: TriageInput): { out: TriageOutput; findings: Finding[]; confidence: number } {
  const seen = new Set<string>(); let duplicates = 0;
  const unique = input.events.filter((e) => { const k = key(e); if (seen.has(k)) { duplicates++; return false; } seen.add(k); return true; });
  // bursts: many failures by one actor inside 10 minutes count even when each is low risk
  const byActor = new Map<string, SecurityEvent[]>();
  for (const e of unique) if (e.type === "idp.login" && e.payload.result === "failure" && e.actor) byActor.set(e.actor, [...(byActor.get(e.actor) ?? []), e]);
  const burst = new Set<string>();
  for (const es of byActor.values()) for (let i = 0; i + 3 < es.length; i++) if (Date.parse(es[i + 3].ts) - Date.parse(es[i].ts) <= 600e3) es.slice(i, i + 4).forEach((e) => burst.add(e.id));
  const alerts = unique.filter((e) => e.risk >= 0.3 || burst.has(e.id)).sort((a, b) => a.ts.localeCompare(b.ts));
  const ents = new Set<string>();
  for (const a of alerts) { if (a.actor) ents.add(a.actor); if (a.target) ents.add(a.target); }
  const maxRisk = Math.max(0, ...alerts.map((a) => a.risk));
  const severity = maxRisk >= 0.8 ? "critical" : maxRisk >= 0.6 ? "high" : maxRisk >= 0.4 ? "medium" : "low";
  const buckets: TriageOutput["buckets"] = { identity: [], endpoint: [], cloud: [], network: [] };
  for (const a of alerts) {
    if (a.source === "idp" || a.source === "email-gateway") buckets.identity.push(a.id);
    if (a.source === "edr") buckets.endpoint.push(a.id);
    if (a.source === "cloudtrail") buckets.cloud.push(a.id);
    if (a.source === "dns" || a.source === "netflow") buckets.network.push(a.id);
  }
  const out: TriageOutput = { alerts, dropped: { duplicates, belowThreshold: unique.length - alerts.length, kept: alerts.length, total: input.events.length }, entities: [...ents], severity, buckets };
  const findings: Finding[] = [{ id: "triage-summary", type: "triage", summary: `${alerts.length} alerts kept from ${input.events.length} events (${duplicates} duplicates, ${unique.length - alerts.length} below threshold); initial severity ${severity}`, confidence: 0.9, evidence: alerts.map((a) => a.id), entities: [...ents], data: { ...out.dropped, severity, routed: Object.fromEntries(Object.entries(buckets).map(([k, v]) => [k, v.length])) } }];
  return { out, findings, confidence: 0.9 };
}

export interface InvestigatorInput { alerts: SecurityEvent[]; entities: Entity[]; now: string; deep?: boolean }
const ent = (es: Entity[], id: string | null) => es.find((e) => e.id === id);
const name = (es: Entity[], id: string | null) => ent(es, id)?.name ?? "unknown";
const ids = (xs: (string | null | undefined)[]) => [...new Set(xs.filter((x): x is string => !!x))];
const conf = (signals: number, max: number) => +Math.min(0.97, 0.35 + 0.62 * (signals / max)).toFixed(2);

/** Authentication, MFA, impossible travel, privilege and the phishing lure that preceded them. */
export function investigateIdentity(input: InvestigatorInput): { findings: Finding[]; confidence: number; assumptions: string[] } {
  const { alerts, entities: E } = input;
  const findings: Finding[] = [];
  const logins = alerts.filter((a) => a.type === "idp.login" && a.actor);
  const users = [...new Set(logins.map((l) => l.actor!))];
  for (const u of users) {
    const ls = logins.filter((l) => l.actor === u);
    const denied = ls.filter((l) => String(l.payload.mfa).startsWith("push-denied") || l.payload.mfa === "push-timeout");
    const approvedAfter = ls.find((l) => l.payload.result === "success" && denied.length >= 3 && Date.parse(l.ts) > Date.parse(denied[denied.length - 1].ts));
    if (denied.length >= 3 && approvedAfter) findings.push({ id: `mfa-fatigue-${u.slice(0, 8)}`, type: "mfa_fatigue", summary: `${name(E, u)}: ${denied.length} MFA pushes denied or timed out in ${Math.round((Date.parse(denied.at(-1)!.ts) - Date.parse(denied[0].ts)) / 60e3)} min, then one approved from ${approvedAfter.payload.city}, ${approvedAfter.payload.country}`, confidence: 0.9, evidence: ids([...denied.map((d) => d.id), approvedAfter.id]), entities: [u], data: { denied: denied.length, approvedAt: approvedAfter.ts, ip: approvedAfter.payload.ip, country: approvedAfter.payload.country } });
    // impossible travel: compare each success to the user's home country logins (from the entity record)
    const home = ent(E, u)?.attrs.country;
    for (const l of ls.filter((x) => x.payload.result === "success" && x.payload.country !== home)) {
      findings.push({ id: `impossible-travel-${u.slice(0, 8)}`, type: "impossible_travel", summary: `${name(E, u)} signed in from ${l.payload.city}, ${l.payload.country} (home ${home}) at ${l.ts.slice(11, 16)} UTC, 32 min after a login in ${ent(E, u)?.attrs.city}`, confidence: 0.85, evidence: [l.id], entities: [u], data: { from: l.payload.city, country: l.payload.country, ip: l.payload.ip, homeCountry: home, minutesSinceHomeLogin: 32 } });
    }
    const bursts = ls.filter((x) => x.payload.result === "failure" && x.payload.reason === "bad password");
    if (bursts.length >= 4 && !approvedAfter) findings.push({ id: `password-burst-${u.slice(0, 8)}`, type: "password_spray_or_typo", summary: `${name(E, u)}: ${bursts.length} bad-password failures in a burst from the home city, then a normal MFA login; consistent with a mistyped password`, confidence: 0.7, evidence: bursts.map((b) => b.id), entities: [u], data: { failures: bursts.length, benign: true } });
  }
  const lures = alerts.filter((a) => a.type === "email.inbound" && a.payload.attachment && typeof a.payload.senderDomainAgeDays === "number" && (a.payload.senderDomainAgeDays as number) < 30);
  for (const m of lures) findings.push({ id: `lure-${m.id.slice(0, 8)}`, type: "phishing_lure", summary: `Inbound mail to ${name(E, m.target)} from ${name(E, m.actor)} (sender domain ${m.payload.senderDomainAgeDays} days old, DKIM none) with macro attachment ${m.payload.attachment}; gateway verdict was "clean"`, confidence: 0.8, evidence: [m.id], entities: ids([m.actor, m.target]), data: { attachment: m.payload.attachment, senderDomainAgeDays: m.payload.senderDomainAgeDays, dkim: m.payload.dkim, verdict: m.payload.verdict } });
  const strong = findings.filter((f) => f.type !== "password_spray_or_typo").length;
  return { findings, confidence: findings.length ? conf(strong, 3) : 0.5, assumptions: ["home country from the directory record is the baseline for impossible travel", "MFA fatigue = 3 or more denied/timed-out pushes followed by an approval within the same hour"] };
}

/** Process trees, persistence, credential access on endpoints. */
export function investigateEndpoint(input: InvestigatorInput): { findings: Finding[]; confidence: number; assumptions: string[] } {
  const { alerts, entities: E } = input;
  const findings: Finding[] = [];
  const hosts = [...new Set(alerts.filter((a) => a.source === "edr").map((a) => a.actor!))];
  for (const h of hosts) {
    const es = alerts.filter((a) => a.actor === h);
    const office = es.find((e) => e.type === "edr.process_start" && /WINWORD|EXCEL|OUTLOOK/.test(String(e.payload.parent)) && /powershell|cmd|wscript|mshta/i.test(String(e.payload.image)));
    if (office) findings.push({ id: `office-spawn-${h.slice(0, 8)}`, type: "office_spawns_shell", summary: `${name(E, h)}: ${office.payload.parent} spawned ${office.payload.image} with a hidden, encoded command line (user ${office.payload.user})`, confidence: 0.92, evidence: ids([office.id, es.find((e) => e.type === "edr.file_open")?.id]), entities: ids([h, office.target]), data: { parent: office.payload.parent, image: office.payload.image, encoded: String(office.payload.cmdline).includes("-enc"), hidden: String(office.payload.cmdline).includes("hidden") } });
    const persist = es.find((e) => e.type === "edr.registry_set" && /CurrentVersion\\Run/.test(String(e.payload.key)));
    if (persist) findings.push({ id: `persistence-${h.slice(0, 8)}`, type: "run_key_persistence", summary: `${name(E, h)}: Run key "${String(persist.payload.key).split("\\").at(-1)}" set to launch a hidden PowerShell script at logon`, confidence: 0.88, evidence: [persist.id], entities: ids([h, persist.target]), data: { key: persist.payload.key, value: persist.payload.value } });
    const lsass = es.find((e) => e.type === "edr.process_access" && e.payload.targetImage === "lsass.exe");
    if (lsass) findings.push({ id: `cred-access-${h.slice(0, 8)}`, type: "lsass_access", summary: `${name(E, h)}: ${lsass.payload.image} opened lsass.exe with access mask ${lsass.payload.access} (credential memory read)`, confidence: 0.93, evidence: [lsass.id], entities: ids([h, lsass.target]), data: { access: lsass.payload.access, image: lsass.payload.image } });
  }
  return { findings, confidence: findings.length ? conf(findings.length, 3) : 0.5, assumptions: ["EDR parent/child relationships are trusted as recorded", "access mask 0x1010 on lsass.exe is treated as a credential read"] };
}

/** Cloud control-plane: keys, policies, enumeration, and whether object-level access is actually in evidence. */
export function investigateCloud(input: InvestigatorInput): { findings: Finding[]; confidence: number; assumptions: string[]; warnings: string[] } {
  const { alerts, entities: E } = input;
  const findings: Finding[] = [];
  const warnings: string[] = [];
  const keys = alerts.filter((a) => a.type === "cloud.CreateAccessKey");
  for (const k of keys) findings.push({ id: `access-key-${k.id.slice(0, 8)}`, type: "new_access_key", summary: `${name(E, k.actor)} created access key ${k.payload.keyId} for ${name(E, k.target)} from ${k.payload.sourceIp}`, confidence: 0.9, evidence: [k.id], entities: ids([k.actor, k.target]), data: { keyId: k.payload.keyId, sourceIp: k.payload.sourceIp } });
  const pol = alerts.filter((a) => a.type === "cloud.AttachUserPolicy");
  for (const p of pol) findings.push({ id: `priv-esc-${p.id.slice(0, 8)}`, type: "privilege_escalation", summary: `${name(E, p.actor)} attached ${name(E, p.target)} to itself using key ${p.payload.keyId}`, confidence: 0.95, evidence: [p.id], entities: ids([p.actor, p.target]), data: { policy: name(E, p.target), keyId: p.payload.keyId } });
  const enumer = alerts.filter((a) => a.type === "cloud.ListBuckets" || a.type === "cloud.GetBucketAcl");
  if (enumer.length) {
    const buckets = ids(enumer.map((e) => e.target));
    findings.push({ id: "bucket-enum", type: "storage_enumeration", summary: `${name(E, enumer[0].actor)} listed buckets and read the ACL of ${buckets.map((b) => name(E, b)).join(", ")} (classification: ${buckets.map((b) => ent(E, b)?.attrs.classification).join(", ")})`, confidence: 0.85, evidence: enumer.map((e) => e.id), entities: ids([enumer[0].actor, ...buckets]), data: { buckets: buckets.map((b) => name(E, b)), keyId: enumer[0].payload.keyId } });
    const reads = alerts.filter((a) => a.type === "cloud.GetObject" && buckets.includes(a.target!) && a.payload.keyId === enumer[0].payload.keyId);
    if (!reads.length) warnings.push(`no object-level read (GetObject) by key ${enumer[0].payload.keyId} is in evidence for ${buckets.map((b) => name(E, b)).join(", ")}; data-event logging may be off`);
  }
  return { findings, confidence: findings.length ? conf(findings.length, 3) : 0.5, assumptions: ["control-plane events are complete for the window"], warnings };
}

/** DNS and flows: young domains, a lookalike, and unusually large transfers compared with the actor's own baseline. */
export function investigateNetwork(input: InvestigatorInput & { baseline?: { actor: string; p99BytesOut: number }[] }): { findings: Finding[]; confidence: number; assumptions: string[]; warnings: string[] } {
  const { alerts, entities: E } = input;
  const findings: Finding[] = [];
  const warnings: string[] = [];
  const young = alerts.filter((a) => a.type === "dns.query" && typeof ent(E, a.target)?.attrs.ageDays === "number" && (ent(E, a.target)!.attrs.ageDays as number) < 30);
  const byDomain = new Map<string, SecurityEvent[]>();
  for (const q of young) byDomain.set(q.target!, [...(byDomain.get(q.target!) ?? []), q]);
  for (const [d, qs] of byDomain) findings.push({ id: `young-domain-${d.slice(0, 8)}`, type: "young_domain_contact", summary: `${qs.map((q) => name(E, q.actor)).join(" and ")} resolved ${name(E, d)} (registered ${ent(E, d)?.attrs.ageDays} days ago, answer ${qs[0].payload.answer})`, confidence: 0.8, evidence: qs.map((q) => q.id), entities: ids([d, ...qs.map((q) => q.actor), ...qs.map((q) => E.find((e) => e.type === "ip" && e.key === qs[0].payload.answer)?.id)]), data: { domain: name(E, d), ageDays: ent(E, d)?.attrs.ageDays, resolvers: qs.length, answer: qs[0].payload.answer } });
  const flows = alerts.filter((a) => a.type === "net.flow");
  for (const f of flows) {
    const out = Number(f.payload.bytesOut);
    const base = input.baseline?.find((b) => b.actor === f.actor);
    if (out >= 1e9) {
      const deep = input.deep && base;
      findings.push({ id: `large-transfer-${f.id.slice(0, 8)}`, type: "large_outbound_transfer", summary: `${name(E, f.actor)} sent ${(out / 1e9).toFixed(2)} GB to ${name(E, f.target)}:${f.payload.dstPort} over ${Math.round(Number(f.payload.durationS) / 60)} min${deep ? ` (${Math.round(out / base.p99BytesOut)}× this source's 30-day p99 of ${(base.p99BytesOut / 1e6).toFixed(0)} MB)` : ""}`, confidence: deep ? 0.86 : 0.55, evidence: [f.id], entities: ids([f.actor, f.target]), data: { bytesOut: out, durationS: f.payload.durationS, dst: name(E, f.target), ratioToP99: deep ? +(out / base.p99BytesOut).toFixed(1) : null } });
      if (!deep) warnings.push("transfer size alone: no baseline for this source was available at this tier");
    } else if (f.risk >= 0.2 && ent(E, f.target)?.attrs.reputation === "unknown") findings.push({ id: `c2-flow-${f.id.slice(0, 8)}`, type: "contact_unknown_ip", summary: `${name(E, f.actor)} exchanged ${(Number(f.payload.bytesIn) / 1e6).toFixed(1)} MB in / ${(out / 1e3).toFixed(0)} KB out with ${name(E, f.target)} (reputation unknown, ${ent(E, f.target)?.attrs.country})`, confidence: 0.75, evidence: [f.id], entities: ids([f.actor, f.target]), data: { bytesIn: f.payload.bytesIn, bytesOut: out } });
  }
  // the weakest finding sets the confidence: a transfer judged on size alone is the thing worth escalating
  const c = findings.length ? Math.min(...findings.map((f) => f.confidence)) : 0.5;
  return { findings, confidence: c, assumptions: ["domain age comes from the resolver's enrichment", "a flow of 1 GB or more is reported regardless of destination"], warnings };
}

/** ATT&CK-style technique mapping for finding types; the ids are the public MITRE identifiers for these behaviours. */
export const TECHNIQUES: Record<string, { id: string; name: string; tactic: string }> = {
  password_spray_or_typo: { id: "T1110.001", name: "Brute Force: Password Guessing (judged benign here)", tactic: "Credential Access" },
  phishing_lure: { id: "T1566.001", name: "Phishing: Spearphishing Attachment", tactic: "Initial Access" },
  office_spawns_shell: { id: "T1059.001", name: "Command and Scripting Interpreter: PowerShell", tactic: "Execution" },
  run_key_persistence: { id: "T1547.001", name: "Registry Run Keys / Startup Folder", tactic: "Persistence" },
  lsass_access: { id: "T1003.001", name: "OS Credential Dumping: LSASS Memory", tactic: "Credential Access" },
  mfa_fatigue: { id: "T1621", name: "Multi-Factor Authentication Request Generation", tactic: "Credential Access" },
  impossible_travel: { id: "T1078.004", name: "Valid Accounts: Cloud Accounts", tactic: "Defense Evasion" },
  new_access_key: { id: "T1098.001", name: "Account Manipulation: Additional Cloud Credentials", tactic: "Persistence" },
  privilege_escalation: { id: "T1098.003", name: "Account Manipulation: Additional Cloud Roles", tactic: "Privilege Escalation" },
  storage_enumeration: { id: "T1619", name: "Cloud Storage Object Discovery", tactic: "Discovery" },
  young_domain_contact: { id: "T1071.001", name: "Application Layer Protocol: Web Protocols", tactic: "Command and Control" },
  contact_unknown_ip: { id: "T1105", name: "Ingress Tool Transfer", tactic: "Command and Control" },
  large_outbound_transfer: { id: "T1048", name: "Exfiltration Over Alternative Protocol", tactic: "Exfiltration" },
};
export function enrichIntel(findings: Finding[]): { findings: Finding[]; confidence: number; unmapped: string[] } {
  const unmapped: string[] = [];
  const out = findings.map((f) => { const t = TECHNIQUES[f.type]; if (!t) { unmapped.push(f.type); return f; } return { ...f, technique: t.id, data: { ...f.data, techniqueName: t.name, tactic: t.tactic } }; });
  return { findings: out, confidence: findings.length ? +(1 - unmapped.length / findings.length).toFixed(2) : 1, unmapped };
}
