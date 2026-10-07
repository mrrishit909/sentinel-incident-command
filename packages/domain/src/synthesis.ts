// The expensive end of the workflow: synthesis (opus tier) consumes only the investigators' compact findings, never raw
// events; the red-team reviewer then checks every claim of the narrative against the evidence types that would justify it.
import type { Finding } from "@sentinel/agents";
import type { Challenge, Claim, Edge, Entity, IncidentSynthesis, Remediation, SecurityEvent } from "./types.ts";

export interface SynthesisInput { findings: Finding[]; entities: Pick<Entity, "id" | "type" | "name" | "attrs">[]; eventTimes: Record<string, string>; now: string; warnings: string[] }

const byType = (fs: Finding[], t: string) => fs.filter((f) => f.type === t);
const first = (fs: Finding[], t: string) => fs.find((f) => f.type === t);
const earliest = (f: Finding | undefined, times: Record<string, string>) => (f ? f.evidence.map((e) => times[e]).filter(Boolean).sort()[0] : undefined);

export function synthesize(input: SynthesisInput): { synthesis: IncidentSynthesis; confidence: number; assumptions: string[] } {
  const F = input.findings, T = input.eventTimes, E = input.entities;
  const name = (id: string) => E.find((e) => e.id === id)?.name ?? "unknown";
  const lure = first(F, "phishing_lure"), shell = first(F, "office_spawns_shell"), cred = first(F, "lsass_access"), persist = first(F, "run_key_persistence");
  const fatigue = first(F, "mfa_fatigue"), travel = first(F, "impossible_travel"), key = first(F, "new_access_key"), esc = first(F, "privilege_escalation");
  const enumer = first(F, "storage_enumeration"), xfer = first(F, "large_outbound_transfer"), c2 = byType(F, "young_domain_contact");
  const victim = fatigue ? name(fatigue.entities[0]) : lure ? name(lure.entities[lure.entities.length - 1]) : "an account";
  const claims: Claim[] = [];
  const claim = (kind: string, text: string, fs: (Finding | undefined)[], basis: string[]) => { const used = fs.filter((f): f is Finding => !!f); if (!used.length) return; claims.push({ id: `claim-${claims.length + 1}`, kind, text, evidence: [...new Set(used.flatMap((f) => f.evidence))], basis, findingIds: used.map((f) => f.id) }); };
  claim("initial_access", `Initial access was a macro document mailed to ${victim.split("@")[0]} from a 9-day-old lookalike domain.`, [lure, shell], ["email.inbound", "edr.process_start"]);
  claim("execution", "The document launched a hidden, encoded PowerShell process on the user's laptop.", [shell], ["edr.process_start"]);
  claim("persistence_endpoint", "PowerShell installed a Run-key autostart for a hidden script.", [persist], ["edr.registry_set"]);
  claim("credential_theft", "Credentials were read from LSASS memory on the laptop.", [cred], ["edr.process_access"]);
  claim("account_takeover", `The stolen credentials were used from ${fatigue?.data.country ?? "abroad"}: MFA pushes were spammed until one was approved, 32 minutes after a legitimate home login.`, [fatigue, travel], ["idp.login"]);
  claim("cloud_persistence", `A new cloud access key was minted for ${key ? name(key.entities[1]) : "a service user"}, which then attached an administrator policy to itself.`, [key, esc], ["cloud.CreateAccessKey", "cloud.AttachUserPolicy"]);
  claim("discovery", `The elevated key enumerated storage and read the ACL of ${enumer?.data.buckets ? (enumer.data.buckets as string[]).join(", ") : "a bucket"}.`, [enumer], ["cloud.ListBuckets", "cloud.GetBucketAcl"]);
  claim("exfiltration", `Customer export data was exfiltrated: ${xfer ? (Number(xfer.data.bytesOut) / 1e9).toFixed(2) : "?"} GB left the VPC NAT for the attacker address ${xfer ? xfer.data.dst : ""} within minutes of the enumeration.`, [xfer, enumer], ["cloud.GetObject", "net.flow"]);
  claim("command_and_control", `${c2.length ? c2[0].data.domain : "A young domain"} served as command and control for both the laptop and the VPC.`, [...c2, ...byType(F, "contact_unknown_ip")], ["dns.query", "net.flow"]);
  const timeline = F.flatMap((f) => f.evidence.map((e) => ({ ts: T[e] ?? "", text: f.summary, eventId: e, findingId: f.id }))).filter((t) => t.ts).sort((a, b) => a.ts.localeCompare(b.ts))
    .filter((t, i, a) => i === 0 || a[i - 1].findingId !== t.findingId);
  const techniques = [...new Set(F.map((f) => f.technique).filter((t): t is string => !!t))];
  const ents = new Set(F.flatMap((f) => f.entities));
  const count = (t: string) => E.filter((e) => ents.has(e.id) && e.type === t).length;
  const severity: IncidentSynthesis["severity"] = esc && xfer ? "critical" : esc || cred ? "high" : fatigue || shell ? "medium" : "low";
  const start = earliest(lure ?? shell, T), last = timeline.at(-1)?.ts;
  const narrative = [
    `${severity[0].toUpperCase() + severity.slice(1)}: an account takeover that reached the cloud control plane. ${claims.length} claims from ${F.length} findings across ${new Set(F.map((f) => f.evidence.length)).size ? F.reduce((s, f) => s + f.evidence.length, 0) : 0} evidence events, between ${start?.slice(11, 16) ?? "?"} and ${last?.slice(11, 16) ?? "?"} UTC on ${start?.slice(0, 10) ?? ""}.`,
    ...claims.map((c) => c.text),
  ];
  const remediation: Remediation[] = [];
  const rem = (priority: Remediation["priority"], action: string, owner: string, reason: string, fs: (Finding | undefined)[]) => { const u = fs.filter((f): f is Finding => !!f); if (u.length) remediation.push({ priority, action, owner, reason, findingIds: u.map((f) => f.id) }); };
  rem(1, `Deactivate access key ${key?.data.keyId ?? ""} and detach the administrator policy from ${key ? name(key.entities[1]) : "the service user"}`, "cloud platform", "the key is the attacker's live foothold in the control plane", [key, esc]);
  rem(1, `Revoke all sessions and reset credentials for ${victim.split("@")[0]}; re-enrol MFA with number matching`, "identity", "the account approved a fatigue push from abroad", [fatigue, travel]);
  rem(1, `Isolate ${shell ? name(shell.entities[0]) : "the laptop"} and collect the PowerShell script and LSASS access artifacts`, "endpoint", "credential theft and persistence are on this host", [shell, cred, persist]);
  rem(2, `Block ${c2.map((c) => c.data.domain).join(", ")} and ${xfer?.data.dst ?? "the attacker address"} at the resolver and egress`, "network", "command and control and the outbound transfer used them", [...c2, xfer]);
  rem(2, "Enable object-level (data event) logging on nw-customer-exports and pull the storage access logs for the transfer window", "cloud platform", "whether customer data left depends on evidence that is not yet collected", [enumer, xfer]);
  rem(3, "Quarantine the lure and hunt the mailboxes for the same sender domain", "messaging", "the gateway marked the lure clean", [lure]);
  const confidence = +(F.length ? F.reduce((s, f) => s + f.confidence, 0) / F.length : 0).toFixed(2);
  return {
    synthesis: { title: `Account takeover of ${victim.split("@")[0]} with cloud privilege escalation`, severity, confidence, narrative, claims, timeline, impact: { users: count("user"), endpoints: count("endpoint"), cloudIdentities: count("cloud_identity"), cloudResources: count("cloud_resource"), techniques }, remediation },
    confidence, assumptions: ["the investigators' findings are complete for the window", "a transfer that follows enumeration by minutes is treated as related", ...input.warnings.map((w) => `carried warning: ${w}`)],
  };
}

/** Red team: for each claim, which evidence types justify it, and are they actually present among its evidence? */
export function redTeam(input: { claims: Claim[]; eventTypes: Record<string, string>; warnings: string[] }): { challenges: Challenge[]; confidence: number; findings: Finding[] } {
  const challenges: Challenge[] = input.claims.map((c) => {
    const present = new Set(c.evidence.map((e) => input.eventTypes[e]).filter(Boolean));
    const missing = c.basis.filter((b) => !present.has(b));
    if (!missing.length) return { claimId: c.id, verdict: "supported", reason: `${c.basis.length} required evidence type${c.basis.length > 1 ? "s" : ""} present`, missingEvidence: [], request: "" };
    const fatal = missing.length === c.basis.length || c.kind === "exfiltration";
    const req = c.kind === "exfiltration" ? "object-level access logs (GetObject / server access logs) for the bucket during the transfer window, and the flow's content type or TLS SNI" : `events of type ${missing.join(", ")}`;
    return { claimId: c.id, verdict: fatal ? "unsupported" : "weak", reason: `claim asserts ${c.kind.replace(/_/g, " ")} but no ${missing.join(" / ")} evidence is attached; what is attached (${[...present].join(", ")}) shows ${c.kind === "exfiltration" ? "volume and timing, not content" : "only part of the behaviour"}`, missingEvidence: missing, request: req };
  });
  const bad = challenges.filter((c) => c.verdict !== "supported");
  const findings: Finding[] = bad.map((c) => ({ id: `challenge-${c.claimId}`, type: c.verdict === "unsupported" ? "unsupported_claim" : "weak_claim", summary: `${c.claimId}: ${c.reason}. Request: ${c.request}`, confidence: 0.9, evidence: input.claims.find((x) => x.id === c.claimId)!.evidence, entities: [], data: { claimId: c.claimId, verdict: c.verdict, missing: c.missingEvidence } }));
  return { challenges, confidence: +(1 - bad.length / Math.max(1, input.claims.length)).toFixed(2), findings };
}

/** Entity graph from findings: every finding links its entities in time order; edges carry the finding's confidence. */
export function buildGraph(findings: Finding[], events: Pick<SecurityEvent, "id" | "ts" | "actor" | "target" | "type">[]): Edge[] {
  const edges = new Map<string, Edge>();
  const byId = new Map(events.map((e) => [e.id, e]));
  for (const f of findings) for (const eid of f.evidence) {
    const e = byId.get(eid); if (!e || !e.actor || !e.target || e.actor === e.target) continue;
    const k = `${e.actor}>${e.target}>${f.type}`;
    const have = edges.get(k);
    if (have) { have.firstSeen = have.firstSeen < e.ts ? have.firstSeen : e.ts; have.lastSeen = have.lastSeen > e.ts ? have.lastSeen : e.ts; have.evidence.push(eid); have.confidence = Math.max(have.confidence, f.confidence); }
    else edges.set(k, { source: e.actor, target: e.target, relation: f.type, firstSeen: e.ts, lastSeen: e.ts, confidence: f.confidence, evidence: [eid] });
  }
  return [...edges.values()].sort((a, b) => a.firstSeen.localeCompare(b.firstSeen));
}

/** The remediation plan as a text document (what "export" produces). */
export function remediationMarkdown(s: IncidentSynthesis, challenges: Challenge[], approvedBy: string, at: string) {
  const lines = [`# ${s.title}`, "", `Severity: **${s.severity}** · confidence ${s.confidence} · approved by ${approvedBy} at ${at}`, "", "## What happened", ...s.narrative.map((n) => `- ${n}`), "", "## Red-team review"];
  for (const c of challenges) lines.push(`- ${c.claimId}: **${c.verdict}**${c.verdict === "supported" ? "" : ` — ${c.reason}. Requested: ${c.request}`}`);
  lines.push("", "## Remediation (by priority)");
  for (const r of [...s.remediation].sort((a, b) => a.priority - b.priority)) lines.push(`${r.priority}. ${r.action} _(owner: ${r.owner})_ — ${r.reason}`);
  lines.push("", "## Techniques", s.impact.techniques.join(", "), "", "_Synthetic incident generated by SENTINEL; no real organization, person or address is involved._");
  return lines.join("\n");
}
