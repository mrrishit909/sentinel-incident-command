"use client";
// Every fact in the scene as tables: findings, claims with their verdicts, incident edges in time order, and the alerts the
// triage kept. Also the fallback when WebGL is missing or the GPU context is lost.
import { selectFinding, useApp } from "../store.ts";
import { bytes, hhmm, pct, verdictIcon, words } from "./fmt.ts";

export default function ListView() {
  const findings = useApp((s) => s.findings);
  const syn = useApp((s) => s.synthesis);
  const challenges = useApp((s) => s.challenges);
  const edges = useApp((s) => s.edges);
  const byId = useApp((s) => s.byId);
  const scenario = useApp((s) => s.scenario);
  const webgl = useApp((s) => s.webgl);
  const name = (id: string) => byId.get(id)?.name ?? id.slice(0, 8);
  const alerts = (scenario?.events ?? []).filter((e) => e.risk >= 0.3);
  return (
    <main className="listview" aria-label="List view">
      {webgl !== "ok" ? <div className="banner warn" role="status">{webgl === "lost" ? "The GPU context was lost; every fact is in these tables until it is restored." : "WebGL is not available here; every fact is in these tables."}</div> : null}
      <div className="table-wrap"><table><caption>Findings ({findings.length})</caption><thead><tr><th>Confidence</th><th>Type</th><th>Technique</th><th>Summary</th><th>Evidence</th></tr></thead>
        <tbody>{findings.map((f) => <tr key={f.id}><td className="num">{pct(f.confidence)}</td><td><button className="link" onClick={() => selectFinding(f.id)}>{words(f.type)}</button></td><td>{f.technique ?? "—"}</td><td style={{ whiteSpace: "normal" }}>{f.summary}</td><td className="num">{f.evidence.length}</td></tr>)}</tbody></table></div>
      {syn ? <div className="table-wrap"><table><caption>Claims and red-team verdicts ({syn.claims.length})</caption><thead><tr><th>Verdict</th><th>Claim</th><th>Reason / request</th></tr></thead>
        <tbody>{syn.claims.map((c) => { const ch = challenges.find((x) => x.claimId === c.id); return <tr key={c.id}><td>{ch ? `${verdictIcon[ch.verdict]} ${ch.verdict}` : "—"}</td><td style={{ whiteSpace: "normal" }}>{c.text}</td><td style={{ whiteSpace: "normal" }}>{ch && ch.verdict !== "supported" ? `${ch.reason}. Requested: ${ch.request}` : ""}</td></tr>; })}</tbody></table></div> : null}
      <div className="table-wrap"><table><caption>Incident edges in time order ({edges.length})</caption><thead><tr><th>First seen</th><th>Source</th><th>Relation</th><th>Target</th><th>Confidence</th></tr></thead>
        <tbody>{edges.map((e, i) => <tr key={i}><td>{hhmm(e.firstSeen)}</td><td>{name(e.source)}</td><td>{words(e.relation)}</td><td>{name(e.target)}</td><td className="num">{pct(e.confidence)}</td></tr>)}</tbody></table></div>
      <div className="table-wrap"><table><caption>Alerts kept by triage ({alerts.length} of {scenario?.events.length ?? 0} events)</caption><thead><tr><th>Time</th><th>Type</th><th>Source</th><th>Actor</th><th>Target</th><th>Risk</th><th>Detail</th></tr></thead>
        <tbody>{alerts.map((e) => <tr key={e.id}><td>{hhmm(e.ts)}</td><td>{e.type}</td><td>{e.source}</td><td>{e.actor ? name(e.actor) : ""}</td><td>{e.target ? name(e.target) : ""}</td><td className="num">{e.risk}</td><td className="muted">{e.type === "net.flow" ? `${bytes(Number(e.payload.bytesOut))} out` : e.type === "idp.login" ? `${e.payload.city}, ${e.payload.country} · ${e.payload.mfa}` : e.type.startsWith("cloud") ? String(e.payload.keyId ?? "") : e.type.startsWith("edr") ? String(e.payload.image ?? e.payload.key ?? "") : ""}</td></tr>)}</tbody></table></div>
    </main>
  );
}
