"use client";
// The command center chrome: top bar with failure lab, workflow stage bar, findings panel (left), inspector (right), and the
// replay timeline with its time cursor (bottom).
import { useMemo, useState } from "react";
import { AGENT_ORDER, get, jump, loadScenario, provider, runInvestigation, selectEntity, selectFinding, send, set, setFault, setStress, useApp } from "../store.ts";
import { LAYERS } from "../journey.ts";
import { bytes, hhmm, n, pct, sevIcon, tier, usd, utc, verdictIcon, words } from "./fmt.ts";

const INVESTIGATOR: Record<string, string> = { mfa_fatigue: "identity", impossible_travel: "identity", phishing_lure: "identity", password_spray_or_typo: "identity", office_spawns_shell: "endpoint", run_key_persistence: "endpoint", lsass_access: "endpoint", new_access_key: "cloud", privilege_escalation: "cloud", storage_enumeration: "cloud", young_domain_contact: "network", contact_unknown_ip: "network", large_outbound_transfer: "network" };

export function TopBar() {
  const feed = useApp((s) => s.feed);
  const stage = useApp((s) => s.stage);
  const panel = useApp((s) => s.panel);
  const listView = useApp((s) => s.listView);
  const reduced = useApp((s) => s.reduced);
  const paused = useApp((s) => s.motionPaused);
  const hud = useApp((s) => s.hud);
  const faults = useApp((s) => s.faults);
  const stress = useApp((s) => s.stress);
  const [menu, setMenu] = useState(false);
  const busy = stage !== "idle" && stage !== "done";
  const feedText = { ok: "event store ok", down: "event store down", retrying: `retrying in ${Math.round(feed.waitMs / 1000)} s`, recovered: "event store recovered" }[feed.status];
  return (
    <header className="topbar">
      <span className="brand"><b>SENTINEL</b> <small>incident command · {provider.kind === "api" ? "API mode" : "static sandbox"}</small></span>
      <span className={`pill feed-${feed.status}`} role="status">{feedText}</span>
      {faults.length ? <span className="pill warn-pill" title={faults.map((f) => `${f.code}${f.model ? ` on ${f.model}` : ""}${f.agent ? ` for ${f.agent}` : ""}`).join(", ")}>fault armed: {faults.map((f) => `${f.code}${f.model ? ` on ${f.model}` : ""}`).join(", ")}</span> : null}
      <nav aria-label="Views">
        <button className="primary" onClick={() => runInvestigation()} disabled={busy}>{busy ? "Investigating…" : stage === "done" ? "Run again" : "Investigate"}</button>
        <button aria-pressed={panel === "agents"} onClick={() => set({ panel: panel === "agents" ? null : "agents" })}>Agent map</button>
        <button aria-pressed={panel === "costs"} onClick={() => set({ panel: panel === "costs" ? null : "costs" })}>Costs</button>
        <button aria-pressed={listView} onClick={() => set({ listView: !listView })}>List view</button>
        <button aria-pressed={reduced} onClick={() => set({ reduced: !reduced })}>Reduced motion</button>
        <button aria-pressed={paused} onClick={() => set({ motionPaused: !paused, playing: false })}>{paused ? "Resume motion" : "Pause motion"}</button>
        <button aria-pressed={hud} onClick={() => set({ hud: !hud })}>Telemetry</button>
        <span className="menu">
          <button aria-haspopup="menu" aria-expanded={menu} onClick={() => setMenu(!menu)}>Failure lab ▾</button>
          {menu ? (
            <div className="menu-pop" role="menu">
              <button role="menuitem" onClick={() => { setMenu(false); provider.feedDown = true; loadScenario(); }}>Cut the event store</button>
              <button role="menuitem" onClick={() => { setMenu(false); provider.feedDown = false; loadScenario(); }}>Restore the event store</button>
              <button role="menuitem" onClick={() => { setMenu(false); setFault("rate-limit-storm"); }}>Arm a 429 storm on haiku and sonnet</button>
              <button role="menuitem" onClick={() => { setMenu(false); setFault("intel-outage"); }}>Arm a threat-intel provider outage</button>
              <button role="menuitem" onClick={() => { setMenu(false); setFault("opus-timeout"); }}>Arm one opus timeout</button>
              <button role="menuitem" onClick={() => { setMenu(false); setFault(null); }}>Disarm faults</button>
              <button role="menuitem" onClick={() => { setMenu(false); setStress(!stress); }}>{stress ? "Stress test off" : "Stress test: 50,000-node graph"}</button>
            </div>
          ) : null}
        </span>
        <button onClick={() => set({ help: true })} aria-label="Keyboard help">?</button>
      </nav>
    </header>
  );
}

export function Banner() {
  const feed = useApp((s) => s.feed);
  const webgl = useApp((s) => s.webgl);
  const runError = useApp((s) => s.runError);
  if (runError) return <div className="banner warn" role="alert">Investigation failed: {runError}. <button onClick={() => runInvestigation()}>Retry</button></div>;
  if (feed.status === "retrying") return <div className="banner warn" role="alert">Event store unavailable ({feed.message}). Retry {feed.attempt} in {Math.round(feed.waitMs / 1000)} s. The last good scenario stays usable.</div>;
  if (feed.status === "down") return <div className="banner warn" role="alert">Event store is down. Showing the last good scenario. <button onClick={() => loadScenario()}>Retry now</button></div>;
  if (feed.status === "recovered") return <div className="banner ok" role="status">Event store recovered. <button onClick={() => set((s) => ({ feed: { ...s.feed, status: "ok" } }))}>Dismiss</button></div>;
  if (webgl === "lost") return <div className="banner warn" role="alert">The GPU context was lost; the list view carries every fact until it is restored.</div>;
  return null;
}

export function StageBar() {
  const stage = useApp((s) => s.stage);
  const log = useApp((s) => s.stageLog);
  const agents = useApp((s) => s.agents);
  const result = useApp((s) => s.result);
  const stages = ["filter", "triage", "investigate", "intel", "graph", "synthesize", "red-team", "done"] as const;
  const at = stages.indexOf(stage as (typeof stages)[number]);
  if (stage === "idle") return null;
  const last = log.at(-1);
  const running = AGENT_ORDER.filter((a) => ["running", "retrying", "escalated"].includes(agents[a]?.status));
  return (
    <div className="stagebar" role="status" aria-live="polite" aria-label="Workflow progress">
      <ol>{stages.map((s, i) => <li key={s} className={i < at ? "past" : i === at ? "now" : ""}>{s}</li>)}</ol>
      <p className="small">{stage === "done" && result ? `${result.status} in ${(result.ms / 1000).toFixed(1)} s · ${result.findings.length} findings · ${usd(result.invocations.reduce((a, i) => a + i.estimated_cost_usd, 0))}` : running.length ? running.map((a) => `${a} (${tier[agents[a].model]}${agents[a].status === "retrying" ? ", retry" : agents[a].status === "escalated" ? ", escalated" : ""})`).join(" · ") : last?.message ?? ""}</p>
    </div>
  );
}

export function FindingsPanel() {
  const findings = useApp((s) => s.findings);
  const sel = useApp((s) => s.selectedFinding);
  const stage = useApp((s) => s.stage);
  const scenario = useApp((s) => s.scenario);
  const [filter, setFilter] = useState<string>("all");
  const groups = useMemo(() => { const g: Record<string, typeof findings> = {}; for (const f of findings) { const k = INVESTIGATOR[f.type] ?? "synthesis"; (g[k] ??= []).push(f); } return g; }, [findings]);
  const alerts = scenario ? scenario.events.filter((e) => e.risk >= 0.3).length : 0;
  return (
    <aside className="panel left" aria-label="Findings">
      <h2>Findings <i>{findings.length ? `${findings.length} from ${new Set(findings.flatMap((f) => f.evidence)).size} evidence events` : stage === "idle" ? `${n(alerts)} alerts waiting` : "…"}</i></h2>
      <div className="chips" role="group" aria-label="Filter by investigator">{["all", "identity", "endpoint", "cloud", "network"].map((k) => <button key={k} className="chip" aria-pressed={filter === k} onClick={() => setFilter(k)}>{k}</button>)}</div>
      {!findings.length ? <p className="empty">{stage === "idle" ? "Press Investigate: triage runs on the cheap tier, four investigators work their own buckets in parallel, and the strongest model only reads their findings." : "Agents are working. Findings appear as each investigator returns."}</p> : null}
      <ul className="cj-list">
        {Object.entries(groups).filter(([k]) => filter === "all" || k === filter).flatMap(([k, fs]) => fs.map((f) => (
          <li key={f.id}><button className={`cj-row ${sel === f.id ? "active" : ""}`} aria-current={sel === f.id} onClick={() => selectFinding(f.id)}>
            <span className="who"><span className={`risk conf-${f.confidence >= 0.8 ? "high" : f.confidence >= 0.6 ? "medium" : "low"}`}>{pct(f.confidence)}</span> {words(f.type)} <i>· {k}</i></span>
            <span className="meta">{f.technique ?? "—"} · {f.evidence.length} evidence</span>
          </button></li>
        )))}
      </ul>
    </aside>
  );
}

function EvidencePacket({ id }: { id: string }) {
  const f = useApp((s) => s.findings.find((x) => x.id === id));
  const byId = useApp((s) => s.byId);
  const eventById = useApp((s) => s.eventById);
  const agents = useApp((s) => s.agents);
  if (!f) return null;
  const agent = `${INVESTIGATOR[f.type] ?? "incident"}-${INVESTIGATOR[f.type] ? "investigator" : "synthesizer"}`;
  const inv = agents[agent]?.invocation;
  const evs = f.evidence.map((e) => eventById.get(e)).filter((e): e is NonNullable<typeof e> => !!e).sort((a, b) => a.ts.localeCompare(b.ts));
  return (
    <section aria-label="Evidence packet">
      <p className="risk big">{words(f.type)} · {f.technique ? `${f.technique} ${String(f.data.techniqueName ?? "")}` : "no technique"}</p>
      <p>{f.summary}</p>
      <dl className="kv">
        <dt>Agent</dt><dd>{agent} on <b>{agents[agent]?.model ?? "sonnet"}</b>{agents[agent]?.escalatedFrom ? ` (escalated from ${agents[agent].escalatedFrom})` : ""}</dd>
        <dt>Confidence</dt><dd>{pct(f.confidence)}</dd>
        {inv ? <><dt>Call</dt><dd>{n(inv.input_tokens)} in / {n(inv.output_tokens)} out tokens · {usd(inv.estimated_cost_usd)} · {inv.latency_ms} ms</dd></> : null}
        <dt>Entities</dt><dd>{f.entities.map((e) => <button key={e} className="link" onClick={() => selectEntity(e)}>{byId.get(e)?.name ?? e.slice(0, 8)}</button>)}</dd>
      </dl>
      <h3>Evidence ({evs.length})</h3>
      <ul className="mini">{evs.map((e) => <li key={e.id}><button onClick={() => jump(Date.parse(e.ts) + 1000)}>{hhmm(e.ts)} {e.type} <span className="muted">{e.source}{e.type === "net.flow" ? ` · ${bytes(Number(e.payload.bytesOut))} out` : e.type === "idp.login" ? ` · ${e.payload.city} ${e.payload.mfa}` : ""}</span></button></li>)}</ul>
      {Object.keys(f.data).length ? <details><summary>Structured output</summary><pre className="small">{JSON.stringify(f.data, null, 1)}</pre></details> : null}
    </section>
  );
}

function EntityCard({ id }: { id: string }) {
  const e = useApp((s) => s.byId.get(id));
  const all = useApp((s) => s.findings);
  const findings = useMemo(() => all.filter((f) => f.entities.includes(id)), [all, id]);
  const scenario = useApp((s) => s.scenario);
  if (!e) return null;
  const evs = scenario ? scenario.events.filter((x) => x.actor === id || x.target === id) : [];
  return (
    <section aria-label="Entity">
      <p className="risk big">{e.name}</p>
      <dl className="kv"><dt>Type</dt><dd>{words(e.type)} · layer {LAYERS[e.layer + 1]}</dd>{Object.entries(e.attrs).map(([k, v]) => <><dt key={k}>{k}</dt><dd key={k + "v"}>{String(v)}</dd></>)}<dt>Events</dt><dd>{n(evs.length)} in the window</dd></dl>
      <h3>Findings naming it ({findings.length})</h3>
      <ul className="mini">{findings.map((f) => <li key={f.id}><button onClick={() => selectFinding(f.id)}>{pct(f.confidence)} {words(f.type)}</button></li>)}</ul>
    </section>
  );
}

export function Inspector() {
  const sel = useApp((s) => s.selectedFinding);
  const ent = useApp((s) => s.selectedEntity);
  const syn = useApp((s) => s.synthesis);
  const challenges = useApp((s) => s.challenges);
  const approval = useApp((s) => s.approval);
  const result = useApp((s) => s.result);
  const view = useApp((s) => s.view);
  const layer = useApp((s) => s.layer);
  const bad = challenges.filter((c) => c.verdict !== "supported");
  return (
    <aside className="panel right" aria-label="Inspector">
      <div className="chips" role="group" aria-label="Camera layer">{LAYERS.map((l, i) => <button key={l} className="chip" aria-pressed={(layer ?? 0) === i} onClick={() => set({ layer: i === 0 ? null : i })}>{l}</button>)}</div>
      {sel ? <><button className="ghost small" onClick={() => selectFinding(null)}>← all findings</button><EvidencePacket id={sel} /></> : ent ? <><button className="ghost small" onClick={() => selectEntity(null)}>← back</button><EntityCard id={ent} /></> : syn ? (
        <section aria-label="Incident synthesis">
          <h2>{sevIcon[syn.severity]} {syn.title}</h2>
          <p className="small muted">{syn.severity} · confidence {pct(syn.confidence)} · {result?.status === "partial" ? "partial run: an investigator failed; this used what returned" : `${syn.claims.length} claims from ${result?.findings.length ?? 0} findings`}</p>
          <p>{syn.narrative[0]}</p>
          <h3>Claims and the red-team verdict</h3>
          <ol className="claims">{syn.claims.map((c) => { const ch = challenges.find((x) => x.claimId === c.id); return <li key={c.id} className={ch ? `v-${ch.verdict}` : ""}><span className="verdict" title={ch?.verdict}>{ch ? verdictIcon[ch.verdict] : "·"}</span> {c.text}{ch && ch.verdict !== "supported" ? <span className="challenge"><b>{ch.verdict}:</b> {ch.reason}. <b>Requested:</b> {ch.request}</span> : null}</li>; })}</ol>
          <h3>Impact</h3>
          <dl className="kv"><dt>Users</dt><dd>{syn.impact.users}</dd><dt>Endpoints</dt><dd>{syn.impact.endpoints}</dd><dt>Cloud identities</dt><dd>{syn.impact.cloudIdentities}</dd><dt>Cloud resources</dt><dd>{syn.impact.cloudResources}</dd><dt>Techniques</dt><dd>{syn.impact.techniques.join(", ")}</dd></dl>
          <h3>Remediation</h3>
          <ol className="rem">{[...syn.remediation].sort((a, b) => a.priority - b.priority).map((r, i) => <li key={i}><b>P{r.priority}</b> {r.action} <span className="muted">({r.owner}: {r.reason})</span></li>)}</ol>
          <div className="row">
            {approval ? <p className="ok-text" role="status">Approved by {approval.approvedBy} at {utc(approval.at)} ({approval.mode}). <a download="remediation-plan.md" href={`data:text/markdown;charset=utf-8,${encodeURIComponent(approval.planMarkdown)}`}>Download the remediation plan</a></p>
              : <button className="primary" onClick={() => set({ approveOpen: true })} disabled={view === "investigating"}>Approve and export{bad.length ? ` (${bad.length} challenged)` : ""}</button>}
          </div>
        </section>
      ) : <p className="empty">Select a finding to open its evidence packet, or an entity in the topology. After a run, the synthesis and the red-team verdicts appear here.</p>}
    </aside>
  );
}

export function Timeline() {
  const w = useApp((s) => s.window);
  const cursor = useApp((s) => s.cursor);
  const playing = useApp((s) => s.playing);
  const speed = useApp((s) => s.speed);
  const edges = useApp((s) => s.edges);
  const scenario = useApp((s) => s.scenario);
  const reduced = useApp((s) => s.reduced);
  if (!w.end) return null;
  const span = w.end - w.start;
  const x = (t: number) => ((t - w.start) / span) * 1000;
  const hist = useMemo(() => { const h = new Array(48).fill(0); for (const e of scenario?.events ?? []) h[Math.min(47, Math.floor(((Date.parse(e.ts) - w.start) / span) * 48))]++; const m = Math.max(1, ...h); return h.map((v) => v / m); }, [scenario, w.start, span]);
  const lit = edges.filter((e) => Date.parse(e.firstSeen) <= cursor).length;
  return (
    <div className="timeline" aria-label="Replay">
      <div className="transport">
        <button onClick={() => set({ playing: !playing, motionPaused: false })} disabled={reduced}>{playing ? "Pause" : "Play"}</button>
        <label className="small">Speed <select aria-label="Speed" value={speed} onChange={(e) => set({ speed: +e.target.value })}>{[60, 300, 600, 1800].map((v) => <option key={v} value={v}>{v}×</option>)}</select></label>
        <button onClick={() => jump(edges[0] ? Date.parse(edges[0].firstSeen) - 60e3 : w.start)} disabled={!edges.length}>Start of incident</button>
        <button onClick={() => jump(w.now)}>Now</button>
        <span className="small muted">{edges.length ? `${lit} of ${edges.length} incident edges lit` : reduced ? "replay is a scrubber under reduced motion" : "run the investigation to replay its edges"}</span>
        <span className="clock">{utc(cursor)}</span>
      </div>
      <div className="track">
        <svg viewBox="0 0 1000 36" preserveAspectRatio="none" aria-hidden="true">
          {hist.map((v, i) => <rect key={i} className="hist" x={(i * 1000) / 48} y={36 - v * 34} width={1000 / 48 - 1} height={v * 34} />)}
          {edges.map((e, i) => <line key={i} className={`tick ${Date.parse(e.firstSeen) <= cursor ? "lit" : ""}`} x1={x(Date.parse(e.firstSeen))} x2={x(Date.parse(e.firstSeen))} y1={2} y2={36} />)}
          <line className="now" x1={x(w.now)} x2={x(w.now)} y1={0} y2={36} />
          <line className="cursor" x1={x(cursor)} x2={x(cursor)} y1={0} y2={36} />
        </svg>
        <input type="range" aria-label="Replay time" min={w.start} max={w.end} step={60000} value={cursor} onChange={(e) => { set({ playing: false }); jump(+e.target.value); }} />
        <div className="hours">{[0, 12, 24, 36, 48].map((h) => <span key={h} style={{ left: `${(h / 48) * 100}%` }}>{hhmm(w.start + h * 3600e3)}{h === 0 || h === 24 ? ` ${new Date(w.start + h * 3600e3).toISOString().slice(5, 10)}` : ""}</span>)}</div>
      </div>
    </div>
  );
}
