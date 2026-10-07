"use client";
// Approval gate, command palette and keyboard help. Native <dialog> for focus trapping and Escape.
import { useEffect, useMemo, useRef, useState } from "react";
import { approve, get, jump, runInvestigation, selectEntity, selectFinding, set, useApp } from "../store.ts";
import { pct, words } from "./fmt.ts";

function useDialog(open: boolean, onClose: () => void) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current; if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
    const c = () => onClose();
    d.addEventListener("close", c);
    return () => d.removeEventListener("close", c);
  }, [open, onClose]);
  return ref;
}

export function ApproveDialog() {
  const open = useApp((s) => s.approveOpen);
  const challenges = useApp((s) => s.challenges);
  const close = useMemo(() => () => set({ approveOpen: false }), []);
  const ref = useDialog(open, close);
  const [note, setNote] = useState("");
  const [ack, setAck] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const bad = challenges.filter((c) => c.verdict === "unsupported");
  return (
    <dialog ref={ref} aria-labelledby="approve-title" className="dialog">
      <form method="dialog" onSubmit={async (e) => { e.preventDefault(); setBusy(true); setError(""); try { await approve(note, ack); } catch (err) { setError((err as Error).message); } setBusy(false); }}>
        <h2 id="approve-title">Approve the incident summary</h2>
        <p className="small">Approval is the human gate: it records who approved, hashes the exported remediation plan and writes the audit log (in the Docker stack). No agent can take this step.</p>
        {bad.length ? <label className="check"><input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} /> I acknowledge {bad.length} claim{bad.length > 1 ? "s" : ""} the red team marked <b>unsupported</b> ({bad.map((c) => c.claimId).join(", ")}); the plan will carry the flag and the evidence request.</label> : null}
        <label>Note <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="optional, goes into the plan" maxLength={500} /></label>
        {error ? <p className="errors" role="alert">{error}</p> : null}
        <div className="row"><button className="primary" type="submit" disabled={busy}>{busy ? "Approving…" : "Approve and export"}</button><button type="button" onClick={close}>Cancel</button></div>
      </form>
    </dialog>
  );
}

export function Palette() {
  const open = useApp((s) => s.palette);
  const close = useMemo(() => () => set({ palette: false }), []);
  const ref = useDialog(open, close);
  const [q, setQ] = useState("");
  const [k, setK] = useState(0);
  const findings = useApp((s) => s.findings);
  const byId = useApp((s) => s.byId);
  const items = useMemo(() => {
    const t = q.trim().toLowerCase();
    const actions = [
      { label: "Run the investigation", run: () => runInvestigation() },
      { label: "Open the agent map", run: () => set({ panel: "agents" }) },
      { label: "Open the cost dashboard", run: () => set({ panel: "costs" }) },
      { label: "Toggle list view", run: () => set((s) => ({ listView: !s.listView })) },
      { label: "Toggle reduced motion", run: () => set((s) => ({ reduced: !s.reduced })) },
      { label: "Replay from the start of the incident", run: () => { const s = get(); if (s.edges[0]) { jump(Date.parse(s.edges[0].firstSeen) - 60e3); set({ playing: true }); } } },
      { label: "Approve and export", run: () => set({ approveOpen: true }) },
    ].filter((a) => !t || a.label.toLowerCase().includes(t));
    const fs = findings.filter((f) => !t || `${f.type} ${f.summary}`.toLowerCase().includes(t)).slice(0, 6).map((f) => ({ label: `${pct(f.confidence)} ${words(f.type)} · ${f.summary.slice(0, 70)}`, run: () => selectFinding(f.id) }));
    const es = t.length < 2 ? [] : [...byId.values()].filter((e) => e.name.toLowerCase().includes(t)).slice(0, 6).map((e) => ({ label: `${e.name} · ${words(e.type)}`, run: () => selectEntity(e.id) }));
    return [...fs, ...es, ...actions];
  }, [q, findings, byId]);
  const run = (i: number) => { items[i]?.run(); set({ palette: false }); setQ(""); };
  return (
    <dialog ref={ref} className="dialog palette" aria-label="Command palette">
      <input autoFocus placeholder="Search findings, entities, actions…" value={q} role="combobox" aria-expanded aria-controls="palette-list" aria-activedescendant={`pi-${k}`}
        onChange={(e) => { setQ(e.target.value); setK(0); }}
        onKeyDown={(e) => { if (e.key === "ArrowDown") { e.preventDefault(); setK(Math.min(items.length - 1, k + 1)); } if (e.key === "ArrowUp") { e.preventDefault(); setK(Math.max(0, k - 1)); } if (e.key === "Enter") { e.preventDefault(); run(k); } }} />
      <ul id="palette-list" role="listbox">{items.map((it, i) => <li key={i} id={`pi-${i}`} role="option" aria-selected={i === k}><button onClick={() => run(i)}>{it.label}</button></li>)}</ul>
    </dialog>
  );
}

export function Help() {
  const open = useApp((s) => s.help);
  const close = useMemo(() => () => set({ help: false }), []);
  const ref = useDialog(open, close);
  const keys = [["⌘K / Ctrl K / /", "search and commands"], ["I", "run the investigation"], ["Space", "play / pause the replay"], ["← →", "scrub 10 minutes (Shift: 1 hour)"], ["[ ]", "previous / next finding"], ["1 – 4, 0", "camera layer / overview"], ["A", "agent map"], ["C", "costs"], ["L", "list view"], ["M", "reduced motion"], ["P", "pause all motion"], ["Esc", "back"]];
  return (
    <dialog ref={ref} className="dialog" aria-labelledby="help-title">
      <h2 id="help-title">Keyboard</h2>
      <table><tbody>{keys.map(([a, b]) => <tr key={a}><th scope="row"><kbd>{a}</kbd></th><td>{b}</td></tr>)}</tbody></table>
      <button onClick={close}>Close</button>
    </dialog>
  );
}
