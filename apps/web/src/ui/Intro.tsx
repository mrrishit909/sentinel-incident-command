"use client";
// The public story, four chapters long, scrolled over the live topology. Numbers are counted from the loaded scenario and the
// cost baseline that ships with it.
import { useEffect, useRef, useState } from "react";
import { get, runInvestigation, send, useApp } from "../store.ts";
import { introScroll } from "../scene/Scene.tsx";
import { n, usd } from "./fmt.ts";

export default function Intro() {
  const ref = useRef<HTMLDivElement>(null);
  const scenario = useApp((s) => s.scenario);
  const ready = useApp((s) => s.load.status === "ready");
  const view = useApp((s) => s.view);
  const [base, setBase] = useState<{ totalCostUsd: number; rawEventTokens: number; synthesisInputTokens: number; findings: number; claims: number; challenged: number } | null>(null);
  useEffect(() => { fetch(`${process.env.NEXT_PUBLIC_BASE_PATH ?? ""}/data/cost-baseline.json`).then((r) => r.json()).then(setBase).catch(() => {}); }, []);
  useEffect(() => {
    const el = ref.current; if (!el) return;
    const onScroll = () => {
      const secs = [...el.querySelectorAll<HTMLElement>("[data-chapter]")];
      const mid = el.scrollTop + el.clientHeight * 0.5;
      let f = 0;
      secs.forEach((s, i) => { const top = s.offsetTop, h = s.offsetHeight; if (mid >= top) f = Math.min(3, i + Math.min(1, (mid - top) / h)); });
      introScroll.f = Math.max(0, f - 0.5);
      const chapter = Math.min(3, Math.round(introScroll.f));
      if (get().view !== `intro${chapter}`) send({ type: "CHAPTER", n: chapter });
    };
    el.addEventListener("scroll", onScroll, { passive: true }); onScroll();
    return () => el.removeEventListener("scroll", onScroll);
  }, []);
  const ev = scenario?.events ?? [], ents = scenario?.entities ?? [];
  const sources = new Set(ev.map((e) => e.source)).size;
  const go = (k: number) => ref.current?.querySelectorAll<HTMLElement>("[data-chapter]")[k]?.scrollIntoView({ behavior: get().reduced ? "auto" : "smooth" });
  return (
    <div className="intro" ref={ref} aria-label="Introduction" hidden={!view.startsWith("intro")}>
      <section data-chapter="0" className="chapter">
        <p className="kicker">SENTINEL · autonomous incident investigation</p>
        <h1>One model should never read everything.</h1>
        <p>{ready ? n(ev.length) : "1,996"} security events from {ready ? sources : 6} sources over 48 hours, as {ready ? n(ents.length) : "430"} users, laptops, processes, cloud identities, buckets, domains and addresses. Normal traffic moves below. Scroll.</p>
        <p className="badge-line"><span className="badge">SYNTHETIC DATA</span> The organization, people, hosts and addresses are generated. No model is called: agents are deterministic analyzers charged simulated tokens.</p>
        <button className="ghost" onClick={() => go(1)}>Start</button>
      </section>
      <section data-chapter="1" className="chapter">
        <h2>Raw telemetry is cheap to filter and expensive to read.</h2>
        <p>The whole window is {base ? n(base.rawEventTokens) : "148,392"} tokens of JSON. A deterministic filter and a cheap triage agent keep {ready ? n(ev.filter((e) => e.risk >= 0.3).length) : "29"} alerts and drop the rest, including {ready ? n(ev.length - new Set(ev.map((e) => `${e.ts}|${e.type}|${e.actor}|${JSON.stringify(e.payload)}`)).size) : "40"} duplicate sensor reports.</p>
      </section>
      <section data-chapter="2" className="chapter">
        <h2>Four investigators, four layers, in parallel.</h2>
        <p>Identity, endpoint, cloud and network agents each receive only their own bucket of alerts and return structured findings with evidence ids. The strongest model sees those findings, never the events: {base ? n(base.synthesisInputTokens) : "2,829"} tokens instead of {base ? n(base.rawEventTokens) : "148,392"}, {base ? Math.round(base.rawEventTokens / base.synthesisInputTokens) : 52}× less.</p>
        <ul className="facts">
          <li><b>haiku</b> triage and threat intel</li>
          <li><b>sonnet</b> the four investigators</li>
          <li><b>opus</b> synthesis and the red team only</li>
        </ul>
      </section>
      <section data-chapter="3" className="chapter">
        <h2>A defensible narrative, then a red team.</h2>
        <p>On this scenario the workflow produces <b>{base?.findings ?? 13}</b> findings and <b>{base?.claims ?? 9}</b> claims for <b>{base ? usd(base.totalCostUsd) : "$0.59"}</b> at list prices, and the red-team reviewer marks <b>{base?.challenged ?? 1}</b> claim unsupported. Nothing is acted on until a human approves.</p>
        <div className="cta">
          <button className="primary" onClick={() => send({ type: "ENTER" })}>Open the command center</button>
          <button className="ghost" onClick={() => { send({ type: "ENTER" }); runInvestigation(); }}>Run the investigation now</button>
        </div>
      </section>
    </div>
  );
}
