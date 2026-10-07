// Runs the multi-agent workflow off the main thread so the topology keeps rendering while agents work.
import { investigate, type Scenario } from "@sentinel/domain";
import type { FromWorker, ToWorker } from "./protocol.ts";

let scenario: Scenario | null = null;
const cache = new Map();
const post = (m: FromWorker) => (self as unknown as Worker).postMessage(m);

self.onmessage = async (ev: MessageEvent<ToWorker>) => {
  const m = ev.data;
  if (m.type === "init") { const t0 = performance.now(); scenario = m.scenario; post({ type: "ready", n: scenario.events.length, ms: performance.now() - t0 }); return; }
  if (m.type === "investigate") {
    if (!scenario) return post({ type: "error", id: m.id, message: "no scenario loaded" });
    try {
      const result = await investigate(scenario, { runId: m.runId, latencyScale: m.latencyScale, faults: m.faults, cache, onProgress: (progress) => post({ type: "progress", id: m.id, progress }) });
      post({ type: "investigate", id: m.id, result });
    } catch (e) { post({ type: "error", id: m.id, message: (e as Error).message }); }
  }
};
