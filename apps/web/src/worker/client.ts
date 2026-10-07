// Promise-based wrapper around the investigation worker.
import type { WorkflowProgress } from "@sentinel/domain";
import type { FromWorker, ToWorker } from "./protocol.ts";

export class InvestigationClient {
  private w: Worker;
  private seq = 0;
  private waiting = new Map<number, { ok: (m: FromWorker) => void; err: (e: Error) => void; progress?: (p: WorkflowProgress) => void }>();
  ready: Promise<{ n: number; ms: number }>;

  constructor(init: Extract<ToWorker, { type: "init" }>) {
    this.w = new Worker(new URL("./investigate.worker.ts", import.meta.url), { type: "module" });
    let resolveReady!: (v: { n: number; ms: number }) => void;
    this.ready = new Promise((r) => (resolveReady = r));
    this.w.onmessage = (ev: MessageEvent<FromWorker>) => {
      const m = ev.data;
      if (m.type === "ready") return resolveReady(m);
      const h = this.waiting.get(m.id);
      if (!h) return;
      if (m.type === "progress") return h.progress?.(m.progress);
      this.waiting.delete(m.id);
      if (m.type === "error") h.err(new Error(m.message)); else h.ok(m);
    };
    this.w.postMessage(init);
  }
  investigate(req: Omit<Extract<ToWorker, { type: "investigate" }>, "id" | "type">, progress?: (p: WorkflowProgress) => void) {
    const id = ++this.seq;
    return new Promise<Extract<FromWorker, { type: "investigate" }>>((ok, err) => {
      this.waiting.set(id, { ok: ok as (m: FromWorker) => void, err, progress });
      this.w.postMessage({ ...req, type: "investigate", id });
    });
  }
  terminate() { this.w.terminate(); }
}
