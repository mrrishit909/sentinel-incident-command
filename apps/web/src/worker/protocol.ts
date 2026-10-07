// Messages between the page and the investigation worker. The worker runs the same `investigate()` workflow as the API, on the
// bundled synthetic scenario, with simulated provider latency scaled so each agent is visible for a moment.
import type { InvestigationResult, Scenario, WorkflowProgress } from "@sentinel/domain";
import type { Fault } from "@sentinel/agents";

export type ToWorker =
  | { type: "init"; scenario: Scenario; extra: number }
  | { type: "investigate"; id: number; runId: string; faults: Fault[]; latencyScale: number }
  | { type: "positions"; id: number };

export type FromWorker =
  | { type: "ready"; n: number; ms: number }
  | { type: "progress"; id: number; progress: WorkflowProgress }
  | { type: "investigate"; id: number; result: InvestigationResult }
  | { type: "error"; id: number; message: string };
