// Load test: concurrent HTTP clients on the read paths, then N WebSocket progress streams held open through an investigation.
// node tests/performance/load.ts [base] [httpClients] [seconds] [wsClients]
import WebSocket from "ws";

const [base = "http://127.0.0.1:8530", clients = "32", secs = "10", wsN = "2000"] = process.argv.slice(2);
const H = { authorization: "Bearer northwind-viewer-demo" };
const inc = (await (await fetch(`${base}/v1/incidents`, { headers: H })).json()).items[0].id as string;
const paths = ["/v1/incidents", `/v1/incidents/${inc}`, `/v1/incidents/${inc}/graph`, `/v1/incidents/${inc}/agent-map`, "/v1/costs", `/v1/incidents/${inc}/timeline`];
const q = (a: number[], p: number) => a.sort((x, y) => x - y)[Math.min(a.length - 1, Math.floor(p * a.length))];

async function http() {
  const lat: number[] = []; let errors = 0, limited = 0;
  const end = Date.now() + +secs * 1000;
  await Promise.all(Array.from({ length: +clients }, async (_, c) => {
    for (let i = c; Date.now() < end; i++) {
      const t = performance.now();
      const r = await fetch(base + paths[i % paths.length], { headers: H }).catch(() => null);
      lat.push(performance.now() - t);
      if (!r) errors++; else if (r.status === 429) limited++; else if (r.status >= 400) errors++;
      await r?.arrayBuffer();
    }
  }));
  return { requests: lat.length, rps: Math.round(lat.length / +secs), p50: +q(lat, 0.5).toFixed(1), p95: +q(lat, 0.95).toFixed(1), p99: +q(lat, 0.99).toFixed(1), errors, rateLimited: limited };
}

async function ws() {
  const url = base.replace(/^http/, "ws") + `/v1/incidents/${inc}/stream`;
  let open = 0, failed = 0, messages = 0;
  const socks: WebSocket[] = [];
  const t0 = Date.now();
  await Promise.all(Array.from({ length: +wsN }, () => new Promise<void>((ok) => {
    const s = new WebSocket(url); socks.push(s);
    s.on("open", () => { open++; ok(); }); s.on("message", () => { messages++; }); s.on("error", () => { failed++; ok(); });
  })));
  const openedMs = Date.now() - t0;
  messages = 0;
  const t1 = performance.now();
  const r = await fetch(`${base}/v1/incidents/${inc}/investigate`, { method: "POST", headers: { authorization: "Bearer northwind-analyst-demo", "content-type": "application/json", "idempotency-key": `load-${Date.now()}` }, body: "{}" });
  const investigateMs = Math.round(performance.now() - t1);
  await new Promise((r) => setTimeout(r, 1500));
  socks.forEach((s) => s.close());
  return { requested: +wsN, open, failed, openedInMs: openedMs, investigateStatus: r.status, investigateMs, progressMessagesDelivered: messages, perSubscriber: open ? +(messages / open).toFixed(1) : 0 };
}

const h = await http();
const w = await ws();
console.log(JSON.stringify({ base, httpClients: +clients, seconds: +secs, http: h, websocket: w }, null, 1));
