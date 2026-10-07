// Deep links: the product state that matters is in the query string, so any view can be shared and restored.
export interface LinkState { enter?: boolean; run?: boolean; f?: string; e?: string; t?: number; panel?: "agents" | "costs"; view?: "list"; rm?: boolean; stage?: "review" | "approved"; layer?: number }

export function readLink(search: string): LinkState {
  const q = new URLSearchParams(search);
  const s: LinkState = {};
  if (q.get("enter") === "1") s.enter = true;
  if (q.get("run") === "1") s.run = true;
  const f = q.get("f"); if (f && /^[a-z0-9-]{3,48}$/.test(f)) s.f = f;
  const e = q.get("e"); if (e && /^[0-9a-f-]{8,36}$/.test(e)) s.e = e;
  const t = q.get("t"); if (t) { const ms = Date.parse(t); if (!Number.isNaN(ms)) s.t = ms; }
  const p = q.get("panel"); if (p === "agents" || p === "costs") s.panel = p;
  if (q.get("view") === "list") s.view = "list";
  if (q.get("rm") === "1") s.rm = true;
  const st = q.get("stage"); if (st === "review" || st === "approved") s.stage = st;
  const l = Number(q.get("layer")); if (q.get("layer") !== null && Number.isInteger(l) && l >= 0 && l <= 4) s.layer = l;
  return s;
}

export function writeLink(s: LinkState): string {
  const q = new URLSearchParams();
  if (s.run) q.set("run", "1"); else if (s.enter) q.set("enter", "1");
  if (s.stage) q.set("stage", s.stage);
  if (s.f) q.set("f", s.f);
  if (s.e) q.set("e", s.e.slice(0, 8));
  if (s.t !== undefined) q.set("t", new Date(Math.round(s.t / 1000) * 1000).toISOString().replace(".000Z", "Z"));
  if (s.layer !== undefined) q.set("layer", String(s.layer));
  if (s.panel) q.set("panel", s.panel);
  if (s.view) q.set("view", s.view);
  if (s.rm) q.set("rm", "1");
  const str = q.toString();
  return str ? `?${str}` : "";
}
