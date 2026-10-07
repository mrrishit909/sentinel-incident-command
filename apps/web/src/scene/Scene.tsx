"use client";
// The topology: entities on four stacked layers (users & mail, endpoints & processes, cloud, network), normal traffic moving
// subtly along benign relations, incident edges lit chronologically up to the replay cursor, and evidence packets flowing from
// alert nodes into the investigator workspaces while agents run. Every position is a deterministic function of the scenario;
// the camera follows the view/layer in the store through the orchestrator (reduced motion = instant).
import { Canvas, useFrame, useThree, type ThreeEvent } from "@react-three/fiber";
import { useEffect, useMemo, useRef } from "react";
import * as THREE from "three";
import { get, selectEntity, set, useApp, AGENT_ORDER } from "../store.ts";
import { advance, orchestrator, telemetry } from "../runtime.ts";
import { isIntro } from "../journey.ts";

export const introScroll = { f: 0 };
const LAYER_Y = [3.3, 1.1, -1.1, -3.3];                      // entity.layer 0..3
const WORKSPACES: Record<string, [number, number, number]> = { "identity-investigator": [-7, 4.2, -2], "endpoint-investigator": [7, 2, -2], "cloud-investigator": [7, -2, -2], "network-investigator": [-7, -4.2, -2] };
const COLORS = { node: new THREE.Color("#8da2c0"), lit: new THREE.Color("#ffb454"), hot: new THREE.Color("#ff6b5a"), sel: new THREE.Color("#5ef2c2"), packet: new THREE.Color("#7fb2ff") };

function hash(s: string) { let h = 2166136261; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return (h >>> 0) / 4294967296; }

/** Deterministic layout: a golden-angle spiral per layer, jittered by the entity id. */
export function layout(entities: { id: string; layer: number }[]) {
  const pos = new Map<string, [number, number, number]>();
  const count = [0, 0, 0, 0];
  for (const e of entities) {
    const i = count[e.layer]++;
    const r = 0.45 * Math.sqrt(i + 1), a = i * 2.39996 + hash(e.id) * 0.3;
    pos.set(e.id, [r * Math.cos(a), LAYER_Y[e.layer] + (hash(e.id + "y") - 0.5) * 0.25, r * Math.sin(a)]);
  }
  return pos;
}

function disc() {
  const c = document.createElement("canvas"); c.width = c.height = 64;
  const g = c.getContext("2d")!; const grd = g.createRadialGradient(32, 32, 0, 32, 32, 32);
  grd.addColorStop(0, "rgba(255,255,255,1)"); grd.addColorStop(0.35, "rgba(255,255,255,0.9)"); grd.addColorStop(1, "rgba(255,255,255,0)");
  g.fillStyle = grd; g.fillRect(0, 0, 64, 64);
  const t = new THREE.CanvasTexture(c); return t;
}

function Topology() {
  const scenario = useApp((s) => s.scenario);
  const edges = useApp((s) => s.edges);
  const findings = useApp((s) => s.findings);
  const stress = useApp((s) => s.stress);
  const { gl, camera } = useThree();
  const sprite = useMemo(disc, []);
  const pos = useMemo(() => (scenario ? layout(scenario.entities) : new Map<string, [number, number, number]>()), [scenario]);
  // benign relations (normal traffic): unique actor->target pairs from low-risk events, up to 1,400
  const base = useMemo(() => {
    if (!scenario) return [] as [string, string][];
    const seen = new Set<string>(); const out: [string, string][] = [];
    for (const e of scenario.events) { if (!e.actor || !e.target || e.risk >= 0.3) continue; const k = `${e.actor}>${e.target}`; if (seen.has(k)) continue; seen.add(k); out.push([e.actor, e.target]); if (out.length >= 1400) break; }
    return out;
  }, [scenario]);
  const involved = useMemo(() => new Set(findings.flatMap((f) => f.entities)), [findings]);
  const ents = scenario?.entities ?? [];
  const nodeGeo = useMemo(() => { const g = new THREE.BufferGeometry(); g.setAttribute("position", new THREE.Float32BufferAttribute(ents.flatMap((e) => pos.get(e.id)!), 3)); return g; }, [ents, pos]);
  const baseGeo = useMemo(() => { const g = new THREE.BufferGeometry(); g.setAttribute("position", new THREE.Float32BufferAttribute(base.flatMap(([a, b]) => [...pos.get(a)!, ...pos.get(b)!]), 3)); return g; }, [base, pos]);
  const litRef = useRef<THREE.BufferGeometry>(null!), litMat = useRef<THREE.LineBasicMaterial>(null!), introRef = useRef<THREE.BufferGeometry>(null!);
  // the planted chain as actor->target segments, lit chapter by chapter during the intro (the sandbox only lights what the agents found)
  const planted = useMemo(() => (scenario?.planted.eventIds ?? []).map((id) => scenario!.events.find((e) => e.id === id)).filter((e) => e?.actor && e.target && pos.has(e.actor) && pos.has(e.target)).map((e) => [...pos.get(e!.actor!)!, ...pos.get(e!.target!)!]), [scenario, pos]);
  const hotRef = useRef<THREE.Points>(null!);
  const trafficRef = useRef<THREE.Points>(null!), packetRef = useRef<THREE.Points>(null!);
  const N_TRAFFIC = 320, N_PACKETS = 160;
  const trafficGeo = useMemo(() => { const g = new THREE.BufferGeometry(); g.setAttribute("position", new THREE.Float32BufferAttribute(new Float32Array(N_TRAFFIC * 3), 3)); return g; }, []);
  const packetGeo = useMemo(() => { const g = new THREE.BufferGeometry(); g.setAttribute("position", new THREE.Float32BufferAttribute(new Float32Array(N_PACKETS * 3).fill(99), 3)); return g; }, []);
  const hotGeo = useMemo(() => { const g = new THREE.BufferGeometry(); g.setAttribute("position", new THREE.Float32BufferAttribute(new Float32Array(600 * 3).fill(99), 3)); g.setAttribute("color", new THREE.Float32BufferAttribute(new Float32Array(600 * 3), 3)); return g; }, []);
  const stressGeo = useMemo(() => { if (!stress) return null; const n = 50000, a = new Float32Array(n * 3); for (let i = 0; i < n; i++) { const r = 2 + 9 * Math.sqrt(hash(`s${i}`)), t = hash(`t${i}`) * Math.PI * 2; a[i * 3] = r * Math.cos(t); a[i * 3 + 1] = LAYER_Y[i % 4] + (hash(`y${i}`) - 0.5) * 0.6; a[i * 3 + 2] = r * Math.sin(t); } const g = new THREE.BufferGeometry(); g.setAttribute("position", new THREE.Float32BufferAttribute(a, 3)); return g; }, [stress]);

  // GPU context loss: keep the canvas mounted (or "restored" never fires) and tell the store
  useEffect(() => {
    const c = gl.domElement;
    const lost = (e: Event) => { e.preventDefault(); telemetry.contextLost(); set({ webgl: "lost" }); };
    const restored = () => set({ webgl: "ok" });
    c.addEventListener("webglcontextlost", lost); c.addEventListener("webglcontextrestored", restored);
    const t0 = performance.now(); telemetry.mark("sceneLoadMs", performance.now() - t0 + 1);
    return () => { c.removeEventListener("webglcontextlost", lost); c.removeEventListener("webglcontextrestored", restored); };
  }, [gl]);

  const lastSample = useRef(0);
  useFrame((st, dt) => {
    const s = get();
    const now = st.clock.elapsedTime * 1000;
    telemetry.frame(now);
    orchestrator.policy.reduced = s.reduced; orchestrator.policy.paused = s.motionPaused;
    orchestrator.tick(Math.min(100, dt * 1000));
    advance(Math.min(100, dt * 1000), now);
    // camera target from view / layer / intro scroll
    let target: number[];
    if (isIntro(s.view)) { const f = introScroll.f; target = [6 - f * 2.4, 5.5 + f * 0.4, 17 - f * 1.2, 0, 0.4 - f * 0.2, 0]; }
    else if (s.layer !== null && s.layer > 0) { const y = LAYER_Y[s.layer - 1]; target = [0, y + 3.2, 7.5, 0, y - 0.2, 0]; }
    else target = [0, 6.5, 14, 0, 0, 0];
    const cur = orchestrator.get("cam");
    if (!cur) orchestrator.set("cam", target); else if (!orchestrator.busy("cam") && cur.some((v, i) => Math.abs(v - target[i]) > 1e-3)) orchestrator.to("cam", target, isIntro(s.view) ? 300 : 1400);
    const c = orchestrator.get("cam")!;
    camera.position.set(c[0], c[1], c[2]); camera.lookAt(c[3], c[4], c[5]);
    // normal traffic: particles along benign edges, slow and small; still under reduced motion
    if (base.length) {
      const a = trafficGeo.attributes.position as THREE.BufferAttribute;
      const t = s.reduced ? 0.5 : (st.clock.elapsedTime * 0.08) % 1;
      for (let i = 0; i < N_TRAFFIC; i++) { const [p, q] = base[(i * 7) % base.length]; const u = (t + hash(`tr${i}`)) % 1; const A = pos.get(p)!, B = pos.get(q)!; a.setXYZ(i, A[0] + (B[0] - A[0]) * u, A[1] + (B[1] - A[1]) * u, A[2] + (B[2] - A[2]) * u); }
      a.needsUpdate = true;
    }
    // incident edges lit up to the replay cursor
    const lit = edges.filter((e) => Date.parse(e.firstSeen) <= s.cursor);
    const arr = new Float32Array(Math.max(1, lit.length) * 6);
    lit.forEach((e, i) => { const A = pos.get(e.source), B = pos.get(e.target); if (A && B) arr.set([...A, ...B], i * 6); });
    litRef.current.setAttribute("position", new THREE.Float32BufferAttribute(arr, 3)); litRef.current.setDrawRange(0, lit.length * 2);
    const introN = isIntro(s.view) ? (introScroll.f < 0.5 ? 0 : introScroll.f < 1.5 ? 1 : introScroll.f < 2.5 ? Math.min(planted.length, 7) : planted.length) : 0;
    if (!introRef.current.attributes.position && planted.length) introRef.current.setAttribute("position", new THREE.Float32BufferAttribute(planted.flat(), 3));
    introRef.current.setDrawRange(0, introN * 2);
    // involved nodes: bigger, warm, with the selected one in accent; drawn as a second layer so size, not only colour, marks them
    const hp = hotGeo.attributes.position as THREE.BufferAttribute, hc = hotGeo.attributes.color as THREE.BufferAttribute;
    let k = 0;
    const litEnts = new Set(lit.flatMap((e) => [e.source, e.target]));
    for (const id of involved) { if (k >= 600) break; const p = pos.get(id); if (!p) continue; const col = id === s.selectedEntity ? COLORS.sel : litEnts.has(id) ? COLORS.hot : COLORS.lit; hp.setXYZ(k, p[0], p[1], p[2]); hc.setXYZ(k, col.r, col.g, col.b); k++; }
    hotGeo.setDrawRange(0, k); hp.needsUpdate = true; hc.needsUpdate = true;
    // evidence packets: from alert nodes of a running investigator to its workspace
    const pk = packetGeo.attributes.position as THREE.BufferAttribute;
    let n = 0;
    const running = AGENT_ORDER.filter((a) => ["running", "retrying", "escalated"].includes(s.agents[a]?.status) && WORKSPACES[a]);
    const srcIds = [...involved.size ? involved : litEnts];
    const seeds = srcIds.length ? srcIds : [...pos.keys()].slice(0, 40);
    for (const ag of running) {
      const W = WORKSPACES[ag];
      for (let i = 0; i < 40 && n < N_PACKETS; i++, n++) { const A = pos.get(seeds[(i * 13 + hash(ag) * 100) % seeds.length | 0])!; const u = s.reduced ? 0.5 : ((st.clock.elapsedTime * 0.5 + hash(`${ag}${i}`)) % 1); pk.setXYZ(n, A[0] + (W[0] - A[0]) * u, A[1] + (W[1] - A[1]) * u, A[2] + (W[2] - A[2]) * u); }
    }
    for (; n < N_PACKETS; n++) pk.setXYZ(n, 99, 99, 99);
    pk.needsUpdate = true;
    if (now - lastSample.current > 500) { lastSample.current = now; const i = gl.info; telemetry.sample({ calls: i.render.calls, triangles: i.render.triangles, points: i.render.points, geometries: i.memory.geometries, textures: i.memory.textures, programs: i.programs?.length ?? 0 }, ents.length + (stress ? 50000 : 0)); }
  });

  const onClick = (e: ThreeEvent<MouseEvent>) => { e.stopPropagation(); const i = e.index; if (i === undefined) return; const id = [...involved][i]; if (id) selectEntity(id); };
  const far = camera.position.length() > 20;
  return (
    <>
      <points geometry={nodeGeo} frustumCulled={false}><pointsMaterial size={0.13} color={COLORS.node} map={sprite} transparent depthWrite={false} sizeAttenuation /></points>
      {!far || !stress ? <lineSegments geometry={baseGeo}><lineBasicMaterial color="#24364f" transparent opacity={0.7} /></lineSegments> : null}
      <points geometry={trafficGeo} ref={trafficRef} frustumCulled={false}><pointsMaterial size={0.07} color="#4f7098" map={sprite} transparent depthWrite={false} /></points>
      <lineSegments frustumCulled={false}><bufferGeometry ref={litRef} /><lineBasicMaterial ref={litMat} color={COLORS.hot} linewidth={2} /></lineSegments>
      <lineSegments frustumCulled={false}><bufferGeometry ref={introRef} /><lineBasicMaterial color={COLORS.lit} /></lineSegments>
      <points geometry={hotGeo} ref={hotRef} frustumCulled={false} onClick={onClick}><pointsMaterial size={0.34} vertexColors map={sprite} transparent depthWrite={false} /></points>
      <points geometry={packetGeo} ref={packetRef} frustumCulled={false}><pointsMaterial size={0.16} color={COLORS.packet} map={sprite} transparent depthWrite={false} /></points>
      {stressGeo ? <points geometry={stressGeo}><pointsMaterial size={0.03} color="#2a3a52" transparent depthWrite={false} /></points> : null}
      {Object.entries(WORKSPACES).map(([name, p]) => <mesh key={name} position={p}><boxGeometry args={[1.2, 0.08, 0.9]} /><meshBasicMaterial color={get().agents[name]?.status === "running" ? "#7fb2ff" : "#1f2a3a"} /></mesh>)}
      {LAYER_Y.map((y, i) => <mesh key={i} position={[0, y - 0.35, 0]} rotation={[-Math.PI / 2, 0, 0]}><ringGeometry args={[0.2, 6.2, 48]} /><meshBasicMaterial color="#13213a" transparent opacity={0.45} side={THREE.DoubleSide} /></mesh>)}
    </>
  );
}

export default function Scene() {
  return (
    <Canvas className="globe" dpr={[1, 1.5]} camera={{ fov: 42, near: 0.1, far: 200, position: [0, 9, 26] }} gl={{ antialias: true, powerPreference: "high-performance", alpha: false }} onCreated={({ gl, raycaster }) => { gl.setClearColor("#03050a"); raycaster.params.Points = { threshold: 0.25 }; }}>
      <Topology />
    </Canvas>
  );
}
