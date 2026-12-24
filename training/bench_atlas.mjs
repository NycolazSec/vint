// What Vint Atlas costs in the browser, by size: node training/bench_atlas.mjs <address of tests/page_server.py> [out.json]
// For each size: first layout and drawing, one failure (request, calculation, repaint), dragging a device (time per frame), memory.
import {writeFileSync, mkdirSync} from "node:fs";
import {dirname} from "node:path";
import {open, sleep} from "./browser.mjs";

const p = await open(process.argv[2], {width: 1280, height: 900}), rows = [];
await p.until(() => document.getElementById("modelInfo").textContent.length > 3);
await p.run(() => { model = "zenith"; reasoning = "ultra"; renderFamily(); submit("Triangle de routeurs A, B et C en OSPF : A-B coûte 10, B-C 10, A-C 50. Quel chemin de A vers C ?"); });
await p.until(() => !busy && document.querySelector(".va-n"));
await p.run(() => {
  const x = document.querySelector(".atlas-slot"), m = conv().messages[+x.closest(".msg").dataset.idx]; window.A = VintAtlas.get(m.segs[+x.dataset.seg]);
  window.net = (n, seed) => { const rnd = k => (seed = (seed * 1103515245 + 12345) % 2147483648) % k, links = [], seen = new Set(); const add = (a, b) => { const k = Math.min(a, b) + "-" + Math.max(a, b); if (a !== b && !seen.has(k)) { seen.add(k); links.push({source: "R" + a, target: "R" + b, cost: 1 + rnd(99)}); } };
    for (let i = 2; i <= n; i++) add(i, 1 + rnd(i - 1)); for (let i = 1; i < n; i++) add(1 + rnd(n), 1 + rnd(n));
    return {schema: 1, protocol: "OSPF", nodes: [...Array(n)].map((_, i) => ({id: "R" + (i + 1), type: "router"})), links, path: {source: "R1", target: "R" + n}}; };
  window.idle = async () => { while (document.querySelector(".va-wait")) await new Promise(ok => setTimeout(ok, 5)); };
  window.frame = () => new Promise(ok => requestAnimationFrame(() => setTimeout(ok, 0)));
});
for (const n of [5, 10, 50, 100, 500, 1000]) {
  const r = await p.run(async n => {
    const d = net(n, 7), med = a => a.sort((x, y) => x - y)[a.length >> 1];
    let t = performance.now(); VintAtlas.layout(structuredClone(d)); const layout = performance.now() - t;
    t = performance.now(); await A.take(JSON.stringify(d)); await idle(); await frame(); const shown = performance.now() - t;
    const cut = []; for (let k = 0; k < 5; k++) { t = performance.now(); A.toggleLink(k); await idle(); await frame(); cut.push(performance.now() - t); }
    const id = A.top.nodes[1].id, moves = []; for (let k = 0; k < 30; k++) { const q = A.pos.get(id); t = performance.now(); A.pos.set(id, [q[0] + 3, q[1] + 2]); A.redraw([id]); A.world.getBoundingClientRect(); moves.push(performance.now() - t); await frame(); }
    let frames = 0; const end = performance.now() + 1000; while (performance.now() < end) { await new Promise(requestAnimationFrame); frames++; }
    return {nodes: n, links: d.links.length, layout_ms: +layout.toFixed(1), shown_ms: +shown.toFixed(1), failure_ms: +med(cut).toFixed(1), move_ms: +med(moves).toFixed(2), fps_with_traffic: frames, elements: A.svg.querySelectorAll("*").length};
  }, n);
  await p.send("HeapProfiler.collectGarbage"); r.heap_mb = +((await p.send("Runtime.getHeapUsage")).usedSize / 2 ** 20).toFixed(1);
  rows.push(r); console.log(JSON.stringify(r));
}
const over = await p.run(async () => { const before = A.top.nodes.length; await A.take(JSON.stringify(net(1001, 3))); await idle(); return [A.top.nodes.length === before, A.$(".va-note")?.textContent]; });
console.log("1,001 devices:", JSON.stringify(over)); rows.push({over: over[0], said: over[1]});
if (process.argv[3]) { mkdirSync(dirname(process.argv[3]), {recursive: true}); writeFileSync(process.argv[3], JSON.stringify(rows, null, 1)); }
if (p.errors.length) console.log("errors", p.errors);
await p.close();
