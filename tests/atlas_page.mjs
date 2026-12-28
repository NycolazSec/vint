// Vint Atlas in a real browser: node tests/atlas_page.mjs <address of tests/page_server.py>
// Prints one line per check and exits with 1 when one fails.
import {open, sleep} from "../training/browser.mjs";

const p = await open(process.argv[2], {width: 1180, height: 1000});
let bad = 0;
const check = (name, ok, more = "") => { console.log(`${ok ? "ok  " : "FAIL"} ${name}${ok ? "" : " " + JSON.stringify(more)}`); if (!ok) bad++; };
await p.until(() => document.getElementById("modelInfo").textContent.length > 3);
await p.run(() => {
  model = "zenith"; reasoning = "ultra"; renderComposerBar();
  window.calls = 0; const real = window.fetch; window.fetch = (u, o) => { if (u === "api/topology") window.calls++; return real(u, o); };
  window.last = () => { const x = [...document.querySelectorAll(".atlas-slot")].pop(), m = conv().messages[+x.closest(".msg").dataset.idx]; return VintAtlas.get(m.segs[+x.dataset.seg]); };
  // what is seen: the green links and devices, in words
  window.shown = () => { const a = last(), on = a.lk.map((e, i) => [e, a.top.links[i]]).filter(([e]) => e.classList.contains("on")).map(([, l]) => [l.source, l.target].sort().join("-")).sort();
    return {on, down: a.lk.map((e, i) => [e, a.top.links[i]]).filter(([e]) => e.classList.contains("down")).map(([, l]) => `${l.source}-${l.target}`), text: a.$(".va-res").innerText, nodes: a.top.nodes.map(n => n.id)}; };
  window.settled = () => !busy && !document.querySelector(".va-wait");
});
const ask = async q => { await p.run(q => { input.value = q; submit(); }, q); await p.until(() => !busy); await p.until(() => document.querySelector(".va-n") && settled()); await sleep(150); };
const press = async s => { await p.run(s => last().$(s).click(), s); await sleep(60); await p.until(() => settled()); };
const at = (kind, id) => p.run((kind, id) => { const a = last(); a.el.scrollIntoView({block: "center"}); if (kind === "node") { const r = a.nd.get(id).querySelector(".tile").getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; }
  const h = a.lk[id].querySelector(".hit"), m = h.getPointAtLength(h.getTotalLength() * .33).matrixTransform(h.getScreenCTM()); return [m.x, m.y]; }, kind, id);
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// the exercise of the brief: read, computed, drawn, broken with a click
await ask("Triangle de routeurs A, B et C en IS-IS : A-B coûte 10, B-C 10, A-C 50. Quel chemin de A vers C ?");
let s = await p.run(() => shown());
check("the kept path is green", same(s.on, ["A-B", "B-C"]) && s.text.includes("20"), s);
check("no JSON is shown", !(await p.run(() => document.querySelector(".msg.assistant").innerText)).includes("{"));
await press('[data-do="tool:cut"]');
await p.click(...await at("link", 1)); await sleep(80); await p.until(() => settled());
s = await p.run(() => shown());
check("a click fails the link, the other path is found", same(s.down, ["B-C"]) && same(s.on, ["A-C"]) && s.text.includes("50") && s.text.includes("20"), s);
await p.click(...await at("link", 2)); await sleep(80); await p.until(() => settled());
s = await p.run(() => shown());
check("without a path, the destination is said unreachable", s.on.length === 0 && /injoignable/.test(s.text), s);
await press('[data-do="undo"]'); s = await p.run(() => shown()); check("undo", same(s.down, ["B-C"]) && same(s.on, ["A-C"]), s);
await press('[data-do="redo"]'); s = await p.run(() => shown()); check("redo", s.down.length === 2, s);
await press('[data-do="undo"]');
await press('[data-do="tool:select"]');

// moved by hand: no calculation; a change by hand counts in the next message
const calls = await p.run(() => window.calls), from = await at("node", "B");
await p.drag(...from, from[0] + 60, from[1] + 30); await sleep(200);
check("moving a device asks nothing of the server", await p.run(() => window.calls) === calls);
check("the place is kept", await p.run(() => { const n = last().seg.topology.nodes.find(n => n.id === "B"); return Number.isFinite(n.x) && last().seg.pinned; }));
await ask("Ajoute un quatrième routeur D."); await ask("Relie D à A avec un coût de 15.");
s = await p.run(() => shown());
check("the conversation goes on from the drawing", same(s.nodes, ["A", "B", "C", "D"]) && same(s.down, ["B-C"]) && same(s.on, ["A-C"]), s);
await p.run(() => { const a = last(); a.select({l: a.top.links.findIndex(l => l.source === "A" && l.target === "C")}); const i = a.$('.va-pop [name="cost"]'); i.value = "7"; i.dispatchEvent(new Event("change", {bubbles: true})); }); await sleep(80); await p.until(() => settled());
await ask("Rétablis la liaison B-C."); s = await p.run(() => shown());
check("a cost typed on the drawing counts in the next message", same(s.on, ["A-C"]) && s.text.includes("7") && !s.down.length, s);

// edition
await press('[data-do="add"]'); check("the 23 kinds of devices are offered", await p.run(() => last().el.querySelectorAll("[data-type]").length) === 23);
await press('[data-type="firewall"]'); check("a device is added", (await p.run(() => shown())).nodes.includes("FW1"));
await p.run(() => { const i = last().$('.va-pop [name="name"]'); i.value = "Bordure"; i.dispatchEvent(new Event("change", {bubbles: true})); }); await sleep(80); await p.until(() => settled());
check("renamed", (await p.run(() => shown())).nodes.includes("Bordure"));
await p.run(() => { const a = last(); a.setTool("link"); a.pick("Bordure"); a.pick("C"); }); await sleep(80); await p.until(() => settled());
check("linked", await p.run(() => last().top.links.some(l => l.source === "Bordure" && l.target === "C")));
await p.run(() => { last().select({n: "Bordure"}); last().remove(); }); await sleep(80); await p.until(() => settled());
check("removed with its links", await p.run(() => !last().top.nodes.some(n => n.id === "Bordure") && last().top.links.every(l => l.source !== "Bordure")));

// saved, reloaded, restored
const before = await p.run(() => JSON.stringify(last().seg.topology)); await sleep(350);
await p.send("Page.reload"); await sleep(700); await p.until(() => document.getElementById("modelInfo").textContent.length > 3);
await p.run(() => { window.last = () => { const x = [...document.querySelectorAll(".atlas-slot")].pop(), m = conv().messages[+x.closest(".msg").dataset.idx]; return VintAtlas.get(m.segs[+x.dataset.seg]); }; window.settled = () => !busy && !document.querySelector(".va-wait"); openConv(convs[0].id); });
await p.until(() => document.querySelector(".va-n") && last());
check("found again after reopening", await p.run(() => JSON.stringify(last().seg.topology)) === before);
await press('[data-do="arrange"]'); await sleep(450); check("still editable", await p.run(() => last().undo.length) === 1);

// exports, import, bad files
const files = await p.run(async () => { const a = last(), svg = a.svgText().text, pdf = await a.pdf(), c = await a.canvas(), doc = new DOMParser().parseFromString(svg, "image/svg+xml"); return {svg: !doc.querySelector("parsererror") && svg.includes("va-n"), pdf: (await pdf.slice(0, 5).text()), size: pdf.size, w: c.width}; });
check("SVG, PNG and PDF are produced", files.svg && files.pdf === "%PDF-" && files.size > 9000 && files.w > 1500, files);
for (const [name, text] of [["not JSON", "{oops"], ["a wrong end", '{"schema":1,"nodes":[{"id":"A"}],"links":[{"source":"A","target":"Z"}]}'], ["a script as a name", '{"schema":1,"nodes":[{"id":"A","type":"<img src=x onerror=alert(1)>"}],"links":[]}']]) {
  const r = await p.run(async t => { const a = last(), b = JSON.stringify(a.top); await a.take(t); return [JSON.stringify(a.top) === b, !!a.$(".va-note")]; }, text); check(`refused with a sentence: ${name}`, r[0] && r[1], r);
}
await p.run(async () => { await last().take(JSON.stringify({schema: 1, nodes: [{id: "<b>x</b>"}, {id: "Y"}], links: [{source: "<b>x</b>", target: "Y"}]})); }); await p.until(() => settled());
check("names are text, never code", await p.run(() => !last().el.querySelector("b x, .va-svg b") && last().top.nodes.length === 2));

// a hypothesis is drawn as one, on a copy: the badge, and what it adds marked; the next question starts again without it
await ask("Routeurs A, B et C : A-B coût 10, B-C coût 10. Quel chemin de A vers C ?");
await ask("Et si on ajoute un routeur D relié à A et à C, coût 5 chacun ?");
const h = await p.run(() => { const a = last(); return {badge: !a.$(".va-hyp").hidden, added: [...a.nd].filter(([, e]) => e.classList.contains("hyp")).map(([k]) => k), links: a.lk.filter(e => e.classList.contains("hyp")).length, legend: a.$(".va-leg").innerText}; });
check("a hypothesis is drawn as a simulation on a copy, what it adds is marked", h.badge && same(h.added, ["D"]) && h.links === 2 && /hypothèse/.test(h.legend), h);
await ask("Quel chemin de A vers C ?");
check("the next question starts again from the initial diagram, without the badge", await p.run(() => last().$(".va-hyp").hidden && !last().top.nodes.some(n => n.id === "D")));

// new networks at random: what is drawn, what is computed and what is said agree; nothing covers anything
const r = await p.run(async () => {
  const out = {n: 0, path: 0, apart: 0, labels: 0, list: []}; let seed = 20261224; const rnd = n => (seed = (seed * 1103515245 + 12345) % 2147483648) % n;
  for (let k = 0; k < 40; k++) {
    const n = 3 + rnd(16), nodes = [...Array(n)].map((_, i) => ({id: "R" + (i + 1), type: k % 3 ? "router" : ["router", "switch", "server", "firewall", "l3switch"][rnd(5)]})), links = [];
    for (let i = 1; i < n; i++) links.push({source: "R" + (i + 1), target: "R" + (1 + rnd(i)), cost: 1 + rnd(60)});
    for (let i = 0; i < n / 2; i++) { const a = 1 + rnd(n), b = 1 + rnd(n); if (a !== b && !links.some(l => [l.source, l.target].sort().join() === ["R" + a, "R" + b].sort().join())) links.push({source: "R" + a, target: "R" + b, cost: 1 + rnd(60), status: rnd(5) ? "up" : "down"}); }
    await last().take(JSON.stringify({schema: 1, protocol: "OSPF", nodes, links, path: {source: "R1", target: "R" + n}})); while (!settled()) await new Promise(ok => setTimeout(ok, 10));
    const a = last(), best = a.sim.best, green = new Set(a.lk.map((e, i) => e.classList.contains("on") ? [links[i].source, links[i].target].sort().join() : null).filter(Boolean)), want = new Set(best.paths.flatMap(q => q.slice(1).map((x, i) => [q[i], x].sort().join()))), said = a.$(".va-res").innerText;
    const cost = best.paths.every(q => q.slice(1).reduce((s, x, i) => s + Math.min(...links.filter(l => l.status !== "down" && [l.source, l.target].sort().join() === [q[i], x].sort().join()).map(l => l.cost)), 0) === best.cost);
    out.n++; if (green.size === want.size && [...want].every(x => green.has(x)) && cost && (best.cost == null ? /injoignable/.test(said) : said.includes(best.paths[0].join(" → ")) && said.includes(String(best.cost)))) out.path++; else out.list.push([k, [...green], [...want], best.cost]);
    const P = [...a.pos.values()]; if (P.every((x, i) => P.every((y, j) => j <= i || Math.hypot(x[0] - y[0], x[1] - y[1]) > 85))) out.apart++; else out.list.push([k, "devices too close"]);
    const boxes = [...a.world.querySelectorAll(".labels .lab rect")].map(e => e.getBoundingClientRect()), tiles = [...a.world.querySelectorAll(".tile")].map(e => e.getBoundingClientRect()), hit = (u, v) => u.left < v.right - 1 && v.left < u.right - 1 && u.top < v.bottom - 1 && v.top < u.bottom - 1;
    const clash = boxes.filter((b, i) => tiles.some(t => hit(b, t)) || boxes.some((c, j) => j > i && hit(b, c))).length; out.total = (out.total || 0) + boxes.length; out.labels += clash;
    a.fit(); const under = [".va-rail", ".va-zoom"].map(s => a.$(s).getBoundingClientRect()); out.clear = (out.clear || 0) + !([...a.world.querySelectorAll(".tile")].some(e => under.some(u => hit(e.getBoundingClientRect(), u))));
  }
  return out;
});
check(`${r.path}/${r.n} random networks: drawing, result and sentences agree`, r.path === r.n, r.list);
check(`${r.apart}/${r.n} random networks: no device on another`, r.apart === r.n, r.list);
check(`${r.clear}/${r.n} random networks: no device under the buttons`, r.clear === r.n);
check(`${r.labels} label(s) of ${r.total} covering something`, r.labels <= r.total * .01, r.labels);
check("no script error", p.errors.length === 0, p.errors);
await p.close();
process.exit(bad ? 1 : 0);
