// Vint's character in a real browser: node tests/character_page.mjs <address of tests/page_server.py>
// Its poses follow the answers, a setting hides it, reduced motion stops it, and it covers no text on a phone. The
// proof panel shows each sentence with the sentence of its source. One line per check, exits with 1 on a failure.
import {open, sleep} from "../training/browser.mjs";

const p = await open(process.argv[2], {width: 1280, height: 900});
let bad = 0;
const check = (name, ok, more = "") => { console.log(`${ok ? "ok  " : "FAIL"} ${name}${ok ? "" : " " + JSON.stringify(more)}`); if (!ok) bad++; };
await p.until(() => document.getElementById("modelInfo").textContent.length > 3);
const ask = async q => {
  const n = await p.run(() => document.querySelectorAll(".msg.assistant").length);
  await p.run(q => { input.value = q; submit(); }, q);
  await p.until(n => !busy && document.querySelectorAll(".msg.assistant").length > n, 20000, n);
  await sleep(300);
};
const now = () => p.run(() => ({pose: document.querySelector("#vint svg").dataset.v, says: document.getElementById("says").textContent, spoken: document.getElementById("says").classList.contains("on"),
  face: (document.querySelector(".msg.assistant:last-child .a-head svg") || {dataset: {}}).dataset.v}));

// it climbs from behind the edge, once; then it is moved with the composer and lands there
check("it arrives by climbing on the edge", await p.run(() => document.querySelector("#vint svg").dataset.act) === "enter");
await p.until(() => !document.querySelector("#vint svg").dataset.act, 5000);
const edge = () => p.run(() => { const paw = document.querySelector("#vint .v-paw-l").getBoundingClientRect(), bar = document.getElementById("composer").getBoundingClientRect(), text = input.getBoundingClientRect();
  return {over: paw.top < bar.top && paw.bottom > bar.top + 4, free: paw.bottom <= text.top + parseFloat(getComputedStyle(input).paddingTop) + 4}; });
let e = await edge();
check("its paws hang over the edge, above the text", e.over && e.free, e);
let s = await now();
check("at home it sits on the input and waits", s.pose === "idle" && !s.spoken && await p.run(() => !!document.querySelector("#homeSlot #vint")), s);
// a menu is never cut by the edge of the window: at home the composer is in the middle, with little room on either side
const menus = async (where, sizes) => {
  const out = [];
  for (const [width, height] of sizes) {
    await p.send("Emulation.setDeviceMetricsOverride", {width, height, deviceScaleFactor: 1, mobile: false}); await sleep(150);
    for (const id of ["modelBtn", "optsBtn"]) {
      await p.run(id => $(id).click(), id); await p.until(() => !!document.querySelector(".pop.show"), 5000); await sleep(260);
      out.push(await p.run((id, where) => { const el = document.querySelector(".pop.show"), r = el.getBoundingClientRect(), on = el.querySelector('.mi[aria-checked="true"]'), c = on && on.getBoundingClientRect(), all = el.scrollHeight <= el.clientHeight + 1;
        el.scrollTop = el.scrollHeight; const last = [...el.children].at(-1).getBoundingClientRect();
        return {where, id, size: innerWidth + "x" + innerHeight, inside: r.top >= 0 && r.bottom <= innerHeight && r.left >= 0 && r.right <= innerWidth, chosen: !c || c.top >= r.top - 1 && c.bottom <= r.bottom + 1, reach: last.bottom <= r.bottom + 1, all}; }, id, where));
      await p.run(() => closePop()); await sleep(200);
    }
  }
  return out;
};
const SIZES = [[1470, 834], [1280, 720], [1280, 600], [1024, 500], [390, 760]];
await p.run(() => { model = "zenith"; renderComposerBar(); });
let cut = await menus("home", SIZES);
check("no menu is cut, and the current choice is in sight", cut.every(x => x.inside && x.chosen && x.reach), cut.filter(x => !(x.inside && x.chosen && x.reach)));
check("on a laptop the whole list of profiles is there at once", cut.filter(x => x.size === "1470x834").every(x => x.all), cut.slice(0, 2));
await p.run(() => { model = "auto"; renderComposerBar(); });
await p.run(() => show("memory")); await sleep(400);
const mem = () => p.run(() => { const b = id => $(id).getBoundingClientRect(), t = $("memText"), c = getComputedStyle(t), page = document.querySelector("#memoryView .page").getBoundingClientRect(), v = $("memoryView").getBoundingClientRect(), empty = document.querySelector("#memAdd + .empty-state");
  return {one: b("memSpace").height, two: b("memText").height, even: c.paddingTop === c.paddingBottom, line: parseFloat(c.lineHeight) + 2 * parseFloat(c.paddingTop) + 2, gap: empty ? empty.getBoundingClientRect().top - b("memAdd").bottom : 99, off: Math.abs(page.left + page.right - v.left - v.right)}; });
let m = await mem();
check("the memory page: both fields alike, their text in the middle, room before the list", m.one === m.two && m.even && Math.abs(m.line - m.two) < 1 && m.gap >= 16 && m.off < 18, m);
await p.run(() => { $("memText").value = "a\nb\nc\nd"; $("memText").dispatchEvent(new Event("input")); });
check("the note grows with its text", (await mem()).two > 70 && await p.run(() => $("memText").scrollHeight <= $("memText").clientHeight + 1), await mem());
await p.run(() => { $("memText").value = ""; newChat(); }); await sleep(300);
await p.send("Emulation.setDeviceMetricsOverride", {width: 1280, height: 900, deviceScaleFactor: 1, mobile: false}); await sleep(200);
await ask("combien d'hôtes dans un /26 ?");
for (let k = 0; k < 20 && !(e = await edge()).over; k++) await sleep(150);  // it glides there: longer on a busy machine
check("in a conversation too", e.over && e.free, e);
s = await now();
check("computed twice: sure, beside the answer too", s.pose === "sure" && s.face === "sure" && /recalculé/.test(s.says), s);
await ask("je veux tout bloquer sauf https avec ufw, donne les commandes");
s = await now();
check("commands that could cut the user off: careful", s.pose === "warn" && s.face === "warn", s);
await ask("Combien de personnes sont connectées à mon serveur en ce moment ?");
s = await now();
check("what it cannot see: empty dots", s.pose === "unknown" && s.face === "unknown", s);
check("the earlier answers keep their own face", await p.run(() => [...document.querySelectorAll(".msg.assistant .a-head .who svg")].map(x => x.dataset.v).join()) === "sure,warn,unknown");

// a long answer is read from its first line: that is where the warning is
await p.send("Emulation.setDeviceMetricsOverride", {width: 1280, height: 640, deviceScaleFactor: 1, mobile: false});
const place = () => p.run(() => { const v = $("threadView").getBoundingClientRect(), q = [...document.querySelectorAll(".msg.user")].at(-1).getBoundingClientRect(), a = document.querySelector(".msg.assistant:last-child"), bold = [...a.querySelectorAll("strong")].find(x => x.offsetParent), one = bold.getBoundingClientRect();
  return {question: q.top - v.top, first: one.top - v.top, room: $("composer").getBoundingClientRect().top - v.top, left: $("threadView").scrollHeight - $("threadView").scrollTop - v.height, word: bold.textContent}; });
await ask("je veux bloquer le port 22 avec ufw"); await sleep(700);
let at = await place();
check("a long answer shows its beginning, the question above it", /^Attention/.test(at.word) && at.question >= 0 && at.first > at.question && at.first < at.room && at.left > 40, at);
const seen = [];
for (const height of [680, 720, 760, 820]) {  // whether it nearly fits or not
  await p.send("Emulation.setDeviceMetricsOverride", {width: 1280, height, deviceScaleFactor: 1, mobile: false}); await sleep(150);
  await ask("je veux bloquer le port 22 avec ufw"); await sleep(700);
  at = await place(); seen.push({height, first: Math.round(at.first), room: Math.round(at.room), bar: await p.run(() => $("topbar").getBoundingClientRect().bottom - $("threadView").getBoundingClientRect().top)});
}
check("its warning is never cut, whatever the height of the window", seen.every(x => x.first >= Math.max(0, x.bar) && x.first < x.room), seen);
await p.send("Emulation.setDeviceMetricsOverride", {width: 1280, height: 640, deviceScaleFactor: 1, mobile: false}); await sleep(150);
await ask("combien d'hôtes dans un /26 ?"); await sleep(700);
at = await place();
check("a short one is shown whole, at the bottom", at.left < 2 && at.first < at.room, at);
await p.send("Emulation.setDeviceMetricsOverride", {width: 1280, height: 900, deviceScaleFactor: 1, mobile: false});

// ------------------------------------------------------------------ the proof of each sentence
await p.run(() => {
  const c = conv(), claims = [
    {text: "TCP remet les octets dans l'ordre.", state: "confirmed", proven: true, near: .9, source: "RFC 9293", proof: "TCP delivers the bytes <img src=x onerror=boom=1> in order."},
    {text: "UDP en garantit la remise.", state: "contradicted", proven: false, near: .4, source: "RFC 768", proof: "Delivery is not guaranteed."},
    {text: "Il est plus rapide.", state: "unconfirmed", proven: false, near: 0, source: null, proof: ""}];
  c.messages.push({role: "user", text: "tcp ou udp ?"}, {role: "assistant", segs: [{text: "TCP remet les octets dans l'ordre."}],
    fam: {status: "ok", title: "Vint Nova", level: "medium", tries: 1, kept: 1, seconds: 1, certainty: {level: "possible", label: "Possible", why: "w"}, diagnostic: {kept: 1, tries: [{n: 1, check: {claims, counts: {}}}]}}});
  renderThread();
});
let g = await p.run(() => { const m = document.querySelector(".msg.assistant:last-child"); m.querySelector(".proved").click();
  return {chip: m.querySelector(".proved").textContent.trim(), open: !m.querySelector("[data-panel]").hidden, aria: [...m.querySelectorAll("[data-details]")].map(x => x.getAttribute("aria-expanded")),
          rows: [...m.querySelectorAll(".proofs li")].map(x => [x.className, x.innerText.replace(/\s+/g, " ").trim()]), img: !!m.querySelector(".proofs img"), boom: typeof boom !== "undefined"}; });
check("how many sentences are proven is said beside the answer", g.chip === "1 phrase prouvée sur 3" && g.open && g.aria.join() === "true,true", g);
check("each sentence with what its source says", g.rows.length === 3 && g.rows[0][0] === "p-proven" && /Prouvée TCP delivers/.test(g.rows[0][1]) && /RFC 9293$/.test(g.rows[0][1])
  && g.rows[1][0] === "p-against" && /Contredite/.test(g.rows[1][1]) && g.rows[2][0] === "p-none" && /Aucune source/.test(g.rows[2][1]), g.rows);
check("a source's text is shown, never run", !g.img && !g.boom, g);

// ------------------------------------------------------------------ titles, setting, motion, phone
const titles = await p.run(() => ["Comment fonctionne le DHCP ?", "mon dhcp ne donne plus d'adresse", "c'est quoi un vlan ?"].map(q => autoTitle(q, null)));
check("a general question is its own title, a fault keeps its topic", titles[0] === "Comment fonctionne le DHCP" && titles[1] === "Diagnostic DHCP" && titles[2] === "C'est quoi un vlan", titles);
const moving = () => p.run(() => { document.querySelector("#vint svg").dataset.v = "thinking"; return [...document.querySelectorAll("#vint svg, #vint svg *")].filter(x => getComputedStyle(x).animationName !== "none").length; });
check("it moves while it thinks", await moving() > 0);
await p.run(() => { document.documentElement.dataset.motion = "reduce"; });
check("reduced motion: nothing moves", await moving() === 0);
check("reduced motion: nothing starts on its own either", await p.run(() => { show("home"); show("thread"); return !document.querySelector("#vint svg").dataset.act; }));
await p.run(() => { setPref("companion", false); vint.show(); });
check("the setting hides it", await p.run(() => document.getElementById("vint").getBoundingClientRect().width === 0));
await p.run(() => { setPref("companion", true); vint.show(); });
await p.send("Emulation.setDeviceMetricsOverride", {width: 390, height: 844, deviceScaleFactor: 1, mobile: true});
await p.run(() => { $("newBtn") ? $("newBtn").click() : show("home"); }); await sleep(400);
await p.run(() => document.getElementById("vint").click()); await sleep(500);
const box = await p.run(() => { const r = x => { const b = x.getBoundingClientRect(); return [b.left, b.top, b.right, b.bottom]; }; const says = $("says");
  return {home: !!document.querySelector("#homeSlot #vint"), says: r(says), cat: r($("vint")), above: [...document.querySelectorAll("#homeSlot, #home h1, #home p, h1, h2")].filter(x => x.offsetParent && !x.contains(says)).map(r), wide: document.documentElement.scrollWidth}; });
const hit = (a, b) => a[0] < b[2] - 1 && b[0] < a[2] - 1 && a[1] < b[3] - 1 && b[1] < a[3] - 1;
check("on a phone its words cover neither the title nor the cat", box.home && box.says[2] - box.says[0] > 60 && box.says[2] <= 390 && box.wide <= 390 && !box.above.some(x => hit(x, box.says)) && !hit(box.cat, box.says), box);
// ------------------------------------------------------------------ an imported file
const safe = await p.run(() => {
  const bad = '<b class="trap">x</b>';
  const list = plainData([{id: `i"><b class="trap">x</b>`, title: "l'essai <b>", messages: [{role: "user", text: "a < b"}, {role: "assistant", segs: [{text: "ok"}], delib: {votes: [["x", bad], [bad, 2]]}, fam: {status: "ok", n: bad, level: bad}}]}]);
  convs.push(...list); const c = convs[convs.length - 1]; current = c.id; show("thread"); renderThread && renderThread();
  return {trap: document.querySelectorAll(".trap").length, title: c.title, text: c.messages[0].text, shown: document.querySelectorAll(".msg").length};
});
check("an imported file puts no tag in the page, and keeps its texts", safe.trap === 0 && safe.title === "l'essai <b>" && safe.text === "a < b" && safe.shown >= 2, safe);
check("no error in the page", p.errors.length === 0, p.errors);
if (process.argv[3]) await p.shot(process.argv[3]);
await p.close();
process.exit(bad ? 1 : 0);
