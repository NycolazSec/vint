/* Opens the built site in Chrome and uses it, before it is published: node site/check.mjs DIRECTORY [picture]
   It serves the directory itself, so that it sees every request that reaches the host, the worker's too: files, and
   nothing of what is typed. It fails when the page does not start, does not answer, or sends anything. */
import {createServer} from "node:http";
import {readFile} from "node:fs/promises";
import {extname, join, normalize} from "node:path";
import {open, sleep} from "../training/browser.mjs";

const root = process.argv[2], asked = [], failed = [];
const TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript", ".mjs": "text/javascript", ".wasm": "application/wasm", ".json": "application/json", ".webp": "image/webp", ".zip": "application/zip"};
const server = createServer(async (q, r) => {
  asked.push({method: q.method, url: q.url, referer: q.headers.referer || ""});
  const path = normalize(new URL(q.url, "http://x").pathname).replace(/^\/vint\/?/, "") || "index.html";
  try { const body = await readFile(join(root, path)); r.writeHead(200, {"Content-Type": TYPES[extname(path)] || "application/octet-stream"}); r.end(body); } catch (e) { r.writeHead(404); r.end(); }
});
await new Promise(ok => server.listen(0, "127.0.0.1", ok));
const url = `http://127.0.0.1:${server.address().port}/vint/`;

const p = await open(url, {lang: "en", width: 1200, height: 630, dark: true});
p.on("Network.requestWillBeSent", d => { const u = new URL(d.request.url); if (/^http/.test(u.protocol) && u.origin !== new URL(url).origin) failed.push("asked another site: " + u.origin); });
await p.send("Network.enable");
const up = () => p.until(() => /leaves your browser|could not start/.test(document.getElementById("here")?.textContent || ""), 90000);
await up();
const words = await p.run(() => document.getElementById("here").textContent);
if (!/leaves your browser/.test(words)) failed.push(words);
const ask = async q => {
  await p.run(q => { newChat(); input.value = q; submit(); }, q);
  await p.until(() => !busy, 60000);
  return p.run(() => document.getElementById("thread").innerText);
};
for (const [q, want] of [["What is NAT?", /rewrites addresses/], ["Split 10.20.0.0/22 into 4 equal subnets", /10\.20\.3\.0\/24/], ["Avec ufw, autorise SSH seulement depuis 192.0.2.10", /ufw allow from 192\.0\.2\.10 to any port 22/],
                         ["22/tcp open ssh\n6379/tcp open redis https://example.org/x\nWhat should I fix first?", /6379/], ["Draw: internet - firewall - switch - web server and database", /5 devices and 4 links/]])
{
  if (!want.test(await ask(q))) failed.push("no good answer to: " + q);
  if (await p.run(() => document.querySelectorAll('.msg.assistant a[href*="example.org"]').length)) failed.push("an address taken from the question became a link of the answer");
}
const title = await p.run(() => autoTitle("rotate gh" + "p_" + "aB3".repeat(12) + " now"));  // a made-up token
if (/aB3aB3/i.test(title)) failed.push("a secret is kept in a title: " + title);

// a diagram is computed again here too: a device put down cuts the way through it
await p.until(() => document.querySelector(".va-n") && !document.querySelector(".va-wait"), 20000);
const cut = await p.run(async () => {
  const slot = document.querySelector(".atlas-slot"), m = conv().messages[+slot.closest(".msg").dataset.idx], a = VintAtlas.get(m.segs[+slot.dataset.seg]);
  a.top.nodes.find(n => n.type === "firewall").status = "down"; await a.compute(); return {error: a.error, sim: !!a.sim};
});
if (cut.error || !cut.sim) failed.push("the diagram was not computed again: " + cut.error);

// stop: the page is free at once, and the next question is answered
await p.run(() => { newChat(); input.value = "What is NAT?"; submit(); });
await sleep(5); await p.run(() => busy && busy.ctl.abort());
if (!/rewrites addresses/.test(await ask("What is NAT?"))) failed.push("no answer after a stop");

// a link with its question: answered, sent to nobody, and not kept unless the conversation goes on
const kept = await p.run(() => JSON.parse(localStorage.getItem("vint.convs")).length);
await p.send("Page.navigate", {url: "about:blank"}); await sleep(200);
await p.send("Page.navigate", {url: url + "#q=" + encodeURIComponent("With ufw, allow SSH only from 192.0.2.10")});
await sleep(500);
await p.until(() => /ufw allow from 192\.0\.2\.10/.test(document.getElementById("thread").innerText) && !busy, 90000);
if (await p.run(() => JSON.parse(localStorage.getItem("vint.convs")).length) !== kept) failed.push("a link changed the conversations kept");
if (process.argv[3]) { await sleep(1500); await p.run(() => scroller.scrollTop = 0); await sleep(300); await p.shot(process.argv[3]); }

for (const x of asked) if (x.method !== "GET" || /[?]|api/.test(x.url) || x.referer.includes("?") || !/^\/(?:vint\/[\w./-]*|favicon\.ico)$/.test(x.url)) failed.push(`sent to the host: ${x.method} ${x.url}`);
failed.push(...p.errors.filter(e => !/localStorage.*about|Access is denied/.test(e)));
await p.close(); server.close();
console.log(failed.length ? failed.join("\n") : `the site starts, answers and computes; the host only served files (${new Set(asked.map(x => x.url)).size})`);
process.exit(failed.length ? 1 : 0);
