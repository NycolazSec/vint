// A small driver for headless Chrome (DevTools protocol, no dependency), for the page's tests and measures.
import {spawn} from "node:child_process";
import {mkdtempSync, rmSync, writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";

const CHROME = process.env.CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
export const sleep = ms => new Promise(ok => setTimeout(ok, ms));

export async function open(url, {width = 1280, height = 900, scale = 1, lang = "fr", dark = false, touch = false} = {}) {
  const dir = mkdtempSync(join(tmpdir(), "vint-page-"));
  const chrome = spawn(CHROME, ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${dir}`, "--no-first-run", "--disable-extensions", "--disable-background-networking", `--lang=${lang}`, `--window-size=${width},${height}`, "about:blank"]);
  const ws = await new Promise((ok, no) => { let s = ""; chrome.stderr.on("data", d => { s += d; const m = s.match(/ws:\/\/\S+/); if (m) ok(m[0]); }); chrome.on("exit", () => no(new Error("Chrome did not start: " + s))); });
  const port = new URL(ws).port, tab = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find(t => t.type === "page"), sock = new WebSocket(tab.webSocketDebuggerUrl);
  await new Promise(ok => sock.onopen = ok);
  let id = 0; const wait = new Map(), errors = [];
  sock.onmessage = m => {
    const d = JSON.parse(m.data);
    if (d.id) { const w = wait.get(d.id); wait.delete(d.id); d.error ? w[1](new Error(d.error.message)) : w[0](d.result); }
    if (d.method === "Runtime.exceptionThrown") errors.push(d.params.exceptionDetails.exception?.description || d.params.exceptionDetails.text);
  };
  const send = (method, params = {}) => new Promise((ok, no) => { wait.set(++id, [ok, no]); sock.send(JSON.stringify({id, method, params})); });
  await send("Page.enable"); await send("Runtime.enable");
  await send("Emulation.setDeviceMetricsOverride", {width, height, deviceScaleFactor: scale, mobile: touch});
  await send("Emulation.setLocaleOverride", {locale: lang}).catch(() => {});
  await send("Emulation.setEmulatedMedia", {features: [{name: "prefers-color-scheme", value: dark ? "dark" : "light"}]});
  await send("Page.addScriptToEvaluateOnNewDocument", {source: `if (!localStorage.getItem("vint.ui")) localStorage.setItem("vint.ui", "${lang}")`});
  await send("Page.navigate", {url}); await sleep(700);
  const page = {
    errors, send,
    async run(f, ...args) {
      const r = await send("Runtime.evaluate", {expression: typeof f === "string" ? f : `(${f})(...${JSON.stringify(args)})`, awaitPromise: true, returnByValue: true});
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
      return r.result.value;
    },
    async until(f, ms = 15000, ...args) { const end = Date.now() + ms; for (;;) { const v = await page.run(f, ...args); if (v) return v; if (Date.now() > end) throw new Error("waited too long for " + f); await sleep(60); } },
    async shot(path, clip) { const r = await send("Page.captureScreenshot", {format: "png", ...(clip ? {clip: {...clip, scale: 1}} : {})}); writeFileSync(path, Buffer.from(r.data, "base64")); },
    async mouse(type, x, y, more = {}) { await send("Input.dispatchMouseEvent", {type, x, y, button: "left", buttons: type === "mouseReleased" ? 0 : 1, clickCount: 1, ...more}); },
    async click(x, y) { await page.mouse("mousePressed", x, y); await page.mouse("mouseReleased", x, y); },
    async drag(x, y, x2, y2) { await page.mouse("mousePressed", x, y); for (let k = 1; k <= 6; k++) await page.mouse("mouseMoved", x + (x2 - x) * k / 6, y + (y2 - y) * k / 6); await page.mouse("mouseReleased", x2, y2); },
    async close() { sock.close(); chrome.kill(); await sleep(300); rmSync(dir, {recursive: true, force: true, maxRetries: 5}); },
  };
  return page;
}
