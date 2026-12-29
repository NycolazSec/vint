// The user's word on what leaves, in a real browser: node tests/ask_page.mjs <address of tests/page_server.py> [picture.png]
// The exact words and where they would go are shown; a click on "send" lets them go, anything else does not.
import {writeFileSync} from "node:fs";
import {open, sleep} from "../training/browser.mjs";

const p = await open(process.argv[2], {width: 1280, height: 900});
let bad = 0;
const check = (name, ok, more = "") => { console.log(`${ok ? "ok  " : "FAIL"} ${name}${ok ? "" : " " + JSON.stringify(more)}`); if (!ok) bad++; };
await p.until(() => document.getElementById("modelInfo").textContent.length > 3);
const start = async q => { await p.run(q => { input.value = q; submit(); }, q); await p.until(() => !$("askBox").hidden, 8000); await sleep(200); };
const box = () => p.run(() => { const b = $("askBox"), r = b.getBoundingClientRect(), c = $("composer").getBoundingClientRect(); return {hidden: b.hidden, words: [...b.querySelectorAll("code")].map(x => x.textContent), to: [...b.querySelectorAll("li span")].map(x => x.textContent),
  tags: b.querySelectorAll("img, script, b:not(#askTitle)").length, inside: r.left >= 0 && r.right <= innerWidth && r.top >= 0 && r.bottom <= c.top + 1, busy: !!busy}; });
const click = async yes => { const at = await p.run(yes => { const r = $("askBox").querySelector(`[data-yes="${yes}"]`).getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2]; }, yes);
  await sleep(700);  // the answer in progress is drawn again meanwhile: the button must stay the same one
  for (const type of ["mousePressed", "mouseReleased"]) await p.send("Input.dispatchMouseEvent", {type, x: at[0], y: at[1], button: "left", clickCount: 1});
  await p.until(() => !busy, 8000); await sleep(200); };
const last = () => p.run(() => document.querySelector(".msg.assistant:last-child").textContent);

const words = 'WireGuard <img src=x onerror="document.title=1"> MTU';
await start("search: " + words);
let b = await box();
check("the exact words and where they go are shown, as text", b.words.join("|") === words + "|CVE-2024-6387" && b.to.join("|") === "→ Wikipedia|→ NVD, FIRST" && !b.tags && b.busy, b);
check("the panel stands above the composer, in sight", b.inside, b);
if (process.argv[3]) writeFileSync(process.argv[3], Buffer.from((await p.send("Page.captureScreenshot", {format: "png"})).data, "base64"));
await click(1);
check("a click on send lets it go", /It was sent/.test(await last()) && (await box()).hidden, await last());
await start("search: WireGuard");
await click(0);
check("a click on the other button does not", /It was not sent/.test(await last()), await last());
await start("search: WireGuard");
await p.run(() => { input.focus(); input.dispatchEvent(new KeyboardEvent("keydown", {key: "Enter", bubbles: true, cancelable: true})); });
await sleep(400);
check("the Enter key in the text field accepts nothing", !(await p.run(() => $("askBox").hidden && [...document.querySelectorAll(".msg.assistant")].at(-1).textContent.includes("It was sent"))));
await p.run(() => { if (busy) busy.ctl.abort(); });
await p.until(() => !busy, 8000); await sleep(300);
check("stopping the answer closes the panel", (await box()).hidden);
await p.send("Emulation.setDeviceMetricsOverride", {width: 390, height: 760, deviceScaleFactor: 1, mobile: false}); await sleep(200);
await start("search: a much longer search about the maximum size of the segments of a WireGuard tunnel behind a DSL line");
b = await box();
check("it fits on a phone", b.inside, b);
await click(0);
await p.close?.();
process.exit(bad ? 1 : 0);
