/* Runs Vint itself, in Python, away from the page's own thread. Everything it loads comes from this site; once it is
   up, it has no way left to reach the network. */
import {loadPyodide} from "./pyodide/pyodide.mjs";

const up = (async () => {
  const [py, zip] = await Promise.all([loadPyodide(), fetch("vint.zip").then(r => { if (!r.ok) throw new Error("vint.zip: " + r.status); return r.arrayBuffer(); })]);
  py.unpackArchive(zip, "zip", {extractDir: "/home/pyodide"});
  const vint = py.pyimport("vint.browser");
  vint.start();
  for (const name of ["fetch", "XMLHttpRequest", "WebSocket", "EventSource", "importScripts"]) self[name] = undefined;
  postMessage({ready: true});
  setTimeout(() => vint.warm(), 50);  // after a question that was already waiting
  return vint;
})();
up.catch(e => postMessage({failed: String(e && e.message || e)}));

onmessage = async ({data: {id, method, path, text}}) => {
  try {
    const reply = (await up).request(method, path, text), [status, type, body] = reply.toJs();
    reply.destroy();
    postMessage({id, status, type, body});
  } catch (e) {
    postMessage({id, status: 500, type: "text/plain", body: String(e && e.message || e)});
  }
};
