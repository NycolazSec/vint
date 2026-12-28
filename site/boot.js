/* Vint in a web page, with no server: what the page asks of /api is answered by the same program, in a worker.
   The page is vint/data/web.html, as it is (site/build.py); this file goes before its own script. The page itself may
   connect to nothing at all (connect-src 'none' in its header). */
(() => {
  const past = window.history;  // the page has a function of that name
  const FR = (localStorage.getItem("vint.ui") || navigator.language || "en").toLowerCase().startsWith("fr");
  const W = FR ? {
    loading: "Chargement de Vint, environ 11 Mo la première fois…", ready: "Vint tourne dans cette page : rien de ce que tu écris ne quitte ton navigateur.",
    failed: "Vint n'a pas pu démarrer dans ce navigateur", install: "L'installer", list: ["Questions", "fr/questions/"], star: "★ GitHub", lead: "Vint tourne dans cette page. Rien n'est envoyé.",
    priv: [["Programme", "Ses calculs exacts tournent dans cet onglet : aucun serveur, aucune API externe, aucun modèle de langue."], ["Internet", "Cette version ne consulte aucune source en ligne et ne contacte que son propre site."]],
    sub: "Sous-réseaux, règles de pare-feu, ports Docker, scans : calculé ici, avec la source, ou Vint dit qu'il ne sait pas.",
    cards: [["layers", "Découper un réseau", "Découpe 10.20.0.0/22 en 4 sous-réseaux égaux"], ["lock", "Écrire une règle de pare-feu", "Avec ufw, autorise SSH seulement depuis 192.0.2.10"],
            ["radar", "Lire un scan", "Que corriger en premier ?\n\nPORT     STATE SERVICE VERSION\n22/tcp   open  ssh     OpenSSH 9.6\n80/tcp   open  http    nginx 1.24.0\n3306/tcp open  mysql   MySQL 8.0.36\n6379/tcp open  redis   Redis key-value store 7.0.5"], ["network", "Dessiner un réseau", "Dessine : internet - pare-feu - switch - serveur web et base de données"]],
  } : {
    loading: "Loading Vint, about 11 MB the first time…", ready: "Vint runs in this page: nothing you type leaves your browser.",
    failed: "Vint could not start in this browser", install: "Install it", list: ["Questions", "questions/"], star: "★ GitHub", lead: "Vint runs in this page. Nothing is sent.",
    priv: [["Program", "Its exact engines run in this tab: no server, no external API, no language model."], ["Internet", "This version looks nothing up online, and contacts its own site only."]],
    sub: "Subnets, firewall rules, Docker ports, scans: computed here, with the source, or Vint says it cannot.",
    cards: [["layers", "Split a network", "Split 10.20.0.0/22 into 4 equal subnets"], ["lock", "Write a firewall rule", "With ufw, allow SSH only from 192.0.2.10"],
            ["radar", "Read a scan", "What should I fix first?\n\nPORT     STATE SERVICE VERSION\n22/tcp   open  ssh     OpenSSH 9.6\n80/tcp   open  http    nginx 1.24.0\n3306/tcp open  mysql   MySQL 8.0.36\n6379/tcp open  redis   Redis key-value store 7.0.5"], ["network", "Draw a network", "Draw: internet - firewall - switch - web server and database"]],
  };
  let n = 0, worker = null, ready = false, dead = "", state = W.loading;
  const waiting = new Map();  // the requests with no reply yet
  const tell = text => { state = text; const box = document.getElementById("here"); if (box) box.textContent = text; };
  const fail = why => { dead = why || "worker"; tell(`${W.failed} (${dead})`); waiting.forEach(w => w.no(new Error(dead))); waiting.clear(); };
  const post = w => { w.sent = true; worker.postMessage(w.request); };

  // first of all: from here on, nothing the page asks its server for can go to the site's own host
  const real = window.fetch.bind(window);
  window.fetch = (url, o = {}) => !/^\/?api\//.test(String(url)) ? real(url, o) : new Promise((ok, no) => {
    if (dead) return no(new Error(dead));
    const id = ++n, w = {ok, no, sent: false, request: {id, method: o.method || "GET", path: "/" + String(url).replace(/^\//, ""), text: o.body || ""}};
    waiting.set(id, w);
    if (o.signal) o.signal.addEventListener("abort", () => {
      if (!waiting.delete(id)) return;
      no(new DOMException("stopped", "AbortError"));
      if (w.sent) { worker.terminate(); waiting.forEach(x => { x.sent = false; }); begin(); }  // Python cannot be interrupted: a new one takes the rest
    });
    if (ready) post(w);
  });

  function begin() {
    ready = false; tell(W.loading);
    try { worker = new Worker("worker.js", {type: "module"}); } catch (e) { return fail(e.message); }
    worker.onmessage = ({data}) => {
      if (data.failed) return fail(data.failed);
      if (data.ready) { ready = true; tell(W.ready); return waiting.forEach(post); }
      const w = waiting.get(data.id);
      waiting.delete(data.id);
      if (w) w.ok(new Response(data.body, {status: data.status, headers: {"Content-Type": data.type}}));
    };
    worker.onerror = e => { if (!ready) fail(e.message); };
  }
  document.documentElement.dataset.vint = "browser";  // the page then says where it runs
  begin();

  document.addEventListener("DOMContentLoaded", () => {
    const style = document.createElement("style");
    style.textContent = `#memoryBtn, #modelBtn, #optsBtn, [data-tab="models"] { display: none !important; }
      .out { display: inline-flex; align-items: center; height: 30px; padding: 0 12px; border: 1px solid var(--border); border-radius: var(--r-full); color: var(--text-2); font-size: var(--fs-xs); text-decoration: none; white-space: nowrap; }
      .out:hover { color: var(--text); background: var(--hover); }
      .out.gh { color: var(--primary-text); border-color: var(--primary-line); }
      #here { width: 100%; }
      @media (max-width: 480px) { .out:not(.gh) { display: none; } }`;
    document.head.append(style);
    for (const [text, url, cls] of [[...W.list, "out"], [W.install, "https://github.com/NycolazSec/vint#try-it-in-one-command", "out"], [W.star, "https://github.com/NycolazSec/vint", "out gh"]]) {
      const a = Object.assign(document.createElement("a"), {className: cls, href: url, target: "_blank", rel: "noopener", textContent: text});
      document.getElementById("convMore").before(a);
    }
    Object.assign(T.set, {privLead: W.lead, priv: [W.priv[0], T.set.priv[1], W.priv[1], T.set.priv[3]]});  // T: the page's own texts
    T.offline = W.failed + ".";
    document.querySelector(".home .sub").textContent = W.sub;
    document.querySelector(".cfoot").prepend(Object.assign(document.createElement("span"), {id: "here", textContent: state}));
    const say = (text, temp) => { if (busy) return; input.value = text; submit(temp); };  // the page's own, as if it were typed
    const cards = document.getElementById("cards"), mine = cards.cloneNode(false);  // cards that answer at once, in the place of the page's
    W.cards.forEach(([icon, title, text]) => {
      const b = Object.assign(document.createElement("button"), {type: "button", className: "card"}), s = document.createElement("span");
      s.className = "ci"; s.innerHTML = ic(icon);
      b.append(s, Object.assign(document.createElement("b"), {textContent: title}), Object.assign(document.createElement("span"), {textContent: text.split("\n")[0]}));
      b.onclick = () => say(text);
      mine.append(b);
    });
    cards.replaceWith(mine);
    const link = () => {  // a link that holds its question, #q=What+is+NAT: after the #, a browser sends it to nobody
      const asked = new URLSearchParams(location.hash.slice(1)).get("q");
      if (!asked || !asked.trim() || busy) return;
      past.replaceState(null, "", location.pathname);
      newChat(); say(asked.slice(0, 4000), true);
    };
    link(); addEventListener("hashchange", link);
  });
})();
