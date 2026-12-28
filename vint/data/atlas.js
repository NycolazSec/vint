/* Vint Atlas: a network drawn as SVG, moved, edited and broken by hand.
   Loaded only when a message has a diagram. No library, no image, no model:
   the page draws and edits, POST /api/topology (vint/atlas.py) computes with
   the same engine as the answers, so the drawing and the text never differ. */
"use strict";
window.VintAtlas = (() => {
const FR = document.documentElement.lang === "fr";
const t = (fr, en) => FR ? fr : en;
const esc = s => String(s).replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const rich = s => esc(s).replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>");
const calm = matchMedia("(prefers-reduced-motion: reduce)");
const BIG = 150;       // above: no per-label collision search, no transition, no version kept
const MAX_UNDO = 60, MAX_UNDO_CHARS = 8e6, MAX_VERSIONS = 12;

// ------------------------------------------------------------------ devices: 32 x 32, one stroke, "ac" is the red accent
const TYPES = {
  router: [t("Routeur", "Router"), '<circle cx="16" cy="16" r="12.5"/><path d="M6.8 16h5.4M9.9 13.7l2.3 2.3-2.3 2.3M25.2 16h-5.4M22.1 13.7L19.8 16l2.3 2.3"/><path class="ac" d="M16 12.4V6.8M13.7 9.1L16 6.8l2.3 2.3M16 19.6v5.6M13.7 22.9l2.3 2.3 2.3-2.3"/>'],
  switch: [t("Switch de niveau 2", "Layer 2 switch"), '<rect x="3.5" y="8.5" width="25" height="15" rx="3"/><path d="M8.5 13.3h12M18 10.9l2.5 2.4-2.5 2.4"/><path class="ac" d="M23.5 18.7h-12M14 16.3l-2.5 2.4 2.5 2.4"/>'],
  l3switch: [t("Switch de niveau 3", "Layer 3 switch"), '<rect x="4" y="4" width="24" height="24" rx="4"/><path d="M8 11h11.5M17 8.6l2.5 2.4-2.5 2.4M24 21H12.5M15 18.6L12.5 21l2.5 2.4"/><path class="ac" d="M24 8v7M21.8 12.7L24 15l2.2-2.3M8 24v-7M5.8 19.3L8 17l2.2 2.3"/>'],
  firewall: [t("Pare-feu", "Firewall"), '<rect x="4.5" y="6" width="23" height="20" rx="2"/><path d="M4.5 12.7h23M4.5 19.3h23M12 6v6.7M20 6v6.7M12 19.3V26M20 19.3V26"/><path class="ac" d="M8.5 12.7v6.6M16 12.7v6.6M23.5 12.7v6.6"/>'],
  server: [t("Serveur physique", "Physical server"), '<rect x="7" y="4" width="18" height="24" rx="2.5"/><path d="M7 12h18M7 20h18M16.5 8h5M16.5 16h5M16.5 24h5"/><path class="ac dot" d="M11.5 8h.01M11.5 16h.01M11.5 24h.01"/>'],
  vm: [t("Serveur virtuel", "Virtual server"), '<rect x="4" y="4" width="24" height="24" rx="4" stroke-dasharray="3.2 2.6"/><path d="M16 9l6.5 3.7v7L16 23.4l-6.5-3.7v-7z"/><path class="ac" d="M9.5 12.7l6.5 3.7 6.5-3.7M16 16.4v7"/>'],
  computer: [t("Ordinateur", "Computer"), '<rect x="4" y="5.5" width="24" height="16" rx="2.5"/><path d="M11 27h10M16 21.5V27"/><path class="ac" d="M9 17l3.5-4 3 2.5L20 10"/>'],
  ap: [t("Point d'accès Wi-Fi", "Wi-Fi access point"), '<path d="M6 25.5h20M16 19v6.5"/><path class="ac" d="M11.4 14.9a6.6 6.6 0 0 1 9.2 0M7.8 11.2a11.7 11.7 0 0 1 16.4 0"/><path class="dot" d="M16 18.6h.01"/>'],
  box: [t("Box Internet", "Home router"), '<rect x="3.5" y="14" width="25" height="11" rx="3"/><path d="M17 19.5h7"/><path class="dot" d="M8 19.5h.01M12 19.5h.01"/><path class="ac" d="M16 14V9.5M12.2 7.9a5.4 5.4 0 0 1 7.6 0"/>'],
  modem: [t("Modem", "Modem"), '<rect x="4" y="15" width="24" height="10" rx="2.5"/><path class="dot" d="M8.5 20h.01M12.5 20h.01M16.5 20h.01"/><path d="M21 20h3"/><path class="ac" d="M6 9.5q2.5-5 5 0t5 0 5 0 5 0"/>'],
  cloud: [t("Cloud", "Cloud"), '<path d="M9.8 24.5a6.2 6.2 0 0 1-.7-12.3 8.2 8.2 0 0 1 15.7 2.2 5.1 5.1 0 0 1-.8 10.1z"/><path class="ac" d="M16 21.5v-6.5M13.6 17.2L16 14.8l2.4 2.4"/>'],
  internet: [t("Internet", "Internet"), '<circle cx="16" cy="16" r="12.5"/><path d="M3.5 16h25"/><path class="ac" d="M16 3.5c3.7 3.5 5.5 7.7 5.5 12.5S19.7 25 16 28.5c-3.7-3.5-5.5-7.7-5.5-12.5S12.3 7 16 3.5z"/>'],
  datacenter: [t("Datacenter", "Data centre"), '<path d="M4.5 28V10.5L16 4l11.5 6.5V28M3 28h26"/><rect x="9.5" y="14" width="5" height="10" rx="1"/><rect x="17.5" y="14" width="5" height="10" rx="1"/><path class="ac" d="M9.5 17.3h5M9.5 20.6h5M17.5 17.3h5M17.5 20.6h5"/>'],
  loadbalancer: [t("Répartiteur de charge", "Load balancer"), '<circle cx="8" cy="16" r="4"/><path d="M12 16h15M24.5 13.5L27 16l-2.5 2.5"/><path class="ac" d="M11 13.3C14 9.5 16 7.5 20 7.5h7M24.5 5L27 7.5 24.5 10M11 18.7c3 3.8 5 5.8 9 5.8h7M24.5 22l2.5 2.5-2.5 2.5"/>'],
  proxy: [t("Proxy", "Proxy"), '<rect x="12" y="4.5" width="8" height="23" rx="2"/><path d="M3 12h6.5M22.5 12H29M26.5 9.5L29 12l-2.5 2.5"/><path class="ac" d="M29 20h-6.5M9.5 20H3M5.5 17.5L3 20l2.5 2.5"/>'],
  vpn: [t("Passerelle VPN", "VPN gateway"), '<path d="M16 3.5l10.5 4v7.3c0 6.6-4.4 11.2-10.5 13.7-6.1-2.5-10.5-7.1-10.5-13.7V7.5z"/><g class="ac"><rect x="11.5" y="14.5" width="9" height="7" rx="1.5"/><path d="M13.3 14.5v-2.2a2.7 2.7 0 0 1 5.4 0v2.2"/></g>'],
  dns: [t("Serveur DNS", "DNS server"), '<rect x="3.5" y="7" width="25" height="18" rx="3"/><text x="16" y="19.6" font-size="9.5">DNS</text><path class="ac" d="M8 4h16M8 28h16"/>'],
  dhcp: [t("Serveur DHCP", "DHCP server"), '<rect x="3.5" y="7" width="25" height="18" rx="3"/><text x="16" y="19" font-size="8">DHCP</text><path class="ac" d="M8 4h16M8 28h16"/>'],
  nas: [t("NAS", "NAS"), '<rect x="5" y="4.5" width="22" height="23" rx="3"/><path d="M10.5 9v10M16 9v10M21.5 9v10M14 23.5h8"/><path class="ac dot" d="M9.8 23.5h.01"/>'],
  phone: [t("Smartphone", "Smartphone"), '<rect x="9.5" y="3.5" width="13" height="25" rx="3"/><path d="M14 6.8h4"/><path class="ac dot" d="M16 24.8h.01"/>'],
  lan: [t("Réseau local", "Local network"), '<path d="M3.5 16h25M9 11.5V16M23 11.5V16M16 16v4.5"/><rect x="5.5" y="5.5" width="7" height="6" rx="1.5"/><rect x="19.5" y="5.5" width="7" height="6" rx="1.5"/><rect class="ac" x="12.5" y="20.5" width="7" height="6" rx="1.5"/>'],
  as: [t("Système autonome", "Autonomous system"), '<ellipse cx="16" cy="16" rx="13" ry="10.5" stroke-dasharray="3.5 2.6"/><text class="act" x="16" y="19.6" font-size="10">AS</text>'],
  pop: [t("Point de présence", "Point of presence"), '<path d="M16 28.5s9.5-8.3 9.5-15.5a9.5 9.5 0 0 0-19 0c0 7.2 9.5 15.5 9.5 15.5z"/><circle class="ac" cx="16" cy="13" r="3.5"/>'],
};
const PREFIX = {router: "R", switch: "SW", l3switch: "SW", firewall: "FW", server: "SRV", vm: "VM", computer: "PC", ap: "AP", box: "Box", modem: "Modem", cloud: "Cloud", internet: "Internet", datacenter: "DC",
  loadbalancer: "LB", proxy: "Proxy", vpn: "VPN", dns: "DNS", dhcp: "DHCP", nas: "NAS", phone: "Tel", lan: "LAN", as: "AS", pop: "POP"};
const RANK = {internet: 0, cloud: 0, as: 0, pop: 1, datacenter: 1, modem: 1, box: 1, vpn: 2, firewall: 2, router: 3, loadbalancer: 4, l3switch: 4, proxy: 5, switch: 5, lan: 5, ap: 6};
const PROTOCOLS = ["OSPF", "IS-IS", "RIP", "BGP", "EIGRP", "STATIC", "MPLS", "VXLAN", "EVPN", "STP", "RSTP", "LACP", "VRRP", "HSRP", "GRE", "VLAN"];
const icon = (type, size = 32) => `<svg class="va-ico" viewBox="0 0 32 32" width="${size}" height="${size}" aria-hidden="true">${(TYPES[type] || TYPES.router)[1]}</svg>`;
const name = type => (TYPES[type] || TYPES.router)[0];

const UI = {  // 24 x 24
  select: '<path d="M5 3.5l13.5 7.8-6 1.7-2.7 5.8z"/>', add: '<path d="M12 5v14M5 12h14"/>', link: '<circle cx="5.5" cy="18.5" r="2.5"/><circle cx="18.5" cy="5.5" r="2.5"/><path d="M7.4 16.6L16.6 7.4"/>',
  cut: '<path d="M13 2.5L5.5 13.5H12l-1 8 7.5-11H12z"/>', undo: '<path d="M8.5 5L4 9.5 8.5 14M4 9.5h10a5.5 5.5 0 0 1 0 11h-3"/>', redo: '<path d="M15.5 5L20 9.5 15.5 14M20 9.5H10a5.5 5.5 0 0 0 0 11h3"/>',
  restore: '<path d="M4 12a8 8 0 1 0 2.4-5.7M4 4v4.5h4.5M12 8v4.5l3 1.8"/>', arrange: '<rect x="3.5" y="3.5" width="6" height="6" rx="1.5"/><rect x="14.5" y="3.5" width="6" height="6" rx="1.5"/><rect x="9" y="14.5" width="6" height="6" rx="1.5"/><path d="M6.5 9.5v2.5h11V9.5M12 12v2.5"/>',
  fit: '<path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/>', full: '<path d="M14 4h6v6M20 4l-7 7M10 20H4v-6M4 20l7-7"/>', close: '<path d="M6 6l12 12M18 6L6 18"/>', more: '<path d="M12 4v11M7.5 10.5L12 15l4.5-4.5M4.5 19.5h15"/>',
  minus: '<path d="M5 12h14"/>', trash: '<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/>', clock: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7v5.2l3.5 2"/>',
};
const ui = k => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${UI[k]}</svg>`;
const ORIGIN = {USER_INPUT: [t("ta donnée", "your data"), "u"], CALCULATED: [t("calculé", "computed"), "c"], INFERRED: [t("déduit", "deduced"), "c"], ASSUMPTION: [t("hypothèse", "assumption"), "h"], RETRIEVED_FACT: [t("documentation", "documentation"), "d"], UNKNOWN: [t("manquant", "missing"), "m"]};

// ------------------------------------------------------------------ style
const DRAWING = `
.va-svg{background:var(--va-bg,#141518);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,"Helvetica Neue",Arial,sans-serif}
.va-ico,.va-n .ic{fill:none;stroke:currentColor;stroke-width:1.6;stroke-linecap:round;stroke-linejoin:round}
.va-ico .ac,.va-n .ic .ac{stroke:var(--va-accent,#527DFF)}.va-ico .dot,.va-n .ic .dot{stroke-width:2.8}
.va-ico text,.va-n .ic text{fill:currentColor;stroke:none;font-weight:700;text-anchor:middle;letter-spacing:.2px}.va-ico text.act,.va-n .ic text.act{fill:var(--va-accent,#527DFF)}
.va-n{color:var(--va-text,#F3F4F6)}.va-n .tile{fill:var(--va-tile,#1B1D21);stroke:var(--va-line,#3A3D45);stroke-width:1.5}
.va-n .nm{fill:var(--va-text,#F3F4F6);font-size:13.5px;font-weight:650;text-anchor:middle}.va-n .ty{fill:var(--va-muted,#A1A7B3);font-size:10.5px;text-anchor:middle}
.va-n .nm,.va-n .ty,.va-l .lab text{paint-order:stroke;stroke:var(--va-bg,#141518);stroke-width:3.5px;stroke-linejoin:round}.va-n .nm,.va-n .ty{stroke-width:6px}
.va-n .halo{fill:none;stroke:none}.va-n .bad,.va-n .warn,.va-n .end{display:none}
.va-n.on .tile{stroke:var(--va-green,#34D399);stroke-width:2.2;fill:var(--va-on,#11251D)}.va-n.down .tile{stroke:var(--va-red,#F87171);stroke-dasharray:5 4;fill:var(--va-down,#2A1719)}.va-n.down .ic{opacity:.45}.va-n.down .bad{display:block}
.va-n.weak .warn{display:block}.va-n.sel .halo{stroke:#fff;stroke-width:1.5;stroke-opacity:.75}.va-n.src .end.s,.va-n.dst .end.d{display:block}
.va-n .end rect{fill:var(--va-green,#34D399)}.va-n .end text{fill:#06130c;font-size:9.5px;font-weight:700;text-anchor:middle}
.va-bad circle{fill:var(--va-red,#F87171)}.va-bad path{stroke:#fff;stroke-width:2;stroke-linecap:round;fill:none}
.va-warn path{fill:var(--va-orange,#FBBF24)}.va-warn text{fill:#1a1200;font-size:11px;font-weight:800;text-anchor:middle}
.va-l .hit{fill:none;stroke:transparent;stroke-width:18}.va-l .line{fill:none;stroke:var(--va-link,#6B7180);stroke-width:2}
.va-l .under{fill:none;stroke:none}.va-l .chev,.va-l .bad,.va-l .warn{display:none}
.va-l .lab rect{fill:var(--va-tile,#1B1D21);stroke:var(--va-line,#3A3D45)}.va-l .lab text{fill:var(--va-text2,#D5D8DE);font-size:12px;font-weight:600;text-anchor:middle;stroke-width:0}
.va-l.tunnel .line{stroke:#a78bfa;stroke-width:2;stroke-dasharray:9 4 2 4}.va-l.tunnel .under{stroke:#a78bfa;stroke-width:9;stroke-opacity:.13}
.va-l.was .under{stroke:var(--va-green,#34D399);stroke-width:8;stroke-opacity:.22;stroke-dasharray:1 11;stroke-linecap:round}
.va-l.on .line{stroke:var(--va-green,#34D399);stroke-width:4.2}.va-l.on .chev{display:block;fill:#d5ffe7;stroke:#0b3a22;stroke-width:1.2;stroke-linejoin:round}.va-l.on .lab rect{stroke:var(--va-green,#34D399)}.va-l.on .lab text{fill:var(--va-green-text,#6EE7B7)}
.va-l.down .line{stroke:var(--va-red,#F87171);stroke-width:2.6;stroke-dasharray:7 6}.va-l.down .bad{display:block}.va-l.down .lab rect{stroke:var(--va-red,#F87171)}.va-l.down .lab text{fill:var(--va-red-text,#FCA5A5);text-decoration:line-through}
.va-l.err .line{stroke-dasharray:none;stroke-width:3.2}.va-l.err .lab text{text-decoration:none}.va-n .ip{fill:var(--va-ip,#9FB7E6);font-size:11px;font-weight:600;text-anchor:middle;paint-order:stroke;stroke:var(--va-bg,#141518);stroke-width:3.5px;stroke-linejoin:round}
.va-l.dead .line{stroke-opacity:.45;stroke-dasharray:3 6}.va-l.weak .under{stroke:var(--va-orange,#FBBF24);stroke-width:9;stroke-opacity:.2}.va-l.weak:not(.down) .warn{display:block}
.va-l.sel .line{stroke-width:5}.va-l.sel .under{stroke:#fff;stroke-width:11;stroke-opacity:.16}
.va-pk{fill:var(--va-blue,#7D9BFF);stroke:#d6eaff;stroke-width:1.5}
.va-svg.far .ty,.va-svg.far .va-l .lab{display:none}.va-svg.vfar .nm,.va-svg.vfar .ic .ac{display:none}
.va-leg text{fill:var(--va-muted,#A1A7B3);font-size:12px}.va-ttl{fill:var(--va-text,#F3F4F6);font-size:17px;font-weight:700}.va-sub{fill:var(--va-muted,#A1A7B3);font-size:11.5px}
`;
const CSS = DRAWING + `
.va{--g:var(--va-green,#34D399);--r:var(--va-red,#F87171);--o:var(--va-orange,#FBBF24);--b:var(--va-blue,#7D9BFF);position:relative;margin:14px 0 6px;border:1px solid var(--va-border,#303239);border-radius:12px;background:var(--va-panel,#17181B);color:var(--va-text,#F3F4F6);overflow:hidden;font:13.5px/1.45 var(--font-sans,system-ui);color-scheme:dark;box-shadow:0 8px 30px rgba(0,0,0,.18)}
.va button,.va select,.va input{font:inherit;color:inherit}.va button{cursor:pointer;background:none;border:0}
.va :focus-visible{outline:2px solid var(--va-accent,#527DFF);outline-offset:1px}
.va-head{display:flex;align-items:center;gap:8px;padding:8px 10px 8px 14px;border-bottom:1px solid var(--va-border,#2A2C32);min-height:46px}
.va-hyp{flex:none;font-size:11px;font-weight:650;letter-spacing:.2px;color:var(--va-accent-text,#7D9BFF);border:1px dashed var(--va-accent,#527DFF);border-radius:999px;padding:2px 9px;white-space:nowrap}.va-hyp[hidden]{display:none}
.va-n.hyp .tile{stroke:var(--va-accent,#527DFF);stroke-dasharray:3 3}.va-l.hyp .line{stroke-dasharray:2 4}
.va-brand{display:flex;align-items:center;gap:8px;font-weight:700;letter-spacing:-.1px;white-space:nowrap}.va-brand i{width:9px;height:9px;border-radius:2px;background:var(--va-accent,#527DFF);transform:rotate(45deg)}
.va-brand small{display:none;font-weight:450;color:var(--va-muted,#A1A7B3)}.va-title{color:var(--va-muted,#A1A7B3);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
.va-sp{flex:1}.va-ib{width:30px;height:30px;border-radius:8px;display:grid;place-items:center;color:var(--va-muted,#A1A7B3);flex:none}.va-ib svg{width:17px;height:17px}.va-ib:hover:not(:disabled){background:var(--va-hover,#26282D);color:#fff}.va-ib:disabled{opacity:.3;cursor:default}.va-ib.act{background:var(--va-accent-soft,rgba(82,125,255,.16));color:var(--va-accent-text,#7D9BFF)}
.va select,.va input{background:var(--va-pop,#202226);border:1px solid var(--va-border,#303239);border-radius:8px;padding:4px 7px;max-width:130px}.va input[type=number]{width:92px}
.va-stage{position:relative;height:390px;background:var(--va-bg,#141518);touch-action:none;user-select:none;-webkit-user-select:none}.va-stage.pageable{touch-action:pan-y}.va-svg{width:100%;height:100%;display:block;cursor:grab}.va-svg.panning{cursor:grabbing}.va[data-tool=cut] .va-l,.va[data-tool=cut] .va-n{cursor:crosshair}.va[data-tool=link] .va-n{cursor:crosshair}
.va-n,.va-l{cursor:pointer}.va-n .tile,.va-l .line{transition:stroke .25s,fill .25s,stroke-width .25s}.va-n:hover .tile{stroke:var(--va-line2,#6B7180)}.va-n.on:hover .tile{stroke:var(--va-green-text,#6EE7B7)}.va-l:hover .line{stroke-width:4.2}
.va-rail{position:absolute;left:10px;top:10px;display:flex;flex-direction:column;gap:3px;background:var(--va-float,rgba(23,24,27,.94));border:1px solid var(--va-border,#303239);border-radius:11px;padding:3px}
.va-zoom{position:absolute;right:10px;bottom:10px;display:flex;gap:2px;background:var(--va-float,rgba(23,24,27,.94));border:1px solid var(--va-border,#303239);border-radius:10px;padding:2px}
.va-pop{position:absolute;z-index:5;background:var(--va-pop,#202226);border:1px solid var(--va-border,#303239);border-radius:13px;box-shadow:0 14px 40px rgba(0,0,0,.55);padding:12px;width:236px;max-width:calc(100% - 20px);max-height:calc(100% - 20px);overflow:auto;cursor:default;user-select:text}
.va-pop h4{margin:0 0 8px;font-size:13.5px;display:flex;align-items:center;gap:8px}.va-pop h4 .va-ib{margin-left:auto;width:24px;height:24px}.va-pop label{display:flex;align-items:center;justify-content:space-between;gap:8px;margin:6px 0;color:var(--va-muted,#A1A7B3)}.va-pop label input,.va-pop label select{color:var(--va-text,#F3F4F6);width:128px}
.va-pop .va-info{color:var(--va-muted,#A1A7B3);font-size:12.5px;margin:6px 0}.va-row{display:flex;gap:6px;margin-top:10px}.va-btn{flex:1;border:1px solid var(--va-border,#303239)!important;border-radius:9px;padding:6px 9px;background:var(--va-pop,#202226)!important}.va-btn:hover{border-color:var(--va-line2,#4A4E58)!important}.va-btn.red{border-color:var(--va-red-line,#6B2329)!important;color:var(--va-red-text,#FCA5A5)}.va-btn.red:hover{background:var(--va-red-bg,#2A1517)!important}
.va-types{display:grid;grid-template-columns:repeat(4,1fr);gap:4px}.va-types button{display:flex;flex-direction:column;align-items:center;gap:3px;padding:7px 2px 5px;border-radius:9px;font-size:9.5px;line-height:1.15;color:var(--va-muted,#A1A7B3);text-align:center}.va-types button:hover{background:var(--va-hover,#26282D);color:#fff}.va-types .va-ico{color:var(--va-text,#F3F4F6)}
.va-list button{display:flex;gap:9px;align-items:center;width:100%;padding:7px 8px;border-radius:8px;text-align:left}.va-list button:hover{background:var(--va-hover,#26282D)}.va-list small{color:var(--va-muted,#A1A7B3);margin-left:auto}.va-list hr{border:0;border-top:1px solid var(--va-border,#303239);margin:5px 0}
.va-bar{display:flex;flex-wrap:wrap;align-items:center;gap:7px;padding:9px 12px;border-top:1px solid var(--va-border,#2A2C32)}.va-tg{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:99px;border:1px solid var(--va-border,#303239)!important;color:var(--va-muted,#A1A7B3);font-size:12.5px;white-space:nowrap}.va-tg:hover{color:#fff}.va-tg::before{content:"";width:8px;height:8px;border-radius:50%;background:var(--va-line2,#4A4E58)}.va-tg.on{color:#fff;border-color:var(--va-line2,#4A4E58)!important}.va-tg.on.b::before{background:var(--b)}.va-tg.on.o::before{background:var(--o)}.va-tg.on.g::before{background:var(--g)}
.va-res{padding:2px 14px 12px}.va-path{display:flex;flex-wrap:wrap;gap:6px 10px;align-items:baseline}.va-path b.p{color:var(--g);font-size:15px}.va-path b.x{color:var(--va-red-text,#FCA5A5);font-size:15px}.va-path span{color:var(--va-muted,#A1A7B3)}
.va-cmp{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin:4px 0 2px}.va-cmp>div{border:1px solid var(--va-border,#303239);border-radius:11px;padding:8px 11px;min-width:0}.va-cmp small{color:var(--va-muted,#A1A7B3);display:block;margin-bottom:1px}.va-cmp .n{border-color:var(--va-green-line,#1F5A3C)}.va-cmp .n.bad{border-color:var(--va-red-line,#6B2329)}
.va-say{list-style:none;margin:9px 0 0;padding:0}.va-say li{display:flex;gap:9px;align-items:baseline;margin:5px 0}.va-say em{flex:none;font-style:normal;font-size:10.5px;border-radius:5px;padding:1px 6px;background:var(--va-hover,#26282D);color:var(--va-muted,#A1A7B3);width:92px;text-align:center}.va-say em.c{color:var(--va-green-text,#6EE7B7);background:var(--va-green-bg,#12241B)}.va-say em.h{color:var(--va-orange-text,#FCD34D);background:var(--va-orange-bg,#2A2010)}.va-say em.d{color:var(--va-blue-text,#9CB4FF);background:var(--va-blue-bg,#151F38)}.va-say em.m{color:var(--va-red-text,#FCA5A5);background:var(--va-red-bg,#2A1517)}
.va-err{color:var(--va-red-text,#FCA5A5)}.va-leg{display:flex;flex-wrap:wrap;gap:3px 13px;padding:0 14px 11px;color:var(--va-muted,#A1A7B3);font-size:11.5px}.va-leg span{display:inline-flex;align-items:center;gap:6px}.va-leg svg{width:26px;height:8px}
.va-wait .va-res{opacity:.55}.va-note{position:absolute;left:50%;top:12px;transform:translateX(-50%);background:var(--va-pop,#202226);border:1px solid var(--va-border,#303239);border-radius:99px;padding:5px 13px;font-size:12.5px;white-space:nowrap;pointer-events:none;max-width:calc(100% - 120px);overflow:hidden;text-overflow:ellipsis}
.va.va-full{position:fixed;inset:0;z-index:100;margin:0;border:0;border-radius:0;display:flex;flex-direction:column}.va-full .va-stage{flex:1;height:auto;min-height:0;touch-action:none}.va-full .va-brand small{display:inline}.va-full .va-res{max-height:27vh;overflow:auto}
@container va (max-width:560px){.va-title,.va-hide{display:none}.va-stage{height:330px}.va-say em{width:auto}.va-head{padding-left:10px;gap:3px}.va-ib{width:28px}}
.va-box{container:va/inline-size}.va-box.va-free{container-type:normal}
@media (prefers-reduced-motion:reduce){.va-n .tile,.va-l .line{transition:none}}
`;
let styled = false;
function style() {
  if (styled) return;
  styled = true;
  const el = document.createElement("style");
  el.textContent = CSS;
  document.head.appendChild(el);
}

// ------------------------------------------------------------------ automatic layout: same network, same drawing
const GAP = 176;
function hash(s) { let h = 2166136261; for (const c of String(s)) h = Math.imul(h ^ c.charCodeAt(0), 16777619); return h >>> 0; }
function random(seed) { let a = seed >>> 0; return () => { a = a + 0x6D2B79F5 | 0; let x = Math.imul(a ^ a >>> 15, 1 | a); x = x + Math.imul(x ^ x >>> 7, 61 | x) ^ x; return ((x ^ x >>> 14) >>> 0) / 4294967296; }; }

function layout(top) {
  const ids = top.nodes.map(n => n.id), near = new Map(ids.map(i => [i, new Set()]));
  for (const l of top.links) if (l.source !== l.target) { near.get(l.source).add(l.target); near.get(l.target).add(l.source); }
  const type = new Map(top.nodes.map(n => [n.id, n.type])), src = top.path && top.path.source, dst = top.path && top.path.target;
  const seen = new Set(), parts = [];
  for (const i of ids) {
    if (seen.has(i)) continue;
    const part = [i]; seen.add(i);
    for (let k = 0; k < part.length; k++) for (const b of near.get(part[k])) if (!seen.has(b)) { seen.add(b); part.push(b); }
    parts.push(ids.length > 400 ? part : ids.filter(x => part.includes(x)));
  }
  const pos = new Map();
  let x0 = 0, y0 = 0, row = 0;
  const wide = Math.max(1100, Math.sqrt(ids.length) * GAP * 1.6);
  for (const part of parts.sort((a, b) => b.length - a.length)) {
    const p = arrangePart(part, near, type, src, dst);
    let l = Infinity, r = -Infinity, u = Infinity, d = -Infinity;
    for (const [x, y] of p.values()) { l = Math.min(l, x); r = Math.max(r, x); u = Math.min(u, y); d = Math.max(d, y); }
    if (x0 && x0 + r - l > wide) { x0 = 0; y0 += row + GAP; row = 0; }
    for (const [i, [x, y]] of p) pos.set(i, [x - l + x0, y - u + y0]);
    x0 += r - l + GAP; row = Math.max(row, d - u);
  }
  return pos;
}

function arrangePart(part, near, type, src, dst) {
  const n = part.length, deg = i => near.get(i).size, out = new Map(), edges = [];
  const index = new Map(part.map((i, k) => [i, k]));
  for (const a of part) for (const b of near.get(a)) if (index.get(a) < index.get(b)) edges.push([a, b]);
  if (n === 1) return out.set(part[0], [0, 0]);
  const rank = i => RANK[type.get(i)] ?? 7, ranks = new Set(part.map(rank)), leaves = part.filter(i => deg(i) === 1).length;
  // a chain, in a line; the traffic reads from left to right
  if (edges.length === n - 1 && part.every(i => deg(i) <= 2) && n <= 8 && (ranks.size === 1 || n <= 3 || !part.some(i => rank(i) === 7))) {
    let at = part.find(i => deg(i) === 1 && i === src) || part.filter(i => deg(i) === 1 && i !== dst).sort((a, b) => rank(a) - rank(b))[0] || part.find(i => deg(i) === 1), prev = null, k = 0;
    while (at !== undefined) { out.set(at, [k++ * GAP, 0]); const next = [...near.get(at)].find(b => b !== prev); prev = at; at = next; }
    return out;
  }
  // a tree of devices of several kinds: from the one closest to the Internet, no link crosses another
  if (edges.length === n - 1 && ranks.size > 1 && leaves <= 24) return tidy(part.reduce((a, b) => rank(b) < rank(a) || rank(b) === rank(a) && deg(b) > deg(a) ? b : a), near, out);
  // tiers: from the Internet down to the machines, when the links go from one tier to another
  const across = edges.filter(([a, b]) => rank(a) !== rank(b)).length;
  if (ranks.size > 1 && across >= edges.length * .6) {
    const tiers = tiersOf(part, edges, near, rank);
    if (Math.max(...tiers.map(x => x.length)) <= 14) return layered(tiers, near, out);
  }
  // a tree of equal devices, from its centre or from where the traffic starts
  if (edges.length === n - 1 && n <= 40 && leaves < n - 1) {
    const root = src && index.has(src) ? src : part.reduce((a, b) => deg(b) > deg(a) ? b : a);
    const level = new Map([[root, 0]]), rows = [[root]], todo = [root];
    for (const a of todo) for (const b of near.get(a)) if (!level.has(b)) { level.set(b, level.get(a) + 1); (rows[level.get(b)] = rows[level.get(b)] || []).push(b); todo.push(b); }
    if (Math.max(...rows.map(x => x.length)) <= 14) return tidy(root, near, out);
  }
  if (n <= 8) return round(part, edges, src, dst, out);
  return force(part, edges, src, dst, out);
}

const byName = (a, b) => String(a).localeCompare(String(b), "en", {numeric: true});

function tidy(root, near, out) {
  // each device above the middle of those that hang from it; deeper than wide: from left to right
  let next = 0, deep = 0; const at = new Map(), up = new Map([[root, null]]), order = [root], kids = new Map();
  for (const a of order) { const b = [...near.get(a)].filter(x => x !== up.get(a)); kids.set(a, b); for (const x of b) { up.set(x, a); order.push(x); } }
  const put = (i, d) => { deep = Math.max(deep, d); const b = kids.get(i); for (const x of b) put(x, d + 1); at.set(i, [b.length ? (at.get(b[0])[0] + at.get(b[b.length - 1])[0]) / 2 : next++, d]); };
  put(root, 0);
  const lie = deep + 1 > next, step = next > 8 ? 122 : 146;
  for (const [i, [k, d]] of at) out.set(i, lie ? [d * GAP, k * 128] : [k * step, d * Math.min(300, Math.max(152, next * step * .11))]);
  return out;
}

function tiersOf(part, edges, near, rank) {
  const sorted = [...new Set(part.map(rank))].sort((a, b) => a - b), tiers = sorted.map(r => part.filter(i => rank(i) === r));
  return tiers;
}

function layered(tiers, near, out) {
  const at = new Map();
  tiers.forEach(row => row.forEach((i, k) => at.set(i, k - (row.length - 1) / 2)));
  for (let pass = 0; pass < 10; pass++) {
    const rows = pass % 2 ? [...tiers].reverse() : tiers;
    for (const row of rows) {
      const want = new Map(row.map(i => { const b = [...near.get(i)].filter(x => !row.includes(x)); return [i, b.length ? b.reduce((s, x) => s + at.get(x), 0) / b.length : at.get(i)]; }));
      row.sort((a, b) => Math.abs(want.get(a) - want.get(b)) > 1e-6 ? want.get(a) - want.get(b) : byName(a, b));
      row.forEach((i, k) => at.set(i, k - (row.length - 1) / 2));
      if (row.length > 1) {  // pull towards the neighbours, one step apart at least
        const xs = row.map(i => want.get(i));
        for (let k = 1; k < xs.length; k++) xs[k] = Math.max(xs[k], xs[k - 1] + 1);
        const shift = row.reduce((s, i, k) => s + want.get(i) - xs[k], 0) / row.length;
        row.forEach((i, k) => at.set(i, xs[k] + shift));
      } else at.set(row[0], want.get(row[0]));
    }
  }
  const step = Math.max(...tiers.map(r => r.length)) > 8 ? 122 : 146;
  let y = 0;
  tiers.forEach((row, k) => {
    if (k) {  // far enough apart for a slanted link to pass beside the neighbours of its ends
      const far = Math.max(0, ...row.flatMap(i => tiers[k - 1].filter(b => near.get(i).has(b)).map(b => Math.abs(at.get(i) - at.get(b)))));
      y += Math.min(340, Math.max(152, far * 58));
    }
    row.forEach(i => out.set(i, [at.get(i) * step, y]));
  });
  return out;
}

function crossings(order, edges) {
  const at = new Map(order.map((i, k) => [i, k])); let c = 0;
  for (let i = 0; i < edges.length; i++) for (let j = i + 1; j < edges.length; j++) {
    let [a, b] = edges[i].map(x => at.get(x)), [d, e] = edges[j].map(x => at.get(x));
    if (a > b) [a, b] = [b, a];
    if (d > e) [d, e] = [e, d];
    if (a < d && d < b && b < e || d < a && a < e && e < b) c++;
  }
  return c;
}

function round(part, edges, src, dst, out) {
  // on a circle, in the order that crosses the fewest links, the source on the left and the destination on the right
  const n = part.length, first = part.includes(src) ? src : part[0], rest = part.filter(i => i !== first);
  let best = null;
  const go = (done, left) => {
    if (!left.length) {
      const k = done.indexOf(dst), far = part.includes(dst) ? Math.abs(k - n / 2) : 0, c = crossings(done, edges) * 10 + far + (n === 3 && k === 1 ? 1 : 0);
      if (!best || c < best[0]) best = [c, done];
      return;
    }
    if (best && best[0] === 0) return;
    left.forEach((x, i) => go([...done, x], [...left.slice(0, i), ...left.slice(i + 1)]));
  };
  if (n <= 7) go([first], rest); else best = [0, [first, ...rest]];
  if (n === 3) {  // a triangle on its base
    const [a, top, b] = part.includes(dst) && src ? [src, part.find(i => i !== src && i !== dst), dst] : [part[0], part[1], part[2]];
    return out.set(a, [0, 210]).set(top, [170, 0]).set(b, [340, 210]);
  }
  const r = Math.max(150, GAP * .92 / (2 * Math.sin(Math.PI / n))), rx = r * (n > 4 ? 1.22 : 1.1), turn = part.includes(src) ? Math.PI : n === 4 ? Math.PI * 1.25 : -Math.PI / 2;
  best[1].forEach((i, k) => out.set(i, [Math.cos(turn + 2 * Math.PI * k / n) * rx, Math.sin(turn + 2 * Math.PI * k / n) * r]));
  return out;
}

function force(part, edges, src, dst, out) {
  const n = part.length, at = new Map(part.map((i, k) => [i, k])), rnd = random(hash(part.join("|")));
  const X = new Float64Array(n), Y = new Float64Array(n), DX = new Float64Array(n), DY = new Float64Array(n), E = edges.map(([a, b]) => [at.get(a), at.get(b)]);
  const near = part.map(() => []); for (const [a, b] of E) { near[a].push(b); near[b].push(a); }
  // start: rings around the most linked device
  let root = 0; for (let i = 1; i < n; i++) if (near[i].length > near[root].length) root = i;
  const level = new Int32Array(n).fill(-1), order = [root]; level[root] = 0;
  for (let k = 0; k < order.length; k++) for (const b of near[order[k]]) if (level[b] < 0) { level[b] = level[order[k]] + 1; order.push(b); }
  order.forEach((i, k) => { const a = k * 2.39996, r = GAP * .62 * Math.sqrt(k); X[i] = Math.cos(a) * r + rnd(); Y[i] = Math.sin(a) * r + rnd(); });
  const L = GAP * .9, steps = n <= 60 ? 420 : n <= 200 ? 260 : n <= 500 ? 150 : 100, cell = L * 2.2;
  let heat = L * .8;
  for (let s = 0; s < steps; s++) {
    DX.fill(0); DY.fill(0);
    const push = (i, j) => { let dx = X[i] - X[j], dy = Y[i] - Y[j], d2 = dx * dx + dy * dy; if (d2 < 1) { dx = rnd() - .5; dy = rnd() - .5; d2 = 1; } if (n > 250 && d2 > cell * cell) return; const f = L * L / d2; DX[i] += dx * f; DY[i] += dy * f; DX[j] -= dx * f; DY[j] -= dy * f; };
    if (n <= 250) { for (let i = 0; i < n; i++) for (let j = i + 1; j < n; j++) push(i, j); }
    else {  // only the devices around
      const grid = new Map();
      for (let i = 0; i < n; i++) { const k = Math.floor(X[i] / cell) * 100003 + Math.floor(Y[i] / cell); const g = grid.get(k); if (g) g.push(i); else grid.set(k, [i]); }
      for (const [k, g] of grid) for (const o of [0, 1, 100002, 100003, 100004]) { const h = o ? grid.get(k + o) : g; if (h) for (let a = 0; a < g.length; a++) for (let b = o ? 0 : a + 1; b < h.length; b++) push(g[a], h[b]); }
    }
    for (const [a, b] of E) { const dx = X[a] - X[b], dy = Y[a] - Y[b], d = Math.sqrt(dx * dx + dy * dy) || 1, f = d / L; DX[a] -= dx * f; DY[a] -= dy * f; DX[b] += dx * f; DY[b] += dy * f; }
    for (let i = 0; i < n; i++) { DX[i] -= X[i] * .012; DY[i] -= Y[i] * .012; const d = Math.sqrt(DX[i] * DX[i] + DY[i] * DY[i]) || 1, m = Math.min(d, heat); X[i] += DX[i] / d * m; Y[i] += DY[i] / d * m; }
    heat = Math.max(L * .012, heat * (n <= 60 ? .985 : .97));
  }
  // the traffic reads from left to right
  if (at.has(src) && at.has(dst)) {
    const a = at.get(src), b = at.get(dst), w = -Math.atan2(Y[b] - Y[a], X[b] - X[a]), c = Math.cos(w), s = Math.sin(w);
    for (let i = 0; i < n; i++) { const x = X[i] * c - Y[i] * s; Y[i] = X[i] * s + Y[i] * c; X[i] = x; }
  }
  apart(X, Y, n, 112);
  part.forEach((i, k) => out.set(i, [X[k], Y[k]]));
  return out;
}

function apart(X, Y, n, min) {
  for (let pass = 0; pass < 24; pass++) {
    let moved = false; const grid = new Map();
    for (let i = 0; i < n; i++) { const k = Math.floor(X[i] / min) * 100003 + Math.floor(Y[i] / min); const g = grid.get(k); if (g) g.push(i); else grid.set(k, [i]); }
    for (const [k, g] of grid) for (const o of [0, 1, 100002, 100003, 100004]) {
      const h = o ? grid.get(k + o) : g; if (!h) continue;
      for (let a = 0; a < g.length; a++) for (let b = o ? 0 : a + 1; b < h.length; b++) {
        const i = g[a], j = h[b]; let dx = X[i] - X[j], dy = Y[i] - Y[j], d = Math.sqrt(dx * dx + dy * dy);
        if (d >= min) continue;
        if (d < .01) { dx = 1; dy = i % 3 - 1; d = Math.hypot(dx, dy); }
        const m = (min - d) / 2 / d; X[i] += dx * m; Y[i] += dy * m; X[j] -= dx * m; Y[j] -= dy * m; moved = true;
      }
    }
    if (!moved) return;
  }
}

// ------------------------------------------------------------------ one diagram
const live = new WeakMap();  // segment -> its Atlas: moved from one rendering of the thread to the next, never rebuilt
const asked = new Map();     // answers of the server, by network
class Atlas {
  constructor(seg, opt) {
    this.seg = seg; this.opt = opt;
    this.undo = []; this.redo = []; this.tool = "select"; this.sel = null; this.view = null;
    this.traffic = !calm.matches; this.weak = false; this.compare = true; this.talk = !!(seg.statements || seg.touched); this.statements = seg.statements || null;
    this.top = structuredClone(seg.topology); this.sim = seg.simulation && Object.keys(seg.simulation).length ? seg.simulation : null; this.missing = [];
    this.root = document.createElement("div"); this.root.className = "va-box";
    this.root.innerHTML = this.shell();
    this.el = this.root.firstElementChild; this.stage = this.$(".va-stage"); this.svg = this.$(".va-svg"); this.world = this.svg.querySelector(".world");
    this.bind(); this.place(); this.draw(); this.bar();
    if (!this.sim || seg.example) this.compute(); else this.paint();
    this.resize = new ResizeObserver(() => { if (this.stage.clientWidth && (!this.view || this.auto)) this.fit(); });
    this.resize.observe(this.stage);
  }
  $(s) { return this.el.querySelector(s); }
  shell() {
    const b = (k, title, act, cls = "") => `<button class="va-ib ${cls}" data-do="${act}" title="${title}" aria-label="${title}">${ui(k)}</button>`;
    return `<section class="va" data-tool="select" aria-label="Vint Atlas">
      <header class="va-head"><span class="va-brand"><i></i>Vint Atlas <small>AI-Powered Network Visualization &amp; Simulation</small></span><span class="va-title"></span><span class="va-hyp" hidden title="${t("Hypothèse dessinée sur une copie du schéma : ni le réseau réel ni le schéma de départ ne sont modifiés", "A hypothesis drawn on a copy of the diagram: neither the real network nor the initial diagram is changed")}">${t("Simulation sur une copie", "Simulation on a copy")}</span><span class="va-sp"></span>
        <select class="va-proto" aria-label="${t("Protocole", "Protocol")}" title="${t("Protocole", "Protocol")}"><option value="">${t("Sans protocole", "No protocol")}</option>${PROTOCOLS.map(p => `<option>${p}</option>`).join("")}</select>
        ${b("undo", t("Annuler", "Undo"), "undo")}${b("redo", t("Rétablir", "Redo"), "redo")}${b("restore", t("Revenir au synoptique de départ", "Back to the initial diagram"), "restore", "va-hide")}${b("arrange", t("Réorganiser", "Arrange"), "arrange")}${b("clock", t("Versions", "Versions"), "versions", "va-hide")}${b("more", t("Exporter, importer", "Export, import"), "menu")}${b("full", t("Plein écran", "Full screen"), "full")}</header>
      <div class="va-stage pageable"><svg class="va-svg" role="group" tabindex="0"><defs><pattern id="va-grid" width="28" height="28" patternUnits="userSpaceOnUse"><path d="M28 0H0V28" fill="none" stroke="#fff" stroke-opacity=".045"/></pattern></defs>
        <rect class="grid" width="100%" height="100%" fill="url(#va-grid)"/><g class="world"><g class="links"></g><g class="flow"></g><g class="labels"></g><g class="nodes"></g></g></svg>
        <div class="va-rail">${b("select", t("Choisir et déplacer", "Select and move"), "tool:select", "act")}${b("add", t("Ajouter un équipement", "Add a device"), "add")}${b("link", t("Relier deux équipements", "Link two devices"), "tool:link")}${b("cut", t("Simuler une panne", "Simulate a failure"), "tool:cut")}</div>
        <div class="va-zoom">${b("minus", t("Dézoomer", "Zoom out"), "out")}${b("fit", t("Tout voir", "Fit"), "fit")}${b("add", t("Zoomer", "Zoom in"), "in")}</div></div>
      <div class="va-bar"></div><div class="va-res" aria-live="polite"></div><div class="va-leg"></div></section>`;
  }

  // ---------------------------------------------------------------- positions
  place(again) {
    const nodes = this.top.nodes, fixed = nodes.filter(n => n.x != null && n.y != null);
    this.pos = this.pos && !again ? this.pos : new Map();
    if (!fixed.length || again) { this.pos = layout(this.top); return; }
    // moved by hand: every device stays where it is, a new one goes next to what it is linked to
    const pos = new Map(fixed.map(n => [n.id, [n.x, n.y]]));
    for (const n of nodes) {
      if (pos.has(n.id)) continue;
      const by = this.top.links.map(l => l.source === n.id ? l.target : l.target === n.id ? l.source : null).filter(i => pos.has(i)).map(i => pos.get(i));
      pos.set(n.id, this.free(pos, by.length ? [by.reduce((s, p) => s + p[0], 0) / by.length, by.reduce((s, p) => s + p[1], 0) / by.length] : [...pos.values()][0]));
    }
    this.pos = pos;
  }
  free(pos, [x, y]) {
    const all = [...pos.values()], ok = (a, b) => all.every(p => Math.hypot(p[0] - a, p[1] - b) > 118);
    for (let r = GAP * .85; r < 5000; r += 55) for (let k = 0; k < 16; k++) { const a = Math.PI / 2 + (k % 2 ? 1 : -1) * Math.ceil(k / 2) * Math.PI / 8; if (ok(x + Math.cos(a) * r, y + Math.sin(a) * r)) return [x + Math.cos(a) * r, y + Math.sin(a) * r]; }
    return [x + 200, y + 200];
  }

  // ---------------------------------------------------------------- geometry of the links
  bends() {
    // parallel links side by side; a link that would cross another device goes around it
    const groups = new Map(), P = this.pos; this.bend = new Array(this.top.links.length).fill(0);
    this.top.links.forEach((l, i) => { const k = l.source < l.target ? l.source + "\u0000" + l.target : l.target + "\u0000" + l.source; (groups.get(k) || groups.set(k, []).get(k)).push(i); });
    for (const g of groups.values()) if (g.length > 1) g.forEach((i, k) => this.bend[i] = (k - (g.length - 1) / 2) * 38);
    if (this.top.nodes.length > BIG) return;
    this.top.links.forEach((l, i) => {
      if (this.bend[i]) return;
      const a = P.get(l.source), b = P.get(l.target), dx = b[0] - a[0], dy = b[1] - a[1], len = Math.hypot(dx, dy) || 1, sign = l.source < l.target ? 1 : -1;
      for (const [id, p] of P) {
        if (id === l.source || id === l.target) continue;
        const u = ((p[0] - a[0]) * dx + (p[1] - a[1]) * dy) / (len * len); if (u <= .04 || u >= .96) continue;
        const side = ((p[0] - a[0]) * -dy + (p[1] - a[1]) * dx) / len;
        if (Math.abs(side) < 46) { const up = -dx / len * (side > 0 ? 1 : -1); this.bend[i] = (Math.abs(side) < 2 && up > 0 ? 1 : side > 0 ? -1 : 1) * 84 * sign; return; }
      }
      if (l.kind === "tunnel") this.bend[i] = 34 * sign;
    });
  }
  geom(i) {
    const l = this.top.links[i], a = this.pos.get(l.source), b = this.pos.get(l.target), sign = l.source < l.target ? 1 : -1, o = this.bend[i] * 2 * sign;
    const dx = b[0] - a[0], dy = b[1] - a[1], len = Math.hypot(dx, dy) || 1, c = [(a[0] + b[0]) / 2 - dy / len * o, (a[1] + b[1]) / 2 + dx / len * o];
    const trim = (p, q) => { const x = q[0] - p[0], y = q[1] - p[1], d = Math.hypot(x, y) || 1, m = Math.min(29 / Math.max(Math.abs(x / d), Math.abs(y / d)), 36, d * .4); return [p[0] + x / d * m, p[1] + y / d * m]; };
    const s = trim(a, o ? c : b), e = trim(b, o ? c : a);
    return {s, e, c: o ? c : [(s[0] + e[0]) / 2, (s[1] + e[1]) / 2], curved: !!o};
  }
  static at(g, u) { const v = 1 - u; return [v * v * g.s[0] + 2 * v * u * g.c[0] + u * u * g.e[0], v * v * g.s[1] + 2 * v * u * g.c[1] + u * u * g.e[1]]; }
  static d(g, back) { const [s, e] = back ? [g.e, g.s] : [g.s, g.e], f = p => p[0].toFixed(1) + " " + p[1].toFixed(1); return `M${f(s)}${g.curved ? `Q${f(g.c)} ${f(e)}` : `L${f(e)}`}`; }

  // ---------------------------------------------------------------- drawing
  label(l) { return l.issue && l.status === "down" ? "" : l.cost != null ? String(l.cost) : l.latency_ms != null ? `${l.latency_ms} ms` : ""; }  // a setting error: the red line, its mark and the legend say it; its reason is in the link's properties
  draw() {
    this.bends(); this.spots();
    this.world.querySelector(".links").innerHTML = this.top.links.map((l, i) => this.linkHTML(l, i)).join("");
    this.world.querySelector(".nodes").innerHTML = this.top.nodes.map(n => this.nodeHTML(n)).join("");
    this.world.querySelector(".labels").innerHTML = this.top.links.map((l, i) => this.marksHTML(l, i)).join("");
    this.lk = [...this.world.querySelectorAll(".links > .va-l")]; this.lb = [...this.world.querySelectorAll(".labels > .va-l")]; this.nd = new Map([...this.world.querySelectorAll(".va-n")].map((e, i) => [this.top.nodes[i].id, e]));
    this.by = new Map(this.top.nodes.map(n => [n.id, []])); this.top.links.forEach((l, i) => { this.by.get(l.source).push(i); this.by.get(l.target).push(i); });
    if (!this.view || this.auto) this.fit();
    this.$(".va-title").textContent = this.top.title || "";
    const base = this.seg.hypothesis && this.seg.base, hyp = this.$(".va-hyp");
    hyp.hidden = !base;
    this.added = {nodes: new Set(), links: new Set()};
    if (base) {
      const had = new Set((base.nodes || []).map(n => n.id)), pair = l => [l.source, l.target].sort().join("\u0000"), hadL = new Set((base.links || []).map(pair));
      for (const n of this.top.nodes) if (!had.has(n.id)) this.added.nodes.add(n.id);
      this.top.links.forEach((l, i) => { if (!hadL.has(pair(l))) this.added.links.add(i); });
    }
    this.$(".va-proto").value = this.top.protocol || "";
  }
  nodeHTML(n) {
    const [x, y] = this.pos.get(n.id), label = n.label || n.id, short = label.length > 18 ? label.slice(0, 17) + "…" : label;
    return `<g class="va-n" data-n="${esc(n.id)}" transform="translate(${x.toFixed(1)} ${y.toFixed(1)})"${this.top.nodes.length <= BIG ? ` tabindex="0" role="button" aria-label="${esc(name(n.type))} ${esc(label)}"` : ""}>
      <rect class="halo" x="-32" y="-32" width="64" height="64" rx="18"/><rect class="tile" x="-27" y="-27" width="54" height="54" rx="14"/><g class="ic" transform="translate(-20 -20) scale(1.25)">${(TYPES[n.type] || TYPES.router)[1]}</g>
      <text class="nm" y="43">${esc(short)}</text>${short.toLowerCase() === name(n.type).toLowerCase() ? "" : `<text class="ty" y="56">${esc(name(n.type))}</text>`}${(n.props || {}).ip ? `<text class="ip" y="${short.toLowerCase() === name(n.type).toLowerCase() ? 56 : 69}">${esc(n.props.ip)}</text>` : ""}
      <g class="bad va-bad" transform="translate(25 -25)"><circle r="9"/><path d="M-3.3 -3.3l6.6 6.6M3.3 -3.3l-6.6 6.6"/></g><g class="warn va-warn" transform="translate(-25 -25)"><path d="M0 -10L10.5 8H-10.5z"/><text y="5.5">!</text></g>
      <g class="end s" transform="translate(0 -38)"><rect x="-26" y="-8" width="52" height="15" rx="7.5"/><text y="3">${t("DÉPART", "FROM")}</text></g><g class="end d" transform="translate(0 -38)"><rect x="-27" y="-8" width="54" height="15" rx="7.5"/><text y="3">${t("ARRIVÉE", "TO")}</text></g></g>`;
  }
  linkHTML(l, i) {
    const d = Atlas.d(this.geom(i)), text = this.label(l);
    return `<g class="va-l" data-l="${i}"${this.top.nodes.length <= BIG ? ` tabindex="0" role="button" aria-label="${t("Lien", "Link")} ${esc(l.source)}-${esc(l.target)}${text ? `, ${esc(text)}` : ""}"` : ""}><path class="under" d="${d}"/><path class="hit" d="${d}"/><path class="line" d="${d}"/></g>`;
  }
  marksHTML(l, i) {
    const g = this.geom(i), m = Atlas.at(g, this.spot[i]), text = this.label(l), w = text.length * 7.2 + 14, q = Atlas.at(g, this.spot[i] > .5 ? .3 : .7);
    return `<g class="va-l" data-l="${i}"><path class="chev"/>
      ${text ? `<g class="lab" transform="translate(${m[0].toFixed(1)} ${m[1].toFixed(1)})"><rect x="${-w / 2}" y="-11" width="${w}" height="22" rx="7"/><text y="4.3">${esc(text)}</text></g>` : ""}
      <g class="bad va-bad" transform="translate(${q[0].toFixed(1)} ${q[1].toFixed(1)})"><circle r="8.5"/><path d="M-3 -3l6 6M3 -3l-6 6"/></g><g class="warn va-warn" transform="translate(${q[0].toFixed(1)} ${q[1].toFixed(1)})"><path d="M0 -10L10.5 8H-10.5z"/><text y="5.5">!</text></g></g>`;
  }
  spots() {
    // where each label sits on its link: the first place that covers neither a device nor another label
    const taken = [], small = this.top.nodes.length <= BIG && this.top.links.length <= 400;
    if (small) for (const [x, y] of this.pos.values()) taken.push([x - 44, y - 34, x + 44, y + 60]);
    this.spot = this.top.links.map((l, i) => {
      const text = this.label(l); if (!text || !small) return .5;
      const g = this.geom(i), w = text.length * 3.6 + 9, box = u => { const [x, y] = Atlas.at(g, u); return [x - w, y - 12, x + w, y + 12]; };
      const free = b => !taken.some(o => o[0] < b[2] && b[0] < o[2] && o[1] < b[3] && b[1] < o[3]);
      const u = [.5, .42, .58, .34, .66, .26, .74, .2, .8].find(x => free(box(x))) ?? .5;
      taken.push(box(u)); return u;
    });
  }
  redraw(ids) {  // only the devices that moved, and their links
    const touched = new Set();
    for (const id of ids) { const [x, y] = this.pos.get(id); this.nd.get(id).setAttribute("transform", `translate(${x.toFixed(1)} ${y.toFixed(1)})`); for (const i of this.by.get(id)) touched.add(i); }
    for (const i of touched) this.reshape(i);
    if (this.traffic) this.flow();
  }
  reshape(i) {
    const e = this.lk[i], g = this.geom(i), d = Atlas.d(g), move = (s, u) => { const x = this.lb[i].querySelector(s); if (x) { const p = Atlas.at(g, u); x.setAttribute("transform", `translate(${p[0].toFixed(1)} ${p[1].toFixed(1)})`); } };
    for (const s of [".under", ".hit", ".line"]) e.querySelector(s).setAttribute("d", d);
    move(".lab", this.spot[i]); const q = this.spot[i] > .5 ? .3 : .7; move(".bad", q); move(".warn", q);
    if (this.onto && this.onto.has(i)) this.chevrons(i, this.onto.get(i));
  }
  chevrons(i, back) {
    const g = this.geom(i); let d = "";
    for (const u of Math.abs(this.spot[i] - .5) < .1 ? [.24, .8] : [.5]) {
      const v = back ? 1 - u : u, p = Atlas.at(g, v), q = Atlas.at(g, v + (back ? -.02 : .02)), a = Math.atan2(q[1] - p[1], q[0] - p[0]), pt = (r, w) => `${(p[0] + Math.cos(a + w) * r).toFixed(1)} ${(p[1] + Math.sin(a + w) * r).toFixed(1)}`;
      d += `M${pt(9, 0)}L${pt(8, 2.25)}L${pt(8, -2.25)}Z`;
    }
    this.lb[i].querySelector(".chev").setAttribute("d", d);
  }

  // ---------------------------------------------------------------- what the calculation says, shown on the drawing
  hops(best) {  // the links of the kept paths: {index: travelled backwards}
    const on = new Map(); if (!best) return on;
    const hop = best.metric === "hops", dead = new Set((this.sim || {}).dead || []), pick = new Map();
    this.top.links.forEach((l, i) => { if (l.status === "down" || dead.has(i) && best === this.sim.best) return; const w = hop ? 1 : l.cost; if (w == null) return; const k = [l.source, l.target].sort().join("\u0000"); if (!pick.has(k) || w < pick.get(k)[0]) pick.set(k, [w, i]); });
    if (best !== this.sim.best) this.top.links.forEach((l, i) => { const w = hop ? 1 : l.cost; if (w == null) return; const k = [l.source, l.target].sort().join("\u0000"); if (!pick.has(k) || w < pick.get(k)[0]) pick.set(k, [w, i]); });
    for (const p of best.paths || []) for (let k = 1; k < p.length; k++) { const x = pick.get([p[k - 1], p[k]].sort().join("\u0000")); if (x) on.set(x[1], this.top.links[x[1]].source !== p[k - 1]); }
    return on;
  }
  paint() {
    const s = this.sim || {}, best = s.best, a = s.analysis || {}, on = this.onto = this.hops(best), was = this.compare && s.before ? this.hops(s.before) : new Map(), dead = new Set(s.dead || []);
    const onNodes = new Set((best && best.paths || []).flat()), weakN = new Set(this.weak ? a.weak_nodes : []), weakL = new Set((this.weak ? a.weak_links || [] : []).map(x => [...x].sort().join("\u0000")));
    const path = this.top.path || {}, set = (e, c) => { if (e.getAttribute("class") !== c) e.setAttribute("class", c); };
    this.top.links.forEach((l, i) => {
      const c = "va-l" + (l.kind === "tunnel" ? " tunnel" : "") + (l.status === "down" ? " down" + (l.issue ? " err" : "") : on.has(i) ? " on" : dead.has(i) ? " dead" : was.has(i) ? " was" : "") + (weakL.has([l.source, l.target].sort().join("\u0000")) ? " weak" : "") + (this.added && this.added.links.has(i) ? " hyp" : "") + (this.sel && this.sel.l === i ? " sel" : "");
      set(this.lk[i], c); set(this.lb[i], c);
      if (on.has(i)) this.chevrons(i, on.get(i));
    });
    for (const n of this.top.nodes) set(this.nd.get(n.id), "va-n" + (n.status === "down" ? " down" : onNodes.has(n.id) ? " on" : "") + (weakN.has(n.id) ? " weak" : "") + (this.added && this.added.nodes.has(n.id) ? " hyp" : "") + (path.source === n.id ? " src" : "") + (path.target === n.id ? " dst" : "") + (this.sel && this.sel.n === n.id ? " sel" : ""));
    this.flow(); this.result(); this.bar(); this.legend();
    const c = this.top.nodes.length; this.svg.setAttribute("aria-label", t(`Synoptique : ${c} équipements, ${this.top.links.length} liens.`, `Diagram: ${c} devices, ${this.top.links.length} links.`) + (best && best.paths && best.paths[0] ? ` ${t("Chemin", "Path")} : ${best.paths[0].join(", ")}` : ""));
  }
  flow() {
    const g = this.world.querySelector(".flow"), best = this.sim && this.sim.best;
    if (!this.traffic || calm.matches || !best || !(best.paths || []).length) { if (g.firstChild) g.innerHTML = ""; return; }
    let html = "";
    for (const p of best.paths.slice(0, 3)) {
      let d = "", len = 0;
      for (let k = 1; k < p.length; k++) {
        const i = [...this.onto.keys()].find(x => { const l = this.top.links[x]; return l.source === p[k - 1] && l.target === p[k] || l.target === p[k - 1] && l.source === p[k]; }); if (i === undefined) return;
        const l = this.top.links[i], back = l.source !== p[k - 1], s = Atlas.d(this.geom(i), back), a = this.pos.get(p[k - 1]), b = this.pos.get(p[k]);
        d += k === 1 ? s : s.replace("M", "L"); len += Math.hypot(a[0] - b[0], a[1] - b[1]);
      }
      const dur = Math.min(9, Math.max(1.8, len / 170));
      for (let k = 0; k < 3; k++) html += `<circle class="va-pk" r="4.5"><animateMotion dur="${dur.toFixed(2)}s" begin="${(-dur * k / 3).toFixed(2)}s" repeatCount="indefinite" path="${d}"/></circle>`;
    }
    g.innerHTML = html;
  }
  result() {
    const s = this.sim || {}, b = s.best, was = s.before, p = this.top.path || {}, box = this.$(".va-res"), unit = x => x.metric === "hops" ? `${x.cost} ${x.cost > 1 ? t("sauts", "hops") : t("saut", "hop")}` : `${t("coût", "cost")} ${x.cost}`;
    const line = x => x.cost == null ? `<b class="x">${t(`${esc(x.target)} injoignable depuis ${esc(x.source)}`, `${esc(x.target)} unreachable from ${esc(x.source)}`)}</b>` : x.paths.slice(0, 3).map(q => `<b class="p">${q.map(esc).join(" → ")}</b>`).join(`<span>${t("à égalité avec", "tied with")}</span>`) + `<span>${unit(x)}</span>`;
    let html = "";
    if (this.error) html += `<div class="va-err">${esc(this.error)}</div>`;
    else if (b && was && this.compare) html += `<div class="va-cmp"><div><small>${this.top.links.some(l => l.status === "down" && !l.issue) || this.top.nodes.some(n => n.status === "down") ? t("Avant la panne", "Before the failure") : t("Une fois la configuration corrigée", "Once the settings are fixed")}</small><div class="va-path">${line(was)}</div></div><div class="n${b.cost == null ? " bad" : ""}"><small>${t("Maintenant", "Now")}${b.cost != null && was.cost != null && b.cost !== was.cost ? ` (${b.cost > was.cost ? "+" : "−"}${Math.abs(b.cost - was.cost)})` : ""}</small><div class="va-path">${line(b)}</div></div></div>`;
    else if (b) html += `<div class="va-path">${line(b)}</div>`;
    if (!this.error && b && b.cost != null && (s.others || []).length && this.talk) html += `<div class="va-path"><span>${t("Autres chemins :", "Other paths:")} ${s.others.map(o => `${o.path.map(esc).join(" → ")} (${o.cost})`).join(" ; ")}</span></div>`;
    if (this.talk && this.statements && !this.error) html += `<ul class="va-say">${this.statements.map(x => { const o = ORIGIN[x.origin] || ORIGIN.INFERRED; return `<li><em class="${o[1]}"${x.basis ? ` title="${esc(x.basis)}"` : ""}>${o[0]}</em><span>${rich(x.text)}</span></li>`; }).join("")}</ul>`;
    box.innerHTML = html; box.style.paddingBottom = html ? "" : "0";
  }
  bar() {
    const p = this.top.path || {}, few = this.top.nodes.length <= 300, opt = v => `<option value="">—</option>` + this.top.nodes.map(n => `<option value="${esc(n.id)}"${n.id === v ? " selected" : ""}>${esc(n.label || n.id)}</option>`).join("");
    const key = JSON.stringify([p, this.top.nodes.map(n => [n.id, n.label]), this.traffic, this.weak, this.compare, this.talk, !!(this.sim || {}).before]);
    if (key === this.barKey) { this.buttons(); return; }
    this.barKey = key;
    const tg = (k, c, label, title) => `<button class="va-tg ${c}${this[k] ? " on" : ""}" data-tg="${k}" aria-pressed="${!!this[k]}" title="${title}">${label}</button>`;
    this.$(".va-bar").innerHTML = (few ? `<span>${t("De", "From")}</span><select data-end="source" aria-label="${t("Départ", "Source")}">${opt(p.source)}</select><span>${t("vers", "to")}</span><select data-end="target" aria-label="${t("Arrivée", "Destination")}">${opt(p.target)}</select>` : "") + `<span class="va-sp"></span>`
      + tg("traffic", "b", t("Trafic", "Traffic"), t("Montrer le trafic simulé sur le chemin", "Show the simulated traffic on the path")) + tg("weak", "o", t("Redondance", "Redundancy"), t("Montrer les points uniques de défaillance", "Show the single points of failure"))
      + ((this.sim || {}).before ? tg("compare", "g", t("Avant / après", "Before / after"), t("Comparer avec la situation avant la panne", "Compare with the situation before the failure")) : "") + tg("talk", "g", t("Explications", "Explanations"), t("Détailler le calcul et l'origine de chaque affirmation", "Detail the calculation and where each statement comes from"));
    this.buttons();
  }
  buttons() {
    const off = (k, v) => { const b = this.el.querySelector(`[data-do="${k}"]`); if (b) b.disabled = v; };
    off("undo", !this.undo.length); off("redo", !this.redo.length); off("restore", !this.seg.initial); off("versions", !(this.seg.versions || []).length);
  }
  legend() {
    const s = this.sim || {}, L = (c, dash, w, text, dbl) => `<span><svg viewBox="0 0 26 8"><path d="M1 4h24" fill="none" stroke="${c}" stroke-width="${w}"${dash ? ` stroke-dasharray="${dash}"` : ""}/>${dbl || ""}</svg>${text}</span>`, x = [];
    const down = this.top.links.some(l => l.status === "down" && !l.issue) || this.top.nodes.some(n => n.status === "down"), err = this.top.links.some(l => l.status === "down" && l.issue);
    if (s.best && s.best.cost != null) x.push(L("#35d07f", "", 4, t("chemin choisi", "chosen path")));
    if (this.top.links.length) x.push(L("#667085", "", 2, t("disponible", "available")));
    if (err) x.push(L("#ff4752", "", 3.2, t("erreur de configuration", "configuration error")));
    if (down) x.push(L("#ff4752", "5 3", 2.6, t("en panne", "failed")));
    if (this.compare && s.before) x.push(L("#35d07f", "1 5", 3, t("chemin d'avant", "former path")));
    if (this.weak) x.push(L("#ffb020", "", 3, t("sans secours", "no backup")));
    if (this.top.links.some(l => l.kind === "tunnel")) x.push(L("#a78bfa", "6 3 1 3", 2, t("tunnel", "tunnel")));
    if (this.added && (this.added.nodes.size || this.added.links.size)) x.push(L("#527DFF", "2 4", 2, t("ajouté par l'hypothèse", "added by the hypothesis")));
    if (this.traffic && !calm.matches && s.best && s.best.cost != null) x.push(`<span><svg viewBox="0 0 26 8"><circle cx="13" cy="4" r="3.5" fill="#4da3ff"/></svg>${t("trafic simulé", "simulated traffic")}</span>`);
    this.legendItems = x; this.$(".va-leg").innerHTML = x.join("");
  }

  // ---------------------------------------------------------------- view
  box() { let l = Infinity, r = -Infinity, u = Infinity, d = -Infinity; for (const [x, y] of this.pos.values()) { l = Math.min(l, x); r = Math.max(r, x); u = Math.min(u, y); d = Math.max(d, y); } if (l === Infinity) l = r = u = d = 0; if (this.bend) this.top.links.forEach((q, i) => { if (this.bend[i]) { const p = Atlas.at(this.geom(i), .5); l = Math.min(l, p[0]); r = Math.max(r, p[0]); u = Math.min(u, p[1]); d = Math.max(d, p[1]); } }); return [l - 52, u - 56, r + 52, d + 68]; }
  fit() {
    // the largest view in which no device is under the buttons: with the whole frame, else with a margin on the side they take
    const w = this.stage.clientWidth || 700, h = this.stage.clientHeight || 390, [l, u, r, d] = this.box(), side = w > 520 ? 52 : 40;
    const covers = [".va-rail", ".va-zoom"].map(s => { const e = this.$(s); return [e.offsetLeft, e.offsetTop, e.offsetLeft + e.offsetWidth, e.offsetTop + e.offsetHeight]; });
    let best = null;
    for (const [a, b, c, e] of [[side, 10, side, 10], [side, 10, side, 54], [side, 10, 112, 10], [62, 10, 112, 10], [62, 10, 62, 54]]) {
      const k = Math.min(1.25, (w - a - c) / (r - l), (h - b - e) / (d - u)), v = {k, x: a + (w - a - c) / 2 - (l + r) / 2 * k, y: b + (h - b - e) / 2 - (u + d) / 2 * k};
      const hidden = [...this.pos.values()].some(([x, y]) => covers.some(q => x * k + v.x + 34 * k > q[0] && x * k + v.x - 34 * k < q[2] && y * k + v.y + 58 * k > q[1] && y * k + v.y - 34 * k < q[3]));
      if (!hidden && (!best || k > best.k + .001)) best = v; else if (!best && e === 54 && a === 62) best = v;
    }
    this.view = best; this.auto = true; this.look();
  }
  look() {
    const {k, x, y} = this.view; this.world.setAttribute("transform", `translate(${x.toFixed(1)} ${y.toFixed(1)}) scale(${k.toFixed(4)})`);
    const g = this.svg.querySelector("#va-grid"); g.setAttribute("patternTransform", `translate(${x.toFixed(1)} ${y.toFixed(1)}) scale(${(k < .4 ? k * 4 : k).toFixed(3)})`);
    this.svg.classList.toggle("far", k < .5); this.svg.classList.toggle("vfar", k < .24);
  }
  zoom(f, cx = this.stage.clientWidth / 2, cy = this.stage.clientHeight / 2) { const v = this.view, k = Math.min(4, Math.max(.03, v.k * f)); v.x = cx - (cx - v.x) * k / v.k; v.y = cy - (cy - v.y) * k / v.k; v.k = k; this.auto = false; this.look(); }
  toWorld(e) { const r = this.stage.getBoundingClientRect(), v = this.view; return [(e.clientX - r.left - v.x) / v.k, (e.clientY - r.top - v.y) / v.k]; }

  // ---------------------------------------------------------------- changes
  clean(at = this.top) { const d = structuredClone(at); if (!this.seg.pinned) d.nodes.forEach(n => { delete n.x; delete n.y; }); return d; }
  change(label, f, {move = false} = {}) {
    const before = JSON.stringify({top: this.clean(), pinned: !!this.seg.pinned});
    if (!this.seg.initial) this.seg.initial = JSON.parse(before).top;
    f(this.top);
    this.undo.push([before, label]); this.redo = [];
    let size = 0; for (let i = this.undo.length - 1; i >= 0; i--) { size += this.undo[i][0].length; if (size > MAX_UNDO_CHARS || this.undo.length - i > MAX_UNDO) { this.undo.splice(0, i + 1); break; } }
    this.after(label, move);
  }
  after(label, move) {
    if (!move) { this.place(); this.draw(); this.paint(); this.talk = true; }
    this.keep(label);
    if (!move) this.compute(); else this.buttons();
  }
  keep(label) {
    const s = this.seg; s.topology = this.clean(); s.touched = Date.now();
    if (label && this.top.nodes.length <= BIG) { (s.versions = s.versions || []).push({t: Date.now(), label, topology: structuredClone(s.topology)}); if (s.versions.length > MAX_VERSIONS) s.versions.shift(); }
    clearTimeout(this.timer); this.timer = setTimeout(() => this.opt.onChange(s), 250);
  }
  back(from, to) {
    const x = from.pop(); if (!x) return;
    to.push([JSON.stringify({top: this.clean(), pinned: !!this.seg.pinned}), x[1]]);
    const d = JSON.parse(x[0]); this.seg.pinned = d.pinned; this.load(d.top, null);
  }
  load(top, label) { this.top = structuredClone(top); this.sel = null; this.closePop(); this.pos = null; this.place(); this.draw(); this.paint(); this.talk = true; this.keep(label); this.compute(); }
  async compute() {
    const body = {topology: this.clean(), lang: this.opt.lang()}, key = JSON.stringify([body.topology.protocol, body.topology.path, body.topology.nodes.map(n => [n.id, n.status]), body.topology.links, body.lang]), turn = this.turn = (this.turn || 0) + 1;
    let r = asked.get(key);
    if (!r) {
      this.el.classList.add("va-wait");
      try {
        const res = await fetch("api/topology", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
        r = await res.json();
        if (r.ok && key.length < 2e5) { asked.set(key, r); if (asked.size > 60) asked.delete(asked.keys().next().value); }
      } catch (e) { r = {ok: false, error: t("Calcul impossible : le serveur Vint ne répond pas. Le dessin reste modifiable.", "Cannot compute: the Vint server is not answering. The drawing can still be edited.")}; }
      if (turn !== this.turn) return;  // changed again meanwhile
      this.el.classList.remove("va-wait");
    }
    this.error = r.ok ? null : r.error; this.sim = r.ok ? r.simulation : null; this.missing = r.missing || [];
    this.statements = r.ok ? (this.seg.example && this.seg.note ? [this.seg.note, ...r.statements] : r.statements) : null;
    this.seg.simulation = this.sim || {};
    this.paint(); this.opt.onChange(this.seg); if (this.sel && this.$(".va-pop.props")) this.props();
  }

  // ---------------------------------------------------------------- actions
  toggleLink(i) { const l = this.top.links[i], up = l.status === "down"; this.change(`${l.source}-${l.target} ${up ? t("rétabli", "restored") : t("coupé", "failed")}`, () => { l.status = up ? "up" : "down"; if (up) delete l.issue; }); }
  toggleNode(id) { const n = this.top.nodes.find(x => x.id === id), up = n.status === "down"; this.change(`${id} ${up ? t("rétabli", "restored") : t("en panne", "failed")}`, () => { if (up) delete n.status; else n.status = "down"; }); }
  remove() {
    const s = this.sel; if (!s) return; this.sel = null; this.closePop();
    if (s.n != null) this.change(`${s.n} ${t("supprimé", "removed")}`, d => { d.nodes = d.nodes.filter(n => n.id !== s.n); d.links = d.links.filter(l => l.source !== s.n && l.target !== s.n); if (d.path) { if (d.path.source === s.n) d.path.source = null; if (d.path.target === s.n) d.path.target = null; } this.pos.delete(s.n); });
    else { const l = this.top.links[s.l]; this.change(`${t("lien", "link")} ${l.source}-${l.target} ${t("supprimé", "removed")}`, d => { d.links.splice(s.l, 1); }); }
  }
  addNode(type) {
    const ids = new Set(this.top.nodes.map(n => n.id.toLowerCase())), letters = type === "router" && this.top.nodes.filter(n => n.type === "router").every(n => /^[A-Z]$/.test(n.id));
    let id = letters ? [..."ABCDEFGHIJKLMNOPQRSTUVWXYZ"].find(c => !ids.has(c.toLowerCase())) : null; const base = PREFIX[type];
    if (!id && ["internet", "cloud"].includes(type) && !ids.has(base.toLowerCase())) id = base;
    for (let k = 1; !id; k++) if (!ids.has((base + k).toLowerCase())) id = base + k;
    const to = this.sel && this.sel.n; this.closePop();
    this.change(`${id} ${t("ajouté", "added")}`, d => {
      const n = {id, type, label: id}; if (this.seg.pinned) { const c = to ? this.pos.get(to) : this.toWorldCentre(), p = this.free(this.pos, c); n.x = Math.round(p[0]); n.y = Math.round(p[1]); }
      d.nodes.push(n); if (to) d.links.push({source: to, target: id, status: "up"});
    });
    this.select({n: id});
  }
  toWorldCentre() { const v = this.view; return [(this.stage.clientWidth / 2 - v.x) / v.k, (this.stage.clientHeight / 2 - v.y) / v.k]; }
  pick(id) {  // the link tool: a first device, then a second
    if (!this.first || this.first === id) { this.first = id; this.sel = {n: id}; this.paint(); this.note(t(`Relier ${id} à… (clique sur un autre équipement)`, `Link ${id} to… (click another device)`)); return; }
    const a = this.first; this.first = null; this.note(null);
    this.change(`${t("lien", "link")} ${a}-${id} ${t("ajouté", "added")}`, d => d.links.push({source: a, target: id, status: "up"}));
    this.setTool("select"); this.select({l: this.top.links.length - 1}); const c = this.$('.va-pop [name=cost]'); if (c) c.focus();
  }
  rename(old, next) {
    next = next.trim().slice(0, 60); if (!next || next === old) return; if (this.top.nodes.some(n => n.id !== old && n.id.toLowerCase() === next.toLowerCase())) return this.note(t("Ce nom est déjà pris.", "This name is taken."), 2200);
    const p = this.pos.get(old); this.pos.delete(old); this.pos.set(next, p); this.sel = {n: next};
    this.change(`${old} → ${next}`, d => { const n = d.nodes.find(x => x.id === old); n.id = n.label = next; d.links.forEach(l => { if (l.source === old) l.source = next; if (l.target === old) l.target = next; }); if (d.path) for (const k of ["source", "target"]) if (d.path[k] === old) d.path[k] = next; });
  }
  select(s) { this.sel = s; this.paint(); if (s) this.props(); else this.closePop(); }
  setTool(k) { this.tool = k; this.first = null; this.el.dataset.tool = k; this.el.querySelectorAll('[data-do^="tool:"]').forEach(b => b.classList.toggle("act", b.dataset.do === "tool:" + k)); this.note(k === "cut" ? t("Clique sur un lien ou un équipement pour simuler sa panne", "Click a link or a device to simulate its failure") : k === "link" ? t("Clique sur deux équipements pour les relier", "Click two devices to link them") : null, 4500); }
  note(text, ms) { let n = this.$(".va-note"); if (!text) { if (n) n.remove(); return; } if (!n) { n = document.createElement("div"); n.className = "va-note"; this.stage.appendChild(n); } n.textContent = text; clearTimeout(this.noteT); if (ms) this.noteT = setTimeout(() => this.note(null), ms); }
  arrange() {
    const from = new Map(this.pos);
    this.change(t("Réorganisé", "Arranged"), () => { this.seg.pinned = false; this.top.nodes.forEach(n => { delete n.x; delete n.y; }); this.place(true); }, {move: true});
    const to = this.pos; this.bends(); this.spots(); this.auto = true;
    if (calm.matches || this.top.nodes.length > BIG) { this.draw(); this.paint(); return; }
    const t0 = performance.now(), step = now => { const u = Math.min(1, (now - t0) / 320), e = 1 - (1 - u) ** 3; this.pos = new Map([...to].map(([i, p]) => { const q = from.get(i) || p; return [i, [q[0] + (p[0] - q[0]) * e, q[1] + (p[1] - q[1]) * e]]; })); if (u < 1) { this.redraw(this.pos.keys()); requestAnimationFrame(step); } else { this.pos = to; this.draw(); this.paint(); } };
    requestAnimationFrame(step);
  }

  // ---------------------------------------------------------------- panels
  closePop() { const p = this.$(".va-pop"); if (p) p.remove(); }
  pop(cls, html, where) { this.closePop(); const p = document.createElement("div"); p.className = "va-pop " + cls; p.style.cssText = where; p.innerHTML = html; this.stage.appendChild(p); return p; }
  props() {
    const s = this.sel, a = (this.sim || {}).analysis || {}, x = `<button class="va-ib" data-do="closepop" aria-label="${t("Fermer", "Close")}">${ui("close")}</button>`; let html;
    if (s.n != null) {
      const n = this.top.nodes.find(v => v.id === s.n); if (!n) return this.closePop(); const k = this.by.get(n.id).length;
      html = `<h4>${icon(n.type, 22)}${esc(n.label || n.id)}${x}</h4><label>${t("Nom", "Name")}<input name="name" value="${esc(n.label || n.id)}" maxlength="60"></label><label>${t("Type", "Type")}<select name="type">${Object.keys(TYPES).map(q => `<option value="${q}"${q === n.type ? " selected" : ""}>${esc(name(q))}</option>`).join("")}</select></label>
        <div class="va-info">${k} ${k > 1 ? t("liens", "links") : t("lien", "link")}${(a.weak_nodes || []).includes(n.id) ? ` · ${t("point unique de défaillance", "single point of failure")}` : ""}${n.status === "down" ? ` · ${t("en panne (simulé)", "failed (simulated)")}` : ""}</div>
        <div class="va-row"><button class="va-btn" data-do="cutsel">${n.status === "down" ? t("Rétablir", "Restore") : t("Mettre en panne", "Fail")}</button><button class="va-btn red" data-do="remove">${t("Supprimer", "Remove")}</button></div>`;
    } else {
      const l = this.top.links[s.l]; if (!l) return this.closePop(); const weak = (a.weak_links || []).some(w => w.includes(l.source) && w.includes(l.target));
      html = `<h4>${esc(l.source)} – ${esc(l.target)}${x}</h4><label>${t("Coût", "Cost")}<input name="cost" type="number" min="0" max="4294967295" step="1" value="${l.cost ?? ""}"></label><label>${t("Latence (ms)", "Latency (ms)")}<input name="latency_ms" type="number" min="0" step="any" value="${l.latency_ms ?? ""}"></label>
        <label>${t("Nature", "Kind")}<select name="kind"><option value="physical">${t("physique", "physical")}</option><option value="tunnel"${l.kind === "tunnel" ? " selected" : ""}>tunnel</option></select></label>
        <div class="va-info">${l.status === "down" && l.issue ? `${t("Erreur de configuration", "Configuration error")} : ${esc(l.issue)}` : l.status === "down" ? t("Coupé (simulé)", "Failed (simulated)") : ((this.sim || {}).dead || []).includes(s.l) ? t("Ne passe plus : ce qui le porte est en panne", "Not working: what carries it has failed") : this.onto && this.onto.has(s.l) ? t("Sur le chemin choisi", "On the chosen path") : t("Disponible", "Available")}${weak ? ` · ${t("sans secours", "no backup")}` : ""}</div>
        <div class="va-row"><button class="va-btn" data-do="cutsel">${l.status === "down" ? t("Rétablir", "Restore") : t("Couper", "Fail")}</button><button class="va-btn red" data-do="remove">${t("Supprimer", "Remove")}</button></div>`;
    }
    this.pop("props", html, "right:10px;top:10px");
  }
  menu(at) {
    const items = [["png", "PNG", t("haute définition", "high resolution")], ["svg", "SVG", t("vectoriel", "vector")], ["pdf", "PDF", ""], ["json", "JSON", t("réimportable", "can be imported")], ["copy", t("Copier l'image", "Copy the image"), ""], ["-"], ["import", t("Importer un JSON", "Import a JSON file"), ""]];
    this.pop("va-list", items.map(i => i[0] === "-" ? "<hr>" : `<button data-do="${i[0]}">${i[1]}<small>${i[2]}</small></button>`).join(""), "right:10px;top:10px");
  }
  versions() {
    const v = (this.seg.versions || []).map((x, i) => `<button data-v="${i}">${esc(x.label)}<small>${new Date(x.t).toLocaleTimeString(FR ? "fr" : "en", {hour: "2-digit", minute: "2-digit"})}</small></button>`).reverse().join("");
    this.pop("va-list", `<h4>${t("Versions", "Versions")}</h4>${v}<button data-v="-1">${t("Départ", "Start")}</button>`, "right:10px;top:10px");
  }

  // ---------------------------------------------------------------- export
  file(name, blob) { const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 4000); }
  base() { return (this.top.title || "vint-atlas").normalize("NFD").replace(/[^\w-]+/g, "-").toLowerCase().slice(0, 50) || "vint-atlas"; }
  svgText() {
    let [l, u, r, d] = this.box(); u -= 46; d += 34; const w = r - l, h = d - u, best = (this.sim || {}).best, world = this.world.cloneNode(true); world.removeAttribute("transform"); world.querySelector(".flow").innerHTML = "";
    world.querySelectorAll(".hit").forEach(e => e.remove()); world.querySelectorAll("[tabindex]").forEach(e => { e.removeAttribute("tabindex"); e.removeAttribute("role"); });
    const sum = [this.top.protocol, best && best.cost != null ? best.paths.map(p => p.join(" → ")).join(" ; ") + ` (${best.metric === "hops" ? t("sauts", "hops") : t("coût", "cost")} ${best.cost})` : ""].filter(Boolean).join(" · ");
    let x = l + 14; const leg = (this.legendItems || []).filter(i => !i.includes("<circle")).map(i => { const g = i.match(/<path[^>]*\/>/)[0], text = i.replace(/<svg.*<\/svg>/, "").replace(/<[^>]+>/g, ""), at = x; x += 44 + text.length * 6.6; return `<g transform="translate(${at} ${d - 20})">${g}<text x="32" y="8">${text}</text></g>`; }).join("");
    return {w, h, text: `<svg xmlns="http://www.w3.org/2000/svg" class="va-svg" viewBox="${l} ${u} ${Math.max(w, x - l + 10)} ${h}" width="${Math.max(w, x - l + 10)}" height="${h}"><style>${DRAWING}</style><rect x="${l}" y="${u}" width="100%" height="100%" fill="#141518"/>
      <text class="va-ttl" x="${l + 14}" y="${u + 26}">${esc(this.top.title || "Vint Atlas")}</text><text class="va-sub" x="${l + 14}" y="${u + 43}">${esc(sum)}</text>${new XMLSerializer().serializeToString(world)}<g class="va-leg">${leg}</g></svg>`};
  }
  async canvas() {
    const s = this.svgText(), url = URL.createObjectURL(new Blob([s.text], {type: "image/svg+xml"})), img = new Image();
    await new Promise((ok, no) => { img.onload = ok; img.onerror = no; img.src = url; });
    const k = Math.min(4, 7000 / Math.max(img.width, img.height)), c = document.createElement("canvas"); c.width = Math.round(img.width * k); c.height = Math.round(img.height * k);
    const x = c.getContext("2d"); x.fillStyle = "#0b0c0f"; x.fillRect(0, 0, c.width, c.height); x.drawImage(img, 0, 0, c.width, c.height); URL.revokeObjectURL(url); return c;
  }
  async pdf() {
    // one page the shape of the drawing, holding it as an image
    const c = await this.canvas(), jpg = await (await new Promise(ok => c.toBlob(ok, "image/jpeg", .94))).arrayBuffer(), w = 841.9, h = Math.round(w * c.height / c.width * 10) / 10, enc = new TextEncoder(), parts = [], at = []; let n = 0;
    const put = x => { const b = typeof x === "string" ? enc.encode(x) : new Uint8Array(x); parts.push(b); n += b.length; }, obj = (i, x) => { at[i] = n; put(`${i} 0 obj\n${x}`); };
    put("%PDF-1.4\n"); obj(1, "<</Type/Catalog/Pages 2 0 R>>\nendobj\n"); obj(2, "<</Type/Pages/Kids[3 0 R]/Count 1>>\nendobj\n"); obj(3, `<</Type/Page/Parent 2 0 R/MediaBox[0 0 ${w} ${h}]/Resources<</XObject<</I 4 0 R>>>>/Contents 5 0 R>>\nendobj\n`);
    obj(4, `<</Type/XObject/Subtype/Image/Width ${c.width}/Height ${c.height}/ColorSpace/DeviceRGB/BitsPerComponent 8/Filter/DCTDecode/Length ${jpg.byteLength}>>\nstream\n`); put(jpg); put("\nendstream\nendobj\n");
    const s = `q ${w} 0 0 ${h} 0 0 cm /I Do Q`; obj(5, `<</Length ${s.length}>>\nstream\n${s}\nendstream\nendobj\n`); const x = n;
    put(`xref\n0 6\n0000000000 65535 f \n${[1, 2, 3, 4, 5].map(i => String(at[i]).padStart(10, "0") + " 00000 n \n").join("")}trailer\n<</Size 6/Root 1 0 R>>\nstartxref\n${x}\n%%EOF\n`);
    return new Blob(parts, {type: "application/pdf"});
  }
  async export(kind) {
    this.closePop(); const b = this.base();
    try {
      if (kind === "json") return this.file(b + ".json", new Blob([JSON.stringify(this.clean(), null, 1)], {type: "application/json"}));
      if (kind === "svg") return this.file(b + ".svg", new Blob([this.svgText().text], {type: "image/svg+xml"}));
      if (kind === "pdf") return this.file(b + ".pdf", await this.pdf());
      const blob = (async () => { const c = await this.canvas(); return new Promise(ok => c.toBlob(ok, "image/png")); })();
      if (kind === "png") return this.file(b + ".png", await blob);
      await navigator.clipboard.write([new ClipboardItem({"image/png": blob})]); this.note(t("Image copiée", "Image copied"), 1800);
    } catch (e) { this.note(t("Le navigateur refuse cette action.", "The browser refuses this action."), 2600); }
  }
  import() {
    const i = document.createElement("input"); i.type = "file"; i.accept = ".json,application/json";
    i.onchange = async () => { const f = i.files[0]; if (!f) return; if (f.size > 4e6) return this.note(t("Fichier trop gros (4 Mo au plus).", "File too big (4 MB at most)."), 3500); this.take(await f.text()); }; i.click();
  }
  async take(text) {  // checked by the server before anything is drawn
    let d, r; try { d = JSON.parse(text); } catch (e) { return this.note(t("Ce fichier n'est pas du JSON valide.", "This file is not valid JSON."), 3500); }
    try { r = await (await fetch("api/topology", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({topology: d, lang: this.opt.lang()})})).json(); } catch (e) { r = {ok: false, error: t("Le serveur Vint ne répond pas.", "The Vint server is not answering.")}; }
    if (!r.ok) return this.note(r.error, 6000);
    this.sel = null; this.change(t("Importé", "Imported"), () => { this.top = r.topology; this.seg.pinned = r.topology.nodes.some(n => n.x != null); this.pos = null; this.auto = true; });
  }

  // ---------------------------------------------------------------- mouse, touch, keyboard
  do(k) {
    if (k.startsWith("tool:")) return this.setTool(k.slice(5));
    const f = {undo: () => this.back(this.undo, this.redo), redo: () => this.back(this.redo, this.undo), restore: () => { this.seg.pinned = false; this.undo.push([JSON.stringify({top: this.clean(), pinned: false}), t("Départ", "Start")]); this.redo = []; this.load(this.seg.initial, t("Retour au départ", "Back to the start")); },
      arrange: () => this.arrange(), versions: () => this.$(".va-pop.va-list") ? this.closePop() : this.versions(), menu: () => this.$(".va-pop.va-list") ? this.closePop() : this.menu(), full: () => this.full(), in: () => this.zoom(1.3), out: () => this.zoom(1 / 1.3), fit: () => this.fit(), closepop: () => this.select(null), remove: () => this.remove(),
      cutsel: () => { const s = this.sel; if (s.n != null) this.toggleNode(s.n); else this.toggleLink(s.l); this.props(); },
      add: () => { const to = this.sel && this.sel.n; if (this.$(".va-pop.types")) return this.closePop(); this.pop("types", `<h4>${to ? t(`Ajouter, relié à ${esc(to)}`, `Add, linked to ${esc(to)}`) : t("Ajouter un équipement", "Add a device")}</h4><div class="va-types">${Object.keys(TYPES).map(q => `<button data-type="${q}">${icon(q, 26)}${esc(name(q))}</button>`).join("")}</div>`, "left:56px;top:10px;width:292px"); }}[k];
    if (f) return f();
    if (["png", "svg", "pdf", "json", "copy"].includes(k)) return this.export(k);
    if (k === "import") { this.closePop(); this.import(); }
  }
  full() { const on = this.el.classList.toggle("va-full"); this.root.classList.toggle("va-free", on); document.body.style.overflow = on ? "hidden" : ""; const b = this.el.querySelector('[data-do="full"]'); b.innerHTML = ui(on ? "close" : "full"); b.title = on ? t("Quitter le plein écran", "Leave full screen") : t("Plein écran", "Full screen"); this.stage.classList.toggle("pageable", !on); this.auto = true; this.fit(); }
  bind() {
    const E = this.el, S = this.stage; let drag = null; const fingers = new Map();
    E.addEventListener("click", e => {
      const b = e.target.closest("[data-do]"); if (b) { e.stopPropagation(); return this.do(b.dataset.do); }
      const g = e.target.closest("[data-tg]"); if (g) { const k = g.dataset.tg; this[k] = !this[k]; if (k === "talk" && this.talk && !this.statements) this.compute(); else this.paint(); return; }
      const y = e.target.closest("[data-type]"); if (y) return this.addNode(y.dataset.type);
      const v = e.target.closest("[data-v]"); if (v) { const i = +v.dataset.v, top = i < 0 ? this.seg.initial : this.seg.versions[i].topology; this.undo.push([JSON.stringify({top: this.clean(), pinned: !!this.seg.pinned}), t("Version", "Version")]); this.redo = []; this.seg.pinned = top.nodes.some(n => n.x != null); this.load(top, null); }
    });
    E.addEventListener("change", e => {
      const x = e.target;
      if (x.matches(".va-proto")) return this.change(x.value || t("Sans protocole", "No protocol"), d => { d.protocol = x.value || null; });
      if (x.dataset.end) return this.change(t("Chemin demandé", "Path asked"), d => { d.path = Object.assign({source: null, target: null}, d.path, {[x.dataset.end]: x.value || null}); });
      const s = this.sel; if (!s || !x.name) return;
      if (s.n != null) { if (x.name === "name") return this.rename(s.n, x.value); return this.change(`${s.n} : ${name(x.value)}`, d => { d.nodes.find(n => n.id === s.n).type = x.value; }); }
      const l = this.top.links[s.l];
      if (x.name === "kind") return this.change(`${l.source}-${l.target} : ${x.value}`, () => { l.kind = x.value; });
      const n = x.value === "" ? null : +x.value; if (n !== null && (!(n >= 0) || x.name === "cost" && !Number.isInteger(n))) { x.value = l[x.name] ?? ""; return this.note(t("Un nombre entier positif est attendu.", "A positive whole number is expected."), 2600); }
      this.change(`${l.source}-${l.target} : ${x.name === "cost" ? t("coût", "cost") : t("latence", "latency")} ${n ?? "—"}`, () => { if (n === null) delete l[x.name]; else l[x.name] = n; });
    });
    S.addEventListener("pointerdown", e => {
      if (e.target.closest(".va-rail,.va-zoom,.va-pop") || e.button > 0) return;
      fingers.set(e.pointerId, [e.clientX, e.clientY]);
      if (fingers.size === 2) { const [a, b] = [...fingers.values()]; drag = {pinch: Math.hypot(a[0] - b[0], a[1] - b[1])}; return; }
      const n = e.target.closest(".va-n"), l = e.target.closest(".va-l");
      drag = {x: e.clientX, y: e.clientY, n: n && n.dataset.n, l: l && +l.dataset.l, moved: false, from: {...this.view}, at: n ? [...this.pos.get(n.dataset.n)] : null, before: n ? JSON.stringify({top: this.clean(), pinned: !!this.seg.pinned}) : null};
    });
    const move = e => {
      if (!drag) return; if (fingers.has(e.pointerId)) fingers.set(e.pointerId, [e.clientX, e.clientY]);
      if (drag.pinch) { if (fingers.size < 2) return; const [a, b] = [...fingers.values()], d = Math.hypot(a[0] - b[0], a[1] - b[1]), r = S.getBoundingClientRect(); this.zoom(d / drag.pinch, (a[0] + b[0]) / 2 - r.left, (a[1] + b[1]) / 2 - r.top); drag.pinch = d; return; }
      const dx = e.clientX - drag.x, dy = e.clientY - drag.y; if (!drag.moved && Math.hypot(dx, dy) < 5) return;
      if (!drag.moved) { drag.moved = true; try { S.setPointerCapture(e.pointerId); } catch (x) {} if (drag.n == null) this.svg.classList.add("panning"); }
      if (drag.n != null) { this.pos.set(drag.n, [drag.at[0] + dx / this.view.k, drag.at[1] + dy / this.view.k]); if (!this.raf) this.raf = requestAnimationFrame(() => { this.raf = 0; if (drag && drag.n != null) this.redraw([drag.n]); }); }
      else { this.view.x = drag.from.x + dx; this.view.y = drag.from.y + dy; this.auto = false; this.look(); }
    };
    const up = e => {
      fingers.delete(e.pointerId); const d = drag; if (!d || fingers.size) return; drag = null; this.svg.classList.remove("panning"); if (d.pinch || e.type === "pointercancel") return;
      if (d.moved && d.n != null) {  // moved by hand: no calculation, the network is the same
        if (!this.seg.initial) this.seg.initial = JSON.parse(d.before).top;
        this.seg.pinned = true; for (const n of this.top.nodes) { const p = this.pos.get(n.id); n.x = Math.round(p[0]); n.y = Math.round(p[1]); }
        this.undo.push([d.before, `${d.n} ${t("déplacé", "moved")}`]); this.redo = []; this.auto = false; this.bends(); this.spots(); this.lk.forEach((x, i) => this.reshape(i)); this.keep(null); this.buttons(); if (this.traffic) this.flow(); return;
      }
      if (d.moved) return;
      if (d.n != null) return this.tool === "cut" ? this.toggleNode(d.n) : this.tool === "link" ? this.pick(d.n) : this.select({n: d.n});
      if (d.l != null) return this.tool === "cut" ? this.toggleLink(d.l) : this.select({l: d.l});
      if (this.tool === "select") this.select(null);
    };
    S.addEventListener("pointermove", move); S.addEventListener("pointerup", up); S.addEventListener("pointercancel", up);
    S.addEventListener("dblclick", e => { if (this.tool !== "select") return; const l = e.target.closest(".va-l"), n = e.target.closest(".va-n"); if (l) { this.toggleLink(+l.dataset.l); this.props(); } else if (!n && !e.target.closest(".va-rail,.va-zoom,.va-pop")) { const r = S.getBoundingClientRect(); this.zoom(1.5, e.clientX - r.left, e.clientY - r.top); } });
    S.addEventListener("wheel", e => { if (!(e.ctrlKey || e.metaKey || E.classList.contains("va-full")) || e.target.closest(".va-pop")) return; e.preventDefault(); const r = S.getBoundingClientRect(); this.zoom(Math.exp(-e.deltaY * (e.ctrlKey ? .012 : .0022)), e.clientX - r.left, e.clientY - r.top); }, {passive: false});
    E.addEventListener("keydown", e => {
      if (e.key === "Escape") { e.stopPropagation(); if (this.$(".va-pop")) return this.select(null); if (this.tool !== "select") return this.setTool("select"); if (E.classList.contains("va-full")) this.full(); return; }
      if (e.target.closest("input,select")) return; const z = (e.ctrlKey || e.metaKey) && e.key.toLowerCase();
      if (z === "z") { e.preventDefault(); return e.shiftKey ? this.do("redo") : this.do("undo"); } if (z === "y") { e.preventDefault(); return this.do("redo"); }
      const n = e.target.closest(".va-n"), l = e.target.closest(".va-l");
      if (e.key === "Enter" || e.key === " ") { if (n || l) { e.preventDefault(); const s = n ? {n: n.dataset.n} : {l: +l.dataset.l}; if (this.tool === "cut") n ? this.toggleNode(s.n) : this.toggleLink(s.l); else if (this.tool === "link" && n) this.pick(s.n); else this.select(s); } }
      else if ((e.key === "Delete" || e.key === "Backspace") && this.sel) { e.preventDefault(); this.remove(); }
      else if (e.key === "+" || e.key === "-") this.zoom(e.key === "+" ? 1.2 : 1 / 1.2);
    });
  }
}

const load = {limits: {nodes: 1000, links: 5000}};
return Object.assign(load, {
  TYPES, layout,
  mount(slot, seg, opt) {  // the same diagram keeps its state when the thread is drawn again
    style();
    let a = live.get(seg);
    if (!a) { a = new Atlas(seg, opt); live.set(seg, a); }
    a.opt = opt; slot.replaceChildren(a.root);
    if (!a.view || a.auto) a.fit();
    return a;
  },
  get(seg) { return live.get(seg); },
  forget(seg) { const a = live.get(seg); if (a) { a.resize.disconnect(); a.root.remove(); live.delete(seg); } },
});
})();
