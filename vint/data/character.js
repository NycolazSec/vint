/* Vint, the character: the cat of the logo as a plush toy, with a dark screen for a face.

   The plush is a set of pictures, one a part (cat-*.webp, modelled and rendered by training/character_3d.py), which this
   file moves, lit for the light page (cat-*) and for the dark one (cat-night-*); the dots on the screen are drawn here.
   `seated`: the drawing ends at the edge it sits on, its front paws hang over it, with their shadow. `flat`: the plain drawing of the logo instead, for very small sizes
   and where the pictures are not.

   One rule: it never shows more than the program knows. Every pose comes from an event of the program (a document
   search, a check, a scan) or from the certainty of the answer it just gave (vint/certainty.py); nothing is acted.

   Its three dots say everything:
     arcs         confirmed: computed, then checked another way
     three full   very likely          two full   likely          one full   possible, no more
     three empty  not known, and said so
     one bar      a scan under way: tcpcat's visor
     dashes       asleep

   VintCharacter.svg({state, full, still, flat, seated, theme, title})   the drawing, as text; `full` with the body, `still` without motion
   VintCharacter.companion(host, {full, title})     a living one in `host`: {set(state, ms), look(x, y), rest(), state, el}
   VintCharacter.ofAnswer(status, level, careful)   the pose of an answer
   No dependency, no network. Motion stops with prefers-reduced-motion or data-motion="reduce" on the page. */
(function (root) {
  "use strict";

  const STATES = ["idle", "listening", "reading", "thinking", "searching", "calculating", "writing", "checking", "scanning", "remembering", "waking",
                  "sure", "good", "partly", "barely", "unknown", "ask", "warn", "error", "asleep", "happy"];

  // the logo's own outline (assets/vint-mark.svg), cut in three so that the ears move; at rest it is the logo
  const SKULL = "M13 26 L28.5 17.5 H35.5 L51 26 V43 C51 53 42.5 59 32 59 C21.5 59 13 53 13 43 Z";
  const EAR_L = "M13 26 L17 7 L28.5 17.5 L29 26 L13 34 Z", EAR_R = "M51 26 L47 7 L35.5 17.5 L35 26 L51 34 Z";
  const BODY = "M22 52 C16 58 12.5 66 12.5 74 C12.5 80.5 16 83.5 22 83.5 H42 C48 83.5 51.5 80.5 51.5 74 C51.5 66 48 58 42 52 Z";
  const TAIL = "M45 79.5 C58 81.5 63.5 72 58.6 62";
  const PAW = x => `M${x} 81.5 V79.4 a5.2 5.2 0 0 1 10.4 0 V81.5 a4 4 0 0 1 -4 4 h-2.4 a4 4 0 0 1 -4 -4 Z`;

  // where each picture goes, in the units of the logo: [x, y, width, height], written by training/character_pack.py
  const ART = /* ART */ {"tail": [39.0, 39.73, 32.27, 41.86], "body": [11.44, 41.65, 40.99, 43.95], "ear-l": [2.02, -5.1, 24.24, 29.48], "ear-r": [37.78, -5.62, 23.9, 30.0], "head": [2.37, 7.81, 59.13, 51.63], "paw-l": [13.89, 69.9, 17.97, 21.45], "paw-r": [31.85, 69.9, 18.31, 21.45]} /* END */;
  // every cat of the page uses the same pictures, held once by sprite(): nothing is asked for again when a pose changes
  const LIGHTS = {light: "", dark: "night-"};  // without `theme`, both are there and the page's own theme shows one
  const lit = theme => Object.entries(LIGHTS).filter(([t]) => !theme || t === theme);
  const part = (name, cls, theme) => `<g class="${cls}">${lit(theme).map(([t, x]) => `<use class="v-on-${t}" href="#cat-${x}${name}"/>`).join("")}</g>`;
  const sprite = (base = "", theme = "") => `<svg xmlns="http://www.w3.org/2000/svg" id="vint-parts" width="0" height="0" style="position:absolute" aria-hidden="true"><defs>${lit(theme).map(([, l]) =>
    Object.entries(ART).map(([name, [x, y, w, h]]) => `<image id="cat-${l}${name}" href="${base}cat-${l}${name}.webp" x="${x}" y="${y}" width="${w}" height="${h}"/>`).join("")).join("")}`
    + `<radialGradient id="cat-shade"><stop offset="0" stop-color="#050914" stop-opacity=".62"/><stop offset=".55" stop-color="#050914" stop-opacity=".22"/><stop offset="1" stop-color="#050914" stop-opacity="0"/></radialGradient><clipPath id="cat-edge"><rect x="-80" y="-160" width="240" height="246.4"/></clipPath></defs></svg>`;

  const dot = (n, x) => `<g transform="translate(${x} 34.5)"><g class="v-d v-d${n}"><circle class="v-full" r="4"/><circle class="v-ring" r="3.1"/>`
    + `<path class="v-arc" d="M-3 1.6 Q0 -4.2 3 1.6"/><path class="v-dash" d="M-2.6 0 H2.6"/></g></g>`;

  const CSS = `
@property --v-gx { syntax: "<length>"; inherits: true; initial-value: 0px; }
@property --v-gy { syntax: "<length>"; inherits: true; initial-value: 0px; }
@property --v-turn { syntax: "<number>"; inherits: true; initial-value: 0; }
.v-cat { --v-ink: var(--mark, #0d1626); --v-dot: var(--v-dots, #527DFF); --v-gap: var(--bg, #fff); --v-gx: 0px; --v-gy: 0px; --v-turn: 0; overflow: visible; display: block; transition: --v-gx .22s ease-out, --v-gy .22s ease-out, --v-turn .22s ease-out; }
.v-cat path, .v-cat circle, .v-cat rect { vector-effect: none; }
.v-ink { fill: var(--v-ink); } .v-gap { fill: var(--v-ink); stroke: var(--v-gap); stroke-width: 2.6; stroke-linejoin: round; paint-order: stroke; }
.v-tail path { fill: none; stroke: var(--v-ink); stroke-width: 5.4; stroke-linecap: round; } .v-tip { fill: var(--v-dot); }
.v-full { fill: var(--v-dot); } .v-ring { fill: none; stroke: var(--v-dot); stroke-width: 1.8; }
.v-arc, .v-dash { fill: none; stroke: var(--v-dot); stroke-width: 2.5; stroke-linecap: round; }
.v-3d { --v-dot: #5b87ff; } .v-3d .v-face { filter: drop-shadow(0 0 1.6px var(--v-dot)); }
:root[data-theme="dark"] .v-on-light, :root:not([data-theme="dark"]) .v-on-dark { display: none; }
.v-shade { fill: url(#cat-shade); } :root:not([data-theme="dark"]) .v-shade { opacity: .5; }
.v-visor rect { fill: var(--v-dot); } .v-visor .v-beam { fill: #fff; opacity: .55; }
.v-z path { fill: none; stroke: var(--v-dot); stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; }
.v-ring, .v-arc, .v-dash, .v-visor, .v-z, .v-pop { opacity: 0; } .v-pop circle { fill: var(--v-dot); }
.v-head, .v-ear, .v-face, .v-d, .v-d > *, .v-visor, .v-tail, .v-body, .v-paw { transition: transform .28s cubic-bezier(.3, 1.3, .5, 1), opacity .16s linear, fill .2s linear, stroke .2s linear; }
.v-head { transform-origin: 32px 54px; } .v-ear-l { transform-origin: 20px 27px; } .v-ear-r { transform-origin: 44px 27px; }
.v-tail { transform-origin: 46px 79px; } .v-body { transform-origin: 32px 83px; } .v-visor { transform-origin: 32px 34.5px; } .v-d { transform-origin: 0 0; }
.v-gaze { transform: translate(var(--v-gx), var(--v-gy)); } .v-rest, .v-paws, .v-cast { transform-origin: 32px 86px; }
.v-3d .v-head { transform-origin: 32px 56px; } .v-3d .v-ear-l { transform-origin: 14px 21px; } .v-3d .v-ear-r { transform-origin: 50px 21px; }
/* the head turns a little with the look, the ears behind it the other way: that is what gives it depth */
.v-3d .v-turn { transform-origin: 32px 56px; transform: translate(calc(var(--v-gx) * .42), calc(var(--v-gy) * .4)) rotate(calc(var(--v-turn) * 1deg)) skewY(calc(var(--v-turn) * -.6deg)); }
.v-3d .v-back { transform: translate(calc(var(--v-gx) * -.24), calc(var(--v-gy) * -.22)); } .v-3d .v-lean { transform: translate(calc(var(--v-gx) * .12), 0); }
.v-3d .v-paw-l { transform-origin: 23px 74px; } .v-3d .v-paw-r { transform-origin: 41px 74px; }
.v-3d .v-tail { transform-origin: 43px 80px; } .v-3d .v-body { transform-origin: 32px 86px; }

/* the poses: also what is shown when motion is off */
.v-cat:is([data-v="listening"], [data-v="scanning"], [data-v="searching"]) .v-ear-l { transform: rotate(-4deg) scaleY(1.1); }
.v-cat:is([data-v="listening"], [data-v="scanning"], [data-v="searching"]) .v-ear-r { transform: rotate(4deg) scaleY(1.1); }
.v-cat[data-v="listening"] .v-face { transform: translate(0, 2.5px); }
.v-cat[data-v="writing"] .v-face, .v-cat[data-v="reading"] .v-face { transform: translate(0, 3.5px); }
.v-cat[data-v="thinking"] .v-head { transform: rotate(-4deg); } .v-cat[data-v="thinking"] .v-face { transform: translate(-1.5px, -2.5px); }
.v-cat[data-v="searching"] :is(.v-d1, .v-d3) { transform: scale(.55); } .v-cat[data-v="searching"] .v-d2 { transform: scale(1.75); }
.v-cat[data-v="searching"] .v-d2 .v-full { opacity: 0; } .v-cat[data-v="searching"] .v-d2 .v-ring { opacity: 1; }
.v-cat:is([data-v="checking"], [data-v="partly"], [data-v="barely"]) .v-d3 .v-full, .v-cat[data-v="barely"] .v-d2 .v-full, .v-cat[data-v="unknown"] .v-full { opacity: 0; }
.v-cat:is([data-v="checking"], [data-v="partly"], [data-v="barely"]) .v-d3 .v-ring, .v-cat[data-v="barely"] .v-d2 .v-ring, .v-cat[data-v="unknown"] .v-ring { opacity: 1; }
.v-cat[data-v="calculating"] .v-d1 { transform: translate(3px, -4.5px); } .v-cat[data-v="calculating"] .v-d3 { transform: translate(-3px, 4.5px); }
.v-cat[data-v="scanning"] .v-d1 { transform: translateX(9px); } .v-cat[data-v="scanning"] .v-d3 { transform: translateX(-9px); }
.v-cat[data-v="scanning"] .v-d { opacity: 0; } .v-cat .v-visor { transform: scaleX(.3); } .v-cat[data-v="scanning"] .v-visor { opacity: 1; transform: none; }
.v-cat[data-v="remembering"] .v-d1 { transform: translateX(5px); } .v-cat[data-v="remembering"] .v-d3 { transform: translateX(-5px); }
.v-cat:is([data-v="sure"], [data-v="happy"]) .v-full { opacity: 0; } .v-cat:is([data-v="sure"], [data-v="happy"]) .v-arc { opacity: 1; }
.v-cat[data-v="unknown"] .v-ear-l { transform: rotate(-9deg); } .v-cat[data-v="unknown"] .v-ear-r { transform: rotate(9deg); }
.v-cat[data-v="ask"] .v-head { transform: rotate(9deg); } .v-cat[data-v="ask"] .v-d3 { transform: translateY(-3px) scale(1.2); } .v-cat[data-v="ask"] .v-ear-l { transform: rotate(-10deg); }
.v-cat[data-v="warn"] { --v-dot: var(--warning, #B45309); } .v-cat[data-v="warn"] .v-d { transform: scale(1.12); }
.v-cat[data-v="warn"] .v-ear-l, .v-cat[data-v="error"] .v-ear-l { transform: rotate(-17deg) scaleY(.86); } .v-cat[data-v="warn"] .v-ear-r, .v-cat[data-v="error"] .v-ear-r { transform: rotate(17deg) scaleY(.86); }
.v-cat[data-v="error"] { --v-dot: var(--error, #DC2626); } .v-3d[data-v="warn"] { --v-dot: #ffb02e; } .v-3d[data-v="error"] { --v-dot: #ff5b54; } .v-cat[data-v="error"] .v-full { opacity: 0; } .v-cat[data-v="error"] .v-dash { opacity: 1; }
.v-cat[data-v="error"] .v-d1 { transform: rotate(-30deg); } .v-cat[data-v="error"] .v-d3 { transform: rotate(30deg); }
.v-cat:is([data-v="asleep"], [data-v="waking"]) .v-full { opacity: 0; } .v-cat:is([data-v="asleep"], [data-v="waking"]) .v-dash { opacity: 1; }
.v-cat[data-v="asleep"] .v-head { transform: translateY(5px) rotate(5deg); } .v-cat[data-v="warn"] .v-tail { transform: rotate(-12deg) scaleY(1.1); } .v-cat[data-v="asleep"] .v-z { opacity: 1; } .v-cat[data-v="asleep"] .v-tail { transform: rotate(26deg); }
.v-cat[data-v="asleep"] .v-ear-l { transform: rotate(-8deg); } .v-cat[data-v="asleep"] .v-ear-r { transform: rotate(8deg); }

/* the motion */
.v-cat[data-live] .v-tail { animation: v-sway 4.6s ease-in-out infinite; }
.v-cat[data-live] .v-body { animation: v-breath 4.6s ease-in-out infinite; }
.v-cat[data-live]:is([data-v="idle"], [data-v="listening"], [data-v="good"], [data-v="partly"], [data-v="barely"], [data-v="ask"]) .v-d > * { animation: v-blink 5.4s linear infinite; }
.v-cat[data-live][data-v="reading"] { animation: v-read 1.5s ease-in-out infinite; }
.v-cat[data-live][data-v="thinking"] .v-d { animation: v-pulse 1.3s ease-in-out infinite; }
.v-cat[data-live]:is([data-v="searching"], [data-v="scanning"]) { animation: v-look 2.2s ease-in-out infinite; } .v-cat[data-live][data-v="thinking"] .v-head { animation: v-ponder 3.2s ease-in-out infinite; } .v-cat[data-live]:is([data-v="thinking"], [data-v="searching"]) .v-tail { animation-duration: 1.9s; }
.v-cat[data-live][data-v="calculating"] .v-d1 { animation: v-swap-a 1.1s ease-in-out infinite; } .v-cat[data-live][data-v="calculating"] .v-d3 { animation: v-swap-b 1.1s ease-in-out infinite; }
.v-cat[data-live][data-v="writing"] .v-d { animation: v-hop .9s ease-in-out infinite; } .v-cat[data-live][data-v="writing"] .v-paw { animation: v-tap .42s ease-in-out infinite; } .v-cat[data-live][data-v="writing"] .v-head { animation: v-bob .84s ease-in-out infinite; }
.v-cat[data-live][data-v="checking"] .v-full { animation: v-on 1.5s steps(1) infinite; } .v-cat[data-live][data-v="checking"] .v-ring { opacity: 1; }
.v-cat[data-live][data-v="scanning"] .v-beam { animation: v-beam 1.25s ease-in-out infinite alternate; }
.v-cat[data-live][data-v="remembering"] .v-d1 { animation: v-in-a 1.5s ease-in-out infinite; } .v-cat[data-live][data-v="remembering"] .v-d3 { animation: v-in-b 1.5s ease-in-out infinite; }
.v-cat[data-live][data-v="waking"] .v-dash { animation: v-pulse 1.8s ease-in-out infinite; }
.v-cat[data-live]:is([data-v="sure"], [data-v="happy"]) :is(.v-rest, .v-paws) { animation: v-jump .78s cubic-bezier(.35, 0, .3, 1) 1; } .v-cat[data-live]:is([data-v="sure"], [data-v="happy"]) .v-cast { animation: v-away .78s ease-in-out 1; }
.v-cat[data-live]:is([data-v="sure"], [data-v="happy"]) .v-pop { animation: v-pop 1s ease-out .2s 1; } .v-cat[data-live][data-v="good"] .v-head { animation: v-nod .55s ease-out 2; } .v-cat[data-live][data-v="sure"] .v-tail { animation: v-sway .55s ease-in-out 5; }
.v-cat[data-live]:is([data-v="partly"], [data-v="barely"], [data-v="unknown"]) .v-head { animation: v-doubt 1.5s ease-in-out 1; } .v-cat[data-live][data-v="error"] .v-rest { animation: v-slump .9s ease-out 1; }
.v-cat[data-live][data-v="warn"] :is(.v-rest, .v-paws) { animation: v-startle .5s ease-out 1; } .v-cat[data-live][data-v="warn"] .v-tail { animation: v-alert 1.1s ease-in-out infinite; }
.v-cat[data-live][data-v="happy"] .v-tail { animation: v-sway .5s ease-in-out infinite; } .v-cat[data-live][data-v="happy"] .v-ear-l { animation: v-wig .3s ease-in-out 3 alternate; } .v-cat[data-live][data-v="happy"] .v-ear-r { animation: v-wig .3s ease-in-out .08s 3 alternate; }
.v-cat[data-live][data-v="warn"] .v-head { animation: v-shake .42s ease-in-out 1; }
.v-cat[data-live][data-v="asleep"] .v-body { animation-duration: 6.4s; } .v-cat[data-live][data-v="asleep"] .v-tail { animation: none; } .v-cat[data-live][data-v="asleep"] .v-z path { animation: v-z 3.6s linear infinite; }
.v-cat[data-live] .v-d2, .v-cat[data-live] .v-d2 .v-full { animation-delay: .14s; } .v-cat[data-live] .v-d3, .v-cat[data-live] .v-d3 .v-full { animation-delay: .28s; }
.v-cat[data-live][data-v="checking"] .v-d2 .v-full { animation-name: v-on2; animation-delay: 0s; } .v-cat[data-live][data-v="checking"] .v-d3 .v-full { animation-name: v-on3; animation-delay: 0s; }
.v-cat[data-live][data-v="writing"] .v-paw-r { animation-delay: .21s; } .v-cat[data-live] .v-z path + path { animation-delay: 1.8s; }
/* what it does once: when it arrives, when the page moves it, and now and then while it waits (companion().act) */
.v-cat[data-live][data-act="enter"] { animation: v-enter-look 2.5s ease-in-out 1; } .v-cat[data-live][data-act="enter"] .v-rest { animation: v-enter 2.5s cubic-bezier(.4, 0, .3, 1) 1 both; }
.v-cat[data-live][data-act="enter"] .v-paws { animation: v-enter-paws 2.5s cubic-bezier(.4, 0, .3, 1) 1 both; } .v-cat[data-live][data-act="enter"] .v-cast { animation: v-enter-cast 2.5s linear 1 both; }
.v-cat[data-live][data-act="enter"] .v-paw-l { --v-side: -1; animation: v-hold 2.5s ease-in-out 1 both; } .v-cat[data-live][data-act="enter"] .v-paw-r { --v-side: 1; animation: v-hold 2.5s ease-in-out 1 both; }
.v-cat[data-live][data-act="land"] :is(.v-rest, .v-paws) { animation: v-land .7s cubic-bezier(.5, 0, .5, 1) 1 both; } .v-cat[data-live][data-act="land"] .v-cast { animation: v-land-cast .7s ease-in 1 both; }
.v-cat[data-live][data-act="look"] { animation: v-look 2.6s ease-in-out 1; } .v-cat[data-live][data-act="flick"] .v-tail { animation: v-sway .42s ease-in-out 3; }
.v-cat[data-live][data-act="ear-l"] .v-ear-l, .v-cat[data-live][data-act="ear-r"] .v-ear-r { animation: v-wig .13s ease-in-out 4 alternate; }
.v-cat[data-live][data-act="tap"] .v-paw-r { animation: v-tap .3s ease-in-out 4; } .v-cat[data-live][data-act="stretch"] .v-rest { animation: v-stretch 1.9s ease-in-out 1; } .v-cat[data-live][data-act="stretch"] .v-paws { animation: v-reach 1.9s ease-in-out 1; }
.v-cat[data-live][data-act="stretch"] .v-d > * { animation: v-squint 1.9s ease-in-out 1; } .v-cat[data-live][data-act="purr"] .v-rest { animation: v-purr .09s linear 16 alternate; }
@keyframes v-enter { 0%, 10% { transform: translateY(98px); } 26% { transform: translateY(34px); } 31%, 62% { transform: translateY(37px); } 69% { transform: translateY(47px); } 83% { transform: translateY(-10px) scale(.97, 1.04); } 91% { transform: scale(1.06, .92); } 96% { transform: scale(.99, 1.02); } 100% { transform: none; } }
@keyframes v-enter-paws { 0% { transform: translateY(5px) scaleY(0); } 7% { transform: translateY(-3px) scaleY(1.12); } 11%, 60% { transform: none; } 69% { transform: scale(1.05, .88); } 83% { transform: translateY(-9px); } 91%, 100% { transform: none; } }
@keyframes v-hold { 0%, 66% { transform: translateX(calc(var(--v-side) * 19px)) rotate(calc(var(--v-side) * 5deg)); } 82%, 100% { transform: none; } }
@keyframes v-enter-cast { 0%, 68% { opacity: 0; } 83% { opacity: .2; } 92%, 100% { opacity: 1; } }
@keyframes v-enter-look { 0%, 32% { --v-gx: 0px; --v-gy: 0px; --v-turn: 0; } 40%, 45% { --v-gx: -3.8px; --v-gy: 0px; --v-turn: -4; } 54%, 59% { --v-gx: 3.8px; --v-gy: 0px; --v-turn: 4; } 68%, 100% { --v-gx: 0px; --v-gy: 0px; --v-turn: 0; } }
@keyframes v-land { 0% { transform: translateY(-44px) scale(.95, 1.06); opacity: 0; } 25% { opacity: 1; } 55% { transform: none; } 70% { transform: scale(1.08, .88); } 86% { transform: scale(.98, 1.03); } 100% { transform: none; } }
@keyframes v-land-cast { 0% { opacity: 0; transform: scale(.4, 1); } 55%, 100% { opacity: 1; transform: none; } }
@keyframes v-jump { 0%, 100% { transform: none; } 16% { transform: scale(1.07, .89); } 44% { transform: translateY(-15px) scale(.96, 1.05); } 70% { transform: none; } 80% { transform: scale(1.06, .92); } 91% { transform: scale(.99, 1.02); } }
@keyframes v-away { 0%, 16%, 72%, 100% { opacity: 1; transform: none; } 44% { opacity: .35; transform: scale(.78, 1); } }
@keyframes v-pop { 0% { opacity: 0; transform: translateY(12px) scale(.6); } 30% { opacity: 1; } 100% { opacity: 0; transform: translateY(-9px) scale(1.05); } }
@keyframes v-doubt { 0%, 100% { transform: none; } 25% { transform: rotate(-6deg); } 65% { transform: rotate(6deg); } }
@keyframes v-slump { 0% { transform: none; } 45% { transform: translateY(5px) scale(1.04, .93); } 100% { transform: none; } }
@keyframes v-startle { 0%, 100% { transform: none; } 28% { transform: translateY(-7px) scale(.96, 1.06); } 62% { transform: scale(1.04, .95); } }
@keyframes v-alert { 0%, 100% { transform: rotate(-12deg) scaleY(1.1); } 50% { transform: rotate(-6deg) scaleY(1.1); } }
@keyframes v-ponder { 0%, 100% { transform: rotate(-5deg); } 50% { transform: rotate(2deg) translateY(-1px); } }
@keyframes v-bob { 0%, 100% { transform: rotate(-1.4deg); } 25%, 75% { transform: translateY(1.2px); } 50% { transform: rotate(1.4deg); } }
@keyframes v-stretch { 0%, 100% { transform: none; } 35%, 60% { transform: scale(.95, 1.09); } 80% { transform: scale(1.04, .95); } }
@keyframes v-reach { 0%, 100% { transform: none; } 35%, 60% { transform: scale(1.08, 1.14); } }
@keyframes v-squint { 0%, 100% { transform: none; } 30%, 65% { transform: scaleY(.18); } }
@keyframes v-purr { from { transform: translateX(-.45px); } to { transform: translateX(.45px); } }
@keyframes v-sway { 0%, 100% { transform: rotate(-3deg); } 50% { transform: rotate(9deg); } }
@keyframes v-breath { 0%, 100% { transform: none; } 50% { transform: scale(1.012, .985); } }
@keyframes v-blink { 0%, 95%, 100% { transform: none; } 97.5% { transform: scaleY(.08); } }
@keyframes v-read { 0% { --v-gx: -4.5px; --v-gy: 1.5px; --v-turn: -2.5; } 80% { --v-gx: 4.5px; --v-gy: 1.5px; --v-turn: 2.5; } 100% { --v-gx: -4.5px; --v-gy: 2.5px; --v-turn: -2.5; } }
@keyframes v-pulse { 0%, 80%, 100% { opacity: .35; transform: scale(.8); } 40% { opacity: 1; transform: scale(1.05); } }
@keyframes v-look { 0%, 100% { --v-gx: 0px; --v-gy: 0px; --v-turn: 0; } 22%, 34% { --v-gx: -5.5px; --v-gy: .5px; --v-turn: -4.5; } 66%, 78% { --v-gx: 5.5px; --v-gy: 1px; --v-turn: 4.5; } }
@keyframes v-swap-a { 0%, 15% { transform: none; } 50% { transform: translate(9px, -7px); } 85%, 100% { transform: translate(18px, 0); } }
@keyframes v-swap-b { 0%, 15% { transform: none; } 50% { transform: translate(-9px, 7px); } 85%, 100% { transform: translate(-18px, 0); } }
@keyframes v-hop { 0%, 60%, 100% { transform: none; } 30% { transform: translateY(-3px); } }
@keyframes v-tap { 0%, 100% { transform: none; } 45% { transform: translateY(-5.5px) rotate(-3deg); } }
@keyframes v-on { 0% { opacity: 0; } 10%, 92% { opacity: 1; } 93%, 100% { opacity: 0; } }
@keyframes v-on2 { 0% { opacity: 0; } 36%, 92% { opacity: 1; } 93%, 100% { opacity: 0; } }
@keyframes v-on3 { 0% { opacity: 0; } 64%, 92% { opacity: 1; } 93%, 100% { opacity: 0; } }
@keyframes v-beam { from { transform: translateX(0); } to { transform: translateX(19px); } }
@keyframes v-in-a { 0%, 100% { transform: none; } 45%, 65% { transform: translate(9px, 3px) scale(.45); } }
@keyframes v-in-b { 0%, 100% { transform: none; } 45%, 65% { transform: translate(-9px, 3px) scale(.45); } }
@keyframes v-nod { 0%, 100% { transform: none; } 40% { transform: translateY(3px); } }
@keyframes v-shake { 0%, 100% { transform: none; } 25% { transform: rotate(-5deg); } 70% { transform: rotate(4deg); } }
@keyframes v-wig { from { transform: none; } to { transform: rotate(-10deg); } }
@keyframes v-z { 0% { opacity: 0; transform: translate(0, 5px); } 25%, 60% { opacity: 1; } 100% { opacity: 0; transform: translate(3px, -7px); } }
:root[data-motion="reduce"] .v-cat, :root[data-motion="reduce"] .v-cat * { animation: none !important; transition: none !important; }
@media (prefers-reduced-motion: reduce) { :root:not([data-motion="full"]) .v-cat, :root:not([data-motion="full"]) .v-cat * { animation: none !important; transition: none !important; } }
`;

  function svg({state = "idle", full = true, still = false, flat = false, seated = false, theme = "", title = "", cls = "", size = 0} = {}) {
    if (!STATES.includes(state)) state = "idle";
    const [bw, bh, box] = flat ? full ? [62, 86, "4 2 62 86"] : [42, 58, "11 3 42 58"] : full ? seated ? [80, 94, "-3 -10 80 94"] : [80, 106, "-3 -10 80 106"] : [64, 68, "0 -7 64 68"];
    const dims = size ? ` width="${size}" height="${Math.round(size * bh / bw)}"` : "";
    const esc = s => String(s).replace(/[&<>"]/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;"}[c]));
    return `<svg xmlns="http://www.w3.org/2000/svg" class="v-cat${flat ? "" : " v-3d"}${cls ? " " + cls : ""}" data-v="${state}"${still ? "" : " data-live"} viewBox="${box}"${dims} ${title ? `role="img"` : `aria-hidden="true"`}>${title ? `<title>${esc(title)}</title>` : ""}`
      // what is behind the edge it sits on is cut there: it climbs from behind it, and its paws hold it
      + (seated ? `<g class="v-cast"><ellipse class="v-shade" cx="33" cy="85.4" rx="27" ry="3.4"/><ellipse class="v-shade" cx="24.4" cy="92" rx="12.5" ry="5.6"/><ellipse class="v-shade" cx="42.6" cy="92" rx="12.5" ry="5.6"/></g>` : "")
      + `<g${seated ? ` clip-path="url(#cat-edge)"` : ""}><g class="v-rest">`
      + (!full ? "" : !flat ? part("tail", "v-tail", theme) + `<g class="v-lean">${part("body", "v-body", theme)}</g>`
        : `<g class="v-tail"><path d="${TAIL}"/><circle class="v-tip" cx="58.3" cy="61.2" r="3.1"/></g><path class="v-ink v-body" d="${BODY}"/>`
        + `<path class="v-gap v-paw v-paw-l" d="${PAW(20.6)}"/><path class="v-gap v-paw v-paw-r" d="${PAW(33)}"/>`)
      + `<g class="v-head"><g class="v-turn">` + (!flat ? `<g class="v-back">${part("ear-l", "v-ear v-ear-l", theme)}${part("ear-r", "v-ear v-ear-r", theme)}</g>` + part("head", "v-skull", theme)
        : `${full ? `<path class="v-gap" d="${SKULL}"/>` : ""}<path class="v-ink v-ear v-ear-l" d="${EAR_L}"/><path class="v-ink v-ear v-ear-r" d="${EAR_R}"/><path class="v-ink" d="${SKULL}"/>`)
      + `<g class="v-face"><g class="v-gaze">${dot(1, 23)}${dot(2, 32)}${dot(3, 41)}<g class="v-visor"><rect x="19" y="31" width="26" height="7" rx="3.5"/><rect class="v-beam" x="20" y="32.2" width="5" height="4.6" rx="2.3"/></g></g></g></g></g>`
      + (full ? `<g class="v-z"><path d="${flat ? "M53 20 h5 l-5 6 h5" : "M62 12 h6 l-6 7 h6"}"/><path d="${flat ? "M58 9 h4 l-4 5 h4" : "M69 0 h5 l-5 6 h5"}"/></g>` : "") + `</g></g>`
      + (full && !flat ? `<g class="v-paws">${part("paw-l", "v-paw v-paw-l", theme)}${part("paw-r", "v-paw v-paw-r", theme)}</g><g class="v-pop"><circle cx="16" cy="-6" r="2.4"/><circle cx="32" cy="-11" r="2.9"/><circle cx="48" cy="-6" r="2.4"/></g>` : "") + `</svg>`;
  }

  function style(doc) {
    if (doc.getElementById("vint-character-css")) return;
    const el = doc.createElement("style");
    el.id = "vint-character-css";
    el.textContent = CSS;
    document.body.insertAdjacentHTML("afterbegin", sprite());
    doc.head.appendChild(el);
  }

  // an answer's pose: its certainty (vint/certainty.py), and what its status says on its own
  function ofAnswer(status, level, careful) {
    if (careful) return "warn";  // a false idea in the question, or commands that could cut the user off
    if (status === "clarify") return "ask";
    return {confirmed: "sure", very_likely: "good", likely: "partly", possible: "barely", insufficient: "unknown", ruled_out: "good"}[level] || "idle";
  }

  function companion(host, {full = true, flat = false, seated = false, title = ""} = {}) {
    const doc = host.ownerDocument;
    style(doc);
    host.innerHTML = svg({state: "idle", full, flat, seated, title});
    const el = host.firstElementChild;
    let base = "idle", timer = 0, doing = 0;
    const show = s => { if (el.dataset.v !== s) el.dataset.v = s; };
    return {
      el,
      get state() { return el.dataset.v; },
      /* `ms`: a pose that passes, then back to the one before; without it, the pose stays */
      set(state, ms = 0) {
        clearTimeout(timer);
        show(state);
        if (ms) timer = setTimeout(() => show(base), ms); else base = state;
      },
      /* something it does once, for `ms`: enter, land, look, flick, ear-l, ear-r, tap, stretch, purr */
      act(name, ms) {
        clearTimeout(doing);
        delete el.dataset.act;
        void el.getBoundingClientRect();  // so that the same one can start again
        el.dataset.act = name;
        doing = setTimeout(() => delete el.dataset.act, ms);
      },
      /* the head and the dots follow a point of the page, a little */
      look(x, y) {
        const r = el.getBoundingClientRect();
        if (!r.width) return;
        const dx = x - (r.left + r.width / 2), dy = y - (r.top + r.height * .4), d = Math.hypot(dx, dy) || 1, far = Math.min(1, d / 220);
        el.style.setProperty("--v-gx", (dx / d * 4 * far).toFixed(1) + "px");
        el.style.setProperty("--v-gy", (dy / d * 3 * far).toFixed(1) + "px");
        el.style.setProperty("--v-turn", (dx / d * 3 * far).toFixed(1));
      },
      rest() { el.style.setProperty("--v-gx", "0px"); el.style.setProperty("--v-gy", "0px"); el.style.setProperty("--v-turn", "0"); },
    };
  }

  root.VintCharacter = {STATES, CSS, svg, sprite, style, companion, ofAnswer};
  if (typeof module !== "undefined" && module.exports) module.exports = root.VintCharacter;
})(typeof window !== "undefined" ? window : globalThis);
