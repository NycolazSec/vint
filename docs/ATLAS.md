# Vint Atlas

*AI-Powered Network Visualization & Simulation.* A network described in a
sentence becomes a drawing in the answer, that can be edited, broken and
computed again. The drawing, the result and the explanation come from the same
data and the same engine.

```
sentence ─► vint/solve/graph.py, wiring.py ─► topology (JSON, checked) ─► vint/topology.py ─► statements
                                                   │                          ▲
                                                   ▼                          │ POST /api/topology (vint/atlas.py)
                                             vint/data/atlas.js ── a change ──┘
```

- **No model draws or computes.** The reading, the paths and the failures are
  ordinary code, in Python's standard library. The page draws SVG with plain
  JavaScript: no dependency to install, no licence to add, nothing from a CDN.
- **Format** (`vint/topology.py`, `SCHEMA = 1`): devices, links with their cost
  and state, protocol, the path asked for. It is checked on every request;
  names are text, never markup or code. Another version, an unknown device type
  or a link to nowhere is refused with a sentence; a field it does not know is
  ignored.
- **The conversation and the drawing are one thing.** A change made by hand is
  kept in the assistant's turn, so the next question ("et si B tombe ?") starts
  from it.
- **An example is said to be one.** A drawing proposed for "comment fonctionne
  un spine-leaf ?" is labelled as typical, never taken for the user's network.

## What is simulated

| | |
|---|---|
| Computed by the protocol's own rule | OSPF and IS-IS (sum of costs, equal paths), RIP (hops, 15 at most), a plain sum of costs when no protocol is named |
| Drawn, failures and partitions computed, the protocol's own choice not simulated (and said so) | BGP, EIGRP, static routes, STP/RSTP, LACP, VRRP, HSRP, GRE, VLAN, MPLS, VXLAN, EVPN |

BGP is never shown as a shortest path.

## Limits

1,000 devices and 5,000 links (measured with `training/bench_atlas.py` and
`training/bench_atlas.mjs`, figures in the model cards). Two links between the
same devices are drawn as one line. The PDF export holds an image; the SVG
export is vectors.

## Adding a device type

Its key in `TYPES` (`vint/topology.py`), its words in `vint/solve/graph.py`, its
drawing in `vint/data/atlas.js`. `tests/test_page.py` checks in a real browser
that every type has a drawing.
