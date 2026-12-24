"""Networks as data, and what is computed on them (vint/topology.py): against known shapes and a second method."""
import itertools
import json
import random

import pytest

from vint.solve import solve
from vint.topology import Topology, TopologyError


def net(links, protocol="OSPF", nodes=()):
    t = Topology(protocol=protocol)
    for n in list(nodes) + [x for a, b, *_ in links for x in (a, b)]:
        if n not in t.nodes:
            t.add_node(n)
    for a, b, *c in links:
        t.add_link(a, b, c[0] if c else None)
    return t


TRIANGLE = [("A", "B", 10), ("B", "C", 10), ("A", "C", 50)]


def test_triangle_before_and_after_a_failure():
    t = net(TRIANGLE, "IS-IS")
    b = t.best("A", "C")
    assert b.cost == 20 and b.paths == [["A", "B", "C"]]
    t.link("B", "C").status = "down"
    b = t.best("A", "C")
    assert b.cost == 50 and b.paths == [["A", "C"]]
    t.link("A", "C").status = "down"
    b = t.best("A", "C")
    assert not b.reachable and b.paths == []


def test_star_ring_and_mesh():
    star = net([("S", x, 1) for x in "ABCD"]).analyse()
    assert star["weak_nodes"] == ["S"] and len(star["weak_links"]) == 4 and not star["redundant"]
    ring = net([("A", "B", 1), ("B", "C", 1), ("C", "D", 1), ("D", "A", 1)])
    assert ring.analyse()["redundant"] and len(ring.best("A", "C").paths) == 2  # equal costs: both are used
    mesh = net([(a, b, 1) for a, b in itertools.combinations("ABCDE", 2)])
    assert mesh.analyse()["redundant"] and mesh.best("A", "E").cost == 1


def test_spine_leaf_uses_every_spine():
    t = net([(f"spine{s}", f"leaf{x}", 10) for s in (1, 2, 3) for x in (1, 2, 3, 4)])
    assert len(t.best("leaf1", "leaf4").paths) == 3


def test_several_failures_split_the_network():
    t = net([("A", "B", 1), ("B", "C", 1), ("C", "D", 1), ("D", "A", 1)])
    t.link("A", "B").status = t.link("C", "D").status = "down"
    assert sorted(sorted(p) for p in t.analyse()["parts"]) == [["A", "D"], ["B", "C"]]


def test_rip_counts_hops_and_bgp_is_never_a_shortest_path():
    t = net([("A", "B", 1), ("B", "C", 1), ("A", "C", 50)], "RIP")
    assert t.best("A", "C").paths == [["A", "C"]]
    assert net(TRIANGLE, "BGP").best("A", "C") is None
    r = solve("Trois routeurs A, B et C en BGP : A-B coûte 10, B-C 10, A-C 50. Quel chemin de A vers C ?")
    assert "BGP" in r.text and "20" not in r.text and "→" not in r.text  # says why it does not compute one


def test_random_networks_agree_with_an_exhaustive_search():
    rng = random.Random(7)
    for _ in range(150):
        names = [f"R{i}" for i in range(rng.randint(3, 7))]
        links = [(a, b, rng.randint(1, 20)) for a, b in itertools.combinations(names, 2) if rng.random() < .55]
        t = net(links, nodes=names)
        cost = {frozenset((a, b)): c for a, b, c in links}
        s, d = names[0], names[-1]
        found = []
        for k in range(len(names) - 1):
            for mid in itertools.permutations(names[1:-1], k):
                p = (s, *mid, d)
                hops = [frozenset(x) for x in zip(p, p[1:])]
                if all(h in cost for h in hops):
                    found.append((sum(cost[h] for h in hops), list(p)))
        b = t.best(s, d)
        assert b.reachable == bool(found)
        if found:
            low = min(found)[0]
            assert b.cost == low and sorted(b.paths) == sorted(p for c, p in found if c == low)[:8] or len(b.paths) == 8


def test_save_and_restore():
    t = net(TRIANGLE, "IS-IS")
    t.link("A", "B").status = "down"
    assert Topology.load(json.loads(json.dumps(t.to_dict()))).to_dict() == t.to_dict()


@pytest.mark.parametrize("bad", [
    [], "x", None, {"schema": 99}, {"schema": 1, "nodes": "A"}, {"schema": 1, "nodes": [{"id": "A"}, {"id": "A"}], "links": []},
    {"schema": 1, "nodes": [{"id": "A"}], "links": [{"source": "A", "target": "Z"}]},
    {"schema": 1, "nodes": [{"id": "A"}, {"id": "B"}], "links": [{"source": "A", "target": "B", "cost": -4}]},
    {"schema": 1, "nodes": [{"id": "A"}, {"id": "B"}], "links": [{"source": "A", "target": "B", "cost": "__import__('os')"}]},
    {"schema": 1, "nodes": [{"id": str(i)} for i in range(5001)], "links": []},
    {"schema": 1, "nodes": [{"id": "A", "type": "spaceship"}], "links": []},
])
def test_a_bad_description_is_refused_with_a_sentence(bad):
    with pytest.raises(TopologyError) as e:
        Topology.load(bad)
    assert str(e.value)


def talk(*messages):
    history, r = [], None
    for m in messages:
        r = solve(m, history)
        segs = [{"text": r.text}] if r else [{"text": ""}]
        if r and r.topology:
            segs.append({"topology": r.topology.to_dict()})
        history += [{"user": m}, {"assistant": segs}]
    return r, history


def test_a_conversation_changes_the_network():
    r, h = talk("Crée-moi un réseau avec trois routeurs A, B et C : A-B coûte 10, B-C coûte 10, A-C coûte 50.",
                "Ajoute un quatrième routeur D.", "Relie D à A avec un coût de 15.", "Ajoute un serveur derrière le routeur C.",
                "Coupe virtuellement la liaison entre B et C.")
    t = r.topology
    assert set("ABCD") <= set(t.nodes) and len(t.nodes) == 5 and t.link("D", "A").cost == 15 and t.link("B", "C").status == "down"
    h2 = list(h)
    r = solve("Montre-moi le nouveau chemin de A vers C.", h2)
    assert "A → C" in r.text and "50" in r.text
    r = solve("Rétablis la liaison B-C.", h2)
    assert r.topology.link("B", "C").status == "up"


def test_a_change_made_by_hand_counts():
    _, h = talk("Triangle A, B, C : A-B coûte 10, B-C 10, A-C 50, en OSPF. Quel chemin de A vers C ?")
    seg = next(s for s in h[-1]["assistant"] if "topology" in s)
    next(x for x in seg["topology"]["links"] if {x["source"], x["target"]} == {"A", "C"})["cost"] = 5  # edited on the page
    r = solve("Quel est le chemin de A vers C ?", h)
    assert "A → C" in r.text and "**5**" in r.text


def test_an_ambiguous_description_is_not_guessed():
    r = solve("Trois routeurs A, B et C reliés en triangle en OSPF. Quel chemin prend le trafic de A vers C ?")
    assert r.missing or any(s.origin == "ASSUMPTION" for s in r.statements)
