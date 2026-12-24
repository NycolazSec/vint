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


def test_a_tunnel_falls_with_the_links_that_carry_it():
    t = net([("LAN1", "R1"), ("R1", "Internet"), ("Internet", "R2"), ("R2", "LAN2")])
    t.add_link("R1", "R2", kind="tunnel")
    assert t.best("LAN1", "LAN2").paths == [["LAN1", "R1", "R2", "LAN2"]]
    assert "Internet" in t.analyse()["weak_nodes"]  # a tunnel is no spare link
    t.link("R1", "Internet").status = "down"
    assert not t.best("LAN1", "LAN2").reachable
    alone = net([("LAN1", "R1"), ("R2", "LAN2")])
    alone.add_link("R1", "R2", kind="tunnel")  # what carries it is not drawn: nothing to say about it
    assert alone.best("LAN1", "LAN2").reachable


# ------------------------------------------------------------------ the page's side (vint/atlas.py)
def test_evaluate_speaks_as_the_conversation_does():
    from vint import atlas
    q = "Trois routeurs A, B et C en triangle en IS-IS : A-B coûte 10, B-C 10, A-C 50. Quel chemin de A vers C si B-C tombe ?"
    said = solve(q)
    page = atlas.evaluate(json.loads(json.dumps(said.topology.to_dict())), "fr")
    assert page["ok"] and page["simulation"]["best"] == said.simulation["best"] and page["simulation"]["best"]["cost"] == 50
    texts = [s["text"] for s in page["statements"]]
    assert all(s.text in texts for s in said.statements if "A →" in s.text)


def test_evaluate_refuses_politely():
    from vint import atlas
    for bad in ([], {"schema": 1, "nodes": []}, {"schema": 1, "nodes": [{"id": "A"}], "links": [{"source": "A", "target": "A"}]}):
        r = atlas.evaluate(bad, "fr")
        assert not r["ok"] and r["error"]


def test_examples_are_said_to_be_examples():
    from vint import atlas
    for name, _, _ in atlas.EXAMPLES:
        r = atlas.example(name, "fr")
        assert r["ok"] and r["statements"][0]["origin"] == "ASSUMPTION" and "pas ton réseau" in r["statements"][0]["text"]
    assert atlas.example("nothing") is None
    assert atlas.suggest("Comment fonctionne VRRP ?") == "vrrp" and atlas.suggest("C'est quoi le port 443 ?") is None


@pytest.mark.parametrize("text,links", [
    ("Dessine un synoptique : FW1 relié à SW1, SW1 relié à SRV1 et SRV2, FW1 relié à Internet", {"FW1-SW1", "SRV1-SW1", "SRV2-SW1", "FW1-Internet"}),
    ("Dessine deux sites reliés par un tunnel VPN", {"A-B"}), ("Dessine un anneau de 4 routeurs avec un coût de 10 partout", {"A-B", "B-C", "C-D", "A-D"}),
    ("Draw a hub and spoke network with 3 branches", {"A-Hub", "B-Hub", "C-Hub"}), ("Crée un tunnel GRE entre R1 et R2 qui passe par Internet", {"R1-R2", "Internet-R1", "Internet-R2"}),
    ("Dessine un switch L3 avec les VLAN 10, 20 et 30", {"SW1-VLAN10", "SW1-VLAN20", "SW1-VLAN30"}),
])
def test_descriptions_are_drawn_whole(text, links):
    r = solve(text)
    assert {"-".join(sorted(x.ends)) for x in r.topology.links} == links
    assert not any(n for n in r.topology.nodes if not any(n in x.ends for x in r.topology.links))


def test_only_a_cost_that_can_matter_is_asked_for():
    t = net(TRIANGLE + [("C", "SRV1")])
    t.source, t.target = "A", "C"
    assert t.missing_costs() == [] and t.best().cost == 20
    t.target = "SRV1"  # now the link is on the way
    assert [x.ends for x in t.missing_costs()] == [frozenset(("C", "SRV1"))]
    # against the definition itself: the links of every path without a loop
    rng = random.Random(5)
    for _ in range(200):
        names = [f"R{i}" for i in range(rng.randint(3, 7))]
        g = net([(a, b, None if rng.random() < .5 else 1) for a, b in itertools.combinations(names, 2) if rng.random() < .4] or [("R0", "R1", 1)], nodes=names)
        g.source, g.target = names[0], names[-1]
        if g.metric != "cost":
            continue
        on, adj = set(), {}
        for x in g.links:
            adj.setdefault(x.source, set()).add(x.target)
            adj.setdefault(x.target, set()).add(x.source)

        def walk(p):
            if p[-1] == g.target:
                on.update(frozenset(e) for e in zip(p, p[1:]))
                return
            for b in adj.get(p[-1], ()):
                if b not in p:
                    walk(p + [b])
        walk([g.source])
        assert {x.ends for x in g.missing_costs()} == {x.ends for x in g.links if x.cost is None and x.ends in on}


def drawn(q, history=None):
    from vint.solve import solve
    r = solve(q, history or [])
    return r and r.topology, r


def wires(top):
    """The links by kind of device: a drawing read back whatever the names given."""
    return sorted(tuple(sorted((top.nodes[x.source].type, top.nodes[x.target].type))) for x in top.links)


def test_a_network_told_without_names():
    top, _ = drawn("Internet est relié à une box, la box à un pare-feu, le pare-feu à un switch L3, et le switch L3 à un serveur DNS, un NAS et un point d'accès Wi-Fi.")
    assert wires(top) == sorted([("box", "internet"), ("box", "firewall"), ("firewall", "l3switch"), ("dns", "l3switch"), ("l3switch", "nas"), ("ap", "l3switch")])
    top, _ = drawn("Dessine une architecture spine-leaf avec 3 spines et 6 leafs, deux serveurs derrière chaque leaf.")
    assert len(top.nodes) == 21 and len(top.links) == 30
    top, _ = drawn("Dessine deux datacenters reliés entre eux, avec chacun deux routeurs et un switch.")
    assert len(top.nodes) == 8 and len(top.links) == 9 and not top.analyse()["isolated"]
    top, _ = drawn("Dessine-moi une entreprise avec deux agences reliées au siège par un VPN.")
    assert {x.kind for x in top.links} == {"tunnel"} and len(top.links) == 2
    # not descriptions: a complaint, a question about a technique
    assert drawn("Mon PC est connecté en Wi-Fi à la box mais internet est lent.")[1] is None
    assert drawn("Le serveur est connecté au switch mais ne répond plus")[1] is None
    assert drawn("Explique-moi comment un PC est relié à une box.")[1] is None


def test_what_is_not_placed_is_said():
    _, r = drawn("Dessine un réseau avec un routeur, un switch, un onduleur et trois serveurs.")
    assert "onduleur" in r.text


def test_random_descriptions_are_drawn_as_told():
    """Trees told in sentences ("un routeur est relié à deux switchs, et chaque switch à trois ordinateurs")."""
    kinds = {"router": ("routeur", "routeurs"), "switch": ("switch", "switchs"), "firewall": ("pare-feu", "pare-feux"), "server": ("serveur", "serveurs"), "computer": ("ordinateur", "ordinateurs"), "box": ("box", "box"), "nas": ("NAS", "NAS"), "ap": ("borne Wi-Fi", "bornes Wi-Fi")}
    number = {1: "un", 2: "deux", 3: "trois", 4: "quatre", 5: "cinq"}
    fem = {"box", "ap"}
    rng = random.Random(11)

    def some(k, n):
        return f"{number[n] if n > 1 else 'une' if k in fem else 'un'} {kinds[k][n > 1]}"

    for _ in range(400):
        a, b, c, d = rng.sample(list(kinds), 4)
        n, m = rng.randint(1, 5), rng.randint(1, 5)
        how = rng.randrange(6)
        if how == 0:
            q, want = f"{some(a, 1)} est relié à {some(b, n)}, et chaque {kinds[b][0]} à {some(c, m)}.", [(a, b)] * n + [(b, c)] * (n * m)
        elif how == 1:
            q, want = f"Dessine {some(a, n)} derrière {some(b, 1)}, lui-même relié à {some(c, 1)}.", [(a, b)] * n + [(b, c)]
        elif how == 2:
            q, want = f"Fais un schéma : {some(a, 1)} devant {some(b, n)}, eux-mêmes reliés à {some(c, 1)}.", [(a, b)] * n + [(b, c)] * n
        elif how == 3:
            q, want = f"{some(a, n)} et {some(b, m)} sont connectés à {some(c, 1)}, qui est relié à {some(d, 1)}.", [(a, c)] * n + [(b, c)] * m + [(c, d)]
        elif how == 4:
            q, want = f"Schéma : {some(a, 1)} suivi d'{some(b, 1)} puis d'{some(c, 1)}, avec {some(d, n)} sur {'la' if c in fem else 'le'} {kinds[c][0]}.", [(a, b), (b, c)] + [(c, d)] * n
        else:
            q, want = f"Dessine {some(a, n)} connectés à {some(b, 1)} via {some(c, 1)}.", [(a, c)] * n + [(b, c)]
        top, _ = drawn(q[0].upper() + q[1:])
        assert top is not None and wires(top) == sorted(tuple(sorted(x)) for x in want), q


def test_a_new_network_in_a_conversation_that_has_one():
    top, r = drawn("Triangle de routeurs A, B et C en IS-IS : A-B coûte 10, B-C 10, A-C 50. Quel chemin de A vers C ?")
    h = [{"user": "...", "assistant": [{"text": r.text}, {"topology": top.to_dict()}]}]
    for q, nodes in (("Dessine une architecture spine-leaf avec 3 spines et 6 leafs, deux serveurs derrière chaque leaf.", 21), ("Un PC est connecté en Wi-Fi à une box, qui est reliée à Internet.", 3), ("Schéma : un pare-feu devant deux serveurs.", 3),
                     ("Ajoute un serveur derrière le routeur C.", 4), ("Ajoute deux serveurs derrière chaque routeur.", 9), ("Crée un quatrième routeur D.", None), ("Montre-moi le schéma.", None), ("Coupe la liaison entre B et C.", 3)):
        top2, r2 = drawn(q, h)
        assert nodes is None and (top2 is None or set("ABC") <= set(top2.nodes)) or top2 is not None and len(top2.nodes) == nodes, (q, top2 and list(top2.nodes))


def test_rip_says_too_far_not_that_no_path_is_left():
    from vint import atlas
    n = 20
    d = {"schema": 1, "protocol": "RIP", "nodes": [{"id": f"R{i}", "type": "router"} for i in range(n)],
         "links": [{"source": f"R{i}", "target": f"R{i + 1}"} for i in range(n - 1)]}
    said = lambda t: " ".join(x["text"] for x in atlas.evaluate(dict(d, path={"source": "R0", "target": t}))["statements"])
    assert "traverse 19 liens" in said("R19") and "aucun chemin" not in said("R19")
    assert "injoignable depuis" not in said("R15") and "injoignable depuis" in said("R16")
    order = said("R19").split("Points uniques", 1)[1]
    assert order.index("**R2**") < order.index("**R10**")


def test_links_between_other_devices_are_another_network():
    from vint.solve import solve
    first = solve("A-B coûte 10, B-C coûte 10, A-C coûte 50. Chemin de A vers C si B-C tombe ?", [], "fr")
    turn = [{"user": "..."}, {"assistant": [{"text": "x"}, {"topology": first.topology.to_dict()}]}]
    second = solve("R1-R2 coûte 5, R2-R3 coûte 5, R1-R3 coûte 20. Chemin de R1 vers R3 ?", turn, "fr")
    assert set(second.topology.nodes) == {"R1", "R2", "R3"}
    assert "B-C" not in " ".join(x.text for x in second.statements)
    more = solve("Ajoute les liens C-D et D-E, coût 5 chacun.", turn, "fr")
    assert {"A", "B", "C", "D", "E"} <= set(more.topology.nodes)
