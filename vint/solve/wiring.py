"""A network described in sentences, with devices that have no name.

"Internet est relié à une box, la box à un pare-feu", "un load balancer devant
trois serveurs", "deux datacenters avec chacun deux routeurs et un switch",
"un serveur sur chaque switch".

The text is cut into groups of devices ("trois PC", "la box", "chaque switch")
and what stands between two groups is one relation: linked to, behind, in front
of, with, through, or a list that goes on. The groups become devices at the
end, once the number of each is known ("chaque" multiplies). What could not be
placed is said (left()), never dropped in silence.
"""
import re
from dataclasses import dataclass, field

from vint.family import fold

# between two groups, accents and capitals gone
LINK = (r"\b(?:relie[es]*|connecte[es]*|raccorde[es]*|branche[es]*|rattache[es]*|interconnecte[es]*|linked|connected|attached|plugged|wired|connects?|links?|joined)\b|\bvers\b|->|→|\bsuivie?s? d|\bfollowed by\b|\bmene\b|\bdessert|\balimente")
BEHIND = r"\bderriere\b|\bbehind\b|\bsous\b|\bunder\b|\bsur\b|\bon\b|\bdans\b|\bin\b|\bpar\b|\bper\b|\bpour\b|\bfor\b|\bat\b"
STRICT_BEHIND = r"\bderriere\b|\bbehind\b|\bsous\b|\bunder\b|\bsur\b"
FRONT = r"\bdevant\b|\bin front of\b|\bprotege\b|\bprotects?\b"
FOLLOWED = r"\bsuivie?s? d|\bfollowed by\b"
WITH = r"\bavec\b|\bwith\b|\bcomprenant\b|\bcontenant\b|\bcontaining\b"
HAS = r"\b(?:ont|possedent?|contien(?:t|nent)|comprend(?:nent)?|heberge(?:nt)?|dispose(?:nt)?|has|have|contains?|hosts?)\b"
VIA = r"\bvia\b|\bthrough\b|\ba travers\b|\ben passant par\b|\bpar l'intermediaire d"
SELF = r"\bqui\b|\bwhich\b|\bthat\b|\blui-meme|\belles?-memes?|\beux-memes|\bitself\b|\bthemselves\b|\blaquelle\b|\blequel\b"
AMONG = r"\b(?:relie|connecte|raccorde|interconnecte)[es]*(?: directement)?(?: en (?:lacp|etherchannel|agregat|trunk))? (?:entre (?:eux|elles)|ensemble|l'une? a l'autre|par (?:(?:un|une|\d+) )?(?:liens?|liaisons?|fibres?|cables?|tunnels?|vpn))|\b(?:linked|connected) (?:together|to each other|by (?:(?:an?|\d+) )?(?:links?|fib(?:er|re)s?|cables?|tunnels?|vpn))"
EACH = r"chaque|chacune? des|each(?: of the)?|every|tous les|toutes les|all the"
ONE_EACH = r"\bchacune?\b|\beach\b|\brespectivement\b"
VAGUE = r"sites?|villes?|cities|noeuds?|nodes?|equipements?|devices?|as"
NEAR = {"switch": ("l3switch",), "server": ("dns", "dhcp", "proxy", "vm", "nas"), "l3switch": ("switch",)}


@dataclass
class Group:
    typ: str
    n: int
    word: str
    names: list = field(default_factory=list)
    ids: list = field(default_factory=list)  # filled when the devices are made


@dataclass
class Phrase:
    group: Group
    start: int
    end: int
    new: bool  # introduced here, not referred to
    each: bool = False


def phrases(t, f, known=()):
    """The groups of devices of a text, in order. t and f have the same length."""
    from vint.solve import graph as g
    p = re.compile(rf"(?<![\w-])(?:(?P<n>\d+)\s+|(?P<each>{EACH})\s+|(?P<one>une?|an?|one|des|some)\s+|(?P<ref>les?|la|the|l'|ces?|cette|leurs?|ses|son|sa|its|their)\s*)?(?P<ord>{g.ORDINAL})(?P<adj>(?:grand|petit|gros|simple|central|single|small|big|main) )?(?P<d>{g.DEVICE})(?![\w-])")
    out = []
    for m in p.finditer(f):
        word, typ = m.group("d"), g.dtype(m.group("d"))
        if typ == "as" and not (m.group("n") or m.group("one")) or typ == "pop" and m.group("one") is None and m.group("n") is None:
            continue
        if word == "vlan" or word == "vlans" or word == "dmz":
            return []  # read elsewhere, with their numbers
        end = m.end()
        extra = re.match(r"(?: (?:internet|wifi|web|physiques?|central[e]?|principal[e]?|unique|virtuels?|manageables?))+(?![\w-])", f[end:])
        if extra and typ not in ("internet", "cloud"):
            end += extra.end()
        names = re.match(rf"\s*(?::|nomme[es]*|appele[es]*|named|called)?\s*((?:{g.NAME})(?:\s*(?:,|et|and|&)\s*(?:{g.NAME}))*)(?!\w)", t[end:])
        names = [x for x in re.findall(g.NAME, names.group(1)) if g.is_name(x) and fold_type(x) is None] if names else []
        n = int(m.group("n")) if m.group("n") else 1
        if names and len(names) == max(n, 1):
            end = end + re.match(rf".*?{re.escape(names[-1])}(?!\w)", t[end:]).end()
        else:
            names = []
        each, ref = bool(m.group("each")), bool(m.group("ref"))
        old = refer(out, typ, word) if (ref or each or typ in g.NAMED or m.group("one") is None and m.group("n") is None) and not m.group("ord") else None
        if old is not None:
            out.append(Phrase(old, m.start(), end, False, each))
        elif each:
            out.append(Phrase(Group(typ, 0, word), m.start(), end, False, True))  # among the devices already there
        else:
            out.append(Phrase(Group(typ, n, word, names), m.start(), end, True))
    return out


def fold_type(name):
    from vint.solve import graph as g
    return True if re.fullmatch(g.DEVICE, fold(name)) else None


def refer(out, typ, word):
    """The group that "la box" or "chaque switch" names: the last one of this kind."""
    seen = [p.group for p in out]
    return next((x for x in reversed(seen) if x.typ == typ and (stem(x.word) == stem(word) or typ not in ("switch", "server", "router"))),
                next((x for x in reversed(seen) if x.typ in NEAR.get(typ, ()) and stem(x.word) == stem(word)), None))


def stem(word):
    return re.sub(r"\W|(?:es|s)$", "", word.split()[0])


def relations(ps, f, raw):
    """[(left groups, right groups, per: None/"left"/"right", kind)], or None when nothing links the groups."""
    out, subject, objects, verb, mode, last, holds = [], [], [], False, None, None, False
    gaps = [f[a.end:b.start] for a, b in zip(ps, ps[1:])] + [""]
    real = [raw[a.end:b.start] for a, b in zip(ps, ps[1:])] + [""]

    kinds = []

    def kind(k):
        s = re.sub(AMONG, " ", gaps[k])
        bare = s.strip(" ,;")
        if re.search(VIA, s):
            return "via"
        if re.search(HAS, s) or ps[k].each and (bare == "a" and "à" not in real[k] or re.match(r"est equipee? d", bare)):
            return "has"
        if re.search(FOLLOWED, s) or re.search(r"\bpuis\b|\bthen\b", s) and "chain" in kinds and not re.search(LINK, s):
            return "chain"
        if re.search(WITH, s):
            return "with"
        if re.search(LINK, s):
            return "link"
        if re.search(FRONT, s):
            return "front"
        if re.search(BEHIND if ps[k + 1].each else STRICT_BEHIND, s):
            return "behind"
        if re.fullmatch(r"(?:et |and |puis )?(?:a|au|aux|to)(?: l')?", bare):
            if re.match(r"\s*(?:,|et\b|and\b|puis\b)", s):
                return "more"  # "relié à X et à Y"
            return "same" if verb or "à" in real[k] else None
        if re.fullmatch(r"(?:[,;.:+&\s]|\bet\b|\band\b|\bpuis\b|\bthen\b|\bplus\b|\bainsi que\b|\bas well as\b|\ben\b|\bcentre\b|\bau\b|\bbgp\b|\bospf\b|\bisis\b)*", s):
            return "list"
        return None

    for k in range(len(ps) - 1):
        kinds.append(kind(k))
        verb = verb or kinds[-1] == "link"
    kinds.append(None)
    for k, p in enumerate(ps):
        how, before = (kinds[k - 1], gaps[k - 1]) if k else (None, "")
        after = kinds[k]
        inside = re.search(AMONG, f[p.end:ps[k + 1].start if k + 1 < len(ps) else len(f)].split(".")[0])
        if inside and p.group.n >= 2:
            out.append(([p.group], [p.group], "among", inside.group(0)))
        starts = after in ("link", "same", "behind", "front", "has", "chain") and not re.search(SELF, gaps[k])  # it is the subject of what follows
        cut = k and re.search(r"[.;]", before)
        if how in (None, "list") or cut and how == "list":
            if starts or not subject and not objects or cut or mode is None:
                if starts and mode is not None or cut:
                    subject, objects, mode = [p], [], None
                else:
                    subject = subject + [p]
            elif mode == "behind":
                subject, objects, mode = [p], [], None  # "X behind Y, and three servers": the list goes on elsewhere
            else:
                objects.append(p)
                out.append((*pair(subject, [p], mode), before) if not holds else hold(subject, [p], out))
            continue
        if how == "via":
            if out and last:
                a, b = last
                out.pop()
                out += [([x.group for x in a], [p.group], None, "via"), ([p.group], [x.group for x in b], None, "via")]
                subject, objects, mode = [p], [], "link"
            continue
        if how == "with":
            if starts:
                subject, objects, mode, holds = [p], [], None, False
                continue
            if not (objects or subject):
                subject = [p]
                continue
            holds = bool(re.search(ONE_EACH, before)) or any(x.each for x in subject)
            # "chacun" speaks of the group in the plural said last
            subject = [next((x for x in reversed(ps[:k]) if x.group.n != 1), ps[k - 1])] if holds else (objects or subject)[-1:]
            objects, mode = [p], "link"
        elif how == "has":
            holds, subject, objects, mode = True, [ps[k - 1]], [p], "link"
        elif how == "more":
            objects.append(p)
        else:
            if how == "chain" or re.search(SELF, before) or objects and ps[k - 1] in objects:
                subject = [ps[k - 1]]
            objects, mode, holds = [p], "link" if how in ("link", "same", "chain") else how, False
        tail = re.split(r"[.;,]", f[p.end:ps[k + 1].start if k + 1 < len(ps) else len(f)])[0]  # "... au siège par un VPN"
        out.append(hold(subject, [p], out) if holds else (*pair(subject, [p], mode), before + (" " + tail if re.match(r"\s*(?:par|via|over|en|through|by)\b", tail) else "")))
        last = (subject, [p])
    return [r for r in out if r]


def pair(subject, objects, mode):
    per = "right" if any(x.each for x in objects) else "left" if any(x.each for x in subject) else None
    a, b = [x.group for x in subject], [x.group for x in objects]
    return (b, a, {"right": "left", "left": "right"}.get(per)) if mode == "behind" else (a, b, per)


def hold(subject, objects, out):
    """ "avec chacun deux routeurs et un switch": the switch goes under the routers of the same site."""
    if out and out[-1][2] == "hold" and out[-1][0] == [subject[0].group]:
        out[-1][1].extend(x.group for x in objects)
        return None
    return [subject[0].group], [x.group for x in objects], "hold", ""


def wire(t, f, raw, top, turn, cost, lang):
    """Fills a new topology from a text without named links. False when it says nothing of how devices are linked."""
    from vint.solve import graph as g
    if re.search(dict(g.SHAPES)["spine"], f):
        return False  # its links follow from its shape
    ps = phrases(t, f)
    if len({id(p.group) for p in ps}) < 1 or any(p.each and p.group.n == 0 for p in ps):
        return False
    rel = relations(ps, f, raw)
    if not rel or all(r[2] == "among" for r in rel) and len({id(p.group) for p in ps}) == 1:
        return False
    if cost is None and re.search(r"\b(?:cout|cost|metrique|metric)\D{0,14}\d", f):
        return False  # costs of links that have no name: read by nobody here
    fr = lang == "fr"
    groups = list({id(p.group): p.group for p in ps}.values())
    for a, b, per, _ in rel:  # "un serveur sur chaque switch": as many as there are switches
        for one, many in ((b, a),) if per in ("left", "hold") else ((a, b),) if per == "right" else ():
            times = sum(x.n for x in many)
            for x in one:
                if any(p.group is x and p.new for p in ps):
                    x.n *= times
    if sum(x.n for x in groups) > 200:
        return False
    for x in groups:
        for i in range(x.n):
            n = x.names[i] if i < len(x.names) else g.free_name(top, x.typ, x.n, not turn.r_names, g.CALLED.get(x.word))
            top.add_node(n, x.typ, n)
            x.ids.append(n)
            turn.changes.append(("add_node", (n, x.typ)))

    def link(a, b, kind="physical"):
        if a != b and top.link(a, b) is None:
            top.add_link(a, b, cost, kind=kind)
            turn.changes.append(("add_link", (a, b, cost)))

    for a, b, per, words in rel:
        kind = "tunnel" if re.search(g.TUNNEL, words) and not re.search(r"\bpasserelle|\bgateway", words) else "physical"
        left, right = [n for x in a for n in x.ids], [n for x in b for n in x.ids]
        if per == "among":
            for x, y in zip(left, left[1:] + (left[:1] if len(left) > 2 else [])):
                link(x, y, kind)
            m = re.search(r"\b(\d+) (?:liens|liaisons|fibres|cables|links|fib)", words)
            if m and int(m.group(1)) > 1:
                turn.assumptions.append(f"Les {m.group(1)} liens parallèles sont dessinés comme un seul trait." if fr else f"The {m.group(1)} parallel links are drawn as one line.")
            if len(left) > 2:
                turn.assumptions.append("Tu n'as pas dit dans quel ordre ils sont reliés entre eux : je les ai mis en anneau." if fr else "You did not say in which order they are linked together: I put them in a ring.")
        elif per == "hold":
            layers = sorted(b, key=lambda x: g.RANK.get(x.typ, 7))
            for i, one in enumerate(left):
                above = [one]
                for x in layers:
                    k = len(x.ids) // len(left)
                    mine = x.ids[i * k:(i + 1) * k]
                    for m in mine:
                        for u in above:
                            link(u, m, kind)
                    if g.RANK.get(x.typ, 7) < 7:
                        above = mine
            if len(layers) > 1:
                turn.assumptions.append("Dans chacun, j'ai rangé les équipements dans l'ordre habituel, du plus proche d'Internet aux machines." if fr else "Inside each one, I placed the devices in the usual order, from the closest to the Internet to the machines.")
        elif per and left and right:
            one, many = (right, left) if per == "left" else (left, right)
            k = max(1, len(one) // len(many))
            for i, m in enumerate(many):
                for x in one[i * k:(i + 1) * k] or one:
                    link(m, x, kind)
        else:
            for x in left:
                for y in right:
                    link(x, y, kind)
            if len(left) > 1 and len(right) > 1:
                turn.assumptions.append("Chacun est relié à tous ceux d'en face." if fr else "Each one is linked to all those on the other side.")
    turn.assumptions = list(dict.fromkeys(turn.assumptions))
    return True


PER_EACH = r"(?:(?:derriere|behind|sur|on|sous|under|par|per|pour|for|dans|in|a|au|to|at|(?:relie|connecte|branche|linked|connected|attached)[es]*(?: a| au| to| sur)?)\s+)"


def per_each(f, top, turn, cost, lang):
    """ "deux serveurs derrière chaque leaf" in a network that is already there. True when it was done."""
    from vint.solve import graph as g
    done = False
    for m in re.finditer(rf"(?<![\w-])(\d+|une?|an?|one)\s+({g.DEVICE})\s+{PER_EACH}(?:{EACH})\s+({g.DEVICE})(?![\w-])", f):
        n = int(m.group(1)) if m.group(1).isdigit() else 1
        typ, to = g.dtype(m.group(2)), m.group(3)
        head = stem(to)
        there = [x for x in top.nodes if head in ("leaf", "leav", "spine") and x.lower().startswith(head[:4])] or [x for x in top.nodes if top.nodes[x].type == g.dtype(to)] or [x for x in top.nodes if top.nodes[x].type in NEAR.get(g.dtype(to), ())]
        if not there or n * len(there) > 400 or any(top.nodes[x].type == typ for x in there):
            continue
        for a in there:
            for _ in range(n):
                x = g.free_name(top, typ, 99, False, g.CALLED.get(m.group(2)))
                top.add_node(x, typ, x)
                top.add_link(a, x, cost)
                turn.changes += [("add_node", (x, typ)), ("add_link", (a, x, cost))]
        done = True
    return done


THINGS = (r"\b(?:reseau|network|schema|synoptique|diagram\w*|carte|map|plan|topolog\w+|architecture|infrastructure|maquette|exemple|example|dessin|drawing|triangle|etoile|star|anneau|ring|carre|square|losange|boucle|loop|cercle|chaine|ligne|line|maillage|mesh|liens?|links?|liaisons?|tunnels?|vpn|fibres?|cables?"
          r"|couts?|costs?|metriques?|metrics?|poids|weight|latences?|latency|debits?|chemins?|paths?|pannes?|failures?|entreprises?|compan(?:y|ies)|pme|societes?|maisons?|home|bureaux?|office|petite?s?|grande?s?|gros(?:se)?s?|simple|autre|nouveau|nouvelle|new|small|big|large|zones?|areas?|etages?|niveaux?|couches?|layers?|cotes?|sides?|paires?|pair"
          r"|hub|spokes?|spines?|lea(?:f|fs|ves)|peu|fois|ms|s|km|m|go|mo|[gmk]b\w*|[gmk]bit\w*|route\w*|central\w*|meme|seule?|single|unique|haute|high|full|complet|complete|redondan\w*|redundan\w*|dual|double|point\w*|sauts?|hops?|de|of)\b")


def unknown(t, f):
    """What a request for a drawing counts among its devices and Vint has no device for: "un cluster Kubernetes"."""
    taken = [(p.start, p.end) for p in phrases(t, f)]
    out = []
    for m in re.finditer(r"(?<![\w'-])(?:une?|\d+|an?|des) ([a-z][\w-]+)((?: [A-Z][\w-]+)*)", t):
        if any(a < m.end() and m.start() < b for a, b in taken) or re.match(THINGS, fold(m.group(1))):
            continue
        out.append(m.group(0))
    return out


def left(t, f, top, named=False):
    """The groups of a new network's text that have fewer devices in the drawing than said: [(count, word)]."""
    from collections import Counter
    want, words = Counter(), {}
    ps = phrases(t, f)
    for p in ps:
        if p.new and not re.fullmatch(VAGUE, p.group.word) and (not named or re.match(r"\d|un|an? |one", f[p.start:])):
            want[p.group.typ] += p.group.n
            words.setdefault(p.group.typ, []).append(f[p.start:p.end])
    have = Counter(x.type for x in top.nodes.values())
    out = []
    for typ, n in want.items():
        kin = (typ, *NEAR.get(typ, ()))
        if sum(have[k] for k in kin) < n:
            out += words[typ]
    return out


FILLER = r"\b(?:differente?s?|different|puis|then|haute|disponibilite|high|availability|redondante?s?|redundant|cluster|actif|passif|soi|le|la|les|l|un|une|des|du|de|d|a|au|aux|et|en|est|sont|the|a|an|is|are|and|of|to|it|its|qui|il|elle|ils|elles|eux|lui|meme|memes|which|that|wifi|filaire|ethernet|fibre|cuivre|lacp|etherchannel|trunk|ospf|isis|rip|bgp|vrrp|hsrp|cout|costs?|metrique|metric|partout|chacune?|each|chaque|every|centre|center|middle|central|reseau|network|directement|directly|entre|between|together|ensemble|liens?|links?|liaisons?|tunnels?|vpn|complet|full|soit|soient|voici|avec|with|on|j|ai|we|have)\b"


def told(t, f, raw):
    """True when the message is nothing but the description of a network: "Deux switchs reliés à un routeur."
    One word that says something else ("... mais il est lent") and it is not."""
    from vint.solve import graph as g
    if "?" in t:
        return False
    ps = phrases(t, f)
    if not ps or any(p.each and p.group.n == 0 for p in ps) or sum(p.group.n for p in ps if p.new) < 2:
        return False
    if not relations(ps, f, raw) and not (any(re.search(p, f) for _, p in g.SHAPES) and any(p.group.n > 1 for p in ps)):
        return False
    rest = f
    for p in reversed(ps):
        rest = rest[:p.start] + " " * (p.end - p.start) + rest[p.end:]
    for w in (*(p for _, p in g.SHAPES), AMONG, VIA, SELF, WITH, HAS, FRONT, LINK, BEHIND, FILLER, r"\d+"):
        rest = re.sub(w, " ", rest)
    return not re.search(r"[a-z]{2}", rest)


def whole(t, f, raw):
    """True when a message describes a network by itself: a shape and its devices, or groups linked together."""
    from vint.solve import graph as g
    ps = phrases(t, f)
    new = sum(p.group.n for p in ps if p.new)
    if new < 2 or any(p.each and p.group.n == 0 for p in ps):
        return False
    return any(re.search(p, f) for _, p in g.SHAPES) or len({id(p.group) for p in ps if p.new}) > 1 or bool(relations(ps, f, raw))
