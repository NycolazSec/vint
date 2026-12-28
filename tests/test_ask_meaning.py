"""Firewall sentences made by the thousand from requests whose meaning is known: what comes out is the rules asked for, or
a question back, never other rules. Each request is one of six (open, close, only for A, for all but A, for A, not for A),
said in many ways, on one to three services, alone or two in one sentence."""
import random

import pytest

from vint.host import ask, subject

EN_SERVICES = {"ssh": (22, "tcp"), "https": (443, "tcp"), "mysql": (3306, "tcp"), "redis": (6379, "tcp"), "port 8080": (8080, "tcp"), "port 25565": (25565, "tcp"),
               "51820/udp": (51820, "udp"), "grafana": (3000, "tcp"), "the postgres port": (5432, "tcp"), "9001": (9001, "tcp")}
FR_SERVICES = {"ssh": (22, "tcp"), "https": (443, "tcp"), "mysql": (3306, "tcp"), "redis": (6379, "tcp"), "le port 8080": (8080, "tcp"), "le port 25565": (25565, "tcp"),
               "51820/udp": (51820, "udp"), "grafana": (3000, "tcp"), "postgres": (5432, "tcp"), "9001": (9001, "tcp")}
EN_PLACES = {"10.1.2.3": "10.1.2.3", "10.1.2.4": "10.1.2.4", "192.168.50.0/24": "192.168.50.0/24", "203.0.113.9": "203.0.113.9", "my local network": "192.168.1.0/24"}
FR_PLACES = {"10.1.2.3": "10.1.2.3", "10.1.2.4": "10.1.2.4", "192.168.50.0/24": "192.168.50.0/24", "203.0.113.9": "203.0.113.9", "mon réseau local": "192.168.1.0/24"}
EN = {
    "open": """open {s}
        allow {s}
        allow {s} for everyone
        let everyone reach {s}
        keep {s} open
        unblock {s}
        allow anyone to access {s}
        I want {s} open
        allow incoming connections to {s}
        please open {s}
        let {s} through
        accept {s} from anywhere""",
    "close": """close {s}
        block {s}
        deny {s}
        don't allow {s}
        do not allow {s}
        never allow {s}
        dont open {s}
        no longer allow {s}
        stop allowing {s}
        block {s} for everyone
        deny everyone access to {s}
        drop {s}
        reject {s}
        don't let anyone reach {s}
        let nobody reach {s}
        allow no one on {s}
        {s} must be blocked
        I don't want {s} open
        nobody should reach {s}
        block all access to {s}
        refuse {s} from everyone
        deny all connections to {s}
        {s} should not be reachable
        shut {s}""",
    "only": """allow {s} only from {a}
        only allow {s} from {a}
        allow only {a} to reach {s}
        only {a} may access {s}
        allow {s} from {a} only
        allow {s} from {a} and nobody else
        allow {s} from {a} and no one else
        block {s} except from {a}
        block {s} for everyone except {a}
        deny {s} to everyone but {a}
        don't let anyone but {a} reach {s}
        nobody but {a} should reach {s}
        restrict {s} to {a}
        limit {s} to {a}
        allow {s} from {a} and block it for everyone else
        allow {s} exclusively from {a}
        {s} only for {a}
        let only {a} use {s}
        allow {a} to reach {s}, block everyone else
        close {s} to everyone except {a}
        {s} should only be reachable from {a}
        no one except {a} may reach {s}
        allow {s} just from {a}
        from {a} only, allow {s}
        block everyone except {a} from {s}""",
    "except": """allow {s} for everyone except {a}
        allow {s} from anywhere but not from {a}
        allow everyone but {a} to reach {s}
        let everyone except {a} use {s}
        open {s} to all except {a}
        open {s} to everyone but {a}
        allow {s} except from {a}
        allow {s}, but not from {a}
        open {s} unless it comes from {a}
        allow anyone other than {a} to reach {s}
        everyone except {a} may use {s}
        allow {s} from all but {a}""",
    "from": """allow {s} from {a}
        let {a} reach {s}
        open {s} for {a}
        allow {a} to access {s}
        accept {s} from {a}
        permit {s} from {a}
        allow {a} on {s}
        from {a}, allow {s}
        unblock {s} for {a}""",
    "deny": """block {s} from {a}
        deny {s} from {a}
        don't allow {s} from {a}
        block {a} from {s}
        deny {a} access to {s}
        never let {a} reach {s}
        stop {a} from reaching {s}
        refuse {s} from {a}
        don't let {a} use {s}
        {a} must not reach {s}
        no longer allow {s} from {a}
        keep {a} away from {s}
        keep {a} out of {s}
        reject {s} coming from {a}""",
}
FR = {
    "open": """ouvre {s}
        autorise {s}
        autorise {s} pour tout le monde
        laisse {s} ouvert
        débloque {s}
        je veux ouvrir {s}
        laisse passer {s}
        ouvre {s} à tous
        accepte {s} de partout
        tu peux ouvrir {s} stp""",
    "close": """ferme {s}
        bloque {s}
        interdis {s}
        n'autorise pas {s}
        n'ouvre jamais {s}
        n'autorise plus {s}
        ne laisse personne accéder à {s}
        ne laisse pas passer {s}
        arrête d'autoriser {s}
        refuse {s} à tout le monde
        bloque {s} pour tous
        je ne veux plus que {s} soit ouvert
        personne ne doit accéder à {s}
        ne laisse rien passer sur {s}
        interdit à tout le monde d'accéder à {s}
        {s} doit être fermé
        coupe {s}""",
    "only": """autorise {s} seulement depuis {a}
        autorise seulement {a} sur {s}
        n'autorise {s} que depuis {a}
        n'autorise que {a} sur {s}
        bloque {s} sauf pour {a}
        bloque {s} pour tout le monde sauf {a}
        ferme {s} à tous sauf {a}
        limite {s} à {a}
        réserve {s} à {a}
        autorise {s} uniquement pour {a}
        seul {a} peut accéder à {s}
        seul {a} doit accéder à {s}
        ouvre {s} pour {a} et ferme pour les autres
        ouvre {s} à {a} et à personne d'autre
        ne laisse personne sauf {a} accéder à {s}
        {s} uniquement depuis {a}
        autorise {s} depuis {a} et bloque le reste du monde
        interdis {s} à tous sauf {a}
        ne laisse que {a} accéder à {s}
        personne à part {a} ne doit accéder à {s}
        autorise {s} depuis {a} et pas les autres""",
    "except": """autorise {s} pour tout le monde sauf {a}
        ouvre {s} à tous sauf {a}
        laisse tout le monde sauf {a} accéder à {s}
        autorise {s} sauf depuis {a}
        autorise {s} mais pas depuis {a}
        ouvre {s} à tout le monde à part {a}
        tout le monde sauf {a} peut accéder à {s}
        ouvre {s} sauf pour {a}""",
    "from": """autorise {s} depuis {a}
        ouvre {s} pour {a}
        laisse {a} accéder à {s}
        autorise {a} à accéder à {s}
        accepte {s} depuis {a}
        autorise {a} sur {s}
        depuis {a}, autorise {s}""",
    "deny": """bloque {s} depuis {a}
        interdis {s} à {a}
        n'autorise pas {s} depuis {a}
        empêche {a} d'accéder à {s}
        refuse {s} venant de {a}
        ne laisse pas {a} accéder à {s}
        n'autorise plus {s} depuis {a}
        {a} ne doit pas accéder à {s}
        {a} ne doit plus accéder à {s}
        bloque {a} sur {s}
        ne laisse jamais {a} accéder à {s}""",
}
EN_AROUND = ["ufw {}", "with ufw, {}", "{} with ufw", "{} (iptables)", "hi, ufw: {} thanks"]
FR_AROUND = ["ufw {}", "avec ufw, {}", "{} avec ufw", "{} (iptables)", "salut, ufw : {} merci"]
EN_JOIN, FR_JOIN = [" and ", ", ", "; ", ". ", " but ", ", then ", " and also "], [" et ", ", ", "; ", ". ", " mais ", ", puis ", " et aussi "]


def wanted(kind, service, place):
    (port, proto), everyone = service, ""
    return {"open": {(True, port, proto, everyone)}, "close": {(False, port, proto, everyone)}, "only": {(True, port, proto, place), (False, port, proto, everyone)},
            "except": {(False, port, proto, place), (True, port, proto, everyone)}, "from": {(True, port, proto, place)}, "deny": {(False, port, proto, place)}}[kind]


def phrase(rng, fr, services):
    """(the sentence of one request on these services, its rules, whether it has no verb of its own)."""
    names, places, table = (FR_SERVICES, FR_PLACES, FR) if fr else (EN_SERVICES, EN_PLACES, EN)
    kind = rng.choice(list(table))
    said, last = rng.choice([x.strip() for x in table[kind].split("\n")]), " et " if fr else rng.choice([" and ", " & "])
    where = rng.sample(list(places), rng.randint(1, 2) if len(services) != 2 else 1)
    several = lambda x: (", ".join(x[:-1]) + last if len(x) > 1 else "") + x[-1]  # noqa: E731
    rules = {r for s in services for a in where for r in wanted(kind, names[s], places[a])}
    return said.format(s=several(services), a=several(where)), rules, kind == "only" and said.startswith("{s} ") and not any(w in said for w in ("should", "must", "doit"))


def got(q, fr):
    p = ask.read(q, subject.read(q), "fr" if fr else "en")
    return None if p is None or isinstance(p, ask.Unclear) else ({(r.allow, r.port, r.proto, r.source) for r in p.rules}, p.refuse_rest)


@pytest.mark.parametrize("seed", range(4))
def test_one_request(seed):
    rng, answered = random.Random(seed), 0
    for _ in range(1500):
        fr = rng.random() < 0.5
        said, rules, _ = phrase(rng, fr, rng.sample(list(FR_SERVICES if fr else EN_SERVICES), rng.randint(1, 3)))
        q = rng.choice(FR_AROUND if fr else EN_AROUND).format(said)
        x = got(q, fr)
        assert x is None or x == (rules, False), (q, x, rules)
        answered += x is not None
    assert answered > 1000  # to ask back each time would be safe, and useless


@pytest.mark.parametrize("seed", range(4))
def test_two_requests_in_one_sentence(seed):
    rng, answered, asked = random.Random(100 + seed), 0, 0
    for _ in range(2000):
        fr = rng.random() < 0.5
        a, b = rng.sample(list(FR_SERVICES if fr else EN_SERVICES), 2)
        (one, first, _), (two, second, bare), join = phrase(rng, fr, [a]), phrase(rng, fr, [b]), rng.choice(FR_JOIN if fr else EN_JOIN)
        if bare and join.strip() in ("and", "et", ",", "and also", "et aussi"):
            continue  # "open ssh and https only from A": of both, or of the second? A person would ask too
        q = rng.choice(FR_AROUND if fr else EN_AROUND).format(one + join + two)
        x = got(q, fr)
        assert x is None or x == (first | second, False), (q, x, first | second)
        answered, asked = answered + (x is not None), asked + 1
    assert answered > asked * 0.5  # both readers have to find the same rules; what only one of them reads is asked again
