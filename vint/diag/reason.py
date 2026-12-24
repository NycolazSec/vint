"""How sure each finding is, which one is the cause, and what follows from it.

A finding's fact is computed, so it is always true. Whether it is the cause of what the user sees is a
second question, with three answers:

    certain   computed, no case left where the setting still works, and it accounts for the symptom
    probable  computed, but a case where it still works is not ruled out (a route to an outside gateway)
    possible  only compatible with what is described: a cause found by its symptoms, not by calculation
    excluded  the facts show the setting works anyway (the gateway answers), or rule the cause out

When several settings are wrong, the one upstream is the primary cause; the others are secondary causes,
or consequences when they follow from it (an automatic address puts any gateway outside its network). When
the settings agree, the causes come from the symptoms and from the tests the user ran.
"""
import ipaddress

from vint.diag import systems
from vint.diag.rules import GATEWAY, Finding

RANK = {"certain": 0, "probable": 1, "possible": 2, "excluded": 3}


def _tests(c):
    s, gw = c.settings, c.gateway
    obs = s.observations
    to_gw = [o for o in obs if o.test == "ping" and o.target in ("gateway", gw)]
    out = [o for o in obs if o.test == "ping" and o.target not in ("gateway", gw, c.host) and _outside(o.target, c)]
    return to_gw, out, [o for o in obs if o.test == "dns"]


def _outside(ip, c):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global and (c.network is None or a not in c.network)


def _caveats(q, c, f):
    s, gw = c.settings, c.gateway
    to_gw, out, _ = _tests(c)
    for k in f.caveats:
        if k.code == "route":
            route = next((r for r in s.routes if r.onlink and (r.dest == gw or (r.dest == "default" and r.via == gw))), None)
            if route is not None:
                k.state, k.because = "holds", q.t(f"la table de routage montre une route vers {gw} sur l'interface", f"the routing table shows a route to {gw} on the interface")
            elif any(o.ok for o in to_gw):
                k.state, k.because = "holds", q.t("la passerelle répond au ping", "the gateway answers ping")
            elif any(o.ok for o in out):
                k.state, k.because = "holds", q.t(f"{next(o.target for o in out if o.ok)} répond : le trafic sort, donc une route mène à la passerelle", f"{next(o.target for o in out if o.ok)} answers: traffic goes out, so a route leads to the gateway")
            elif any(o.unreachable for o in to_gw):
                k.state, k.because = "excluded", q.t(f"le ping répond « Network is unreachable » : le système n'a aucune route vers {gw}", f"ping says “Network is unreachable”: the system has no route to {gw}")
            elif s.routes_known and s.system != "windows":
                k.state, k.because = "excluded", q.t(f"la table de routage que tu montres n'a aucune route vers {gw}", f"the routing table you show has no route to {gw}")
        elif k.code == "direct_link" and "internet_ko" in s.symptoms:
            k.state, k.because = "excluded", q.t("tu veux joindre Internet, et une adresse automatique ne le permet pas", "you want to reach the Internet, and an automatic address cannot")


def weigh(q, c):
    """Set each finding's level and role, and the causes the symptoms point to when no setting is wrong."""
    s = c.settings
    symptoms = set(s.symptoms) - {"lan_ok"}
    valid_dns = [d for d in c.dns if d not in c.invalid_dns]
    for f in c.findings:
        _caveats(q, c, f)
        if any(k.state == "holds" for k in f.caveats):
            f.level, f.role = "excluded", "excluded"
            continue
        f.level = "probable" if any(k.state == "open" for k in f.caveats) else "certain"
        if f.code == "dns_invalid" and len(valid_dns) > 0:
            f.level = "possible" if symptoms else f.level  # the system tries the next server: slower, not blocked
            f.effect += q.t(f" Le système essaie alors le serveur suivant ({valid_dns[0]}) : cela ralentit la résolution des noms plus que cela ne la bloque.",
                            f" The system then tries the next server ({valid_dns[0]}): that slows name resolution more than it blocks it.")
    active = [f for f in c.findings if f.role != "excluded"]
    codes = {f.code: f for f in active}
    for f in active:
        if f.code in GATEWAY and "host_special" in codes and ipaddress.ip_address(c.host).is_link_local:
            f.role, f.follows = "consequence", q.t("c'est une suite de l'adresse automatique ; à revoir une fois une vraie adresse obtenue", "it follows from the automatic address; to be seen again once a real address is obtained")
        elif f.code == "gateway_outside" and "mask_mismatch" in codes and c.other_prefix is not None:
            other = ipaddress.ip_network(f"{c.host}/{c.other_prefix}", strict=False)
            if ipaddress.ip_address(c.gateway) in other:
                f.role, f.follows = "consequence", q.t(f"elle n'est dehors qu'avec /{c.prefix} ; avec /{c.other_prefix}, elle est dans {other}. Tout dépend donc du masque vraiment appliqué",
                                                       f"it is outside only with /{c.prefix}; with /{c.other_prefix} it is in {other}. So it all depends on the mask really applied")
    causes = sorted([f for f in active if f.role != "consequence"], key=lambda f: RANK[f.level])  # stable: upstream first at the same level
    for i, f in enumerate(causes):
        f.role = "primary" if i == 0 else "secondary"
    for f in active:
        if f.role == "consequence":
            f.level = causes[0].level if causes else f.level
    gateway_wrong = any(f.code in GATEWAY for f in active)
    far = [d for d in valid_dns if c.network is not None and ipaddress.ip_address(d) not in c.network]
    if gateway_wrong and far:
        names = q.t(" et ", " and ").join(far)
        c.consequences.append((q.t(f"**Conséquence** — {'les serveurs DNS ' + names + ' sont' if len(far) > 1 else 'le serveur DNS ' + names + ' est'} hors du réseau local : tant que la passerelle est fausse, {'ils restent injoignables' if len(far) > 1 else 'il reste injoignable'}, donc les noms ne se résolvent pas non plus.",
                                   f"**Consequence** — {'the DNS servers ' + names + ' are' if len(far) > 1 else 'the DNS server ' + names + ' is'} off the local network: while the gateway is wrong {'they stay' if len(far) > 1 else 'it stays'} unreachable, so names do not resolve either."), "INFERRED"))
    explained = {x for f in active for x in f.explains}
    if active:
        c.unexplained = sorted(symptoms - explained)
    if (not causes or causes[0].level == "possible") and (s.symptom or s.observations):
        c.hypotheses = hypotheses(q, c)


def hypotheses(q, c):
    """The causes the symptoms point to when the settings agree, each with the test that tells, best first."""
    s, gw, fr = c.settings, c.gateway, q.fr
    to_gw, out, dns = _tests(c)
    sym = set(s.symptoms)
    out_ok, out_ko = any(o.ok for o in out), bool(out) and not any(o.ok for o in out)
    gw_ok, gw_ko = any(o.ok for o in to_gw), bool(to_gw) and not any(o.ok for o in to_gw)
    found = []
    if gw:
        f = Finding("gateway_down", q.t(f"le routeur ne répond pas à l'adresse {gw}", f"the router does not answer at {gw}"),
                    detail=q.t("éteint, ou il a une autre adresse" + ("" if "lan_ok" in sym else ", ou le lien (câble, Wi-Fi) est coupé"),
                               "it is off, or it has another address" + ("" if "lan_ok" in sym else ", or the link (cable, Wi-Fi) is down")),
                    check=systems.per_system(s.system, "ping", fr, target=gw))
        f.level = "excluded" if gw_ok or out_ok else "probable" if gw_ko else "possible"
        f.follows = q.t("la passerelle répond au ping", "the gateway answers ping") if gw_ok else q.t("une adresse publique répond", "a public address answers") if out_ok else ""
        if gw_ko:
            f.detail += q.t(" ; ton ping de la passerelle ne répond pas, mais certains routeurs ignorent le ping, d'où « probable »",
                            "; your ping of the gateway gets no answer, but some routers ignore ping, hence “probable”")
            f.check = q.t(f"{systems.per_system(s.system, 'neighbours', fr)} : si {gw} y figure avec une adresse physique (MAC), le routeur est bien là et ignore seulement le ping",
                          f"{systems.per_system(s.system, 'neighbours', fr)}: if {gw} is listed with a physical (MAC) address, the router is there and only ignores ping")
        found.append(f)
    if sym & {"internet_ko", "names_ko"} or out or dns:
        public = next((d for d in c.dns if d not in c.invalid_dns and _outside(d, c)), None)
        f = Finding("upstream", q.t("la connexion Internet du routeur ou de la box", "the router's own Internet connection"),
                    check=systems.per_system(s.system, "ping", fr, target=public) if public else
                    q.t("une adresse publique, par exemple ", "a public address, for example ") + systems.per_system(s.system, "ping", fr, target="1.1.1.1"))
        f.level = "excluded" if out_ok else "probable" if out_ko and (gw_ok or "lan_ok" in sym) else "possible"
        f.follows = q.t("une adresse publique répond", "a public address answers") if out_ok else ""
        if out_ko:
            f.detail = q.t(f"ton ping de {next(o.target for o in out)} ne répond pas", f"your ping of {next(o.target for o in out)} gets no answer")
            f.check = q.t("l'état de la connexion sur le routeur ou la box (voyants, page d'administration)", "the connection status on the router (lights, admin page)")
        found.append(f)
        server = next((d for d in c.dns if d not in c.invalid_dns), None)
        f = Finding("dns_server", q.t(f"la résolution des noms : le serveur DNS {server} ne répond pas" if server else "la résolution des noms (DNS)",
                                      f"name resolution: the DNS server {server} does not answer" if server else "name resolution (DNS)"),
                    check=systems.per_system(s.system, "dns", fr, server=server) if s.system in (None,) + systems.DESKTOPS else "")
        ko, ok = any(not o.ok for o in dns), any(o.ok for o in dns)
        f.level = "excluded" if ok else "certain" if ko and out_ok else "probable" if ko or (out_ok and "names_ko" in sym) else "possible"
        f.follows = q.t("la résolution des noms marche", "name resolution works") if ok else ""
        if ko:
            f.detail = q.t("ton nslookup n'obtient pas de réponse" + (", alors qu'une adresse publique répond" if out_ok else ""),
                           "your nslookup gets no answer" + (", while a public address answers" if out_ok else ""))
            f.check = ""
            f.fix = [q.t("**Solution** : remettre en route ce serveur, ou en mettre un autre (celui de la box ou du fournisseur d'accès, ou un serveur public).",
                         "**Fix**: bring that server back, or set another one (the router's, the provider's, or a public one).")]
        found.append(f)
    if "intermittent" in sym:
        found.append(Finding("duplicate", q.t(f"une autre machine du réseau a la même adresse {c.host}", f"another machine on the network has the same address {c.host}"),
                             check=q.t(f"débrancher cette machine, puis faire `ping {c.host}` depuis une autre : si quelque chose répond, l'adresse est déjà prise",
                                       f"unplug this machine, then run `ping {c.host}` from another one: if something answers, the address is taken"), level="possible"))
    return sorted(found, key=lambda f: RANK[f.level])
