"""The answer a Check calls for, in the question's language, each statement with its origin."""
import ipaddress
from fractions import Fraction as F

from vint.solve.base import S, need


def answer(q, c):
    lang = q.lang
    if c.form == "conflict":
        twice = c.conflict
        return S("subnet", lang, q.t(f"**Conflit d'adresses : {twice[0]} est donnée à plusieurs machines.**", f"**Address conflict: {twice[0]} is given to several machines.**"),
                 (q.t("Sur un même réseau, deux machines ne peuvent pas avoir la même adresse : les réponses vont tantôt à l'une, tantôt à l'autre, et les deux perdent des connexions.",
                      "On one network two machines cannot share an address: replies go now to one, now to the other, and both lose connections."), "INFERRED"),
                 (q.t("**Solution** : donner à chacune une adresse libre du réseau, ou laisser le DHCP les attribuer.", "**Fix**: give each one a free address of the network, or let DHCP assign them."), "INFERRED"),
                 method="ipaddress", data={"conflict": twice})
    problems = c.findings
    if c.form == "no_prefix":
        if problems:
            return S("subnet", lang, *[x for f in problems for x in f.statements], method="ipaddress", value=problems[0].code, data={"problems": [f.code for f in problems]})
        return need("subnet", lang, "le masque ou le préfixe de l'adresse (par exemple 255.255.255.0 ou /24)", "the address's mask or prefix (for example 255.255.255.0 or /24)", "ipaddress", {"address": c.host})
    host, gw, net, p, lo, hi = c.host, c.gateway, c.network, c.prefix, c.first, c.last
    if c.form == "host_route":
        # A host route gives us no separate on-link address to suggest.
        missing = q.t("la route vers la passerelle", "the route to the gateway")
        return S("subnet", lang,
                 q.t(f"Le préfixe /32 désigne uniquement {host}.", f"The /32 prefix covers only {host}."),
                 (q.t(f"Quelle route est configurée pour joindre la passerelle {gw} sur cette interface ?",
                      f"Which route is configured to reach gateway {gw} on this interface?"), "UNKNOWN"),
                 missing=[missing], method="ipaddress", data={"network": str(net), "prefix": p})
    ok, bad = "✅", "❌"
    codes = [f.code for f in problems]
    host_bad = any(x in ("host_special", "host_end") for x in codes)
    items = [(q.t(f"- Adresse {host} : {bad if host_bad else ok} ", f"- Address {host}: {bad if host_bad else ok} ")
              + (q.t(f"dans {net}, ni adresse du réseau ni broadcast", f"in {net}, neither network nor broadcast address") if not host_bad else q.t("voir plus haut", "see above")), "USER_INPUT"),
             q.t(f"- Masque {net.netmask} (/{p}) : {bad if any(x.startswith('mask') for x in codes) else ok} réseau {net}, adresses utilisables de {lo} à {hi}",
                 f"- Mask {net.netmask} (/{p}): {bad if any(x.startswith('mask') for x in codes) else ok} network {net}, usable addresses {lo} to {hi}")]
    if gw:
        items.append(q.t(f"- Passerelle {gw} : {ok + ' dans ' + str(net) if c.gateway_ok else bad + (' hors de ' + str(net) if not ipaddress.ip_address(gw) in net else ' voir plus haut')}",
                         f"- Gateway {gw}: {ok + ' in ' + str(net) if c.gateway_ok else bad + (' outside ' + str(net) if not ipaddress.ip_address(gw) in net else ' see above')}"))
    for d in c.dns:
        if d in c.invalid_dns:
            items.append(q.t(f"- DNS {d} : {bad} voir plus haut", f"- DNS {d}: {bad} see above"))
        elif ipaddress.ip_address(d) in net:
            items.append(q.t(f"- DNS {d} : {ok} dans le réseau local", f"- DNS {d}: {ok} on the local network"))
        else:
            items.append((q.t(f"- DNS {d} : {ok} valeur possible, hors du réseau local : joignable seulement par la passerelle", f"- DNS {d}: {ok} possible value, off the local network: reachable only through the gateway"), "INFERRED"))
    if not problems:
        head = [q.t(f"**Ces réglages sont cohérents entre eux** : la passerelle {gw} est bien dans {net}." if gw else f"**Ces réglages sont cohérents entre eux** : {host} est une adresse de machine de {net}.",
                    f"**These settings agree with each other**: the gateway {gw} is in {net}." if gw else f"**These settings agree with each other**: {host} is a machine address of {net}."),
                (q.t("Ces valeurs seules ne confirment ni l'adresse réelle du routeur ni sa disponibilité.", "These values alone cannot confirm the router's actual address or availability."), "INFERRED")]
    else:
        head = [x for f in problems for x in f.statements]
    # Do not turn a guessed gateway or a rejected resolver into a check.
    target = gw if c.gateway_ok else None
    valid_dns = [d for d in c.dns if d not in c.invalid_dns]
    public = next((d for d in valid_dns if ipaddress.ip_address(d).is_global and d != host), None)
    tests = [f"ping {target}"] if target else []
    tests += [f"ping {public}"] if public else []
    tests += [f"nslookup example.com {valid_dns[0]}"] if valid_dns else []
    check = (q.t("Pour vérifier, une fois corrigé :" if problems else "Pour vérifier :", "To check, once fixed:" if problems else "To check:") + "\n```\n" + "\n".join(tests) + "\n```", "INFERRED") if tests else ""
    return S("subnet", lang, *head, q.t("**Les réglages un par un :**", "**The settings one by one:**"), *items, check,
             method="ipaddress", checked="recomputed on the bits", value=codes[0] if problems else "consistent",
             data={"network": str(net), "prefix": p, "problems": codes, "used": [F(p)]})
