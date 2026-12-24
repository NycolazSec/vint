"""The answer a weighed Check calls for, in the question's language, each statement with its origin.

The answer keeps apart what the calculation shows (CALCULATED), what follows from it (INFERRED), what is
only likely (ASSUMPTION) and what is missing to be sure (UNKNOWN). Its order: the primary cause, why it
is not certain and how to settle it, the fix; then the other causes, the consequences, the settings one
by one, and the checks to run.
"""
import ipaddress
from fractions import Fraction as F

from vint.diag import systems
from vint.solve.base import S, need

LABELS = {"certain": ("Cause certaine", "Certain cause", "Erreur certaine", "Certain error"),
          "probable": ("Cause probable", "Probable cause", "Erreur probable", "Probable error"),
          "possible": ("Cause possible", "Possible cause", "Erreur possible", "Possible error")}
OTHER = {"certain": ("Autre cause certaine", "Another certain cause", "Autre erreur certaine", "Another certain error"),
         "probable": ("Autre cause probable", "Another probable cause", "Autre erreur probable", "Another probable error"),
         "possible": ("Autre cause possible", "Another possible cause", "Autre erreur possible", "Another possible error")}
LEVEL = {"certain": ("Certaine", "Certain"), "probable": ("Probable", "Probable"), "possible": ("Possible", "Possible")}
SYMPTOM_WORDS = {"internet_ko": ("l'absence d'Internet", "the missing Internet"), "names_ko": ("les noms qui ne se résolvent pas", "the names that do not resolve"),
                 "intermittent": ("les coupures", "the drops")}


def cap(t):
    return t[:1].upper() + t[1:]


def low(t):
    """"La machine…" after a colon: "la machine…"; "DNS…" stays."""
    return t[:1].lower() + t[1:] if t[1:2].islower() else t


def _label(q, table, level, symptom):
    fr_cause, en_cause, fr_error, en_error = table[level]
    return q.t(fr_cause, en_cause) if symptom else q.t(fr_error, en_error)


def _finding(q, f, symptom, other=False, said=False):
    """A cause: its title with its level, what the calculation shows, what it breaks, why it is not certain, the fix."""
    head = f"**{_label(q, OTHER if other else LABELS, f.level, symptom)} — {cap(f.title.rstrip('.'))}**" + (f" — {f.detail}." if f.detail else ".")
    out = [(head, "INFERRED" if f.level == "certain" else "ASSUMPTION")]
    if f.fact:
        out.append((q.t("Lu dans ta question : " if f.code == "conflict" else "Démontré par le calcul : ", "Read in your question: " if f.code == "conflict" else "Shown by calculation: ") + low(f.fact), "CALCULATED"))
    if f.effect:
        out.append((f.effect.strip() + (q.t(" Cela correspond à ce que tu décris.", " That matches what you describe.") if said else ""), "INFERRED"))
    for k in f.caveats:
        if k.state == "open":
            out.append((q.t("**Pourquoi pas certaine** : ", "**Why not certain**: ") + k.text + q.t(", et rien ici ne l'exclut." if k.code == "route" else ".", ", and nothing here rules it out." if k.code == "route" else "."), "ASSUMPTION"))
            out.append((q.t("**Pour trancher** : ", "**To settle it**: ") + k.settle + ".", "UNKNOWN"))
        elif k.state == "excluded" and k.because:
            out.append((q.t("Exception écartée : ", "Exception ruled out: ") + k.text + q.t(" ; mais ", "; but ") + k.because + ".", "INFERRED"))
    out += [(x, "INFERRED") for x in f.fix]
    return out


def _excluded(q, f, symptom):
    because = next((k.because for k in f.caveats if k.state == "holds"), "") or f.follows
    end = q.t("ce n'est donc pas la cause", "so it is not the cause") if symptom else q.t("le réglage fonctionne donc quand même", "so the setting works anyway")
    return [(f"**{q.t('Écarté', 'Ruled out')} — {cap(f.title.rstrip('.'))}**, {q.t('mais', 'but')} {because} : {end}.", "INFERRED")]


def _findings(q, c, symptom):
    out = []
    reported = set(c.settings.symptoms) - {"lan_ok"} if c.settings else set()
    for f in c.findings:
        if f.role == "primary":
            out += _finding(q, f, symptom, said=bool(reported & set(f.explains)))
    for f in c.findings:
        if f.role == "secondary":
            out += _finding(q, f, symptom, other=True)
    for f in c.findings:
        if f.role == "consequence":
            out.append((f"**{q.t('Conséquence', 'Consequence')} — {cap(f.title.rstrip('.'))}** : {f.follows}.", "INFERRED"))
    out += c.consequences
    for f in c.findings:
        if f.role == "excluded":
            out += _excluded(q, f, symptom)
    if c.unexplained:
        words = q.t(" ni ", " nor ").join(SYMPTOM_WORDS[x][0 if q.fr else 1] for x in c.unexplained)
        out.append((q.t(f"Cela n'explique pas {words} : il peut y avoir une autre cause.", f"That does not explain {words}: there may be another cause."), "INFERRED"))
    return out


def _hypotheses(q, c):
    out, left = [], [h for h in c.hypotheses if h.level != "excluded"]
    if left:
        other = any(f.role in ("primary", "secondary") for f in c.findings)
        sure = left[0].level == "certain"
        out.append(q.t(f"**{'Autres causes' if other else 'Causes'}{'' if sure else ' possibles'}**, de la plus {'sûre' if sure else 'probable'} à la moins {'sûre' if sure else 'probable'} :",
                       f"**{'Other ' if other else ''}{'causes' if other else 'Causes'}{'' if sure else ' that are possible'}**, {'surest' if sure else 'most likely'} first:"))
        for i, h in enumerate(left, 1):
            line = f"{i}. **{LEVEL[h.level][0 if q.fr else 1]}** — {cap(h.title)}" + (f" — {h.detail}" if h.detail else "") + "."
            if h.check:
                line += q.t(" Pour le savoir : ", " To find out: ") + h.check + "."
            out.append((line, "INFERRED" if h.level == "certain" else "ASSUMPTION"))
            out += [(x, "INFERRED") for x in h.fix]
    for h in c.hypotheses:
        if h.level == "excluded":
            out.append((f"- {q.t('Écarté', 'Ruled out')} — {h.title} : {h.follows}.", "INFERRED"))
    return out


def answer(q, c):
    lang, s = q.lang, c.settings
    symptom = bool(s and (s.symptom or set(s.symptoms) - {"lan_ok"}))
    codes = [f.code for f in c.findings]
    levels = {f.code: f.level for f in c.findings}
    cause = next((f.code for f in c.findings if f.role == "primary"), None)
    if c.form == "conflict":
        return S("subnet", lang, *_findings(q, c, symptom), method="ipaddress", data={"conflict": c.conflict, "levels": levels, "cause": cause})
    if c.form == "no_prefix":
        if c.findings:
            return S("subnet", lang, *_findings(q, c, symptom), method="ipaddress", value=codes[0], data={"problems": codes, "levels": levels, "cause": cause})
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
    active = [f.code for f in c.findings if f.role != "excluded"]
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
    if not c.findings:
        head = [q.t(f"**Ces réglages sont cohérents entre eux** : la passerelle {gw} est bien dans {net}." if gw else f"**Ces réglages sont cohérents entre eux** : {host} est une adresse de machine de {net}.",
                    f"**These settings agree with each other**: the gateway {gw} is in {net}." if gw else f"**These settings agree with each other**: {host} is a machine address of {net}."),
                (q.t("Ces valeurs seules ne confirment ni l'adresse réelle du routeur ni sa disponibilité.", "These values alone cannot confirm the router's actual address or availability."), "INFERRED")]
    else:
        head = _findings(q, c, symptom)
    # Do not turn a guessed gateway or a rejected resolver into a check, nor ask again for a test already run.
    done = {o.target for o in s.observations if o.test == "ping"} | ({"gateway"} & {o.target for o in s.observations})
    target = gw if c.gateway_ok and not ({gw, "gateway"} & done) else None
    valid_dns = [d for d in c.dns if d not in c.invalid_dns]
    public = next((d for d in valid_dns if ipaddress.ip_address(d).is_global and d != host and d not in done), None)
    tests = [systems.block(s.system, "ping", target=target)] if target else []
    tests += [systems.block(s.system, "ping", target=public)] if public else []
    if valid_dns and not any(o.test == "dns" for o in s.observations) and systems.block(s.system, "dns", server=valid_dns[0]):
        tests.append(systems.block(s.system, "dns", server=valid_dns[0]))
    if c.hypotheses:
        tail = _hypotheses(q, c)
    else:
        tail = [(q.t("Pour vérifier, une fois corrigé :" if active else "Pour vérifier :", "To check, once fixed:" if active else "To check:") + "\n```\n" + "\n".join(tests) + "\n```", "INFERRED")] if tests else []
    return S("subnet", lang, *head, q.t("**Les réglages un par un :**", "**The settings one by one:**"), *items, *tail,
             method="ipaddress", checked="recomputed on the bits", value=active[0] if active else "consistent",
             data={"network": str(net), "prefix": p, "problems": codes, "levels": levels, "cause": cause,
                   "hypotheses": {h.code: h.level for h in c.hypotheses}, "system": s.system, "used": [F(p)]})
