"""Scan results interpreted: the data read and computed (vint/solve/scan.py, vint/solve/scan_context.py),
the tcpcat dictionary's card for each open port, the model's explanation of it, and the checks.

For each open port that matters (the ones a recommendation applies to first, then by risk, MAX_ITEMS at
most, one per service), the model gets one question: the service, the port and where it can be
reached, nothing else (no address, no version, no banner). It starts from the dictionary's card, as
if it had called the tool itself, and writes the explanation. What it writes is kept only when it
passes the usual checks (vint/reasoning.py) and says nothing the data contradicts
(scan_context.consistent); otherwise the answer says so and gives the card's facts instead. The
observations, the context and the recommendations stay those of the calculation and the dictionary.
Nothing goes online.
"""
import os
import time

from vint.solve import scan_context
from vint.solve.base import Statement

MAX_ITEMS = 5
KEPT = ("verified", "ok", "unconfirmed")
NOTES = {"verified": (" (explication du modèle, vérifiée)", " (the model's explanation, checked)"),
         "ok": (" (explication du modèle : rien ne la contredit, mais la carte ne la confirme pas entièrement)", " (the model's explanation: nothing contradicts it, but the card does not confirm all of it)"),
         "unconfirmed": (" (explication du modèle ; certains points ne sont pas confirmés par la carte)", " (the model's explanation; some points are not confirmed by the card)")}
WHY_FR = {"never names the service or its port": "elle ne parle pas de ce service",
          "says it is reachable from the Internet, the data says it is not": "elle le dit joignable depuis Internet, les données disent le contraire",
          "claims a vulnerability the data does not show": "elle affirme une vulnérabilité que les données ne montrent pas"}


def chosen(ctx):
    """The open ports the model explains: those a recommendation applies to first, one per service."""
    acting = sorted([i for i in ctx.groups if i.act], key=lambda i: (-(i.intent == "unexpected"), -(i.vuln == "reported"), -i.risk))
    rest = sorted([i for i in ctx.groups if not i.act], key=lambda i: -i.risk)
    seen, out = set(), []
    for i in acting + rest:
        k = (i.card or {}).get("ID") or i.e.label()
        if k in seen or i.card is None:
            continue
        seen.add(k)
        out.append(i)
    return out[:MAX_ITEMS]


def explain(brain, tools, i, scan, profile, level, max_time, hard_deadline, mode, callbacks, lang):
    """The model's explanation of one open port, from its card: a dict with the text, whether it is kept and why."""
    from vint import reasoning
    q = scan_context.question_for(i, lang)
    call = scan_context.call_for(i)
    tools.lang = lang
    prefill = [{"call": call}, {"result": tools.call(call)}]
    t = time.time()
    res = reasoning._respond(brain, tools, [], q, profile, level, max_time, hard_deadline, mode, None, *callbacks, prefill=prefill)
    best = res.tries[res.kept] if res.tries else None
    text = " ".join(s["text"] for s in best.segs if "text" in s).strip() if best is not None else ""
    probs = scan_context.consistent(text, i, scan, lang) if text else ["no text"]
    kept = res.status in KEPT and res.composed is None and not probs and bool(text)
    why = ""
    if not kept:
        if probs and text:
            why = "; ".join(WHY_FR.get(p, p) for p in probs) if lang == "fr" else "; ".join(probs)
        elif res.composed is not None or res.status == "sourced":
            why = "aucun essai n'a passé les vérifications" if lang == "fr" else "no try passed the checks"
        else:
            why = {"cannot_confirm": "elle n'a pas pu être confirmée", "no_answer": "le modèle n'a pas répondu",
                   "clarify": "le modèle a demandé une précision"}.get(res.status, "elle n'a pas passé les vérifications") if lang == "fr" else res.status
    reasons = list(best.check.reasons) if best is not None and best.check is not None else []
    return {"port": i.label, "service": i.name, "question": q, "call": call, "status": res.status, "kept": kept,
            "text": text, "why": why, "consistency": probs, "check": reasons, "tries": len(res.tries),
            "seconds": round(time.time() - t, 2), "unconfirmed": res.status == "unconfirmed", "_tries": res.tries}


def respond(brain, tools, history, question, profile, level, problem, max_time=None, hard_deadline=False, mode=None,
            research=None, on_try=None, on_start=None, printer_for=None, on_result=None, on_prefill=None, t0=None, bare=False):
    from vint import reasoning
    from vint.neural import registry
    t0 = t0 or time.time()
    lang = problem.lang
    ctx, scan = problem.analysis, problem.scan
    callbacks = (on_try, on_start, printer_for, on_result, on_prefill)
    engine = registry.of(profile)
    # no model here (no weights, and no open model either): the data and the dictionary say it all, and nothing is said to be written
    alone = bare and (engine.own or not os.path.isdir(engine.path))
    picked = [] if alone else chosen(ctx)
    # the profile's time is for the whole answer: each port gets its share of what is left
    budget = min(x for x in (profile.max_time, max_time) if x) if (profile.max_time or max_time) else None
    done, late = [], []
    for k, i in enumerate(picked):
        left = budget - (time.time() - t0) if budget else None
        if left is not None and left <= 0:
            late = picked[k:]  # the profile's time is spent: said, not explained
            break
        done.append(explain(brain, tools, i, scan, profile, level, left / (len(picked) - k) if budget else None, hard_deadline, mode,
                            callbacks, lang))
    picked = picked[:len(done)]
    who, by = ("le modèle Vint", "the Vint model") if engine.own else (engine.title, engine.title)
    lines = [Statement("### Interprétation" if lang == "fr" else "### Interpretation", "INFERRED")]
    if done:
        lines.append(Statement(f"Rédigée par {who} à partir des cartes du dictionnaire tcpcat, puis comparée aux cartes et aux données."
                               if lang == "fr" else f"Written by {by} from the tcpcat dictionary's cards, then compared with the cards and the data.", "INFERRED"))
    for i, d in zip(picked, done):
        head = f"**{i.name_in(lang)} ({i.label})** — "
        if d["kept"]:
            note = NOTES["unconfirmed" if d["unconfirmed"] else "verified" if d["status"] == "verified" else "ok"][0 if lang == "fr" else 1]
            lines.append(Statement(head + d["text"] + note, "RETRIEVED_FACT", f"{engine.title}, from {d['call']}"))
        else:
            c = i.card
            facts = f"{c['What']['FR' if lang == 'fr' else 'EN']} {c['Why']['FR' if lang == 'fr' else 'EN']}"
            lines.append(Statement(head + (f"explication du modèle non retenue ({d['why']}). D'après le dictionnaire tcpcat : {facts}" if lang == "fr"
                                           else f"the model's explanation was not kept ({d['why']}). From the tcpcat dictionary: {facts}"),
                                   "RETRIEVED_FACT", "tcpcat dictionary"))
    if late:
        lines.append(Statement(("Non détaillés, le temps du profil étant écoulé : " if lang == "fr" else "Not detailed, the profile's time being spent: ")
                               + ", ".join(f"{i.name_in(lang)} ({i.label})" for i in late) + ".", "INFERRED"))
    left = [i for i in ctx.groups if i not in picked and i not in late]
    if left and not alone:
        lines.append(Statement(("Non détaillés ici : " if lang == "fr" else "Not detailed here: ") + ", ".join(f"{i.name_in(lang)} ({i.label})" for i in left) + ".", "INFERRED"))
    if not ctx.items:
        lines.append(Statement("Rien à interpréter : aucun port ouvert." if lang == "fr" else "Nothing to interpret: no open port.", "INFERRED"))
    kept = sum(d["kept"] for d in done)
    lines = lines if not alone else []
    statements = list(problem.statements)
    slot = problem.slot if problem.slot is not None else len(statements)
    source = (f"Sources : observations = données fournies, lues entrée par entrée ; connaissances = dictionnaire tcpcat ; explications = {who} "
              f"({kept} retenue{'s' if kept > 1 else ''} sur {len(done)}), comparées aux cartes et aux données ; recommandations = "
              f"dictionnaire tcpcat appliqué aux observations ; rien n'est parti sur Internet." if lang == "fr" else
              f"Sources: observations = the data given, read entry by entry; knowledge = the tcpcat dictionary; explanations = {by} "
              f"({kept} kept of {len(done)}), compared with the cards and the data; recommendations = the tcpcat dictionary applied to the "
              f"observations; nothing went to the Internet.")
    if alone:
        source = ("Sources : observations = données fournies, lues entrée par entrée ; connaissances et recommandations = dictionnaire tcpcat ; "
                  "aucun modèle n'a écrit ici, rien n'est parti sur Internet." if lang == "fr" else
                  "Sources: observations = the data given, read entry by entry; knowledge and recommendations = the tcpcat dictionary; "
                  "no model wrote anything here, nothing went to the Internet.")
    statements = statements[:slot] + lines + statements[slot:-1] + [Statement(source, "INFERRED")]
    text = "\n".join(s.text for s in statements if s.text)
    segs = [{"text": text}]
    if getattr(problem, "scan", None) is not None and problem.scan.entries:
        from vint.solve.scan import view
        segs.append({"scan": view(problem.scan)})  # the entries the text was computed from: the page's card shows these
    extra = None
    if problem.knowledge:  # another question, not about these ports: the usual way, with the open services' names only
        ask = f"{problem.knowledge} {problem.context}".strip() if getattr(problem, "context", "") else problem.knowledge
        extra = reasoning._respond(brain, tools, [], ask, profile, level, max_time, hard_deadline, mode, research, *callbacks)
        said = [s for s in extra.segs if "text" in s]
        if alone and extra.status == "no_answer":  # one line, not a page on what Vint can do: the data is read below
            from vint.without import NEEDS_MODEL
            said = [{"text": NEEDS_MODEL["fr" if lang == "fr" else "en"] + (" Voici ce que disent les données :" if lang == "fr" else " Here is what the data says:")}]
        segs = said + segs
    tools.lang = lang
    tries = [t for d in done for t in d.pop("_tries")]
    res = reasoning.Result(segs, "calculated", profile.id, level, tries, 0, 0, time.time() - t0,
                           sum(getattr(x, "tokens", 0) for x in tries), research)
    res.lang, res.problem = lang, problem
    res.knowledge = (extra.status if extra is not None else "") or ("explained" if kept == len(done) else "partly" if kept else "not_kept" if done else "")
    problem.statements = statements
    res.diagnostic = reasoning.diagnostic(res, {})
    res.diagnostic["status"] = "calculated"
    res.diagnostic["calculation"] = problem.as_dict()
    res.diagnostic["interpretation"] = done
    res.interpreted = (kept, len(done))
    history.append({"user": question})
    history.append({"assistant": segs})
    return res
