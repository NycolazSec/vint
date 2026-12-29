"""One answer from a profile at a reasoning level (vint/family.py).

Each level is a schedule of tries (prompt level, temperature), a tool
budget, a number of online sources and a rule for uncertainty. Every try is
checked against verified data (vint/verify.py); the answer kept is:

  1. among the tries with no hard problem (nothing contradicts or goes
     beyond the tools and sources),
  2. the best verified (most facts confirmed, fewest unconfirmed),
  3. then the one most tries agree on, then the one the model was surest of.

Agreement comes last on purpose: a small model can repeat the same mistake
nine times, and a repeated mistake is still a mistake. Two tries agree when
they state the same things (vint/agree.py: facts, verdict, words), not when
they begin with the same words.

Agreement is never a proof either: "verified" needs the kept try's own checks (claims backed by a passage or a
tool card, none contradicted, the form of the answer fitting the question, and no broken constraint: the answer's
ports, addresses, host counts, masks, MSS and equalities recomputed by vint/constraints.py). When the group's
answer is kept over a lone try that passes the checks, it is at best "ok". Result.verified_by lists the checks.

When too few tries agree (fewer than a third, or none with another), the
answer is uncertain: Vint says so, and at "ultra" it does not answer at all
and shows only what is verified. legacy=True decides the old way (same
tools or same first eight words, a note only, none when a tool answered),
for comparing the two on the same tries (training/bench_family.py).

When the kept answer still states something unconfirmed, Vint says what it
could not confirm. When no try passes the checks, Vint says it cannot
confirm an answer; at "ultra" it then shows only what is verified (the
tool's card, the sources) instead of an answer it cannot back.

Time: tries are started only while the time already measured says the next
one fits the budget (the profile's, or the caller's --max-time); with
--max-time, generation also stops at the deadline.

Since 2026-12-23 every answer also goes through three steps that do not
depend on the model (vint/understand.py, vint/compose.py, vint/claims.py):
the question is read (subject, sub-questions), passages are gathered for
each sub-question from the local documents and the sources, and each try's
claims are checked against those passages, with the question's coverage,
references, invented terms, repetition and off-topic sentences. Tries stop
early when two pass these checks and agree, or when three fail them and the
documents can answer instead. A try that fails them is never shown as the
answer: Vint shows extracts of the documents, cited (status "sourced"), or
abstains. A tool that ran is not a verification: "verified" needs claims
backed by passages about the subject.
"""
import ipaddress
import re
import time
from collections import Counter
from dataclasses import dataclass, field

from vint import agree, certainty, resources, verify, watch, without
from vint.chat_format import detect_lang
from vint.family import LEVELS, fold, spec as level_spec

NOTE_UNCONFIRMED = {"fr": "Non confirmé : {items}.", "en": "Not confirmed: {items}."}
NONE_PASS = {"fr": "aucun de mes essais ne passe mes vérifications", "en": "none of my tries passes my checks"}
# a try that declines ("ce n'est pas mon domaine", "I would not be reliable"): already an abstention, kept as it is
GIVES_UP = re.compile(r"\b(?:je ne m occupe que|ce n est pas mon domaine|je ne serais pas fiable|je risquerais d inventer|"
                      r"je prefere ne pas repondre|not my (?:field|domain|area)|i only (?:deal|handle|cover)|"
                      r"i would not be reliable|i might make (?:it|something) up|i(?: would|'d) rather not answer)\b")
NOTE_CONTRADICTED = {
    "fr": "Attention : je n'ai pas pu confirmer cette réponse ({items}). Vérifie-la avant d'agir.",
    "en": "Careful: I could not confirm this answer ({items}). Check it before acting on it.",
}
CANNOT_CONFIRM = {
    "fr": "Je ne peux pas te donner de réponse fiable : aucun de mes essais n'est confirmé par les outils "
          "ou les sources.",
    "en": "I cannot give you a reliable answer: none of my tries is confirmed by the tools or the sources.",
}
NO_INFO_ONLINE = {
    "fr": "Je ne sais pas répondre sur {items} : aucun de mes essais n'en parle vraiment, et je n'ai trouvé "
          "aucune source officielle à ce sujet.",
    "en": "I cannot answer about {items}: none of my tries really deals with it, and I found no official "
          "source about it.",
}
NO_INFO = {
    "fr": "Je n'ai aucune information vérifiée sur {items} : mes outils locaux n'en parlent pas. "
          "Avec --online, Nova, Astral et Zenith peuvent consulter les sources officielles.",
    "en": "I have no verified information about {items}: my local tools do not cover it. "
          "With --online, Nova, Astral and Zenith can consult official sources.",
}
# data a tool or a source gave, not checked by a second calculation: never called "verified"
VERIFIED_DATA = {"fr": "Ce que disent mes outils et mes sources : {data}", "en": "What my tools and sources say: {data}"}
MAJORITY_UNVERIFIED = {
    "fr": "La plupart de mes essais ({n} sur {total}) disent la même chose, mais je n'ai pas pu le vérifier "
          "({items}) : je préfère ne pas l'affirmer.",
    "en": "Most of my tries ({n} of {total}) say the same thing, but I could not check it ({items}): "
          "I would rather not state it.",
}
AFTER = {"fr": "(Cette dernière réponse est rédigée par le modèle, à partir des résultats calculés ci-dessus ; elle n'est pas un calcul.)",
         "en": "(This last answer is written by the model from the results computed above; it is not a calculation.)"}
NO_EXPLANATION = {"fr": "Pour le reste de l'explication demandée, je n'ai rien écrit que je puisse vérifier.",
                  "en": "For the rest of the explanation, I wrote nothing that I can check."}
UNCHECKED = {"fr": "(Cette explication n'est pas vérifiée ; les calculs qui suivent le sont.)",
             "en": "(This explanation is not checked; the calculations below are.)"}
# the same, when the calculation was not done a second way (Solution.checked empty, or a check of the form only)
UNCHECKED_ONCE = {"fr": "(Cette explication n'est pas vérifiée ; les calculs qui suivent viennent de l'outil de calcul, sans second calcul.)",
                  "en": "(This explanation is not checked; the calculations below come from the calculation tool, with no second calculation.)"}
DISAGREE_ABSTAIN = {
    "fr": "Mes essais ne s'accordent pas (seulement {n} sur {total} disent la même chose) : je préfère ne pas "
          "répondre plutôt que de risquer de me tromper.",
    "en": "My tries disagree (only {n} of {total} say the same thing): I would rather not answer than risk "
          "being wrong.",
}
DISAGREE = {
    "fr": "Mes essais ne s'accordent pas ({n} sur {total}) : cette réponse est incertaine.",
    "en": "My tries disagree ({n} of {total}): this answer is uncertain.",
}


@dataclass
class Try:
    segs: list
    conclusion: str
    sure: float
    relevance: float
    report: verify.Report
    seconds: float
    tokens: int
    level: str
    temp: float
    content: dict = None  # what it states (vint/agree.py summary)
    check: object = None  # vint.claims.Check: its claims against the passages, coverage, terms, how it reads
    refused: list = field(default_factory=list)  # tool calls turned down (vint/gate.py), with the reason
    numbers: list = field(default_factory=list)  # an open model's generations: tokens, speed, memory (vint/neural/worker.py)
    broken: list = field(default_factory=list)  # conditions of the user its commands do not meet (vint/neural/conditions.py)


@dataclass
class Result:
    segs: list
    status: str  # calculated, judged, guided, unseen, chat, verified, ok, sourced, clarify, unconfirmed, unsure, cannot_confirm, no_answer
    profile: str
    level: str
    tries: list = field(default_factory=list)
    kept: int = 0
    agree: int = 0
    seconds: float = 0.0
    tokens: int = 0
    sources: object = None
    skipped: int = 0
    agreeing: list = field(default_factory=list)  # indexes of the tries that say what the kept one says
    lang: str = ""
    understanding: object = None  # vint.understand.Understanding
    evidence: object = None  # vint.compose.Evidence
    composed: object = None  # vint.compose.Composition, when the answer is made of extracts
    early_stop: str = ""  # why tries stopped before the schedule's end
    relayed: dict = None  # the automatic choice handed the question over: from, to, why (vint/relay.py)
    diagnostic: dict = field(default_factory=dict)
    problem: object = None  # vint.solve.Solution: the exercise read in the question, solved by calculation
    knowledge: str = ""  # with a problem that also asks for an explanation: the status of that part
    premises: object = None  # vint.premise.Premises: what the question wrongly takes for granted
    verified_by: list = field(default_factory=list)  # the independent checks behind "verified" (never agreement)
    engine_error: str = ""  # the profile's model could not run: why (vint/neural/client.py)
    engine: object = None  # vint.neural.registry.Engine: the model that was at work, whatever the settings become

    @property
    def report(self):
        return self.tries[self.kept].report if self.tries else verify.Report()


SMALL_TALK = re.compile(r"^\s*(?:merci|thanks|thank you|thx|salut|bonjour|bonsoir|hello|hi|hey|coucou|yo|bye|au revoir|a plus|bonne (?:nuit|soiree|journee)|good (?:night|morning|evening)|super|cool|parfait|top|genial|great|nice)\b"
                        r"|\b(?:t'es qui|tu es qui|qui es[- ]tu|c'est qui vint|who are you|what are you|(?:comment )?tu t'appelles|your name|tu (?:sais|peux) faire quoi|que (?:sais|peux)[- ]tu faire|what can you do|(?:ca|tu) vas? bien|how are you|ca va"
                        r"|t'es quoi|tu es quoi|(?:quel|which|what) (?:modele|model|ia|ai|llm) (?:de langue |d'ia |language )?(?:tu|you|es|are|do|est|is|utilises?)|(?:tu es|t'es|es[- ]tu|are you) (?:base|based|chatgpt|gpt|claude|qwen|mistral|gemini|(?:un|une|a|an) (?:robot|bot|ia|ai|humain|human|modele|model)))\b")


def is_chat(question):
    """A greeting, thanks, or a question about Vint itself, with nothing else in it."""
    f = fold(question)
    if len(f.split()) > 9 or re.search(r"\d", f) or not SMALL_TALK.search(f):
        return False
    from vint.host import subject
    return not subject.services(question)


def _first_card(segs):
    """The first verified line a tool returned, shortened to its first parts."""
    for s in segs:
        if "result" in s and s["result"].strip():
            line = s["result"].strip().splitlines()[0]
            return " | ".join(line.split(" | ")[:3])
    return ""


UNREAD = object()  # respond() was not told whether the question is an exercise


def exercise(question, history, tools, mode=None):
    """The question as an exercise, solved by calculation (vint/solve), or None. No model, no tool,
    nothing online; about a millisecond."""
    from vint.cli import exercise as read
    return read(tools, history, question, mode)


def _of_the_network(problem):
    """Whether what is left to explain speaks of the network drawn, by its devices or as "ce réseau"."""
    from vint.solve import netops
    text = " ".join(problem.left)
    return problem.topology is None or bool(netops.named(text, problem.topology)[1]) or bool(netops.re.search(netops.graph.THAT, netops.fold(text)))


def respond(brain, tools, history, question, profile, level, max_time=None, hard_deadline=False, mode=None,
            research=None, on_try=None, on_start=None, printer_for=None, on_result=None, on_prefill=None,
            problem=UNREAD, leads=None, web=None):
    """Answer one turn; appends it to history. An exercise (`problem`, read here when the caller did
    not) is computed, exactly, without the model: nine tries at "1 + 1" are nine chances to be wrong.
    When it also asks for an explanation ("explain IS-IS, then..."), only that part goes to the tries
    (_respond) and to the documents, without the exercise's values."""
    t0 = time.time()
    if problem is UNREAD:
        problem = exercise(question, history, tools, mode)
    from vint.neural import registry, route
    from vint.neural.writer import brain_for
    bare = without.is_on(brain)
    if bare and problem is not None and getattr(problem, "method", "") == "look" and problem.data.get("look") in without.LOOSE and len((problem.data or {}).get("unread") or []) > 1:
        problem = None  # a way to look, found from a few words of a question whose others nobody read: not its answer
    brain = brain_for(profile, brain)  # the network this profile writes with; nothing is loaded before it writes
    if not registry.of(profile).own and not route.stands(problem):
        leads, problem = problem, None
    if problem is None:
        return _respond(brain, tools, history, question, profile, level, max_time, hard_deadline, mode, research,
                        on_try, on_start, printer_for, on_result, on_prefill,
                        computed="\n".join(x for x in (route.facts(leads), route.drawn(question, history, tools.lang)) if x), web=web)
    from vint.cli import segments
    if getattr(problem, "analysis", None) is not None:
        # scan results to interpret: the data computed, the dictionary's cards, the model's explanations, checked
        from vint import scan_explain
        return scan_explain.respond(brain, tools, history, question, profile, level, problem, max_time, hard_deadline,
                                    mode, research, on_try, on_start, printer_for, on_result, on_prefill, t0, bare)
    own = registry.of(profile).own
    if own and getattr(problem, "left", None) and _of_the_network(problem):
        problem.knowledge = ""  # a question on this very network, for a model that is not given what was computed: said unanswered
    if problem.knowledge:
        # with scan results, the open services' names go with the question to the model (never to the
        # online search, which had only problem.knowledge): no address, no version, no banner
        ask = f"{problem.knowledge} {problem.context}".strip() if getattr(problem, "context", "") else problem.knowledge
        res = _respond(brain, tools, list(history), ask, profile, level, max_time, hard_deadline, mode,
                       research, on_try, on_start, printer_for, on_result, on_prefill,
                       web=web, **({"computed": "\n".join(x for x in (route.facts(problem), route.drawn_of(problem.topology, tools.lang) if problem.reader == "network" else "") if x)} if not own else {}),
                       **({"listed": problem.context} if bare and getattr(problem, "context", "") else {}))
        res.knowledge = res.status
        lost = getattr(problem, "unanswered", None)
        if lost is not None and res.status in ("ok", "unconfirmed", "unsure", "sourced"):
            problem.statements = [s for s in problem.statements if s is not lost]
        segs = [dict(s) for s in res.segs]
        # the explanation, the calculation, then the links found, which are not part of either
        links = [segs.pop()] if len([s for s in segs if "text" in s]) > 1 and research is not None and research.shown else []
        if res.status in ("cannot_confirm", "no_answer"):
            # the calculation stands on its own: it does not start with "I would rather not answer"
            why = segs[0].get("text") if getattr(res, "engine_error", None) and segs else None  # the model could not run: that is the reason, not a doubt
            res.segs = segments(problem) + [{"text": why or NO_EXPLANATION[problem.lang]}] + links
        elif lost is not None and not problem.first and res.status in ("ok", "unconfirmed", "unsure", "sourced"):
            # several questions, computed in order: the ones left to the model come after, under their number
            head = " ".join(f"**{x}.**" for x in problem.labels if x)
            texts = [k for k, s in enumerate(segs) if "text" in s]
            if head and texts:
                segs[texts[0]]["text"] = f"{head} {segs[texts[0]]['text']}"
            res.segs = segments(problem) + segs + ([{"text": AFTER[problem.lang]}] if res.status != "sourced" else []) + links
        elif res.status in ("ok", "unconfirmed", "unsure"):
            note = (UNCHECKED if problem.checked and problem.checked not in certainty.FORM_ONLY else UNCHECKED_ONCE)[problem.lang]
            res.segs = segs[:-1] + [{"text": segs[-1].get("text", "") + "\n" + note}] + segments(
                problem) + links if segs and "text" in segs[-1] else segs + segments(problem) + links
        else:
            res.segs = segs + segments(problem) + links
    else:
        res = Result(segments(problem), "", profile.id, level, sources=research)
        res.diagnostic = diagnostic(res, {})
    tools.lang = res.lang = problem.lang
    res.problem = problem
    res.status = problem.status if getattr(problem, "status", "") else "clarify" if problem.missing else "abstained" if getattr(problem, "limits", None) and not getattr(problem, "answered", True) else "calculated"
    res.seconds = time.time() - t0
    res.diagnostic["calculation"] = problem.as_dict()
    res.diagnostic["status"] = res.status
    history.append({"user": question})
    history.append({"assistant": res.segs})
    return res


def _respond(brain, tools, history, question, profile, level, max_time=None, hard_deadline=False, mode=None,
             research=None, on_try=None, on_start=None, printer_for=None, on_result=None, on_prefill=None, prefill=None, computed="", listed="", web=None):
    """Answer one turn; appends it to history like vint.cli.answer. Returns a Result.
    on_start(n, total) before each try; printer_for() gives the token printer of
    a try and on_result(call, result) its tool results (the web chat streams
    the try being written); on_try(n, total) after each one. A protocol to
    explain gets the RFCs that define it (vint/rfcfind.py, the local index)
    as tool results before each try writes; on_prefill(call) follows them."""
    from vint.cli import NO_ANSWER, answer, conclusion, relevance

    spec = level_spec(profile, level)
    from vint.neural.client import EngineError
    from vint.neural import registry
    other = not registry.of(profile).own  # an open model: its own prompt, its own way to reason
    from vint.provenance import language
    lang = language(question, history, tools.lang)  # the user's own words, else the conversation's
    tools.lang = lang
    budget = min(x for x in (profile.max_time, max_time) if x) if (profile.max_time or max_time) else None
    t0 = time.time()
    deadline, waited = t0 + budget if budget else None, web.waited if web is not None else 0.0
    end = lambda: deadline and deadline + (web.waited - waited if web is not None else 0.0)  # noqa: E731 - the time the user takes to accept a search is not the answer's
    max_tools = min(profile.tools["max_calls"], spec["max_tools"])
    sources_text = research.evidence() if research else ""
    strict_versions = bool(research and research.facts)
    backend = brain.engine.backend
    schedule = [("open", x) if other else tuple(x) for x in spec["tries"]]
    timings = {}
    t = time.time()
    u = understand_question(question, history, tools, lang, mode)
    timings["understand"] = time.time() - t
    known = not other and without.is_on(brain) and without.error_of(question, lang) is not None  # a message with its card: nothing to ask back
    amb = None if known else check_ambiguity(question, u, history, lang, mode)
    if amb is not None and not (other and amb.kind == "vague"):  # an open model asks for what is missing by itself
        # several meanings and nothing to choose between them: ask, never guess
        segs = [{"text": amb.text(lang)}]
        history.append({"user": question})
        history.append({"assistant": segs})
        res = Result(segs, "clarify", profile.id, level, [], 0, 0, time.time() - t0, 0, research, 0, [], lang, u)
        res.diagnostic = diagnostic(res, timings)
        res.diagnostic["ambiguity"] = amb.as_dict()
        return res
    if not other and without.is_on(brain):  # no weights here: the dictionaries, or a plain "not without the model"
        text, status = without.answer(question, tools, lang if lang in without.HELLO else "en", chat=is_chat(question), listed=listed)
        segs = [{"text": text}]
        history.append({"user": question})
        history.append({"assistant": segs})
        res = Result(segs, status, profile.id, level, [], 0, 0, time.time() - t0, 0, research, 0, [], lang, u)
        res.diagnostic = diagnostic(res, timings)
        return res
    t = time.time()
    ev = gather_evidence(u, tools, research, lang, mode)
    timings["evidence"] = time.time() - t
    t = time.time()
    premises = check_premises(question, u, tools, lang, mode)
    if other and premises is not None:  # the dictionaries stay; a figure or a word two documents share does not outweigh the model
        premises.corrections = [c for c in premises.corrections if c.kind in ("port", "rfc")]
    timings["premises"] = time.time() - t
    # No RFC card before the model's first words: in fine-tuning, an rfc(N) result is always followed by "La RFC N
    # s'intitule…", so 6 of 16 explanations gave an RFC's title instead of explaining (audit of 2026-12-24,
    # runs/audit/RAPPORT-AUDIT-NEURONAL.md). The model calls rfc() itself when it needs one; the checker still reads
    # the documents. rfc_cards() is kept for a model that learns to use cards given in advance.
    prefill = list(prefill or [])  # given by the caller: a card the answer starts from (vint/scan_explain.py)
    retry = [("open", x) if other else tuple(x) for x in spec.get("retry", [])]
    documents, web_text = (), ""
    if other:
        from vint.neural.writer import lookups, passages
        documents = passages(ev, research, lang, computed, question=question, **({"web_room": max(0, web.room)} if web is not None else {}))
        web_text = "\n".join(t for _, d, t in documents if d.kind.startswith("web"))
        if web is not None:
            web.room -= sum(len(d.label) + len(d.url or "") + len(t) for _, d, t in documents if d.kind.startswith("web"))
            web.first = len(documents) + 1
        if not prefill and mode is None:
            prefill = lookups(question, tools, history)
    from vint import cli
    from vint.neural import conditions, decide as opened
    tries, temp, skipped, early, review, read = [], brain.temp, 0, "", None, []
    saved = dict(cli.BUDGET)
    allow = tools.allow
    if web is not None or research is not None and (research.facts or research.web):
        tools.allow = named_targets(question, tools)  # web content in play: no scan but of a machine the user names in this very question
    try:
        i = 0
        while i < len(schedule):
            prompt_level, t = schedule[i]
            per_try = (sum(x.seconds for x in tries) / len(tries)) if tries else resources.seconds_per_try(backend)
            if tries and deadline and time.time() + per_try > end():
                skipped = len(schedule) - i
                break
            brain.deadline = end() if deadline and (hard_deadline or other) else None  # an open model writes for minutes: its limit always holds
            if not other:
                brain.temp = t
                cli.BUDGET[prompt_level] = min(saved[prompt_level], spec.get("budget", saved[prompt_level]))
            start, held = time.time(), web.waited if web is not None else 0.0
            if on_start:
                on_start(len(tries) + 1, len(schedule))
            for s in prefill:
                if on_prefill and "call" in s:
                    on_prefill(s["call"])
            if other:
                try:
                    segs = brain.answer(tools, list(history), question, think=t, max_tools=max_tools,
                                        printer=printer_for() if printer_for else None, on_result=on_result,
                                        documents=documents, prefill=prefill + (read if review else []), review=review, web=web,
                                        seed=None if brain.seed is None else brain.seed + 101 * len(tries))
                except EngineError as e:
                    if tries:  # an answer is there already: the checks decide on it
                        skipped, early = len(schedule) - i, e.say(lang)
                        break
                    return unavailable(e, question, history, profile, level, lang, research, u, time.time() - t0)
                if not any("text" in s for s in segs):
                    segs.append({"text": NO_ANSWER[lang if lang in NO_ANSWER else "en"]})
            else:
                segs = answer(brain, tools, list(history), question, effort=prompt_level, max_tools=max_tools,
                              mode=mode, printer=printer_for() if printer_for else (lambda out: None),
                              on_result=on_result or (lambda call, result: None), prefill=prefill)
            cli.BUDGET.update(saved)
            took = time.time() - start - (web.waited - held if web is not None else 0.0)
            resources.record_try(backend, took)
            failed = answer_failed(segs, NO_ANSWER)
            rep = verify.check(question, segs, tools, sources_text, strict_versions, web_text=web_text)
            if research is not None and not failed:
                from vint.online import misread
                another, unnamed = misread(verify.answer_text(segs), research, tools)
                rep.hard += another
                rep.soft += unnamed
            sure = sum(brain.logps) / max(1, len(brain.logps)) - (100 if failed else 0)
            tr = Try(segs, conclusion(segs), sure, relevance(question, segs), rep, took,
                     len(brain.logps), prompt_level, t, agree.summary(segs, question, tools),
                     refused=list(getattr(brain, "refused", [])), numbers=list(getattr(brain, "numbers", [])))
            tr.check = check_try(tr, u, ev, tools, question, research, premises) if not failed else None
            tries.append(tr)
            if on_try:
                on_try(len(tries), len(schedule))
            if other:
                read = [s for a, b in zip(tr.segs, tr.segs[1:]) if "call" in a and b.get("web") for s in (a, b)]  # written again with the pages at hand
                tr.broken = conditions.broken(question, history, opened.words(tr), lang)
                against = opened.issues(tr, lang) + opened.doubts(tr, lang)
                if retry and (against or failed):  # told what is wrong, it writes again
                    schedule, retry = schedule[:i + 1] + retry + schedule[i + 1:], []
                review = (opened.words(tr), against) if against and not failed else None
            elif i == 0 and retry and (rep.hard or failed):  # low: one more try when the first fails its checks
                schedule += retry
            i += 1
            if other:  # written again only when something is held against it: a second draft of an answer nothing contradicts is no proof
                why = opened.enough(tr, against, failed, lang) if i < len(schedule) else ""
            else:
                why = stop_early(tries, u, ev, len(schedule) - i)
            if why:
                early = why
                skipped = 0
                break
    finally:
        brain.temp = temp
        brain.deadline = None
        cli.BUDGET.update(saved)
        tools.allow = allow
    t = time.time()
    res = (opened.decide if other else _decide)(tries, history, question, profile, level, lang, spec, time.time() - t0 - (web.waited - waited if web is not None else 0.0), research, skipped,
                                                understanding=u, evidence=ev, **({"documents": [*documents, *(web.documents() if web is not None else [])]} if other else {}))
    timings["decide"] = time.time() - t
    timings["tries"] = sum(x.seconds for x in tries)
    res.early_stop = early
    if premises is not None and premises.corrections:
        # the false idea is named first, whatever follows (an answer, extracts, an abstention)
        res.segs.insert(0, {"text": premises.text(lang)})
        for turn in reversed(history):
            if "assistant" in turn:
                turn["assistant"] = res.segs
                break
    res.premises = premises
    res.diagnostic = diagnostic(res, timings)
    return res


def unavailable(error, question, history, profile, level, lang, research, u, seconds):
    """The profile's model cannot run: say why. Another model never answers under this profile's name."""
    segs = [{"text": error.say(lang)}]
    history.append({"user": question})
    history.append({"assistant": segs})
    res = Result(segs, "no_answer", profile.id, level, [], 0, 0, seconds, 0, research, 0, [], lang, u)
    res.engine_error = error.code
    res.diagnostic = diagnostic(res, {})
    res.diagnostic["engine_error"] = error.code
    return res


# ------------------------------------------------------------------ reading, evidence, checks
def understand_question(question, history, tools, lang, mode=None):
    """The question read (vint/understand.py); None for scan reports (tcpcat's modes)."""
    if mode in ("report", "analysis"):
        return None
    watch.tell("reading")
    try:
        from vint.understand import understand
        return understand(question, history, tools, lang)
    except Exception:  # reading never stops an answer
        return None


def check_ambiguity(question, u, history, lang, mode=None):
    """An acronym with several meanings asked alone, or a question naming nothing
    (vint/ambiguity.py); None when the question says what it is about."""
    if u is None or mode in ("report", "analysis"):
        return None
    try:
        from vint import ambiguity
        return ambiguity.check(question, u, history, lang)
    except Exception:
        return None


def check_premises(question, u, tools, lang, mode=None):
    """What the question wrongly takes for granted (vint/premise.py); None for scan reports."""
    if u is None or mode in ("report", "analysis"):
        return None
    try:
        from vint import premise
        return premise.check(question, u, tools, lang)
    except Exception:  # a check never stops an answer
        return None


def gather_evidence(u, tools, research, lang, mode=None):
    if u is None or mode in ("report", "analysis"):
        return None
    try:
        from vint import compose
        return compose.gather(u, tools, research, lang)
    except Exception:
        return None


def named_targets(question, tools):
    """The machines written in the question that the user allowed: what a page says can add none."""
    known = {a.lower().rstrip(".") for a in tools.allow}

    def address(t):
        try:
            return bool(ipaddress.ip_address(t))
        except ValueError:
            return False
    words = [y for x in re.findall(r"[\w.:-]+", question.lower()) for y in (x, x.rstrip("."), x.rstrip(".:"))]  # "::1.", "192.0.2.9:"
    return [t for t in dict.fromkeys(words) if t in known or address(t) and tools.allowed(t)]


def _try_passages(tr, ev, research, given=""):
    out = list(ev.passages()) if ev else []
    if research is not None and getattr(research, "facts", None):
        out += [("official sources", url, said) for url, said in research.passages()]
    from vint.verify import own_cards
    return out + [("tool card", "", x) for x in own_cards(tr.segs, given) if x.strip()]  # a web page proves nothing, nor a tool that repeats it


def check_try(tr, u, ev, tools, question, research=None, premises=None):
    if u is None:
        return None
    from vint import claims
    from vint.understand import known_terms
    watch.tell("checking")
    text = " ".join(x["text"] for x in tr.segs if "text" in x)
    known, _ = known_terms(tools)
    return claims.check_answer(text, u, _try_passages(tr, ev, research, question), getattr(tools, "rfcs", None),
                               set(known), question, premises)


TOOL_FACTS = {"port", "service", "risk_ok"}  # what tcpcat's dictionary and the IANA registry return (vint/verify.py)


def tool_backed(x):
    """A try that states what the dictionary or the registry returned, and that nothing contradicts. Documents never
    replace it: the extracts they give are about the subject, the card is about the port asked (on the 100 questions
    about ports, extracts had replaced 8 right answers backed by their card)."""
    return x.report.grounded and not x.report.hard and any(k in TOOL_FACTS for k, _ in x.report.verified)


def usable(x, u, ev):
    """Whether a try can be the answer: nothing contradicts it, it passes the checks, and when the documents could answer
    it leaves no term of the question aside, unless a tool card backs it. Asking also for claims backed by a passage
    was measured on the 300 questions and gives fewer right answers (149 against 157)."""
    if x.check is None or x.report.hard or not x.check.passed(u.detail == "deep"):
        return False
    return ev is None or not ev.readable or tool_backed(x) or not any(k == "off_topic" for k, _ in x.report.soft)


def stop_early(tries, u, ev, left):
    """Why more tries would not help: two that pass the checks and agree, or three that
    fail them while the documents can answer instead."""
    if left <= 0 or u is None:
        return ""
    checked = [x for x in tries if x.check is not None]
    good = [x for x in checked if usable(x, u, ev)]
    if len(good) >= 2 and not agree.conflict(good[0].content or {}, good[1].content or {}):
        return "two tries pass the checks and agree"
    if len(tries) >= 3 and not good and ev is not None and ev.readable:
        return "three tries fail the checks; the documents answer instead"
    return ""


def diagnostic(res, timings):
    """What happened, step by step, for the diagnostic view (no question text beyond what
    the user typed, no secret: terms, scores, reasons, times)."""
    u, ev = res.understanding, res.evidence
    d = {"understanding": u.as_dict() if u else None,
         "evidence": ev.as_dict() if ev else None,
         "tries": [{"n": i + 1, "seconds": round(x.seconds, 2), "check": x.check.as_dict() if x.check else None,
                    "hard": x.report.labels("hard"), "soft": x.report.labels("soft"), "refused": x.refused}
                   for i, x in enumerate(res.tries)],
         "kept": res.kept + 1 if res.tries else 0, "status": res.status, "early_stop": res.early_stop,
         "verified_by": list(res.verified_by),
         "constraints": [m for _, m in getattr(res.report, "constraints", [])],
         "composed": bool(res.composed), "timings": {k: round(v, 3) for k, v in timings.items()},
         "premises": res.premises.as_dict() if res.premises is not None else []}
    if res.sources is not None:
        d["lookups"] = [{"kind": e.get("kind"), "from": e.get("from"), "url": e.get("url")} for e in
                        getattr(res.sources, "events", [])]
    return d


def answer_failed(segs, no_answer):
    return not segs or segs[-1].get("text") in no_answer.values()


def rfc_cards(brain, tools, history, question, mode, level, understanding=None):
    """The cards of the RFCs that define the protocol the question is about, as
    rfc(n) calls and their results, as many as fit with the answer's budget. With
    the question read (vint/understand.py), only its main subject counts: OSPF,
    named in a question about IS-IS, never brings OSPF's RFC."""
    if mode in ("report", "analysis") or not hasattr(tools, "rfcs"):
        return []
    from vint import family, rfcfind
    from vint.online.privacy import explains
    if not explains(family.analyse(question, tools=tools), question):
        return []
    from vint.chat_format import render
    from vint.cli import BUDGET, system_for
    cards = []
    if understanding is not None:
        nums = rfcfind.find_names([understanding.main], tools.rfcs, k=2) if understanding.main else []
    else:
        nums = rfcfind.find(question, tools.rfcs, k=2)
    for n in nums:
        cards += [{"call": f"rfc({n})"}, {"result": tools.rfc(n)}]
    while cards:
        ids, _ = render(brain.tok, {"system": system_for(level, mode),
                                    "turns": list(history) + [{"user": question}, {"assistant": cards}]})
        if len(ids) + BUDGET.get(level, 550) <= brain.c.context:
            break
        cards = cards[:-2]  # the system prompt must never be cut: drop the last card
    return cards


def _support(tries, whole, question, legacy):
    """For each try, how many complete tries say the same thing (itself included),
    and what each states (None the legacy way: same tools or first eight words)."""
    if legacy:
        votes = Counter(x.conclusion for x in whole)
        return [votes[x.conclusion] if x in whole else 0 for x in tries], None
    sums = [x.content if x.content is not None else agree.summary(x.segs, question) for x in tries]
    keep = [sums[i] for i, x in enumerate(tries) if x in whole]
    return [sum(1 for b in keep if b is a or not agree.conflict(a, b)) if x in whole else 0
            for a, x in zip(sums, tries)], sums


def _quality(x):
    return x.check.quality() if x.check is not None else 0.0


def _decide(tries, history, question, profile, level, lang, spec, seconds, research, skipped, legacy=False,
            understanding=None, evidence=None):
    from vint.cli import NO_ANSWER
    ev_docs = evidence  # (below, "evidence" is also the text of the official sources)
    whole = [x for x in tries if x.sure > -100]
    support, sums = _support(tries, whole, question, legacy)
    clean = [x for x in whole if not x.report.hard]
    pool = clean or whole or tries
    u = understanding
    # what is backed, what is asked and how it reads first; agreement between tries only after.
    # A question with no subject ("merci !", "tu vas bien ?") gives the checks nothing to weigh.
    checked = not legacy and u is not None and bool(u.main or u.secondary or u.aspects)
    best = max(pool, key=lambda x: (_quality(x) if checked else 0, x.report.score, support[tries.index(x)],
                                    x.relevance, x.sure))

    def from_documents():
        """The answer made of cited extracts, or None when the documents have nothing to say."""
        from vint import compose
        comp = compose.compose(ev_docs, lang) if ev_docs is not None and u is not None and not legacy else None
        if comp is None:
            return None
        said = [{"text": comp.text}]
        if research and research.shown:
            said.append({"text": research.digest(lang, snippets=False)})
        history.append({"user": question})
        history.append({"assistant": said})
        kept = tries.index(best)
        return Result(said, "sourced", profile.id, level, tries, kept, support[kept], seconds,
                      sum(x.tokens for x in tries), research, skipped, [], lang, u, ev_docs, comp)

    unchecked = False
    chat = not legacy and is_chat(question)  # "salut", "merci", "t'es qui ?": nothing to check, nothing to doubt
    if not legacy and u is not None and whole and not chat:
        passing = [x for x in whole if usable(x, u, ev_docs)]
        if not passing:
            res = from_documents()
            if res is not None:
                return res
            unchecked = True  # no try passes the checks, and no document answers instead
        else:
            best = max(passing, key=lambda x: (_quality(x), x.report.score, support[tries.index(x)], x.sure))
    outvoted = None
    if not legacy and clean and len(whole) >= 3 and support[tries.index(best)] == 1:
        # a lone try that passes the checks against a group that agrees: weigh the group's answer,
        # whose claims are unverified, rather than a try no other one backs
        top = max((i for i, x in enumerate(tries) if x in whole), key=lambda i: support[i])
        # tries that agree but fail the checks (the subject never named, off the subject) are no
        # majority against one that passes them: agreement comes after what is backed
        weak = checked and best.check is not None and best.check.passed(u.detail == "deep") and not any(
            tries[i].check is not None and tries[i].check.passed(u.detail == "deep")
            for i in range(len(tries)) if tries[i] in whole and i != tries.index(best)
            and (i == top or not agree.conflict(sums[top], sums[i])))
        if support[top] * 3 >= len(whole) and support[top] >= 3 and not weak:
            group = [x for i, x in enumerate(tries) if x in whole and (i == top or not agree.conflict(sums[top], sums[i]))]
            best = max(group, key=lambda x: (x.report.score, support[tries.index(x)], x.relevance, x.sure))
            outvoted = best.report.hard or best.report.soft
    kept = tries.index(best)
    n_agree = support[kept]
    if legacy:
        agreeing = [i for i, x in enumerate(tries) if x in whole and x.conclusion == best.conclusion]
    else:
        agreeing = [i for i, x in enumerate(tries) if x in whole and (i == kept or not agree.conflict(sums[kept], sums[i]))]
    segs = [dict(s) for s in best.segs]
    status = "verified" if (best.report.grounded and not best.report.soft and not best.report.hard) else "ok"
    if not legacy and best.check is not None:
        # a tool that ran is not a verification: claims backed by passages about the subject are
        c = best.check
        # ...and that deal with what was asked: an RFC's card recited for "how does QUIC limit
        # amplification?" is true and about QUIC, and answers nothing
        backed = c.subject_named and not c.counts["contradicted"] and c.proven and c.answers
        if status == "verified" and not backed:
            status = "ok"
        elif status == "ok" and backed and (ev_docs is not None and ev_docs.found):
            status = "verified"
    if chat and whole:
        status = "chat"
    # agreement between tries is never a proof: an answer the group chose, or one no checker read, is not verified
    if status == "verified" and outvoted is not None and not legacy:
        status = "ok"
    verified_by = []
    if status == "verified":
        c = best.check
        verified_by = ([f"affirmations appuyées par un passage ou une fiche : {round(c.support * 100)} %, aucune contredite",
                        "nombres, ports, adresses et égalités de la réponse recalculés : aucune contrainte violée",
                        "la forme de la réponse correspond à la question"] if lang == "fr" else
                       [f"claims backed by a passage or a tool card: {round(c.support * 100)} %, none contradicted",
                        "the answer's numbers, ports, addresses and equalities recomputed: no constraint broken",
                        "the form of the answer matches the question"]) if c is not None else []
    total = len(whole) or 1
    if legacy:
        disagree = len(tries) >= 3 and n_agree * 3 < total and not best.report.grounded
    else:
        # a try that gave up counts too: 2 agreeing out of 9, three of which found nothing, is not an answer
        total = len(tries) or 1
        disagree = len(tries) >= 3 and (n_agree * 3 < total or n_agree == 1 or len(whole) * 2 < len(tries))
    ignored = sorted({v for x in whole for k, v in x.report.soft if k == "off_topic"
                      if all(("off_topic", v) in y.report.soft for y in whole)}) if not legacy else []
    if checked and u.main and best.check is not None and best.check.subject_named:
        # the subject is dealt with: a term the tries leave aside (TCP in "pourquoi le DNS n'utilise
        # jamais TCP ?", often the false part of the question) is no reason to give no answer
        ignored = [v for v in ignored if fold(v) == fold(u.main)]
    if not whole:
        status = "no_answer"
    elif chat:
        pass
    elif ignored and spec.get("abstain"):
        # no try deals with what the question is about (Multihoming...): say so, never another subject
        segs = [s for s in segs if "text" not in s]
        if research and research.facts:
            segs += [{"text": CANNOT_CONFIRM[lang]},
                     {"text": VERIFIED_DATA[lang].format(data=research.digest(lang, web=False))}]
        else:
            segs.append({"text": (NO_INFO_ONLINE if research else NO_INFO)[lang].format(items=", ".join(ignored))})
        status = "cannot_confirm"
    elif outvoted and spec.get("abstain"):
        items = "; ".join((best.report.labels("hard", lang) + best.report.labels("soft", lang))[:3])
        card = _first_card(best.segs)
        segs = [s for s in segs if "text" not in s] + [{"text": MAJORITY_UNVERIFIED[lang].format(
            n=n_agree, total=total, items=items)}]
        if card:
            segs.append({"text": VERIFIED_DATA[lang].format(data=card)})
        status = "cannot_confirm"
    elif not clean or (outvoted and best.report.hard):
        items = "; ".join(best.report.labels("hard", lang)[:3])
        if spec.get("abstain"):
            card = _first_card(best.segs)
            evidence = research.digest(lang, web=False) if research and research.facts else ""
            data = card or evidence
            segs = [s for s in segs if "text" not in s] + [{"text": CANNOT_CONFIRM[lang]}]
            if data:
                segs.append({"text": VERIFIED_DATA[lang].format(data=data)})
            status = "cannot_confirm"
        else:
            segs.append({"text": NOTE_CONTRADICTED[lang].format(items=items)})
            status = "unconfirmed"
    elif disagree and spec.get("abstain") and not legacy:
        # too few tries say the same thing: not an answer to give, whatever a tool returned
        card = _first_card(best.segs)
        evidence = research.digest(lang, web=False) if research and research.facts else ""
        segs = [s for s in segs if "text" not in s] + [{"text": DISAGREE_ABSTAIN[lang].format(n=n_agree, total=total)}]
        if card or evidence:
            segs.append({"text": VERIFIED_DATA[lang].format(data=card or evidence)})
        status = "cannot_confirm"
    elif best.report.soft:
        off = [x for x in best.report.soft if x[0] == "off_topic"]
        unsourced = [x for x in best.report.soft if x[0] == "unsourced"]
        if (unsourced or off) and spec.get("abstain") and research and research.facts:
            # sources were found but no try used them: say so, show only what is verified
            segs = [s for s in segs if "text" not in s] + [{"text": CANNOT_CONFIRM[lang]},
                                                           {"text": VERIFIED_DATA[lang].format(
                                                               data=research.digest(lang, web=False))}]
            status = "cannot_confirm"
        elif off and spec.get("abstain") and not (research and research.facts):
            segs = [s for s in segs if "text" not in s] + [{"text": (NO_INFO_ONLINE if research else NO_INFO)[lang]
                                                           .format(items=", ".join(v for _, v in off))}]
            status = "cannot_confirm"
        else:
            items = ", ".join(best.report.labels("soft", lang)[:4])
            segs.append({"text": NOTE_UNCONFIRMED[lang].format(items=items)})
            status = "unconfirmed"
    elif disagree:
        segs.append({"text": DISAGREE[lang].format(n=n_agree, total=total)})
        status = "unsure"
    gives_up = GIVES_UP.search(re.sub(r"['’]", " ", fold(" ".join(x.get("text", "") for x in best.segs))))
    if unchecked and status == "ok" and gives_up:
        status = "cannot_confirm"  # the kept try declines: say it is no answer, in its own words
    elif unchecked and status == "ok" and best.check is not None and not tool_backed(best):
        c0 = best.check
        # at every level: an answer that neither names the subject nor uses one word of what is asked is about something
        # else (SPF records for "le mot de passe de ma box"), and showing it "unconfirmed" helps nobody
        elsewhere = bool(u is not None and u.main) and not c0.subject_named and not c0.answers
        if elsewhere or spec.get("abstain") and (not c0.subject_named or not c0.relevant or not c0.first_answers
                                                 or not c0.answers or c0.describes is not None):
            # every try leaves the question's subject aside ("IPv4 publique et privée" answered with what IPv6
            # changes): no answer about something else
            segs = [s for s in segs if "text" not in s] + [{"text": NO_INFO[lang].format(items=u.main or "…")}]
            status = "cannot_confirm"
        else:
            segs.append({"text": NOTE_UNCONFIRMED[lang].format(items=NONE_PASS[lang])})
            status = "unconfirmed"
    c = best.check if checked else None
    # its own words, from nowhere (a tool card is somewhere: what it backs is not replaced by documents)
    unbacked = status == "ok" and c is not None and bool(c.claims) and c.support < 0.4 and not tool_backed(best)
    if unbacked or status in ("cannot_confirm", "no_answer") and u is not None and "why" not in (u.intents or [u.intent]):
        # tries that pass and disagree, or none that can be shown: extracts are worth more than an abstention, except
        # for "why X does Y?", where extracts about X would seem to agree that it does
        res = from_documents()
        if res is not None:
            return res
    if research and research.shown and status != "cannot_confirm":
        segs.append({"text": research.digest(lang, snippets=status in ("unsure", "unconfirmed"))})
    elif research and status == "cannot_confirm" and (research.web or research.web_note):
        # no answer to give: what the web search found, unverified, so that it is not lost
        segs.append({"text": research.web_digest(lang)})
    if status == "no_answer":
        segs = [{"text": NO_ANSWER[lang if lang in NO_ANSWER else "en"]}]
    history.append({"user": question})
    history.append({"assistant": segs})
    res = Result(segs, status, profile.id, level, tries, kept, n_agree, seconds,
                 sum(x.tokens for x in tries), research, skipped, agreeing, lang, u, ev_docs)
    res.verified_by = verified_by
    return res


def decide_again(res, question, profile, legacy=False):
    """The decision on the same tries, another way (legacy=True: the old one). A result
    with no tries (a question asked back) has nothing to decide again: it is returned as is."""
    if not res.tries:
        return res
    return _decide(res.tries, [], question, profile, res.level, res.lang or "fr", level_spec(profile, res.level), res.seconds,
                   res.sources, res.skipped, legacy=legacy, understanding=None if legacy else res.understanding,
                   evidence=None if legacy else res.evidence)


def conclusion_text(result):
    return " ".join(s["text"] for s in result.segs if "text" in s)


def strip_notes(text):
    """The answer without the notes this module adds (for grading the model itself)."""
    for table in (NOTE_UNCONFIRMED, NOTE_CONTRADICTED, DISAGREE):
        for v in table.values():
            text = re.sub(re.escape(v.split("{")[0]) + r"[^\n]*$", "", text).strip()
    return text
