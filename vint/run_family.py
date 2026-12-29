"""vint --model / --reasoning: the terminal, JSON and chat front of the
model family (vint/family.py, vint/reasoning.py). Without those options,
vint/cli.py answers exactly as before."""
import json
import sys
import time

from vint import certainty, family, paste, reasoning, relay, resources, trace, watch, without
from vint.chat_format import detect_lang
from vint.neural import figures, network, registry, route

LEGACY_STATUS = {"calculated": "ok", "verified": "ok", "ok": "ok", "unconfirmed": "unsure", "unsure": "unsure", "sourced": "ok", "clarify": "unsure",
                 "cannot_confirm": "unknown", "no_answer": "unknown", "abstained": "unknown",
                 "judged": "ok", "guided": "ok", "unseen": "unknown", "chat": "ok"}


def research_for(question, analysis, choice, network, tools=None, mode=None, on_step=None, private=None, until=None, ask=None):
    """Online sources for this question, when the profile and level allow any
    (with --online; else only what the local cache already holds)."""
    prof, level = choice.profile, choice.level
    if not prof.online.get("allowed"):
        return None
    # every level of a profile that may go online searches: at least one source and one web search
    n = min(prof.online.get("max_sources", 0), max(1, family.LEVELS[level]["sources"]))
    if n <= 0:
        return None
    try:
        from vint.online import research
    except ImportError:
        return None
    web = max(1, prof.online.get("web_queries", 0) if level in ("high", "ultra") else 1)  # local SearXNG, unverified
    pages = {"nova": 1, "astral": 2, "zenith": 3}.get(prof.id, 0) if level in ("medium", "high", "ultra") else 0
    return research(question, analysis, tools, max_sources=n, contradictions=bool(prof.online.get("contradictions")),
                    network=network, mode=mode, web_queries=web, on_step=on_step, open_pages=pages, private=private, until=until, ask=ask)


def web_for(question, history, tools, choice, online, on_step=None, memory=None, research=None, until=None, ask=None):
    """The web for a profile that writes with an open model, when Internet access is on (vint/online/browse.py)."""
    if not online or not choice.profile.online.get("allowed") or not choice.profile.online.get("web_calls"):
        return None
    from vint.online.browse import Web
    from vint.online.fetch import Fetcher
    from vint.provenance import language
    # what the user said counts whole, even what the model no longer has under its eyes
    lang = language(question, history, tools.lang)
    return Web(question, history, tools, Fetcher(network=True), lang, max_calls=choice.profile.online["web_calls"], on_step=on_step,
               but=[*getattr(tools, "forgotten", ()), *(memory or ())], shown=research.from_the_web() if research else "", used=len(research.digest(lang, snippets=True)) if research else 0, until=until, ask=ask)


def private_of(question, history, tools, memory=None):
    """What this conversation holds that no search may carry, the turns no longer read included."""
    from vint.online import outgoing
    return outgoing.of(question, history, tools, but=[*getattr(tools, "forgotten", ()), *(memory or ())])


def described(brain, choice, q, tools, problem=None, printer=None, until=None, spent=None):
    """A network told in sentences, read by the profile's open model and checked (vint/neural/network.py); None when
    the message tells no network, when that reading does not stand, or when the model cannot run: what was found
    without it is then kept. `spent`: a list that receives what each generation of the reading measured."""
    from vint.neural.client import EngineError
    from vint.neural.writer import brain_for
    from vint.provenance import language
    writer, event = brain_for(choice.profile, brain), getattr(printer, "event", None)
    beat = (lambda _: event(None)) if event else None  # the Stop button of the page
    writer.numbers = []  # this reading's own
    try:
        if getattr(problem, "reader", "") != "network" and not network.told(writer, q, seed=writer.seed, beat=beat, until=until):
            return None
        r = network.read(writer, q, language(q, [], tools.lang), seed=writer.seed, think=0 if choice.level in ("minimal", "low") else network.THINK, beat=beat, until=until)
    except EngineError as e:
        choice.why.append(e.say("en"))
        return None
    finally:
        if spent is not None:
            spent.extend(writer.numbers)
    if r is not None:
        choice.why.append(f"network described in sentences: read by {writer.engine_info.title}, checked against the message, computed by Vint")
    return r


def answer_question(brain, tools, history, q, model="auto", level=None, online=False, max_time=None, mode=None,
                    per_try=None, memory=None, on_step=None, on_choice=None, audience=None, shorten=None, ask_first=None, **events):
    """One question, handed over to the open model when "auto" chose Vint's own and nothing it wrote is proven
    (vint/relay.py). Returns (choice, analysis, Result); a Result handed over says from what (`relayed`)."""
    t0, before, began = time.perf_counter(), len(history), ask_first.waited if ask_first else 0.0
    ask = dict(online=online, mode=mode, per_try=per_try, on_step=on_step, on_choice=on_choice, audience=audience, shorten=shorten, ask_first=ask_first, **events)
    choice, analysis, res = answer_once(brain, tools, history, q, model, level, max_time=max_time, memory=memory, **ask)
    lang = res.lang or getattr(tools, "lang", "en") or "en"
    took = lambda: time.perf_counter() - t0 - (ask_first.waited - began if ask_first else 0.0)  # noqa: E731 - without the user's own time
    left = None if max_time is None else max_time - took()
    also = relay.who_else(q, lang) if model in (None, "auto") and res.problem is None else None
    if also and res.status == "chat" and not relay.due(res, left, q):
        res.segs.append({"text": also})
    if model not in (None, "auto") or mode is not None or not registry.of(choice.profile).own or not relay.due(res, left, q):
        return choice, analysis, res
    then = relay.target()
    if then is None:
        return choice, analysis, res
    reason = relay.why(res, choice.profile, then, lang)
    if on_choice:
        ask["on_choice"] = lambda c: (c.why.insert(0, reason), on_choice(c))
    ours, left = history[before:], min(left or relay.LONGEST, relay.LONGEST)
    del history[before:]
    choice2, analysis2, res2 = answer_once(brain, tools, history, q, then.id, level or relay.level(choice), max_time=left, memory=memory, **ask)
    if reason not in choice2.why:
        choice2.why.insert(0, reason)
    kept = relay.better(res, res2)
    if kept is res:
        history[before:] = ours
    if also:
        kept.segs.append({"text": also})
    kept.relayed = {"from": choice.profile.id, "to": then.id, "kept": (choice if kept is res else choice2).profile.id, "status": res.status, "then": res2.status, "why": reason}
    kept.seconds = took()
    return (choice, analysis, res) if kept is res else (choice2, analysis2, res2)


def answer_once(brain, tools, history, q, model="auto", level=None, online=False, max_time=None, mode=None,
                per_try=None, memory=None, on_step=None, on_choice=None, audience=None, shorten=None, ask_first=None, **events):
    """One question, the same way for the terminal, the JSON output, the web page and the benches:
    an exercise is computed first (vint/solve); only what asks for knowledge goes to the model, the
    documents and the online sources, never the exercise's own values. `memory`: the whole
    conversation when `history` was shortened for the model. `shorten(history)`: what Vint's own model can hold of
    it; an open model gets the conversation whole. `ask_first`: with `online`, the user's word on what leaves
    (vint/online/asking.py); a front end always gives one, a bench has it already. Returns (choice, analysis, Result)."""
    t0 = time.perf_counter()
    waited = lambda: ask_first.waited if ask_first else 0.0  # noqa: E731 - the user's own time does not count
    already = waited()
    spent_s = lambda: time.perf_counter() - t0 - (waited() - already)  # noqa: E731
    limited, over = max_time, lambda: max(0.1, limited - spent_s())  # one limit for the whole answer
    model = getattr(model, "id", model)
    watch.tell("calculating")
    problem = reasoning.exercise(q, history if memory is None else memory, tools, mode)
    leads = not route.stands(problem)  # an engine with leads only: a profile with an open model reads the message itself
    about = q if problem is None or leads else problem.knowledge
    short = shorten(history) if shorten else history
    choice, analysis = family.choose(model, level, about or q, short, tools, online, max_time, per_try)
    if model in (None, "auto") and without.is_on(brain) and not registry.of(choice.profile).own and not relay.runs(choice.profile):
        # nobody chose the open model, and it is not here: the dictionaries and engines answer, as for any other question
        own = family.get("nova")
        choice.why.append(f"{choice.profile.title} needs a model that is not installed: {own.title}")
        choice = family.Choice(own, own.cap(choice.level), choice.why)
    engine = registry.of(choice.profile)  # what answers from here on: kept with the answer
    told, spent, reading = False, [], 0.0
    if engine.own:
        history = short
        if leads:
            about = problem.knowledge
    else:
        if leads:
            events["leads"], problem = problem, None
        elif mode is None and network.wants(q, problem, history if memory is None else memory):
            if on_choice:
                on_choice(choice)  # reading takes a while: the page says who is at work
                told = True
            limit, began = max_time or choice.profile.max_time, time.perf_counter()
            read = described(brain, choice, q, tools, problem, events["printer_for"]() if events.get("printer_for") else None, time.time() + limit - (time.perf_counter() - t0) if limit else None, spent)
            reading = time.perf_counter() - began
            if read is not None:
                problem, about = read, read.knowledge
    if problem is not None:
        choice.why.append("exercise: computed, not written by the model" + (", except the explanation asked for" if about else ""))
    if on_choice and not told:
        on_choice(choice)
    seconds = max_time or choice.profile.max_time
    until = time.time() + seconds - (time.perf_counter() - t0) if seconds else None  # one end for all that goes online
    private = private_of(q, history, tools, memory) if online and about and mode is None else None
    research = research_for(about, analysis, choice, online, tools, mode, on_step=on_step, private=private, until=until, ask=ask_first) if about else None
    until = until and until + waited() - already
    web = None if engine.own or not about or mode is not None or ask_first and ask_first.refused else web_for(q, history, tools, choice, online, on_step, memory, research, until=until, ask=ask_first)
    res = reasoning.respond(brain, tools, history, q, choice.profile, choice.level, max_time=over() if max_time else max(0.1, seconds - spent_s()) if seconds and online and about else max_time,
                            hard_deadline=bool(max_time), mode=mode, research=research, problem=problem, web=web, **events)
    if web is not None and research is not None:
        research.events += web.fetcher.events
    res.engine, res.read, res.reading = engine, spent, reading
    if problem is not None:
        res.seconds = spent_s()  # reading the question counts: it is most of the work
    if audience and res.status == "calculated":
        from vint import audience as levels
        res.segs = levels.adapt(res.segs, audience, getattr(tools, "lang", "fr") or "fr", getattr(problem, "reader", "") or "", q)
    return choice, analysis, res


def notes_of(res):
    texts = [s["text"] for s in res.segs if "text" in s]
    model = [s["text"] for s in res.tries[res.kept].segs if "text" in s] if res.tries else []
    return [t for t in texts if t not in model]


def certainty_of(res, lang):
    """How sure an answer is (vint/certainty.py): the level, its words, why."""
    p, check = res.problem, getattr(res.tries[res.kept], "check", None) if res.tries and res.kept is not None else None
    proof = (sum(c.proven for c in check.claims), len(check.claims)) if check is not None and not check.counts["contradicted"] else None
    return certainty.of_status(res.status, res.lang or lang, partial=bool(getattr(p, "limits", None)) if p is not None else False,
                               checked=getattr(p, "checked", "") or "" if p is not None else True, explained=bool(res.knowledge) and bool(res.tries), proof=proof)


def careful_of(res):
    """Whether the answer starts with a warning: a false idea in the question, or commands that could cut the user off."""
    data = getattr(res.problem, "data", None)
    return bool(res.premises is not None and res.premises.corrections) or bool(isinstance(data, dict) and data.get("careful"))


def to_json(question, choice, analysis, res, plan, lang):
    out = {"question": question, "lang": lang, "effort": family.EFFORT_TO_LEVEL.get(choice.level, choice.level),
           "status": LEGACY_STATUS[res.status], "answer": "", "calls": [],
           "model": choice.profile.id, "model_version": choice.profile.version,
           "shared_weights": choice.profile.shared_weights, "reasoning": choice.level, "check": res.status,
           "tries": len(res.tries), "agree": res.agree, "kept": res.kept + 1 if res.tries else 0,
           "skipped_tries": res.skipped, "seconds": round(res.seconds, 2), "tokens": res.tokens,
           "backend": plan.backend, "quiet": plan.quiet, "why": choice.why, "engine": figures.figures(choice.profile, res),
           "verification": res.report.as_dict(lang), "notes": [], "sources": [],
           "certainty": certainty_of(res, lang), "careful": careful_of(res), "relayed": res.relayed}
    kept = res.tries[res.kept].segs if res.tries else []
    texts = []
    for s in kept:
        if "call" in s:
            out["calls"].append({"call": s["call"], "result": ""})
        elif "result" in s and out["calls"]:
            out["calls"][-1]["result"] = s["result"]
        elif "text" in s:
            texts.append(s["text"])
    out["notes"] = notes_of(res)
    if res.problem is not None:
        # computed, with the origin of each statement; the explanation asked for with it comes first
        topology = next((s["topology"] for s in res.segs if "topology" in s), None)
        out["answer"], out["notes"] = "\n".join(s["text"] for s in res.segs if "text" in s).strip(), []
        out["calculation"] = res.problem.as_dict()
        if topology:
            out["topology"] = topology
        if res.knowledge:
            out["knowledge"] = res.knowledge
    elif res.status in ("sourced", "clarify"):
        # the answer is what Vint shows (quoted extracts, or a question back), never the try it
        # turned down; a wrong premise stays a note
        premise = res.premises.text(lang) if res.premises is not None and res.premises.corrections else None
        shown = [s["text"] for s in res.segs if "text" in s]
        out["notes"] = [t for t in shown if t == premise]
        out["answer"] = "\n".join(t for t in shown if t != premise).strip()
        out["calls"] = []
    elif res.status in ("cannot_confirm", "no_answer"):
        out["answer"] = ""
    else:
        out["answer"] = " ".join(texts).strip()
    if res.sources is not None:
        out["sources"] = res.sources.as_list()
        out["online"] = res.sources.network_used
    return out


def main(a, allow):
    from vint.cli import BOLD, DIM, NAME, RESET, Brain, resolve, show
    from vint.face import Live, answered, head, utf8
    from vint.tools import Tools
    from vint.web import PhasePrinter

    weights = resolve(a.weights)
    plan = resources.plan(weights, a.backend, a.max_time, hard=bool(a.max_time))
    brain = Brain(weights, temp=a.temp, backend=plan.backend, tokenizer=a.tokenizer) if weights else without.NoModel()
    tools = Tools(allow=allow, fmt=a.tool_format)
    state = {"model": a.model or "auto",
             "level": a.reasoning or (family.EFFORT_TO_LEVEL[a.effort] if a.effort else None)}

    def one(q, history):
        steps = []
        with Live(detect_lang(q, tools.lang)).shown() as live:
            word = None
            if a.online and not a.send_searches:  # shown first; with nobody in front of the terminal, nothing is sent
                from vint.online.asking import Ask, in_terminal
                word = (None if a.json else in_terminal(detect_lang(q, tools.lang), live.held)) or Ask(lambda items: print("vint: nothing was sent over the Internet (--send-searches allows it without asking): " + "; ".join(x["what"] for x in items), file=sys.stderr))
            events = {"printer_for": lambda: PhasePrinter(brain, live.follow)} if live.on and not a.json else {}
            choice, analysis, res = answer_question(brain, tools, history, q, state["model"], state["level"], a.online,
                                                    a.max_time, a.mode, resources.seconds_per_try(plan.backend),
                                                    on_step=steps.append, audience=getattr(a, "level_of_explanation", None), ask_first=word, **events)
        trace.save(res, q, "cli", analysis=analysis, why=choice.why, steps=steps)
        return choice, analysis, res

    def header(choice):
        p = choice.profile
        line = (f"{DIM}({p.title} {p.version} · {choice.level} · {plan.backend}"
                + (", quiet: a training run has the GPU" if plan.quiet else "") + f"){RESET}")
        print(line)
        if a.explain:
            for w in choice.why + plan.notes:
                print(f"{DIM}  {w}{RESET}")

    def footer(res):
        n = len(res.tries)
        print(answered(res.status, certainty_of(res, tools.lang), careful_of(res)))
        if res.problem is not None:
            origins = sorted({s.origin for s in res.problem.statements})
            print(f"{DIM}({res.status}, {res.seconds * 1000:.0f} ms, no model used{' for the calculation' if n else ''})"
                  + (f"\n  {res.problem.method}; checked: {res.problem.checked or 'no'}; origins: {', '.join(origins)}" if a.explain else "") + RESET)
            return
        if not n:
            print(f"{DIM}({res.status}, {res.seconds:.1f} s, no model used){RESET}")
            return
        print(f"{DIM}({n} tr{'y' if n == 1 else 'ies'}, kept #{res.kept + 1}, {res.agree} agree, {res.status}, "
              f"{res.seconds:.1f} s" + (f", {res.skipped} skipped for time" if res.skipped else "") + f"){RESET}")
        if a.explain and res.tries:
            r = res.report
            for k, v in (("verified", r.labels("verified")), ("unconfirmed", r.labels("soft")),
                         ("contradicts", r.labels("hard"))):
                if v:
                    print(f"{DIM}  {k}: {', '.join(v[:8])}{RESET}")
            if res.sources is not None:
                for line in res.sources.log_lines():
                    print(f"{DIM}  {line}{RESET}")

    if a.json:
        questions = [paste.with_piped(" ".join(a.question))] if a.question else paste.lines()
        for q in questions:
            if q:
                choice, analysis, res = one(q, [])
                print(json.dumps(to_json(q, choice, analysis, res, plan, res.lang or detect_lang(q, tools.lang)),
                                 ensure_ascii=False), flush=True)
        return
    history = []
    if a.question:
        q = paste.with_piped(" ".join(a.question))
        choice, analysis, res = one(q, history)
        header(choice)
        show([s for s in res.segs if not (a.hide_think and "think" in s)])
        footer(res)
        return
    print(f"{head('idle', colour=sys.stdout.isatty(), utf8=utf8(sys.stdout))} {BOLD}{NAME}{RESET} — the tcpcat AI, model {state['model']}, reasoning {state['level'] or 'default'} "
          f"({plan.backend}). Ctrl-D quits, /reset clears the history, /model and /reasoning change them.")
    for note in plan.notes:
        print(f"{DIM}{note}{RESET}")
    while True:
        try:
            q = paste.ask(f"\n{BOLD}you> {RESET}", f"{DIM}(several lines: add your question if you like, then an empty line to send){RESET}")
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if not q:
            continue
        if q == "/reset":
            history.clear()
            tools.forgotten = []
            continue
        if q.startswith(("/model", "/reasoning")):
            key, _, val = q.partition(" ")
            choices = (["spark", "pulse", "nova", "astral", "zenith", "auto"] if key == "/model"
                       else list(family.LEVEL_ORDER) + ["auto"])
            if val.strip() in choices:
                state["model" if key == "/model" else "level"] = val.strip()
            print(f"{key[1:]}: {state['model' if key == '/model' else 'level']} (choices: {', '.join(choices)})")
            continue
        choice, analysis, res = one(q, history)
        header(choice)
        print(f"{BOLD}vint>{RESET} ", end="")
        show([s for s in res.segs if not (a.hide_think and "think" in s)])
        footer(res)
        while sum(len(brain.tok.encode(str(t)).ids) for t in history) > brain.c.context * 0.6 and len(history) > 2:
            tools.forgotten = [*getattr(tools, "forgotten", ()), *history[:2]]  # the model no longer reads it; a web search must still not say it
            history[:2] = []
