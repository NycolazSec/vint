"""vint --model / --reasoning: the terminal, JSON and chat front of the
model family (vint/family.py, vint/reasoning.py). Without those options,
vint/cli.py answers exactly as before."""
import json
import sys
import time

from vint import family, reasoning, resources, trace
from vint.chat_format import detect_lang

LEGACY_STATUS = {"calculated": "ok", "verified": "ok", "ok": "ok", "unconfirmed": "unsure", "unsure": "unsure", "sourced": "ok", "clarify": "unsure",
                 "cannot_confirm": "unknown", "no_answer": "unknown"}


def research_for(question, analysis, choice, network, tools=None, mode=None, on_step=None):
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
                    network=network, mode=mode, web_queries=web, on_step=on_step, open_pages=pages)


def answer_question(brain, tools, history, q, model="auto", level=None, online=False, max_time=None, mode=None,
                    per_try=None, memory=None, on_step=None, on_choice=None, **events):
    """One question, the same way for the terminal, the JSON output, the web page and the benches:
    an exercise is computed first (vint/solve); only what asks for knowledge goes to the model, the
    documents and the online sources, never the exercise's own values. `memory`: the whole
    conversation when `history` was shortened for the model. Returns (choice, analysis, Result)."""
    t0 = time.perf_counter()
    model = getattr(model, "id", model)
    problem = reasoning.exercise(q, history if memory is None else memory, tools, mode)
    about = q if problem is None else problem.knowledge
    choice, analysis = family.choose(model, level, about or q, history, tools, online, max_time, per_try)
    if problem is not None:
        choice.why.append("exercise: computed, not written by the model" + (", except the explanation asked for" if about else ""))
    if on_choice:
        on_choice(choice)
    research = research_for(about, analysis, choice, online, tools, mode, on_step=on_step) if about else None
    res = reasoning.respond(brain, tools, history, q, choice.profile, choice.level, max_time=max_time,
                            hard_deadline=bool(max_time), mode=mode, research=research, problem=problem, **events)
    if problem is not None:
        res.seconds = time.perf_counter() - t0  # reading the question counts: it is most of the work
    return choice, analysis, res


def notes_of(res):
    texts = [s["text"] for s in res.segs if "text" in s]
    model = [s["text"] for s in res.tries[res.kept].segs if "text" in s] if res.tries else []
    return [t for t in texts if t not in model]


def to_json(question, choice, analysis, res, plan, lang):
    out = {"question": question, "lang": lang, "effort": family.EFFORT_TO_LEVEL.get(choice.level, choice.level),
           "status": LEGACY_STATUS[res.status], "answer": "", "calls": [],
           "model": choice.profile.id, "model_version": choice.profile.version,
           "shared_weights": choice.profile.shared_weights, "reasoning": choice.level, "check": res.status,
           "tries": len(res.tries), "agree": res.agree, "kept": res.kept + 1 if res.tries else 0,
           "skipped_tries": res.skipped, "seconds": round(res.seconds, 2), "tokens": res.tokens,
           "backend": plan.backend, "quiet": plan.quiet, "why": choice.why,
           "verification": res.report.as_dict(lang), "notes": [], "sources": []}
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
    from vint.tools import Tools

    weights = resolve(a.weights)
    plan = resources.plan(weights, a.backend, a.max_time, hard=bool(a.max_time))
    brain = Brain(weights, temp=a.temp, backend=plan.backend, tokenizer=a.tokenizer)
    tools = Tools(allow=allow, fmt=a.tool_format)
    state = {"model": a.model or "auto",
             "level": a.reasoning or (family.EFFORT_TO_LEVEL[a.effort] if a.effort else None)}

    def one(q, history):
        steps = []
        choice, analysis, res = answer_question(brain, tools, history, q, state["model"], state["level"], a.online,
                                                a.max_time, a.mode, resources.seconds_per_try(plan.backend),
                                                on_step=steps.append)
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
        if res.problem is not None:
            origins = sorted({s.origin for s in res.problem.statements})
            print(f"{DIM}({res.status}, {res.seconds * 1000:.0f} ms, no try of the model{' for the calculation' if n else ''})"
                  + (f"\n  {res.problem.method}; checked: {res.problem.checked or 'no'}; origins: {', '.join(origins)}" if a.explain else "") + RESET)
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
        questions = [" ".join(a.question)] if a.question else (line.strip() for line in sys.stdin)
        for q in questions:
            if q:
                choice, analysis, res = one(q, [])
                print(json.dumps(to_json(q, choice, analysis, res, plan, detect_lang(q, tools.lang)),
                                 ensure_ascii=False), flush=True)
        return
    history = []
    if a.question:
        q = " ".join(a.question)
        choice, analysis, res = one(q, history)
        header(choice)
        show([s for s in res.segs if not (a.hide_think and "think" in s)])
        footer(res)
        return
    print(f"{BOLD}{NAME}{RESET} — the tcpcat AI, model {state['model']}, reasoning {state['level'] or 'default'} "
          f"({plan.backend}). Ctrl-D quits, /reset clears the history, /model and /reasoning change them.")
    for note in plan.notes:
        print(f"{DIM}{note}{RESET}")
    while True:
        try:
            q = input(f"\n{BOLD}you> {RESET}").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if not q:
            continue
        if q == "/reset":
            history.clear()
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
            history[:2] = []
