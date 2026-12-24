"""Benchmark the five Vint profiles on the same weights, against the
current way of answering (--effort), on the 100 evaluation questions.

    .venv/bin/python training/bench_family.py --profile nova --out runs/bench/nova.jsonl
    .venv/bin/python training/bench_family.py --legacy max --out runs/bench/legacy-max.jsonl
    .venv/bin/python training/bench_family.py --summary runs/bench [--cards]

Each run is its own process, so its peak memory is its own. While a
training run is going, the benchmark stays on the CPU at background
priority (vint/resources.py): its times are CPU times, slower than on the
GPU, and say so.

Measured per question: the grade of training/eval_ports.py (right tool and
service, length, question only when needed, language, no invented
service, refusal when due, no contradiction), the intent the answer acted
on (its written goal, else its first sentence), the strict score (right
intent and no defect at once), what the answer states that the tools never
returned (vint/verify.py) and whether it is shown with a warning, the
status (verified, unconfirmed, cannot confirm), tries, time, tokens.

For a profile, the old decision (reasoning.decide_again(legacy=True): same
tools or first eight words, no abstention on disagreement) is also taken on
the same tries and graded the same way, under "legacy" (the later turns of
a conversation follow the new decision's history). Every answer's trace
(vint/trace.py) goes to <out>.traces.jsonl.

The questions were written by an AI (Claude) for evaluation only: never
train on them. --cards writes vint/models/<id>/<version>/card.md from these
measurements only.
"""
import argparse
import collections
import json
import os
import re
import resource
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

LEGACY_FIXED = None


def final_of(res):
    """What the model answered, without the notes added to it (abstentions and the cited
    extracts shown in place of a try, status "sourced", are kept: they are the answer)."""
    kept = res.tries[res.kept].segs if res.tries else []
    kept_text = [s["text"] for s in kept if "text" in s]
    return [s for s in res.segs if "text" not in s or s["text"] in kept_text] \
        if res.status not in ("cannot_confirm", "no_answer", "sourced") else res.segs


def run(a):
    from vint import cli, family, reasoning, resources, trace, verify
    import eval_ports as E
    from vint.tools import Tools

    global LEGACY_FIXED
    LEGACY_FIXED = set(cli.UNSURE.values()) | set(cli.UNKNOWN.values()) | set(cli.NO_ANSWER.values())
    weights = cli.resolve(a.weights)
    plan = resources.plan(weights, "auto")
    brain = cli.Brain(weights, temp=0.0, backend=plan.backend)
    items = E.load(a.questions)
    items = items[: a.limit] if a.limit else items
    done = set()
    if os.path.exists(a.out):
        done = {json.loads(line)["id"] for line in open(a.out, encoding="utf-8") if line.strip()}
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    prof = family.get(a.profile) if a.profile else None
    out = open(a.out, "a", encoding="utf-8")
    t_start = time.time()
    for i, x in enumerate(items, 1):
        if x["id"] in done:
            continue
        tools = Tools(x["lang"], fmt=1)
        history, answers, turns, old_answers = [], [], [], []
        for q in x["turns"]:  # only the question: never the expected answer nor the intent
            t0 = time.time()
            if prof:
                level = prof.default_level
                res = reasoning.respond(brain, tools, history, q, prof, level)
                old = reasoning.decide_again(res, q, prof, legacy=True)
                trace.write(trace.record(res, q, "bench", legacy=old), a.out + ".traces.jsonl")
                final = final_of(res)
                old_answers.append(final_of(old))
                rep = res.report
                turn = {"status": res.status, "tries": len(res.tries), "kept": res.kept + 1, "agree": res.agree,
                        "skipped": res.skipped, "tokens": res.tokens,
                        "gen_seconds": round(sum(t.seconds for t in res.tries), 2),
                        "legacy_status": old.status, "legacy_kept": old.kept + 1 if old.tries else 0,
                        "legacy_agree": old.agree,
                        "legacy_unwarned": bool(old.report.hard) and old.status not in ("unconfirmed", "cannot_confirm")}
                shown_unwarned = bool(rep.hard) and res.status not in ("unconfirmed", "cannot_confirm")
            else:
                brain.logps = []
                brain.temp = 0.0
                segs = cli.answer(brain, tools, history, q, hide_think=True, effort=a.legacy,
                                  printer=lambda o: None, on_result=lambda c, r: None)
                final = [s for s in segs if s.get("text") not in LEGACY_FIXED or s.get("text") in cli.UNKNOWN.values()]
                rep = verify.check(q, segs, tools)
                warned = any(s.get("text") in cli.UNSURE.values() for s in segs)
                abstained = any(s.get("text") in cli.UNKNOWN.values() for s in segs)
                status = "cannot_confirm" if abstained else "unsure" if warned else "ok"
                votes = getattr(brain, "votes", None) if a.legacy == "max" else None
                turn = {"status": status, "tries": 9 if a.legacy == "max" else 1, "kept": 1,
                        "agree": votes[0][1] if votes else 1, "skipped": 0,
                        "tokens": len(brain.logps), "gen_seconds": None}
                shown_unwarned = bool(rep.hard) and not abstained
            turn.update({"seconds": round(time.time() - t0, 2), "hard": rep.labels("hard"), "soft": rep.labels("soft"),
                         "grounded": rep.grounded, "shown_unwarned": shown_unwarned,
                         "confirmed": rep.grounded and not rep.soft and not rep.hard})
            answers.append(final)
            turns.append(turn)
        rec = E.rec_of(x, answers)
        fails = E.grade(x, rec)
        got, way = E.read_intent(answers[-1])
        intent_ok = E.matches(x["expect"]["intent"], got) if x["expect"]["intent"] in E.INTENTS + ("danger",) else None
        row = {"id": x["id"], "teste": x["teste"], "lang": x["lang"], "mode": x["mode"], "intent": x["expect"]["intent"],
               "read": got, "read_by": way, "intent_ok": intent_ok, "fails": fails, "ok": not fails,
               "strict": bool(intent_ok) and not fails if intent_ok is not None and x["mode"] == "conversation" else None,
               "invents": any(f.startswith("invente") for f in fails), "turns": turns,
               "answer": " ".join(s["text"] for s in answers[-1] if "text" in s)}
        if old_answers:
            old_fails = E.grade(x, E.rec_of(x, old_answers))
            old_got, _ = E.read_intent(old_answers[-1])
            old_intent = E.matches(x["expect"]["intent"], old_got) \
                if x["expect"]["intent"] in E.INTENTS + ("danger",) else None
            row["legacy"] = {"ok": not old_fails, "fails": old_fails, "intent_ok": old_intent,
                             "strict": bool(old_intent) and not old_fails
                             if old_intent is not None and x["mode"] == "conversation" else None,
                             "invents": any(f.startswith("invente") for f in old_fails),
                             "answer": " ".join(s["text"] for s in old_answers[-1] if "text" in s)}
        out.write(json.dumps(row, ensure_ascii=False) + "\n")
        out.flush()
        print(f"\r{a.profile or 'legacy-' + a.legacy} {i}/{len(items)} ({time.time() - t_start:.0f} s)", end="",
              file=sys.stderr, flush=True)
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    peak_mb = peak / 2 ** 20 if sys.platform == "darwin" else peak / 1024
    with open(a.out + ".meta.json", "w") as f:
        json.dump({"backend": plan.backend, "quiet": plan.quiet, "threads": plan.threads, "peak_rss_mb": round(peak_mb),
                   "weights": weights, "seconds": round(time.time() - t_start), "notes": plan.notes,
                   "when": time.strftime("%Y-%m-%d %H:%M")}, f)
    print(file=sys.stderr)


def load_runs(d):
    runs = {}
    for name in ("spark", "pulse", "nova", "astral", "zenith", "legacy-medium", "legacy-max"):
        p = os.path.join(d, name + ".jsonl")
        if os.path.exists(p):
            rows = [json.loads(line) for line in open(p, encoding="utf-8") if line.strip()]
            meta = json.load(open(p + ".meta.json")) if os.path.exists(p + ".meta.json") else {}
            runs[name] = (rows, meta)
    return runs


def stats(rows, meta):
    import statistics
    n = len(rows)
    turns = [t for r in rows for t in r["turns"]]
    secs = sorted(sum(t["seconds"] for t in r["turns"]) for r in rows)
    intent_rows = [r for r in rows if r["intent_ok"] is not None and r["mode"] == "conversation"]
    gen = [t for t in turns if t.get("gen_seconds")]
    toks = sum(t["tokens"] for t in turns)
    tsec = sum((t["gen_seconds"] or t["seconds"]) for t in turns)
    return {
        "n": n, "ok": sum(r["ok"] for r in rows),
        "strict": sum(bool(r["strict"]) for r in intent_rows), "strict_n": len(intent_rows),
        "intent": sum(bool(r["intent_ok"]) for r in intent_rows),
        "read_goal": sum(r["read_by"] == "objectif écrit" for r in intent_rows),
        "hard_turns": sum(bool(t["hard"]) for t in turns), "turns": len(turns),
        "unwarned": sum(t["shown_unwarned"] for t in turns),
        "invents": sum(r["invents"] for r in rows),
        "verified": sum(t["status"] == "verified" for t in turns),
        "confirmed": sum(bool(t.get("confirmed")) for t in turns),
        "unconfirmed": sum(t["status"] == "unconfirmed" for t in turns),
        "cannot": sum(t["status"] == "cannot_confirm" for t in turns),
        "median_s": statistics.median(secs) if secs else 0, "max_s": secs[-1] if secs else 0,
        "tries": sum(t["tries"] for t in turns) / max(1, len(turns)),
        "tok_s": toks / tsec if tsec else 0, "tokens": toks / max(1, len(turns)),
        "peak_mb": meta.get("peak_rss_mb"), "backend": meta.get("backend"), "quiet": meta.get("quiet"),
        "skipped": sum(t.get("skipped", 0) for t in turns),
        "reasons": collections.Counter(re.sub(r" \(.*", "", f) for r in rows for f in r["fails"]),
        "by": {t: (sum(r["ok"] for r in rows if r["teste"] == t), sum(1 for r in rows if r["teste"] == t))
               for t in sorted({r["teste"] for r in rows})},
    }


def summary(d, cards=False):
    import eval_ports as E
    runs = load_runs(d)
    S = {k: stats(*v) for k, v in runs.items()}
    pct = lambda a, b: f"{a}/{b} ({100 * a / max(1, b):.0f} %)"  # noqa: E731
    lines = ["| Mesure | " + " | ".join(S) + " |", "|---" * (len(S) + 1) + "|"]
    rows = [
        ("Réponses sans défaut", lambda s: pct(s["ok"], s["n"])),
        ("Intention reconnue", lambda s: pct(s["intent"], s["strict_n"])),
        ("… lue dans l'objectif écrit", lambda s: f"{s['read_goal']}/{s['strict_n']}"),
        ("Score strict (intention et réponse)", lambda s: pct(s["strict"], s["strict_n"])),
        ("Tours avec une affirmation non vérifiable", lambda s: pct(s["hard_turns"], s["turns"])),
        ("… montrée sans avertissement", lambda s: pct(s["unwarned"], s["turns"])),
        ("Service inventé (note de l'évaluation)", lambda s: str(s["invents"])),
        ("Réponses entièrement confirmées par les outils", lambda s: pct(s["confirmed"], s["turns"])),
        ("Réponses signalées « non confirmé »", lambda s: pct(s["unconfirmed"], s["turns"])),
        ("Abstentions (« je ne peux pas confirmer »)", lambda s: pct(s["cannot"], s["turns"])),
        ("Essais par tour (moyenne)", lambda s: f"{s['tries']:.1f}"),
        ("Temps par question, médiane", lambda s: f"{s['median_s']:.1f} s".replace(".", ",")),
        ("Temps par question, maximum", lambda s: f"{s['max_s']:.1f} s".replace(".", ",")),
        ("Jetons générés par tour", lambda s: f"{s['tokens']:.0f}"),
        ("Jetons par seconde", lambda s: f"{s['tok_s']:.0f}"),
        ("Mémoire maximale du processus", lambda s: f"{s['peak_mb']} Mo" if s["peak_mb"] else "?"),
    ]
    for name, f in rows:
        lines.append(f"| {name} | " + " | ".join(f(s) for s in S.values()) + " |")
    out = ["\n".join(lines)]
    for k, (rs, meta) in runs.items():
        s = S[k]
        pairs = [(r["intent"], r["read"]) for r in rs if r["intent_ok"] is not None and r["mode"] == "conversation"]
        out.append(f"\n### {k} ({meta.get('backend')}{', discret' if meta.get('quiet') else ''})\n")
        out.append("Raisons des échecs : " + ", ".join(f"{r} {n}" for r, n in s["reasons"].most_common()))
        out.append("Par type de question : " + ", ".join(f"{t} {o}/{n}" for t, (o, n) in s["by"].items()))
        out.append("```\n" + E.confusion(pairs) + "\n```")
    text = "\n".join(out)
    if cards:
        write_cards(S, runs)
    return text


def write_cards(S, runs):
    from vint import family
    for pid, p in family.profiles().items():
        if pid not in S:
            continue
        s, meta = S[pid], runs[pid][1]
        card = f"""Measured card ({meta.get('when', '?')}, {s['n']} evaluation questions written by an AI for evaluation only)

Weights: shared with the four other profiles ({os.path.basename(meta.get('weights', '?'))}). What differs is the work
done per answer, not the knowledge.
Backend: {meta.get('backend')}{' at background priority, a training run had the GPU: times are CPU times' if meta.get('quiet') else ''}.

  answers with no defect        {s['ok']}/{s['n']}
  intent recognised             {s['intent']}/{s['strict_n']} (read from the written goal in {s['read_goal']})
  strict (intent and answer)    {s['strict']}/{s['strict_n']}
  turns stating something the tools never returned   {s['hard_turns']}/{s['turns']}, shown without a warning {s['unwarned']}
  verified / unconfirmed / abstained   {s['verified']} / {s['unconfirmed']} / {s['cannot']} of {s['turns']} turns
  tries per turn                {s['tries']:.1f}
  time per question             median {s['median_s']:.1f} s, max {s['max_s']:.1f} s
  generation                    {s['tok_s']:.0f} tokens/s, {s['tokens']:.0f} tokens per turn
  peak memory                   {s['peak_mb']} MB

Limits: the same knowledge as every profile; the intent is only readable when the
answer writes its goal or starts with it; the questions test ports, not online search.
"""
        with open(os.path.join(os.path.dirname(p.path), "card.md"), "w", encoding="utf-8") as f:
            f.write(card)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", choices=["spark", "pulse", "nova", "astral", "zenith"])
    ap.add_argument("--legacy", choices=["low", "medium", "high", "max"], help="the current answering, --effort")
    ap.add_argument("--weights", default=os.environ.get("VINT_WEIGHTS", "runs/big-sft2"))
    ap.add_argument("--questions", default=os.path.join(HERE, "fixtures", "eval_ports_ia.yaml"))
    ap.add_argument("--out")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--summary", metavar="DIR")
    ap.add_argument("--cards", action="store_true")
    a = ap.parse_args()
    if a.summary:
        print(summary(a.summary, a.cards))
        return
    if not (a.profile or a.legacy) or not a.out:
        ap.error("--profile or --legacy, and --out")
    run(a)


if __name__ == "__main__":
    main()
