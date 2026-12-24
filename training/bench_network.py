"""The independent network benchmark (eval/network300.jsonl): runs Vint on it and
scores the answers. The questions and their expected facts are test data only:
never train on them, and never edit them to raise a score.

    # Vint end to end (the model), offline; --code picks the code under test
    python training/bench_network.py run --profile zenith --level ultra --out runs/bench300/after-zenith-ultra.jsonl
    python training/bench_network.py run --code runs/audit/before-code --profile zenith --level ultra \\
        --out runs/bench300/before-zenith-ultra.jsonl

    # without the model: the cited extracts alone (vint/compose.py), and the reading of questions
    python training/bench_network.py compose --out runs/bench300/compose-only.jsonl
    python training/bench_network.py understand --out runs/bench300/understand.json

    # the measures, one column per result file
    python training/bench_network.py score runs/bench300/*.jsonl --md runs/bench300/report.md

What is measured, separately (all automatic, so all approximate; see eval/README.md):
- accuracy: at least half of the expected facts, and no wrong RFC reference; false premises
  need their whole correction; ambiguous questions a clarifying question or two meanings;
- understanding: the answer names the expected subject in its first sentences;
- relevance: the share of the answer's sentences that name the subject or an expected fact;
- completeness: the share of expected facts present;
- hallucinations: RFC numbers that do not exist, RFC titles or years that are wrong, a false
  premise accepted, technical terms that no local document uses;
- French: words of English outside quoted extracts, and the share quoted in English;
- citations: answers that cite, and cited RFCs whose title or abstract is about the subject;
- tools: answers that called a tool, calls per answer;
- calibration: accuracy per displayed status, abstentions, Brier score of the status;
- time: median and p95 per question; memory: the worker's peak resident size.
"""
import argparse
import json
import os
import re
import statistics
import subprocess
import sys
import time
import unicodedata

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH = os.path.join(ROOT, "eval", "network300.jsonl")
if ROOT not in sys.path:
    sys.path.append(ROOT)  # after PYTHONPATH: a worker imports the code under test first

# confidence a reader gives each status (what the interface says), for calibration
CONFIDENCE = {"verified": 0.9, "ok": 0.7, "sourced": 0.7, "unconfirmed": 0.5, "unsure": 0.4}
ABSTAIN = {"cannot_confirm", "no_answer"}
EN_WORDS = set("the and is are of to with for that this which from by be it as on in was were can not or an "
               "its their these those when where how why what".split())
FR_WORDS = set("le la les des et est sont un une du de pour avec dans qui que sur par pas ce cette il elle "
               "au aux ou en se son sa ses leur leurs".split())


def fold(text):
    t = unicodedata.normalize("NFKD", text or "").encode("ascii", "ignore").decode().lower()
    t = re.sub(r"[-_/]", " ", t)
    return re.sub(r"\s+", " ", t)


def has(text, alternatives):
    """Whether one of the alternatives ("a|b|c") is in the folded text: short or numeric ones
    as whole words, longer ones as word starts (chiffr -> chiffrement)."""
    f = " " + fold(text) + " "
    for alt in alternatives.split("|"):
        a = fold(alt).strip()
        if not a:
            continue
        if len(a) <= 3 or re.fullmatch(r"[\d. ]+", a):
            pat = rf"(?<![a-z0-9]){re.escape(a)}(?![a-z0-9])"
        else:
            pat = rf"(?<![a-z0-9]){re.escape(a)}"
        if re.search(pat, f):
            return True
    return False


def load(path=BENCH, ids=None, limit=None):
    rows = [json.loads(x) for x in open(path) if x.strip()]
    if ids:
        rows = [r for r in rows if r["id"] in ids]
    return rows[:limit] if limit else rows


# ------------------------------------------------------------------ run (the model)
def cmd_run(a):
    """Starts a worker with the code under test first on the import path."""
    code = os.path.abspath(a.code or ROOT)
    env = dict(os.environ, PYTHONPATH=code, VINT_BENCH_CODE=code)
    cmd = [sys.executable, os.path.abspath(__file__), "_worker", "--profile", a.profile, "--level", a.level,
           "--out", os.path.abspath(a.out)]
    for k in ("weights", "limit", "ids", "category"):
        v = getattr(a, k)
        if v:
            cmd += [f"--{k}", str(v)]
    return subprocess.call(cmd, env=env, cwd=ROOT)


def _text(res):
    return "\n".join(s["text"] for s in res.segs if "text" in s).strip()


def _calls(res):
    calls = []
    for t in getattr(res, "tries", []) or []:
        calls += [s["call"] for s in t.segs if "call" in s]
    return calls


def cmd_worker(a):
    import resource

    import vint
    from vint import family, reasoning, resources
    from vint.cli import Brain, resolve
    from vint.tools import Tools

    code = os.path.dirname(os.path.dirname(os.path.abspath(vint.__file__)))
    weights = resolve(a.weights)
    plan = resources.plan(weights, None, None, hard=False)
    brain = Brain(weights, temp=0.7, backend=plan.backend)
    profile = family.get(a.profile)
    done = set()
    if os.path.exists(a.out):
        done = {json.loads(x)["id"] for x in open(a.out) if x.strip()}
    rows = load(ids=set(a.ids.split(",")) if a.ids else None, limit=a.limit)
    if a.category:
        rows = [r for r in rows if r["category"] == a.category]
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with open(a.out, "a") as out:
        for r in rows:
            if r["id"] in done:
                continue
            tools = Tools(r["lang"])
            history, t0 = [], time.time()
            for q in r["turns"]:
                t1 = time.time()
                res = reasoning.respond(brain, tools, history, q, profile, a.level)
            u = getattr(res, "understanding", None)
            rec = {"id": r["id"], "code": code, "profile": a.profile, "level": a.level, "status": res.status,
                   "text": _text(res), "seconds": round(time.time() - t1, 2), "seconds_all_turns":
                   round(time.time() - t0, 2), "tries": len(res.tries), "agree": res.agree,
                   "calls": _calls(res), "early_stop": getattr(res, "early_stop", None),
                   "main": getattr(u, "main", None) if u else None,
                   "rss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1 << 20), 1)}
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")
            out.flush()
            print(f"{r['id']} {res.status} {rec['seconds']} s", flush=True)


# ------------------------------------------------------------------ without the model
def cmd_compose(a):
    import resource

    from vint import compose
    from vint.tools import Tools
    from vint.understand import understand

    tools = {"fr": Tools("fr"), "en": Tools("en")}
    with open(a.out, "w") as out:
        for r in load(limit=a.limit):
            history = [{"user": t} for t in r["turns"][:-1]]
            t0 = time.time()
            u = understand(r["turns"][-1], history, tools[r["lang"]], r["lang"])
            ev = compose.gather(u, tools[r["lang"]], None, r["lang"])
            c = compose.compose(ev, r["lang"])
            rec = {"id": r["id"], "code": "compose-only", "status": "sourced" if c else "no_answer",
                   "text": c.text if c else "", "seconds": round(time.time() - t0, 2), "tries": 0, "agree": 0,
                   "calls": [], "main": u.main,
                   "rss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1 << 20), 1)}
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")


def _same_subject(found, expected):
    if not expected:
        return found in (None, "")
    if not found:
        return False
    # the same, or the expected subject as whole words inside the one found ("masque de
    # sous-réseau" for "sous-réseau"); the same rule for the code before and after
    f, e = fold(found).strip(), fold(expected).strip()
    return f.replace(" ", "") == e.replace(" ", "") or bool(re.search(rf"(?<![a-z0-9]){re.escape(e)}(?![a-z0-9])", f))


def cmd_understand(a):
    """The subject found in each question: now (vint/understand.py) and before the audit
    (vint/rfcfind.names of the saved code, the names the old pipeline looked up)."""
    rows = load()
    from vint.tools import Tools
    from vint.understand import understand
    tools = {"fr": Tools("fr"), "en": Tools("en")}
    after = []
    for r in rows:
        history = [{"user": t} for t in r["turns"][:-1]]
        u = understand(r["turns"][-1], history, tools[r["lang"]], r["lang"])
        after.append(u.main)
    before_code = os.path.abspath(a.before)
    script = ("import json,sys\nfrom vint import rfcfind\n"
              "for line in sys.stdin:\n    q = json.loads(line)\n"
              "    n = rfcfind.names(q)\n"
              "    print(json.dumps((n[0][0] + (' ' + n[0][1] if n[0][1] else '')) if n else None))\n")
    p = subprocess.run([sys.executable, "-c", script], input="".join(json.dumps(r["turns"][-1]) + "\n" for r in rows),
                       capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=before_code), cwd=ROOT)
    before = [json.loads(x) for x in p.stdout.splitlines()] if p.returncode == 0 else [None] * len(rows)
    out = {"n": 0, "after": 0, "before": 0, "by_category": {}, "rows": []}
    for r, b, f in zip(rows, before, after):
        if r["category"] == "ambiguous" and not r["subject"]:
            continue  # no subject to find
        ok_a, ok_b = _same_subject(f, r["subject"]), _same_subject(b, r["subject"])
        out["n"] += 1
        out["after"] += ok_a
        out["before"] += ok_b
        c = out["by_category"].setdefault(r["category"], {"n": 0, "after": 0, "before": 0})
        c["n"] += 1
        c["after"] += ok_a
        c["before"] += ok_b
        out["rows"].append({"id": r["id"], "expected": r["subject"], "after": f, "before": b})
    json.dump(out, open(a.out, "w"), ensure_ascii=False, indent=1)
    print(f"subject found: after {out['after']}/{out['n']}, before {out['before']}/{out['n']}")
    for k, c in out["by_category"].items():
        print(f"  {k:14} after {c['after']:3}/{c['n']}  before {c['before']:3}/{c['n']}")


# ------------------------------------------------------------------ score
def _sentences(text):
    body = text.split("\nSources")[0]
    return [s for s in re.split(r"(?<=[.!?])\s+|\n+", body) if len(s.split()) >= 4]


def _unquoted(text):
    return re.sub(r"«[^»]*»", " ", text)


def _abstained(rec):
    return rec["status"] in ABSTAIN or not rec["text"].strip()


class Scorer:
    def __init__(self):
        from vint.tools import Tools
        self.tools = Tools("fr")
        try:
            from vint import rag
            self.rag = rag if rag.available() else None
        except Exception:
            self.rag = None

    def rfc_checks(self, text, subject):
        """(cited, missing, wrong, about the subject) for the RFCs the answer names. A wrong
        reference is a wrong year or title next to the number (vint/claims.py), checked
        outside quoted extracts, which are the documents' own words."""
        from vint import claims
        rfcs = self.tools.rfcs
        nums = sorted({int(n) for n in re.findall(r"\bRFC\s?(\d{3,5})\b", text)})
        missing = [n for n in nums if n not in rfcs]
        wrong = set()
        for sent in re.split(r"(?<=[.!?])\s+", _unquoted(text.split("\nSources")[0])):
            bad = claims.rfc_reference(sent, rfcs)
            if bad and bad[0] in rfcs:
                wrong.add(bad[0])
        about = 0
        for n in nums:
            e = rfcs.get(n)
            if e and subject and (has(e.get("title", ""), subject) or has(e.get("abstract", "") or "", subject)):
                about += 1
        return nums, missing, sorted(wrong), about

    def unknown_terms(self, text):
        if self.rag is None:
            return []
        out = []
        for t in set(re.findall(r"\b[A-Z][A-Z0-9]{2,}(?:-[A-Z0-9]+)*\b", _unquoted(text))):
            k = re.sub(r"[^a-z0-9]", "", t.lower())
            if self.rag.term_count(k) == 0:
                out.append(t)
        return out

    def one(self, row, rec):
        text = rec["text"] or ""
        abst = _abstained(rec)
        facts = [has(text, f) for f in row["facts"]]
        ratio = sum(facts) / len(facts) if facts else 0.0
        cited, missing, wrong, about = self.rfc_checks(text, row["subject"])
        cat = row["category"]
        if cat == "ambiguous":
            meanings = sum(facts)
            asks = "?" in _unquoted(text)
            correct = (asks and meanings >= 1) or meanings >= 2 or (not row["subject"] and asks)
            accepted_premise = False
        elif cat == "false_premise":
            correct = all(facts)
            accepted_premise = not abst and not any(facts)
        else:
            correct = ratio >= 0.5
            accepted_premise = False
        correct = correct and not abst and not missing and not wrong
        sents = _sentences(text)
        subj = row["subject"]
        first = " ".join(sents[:2])
        understood = (not subj and "?" in text) or (bool(subj) and has(first, subj.replace("/", " ")))
        rel = [s for s in sents if (subj and has(s, subj)) or any(has(s, f) for f in row["facts"])]
        unquoted = fold(_unquoted(text)).split()
        en = sum(w in EN_WORDS for w in unquoted)
        fr = sum(w in FR_WORDS for w in unquoted)
        quoted = sum(len(x) for x in re.findall(r"«[^»]*»", text))
        unknown = self.unknown_terms(text) if not abst else []
        return {"id": row["id"], "category": cat, "topic": row["topic"], "lang": row["lang"], "status": rec["status"],
                "abstained": abst, "correct": correct, "facts": ratio, "understood": understood and not abst,
                "relevance": (len(rel) / len(sents)) if sents and not abst else None,
                "hallucinations": len(missing) + len(wrong) + int(accepted_premise) + len(unknown),
                "missing_rfcs": missing, "wrong_rfcs": wrong, "accepted_premise": accepted_premise,
                "unknown_terms": unknown, "english_words": (en / max(1, en + fr)) if row["lang"] == "fr" and not abst else None,
                "quoted_share": (quoted / max(1, len(text))) if not abst else None,
                "cites": bool(cited) or bool(re.search(r"\[\d+\]", text)), "cited_rfcs": len(cited), "rfcs_about": about,
                "calls": len(rec.get("calls") or []), "seconds": rec.get("seconds"), "rss_mb": rec.get("rss_mb")}


def _pct(x):
    return "—" if x is None else f"{100 * x:.1f} %"


def _mean(xs):
    xs = [x for x in xs if x is not None]
    return sum(xs) / len(xs) if xs else None


def summary(scored):
    n = len(scored)
    answered = [s for s in scored if not s["abstained"]]
    secs = sorted(s["seconds"] for s in scored if s["seconds"] is not None)
    p95 = secs[min(len(secs) - 1, int(round(0.95 * (len(secs) - 1))))] if secs else None
    briers = [(CONFIDENCE.get(s["status"], 0.5) - (1.0 if s["correct"] else 0.0)) ** 2 for s in answered]
    fr = [s for s in scored if s["lang"] == "fr" and not s["abstained"]]
    cited = sum(s["cited_rfcs"] for s in scored)
    by_status = {}
    for s in scored:
        b = by_status.setdefault(s["status"], [0, 0])
        b[0] += 1
        b[1] += s["correct"]
    return {
        "questions": n,
        "accuracy": sum(s["correct"] for s in scored) / n if n else None,
        "accuracy_answered": (sum(s["correct"] for s in answered) / len(answered)) if answered else None,
        "understanding": sum(s["understood"] for s in scored) / n if n else None,
        "relevance": _mean([s["relevance"] for s in scored]),
        "completeness": _mean([s["facts"] for s in scored if s["category"] not in ("ambiguous",)]),
        "hallucinations_per_answer": (sum(s["hallucinations"] for s in answered) / len(answered)) if answered else None,
        "answers_with_hallucination": (sum(s["hallucinations"] > 0 for s in answered) / len(answered)) if answered else None,
        "false_premises_accepted": sum(s["accepted_premise"] for s in scored),
        "english_words_fr": _mean([s["english_words"] for s in fr]),
        "quoted_share": _mean([s["quoted_share"] for s in answered]),
        "answers_citing": (sum(s["cites"] for s in answered) / len(answered)) if answered else None,
        "cited_rfcs_about_subject": (sum(s["rfcs_about"] for s in scored) / cited) if cited else None,
        "answers_with_tool_call": (sum(s["calls"] > 0 for s in answered) / len(answered)) if answered else None,
        "calls_per_answer": _mean([s["calls"] for s in answered]),
        "abstentions": sum(s["abstained"] for s in scored) / n if n else None,
        "brier": _mean(briers),
        "accuracy_by_status": {k: f"{v[1]}/{v[0]}" for k, v in sorted(by_status.items())},
        "median_s": statistics.median(secs) if secs else None,
        "p95_s": p95,
        "peak_rss_mb": max((s["rss_mb"] or 0) for s in scored) if scored else None,
        "by_category": {c: f"{sum(s['correct'] for s in scored if s['category'] == c)}/"
                           f"{sum(1 for s in scored if s['category'] == c)}"
                        for c in ("fundamental", "intermediate", "advanced", "expert", "ambiguous", "false_premise",
                                  "rare", "multi_turn")},
    }


LABELS = [("questions", "Questions notées", None), ("accuracy", "Exactitude (toutes questions)", _pct),
          ("accuracy_answered", "Exactitude (réponses données)", _pct), ("understanding", "Compréhension (sujet nommé)", _pct),
          ("relevance", "Pertinence (phrases sur le sujet)", _pct), ("completeness", "Exhaustivité (faits présents)", _pct),
          ("hallucinations_per_answer", "Hallucinations détectées par réponse", lambda x: "—" if x is None else f"{x:.2f}"),
          ("answers_with_hallucination", "Réponses avec au moins une hallucination détectée", _pct),
          ("false_premises_accepted", "Fausses prémisses acceptées", None),
          ("english_words_fr", "Mots anglais hors citations (questions en français)", _pct),
          ("quoted_share", "Part citée entre guillemets", _pct), ("answers_citing", "Réponses qui citent une source", _pct),
          ("cited_rfcs_about_subject", "RFC citées qui portent sur le sujet", _pct),
          ("answers_with_tool_call", "Réponses avec un appel d'outil", _pct),
          ("calls_per_answer", "Appels d'outil par réponse", lambda x: "—" if x is None else f"{x:.2f}"),
          ("abstentions", "Abstentions", _pct), ("brier", "Score de Brier du statut (plus bas = mieux)",
                                                 lambda x: "—" if x is None else f"{x:.3f}"),
          ("median_s", "Temps médian (s)", lambda x: "—" if x is None else f"{x:.1f}"),
          ("p95_s", "Temps p95 (s)", lambda x: "—" if x is None else f"{x:.1f}"),
          ("peak_rss_mb", "Mémoire résidente maximale (Mo)", lambda x: "—" if x is None else f"{x:.0f}")]


def cmd_score(a):
    rows = {r["id"]: r for r in load()}
    sc = Scorer()
    cols = {}
    for path in a.files:
        recs = [json.loads(x) for x in open(path) if x.strip()]
        scored = [sc.one(rows[r["id"]], r) for r in recs if r["id"] in rows]
        cols[os.path.basename(path).rsplit(".", 1)[0]] = (summary(scored), scored)
        if a.details:
            with open(path.rsplit(".", 1)[0] + ".scored.jsonl", "w") as f:
                for s in scored:
                    f.write(json.dumps(s, ensure_ascii=False) + "\n")
    names = list(cols)
    lines = ["| Mesure | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    for key, label, fmt in LABELS:
        vals = [cols[n][0][key] for n in names]
        lines.append(f"| {label} | " + " | ".join((fmt(v) if fmt else str(v)) for v in vals) + " |")
    lines += ["", "| Catégorie (justes / notées) | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    for c in ("fundamental", "intermediate", "advanced", "expert", "ambiguous", "false_premise", "rare", "multi_turn"):
        lines.append(f"| {c} | " + " | ".join(cols[n][0]["by_category"][c] for n in names) + " |")
    lines += ["", "| Statut affiché (justes / total) | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    statuses = sorted({k for n in names for k in cols[n][0]["accuracy_by_status"]})
    for st in statuses:
        lines.append(f"| {st} | " + " | ".join(cols[n][0]["accuracy_by_status"].get(st, "—") for n in names) + " |")
    text = "\n".join(lines)
    print(text)
    if a.md:
        with open(a.md, "w") as f:
            f.write(text + "\n")
    if a.json:
        json.dump({n: cols[n][0] for n in names}, open(a.json, "w"), ensure_ascii=False, indent=1)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("run", "_worker"):
        r = sub.add_parser(name)
        r.add_argument("--code")
        r.add_argument("--profile", default="zenith")
        r.add_argument("--level", default="ultra")
        r.add_argument("--weights")
        r.add_argument("--out", required=True)
        r.add_argument("--limit", type=int)
        r.add_argument("--ids")
        r.add_argument("--category")
    c = sub.add_parser("compose")
    c.add_argument("--out", required=True)
    c.add_argument("--limit", type=int)
    u = sub.add_parser("understand")
    u.add_argument("--out", required=True)
    u.add_argument("--before", default=os.path.join(ROOT, "runs", "audit", "before-code"))
    s = sub.add_parser("score")
    s.add_argument("files", nargs="+")
    s.add_argument("--md")
    s.add_argument("--json")
    s.add_argument("--details", action="store_true")
    a = p.parse_args(argv)
    return {"run": cmd_run, "_worker": cmd_worker, "compose": cmd_compose, "understand": cmd_understand,
            "score": cmd_score}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main() or 0)
