"""Local execution traces: what each answer went through, to find out why
one went wrong. One JSON line per answer:

  the question and how it was read (intent, ports, CVEs, score), the model
  and level chosen and why, each online lookup (what was sent, what came
  back), each try (its text and tool calls, what it states, the checks it
  failed, its score, time), and the decision (status, the try kept, which
  tries agree with it).

Written to ~/.cache/vint/traces.jsonl (VINT_TRACES: another file, or "off"
to write none), readable by this user only, moved to traces.jsonl.1 past
50 MB. Never sent anywhere. It holds the questions asked: delete the file to
forget them.
"""
import json
import os
import time

from vint import agree

LIMIT = 50 * 2 ** 20


def path():
    p = os.environ.get("VINT_TRACES", "")
    return p if p and p != "off" else os.path.join(os.path.expanduser("~"), ".cache", "vint", "traces.jsonl")


def enabled():
    return os.environ.get("VINT_TRACES", "") != "off"


def record(res, question, where, analysis=None, why=None, steps=None, legacy=None):
    """The trace of one answer (a vint.reasoning.Result)."""
    from vint.verify import answer_text
    lang = res.lang or "en"
    rec = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "where": where, "question": question, "lang": res.lang,
           "model": res.profile, "level": res.level, "why": list(why or []),
           "status": res.status, "kept": res.kept + 1 if res.tries else 0, "agree": res.agree,
           "agreeing": [i + 1 for i in res.agreeing], "seconds": round(res.seconds, 2), "tokens": res.tokens,
           "skipped": res.skipped, "answer": answer_text(res.segs)}
    if analysis is not None:
        rec["analysis"] = {k: getattr(analysis, k) for k in ("intent", "score", "reasons", "ports", "cves", "rfcs",
                                                             "versions", "unknown_ports")}
    if steps:
        rec["lookups"] = [{k: x.get(k) for k in ("kind", "what", "found", "how", "n")} for x in steps
                          if x.get("state") == "done"]
    if res.sources is not None:
        rec["sources"] = [s.name for s in getattr(res.sources, "sources", [])]
        rec["web_results"] = sum(len(s.facts[0]["results"]) for s in getattr(res.sources, "web", []) if s.facts)
        rec["contradictions"] = [c[0] if res.lang == "fr" else c[1] for c in getattr(res.sources, "contradictions", [])]
    if getattr(res, "problem", None) is not None:
        rec["calculation"] = res.problem.as_dict()
    if getattr(res, "diagnostic", None):
        rec["diagnostic"] = res.diagnostic
    rec["tries"] = [{
        "n": i + 1, "level": x.level, "temp": x.temp, "seconds": round(x.seconds, 2), "tokens": x.tokens,
        "sure": round(x.sure, 3), "relevance": round(x.relevance, 3), "conclusion": x.conclusion,
        "states": agree.as_json(x.content) if x.content is not None else None,
        "hard": x.report.labels("hard", lang), "soft": x.report.labels("soft", lang),
        "verified": x.report.labels("verified", lang), "grounded": x.report.grounded,
        "score": round(x.report.score, 2), "refused": x.refused, "segs": x.segs} for i, x in enumerate(res.tries)]
    if legacy is not None:
        rec["legacy"] = {"status": legacy.status, "kept": legacy.kept + 1 if legacy.tries else 0,
                         "agree": legacy.agree, "answer": answer_text(legacy.segs)}
    return rec


def write(rec, to=None):
    p = to or path()
    os.makedirs(os.path.dirname(os.path.abspath(p)), exist_ok=True)
    if os.path.exists(p) and os.path.getsize(p) > LIMIT:
        os.replace(p, p + ".1")
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")


def save(res, question, where, **kw):
    """Write the trace of one answer, unless VINT_TRACES=off; a trace that
    cannot be written never stops the answer."""
    if not enabled():
        return
    try:
        write(record(res, question, where, **kw))
    except (OSError, TypeError, ValueError):
        pass
