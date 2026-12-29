"""The decision on what an open model wrote.

vint/reasoning.py's own decision was measured on Vint's 69M model: nine tries, a vote, and extracts of documents in
place of any text no document backs. An open model writes one or two answers, most of them right and in its own words:
what counts is whether something contradicts them. So here
  - nothing contradicts the answer: it is shown, "verified" when its claims are backed by passages or cards, else
    "ok", which the page shows as not verified. A right answer never gives way to an extract about something else;
  - something contradicts it: the model is told what, once, and writes again (issues(), used by the retries);
  - it is still contradicted: the answer is given with a warning, or kept back at the levels that abstain."""
import re

from vint import agree
from vint.claims import DECISIVE
from vint.family import fold

CUT = {"fr": "(Réponse interrompue : la longueur ou le temps prévu est atteint.)", "en": "(Answer cut short: the planned length or time was reached.)"}


def words(t):
    return "\n".join(s["text"] for s in t.segs if "text" in s).strip()


def cut(t):
    return bool(t.numbers) and t.numbers[-1].get("finish") in ("length", "time", "loop")


def contradicted(t):
    return list(t.check.contradictions) if t.check is not None else []


def known_port(item):
    """A port nothing in the question or the tools shows, but that the registries know: a printer's 9100 is no invention.
    Given to the wrong service, it is contradicted by other checks (vint/claims.py port_claim, vint/verify.py wrong_pairs)."""
    from vint.tools import Tools
    if item[0] != "port" or not str(item[1]).isdigit():
        return False
    t = _TOOLS[0] if _TOOLS else _TOOLS.append(Tools("en")) or _TOOLS[0]
    n = int(item[1])
    return any(t.etc.get((n, p)) for p in ("tcp", "udp")) or any(n in (e["Ports"] or []) + (e["UDP"] or []) for e in t.dict)


_TOOLS = []


def issues(t, lang):
    """What the checks hold against a try, in words the model can act on; empty when nothing does."""
    fr = lang == "fr"
    names = t.report.labels("hard", lang)
    out = [("contredit ou introuvable : " if fr else "contradicted or not found: ") + names[i] for i, x in enumerate(t.report.hard) if not known_port(x)]
    out += [("contredit par un document ou une fiche : " if fr else "contradicted by a document or a card: ") + str(x)[:300] for x in contradicted(t)]
    out += getattr(t, "broken", None) or []
    return out[:6]


def doubts(t, lang):
    """What no source of Vint knows (an RFC, a link, a service it names): worth writing again, no proof that it is wrong."""
    kinds = [x for x in t.report.soft if x[0] not in ("off_topic", "no_tool", "service")]  # a term left aside, or a program named, is no doubt on what is said
    names = t.report.labels("soft", lang)
    return [("introuvable dans mes sources : " if lang == "fr" else "not found in my sources: ") + names[i] for i, x in enumerate(t.report.soft) if x in kinds][:4]


def enough(t, against, failed, lang):
    """Why a try needs no other one: it is whole, and neither the tools nor the documents hold anything against it."""
    if failed or against or cut(t):
        return ""
    return "rien dans les outils ni les documents ne contredit cette réponse" if lang == "fr" else "nothing in the tools or the documents contradicts this answer"


def read_the_web(t, documents=()):
    """Whether web pages were in front of the model, searched by it or for it."""
    return any(s.get("web") for s in t.segs) or any(str(d.kind).startswith("web") for _, d, _ in documents)


def verified(t, evidence, documents=()):
    """Claims backed by passages or cards about the subject, none contradicted, and what was asked is dealt with. Never
    for an answer that read the web: a page can say anything, and the checks do not see every false sentence."""
    if read_the_web(t, documents):
        return False
    c = t.check
    if t.report.hard or t.report.soft or c is None:
        return False
    if any(x.state != "confirmed" and re.search("|".join(DECISIVE), re.sub(r"['’]", " ", fold(x.text))) for x in c.claims):
        return False  # encrypted, in cleartext, open without a password: said, and backed by nothing
    backed = c.subject_named and not c.counts["contradicted"] and c.proven and c.answers
    return bool(backed and (t.report.grounded or evidence is not None and evidence.found))


MARKS = re.compile(r"(```.*?(?:```|\Z)|`[^`\n]*`)|([ \t]+|(?<![\w\]]))(\[\d{1,2}(?:\s*,\s*\d{1,2})*\](?:\s*,?\s*\[\d{1,2}(?:\s*,\s*\d{1,2})*\])*)(?!\()", re.S)


def cited(segs, documents, lang, listed=""):
    """The [n] of an answer, each leading to a source written under it: numbered in the order they come, after the ones
    of `listed` (the sheet of the official sources, shown on its own). A number no document has is taken out. An answer
    that read pages and cites none of them says which ones it read."""
    docs, used, first = {n: d for n, d, _ in documents}, [], len(re.findall(r"(?m)^\[\d+\]", listed))

    def number(n):
        d = docs.get(n)
        if d is not None and d.kind == "computed":
            return None  # Vint's own calculation, shown above the answer: no document says it
        if d is None or not d.url and listed and d.kind == "official":
            return None if d is None or first != 1 else 1
        if d not in used:
            used.append(d)
        return first + used.index(d) + 1

    def mark(m):
        if m.group(1):
            return m.group(1)  # a command or a piece of code: its brackets are its own
        found = dict.fromkeys(x for x in (number(int(n)) for n in re.findall(r"\d+", m.group(3))) if x)
        return m.group(2) + "".join(f"[{x}]" for x in found) if found else ""
    out = [{**s, "text": MARKS.sub(mark, s["text"])} if "text" in s else s for s in segs]
    if used:
        lines = [f"[{first + i + 1}] {d.label}{', ' + d.section if d.section and d.section not in d.label else ''}{' — ' + d.url if d.url else ''}" for i, d in enumerate(used)]
        out.append({"text": ("Sources :" if lang == "fr" else "Sources:") + "\n" + "\n".join(lines)})
    read = [d for _, d, _ in documents if d.kind == "web:read"]
    if read and not any(d.kind.startswith("web") for d in used):
        out.append({"text": ("Pages lues, que la réponse ne cite pas :" if lang == "fr" else "Pages read, which the answer does not cite:") + "\n" + "\n".join(f"- {d.label} — {d.url}" for d in read)})
    return out


def decide(tries, history, question, profile, level, lang, spec, seconds, research, skipped, understanding=None, evidence=None, documents=()):
    from vint.cli import NO_ANSWER
    from vint.reasoning import CANNOT_CONFIRM, GIVES_UP, NOTE_CONTRADICTED, NOTE_UNCONFIRMED, VERIFIED_DATA, Result, _first_card
    whole = [t for t in tries if t.sure > -100]
    # nothing against it first; among equals, the last one: it was written knowing what was wrong before
    best = min(whole or tries, key=lambda t: (len(issues(t, lang)), cut(t), len(doubts(t, lang)), -tries.index(t)))
    kept = tries.index(best)
    agreeing = [i for i, t in enumerate(tries) if t in whole and (i == kept or not agree.conflict(best.content or {}, t.content or {}))]
    segs, status, by = [dict(s) for s in best.segs], "ok", []
    against = issues(best, lang)
    if not whole:
        status, segs = "no_answer", [{"text": NO_ANSWER[lang if lang in NO_ANSWER else "en"]}]
    elif against and spec.get("abstain"):
        status = "cannot_confirm"
        data = _first_card(best.segs) or (research.digest(lang, web=False) if research and research.facts else "")
        segs = [s for s in segs if "text" not in s] + [{"text": CANNOT_CONFIRM[lang]}] + ([{"text": VERIFIED_DATA[lang].format(data=data)}] if data else [])
    elif against:
        status, unmet = "unconfirmed", getattr(best, "broken", None) or []
        if unmet:  # read before the command, not after it
            segs.insert(next(i for i, s in enumerate(segs) if "text" in s), {"text": ("**Attention, la commande proposée ne fait pas ce que tu demandes :** " if lang == "fr" else "**Careful, the command below does not do what you ask:** ") + "; ".join(unmet) + "."})
        if left := [x for x in against if x not in unmet]:
            segs.append({"text": NOTE_CONTRADICTED[lang].format(items="; ".join(left[:3]))})
    elif GIVES_UP.search(re.sub(r"['’]", " ", fold(words(best)))):
        status = "cannot_confirm"  # it declines, in its own words
    elif verified(best, evidence, documents):
        status, c = "verified", best.check
        by = ([f"affirmations appuyées par un passage ou une fiche : {round(c.support * 100)} %, aucune contredite",
               "nombres, ports, adresses et égalités de la réponse recalculés : aucune contrainte violée"] if lang == "fr" else
              [f"claims backed by a passage or a tool card: {round(c.support * 100)} %, none contradicted",
               "the answer's numbers, ports, addresses and equalities recomputed: no constraint broken"])
    else:
        left = doubts(best, lang)
        if left:
            status = "unconfirmed"
            segs.append({"text": NOTE_UNCONFIRMED[lang].format(items=", ".join(x.split(" : " if lang == "fr" else ": ", 1)[1] for x in left))})
    if whole and any(s.get("text") == words(best) for s in best.segs if "text" in s) and not (against and spec.get("abstain")):
        segs = cited(segs, documents, lang, research.digest(lang, snippets=status == "unconfirmed") if research and research.shown and status != "cannot_confirm" else "")
    if whole and cut(best) and status != "cannot_confirm":
        segs.append({"text": CUT["fr" if lang == "fr" else "en"]})
    if research and research.shown and status != "cannot_confirm":
        segs.append({"text": research.digest(lang, snippets=status == "unconfirmed")})
    elif research and status == "cannot_confirm" and (research.web or research.web_note):
        segs.append({"text": research.web_digest(lang)})
    history.append({"user": question})
    history.append({"assistant": segs})
    res = Result(segs, status, profile.id, level, tries, kept, len(agreeing), seconds, sum(t.tokens for t in tries), research, skipped,
                 agreeing, lang, understanding, evidence)
    res.verified_by = by
    return res
