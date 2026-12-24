"""Do two tries say the same thing? Agreement by content, not by wording.

Before, two tries agreed when they called the same tools or began with the
same eight words: nine wordings of one idea counted as nine opinions, and
nine copies of a learnt opening as one. Now each try is reduced to what it
states:

  facts    the ports, services, CVEs, versions and quoted names its text
           gives, other than those of the question (every try repeats them);
  tools    the tool calls it made;
  verdict  what it tells the user to think: a risk level, "dangerous" or
           "nothing serious", "never expose it" or "it can stay public",
           or "I don't know";
  words    the words that carry meaning, without those of the question.

Two tries disagree when their verdicts conflict, when both called tools
and no call is the same, when both name facts and share fewer than half of
them, when only one names any and they share too few words, or when they
share too few words (none at all, for short answers) without stating the
same verdict. This is still a comparison of words, not of meaning: a 70M model
cannot judge the sense of its own answers reliably, and this module does
not pretend to.
"""
import re

from vint.family import CVE_RE, fold
from vint import verify

UNKNOWN = re.compile(r"je ne sais pas|je ne connais pas|je n'ai (?:aucune|pas d') ?information|aucune information"
                     r"|je ne peux pas (?:te |vous )?(?:repondre|dire)|i don't know|i do not know|no information"
                     r"|i cannot (?:answer|tell)")
BENIGN = re.compile(r"pas grave|pas (?:tres |si )?dangereux|sans danger|aucun danger|aucun risque|pas de risque"
                    r"|rien d'inquietant|pas inquietant|pas d'inquietude|aucune inquietude|rien de grave|pas un probleme"
                    r"|not dangerous|no risk|nothing to worry|no concern|harmless|not a problem|not serious"
                    r"|nothing serious")
DANGER = re.compile(r"\bdangereu|\bgrave\b|\bcritique|\burgent|\bdangerous|\bserious\b|\bcritical|\burgent")
# the share of words two tries must have in common (of the shorter one's), and how many
# words each needs for the comparison to mean anything; set on recorded answers (training/agree_check.py)
QUOTED = re.compile(r"«\s*([^»]{2,40}?)\s*»|\"([^\"]{2,40})\"")
WORDS_MIN = 0.3
WORDS_ENOUGH = 6
FACTS_MIN = 0.5


def _keywords(text):
    from vint.cli import keywords
    return keywords(text)


def _facts(text, tools):
    f = fold(text)
    out = {("port", m.group(1) or m.group(2)) for m in verify.PORT_IN_TEXT.finditer(text)}
    out |= {("cve", c.upper()) for c in CVE_RE.findall(text)}
    out |= {("version", v) for v in verify.VERSION_IN_TEXT.findall(verify.URL_RE.sub(" ", text))
            if not verify.IPLIKE.match(v)}
    if tools is not None:
        claims = verify.ADVICE_MEANS.sub(" ", f)
        for name, sid in verify.service_names(tools):
            if re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", claims):
                out.add(("service", sid))
    for m in QUOTED.finditer(text):  # a name the answer gives (« krb524 », "Italk"): what it says runs there
        out.add(("name", fold(m.group(1) or m.group(2)).strip()))
    return out


def _verdict(text):
    f = fold(text)
    v = {}
    if UNKNOWN.search(f):
        v["unknown"] = True
    risk = [verify.LEVEL.get(next(g for g in m if g)) for m in verify.TEXT_RISK.findall(f)]
    if risk and risk[0]:
        v["risk"] = risk[0]
    if BENIGN.search(f):
        v["stance"] = "benign"
    elif DANGER.search(BENIGN.sub(" ", f)):
        v["stance"] = "danger"
    if verify.SAYS_NEVER.search(f):
        v["exposure"] = "never"
    elif verify.SAYS_PUBLIC_OK.search(f):
        v["exposure"] = "public_ok"
    return v


def summary(segs, question, tools=None):
    """What one try states: {"facts", "tools", "verdict", "words"}."""
    text = " ".join(s["text"] for s in segs if "text" in s)
    asked = _facts(question, tools) | {("port", n) for n in re.findall(r"\b\d{2,5}\b", question)}
    return {"facts": _facts(text, tools) - asked,
            "tools": {re.sub(r"\s+", "", s["call"].lower()) for s in segs if "call" in s},
            "verdict": _verdict(text), "words": _keywords(text) - _keywords(question)}


def conflict(a, b):
    """Why two summaries disagree, or "" when they say the same thing."""
    va, vb = a["verdict"], b["verdict"]
    if va.get("unknown", False) != vb.get("unknown", False):
        return "one does not know"
    if va.get("stance") and vb.get("stance") and va["stance"] != vb["stance"]:
        return "dangerous / not serious"
    if va.get("risk") and vb.get("risk") and abs(va["risk"] - vb["risk"]) >= 2:
        return "risk level"
    if va.get("exposure") and vb.get("exposure") and va["exposure"] != vb["exposure"]:
        return "exposure"
    if a["tools"] and b["tools"] and not a["tools"] & b["tools"]:
        return "tools"
    fa, fb = a["facts"], b["facts"]
    if fa and fb and len(fa & fb) / len(fa | fb) < FACTS_MIN:
        return "facts"
    wa, wb = a["words"], b["words"]
    share = len(wa & wb) / max(1, min(len(wa), len(wb)))
    if bool(fa) != bool(fb) and share < WORDS_MIN:  # one names something, the other nothing, and little in common
        return "facts"
    if any(va.get(k) and va.get(k) == vb.get(k) for k in ("stance", "exposure", "unknown")):
        return ""  # the same verdict in other words
    if len(wa) >= WORDS_ENOUGH and len(wb) >= WORDS_ENOUGH and share < WORDS_MIN:
        return "words"
    if min(len(wa), len(wb)) >= 2 and not wa & wb:
        return "words"
    return ""


def support(summaries):
    """For each try, how many tries (itself included) say the same thing."""
    return [sum(1 for b in summaries if a is b or not conflict(a, b)) for a in summaries]


def as_json(s):
    return {"facts": sorted(":".join(x) for x in s["facts"]), "tools": sorted(s["tools"]), "verdict": s["verdict"],
            "words": len(s["words"])}
