"""The hand-over of the automatic choice: Vint's own model answers first, and when none of what it wrote is proven, the
open model of Astral writes instead, if it is installed on this machine.

Vint's own model (69M) answers in a second and most of what it writes on an open question is not backed by any source;
the open model takes ten to twenty seconds. So the automatic choice keeps the first when its answer is verified, and
passes on what is not. A profile chosen by name is never replaced by another one: only "auto" hands over. Nothing goes
out of the machine. VINT_RELAY=off turns it off."""
import os
import re

from vint import family
from vint.neural import registry, route
from vint.neural.client import EngineError, client

TARGET = "astral"
UNPROVEN = {"ok": ("rien ne le confirme", "nothing backs it"), "unconfirmed": ("une partie n'est pas confirmée", "part of it is not backed"),
            "unsure": ("ses essais ne disent pas la même chose", "its tries disagree"), "sourced": ("il n'a trouvé que des extraits à citer", "it only found passages to quote"),
            "cannot_confirm": ("il n'a rien pu vérifier", "it could check nothing"), "no_answer": ("il n'a pas su répondre", "it had no answer"),
            "clarify": ("il n'a pas compris la question", "it did not understand the question")}
LEAST = 12  # seconds left under which the open model has no time to answer
LONGEST = 90  # seconds it is given: past them, what it wrote best is shown (a profile chosen by name keeps its own limit)
LEVELS = {"minimal": "medium", "low": "medium", "medium": "medium", "high": "medium", "ultra": "high"}  # it thinks first: without, it says "no", then shows how


def on():
    return (os.environ.get("VINT_RELAY") or "on").lower() not in ("off", "0", "no")


def runs(profile):
    """Whether the open model of a profile can run here: installed, and with memory left."""
    c = client(registry.of(profile))
    try:
        if not c.running:
            c.check()
    except EngineError:
        return False
    return True


def target():
    """The profile that takes over, or None when its model cannot run here (not installed, no memory left)."""
    profile = family.get(TARGET)
    return profile if not registry.of(profile).own and runs(profile) else None


def beside(res, question):
    """Whether an answer is about something else than the question: a card on what one word names ("reverse proxy", a
    proxy), proven, and to another question; a set phrase for a message that says more than hello."""
    from vint.host.unread import unread
    if res.problem is not None or res.status not in ("verified", "chat"):
        return False
    from vint.rag import fold
    asked = re.sub(r"’", "'", fold(question))
    return len(unread(question)) > 2 if res.status == "verified" else not WHO.search(asked) and bool(unread(question))


def due(res, left=None, question=""):
    """Whether an answer of Vint's own model, or a lead of an exact engine, is to be handed over."""
    if not on() or left is not None and left < LEAST:
        return False
    if res.problem is not None:  # a diagnosis with leads keeps its own questions; a rule that skipped words does not
        return getattr(res.problem, "reader", "") == "host" and not route.stands(res.problem)
    return res.status in UNPROVEN or beside(res, question)


def level(choice):
    return LEVELS.get(choice.level, "medium")


def why(res, first, then, lang):
    fr = lang == "fr"
    unread = ((res.problem.data or {}) if res.problem is not None else {}).get("unread")
    if res.problem is not None:
        words = ", ".join(f"« {w} »" if fr else f"“{w}”" for w in (unread or [])[:4])
        said = (f"ses règles ne lisent pas {words}" if fr else f"its rules do not read {words}") if words else ("il n'a que des pistes" if fr else "it only has leads")
    else:
        said = UNPROVEN.get(res.status, ("il répond à côté", "it answers something else"))[0 if fr else 1]
    return (f"relais : {first.title} a répondu d'abord, mais {said} ; {then.title} reprend la question" if fr else
            f"hand-over: {first.title} answered first, but {said}; {then.title} takes the question")


def contradicted(res):
    """Whether a tool or a document says the opposite of something in the answer shown."""
    t = res.tries[res.kept] if getattr(res, "tries", None) and res.kept is not None and res.kept < len(res.tries) else None
    if t is None:
        return False
    return bool(t.report is not None and t.report.hard or t.check is not None and t.check.counts["contradicted"])


PLAIN = re.compile(r"\W*(oui|yes|non|no)\b(?!\s*,)", re.I)


# something went wrong, or is not as usual: a yes that did not read it is worth nothing against a no
TROUBLE = re.compile(r"^(?:vol\w{1,4}|derob|stol|steal|fuit|leak|compromi|pirat|hack|perdu|lost|cass|broke|vulnerab|faille|exploit|attaq|attack|infect|virus|malware|expir|perime|obsolet|outdated|ancien|vieu|old|unpatch|public|partag|shar|incon|unknown|strang|suspect|suspici)")


def opposite(first, then):
    """Whether the second answer says no where the dictionary's verdict is a plain yes, or the other way round: the model
    may add to a verdict, never turn it over. A yes is the exception when words were passed over ("if someone copied my
    key") and it rests on a protection, or one of them speaks of a trouble: there the careful answer is the model's."""
    data = first.problem.data or {}
    if not data.get("verdict"):
        return False
    a, b = PLAIN.match(first.problem.text), re.match(r"\W*(oui|yes|non|no)\b", " ".join(s["text"] for s in then.segs if "text" in s), re.I)
    if not (a and b):
        return False
    yes, then_yes = (m.group(1).lower() in ("oui", "yes") for m in (a, b))
    unread = data.get("unread") or []
    return yes != then_yes and not (yes and (unread and data.get("guards") or any(TROUBLE.match(w) for w in unread)))


def better(first, then):
    """The answer to show. The open model's, unless it has none, or a source says the opposite of it, while the first
    one is made of passages from the documents."""
    if first.problem is not None:  # an exact engine that read only a part of the question
        return first if then.status in ("no_answer", "cannot_confirm") or contradicted(then) or opposite(first, then) else then
    return first if then.status == "no_answer" or first.status == "sourced" and (then.status == "cannot_confirm" or contradicted(then)) else then


WHO = re.compile(r"\b(?:t'es (?:qui|quoi)|tu es (?:qui|quoi)|qui es[- ]tu|c'est qui vint|who are you|what are you|tu (?:sais|peux) faire quoi|que (?:sais|peux)[- ]tu faire|what can you do"
                 r"|(?:quel|which|what) (?:modele|model|ia|ai|llm) (?:de langue |d'ia |language )?(?:tu|you|es|are|do|est|is|utilises?)|(?:tu es|t'es|es[- ]tu|are you) (?:base|based|chatgpt|gpt|claude|qwen|mistral|gemini|(?:un|une|a|an) (?:robot|bot|ia|ai|humain|human|modele|model))|(?:is this|am i talking to|je parle a|c'est) (?:un |une |a |an )?(?:real |vrai |vraie )?(?:person|personne|human|humain|bot|robot|software|machine))\b")
WHO_ELSE = {"fr": "Quand rien ne prouve ce que j'écris, je passe la main à un modèle ouvert installé sur cette machine, {title} ; la page le dit à chaque fois. Les calculs, les documents et les vérifications restent les miens.",
            "en": "When nothing proves what I write, I hand over to an open model installed on this machine, {title}; the page says so each time. The calculations, the documents and the checks stay mine."}


def who_else(question, lang):
    """Asked who or what it is: that another model writes some of the answers, when one is installed here. None otherwise."""
    from vint.rag import fold
    then = target() if on() and WHO.search(re.sub(r"’", "'", fold(question))) else None
    return WHO_ELSE["fr" if lang == "fr" else "en"].format(title=registry.of(then).title) if then else None
