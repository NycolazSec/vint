"""What an answer states, sentence by sentence, against the passages it can lean on.

A tool that ran is not a proof: an answer is verified only when what it
says can be found in a passage about the subject. Each sentence that states
something technical is a claim, and gets one state:

  confirmed      a passage (a document, a tool card, an official source)
                 says the same thing: its technical terms and most of its
                 words are there;
  partial        a passage names the same terms but says less, or only
                 some of it can be found;
  unconfirmed    nothing found says it;
  contradicted   a reference is wrong (an RFC number given another title,
                 another year, or a subject its title is not about), or a
                 passage says otherwise on a number.

check_answer() adds what a reader checks before trusting an answer: does
the first sentence answer, is the subject explained, are the sub-questions
dealt with, are the technical terms real (known to the RFC index or the
local documents), is the text repetitive, are there sentences off the
subject, does the text hold together. It never rewrites anything.
"""
import re
from dataclasses import dataclass, field

from vint.family import fold

STOP = set("""les des une est sont pour par avec dans sur aux que qui qu quoi cela ceci cette ces son ses leur
leurs elle elles ils nous vous mais donc car comme plus moins tres bien tout tous toute toutes etre avoir fait
peut peuvent aussi ainsi alors entre vers chez sans sous the and for are was were with that this from which
their there these those have has had can could would should will into over such than then also only other more
most some what when where while been being about after before because each both very not""".split())
TECH = re.compile(r"(?<![\w-])(?:[A-Za-z]*[A-Z][A-Za-z0-9]*[A-Z0-9][A-Za-z0-9]*(?:[-/][A-Za-z0-9]+)*|\d+(?:[.,]\d+)?)(?![\w-])")
RFC_CLAIM = re.compile(r"\bRFC\s*(\d{1,5})\b(?:\s*\((\d{4})\))?(?:[^«\"\n]{0,60}?[«\"]\s*([^»\"\n]{3,120}?)\s*[»\"])?",
                       re.I)
# the words of a question that ask (not what it is about): left out when looking for what is asked
ASKING = set("""pourquoi comment quel quelle quels quelles quoi est-ce qu'est-ce explique expliquer fonctionne fonctionnent
marche sert servent fait font existe signifie veut dire difference entre what why how which does work works mean means
explain tell about used uses use utilise utilisent role pour protocole protocoles protocol protocols
reseau reseaux network networks technologie technology norme standard mecanisme mecanismes mechanism
mechanisms principe principes principle type types principaux main fonctionnement anti auto inter multi
sous over under post""".split())
# an RFC's reference card (title, status, abstract) points to a text; it does not answer a question
CARD = re.compile(r"s.intitule|is titled|son statut est|its status is|r[ée]sum[ée] commence|abstract begins|"
                  r"d.apr[eè]s l.index des rfc|according to the rfc index", re.I)
DEFINES = re.compile(r"^\s*(?:\([^)]{0,60}\)\s*)?(?:,[^,]{0,60},\s*)?(?::|est|sont|désigne|designe|signifie|is|are|refers to|"
                     r"stands for|means|permet|sert à|sert a|allows|lets|provides)\b", re.I)
# a sentence that goes on about what the previous one said: "Chacun reconstruit...", "It then...", "Si un câble lâche..."
GOES_ON = re.compile(r"^(?:il|elle|ils|elles|on|chacune?|tous|toutes|ce|c|cela|ceci|cet|cette|ces|celui|celle|ceux|son|sa|ses|"
                     r"leurs?|ainsi|donc|ensuite|puis|si|quand|lorsque|en cas|it|its|they|their|this|these|that|each|both|"
                     r"then|so|if|when|thus)\b")
# the advice of a scan report ("ne doit pas être exposé : risque moyen. À faire : ..."): the model adds it to anything
ADVICE = re.compile(r"\b(?:expos\w*|joignables? depuis|reachable from|risques?|risks?|risky|a faire|what to do|pare-feu|firewall|"
                    r"en clair|cleartext|clear text|plain ?text|authentification|authentication|rebond|bastion|isol\w+)\b")
NEGATED = re.compile(r"\b(?:ne|n|sans|aucune?|jamais|rien|not|no|never|without|cannot|nothing|none|non)\b")
META = re.compile(r"^(?:sources?(?: officielles)?(?: consultées)?|recherche web|ce qui est vérifié|what is verified|"
                  r"official sources|web search|\[\w?\d+\])", re.I)


@dataclass
class Claim:
    text: str
    state: str  # confirmed, partial, unconfirmed, contradicted
    source: str = None  # label of the passage that backs or contradicts it
    support: float = 0.0
    why: str = ""

    def as_dict(self):
        return {"text": self.text[:160], "state": self.state, "source": self.source, "support": round(self.support, 2),
                "why": self.why}


@dataclass
class Check:
    claims: list = field(default_factory=list)
    first_answers: bool = True
    verdict_first: bool = True  # asked "is it serious?": the first sentence says how serious
    answers: bool = True  # deals with what is asked, not only with the subject (an RFC's card does not)
    asked: list = field(default_factory=list)  # the words that ask, beyond the subject
    subject_named: bool = True
    coverage: float = 1.0
    covered: list = field(default_factory=list)
    missing: list = field(default_factory=list)
    unknown_terms: list = field(default_factory=list)
    repetition: float = 0.0
    off_topic: float = 0.0
    fragments: float = 0.0
    contradictions: list = field(default_factory=list)
    describes: tuple = None  # (another subject, its score, the subject's own): the explanation is of something else
    reasons: list = field(default_factory=list)

    @property
    def counts(self):
        out = {"confirmed": 0, "partial": 0, "unconfirmed": 0, "contradicted": 0}
        for c in self.claims:
            out[c.state] += 1
        return out

    @property
    def support(self):
        """The share of claims backed by a passage (a partial one counts half)."""
        if not self.claims:
            return 0.0
        n = self.counts
        return (n["confirmed"] + 0.5 * n["partial"]) / len(self.claims)

    @property
    def language(self):
        """0 (unreadable) to 1: repeated phrases, cut sentences."""
        return max(0.0, 1.0 - self.repetition - 0.5 * self.fragments)

    def quality(self):
        """One number to rank answers: what is backed, what is asked, how it reads; what is
        contradicted or invented weighs most. Agreement between tries is not in it."""
        n = self.counts
        return (2.0 * self.support + 1.5 * self.coverage + (1.0 if self.subject_named else -2.0)
                + (0.5 if self.first_answers else 0.0) + (0.5 if self.verdict_first else 0.0)
                + (0.75 if self.answers else 0.0)
                + self.language - 1.5 * self.off_topic - (2.0 if self.describes else 0.0)
                - 2.0 * n["contradicted"] - 1.0 * len(self.unknown_terms))

    def passed(self, deep=False):
        n = self.counts
        ok = (self.subject_named and not n["contradicted"] and not self.unknown_terms and self.off_topic <= 0.34
              and not self.describes and self.repetition < 0.35 and self.coverage >= (0.6 if deep else 0.5))
        return ok

    def as_dict(self):
        return {"passed": self.passed(), "passed_deep": self.passed(deep=True),
                "claims": [c.as_dict() for c in self.claims], "counts": self.counts,
                "support": round(self.support, 2), "first_answers": self.first_answers,
                "verdict_first": self.verdict_first, "answers": self.answers, "asked": self.asked,
                "subject_named": self.subject_named, "coverage": round(self.coverage, 2), "covered": self.covered,
                "missing": self.missing, "unknown_terms": self.unknown_terms,
                "repetition": round(self.repetition, 2), "off_topic": round(self.off_topic, 2),
                "fragments": round(self.fragments, 2), "describes": self.describes, "contradictions": self.contradictions,
                "reasons": self.reasons, "quality": round(self.quality(), 2)}


VERDICT = re.compile(r"\b(?:oui|non|yes|no|pas (?:forcement |vraiment )?grave|grave|serieux|serious|dangereux|"
                     r"dangerous|risque|risk|critique|critical|acceptable|sans danger|safe|a surveiller|"
                     r"inquiet\w*|worr\w*|probleme|problem)\b")


def answers_question(text, u, question):
    """Whether an answer deals with what is asked: the verdict for a judgement, a definition
    for "what is", otherwise some of the words that ask ("contrôle de congestion",
    "anti-amplification"). Sentences that only recite an RFC's card do not count.
    Returns (answers, the asking words)."""
    from vint import rag
    body = " ".join(s for s in sentences(text) if not CARD.search(s))
    names = [n for n in [u.main] + list(getattr(u, "aliases", None) or []) if n]
    subject = words(" ".join(names + list(u.secondary or [])))
    asked = sorted(words(question) - subject - {w[:6] for w in ASKING})
    kinds = set(u.intents or [u.intent])
    if not body.strip() and not (kinds & {"define"} and not asked):
        return False, asked
    if "judge" in kinds:
        return bool(VERDICT.search(fold(body))), asked
    if asked:
        have = words(body)
        need = 1 if len(asked) <= 2 else 2
        return sum(1 for w in asked if w in have) >= need, asked
    if kinds & {"define", "other"} or u.intent == "explain":
        # "X est un...", "X is a...", "X : ..." (the subject governs a definition), or for "what
        # is X" the card of the RFC whose title names X ("File Transfer Protocol" for FTP)
        for s in sentences(text):
            for n in names:
                m = re.search(r"(?<![\w-])" + re.escape(n) + r"(?![\w-])", s, re.I)
                if m and not CARD.search(s) and DEFINES.match(s[m.end():]):
                    return True, asked
            if CARD.search(s) and "define" in kinds:
                title = re.search(r"[«\"]\s*([^»\"]{3,160}?)\s*[»\"]", s)
                if title and any(rag.mentions(title.group(1), n) or _spells(title.group(1), n) for n in names):
                    return True, asked
        return False, asked
    return True, asked


def _spells(title, acronym):
    """Whether a title's initials spell an acronym: "File Transfer Protocol" -> FTP."""
    if not re.fullmatch(r"[A-Z][A-Za-z0-9]{1,7}", acronym or ""):
        return False
    initials = "".join(w[0] for w in re.findall(r"[A-Za-z][\w]*", title)
                       if w.lower() not in ("of", "the", "a", "an", "for", "and", "to", "in", "on", "de", "la", "le"))
    return acronym.upper() in initials.upper()


def words(text):
    return {w[:6] for w in re.findall(r"[a-z0-9]+", fold(text)) if len(w) >= 4 and w not in STOP}


def techs(text):
    out = set()
    for m in TECH.finditer(text):
        t = m.group(0)
        if t.isdigit() and len(t) < 2:
            continue
        out.add(re.sub(r"[-/]", "", fold(t)).replace(",", "."))
    return out


def sentences(text):
    text = re.sub(r"\s+", " ", text or "").strip()
    parts = re.split(r"(?<=[.!?])\s+(?=[A-ZÀ-Ý0-9«\"(])", text)
    return [p.strip() for p in parts if len(p.strip()) >= 12]


def split_claims(text):
    """The sentences that state something: not the lists of sources, not questions back."""
    out = []
    for line in (text or "").split("\n"):
        line = line.strip(" -•*")
        if not line or META.match(line):
            continue
        for s in sentences(line):
            if s.endswith("?") or len(words(s)) < 2:
                continue
            out.append(s)
    return out


def _support(claim, passage_text, passage_title="", given=frozenset()):
    """How much of a claim a passage says. `given`: the subject's own names, which any passage about it holds and
    which prove nothing ("SNMP sert à envoyer du courrier" is not backed by a text because it names SNMP)."""
    t_claim, w_claim = techs(claim) - given, words(claim) - given
    if not w_claim and not t_claim:
        return 0.0
    full = f"{passage_title} {passage_text}"
    t_pass, w_pass = techs(full), words(full)
    tech = len(t_claim & t_pass) / len(t_claim) if t_claim else None
    word = len(w_claim & w_pass) / len(w_claim) if w_claim else 0.0
    return word if tech is None else 0.55 * tech + 0.45 * word


def _negates(claim, passage_text):
    """Whether a claim denies something the passage does not: "sans chiffrer" where the passage only says it encrypts.
    The words match, the meaning may not: such a passage does not confirm it. (Not a contradiction either: one true
    negative sentence in four would be called wrong.)"""
    f = re.sub(r"['’]", " ", fold(claim))
    if not NEGATED.search(f):
        return False
    said = words(claim)
    near = [s for s in sentences(passage_text) if len(said & words(s)) >= 2]
    return not any(NEGATED.search(re.sub(r"['’]", " ", fold(s))) for s in near)


def _swapped(claim, passage_text, compared):
    """Asked to compare TCP and UDP, whether no sentence of the passage that starts from the same one says what the
    claim does: "UDP renvoie ce qui manque" has all the words of a passage about both."""
    from vint import rag
    named = [t for t in compared if rag.mentions(claim, t)]
    if not named:
        return False
    first = min(named, key=lambda t: fold(claim).find(fold(t)))
    others = [t for t in compared if t != first]
    whole = _support(claim, passage_text)
    alone = " ".join(s for s in sentences(passage_text) if rag.mentions(s, first) and not any(
        rag.mentions(s, t) for t in others))
    return _support(claim, alone) < 0.62 <= whole


def on_subject(sents, u, question, passages, about=frozenset()):
    """For each sentence, whether it deals with the subject: it names it, a passage about it says as much, or it goes
    on from a sentence that did ("Chacun reconstruit le plan complet..."). A sentence that brings a subject of its own,
    found neither in the question, nor in the passages, nor in the subject's own article (`about`), does not go on
    from anything; nor does the security advice nobody asked for."""
    from vint import rag
    terms = [t for t in u.terms() if t]
    qwords = words(question)
    around = techs(question).union(*[techs(f"{p[1]} {p[2]}") for p in passages]) if passages else techs(question)
    around = around | about
    unasked = not ADVICE.search(fold(question)) and "judge" not in set(u.intents or [u.intent])
    out, since = [], 99
    for s in sents:
        named = any(rag.mentions(s, t) for t in terms)
        direct = named or bool(words(s) & qwords) or any(_support(s, p[2], p[1]) >= 0.38 for p in passages)
        if unasked and not named and ADVICE.search(fold(s)) and not any(_support(s, p[2], p[1]) >= 0.62 for p in passages):
            out.append(False)  # asked how it works, told to close it
            continue
        own = any(t not in around for t in techs(s) if not t[0].isdigit())
        since = 0 if direct else since + 1
        out.append(direct or (since <= 2 and (not own or (since == 1 and bool(GOES_ON.match(
            re.sub(r"['’]", " ", fold(s))))))))
    return out


def rfc_reference(claim, rfcs):
    """A wrong RFC reference in a claim: (number, why) or None."""
    for m in RFC_CLAIM.finditer(claim):
        n = int(m.group(1))
        e = rfcs.get(n)
        if e is None:
            return n, "no such RFC in the official index"
        if m.group(2) and str(e.get("year")) != m.group(2):
            return n, f"RFC {n} is from {e.get('year')}, not {m.group(2)}"
        if m.group(3):
            said, real = fold(m.group(3)).strip(" .:"), fold(e["title"])
            if said != real and not (real.startswith(said) and len(said) >= 0.9 * len(real)):
                return n, f"RFC {n} is titled \"{e['title']}\""
    return None


def check_answer(text, understanding, passages=(), rfcs=None, known=None, question="", premises=None):
    """The claims of an answer and what a reader checks (see the module doc).
    passages: [(label, title, text)] it may lean on (documents, tool cards, sources).
    premises: what the question wrongly takes for granted (vint/premise.py), not to be repeated."""
    from vint import describes, rag
    ch = Check()
    claims = split_claims(text)
    u = understanding
    main = u.main if u else None
    given = frozenset().union(*[techs(n) | words(n) for n in [main] + list(getattr(u, "aliases", None) or []) if n]
                              ) if u and main else frozenset()
    compared = [main] + list(u.secondary or []) if u and main and "compare" in (u.intents or [u.intent]) else []
    for c in claims:
        wrong = rfc_reference(c, rfcs) if rfcs else None
        if wrong:
            ch.claims.append(Claim(c, "contradicted", f"RFC {wrong[0]}", 0.0, wrong[1]))
            ch.contradictions.append(wrong[1])
            continue
        again = premises.repeated_in(c) if premises is not None else None
        if again:
            ch.claims.append(Claim(c, "contradicted", again.source, 0.0, again.text))
            ch.contradictions.append(again.text)
            continue
        best, label = 0.0, None
        for lab, title, ptext in passages:
            s = _support(c, ptext, title, given)
            if s >= 0.62 and s > best and (_negates(c, ptext) or (compared and _swapped(c, ptext, compared))):
                s = 0.5  # the words are there, not what the claim says with them
            if s > best:
                best, label = s, lab
        state = "confirmed" if best >= 0.62 else "partial" if best >= 0.38 else "unconfirmed"
        ch.claims.append(Claim(c, state, label if state != "unconfirmed" else None, best))
    ft = fold(text or "")
    lang = getattr(u, "lang", "fr")
    own = describes.own_words(main, rfcs, lang) if main else frozenset()
    # the subject and the sub-questions
    if main:
        names = [main] + list(getattr(u, "aliases", None) or [])
        # a phrase also by its distinctive words, never by "port" alone
        parts = [p for p in main.split() if len(p) >= 3 and fold(p) not in ("port", "ports")] if " " in main else []
        ch.subject_named = any(rag.mentions(text or "", n) for n in names) or any(
            rag.mentions(text or "", p) for p in parts)
        first = claims[0] if claims else ""
        # the first sentence names the subject and says something about it ("Le port 11211/ tcp."
        # only repeats the question)
        said = words(first) - words(" ".join(names)) - {"tcp", "udp"}
        ch.first_answers = bool(first) and bool(said) and (any(rag.mentions(first, n) for n in names) or any(
            rag.mentions(first, p) for p in parts))
    if u and "judge" in (u.intents or [u.intent]):
        first = claims[0] if claims else ""
        ch.verdict_first = bool(VERDICT.search(fold(first)))
    if u:
        ch.answers, ch.asked = answers_question(text or "", u, question)
    if u and u.subquestions:
        for s in u.subquestions:
            focus = [f for f in s.focus if f and f != main] or s.focus
            ok = all(rag.mentions(text or "", f) or (f == main and ch.subject_named) for f in focus) if focus else True
            (ch.covered if ok else ch.missing).append(s.text)
        ch.coverage = len(ch.covered) / len(u.subquestions)
    # terms that exist nowhere
    known = known or set()
    qkeys = {re.sub(r"[-/]", "", fold(t)) for t in TECH.findall(question or "")}
    for m in TECH.finditer(text or ""):
        tok = m.group(0)
        if tok[0].isdigit() or sum(ch_.isupper() for ch_ in tok) < 2:
            continue
        key = re.sub(r"[-/]", "", fold(tok))
        if key in known or key in qkeys or rag.term_count(key) >= 2:
            continue
        parts = [re.sub(r"[-/]", "", fold(p)) for p in re.split(r"[-/]", tok)]
        if len(parts) > 1 and all(p in known or rag.term_count(p) >= 2 or p.isdigit() for p in parts):
            continue
        if not rag.available() and key not in known:
            continue  # without the documents' vocabulary, nothing to compare with
        if tok not in ch.unknown_terms:
            ch.unknown_terms.append(tok)
    # how it reads
    toks = re.findall(r"[a-z0-9]+", ft)
    grams = [" ".join(toks[i:i + 4]) for i in range(max(0, len(toks) - 3))]
    if grams:
        ch.repetition = round(1 - len(set(grams)) / len(grams), 3)
    sents = sentences(text or "")
    if sents:
        short = sum(1 for s in sents if len(s.split()) < 4)
        cut = 0 if re.search(r"[.!?»)\]`]\s*$", (text or "").strip()) else 1
        empty = len(re.findall(r"\(\s*\)", text or ""))
        ch.fragments = min(1.0, (short + cut + empty) / len(sents))
        if u:
            ch.off_topic = on_subject(sents, u, question, passages, own).count(False) / len(sents)
    if main and rfcs and claims and not compared and ch.subject_named and {"define", "how", "why", "other"} & set(u.intents or [u.intent]):
        ch.describes = describes.other_subject(" ".join(c for c in claims if not CARD.search(c)), main, question, rfcs,
                                               lang)
    n = ch.counts
    if main and not ch.subject_named:
        ch.reasons.append(f"the answer never names {main}")
    if main and claims and not ch.first_answers:
        ch.reasons.append("the first sentence does not deal with the subject")
    if ch.missing:
        ch.reasons.append(f"{len(ch.missing)} of {len(u.subquestions)} sub-questions not dealt with")
    if n["contradicted"]:
        ch.reasons.append(f"{n['contradicted']} claim(s) contradicted: " + "; ".join(ch.contradictions[:3]))
    if ch.unknown_terms:
        ch.reasons.append("terms found in no reference: " + ", ".join(ch.unknown_terms[:5]))
    if ch.describes:
        ch.reasons.append(f"this describes {ch.describes[0]} rather than {main}")
    if ch.repetition >= 0.35:
        ch.reasons.append("repetitive text")
    if ch.off_topic > 0.34:
        ch.reasons.append(f"{round(ch.off_topic * 100)} % of the sentences are off the subject")
    if claims and not passages:
        ch.reasons.append("no passage to compare the claims with")
    elif claims and ch.support < 0.5:
        ch.reasons.append(f"only {round(ch.support * 100)} % of the claims are backed by a passage")
    return ch
