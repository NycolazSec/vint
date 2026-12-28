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
                 another year, or a subject its title is not about), a
                 service is given the port of another kind of service (tcpcat's
                 dictionary), a protocol carried by IP without ports is given
                 one, or a passage says otherwise on a number.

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
# a statement cannot end on a word that waits for another ("It is QUIC version-neutral I.", "... géré par le.");
# a lone capital letter is a name only after a word that announces one ("classe A", "plan B", "lecteur C")
DANGLING = re.compile(r"(?:^|\s)(?:the|an|of|to|and|or|with|by|its|their|le|la|les|l|de|du|des|d|et|ou|un|une|avec|par|"
                      r"son|sa|ses|leur|leurs|au|aux|dans|sur|entre|than|que)\s*[.!]$")
LETTER_END = re.compile(r"(?:^|\s)([A-Z])\s*[.!]$")
LETTER_NAMES = re.compile(r"\b(?:class|classe|plan|type|option|annex|annexe|appendix|niveau|level|categor\w*|part|partie|"
                          r"section|group|groupe|lettre|letter|lecteur|drive|disque|vitamin\w*|bloc|block|zone|site|"
                          r"point|serveur|server|routeur|router|switch|hote|host|machine|pc|reseau|network|lien|link|"
                          r"noeud|node|r|s|sw)\s+$", re.I)
# "It is X.", "C'est X." with nothing after: it names a thing, it explains nothing
NAMING = re.compile(r"^(?:it is|it's|this is|that is|c est|il s agit (?:de|d)|ce sont|they are)\b", re.I)
EXPLAINING = {"how", "why", "howto", "compare", "troubleshoot"}  # asked to explain, not only to name or define

META = re.compile(r"^(?:sources?(?: officielles)?(?: consultées)?|recherche web|ce qui est vérifié|what is verified|ce que disent mes outils et mes sources|what my tools and sources say|"
                  r"official sources|web search|\[\w?\d+\])", re.I)


def _shorten(text, room=320):
    return text if len(text) <= room else re.sub(r"\W*\s\S*$", "", text[:room]) + "…"


@dataclass
class Claim:
    text: str
    state: str  # confirmed, partial, unconfirmed, contradicted
    source: str = None  # label of the passage that backs or contradicts it
    support: float = 0.0
    why: str = ""
    proof: str = ""  # the sentence of the source that says it
    near: float = 0.0  # how much of the claim that sentence says by itself

    def as_dict(self):
        return {"text": self.text[:160], "state": self.state, "source": self.source, "support": round(self.support, 2),
                "why": self.why, "proof": _shorten(self.proof), "near": round(self.near, 2), "proven": self.proven}

    @property
    def proven(self):
        return self.state == "confirmed" and self.near >= NEAR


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
    dangling: list = field(default_factory=list)  # sentences cut on a word that waits for another
    relevant: bool = True  # not only a name ("It is X.") or an RFC's card for a how / why question
    complete: bool = True  # enough said for what is asked: an explanation is more than five words
    shape: str = None  # the answer has another form than the one asked (vint/shape.py): a list for the largest...
    reasons: list = field(default_factory=list)

    @property
    def coherent(self):
        """Grammar, relevance, completeness: what makes "It is QUIC version-neutral I." no answer, whatever its terms."""
        return not self.dangling and self.relevant and self.complete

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
    def proven(self):
        """What "verified" asks (both ways to decide, vint/reasoning.py and vint/neural/decide.py): every claim finds
        its words in one place of a source, not scattered over a page; none is left without a source. A share of
        backed claims was enough before: an answer with one false sentence out of three was called verified."""
        if not self.claims or self.counts["contradicted"]:
            return False
        held = [c for c in self.claims if c.proven]
        return len(held) * 3 >= len(self.claims) * 2 and all(c in held or c.state in ("confirmed", "partial") and c.near >= NEAR / 2 for c in self.claims)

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
                - 2.0 * n["contradicted"] - 1.0 * len(self.unknown_terms) - (2.0 if self.shape else 0.0))

    def passed(self, deep=False):
        n = self.counts
        ok = (self.subject_named and not n["contradicted"] and not self.unknown_terms and self.off_topic <= 0.34
              and not self.describes and self.repetition < 0.35 and self.coverage >= (0.6 if deep else 0.5)
              and self.coherent and not self.shape)
        return ok

    def trace(self, deep=False):
        """Why the answer was accepted or refused, in the checker's own terms: kept with the answer."""
        if not self.passed(deep):
            return {"accepted": False, "because": list(self.reasons) or ["coverage or support too low"]}
        n = self.counts
        because = [f"{n['confirmed']} claim(s) backed by a passage, {n['partial']} partly, none contradicted",
                   f"{len(self.covered)} sub-question(s) dealt with (coverage {round(self.coverage * 100)} %)",
                   "the form matches what is asked"]
        if self.first_answers:
            because.append("the first sentence deals with the subject")
        return {"accepted": True, "because": because}

    def as_dict(self):
        return {"passed": self.passed(), "passed_deep": self.passed(deep=True),
                "claims": [c.as_dict() for c in self.claims], "counts": self.counts,
                "support": round(self.support, 2), "first_answers": self.first_answers,
                "verdict_first": self.verdict_first, "answers": self.answers, "asked": self.asked,
                "subject_named": self.subject_named, "coverage": round(self.coverage, 2), "covered": self.covered,
                "missing": self.missing, "unknown_terms": self.unknown_terms,
                "repetition": round(self.repetition, 2), "off_topic": round(self.off_topic, 2),
                "fragments": round(self.fragments, 2), "describes": self.describes, "contradictions": self.contradictions,
                "dangling": self.dangling, "relevant": self.relevant, "complete": self.complete, "shape": self.shape,
                "reasons": self.reasons, "trace": self.trace(), "quality": round(self.quality(), 2)}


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


NEAR = 0.5  # the share of a claim that one place of the source (two sentences in a row) has to say


def _places(passage_text):
    """The sentences, the lines and the cells of a passage, in order."""
    return [x.strip() for x in re.split(r"\n|(?<=[.!?])\s+(?=[A-ZÀ-Ý0-9«\"(])|\s\|\s", passage_text or "") if len(x.strip()) >= 8][:400]


def proof_in(claim, passage_text, passage_title="", given=frozenset()):
    """(share, excerpt): the two sentences in a row of a passage that say the most of a claim, or the one line of a
    card. The title counts for the terms (an article is about its title), never for the excerpt."""
    lines = _places(passage_text)
    best, where = 0.0, ""
    for i, line in enumerate(lines):
        for part in (line, " ".join(lines[i:i + 2])):
            s = _support(claim, part, passage_title, given)
            if s > best + 1e-9:
                best, where = s, part
                if part != line and _support(claim, line, passage_title, given) > s - 0.1:
                    where = line  # the neighbour adds next to nothing: one sentence is easier to read
    return best, re.sub(r"\s+", " ", where)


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
        return _denied(claim, passage_text)
    said = words(claim)
    near = [s for s in sentences(passage_text) if len(said & words(s)) >= 2]
    return not any(NEGATED.search(re.sub(r"['’]", " ", fold(s))) for s in near)


DENIES = re.compile(r"\b(?:ne|n|jamais|not|never|cannot|doesn t|don t|isn t|aren t|won t|can t)\b")


def _denied(claim, passage_text):
    """The other way round: "UDP garantit la livraison" where the passage says that it does not. Every sentence that
    says most of the claim's words says them with a negation."""
    said = words(claim)
    if len(said) < 2:
        return False
    near = [s for s in _places(passage_text) if len(said & words(s)) * 3 >= len(said) * 2]
    return bool(near) and all(DENIES.search(re.sub(r"['’]", " ", fold(s))) for s in near)


# what changes everything about a service: a source has to say it, sharing the other words is no proof
DECISIVE = [r"\ben clair\b|clear ?-?text|plain ?-?text|unencrypted|not encrypted|sans (?:aucun )?chiffr|non chiffre", r"\bchiffr\w+|\bencrypt\w*",
            r"sans (?:mot de passe|authentification|identifiant)|without (?:an? |any )?(?:password|authentication|login)|no authentication|\banonym\w+"]


def unproved_quality(claim, passage_text):
    """Whether the claim says that something is encrypted, in cleartext or open without a password, and the passage never does."""
    f = re.sub(r"['’]", " ", fold(claim))
    said = next((q for q in DECISIVE if re.search(q, f)), None)
    if said is None:
        return False
    return not any(re.search(said, re.sub(r"['’]", " ", fold(s))) for s in sentences(passage_text))


OPPOSITES = [(r"minim(?:al|ale|aux|ales|um|ums)", r"maxim(?:al|ale|aux|ales|um|ums)"), (r"plus petite?s?", r"plus grande?s?"),
             (r"inferieure?s?", r"superieure?s?"), (r"smallest", r"largest"), (r"lowest", r"highest"),
             (r"entrante?s?", r"sortante?s?"), (r"inbound", r"outbound"), (r"ingress", r"egress"),
             (r"chiffre?e?s?", r"en clair"), (r"encrypted", r"(?:in )?clear ?text|unencrypted"),
             (r"avec connexion", r"sans connexion"), (r"connection-oriented", r"connectionless"),
             (r"fiables?", r"non fiables?"), (r"reliable", r"unreliable"),
             (r"lire|lit|lisent|lecture|consulter|read|reading|reads", r"envoyer|envoie|envoi|transferer|transfert|send|sending|sends|transfers?")]


def _opposite(claim, passage_text):
    """A sentence of the passage, on the same thing as the claim, that says the opposite word: "le MTU est la
    taille minimale d'un paquet" where the passage says "la taille maximale". Returns that sentence, or None."""
    f = re.sub(r"['’]", " ", fold(claim))
    said, named = words(claim), techs(claim)
    for a, b in OPPOSITES + [(y, x) for x, y in OPPOSITES]:
        if not re.search(rf"\b(?:{a})\b", f) or re.search(rf"\b(?:{b})\b", f):
            continue
        for s in sentences(passage_text):
            g = re.sub(r"['’]", " ", fold(s))
            shared = len(said & words(s))
            if (shared >= 3 or shared >= 2 and named & techs(s)) and re.search(rf"\b(?:{b})\b", g) and not re.search(rf"\b(?:{a})\b", g):
                return s.strip()[:200]
    return None


# two words that a sentence sets against each other. Which one goes with which is what it says: "bloque les connexions
# entrantes et autorise les sortantes" has every word of the opposite rule
AXES = [(r"autoris\w*|accept\w*|laiss\w*|permet\w*|permit\w*|allow\w*|lets?", r"bloqu\w*|refus\w*|interdi\w*|rejet\w*|block\w*|den(?:y|ies|ied)|drops?|reject\w*"),
        (r"entrante?s?|inbound|incoming|ingress", r"sortante?s?|outbound|outgoing|egress"), (r"prive\w*|private", r"publi\w+"), (r"clients?", r"serveurs?|servers?"),
        (r"envoi\w*|envoy\w*|sends?|sent|emet\w*", r"recoi\w*|recev\w*|recu\w*|receiv\w*"), (r"sources?", r"destinations?"), (r"montante?s?|uplink|upload\w*", r"descendante?s?|downlink|download\w*"),
        (r"minim\w*", r"maxim\w*"), (r"rapide\w*|fast\w*", r"lente?\w*|slow\w*"), (r"premiere?s?|first", r"derniere?s?|last")]
AXES = [tuple(re.compile(rf"\b(?:{x})\b") for x in pair) for pair in AXES]
CLAUSE = re.compile(r"[,;:.]|\b(?:et|and|mais|but|tandis que|alors que|while|whereas|puis|then|ou|or)\b")


def _bound(text):
    """{(axis, axis): the pairs of sides that a clause puts together}. A clause that denies, or that names both sides, says nothing sure."""
    out = {}
    for part in CLAUSE.split(re.sub(r"['’]", " ", fold(text))):
        if NEGATED.search(part):
            continue
        sides = {i: 0 if a.search(part) else 1 for i, (a, b) in enumerate(AXES) if bool(a.search(part)) != bool(b.search(part))}
        for i in sides:
            for j in sides:
                if i < j:
                    out.setdefault((i, j), set()).add((sides[i], sides[j]))
    return out


def _crossed(claim, passage_text):
    """Whether a claim puts together what the passage sets apart: it lets in what the passage refuses, with the same words."""
    said = _bound(claim)
    if not said:
        return False
    there = _bound(passage_text)
    return any((a, b) not in there[k] and ((a, 1 - b) in there[k] or (1 - a, b) in there[k]) for k, pairs in said.items() if k in there for a, b in pairs)


MEASURE = re.compile(r"(?<![\d.,])(\d+(?:[.,]\d+)?)\s*(bits?|octets?|bytes?|ms|millisecondes?|milliseconds?)\b", re.I)


def _unit(u):
    u = fold(u)
    return "bit" if u.startswith("bit") else "byte" if u.startswith(("octet", "byte")) else "ms"


def _measure_of_other(claim, passage_text, subject):
    """A number the claim gives its subject that the passage gives to something else, while it gives the subject
    another one: "une adresse n'a que 32 bits" asked about IPv6, where the passage says "Une adresse IPv6 contient
    128 bits, contre 32 bits pour IPv4". Returns that sentence, or None."""
    from vint import rag
    said = [(float(n.replace(",", ".")), _unit(u)) for n, u in MEASURE.findall(claim)]
    if not said or not subject:
        return None
    named = [t for t in techs(claim) if re.search(r"[a-z]", t) and t not in techs(subject)]
    if named and not rag.mentions(claim, subject):
        return None  # the claim is about something else it names
    for sent in sentences(passage_text):
        if not rag.mentions(sent, subject):
            continue
        f = fold(sent)
        at = min([f.find(fold(p)) for p in subject.split() if fold(p) in f] or [-1])
        if at < 0:
            continue
        found = [(float(m.group(1).replace(",", ".")), _unit(m.group(2)), m.start(), m.end()) for m in MEASURE.finditer(sent)]
        for n, u in said:
            own = [x for x in found if x[1] == u and x[2] > at]
            if not own or own[0][0] == n:
                continue
            # the claim's number is in the sentence, given to another name ("32 bits pour IPv4")
            other = [x for x in found if x[1] == u and x[0] == n]
            if other and re.match(r"\s*(?:pour|for|en|in|avec|with|dans)\s+(?:l['’]\s*|le |la |les |the )?[A-Z]",
                                  sent[other[0][3]:]):
                return sent.strip()[:200]
    return None


def _swapped(claim, passage_text, compared):
    """Asked to compare TCP and UDP, whether no sentence of the passage that starts from the same one says what the
    claim does: "UDP renvoie ce qui manque" has all the words of a passage about both."""
    from vint import rag
    names = {t: rag.names_of(t) for t in compared}  # a passage says "commutateur" where the question says "switch"
    says = lambda text, t: any(rag.mentions(text, n) for n in names[t])
    where = lambda t: min([fold(claim).find(fold(n)) for n in names[t] if fold(n) in fold(claim)] or [len(claim)])
    named = [t for t in compared if says(claim, t)]
    if not named:
        return False
    first = min(named, key=where)
    others = [t for t in compared if t != first]
    whole = _support(claim, passage_text)
    alone = " ".join(s for s in sentences(passage_text) if says(s, first) and not any(says(s, t) for t in others))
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


PORT_CLAIM = re.compile(r"\bports?\s+(?:n[°o]\s*)?(\d{1,5})\b", re.I)
# words that make a port a possibility, an example or a choice, not the service's port
PORT_HEDGE = re.compile(r"\b(?:pas|plus|peut|peuvent|pourrait|souvent|parfois|configur\w*|personnalis\w*|au lieu|plutot|(?!changedetection)chang\w*|deplac\w*|"
                        r"autres?|aussi|exemple|ou|can|could|may|might|often|sometimes|custom\w*|instead|rather|other|also|"
                        r"example|or|alternat\w*|redirig\w*|redirect\w*|forward\w*|transf[eé]r\w*|tunnel\w*)\b")
# names that are no service: the transport and the address family around a port
PORT_WORDS = {"tcp", "udp", "ip", "ipv4", "ipv6", "sctp", "tls", "ssl"}
# protocols IP carries directly (protocol numbers, not ports) or below IP: a port number is never theirs
NO_PORTS = {"icmp": "ICMP", "icmpv6": "ICMPv6", "arp": "ARP", "ospf": "OSPF", "isis": "IS-IS", "vrrp": "VRRP", "gre": "GRE",
            "esp": "ESP", "igmp": "IGMP", "pim": "PIM", "eigrp": "EIGRP", "lacp": "LACP", "stp": "STP"}
_SERVICES = []


def _services():
    """tcpcat's dictionary of services (ports, names, aliases), read once."""
    if not _SERVICES:
        from vint.tools import Tools
        _SERVICES.append(Tools("en"))
    return _SERVICES[0]


def _norm(s):
    return re.sub(r"[^a-z0-9]", "", fold(s))


def _kin(a, b):
    """Two dictionary entries for the same family of service (SMTP and mail submission, IMAP and IMAPS)."""
    na = {_norm(x) for x in [a["ID"], a["Name"]] + list(a.get("Aliases") or []) if _norm(x)}
    nb = {_norm(x) for x in [b["ID"], b["Name"]] + list(b.get("Aliases") or []) if _norm(x)}
    return any(x.startswith(y) or y.startswith(x) for x in na for y in nb if min(len(x), len(y)) >= 3)


def port_claim(claim, subject=None, lang="fr"):
    """A claim that gives a service the port of another kind of service, or a port to a protocol without
    ports: the reason, else None. subject: the question's subject, for a sentence that names no service
    ("Il écoute sur le port 23."). Only a plain statement is judged: a negation, a choice or an example
    ("peut", "souvent", "au lieu de", "or") is left alone."""
    m = PORT_CLAIM.search(claim)
    if not m:
        return None
    f = fold(claim)
    if NEGATED.search(f) or PORT_HEDGE.search(f):
        return None
    n = int(m.group(1))
    tools = _services()
    named, entries = [], {}
    for tok in re.findall(r"[A-Za-z][A-Za-z0-9+-]*", claim):
        k = _norm(tok)
        if len(k) < 3 and not tok.isupper() or not any(ch.isupper() for ch in tok):
            continue
        if k in NO_PORTS:
            named.append(("none", k))
        elif tools.by_key.get(k):
            named.append(("entry", tools.by_key[k][0]["ID"]))
            entries[tools.by_key[k][0]["ID"]] = tools.by_key[k][0]
        elif tok.isupper() and len(k) >= 2 and k not in PORT_WORDS:
            named.append(("other", k))  # a protocol the dictionary does not know (BGP): whose port it is is unclear
    named = list(dict.fromkeys(named))
    if not named and subject:
        k = _norm(subject)
        named = [("none", k)] if k in NO_PORTS else [("entry", tools.by_key[k][0]["ID"])] if tools.by_key.get(k) else []
        if tools.by_key.get(k):
            entries[tools.by_key[k][0]["ID"]] = tools.by_key[k][0]
    if len(named) != 1:
        return None  # no service, or several: whose port it is cannot be told
    kind, key = named[0]
    if kind == "other":
        return None  # a protocol the dictionary does not know: nothing to compare the port with
    if kind == "none":
        return (f"{NO_PORTS[key]} n'utilise pas de ports : il est porté directement par IP ou sous IP, sans TCP ni UDP"
                if lang == "fr" else f"{NO_PORTS[key]} has no ports: it is carried directly by IP or below it, without TCP or UDP")
    e = entries[key]
    own = set(e["Ports"] or []) | set(e["UDP"] or [])
    if not own or n in own:
        return None
    owners = [x for x in tools.dict if n in (x["Ports"] or []) + (x["UDP"] or []) and x["ID"] != key]
    if not owners or any(_kin(e, x) for x in owners):
        return None
    ports = ", ".join([f"{p}/tcp" for p in e["Ports"] or []] + [f"{p}/udp" for p in e["UDP"] or []])
    name = e["NameFR"] if lang == "fr" and e.get("NameFR") else e["Name"]
    other = owners[0]["NameFR"] if lang == "fr" and owners[0].get("NameFR") else owners[0]["Name"]
    return (f"le dictionnaire de tcpcat donne à {name} {ports}, et le port {n} à {other}" if lang == "fr"
            else f"tcpcat's dictionary gives {name} {ports}, and port {n} to {other}")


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


def coherence(text, u=None):
    """(dangling sentences, relevant, complete): the reading of a careful reader, before any source. Lists of
    sources, questions back and code are left out."""
    body = [ln.strip(" -•*") for ln in (text or "").split("\n")]
    body = [ln for ln in body if ln and not META.match(ln) and not ln.startswith("`")]
    sents = [x for ln in body for x in sentences(ln)] or [x for x in body if len(x) >= 3]
    statements = [x for x in sents if not x.endswith("?")]
    dangling = []
    for x in statements:
        f = re.sub(r"['’]", " ", fold(x))
        m = LETTER_END.search(x)
        if DANGLING.search(f) or (m and not LETTER_NAMES.search(fold(x[:m.start(1)]) + " ")):
            dangling.append(x[:160])
    kinds = set((u.intents or [u.intent]) if u is not None else [])
    plain = [x for x in statements if not CARD.search(x)]
    said = sum(len(re.findall(r"[\w-]+", x)) for x in plain)
    explaining = bool(kinds & EXPLAINING)
    relevant = True
    if explaining and statements:
        # only names, or only an RFC's card: "It is QUIC version-neutral." for "how do QUIC connection IDs...?"
        relevant = any(not (NAMING.match(re.sub(r"['’]", " ", fold(x))) and len(x.split()) <= 8) for x in plain)
    complete = not statements or said >= (12 if explaining else 4) or any(x.endswith("?") for x in sents)  # asks back
    return dangling, relevant, complete


def check_answer(text, understanding, passages=(), rfcs=None, known=None, question="", premises=None):
    """The claims of an answer and what a reader checks (see the module doc).
    passages: [(label, title, text)] it may lean on (documents, tool cards, sources).
    premises: what the question wrongly takes for granted (vint/premise.py), not to be repeated."""
    from vint import describes, rag
    from vint.solve import scan
    ch = Check()
    claims = split_claims(text)
    given = scan.as_passage(question)
    if given:
        # the user's own data proves what it says ("22/tcp open ssh": SSH answers on port 22)
        passages = list(passages) + [given]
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
        wrong_port = port_claim(c, main, getattr(u, "lang", "fr"))
        if wrong_port:
            ch.claims.append(Claim(c, "contradicted", "ports", 0.0, wrong_port))
            ch.contradictions.append(wrong_port)
            continue
        again = premises.repeated_in(c) if premises is not None else None
        if again:
            ch.claims.append(Claim(c, "contradicted", again.source, 0.0, again.text))
            ch.contradictions.append(again.text)
            continue
        opp = next(((lab, o) for lab, _, ptext in passages for o in [_opposite(c, ptext)] if o), None) or next(
            ((lab, o) for lab, _, ptext in passages for o in [_measure_of_other(c, ptext, main)] if o), None)
        if opp:
            ch.claims.append(Claim(c, "contradicted", opp[0], 0.0, opp[1]))
            ch.contradictions.append(opp[1])
            continue
        best, label, seen = 0.0, None, []
        for lab, title, ptext in passages:
            s = _support(c, ptext, title, given)
            turned = s >= 0.62 and s > best and (_negates(c, ptext) or _crossed(c, ptext) or unproved_quality(c, ptext) or (compared and _swapped(c, f"{title}. {ptext}" if title else ptext, compared)))
            if turned:
                s = 0.5  # the words are there, not what the claim says with them
            if s >= 0.38 and not turned:  # nor can that passage be its proof
                seen.append((s, lab, title, ptext))
            if s > best:
                best, label = s, lab
        state = "confirmed" if best >= 0.62 else "partial" if best >= 0.38 else "unconfirmed"
        near, where, source = 0.0, "", label
        for s, lab, title, ptext in sorted(seen, key=lambda x: -x[0])[:4]:  # the place that says it best, among the passages that say the most
            n_, w_ = proof_in(c, ptext, title, given)
            if n_ > near:
                near, where, source = n_, w_, lab
        ch.claims.append(Claim(c, state, (source or label) if state != "unconfirmed" else None, best, "", where, near))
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
    ch.dangling, ch.relevant, ch.complete = coherence(text, u)
    if u is not None:
        from vint import shape
        ch.shape = shape.mismatch(question, text, list(u.intents or [u.intent]), [main] + list(u.secondary or []) if main else [], lang)
    n = ch.counts
    if ch.dangling:
        ch.reasons.append("a sentence ends on a word that waits for another: " + ch.dangling[0][-60:])
    if not ch.relevant:
        ch.reasons.append("the answer only names the subject; it does not answer how or why")
    if not ch.complete:
        ch.reasons.append("too short for what is asked")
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
    if ch.shape:
        ch.reasons.append(ch.shape)
    if ch.repetition >= 0.35:
        ch.reasons.append("repetitive text")
    if ch.off_topic > 0.34:
        ch.reasons.append(f"{round(ch.off_topic * 100)} % of the sentences are off the subject")
    if claims and not passages:
        ch.reasons.append("no passage to compare the claims with")
    elif claims and ch.support < 0.5:
        ch.reasons.append(f"only {round(ch.support * 100)} % of the claims are backed by a passage")
    return ch
