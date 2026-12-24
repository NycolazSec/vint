"""Small deductions: who is the tallest, "if A then B", "all X are Y". Only what the statements imply; otherwise "it cannot be said"."""
import itertools
import re

from vint.solve.base import S

GREATER = {  # comparative → (its opposite end, words of the superlatives)
    "size": (r"plus (?:grande?|haute?)|taller|bigger|larger|higher", r"plus (?:petite?|basse?)|shorter|smaller|lower", r"plus (?:grande?|haute?)\b|tallest|biggest|largest|highest", r"plus (?:petite?|basse?)\b|shortest|smallest|lowest"),
    "age": (r"plus (?:agee?|vieux|vieille|ancien(?:ne)?)|older", r"plus (?:jeune|recente?|neuf|neuve)|younger|newer", r"plus (?:agee?|vieux|vieille|ancien(?:ne)?)\b|oldest", r"plus (?:jeune|recente?)\b|youngest|newest"),
    "speed": (r"plus rapide|plus vite|faster|quicker", r"plus lente?|moins rapide|slower", r"plus rapide\b|plus vite\b|fastest|quickest", r"plus lente?\b|moins rapide\b|slowest"),
    "price": (r"plus chere?|plus couteu(?:x|se)|more expensive", r"moins chere?|cheaper|less expensive", r"plus chere?\b|most expensive", r"moins chere?\b|cheapest|least expensive"),
    "weight": (r"plus lourde?|heavier", r"plus legere?|lighter", r"plus lourde?\b|heaviest", r"plus legere?\b|lightest"),
    "load": (r"plus chargee?|busier|more loaded", r"moins chargee?|less loaded|less busy", r"plus chargee?\b|busiest|most loaded", r"moins chargee?\b|least loaded|least busy"),
    "secure": (r"plus sure?|plus fiable|more reliable|safer", r"moins sure?|moins fiable|less reliable", r"plus (?:sure?|fiable)\b|most reliable|safest", r"moins (?:sure?|fiable)\b|least reliable"),
    "count": (r"(?:ont |avoir |has |have |possede |compte )?(?:plus de|more) [\w-]+", r"(?:ont |avoir |has |have |possede |compte )?(?:moins de|fewer|less) [\w-]+", r"le plus de|the most", r"le moins de|the (?:fewest|least)"),
    "order": (r"(?:arrive|passe|finit|est|part|demarre)s? apres|(?:comes?|is|starts?|finishes|arrives?) after", r"(?:arrive|passe|finit|est|part|demarre)s? avant|(?:comes?|is|starts?|finishes|arrives?) before", r"\bdernier|\blast\b", r"\bpremier|\bfirst\b"),
}
WHO = r"(?:(?:le |la |l'|the )?(?:serveur|server|routeur|router|switch|disque|machine|lien|link|pc|site|equipe|team|boite|box)\s+)?([A-Za-zÀ-ÿ][\wÀ-ÿ'-]*)"


def ordering(q):
    f, t = q.fold, q.text
    if len(f) != len(t):
        return None
    for up, down, most, least in GREATER.values():
        facts = []
        for sign, p in ((1, up), (-1, down)):
            for m in re.finditer(rf"{WHO}\s+(?:est |is |a |was |va |runs? |)?(?:{p})\s*(?:que |qu'|than |)\s*{WHO}", t if False else f):
                a, b = t[m.start(1):m.end(1)], t[m.start(2):m.end(2)]
                if a.lower() in ("est", "is", "le", "la", "the", "qui", "who", "which", "et", "and") or b.lower() in ("est", "is"):
                    continue
                facts.append((a, b) if sign > 0 else (b, a))
        facts = [x for x in dict.fromkeys(facts) if x[0] != x[1]]
        if len(facts) < 2:
            continue
        names = list(dict.fromkeys(n for x in facts for n in x))
        if len(names) > 7:
            return None
        orders = [p for p in itertools.permutations(names) if all(p.index(a) < p.index(b) for a, b in facts)]
        if not orders:
            return S("logic", q.lang, q.t("**Ces affirmations se contredisent** : aucun ordre ne les respecte toutes.", "**These statements contradict each other**: no order fits them all."), method="ordering")
        ask = re.split(r"(?<=[.;])\s+", f)[-1]
        timed = up == GREATER["order"][0]  # "after" is greater: the first comes first
        chain = (" → ".join(orders[0][::-1]) if timed else " > ".join(orders[0])) if len(orders) == 1 else ""
        why = "" if not chain else q.t(f"Ordre complet, du premier au dernier : {chain}.", f"Full order, from first to last: {chain}.") if timed else q.t(f"Ordre complet, du plus au moins : {chain}.", f"Full order, from most to least: {chain}.")
        # "is A taller than C?"
        m = re.search(rf"(?:{WHO})[- ]?(?:est|is)?(?:-(?:il|elle))? ?(?:est |is )?(?:({up})|({down}))\s*(?:que |qu'|than )\s*{WHO}\s*\?", ask) or re.search(rf"\bis {WHO} (?:({up})|({down})) than {WHO}", ask)
        if m:
            g = m.groups()
            a, b = next((n for n in names if n.lower() == re.sub(r"-t$", "", g[0]).lower()), None), next((n for n in names if n.lower() == g[-1].lower()), None)
            if a and b:
                yes = [(o.index(a) < o.index(b)) == bool(g[1]) for o in orders]
                if all(yes) or not any(yes):
                    return S("logic", q.lang, (q.t("**Oui**", "**Yes**") if all(yes) else q.t("**Non**", "**No**")) + ". " + why, value=all(yes), method="ordering", checked="every order tried")
                return S("logic", q.lang, q.t(f"**On ne peut pas le dire** : rien ne compare {a} et {b}.", f"**It cannot be said**: nothing compares {a} and {b}."), method="ordering", checked="every order tried")
        for p, k in ((least, -1), (most, 0)):
            if re.search(r"\b(?:qui|quel(?:le)?|who|which|what|le|la|the)\b.*(?:" + p + ")", ask):
                ends = {o[k] for o in orders}
                if len(ends) == 1:
                    n = ends.pop()
                    word = re.search(p, ask).group(0)
                    text = q.t(f"C'est **{n}** : {'le ' if word.startswith(('plus', 'moins')) else ''}{word}.", f"**{n} is the {word}**.")
                    return S("logic", q.lang, text, (why, "INFERRED", "transitivity"), value=n, method="ordering", checked="every order tried")
                return S("logic", q.lang, q.t(f"**On ne peut pas le dire** : ce peut être {' ou '.join(sorted(ends))}.", f"**It cannot be said**: it could be {' or '.join(sorted(ends))}."), method="ordering", checked="every order tried")
        if re.search(r"ordre|classe|range|order|rank|sort", ask) and chain:
            return S("logic", q.lang, f"**{chain}**", value=orders[0], method="ordering", checked="every order tried")
    return None


NEG = r"\b(?:ne|n'|pas|plus|aucun|jamais|not|no|never|doesn't|isn't|don't|cannot|can't|does not|is not)\b|n'"
SMALL = set("le la les l un une des du de d est sont a ont ne n pas plus alors si il elle ils on the an is are does do not no then if it and et que qu ce s se en au aux au to of be was peut can doit must dire say conclure conclude deduire donc so forcement necessarily".split())


def words(s):
    s = re.sub(r"[^\w\s']", " ", s).replace("'", " ")
    out = set()
    for w in s.split():
        if w in SMALL or len(w) < 2 and not w.isdigit():
            continue
        out.add(re.sub(r"(?:es|e|s|ent|nt)$", "", w)[:7])
    return out


def like(a, b):
    a, b = words(a), words(b)
    return len(a & b) / max(1, min(len(a), len(b))) if a and b else 0


def negated(s):
    return bool(re.search(NEG, s))


def implication(q):
    f = q.fold
    f = re.sub(r"\bs'(?=ils?\b)", "si ", f)
    f = re.sub(r"\b([a-z]{3,})-t?-?(il|elle|on)\b(?=[^.?]*\?)", r"\2 \1", f)  # "pleut-il ?" asks whether "il pleut"
    m = re.search(r"\b(?:si|if|quand|when|whenever) (.+?)(?:,| alors| then) ?(?:alors |then )?(.+?)[.;]", f)
    if not m:
        return None
    p, c = m.group(1).strip(" ,"), m.group(2).strip()
    rest = [x.strip() for x in re.split(r"(?<=[.?!;])\s+", f[m.end():]) if x.strip()]
    if len(rest) < 2 or "?" not in rest[-1]:
        return None
    fact, ask = " ".join(rest[:-1]), rest[-1]
    if re.search(r"\d+ ?(?:ms|go|mb)", f):
        return None
    lp, lc = like(p, fact), like(c, fact)
    if max(lp, lc) < 0.5:
        return None
    about_p = lp > lc if lp != lc else like(c, ask) >= like(p, ask)
    base = p if about_p else c
    holds = negated(fact) == negated(base)
    ask_p, ask_c = like(p, ask), like(c, ask)
    target_p = ask_p > ask_c if ask_p != ask_c else not about_p
    if target_p == about_p:
        return None
    lang = q.lang
    if about_p and holds or not about_p and not holds:
        # modus ponens gives c; modus tollens gives not p
        truth_neg = negated(c) if about_p else not negated(p)
        yes = negated(ask) == truth_neg
        rule = q.t(f"La règle dit : si « {p} », alors « {c} ». " + (f"La condition est remplie, donc la conséquence aussi." if about_p else "La conséquence n'est pas là, donc la condition ne l'est pas non plus."),
                   f"The rule says: if \"{p}\", then \"{c}\". " + ("The condition holds, so the consequence does too." if about_p else "The consequence is missing, so the condition cannot hold."))
        return S("logic", lang, (q.t("**Oui**.", "**Yes**.") if yes else q.t("**Non**.", "**No**.")), (rule, "INFERRED", "modus ponens" if about_p else "modus tollens"), value=yes, method="implication")
    why = q.t(f"La règle dit seulement : si « {p} », alors « {c} ». " + ("Elle ne dit rien quand la condition n'est pas remplie." if about_p else f"« {c} » peut avoir une autre cause."),
              f"The rule only says: if \"{p}\", then \"{c}\". " + ("It says nothing when the condition does not hold." if about_p else f"\"{c}\" can have another cause."))
    return S("logic", lang, q.t("**Non, on ne peut pas le conclure.**", "**No, that cannot be concluded.**"), (why, "INFERRED", "converse" if not about_p else "inverse"), value=None, method="implication")


def stem(w):
    w = w.strip().lower()
    return re.sub(r"(?:s|x)$", "", w)


VERB = (r"(?:sont|est|are|is|ont|a|has|have|runs?|utilisent?|uses?|supportent?|supports?|doivent|doit|must|peuvent|peut|can|passent|passe|parlent?|speaks?|need|needs|needed|restent?|stays?|appartiennent|contiennent|contains?|acceptent?|accepts?|refusent?|"
        r"ecoutent?|listens?|tournent?|fonctionnent?|works?|envoient?|sends?|recoivent|receives?|coutent?|costs?|[a-z]{3,}ent)")


def syllogism(q):
    """All X are Y; Z is an X, so Z is Y; Z is not Y, so Z is no X; "some" and the converse prove nothing."""
    f, lang = q.fold, q.lang
    parts = [x.strip() for x in re.split(r"(?<=[.?!;])\s+", f) if x.strip()]
    if len(parts) < 3 or "?" not in parts[-1]:
        return None
    rule = next((m for p in parts[:-1] for m in [re.match(rf"(tous les|toutes les|all(?: the)?|every|each|chaque|aucune?|no) ((?!deux|trois|\d)[^,.;?]+?) (?:(?:ne |n')?({VERB})) ?(pas )?([^,.;?]+)[.;]?$", p)] if m), None)
    if rule is None:
        return None
    kind, cls, verb, neg, pred = rule.groups()
    never = kind.startswith(("aucun", "no")) or bool(neg)
    fact, ask = next((p for p in parts[:-1] if p != rule.group(0) and not p.startswith(kind)), None), parts[-1]
    if fact is None:
        return None
    pred_full = f"{verb} {pred}" if verb not in ("sont", "est", "are", "is", "ont", "a", "has", "have") else pred
    fc, fp, ac, ap = like(cls, fact), like(pred_full, fact), like(cls, ask), like(pred_full, ask)
    if max(fc, fp) < 0.6 or max(ac, ap) < 0.5:
        return None
    about_class, no = fc >= fp, negated(re.sub(r"n'est-", "", fact))
    ask_pred = ap > ac if ap != ac else about_class
    if ask_pred != about_class:
        return None
    ask_no = bool(re.search(r"\bn'(?:est|a|ont|utilise)|\bne \w+-|\bnot\b|n't\b", ask))
    said = q.t(f"« {rule.group(0).strip('.; ')} » vaut pour tous.", f"\"{rule.group(0).strip('.; ')}\" holds for all of them.")
    if about_class and not no or not about_class and no != never:
        truth = not never if about_class else False
        yes = truth != ask_no
        return S("logic", lang, q.t("**Oui**.", "**Yes**.") if yes else q.t("**Non**.", "**No**."), (said + (q.t(" Il en fait partie.", " It is one of them.") if about_class else q.t(" Lui non : il n'en fait donc pas partie.", " It is not: so it is not one of them.")), "INFERRED", "syllogism"), value=yes, method="syllogism")
    why = q.t(" La règle ne dit rien des autres." if about_class else " D'autres peuvent l'être aussi.", " The rule says nothing about the others." if about_class else " Others can be too.")
    return S("logic", lang, q.t("**On ne peut pas le conclure.**", "**That cannot be concluded.**"), (said + why, "INFERRED", "converse"), value=None, method="syllogism")
