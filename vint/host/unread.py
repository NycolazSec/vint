"""The words of a question that the readers of vint/host did not take into account.

Those readers find what they know in a message and pass over the rest: "qui a une session SMB ouverte ?" was read as
"is port 445 open?", "les logs du boot d'avant" as "who tried to log in?". The answer was exact, and to another
question. So the words nobody read are counted: a word is read when one of the readers' own patterns holds it, when it
names the service, its port, a machine, or when it changes nothing to a question ("stp", "maintenant"). With one word
left over, an open model that reads whole sentences takes the question if there is one (vint/neural/route.py), with
what was found here; without one, the answer is given as before."""
import functools
import re

from vint.family import fold

# words that change nothing to what is asked, beside those of a firewall request (ask.FILLER)
PLAIN = set("""
alors apres avant bah beaucoup enormement infiniment ben bref ca car chaque chose choses cela ci clairement coup deja depuis dernier derniere dis donc droit euh faudrait faut fin genre gens grace gros grosse guere hein ici idee jamais jour jours juste
meme moment moyen nouveau nouvelle oh ok ouais oui parce peu petit petite pense penses pourtant pres presque probleme propos quand quasi quelque quelques quoi rapport reel reelle sais sait savoir semaine sens seul sinon soir
soucis sujet sympa tant tard tel telle temps tete tiens tot toujours tres trop truc trucs vais vas venir vois voit vraiment vrai yo aucun aucune avis besoin ceci celle celui comprends connais crois croyais dedans dessus dire
actually again ago ahead anyway around back because been before being best better bit both called case day days doing done getting down either else ever far few find first got gotta hour hours idea instead knew know last least less let
leaving lot many matter maybe mean mine moment more most much must near next night nobody none often once other ours past people place pretty probably quite rather really right same say see since sort sure than think those though today
together tomorrow tonight too tried try two unless until very week well were when where whether which while who whose why without yes yesterday yet
j'ai c'est qu'est est-ce t'es s'il n'est d'un d'une l'autre
""".split())


@functools.lru_cache(maxsize=1)
def _known():
    """The stems the readers' patterns hold, taken from the patterns themselves."""
    from vint.host import ask, knowable, look, subject, verdict
    stems = set()

    def take(x):
        if isinstance(x, str):
            if "\\b" in x:
                for m in re.finditer(r"([a-z]{3,})(\??)", re.sub(r"\\[a-zA-Z]", " ", x)):
                    stems.update({m.group(1), m.group(1)[:-1]} if m.group(2) and len(m.group(1)) > 3 else {m.group(1)})
        elif isinstance(x, (tuple, list, set, frozenset)):
            for y in x:
                take(y)
        elif isinstance(x, dict):
            for y in x.values():
                take(y)
        elif hasattr(x, "co_consts"):
            take(x.co_consts)
        elif hasattr(x, "__code__"):
            take(x.__code__.co_consts)
        elif isinstance(x, re.Pattern):
            take(x.pattern)

    for m in (ask, knowable, look, subject, verdict):
        for name, x in vars(m).items():
            if not name.startswith("__") and getattr(x, "__module__", m.__name__) in (m.__name__, "re", "builtins"):
                take(x)
    return stems


def _is_known(w, stems):
    return w in stems or any(w[:n] in stems for n in range(4, len(w))) if len(w) > 2 else True


def unread(question):
    """The words of a question that no reader of vint/host knows, in its order."""
    from vint.host import ask, look, subject
    f = subject.without_versions(fold(question))
    f = look.HOST.sub(" ", f)
    f = re.sub(r"[a-z]:\\\S+|(?<!\w)/[\w./-]+", " ", subject.without_names(f))
    stems, out = _known(), []
    for w in re.findall(r"[a-z][a-z0-9'-]*", f):
        parts = [p for p in re.split(r"['-]", w) if p]
        if w in PLAIN or all(p in PLAIN or p in ask.FILLER or _is_known(p, stems) for p in parts):
            continue
        if w not in out:
            out.append(w)
    return out
