"""Vérifie training/human/phrases_ports.yaml avant la génération.

    .venv/bin/python training/human/check_phrases.py [fichier.yaml]

Erreurs (bloquantes) : variable inconnue, plus de 3 versions, une langue
remplie sans l'autre, règle de format non respectée. Avertissements :
typographie, débuts de goal ou de check différents. Ne modifie rien.

Provenance : le fichier doit déclarer `provenance: humain` quand tout est de
ta main, et aucune phrase ne doit être trop proche d'un texte produit par une
IA : les fichiers de training/fixtures/ (ChatGPT, et les questions
d'évaluation écrites avec Claude), les phrases de training/gen_sft.py
(écrites avec Claude) et les textes du dictionnaire de tcpcat. Très proche :
erreur ; assez proche : avertissement.

Vérifie aussi training/human/services_fonction.yaml (ce que fait chaque
service) quand on le lui donne.
"""
import ast
import difflib
import glob
import json
import os
import re
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
PATH = os.path.join(HERE, "phrases_ports.yaml")
BRAIN = os.path.dirname(os.path.dirname(HERE))
CLOSE, NEAR = 0.85, 0.70  # similarity: error from CLOSE, warning from NEAR
GOALS = ("P04", "P22", "S07", "G01", "G02", "S11", "S12")
CHECKS = ("P06", "P23", "P29", "S01", "S08")


def versions(slot, lang):
    return [v.strip() for v in (slot.get(lang) or []) if v and v.strip()]


def strip_code(t):
    return re.sub(r"`[^`]*`|\{[^}]*\}", "", t)


def norm(t):
    t = re.sub(r"`[^`]*`|\{[^}]*\}", " ", t.lower().replace("\u2019", "'"))
    return " ".join(re.sub(r"[^\w']+", " ", t).split())


def ai_texts(skip):
    """Texts known to be made by an AI tool, with where they come from."""
    out = []
    for f in sorted(glob.glob(os.path.join(BRAIN, "training", "fixtures", "*.yaml"))):
        if os.path.realpath(f) == os.path.realpath(skip):
            continue
        data = yaml.safe_load(open(f, encoding="utf-8")) or {}
        for slot in data.get("slots", []):
            for lang in ("fr", "en"):
                out += [(v, f"{os.path.basename(f)} {slot['id']}") for v in versions(slot, lang)]
        for item in data.get("questions", []):
            out += [(q, f"{os.path.basename(f)} {item['id']}") for q in item.get("turns", [])]
    gen = os.path.join(BRAIN, "training", "gen_sft.py")
    if os.path.exists(gen):
        for node in ast.walk(ast.parse(open(gen, encoding="utf-8").read())):
            if isinstance(node, ast.JoinedStr):
                text = "".join(v.value if isinstance(v, ast.Constant) else "{x}" for v in node.values)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                text = node.value
            else:
                continue
            out.append((text, f"gen_sft.py ligne {node.lineno}"))
    dic = os.path.join(BRAIN, "vint", "data", "dictionary.json")
    if os.path.exists(dic):
        for e in json.load(open(dic, encoding="utf-8")):
            for field in ("What", "Why", "Hint"):
                for lang in ("FR", "EN"):
                    if (e.get(field) or {}).get(lang):
                        out.append((e[field][lang], f"dictionnaire tcpcat {e['ID']} {field}"))
    return [(norm(t), src) for t, src in out if len(norm(t)) >= 25]


def closest(v, refs):
    a = norm(v)
    if len(a) < 25:
        return 0.0, ""
    wa = set(a.split())
    best, src = 0.0, ""
    for b, s in refs:
        wb = set(b.split())
        if len(wa & wb) / len(wa | wb) < 0.3:
            continue
        m = difflib.SequenceMatcher(None, a, b)
        if m.real_quick_ratio() <= best or m.quick_ratio() <= best:
            continue
        r = m.ratio()
        if r > best:
            best, src = r, s
    return best, src


DICT = os.path.join(BRAIN, "vint", "data", "dictionary.json")
# Texts that also go into tcpcat's reports, which nobody can answer: no question.
IN_REPORTS = ("P07", "P08", "P09", "P10", "P11", "P12", "P19", "P20", "P21", "P26", "P27", "P28", "P30",
              "L01", "L02", "U01", "U02")


# Protocols an advice may name for a whole category (use encryption).
ADVICE_WORDS = {"https", "tls"}
# The advice for one use, once the person has said it (X-dns-public, A-mail-interne).
USES = ("-public", "-interne")


def base_id(sid):
    """X-dns-public -> dns, A-mail-interne -> mail, X-redis -> redis."""
    rest = sid[2:]
    for u in USES:
        if rest.endswith(u) and sid[:2] in ("X-", "A-"):
            return rest[: -len(u)]
    return rest


def dictionary():
    return json.load(open(DICT, encoding="utf-8")) if os.path.exists(DICT) else []


def service_terms(entries):
    """One-word service names (id, name, acronym in brackets) -> the services they name."""
    out = {}
    for e in entries:
        cands = {e["ID"]} if "-" not in e["ID"] else set()
        for n in (e.get("Name") or "", e.get("NameFR") or ""):
            cands |= {x.strip() for x in n.split(" / ") if " " not in x.strip()}
            cands |= set(re.findall(r"\(([A-Za-z0-9]{3,})\)", n))
        for c in cands:
            if len(c) >= 3:
                out.setdefault(c.lower(), set()).add(e["ID"])
    return out


def check_services(path, data):
    """services_fonction.yaml: one sentence per service saying what it does."""
    errors, warnings, done, total = [], [], 0, 0
    refs = ai_texts(path)
    prov = str(data.get("provenance") or "").strip().lower()
    if prov not in ("humain", "human"):
        warnings.append("provenance non déclarée : écris `provenance: humain` en tête quand tout le texte est de ta main")
    known = {e["ID"] for e in dictionary()}
    for s in data.get("services") or []:
        sid = s["id"]
        total += 1
        if known and sid not in known:
            errors.append(f"{sid} : aucun service de ce nom dans le dictionnaire")
        fr, en = str(s.get("fr") or "").strip(), str(s.get("en") or "").strip()
        if not fr and not en:
            continue
        if not fr or not en:
            errors.append(f"{sid} : il manque la version {'anglaise' if fr else 'française'}")
            continue
        done += 1
        for lang, v in (("fr", fr), ("en", en)):
            bad = set(re.findall(r"\{(\w+)\}", v)) - {"name"}
            if bad:
                errors.append(f"{sid} {lang} : variable(s) non disponible(s) ici : {', '.join(sorted(bad))}")
            if v[:1].isalpha() and not v[:1].isupper() and not v.startswith("{"):
                errors.append(f"{sid} {lang} : doit commencer par une majuscule ({v[:60]})")
            if not v.endswith("."):
                errors.append(f"{sid} {lang} : doit finir par un point ({v[:60]})")
            if "?" in v:
                errors.append(f"{sid} {lang} : pas de question ici ({v[:60]})")
            if len(re.findall(r"[.!?](?:\s|$)", strip_code(v))) > 1:
                warnings.append(f"{sid} {lang} : plus d'une phrase, la réponse « c'est quoi ? » dépassera 3 phrases ({v[:60]})")
            score, src = closest(v, refs)
            if score >= CLOSE:
                errors.append(f"{sid} {lang} : trop proche d'un texte produit par une IA ({src}, {score:.0%}) : {v[:60]}")
            elif score >= NEAR:
                warnings.append(f"{sid} {lang} : assez proche d'un texte produit par une IA ({src}, {score:.0%}) : {v[:60]}")
    return errors, warnings, done, total


def check(path=PATH):
    data = yaml.safe_load(open(path, encoding="utf-8"))
    if "services" in data:
        return check_services(path, data)
    errors, warnings, done, total = [], [], 0, 0
    refs = ai_texts(path)
    entries = dictionary()
    ids = {e["ID"] for e in entries}
    terms = service_terms(entries)
    by_cat = {}
    for e in entries:
        by_cat.setdefault(e["Category"], []).append(e["ID"])
    prov = str(data.get("provenance") or "").strip().lower()
    if prov not in ("humain", "human"):
        warnings.append("provenance non déclarée : écris `provenance: humain` en tête quand tout le texte est de ta main")
    starts = {"goal": {}, "check": {}}
    for slot in data["slots"]:
        sid = slot["id"]
        total += 1
        if sid[:2] in ("X-", "K-") and ids and base_id(sid) not in ids:
            errors.append(f"{sid} : aucun service « {base_id(sid)} » dans le dictionnaire (l'identifiant est entre "
                          "crochets dans le résultat de l'outil, par exemple [redis] ; suffixe possible -public ou -interne)")
        if sid[:2] == "A-" and by_cat and base_id(sid) not in by_cat:
            errors.append(f"{sid} : aucune catégorie « {base_id(sid)} » dans le dictionnaire")
        if sid == "P25":
            labels = [(slot.get(k) or {}).get(n, "") for k in ("fr_plages", "en_plages")
                      for n in ("systeme", "enregistree", "dynamique")]
            if all(x.strip() for x in labels):
                done += 1
            elif any(x.strip() for x in labels):
                errors.append(f"{sid} : les 6 libellés (3 en français, 3 en anglais) sont à remplir ensemble")
            continue
        fr, en = versions(slot, "fr"), versions(slot, "en")
        if not fr and not en:
            if slot.get("facultatif"):
                done += 1
            continue
        if not fr or not en:
            errors.append(f"{sid} : il manque la version {'anglaise' if fr else 'française'}")
        else:
            done += 1
        allowed = set(slot.get("variables") or [])
        most = 10 if slot.get("type") == "user" else 3  # the person's questions: as many ways as people ask
        for lang, vs in (("fr", fr), ("en", en)):
            if len(vs) > most:
                errors.append(f"{sid} {lang} : {len(vs)} versions, {most} au plus")
            for v in vs:
                bad = set(re.findall(r"\{(\w+)\}", v)) - allowed
                if bad:
                    errors.append(f"{sid} {lang} : variable(s) non disponible(s) ici : {', '.join(sorted(bad))}")
                if "\n" in v:
                    warnings.append(f"{sid} {lang} : texte sur plusieurs lignes, il sera mis sur une seule")
                score, src = closest(v, refs)
                if score >= CLOSE:
                    errors.append(f"{sid} {lang} : trop proche d'un texte produit par une IA ({src}, {score:.0%}) : {v[:60]}")
                elif score >= NEAR:
                    warnings.append(f"{sid} {lang} : assez proche d'un texte produit par une IA ({src}, {score:.0%}) : {v[:60]}")
                rule = format_rule(sid, v)
                if rule:
                    errors.append(f"{sid} {lang} : {rule} ({v[:60]})")
                if "?" in strip_code(v) and (sid in IN_REPORTS or sid[:2] in ("A-", "X-")):
                    errors.append(f"{sid} {lang} : pas de question ici, ce texte sert aussi dans les rapports de tcpcat "
                                  f"(la question va dans K01 ou K-<id>) ({v[:60]})")
                if sid == "P09" and "{risk}" not in v:
                    warnings.append(f"P09 {lang} : sans {{risk}}, « c'est grave ? » n'aura pas le niveau de risque ({v[:60]})")
                if sid[:2] == "A-" and len(by_cat.get(base_id(sid), [])) > 1:
                    named = sorted({w for w in re.findall(r"[A-Za-z][A-Za-z0-9]{2,}", strip_code(v))
                                    if w.lower() in terms and w.lower() not in ADVICE_WORDS})
                    if named:
                        cat = by_cat[base_id(sid)]
                        warnings.append(f"{sid} {lang} : cite {', '.join(named)}, mais cette case sert aux "
                                        f"{len(cat)} services du type ({', '.join(cat[:6])}…) : "
                                        f"vérifie qu'elle reste vraie pour tous, sinon mets-la dans X-<id> ({v[:50]})")
                plain = strip_code(v)
                if lang == "fr" and re.search(r"[^\s«(][:;?!]", plain):
                    warnings.append(f"{sid} fr : espace manquante avant « : ; ? ! » ({v[:60]})")
                if lang == "en" and re.search(r"\s[:;?!]", plain) and sid != "P27":
                    warnings.append(f"{sid} en : espace en trop avant la ponctuation ({v[:60]})")
                kind = "goal" if sid in GOALS else "check" if sid in CHECKS else None
                if kind:
                    starts[kind].setdefault(lang, set()).add(" ".join(re.sub(r"[^\w\s]", "", v).split()[:2]).lower())
    for kind, by_lang in starts.items():
        for lang, s in by_lang.items():
            if len(s) > 1:
                warnings.append(f"les {kind} ({lang}) ne commencent pas tous pareil : {' / '.join(sorted(s))}")
    return errors, warnings, done, total


def main():
    errors, warnings, done, total = check(sys.argv[1] if len(sys.argv) > 1 else PATH)
    for w in warnings:
        print("avertissement :", w)
    for e in errors:
        print("ERREUR :", e)
    print(f"{done}/{total} phrases-types complètes, {len(errors)} erreur(s), {len(warnings)} avertissement(s).")
    sys.exit(1 if errors else 0)


def format_rule(sid, v):
    end = v.rstrip()[-1:]
    if sid in ("P04", "P26") and end in ".!?:;,":
        return "pas de ponctuation finale ici"
    if sid == "P05" and not (v.startswith(",") and end == "."):
        return "doit commencer par une virgule et finir par un point"
    if sid == "P27" and not (v.lstrip().startswith(":") and end == "."):
        return "doit commencer par un deux-points et finir par un point"
    if sid in ("P13", "S05", "S06") and end != ":":
        return "doit finir par « : »"
    if sid in ("P14", "P15") and v[:1].isalpha() and not v[:1].islower():
        return "doit commencer par une minuscule"
    if sid == "P18" and not ("(" in v and ")" in v and "{others}" in v):
        return "doit être entre parenthèses et contenir {others}"
    if sid == "P19" and "{iana}" not in v:
        return "doit contenir {iana}"
    if sid in ("Q01", "Q02", "Q03", "Q04") and "{p}" not in v:
        return "doit contenir {p} (le port dont parle la personne)"
    if sid in ("Q05", "Q06") and "{service}" not in v:
        return "doit contenir {service} (le service que nomme la personne)"
    if sid in ("Q05", "Q06") and re.search(r"\d", v):
        return "pas de numéro de port ici : la personne nomme le service"
    if sid == "K02" and "{risk}" not in v:
        return "doit contenir {risk} : c'est la réponse directe à « c'est grave ? »"
    if sid == "K02" and "?" in v:
        return "pas de question ici : ta question K01 suit"
    if (sid[:2] in ("A-", "X-", "K-") or sid in ("C01", "C02", "C03", "L01", "L02", "U01", "U02", "K01", "K02",
                                                   "R11", "R12")) \
            and v[:1].isalpha() and not v[:1].isupper():
        return "doit commencer par une majuscule (phrase complète)"
    if sid in ("G01", "G02", "S11", "S12") and end != ".":
        return "doit finir par un point"
    if (sid == "K01" or sid[:2] == "K-") and end != "?":
        return "doit être une question, terminée par « ? »"
    return ""


if __name__ == "__main__":
    main()
