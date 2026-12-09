"""Training text from tcpcat itself: the public docs and the service
dictionary rendered as prose, in French and English.

    python build_tcpcat_corpus.py <repo> corpus/dictionary.json corpus/tcpcat.txt
"""
import glob
import json
import os
import random
import sys

CAT_FR = {
    "web": "serveur web", "database": "base de données", "file-transfer": "transfert de fichiers",
    "mail": "messagerie électronique", "orchestration": "orchestration de conteneurs",
    "industrial": "protocole industriel", "remote-access": "accès à distance", "ai": "intelligence artificielle",
    "game": "serveur de jeu", "administration": "administration", "monitoring": "supervision",
    "messaging": "file de messages", "windows": "service Windows", "vpn": "VPN", "printing": "impression",
    "dns": "DNS", "secrets": "gestion des secrets", "voice": "voix sur IP", "iot": "objets connectés",
}
EXPO_FR = {
    "public": "peut être exposé sur Internet : c'est fait pour être joint par tout le monde",
    "restricted": "peut être joignable, mais il vaut mieux le limiter à des adresses connues",
    "private": "ne doit jamais être joignable depuis Internet",
}
EXPO_EN = {
    "public": "may face the internet: it is meant to be reached by anyone",
    "restricted": "may be reachable, but is better limited to known addresses",
    "private": "should never be reachable from the internet",
}
RISK_FR = {"info": "informatif", "low": "faible", "medium": "moyen", "high": "élevé", "critical": "critique"}


def ports_fr(e):
    parts = []
    if e["Ports"]:
        parts.append(("le port TCP " if len(e["Ports"]) == 1 else "les ports TCP ") + ", ".join(map(str, e["Ports"])))
    if e["UDP"]:
        parts.append(("le port UDP " if len(e["UDP"]) == 1 else "les ports UDP ") + ", ".join(map(str, e["UDP"])))
    return " et ".join(parts)


def ports_en(e):
    parts = []
    if e["Ports"]:
        parts.append("TCP port" + ("s " if len(e["Ports"]) > 1 else " ") + ", ".join(map(str, e["Ports"])))
    if e["UDP"]:
        parts.append("UDP port" + ("s " if len(e["UDP"]) > 1 else " ") + ", ".join(map(str, e["UDP"])))
    return " and ".join(parts)


def service_fr(e, rng):
    name = e["NameFR"] or e["Name"]
    out = [f"{name}"]
    p = ports_fr(e)
    intro = rng.choice([
        f"{name} est un service de type {CAT_FR.get(e['Category'], e['Category'])}",
        f"{name} appartient à la famille {CAT_FR.get(e['Category'], e['Category'])}",
    ])
    out.append(intro + (f" ; il écoute en général sur {p}." if p else "."))
    out.append(e["What"]["FR"])
    out.append(f"Exposition : {name} {EXPO_FR[e['Exposure']]}.")
    if e["Exposure"] != "public":
        out.append(f"Niveau de risque s'il est exposé : {RISK_FR.get(e['Risk'], e['Risk'])}.")
    if e["Why"]["FR"]:
        out.append(f"Pourquoi : {e['Why']['FR']}")
    if e["Insecure"]:
        out.append("Attention : ce protocole transmet les identifiants ou les données en clair.")
    if e["Hint"]["FR"]:
        out.append(f"Que faire : {e['Hint']['FR']}")
    if e["Banners"]:
        out.append("Exemple de bannière : " + e["Banners"][0].replace("\r", "\\r").replace("\n", "\\n"))
    return out[0] + "\n\n" + " ".join(out[1:])


def service_en(e):
    out = [f"{e['Name']}", f"{e['Name']} is a {e['Category']} service"
           + (f", usually on {ports_en(e)}." if ports_en(e) else ".")]
    out.append(e["What"]["EN"])
    out.append(f"Exposure: {e['Name']} {EXPO_EN[e['Exposure']]}.")
    if e["Exposure"] != "public":
        out.append(f"Risk when exposed: {e['Risk']}.")
    if e["Why"]["EN"]:
        out.append(f"Why: {e['Why']['EN']}")
    if e["Insecure"]:
        out.append("Warning: the protocol sends credentials or data in clear text.")
    if e["Hint"]["EN"]:
        out.append(f"What to do: {e['Hint']['EN']}")
    return out[0] + "\n\n" + " ".join(out[1:])


def port_table_fr(entries):
    by_port = {}
    for e in entries:
        for p in e["Ports"] or []:
            by_port.setdefault(("TCP", p), []).append(e["NameFR"] or e["Name"])
        for p in e["UDP"] or []:
            by_port.setdefault(("UDP", p), []).append(e["NameFR"] or e["Name"])
    lines = ["Ports courants et services associés", ""]
    for (proto, p), names in sorted(by_port.items(), key=lambda kv: kv[0][1]):
        lines.append(f"Port {proto} {p} : {', '.join(sorted(set(names)))}")
    return "\n".join(lines)


def main():
    repo, dict_path, out = sys.argv[1:4]
    entries = json.load(open(dict_path))
    rng = random.Random(3)
    docs = []
    for path in [os.path.join(repo, "README.md")] + sorted(glob.glob(os.path.join(repo, "docs", "*.md"))):
        docs.append(open(path, encoding="utf-8").read().strip())
    for e in entries:
        for _ in range(3):  # wording varies a little between copies
            docs.append(service_fr(e, rng))
        docs.append(service_en(e))
    docs.append(port_table_fr(entries))
    rng.shuffle(docs)
    with open(out, "w", encoding="utf-8") as w:
        for d in docs:
            w.write(d + "\n<|endoftext|>\n")
    print(f"{len(docs)} documents, {sum(map(len, docs))/1e6:.2f} M chars -> {out}")


if __name__ == "__main__":
    main()
