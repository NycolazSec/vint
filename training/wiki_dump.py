"""Pull networking/security articles (and a sample of general text) out of a
Wikipedia dump in Parquet form (wikimedia/wikipedia on the Hugging Face hub).

One shard at a time: download, filter, append, delete. No API calls, so no
rate limit. Output: two text files, one article per block ending with
<|endoftext|>.

    python wiki_dump.py fr corpus/wiki_fr_tech.txt corpus/wiki_fr_general.txt 0.15
    python wiki_dump.py fr ... --only 0 --dry   (calibrate on one shard)
    python wiki_dump.py fr /tmp/t.txt corpus/wiki_fr_general2.txt 0.5 --general-skip 0.15   (more, all new)
"""
import argparse
import json
import os
import random
import re
import subprocess
import sys
import urllib.request

import pyarrow.parquet as pq

UA = "brain-corpus/0.1 (private research)"
LIST = "https://huggingface.co/api/datasets/wikimedia/wikipedia/parquet/20231101.{lang}/train"

TERMS = {
    "fr": r"""réseau|réseaux|protocole|protocoles|tcp|udp|ipv4|ipv6|adresse ip|routeur|routage|
        paquet|paquets|datagramme|trame|ethernet|commutateur|wi-fi|wifi|vlan|bgp|ospf|dns|dhcp|
        http|https|tls|ssl|ssh|ftp|smtp|imap|snmp|ntp|vpn|ipsec|pare-feu|firewall|serveur|serveurs|
        client-serveur|chiffrement|cryptographie|cryptographique|clé publique|certificat|
        authentification|vulnérabilité|faille|exploit|logiciel malveillant|attaque|intrusion|
        déni de service|botnet|port|ports|socket|bande passante|latence|débit|couche|modèle osi|
        noyau|linux|unix|système d'exploitation|logiciel|informatique|internet|navigateur|
        hachage|algorithme|cybersécurité|sécurité informatique|virtualisation|conteneur|
        nuage|cloud|centre de données|base de données|interface|rfc|ietf|norme|standard""",
    "en": r"""network|networks|networking|protocol|protocols|tcp|udp|ipv4|ipv6|ip address|router|
        routing|packet|packets|datagram|frame|ethernet|switch|wi-fi|wifi|vlan|bgp|ospf|dns|dhcp|
        http|https|tls|ssl|ssh|ftp|smtp|imap|snmp|ntp|vpn|ipsec|firewall|server|servers|
        encryption|cryptography|cryptographic|public key|certificate|authentication|
        vulnerability|exploit|malware|attack|intrusion|denial of service|botnet|port|ports|
        socket|bandwidth|latency|throughput|layer|osi model|kernel|linux|unix|operating system|
        software|computer|internet|browser|hash|algorithm|cybersecurity|computer security|
        virtualization|container|cloud|data center|database|interface|rfc|ietf|standard""",
}
TAILS = {
    "fr": ("Notes et références", "Références", "Voir aussi", "Liens externes", "Bibliographie",
           "Notes", "Articles connexes"),
    "en": ("References", "External links", "See also", "Further reading", "Notes", "Bibliography",
           "Sources"),
}


def shard_urls(lang):
    req = urllib.request.Request(LIST.format(lang=lang), headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def clean(text, lang):
    """Cut the reference/link sections at the end and squeeze blank lines."""
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if line.strip() in TAILS[lang] and i > 3:
            lines = lines[:i]
            break
    out = "\n".join(lines)
    return re.sub(r"\n{3,}", "\n\n", out).strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("lang")
    ap.add_argument("tech_out")
    ap.add_argument("general_out")
    ap.add_argument("general_p", type=float)
    ap.add_argument("--only", type=int, default=-1)
    ap.add_argument("--dry", action="store_true")
    ap.add_argument("--min-terms", type=int, default=7)
    ap.add_argument("--general-skip", type=float, default=0.0,
                    help="keep general articles drawn in [skip, general_p): with the same seed, "
                         "skip = an earlier general_p gives only articles the earlier run left out")
    a = ap.parse_args()

    terms = re.compile(r"\b(" + re.sub(r"\s+", "", TERMS[a.lang]) + r")\b")
    rng = random.Random(7)
    dl = os.path.join(os.path.dirname(a.tech_out), "dl")
    os.makedirs(dl, exist_ok=True)
    urls = shard_urls(a.lang)
    mode = "w" if a.only < 0 else "a"
    tech_w = None if a.dry else open(a.tech_out, mode, encoding="utf-8")
    gen_w = None if a.dry else open(a.general_out, mode, encoding="utf-8")
    tot_tech = tot_gen = n_tech = 0
    for i, url in enumerate(urls):
        if a.only >= 0 and i != a.only:
            continue
        path = os.path.join(dl, f"{a.lang}_{i}.parquet")
        subprocess.run(["curl", "-sSL", "-C", "-", "--retry", "5", "-A", UA, "-o", path, url],
                       check=True)
        kept = []
        f = pq.ParquetFile(path)
        for batch in f.iter_batches(columns=["title", "text"], batch_size=2000):
            for title, text in zip(batch.column(0).to_pylist(), batch.column(1).to_pylist()):
                if len(text) < 1500:
                    continue
                low = text[:20000].lower()
                hits = set(terms.findall(low))
                body = clean(text, a.lang)
                if len(hits) >= a.min_terms:
                    n_tech += 1
                    tot_tech += len(body)
                    if a.dry:
                        kept.append((len(hits), title))
                    else:
                        tech_w.write(f"{title}\n\n{body}\n<|endoftext|>\n")
                elif a.general_skip <= rng.random() < a.general_p:
                    tot_gen += len(body)
                    if not a.dry:
                        gen_w.write(f"{title}\n\n{body}\n<|endoftext|>\n")
        if a.dry:
            rng.shuffle(kept)
            print("sample of kept titles:", [t for _, t in kept[:60]])
        else:
            os.remove(path)
            tech_w.flush()
            gen_w.flush()
        print(f"shard {i + 1}/{len(urls)}: tech {n_tech} articles {tot_tech/1e6:.0f} M chars, "
              f"general {tot_gen/1e6:.0f} M chars", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
