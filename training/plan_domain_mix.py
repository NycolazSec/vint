"""Mix of the domain stage (runs/clean-dom): the networking / administration /
security sources of corpus-domain/, plus a replay of the clean corpus so the
model does not forget what it knows. Writes <data>/mix.json and prints the
token budget to use (smaller than asked if there is not enough text).

    .venv/bin/python training/plan_domain_mix.py data-domain 250e6
"""
import json
import os
import sys

DOMAIN_SHARE = 0.55
# source -> (wanted epochs, max share of the domain part). French text is rare
# and precious, so it is read more often; big repetitive sources about once.
PLAN = {
    "certfr": (2.5, 0.15), "certfr_avis": (0.5, 0.03), "man_fr": (2.5, 0.20), "mdn_fr": (3.0, 0.10), "apache_fr": (3.0, 0.08),
    "k8s_fr": (2.0, 0.05), "franceterme": (3.0, 0.03), "wikibooks_fr": (3.0, 0.06),
    "netbooks_en": (3.0, 0.08), "owasp": (2.5, 0.06), "frr": (2.0, 0.05),
    "freebsd": (2.0, 0.06), "man_en": (2.0, 0.15), "apache_en": (1.5, 0.06),
    "mdn_en": (1.5, 0.10), "prometheus": (1.5, 0.03),
    "mitre": (1.0, 0.10), "winserver": (1.0, 0.12), "k8s_en": (1.0, 0.08),
}
# replay of the clean corpus: shares of the replay part
REPLAY = {
    "rfc_clean": 0.25, "wiki_fr_general2": 0.25, "wiki_fr_tech": 0.20,
    "wiki_en_tech": 0.15, "wiki_fr_general": 0.08, "wiki_en_general": 0.07,
}


def tokens(data, name):
    path = os.path.join(data, f"{name}.train.bin")
    return os.path.getsize(path) // 2 if os.path.exists(path) else 0


def main():
    data, budget = sys.argv[1], float(sys.argv[2])
    sizes = {n: tokens(data, n) for n in PLAN}
    sizes = {n: s for n, s in sizes.items() if s > 0}
    domain = DOMAIN_SHARE * budget
    want = {n: min(PLAN[n][0] * sizes[n], PLAN[n][1] * domain) for n in sizes}
    total = sum(want.values())
    if total < domain:  # not enough text for the budget: shrink the budget
        budget, domain = total / DOMAIN_SHARE, total
    mix = {n: round(DOMAIN_SHARE * want[n] / total, 4) for n in sizes}
    replay = {n: s for n, s in REPLAY.items() if tokens(data, n) > 0}
    for n, s in replay.items():
        mix[n] = round((1 - DOMAIN_SHARE) * s / sum(replay.values()), 4)
    print(f"{'source':18} {'tokens':>9} {'share':>6} {'epochs':>6}", file=sys.stderr)
    for n, share in mix.items():
        t = tokens(data, n)
        print(f"{n:18} {t / 1e6:8.1f}M {share:6.3f} {share * budget / t:6.2f}", file=sys.stderr)
    json.dump(mix, open(os.path.join(data, "mix.json"), "w"), indent=1)
    print(f"{budget:.0f}")


if __name__ == "__main__":
    main()
