"""What to write in AllowedIPs so that only some addresses go through a WireGuard tunnel: the addresses of the question,
each as the block WireGuard wants."""
import ipaddress
import re

from vint.solve.ranges import AFTER, TAKE

SOURCE = "https://man7.org/linux/man-pages/man8/wg.8.html"
ASKS = r"\ballowed ?-?ips\b"
ONLY = r"\b(?:only|just|nothing but|seulement|uniquement|juste|que)\b"
THROUGH = r"\b(?:through|via|over|into|par|dans|a travers|go(?:es)?|route\w*|send|passe\w*|envoy\w*)\b"
ADDRESS = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?(?![\d.])")
ALL = r"\b(?:everything|all (?:my |the )?traffic|tout(?: le trafic| mon trafic)?)\b"


def lines(f, fr):
    """[(text, origin, source)], or None when the message does not ask what to write."""
    if not re.search(ASKS, f) or not re.search(r"\b(?:what|which|how|quoi|quel\w*|comment|put|write|set|mets?|mettre|ecrire)\b", f) or re.search(ASKS + r"\s*=", f):
        return None
    if re.search(AFTER, f) or re.search(TAKE, f):
        return None  # everything but some ranges: a calculation (vint/solve/ranges.py)
    found = list(ADDRESS.finditer(f))
    whole = not found and re.search(ALL, f)
    if not whole and (not found or not re.search(ONLY, f) or not re.search(THROUGH, f)):
        return None
    try:
        nets = ["0.0.0.0/0", "::/0"] if whole else [str(ipaddress.ip_network(f"{m.group(1)}/{m.group(2) or 32}", strict=False)) for m in found]
    except ValueError:
        return None
    value = ", ".join(dict.fromkeys(nets))
    alone = any(n.endswith("/32") for n in nets)
    return [((f"**`AllowedIPs = {value}`**, dans la section `[Peer]` de la machine d'où part le trafic." if fr else
              f"**`AllowedIPs = {value}`**, in the `[Peer]` section of the machine the traffic starts from."), "RETRIEVED_FACT", SOURCE),
            ((("`/32` veut dire cette adresse et elle seule. " if alone else "") + "Le reste du trafic garde sa route habituelle (`wg-quick` crée les routes à partir de cette ligne ; `wg` seul ne le fait pas). L'autre bout doit avoir l'adresse de ta machine dans le tunnel dans ses propres `AllowedIPs`, sinon il jette ce qui en vient." if fr and not whole else
              "Tout passe alors par le tunnel, DNS compris s'il est joignable par là : l'autre bout doit relayer vers Internet." if fr else
              "Everything then goes through the tunnel, DNS included when it is reached that way: the other end has to forward to the internet." if whole else
              ("`/32` means this address and it alone. " if alone else "") + "The rest of the traffic keeps its usual route (`wg-quick` makes the routes from this line; `wg` alone does not). The other end needs your machine's address in the tunnel in its own `AllowedIPs`, or it drops what comes from it."), "RETRIEVED_FACT", SOURCE),
            (("Source : " if fr else "Source: ") + SOURCE, "RETRIEVED_FACT", SOURCE)]
