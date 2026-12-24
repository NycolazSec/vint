"""What a message says about a machine's network settings: each address and what it is.

roles() names each IPv4 address by the words just before it: the machine, its gateway, a DNS server or a
mask. settings() gathers them, with whether the settings are to be judged ("pas d'Internet, pourquoi ?")
and whether another calculation is asked instead ("quelle est l'adresse de broadcast ?").
"""
import ipaddress
import re
from dataclasses import dataclass

from vint.solve import netcalc as N

SPECIFIC = [("gateway", r"passerelle|gateway|\bgw\b|route par defaut|default route|routeur|router|\bbox\b"),
            ("dns", r"\bdns\b|serveur de noms|resolveur|resolver|name ?server"),
            ("mask", r"masque|\bmask\b|netmask")]
HOST = r"adresse|address|\bip\b|ipv4|\bpc\b|poste|ordinateur|computer|machine|laptop|portable|serveur|server|station"
CLAUSE = r"[,;!?()]|\.\s|\s-\s|\bet\b|\band\b|\bmais\b|\bbut\b"
SYMPTOM = (r"\bprobleme|\bsouci|\bpanne|\berreur|\bn'arrive(?:nt)? pas|\bne (?:marche|fonctionne|passe|repond) (?:pas|plus)|\bpas (?:d'|acces a |a )?internet"
           r"|\bimpossible d|\bdepann|\bconflit|\bse deconnect|\bcoupe|\bwrong\b|\bproblem|\bissues?\b|\bcan(?:'t|not)\b|\bunable\b|\bdoes ?n[o']t work"
           r"|\bnot working|\btroubleshoot|\bconflict|\bdisconnect|\bno internet|\bwon'?t\b")  # something does not work
DIAG = SYMPTOM + (r"|\bpourquoi\b|\bque faire|\bcomment (?:le |la |l'|les )?(?:resoudre|corriger|reparer|regler)|\bdiagnos|\bcorrecte?s?\b|\bbonne config"
                  r"|\bvalides?\b|\bincoheren|\bwhy\b|\bfix\b|\bcorrect\b|\bvalid\b")  # or the settings are to be judged


def roles(q):
    """Each IPv4 address with what the question calls it: ("gateway"|"dns"|"mask"|"host"|None, ip, prefix).

    The name is read in the clause just before the address ("Passerelle : 192.168.2.1", "la passerelle
    a l'adresse 10.0.0.1"); a gateway, a DNS server or a mask named there wins over a mere "adresse"."""
    out, last = [], 0
    for m in N.CIDR.finditer(q.text):
        clause = re.split(CLAUSE, q.fold[last:m.start()])[-1]
        if not clause.strip(" :=") and last:  # "Passerelle :" then the value
            clause = q.fold[last:m.start()]
        found = [(x.end(), role) for role, p in SPECIFIC for x in re.finditer(p, clause)]
        role = max(found)[1] if found else "host" if re.search(HOST, clause) else None
        # Carry the DNS label only across an explicit list separator: "DNS 8.8.8.8, 1.1.1.1", "… / 1.1.1.1",
        # "… ; 1.1.1.1", "… ou 1.1.1.1"; a name before the next address ("et IP 10.0.0.8") stops it.
        gap = q.fold[last:m.start()].strip()
        if (role is None and m.group(2) is None and out and out[-1][0] == "dns"
                and re.fullmatch(r"(?:[,;/|]|[,;]?\s*(?:et|and|ou|or))", gap)):
            role = "dns"
        if role is None and m.group(2) is None and N.is_mask(m.group(1)) is not None and m.group(1).startswith("255."):
            role = "mask"
        out.append((role, m.group(1), int(m.group(2)) if m.group(2) else None))
        last = m.end()
    return out


def special(ip, fr):
    """Why an address cannot be a machine's own, or None."""
    a = ipaddress.ip_address(ip)
    if a.is_link_local:
        return ("adresse automatique (APIPA, RFC 3927) : la machine n'a pas reçu d'adresse du serveur DHCP" if fr else
                "automatic address (APIPA, RFC 3927): the machine got no address from the DHCP server")
    if a.is_loopback:
        return "adresse de bouclage : elle ne sort jamais de la machine" if fr else "loopback address: it never leaves the machine"
    if a.is_unspecified:
        return "0.0.0.0 veut dire « pas d'adresse »" if fr else "0.0.0.0 means “no address”"
    if a.is_multicast:
        return "adresse de multidiffusion (224.0.0.0/4) : elle désigne un groupe, pas une machine" if fr else "multicast address (224.0.0.0/4): it names a group, not a machine"
    if int(a) >= int(ipaddress.ip_address("240.0.0.0")):
        return "adresse réservée (240.0.0.0/4 et 255.255.255.255) : aucune machine ne la porte" if fr else "reserved address (240.0.0.0/4 and 255.255.255.255): no machine has it"
    return None


@dataclass
class Settings:
    roles: list  # what roles() read
    hosts: list  # [(ip, prefix)]: the machine first
    gateways: list  # [(ip, prefix)]
    dns: list  # [ip]
    masks: list  # [ip]
    judged: bool  # a symptom, "pourquoi", "est-ce correct"...: the settings are to be judged
    symptom: bool  # something does not work
    calculation: bool  # another calculation is asked: a broadcast address, a count of hosts


def settings(q):
    rs = roles(q)
    return Settings(roles=rs,
                    hosts=[(ip, p) for role, ip, p in rs if role in ("host", None)],
                    gateways=[(ip, p) for role, ip, p in rs if role == "gateway"],
                    dns=[ip for role, ip, _ in rs if role == "dns"],
                    masks=[ip for role, ip, _ in rs if role == "mask"],
                    judged=bool(re.search(DIAG, q.fold)),
                    symptom=bool(re.search(SYMPTOM, q.fold)),
                    calculation=bool(any(re.search(p, N.asked(q.text)) for k, p in N.ASK.items() if k != "mask")
                                     or re.search(r"\bcombien|how many|how much", N.asked(q.text))))
