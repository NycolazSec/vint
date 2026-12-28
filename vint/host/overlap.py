"""The same range of addresses at both ends of a VPN: a machine looks for the other end on its own network, and never
sends to the tunnel. Nothing is broken, so nothing in the logs says it."""
import ipaddress
import re

SOURCE = "https://www.rfc-editor.org/rfc/rfc2663#section-4.3"
NET = r"\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}"
SAME = r"\b(?:both (?:my |our |the |of the |of my )?(?:ends?|sides?|sites?|networks?|lans?|houses?|homes?|offices?|places?|locations?|subnets?|routers?|use|have|are|run|on)|same|overlap\w*|conflict\w*|collid\w*|identical|tous les deux|toutes les deux|meme(?:s)?|chevauch\w*|en conflit|identiques?)\b"
LINK = r"\b(?:vpn|wireguard|openvpn|ipsec|tailscale|tunnel|site[- ]to[- ]site)\b"
WANTS = r"\?|\b(?:how|comment|way|moyen|solution|without|sans|can'?t|cannot|not|pas|plus|reach|joindre|acceder|fix|regler)\b"


def read(f):
    """The range named, "" when it is not, None when the message says something else."""
    f = re.sub(r"\b(192\.168\.\d{1,3}|10\.\d{1,3}\.\d{1,3}|172\.\d{1,3}\.\d{1,3})\.x(?:/24)?\b", r"\1.0/24", f)  # "both houses use 192.168.1.x"
    said = re.findall(NET, f)
    nets = set(said)
    twice = len(said) > 1 and len(nets) == 1 and re.search(r"\b(?:also|too|aussi|egalement|pareil)\b", f)  # "at my parents it's also 192.168.1.0/24"
    if not re.search(LINK, f) or not (twice or re.search(SAME, f)) or not re.search(WANTS, f):
        return None
    if len(nets) > 1:
        return None  # two ranges: whether they overlap is computed (vint/solve/netcalc.py)
    if nets:
        return nets.pop()
    return "" if re.search(r"\b(?:same|meme|overlapping|identical|identiques?)\b[^.?!]{0,20}\b(?:subnets?|ranges?|networks?|address\w*|sous-reseaux?|plages?|reseaux?|adressage)\b", f) else None


def two(f, fr):
    """"My home LAN is 192.168.50.0/24 and work pushed 192.168.48.0/20 over the VPN": whether one range holds the other,
    and which machines cannot be reached any more."""
    nets = [ipaddress.ip_network(x, strict=False) for x in dict.fromkeys(re.findall(NET, f)) if all(int(y) < 256 for y in x.split("/")[0].split(".")) and int(x.split("/")[1]) <= 32]
    if len(nets) != 2 or not re.search(LINK, f) or not re.search(TROUBLE, f) or re.search(r"\ballowed ?-?ips?\b|\bufw\b|\broute add\b", f):
        return None
    a, b = nets
    if not a.overlaps(b):
        return [((f"**Non, ces deux plages ne se recouvrent pas** : {a} va de {a[0]} à {a[-1]}, {b} de {b[0]} à {b[-1]}. Le conflit, s'il y en a un, vient d'ailleurs." if fr else
                  f"**No, these two ranges do not overlap**: {a} runs from {a[0]} to {a[-1]}, {b} from {b[0]} to {b[-1]}. If something fails, the cause is elsewhere."), "CALCULATED", SOURCE), (("Source : " if fr else "Source: ") + SOURCE, "RETRIEVED_FACT", SOURCE)]
    small, big = (a, b) if a.prefixlen >= b.prefixlen else (b, a)
    same = small == big
    return [((f"**Oui, elles se recouvrent** : {'les deux plages sont la même' if same else f'{small} est tout entier dans {big} ({big[0]} à {big[-1]})'}." if fr else
              f"**Yes, they overlap**: {'the two ranges are the same' if same else f'{small} lies entirely inside {big} ({big[0]} to {big[-1]})'}."), "CALCULATED", SOURCE),
            (((f"- La route la plus précise gagne : ce qui va vers {small} suit la route de cette plage-là, pas celle de {big}.\n- Donc les machines que l'autre côté a entre {small[0]} et {small[-1]} sont injoignables ; le reste de {big} marche." if not same else
               f"- Ta machine cherche {small} sur son propre réseau, et le paquet n'entre jamais dans le tunnel.") if fr else
              (f"- The most precise route wins: what goes to {small} follows that range's route, not the one of {big}.\n- So the machines the other side has between {small[0]} and {small[-1]} cannot be reached; the rest of {big} works." if not same else
               f"- Your machine looks for {small} on its own network, and the packet never enters the tunnel.")), "INFERRED", SOURCE),
            (("Ce qui le règle pour de bon : changer la plage de chez toi dans la box, vers une plage peu courante (`10.93.47.0/24` par exemple). Les appareils en DHCP suivent seuls. Pour voir quelle route est prise : `ip route get ADRESSE`." if fr else
              "What settles it for good: change your home range in the router, to an unusual one (`10.93.47.0/24` for instance). Devices on DHCP follow by themselves. To see which route is taken: `ip route get ADDRESS`."), "INFERRED", SOURCE),
            (("Source : " if fr else "Source: ") + SOURCE, "RETRIEVED_FACT", SOURCE)]


TROUBLE = r"\b(?:problems?|problemes?|conflict\w*|conflit\w*|overlap\w*|chevauch\w*|clash\w*|issues?|trouble|reach\w*|joindre|ok|okay|work\w*|marche\w*|gener|gene)\b"


def lines(f, fr):
    if (got := two(f, fr)) is not None:
        return got
    net = read(f)
    if net is None:
        return None
    n = net or ("la même plage" if fr else "the same range")
    return [((f"**Avec {n} des deux côtés, ta machine cherche l'autre bout sur son propre réseau** : le paquet ne part jamais dans le tunnel." if fr else
              f"**With {n} at both ends, your machine looks for the other end on its own network**: the packet never enters the tunnel."), "INFERRED", SOURCE),
            (("Trois façons d'en sortir, de la plus simple à la plus lourde :\n1. Change la plage de ton côté dans la box, vers une plage peu courante (`10.93.47.0/24` par exemple) : c'est souvent plus rapide qu'on ne croit, les appareils en DHCP suivent seuls.\n"
              "2. Pour une ou deux machines en face, une route vers chacune : `sudo ip route add ADRESSE/32 dev INTERFACE_DU_VPN`, si aucun appareil de chez toi n'a la même adresse.\n"
              "3. Côté VPN, traduire toute la plage vers une autre (NAT « 1 pour 1 », `NETMAP`) : c'est à faire par la personne qui gère le VPN." if fr else
              "Three ways out, the simplest first:\n1. Change the range on your side, in the router, to an unusual one (`10.93.47.0/24` for instance): often quicker than it sounds, since devices on DHCP follow by themselves.\n"
              "2. For one or two machines at the other end, a route to each: `sudo ip route add ADDRESS/32 dev VPN_INTERFACE`, if no device of yours has the same address.\n"
              "3. On the VPN's side, translate the whole range to another (one-to-one NAT, `NETMAP`): for whoever runs the VPN."), "INFERRED", SOURCE),
            (("Source : " if fr else "Source: ") + SOURCE, "RETRIEVED_FACT", SOURCE)]
