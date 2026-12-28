"""The same range of addresses at both ends of a VPN: a machine looks for the other end on its own network, and never
sends to the tunnel. Nothing is broken, so nothing in the logs says it."""
import re

SOURCE = "https://www.rfc-editor.org/rfc/rfc2663#section-4.3"
NET = r"\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}"
SAME = r"\b(?:both (?:my |our |the |of the |of my )?(?:ends?|sides?|sites?|networks?|lans?|houses?|homes?|offices?|places?|locations?|subnets?|routers?|use|have|are|run|on)|same|overlap\w*|conflict\w*|collid\w*|identical|tous les deux|toutes les deux|meme(?:s)?|chevauch\w*|en conflit|identiques?)\b"
LINK = r"\b(?:vpn|wireguard|openvpn|ipsec|tailscale|tunnel|site[- ]to[- ]site)\b"
WANTS = r"\?|\b(?:how|comment|way|moyen|solution|without|sans|can'?t|cannot|not|pas|plus|reach|joindre|acceder|fix|regler)\b"


def read(f):
    """The range named, "" when it is not, None when the message says something else."""
    if not re.search(LINK, f) or not re.search(SAME, f) or not re.search(WANTS, f):
        return None
    nets = set(re.findall(NET, f))
    if len(nets) > 1:
        return None  # two ranges: whether they overlap is computed (vint/solve/netcalc.py)
    if nets:
        return nets.pop()
    return "" if re.search(r"\b(?:same|meme|overlapping|identical|identiques?)\b[^.?!]{0,20}\b(?:subnets?|ranges?|networks?|address\w*|sous-reseaux?|plages?|reseaux?|adressage)\b", f) else None


def lines(f, fr):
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
