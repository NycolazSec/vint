"""A machine that answers by its address and not by its name: the network works, what turns the name into an address does
not. The two halves have to be in the message; with one of them only, nothing is proved."""
import re

SOURCE = "https://www.rfc-editor.org/rfc/rfc6762"
REACH = r"(?:ping\w*|reach\w*|access\w*|connect\w*|open|get to|see|joindre|joins|joint|acced\w*|atteindre|atteins|voi[rs]|pingu\w*|me connect\w*|marche\w*|fonctionne\w*|repond\w*|works?|answers?|responds?)"
ADDRESS = r"(?:\d{1,3}(?:\.\d{1,3}){3}|(?:by |by its |with its |via its |using its |par |par son |avec son |via son |en |l'|the |its |son |an |une )(?:adresse ip|adresse|ip address|ip|address)\b)"
NAME = r"(?:(?:by|with|using|via|the|its|a|par|avec|son|le|un)\s+)*(?:host ?name|name|nom(?: d'hote| de machine)?|dns name)s?\b"
NOT = r"(?:\bnot\b|n't\b|\bcant\b|\bcannot\b|\bfails?\b|\bpas\b|\bplus\b|\bnever\b|\bjamais\b)"
YES_NO = re.compile(rf"\b{REACH}\b[^.?!]{{0,40}}?{ADDRESS}[^.?!]{{0,15}}\b(?:but|mais|and|et|yet|while|alors que)\b[^.?!]{{0,25}}?{NOT}[^.?!]{{0,25}}?{NAME}")
NO_YES = re.compile(rf"{NOT}[^.?!]{{0,40}}?{NAME}[^.?!]{{0,15}}\b(?:but|mais|only|seulement|and|et|while|alors que)\b[^.?!]{{0,25}}?{ADDRESS}")
LOCAL = r"\bnas\b|\bprinter\b|\bimprimante\b|\braspberry\b|\bserveur\b|\bserver\b|\bpc\b|\bmachine\b|\bhost ?name\b|\bnom d'hote\b|(?<![\d.])(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d"


def read(f):
    return bool(YES_NO.search(f) or NO_YES.search(f)) and not re.search(r"\bsites?\b|\bwebsites?\b|\binternet\b", f) and bool(re.search(LOCAL, f))


def lines(f, fr):
    if not read(f):
        return None
    return [("**Le réseau marche, c'est le nom qui ne se résout pas** : l'adresse répond, donc le chemin jusqu'à la machine est bon." if fr else
             "**The network works, the name does not resolve**: the address answers, so the path to the machine is fine.", "INFERRED"),
            (("À essayer, dans l'ordre (`NOM` est le nom de la machine) :\n1. Avec `.local`, que les machines d'un même réseau résolvent entre elles : `ping NOM.local`\n2. Ce que répond ton serveur DNS : `nslookup NOM`\n"
              "3. Rien ? Ajoute le nom dans la box (DHCP, réservation), ou sur ta machine dans `/etc/hosts` (Windows : `C:\\Windows\\System32\\drivers\\etc\\hosts`) : `ADRESSE NOM`" if fr else
              "To try, in this order (`NAME` is the machine's name):\n1. With `.local`, which machines of one network resolve among themselves: `ping NAME.local`\n2. What your DNS server answers: `nslookup NAME`\n"
              "3. Nothing? Add the name on the router (DHCP reservation), or on your machine in `/etc/hosts` (Windows: `C:\\Windows\\System32\\drivers\\etc\\hosts`): `ADDRESS NAME`"), "RETRIEVED_FACT", SOURCE),
            ("Si le nom marchait avant et plus depuis un VPN, c'est sans doute que le VPN a changé de serveur DNS." if fr else "If the name worked before and stopped with a VPN, the VPN has probably changed your DNS server.", "INFERRED"),
            (("Source : " if fr else "Source: ") + SOURCE, "RETRIEVED_FACT", SOURCE)]
