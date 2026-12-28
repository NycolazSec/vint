"""A firewall request read clause by clause, with a closed vocabulary: Policy, Unclear, or None.

The danger is not in the commands (vint/host/wall.py compiles and simulates them), it is in a word that was read past:
"allow MySQL only to 2001:db8::1", "open HTTPS but not SSH", "in the trusted zone". A restriction that is dropped gives
commands that open more than what was asked, and simulating them proves nothing, since the simulation compares them
with the same misreading. So every word of the request has to be known here: a verb, a service, a port, an address, a
word that changes nothing. One word left over, and no command is given: Unclear names it, and the answer asks.

Clauses are read apart ("allow ssh only from 10.0.0.5 and block port 3306" says two things of two ports); a clause
without a verb goes on with the one before it ("80, 443 and 22")."""
import functools
import ipaddress
import re
from dataclasses import dataclass, field

from vint.family import fold
from vint.host import strict
from vint.host import subject as sub

TOOLS = [("ufw", r"\bufw\b"), ("firewalld", r"\bfirewalld\b|\bfirewall-cmd\b"), ("nftables", r"\bnft(?:ables)?\b"), ("iptables", r"\biptables\b"),
         ("windows", r"\bpare-?feu (?:de |sous )?windows\b|\bwindows (?:defender|firewall)\b|\bdefender\b|\bnetsh\b|\bpowershell\b|\bnew-netfirewallrule\b")]
OPEN = (r"\b(?:ouvr\w+|(?:soit|soient|reste|restent) ouverte?s?|autoris\w+|laiss(?!ait)\w+|accept(?:e|er|ez|ing)?|permet\w*|permit\w*|debloqu\w+|unblock\w*|allow(?:ing)?|open(?:ing)?|let(?:ting)?|gard(?:e|er|ez)|keep(?:ing)?)\b"
        r"|\b(?:seule?s?|only)\b(?:[^.?!,;]|\.(?=\d)){0,45}\b(?:acced\w+|joindre|atteindre|reach|access|connect)\b")
SHUT = r"\b(?:ferm\w+|bloqu\w+|interdi\w+|refus\w+|coup(?:e|er|ez)|clos(?:e|ing)|block(?:ing|ed)?|deny|den(?:ied|ying)|drop(?:ping)?|refuse|reject|shut(?:ting)?)\b"
LIMIT = r"\b(?:limit(?:e|er|ez|ing)?|restrein\w+|restreign\w+|restrict(?:ing)?|reserv(?:e|er|ez|ing)?)\b"
VERB = f"(?:{OPEN}|{SHUT}|{LIMIT})"
KEEP = r"\b(?:et |and |but |mais )?(?:sans |without )?(?:ne |n'|don'?t |do not )?(?:(?:chang|touch|modif)\w*|leave) (?:a |au |any |the )?(?:rien d'autre|nothing else|anything else|everything else(?: alone| as it is| unchanged)?|the rest(?: alone| as it is| unchanged)?|le reste)\b"  # "change nothing else"
# the one who writes, or a device of theirs, as the source: which address that is, only they know
ME = (r"\b(?:for|from|to|pour|depuis|que|qu'a|a|only|seulement|allow|let|autorise\w*|laisse\w*|limit\w*) (?:me|moi)\b(?! (?:know|see|donne|dis|montre|savoir|voir))|\b(?:only|seule?s?|just) (?:i|me|moi|je)\b|\bmyself\b|\bmoi seule?\b"
      r"|\b(?:from|depuis|only|by|par) (?:my|mon|ma|mes|our|notre) (?:own |propre |other |autre |home |main )?(?:pc|computer|laptop|phone|telephone|ordinateur|portable|desktop|tablet\w*|mac|macbook|iphone|server|serveur|nas|vps|raspberry(?: pi)?|vm|machine|device|appareil|workstation|poste)\b"
      r"|\b(?:pour|for|de) (?:my|mon|ma|mes|our|notre) (?:own |propre |other |autre |home |main )?(?:pc|computer|laptop|phone|telephone|ordinateur|portable|desktop|tablet\w*|mac|macbook|iphone|workstation|poste)\b")
SPAN = r"(?:\d{1,3}\.){3}\d{1,3}\s*(?:-|–|\.{2,}|\ba\b|\bto\b|\bthrough\b|\bau\b|\bjusqu'a\b)\s*(?:\d{1,3}\.){0,3}\d{1,3}\b"  # from one address to another
TO_THE_WORLD = re.compile(r"\bto the (?:whole )?(?:internet|world|public)\b|\b(?:sur|a) (?:tout )?(?:l')?internet\b")
# "from my laptop at 10.0.0.5": the address is what counts
AT_THIS_ADDRESS = re.compile(r"\b(?:my|the|our|mon|ma|le|la|notre) (?:own |work |home )?(?:pc|computer|laptop|phone|desktop|workstation|machine|ordinateur|portable|telephone|poste)(?: (?:at|a|with (?:the )?(?:ip|address)|which is|qui est|avec l'(?:ip|adresse)))? ?\(?(?=\d{1,3}(?:\.\d{1,3}){3}(?![\w.]))")
AGAIN = r"\b(?:that|this|the same|same|ce|le meme|ledit|this same|ce meme) (?:port|service)s?\b|\bon it\b|\b(?:celui-ci|celui-la|dessus)\b"  # the port of the clause before
GREETING = re.compile(r"^((?:(?:avec|sous|with|on|for)? ?(?:ufw|iptables|nftables|nft|firewalld)[ ,:]+)?)(?:bonjour|bonsoir|salut|hello|hi|hey)\b[ ,!]*(?!(?:est|is|ecoute|service|port|sur le port|discovery)\b)")
VERBS = (OPEN.split("|\\b(?:seule")[0], SHUT, LIMIT)
EXCEPT = r"\b(?:sauf|a part|excepte|hormis|except(?: for)?|but not|other than|apart from|unless|mais pas|but)\b"
REST = r"\b(?:tout(?! le monde)(?!es? les (?:ports|adresses|ips?))|tous|toutes?|le reste|les autres|everything|anything|all|the rest|every)\b|\b(?:connexions entrantes|trafic entrant) par defaut\b|\b(?:incoming|inbound) (?:connections|traffic) by default\b"
EVERYONE = r"\b(?:tout le monde|n'importe (?:qui|ou)|toutes? les? (?:adresses|ips?|monde)|everyone|everybody|anyone|anybody|anywhere|the world)\b|\b(?:pour|for|a|to|de|from) (?:tous|all)\b(?=\s*(?:$|[,.;!?]|sauf|except|but|hormis|a part|avec|with|en|on|sur)\b|\s*$)"
ONLY = r"\b(?:seule?s?|seulement|uniquement|juste|exclusivement|only|just|exclusively|(?:nothing|nobody|no one) (?:but|except|other than)|(?:nobody|no ?one) else|personne d'autre|nothing (?:else|more)|rien (?:d'autre|de plus)(?! que)|rien (?:d'autre )?(?:sauf|a part|hormis))\b|\b(?:n'|ne )(?:\w+ )?(?:laiss\w+|autoris\w+|accept\w+|gard\w+|ouvr\w+)(?: plus)?(?: (?:passer|entrer|ouverts?))? que\b|\bque\b(?= (?:depuis|a |aux? |pour |par |de(?:puis)? ))|\bqu'(?:a|aux?|depuis|pour|en|avec)\b"
NEGATED = (r"\b(?:n'|ne )\s?\w+ pas\b|\bne pas\b|\bdo(?:n'?t| not)\b|\bjamais\b|\bnever\b|\b(?:must|should|may|can|could|shall|will|would)(?:n'?t| not)\b|\bcannot\b"
           r"|\b(?:n'|ne )\s?\w+(?= (?:[^.?!,;]{0,60} )?(?:personne|ni|rien)\b)|\bpersonne (?:ne |n')|\b(?:ni|aucun\w*|nul(?:le)?|rien)\b[^.?!;]{0,80}?\b(?:ne |n')|\b(?:let|allow|permit|accept|laisse\w*|autorise\w*|permet\w*) (?:no ?one|nobody|nothing)\b(?! (?:but|except|other than|else))|\bstop\b|\barrete\w* (?:de |d')")
NO_LONGER = r"\b(?:n'|ne )\s?\w+ plus\b|\bne plus\b|\bno longer\b|\bnot [^.?!,;]{0,20}any ?more\b"  # what is in place is to be undone
BARE_NO = r"no(?! (?:one|longer|more|other|matter|need|problem)\b)"  # "allow https, no ssh"
FROM = r"\b(?:depuis|from|pour|for|a|aux?|to|par|by|de|venant de|coming from)\b"
MY_LAN = r"\b(?:(?:mon |le |my |the |notre |our )?(?:reseau (?:local|interne|prive|de la maison|du bureau)|lan|local network|home network|private network|office network|internal network))\b"
# "en local" is this machine for one, the home network for another; "chez moi" is a network when it is said to be the only one
LOCALLY = r"\b(?:en local|localement|locally|local (?:only|access|connections?|use)|for local|acces local)\b"
HERE = r"\b(?:localhost|loopback|(?:seulement|uniquement|only) (?:sur|depuis|on|from) (?:cette|la|ma|this|the) machine|(?:cette|la|ma) machine (?:seulement|uniquement|elle-meme)|this machine only|the machine itself)\b"
AT_HOME = r"\b(?:chez (?:moi|nous)|a la maison|au bureau|at home|at the office)\b"
MY_OWN = r"\b(?:mon|ma|my) (?:propre |own )?(?:adresse(?: ip)?|ip(?: address)?)\b"
ADDRESS = re.compile(r"(?<![\w.:])(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)(?![\w/]|\.\d)")
SIX = re.compile(r"(?<![\w.])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:/\d{1,3})?")
RANGE = re.compile(r"\b\d{1,5}\s*(?:-|:|\.{2,}|\ba\b|\bto\b|\bau\b|\bthrough\b|\bjusqu'a\b)\s*\d{1,5}\b")
# where the rest of the world is: refusing "from outside" is not refusing the LAN too, and no rule here says it
OUTSIDE = r"\b(?:outside|from (?:the )?(?:internet|web|wan)|exterieure?s?|dehors|externes?|external|(?:depuis|venant d'|venant de l'|a |d')\s?(?:l')?internet)\b"
ELSE = r"\b(?:(?:everyone|everybody|anyone|anybody|all) else|(?:les|aux|des|tous les|pour les|the|all|all the) (?:autres|others)|le reste du monde|the rest of the world|elsewhere|ailleurs)\b"
# asks to look, for a reason, or for an opinion: no rule is to be written
LOOKS = (r"\b(?:savoir|voir|sais|verifi\w+|check|see|tell|know|find out|teste?r?|regarde\w*|comprendre|understand|is|does|did|est-ce que|qu'est-ce)\b[^.?!,;]{0,24}\b(?:si|s'il|if|whether|quel\w*|qui|which|what|ce que|pourquoi|why|(?:mon|le|the|my) (?:pare-?feu|firewall))\b"
         r"|\b(?:est-ce que|does|is|did|has)\b (?:mon |le |la |the |my |ufw|iptables|nftables|firewalld|windows)[^.?!]{0,30}" + VERB + r"|\b(?:lister|liste|list|affiche\w*|show|see|voir) (?:moi |me )?(?:les |the |mes |my )?(?:regles|rules|ports)\b")
OPINION = r"\bdo i (?:still |really )?(?:need|have) to (?:leave|keep)\b|\best-ce que je dois (?:laisser|garder)\b|\bpourquoi\b|\bwhy\b|\bfaut-il\b|\bdois-je\b|\bshould i\b|\best-ce que je dois\b|\best-ce qu.il faut\b|\bdifference\b|\best-ce (?:que c'est )?(?:grave|dangereux|risque|utile|normal)\b|\ba quoi (?:ca )?sert\b|\bc'est quoi\b|\bwhat is\b|\bconsequences?\b|\bque se passe\b|\bwhat happens\b"
STANDS = r"\b(?:est|sont|etait|semble|parait|is|are|was|seems|stays)(?:[- ](?:il|elle|ils|elles|it|they|deja|bien|toujours|encore|already|still|not|pas|tout|all))* (?:ouvert\w*|ferme\w*|bloque\w*|autorise\w*|interdit\w*|refuse\w*|open|closed|blocked|allowed|denied|refused)\b"
BROKEN = r"\b(?:lent\w*|slow\w*|coupures?|se coupe\w*|drops? out|ne marche (?:pas|plus)|ne fonctionne (?:pas|plus)|marche (?:pas|plus)|doesn'?t work|does not work|panne|rame)\b|\bs'ouvr\w+|\bslow to open\b"
LOGIN = r"\broot\b|\bmots? de passe\b|\bpasswords?\b|\bmdp\b|\bcles?\b|\bkeys?\b|\bauthenti\w+\b|\blogins?\b"
ROUTER = r"\bbox\b|\bredirections?\b|\bredirig\w+\b|\bport forward\w*|\bforward\w*\b|\bnat\b|\bupnp\b|\blivebox\b|\bfreebox\b"
WALL = r"\bpare-?feu\b|\bfirewall\b|\bregles? (?:de )?(?:pare-?feu|reseau|filtrage)\b|\bfirewall rules?\b"
# how things are, said before the request: "ufw est actif avec refus entrant par défaut". The policy belongs to it only
# when it is whole, and closed by the end of its clause: in "ufw is enabled, deny SSH" the second half is an order
_POLICY = r"(?:un |une |le |la |a |the |its )?(?:(?:refus|blocage|politique|policy|default|deny|drop|reject|entree|entrante?s?|incoming|inbound|traffic|trafic|par defaut|by default|en|in|de|of|the|tout|all)\b ?)+"
IN_PLACE = (r"\b(?:est|is|already|deja) (?:deja |bien |already )?(?:actif|active|activee?|enabled|en place|running|on)\b"
            r"(?:(?:[ ,]+(?:et |and )?(?:avec|with|en|in) " + _POLICY + r"|[ ,]+(?:et |and )?(?=[a-z ]{0,40}\b(?:defaut|default|policy|politique)\b)" + _POLICY + r")(?=\s*(?:[,.;!?]|$|\b(?:et|and|mais|but|puis|then|je|i|comment|how)\b)))?")
HOWTO = r"\b(?:comment|commandes?|regles?|how (?:do|to|can|would)|commands?|rules?|donne\w*|give me|montre\w*|show me|ecris|write|configur\w*|je (?:veux|voudrais|souhaite|dois|cherche)|i (?:want|need|would like|have to)|i'd like|peux-tu|tu peux|peut-on|can you|aide\w*|help)\b"

# "assuming incoming is already default deny and there are no other allows": what the rule is added to, whole and at the
# end of the sentence; anything else said there stays in the text, and is asked back
ASSUMED = re.compile(r"[ ,]*\b(?:assuming|given that|knowing that|sachant que|en supposant que) (?:that )?(?:all )?(?:the )?(?:incoming(?: traffic| connections)?|entree|le trafic entrant|tout) (?:is|est) (?:already |deja )?(?:default[- ]deny|denied by default|refusee? par defaut|bloquee? par defaut)"
                     r"(?: (?:and|et) (?:there (?:are|is) no other (?:allows?|allow rules?|rules?)|il n'y a (?:pas d'|aucune )autres? (?:regles?|autorisations?)))?(?=\s*(?:[.?!]|$))")
THIS_BOX = re.compile(r"\b(?:into|on|to) this (?:box|server|machine|host)\b")  # English: the machine itself, never the router

# what a request may hold beside its verbs, services, ports and addresses, and that changes nothing to it
FILLER = set("""
permanently permanent permanente definitivement definitively
a ai aide aidez aimerais as au aussi autre autres aux avec avoir besoin bien bon bonjour bonsoir c ca cas ce cela ces cet cette ceux chez choses comme comment commande commandes connexion connexions
contre cote d dans de debian depuis des deux dis dit dois doit doivent donc donne donner donnes donnez du elle elles en encore ensuite entrant entrante entrantes entrants entrer es est et etait etre eux exemple exact exacte exacts faire
fait fasse faut fedora fois hello help hey il ils ip je juste l la laisse le les lignes ligne linux machine machines maison me merci mes mets mettre mint moi mon monde ne ni nom nos notre nous on ou ouvert ouverte ouverts ouvertes
par parefeu pare feu passer pc personne peut peux plait pls plus port ports possible pour pourrais pouvoir protocole proxmox puis qu que quelle quelles quels quel qui raspberry reste rester restent rhel regle regles reseau
s sa salut serveur serveurs service services ses seul seule seuls si sil soit soient son sont souhaite sous sudo sur sous stp svp systeme t ta te tes toi ton tout toute toutes tous trafic tu ubuntu un une utilise utilisant uniquement seulement exclusivement
va vers_ veut veux via vint voila voudrais vous vps y acces adresse adresses administration admin distant distance dedie ecoute ecoutent entree entrees venant centos rocky alma almalinux linux arch bash terminal shell ssh_
able access add address addresses all allowed also am an and another any anybody anyone are at available be block box_ by can change chain cloud coming command commands connection connections could default_ do does
dont each every everyone everything exact exactly except follow following for from get give go good have hello hey hi home host how i id if in inbound incoming input is it its just keep like line lines machine make
me my need new no now of ok okay old on one only open or our out_ please port ports protocol remote remotely rest rule rules running s server servers service services set setup shell should show so
some still such syntax sysadmin thanks thank that the them then there these they thing things this through_ to too traffic up us use using via want wanted through d'avance both way we web what will with would write you your yours
may might exact precis precise clean simple simplement simply vite quickly quick rapidement maintenant toujours always rien nothing d'abord first firewall ufw firewalld nftables nft iptables windows defender netsh powershell pare-feu tcp udp
publique public internet acceder accede accedent joindre atteindre puisse puissent reach access connect who whom else others anyone j m n t d l c qu ne mais ping_ monde_ world exterieur outside dehors autoriser bloquer whats wanna gonna accessible accessibles joignable reachable externe externes external configure configurer configuration config regler regle ecris ecrire montre montrer montres montrez cherche
""".split()) - {"vers_", "ssh_", "box_", "default_", "out_", "through_", "monde_", "ping_", "make", "change", "personne", "rien", "nothing", "else"}


# who the port is for, when nothing says that it is for them alone: "so my friends can join my server"
NETWORK_IS = re.compile(rf"{MY_LAN}(?:\s+(?:is|est|en|on|in|qui est|which is|at|a))?\s*[(:,]?\s*(?=\d{{1,3}}(?:\.\d{{1,3}}){{3}}/\d)")
TOWARDS = re.compile(r"\b(?:into|onto|to|on|sur|vers|dans)\s+(?:my|the|mon|ma|le|la|this|ce|cette)\s+(?:raspberry pi|raspberry|raspi|r?pi|nas|vm|vps|box linux|linux box|homelab|laptop|desktop|pc)\b")
PURPOSE = re.compile(r"\b(?:so(?: that)?|pour que|afin que)\s+(?:my |mes |some |the |les |des |other |d'autres |a few |quelques )*(?:friends?|buddies|mates|players|people|others|amis?|potes?|copains|joueurs|gens|autres)\s+(?:can|could|puissent|peuvent|may)\s+"
                     r"(?:join|play|connect|come|get|rejoindre|jouer|se connecter|venir|acceder)(?: (?:on|to|in|into|with|sur|a|au|avec|my|me|mon|moi|the|le|it|server|serveur|world|monde|game|jeu|online|en ligne))*")

# the firewall itself put to work, nothing being said of a port: closed to all but SSH, or the machine is lost
TURN_ON = re.compile(r"\b(?:(?:if i |si je )?(?:run|do|type|lance|fais|tape|execute) )?(?:sudo )?ufw enable\b(?: (?:over|via|through|par|en) ssh)?|\b(?:enabl(?:e|ing)|turn(?:ing)? on|switch(?:ing)? on|activat(?:e|ing)|activer?|activez|allum\w+|mettre en (?:route|marche|service))\s+(?:the |my |a |le |mon |un )?(?:ufw|firewall|pare-?feu|pare feu)\b(?: (?:ufw|firewall))?"
                     r"|\bturn(?:ing)? (?:the |my )?(?:ufw|firewall)(?: firewall)? on\b")
SAFELY = re.compile(r"\b(?:am i|will i|will it|would it|do i|does it|va|vais|ca va|est-ce que (?:ca|je))\b[^.?!,;]{0,20}\b(?:lock\w*|cut\w*|kick\w*|lose|coup\w*|perd\w*|bloqu\w*|enferm\w*)\b[^.?!,;]*|\b(?:without|sans)\s+(?:locking|cutting|losing|getting locked|kicking|being locked|me couper|perdre|couper|me bloquer|bloquer|m'enfermer|me fermer|me faire jeter)\b(?:(?! (?:and|et|puis|then) )[^.?!,;])*")

STATE = "§"  # stands in the text for what was said of the state


@dataclass
class Unclear:
    """A firewall request of which some words were not understood: they are named, no command is given."""
    words: list = field(default_factory=list)
    address: bool = False  # "only from my address": which one is not said
    tool: str = "ufw"
    local: list = field(default_factory=list)  # services asked for "en local": from this machine, or from the network?
    here: bool = False  # "sur localhost": this machine, no doubt about it
    no_port: list = field(default_factory=list)  # numbers no port has: 0, 65536
    several: str = ""  # a service with several ports, and which they are
    apart: str = ""  # two machines, or two firewalls, in one sentence
    outside: list = field(default_factory=list)  # services to refuse "from outside": the local network, which is to stay in, is not said


@dataclass
class Clause:
    text: str
    opens: bool = False
    shuts: bool = False
    limits: bool = False
    loose: bool = False  # a place said ahead of its verb
    not_these: bool = False  # "mais pas ssh"


def tool(f, system=""):
    """(the firewall to write for, whether the user named it)."""
    t = next((k for k, p in TOOLS if re.search(p, f)), "")
    return (t, True) if t else ({"windows": "windows", "rhel": "firewalld"}.get(system, "ufw"), False)


# "nobody should reach mysql", "10.0.0.5 ne doit plus accéder à ssh": a request of its own, with no verb of opening
SUBJECT = r"\b(?:peut|peuvent|puisse|puissent|doit|doivent|may|can|should|must|could|might)(?: (?:pas|plus|not|never|jamais|only|also|aussi|no longer|be able to|pouvoir|etre))*(?: \w+){0,2} (?:acced\w+|joindre|atteindre|utiliser|reach\w*|use|access\w*|connect\w*|open|allowed|blocked|ouvert\w*|ferme\w*|bloque\w*)\b"
PLACES = rf"(?:only |seulement )?(?:{ADDRESS.pattern}|{MY_LAN})(?:\s*(?:,|&|\+|\bet\b|\band\b|\bou\b|\bor\b)\s*(?:(?:from|depuis|for|pour) )?(?:{ADDRESS.pattern}|{MY_LAN}))*(?:\s+(?:only|seulement|uniquement))?"
LEAD = re.compile(rf"(?:(?:et|and|mais|but|puis|then|also|aussi|ensuite) )*(?:from|depuis|for|pour)\s+{PLACES}")


def _clauses(f):
    """The clauses of a request: cut at its punctuation, at "but", and at an "and" that a new verb follows."""
    cut = re.compile(r"\s*[;,:!?]\s+|\s*[;,!?]\s*$|\.(?:\s+|$)|\s+(?=(?:mais|but|puis|then|ensuite|sauf que)\b)|\s+(?:et|and|&|\+)\s+(?=(?:(?:que|de|d'|aussi|also|to|i|je|on|we|nous|le|la|les|the|tout|toute|tous|all|everything|reste|rest|port|ports|\d+)\s+){0,4}(?:(?:please|also|then|just|svp|stp) )?(?:(?:don'?t|do not|never|ne|jamais|no longer|stop|arrete\w* de) |n'|arrete\w* d')?" + VERB + r"|(?:pas|not|jamais|never|make|rend\w*|" + BARE_NO + r")\b|(?:(?:aussi|also) )?(?:from|depuis)\s+" + PLACES + r"\s*,\s*" + VERB + r")")
    out, apart = [], False
    ends, parts, strong = [0, *(m.end() for m in cut.finditer(f))], [], []
    for a, b in zip(ends, [*(m.start() for m in cut.finditer(f)), len(f)]):
        if f[a:b].strip():
            parts.append(f[a:b].strip())
            strong.append(bool(re.search(r"[;.:?!]\s*$", f[:a])) or bool(re.match(r"(?:puis|then|ensuite)\b", parts[-1])))
    for i, part in enumerate(parts):
        if out and i + 1 < len(parts) and LEAD.fullmatch(part) and re.search(VERB, parts[i + 1]):
            out.append(Clause(part, loose=True))  # "open mysql; from 10.0.0.5, allow ssh": the place of what follows, not of what precedes
            continue
        if part == STATE:
            apart = True
            continue
        verbs = re.sub(STANDS, " ", part)
        c = Clause(part, bool(re.search(OPEN, verbs)), bool(re.search(SHUT, verbs)), bool(re.search(LIMIT, verbs)))
        if not (c.opens or c.shuts or c.limits) and re.search(SUBJECT, part):
            c.opens = True
        if re.match(r"(?:(?:mais|but|et|and) )?(?:surtout |certainly )?(?:pas|not|" + BARE_NO + r")\b", part) and not (c.opens or c.shuts or c.limits):
            if out and re.search(r"\b(?:et|and)\b(?!\s+(?:(?:from|depuis|de) )?" + ADDRESS.pattern + r"\s*(?:$|,|et\b|and\b|avec\b|with\b))", part):
                out.append(Clause(part, loose=True))  # "but not from A, and nobody should reach https": two things after one "not"
                continue
            if out and re.search(f"{MY_LAN}|{ADDRESS.pattern}", part) and not sub.services(part):  # "mais pas depuis 192.0.2.9": an exception to what precedes
                out[-1].text += " sauf " + re.sub(r"^.*?\b(?:pas|not|no)\b", "", part)
                continue
            c.not_these = True
            out.append(c)
        elif out and out[-1].opens and not (out[-1].shuts or out[-1].limits or c.opens or c.shuts or c.limits) and (strong[i] or re.match(r"(?:mais|but) ", part) or re.search(f"{EVERYONE}|{ADDRESS.pattern}|{MY_LAN}", out[-1].text)) and _ports(out[-1].text) and _ports(part) and re.search(f"{ONLY}|{ADDRESS.pattern}|{MY_LAN}|{EVERYONE}", part):
            again = {s.port for s in _ports(part)} & {s.port for s in _ports(out[-1].text)}  # "let 10.0.0.5 use ssh but only ssh"
            out.append(Clause(re.sub(r"^(?:mais|but|puis|then|ensuite) ", "", part), opens=True, loose=bool(again)))  # "allow ssh but postgres only from 10.0.0.5": the same verb, for that one alone
        elif out and out[-1].shuts and not (c.opens or c.shuts or c.limits) and re.match(r"(?:mais|but) ", part) and _ports(part) and re.search(ONLY, part):
            out.append(Clause(part, loose=True))  # "close ssh but mysql only for A": let in, or refused?
        elif c.opens or c.shuts or c.limits or not out or re.match(r"(?:(?:mais|but|et|and) )?(?:never|jamais|make|rend\w*)\b", part) or out[-1].not_these or apart and _ports(part):  # past the state, a bare service goes on with nothing
            out.append(c)
        elif re.search(NEGATED, part) and re.search(f"{ADDRESS.pattern}|{MY_LAN}", part):
            out.append(Clause(part, loose=True))  # "10.0.0.5 may reach ssh, 10.0.0.6 may not": that "not" is for the second one
        else:
            out[-1].text += " , " + part
        apart = False
    return out


# a state, then what is wanted instead: "ssh is open to everyone, I want just 10.0.0.5"
WISH = re.compile(rf"{STANDS}(?:[^.?!]|\.(?=\d))*?(?:[,;.]|\b(?:et|and|mais|but|puis|then)\b)\s*(?:\w+ ){{0,2}}?(?:je (?:veux|voudrais|souhaite)|i (?:want|need|would like)|i'd like|make it|rends|{VERB})")
WHERE = re.compile(f"{EVERYONE}|{MY_LAN}|{ADDRESS.pattern}")


def _two(text):
    """Whether a clause holds a second request after its "and": "allow ssh for A and nobody should reach mysql"."""
    return re.search(rf"(?:{VERB}|{SUBJECT}|{EXCEPT}|\b(?:pas|not)\b).*\b(?:et|and)\b.*?(?:{SUBJECT}|\b(?:je|i|tu|you|on|we) (?:ne |n'|do not |don't )?(?:veux|voudrais|want|need|peux|peut|can)\b|\bonly {VERB})", text) or (
        len(_ports(text)) > 1 and re.search(rf"(?:{VERB}|{ONLY}).*(?:,|&|\b(?:et|and)\b).*{SUBJECT}", text))  # "mysql only for A and also B must not reach ssh"


JUST = re.compile(r"\b(?:only|just|seulement|uniquement|juste|exclusivement|exclusively|que)\b|\bqu'")


def _its_own_limit(text, ports):
    """"10.0.0.5 can only use ssh", "allow only ssh from 10.0.0.5": what that machine may do is limited, not who may use
    ssh. No rule written here says it."""
    places = list(re.finditer(f"{ADDRESS.pattern}|{MY_LAN}", text))
    for o in JUST.finditer(text):
        before = [p for p in places if p.end() <= o.start()]
        if before and any(before[0].end() <= s.pos < o.start() for s in ports):
            return True  # "allow 10.0.0.5 to ssh only"
        said = re.match(r"\s*(?:can|may|should|must|could|peu\w+|doi\w+|puisse\w*)\b", text[o.end():]) and before and o.start() - before[-1].end() < 3  # "10.0.0.5 only can use ssh"
        if before and not said and any(s.pos >= o.end() for s in ports):
            return True  # "allow 10.0.0.5 only to ssh"
        if not before and any(0 <= s.pos - o.end() < 3 and any(p.start() > s.pos for p in places) for s in ports):
            return True  # "allow only ssh from 10.0.0.5"
    return False


ON_THE_WEB_SERVER = re.compile(r"\b(?:on|sur|of|du|de) (?:(?:my|the|mon|le|a|un|this|ce) )?(?:web ?server|serveur web)\b")


def _by_source(c):
    """"https from anywhere and ssh from 10.0.0.0/8 only": one clause for each place, with the same verb. None when a
    service has no place of its own beside others that do ("ssh depuis 10.0.0.5 et https": from there too, or from
    everywhere?)."""
    ports, places = _ports(c.text), [m.start() for m in WHERE.finditer(c.text)]
    numbers = re.findall(r"(?<![\w./:-])\d{1,5}(?![\w:-]|\.\d)", ADDRESS.sub(" ", c.text))
    if len(places) > 1 and len(numbers) != len(set(numbers)):
        return None  # "5355/tcp for A and 5355/udp for B"
    if len(ports) > 1 and places and places[0] < min(s.pos for s in ports) and any(p > min(s.pos for s in ports) for p in places[1:]):
        return None  # "only A may reach ssh and B may reach https": who goes where is asked, never both to both
    if not places or not any(s.pos < places[0] for s in ports) or not any(s.pos > places[0] for s in ports):
        return [c]
    after = min(s.pos for s in ports if s.pos > places[0])
    cuts = [m for m in re.finditer(r"\s*(?:,|\bet\b|\band\b|&)\s*", c.text) if places[0] < m.start() < after]
    if not cuts:
        return None
    head, tail = c.text[:cuts[-1].start()], c.text[:min(s.pos for s in ports)] + c.text[cuts[-1].end():]
    more = _by_source(Clause(tail, c.opens, c.shuts, c.limits)) if WHERE.search(tail) else None
    return None if more is None else [Clause(head, c.opens, c.shuts, c.limits)] + more


LIMITS = ("seulement", "uniquement", "exclusivement", "exclusively", "nothing", "everyone", "personne", "outside", "exterieur", "external", "externe", "always", "toujours")


@functools.lru_cache(maxsize=512)
def _slip(w):
    """A letter missing or doubled in a word that changes nothing: "comand", "adress". Only long ones, and only that slip:
    a word that says what to do is never guessed."""
    if len(w) < 5 or not w.isalpha():
        return False
    once = re.sub(r"(.)\1", r"\1", w)
    if once in {re.sub(r"(.)\1", r"\1", x) for x in LIMITS}:
        return False  # "seulemment": it limits the rule, so it is asked again, never passed over
    return any(len(x) > 5 and re.sub(r"(.)\1", r"\1", x) == once for x in FILLER)


def left_over(text):
    """The words of a clause that are neither a verb, a service, a port, an address nor a word that changes nothing."""
    rest = ADDRESS.sub(" ", text)
    for p in (KEEP, ELSE, MY_LAN, MY_OWN, EVERYONE, REST, ONLY, NEGATED, NO_LONGER, STANDS, *VERBS, ONLY, EXCEPT, WALL, r"\b(?:serveur|machine|poste|pc) locale?\b|\blocal (?:server|machine|pc)\b", r"(?<=connexions entrantes )par defaut\b|(?<=trafic entrant )par defaut\b|(?<=incoming connections )by default\b|(?<=inbound connections )by default\b|(?<=incoming traffic )by default\b|(?<=inbound traffic )by default\b"):
        rest = re.sub(p, " ", rest)
    if re.search(r"\b(?:n'|ne )", text):  # the other half of the negation just read
        rest = re.sub(r"\b(?:personne|rien)\b", " ", rest)
    web = ["web"] if re.search(r"\bweb\b", rest) and not {80, 443} & {x.port for x in _ports(text)} else []  # "allow web traffic": 80, 443, or both?
    rest = sub.without_names(rest)
    rest = re.sub(r"\bports?\s+(?:tcp |udp )?\d{1,5}(?:\s*/\s*(?:tcp|udp))?", " ", rest)
    out = web
    for w in re.findall(r"[^\s,;?!()\"«»“”]+", rest):
        w = w.strip(".:'’-/")
        if not w or w in FILLER or re.fullmatch(r"\d{1,5}(?:/(?:tcp|udp))?", w) and 0 < int(w.split("/")[0]) < 65536:
            continue
        if all(x in FILLER or not x for x in re.split(r"['’-]", w)):
            continue
        if _slip(w):
            continue
        out.append(w)
    return out


BESIDE = re.compile(r"(?<![\w./:-])(\d{1,5})\s*/\s*((?:tcp|udp)(?:\s*(?:/|,|\+|&|\bet\b|\band\b)\s*(?:tcp|udp)\b(?!\s*(?:ports?\s+)?\d))*)\b")
BOUND = re.compile(r"\bports?\s+(tcp|udp)\s+(\d{1,5})\b(?!\s*(?:,|\+|&|et|and)\s*\d)|\b(tcp|udp)\s+ports?\s+(\d{1,5})\b(?!\s*(?:,|\+|&|et|and)\s*\d)")  # "port udp 8888": of that one only
SPOKEN = re.compile(r"\b(?:tcp|udp)\b(?:\s*(?:/|,|\+|&|\bet\b|\band\b|\bou\b|\bor\b)\s*(?:en |in |over )?(?:tcp|udp)\b)*")


def _protocols(text, found):
    """{port: the protocols the clause gives it}. Written on a number ("51820/udp"), a protocol is that port's alone.
    Spoken, it is said of the ports before it ("53 et 123 en udp"), or after it when it comes first ("udp 53 et 123").
    A service known by its name keeps its own when it does not exist on the one spoken: "SSH et 51820 en udp"."""
    said = {}
    near = {}  # each number with its own protocol right beside it: "tcp 8080 and udp 8080", "tcp 8080 et 9001 en udp"
    numbers = list(re.finditer(r"(?<![\w./:-])\d{1,5}(?![\w:-]|\.\d)", text))
    for m in numbers:
        a, b = re.search(r"\b(tcp|udp) (?:ports? )?$", text[:m.start()]), re.match(r"\s*/\s*(tcp|udp)\b|\s+(?:en |in |over |on )?(tcp|udp)\b(?! (?:ports? )?\d)", text[m.end():])
        if bool(a) != bool(b):
            near.setdefault(int(m[0]), []).append(a[1] if a else b[1] or b[2])
    if len(numbers) > 1 and sum(map(len, near.values())) == len(numbers) and len({k for v in near.values() for k in v}) > 1:
        return near
    for m in BESIDE.finditer(text):
        said.setdefault(int(m.group(1)), []).extend(re.findall(r"tcp|udp", m.group(2)))
    text = BESIDE.sub(lambda m: " " * len(m.group(0)), text)
    if len(found) > 1:
        for m in BOUND.finditer(text):
            said.setdefault(int(m[2] or m[4]), []).append(m[1] or m[3])
        text = BOUND.sub(lambda m: " " * len(m.group(0)), text)
    spoken = [(m.start(), sorted(set(re.findall(r"tcp|udp", m.group(0))))) for m in SPOKEN.finditer(text)]
    if not spoken:
        return said
    where = {s.port: m.start() if s.said_port and (m := re.search(rf"(?<!\d){s.port}(?!\d)", text[s.pos:])) else 0 for s in found}  # "port udp 53": the number, not the word
    at_ = lambda s: s.pos + where[s.port]  # noqa: E731
    first = not any(at_(s) < spoken[0][0] for s in found)
    for i, (at, kinds) in enumerate(spoken):
        a, b = (at, spoken[i + 1][0] if i + 1 < len(spoken) else len(text)) if first else (spoken[i - 1][0] if i else -1, at)
        group = [s for s in found if a <= at_(s) < b and s.port not in said]
        for s in group:
            has = {"tcp": s.entry["Ports"] or [], "udp": s.entry["UDP"] or []} if s.entry and not s.said_port else {}
            known = [k for k in kinds if not has or has[k]]
            if known or len(found) == 1:
                said[s.port] = known or kinds
    return said


# what the usual client of these needs: the rest of the card is discovery (CUPS over UDP) or another protocol (CLDAP)
OPENED = {"ipp": "tcp", "ldap": "tcp", "ipmi": "udp"}
# products closed on all their ports at once: with one left open, they still answer
WHOLE = {"minecraft-bedrock", "vnc", "elasticsearch", "mongodb", "rabbitmq", "jellyfin", "emby", "qdrant", "cassandra", "influxdb", "etcd", "irc", "xmpp", "sip", "stun-turn", "winbox", "unifi", "mssql", "valheim", "teamspeak"}
WEB = {"nginx", "apache", "lighttpd", "litespeed", "iis"}  # a web server: 443, and 80 that sends to it
TOGETHER = {"valheim", "teamspeak"}  # opened on all of them too: the game, or the voice, needs each


def _ports(text, closing=None):
    """The services and ports of one clause, bare numbers included ("sauf 80 et 443"), one for each protocol. A service
    is opened on what it needs, and closed on all it has."""
    closing = bool(re.search(f"{SHUT}|{NEGATED}|{NO_LONGER}", text)) if closing is None else closing
    numbered = [(a, b) for a, b in sub.named(text) if re.search(r"\d", text[a:b])]  # "teamspeak 3 server" is not port 3
    text = ADDRESS.sub(lambda m: " " * len(m.group(0)), text)  # "au LAN 10.1.2.0/24" is not port 10
    found = [s for s in sub.services(text) if s.port]
    known = {s.port for s in found}
    for m in re.finditer(r"(?<![\w./:-])(\d{1,5})(?:\s*/\s*(tcp|udp)\b)?(?![\w:/-]|\.\d)", text):
        n = int(m.group(1))
        if 0 < n < 65536 and n not in known and not any(a <= m.start() < b for a, b in numbered):
            e = sub.by_port(n, m.group(2) or "tcp")
            own = "udp" if e and n not in (e["Ports"] or []) else "tcp"
            found.append(sub.Service(e["ID"] if e else f"port-{n}", n, m.group(2) or own, e, True, m.start()))
            known.add(n)
    said, out = _protocols(text, found), []
    for s in found:
        both = s.entry and not s.own_proto and s.port in (s.entry["Ports"] or []) and s.port in (s.entry["UDP"] or [])
        # nothing said of it: a service that answers on both (DNS) is let in, or refused, on both
        kinds = said.get(s.port) or ([OPENED[s.id]] if both and s.id in OPENED and not closing else [s.proto, "udp" if s.proto == "tcp" else "tcp"] if both else [s.proto])
        has = {"tcp": s.entry["Ports"] or [], "udp": s.entry["UDP"] or []} if s.entry and not s.said_port and not s.own_proto else {"tcp": [], "udp": []}
        if s.id in WEB and not s.said_port and s.port == 80 and s.port not in said:
            each = [(80, "tcp"), (443, "tcp")]
        elif (closing and s.id in WHOLE or s.id in TOGETHER) and any(has.values()):
            each = [(p, k) for k in has for p in has[k] if k in kinds or s.port not in said]
        else:  # "teamspeak udp": its UDP port, not the TCP one in UDP
            each = [(has[k][0] if has[k] and s.port not in has[k] else s.port, k) for k in kinds]
        out += [sub.Service(s.id, p, k, s.entry, s.said_port, s.pos) for p, k in dict.fromkeys(each)]
    return sorted(out, key=lambda s: s.pos)


def _no_port(f):
    """The numbers a message calls ports and that no port has: 0, 65536."""
    named = [m.group(1) for m in re.finditer(r"\bports?\s+(?:tcp |udp )?(\d{1,7})\b", f)] + [m.group(1) for m in BESIDE.finditer(ADDRESS.sub(" ", f))]
    return [n for n in dict.fromkeys(named) if not 0 < int(n) < 65536]


def locks_out(p, ssh=0):
    """Whether these rules cut the user's own way in: everything refused and SSH not in the list, or SSH itself refused
    to everyone."""
    at = p.ssh or ssh or 22
    return p.tool != "windows" and not any(r.allow and r.port == at and r.proto == "tcp" for r in p.rules) and (p.refuse_rest or shuts_ssh(p, at))


def shuts_ssh(p, at):
    return any(not r.allow and not r.source and r.port == at and r.proto == "tcp" for r in p.rules)


def read(question, subject, lang="en"):
    """The Policy a message asks for; Unclear when it asks for one and holds words not understood; None otherwise."""
    from vint.host.wall import EXAMPLE_LAN, Policy, Rule
    f = sub.without_versions(fold(question)).strip()
    f = GREETING.sub(r"\1", f)
    f = re.sub(r"\b(?:only|just|seulement|uniquement|juste) (tcp|udp)(?= (?:on|sur) )|\b(tcp|udp) (?:only|seulement|uniquement)(?= (?:on|sur) )", lambda m: m[1] or m[2], f)  # of that port, not of the machine
    f = re.sub(r"\b(rules?|command) that (?:lets|allows)\b", r"\1 to allow", THIS_BOX.sub(" ", ASSUMED.sub(" ", f)))
    f = TOWARDS.sub(" ", NETWORK_IS.sub(" ", f)).strip()  # "from my home network 10.8.0.0/24" is that address, not an example's
    f = re.sub(r"\b(?:all|any|every|tout|tous|toutes?) (?:the |les |l')?(?:(?:incoming|inbound) )?(access|acces|connections?|connexions?|traffic|trafic)(?: entrante?s?)? (?=(?:to|on|for|a|au|aux|vers|sur|de|en) (?!everything|tout|all\b))", r"\1 ", f)  # of one service, not of the machine
    if not re.search(ONLY, f):  # "only my friends" is a limit, and it stays in the text
        f = PURPOSE.sub(" ", f).strip()
    if _ports(elsewhere := ON_THE_WEB_SERVER.sub(" ", f)):
        f = elsewhere  # "allow ssh on my web server": where, not what
    f = AT_THIS_ADDRESS.sub(" ", f)
    if not re.search(f"{SHUT}|{NEGATED}|{LIMIT}|{ONLY}|{EXCEPT}", f):
        f = TO_THE_WORLD.sub(" from anywhere ", f)
    t, said = tool(f, subject.system)
    named = said or bool(re.search(WALL, f))
    if re.search(LOOKS, f) or re.search(OPINION, f) or re.search(LOGIN, f) or not named and (re.search(BROKEN, f) or re.search(ROUTER, f)):
        return None
    if t != "windows" and TURN_ON.search(f) and re.search(rf"{NEGATED}|{NO_LONGER}|{EXCEPT}|{ME}|\budp\b|\b(?:no|pas de|without|sans|sauf) (?:any )?(?:ssh|sshd|access|acces)\b", SAFELY.sub(" ", f)):
        return Unclear([TURN_ON.search(f)[0]], tool=t)  # "don't enable ufw", "with no ssh": not the usual switch
    if t != "windows" and TURN_ON.search(f):
        told = TURN_ON.sub(" ", f)
        rest = SAFELY.sub(" ", told)
        found, places = _ports(told), ADDRESS.findall(told) + SIX.findall(told)  # what the lost access is about counts too: "without losing access on port 2222"
        ssh = next((s.port for s in found if s.id == "ssh" and s.said_port), 0) or next((s.port for s in found if s.id != "ssh" and s.said_port), 22)
        others = {s.port for s in found if s.id != "ssh"} - {ssh}
        source = re.search(r"\b(?:from|depuis)\s+(?:only )?(?:the |l')?(?:address |adresse |ip )?(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)(?![\d.])", told)
        plain = sub.OWN_PORT.sub(" ", ADDRESS.sub(" ", rest))
        words = left_over(plain)
        if not words and not re.search(VERB, plain) and not others and len(places) == (1 if source else 0):
            p = Policy([Rule(True, ssh, "tcp", source.group(1) if source else "", "SSH")], refuse_rest=True, tool=t, said_tool=said, ssh=ssh)
            again = strict.doubt_turning_on(question, p)
            return Unclear([again], tool=t) if again else p
        if not re.search(VERB, plain):
            return Unclear(words or [x.group(0) for x in ADDRESS.finditer(told)] or [str(p) for p in sorted(others)], tool=t)
    clauses, unknown = [], []
    for c in _clauses(re.sub(IN_PLACE, f" , {STATE} , ", f)):
        if _two(c.text):
            c.loose = True
        apart = [c] if c.loose else _by_source(c)
        clauses += apart or [c]
        unknown += [] if apart else [c.text]
    for i in range(len(clauses) - 1, 0, -1):  # "allow ssh from A and close it for everyone else": A only, and nothing said of the other ports
        a, c = clauses[i - 1], clauses[i]
        if c.shuts and not (c.opens or c.limits) and re.search(ELSE, c.text) and not _ports(c.text) and not ADDRESS.search(c.text) and not re.search(f"{MY_LAN}|{NEGATED}|{EXCEPT}", c.text):
            if a.opens and not a.shuts and _ports(a.text) and re.search(f"{MY_LAN}|{ADDRESS.pattern}", a.text) and not re.search(f"{EXCEPT}|{NEGATED}", a.text):
                unknown += left_over(re.sub(ELSE, " ", c.text))
                a.text += " seulement"
                del clauses[i]
            else:
                unknown.append(c.text)
    asked = [c for c in clauses if c.opens or c.shuts or c.limits]
    if not asked and named and (m := WISH.search(f)) and _ports(f):
        return Unclear([m[0]], tool=t)
    if not asked:
        return None
    all_but = any(c.shuts and re.search(REST, c.text) and re.search(EXCEPT, c.text) for c in asked)
    starts = re.match(rf"(?:(?:salut|bonjour|hello|hi|hey|stp|svp|please|alors|ok|bon|sur|on|sous|windows|linux|debian|ubuntu|only|seulement|n'|ne)[ ,:!]*)*{VERB}", f)
    if not (named or all_but or re.search(HOWTO, f) or starts):
        return None
    if _no_port(f):
        return Unclear([], tool=t, no_port=_no_port(f))
    if not any(_ports(c.text) for c in clauses) and not any(c.shuts and ADDRESS.search(c.text) for c in clauses):
        return None
    # from here on, this is a request for rules: either all of it is understood, or no command is given
    p = Policy(tool=t, said_tool=said)
    unknown += [w for c in clauses for w in left_over(c.text)]
    unknown += [m.group(0) for c in clauses if not c.not_these and (m := re.search(r"\b" + BARE_NO + r" \S+", c.text))]  # "allow https no ssh": refused, or a word too many?
    if re.search(ME, f):
        return Unclear([], True, t)
    unknown += [m[0] for m in re.finditer(SPAN, f)]
    keeps = re.search(KEEP, f)
    unknown += SIX.findall(f) + [m.group(0) for m in RANGE.finditer(ADDRESS.sub(" ", f))]
    excluded = set()
    for c in clauses:
        c.text = c.text.replace(" , but ", " but ").replace(" , mais ", " mais ")  # joined again by _clauses: "nothing but", "everyone but"
        ports = _ports(c.text)
        c.text = re.sub(r"^(?:(?:mais|but|et|and|puis|then|also|aussi|ensuite) )+(?=.*\b)", "", c.text) if c.opens or c.shuts or c.limits else c.text  # the "but" that joins two requests excepts nothing
        if c.loose or _its_own_limit(c.text, ports) or len(ports) > 1 and re.search(ONLY, c.text) and re.search(r"\b(?:et|and) (?:also|aussi)\b", c.text):
            unknown.append(c.text)
            continue
        if not (c.opens or c.shuts or c.limits):
            if c.not_these and ports:
                excluded |= {s.port for s in ports}
                p.untouched += [s for s in ports]
            elif ports or ADDRESS.search(c.text) or SIX.search(c.text) or re.search(f"{MY_LAN}|{ONLY}|{EXCEPT}|{HERE}|{NEGATED}|{OUTSIDE}", c.text):
                unknown.append(c.text)  # "from 10.0.0.5 only: open mysql": of what, it is not said here
            continue
        if re.search(OUTSIDE, c.text) and (c.shuts or c.limits or ADDRESS.search(c.text) or re.search(f"{MY_LAN}|{NEGATED}|{NO_LONGER}|{EXCEPT}", c.text)):
            if c.shuts and ports and not ADDRESS.search(c.text) and not re.search(f"{NEGATED}|{EXCEPT}|{ONLY}", c.text):
                return Unclear([], tool=t, outside=ports)  # "block ssh from outside": the LAN is to stay in, and which one is not said
            unknown.append(c.text)
            continue
        if re.search(r"\b(?:ne |n')|\bni\b|\b(?:neither|nor|none)\b", c.text) and not re.search(f"{NEGATED}|{NO_LONGER}|{ONLY}", c.text):
            unknown.append(c.text)  # half of a negation: the other half was not recognised
            continue
        if re.search(f"{NEGATED}|{NO_LONGER}", c.text) and (m := re.search(ONLY, c.text)) and not re.match(r"n'|ne ", m[0]):
            unknown.append(c.text)  # "no longer allow mysql, only ssh": what is refused, and what is alone?
            continue
        if re.search(f"{NEGATED}|{NO_LONGER}", c.text) and len(re.findall(VERB, re.sub(r"\bkeep(?:ing)?\b", " ", c.text))) > 1 or re.search(AGAIN, c.text) or re.search(r"\b(?:on|sur|access to|acces a|towards)\s+" + ADDRESS.pattern, c.text):
            unknown.append(c.text)  # two verbs and one "no"; "that port"; an address of the machine itself, which no rule here holds
            continue
        if re.search(NO_LONGER, c.text) and not re.search(ONLY, c.text) and c.opens != c.shuts and not c.limits:
            c.opens, c.shuts = c.shuts, c.opens  # "ne plus autoriser le 3306", "ne plus bloquer ssh"
        elif re.search(NEGATED, c.text) and not re.search(ONLY, c.text):
            if c.shuts or c.limits:
                unknown.append(c.text)  # "ne bloque pas ssh": to open, or to leave alone?
                continue
            c.opens, c.shuts = False, True  # "n'autorise pas ssh"
        if c.opens and c.shuts:
            if re.search(r"\b(?:laiss\w+|gard\w+|keep\w*|let)\b", c.text) and len(re.findall(OPEN, c.text)) == 1:
                c.opens = False  # "laisse le 3306 fermé"
            else:
                unknown.append(c.text)
                continue
        only, exc, rest = re.search(ONLY, c.text), re.search(EXCEPT, c.text), re.search(REST, re.sub(EVERYONE, " ", c.text))
        if exc and only and only.start() <= exc.start() < only.end():
            exc = None  # "nothing but", one word of two
        sources, before = [], []  # `before`: the places named ahead of "sauf"
        for m in ADDRESS.finditer(c.text):
            a = m.group(1)
            try:
                net = ipaddress.ip_network(a, strict=False)
            except ValueError:
                unknown.append(a)
                continue
            (before if exc and m.start() < exc.start() else sources).append(str(net) if "/" in a else a)
        if m := re.search(MY_LAN, c.text) or (only and c.opens and not (sources or before) and re.search(AT_HOME, c.text)):
            (before if exc and m.start() < exc.start() else sources).append(EXAMPLE_LAN)
            p.assumed_lan = True
        if not (sources or before) and ports and (c.opens or c.limits) and re.search(f"{HERE}|{LOCALLY}", c.text):
            return Unclear([], tool=t, local=ports, here=bool(re.search(HERE, c.text)))
        # "everyone but 192.0.2.9 to ssh": the address right after the exception stays out, wherever the service is named
        all_but_these = exc and sources and re.search(rf"(?:{EVERYONE})\s*$", c.text[:exc.start()]) and re.match(rf"\s*(?:(?:from|depuis|de|pour|for) )?{ADDRESS.pattern}", c.text[exc.end():])
        if exc and c.limits and not c.opens and not before and re.search(EVERYONE, c.text[:exc.start()]):
            unknown.append(c.text)  # "limit ssh for everyone but 192.0.2.9": is that one let in, or kept out?
            continue
        if exc and (c.opens or c.limits) and not c.shuts and ports and sources and (all(s.pos < exc.start() for s in ports) or all_but_these) and not rest:
            # "ssh pour tout le monde sauf 192.0.2.10", "ssh depuis 10.0.0.0/8 sauf 10.0.0.5": the one named last stays out
            p.rules += [Rule(False, s.port, s.proto, src, s.name(lang)) for s in ports for src in sources]
            p.rules += [Rule(True, s.port, s.proto, src, s.name(lang)) for s in ports for src in before or [""]]
            if before and (only or c.limits):
                p.rules += [Rule(False, s.port, s.proto, "", s.name(lang)) for s in ports]
            continue
        if before or exc and sources and not c.shuts:  # "bloque tout depuis 10.0.0.5 sauf ssh": what is left out, a place or a port? Never let in what follows "but"
            unknown.append(c.text)
            continue
        if re.search(MY_OWN, c.text) and (not sources or re.search(rf"(?:{MY_OWN})\s*(?:,|\+|&|et|and|ou|or)\s|\b(?:et|and|ou|or) (?:(?:from|depuis|de|pour|for) )?(?:{MY_OWN})(?!\s*[(:=]?\s*\d)", c.text)):
            return Unclear([], True, t)
        if (c.limits or only and re.search(r"\b(?:depuis|from)\b", c.text)) and not sources and not (c.limits and rest and exc):
            unknown.append("depuis où" if lang == "fr" else "from where")
            continue
        if c.opens and re.search(r"\bto\s+" + ADDRESS.pattern, c.text):
            unknown.append("to")  # allowed towards that address, or from it?
            continue
        if not ports:
            if rest and c.shuts and not exc and not sources:
                p.refuse_rest = True  # "ferme tout" ... "mais laisse ssh"
            elif c.shuts and sources and not (rest or exc or only):  # "bloque 192.0.2.9": that address, on every port
                if any(_ports(o.text) for o in clauses if o is not c):
                    unknown.append(c.text)  # "on port 22 allow A and deny B": on that port, or on all of them?
                    continue
                p.rules += [Rule(False, 0, "any", src) for src in sources]
            else:
                unknown.append(c.text)
            continue
        if c.shuts and rest:
            if not exc:
                unknown.append(c.text)
                continue
            p.refuse_rest = True
            p.rules += [Rule(True, s.port, s.proto, src, s.name(lang)) for s in ports for src in sources or [""]]
        elif c.shuts and sources and not (exc or only):  # "bloque ssh depuis 192.0.2.9": that address, not the others
            p.rules += [Rule(False, s.port, s.proto, src, s.name(lang)) for s in ports for src in sources]
        elif c.shuts and sources and exc:  # "bloque le 3306 sauf depuis 10.0.0.5", "ssh pour tout le monde sauf 10.0.0.5"
            p.rules += [x for s in ports for x in [Rule(True, s.port, s.proto, src, s.name(lang)) for src in sources] + [Rule(False, s.port, s.proto, "", s.name(lang))]]
        elif c.shuts:
            if exc or only:
                unknown.append(c.text)
                continue
            p.rules += [Rule(False, s.port, s.proto, "", s.name(lang)) for s in ports]
        else:  # opens or limits
            if rest and not only:
                unknown.append(c.text)
                continue
            p.rules += [Rule(True, s.port, s.proto, src, s.name(lang)) for s in ports for src in sources or [""]]
            if sources and (only or c.limits):
                p.rules += [Rule(False, s.port, s.proto, "", s.name(lang)) for s in ports]
            elif only:
                if re.fullmatch(r"just|juste", only[0]) or re.search(r"\b(?:tcp|udp) (?:only|seulement|uniquement)\b", c.text):
                    unknown.append(only[0])  # a small thing asked, or nothing else open? The second changes the whole firewall
                p.refuse_rest = True
            if sources and re.search(r"\b(?:nothing (?:else|more)|rien (?:d'autre|de plus))\b", c.text):
                unknown.append(c.text)  # nothing else for that address, or for everyone?
    for a in p.rules:  # said both ways, or allowed and set aside
        if a.allow and (a.port in excluded or any(not b.allow and (b.port, b.proto, b.source) == (a.port, a.proto, a.source) for b in p.rules)):
            unknown.append(a.name or str(a.port))
    if keeps and p.refuse_rest:
        unknown.append(keeps[0])
    if len({r.source for r in p.rules}) > 6:
        return None
    # nothing named may be missing from the rules: a service or an address passed over is a rule nobody asked for
    if p.rules and not unknown:
        kept = {r.port for r in p.rules} | excluded
        unknown += [s.name(lang) for s in _ports(f) if s.port not in kept and 0 not in kept]
        placed = {r.source for r in p.rules}
        unknown += [a for a in ADDRESS.findall(f) if a not in placed and str(ipaddress.ip_network(a, strict=False)) not in placed]
    unknown = list(dict.fromkeys(w for w in unknown if w))
    if unknown:  # "ouvrir un fichier de 80 Mo" is no firewall request
        about = sub.services(f) and len(unknown) < 4  # "let the role reports read one table of postgres": a service, and nothing of a firewall
        return Unclear(unknown, False, t) if named or all_but or sub.ports(f) or about else None
    if not p.rules:
        return None
    p.untouched = [s for s in p.untouched if s.port not in {r.port for r in p.rules}]
    if words := strict.doubt(question, p):
        several, apart = isinstance(words, strict.Several), isinstance(words, strict.Apart)
        return Unclear([] if several or apart else [words], tool=t, several=words if several else "", apart=words if apart else "")  # a second reader, which passes over nothing, does not find these very rules
    p.ssh = next((r.port for r in p.rules if r.name in ("SSH", "OpenSSH")), 0)
    p.lockout = locks_out(p)
    return p
