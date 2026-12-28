"""Two firewall requests that vint/host/ask.py has no shape for: a range of ports, and what goes out.

    lines(question, fr)  "allow 8000:8100/tcp from 10.0.0.0/8", "deny out 25", "bloque le port 25 en sortie"

Each request has to fit one of the two sentences below from end to end, once the firewall's name and the polite words are
taken away: a word more, and nothing is written. Unlike strict.py, nothing else is passed over: "to my NAS" changes what a
rule on outgoing traffic is, "so my friends can join" says that it is the wrong direction, "permanently" asks for more than
one command. The range is never guessed to be TCP: ufw itself refuses it unsaid."""
import ipaddress
import re

from vint.host import ask, strict
from vint.host import subject as sub

TOOL = r"(?:ufw|iptables|nftables|nft|firewalld|firewall-cmd|(?:the )?windows (?:defender )?firewall|(?:le )?pare-feu (?:de )?windows|windows)"
POLITE = re.compile(r"^(?:please|can you|could you|i want to|i need to|how (?:do|can) i|how to|comment|je veux|je voudrais|il faut|peux-tu|s'il te plait|stp|svp)[ ,]+")

LET = r"(?:open(?:ing)?|allow(?:ing)?|let in|accept|ouvr(?:e|es|ez|ir)|autoris(?:e|es|ez|er))"
STOP = r"(?:clos(?:e|ing)|block(?:ing)?|deny|drop|reject|refuse|ferm(?:e|es|ez|er)|bloqu(?:e|es|ez|er)|interdi(?:s|re)|refus(?:e|es|ez|er))"
PROTO = r"(?:tcp|udp)"
RANGE = re.compile(rf"(?:(?P<let>{LET})|{STOP}) (?:the |les |la plage |the range )?(?:(?P<p1>{PROTO}) )?(?:ports? )?(?:(?P<p2>{PROTO}) )?(?:from |de |du )?(?P<a>\d{{1,5}}) ?(?:-|:|–|to|a|au|through|jusqu'a|jusqu'au) ?(?P<b>\d{{1,5}})"
                   rf"(?:(?: ?/ ?| in | en | over | )(?P<p3>{PROTO})(?: ?(?:/|,|and|et) ?(?P<p4>{PROTO}))?)?(?: (?:from|depuis) (?P<src>{strict.A}))?(?: (?:for|pour) (?P<label>[^,;:!?]+?))?[ .?!]*")
GOING = r"(?:out|outgoing|outbound|sortante?s?|en sortie|vers l'exterieur)"
OUT = re.compile(rf"(?:(?P<let>{LET})|{STOP}) (?:(?:all |any |the |le |les |tout le |toutes les )?(?:traffic |connections? |trafic |connexions? |mails? |courriers? )?{GOING}(?: (?:traffic|connections?|mails?))?(?: (?:to|on|sur|vers))?(?: (?:the|le|les))? (?P<what>[^,;:!?]+?)|(?:the |le |les )?(?P<what2>[^,;:!?]+?) {GOING})[ .?!]*")
LABELS = r"steam|games?|jeux?|mosh|rtp|webrtc|ftp|passive ftp|ftp passif|voip|torrents?|bittorrent|my server|mon serveur|the server|le serveur"
SENSITIVE = {22: "SSH", 23: "Telnet", 445: "SMB", 2375: "Docker", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB"}


def _alone(question):
    """The request without its firewall's name and its polite words, and nothing else taken away."""
    f = re.sub(r"\s+", " ", ask.fold(question).replace("’", "'")).strip()
    f = re.sub(rf"^{TOOL}[ :,]+(?:rule to |regle pour )?", "", f)
    f = re.sub(rf"[ ,]+(?:with|using|in|on|avec|sur|sous|dans) {TOOL}(?=[ .?!]*$)", "", f)
    f = re.sub(r"[ ,]+(?:please|thanks|stp|svp|merci)(?=[ .?!]*$)", "", f)
    while (g := POLITE.sub("", f)) != f:
        f = g
    return re.sub(rf"^{TOOL}[ :,]+", "", f)


def _source(text):
    """The address or network a range is for: "" for everyone, None when it is no address at all."""
    if not text:
        return ""
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    return None if net.version == 6 else "" if net.prefixlen == 0 else text


def _verdict(f, allow):
    """What the request says to do with what is refused: a silent drop and a refusal that is told are not the same."""
    return "" if allow else "drop" if re.match(r"(?:drop|deny)", f) else "reject" if re.match(r"(?:reject|refus)", f) else ""


def _label(text):
    return text is None or re.fullmatch(LABELS, text) or any(rx.fullmatch(re.sub(r"^(?:my|the|mon|le) ", "", text)) for _, _, rx in sub._patterns())


def read(question, system=""):
    """("range", allow, first, last, [protocols], source, tool) or ("out", allow, [(port, protocol)], tool), or None."""
    f = _alone(question)
    tool, _ = ask.tool(ask.fold(question), system)
    if strict._targets(ask.fold(question)):
        return None
    if m := RANGE.fullmatch(f):
        a, b, src = int(m["a"]), int(m["b"]), _source(m["src"])
        before, after = {p for p in (m["p1"], m["p2"]) if p}, {p for p in (m["p3"], m["p4"]) if p}
        if not 0 < a < b < 65536 or not _label(m["label"]) or src is None or before and after and before != after:
            return None
        return "range", bool(m["let"]), a, b, sorted(before | after), src, _verdict(f, m["let"]), tool
    if m := OUT.fullmatch(f):
        what = (m["what"] or m["what2"]).strip()
        named = strict._service(what, 0, not m["let"])
        if not named or named[0] != len(what) or named[2]:
            return None
        ports = [(s.port, s.proto) for s in ask._ports(named[1], not m["let"])]
        if not ports or any(not 0 < p < 65536 for p, _ in ports):
            return None
        return "out", bool(m["let"]), ports, _verdict(f, m["let"]), tool
    return None


def _range(allow, a, b, k, src, how, tool):
    if tool == "firewalld":
        if src or how == "reject":
            return [f"sudo firewall-cmd --permanent --add-rich-rule='rule{f' family={chr(34)}ipv4{chr(34)} source address={chr(34)}{src}{chr(34)}' if src else ''} port port=\"{a}-{b}\" protocol=\"{k}\" {'accept' if allow else how or 'drop'}'"]
        return [f"sudo firewall-cmd --permanent --{'add' if allow else 'remove'}-port={a}-{b}/{k}"]
    if tool == "nftables":
        return [f"sudo nft insert rule inet filter input {f'ip saddr {src} ' if src else ''}{k} dport {a}-{b} {'accept' if allow else how or 'drop'}"]
    if tool == "iptables":
        return [f"sudo iptables -I INPUT -p {k}{f' -s {src}' if src else ''} --dport {a}:{b} -j {'ACCEPT' if allow else (how or 'drop').upper()}"]
    if tool == "windows":
        return [f"New-NetFirewallRule -DisplayName \"Vint {'allow' if allow else 'block'} {a}-{b}\" -Direction Inbound -Protocol {k.upper()} -LocalPort {a}-{b}{f' -RemoteAddress {src}' if src else ''} -Action {'Allow' if allow else 'Block'}"]
    verb = "allow" if allow else "prepend reject" if how == "reject" else "prepend deny"
    return [f"sudo ufw {verb} from {src} to any port {a}:{b} proto {k}" if src else f"sudo ufw {verb} {a}:{b}/{k}"]


def _out(allow, port, k, how, tool):
    if tool == "nftables":
        return f"sudo nft insert rule inet filter output {k} dport {port} {'accept' if allow else how or 'reject'}"
    if tool == "iptables":
        return f"sudo iptables -I OUTPUT -p {k} --dport {port} -j {'ACCEPT' if allow else (how or 'reject').upper()}"
    if tool == "windows":
        return f"New-NetFirewallRule -DisplayName \"Vint {'allow' if allow else 'block'} out {port}\" -Direction Outbound -Protocol {k.upper()} -RemotePort {port} -Action {'Allow' if allow else 'Block'}"
    return f"sudo ufw {'allow' if allow else 'reject' if how == 'reject' else 'deny'} out {port}/{k}"


LOOK = {"ufw": ["sudo ufw status verbose"], "firewalld": ["sudo firewall-cmd --reload", "sudo firewall-cmd --list-all"], "nftables": ["sudo nft list ruleset"], "windows": ['Get-NetFirewallRule -DisplayName "Vint *" | Select-Object DisplayName, Enabled, Direction, Action']}


def _kept(tool, chain, fr):
    """What a rule needs beyond the command: where it goes, and what is left of it after a reboot."""
    if tool == "windows":
        return ["PowerShell doit être ouvert en administrateur. Une règle qui bloque l'emporte sur celles qui autorisent." if fr else "PowerShell has to be opened as administrator. A rule that blocks wins over those that allow."]
    out = [f"`inet filter {chain}` est la chaîne habituelle : mets les noms de la tienne (`sudo nft list ruleset`)." if fr else f"`inet filter {chain}` is the usual chain: put the names of yours (`sudo nft list ruleset`)."] if tool == "nftables" else []
    return out + (["Ces règles s'effacent au redémarrage si tu ne les enregistres pas." if fr else "These rules are lost on reboot unless you save them."] if tool in ("iptables", "nftables") else [])


def lines(question, fr, system=""):
    """(status, statements, the commands) of a request of this kind, or None."""
    from vint.host.wall import SHOWN
    got = read(question, system)
    if got is None:
        return None
    tool, shell = got[-1], "powershell" if got[-1] == "windows" else "bash"
    code = lambda cmds: f"```{shell}\n" + "\n".join(cmds) + "\n```"  # noqa: E731
    if got[0] == "out":
        _, allow, ports, how, _ = got
        if tool == "firewalld":
            return None  # what goes out is a policy between zones there, not a rule on a port
        cmds = [_out(allow, p, k, how, tool) for p, k in ports] + LOOK.get(tool, ["sudo iptables -L OUTPUT -n -v --line-numbers"])
        said = ", ".join(f"{p}/{k}" for p, k in ports)
        title = (f"**{'Autoriser' if allow else 'Bloquer'} ce qui sort vers {said}** ({SHOWN[tool]}) :" if fr else f"**{'Allow' if allow else 'Block'} what goes out to {said}** ({SHOWN[tool]}):")
        notes = [("Cela vise ce que cette machine envoie vers ce port ailleurs ; ce qui arrive chez elle ne change pas." if fr else "This is about what this machine sends to that port elsewhere; what comes in does not change.")]
        if not allow and any(p == 53 for p, _ in ports):
            notes.append("Sans le port 53, les noms ne se résolvent plus : laisse au moins ton serveur DNS." if fr else "Without port 53, names no longer resolve: leave your own DNS server at least.")
        if tool == "iptables":
            notes.append("Refais-le avec `ip6tables` pour l'IPv6." if fr else "Do the same with `ip6tables` for IPv6.")
        notes += _kept(tool, "output", fr)
        return "", [(title, "USER_INPUT"), (code(cmds), "CALCULATED", "vint/host/spans.py"), ("\n".join(f"- {n}" for n in notes), "INFERRED")], cmds
    _, allow, a, b, kinds, src, how, _ = got
    if not kinds:
        return "clarify", [((f"**En TCP, en UDP, ou les deux ?** Une plage de ports se dit avec son protocole : ufw refuse la règle sans lui, et l'autre moitié resterait fermée sans prévenir." if fr else
                             f"**In TCP, in UDP, or both?** A range of ports is said with its protocol: ufw refuses the rule without it, and the other half would stay closed without a word."), "UNKNOWN"),
                           ((f"La page du programme le dit (les jeux sont le plus souvent en UDP). Redis-moi par exemple « ouvre {a}-{b}/udp »." if fr and allow else f"Redis-moi la phrase avec le protocole, par exemple « ferme {a}-{b}/tcp »." if fr else
                             f"The program's own page says it (games are mostly UDP). Say it again, for instance \"open {a}-{b}/udp\"." if allow else f"Say it again with the protocol, for instance \"close {a}-{b}/tcp\"."), "INFERRED")], []
    cmds = [c for k in kinds for c in _range(allow, a, b, k, src, how, tool)] + LOOK.get(tool, ["sudo iptables -L INPUT -n -v --line-numbers"])
    who = (f" depuis {src}" if fr else f" from {src}") if src else ""
    title = (f"**{'Ouvrir' if allow else 'Fermer'} les ports {a} à {b} en {' et '.join(k.upper() for k in kinds)}{who}** ({SHOWN[tool]}) :" if fr else f"**{'Open' if allow else 'Close'} ports {a} to {b} in {' and '.join(k.upper() for k in kinds)}{who}** ({SHOWN[tool]}):")
    n = b - a + 1
    notes = [f"Cela fait {n} ports." + (" N'ouvre que ceux que le programme utilise vraiment." if allow else "") if fr else f"That is {n} ports." + (" Open only those the program really uses." if allow else "")]
    inside = [f"{p} ({x})" for p, x in SENSITIVE.items() if a <= p <= b]
    if allow and not src and "tcp" in kinds and inside:
        notes.append(f"**Attention : la plage contient {', '.join(inside[:4])}.** Ouverts à tous, ces ports sont attaqués en quelques minutes." if fr else f"**Careful: the range holds {', '.join(inside[:4])}.** Open to everyone, these are attacked within minutes.")
    if not allow and tool == "firewalld" and not src and how != "reject":
        notes.append("firewalld refuse ce que la zone n'autorise pas : si un service de la liste utilise un de ces ports, enlève-le aussi." if fr else "firewalld refuses what the zone does not allow: if a service of the list uses one of these ports, remove it too.")
    if tool == "iptables":
        notes.append("Refais-le avec `ip6tables` pour l'IPv6." if fr and not src else "Do the same with `ip6tables` for IPv6." if not src else "")
    notes = [x for x in notes + _kept(tool, "input", fr) if x]
    cut = [x for p, x in ((22, "SSH (22)"), (3389, "RDP (3389)")) if a <= p <= b] if not allow and "tcp" in kinds else []
    if cut:
        title = ((f"**Attention : cette plage contient {' et '.join(cut)}.** Si tu passes par là pour administrer la machine, tu te coupes l'accès : autorise d'abord ton adresse, ou garde une console." if fr else
                  f"**Careful: this range holds {' and '.join(cut)}.** If that is how you manage the machine, you cut yourself off: allow your own address first, or keep a console at hand.") + "\n\n" + title)
    return "", [(title, "USER_INPUT"), (code(cmds), "CALCULATED", "vint/host/spans.py"), ("\n".join(f"- {x}" for x in notes), "INFERRED")], cmds
