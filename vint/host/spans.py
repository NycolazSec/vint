"""Two firewall requests that vint/host/ask.py has no shape for: a range of ports, and what goes out.

    lines(question, fr)  "allow 8000:8100/tcp from 10.0.0.0/8", "deny out 25", "bloque le port 25 en sortie"

Each request has to fit one of the two sentences below from end to end, once the firewall's name and the polite words are
taken away: a word more, and nothing is written. The range is never guessed to be TCP: ufw itself refuses it unsaid."""
import re

from vint.host import ask, strict
from vint.host import subject as sub

LET = r"(?:open(?:ing)?|allow(?:ing)?|let in|accept|ouvr(?:e|es|ez|ir)|autoris(?:e|es|ez|er))"
STOP = r"(?:clos(?:e|ing)|block(?:ing)?|deny|drop|reject|refuse|ferm(?:e|es|ez|er)|bloqu(?:e|es|ez|er)|interdi(?:s|re)|refus(?:e|es|ez|er))"
PROTO = r"(?:tcp|udp)"
RANGE = re.compile(rf"(?:(?P<let>{LET})|{STOP}) (?:the |les |la plage |the range )?(?:(?P<p1>{PROTO}) )?(?:ports? )?(?:(?P<p2>{PROTO}) )?(?:from |de |du )?(?P<a>\d{{1,5}}) ?(?:-|:|–|to|a|au|through|jusqu'a|jusqu'au) ?(?P<b>\d{{1,5}})"
                   rf"(?:(?: ?/ ?| in | en | over | )(?P<p3>{PROTO})(?: ?(?:/|,|and|et) ?(?P<p4>{PROTO}))?)?(?: (?:from|depuis) (?P<src>{strict.A}))?(?: (?:for|pour) (?P<label>[^,;:!?]+?))?[ .?!]*")
GOING = r"(?:out|outgoing|outbound|sortante?s?|en sortie|vers l'exterieur)"
OUT = re.compile(rf"(?:(?P<let>{LET})|{STOP}) (?:(?:all |any |the |le |les |tout le |toutes les )?(?:traffic |connections? |trafic |connexions? |mails? |courriers? )?{GOING}(?: (?:traffic|connections?|mails?))?(?: (?:to|on|sur|vers))?(?: (?:the|le|les))? (?P<what>[^,;:!?]+?)|(?:the |le |les )?(?P<what2>[^,;:!?]+?) {GOING})[ .?!]*")
LABELS = r"steam|games?|jeux?|mosh|rtp|webrtc|ftp|passive ftp|ftp passif|voip|torrents?|bittorrent|my server|mon serveur|the server|le serveur"
SENSITIVE = {22: "SSH", 23: "Telnet", 445: "SMB", 2375: "Docker", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB"}


def _label(text):
    return text is None or re.fullmatch(LABELS, text) or any(rx.fullmatch(re.sub(r"^(?:my|the|mon|le) ", "", text)) for _, _, rx in sub._patterns())


def read(question, system=""):
    """("range", allow, first, last, [protocols], source, tool) or ("out", allow, [(port, protocol)], tool), or None."""
    f = strict._plain(question)
    tool, _ = ask.tool(ask.fold(question), system)
    if strict._targets(ask.fold(question)):
        return None
    if m := RANGE.fullmatch(f):
        a, b = int(m["a"]), int(m["b"])
        if not 0 < a < b < 65536 or not _label(m["label"]):
            return None
        return "range", bool(m["let"]), a, b, list(dict.fromkeys(p for p in (m["p1"], m["p2"], m["p3"], m["p4"]) if p)), m["src"] or "", tool
    if m := OUT.fullmatch(f):
        what = (m["what"] or m["what2"]).strip()
        named = strict._service(what, 0, not m["let"])
        if not named or named[0] != len(what) or named[2]:
            return None
        return "out", bool(m["let"]), [(s.port, s.proto) for s in ask._ports(named[1], not m["let"])], tool
    return None


def _range(allow, a, b, k, src, tool):
    verb = "allow" if allow else "deny"
    if tool == "firewalld":
        if src:
            return [f"sudo firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"{src}\" port port=\"{a}-{b}\" protocol=\"{k}\" {'accept' if allow else 'drop'}'"]
        return [f"sudo firewall-cmd --permanent --{'add' if allow else 'remove'}-port={a}-{b}/{k}"]
    if tool == "nftables":
        return [f"sudo nft insert rule inet filter input {f'ip saddr {src} ' if src else ''}{k} dport {a}-{b} {'accept' if allow else 'drop'}"]
    if tool == "iptables":
        return [f"sudo iptables -I INPUT -p {k}{f' -s {src}' if src else ''} --dport {a}:{b} -j {'ACCEPT' if allow else 'DROP'}"]
    if tool == "windows":
        return [f"New-NetFirewallRule -DisplayName \"Vint {'allow' if allow else 'block'} {a}-{b}\" -Direction Inbound -Protocol {k.upper()} -LocalPort {a}-{b}{f' -RemoteAddress {src}' if src else ''} -Action {'Allow' if allow else 'Block'}"]
    return [f"sudo ufw {verb if allow else 'prepend deny'} from {src} to any port {a}:{b} proto {k}" if src else f"sudo ufw {verb} {a}:{b}/{k}"]


def _out(allow, port, k, tool):
    if tool == "nftables":
        return f"sudo nft insert rule inet filter output {k} dport {port} {'accept' if allow else 'drop'}"
    if tool == "iptables":
        return f"sudo iptables -I OUTPUT -p {k} --dport {port} -j {'ACCEPT' if allow else 'REJECT'}"
    if tool == "windows":
        return f"New-NetFirewallRule -DisplayName \"Vint {'allow' if allow else 'block'} out {port}\" -Direction Outbound -Protocol {k.upper()} -RemotePort {port} -Action {'Allow' if allow else 'Block'}"
    return f"sudo ufw {'allow' if allow else 'deny'} out {port}/{k}"


LOOK = {"ufw": ["sudo ufw status verbose"], "firewalld": ["sudo firewall-cmd --reload", "sudo firewall-cmd --list-all"], "nftables": ["sudo nft list ruleset"], "windows": ['Get-NetFirewallRule -DisplayName "Vint *" | Select-Object DisplayName, Enabled, Direction, Action']}


def lines(question, fr, system=""):
    """(status, statements, the commands) of a request of this kind, or None."""
    from vint.host.wall import SHOWN
    got = read(question, system)
    if got is None:
        return None
    tool, shell = got[-1], "powershell" if got[-1] == "windows" else "bash"
    code = lambda cmds: f"```{shell}\n" + "\n".join(cmds) + "\n```"  # noqa: E731
    if got[0] == "out":
        _, allow, ports, _ = got
        if tool == "firewalld":
            return None  # what goes out is a policy between zones there, not a rule on a port
        cmds = [_out(allow, p, k, tool) for p, k in ports] + LOOK.get(tool, ["sudo iptables -L OUTPUT -n -v --line-numbers"])
        said = ", ".join(f"{p}/{k}" for p, k in ports)
        title = (f"**{'Autoriser' if allow else 'Bloquer'} ce qui sort vers {said}** ({SHOWN[tool]}) :" if fr else f"**{'Allow' if allow else 'Block'} what goes out to {said}** ({SHOWN[tool]}):")
        notes = [("Cela vise ce que cette machine envoie vers ce port ailleurs ; ce qui arrive chez elle ne change pas." if fr else "This is about what this machine sends to that port elsewhere; what comes in does not change.")]
        if not allow and any(p == 53 for p, _ in ports):
            notes.append("Sans le port 53, les noms ne se résolvent plus : laisse au moins ton serveur DNS." if fr else "Without port 53, names no longer resolve: leave your own DNS server at least.")
        if tool == "iptables":
            notes.append("Refais-le avec `ip6tables` pour l'IPv6 ; ces règles s'effacent au redémarrage sans `iptables-persistent`." if fr else "Do the same with `ip6tables` for IPv6; without `iptables-persistent`, these rules are lost on reboot.")
        return "", [(title, "USER_INPUT"), (code(cmds), "CALCULATED", "vint/host/spans.py"), ("\n".join(f"- {n}" for n in notes), "INFERRED")], cmds
    _, allow, a, b, kinds, src, _ = got
    if not kinds:
        return "clarify", [((f"**En TCP, en UDP, ou les deux ?** Une plage de ports se dit avec son protocole : ufw refuse la règle sans lui, et l'autre moitié resterait fermée sans prévenir." if fr else
                             f"**In TCP, in UDP, or both?** A range of ports is said with its protocol: ufw refuses the rule without it, and the other half would stay closed without a word."), "UNKNOWN"),
                           ((f"La page du programme le dit (les jeux sont le plus souvent en UDP). Redis-moi par exemple « ouvre {a}-{b}/udp »." if fr and allow else f"Redis-moi la phrase avec le protocole, par exemple « ferme {a}-{b}/tcp »." if fr else
                             f"The program's own page says it (games are mostly UDP). Say it again, for instance \"open {a}-{b}/udp\"." if allow else f"Say it again with the protocol, for instance \"close {a}-{b}/tcp\"."), "INFERRED")], []
    cmds = [c for k in kinds for c in _range(allow, a, b, k, src, tool)] + LOOK.get(tool, ["sudo iptables -L INPUT -n -v --line-numbers"])
    who = (f" depuis {src}" if fr else f" from {src}") if src else ""
    title = (f"**{'Ouvrir' if allow else 'Fermer'} les ports {a} à {b} en {' et '.join(k.upper() for k in kinds)}{who}** ({SHOWN[tool]}) :" if fr else f"**{'Open' if allow else 'Close'} ports {a} to {b} in {' and '.join(k.upper() for k in kinds)}{who}** ({SHOWN[tool]}):")
    n = b - a + 1
    notes = [f"Cela fait {n} ports." + (" N'ouvre que ceux que le programme utilise vraiment." if allow else "") if fr else f"That is {n} ports." + (" Open only those the program really uses." if allow else "")]
    inside = [f"{p} ({x})" for p, x in SENSITIVE.items() if a <= p <= b]
    if allow and not src and "tcp" in kinds and inside:
        notes.append(f"**Attention : la plage contient {', '.join(inside[:4])}.** Ouverts à tous, ces ports sont attaqués en quelques minutes." if fr else f"**Careful: the range holds {', '.join(inside[:4])}.** Open to everyone, these are attacked within minutes.")
    if tool == "nftables":
        notes.append("`inet filter input` est la chaîne habituelle : mets les noms de la tienne (`sudo nft list ruleset`)." if fr else "`inet filter input` is the usual chain: put the names of yours (`sudo nft list ruleset`).")
    if tool in ("iptables", "nftables"):
        notes.append("Ces règles s'effacent au redémarrage si tu ne les enregistres pas." if fr else "These rules are lost on reboot unless you save them.")
    return "", [(title, "USER_INPUT"), (code(cmds), "CALCULATED", "vint/host/spans.py"), ("\n".join(f"- {x}" for x in notes), "INFERRED")], cmds
