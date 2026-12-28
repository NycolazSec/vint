"""Firewall rules compiled for one tool, then read back and simulated.

    ask.read(question, subject)  what is asked (vint/host/ask.py): a Policy, or the words that were not understood
    compile(policy)              the commands (ufw, firewalld, nftables, iptables, Windows)
    simulate(tool, text)         reads those commands back into rules, with none of compile's data, and decides on a
                                 packet: (port, proto, source) -> True when it gets in
    proved(policy, text)         every port of the request, a trusted source, a stranger and ports nobody named, tried
                                 on the simulation: what differs from the request (empty: shown to the user)

What a simulation cannot know is said beside the commands: the rules the machine already has, and the default they
rest on. Nothing is run: the commands are text for the user to read and apply."""
import ipaddress
import re
from dataclasses import dataclass, field

SHOWN = {"ufw": "ufw", "firewalld": "firewalld", "nftables": "nftables", "iptables": "iptables", "windows": "PowerShell"}
EXAMPLE_LAN = "192.168.1.0/24"
STRANGER = "203.0.113.77"  # documentation range: never a real client
UNNAMED = (21, 23, 25, 111, 445, 3306, 5432, 6379, 8080, 9200, 33333)  # tried when the rest is to be refused


@dataclass
class Rule:
    allow: bool
    port: int  # 0: every port, for a source refused altogether
    proto: str = "tcp"
    source: str = ""  # an address or a network; "" for anyone
    name: str = ""


@dataclass
class Policy:
    rules: list = field(default_factory=list)
    refuse_rest: bool = False
    assumed_lan: bool = False
    tool: str = "ufw"
    said_tool: bool = False
    lockout: bool = False  # the rest is refused and SSH is not in the list
    untouched: list = field(default_factory=list)  # services the user set aside: "mais pas ssh"
    ssh: int = 0  # the port SSH has in these rules


# ------------------------------------------------------------------ the commands
def compile(p):  # noqa: A001 (what it does)
    return "\n".join(COMPILERS[p.tool](p))


def _in_order(rules):
    """What refuses one address first: the rules are read from the top."""
    return [r for r in rules if not r.allow and r.source] + [r for r in rules if r.allow or not r.source]


def _ufw(p):
    out = ["sudo ufw default deny incoming"] if p.refuse_rest else []
    limited = {(r.port, r.proto) for r in p.rules if r.allow and r.source}
    for r in p.rules:
        if not r.allow and not r.source and (r.port, r.proto) in limited:
            # never "deny" here: ufw would put it in the place of an older "allow", ahead of the line that lets the
            # source in, and cut it off. Without its "allow", the port is refused by default.
            out.append(f"sudo ufw delete allow {r.port}/{r.proto}")
        elif not r.port:
            out.append(f"sudo ufw prepend deny from {r.source}")
        elif r.source:
            out.append(f"sudo ufw {'allow' if r.allow else 'prepend deny'} from {r.source} to any port {r.port} proto {r.proto}")
        else:
            out.append(f"sudo ufw {'allow' if r.allow else 'deny'} {r.port}/{r.proto}")
    return out + (["sudo ufw enable"] if p.refuse_rest else []) + ["sudo ufw status verbose"]


# firewalld opens a service by its name as well as by its port, and a fresh zone holds "ssh" (names: config/services)
FIREWALLD = {22: "ssh", 80: "http", 443: "https", 9090: "cockpit", 21: "ftp", 23: "telnet", 25: "smtp", 3000: "grafana", 3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc-server", 6379: "redis", 9200: "elasticsearch", 27017: "mongodb"}
FRESH = {"ssh": 22, "cockpit": 9090}
FIREWALLD_TOO = {(53, "tcp"): "dns", (53, "udp"): "dns", (110, "tcp"): "pop3", (143, "tcp"): "imap", (389, "tcp"): "ldap", (445, "tcp"): "samba", (587, "tcp"): "smtp-submission", (636, "tcp"): "ldaps", (993, "tcp"): "imaps", (995, "tcp"): "pop3s",
                 (123, "udp"): "ntp", (161, "udp"): "snmp", (1194, "udp"): "openvpn", (51820, "udp"): "wireguard", (2049, "tcp"): "nfs", (1883, "tcp"): "mqtt"}


def _firewalld(p):
    out = ["sudo firewall-cmd --permanent --set-target=DROP"] if p.refuse_rest else []
    # what a zone allows by default and the request does not
    if p.refuse_rest:
        out += [f"sudo firewall-cmd --permanent --remove-service={s}" for s, port in FRESH.items() if not any(r.allow and not r.source and r.port == port for r in p.rules)]
    for r in p.rules:
        if not r.port:
            out.append(f"sudo firewall-cmd --permanent --add-rich-rule='rule family=\"ipv{ipaddress.ip_network(r.source, strict=False).version}\" source address=\"{r.source}\" drop'")
        elif r.source:
            out.append(f"sudo firewall-cmd --permanent --add-rich-rule='rule family=\"ipv{ipaddress.ip_network(r.source, strict=False).version}\" source address=\"{r.source}\" port port=\"{r.port}\" protocol=\"{r.proto}\" {'accept' if r.allow else 'drop'}'")
        elif r.allow:
            out.append(f"sudo firewall-cmd --permanent --add-port={r.port}/{r.proto}")
        else:
            out.append(f"sudo firewall-cmd --permanent --remove-port={r.port}/{r.proto}")
            name = FIREWALLD.get(r.port) if r.proto == "tcp" else None
            if (name := name or FIREWALLD_TOO.get((r.port, r.proto))) and not p.refuse_rest and (line := f"sudo firewall-cmd --permanent --remove-service={name}") not in out:
                out.append(line)
    return out + ["sudo firewall-cmd --reload", "sudo firewall-cmd --list-all"]


def _nftables(p):
    if not p.refuse_rest and all(r.allow for r in p.rules):  # to let a port in, the chain that refuses it has to say so
        return [f"sudo nft insert rule inet filter input {_nft(r)}" for r in p.rules] + ["sudo nft list ruleset"]
    out = ["sudo nft add table inet vint", "sudo nft add chain inet vint input '{ type filter hook input priority 0; policy accept; }'"]
    # in front of what an earlier request left in this chain, the last one put in first, as for iptables
    lines = ["iif lo accept", "ct state established,related accept"] + (["meta l4proto '{ icmp, ipv6-icmp }' accept"] if p.refuse_rest else []) + [_nft(r) for r in _in_order(p.rules)]
    out += [f"sudo nft insert rule inet vint input {x}" for x in reversed(lines)]
    if p.refuse_rest:  # last: until this line, nothing is cut
        out.append("sudo nft add chain inet vint input '{ policy drop; }'")
    return out + ["sudo nft list table inet vint"]


def _nft(r):
    src = f"ip{'6' if ':' in r.source else ''} saddr {r.source} " if r.source else ""
    if not r.port:
        return f"{src}drop"
    return f"{src}{r.proto} dport {r.port} {'accept' if r.allow else 'drop'}"


def _iptables(p):
    lines = [f"-s {r.source} -j DROP" if not r.port else f"-p {r.proto}{f' -s {r.source}' if r.source else ''} --dport {r.port} -j {'ACCEPT' if r.allow else 'DROP'}" for r in _in_order(p.rules)]
    if p.refuse_rest:
        out = ["sudo iptables -A INPUT -i lo -j ACCEPT", "sudo iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"]
        out += [f"sudo iptables -A INPUT {x}" for x in lines] + ["sudo iptables -P INPUT DROP"]
    else:  # in front of the rules already there, the last one put in first: read from the top, they are in the right order
        out = [f"sudo iptables -I INPUT {x}" for x in reversed(lines)]
    return out + ["sudo iptables -L INPUT -n -v --line-numbers"]


def _windows(p):
    # Windows refuses what no rule allows, and a blocking rule wins over every other one: "only from X" turns the
    # wider rules off and allows X, it never blocks the rest
    out = ["Set-NetFirewallProfile -All -DefaultInboundAction Block"] if p.refuse_rest else []
    limited = {(r.port, r.proto) for r in p.rules if r.allow and r.source}
    for r in p.rules:
        if not r.allow and not r.source and (r.port, r.proto) in limited:
            out.insert(0, f"Get-NetFirewallPortFilter -Protocol {r.proto.upper()} | Where-Object LocalPort -eq {r.port} | Get-NetFirewallRule | Where-Object {{ $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' }} | Disable-NetFirewallRule")
            continue
        if not r.port:
            out.append(f"New-NetFirewallRule -DisplayName \"Vint block {r.source}\" -Direction Inbound -RemoteAddress {r.source} -Action Block")
            continue
        out.append(f"New-NetFirewallRule -DisplayName \"Vint {'allow' if r.allow else 'block'} {r.port}\" -Direction Inbound -Protocol {r.proto.upper()} -LocalPort {r.port}" + (f" -RemoteAddress {r.source}" if r.source else "") + f" -Action {'Allow' if r.allow else 'Block'}")
    if not any(r.port for r in p.rules):
        return out + ['Get-NetFirewallRule -DisplayName "Vint *" | Select-Object DisplayName, Enabled, Direction, Action']
    return out + [f"Get-NetFirewallPortFilter | Where-Object LocalPort -in {','.join(str(x) for x in sorted({r.port for r in p.rules if r.port}))} | Get-NetFirewallRule | Select-Object DisplayName, Enabled, Direction, Action"]


COMPILERS = {"ufw": _ufw, "firewalld": _firewalld, "nftables": _nftables, "iptables": _iptables, "windows": _windows}


# ------------------------------------------------------------------ the simulation
def _in(source, net):
    return not net or ipaddress.ip_address(source) in ipaddress.ip_network(net, strict=False)


def simulate(tool, text):
    """The commands read back: a function (port, proto, source) -> True (gets in), False (refused), None (no rule
    says: what the machine did before)."""
    rules, default, off = [], None, set()
    windows = tool == "windows"
    fresh = {p: True for p in FRESH.values()} if tool == "firewalld" else {}  # what a new zone already lets in
    for line in text.splitlines():
        if tool == "ufw":
            if m := re.search(r"ufw default (deny|allow) incoming", line):
                default = m.group(1) == "allow"
            elif m := re.search(r"ufw (prepend )?(allow|deny) from (\S+) to any port (\d+) proto (\w+)", line):
                rules.insert(0 if m[1] else len(rules), (m[2] == "allow", int(m[4]), m[5], m[3]))
            elif m := re.search(r"ufw prepend deny from (\S+)$", line):
                rules.insert(0, (False, 0, "any", m[1]))
            elif m := re.search(r"ufw delete allow (\d+)/(\w+)", line):  # nothing allows it any more: refused by default
                rules.append((False, int(m[1]), m[2], ""))
            elif m := re.search(r"ufw (allow|deny) (\d+)/(\w+)", line):
                rules.append((m[1] == "allow", int(m[2]), m[3], ""))
        elif tool == "firewalld":
            if "--set-target=DROP" in line:
                default = False
            elif m := re.search(r"--remove-service=(\S+)", line):
                fresh.pop(next((k for k, v in FIREWALLD.items() if v == m[1]), None), None)
            elif m := re.search(r"--add-port=(\d+)/(\w+)", line):
                rules.append((True, int(m[1]), m[2], ""))
            elif m := re.search(r"--remove-port=(\d+)/(\w+)", line):  # a zone refuses what it does not list
                rules.append((False, int(m[1]), m[2], ""))
            elif m := re.search(r'source address="(\S+)" drop', line):
                rules.append((False, 0, "any", m[1]))
            elif m := re.search(r'source address="(\S+)" port port="(\d+)" protocol="(\w+)" (accept|drop)', line):
                rules.append((m[4] == "accept", int(m[2]), m[3], m[1]))
        elif tool == "nftables":
            if m := re.search(r"policy (drop|accept);", line):
                default = False if m[1] == "drop" else default
            elif m := re.search(r"input ip6? saddr (\S+) drop$", line):
                rules.insert(0 if " insert rule " in line else len(rules), (False, 0, "any", m[1]))
            elif m := re.search(r"input (?:ip6? saddr (\S+) )?(tcp|udp) dport (\d+) (accept|drop)", line):
                rules.insert(0 if " insert rule " in line else len(rules), (m[4] == "accept", int(m[3]), m[2], m[1] or ""))
        elif tool == "iptables":
            if m := re.search(r"-P INPUT (DROP|ACCEPT)", line):
                default = m[1] == "ACCEPT"
            elif m := re.search(r"-([AI]) INPUT -s (\S+) -j DROP", line):
                rules.insert(0 if m[1] == "I" else len(rules), (False, 0, "any", m[2]))
            elif m := re.search(r"-([AI]) INPUT -p (\w+)(?: -s (\S+))? --dport (\d+) -j (ACCEPT|DROP)", line):
                rules.insert(0 if m[1] == "I" else len(rules), (m[5] == "ACCEPT", int(m[4]), m[2], m[3] or ""))
        elif windows:
            if "-DefaultInboundAction Block" in line:
                default = False
            elif m := re.search(r"-Protocol (\w+) \| Where-Object LocalPort -eq (\d+) .*Disable-NetFirewallRule", line):
                off.add((int(m[2]), m[1].lower()))
            elif m := re.search(r"-Direction Inbound -RemoteAddress (\S+) -Action Block", line):
                rules.append((False, 0, "any", m[1]))
            elif m := re.search(r"-Protocol (\w+) -LocalPort (\d+)(?: -RemoteAddress (\S+))? -Action (Allow|Block)", line):
                rules.append((m[4] == "Allow", int(m[2]), m[1].lower(), m[3] or ""))

    def decide(port, proto, source):
        hits = [(r[0], r[3]) for r in rules if (r[1] == port and r[2] == proto or not r[1]) and _in(source, r[3])]
        if tool == "firewalld":  # a rich rule that drops comes before every opening of the zone
            if any(not ok and src for ok, src in hits):
                return False
            if any(ok for ok, _ in hits) or proto == "tcp" and fresh.get(port):
                return True
            return False if hits else default
        if windows:  # a rule that blocks wins; with none that allows, the default refuses
            if hits:
                return all(ok for ok, _ in hits)
            return False if (port, proto) in off else default
        return hits[0][0] if hits else default
    return decide


def wanted(p, port, proto, source):
    """What the request says of a packet, read from the policy itself; None: it says nothing of it."""
    same = [r for r in p.rules if r.port == port and r.proto == proto or not r.port]
    if any(not r.allow and r.source and _in(source, r.source) for r in same):
        return False
    if any(r.allow and _in(source, r.source) for r in same):
        return True
    if any(not r.allow and not r.source for r in same):
        return False
    return False if p.refuse_rest else None


def proved(p, text):
    """What the simulation does differently from the request: [] when the commands do what is asked."""
    decide, before, wrong = simulate(p.tool, text), simulate(p.tool, ""), []
    sources = {STRANGER} | {str(next(iter(ipaddress.ip_network(r.source, strict=False).hosts()), ipaddress.ip_network(r.source, strict=False).network_address)) for r in p.rules if r.source}
    tried = {(r.port, r.proto) for r in p.rules if r.port} | ({(x, "tcp") for x in (22, 443, 3306)} if any(not r.port for r in p.rules) else set()) | ({(x, "tcp") for x in UNNAMED} if p.refuse_rest else set())
    for port, proto in sorted(tried):
        for src in sorted(sources):
            want = wanted(p, port, proto, src)  # what the request says nothing of has to stay as it was
            if decide(port, proto, src) != (before(port, proto, src) if want is None else want):
                wrong.append((port, proto, src))
    return wrong, len(tried) * len(sources)
