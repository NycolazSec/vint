"""The system a message is about, and the commands to check things on it.

detect() names the system only when the message says it ("sous Windows", "mon Mac", "routeur Cisco") or
shows its output (`ipconfig`, `ip route`, `show ip route`); otherwise it gives None, and the answer gives
the commands for each common system instead of choosing one. A system is never guessed.

command(system, what, **values) gives one command, or None when that system has none for it.
"""
import re

from vint.family import fold

SYSTEMS = ("windows", "linux", "macos", "cisco", "junos", "routeros")
NAMES = {"windows": "Windows", "linux": "Linux", "macos": "macOS", "cisco": "Cisco IOS", "junos": "Junos", "routeros": "RouterOS"}
DESKTOPS = ("windows", "linux", "macos")

SIGNS = {
    "windows": r"\bwindows\b|\bwin ?(?:7|8|10|11)\b|\bipconfig\b|configuration ip de windows|windows ip configuration|carte (?:ethernet|reseau sans fil)|"
               r"(?:ethernet|wireless lan) adapter|\broute print\b|\bpowershell\b|\bcmd\.exe\b|itineraires actifs|active routes:|reply from|reponse de \d|pinging \d|envoi d'une requete 'ping'",
    "linux": r"\blinux\b|\bubuntu\b|\bdebian\b|\bfedora\b|\bcentos\b|\bred ?hat\b|\brhel\b|\barch ?linux\b|\blinux mint\b|\braspbian\b|\braspberry pi\b|\bkali\b|"
             r"(?:^|\n|[$#`])\s*(?:sudo )?ip (?:-[46] )?(?:a|addr|address|r|route)(?: show)?\s*(?:$|\n|`)|\bdefault via\b|\bnmcli\b|\bnetplan\b|\bsystemd-networkd\b|\bdhclient\b|\bproto kernel\b|kernel ip routing table|connect: network is unreachable",
    "macos": r"\bmac ?os\b|\bos ?x\b|\bmacbook\b|\bimac\b|\bmac mini\b|\bmac studio\b|(?:sur|avec) (?:mon|un|le|ce) mac\b|\b(?:my|a|the) mac\b(?! address)|\bnetworksetup\b|routing tables\s+internet:",
    "cisco": r"\bcisco\b|\bshow ip (?:route|interface|int)\b|gateway of last resort|\b(?:gigabit|fast)ethernet ?\d",
    "junos": r"\bjuniper\b|\bjunos\b",
    "routeros": r"\bmikrotik\b|\brouteros\b|/ip (?:address|route) print",
}


def detect(text):
    """The one system the message names or shows, else None."""
    f = fold(text)
    found = [s for s in SYSTEMS if re.search(SIGNS[s], f)]
    return found[0] if len(found) == 1 else None


COMMANDS = {
    "routes": {"windows": "route print", "linux": "ip route", "macos": "netstat -rn", "cisco": "show ip route", "junos": "show route", "routeros": "/ip route print"},
    "addresses": {"windows": "ipconfig /all", "linux": "ip addr", "macos": "ifconfig", "cisco": "show ip interface brief", "junos": "show interfaces terse", "routeros": "/ip address print"},
    "ping": {"windows": "ping {target}", "linux": "ping -c 4 {target}", "macos": "ping -c 4 {target}", "cisco": "ping {target}", "junos": "ping {target} count 4", "routeros": "/ping {target} count=4"},
    "dns": {"windows": "nslookup example.com {server}", "linux": "nslookup example.com {server}", "macos": "nslookup example.com {server}"},  # no server: the system's own
    "dhcp": {"windows": "ipconfig /release puis ipconfig /renew", "linux": "sudo dhclient -v <interface>", "macos": "sudo ipconfig set <interface> DHCP"},
    "neighbours": {"windows": "arp -a", "linux": "ip neigh", "macos": "arp -a", "cisco": "show ip arp", "junos": "show arp", "routeros": "/ip arp print"},
}
EN = {"ipconfig /release puis ipconfig /renew": "ipconfig /release then ipconfig /renew"}


def command(system, what, fr=True, **values):
    c = COMMANDS[what].get(system)
    if c is None:
        return None
    c = c if fr else EN.get(c, c)
    return c.format(**{k: ("" if v is None else v) for k, v in values.items()}).strip()


def per_system(system, what, fr=True, **values):
    """The command for the system named, or for each common one: "`route print` (Windows), `ip route` (Linux)…"."""
    if system is None and what in ("ping", "dns"):
        return f"`{generic(what, **{k: ('' if v is None else v) for k, v in values.items()})}`"  # the same on every usual system
    if system:
        c = command(system, what, fr, **values)
        return f"`{c}`".replace(" puis ", "` puis `").replace(" then ", "` then `") if c else None
    return ", ".join(f"`{command(s, what, fr, **values)}` ({NAMES[s]})".replace(" puis ", "` puis `").replace(" then ", "` then `") for s in DESKTOPS)


def generic(what, **values):
    """A form that works as it is on Windows, Linux and macOS, for a block of checks when the system is unknown."""
    return {"ping": "ping {target}", "dns": "nslookup example.com {server}"}[what].format(**values).strip()


def block(system, what, **values):
    """One line of a block of checks: the system's own form, or the form common to the usual systems."""
    if system is None:
        return generic(what, **values)
    return command(system, what, **values)
