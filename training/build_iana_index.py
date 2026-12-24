"""Build vint/data/iana_ports.json.gz from IANA's official port registry.

    curl -o corpus/service-names-port-numbers.csv \
        https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv
    python training/build_iana_index.py corpus/service-names-port-numbers.csv

The registry lists some services over a range of ports (ircu on 6665-6669):
every port of a named range gets the name. Rows without a service name
(reserved, unassigned) are left out. Tool format 2 reads this file; format 1
keeps the system's /etc/services, which the models trained before it saw.
"""
import csv
import datetime
import gzip
import json
import os
import sys

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vint", "data", "iana_ports.json.gz")


def main():
    ports = {"tcp": {}, "udp": {}}
    ranges, latest = 0, ""
    with open(sys.argv[1], encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            name, num, proto = row["Service Name"].strip(), row["Port Number"].strip(), row["Transport Protocol"].strip()
            latest = max(latest, row.get("Modification Date") or "", row.get("Registration Date") or "")
            if not name or not num or proto not in ports:
                continue
            lo, _, hi = num.partition("-")
            lo, hi = int(lo), int(hi or lo)
            ranges += hi > lo
            for p in range(lo, hi + 1):
                names = ports[proto].setdefault(str(p), [])
                if name not in names:
                    names.append(name)
    out = {"source": "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv",
           "built": datetime.date.today().isoformat(), "latest_change": latest, **ports}
    with gzip.open(OUT, "wt", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, separators=(",", ":"))
    print(f"{len(ports['tcp'])} tcp + {len(ports['udp'])} udp ports ({ranges} named ranges), "
          f"latest change {latest} -> {OUT} ({os.path.getsize(OUT) // 1024} KB)")


if __name__ == "__main__":
    main()
