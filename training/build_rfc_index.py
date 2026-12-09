"""Build vint/data/rfc_index.json.gz from the RFC Editor's official index.

    curl -o corpus/rfc-index.xml https://www.rfc-editor.org/rfc-index.xml
    python training/build_rfc_index.py corpus/rfc-index.xml
"""
import gzip
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vint", "data", "rfc_index.json.gz")


def main():
    ns = {"r": "https://www.rfc-editor.org/rfc-index"}
    out = {}
    for e in ET.parse(sys.argv[1]).getroot().findall("r:rfc-entry", ns):
        num = int(e.findtext("r:doc-id", "", ns)[3:])
        abstract = " ".join(p.text or "" for p in e.findall("r:abstract/r:p", ns))
        out[num] = {
            "title": e.findtext("r:title", "", ns),
            "year": e.findtext("r:date/r:year", "", ns),
            "status": e.findtext("r:current-status", "", ns),
            "obsoleted_by": [d.text[3:] for d in e.findall("r:obsoleted-by/r:doc-id", ns)],
            "obsoletes": [d.text[3:] for d in e.findall("r:obsoletes/r:doc-id", ns)],
            "abstract": re.sub(r"\s+", " ", abstract).strip()[:700],
        }
    with gzip.open(OUT, "wt", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, separators=(",", ":"))
    print(f"{len(out)} RFCs -> {OUT} ({os.path.getsize(OUT) // 1024} KB)")


if __name__ == "__main__":
    main()
