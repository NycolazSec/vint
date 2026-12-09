"""Clean the RFC text files into one training file.

Removes what repeats on every page (the footer "Author  [Page 12]", the
header "RFC 793   Transmission Control Protocol   September 1981", form
feeds), trailing spaces and long runs of blank lines. Packet diagrams and
tables are kept: they are part of what the model must learn to read.
Each RFC ends with an end-of-document marker the tokenizer knows.
"""
import re
import sys
from pathlib import Path

RFC_DIR = Path(sys.argv[1])
OUT = Path(sys.argv[2])

footer = re.compile(r"^.{0,80}\[Page \d+\]\s*$")
header = re.compile(r"^(RFC|Internet-Draft|INTERNET-DRAFT)\s+\d*.{0,70}(19|20)\d\d\s*$")
blank_runs = re.compile(r"\n{3,}")


def num(p: Path) -> int:
    return int(re.sub(r"\D", "", p.stem) or 0)


def clean(text: str) -> str:
    lines = []
    for line in text.replace("\r", "").split("\n"):
        line = line.replace("\f", "").rstrip()
        if footer.match(line) or header.match(line):
            continue
        lines.append(line)
    out = "\n".join(lines)
    return blank_runs.sub("\n\n", out).strip()


def main() -> None:
    files = sorted(RFC_DIR.glob("rfc*.txt"), key=num)
    total = 0
    with OUT.open("w", encoding="utf-8") as w:
        for p in files:
            raw = p.read_bytes().decode("utf-8", errors="replace")
            text = clean(raw)
            if len(text) < 500:  # "not issued" placeholders
                continue
            w.write(text)
            w.write("\n<|endoftext|>\n")
            total += len(text)
    print(f"{len(files)} files, {total/1e6:.1f} M characters -> {OUT}")


if __name__ == "__main__":
    main()
