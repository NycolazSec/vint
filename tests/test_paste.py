"""A scan has many lines: piped, redirected or pasted, it stays one question (vint/paste.py)."""
import json
import os
import subprocess
import sys
import time

import pytest

from vint import paste

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN = """Nmap scan report for 192.0.2.20
PORT     STATE SERVICE VERSION
22/tcp   open  ssh     OpenSSH 9.6p1

3306/tcp open  mysql   MySQL 8.0.36
6379/tcp open  redis   Redis 7.2.4
"""


def env(cache):
    e = {**os.environ, "XDG_CACHE_HOME": str(cache), "PYTHONPATH": ROOT, "VINT_ENGINES": str(cache) + "/none"}
    e.pop("VINT_WEIGHTS", None)
    return e


def run(cache, *args, **kw):
    return subprocess.run([sys.executable, "-m", "vint", *args], capture_output=True, text=True, env=env(cache), timeout=60, **kw)


def whole(out):
    """The three ports were read, and by one answer only."""
    return all(p in out for p in ("22/tcp", "3306/tcp", "6379/tcp")) and out.count("entries read") + out.count("entrées lues") == 1


def test_a_scan_piped_to_a_question(tmp_path):
    r = run(tmp_path, "What should I fix first?", input=SCAN)
    assert r.returncode == 0 and whole(r.stdout), r.stdout + r.stderr
    d = json.loads(run(tmp_path, "--json", "What should I fix first?", input=SCAN).stdout)
    assert "6379/tcp" in d["answer"] and "3306/tcp" in d["answer"]


def test_a_scan_from_a_file(tmp_path):
    (tmp_path / "scan.txt").write_text(SCAN)
    with open(tmp_path / "scan.txt") as f:
        assert whole(run(tmp_path, "Que corriger en premier ?", stdin=f).stdout)


def test_a_scan_piped_alone(tmp_path):
    assert whole(run(tmp_path, input=SCAN).stdout)


def test_other_lines_are_one_question_each(tmp_path):
    r = run(tmp_path, input="How many hosts fit in a /22?\nHow many hosts fit in a /23?\n")
    assert "1,022" in r.stdout and "510" in r.stdout, r.stdout


def test_nothing_piped_changes_nothing(tmp_path):
    for kw in ({"input": ""}, {"stdin": subprocess.DEVNULL}):
        assert "1,022" in run(tmp_path, "How many hosts fit in a /22?", **kw).stdout


@pytest.mark.skipif(sys.platform == "win32", reason="needs a pseudo-terminal")
@pytest.mark.parametrize("end", ["\n", ""])  # the last line of a paste often comes without its end
def test_a_scan_pasted_into_the_conversation(tmp_path, end):
    import pty
    import select
    pid, fd = pty.fork()
    if pid == 0:
        os.execve(sys.executable, [sys.executable, "-m", "vint"], env(tmp_path))
    out = b""

    def until(words, limit=30):
        nonlocal out
        stop = time.time() + limit
        while time.time() < stop:
            if select.select([fd], [], [], 0.2)[0]:
                try:
                    out += os.read(fd, 65536)
                except OSError:  # the program ended
                    break
            if words in out:
                return True
        return False
    try:
        assert until(b"you> ")
        os.write(fd, (SCAN.rstrip("\n") + end).encode())
        assert until(b"empty line to send")
        os.write(fd, b"\nWhat should I fix first?\n")
        time.sleep(0.4)
        os.write(fd, b"\n")
        assert until(b"no model used")
        text = " ".join(out.decode(errors="replace").split())
        assert text.count("entries read") == 1 and "Redis" in text.split("entries read")[1], text
        out = b""
        os.write(fd, b"How many hosts fit in a /22?\n")  # a single line is sent at once
        assert until(b"1,022", 10)
    finally:
        os.write(fd, b"\x04")
        os.close(fd)
        os.waitpid(pid, 0)


def test_a_line_typed_by_hand_is_sent_at_once(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda *a: "  hello ")
    monkeypatch.setattr(paste, "_ready", lambda wait: False)
    assert paste.ask("> ") == "hello"
