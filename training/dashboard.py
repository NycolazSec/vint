"""Local web dashboard for the training: progress, loss curve, samples.

Listens on 127.0.0.1 only: nobody else on the network can open it.

    .venv/bin/python training/dashboard.py      # then open http://127.0.0.1:8765
    .venv/bin/python training/dashboard.py --pre pre --sft sft   # an older pair of runs
"""
import argparse
import json
import math
import os
import re
import subprocess
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNS = os.path.join(HERE, "runs")
PORT = 8765
# the runs shown: the pretraining and the fine-tuning that follows it
NAMES = {"pre": "big", "sft": "big-sft"}
# share of the whole job's time each phase takes (pretraining is ~10 h, fine-tuning < 1 h)
WEIGHT = {"pre": 0.95, "sft": 0.05}
SOURCES = {
    "wiki_fr_tech": "Wikipedia FR, technical", "wiki_fr_general": "Wikipedia FR, general",
    "rfc_clean": "RFC", "wiki_en_tech": "Wikipedia EN, technical",
    "wiki_en_general": "Wikipedia EN, general", "wiki_fr_general2": "Wikipedia FR, general (more)", "tcpcat": "tcpcat", "val": "Held-out conversations",
}


def read_run(name):
    log = os.path.join(RUNS, name, "log.jsonl")
    text_log = os.path.join(RUNS, f"{name}.log")
    total = None
    if os.path.exists(text_log):
        for m in re.finditer(r"steps \d+->(\d+), (\d+) tokens/step", open(text_log, errors="ignore").read()):
            total, per_step = int(m.group(1)), int(m.group(2))
    if total is None:
        return None
    train, evals, samples, last = [], [], [], {}
    if os.path.exists(log):
        for line in open(log, encoding="utf-8", errors="ignore"):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if "loss" in r:
                train.append([r["step"], r["loss"]])
                last = r
            elif "eval" in r:
                ev = r["eval"]
                evals.append({"step": r["step"], "avg": sum(ev.values()) / len(ev),
                              "sources": [[SOURCES.get(k, k), v] for k, v in ev.items()]})
                if r.get("samples"):
                    samples = r["samples"]
    step = last.get("step", 0)
    # the loss of the last few logs, smoothed, for the headline numbers
    recent = [l for _, l in train[-8:]]
    loss = sum(recent) / len(recent) if recent else None
    return {
        "step": step, "total": total, "pct": step / total if total else 0,
        "tokens": step * per_step, "tok_s": last.get("tok_s"), "eta_h": last.get("eta_h"),
        "loss": loss, "perplexity": math.exp(loss) if loss else None,
        "train": train, "evals": evals, "samples": samples,
        "done": step >= total,
    }


def params(name):
    """Parameter count from a run's config.json (embeddings tied with the output)."""
    try:
        c = json.load(open(os.path.join(RUNS, name, "config.json")))
    except (OSError, ValueError):
        return None
    head = c["dim"] // c["heads"]
    attn = 2 * c["dim"] * c["dim"] + 2 * c["dim"] * c["kv_heads"] * head
    layer = attn + 3 * c["dim"] * c["hidden"] + 2 * c["dim"]
    return c["vocab"] * c["dim"] + c["layers"] * layer + c["dim"]


def status():
    running = subprocess.run(["pgrep", "-f", r"train\.py (pretrain|sft)"], capture_output=True).returncode == 0
    pre, sft = read_run(NAMES["pre"]), read_run(NAMES["sft"])
    overall = WEIGHT["pre"] * (pre["pct"] if pre else 0) + WEIGHT["sft"] * (sft["pct"] if sft else 0)
    phase = "sft" if sft and not sft["done"] else "pre" if pre and not pre["done"] else "done" if sft and sft["done"] else "waiting"
    backup = ""
    blog = os.path.join(RUNS, "backup.log")
    if os.path.exists(blog):
        lines = [l.strip() for l in open(blog, errors="ignore") if re.match(r"\d{4}-\d\d-\d\d", l)]
        backup = lines[-1] if lines else ""
    return {"running": running, "phase": phase, "overall": overall, "pre": pre, "sft": sft,
            "names": NAMES, "params": params(NAMES["pre"]), "backup": backup, "now": time.time()}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/api/status"):
            body, ctype = json.dumps(status()).encode(), "application/json"
        elif self.path in ("/", "/index.html"):
            body, ctype = open(os.path.join(HERE, "training", "dashboard.html"), "rb").read(), "text/html; charset=utf-8"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # quiet
        pass


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--pre", default=NAMES["pre"], help="pretraining run shown (a folder in runs/)")
    ap.add_argument("--sft", default=NAMES["sft"], help="fine-tuning run shown")
    a = ap.parse_args()
    NAMES.update(pre=a.pre, sft=a.sft)
    print(f"Dashboard: http://127.0.0.1:{PORT} ({a.pre} then {a.sft})")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
