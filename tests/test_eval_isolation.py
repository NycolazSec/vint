"""Evaluation data never goes into training (eval/README.md).

- no training script reads the eval/ folder;
- no question of eval/ is in a training input that is a list of examples (data/*.jsonl,
  data-clean, data-domain, vint-data seeds);
- with VINT_FULL_ISOLATION=1, the long questions are also searched in the text corpora
  (corpus-clean/, corpus-domain/: several GB, so not on every run).
"""
import glob
import json
import os
import re
import unicodedata

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _fold(text):
    t = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", " ", t).strip()


# the sets that measure the model; retrieval_concepts.jsonl measures the document index only
# (no text is generated), so a question it shares with old training examples biases nothing
MODEL_SETS = ("network300.jsonl", "regressions.jsonl")


def _questions(model_only=True):
    out = []
    for path in glob.glob(os.path.join(HERE, "eval", "*.jsonl")):
        if model_only and os.path.basename(path) not in MODEL_SETS:
            continue
        for line in open(path):
            if not line.strip():
                continue
            row = json.loads(line)
            for k in ("question", "q"):
                if isinstance(row.get(k), str):
                    out.append(row[k])
            out += [t for t in row.get("turns") or [] if isinstance(t, str)]
    return [q for q in out if len(_fold(q).split()) >= 4]


def _example_files():
    pats = ["data/*.jsonl", "data-clean/*.jsonl", "data-domain/*.jsonl", "vint-data/**/*.jsonl", "vint-data/**/*.json",
            "training/*.jsonl"]
    files = []
    for p in pats:
        files += glob.glob(os.path.join(HERE, p), recursive=True)
    return files


def test_there_are_questions_to_protect():
    assert len(_questions()) >= 300


def test_no_training_script_reads_the_evaluation_folder():
    readers = []
    for path in glob.glob(os.path.join(HERE, "training", "*.py")) + glob.glob(os.path.join(HERE, "training", "*.sh")):
        name = os.path.basename(path)
        if name.startswith(("eval", "bench")):  # the measuring scripts themselves
            continue
        text = open(path, errors="ignore").read()
        # a path into the folder ("eval/network300.jsonl", join(..., "eval", ...)), not the
        # "eval" key of the training log
        if re.search(r"""["'/]eval/[\w.-]+|join\([^)]*["']eval["']\s*,""", text):
            readers.append(name)
    assert not readers, f"training scripts that read eval/: {readers}"


def test_no_evaluation_question_is_a_training_example():
    qs = {_fold(q) for q in _questions()}
    leaks = []
    for path in _example_files():
        text = _fold(open(path, errors="ignore").read())
        leaks += [(os.path.relpath(path, HERE), q) for q in qs if len(q) >= 25 and q in text]
    assert not leaks, f"evaluation questions found in training examples: {leaks[:5]}"


@pytest.mark.skipif(os.environ.get("VINT_FULL_ISOLATION") != "1", reason="set VINT_FULL_ISOLATION=1 (reads several GB)")
def test_no_long_evaluation_question_is_in_the_corpora():
    qs = [q for q in {_fold(q) for q in _questions()} if len(q.split()) >= 9]
    leaks = []
    for path in glob.glob(os.path.join(HERE, "corpus-clean", "*.txt")) + glob.glob(os.path.join(HERE, "corpus-domain", "*.txt")):
        with open(path, errors="ignore") as f:
            while True:
                chunk = f.read(1 << 24)
                if not chunk:
                    break
                text = _fold(chunk)
                leaks += [(os.path.basename(path), q) for q in qs if q in text]
    assert not leaks, f"evaluation questions found in the corpora: {leaks[:5]}"
