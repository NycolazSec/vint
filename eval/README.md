# Evaluation sets — never train on them

Everything in this folder is for measuring Vint only. None of it may go into
a training corpus, a fine-tuning set or a tokenizer sample: a model that has
seen the questions would be measured on recall, not understanding.

- `retrieval_concepts.jsonl`: a protocol name and the RFCs that define it
  (written once, before any measurement; not to be edited to raise a score).
- `network300.jsonl`: the independent benchmark (300 questions, see
  `training/bench_network.py`).
- `regressions.jsonl`: the questions that failed in production (2026-12-23),
  kept apart from the benchmark.
- `math500.jsonl`: 500 maths exercises, primary school to BTS; the references are
  computed by `build_math.py` with its own code, not with Vint's solver.
- `reasoning.jsonl`: 164 network, maths and logic problems with the data to
  extract (`build_reasoning.py`).
- `heldout.jsonl`, `heldout2.jsonl`, `heldout3.jsonl`: exercises written after
  the solver was frozen, to measure how it does on wordings it has not seen.
  **Only the first pass counts**: 117/142, 97/122 and 112/138. The solver was
  then corrected with them, so a later 100 % says nothing about new questions.
- `checker.jsonl`, `checker2.jsonl`: correct explanations and the same with an
  error, for the checker. The second was written after the checker was frozen:
  first pass 17/20 correct ones let through, 5/20 wrong ones stopped.

The questions and expected facts were written with an AI assistant for
testing only (the user's rule: AI-written files are kept for tests only).
`tests/test_eval_isolation.py` checks that no question of the sets that
measure the model (`network300.jsonl`, `regressions.jsonl`) appears in the
training examples, and that no training script reads this folder
(`VINT_FULL_ISOLATION=1` also searches the text corpora, several GB).

On 2026-12-23, before any model run on it, 13 questions of `network300.jsonl`
were reworded (field `reworded`) because their first wording was, word for
word or nearly, a question of the old fine-tuning files `data/sft*.jsonl`
(which trained the `big-sft2` weights). Their subjects and expected facts did
not change. The topics still overlap with those old files (basic networking
questions): a measure of `big-sft2` on the fundamental questions partly
measures recall.
