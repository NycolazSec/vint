# How Vint answers a question

This page describes the answer pipeline of the model profiles (Spark, Pulse,
Nova, Astral, Zenith) as of 2026-12-23. The legacy path used by tcpcat
(`vint --json --effort max`, `cli.answer` → `deliberate`) is unchanged.

```
question ─► understand ─► ambiguity? ─► evidence ─► premises ─► tries (model) ─► checks ─► decision ─► answer + diagnostic
             (local)       │ (asked back,   (local index,  (wrong    │ early stop    (claims)     │
                           │  no tries)      pages online)  ideas)   └───────────────────────────┘
                           └─► clarify                                no try passes: cited extracts
```

## 1. Understanding (`vint/understand.py`)

No model is involved. The question is read into an `Understanding`:

- **entities**: acronyms (OSPF), compounds kept whole (IS-IS, MP-BGP,
  EVPN-VXLAN, DNS-over-HTTPS), numbered terms (Level-1), names inside the
  sentence (Dijkstra), a version that follows (TLS 1.3). An acronym is never
  read as a common word ("DIS" is not "dis").
- **phrases**: technical terms side by side form one subject
  ("MP-BGP EVPN-VXLAN"); two capitalised names join when standards titles use
  them together ("Segment Routing", not "Juniper Cisco").
- **roles**: the main subject, secondary subjects (a term after "plutôt que",
  "vs", or listed with the subject), aspects (LSP, CSNP in a question on IS-IS).
  A secondary subject never replaces the main one.
- **sub-questions**: one per clause and per enumerated item, each with a kind
  (define, how, why, compare, relation, troubleshoot, howto, judge) and a focus.
- **typos**: an unknown acronym one edit away from a known one is corrected
  (OSFP → OSPF) only when the documents hardly use it and use its neighbour
  hundreds of times more.
- **follow-ups**: a pronoun that refers back ("Et quel port UDP utilise-t-il ?")
  keeps the previous subject; "Et SRv6, quelle différence ?" changes it.
- **plain nouns**: with no technical term, the words after "c'est quoi",
  "à quoi sert", "what is" are the subject ("une passerelle par défaut").

## 2. Evidence (`vint/rag.py`, `vint/compose.py`, `vint/online/pages.py`)

The local index (`data-rag/rag.sqlite`, SQLite FTS5, built by
`python -m vint.rag build`, git-ignored) holds about 720,000 passages of the
RFCs, Wikipedia (fr/en, technical articles) and the domain documentation
(FRR, man pages, MDN, wikibooks, FreeBSD...), with RFC signals (citations,
"updated by", obsolete, status) from `corpus/rfc-index.xml`.

- `rag.define_rfcs(subject)` ranks the RFCs that define a subject at document
  level (title, abstract, citations, base specification before extensions,
  MIB/YANG modules and obsolete RFCs down). This is the method kept after
  measurement (see below).
- `rag.search()` ranks passages by reciprocal rank fusion of several BM25
  rankings (all terms, the subject alone, titles, base documents), then weights:
  passages that do not name the subject, side documents and obsolete RFCs go
  down; the question's language, authoritative sources and lead sections go up.
- `compose.gather()` collects evidence for the whole question and for each
  sub-question; an aspect is searched in the subject's context (LSP in a
  question on IS-IS is a link state PDU, never an MPLS tunnel).
- Online (Nova, Astral, Zenith with `--online`), only public words of the
  question are searched (`vint/online/privacy.py`); at medium, high and ultra
  the top results on recognised sites (standards, registries, vendors, software
  docs, Wikipedia) are opened (1, 2 or 3 pages). Page text is extracted
  without scripts, navigation and lines that look like instructions to an
  assistant; it is evidence for checks and extracts, never fed to the model.

Measured on `eval/retrieval_concepts.jsonl` (60 subjects; also used while
tuning, so optimistic): the document-level method finds a defining RFC first
for 63 % of subjects (old finder 43 %), in the top 3 for 80 % (47 %), and never
returns nothing (26 subjects before).

## 3. Tries and checks (`vint/reasoning.py`, `vint/claims.py`)

The model writes up to the level's number of tries. Each try is checked
against the evidence:

- the subject is named and the first sentence deals with it;
- each sentence is a claim; a claim is confirmed, partly confirmed or not
  confirmed by the passages; an RFC number with a wrong year or title is
  contradicted (RFC 4750 is not « OSPF Version 2 »);
- coverage of the sub-questions, share of off-topic sentences, repetition,
  technical terms that no document uses.

**Early stop**: two passing tries that agree, or three failing tries when
evidence exists, end the tries (Zenith Ultra no longer always writes nine).

## 4. Decision

- The kept try is the best passing one; agreement between tries only breaks
  ties (identical prefilled cards made agreement meaningless).
- `verified` ("claims backed by sources") needs the subject named, nothing
  contradicted and at least 60 % of the claims backed. Running a tool is not
  enough.
- When no try passes and evidence exists, the answer is **`sourced`**: one
  block per sub-question, made of extracts quoted as they are, each with its
  source, and "not found in my documents" for what is missing. No sentence is
  invented; extracts in English are marked as such.
- Otherwise the existing abstentions apply (`cannot_confirm`, `no_answer`).
- `verified` also needs the answer to answer what was asked
  (`claims.answers_question`): an RFC card (title, status, start of the
  abstract) answers "what is", not "how" or "why".

## 4 bis. Asking back and wrong premises

- **`clarify`** (`vint/ambiguity.py`): an acronym asked alone that has two
  meanings or more in the documents (each from two documents at least), or a
  question that names nothing ("Explain the protocol."), gets a question back
  listing the meanings found; no try runs. Not after an earlier exchange, not
  for greetings and thanks, not for requests to act (scan, attack). tcpcat's
  legacy status for it is `unsure` (`run_family.LEGACY_STATUS`).
- **Premises** (`vint/premise.py`): before the answer, a short note names
  what the question wrongly takes for granted, with its source: a port given
  to the wrong service or transport, an RFC that is about something else or
  does not exist, a unit or figure that belongs to another protocol, and, for
  "why" questions that compare nothing, a source saying the opposite. The note
  does not change the decision.

## 5. Diagnostic

`Result.diagnostic` (also in `~/.cache/vint/traces.jsonl` and in the web
chat's "Diagnostic" block) lists the subject, entities, sub-questions, queries,
documents with their scores, the claims of the kept try with their state, the
reasons for the status and the time of each step. It holds no secret: online
queries are already limited to public words, and the scan results of a
question are never in it.

## 6. Measuring

- `training/eval_retrieval.py`: retrieval methods on `eval/retrieval_concepts.jsonl`.
- `training/bench_network.py`: the independent benchmark
  (`eval/network300.jsonl`, 300 questions: 50 fundamental, 50 intermediate,
  50 advanced, 50 expert, 25 ambiguous, 25 false premises, 25 rare protocols,
  25 conversations). `run` (with the model; `--code` picks the code under
  test), `compose` (extracts only), `understand` (subjects), `score`.
- `eval/regressions.jsonl`: the two answers that failed in production, replayed
  with their real tries in `tests/test_understand_rag.py`.
- Nothing in `eval/` may be used for training (`tests/test_eval_isolation.py`).
