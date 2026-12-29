# How Vint answers a question

This page describes the answer pipeline of the model profiles (Spark, Pulse,
Nova, Astral, Zenith) as of 2026-12-27. The legacy path used by tcpcat
(`vint --json --effort max`, `cli.answer` → `deliberate`) is unchanged.

```
question ─► exercise? ─► solved by calculation (no model, no tool, nothing online)
   │  the part that asks for knowledge, without the exercise's values
   ▼
question ─► understand ─► ambiguity? ─► evidence ─► premises ─► tries (model) ─► checks ─► decision ─► answer + diagnostic
             (local)       │ (asked back,   (local index,  (wrong    │ early stop    (claims)     │
                           │  no tries)      pages online)  ideas)   └───────────────────────────┘
                           └─► clarify                                no try passes: cited extracts
```

## 0. Exercises (`vint/solve/`) and tool calls (`vint/gate.py`)

- `run_family.answer_question()` is the one entry for the terminal, the JSON
  output, the web page and the benches. It first asks `solve()` whether the
  question is an exercise: an operation, an equation, a transfer, a subnet, a
  network with costs... The answer is computed with exact numbers by a small
  parser (`vint/solve/expr.py`; never `eval`), checked a second way, and has
  the status `calculated`. There is no try to agree with.
- A question that also asks for knowledge is cut in two: the pipeline below
  answers that part and never sees the exercise's values, so they cannot end
  up in a web search. Each statement keeps its origin (`USER_INPUT`,
  `CALCULATED`, `INFERRED`, `ASSUMPTION`, `RETRIEVED_FACT`, `UNKNOWN`).
- A number of the question that no reader used blocks the answer: better none
  than one that leaves out what was given.
- When the model calls a tool, `vint/gate.py` asks where each argument comes
  from (the question, the conversation, a tool, a declared default, a
  calculation). A call with an argument from nowhere is not run: asked "1 + 1",
  the model used to write `hosts(128)`.
- Networks are drawn: see [ATLAS.md](ATLAS.md).
- **The user's own machine** (`vint/host/`): a firewall request (ufw,
  firewalld, iptables, nftables) is read with a closed vocabulary. A word it
  does not know is asked back, never skipped. The rules it writes are tried on
  a simulated firewall, connection by connection, and one that would close the
  user's own SSH says so before anything else. What Vint cannot see from where
  it is (who is connected, what listens now) gets the command that shows it,
  not a guess.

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
- The article about the subject itself is read first (`rag.articles_for`): the
  one it is the title of, the one that spells the acronym out, or, for a name
  with a number no first sentence gives ("Wi-Fi 7"), the one article that
  speaks of it more than all the others. A comparison reads both.
- `compose.gather()` collects evidence for the whole question and for each
  sub-question; an aspect is searched in the subject's context (LSP in a
  question on IS-IS is a link state PDU, never an MPLS tunnel).
- Online (Nova, Astral, Zenith with `--online`), only public words of the
  question are searched (`vint/online/privacy.py`); at medium, high and ultra
  the top results on recognised sites (standards, registries, vendors, software
  docs, Wikipedia) are opened (1, 2 or 3 pages). Page text is extracted
  without scripts, navigation and lines that look like instructions to an
  assistant; it is quoted as unverified, and proves nothing.
- Astral and Zenith also search and read by themselves while they write, up to
  4 and 6 times in all, rewriting included (`vint/online/browse.py`).
- Nothing of the conversation leaves before the user saw it as it would leave, and
  where it would go, and said yes (`vint/online/asking.py`): once for the searches
  Vint makes on its own, once for each the model writes. After a no, the answer has
  no Internet. The time the user takes does not count in the answer's. The filter
  below comes first and is a second barrier, not the guarantee: on pairs written
  against it, about 3 private searches in 10 still passed.
- What that filter keeps here: a word of
  the conversation leaves only when a public list knows it or when the user asked
  for that very word (`vint/online/outgoing.py`); once the web showed something, a
  query may only add public words and words the web showed. An ordinary word may
  leave even when it is also someone's name: say "named" or "called" and it stays. Only pages a search
  returned can be opened, over HTTPS, at an address of the public Internet. What they read goes to the model as a
  tool's result. An answer that read the web is never called "verified", at best nothing
  contradicts it: a page can say anything, and the checks do not see every false sentence.
  During such an answer, only a machine the user names in the question itself can be
  scanned. A request that holds a search follows no redirect.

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
  technical terms that no document uses. A sentence that goes on from the
  previous one ("Chacun reconstruit...") is not off the subject;
- the subject's own name backs nothing, a denial is not backed by the
  statement it denies, and swapped roles (UDP told as TCP) are not backed by a
  passage about both;
- `vint/describes.py`: an explanation that another subject's article accounts
  for clearly better than the subject's own (DNS told as DHCP) does not pass.
  Calibrated on articles written by people: 2 to 3 % of true passages flagged,
  42 to 43 % of the swapped ones caught;
- the wrong idea of a question (`vint/premise.py`) repeated by the answer is
  contradicted, and security advice nobody asked for is off the subject.

When the documents can answer, they replace a try that leaves a term of the
question aside, one whose claims nothing backs, and an abstention (except for
"why" questions, where extracts would seem to agree with what is asked).

**What the checker cannot do.** It compares words. On `eval/checker*.jsonl` it
lets correct explanations through and never calls a wrong one verified, but
most wrong explanations also pass as *not verified*: they are shown with that
status, not as facts.

**Early stop**: two passing tries that agree, or three failing tries when
evidence exists, end the tries (Zenith Ultra no longer always writes nine).

## 4. Decision

- The kept try is the best passing one; agreement between tries only breaks
  ties (identical prefilled cards made agreement meaningless).
- `verified` ("claims backed by sources") needs the subject named, nothing
  contradicted, two claims out of three proven and none left without a source.
  Running a tool is not enough. A sentence is proven by one source that says
  it: two sources that each say half of it do not add up. An answer that is not
  verified says how many of its sentences a source backs (`certainty.backed`).
- When no try passes and evidence exists, the answer is **`sourced`**: one
  block per sub-question, made of extracts quoted as they are, each with its
  source, and "not found in my documents" for what is missing. No sentence is
  invented; extracts in English are marked as such.
- Otherwise the existing abstentions apply (`cannot_confirm`, `no_answer`).
- `verified` also needs the answer to answer what was asked
  (`claims.answers_question`): an RFC card (title, status, start of the
  abstract) answers "what is", not "how" or "why".

**The open model** (Astral, Zenith; `vint/neural/decide.py`) stops after a try
that nothing is held against. Its `[n]` marks follow the numbered sources it
was given: `cited()` renumbers them, lists them under the answer, and removes a
number that was never given.

## 4 ter. Handing over (`vint/relay.py`)

In `auto` only. Vint's own model answers first; when its answer is not proven
(`UNPROVEN`), the open model is installed and at least 12 seconds are left, the
question goes to Astral, at a level that follows the one asked for. Its answer
is then the one shown (`LONGEST`: 90 seconds at most for it), unless it has none, or abstains when the first one had
extracts of the documents to quote (`better()`). The answer carries where it comes from (`relayed`), the page shows it, and
`VINT_RELAY=off` turns it off. What the open model is writing is sent as it
comes (`draft`) and shown as not checked yet; the checked answer replaces it.

Two more answers are handed over because they may be exact and beside the question:

- **words nobody read** (`vint/host/unread.py`): the readers of the user's own
  machine know a closed set of words. A command to look something up, or a
  verdict that is not a plain no, stands only when every word of the question
  is known to them; else the verdict goes to the open model as a lead, and
  `opposite()` keeps it when the model says the contrary.
- **a card about one word**: a `verified` answer to a question with three such
  words or more ("reverse proxy" answered with the card of a proxy).

**Conditions** (`vint/neural/conditions.py`): the commands of a draft are read
against what the user asked for. "Only on this machine" and `-p 3000:8080`, a
web server without `--bind`, or the two ports of a mapping the wrong way round
send the draft back once, with the reason; if it still does not hold, the
answer is shown with that warning.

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

`Result.diagnostic` (also in the web chat's "Diagnostic" block, and in
`~/.cache/vint/traces.jsonl` when you ask for traces with `VINT_TRACES=on`) lists the subject, entities, sub-questions, queries,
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
- `training/bench_math.py` (`math500.jsonl`; `raw` measures the model alone),
  `training/bench_reasoning.py` (`reasoning.jsonl`, random variants),
  `training/bench_checker.py` (the checker alone).
- Nothing in `eval/` may be used for training (`tests/test_eval_isolation.py`).
