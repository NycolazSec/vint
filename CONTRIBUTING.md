# Contributing to Vint

Everything here can be tried in a minute, on any system, without a model:

```bash
git clone https://github.com/NycolazSec/vint && cd vint
python -m venv .venv && .venv/bin/pip install -e . pytest
.venv/bin/vint "Split 10.0.0.0/24 into 4 networks"
.venv/bin/python -m pytest -q tests/test_errors.py tests/test_terms.py
```

Pick what suits you. The first three need no Python.

| What | Where | How long |
|---|---|---|
| **Answer a networking question** in your own words | [qa/](qa/) | 10 minutes, from the browser |
| **Teach Vint an error message** | one JSON file | 15 minutes |
| **Explain a notion to Vint** | one JSON file | 15 minutes |
| **Say what it got wrong** | [an issue](https://github.com/NycolazSec/vint/issues/new) with the question and the answer | 2 minutes |
| **Fix what it misread** | `vint/solve`, `vint/host`, `vint/diag` | an evening |

## Teach Vint an error message

`Connection refused`, `502 Bad Gateway`, `Permission denied (publickey)`: a
message proves something, and rules something out. Vint knows the ones in
[`vint/data/errors/`](vint/data/errors), one file each.

1. Copy [`connection-refused.json`](vint/data/errors/connection-refused.json)
   to `vint/data/errors/<your-message>.json`.
2. Fill it in:

   | Field | What goes there |
   |---|---|
   | `id` | the name of the file |
   | `says` | the words of the message, in small letters, without accents |
   | `name` | the message, as people know it |
   | `means` | what happened, in two or three sentences |
   | `rules_out` | what this message proves is *not* the cause |
   | `check` | one to five things to check, with the command; `SERVER`, `PORT` and `USER` stand for the reader's own |
   | `source` | the official page: the standard, the manual or the project's own documentation |

   `EN` is needed, `FR` is welcome: leave it out if you do not write French.
3. Run `.venv/bin/python -m pytest -q tests/test_errors.py`: it finds your file
   by itself and checks it, no test to write.
4. Try it: `.venv/bin/vint "the message, as you would paste it"`.

Messages people are waiting for are in the
[open issues](https://github.com/NycolazSec/vint/labels/error%20message). You
can also write the file from the browser: GitHub runs the check for you.

## Explain a notion to Vint

`What is NAT?`, `c'est quoi un VLAN ?`: the notions Vint can define are in
[`vint/data/terms/`](vint/data/terms), one file each.

1. Copy [`nat.json`](vint/data/terms/nat.json) to
   `vint/data/terms/<your-notion>.json`.
2. Fill it in, for someone who meets the word for the first time:

   | Field | What goes there |
   |---|---|
   | `id` | the name of the file |
   | `says` | the ways people write it, in small letters, without accents |
   | `name` | the notion, with what the letters stand for |
   | `what` | what it is and what it is for, in two or three sentences |
   | `example` | one concrete example, with an address, a port or a command |
   | `confused` | what people often take it for, and the difference |
   | `source` | the official page: the RFC, the manual or the project's own documentation |

   `EN` is needed, `FR` is welcome.
3. Run `.venv/bin/python -m pytest -q tests/test_terms.py`: it finds your file
   by itself and checks it, no test to write.
4. Try it: `.venv/bin/vint "What is <your notion>?"`.

The notions that are still missing are in the
[open issues](https://github.com/NycolazSec/vint/labels/notion).

## Fix what it misread

Vint answers with rules that read a question whole, or say they did not. When
it reads one wrongly:

- the fix is a rule that holds for other questions too, never the answer to
  that one written in the code;
- add the question to the tests, with one or two that look like it and must
  *not* be read the same way;
- a doubt stays a doubt: asking back is a good answer, a wrong command is not.

The whole suite takes about a minute with `pip install pytest-xdist`, then
`python -m pytest -q -n auto tests`; what needs a model is skipped.

## The rules

- **Answers in [qa/](qa/) are written by people**, without an AI tool or
  machine translation: the model learns from them. See
  [qa/CONTRIBUTING.md](qa/CONTRIBUTING.md).
- For code, error messages and notions, use the tools you like, but check every fact and
  command against its source, and say in the pull request what you ran.
- No real addresses, names or keys in an example: `192.0.2.0/24`,
  `198.51.100.0/24` and `203.0.113.0/24` exist for that.
- Never train on [`eval/`](eval/), and never change an expected answer to make
  a test pass.
- Code is under [AGPL-3.0](LICENSE), like the rest. You keep your copyright and
  your name on your commits.
