"""Diagnosis of a machine's network settings, without the neural model.

"IP 192.168.1.50/24, passerelle 192.168.2.1 : pas d'Internet, pourquoi ?" is answered here, before
anything else, by calculation: never online, never the model, about a millisecond.

    read.py     what the message says: each address and what it is, whether the settings are judged
    rules.py    the checks, on the bits: a gateway outside the network, a mask that is not one...
    render.py   the answer, each statement with its origin (vint/solve/base.py)

configuration(q) takes a vint.solve.base.Q and gives a Solution, or None when the message has no
settings to judge. The solver calls it first (vint/solve/__init__.py, reader "configuration").
"""
from vint.diag import read, render, rules


def configuration(q):
    c = rules.check(q, read.settings(q))
    return None if c is None else render.answer(q, c)
