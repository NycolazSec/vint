"""Diagnosis of a machine's network settings, without the neural model.

"IP 192.168.1.50/24, passerelle 192.168.2.1 : pas d'Internet, pourquoi ?" is answered here, before
anything else, by calculation: never online, never the model, about a millisecond.

    read.py     what the message says: each address and what it is, the symptoms, the tests run, the routes
    systems.py  the system, only when the message says or shows it, and the commands for each one
    rules.py    the checks, on the bits: each fact computed, what it breaks, the cases where it still works
    reason.py   how sure each cause is (certain, probable, possible, excluded), the primary one, the consequences
    render.py   the answer, each statement with its origin (vint/solve/base.py)

configuration(q) takes a vint.solve.base.Q and gives a Solution, or None when the message has no
settings to judge. The solver calls it first (vint/solve/__init__.py, reader "configuration").
"""
from vint.diag import read, reason, render, rules


def configuration(q):
    s, q = read.settings(q)  # q without the tests' and the routing tables' addresses
    c = rules.check(q, s)
    if c is None:
        return None
    reason.weigh(q, c)
    return render.answer(q, c)
