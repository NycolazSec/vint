"""Algebra on exact coefficients: polynomials, equations, systems, derivatives, integrals, 2 and 3-wide matrices, complex numbers.

A polynomial is {monomial: coefficient}, a monomial a sorted tuple of
(variable, exponent). Every solution of an equation is put back into it before
it is given.
"""
from decimal import Decimal, localcontext
from fractions import Fraction as F

from vint.solve import expr
from vint.solve.expr import DIGITS, ExprError
from vint.solve.num import fmt

ONE = ()


def const(v):
    return {ONE: v} if v else {}


def var(x):
    return {((x, 1),): F(1)}


def add(p, q, k=1):
    out = dict(p)
    for m, c in q.items():
        out[m] = out.get(m, F(0)) + k * c
        if out[m] == 0:
            del out[m]
    return out


def mul(p, q):
    out = {}
    for m1, c1 in p.items():
        for m2, c2 in q.items():
            d = dict(m1)
            for v, e in m2:
                d[v] = d.get(v, 0) + e
            m = tuple(sorted(d.items()))
            out[m] = out.get(m, F(0)) + c1 * c2
    if len(out) > 500:
        raise ExprError("big")
    return {m: c for m, c in out.items() if c}


def scale(p, k):
    return {m: c * k for m, c in p.items()} if k else {}


def poly(x):
    """The polynomial of a tree; ExprError("domain") when it is not one."""
    k = x[0]
    if k == "var":
        return var(x[1])
    if k == "bin" and x[1] != "mod":
        op = x[1]
        if op == "^":
            n = poly(x[3])
            n = n.get(ONE, F(0)) if set(n) <= {ONE} else None
            if n is None or not isinstance(n, F) or n.denominator != 1 or not 0 <= n <= 40:
                if not variables(x):
                    return const(_frac(expr.value(x)))
                raise ExprError("domain", "^")
            out = const(F(1))
            p = poly(x[2])
            for _ in range(int(n)):
                out = mul(out, p)
            return out
        a, b = poly(x[2]), poly(x[3])
        if op in "+-":
            return add(a, b, 1 if op == "+" else -1)
        if op in "*·":
            return mul(a, b)
        if set(b) <= {ONE}:
            if not b:
                raise ExprError("zero")
            return scale(a, 1 / b[ONE])
        raise ExprError("domain", "/")
    if k == "neg":
        return scale(poly(x[1]), -1)
    if variables(x):
        raise ExprError("domain", k)
    return const(_frac(expr.value(x)))


def _frac(v):
    if not isinstance(v, F):
        raise ExprError("domain", "irrational")
    return v


def ratio(x):
    """(numerator, denominator) polynomials of a tree that may divide by the unknown."""
    k = x[0]
    if k == "bin" and x[1] in "+-*·/":
        (a, b), (c, d) = ratio(x[2]), ratio(x[3])
        if x[1] in "+-":
            return add(mul(a, d), mul(c, b), 1 if x[1] == "+" else -1), mul(b, d)
        if x[1] in "*·":
            return mul(a, c), mul(b, d)
        if not c:
            raise ExprError("zero")
        return mul(a, d), mul(b, c)
    if k == "neg":
        a, b = ratio(x[1])
        return scale(a, -1), b
    return poly(x), const(F(1))


def variables(x):
    if x[0] == "var":
        return {x[1]}
    return set().union(*(variables(a) for a in x[1:] if isinstance(a, tuple))) if len(x) > 1 else set()


def degree(p, v):
    return max((dict(m).get(v, 0) for m in p), default=0)


def coefs(p, v):
    """[c0, c1, ...] of a polynomial in one variable."""
    out = [F(0)] * (degree(p, v) + 1)
    for m, c in p.items():
        d = dict(m)
        if set(d) - {v}:
            raise ExprError("domain", "variables")
        out[d.get(v, 0)] = c
    return out


def at(cs, x):
    out = 0 * x if isinstance(x, complex) else F(0)
    for c in reversed(cs):
        out = expr.apply2("+", expr.apply2("*", out, x), c)
    return out


def show_poly(cs, v="x", lang="fr"):
    """3x² − 5x + 2"""
    out = ""
    for n in range(len(cs) - 1, -1, -1):
        c = cs[n]
        if not c:
            continue
        a = abs(c)
        body = "" if a == 1 and n else (fmt(a, lang) if not fmt(a, lang).startswith("≈") else f"({a.numerator}/{a.denominator})" if n else f"{a.numerator}/{a.denominator}")
        body += "" if n == 0 else v if n == 1 else v + ("⁰¹²³⁴⁵⁶⁷⁸⁹"[n] if n < 10 else f"^{n}")
        out += (" + " if c > 0 else " − ") + body if out else ("−" if c < 0 else "") + body
    return out or "0"


def diff(cs):
    return [c * n for n, c in enumerate(cs)][1:] or [F(0)]


def primitive(cs):
    return [F(0)] + [c / (n + 1) for n, c in enumerate(cs)]


# ---------------------------------------------------------------- roots of a polynomial
def rational_roots(cs):
    """The rational roots, found by trying p/q (coefficients of a reasonable size)."""
    k = 1
    for c in cs:
        k = k * c.denominator // __import__("math").gcd(k, c.denominator)
    ints = [int(c * k) for c in cs]
    out = []
    while len(ints) > 1 and ints[0] == 0:
        out.append(F(0))
        ints = ints[1:]
    if len(ints) < 2 or abs(ints[0]) > 10 ** 6 or abs(ints[-1]) > 10 ** 6:
        return out, [F(c) for c in ints]
    cur = [F(c) for c in ints]
    tried = True
    while tried and len(cur) > 1:
        tried = False
        for p in _divisors(int(cur[0] * _den(cur))):
            for q in _divisors(int(cur[-1] * _den(cur))):
                for r in (F(p, q), F(-p, q)):
                    if at(cur, r) == 0:
                        out.append(r)
                        cur = _deflate(cur, r)
                        tried = True
                        break
                if tried:
                    break
            if tried:
                break
    return out, cur


def _den(cs):
    k = 1
    for c in cs:
        k *= c.denominator // __import__("math").gcd(k, c.denominator)
    return k


def _divisors(n):
    n = abs(n)
    out, i = set(), 1
    while i * i <= n and i < 2000:
        if n % i == 0:
            out |= {i, n // i}
        i += 1
    return sorted(out)


def _deflate(cs, r):
    out, acc = [], F(0)
    for c in reversed(cs):
        acc = acc * r + c
        out.append(acc)
    return list(reversed(out[:-1]))


def discriminant(cs):
    c, b, a = cs
    return b * b - 4 * a * c


def quadratic(cs):
    """(discriminant, real roots, complex roots as (real part, imaginary part))."""
    c, b, a = cs
    d = discriminant(cs)
    if d >= 0:
        s = expr.root(d)
        rs = [expr.apply2("/", expr.apply2("-", -b, s), 2 * a), expr.apply2("/", expr.apply2("+", -b, s), 2 * a)]
        rs = sorted(set(rs), key=expr.dec)
        return d, rs, []
    s = expr.root(-d)
    re_, im = -b / (2 * a), expr.apply2("/", s, abs(2 * a))
    return d, [], [(re_, im), (re_, -im)]


def solve_poly(cs):
    """(real roots, are they all exact or by formula: False when degree > 2 leaves some out)."""
    while len(cs) > 1 and cs[-1] == 0:
        cs = cs[:-1]
    if len(cs) == 1:
        return None, True  # no unknown left: always or never true
    if len(cs) == 2:
        return [-cs[0] / cs[1]], True
    if len(cs) == 3:
        return quadratic(cs)[1], True
    rs, rest = rational_roots(cs)
    whole = len(rest) <= 3
    if len(rest) == 2:
        rs.append(-rest[0] / rest[1])
    elif len(rest) == 3:
        rs += quadratic(rest)[1]
    return sorted(set(rs), key=expr.dec), whole


def zero(v, scale_=1):
    return v == 0 if isinstance(v, F) else abs(v) < Decimal(10) ** -20 * max(1, scale_)


# ---------------------------------------------------------------- linear systems
def linear_system(polys, names):
    """Exact solution of linear equations (each polynomial equals 0): dict, "none" or "many"."""
    rows = []
    for p in polys:
        row = [F(0)] * (len(names) + 1)
        for m, c in p.items():
            if m == ONE:
                row[-1] = -c
            elif len(m) == 1 and m[0][1] == 1 and m[0][0] in names:
                row[names.index(m[0][0])] = c
            else:
                raise ExprError("domain", "linear")
        rows.append(row)
    n, r = len(names), 0
    for col in range(n):
        piv = next((i for i in range(r, len(rows)) if rows[i][col]), None)
        if piv is None:
            continue
        rows[r], rows[piv] = rows[piv], rows[r]
        rows[r] = [x / rows[r][col] for x in rows[r]]
        for i in range(len(rows)):
            if i != r and rows[i][col]:
                rows[i] = [a - rows[i][col] * b for a, b in zip(rows[i], rows[r])]
        r += 1
    if any(not any(row[:-1]) and row[-1] for row in rows):
        return "none"
    if r < n:
        return "many"
    out = {names[i]: rows[i][-1] for i in range(n)}
    for p in polys:  # put back into each equation
        if sum(c * _prod(out[v] ** e for v, e in m) for m, c in p.items()) != 0:
            raise ExprError("syntax", "check")
    return out


def _prod(xs):
    out = F(1)
    for x in xs:
        out *= x
    return out


# ---------------------------------------------------------------- complex numbers and matrices
def cvalue(x):
    """(real, imaginary), exact, of a tree with i."""
    k = x[0]
    if k == "const" and x[1] == "i":
        return F(0), F(1)
    if k == "neg":
        a, b = cvalue(x[1])
        return -a, -b
    if k == "bin":
        op = x[1]
        (a, b), (c, d) = cvalue(x[2]), cvalue(x[3])
        if op == "+":
            return a + c, b + d
        if op == "-":
            return a - c, b - d
        if op in "*·":
            return a * c - b * d, a * d + b * c
        if op == "/":
            n = c * c + d * d
            if n == 0:
                raise ExprError("zero")
            return (a * c + b * d) / n, (b * c - a * d) / n
        if op == "^" and d == 0 and isinstance(c, F) and c.denominator == 1 and 0 <= c <= 50:
            out = (F(1), F(0))
            for _ in range(int(c)):
                out = (out[0] * a - out[1] * b, out[0] * b + out[1] * a)
            return out
        raise ExprError("domain", op)
    return _frac(expr.value(x)), F(0)


def show_complex(z, lang="fr"):
    a, b = z
    w = lambda v: expr.written(v, lang)  # noqa: E731
    im = "" if b == 0 else ("i" if abs(b) == 1 else f"{w(abs(b))}i")
    if b == 0:
        return w(a)
    if a == 0:
        return ("−" if b < 0 else "") + im
    return f"{w(a)} {'−' if b < 0 else '+'} {im}"


def det(m):
    n = len(m)
    if n == 1:
        return m[0][0]
    return sum((-1) ** j * m[0][j] * det([row[:j] + row[j + 1:] for row in m[1:]]) for j in range(n))


def matmul(a, b):
    return [[sum(a[i][k] * b[k][j] for k in range(len(b))) for j in range(len(b[0]))] for i in range(len(a))]


def integral(cs, a, b):
    p = primitive(cs)
    with localcontext() as c:
        c.prec = DIGITS
        return expr.apply2("-", at(p, b), at(p, a))
