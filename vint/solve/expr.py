"""Arithmetic and algebra read by a parser of our own: no eval, no code run, ever.

parse() turns "3 × (4 + 5)²" into a tree; value() computes it exactly
(fractions; 50 digits when a root or a logarithm has no exact value). A second
reading of the same tokens, by another algorithm (reverse Polish notation),
must give the same result, or no answer is given: check().

Limits, so that no input can take the machine down: MAX_CHARS, MAX_DEPTH,
MAX_BITS for a result, 1 000! for a factorial.
"""
import math
import re
from decimal import Decimal, InvalidOperation, localcontext
from fractions import Fraction

from vint.solve.num import NUMBER, approx, fmt, number

MAX_CHARS, MAX_DEPTH, MAX_BITS, MAX_FACTORIAL = 400, 60, 40000, 1000
DIGITS = 50
PI = Decimal("3.14159265358979323846264338327950288419716939937510582097494459")


class ExprError(ValueError):
    """code: syntax, unfinished, zero (division by zero), domain, big."""

    def __init__(self, code, detail=""):
        self.code, self.detail = code, detail
        super().__init__(f"{code} {detail}".strip())


FUNCS = {"sqrt": 1, "cbrt": 1, "abs": 1, "sin": 1, "cos": 1, "tan": 1, "asin": 1, "acos": 1, "atan": 1, "ln": 1, "log": 1, "log2": 1, "exp": 1,
         "gcd": -1, "lcm": -1, "min": -1, "max": -1, "round": 1}
NAMES = {"racine": "sqrt", "√": "sqrt", "pgcd": "gcd", "ppcm": "lcm", "log10": "log", "arcsin": "asin", "arccos": "acos", "arctan": "atan"}
SUP = str.maketrans("⁰¹²³⁴⁵⁶⁷⁸⁹⁻", "0123456789-")
TOKEN = re.compile(rf"\s*(?:(?P<num>{NUMBER})|(?P<name>log10|log2|[a-zA-Zπ√]+)|(?P<op>\*\*|[-+*/^()!%°,;=<>≤≥]))")


def normalise(s):
    """The signs people use, in one form."""
    s = re.sub(r"[⁰¹²³⁴⁵⁶⁷⁸⁹⁻]+", lambda m: "^(" + m.group(0).translate(SUP) + ")", s)
    s = s.replace("−", "-").replace("–", "-").replace("×", "*").replace("·", "*").replace("⋅", "*").replace("÷", "/").replace("**", "^")
    s = s.replace("[", "(").replace("]", ")").replace("{", "(").replace("}", ")").replace("∙", "*")
    s = re.sub(r"(?<=[\d)!%])\s*[xX]\s*(?=[\d(√])|(?<=[\d)!%])\s[xX]\s(?=-\d)", " * ", s)  # 3 x 4, 3 x -4; never the x of 3x - 4
    s = re.sub(r"(?<=[\d)])\s*:\s*(?=[\d(])", " / ", s)
    return s.replace(">=", "≥").replace("<=", "≤")


def tokens(s, lang="fr", variables="xyzt"):
    if len(s) > MAX_CHARS:
        raise ExprError("big")
    s = normalise(s)
    out, at = [], 0
    while at < len(s):
        if s[at:].strip() == "":
            break
        m = TOKEN.match(s, at)
        if not m:
            raise ExprError("syntax", s[at:at + 10].strip())
        at = m.end()
        if m.group("num"):
            v = number(m.group("num"), lang)
            if v is None or at < len(s) and s[at] in ".," and at + 1 < len(s) and s[at + 1].isdigit():
                raise ExprError("syntax", m.group("num"))
            out.append(("num", v))
        elif m.group("name"):
            out += _names(m.group("name"), variables)
        else:
            out.append(("op", m.group("op")))
    # implicit products: 2(3+4), (a)(b), 3x, 2π
    full = []
    for t in out:
        if full:
            p = full[-1]
            left = p[0] in ("num", "var", "const") or p in (("op", ")"), ("op", "!"), ("op", "°"))
            right = t[0] in ("var", "const", "fn") or t == ("op", "(") or t[0] == "num" and p[0] != "num" and p[0] != "fn"
            if left and right:
                full.append(("op", "·"))
        full.append(t)
    return full


def _names(w, variables):
    low = w.lower()
    low = NAMES.get(low, low)
    if low in FUNCS:
        return [("fn", low)]
    if w == "π" or low == "pi":
        return [("const", "π")]
    if w == "e" and "e" not in variables:
        return [("const", "e")]
    if w == "i" and "i" not in variables:
        return [("const", "i")]
    if low == "mod":
        return [("op", "mod")]
    if "√" in w:
        return [x for part in re.split("(√)", w) if part for x in _names(part, variables)]
    if all(c in variables or c in "eiπ" for c in w) and len(w) <= 3:  # xy, 2πr
        return [x for c in w for x in _names(c, variables)] if len(w) > 1 else [("var", w)]
    raise ExprError("syntax", w)


# ---------------------------------------------------------------- first reading: precedence climbing
PREC = {"+": 1, "-": 1, "*": 2, "/": 2, "·": 2, "mod": 2, "^": 4}


class Parser:
    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def next(self):
        self.i += 1
        return self.t[self.i - 1]

    def expect(self, op):
        if self.peek() != ("op", op):
            raise ExprError("unfinished" if self.peek()[0] is None else "syntax", op)
        self.next()

    def expression(self, least=1, depth=0):
        if depth > MAX_DEPTH:
            raise ExprError("big")
        left = self.unary(depth)
        while True:
            kind, op = self.peek()
            if kind != "op" or op not in PREC or PREC[op] < least:
                return left
            self.next()
            right = self.expression(PREC[op] if op == "^" else PREC[op] + 1, depth + 1)
            left = ("bin", op, left, right)

    def unary(self, depth):
        kind, v = self.peek()
        if kind == "op" and v in "+-":
            self.next()
            x = self.expression(3, depth + 1)  # -3² is -(3²)
            return ("neg", x) if v == "-" else x
        return self.postfix(self.atom(depth))

    def postfix(self, x):
        while self.peek() in (("op", "!"), ("op", "%"), ("op", "°")):
            x = ({"!": "fact", "%": "pct", "°": "deg"}[self.next()[1]], x)
        return x

    def atom(self, depth):
        kind, v = self.peek()
        if kind is None:
            raise ExprError("unfinished")
        self.next()
        if kind in ("num", "var", "const"):
            return (kind, v)
        if kind == "op" and v == "(":
            x = self.expression(1, depth + 1)
            self.expect(")")
            return x
        if kind == "fn":
            if self.peek() == ("op", "("):
                self.next()
                args = [self.expression(1, depth + 1)]
                while self.peek() in (("op", ";"), ("op", ",")):
                    self.next()
                    args.append(self.expression(1, depth + 1))
                self.expect(")")
            else:  # √16, ln 5
                args = [self.expression(3, depth + 1)]
            if FUNCS[v] > 0 and len(args) != FUNCS[v]:
                raise ExprError("syntax", v)
            return ("fn", v, *args)
        raise ExprError("syntax", str(v))


def parse_tokens(toks):
    if not toks:
        raise ExprError("unfinished")
    p = Parser(toks)
    x = p.expression()
    if p.i != len(toks):
        raise ExprError("syntax", str(toks[p.i][1]))
    return x


def parse(s, lang="fr", variables="xyzt"):
    return parse_tokens(tokens(s, lang, variables))


# ---------------------------------------------------------------- exact values
def _size(v):
    if isinstance(v, Fraction) and max(v.numerator.bit_length(), v.denominator.bit_length()) > MAX_BITS:
        raise ExprError("big")
    return v


def dec(v):
    if isinstance(v, Fraction):
        with localcontext() as c:
            c.prec = DIGITS
            return Decimal(v.numerator) / Decimal(v.denominator)
    return v


def _both(a, b):
    return (a, b) if isinstance(a, Fraction) and isinstance(b, Fraction) else (dec(a), dec(b))


def apply2(op, a, b):
    with localcontext() as c:
        c.prec = DIGITS
        try:
            if op == "^":
                return _size(_power(a, b))
            a, b = _both(a, b)
            if op == "+":
                return a + b
            if op == "-":
                return a - b
            if op in "*·":
                return _size(a * b)
            if op == "/":
                if b == 0:
                    raise ExprError("zero")
                return a / b
            if op == "mod":
                if b == 0:
                    raise ExprError("zero")
                return a % b if isinstance(a, Fraction) else a - b * (a / b).to_integral_value(rounding="ROUND_FLOOR")
        except (InvalidOperation, OverflowError):
            raise ExprError("big") from None
    raise ExprError("syntax", op)


def _power(a, b):
    if isinstance(b, Fraction) and b.denominator == 1 and isinstance(a, Fraction):
        n = int(b)
        if a == 0 and n < 0:
            raise ExprError("zero")
        bits = max(a.numerator.bit_length(), a.denominator.bit_length())
        if abs(n) * max(1, bits) > MAX_BITS and abs(a) not in (0, 1):
            raise ExprError("big")
        return a ** n
    if isinstance(a, Fraction) and isinstance(b, Fraction) and a >= 0 and b.denominator == 2:
        r = root(a, 2)
        if isinstance(r, Fraction):
            return _power(r, Fraction(b.numerator))
    if dec(a) < 0 and not (isinstance(b, Fraction) and b.denominator == 1):
        raise ExprError("domain", "^")
    if abs(dec(b) * (dec(a).ln() if dec(a) > 0 else 1)) > 20000:
        raise ExprError("big")
    return dec(a) ** dec(b)


def root(v, n=2):
    """The nth root, exact when it is a fraction."""
    if v < 0:
        if n % 2 == 0:
            raise ExprError("domain", "√")
        r = root(-v, n)
        return -r
    if isinstance(v, Fraction):
        p, q = _iroot(v.numerator, n), _iroot(v.denominator, n)
        if p ** n == v.numerator and q ** n == v.denominator:
            return Fraction(p, q)
    with localcontext() as c:
        c.prec = DIGITS
        return dec(v).sqrt() if n == 2 else dec(v) ** (Decimal(1) / n)


def _iroot(x, n):
    if n == 2:
        return math.isqrt(x)
    r = round(x ** (1 / n)) if x < 2 ** 1000 else 0
    return next((k for k in (r - 1, r, r + 1) if k >= 0 and k ** n == x), r)


def _float(f, v):
    return Decimal(repr(round(f(float(v)), 14))) + 0


def exact(v):
    """A computed decimal that is a whole number to 40 digits is that number (log 1000 = 3)."""
    if isinstance(v, Decimal):
        n = v.to_integral_value()
        if abs(v - n) < Decimal(10) ** -(13 if abs(v) < 10 ** 6 else 9) and abs(n) < 10 ** 30:
            return Fraction(int(n))
        r = v.quantize(Decimal("0.0001")) if abs(v) < 10 ** 6 else v
        if abs(v - r) < Decimal(10) ** -13:  # sin(30°) is 0.5
            return Fraction(r)
    return v


def call(name, args):
    a = args[0]
    with localcontext() as c:
        c.prec = DIGITS
        if name == "sqrt":
            return root(a)
        if name == "cbrt":
            return root(a, 3)
        if name == "abs":
            return abs(a)
        if name in ("ln", "log", "log2"):
            if a <= 0:
                raise ExprError("domain", name)
            if name == "ln":
                return exact(dec(a).ln()) if a != 1 else Fraction(0)
            return exact(dec(a).log10() if name == "log" else dec(a).ln() / Decimal(2).ln())
        if name == "exp":
            if a > 20000:
                raise ExprError("big")
            return Fraction(1) if a == 0 else dec(a).exp()
        if name in ("sin", "cos", "tan"):
            if name == "tan" and abs(math.cos(float(a))) < 1e-14:
                raise ExprError("domain", "tan")
            return exact(_float(getattr(math, name), a))
        if name in ("asin", "acos", "atan"):
            if name != "atan" and abs(a) > 1:
                raise ExprError("domain", name)
            return _float(getattr(math, name), a)
        if name in ("gcd", "lcm"):
            if any(not isinstance(x, Fraction) or x.denominator != 1 for x in args):
                raise ExprError("domain", name)
            return Fraction(getattr(math, name)(*[int(x) for x in args]))
        if name in ("min", "max"):
            return (min if name == "min" else max)(args, key=dec)
        if name == "round":
            return Fraction(int(dec(a).to_integral_value(rounding="ROUND_HALF_UP")))
    raise ExprError("syntax", name)


def apply1(kind, a):
    if kind == "neg":
        return -a
    if kind == "pct":
        return apply2("/", a, Fraction(100))
    if kind == "deg":
        with localcontext() as c:
            c.prec = DIGITS
            return dec(a) * PI / 180
    if kind == "fact":
        if not isinstance(a, Fraction) or a.denominator != 1 or a < 0:
            raise ExprError("domain", "!")
        if a > MAX_FACTORIAL:
            raise ExprError("big")
        return Fraction(math.factorial(int(a)))
    raise ExprError("syntax", kind)


def constant(name):
    if name == "i":
        raise ExprError("domain", "i")
    if name == "π":
        return PI
    with localcontext() as c:
        c.prec = DIGITS
        return Decimal(1).exp()


def value(x, env=None):
    k = x[0]
    if k == "num":
        return x[1]
    if k == "var":
        if env and x[1] in env:
            return env[x[1]]
        raise ExprError("syntax", x[1])
    if k == "const":
        return constant(x[1])
    if k == "bin":
        # 100 + 20 % : 20 % of what comes before, as on a calculator
        if x[1] in "+-" and x[3][0] == "pct":
            a = value(x[2], env)
            return apply2(x[1], a, apply2("*", a, value(x[3], env)))
        return apply2(x[1], value(x[2], env), value(x[3], env))
    if k == "fn":
        return call(x[1], [value(a, env) for a in x[2:]])
    return apply1(k, value(x[1], env))


# ---------------------------------------------------------------- second reading: reverse Polish notation
def rpn(toks):
    out, ops, prev = [], [], None
    prec = {**PREC, "neg": 3}
    args = []  # for each open bracket: arguments of a function, None for a plain one

    def pop():
        o = ops.pop()
        out.append(o)

    for t in toks:
        kind, v = t
        operand_before = prev is not None and (prev[0] in ("num", "var", "const") or prev in (("op", ")"), ("op", "!"), ("op", "%"), ("op", "°")))
        if kind in ("num", "var", "const"):
            out.append(t)
        elif kind == "fn":
            ops.append(("fn", v))
        elif v == "(":
            args.append(1 if prev and prev[0] == "fn" else None)
            ops.append(("(", None))
        elif v in ",;" and args:
            while ops[-1][0] != "(":
                pop()
            args[-1] += 1
        elif v == ")":
            while ops and ops[-1][0] != "(":
                pop()
            if not ops:
                raise ExprError("syntax", ")")
            ops.pop()
            n = args.pop()
            if n is not None:
                out.append(("call", ops.pop()[1], n))
        elif v in "!%°":
            out.append(("post", {"!": "fact", "%": "pct", "°": "deg"}[v]))
        else:
            if v in "+-" and not operand_before:
                if v == "-":
                    ops.append(("op", "neg"))
                prev = t
                continue
            while ops and ops[-1][0] != "(" and (ops[-1][0] == "fn" and prec[v] < 3 or ops[-1][0] == "op" and (
                    prec[ops[-1][1]] > prec[v] or prec[ops[-1][1]] == prec[v] and v != "^")):
                pop()
            ops.append(("op", v))
        prev = t
    while ops:
        if ops[-1][0] == "(":
            raise ExprError("unfinished", ")")
        pop()
    return out


def rpn_value(toks, env=None):
    st = []  # (value, is it a plain percentage)
    try:
        for t in rpn(toks):
            if t[0] in ("num", "var", "const"):
                st.append((value(t, env), False))
            elif t[0] == "post":
                st.append((apply1(t[1], st.pop()[0]), t[1] == "pct"))
            elif t[0] in ("call", "fn"):
                n = t[2] if t[0] == "call" else 1
                a, st = [x[0] for x in st[-n:]], st[:-n]
                st.append((call(t[1], a), False))
            elif t[1] == "neg":
                st.append((-st.pop()[0], False))
            else:
                (b, pct), (a, _) = st.pop(), st.pop()
                st.append((apply2(t[1], a, apply2("*", a, b) if pct and t[1] in "+-" else b), False))
    except IndexError:
        raise ExprError("syntax") from None
    if len(st) != 1:
        raise ExprError("syntax")
    return st[0][0]


def same(a, b):
    if isinstance(a, Fraction) and isinstance(b, Fraction):
        return a == b
    a, b = dec(a), dec(b)
    return abs(a - b) <= max(abs(a), abs(b), Decimal(1)) * Decimal(10) ** -12


def compute(s, lang="fr"):
    """(tree, value), read twice; ExprError when it cannot be computed or the readings differ."""
    toks = tokens(s, lang, variables="")
    x = parse_tokens(toks)
    v = value(x)
    if not same(v, rpn_value(toks)):
        raise ExprError("syntax", "the two readings differ")
    return x, v


# ---------------------------------------------------------------- writing it back
SHOW = {"*": " × ", "/": " / ", "+": " + ", "-": " − ", "·": " × ", "mod": " mod ", "^": "^"}


def show(x, lang="fr", parent=0, right=False):
    k = x[0]
    if k == "num":
        v = x[1]
        if isinstance(v, Fraction) and v.denominator > 1 and fmt(v, lang).startswith("≈"):
            s, p = f"{fmt(v.numerator, lang)}/{fmt(v.denominator, lang)}", 2
        else:
            s, p = fmt(v, lang), 9
        return f"({s})" if (v < 0 and (parent or right)) or p < parent or p == 2 and (parent == 2 and right or parent > 2) else s
    if k in ("var", "const"):
        return x[1]
    if k == "neg":
        s = "−" + show(x[1], lang, 3)
        return f"({s})" if parent else s
    if k == "bin":
        p = PREC[x[1]]
        if x[1] == "·" and x[3][0] in ("var", "const") and x[2][0] == "num":
            s = show(x[2], lang, p) + show(x[3], lang, p)
        elif x[1] == "^" and x[3][0] == "bin":
            s = show(x[2], lang, p + 1) + f"^({show(x[3], lang)})"
        elif x[1] == "^" and x[3][0] == "num" and isinstance(x[3][1], Fraction) and x[3][1].denominator == 1 and 0 <= x[3][1] <= 9:
            s = show(x[2], lang, p + 1) + "⁰¹²³⁴⁵⁶⁷⁸⁹"[int(x[3][1])]
        else:
            s = show(x[2], lang, p) + SHOW[x[1]] + show(x[3], lang, p + (x[1] != "^"), x[1] in "-/")
        return f"({s})" if p < parent else s
    if k == "fn":
        name = {"sqrt": "√", "gcd": "pgcd" if lang == "fr" else "gcd", "lcm": "ppcm" if lang == "fr" else "lcm", "cbrt": "∛"}.get(x[1], x[1])
        if name in "√∛" and x[2][0] == "num" and x[2][1] >= 0 and not show(x[2], lang).count("/"):
            return name + show(x[2], lang)
        return f"{name}({' ; '.join(show(a, lang) for a in x[2:])})"
    return show(x[1], lang, 5) + {"fact": "!", "pct": " %", "deg": "°"}[k]


def reduce(x):
    """One round: every operation whose operands are numbers is done."""
    k = x[0]
    if k in ("num", "var"):
        return x
    if k == "const":
        return x
    if k in ("pct", "deg"):
        return ("num", value(x)) if k == "pct" and x[1][0] == "num" else x
    kids = x[2:] if k in ("bin", "fn") else x[1:]
    if k == "bin" and x[1] in "+-" and x[3][0] == "pct":
        return ("num", value(x))
    if all(a[0] == "num" for a in kids):
        v = value(x)
        return ("num", v) if isinstance(v, Fraction) else x
    head = x[:2] if k in ("bin", "fn") else x[:1]
    return head + tuple(reduce(a) for a in kids)


def steps(x, lang="fr", most=6):
    """The calculation written line by line, ending before the result."""
    out = [show(x, lang)]
    while x[0] != "num" and len(out) <= most:
        y = reduce(x)
        if y == x or y[0] == "num":
            break
        x = y
        s = show(x, lang)
        if s != out[-1]:
            out.append(s)
    return out


def written(v, lang="fr", digits=4):
    """A result: exact when it can be written, the fraction and its rounded value otherwise."""
    if isinstance(v, Fraction) and v.denominator > 1:
        s = fmt(v, lang, digits)
        if s.startswith("≈"):
            return f"{fmt(v.numerator, lang)}/{fmt(v.denominator, lang)} {s}" if v.denominator < 10 ** 6 else s
        return s
    if isinstance(v, Decimal):
        return "≈ " + approx(v, lang, digits)
    return fmt(v, lang, digits)
