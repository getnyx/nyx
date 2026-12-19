"""Paired Ruby recurrences and controls for the source-only qualification."""


def recursion():
    stairs = ("def SELF(n); return unless n.is_a?(Integer); return n if n < 2; "
              "SELF(n-1) + SELF(n-2); end")
    yield "integer", stairs, stairs.replace("Integer", "Numeric")
    yield "cap", stairs.replace("if n < 2", "unless n >= 2"), stairs.replace("n < 2", "n < 2 || n > 4")

    duplicate = ("def SELF(n); raise ArgumentError unless n.instance_of?(Integer); "
                 "return 1 if n <= 0; SELF(n-1) + SELF(n-1); end")
    yield "duplicate", duplicate, duplicate.replace("SELF(n-1) +", "2 *")

    choose = ("def SELF(n,k); return unless n.is_a?(Integer) && k.is_a?(Integer); "
              "return 1 if k == 0 || k == n; SELF(n-1,k-1) + SELF(n-1,k); end")
    yield "triangle", choose, choose.replace("k-1", "2*k").replace("n-1,k)", "n-1,2*k+1)")

    grid = ("def SELF(x,y); return unless x.is_a?(Integer); return unless y.is_a?(Integer); "
            "return 1 if x == 0 || y == 0; SELF(x-1,y) + SELF(x,y-1); end")
    yield "grid", grid, grid.replace(" + ", " || ")

    locals_ = stairs.replace("SELF(n-1) +", "a = SELF(n-1); return a +")
    yield "local", locals_, locals_.replace("return a +", "n -= 1; return a +")

    ternary = stairs.replace("return n if n < 2;", "n < 2 ? n :")
    yield "ternary", ternary, ternary.replace("n < 2", "n == 0")

    case = stairs.replace("return n if n < 2;", "case n; when 0, 1; n; else;") + "; end"
    yield "case", case, case.replace("0, 1", "0, 2")

    explicit = stairs.replace("SELF(n-", "self.SELF(n-")
    yield "receiver", explicit, explicit.replace("self.", "other.")

    memo = stairs.replace("return n if n < 2;", "if n < 2; n; else;") + "; end"
    yield "memo", memo, memo.replace("else;", "else; @cache[n] ||=")
