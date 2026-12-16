"""Paired C11 recurrences and controls for source qualification."""


def recursion():
    stairs = "int SELF(int n) { if (n <= 1) return n; return SELF(n-1) + SELF(n-2); }"
    yield "guard", stairs, stairs.replace("n <= 1", "n <= 1 || n > 4")

    ternary = "unsigned SELF(unsigned n) { return n < 3 ? 1 : SELF(n-3) + SELF(n-1); }"
    yield "unsigned", ternary, ternary.replace("n < 3", "n < 2")

    duplicate = "long SELF(long n) { if (n <= 0) return 1; return SELF(n-1) + SELF(n-1); }"
    yield "duplicate", duplicate, duplicate.replace("return SELF(n-1) +", "return 2 *")

    choose = ("int SELF(int n, int k) { if (k == 0 || k == n) return 1; "
              "return SELF(n-1,k-1) + SELF(n-1,k); }")
    yield "triangle", choose, ("int SELF(int n, int k) { if (n <= 0) return k; "
                               "return SELF(n-1,2*k) + SELF(n-1,2*k+1); }")

    grid = ("int SELF(unsigned x, unsigned y) { if (!x || !y) return 1; "
            "return SELF(x-1,y) + SELF(x,y-1); }")
    yield "grid", grid, grid.replace(" + ", " || ")

    local = stairs.replace("return SELF(n-1) +", "const int a = SELF(n-1); return a +")
    yield "local", local, local.replace("return a +", "n--; return a +")

    switch = stairs.replace("if (n <= 1) return n;", "switch (n) { case 0: case 1: return n; }")
    yield "switch", switch, switch.replace("case 1:", "case 2:")

    direct = stairs.replace("int n", "const int n")
    indirect = direct.replace("return SELF", "int (*call)(int) = SELF; return call")
    yield "direct", direct, indirect.replace("+ SELF", "+ call")

    split = "long SELF(long n) { if (n > 1) { return SELF(n-1) + SELF(n-2); } else return 1; }"
    yield "integral", split, split.replace("long n", "double n")

    three = stairs.replace("<= 1", "< 3").replace("SELF(n-2)", "SELF(n-2) + SELF(n-3)")
    memo = three.replace("return SELF", "static int cache[64]; "
                         "if (n < 64 && cache[n]) return cache[n]; int v = SELF")
    yield "memo", three, memo.replace("; }", "; if (n < 64) cache[n] = v; return v; }")
