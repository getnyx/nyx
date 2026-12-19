"""Paired C++17 recurrences and controls for source qualification."""


def recursion():
    stairs = "int SELF(int n) { if (n <= 1) return n; return SELF(n-1) + SELF(n-2); }"
    yield "initializer", stairs, stairs.replace("if (n", "if (int n = 1; n")

    steps = "static unsigned SELF(unsigned n) { return n < 3 ? 1 : SELF(n-3) + SELF(n-1); }"
    yield "unsigned", steps, steps.replace("n < 3", "n < 2")

    twice = "long SELF(long n) { if (!n) return 1; return SELF(n-1) + SELF(n-1); }"
    yield "duplicate", twice, twice.replace("return SELF(n-1) +", "return 2 *")

    choose = ("int SELF(int n, int k) { if (k == 0 || k == n) return 1; "
              "return SELF(n-1,k-1) + SELF(n-1,k); }")
    yield "triangle", choose, ("int SELF(int n, int k) { if (n <= 0) return k; "
                               "return SELF(n-1,2*k) + SELF(n-1,2*k+1); }")

    grid = ("int SELF(unsigned x, unsigned y) { if (!x or !y) return 1; "
            "return SELF(x-1,y) + SELF(x,y-1); }")
    yield "grid", grid, grid.replace(" + ", " and ")

    local = stairs.replace("return SELF(n-1) +", "const int a = SELF(n-1); return a +")
    yield "local", local, local.replace("const int a", "static const int a")

    switch = ("long long SELF(int n) { switch (n) { case 0: case 1: return n; "
              "default: return SELF(n-1) + SELF(n-2); } }")
    yield "switch", switch, switch.replace("switch (n)", "switch (int n = 0; n)")

    direct = stairs.replace("int n", "const int n")
    yield "value", direct, direct.replace("const int n", "const int& n")

    split = "inline long SELF(long n) { if (n > 1) return SELF(n-1) + SELF(n-2); else return 1; }"
    yield "overload", split, "long SELF(int); " + split

    three = stairs.replace("<= 1", "< 3").replace("SELF(n-2)", "SELF(n-2) + SELF(n-3)")
    memo = three.replace("return SELF", "static int cache[64]; "
                         "if (n < 64 && cache[n]) return cache[n]; int v = SELF")
    yield "memo", three, memo.replace("; }", "; if (n < 64) cache[n] = v; return v; }")
