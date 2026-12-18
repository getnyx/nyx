"""Paired PHP recurrences and controls for the source-only qualification."""


def recursion():
    stairs = ("function SELF(int $n): int { if ($n <= 1) return $n; "
              "return SELF($n-1) + SELF($n-2); }")
    yield "guard", stairs, stairs.replace("$n <= 1", "$n <= 1 || $n > 4")

    ternary = "function SELF(int $n): int { return $n < 3 ? 1 : SELF($n-3) + SELF($n-1); }"
    yield "ternary", ternary, ternary.replace("$n < 3", "$n === 0")

    duplicate = ("function SELF(int $n): int { if ($n <= 0) return 1; "
                 "return SELF($n-1) + SELF($n-1); }")
    yield "duplicate", duplicate, duplicate.replace("return SELF($n-1) +", "return 2 *")

    choose = ("function SELF(int $n, int $k): int { if ($k === 0 || $k === $n) return 1; "
              "return SELF($n-1,$k-1) + SELF($n-1,$k); }")
    yield "triangle", choose, choose.replace("$k-1", "2*$k").replace("$n-1,$k)", "$n-1,2*$k+1)")

    grid = ("function SELF(int $x, int $y): int { if ($x === 0 || $y === 0) return 1; "
            "return SELF($x-1,$y) + SELF($x,$y-1); }")
    yield "grid", grid, grid.replace("return SELF", "if ($x > $y) return SELF").replace(" + ", "; return ")

    locals_ = stairs.replace("return SELF($n-1) +", "$a = SELF($n-1); return $a +")
    yield "local", locals_, locals_.replace("return $a +", "$n--; return $a +")

    match = ("function SELF(int $n): int { return match ($n) { "
             "0, 1 => $n, default => SELF($n-1) + SELF($n-2) }; }")
    yield "match", match, match.replace("0, 1", "0, 2")

    qualified = stairs.replace("return SELF", r"return \SELF")
    yield "qualified", qualified, qualified.replace(r"\SELF", r"\Other\SELF")

    static = ("class StepsSELF { public static function SELF(int $n): int { "
              "if ($n < 2) return 1; return self::SELF($n-1) + self::SELF($n-2); } }")
    yield "static", static, static.replace("self::", "static::")

    private = ("class PathsSELF { private function SELF(int $n): int { "
               "if ($n < 2) return 1; return $this->SELF($n-1) + $this->SELF($n-2); } }")
    yield "private", private, private.replace("private", "public")
