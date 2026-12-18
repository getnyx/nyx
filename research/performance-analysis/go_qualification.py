"""Score paired Go cases through the public scanner.

Run python3 -B research/performance-analysis/go_qualification.py --binary PATH --check.
The fixtures are source inputs only. The scores apply to this regression suite.
"""

import hashlib
import json

from source_qualification import qualify

LOOP = "for _, x := range rows"
INDEXED = "for i := 0; i < len(rows); i++"


def searches():
    for api, kind in (("slices.Contains", "int"), ("slices.Index", "uint"),
                      ("slices.Contains", "string"), ("slices.Index", "int32"),
                      ("bytes.IndexByte", "byte"), ("strings.IndexByte", "byte")):
        haystack = "string" if api.startswith("strings") else "[]" + kind
        name = api + kind
        prefix = f"(rows []{kind}, keys {haystack}) {{ {LOOP} {{ "
        yield (name, prefix + f"_ = {api}(keys, x)" + " } }",
               prefix + f"_ = {api}(keys, x); break" + " } }")
    # Keep the two-file filter from GO.md in the indexed replay suite.
    output = " []int { var out []int; " + LOOP + " { if !"
    collect = " { out = append(out, x) } }; return out }"
    yield ("helper", "(rows, keys []int)" + output + "contains(keys, x)" + collect,
           "(rows []int, known map[int]bool)" + output + "known[x]" + collect)
    for test in ("x == key", "key == x"):
        source = "(rows, keys []int) int { hits := 0; " + LOOP + " { for _, key := range keys { if " + test
        yield test, source + " { hits++; break } } }; return hits }", source + " { hits++ } } }; return hits }"
    source = "(rows, keys []int) { alias := keys; " + INDEXED
    yield "alias", source + " { _ = slices.Index(alias, rows[i]) } }", source + " { alias[0]++; _ = slices.Index(alias, rows[i]) } }"


def invariant():
    for api in ("Min", "Max"):
        for typ in ("int", "string", "byte"):
            call = f"_ = slices.{api}(keys)"
            prefix = f"(rows, keys []{typ}) {{ {LOOP} {{ "
            yield api + typ, prefix + call + "; _ = x } }", prefix + "keys[0] = x; " + call + " } }"
    for api, typ, call in (
        ("Match", "[]byte", '_, _ = regexp.Match("a", x)'),
        ("MatchString", "string", '_, _ = regexp.MatchString("a", x)'),
        ("MustCompile", "string", '_ = regexp.MustCompile("a").MatchString(x)'),
        ("POSIX", "string", '_ = regexp.MustCompilePOSIX("a").FindString(x)'),
    ):
        prefix = f"(rows []{typ}) {{ {LOOP} {{ "
        yield api, prefix + call + " } }", prefix + call.replace('"a"', 'string(x)') + " } }"


def copies():
    for api, typ in (("slices", "int"), ("slices", "string"), ("slices", "uint"),
                     ("slices", "int32"), ("bytes", "byte")):
        for read in ("len({})", "{}[0]"):
            call = f"{api}.Clone(keys)"
            prefix = f"(rows, keys []{typ}) {{ for range rows {{ "
            yield api + typ + read, prefix + "_ = " + read.format(call) + " } }", prefix + "keep(" + call + ") } }"


def growth():
    for init in ('out := ""', "var out string"):
        for expr in ('"x"', '"go"', '"π"', '"abc"', 'x'):
            loop = LOOP if expr == 'x' else 'for range rows'
            prefix = "(rows []string) string { "
            add = "out += " if init.startswith("var") else "out = out + "
            yield (init + expr, prefix + init + "; " + loop + " { " + add + expr + " }; return out }",
                   prefix + "var out strings.Builder; " + loop + " { out.WriteString(" + expr + ") }; return out.String() }")


def recursion():
    for a, b in ((1, 2), (1, 3), (2, 3), (1, 1), (3, 2)):
        for typ in ("uint", "int"):
            prefix = f"(n {typ}) int {{ if n < {max(a, b)} {{ return 1 }}; "
            left, right = f"SELF(n - {a})", f"SELF(n - {b})"
            yield (f"{a}-{b}-{typ}", prefix + f"return {left} + {right} }}",
                   prefix + f"if n % 2 == 0 {{ return {left} }}; return {right} }}")


def launches():
    for typ in ("int", "string", "uint", "[]byte", "uint32"):
        for args in ("x", "0, x"):
            stmt = f"go work({args})"
            prefix = f"(rows []{typ}) {{ {LOOP} {{ "
            yield typ + args, prefix + stmt + " } }", prefix + "limit <- true; " + stmt + " } }"


def paths():
    for expr in ('x', '"base/" + x', 'x + "/tail"'):
        yield LOOP, expr
    yield "for i := range rows", "rows[i]"
    yield INDEXED, "rows[i]"


def files():
    for api in ("ReadFile", "Stat"):
        for loop, expr in paths():
            prefix = f"(rows []string) {{ {loop} {{ "
            body = f"_, _ = os.{api}({expr}) }} }}"
            yield api + loop + expr, prefix + body, prefix + "time.Sleep(1); " + body


def http():
    for api in ("http", "client"):
        for loop, expr in paths():
            prefix = f"(rows []string, client *http.Client) {{ {loop} {{ "
            body = f"{api}.Get({expr}) }} }}"
            yield api + loop + expr, prefix + body, prefix + "time.Sleep(1); " + body


def queries():
    for api in ("QueryRow", "QueryRowContext"):
        for where in ("id = ?", "id = $1", "owner = ? LIMIT 1", "uid = $1 ORDER BY id", "id = ? AND active = 1"):
            context = "ctx, " if api.endswith("Context") else ""
            prefix = "(rows []int, db *sql.DB, ctx context.Context) { var name string; " + LOOP + " { "
            stmt = f'db.{api}({context}"SELECT name FROM users WHERE {where}", x).Scan(&name)'
            yield api + where, prefix + stmt + " } }", prefix + stmt.replace(", x)", ", 7)") + "; _ = x } }"


SUITE = {
    "repeated_linear_search": searches, "invariant_computation": invariant,
    "repeated_allocation": copies, "growing_concatenation": growth,
    "overlapping_recursion": recursion, "unbounded_goroutines": launches,
    "sequential_read": files, "http_request_in_loop": http, "query_in_loop": queries,
}


def materialize(root):
    lines = [
        "package report",
        'import ("slices"; "bytes"; "strings"; "regexp"; "time"; "os"; "net/http"; "database/sql"; "context")',
        "func keep(any) {}",
        "func work(...any) {}",
        "var limit = make(chan bool, 4)",
    ]
    labels = {}
    for rule, examples in SUITE.items():
        pair = [{}, {}]
        for i, (case, positive, negative) in enumerate(examples()):
            for side, source in enumerate((positive, negative)):
                name = f"case_{rule}_{i}_{side}"
                lines.append("func " + name + source.replace("SELF", name))
                pair[side][case] = f"report.go:{len(lines)}"
        if any(len(group) != 10 for group in pair):
            raise ValueError(rule)
        labels[f"perf.go.{rule}"] = pair
    sources = {
        "report.go": "\n".join(lines) + "\n",
        "lookup.go": 'package report\nimport "slices"\nfunc contains(keys []int, x int) bool { return slices.Contains(keys, x) }\n',
    }
    for path, source in sources.items():
        (root / path).write_text(source)
    return labels, hashlib.sha256(json.dumps([sources, labels], sort_keys=True).encode()).hexdigest()


def edit(root):
    path = root / "lookup.go"
    path.write_text(path.read_text().replace("slices.Contains(keys, x)", "false").replace('import "slices"', ''))


if __name__ == "__main__":
    qualify(__doc__, materialize, edit, "len(rows)")
