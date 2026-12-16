"""Exercise Java checks and their controls through the public CLI.

Run python3 -B research/performance-analysis/java_qualification.py --binary PATH --check.
All generated fixtures are scanned as source. None of their I/O or tasks execute.
"""

import hashlib
import json

from java_read_cases import files, http, queries
from source_qualification import qualify


def searches():
    for typ in ("Integer", "String"):
        for api in ("contains", "indexOf", "lastIndexOf"):
            prefix = f"static void SELF(List<{typ}> rows, List<{typ}> keys) {{ for ({typ} x : rows) {{ "
            call = f"keys.{api}(x);"
            yield typ + api, prefix + call + " } }", prefix + "keys.add(x); " + call + " } }"
    for compare in ("x == k", "k == x"):
        src = ("static int SELF(int[] rows, int[] keys) { int hits = 0; for (int x : rows) "
               "for (int k : keys) if (" + compare + ") { hits++; break; } return hits; }")
        yield compare, src, src.replace("break;", "")
    src = ("static void SELF(String[] rows, ArrayList<String> keys) { var alias = keys; "
           "for (int i = 0; i < rows.length; ++i) alias.contains(rows[i]); }")
    yield "alias", src, src.replace("rows.length", "4")
    collect = "var out = new ArrayList<Integer>(); for (int x : rows) if (!CHECK) out.add(x); return out; }"
    prefix = "static List<Integer> SELF(List<Integer> rows, "
    yield ("helper", prefix + "List<Integer> keys) { " + collect.replace("CHECK", "Lookup.contains(keys, x)"),
           prefix + "Set<Integer> keys) { " + collect.replace("CHECK", "keys.contains(x)"))


def reductions():
    for typ in ("Integer", "String"):
        for api in ("max", "min"):
            src = (f"static void SELF(List<{typ}> rows, List<{typ}> keys) {{ "
                   f"for (var x : rows) {{ Collections.{api}(keys); }} }}")
            yield typ + api, src, src.replace("Collections.", "keys.add(x); Collections.")
    for typ in ("int", "long"):
        src = (f"static void SELF({typ}[] rows, {typ}[] keys) {{ "
               "for (var x : rows) { Arrays.stream(keys).sum(); } }")
        yield typ + "Sum", src, src.replace("Arrays.stream", "keys[0] = x; Arrays.stream")
    for call in ('x.matches("abc")', 'x.replaceAll("abc", "xyz")',
                 'Pattern.matches("abc", x)', 'Pattern.compile("abc").matcher(x).find()'):
        src = "static void SELF(String[] rows) { for (String x : rows) " + call + "; }"
        yield call, src, src.replace('"abc"', "x")


def copies():
    for typ in ("int", "String"):
        for copy in ("keys.clone()", "Arrays.copyOf(keys, keys.length)"):
            for use in (".length", "[0]"):
                prefix = f"static void SELF(int[] rows, {typ}[] keys) {{ for (int i : rows) {{ "
                yield (typ + copy + use, prefix + f"var value = {copy}{use}; }} }}",
                       prefix + f"keep({copy}); }} }}")
    for copy, read in (("keys.toArray()", ".length"), ("new ArrayList<>(keys)", ".get(0)")):
        prefix = "static void SELF(int[] rows, List<Integer> keys) { for (var i : rows) "
        yield copy, prefix + "{ var v = " + copy + read + "; } }", prefix + "keep(" + copy + "); }"


def growth():
    for expr in ('"a"', '"π"', '"🚀"', "'x'", 'x'):
        for add in ("out += ", "out = out + "):
            prefix = "static String SELF(String[] rows) { "
            src = prefix + 'String out = ""; for (String x : rows) ' + add + expr + "; return out; }"
            if add == "out += ":
                control = (prefix + "var out = new StringBuilder(); for (String x : rows) "
                           f"out.append({expr}); return out.toString(); }}")
            else:
                control = src.replace("out = out + ", "out = String.valueOf(").replace("; return out;", "); return out;")
            yield add + expr, src, control


def recursion():
    for a, b in ((1, 2), (1, 3), (2, 1), (1, 1), (2, 3)):
        for typ in ("int", "long"):
            prefix = f"static {typ} SELF({typ} n) {{ if (n < {max(a, b)}) return 1; "
            left, right = f"SELF(n - {a})", f"SELF(n - {b})"
            yield (f"{a}-{b}-{typ}", prefix + f"return {left} + {right}; }}",
                   prefix + f"if (n % 2 == 0) return {left}; return {right}; }}")


def tasks():
    for typ in ("String", "int", "long", "Integer", "byte[]"):
        start = f"static void SELF({typ}[] rows, Executor bounded) {{ "
        fire = start + "for (var x : rows) CompletableFuture.runAsync(() -> keep(x)); }"
        yield typ + "wait", fire, fire.replace("x));", "x)).join();")
        collect = (start + "var pending = new ArrayList<CompletableFuture<Integer>>(); "
                   "for (var x : rows) pending.add(CompletableFuture.supplyAsync(() -> score(x))); }")
        yield typ + "executor", collect, collect.replace("score(x)", "score(x), bounded")


SUITE = {
    "repeated_linear_search": searches, "invariant_computation": reductions,
    "repeated_allocation": copies, "growing_concatenation": growth,
    "overlapping_recursion": recursion, "unbounded_tasks": tasks,
    "sequential_read": files, "http_request_in_loop": http, "query_in_loop": queries,
}


def materialize(root):
    lines = [
        "package report;",
        "import java.util.*; import java.util.concurrent.*; import java.util.regex.Pattern;",
        "import java.net.*; import java.net.http.*; import java.sql.*;",
        "import java.nio.file.*; import java.nio.charset.StandardCharsets;",
        "class Report {",
        "static void keep(Object value) {}",
        "static int score(Object value) { return value.hashCode(); }",
    ]
    labels = {}
    for rule, examples in SUITE.items():
        pair = [{}, {}]
        for i, (case, positive, negative) in enumerate(examples()):
            for side, source in enumerate((positive, negative)):
                if "\n" in source or "SELF" not in source:
                    raise ValueError((rule, case))
                lines.append(source.replace("SELF", f"case_{rule}_{i}_{side}"))
                pair[side][case] = f"Report.java:{len(lines)}"
        if any(len(group) != 10 for group in pair):
            raise ValueError(rule)
        labels[f"perf.java.{rule}"] = pair
    sources = {
        "Report.java": "\n".join(lines + ["}"]) + "\n",
        "Lookup.java": ("package report;\nimport java.util.List;\nclass Lookup {\n"
                        "static boolean contains(List<Integer> keys, int x) { return keys.contains(x); }\n}\n"),
    }
    for path, source in sources.items():
        (root / path).write_text(source)
    return labels, hashlib.sha256(json.dumps([sources, labels], sort_keys=True).encode()).hexdigest()


def edit(root):
    path = root / "Lookup.java"
    path.write_text(path.read_text().replace("keys.contains(x)", "false"))


if __name__ == "__main__":
    qualify(__doc__, materialize, edit, "len(rows)")
