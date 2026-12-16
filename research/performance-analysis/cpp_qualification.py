"""Score the C++ preview on paired C++17 source examples.

Clang checks syntax with local declarations for curl and SQLite. The generated
fixtures are never linked or executed. Scores apply to this suite only.
"""

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from cpp_read_cases import HEADERS, files, http, queries, stubs
from cpp_recursion_cases import recursion
from source_qualification import qualify


VECTOR = "std::vector<int>"
STRING = "std::string"
SET = "std::unordered_set<int>"
HELPER = "int contains(const std::vector<int>& keys, int ch)"


def total(body, setup="", *, keys=VECTOR, rows=VECTOR, item="int"):
    return (f"int SELF(const {rows}& rows, const {keys}& keys) {{ int total = 0; {setup}"
            f"for ({item} row : rows) {{ {body} }} return total; }}")


def searches():
    indexed = total("total += keys.count(row);", keys=SET)
    for prefix in ("", "c"):
        first, last = f"keys.{prefix}begin()", f"keys.{prefix}end()"
        for api in ("find", "count"):
            call = f"std::{api}({first}, {last}, row)"
            test = f" != {last}" if api == "find" else " != 0"
            case = f"{api} {prefix}begin"
            if prefix:
                body = f"auto found = {call}; total += found{test};"
                yield case + " once", total(body), total(body + " break;")
            else:
                yield case + " index", total(f"if ({call}{test}) ++total;"), indexed
    alias = total("total += std::count(data.begin(), data.end(), row);", "const auto& data = keys; ")
    changing = alias.replace("const auto&", "auto").replace("total +=", "data.push_back(row); total +=")
    yield "range alias", alias, changing
    backwards = total("total += std::find(keys.rbegin(), keys.rend(), row) != keys.rend();")
    yield "reverse iterators", backwards, backwards.replace("keys.rbegin()", "keys.rend()")
    loop = total("for (int key : keys) { if (key == row) { ++total; break; } }")
    yield "explicit probe", loop, loop.replace(" break;", "")
    for api in ("find", "rfind"):
        body = f"total += keys.{api}(row) != std::string::npos;"
        yield ("string " + api, total(body, keys=STRING, rows=STRING, item="char"),
               total("total += keys.count(row);", keys="std::unordered_set<char>", rows=STRING, item="char"))
    yield "helper", total("total += contains(keys, row);"), indexed


def invariants():
    for prefix in ("", "c"):
        first, last = f"keys.{prefix}begin()", f"keys.{prefix}end()"
        for api in ("accumulate", "min_element", "max_element"):
            args = ", 0" if api == "accumulate" else ""
            call = f"std::{api}({first}, {last}{args})"
            test = "" if api == "accumulate" else f" != {last}"
            setup = f"auto value = {call}; "
            body = f"total += value{test};"
            label = f"{api} {prefix}begin"
            yield label + " cached", total(setup + body), total(body, setup)
            if api == "accumulate" or not prefix:
                yield (label + " per row", total(f"total += {call}{test};"),
                       total(f"total += {call}{test};".replace("keys.", "row."),
                             rows=f"std::vector<{VECTOR}>", item="const auto&"))


def copies():
    for source, kind in ((VECTOR, "auto"), (VECTOR, "const auto"), (VECTOR, VECTOR),
                         (STRING, "auto")):
        setup = f"{kind} tmp = keys; "
        label = f"{source} {kind}"
        size = total(setup + "total += tmp.size();", keys=source)
        ref = "const " + kind.removeprefix("const ") + "& tmp = keys; "
        yield label + " reference", size, size.replace(setup, ref)
        empty = "total += tmp.empty();"
        repeated = total(setup + empty, keys=source)
        if kind == "auto" and source == VECTOR:
            yield label + " escape", repeated, repeated.replace(empty, "consume(tmp); " + empty)
        elif kind == VECTOR:
            yield label + " mutated", repeated, repeated.replace(empty, "tmp.push_back(row); " + empty)
        else:
            yield label + " hoisted", repeated, total(empty, setup, keys=source)
    for kind, method in (("auto", "size"), ("std::string", "empty")):
        row_copy = (f"int SELF(const std::vector<std::string>& rows) {{ int total = 0; "
                    f"for ({kind} row : rows) {{ total += row.{method}(); }} return total; }}")
        yield "item " + method, row_copy, row_copy.replace(f"{kind} row", f"const {kind}& row")


def growth():
    def loop(chunk, rows=VECTOR, item="int"):
        return (f"std::string SELF(const {rows}& rows) {{ std::string out; "
                f"for ({item} row : rows) {{ out = out + {chunk}; }} return out; }}")

    for chunk in ('"x"', '"ab"', '"abc"', '"item"', "'x'", "'0'", "' '", "'!'"):
        source = loop(chunk)
        if chunk.startswith('"'):
            yield chunk + " append", source, source.replace("out = out +", "out +=")
        else:
            yield chunk + " push", source, source.replace(f"out = out + {chunk}", f"out.push_back({chunk})")
    chars = loop("row", STRING, "char")
    yield "characters", chars, chars.replace("out = out +", "out +=")
    words = loop("row", "std::vector<std::string>", "const auto&")
    yield "strings", words, words.replace("out = out +", "out =")


WORKERS = ("worker", "render", "save", "process", "load")


def threads():
    join = "for (auto& t : jobs) t.join();"
    for api in ("emplace_back", "push_back"):
        items = ("int", "auto", "const int", "const auto", "const auto&")
        for worker, item, label in zip(WORKERS, items, ("serial", "join", "batch", "no join", "one")):
            args = f"{worker}, row"
            if api == "push_back":
                args = f"std::thread({args})"
            launch = f"jobs.{api}({args});"
            source = (f"void SELF(const {VECTOR}& rows) {{ std::vector<std::thread> jobs; "
                      f"for ({item} row : rows) {{ {launch} }} {join} }}")
            if label == "serial":
                control = source.replace(launch, f"{worker}(row);")
            elif label == "join":
                control = source.replace(join, "").replace(launch, launch + " jobs.back().join();")
            elif label == "batch":
                flush = f"if (jobs.size() == 4) {{ {join} jobs.clear(); }}"
                control = source.replace(launch, launch + " " + flush)
            elif label == "no join":
                control = source.replace("t.join()", "t.detach()")
            else:
                control = source.replace(launch, launch + " break;")
            yield api + " " + label, source, control


SUITE = {
    "repeated_linear_search": searches, "invariant_computation": invariants,
    "repeated_allocation": copies, "growing_concatenation": growth,
    "unbounded_threads": threads, "overlapping_recursion": recursion,
    "sequential_read": files, "http_request_in_loop": http, "query_in_loop": queries,
}


def materialize(root):
    lines = HEADERS.splitlines() + [
        "#include <algorithm>", "#include <numeric>", "#include <thread>", "#include <unordered_set>",
        HELPER + ";", "void consume(std::vector<int>);", *(f"void {name}(int);" for name in WORKERS),
    ]
    labels = {}
    for rule, examples in SUITE.items():
        pair = [{}, {}]
        for i, (case, positive, negative) in enumerate(examples()):
            if positive == negative:
                raise ValueError((rule, case))
            for side, source in enumerate((positive, negative)):
                if "\n" in source or "SELF" not in source or case in pair[side]:
                    raise ValueError((rule, case))
                lines.append(source.replace("SELF", f"case_{rule}_{i}_{side}"))
                pair[side][case] = f"report.cpp:{len(lines)}"
        if any(len(group) != 10 for group in pair):
            raise ValueError(rule)
        labels[f"perf.cpp.{rule}"] = pair
    sources = {
        "report.cpp": "\n".join(lines) + "\n",
        "lookup.cpp": ("#include <algorithm>\n#include <vector>\n" + HELPER
                       + " { return std::find(keys.begin(), keys.end(), ch) != keys.end(); }\n"),
    }
    for path, source in sources.items():
        (root / path).write_text(source)
    with tempfile.TemporaryDirectory() as includes:
        stubs(Path(includes))
        subprocess.run(["clang++", "-std=c++17", "-pedantic-errors", "-fsyntax-only", "-I", includes,
                        *sources], cwd=root, check=True)
    return labels, hashlib.sha256(json.dumps([sources, labels], sort_keys=True).encode()).hexdigest()


def edit(root):
    path = root / "lookup.cpp"
    path.write_text(path.read_text().replace("std::find(keys.begin(), keys.end(), ch) != keys.end()", "0"))


if __name__ == "__main__":
    qualify(__doc__, materialize, edit, "rows.size()")
