"""Score C preview rules on paired source examples.

Clang checks C11 syntax with local declarations for curl and SQLite.
The fixtures are never linked or executed. Scores apply to this suite only.
"""

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from c_read_cases import HEADERS, files, http, queries, stubs
from c_recursion_cases import recursion
from source_qualification import qualify


LOOP = "for (size_t i = 0; i < n; ++i)"


def total(params, body, setup=""):
    return (f"size_t SELF({params}, size_t n) {{ size_t count = 0; {setup}"
            f"{LOOP} {{ {body} }} return count; }}")


def searches():
    inputs = "const unsigned char *rows, const char *keys"
    for api in ("strchr", "strrchr", "memchr"):
        length = ", k" if api == "memchr" else ""
        params = inputs + (", size_t k" if length else "")
        call = f"{api}(keys, rows[i]{length})"
        found = total(params, f"if ({call} != NULL) ++count;")
        yield api + " per item", found, found.replace("*keys", "**keys").replace("(keys,", "(keys[i],")

        if api != "memchr":
            local = total(params, f"const void *p = {call}; count += p == NULL;")
            yield api + " small bound", local, local.replace("i < n", "i < 4")

        alias = total(params, "count += " + call.replace("keys", "data") + " != NULL;",
                      "const char *data = keys; ")
        yield api + " alias", alias, alias.replace("count += ", "data = keys + i; count += ")
    probe = total("const unsigned char *rows, const unsigned char *keys, size_t k",
                  "for (size_t j = 0; j < k; ++j) { if (keys[j] == rows[i]) { ++count; break; } }")
    yield "probe", probe, probe.replace(" break;", "")
    yield ("helper", total(inputs, "count += contains(keys, rows[i]);"),
           total("const unsigned char *rows, const unsigned char *known", "count += known[rows[i]];"))


def lengths():
    params = "const char *keys"
    for label, expr in (
        ("sum", "count += strlen(keys);"),
        ("comparison", "if (strlen(keys) > i) ++count;"),
        ("local", "size_t len = strlen(keys); count += i < len;"),
        ("offset", "count += i + strlen(keys);"),
        ("empty", "count += strlen(keys) == 0;"),
    ):
        src = total(params, expr)
        yield label + " cached", src, total(params, expr.replace("strlen(keys)", "length"),
                                           "size_t length = strlen(keys); ")
        alias = total(params, expr.replace("keys", "data"), "const char *data = keys; ")
        yield label + " per item", alias, total("const char **keys", expr.replace("keys", "keys[i]"))


def scratch():
    for api in ("malloc", "calloc"):
        def alloc(size):
            return f"malloc({size})" if api == "malloc" else f"calloc({size}, 1)"

        def loop(width="width", on_failure="break", byte="1", reset=""):
            params = "size_t width, " if width == "width" else ""
            return (f"void SELF({params}size_t n) {{ {LOOP} {{ unsigned char *buf = {alloc(width)}; "
                    f"if (!buf) {on_failure}; {reset}buf[0] = {byte}; free(buf); }} }}")

        dynamic = loop()
        yield (api + " varying width", dynamic,
               dynamic.replace("size_t width", "const size_t *sizes").replace("width", "sizes[i]"))
        fixed = loop("64", byte="i")
        yield api + " stack", fixed, fixed.replace(f"*buf = {alloc('64')}; if (!buf) break;",
                                                  "buf[64];").replace(" free(buf);", "")
        skipped = loop("128", "continue")
        yield api + " small bound", skipped, skipped.replace("i < n", "i < 3")
        returned = loop(on_failure="return", byte="'x'")
        yield (api + " escape", returned,
               returned.replace("free(buf);", "consume(buf); free(buf);"))
        reset = loop("32", reset="memset(buf, 0, 32); ")
        yield api + " partial reset", reset, reset.replace("0, 32", "0, 16")


def growth():
    for chunk in ('"x"', '"ab"', '"abc"', '"item"', "rows[i]"):
        params = "const char **rows, " if chunk == "rows[i]" else ""
        src = (f"void SELF(char *out, {params}size_t n) {{ out[0] = 0; "
               f"{LOOP} {{ strcat(out, {chunk}); }} }}")
        yield chunk + " overwrite", src, src.replace("strcat", "strcpy")
        small = src.replace("out[0] = 0", r"out[0] = '\0'")
        yield chunk + " small bound", small, small.replace("i < n", "i < 4")


def threads():
    for label, params, context in (
        ("shared", "void *ctx, ", "ctx"),
        ("none", "", "NULL"),
        ("slots", "int *ctx, ", "&ctx[i]"),
        ("items", "void **ctx, ", "ctx[i]"),
        ("strings", "char **ctx, ", "ctx[i]"),
    ):
        create = f"pthread_create(&threads[i], NULL, worker, {context});"
        src = (f"void SELF(pthread_t *threads, {params}size_t n) {{ "
               f"{LOOP} {{ {create} }} }}")
        yield label + " join", src, src.replace(create, create + " pthread_join(threads[i], NULL);")
        small = src.replace("NULL, worker", "0, worker")
        yield label + " small bound", small, small.replace("i < n", "i < 4")


SUITE = {
    "repeated_linear_search": searches, "invariant_computation": lengths,
    "repeated_allocation": scratch, "growing_concatenation": growth,
    "unbounded_threads": threads, "overlapping_recursion": recursion,
    "sequential_read": files, "http_request_in_loop": http, "query_in_loop": queries,
}


def materialize(root):
    lines = HEADERS.splitlines() + [
        "#include <string.h>", "#include <stdlib.h>", "#include <pthread.h>",
        "int contains(const char *keys, int ch);",
        "void *worker(void *);", "void consume(unsigned char *);",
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
                pair[side][case] = f"report.c:{len(lines)}"
        if any(len(group) != 10 for group in pair):
            raise ValueError(rule)
        labels[f"perf.c.{rule}"] = pair
    sources = {
        "report.c": "\n".join(lines) + "\n",
        "lookup.c": ("#include <string.h>\n"
                     "int contains(const char *keys, int ch) { return strchr(keys, ch) != NULL; }\n"),
    }
    for path, source in sources.items():
        (root / path).write_text(source)
    with tempfile.TemporaryDirectory() as includes:
        stubs(Path(includes))
        subprocess.run(["clang", "-std=c11", "-pedantic-errors", "-fsyntax-only", "-I", includes,
                        *sources], cwd=root, check=True)
    return labels, hashlib.sha256(json.dumps([sources, labels], sort_keys=True).encode()).hexdigest()


def edit(root):
    path = root / "lookup.c"
    path.write_text(path.read_text().replace("strchr(keys, ch) != NULL", "0"))


if __name__ == "__main__":
    qualify(__doc__, materialize, edit, "n")
