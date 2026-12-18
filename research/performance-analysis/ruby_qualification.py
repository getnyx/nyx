"""Score the Ruby performance and database rules on paired examples.

The local Ruby CLI checks syntax only. Scores describe these regression cases.
"""

import hashlib
import json
import subprocess

from ruby_read_cases import files, http, queries
from ruby_recursion_cases import recursion
from source_qualification import qualify


def wrap(expression, prefix="return [] unless keys.is_a?(Array); ", loop="rows.map"):
    return f"def SELF(rows, keys); {prefix}{loop} {{ |x| {expression} }}; end"


def searches():
    for method in ("include?", "index", "find_index", "rindex"):
        expr = f"keys.{method}(x)"
        yield method + " type", wrap(expr), wrap(expr, prefix="return [] unless keys.is_a?(Hash); ")
        expr = f"data.{method} x"
        prefix = "return unless keys.kind_of?(::Array); data = keys; "
        yield method + " alias", wrap(expr, prefix), wrap("keys.clear; " + expr, prefix)
    yield "probe", wrap("keys.any? { |key| key == x }"), wrap("keys.any? { |key| key != x }")
    yield "helper", wrap("Lookup.contains(keys, x)", ""), wrap("keys.key?(x)", "")


def reductions():
    for method in ("sum", "min", "max"):
        expr = f"keys.{method}"
        yield method + " modified", wrap(expr), wrap("keys << x; " + expr)
        yield method + " cached", wrap(expr + "()"), wrap("result ||= " + expr)
        yield method + " branch", wrap(expr + " if x"), wrap(expr + " if false")
    yield "conditional", wrap("keys.sum", loop="rows.each"), wrap("keys.sum; break")


def copies():
    for method in ("reverse", "rotate"):
        expr = "keys." + method
        for suffix in ("[x]", ".first", ".last", ".length"):
            yield method + suffix, wrap(expr + suffix), wrap("saved << " + expr)
        yield method + " mutation", wrap(expr + "[0]"), wrap("keys.delete(x); " + expr + "[0]")


def growth():
    for op in ("out +=", "out = out +"):
        for chunk in ("[x]", "[x, 0]", "[x, x]", "[:tag, x]", "[true, x, nil]"):
            src = "def SELF(rows); out = []; rows.each { |x| " + op + " " + chunk + " }; out; end"
            control = src.replace(op, "out.concat") if op == "out +=" else src.replace(op, "saved = out; " + op)
            yield op + chunk, src, control


def threads():
    for method in ("new", "start", "fork"):
        expr = f"Thread.{method}(x) {{ |v| consume(v) }}"
        yield method + " join", wrap(expr, ""), wrap(expr + ".join", "")
        yield method + " limit", wrap(expr, "", "rows.each"), wrap("gate.wait; " + expr, "")
        yield method + " batch", wrap(expr.replace("Thread", "::Thread"), ""), wrap(expr, "", "rows.each_slice(3)")
    expr = "workers << Thread.new { consume(x) }"
    yield "workers", wrap(expr, "workers = []; "), wrap(expr + ".value", "workers = []; ")


SUITE = {
    "repeated_linear_search": searches, "invariant_computation": reductions,
    "repeated_allocation": copies, "growing_concatenation": growth,
    "unbounded_threads": threads, "overlapping_recursion": recursion,
    "sequential_read": files,
    "http_request_in_loop": http, "query_in_loop": queries,
}


def materialize(root):
    lines = ["require_relative 'lookup'", "require 'net/http'", "class ReadUser < ActiveRecord::Base; end"]
    labels = {}
    for rule, examples in SUITE.items():
        pair = [{}, {}]
        for i, (case, positive, negative) in enumerate(examples()):
            for side, source in enumerate((positive, negative)):
                if "\n" in source or "SELF" not in source or case in pair[side]:
                    raise ValueError((rule, case))
                lines.append(source.replace("SELF", f"case_{rule}_{i}_{side}"))
                pair[side][case] = f"report.rb:{len(lines)}"
        if any(len(group) != 10 for group in pair):
            raise ValueError(rule)
        labels[f"perf.ruby.{rule}"] = pair
    sources = {
        "report.rb": "\n".join(lines) + "\n",
        "lookup.rb": ("module Lookup\n  def self.contains(keys, x)\n"
                      "    return false unless keys.is_a?(Array)\n    keys.include?(x)\n  end\nend\n"),
    }
    for path, source in sources.items():
        (root / path).write_text(source)
        subprocess.run(["ruby", "--disable-gems", "-c", path], cwd=root, check=True, stdout=subprocess.DEVNULL)
    return labels, hashlib.sha256(json.dumps([sources, labels], sort_keys=True).encode()).hexdigest()


def edit(root):
    path = root / "lookup.rb"
    path.write_text(path.read_text().replace("keys.include?(x)", "false"))


if __name__ == "__main__":
    qualify(__doc__, materialize, edit, "items(rows)")
