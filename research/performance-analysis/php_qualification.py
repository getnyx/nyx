"""Score PHP performance and database rules on paired source-only examples.

A local PHP 8+ CLI checks the syntax of the generated fixtures. Nyx does
not execute the fixtures. Scores describe this regression suite only.
"""

import hashlib
import json
import subprocess

from php_read_cases import files, http, queries
from php_recursion_cases import recursion
from source_qualification import qualify


def wrap(statement, *, prefix="", loop="foreach ($rows as $x)"):
    return ("function SELF(array $rows, array $keys) { " + prefix
            + loop + " { " + statement + " } }")


def searches():
    for op in ("in_array", "array_search"):
        call = f"{op}($x,$keys,true)"
        yield op + " strict", wrap(call + ";"), wrap(call.replace("true", "false") + ";")
        yield op + " alias", wrap(call.replace("$keys", "$a") + ";", prefix="$a=$keys; "), \
            wrap("$a[]=$x; " + call.replace("$keys", "$a") + ";", prefix="$a=$keys; ")
        yield op + " indexed", wrap(call.replace("$x", "$rows[$i]") + ";",
                                   loop="for ($i=0;$i<count($rows);$i++)"), \
            wrap("if (false) " + call + ";")
        yield op + " qualified", wrap("\\" + call.upper().replace("$X", "$x").replace("$KEYS", "$keys") + ";"), \
            wrap("unset($keys[0]); " + call + ";")
    probe = "foreach($keys as $key) { if($key === $x) { $hits++; break; } }"
    yield "probe", wrap(probe, prefix="$hits=0; "), wrap(probe.replace("break;", ""), prefix="$hits=0; ")
    start = "function SELF(array $rows, array $keys) { $out=[]; foreach($rows as $x) { if (!"
    end = ") $out[]=$x; } return $out; }"
    yield "helper", start + "contains($keys, $x)" + end, start + "isset($keys[$x])" + end


def reductions():
    for api in ("array_sum", "array_product", "min", "max"):
        expr = f"$out[]={api}($keys);"
        yield api + " modified", wrap(expr), wrap("$keys[]=$x; " + expr)
        yield api + " cached", wrap(expr.replace("$keys", "$data"), prefix="$data=$keys; "), \
            wrap("$result ??= " + expr.split("=")[1])
    yield "keyed", wrap("$out[$k]=min($keys);", loop="foreach ($rows as $k=>$x)"), \
        wrap("if(!isset($total)) $total=min($keys);")
    yield "by reference", wrap(r"$out[]=\MAX($keys);"), wrap("$keys2=&$keys; $out[]=max($keys);")


def copies():
    for api in ("array_reverse($keys)", "array_reverse($keys,true)", "array_keys($keys)"):
        for use in ("count({})", "{}[0]", "{}[$x]"):
            read = "$out[]=" + use.format(api) + ";"
            control = ("$snapshots[]=" + api + ";" if use == "count({})" else
                       "array_push($keys,$x); " + read)
            yield api + use, wrap(read), wrap(control)
    yield "alias", wrap("$out[]=array_reverse($table)[0];", prefix="$table=$keys; "), \
        wrap("$out[]=array_values($keys)[0];")


def growth():
    for rhs in ("array_merge($out,[$x])", r"\array_merge($out,[$x, 0])",
                "ARRAY_MERGE($out,array($x))", "[...$out,$x]", "array_merge($out,[$x,$x])"):
        for loop in ("foreach ($rows as $x)", "foreach ($rows as $i=>$x)"):
            src = wrap("$out=" + rhs + ";", prefix="$out=[]; ", loop=loop)
            control = (src.replace("$out=" + rhs, "$out[]=$x") if "=>" in loop
                       else src.replace("$out=[]", "$out=['initial']"))
            yield loop + rhs, src, control


SUITE = {
    "repeated_linear_search": searches, "invariant_computation": reductions,
    "repeated_allocation": copies, "growing_concatenation": growth,
    "overlapping_recursion": recursion, "sequential_read": files,
    "http_request_in_loop": http, "query_in_loop": queries,
}


def materialize(root):
    lines = ["<?php"]
    labels = {}
    for rule, examples in SUITE.items():
        pair = [{}, {}]
        for i, (case, positive, negative) in enumerate(examples()):
            for side, source in enumerate((positive, negative)):
                if "\n" in source or "SELF" not in source or case in pair[side]:
                    raise ValueError((rule, case))
                lines.append(source.replace("SELF", f"case_{rule}_{i}_{side}"))
                pair[side][case] = f"Report.php:{len(lines)}"
        if any(len(group) != 10 for group in pair):
            raise ValueError(rule)
        labels[f"perf.php.{rule}"] = pair
    sources = {
        "Report.php": "\n".join(lines) + "\n",
        "Lookup.php": "<?php\nfunction contains(array $keys, $x): bool { return in_array($x,$keys,true); }\n",
    }
    for path, source in sources.items():
        (root / path).write_text(source)
        subprocess.run(["php", "-n", "-l", path], cwd=root, check=True, stdout=subprocess.DEVNULL)
    return labels, hashlib.sha256(json.dumps([sources, labels], sort_keys=True).encode()).hexdigest()


def edit(root):
    path = root / "Lookup.php"
    path.write_text(path.read_text().replace("in_array($x,$keys,true)", "isset($keys[$x])"))


if __name__ == "__main__":
    qualify(__doc__, materialize, edit, "count($rows)")
