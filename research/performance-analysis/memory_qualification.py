"""Score the four full-review memory rules on paired synthetic Python and Rust.

Run python3 -B research/performance-analysis/memory_qualification.py --binary PATH.
A positive repeatedly rebuilds an accumulating prefix, copies a container for
a read, or recreates reusable scratch storage. A negative avoids that work or
needs the storage, e.g. to save snapshots. Paired counterexamples need not
produce identical output. These are regression examples. Precision estimates
for real projects require a separate held-out evaluation.

Lines prefixed with + or - appear only in that variant. A * after this optional
prefix marks the candidate in each function. Strip all markers before scanning.
There is at most one memory cause per line, including on the two controls for
the pre-existing Rust rules.
"""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from measure import isolated_environment


CASES = {
    "growing_concatenation.py": """
def offsets(widths: list[int]):
    result: list[int] = [0]
    position = 0
    for width in widths:
        position += width
+*        result = result + [position]
-*        result.append(position)
    return result

def flatten(pages: list[list[int]]):
    values: list[int] = []
    for page in pages:
+*        values = values + page
-*        values.extend(page)
    return values

def accepted(scores: list[int]):
    passed: list[int] = []
    for score in scores:
        if score > 50:
+*            passed = passed + [score]
-*            passed += [score]
    return passed

def history(events: list[str]):
    log: list[str] = []
-    versions = []
    for event in events:
-        versions.append(log)
*        log = log + [event]
+    return log
-    return versions, log

def route(stops: list[str]):
    names: list[str] = []
    for stop in stops:
-        names = ["origin"]
*        names = names + [stop]
    return names

def reverse(samples: list[int]):
    out: list[int] = list()
    remaining = len(samples)
    while remaining:
        remaining -= 1
+*        out = (out + [samples[remaining]])
-*        out.append(samples[remaining])
    return out

def packet(segments: list[bytes]):
+    payload: bytes = b""
+    for segment in segments:
+*        payload = payload + segment
-*    payload = b"".join(segments)
    return payload

def payload(blocks: list[bytes]):
    data: bytes = b"v1"
    for block in blocks:
+*        data = data + block
-*        data = b"v1" + block
    return data

def flags(enabled: list[bool]):
+    mask: bytes = bytes()
-    mask: bytearray = bytearray()
    for flag in enabled:
        if flag:
+*            mask = mask + b"1"
-*            mask.extend(b"1")
+    return mask
-    return bytes(mask)

def transcript(chunks: list[bytes]):
    body: bytes = b""
-    checkpoints = []
    for chunk in chunks:
*        body = body + chunk
-        checkpoints.append(body)
+    return body
-    return checkpoints

def frames(parts: list[bytes]):
    buffer: bytes = b""
    i = 0
    while i < len(parts):
-        buffer = b"frame:"
*        buffer = buffer + parts[i]
        i += 1
    return buffer

def records(lines: list[bytes]):
+    text: bytes = b""
-    text = bytearray()
    for line in lines:
+*        text = text + line + b";"
-*        text.extend(line)
-        text.append(59)
+    return text
-    return bytes(text)
""",
    "growing_concatenation.rs": """
-use std::fmt::Write;

fn path(segments: &[&str]) -> String {
    let mut out = String::new();
    for segment in segments {
+*        out = format!("{out}/{segment}");
-*        write!(out, "/{segment}").unwrap();
    }
    out
}

fn flatten(fragments: &[&str]) -> String {
    let mut text: String = String::new();
    for fragment in fragments {
+*        text = format!("{}{}", text, fragment);
-*        text.push_str(fragment);
    }
    text
}

fn serial(parts: &[u32]) -> String {
    let mut code = String::from("S");
    for part in parts {
-        code.clear();
*        code = format!("{}-{:02}", code, part);
    }
    code
}

+fn transcript(lines: &[&str]) -> String {
-fn transcript(lines: &[&str], history: &mut Vec<String>) {
    let mut log = String::new();
    for line in lines {
*        log = format!("{log}{}", line);
-        history.push(std::mem::take(&mut log));
    }
+    log
}

fn route(stops: &[String]) -> String {
    let mut names = String::from("origin");
    for stop in stops {
        if !stop.is_empty() {
+*            names = format!("{} -> {}", names, stop);
-*            names = format!("origin -> {}", stop);
        }
    }
    names
}

fn list(tags: &[&str]) -> String {
    let mut text = String::new();
    for tag in tags {
+*        text = format!("{prefix}[{tag}]", prefix = text);
-*        write!(text, "[{tag}]").unwrap();
    }
    text
}

fn events(changes: &[&str]) -> String {
    let mut log = String::new();
    for change in changes {
+*        log = log.clone() + change;
-*        log += change;
    }
    log
}

fn label(suffixes: &[String]) -> String {
    let mut id: String = String::from("item");
    for suffix in suffixes {
+*        id = id.clone() + suffix;
-*        id = id + suffix;
    }
    id
}

fn indent(width: usize) -> String {
    let mut spaces = String::new();
    for _ in 0..width {
+*        spaces = spaces.clone() + " ";
-*        spaces.push(' ');
    }
    spaces
}

+fn chain(words: &[&str]) -> String {
-fn chain(words: &[&str], archive: &mut Vec<String>) -> String {
    let mut text = String::new();
    for word in words {
+*        text = text.clone() + word;
-*        let next = text.clone() + word;
-        archive.push(text);
-        text = next;
    }
    text
}

fn reverse(parts: &[&str]) -> String {
    let mut i = parts.len();
    let mut text = String::new();
    while i > 0 {
        i -= 1;
-        text = String::new();
*        text = format!("{}{}", text, parts[i]);
    }
    text
}

fn records(lines: &[String]) -> String {
    let mut data = String::new();
    for line in lines {
+*        data = data.clone() + line + ";";
-*        write!(data, "{line};").unwrap();
    }
    data
}
""",
    "repeated_allocation.py": """
def in_bounds(indices: list[int], page: list[int]):
    valid = 0
    for index in indices:
+*        valid += 0 <= index < len(list(page))
-*        valid += 0 <= index < len(page)
    return valid

def overflow(sizes: list[int], header: tuple[int, ...]):
    extra = 0
    for size in sizes:
+*        width = len(list(header))
-*        width = len(header)
        extra += max(0, size - width)
    return extra

def billed(ids: list[int], records: list[str]):
    cost = 0
-    snapshots = {}
    for key in ids:
*        batch = records.copy()
        cost += len(batch)
-        snapshots[key] = batch
+    return cost
-    return cost, snapshots

def running(indices: list[int], weights: list[int]):
    score = 0
    for index in indices:
*        current = weights.copy()
-        current[index] += score
        score += current[index]
    return score

def checksum(offsets: list[int], data: list[int]):
    sum_bytes = 0
    for offset in offsets:
+*        sum_bytes += list(data)[offset]
-*        sum_bytes += data[offset]
    return sum_bytes

def nearest(indices: list[int], positions: list[int]):
    distance = 0
    for i in indices:
+*        distance += positions[:][i]
-*        distance += positions[i]
    return distance

def sample(indices: list[int], values: list[int]):
    total = 0
-    callbacks = []
    for index in indices:
*        page = values[:]
        total += page[index]
-        callbacks.append(lambda copy=page: copy)
+    return total
-    return total, callbacks

def capacity(widths: list[int], entries: list[str]):
    total = 0
    for width in widths:
+*        total += width * len(entries[:])
-*        total += width * len(entries)
    return total

def frames(tags: list[int]):
    checksum = 0
-    packets = []
    for tag in tags:
*        frame = bytearray(512)
        frame[0] = tag
        checksum ^= frame[0]
-        packets.append(frame)
+    return checksum
-    return checksum, packets

def first_bytes(values: list[int], size: int):
    total = 0
-    buf = None
    for value in values:
+*        buf = bytearray(size)
-        if buf is None:
-*            buf = bytearray(size)
        buf[0] = value
        total += buf[0]
    return total

def ticks(samples: list[int], template: bytes):
    count = 0
    for sample in samples:
*        chunk = bytearray(len(template))
        chunk[0] = sample
        count += len(chunk)
-        yield chunk
+    return count

def bins(keys: list[int], width: int):
    hits = 0
-    rows = []
    for key in keys:
*        counts = [0] * width
        counts[key] = 1
        hits += counts[key]
-        rows.append(counts)
+    return hits
-    return hits, rows
""",
    "repeated_allocation.rs": """
fn in_bounds(ids: &[usize], entries: &[u8]) -> usize {
    let mut valid = 0;
    for id in ids {
+*        let count = entries.to_vec().len();
-*        let count = entries.len();
        if *id < count { valid += 1; }
    }
    valid
}

fn missing(keys: &[u32], label: String) -> usize {
    let mut total = 0;
    for key in keys {
+*        let text = label.clone();
-*        let text = &label;
        if *key == 0 || text.is_empty() { total += 1; }
    }
    total
}

+fn lengths(widths: &[usize], name: &str) -> usize {
-fn lengths(widths: &[usize], name: &str, copies: &mut Vec<String>) -> usize {
    let mut total = 0;
    for width in widths {
*        let line = name.to_owned();
        total += width + line.len();
-        copies.push(line);
    }
    total
}

+fn headers(counts: &[usize], header: Vec<u8>) -> usize {
-fn headers(counts: &[usize], header: Vec<u8>, send: impl Fn(Vec<u8>)) -> usize {
    let mut total = 0;
    for count in counts {
*        let block = header.clone();
        total += count * block.len();
-        send(block);
    }
    total
}

fn checksum(indices: &[usize], data: &[u16]) -> u16 {
    let mut value = 0;
    for index in indices {
+*        value ^= data.to_vec()[*index];
-*        value ^= data[*index];
    }
    value
}

fn gather(indices: &[usize], samples: Vec<u32>) -> u32 {
    let mut mask = 0;
    for &index in indices {
+*        mask |= samples.clone()[index];
-*        mask |= samples[index];
    }
    mask
}

+fn accumulate(indices: &[usize], values: &[i32]) -> i32 {
-fn accumulate(indices: &[usize], values: &[i32], save: impl Fn(Vec<i32>)) -> i32 {
    let mut total = 0;
    for i in indices {
*        let batch = values.to_vec();
        total += batch[*i];
-        save(batch);
    }
    total
}

fn apply(values: &[u8], template: &[u8]) -> u8 {
    let mut tag = 0;
    for value in values {
+*        let block = template.to_owned();
-*        let mut block = template.to_owned();
-        block[0] = *value;
        tag ^= block[0] | value;
    }
    tag
}

fn padded(tags: &[u8], width: usize) -> usize {
    let mut used = 0;
-    let mut frame = Vec::<u8>::new();
    for tag in tags {
+*        let mut frame = Vec::<u8>::with_capacity(width);
-        frame.clear();
-*        frame.reserve(width);
        frame.push(*tag);
        frame.resize(width, 0);
        used += frame.len();
    }
    used
}

+fn display(names: &[&str], prefix: &str) -> usize {
-fn display(names: &[&str], prefix: &str, rows: &mut Vec<String>) -> usize {
    let mut total = 0;
    for name in names {
*        let mut text = String::with_capacity(prefix.len());
        text.push_str(prefix);
        text.push_str(name);
        total += text.len();
-        rows.push(text);
    }
    total
}

+fn bins(keys: &[usize], width: usize) -> u8 {
-fn bins(keys: &[usize], width: usize, rows: &mut Vec<Vec<u8>>) -> u8 {
    let mut mask = 0;
    for key in keys {
*        let mut counts = vec![0u8; width];
        counts[*key] = 1;
        mask |= counts[*key];
-        rows.push(counts);
    }
    mask
}

+fn pack(pages: &[u16], source: &[u8]) -> usize {
-fn pack(pages: &[u16], source: &[u8], send: impl Fn(Vec<u16>)) -> usize {
    let mut used = 0;
    for page in pages {
*        let mut block: Vec<u16> = Vec::with_capacity(source.len());
        block.push(*page);
        used += block.len();
-        send(block);
    }
    used
}
""",
}

CLONE = "perf.rust.redundant_buffer_clone"
CAPACITY = "perf.rust.repeated_buffer_allocation"
CONTROLS = {
    CLONE: """
fn max_width(entries: Vec<u16>, widths: &[usize]) -> usize {
    let mut largest = 0;
    for width in widths {
*        let total = entries.clone().len() + width;
        largest = largest.max(total);
    }
    largest
}
""",
    CAPACITY: """
fn tags(rows: &[u8]) -> usize {
    let mut used = 0;
    for row in rows {
*        let mut frame = Vec::<u8>::with_capacity(512);
        frame.push(*row);
        used += frame.len();
    }
    used
}
""",
}


def write_source(root, name, template, variant):
    lines = []
    functions = []
    sites = {}
    for line in template.strip().splitlines():
        if line.startswith(("+", "-")):
            if line[0] != variant:
                continue
            line = line[1:]
        if line.startswith(("def ", "fn ")):
            functions.append(line.split("(", 1)[0].split()[1])
        if line.startswith("*"):
            if not functions or functions[-1] in sites:
                raise ValueError(f"Unexpected label in {name} at line {len(lines) + 1}")
            sites[functions[-1]] = f"{name}:{len(lines) + 1}"
            line = line[1:]
        lines.append(line)
    if list(sites) != functions:
        raise ValueError(f"Expected one labelled site in each function in {name}")
    source = "\n".join(lines) + "\n"
    if name.endswith(".py"):
        compile(source, name, "exec")
    path = root / name
    path.parent.mkdir(exist_ok=True)
    path.write_text(source)
    return sites


def materialize(root):
    labels = {}
    for name, source in CASES.items():
        language = "python" if name.endswith(".py") else "rust"
        rule = f"perf.{language}.{Path(name).stem}"
        positive = write_source(root, f"positive/{name}", source, "+")
        negative = write_source(root, f"negative/{name}", source, "-")
        if positive.keys() != negative.keys() or len(positive) < 10:
            raise ValueError(f"Expected at least ten pairs for {rule}")
        labels[rule] = positive, negative
    controls = {}
    for rule, source in CONTROLS.items():
        sites = write_source(root, f"{rule.split('.')[-1]}.rs", source, None)
        controls[rule] = Counter(sites.values())
    return labels, controls


def scan(binary, root, env, rules, full):
    cmd = [binary, "scan", root, "--all", "--index", "off", "--no-verify",
           "--quiet", "--format", "json"]
    if full:
        cmd.append("--performance")
    report = json.loads(subprocess.check_output(cmd, cwd=root, env=env))
    advisories = report.get("performance_advisories", [])
    if full and advisories:
        raise ValueError("Full review unexpectedly returned automatic advisories")
    hits = {rule: Counter() for rule in rules}
    for item in report["findings"] + advisories:
        rule = item["id"]
        if rule in hits:
            name = (root / item["path"]).relative_to(root)
            hits[rule][f"{name}:{item['line']}"] += 1
    return hits


def score(positive, negative, hits):
    # Award one match per positive. Every excess report counts against
    # precision, including duplicates and reports on unlabelled lines.
    expected = Counter(positive.values())
    tp = sum((expected & hits).values())
    found = sum(hits.values())
    return dict(positives=len(positive), negatives=len(negative), full=found,
                true_positives=tp, true_negatives=sum(s not in hits for s in negative.values()),
                precision=tp / found if found else None, recall=tp / len(positive),
                false_positives=sorted((hits - expected).elements()),
                misses={name: site for name, site in positive.items() if site not in hits})


def duplicates(hits):
    # Include established rules even when their column anchors differ.
    causes = defaultdict(list)
    for rule, sites in hits.items():
        for site in sites.elements():
            causes[site].append(rule)
    return {site: sorted(ids) for site, ids in sorted(causes.items()) if len(ids) > 1}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--check", action="store_true",
                        help="Require clean controls, no leakage and one finding per "
                             "positive with every negative quiet")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve() / "sample"
        root.mkdir()
        labels, controls = materialize(root)
        home = root.parent / "home"
        home.mkdir()
        env = isolated_environment(home)
        rules = [*labels, *controls, "perf.rust.unbounded_vec_growth"]
        auto = scan(binary, root, env, rules, False)
        full = scan(binary, root, env, rules, True)
    if hashlib.sha256(binary.read_bytes()).hexdigest() != digest:
        raise ValueError("Binary changed during qualification")
    results = {rule: score(*sites, full[rule]) for rule, sites in labels.items()}
    # All memory candidates remain full-only, including Rust clone-for-length.
    leakage = {rule: sorted(hits.elements()) for rule, hits in auto.items()
               if hits}
    errors = {
        rule: dict(missing=sorted((expected - full[rule]).elements()),
                   unexpected=sorted((full[rule] - expected).elements()))
        for rule, expected in controls.items() if full[rule] != expected
    }
    extra = duplicates(full)
    sample = hashlib.sha256(json.dumps([CASES, CONTROLS], sort_keys=True).encode()).hexdigest()
    print(json.dumps(dict(binary_sha256=digest, sample_sha256=sample, rules=results,
                          automatic_leaks=sum(map(len, leakage.values())),
                          leaked_sites=leakage, duplicate_memory_causes=len(extra),
                          duplicate_sites=extra, control_errors=errors), indent=2))
    if args.check and (leakage or extra or errors or any(
            s["false_positives"] or s["misses"] for s in results.values())):
        raise SystemExit("Memory qualification failed")


if __name__ == "__main__":
    main()
