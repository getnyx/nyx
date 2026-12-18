"""Score the two original automatic candidates on labelled synthetic source.

Each +/- marks one positive/negative site for the *automatic* scope. Python
positives call the directly imported time.sleep with a positive numeric literal
in an async body. Rust positives clone an owned standard String or Vec of
primitives solely for len(). Two additional positives cover a direct
`from time import sleep` call and Vec<String>. Stage 7 holds Rust for full review.
Full review may legitimately include other sites. The eight applications are
synthetic scenarios, so these rates cannot establish precision in real projects.
Run with python3 -B research/performance-analysis/qualify.py --binary PATH.
"""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from measure import isolated_environment


RULES = {".py": "perf.python.blocking_sleep", ".rs": "perf.rust.redundant_buffer_clone"}

# One candidate per labelled line. Strip labels before scanning.
CASES = {
    "queue/worker.py": """
import asyncio
import time

async def receive(queue):
    while queue.empty():
+        time.sleep(0.25)
    return queue.get_nowait()

async def dispatch(tasks):
    for task in tasks:
        try:
            await task.start()
        except TimeoutError:
+            time.sleep(2)
            await task.retry()

class Pool:
    async def drain(self):
        self.accepting = False
+        time.sleep(1)
        await self.flush()

    async def lease(self, item):
        async with self.lock:
            if item.busy:
+                time.sleep(0.1)
            return await item.claim()

async def heartbeat(client):
    while await client.ping():
+        time.sleep(15)

async def rebalance(slots):
    for index, slot in enumerate(slots):
        if index % 8 == 7:
+            time.sleep(.05)
        await slot.release()

async def consume(stream):
    async for message in stream:
        if message.deferred:
+            time.sleep(3)
            continue
        yield message

async def settle(job):
    try:
        return await job.run()
    finally:
+        time.sleep(0.5)
        job.close()

def sync_retry():
-    time.sleep(2)

async def delegate():
-    await asyncio.to_thread(time.sleep, 1)

async def checkpoint():
-    await asyncio.sleep(0.2)

async def noop():
-    time.sleep(0)
""",
    "queue/batch.rs": """
+fn pending(ids: Vec<u64>) -> bool { ids.clone().len() > 0 }
+fn remaining(jobs: Vec<usize>, limit: usize) -> usize { limit.saturating_sub(jobs.clone().len()) }
+fn label(topic: String) -> (usize, String) { (topic.clone().len(), topic) }
fn ack(mut bytes: Vec<u8>) -> usize {
    bytes.push(1);
+    let size = bytes.clone().len();
    size + 4
}
+fn schedule(flags: Vec<bool>) -> Vec<u32> { vec![0; flags.clone().len()] }
fn partition(keys: Vec<u32>, workers: usize) -> Option<usize> {
+    keys.clone().len().checked_div(workers)
}
+fn valid(queue: String) -> bool { (1..=128).contains(&queue.clone().len()) }
fn drain(ids: Vec<i64>, send: impl Fn(usize)) {
+    if !ids.is_empty() { send(ids.clone().len()) }
}
-fn share(ids: Vec<u64>) -> (Vec<u64>, Vec<u64>) { (ids.clone(), ids) }
+fn batch_names(names: Vec<String>) -> usize { names.clone().len() }
-fn estimate(ids: &[u64]) -> usize { ids.clone().len() }
-fn inspect(mut ids: Vec<u64>) -> usize { ids.pop(); ids.len() }
""",
    "gateway/proxy.py": """
import time

async def retry(request):
    result = await request()
    if result.status == 429:
+        time.sleep(30)
        return await request()
    return result

async def events(source):
    async for event in source:
        yield event.encode()
+        time.sleep(0.01)

async def warm(connect, hosts):
    for host in hosts:
        await connect(host)
+        time.sleep(5e-2)

async def refresh(cache, fetch):
    if cache.loading:
+        time.sleep(1)
    elif cache.expired:
        cache.value = await fetch()
    return cache.value

class Session:
    @classmethod
    async def open(cls, transport):
        await transport.connect()
+        time.sleep(0.75)
        return cls(transport)

    async def __aexit__(self, *args):
+        time.sleep(2)
        await self.disconnect()

async def sync_once(client, *, delay=True):
    if delay:
+        time.sleep(
            0.2,
        )
    return await client.get()

async def failover(primary, standby):
    for _ in range(3):
        if await primary.ready():
            return primary
+        time.sleep(4)
    else:
        return standby

async def pause(delay):
-    time.sleep(delay)

async def limit(time):
-    time.sleep(30)

async def fallback(clock):
    time = clock
-    time.sleep(1)

async def tunnel(loop):
-    await loop.run_in_executor(None, lambda: time.sleep(2))
""",
    "gateway/packet.rs": """
+fn header_size(name: String, value: &str) -> usize { name.clone().len() + 2 + value.len() }
+fn frames(bytes: Vec<u8>) -> usize { bytes.clone().len().div_ceil(1024) }
fn status(path: String) -> u16 {
+    if path.clone().len() > 2048 { return 414; }
    200
}
fn encode(code: u16) -> String {
    let text: String = code.to_string();
+    format!("{}:{}", text.clone().len(), text)
}
+fn ports(list: Vec<u16>) -> u64 { list.clone().len() as u64 }
fn send(body: Vec<u8>) -> Vec<u8> {
+    let mut frame = Vec::with_capacity(body.clone().len() + 1);
    frame.push(0);
    frame.extend(body);
    frame
}
+async fn log_response(raw: String) { println!("size={}", raw.clone().len()); }
fn check(payload: std::vec::Vec<u8>) -> bool {
+    matches!(payload.clone().len(), 4 | 16)
}
-fn preview(data: Vec<u8>) -> usize { data.clone().into_iter().take(32).len() }
-fn borrowed(body: &String) -> usize { body.clone().len() }
-fn framed(data: std::sync::Arc<Vec<u8>>) -> usize { data.clone().len() }
-fn string_limit(path: String) -> usize { path.clone().trim().len() }
""",
    "studio/player.py": """
import time

class Player:
    async def play(self, frames):
        for frame in frames:
            await self.render(frame)
+            time.sleep(0.016)

    async def __anext__(self):
+        time.sleep(1e-3)
        return await self.read()

    @staticmethod
    async def preview(sound):
        await sound.start()
+        time.sleep(5)
        await sound.stop()

async def countdown(show):
    for n in (3, 2, 1):
        show(n)
+        time.sleep(1.0)
    show(0)

async def fade(levels, mixer):
    while levels:
        mixer.volume = levels.pop()
+        time.sleep(0.025)

async def capture(camera):
    with camera.exposure():
+        time.sleep(0.3)
        return await camera.snap()

async def prebuffer(track):
    if track.stream:
+        time.sleep(.5)
    return await track.load()

def make_export(codec):
    async def export(clip):
        await codec.write(clip)
+        time.sleep(2)
        return codec.result
    return export

async def configure(player):
    def on_finish():
-        time.sleep(1)
    player.on_finish = on_finish

async def pace(rate):
-    time.sleep(1 / rate)

async def animation(runtime):
-    await runtime.time.sleep(1)

async def next_frame():
-    time.sleep(0.0)
""",
    "studio/samples.rs": """
+fn stereo(samples: Vec<i16>) -> bool { samples.clone().len() % 2 == 0 }
fn average(samples: Vec<f32>) -> f32 {
+    samples.iter().sum::<f32>() / samples.clone().len() as f32
}
+fn duration(frames: Vec<u32>) -> std::time::Duration { std::time::Duration::from_millis(frames.clone().len() as u64 * 40) }
+fn markers(ticks: Vec<i32>) -> std::ops::Range<usize> { 0..ticks.clone().len() }
fn poster(title: String) -> String {
+    match title.clone().len() { 0 => "Untitled".into(), _ => title }
}
struct Mixer(usize);
impl Mixer {
+    fn append(&mut self, chunk: Vec<f64>) { self.0 += chunk.clone().len(); }
}
fn overlay(caption: &str) -> Vec<u8> {
    let mut text = String::from(caption);
    text.push('!');
+    vec![0; text.clone().len()]
}
+fn pad(samples: Vec<i8>) -> usize { samples.clone().len().next_power_of_two() }
-fn cover(pixels: Vec<[u8; 3]>) -> usize { pixels.clone().len() }
-fn shared(caption: std::rc::Rc<String>) -> usize { caption.clone().len() }
-fn excerpt(track: Vec<f32>) -> Vec<f32> { track.clone().into_iter().take(100).collect() }
-fn allocated(samples: Vec<i32>) -> usize { samples.clone().capacity() }
""",
    "warehouse/inventory.py": """
import time
from contextlib import asynccontextmanager

@asynccontextmanager
async def reservation(stock):
    await stock.reserve()
+    time.sleep(0.4)
    yield stock
    await stock.release()

async def reconcile(bins):
    for code, count in bins.items():
        if count < 0:
+            time.sleep(1)
            yield code

async def restock(source, sink):
    async with source as truck, sink as shelf:
        await truck.unload(shelf)
+        time.sleep(8)

async def allocate(order):
    for warehouse in order.locations:
        if await warehouse.has(order):
            return warehouse
    else:
+        time.sleep(60)
        return None

async def read_barcode(scanner):
    try:
        await scanner.enable()
    except OSError:
        return None
    else:
+        time.sleep(0.15)
        return scanner.code

async def print_labels(printer, labels):
    for label in labels:
        if not await printer.ready():
+            time.sleep(0.05)
        printer.print(label)

async def retry_upload(send, inventory):
    try:
+        time.sleep(3)
        await send(inventory)
    except ConnectionError:
        return False
    return True

async def find_item(db, sku: str) -> dict:
    if db.reindexing:
+        time.sleep(2.5)
    return await db.lookup(sku)

async def settle(timers):
    for time in timers:
-        time.sleep(1)

async def lease(pool):
    with pool.clock() as time:
-        time.sleep(2)

async def delays():
    from time import sleep
+    sleep(1)

async def lag():
    interval = 1
-    time.sleep(interval)
""",
    "warehouse/stock.rs": """
fn sku(code: String) -> Result<String, &'static str> {
+    if code.clone().len() == 12 { Ok(code) } else { Err("bad SKU") }
}
+fn storage(counts: Vec<u16>) -> usize { counts.clone().len() * std::mem::size_of::<u16>() }
+fn in_range(bins: Vec<i32>, index: usize) -> bool { index < bins.clone().len() }
fn locate(sku: String, offset: usize) -> Option<usize> {
+    offset.checked_add(sku.clone().len())
}
fn fill(mut qty: Vec<i64>) -> Vec<i64> {
+    while qty.clone().len() < 10 { qty.push(0); }
    qty
}
fn describe(warehouse: &str, aisle: usize) -> usize {
    let tag: String = format!("{warehouse}-{aisle}");
+    return tag.clone().len();
}
+fn distinct(ids: Vec<u128>, unique: usize) -> bool { ids.clone().len() == unique }
fn scan_lot(lots: Vec<usize>) -> Option<usize> {
+    let last = lots.clone().len().checked_sub(1)?;
    lots.get(last).copied()
}
-fn regions(ids: std::collections::HashSet<u32>) -> usize { ids.clone().len() }
-fn subset(ids: Vec<u32>) -> usize { let ids = &ids[..]; ids.clone().len() }
-fn boxed(name: Box<str>) -> usize { name.clone().len() }
-fn audit(id: String, db: &mut Vec<String>) -> usize { db.push(id.clone()); id.len() }
""",
    "editor/sync.py": """
import time

async def save(doc):
    if not doc.dirty:
        return
+    time.sleep(0.35)
    await doc.save()

async def paste(clipboard):
    text = await clipboard.read()
    if not text:
+        time.sleep(.1)
        text = await clipboard.read()
    return text

async def stream_changes(doc):
    async for group in doc.groups():
        for change in group:
            yield change
+        time.sleep(0.005)

async def watch(path, publish):
    last = path.stat().st_mtime
    while path.exists():
+        time.sleep(1)
        current = path.stat().st_mtime
        if current != last:
            await publish(current)
            last = current

async def poll_search(query, results):
    while not (matches := await results.fetch(query)):
+        time.sleep(0.2)
    return matches

class Editor:
    async def __aenter__(self):
        await self.acquire()
+        time.sleep(2)
        return self

    async def on_close(self, *, sync: bool):
        if sync and not self.saved:
            await self.push()
+            time.sleep(0.5)

async def join(channel):
    await channel.connect()
+    time.sleep(1_0)
    return channel.users

async def pause():
    import time as clock
-    clock.sleep(1)

async def post_edit():
    pause = time.sleep
-    pause(0.5)

async def choose(clocks):
-    return [time.sleep(1) for time in clocks]

async def snippet():
-    return "time.sleep(1)"
""",
    "editor/text.rs": """
+fn caret(text: String, pos: usize) -> usize { pos.min(text.clone().len()) }
+fn bytes(line: String) -> Result<u16, std::num::TryFromIntError> { u16::try_from(line.clone().len()) }
fn highlight(chars: Vec<char>) -> Vec<usize> {
+    (0..chars.clone().len()).filter(|&i| chars[i].is_uppercase()).collect()
}
+fn empty(text: String) -> bool { text.clone().len() == 0 }
fn apply(line: String, mut offsets: Vec<usize>) -> Vec<usize> {
+    offsets.retain(|&i| i <= line.clone().len());
    offsets
}
+fn gutter(lines: Vec<u32>) -> usize { lines.clone().len().to_string().len() }
fn words(value: String) -> usize {
    let bytes: Vec<u8> = value.into_bytes();
+    bytes.clone().len().div_ceil(8)
}
+fn fits(text: std::string::String) -> bool { text.clone().len() <= 4096 }
-fn width(text: String) -> usize { text.clone().chars().count() }
-fn borrow(text: std::borrow::Cow<'_, str>) -> usize { text.clone().len() }
-fn fallback(text: Option<String>) -> usize { text.clone().unwrap_or_default().len() }
-fn shortcut(text: String) -> usize { let text = [text]; text.clone().len() }
""",
    "sensor/recorder.py": """
import time

async def calibrate(sensor):
    sensor.zero()
+    time.sleep(0.08)
    return sum(await sensor.read()) / 3

async def sample(sensor, count: int):
    readings = []
    for _ in range(count):
+        time.sleep(0.001)
        readings.append(await sensor.read())
    return readings

async def monitor(device, emit):
    while True:
        level = await device.level()
        if level is None:
            break
        if level > 100:
            emit(level)
+            time.sleep(10)

async def reset(bus):
    await bus.disable()
+    time.sleep(2)
    await bus.enable()
+    time.sleep(0.2)
    return await bus.ping()

async def standby():
    import time
+    time.sleep(60)

async def debounce(events):
    async for event in events:
+        time.sleep(0.02)
        if event.active:
            yield event

async def reconnect(port):
    attempts = 0
    while attempts < 5:
        try:
            return await port.open()
        except (TimeoutError, OSError):
            attempts += 1
+            time.sleep(1.5)

async def deferred(loop):
-    loop.call_soon(time.sleep, 1)

async def fake(simulator):
    from unittest.mock import patch
    with patch("time.sleep", simulator):
-        time.sleep(2)

async def emulate(factory):
    async with factory() as time:
-        time.sleep(5)

async def adjust(clock):
    if (time := clock.current()):
-        time.sleep(1)
""",
    "sensor/record.rs": """
+fn paired(temp: Vec<f64>, ticks: &[u64]) -> bool { ticks.len() == temp.clone().len() }
fn encode(samples: Vec<i16>, out: &mut Vec<u8>) {
+    out.extend_from_slice(&samples.clone().len().to_le_bytes());
}
fn truncate(samples: Vec<f32>, size: usize) -> Vec<f32> {
+    let start = samples.clone().len().saturating_sub(size);
    samples[start..].to_vec()
}
fn validate(flags: Vec<bool>, sensors: usize) {
+    assert_eq!(flags.clone().len(), sensors);
}
+fn resize(samples: Vec<i32>, dest: &mut Vec<f32>) { dest.resize(samples.clone().len(), 0.0); }
fn packet(buf: &[u8]) -> usize {
    let data: Vec<u8> = buf.to_vec();
+    data.clone().len() & 0xff
}
+fn interval(stamps: Vec<u64>) -> Option<u64> { Some(*stamps.last()? / stamps.clone().len() as u64) }
+fn slots(channels: Vec<usize>) -> usize { channels.clone().len().clamp(4, 32) }
-fn fixed(raw: [u8; 64]) -> usize { raw.clone().len() }
-fn nested(groups: Vec<Vec<u8>>) -> usize { groups.clone().len() }
-fn ring(data: std::collections::VecDeque<i32>) -> usize { data.clone().len() }
-fn delta(buf: Vec<i16>) -> usize { buf.clone().windows(2).len() }
""",
    "billing/ledger.py": """
import time

async def charge(bank, invoice):
    result = await bank.authorize(invoice)
    if result.pending:
+        time.sleep(5)
        return await result.confirm()
    return result

async def close_batch(batch):
    async with batch.lock():
        await batch.commit()
+        time.sleep(0.6)
        return batch.receipt

async def exchange(rates, currency):
    if currency not in rates:
        await rates.refresh()
+        time.sleep(1)
    return rates[currency]

async def send_digest(accounts, mailer):
    for i in range(0, len(accounts), 50):
        await mailer.send(accounts[i:i+50])
+        time.sleep(3)

async def reconcile(entries):
    async for entry in entries:
        try:
            await entry.match()
        except LookupError:
+            time.sleep(.3)
            yield entry

async def refund(payment):
    if payment.held:
        if not await payment.cancel():
+            time.sleep(20)
        return
    await payment.refund()

async def login(reader, pin):
    if await reader.accept(pin):
        return True
+    time.sleep(2)
    return False

async def archive(bundle):
    await bundle.upload()
+    time.sleep(0.125)  # allow replication
    await bundle.drop_local()

async def facsimile():
    import asyncio as time
-    await time.sleep(5)

async def on_timeout(job):
    try:
        await job()
    except TimeoutError as time:
-        time.sleep(2)

async def backoff(retry):
-    time.sleep(2 ** retry)

async def schedule(loop):
-    loop.call_later(1, time.sleep, 3)
""",
    "billing/amounts.rs": """
+fn fee(items: Vec<i64>, rate: i64) -> i64 { rate * items.clone().len() as i64 }
+fn post(id: String) -> Option<String> { (id.clone().len() == 20).then_some(id) }
fn reserve(amounts: Vec<i128>, receipts: &mut Vec<String>) {
+    receipts.reserve_exact(amounts.clone().len());
}
fn due(debits: Vec<i64>, credits: Vec<i64>) -> std::cmp::Ordering {
+    debits.clone().len().cmp(&credits.len())
}
+fn serial(code: String) -> Option<usize> { code.clone().len().checked_sub(3) }
fn register(keys: Vec<u128>, send: impl Fn(usize, u128)) {
+    for i in 0..keys.clone().len() { send(i, keys[i]); }
}
fn export(id: String) -> impl Fn() -> usize {
+    move || id.clone().len()
}
+fn range(history: Vec<i64>) -> std::ops::RangeInclusive<usize> { 1..=history.clone().len() }
-fn accounts(ids: Vec<&str>) -> usize { ids.clone().len() }
-fn retain(code: String) -> usize { let mut copy = code.clone(); copy.push('!'); copy.len() }
-fn currency<const N: usize>(tag: [char; N]) -> usize { tag.clone().len() }
-fn generic<T: Clone>(items: Vec<T>) -> usize { items.clone().len() }
""",
    "backup/mirror.py": """
import time

async def copy(files, target):
    async for path in files:
        if target.over_quota:
+            time.sleep(30)
            break
        await target.write(path)

async def compact(db):
    if await db.locked():
+        time.sleep(1.25)
        return False
    return await db.compact()

async def rotate(archive, replicas):
    await archive.close()
    for replica in replicas:
+        time.sleep(0.05)
        await replica.rotate(archive)

class Mirror:
    async def recover(self):
        try:
            await self.sync()
        except ConnectionError:
+            time.sleep(2)
            raise

    async def wait_until_idle(self, deadline):
        while time.monotonic() < deadline:
            if self.idle:
                return True
+            time.sleep(0.1)
        return False

async def restore(stream, *, verify=False):
    if verify:
        await stream.check()
    else:
+        time.sleep(3)
    return stream

async def checkpoint(target):
    async def flush():
+        time.sleep(0.5)
        await target.flush()
    return await flush()

async def retry(callback):
    await callback()
+    return time.sleep(1)

async def cleanup(scheduler):
-    scheduler.submit(lambda: time.sleep(60))

async def close(replicas):
-    return (time.sleep(1) for _ in replicas)

async def once():
-    time.sleep(*[1])

async def throttled(fast):
-    time.sleep(1 if fast else 10)
""",
    "backup/archive.rs": """
fn split(mut bytes: Vec<u8>) -> Vec<u8> {
+    bytes.split_off(bytes.clone().len() / 2)
}
+fn blocks(data: Vec<u8>) -> usize { (data.clone().len() + 511) >> 9 }
fn record(path: String, header: &mut [usize]) {
+    header[0] = path.clone().len();
}
fn save(name: String) -> Option<String> {
+    match name.as_str() { "" => None, _ if name.clone().len() <= 255 => Some(name), _ => None }
}
fn manifest(data: &str) -> usize {
    let mut entries: Vec<u64> = data.lines().filter_map(|s| s.parse().ok()).collect();
    entries.sort();
+    entries.clone().len()
}
+fn copy_limit(raw: Vec<u8>) -> usize { raw.clone().len().min(1 << 20) }
+fn size(offsets: Vec<u32>) -> Option<usize> { offsets.clone().len().checked_mul(4) }
+fn quota(path: String, used: &mut usize) { *used = used.saturating_add(path.clone().len()); }
-fn optional(name: Option<String>) -> usize { name.clone().iter().len() }
-fn trimmed(name: String) -> usize { name.clone().as_str().len() }
-fn reused(data: Vec<u8>) -> (usize, Vec<u8>) { let copy = data.clone(); (copy.len(), copy) }
-fn slices(data: Vec<u8>) -> usize { data.clone().chunks(512).len() }
""",
    "backup/clock.py": """
import time

class VirtualClock:
    def sleep(self, seconds):
        self.now += seconds

time = VirtualClock()
async def simulate():
-    time.sleep(2)
""",
    "backup/types.rs": """
#[derive(Clone)]
struct String(usize);
impl String { fn len(&self) -> usize { self.0 } }
-fn display(name: String) -> usize { name.clone().len() }

#[derive(Clone)]
struct Vec<T>(T);
impl<T> Vec<T> { fn len(&self) -> usize { 1 } }
-fn slots(items: Vec<u8>) -> usize { items.clone().len() }
""",
}


def materialize(root):
    labels = {rule: {"+": Counter(), "-": Counter()} for rule in RULES.values()}
    for name, fixture in CASES.items():
        path = root / name
        path.parent.mkdir(exist_ok=True)
        lines = fixture.strip().splitlines()
        for number, line in enumerate(lines, 1):
            if line.startswith(("+", "-")):
                labels[RULES[path.suffix]][line[0]][f"{name}:{number}"] += 1
                lines[number - 1] = line[1:]
        source = "\n".join(lines) + "\n"
        if path.suffix == ".py":
            compile(source, name, "exec")
        path.write_text(source)
    return labels


def scan(binary, root, env, full):
    results = {rule: Counter() for rule in RULES.values()}
    for project in sorted(root.iterdir()):
        cmd = [binary, "scan", project, "--index", "off", "--no-verify", "--quiet",
               "--format", "json", "--all"]
        if full:
            cmd.append("--performance")
        report = json.loads(subprocess.check_output(cmd, cwd=project, env=env))
        findings = report["findings"]
        advisories = report.get("performance_advisories", [])
        if (full and advisories) or (not full and any(f["id"] in results for f in findings)):
            raise ValueError("Unexpected reporting channel")
        for item in (findings if full else advisories):
            if item["id"] in results:
                path = (project / item["path"]).relative_to(root)
                results[item["id"]][f"{path}:{item['line']}"] += 1
    return results


def score(labels, auto, full):
    # One credit per positive site. Extra reports, including duplicates,
    # count against precision even if they land on an unlabelled line.
    positives = labels["+"]
    tp = sum((positives & auto).values())
    count = sum(auto.values())
    total = sum(positives.values())
    return dict(positives=total, negatives=len(labels["-"]), automatic=count,
                true_positives=tp, precision=tp / count if count else None, recall=tp / total,
                false_positives=sorted((auto - positives).elements()),
                misses=sorted((positives - auto).elements()),
                full=sum(full.values()), full_only=sorted((full - auto).elements()),
                absent_from_full=sorted((auto - full).elements()),
                duplicates_in_full=sorted(site for site, n in full.items() if n > 1))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--check", action="store_true",
                        help="Fail on insufficient coverage, low precision or full-review drift")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve() / "apps"
        root.mkdir()
        labels = materialize(root)
        home = root.parent / "home"
        home.mkdir()
        env = isolated_environment(home)
        auto = scan(binary, root, env, False)
        full = scan(binary, root, env, True)
    if hashlib.sha256(binary.read_bytes()).hexdigest() != digest:
        raise ValueError("Binary changed during qualification")
    scores = {rule: score(labels[rule], auto[rule], full[rule]) for rule in labels}
    sample = hashlib.sha256(json.dumps(CASES, sort_keys=True).encode()).hexdigest()
    print(json.dumps(dict(binary_sha256=digest, sample_sha256=sample, rules=scores), indent=2))
    if args.check:
        failed = [rule for rule, s in scores.items()
                  if s["absent_from_full"] or s["duplicates_in_full"]]
        python = scores[RULES[".py"]]
        if python["automatic"] < 50 or python["precision"] < 0.95:
            failed.append(RULES[".py"])
        # The unchanged synthetic control still exercises the broader Rust rule.
        # A default report here would bypass the field qualification decision.
        rust = scores[RULES[".rs"]]
        if rust["automatic"] or rust["full"] != 60:
            failed.append(RULES[".rs"])
        if failed:
            raise SystemExit("Qualification failed for " + ", ".join(failed))


if __name__ == "__main__":
    main()
