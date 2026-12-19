# Stage 5C · Blocking helpers and sequential waits

[Full performance review](../../docs/features/advisory-scans.md#async-helpers-and-sequential-waits) answers two questions about Python and Rust functions.

- Can a synchronous operation occupy the thread running an async task? Follow the call from the task to the blocking operation. No loop is required.
- Does each read finish before the next begins? Show the loop, awaited operation and upper bound on reads. Recommend checking whether a bounded number of reads can overlap.

Automatic review checks direct, positive literal Python sleeps. The [release review](field/rust.md) moved Rust clones to full review. Use `--performance` for the additional checks, `--all` to remove visibility limits and `--no-performance` to disable them.

## Blocking helpers

The [Python resolver](../../src/advisory/application/execution.rs) tracks imports, aliases, synchronous clients and executed calls. The [Rust resolver](../../src/advisory/rust_concurrency.rs) tracks known API paths and receiver types. For example, a reqwest request builder can be configured without sending a request. A blocking send should be reviewed.

[Version 6 facts](FUNCTION_FACTS.md) distinguish synchronous calls from expressions that create futures. A synchronous function runs immediately even when its return value is awaited. Passing the function to a worker, constructing a generator or capturing an operation inside a closure supplies no evidence that the caller executes its body.

[Propagation](../../src/performance/project/blocking.rs) starts with synchronous functions and carries witnesses through resolved calls. Calls with no arguments or only constants can block. The analysis preserves [simple conditions](../../src/performance/async_work/guards.rs) on unchanged positional parameters, including through reordered arguments. For example, `pause(0)` cannot satisfy a positive sleep delay. An unknown argument can still take the blocking path. Stored conditions use parameter indices, truth values and numeric signs. Raw request values and literal arguments are omitted.

The primary location is the call in the async body. A [trace](../../docs/output.md#automatic-performance-suggestions) connects that call to the operation. Multiple paths from one call to the same rule yield one representative finding. Python's [same-file review](../../src/advisory/application/blocking.rs) retains its original triage identity when a project path is available. Blocking outside a loop has no loop location or iteration count.

## Sequential reads

The [read analysis](IO.md) establishes that a read depends on the current item. The [additional checks](../../src/performance/async_work/independent.rs) require an eager traversal, an await at each supported step and a simple result path. Returning a fresh list or vector in order is supported. The analysis excludes early exits, explicit pacing, writes, recognizable guards and permits, shared result storage and unsupported work inside a wrapper. It leaves out file reads when the evidence is incomplete. HTTP retains the per-item finding and adds sequential evidence only when the extra checks pass.

| Rule | Supported examples | Examples excluded from the async pattern |
| --- | --- | --- |
| `perf.python.blocking_sleep` | Standard `time.sleep`, including aliases and synchronous helpers | Zero and negative literal delays, returned lambdas, worker callbacks |
| `perf.python.sync_http_in_async` | Requests, synchronous HTTPX, urllib and supported client sends | Async clients, uncalled functions, recognized invalid requests |
| `perf.rust.blocking_in_async` | Thread sleep, park and join, standard file operations, blocking reqwest sends and selected Tokio lock and channel operations | Configuring a builder, worker closures, async replacements |
| `perf.python.sequential_await` | `asyncio.to_thread` with supported `Path.read_bytes` or `Path.read_text` calls | Deferred generators, conflicting path types, writes |
| `perf.rust.sequential_await` | Selected Tokio and async-std file, metadata and path reads | Stored futures, early error returns, mutable output parameters |
| `perf.python.http_request_in_loop` | Awaited HTTPX GET and HEAD | Explicit pacing, visible client state dependencies |
| `perf.rust.http_request_in_loop` | Awaited reqwest GET or request builder send | Intervening waits, permits and early exits |

Project traces are limited to eight frames and sixteen effects per helper. Unresolved dispatch, cycles, arbitrary predicates, decorators, macro expansion and feature-specific build configuration limit coverage. The source cannot establish storage throughput, server quotas, cookie updates, cancellation semantics or the safety of changing request order. Treat the suggestion as a hypothesis to test.

## Controlled file reads

The [example](async_example.py) scans two implementations and checks that only the sequential caller receives a trace. It then executes those implementations on seven temporary files with repeated and reordered inputs. Both returned the expected bytes in order and started exactly one read per input. The bounded implementation awaits groups of at most four.

| Inputs | Sequential peak outstanding reads | Bounded peak outstanding reads |
| ---: | ---: | ---: |
| 0 | 0 | 0 |
| 1 | 1 | 1 |
| 3 | 1 | 3 |
| 4 | 1 | 4 |
| 5 | 1 | 4 |
| 32 | 1 | 4 |
| 100 | 1 | 4 |

These counts include coroutines waiting for a worker. The example measures outstanding work. It does not measure wall time, simultaneous disk access or behavior on errors.

## Qualification

The [synthetic sample](async_qualification.py) includes 70 positive sites paired with 70 controls. Forty pairs use a helper in a different file. For HTTP the score tracks the sequential pattern on the existing finding. A paced request must retain its per-item evidence. These development fixtures measure regression coverage. Real-repository precision remains open for [Stage 7](IMPLEMENTATION.md#7--validate-promote-and-document).

| Rule | Hits | Correct exclusions | Precision | Recall |
| --- | ---: | ---: | ---: | ---: |
| `perf.python.blocking_sleep` | 10/10 | 10/10 | 100% | 100% |
| `perf.python.sync_http_in_async` | 10/10 | 10/10 | 100% | 100% |
| `perf.rust.blocking_in_async` | 10/10 | 10/10 | 100% | 100% |
| `perf.python.sequential_await` | 10/10 | 10/10 | 100% | 100% |
| `perf.rust.sequential_await` | 10/10 | 10/10 | 100% | 100% |
| `perf.python.http_request_in_loop` | 10/10 | 10/10 | 100% | 100% |
| `perf.rust.http_request_in_loop` | 10/10 | 10/10 | 100% | 100% |

The fixture compares default, database, performance and combined review. It checks for duplicates, validates evidence and compares complete rebuilt, warm and helper-edited output against unindexed scans. [Python](../../tests/performance_async.rs), [Rust](../../tests/performance_async_rust.rs) and [sequential wait](../../tests/performance_async_waits.rs) CLI tests also exercise mode selection, disabled rules, stable identities, SARIF links and stale trace removal.

The targeted suites passed 727 tests with default features and 716 with `--no-default-features`. Both builds reproduced the async scores and outstanding read counts. The static-only Clippy run retained the existing large enum variant warning in [incremental.rs](../../src/commands/incremental.rs#L70).

The earlier [automatic sample](qualify.py) retains its automatic results. Full review reports 74 Python sleep sites, down from 76 after excluding the two deliberate zero-delay controls in `queue/worker.py` and `studio/player.py`. The [memory](MEMORY.md) and [database and network](IO.md) samples retain their previous results.

Run from the repository root. Add `--no-default-features` to the Cargo command to check the static-only build.

```sh
cargo test --locked --test performance_async --test performance_async_rust --test performance_async_waits
python3 -B research/performance-analysis/async_qualification.py --binary target/debug/nyx --check
python3 -B research/performance-analysis/async_example.py --binary target/debug/nyx
```
