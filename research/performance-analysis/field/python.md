# Python blocking sleep field review

The automatic `perf.python.blocking_sleep` rule reported **69 correct sites in 53 functions** from 32 packages. The sample meets the [Stage 7](../IMPLEMENTATION.md#7--validate-promote-and-document) count and precision criteria for source checks. Application and library modules alone supplied 40 reports. The remaining 29 came from tests, examples and a benchmark.

| Module group | Positive sites | Negative sites | Correct / automatic | Recall |
| --- | ---: | ---: | ---: | ---: |
| Application and library | 41 | 81 | 40 / 40 | 97.6% |
| Tests and test utilities | 27 | 35 | 26 / 26 | 96.3% |
| Examples and benchmark | 3 | 1 | 3 / 3 | 100% |
| **Total** | **71** | **117** | **69 / 69** | **97.2%** |

Both misses were in async generators. Chia retries file cleanup in `chia/simulator/setup_services.py:324`. Azure Cosmos DB waits for replication in `tests/test_excluded_locations_async.py:71`. Including nine calls with computed delays in the denominator gives **69 / 80** direct-call recall (86.25%). Full review reported all 80 direct sites and three calls to a blocking helper in SeleniumBase. Every automatic site appeared once in full review.

## Review and limits

- A CPython AST search shortlisted unmodified modules from public PyPI releases containing time imports and async calls. Review covered the binding, argument, enclosing function and surrounding code. The [labels](python-labels.csv) and [39 archive pins](python-sources.csv) were fixed before the first Nyx scan. Each package contributes a single version. The 71 positives span 55 functions with distinct AST bodies.
- The positive label `literal` means a direct standard-library sleep with a positive numeric literal in an async body, including async generators. The automatic negatives comprise 84 calls to other APIs such as `asyncio.sleep`, 23 synchronous calls, nine dynamic durations and one zero delay. The test sample includes ordinary waits for integration state. Tests specifically designed to stall an event loop were outside the sample.
- The [driver](python.py) inventories sleep calls independently of Nyx in all 53 modules. There is one labelled call per site line. Any unexpected automatic report, including a duplicate, reduces precision. The [result](python.json) records every miss, extra report and full-only location.
- This targeted sample combines related packages, including multiple Azure SDK distributions, and multiple locations within some functions. Rates apply to the selected modules. They do not estimate ecosystem prevalence, coverage of indirect calls, user acceptance of suggested changes or runtime benefit.

The [release replay](../release/python.json) reproduced the same results after binding fixes.

## Reproduce

Use Python 3.13 from the repository root. The first command caches the archives in `target/field-python-archives`. The second verifies their checksums and runs Nyx offline on fresh temporary copies with `--mode ast --index off --no-verify --all` in automatic and full performance modes. No package is installed or executed. The saved JSON identifies the debug candidate by SHA-256.

```sh
python3 -IB research/performance-analysis/field/python.py --fetch
python3 -IB research/performance-analysis/field/python.py --binary target/release/nyx --check
```
