# Stage 5I · Ruby

[Full review](../../docs/features/advisory-scans.md#ruby) adds eight Ruby rules. A ninth rule checks Active Record lookups under `--database`. These LOW findings require CFG, taint or full mode. [Automatic review](AUTOMATIC.md) stays unchanged.

## Follow a lookup across files

```ruby
# report.rb
require_relative 'lookup'

def missing(rows, keys)
  rows.reject { |row| Lookup.contains(keys, row) }
end
```

```ruby
# lookup.rb
module Lookup
  def self.contains(keys, row)
    return false unless keys.is_a?(Array)
    keys.include?(row)
  end
end
```

Run `nyx scan . --performance --all` with both files in scope. The [evidence](../../docs/output.md#automatic-performance-suggestions) links the block in `missing` to the search in `Lookup.contains`. If every row misses, the method can visit up to `items(rows) × keys.length` elements. The two inputs can have different sizes. After a helper-only edit removes the search, the next warm scan should drop the trace.

For integer inputs, consider indexing the keys in a hash and retaining the original traversal of rows. A hash consumes memory and uses `hash` and `eql?` for equality. Array membership uses `==`. For example, `[1].include?(1.0)` is true and `{1 => true}.key?(1.0)` is false. Preserve first or last positions for index lookups, including `nil` for a miss.

## Evidence and limits

- The [walker](../../src/performance/ruby/walk.rs) uses the parsed method and existing control flow. It attributes block work to the enclosing method once, even when a block has its own closure summary. Drivers include `for`, `each`, `each_with_index`, `map`, `collect`, `select`, `reject` and `filter_map` on positional inputs. `items(rows)` counts yields. A custom enumerable can yield more or fewer values than its reported size.
- [Bindings](../../src/performance/ruby/bindings.rs) distinguish block arguments from outer variables and track simple dominating aliases. Array checks require a positive type test such as `is_a?(Array)` or `Array === keys`. [Guards](../../src/performance/ruby/guards.rs) reject recognized one-time work, dead paths, explicit limits and cache checks. This can skip valid findings behind size checks. Ruby classes can override built-ins, and deep aliases and dynamic method changes can escape static analysis.
- [Operation models](../../src/performance/ruby/patterns.rs) count element visits, requested copies and thread starts separately. A fixed-width append to an empty local array builds an arithmetic series. Two elements per step give up to `2 × items(rows) × (items(rows) + 1) / 2` elements across rebuilds. Thread evidence covers an explicit launch as the only block action or an append to a fresh local array. It cannot establish peak concurrency or the cost of the worker body.
- [Helper resolution](../../src/performance/project/resolution/ruby.rs) follows direct top-level functions and singleton methods in the same file or through a preceding literal `require_relative`. The [version 12 facts](FUNCTION_FACTS.md) retain up to 16 imports, each at most 256 bytes. A [declaration check](../../src/performance/project/resolution/ruby/classes.rs) during source verification can veto an old link when a constant reopens in another file, including a file with no method summaries. An unrelated declaration with the same root can suppress a trace. A Ruby file over 16 MiB disables Ruby project links. Nyx does not execute the load path, model every metaprogramming technique or resolve arbitrary value receivers.
- [Read proofs](../../src/performance/ruby/reads/api.rs) require a recognized operation with an item-dependent argument. [File advice](../../src/performance/ruby/reads/independent.rs) also requires a simple loop with independent work. HTTP and query evidence counts calls. It excludes literal URLs and values. An Active Record query requires a recognizable local model declaration. A client cache can still serve a request without contacting a remote system.
- [Recursion proofs](../../src/performance/local/recursion/ruby.rs) require a direct target and integer guards on all parameters. The two reported paths reach a shared argument tuple when both continue. No speedup follows from the existence of a repeated argument alone.

## Coverage

Each ID starts with `perf.ruby.`. The [qualification suite](ruby_qualification.py) contains ten positives and ten controls per rule. Each source pair receives a syntax check with the local Ruby CLI. Nyx scans the examples without executing them. The scores apply only to these synthetic cases.

| Rule | Supported examples | Exclusions | Precision | Recall |
| --- | --- | --- | ---: | ---: |
| `repeated_linear_search` | Array `include?`, `index`, `find_index`, `rindex`, equality-based `any?` | Unknown receiver types, sets, hashes, changing arrays | 100% | 100% |
| `invariant_computation` | Array `sum`, `min`, `max` | Reductions with callbacks, mutations, visible memoization | 100% | 100% |
| `repeated_allocation` | `reverse` or `rotate` for an immediate read | Escaping copies, in-place edits, `dup` | 100% | 100% |
| `growing_concatenation` | `+=` or `out = out + [item]` on a fresh local array | Shared prefixes, changing widths, `concat`, `<<` | 100% | 100% |
| `unbounded_threads` | `Thread.new`, `Thread.start`, `Thread.fork` | Per-item joins, explicit pacing, batches | 100% | 100% |
| `sequential_read` | `File.read` or `binread` on item paths | Unknown transformations, shared results, ordering effects | 100% | 100% |
| `http_request_in_loop` | `Net::HTTP.get` or `get_response` | Constant requests, fragments, visible non-HTTP schemes | 100% | 100% |
| `query_in_loop` | Active Record `find`, `find_by` and `find_by!` by ID | Lazy relations, batches, arbitrary finders | 100% | 100% |
| `overlapping_recursion` | Checked integer inputs with fixed steps and compatible base cases | Unchecked inputs, memoization, disjoint recurrences | 100% | 100% |

## Review and real-source checks

Both builds passed all 31 Ruby integration tests. The targeted suites passed 953 tests in the default build and 951 in the static build, including CFG exception and SSA lowering tests. Both found all 90 labeled positives and rejected all 90 controls. The suite verified matching JSON and SARIF evidence, unique site identities, mode separation, cold and warm index parity, and removal of the helper finding after an edit. The sample SHA-256 was `34e8e243c7965accfb25f98a820f6f783abc3ec4137994dd537535c06140f523`.

Two independent reviewers approved the scoped rules after retesting their counterexamples. The [local tests](../../tests/performance_ruby.rs) cover mutated elements, escaped aliases, one-time index checks, cache guards, `defined?` and early exits. The [project tests](../../tests/performance_ruby_project.rs) cover lexical constants, literal reflective overrides, missing helpers and edits to previously indexed files. The [read tests](../../tests/performance_ruby_reads.rs) include non-HTTP prefixes forwarded through helper calls and two sibling blocks with identically named locals.

A local CFG scan over 50 REXML files and 182 RubyGems files from Ruby 2.6.10 exercised both review domains. The first RubyGems scan exposed a lowering failure in `Gem::Package::TarReader#each`. A bare `rescue` beginning with a loop left the loop header with just a back edge after SSA separated exception edges. The [CFG builder](../../src/cfg/blocks.rs) now gives the handler its own entry. The [regression](../../src/cfg/cfg_tests/exceptions.rs) checks both the entry and the loop back edge. Unindexed, rebuilt and warm scans of both libraries completed with zero Ruby performance findings after the fix. Those scans establish consistency only. They provide no estimate of recall or field precision.

## Measured example

The [Ruby experiment](ruby_example.py) checks that the original and indexed implementations preserve order and duplicates, including empty inputs. It also compares the original result with an instrumented linear membership scan. Equal-sized disjoint integer inputs produced these counts.

| Rows and keys each | Equality checks | Hash writes | Hash probes |
| ---: | ---: | ---: | ---: |
| 0 | 0 | 0 | 0 |
| 1 | 1 | 1 | 1 |
| 16 | 256 | 16 | 🟢 16 |
| 64 | 4,096 | 64 | 🟢 64 |
| 256 | 65,536 | 256 | 🟢 256 |
| 1,024 | 1,048,576 | 1,024 | 🟢 1,024 |

These are operation counts. Measure runtime and memory on the application workload before choosing an index.

## Reproduce

Use Ruby 2.6 or later for the fixed example and syntax checks. Add `--no-default-features` to both Cargo commands for the static build.

```sh
cargo test --locked --test performance_ruby --test performance_ruby_project --test performance_ruby_reads --test performance_ruby_recursion
cargo build --locked --bin nyx
python3 -B research/performance-analysis/ruby_qualification.py --binary target/debug/nyx --check
python3 -B research/performance-analysis/ruby_example.py --binary target/debug/nyx
```
