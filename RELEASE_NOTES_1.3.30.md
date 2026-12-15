# MiniLang 1.3.30

## Arbitrary-precision integers

`std.math.bigint` adds signed integers with decimal and little-endian byte
conversions, arithmetic, division with remainder, comparison and modular
operations. Reusable modulus contexts support repeated modular multiplication
and exponentiation. Long exponentiation can check for cancellation.

## Standard-library performance

- Embedded-resource enumeration and test-result collection use linear growth.
- Hash maps reclaim deleted buckets when the occupied load is high.
- Fast sorting uses a heapsort fallback after its quicksort depth limit.
  Stable sorting returns early for already ordered input.
- Long substring searches switch to the linear Two-Way algorithm when SIMD
  candidate verification exhausts its comparison budget.
- Thread-pool jobs track active completion listeners with constant-time
  registration and removal.

See the [benchmarks and verification report](docs/reports/stdlib-algorithms-2026-12-16/README.md)
for the workloads, results and regression tests.
