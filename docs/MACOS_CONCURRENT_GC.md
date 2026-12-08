# Concurrent collection on macOS ARM64

Both compilers accept `--gc-concurrent` for `macos-arm64`. This selects the
existing snapshot-at-the-beginning (SATB) collector with a persistent native
pthread worker. It is not an alias for synchronous stop-the-world collection.
The normal collector remains the default.

```sh
python3 mlc_win64.py application.ml build/application \
  --target macos-arm64 --gc-concurrent -I .
```

## Runtime protocol

The collector briefly stops managed threads to publish their roots and freeze
the allocation frontier. It resumes the mutators while traversing the snapshot
and sweeping eligible objects. Existing deletion barriers log overwritten
references from object fields, arrays, closure environments and bulk array
copies. Newly allocated ranges and protected free-list ranges are excluded
from reclamation in the current snapshot.

The native worker waits on an auto-reset event. A manual-reset completion event
wakes every synchronous waiter. Darwin implements those private events with
public pthread mutex and condition APIs; event predicates and reset operations
are always protected by their mutex. Timed waits use a fixed monotonic deadline
and `pthread_cond_timedwait_relative_np`, rechecking the predicate after both
spurious wakeups and timeout returns. Ordinary `Thread.Join()` continues to use
the pthread thread-handle implementation, not the collector event protocol.

The shared ARM64 macroassembler surrounds legacy memory accesses with `DMB ISH`
and uses atomic exclusive operations for its compare/exchange primitives. The
new pthread event calls establish native synchronization at OS boundaries.
These are conservative ordering choices, not a measured performance claim.

`gc_collect_async()` requests or joins a pending background cycle and returns.
`gc_collect()` waits for a fresh collection while publishing its native-wait
state and releasing recursive heap-monitor ownership. It restores the monitor
depth before returning. `gc_frame_step(microseconds)` supplies a soft worker
budget; synchronous collection and allocation emergencies override an expired
budget so they cannot depend on a later frame grant.

The deletion log has the same configurable limit as on Windows. With
`--gc-satb-limit 64`, for example, the log holds eight references. If it fills,
the collector retains the entire snapshot rather than dropping an edge and
reclaiming a potentially reachable object. A later collection can reclaim it.

Pause and lock-profile clocks use `clock_gettime(CLOCK_MONOTONIC)` in nanoseconds.
The private performance-counter frequency is therefore 1,000,000,000. The
collector context reserves the additional lock-profile slot when
`--gc-lock-profile` is enabled.

## Constraints

- `--heap-shrink` remains incompatible with concurrent collection, as on
  Windows. The concurrent snapshot and free-list protocol does not support
  decommitting a range that the worker may still inspect.
- The worker and its event objects live until process termination. Loading and
  unloading a compiler-generated dynamic library requires a separate worker
  shutdown protocol before its machine code may be unmapped.
- A failure to initialize an event or create the worker fails startup of the
  requested collection. A later broken synchronization primitive terminates
  the process instead of allowing unsafe reclamation.
- Real multicore races, actual pthread behavior and performance on Apple
  hardware still require native acceptance. Emulated scheduling is not proof
  of native hardware race freedom.

## Validation

`tests/test_macos_gc.py` executes generated A64 in the independent Mach-O test
loader. Its native-event cases check auto/manual reset behavior, spurious
wakeups, deadline handling, the signal/timeout race and initialization cleanup.
Managed fixtures test graph transfers during active marking, retained closure
environments, concurrent allocation, free-list reuse, conservative deletion-log
overflow, an exhausted frame budget and lock profiling.

Set `MINILANG_MACOS_ML_COMPILER` to a current companion compiler to compile and
run the same managed fixtures with both implementations. Unicorn is an optional
test dependency only:

```sh
PYTHONPATH=tests python3 -m unittest -v test_macos_gc
```

On an actual Apple-Silicon Mac, the stdlib-only runner includes the concurrent
fixtures with `--concurrent-gc` or `--extended`:

```sh
python3 tests/run_macos_native.py --compiler ./mlc --concurrent-gc
```

The checked-in self-hosted synchronization operations are reproducible from
`mlc/darwin_gc.py` using `tools/generate_darwin_gc.py`. The generator and Python
are not runtime dependencies of generated programs or the MiniLang compiler.

## Platform references

- [Apple libpthread public header](https://github.com/apple-oss-distributions/libpthread/blob/main/include/pthread/pthread.h)
- [Apple pthread_cond_init manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/pthread_cond_init.3.html)
