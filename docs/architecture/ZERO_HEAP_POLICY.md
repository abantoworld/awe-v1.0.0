# ABANTO Web Engine — Zero-System-Heap & Bounded Static-Pool Policy

## 1. Honest Allocation Classification

ABANTO Web Engine enforces a **Zero Dynamic OS Heap** discipline across all 11 `#![no_std]` crates and the AEP8 Ring-3 runtime binary:

- **Zero System / OS Heap (`system_os_heap = ZERO`)**:
  - No general-purpose OS heap allocator (`malloc`, `free`, `calloc`, `realloc`, `mmap`, `brk`, `sbrk`) exists anywhere in the binary.
  - Symbol inspection (`nm -n abanto-browser-app`) confirms `0` undefined external heap symbols.
- **Static `.bss` Coalescing Free-List (`StaticFreeListAllocator<N>`)**:
  - All `alloc` crate usage (`Vec`, `String`, `BTreeMap`) inside `abanto-browser-app` resolves through `#[global_allocator] static ALLOC: StaticFreeListAllocator<{ 2 * 1024 * 1024 }>` placed in `.bss` (`0x0303da30`).
  - Unlike bump-only allocators, `StaticFreeListAllocator` implements real `dealloc()`, address-ordered free-list reinsertion, adjacent-block coalescing, `>16B` front-split alignment handling, `reset()`, and atomic `AllocatorTelemetry` (`live_bytes`, `peak_bytes`, `total_alloc_calls`, `total_dealloc_calls`, `failed_alloc_calls`).
  - Exhaustion returns `null_mut()` cleanly and increments `failed_alloc_calls` without crashing or invoking kernel memory expansion syscalls.
- **Zero-Heap Core-Only Primitives (`FixedVec<T, N>`, `FixedArenaPool<T, N>`)**:
  - Implemented in `abanto-kernel-hal::memory_budget` using pure `core` (`[MaybeUninit<T>; N]`) with zero `alloc` calls.
  - Returns `Err(BudgetError::CapacityExceeded)` or `Err(BudgetError::ObjectLimitReached)` deterministically upon reaching capacity.

> **Honesty Note**: Existing workspace crates remain `#![no_std]` using `core` + `alloc` bounded inside subsystem quotas (`MemoryLedger`, `HtmlParseLimits`, `MAX_CSS_RULES`, `GcHeap` limits, etc.), backed by the fixed 2 MiB static `.bss` pool rather than claiming `alloc` is absent across all crates.

## 2. Incremental Tricolor Garbage Collection (`abanto-js`)

To eliminate unbounded stop-the-world pauses and uncontrolled allocation inside script execution:

1. `GcHeap::with_capacity_limit(max_objects)` caps total live JS objects (`DEFAULT_MAX_GC_OBJECTS = 4,096`). `try_alloc_object` returns `Err("JS GC heap object limit reached")` when exhausted.
2. Each object carries a `GcColor` (`White`, `Gray`, `Black`) and `GcHeap` drives a bounded state machine (`GcPhase::Idle` -> `Marking` -> `Sweeping` -> `Idle`).
3. `start_incremental_gc(roots)` initializes the gray worklist; `step_incremental_gc(work_budget)` processes at most `work_budget` objects per frame/tick before yielding back to the event loop.
4. `ClosureEnv::try_push_scope` (cap `256`), `Vm::max_stack_depth` (`512`), `Vm::max_array_len` (`4,096`), `CallStackGuard`, `TryCatchStack::try_enter_try` (`128`), and `AsyncMicrotaskQueue` (`2,048`) prevent runaway recursion or memory exhaustion from hostile scripts.

## 3. Verification Gate (`tools/verify_zero_heap_and_ring3.py`)

Automated checks fail the build if any of the following occur:
- Any `std::` violation across the 11 crates or runtime binary.
- Any external allocator symbol (`malloc`/`free`/`mmap`/`brk`/`sbrk`) in `abanto-browser-app`.
- Any W^X segment violation (`PF_W && PF_X`) in `readelf -lW`.
- Any privileged Ring-0 opcode in `objdump -d --section=.text`.
- Failure of any of the `52` workspace unit/integration tests or `5` dedicated `zero_heap_ring3_tests`.
