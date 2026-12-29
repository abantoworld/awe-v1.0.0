//! Bounded Memory Architecture, Static Pool GlobalAlloc & Ring-3 Security Guards (`#![no_std]`, `core` only)
//!
//! Provides:
//! - `StaticFreeListAllocator<N>`: Static `.bss` coalescing free-list `GlobalAlloc` (zero `malloc`/`sbrk`/`mmap`,
//!   real `dealloc` reuse, live/peak byte & allocation failure instrumentation).
//! - `FixedVec<T, N>` & `FixedArenaPool<T, N>`: Fixed-capacity inline collections touching zero heap.
//! - `SubsystemId` & `MemoryLedger`: Explicit byte + object budgets across all 10 browser subsystems.
//! - `validate_ring3_user_ptr` & `StackGuard`: Canonical Ring-3 address checks, alignment, W^X & stack canary.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Canonical lower-half Ring-3 user address limit on x86_64 (4-level paging).
pub const RING3_USER_VA_MIN: u64 = 0x0000_0000_0040_0000;
pub const RING3_USER_VA_MAX_INCLUSIVE: u64 = 0x0000_7FFF_FFFF_FFFF;

/// Validates that a pointer/address belongs strictly to canonical Ring-3 userspace,
/// is non-null, meets required alignment, and does not wrap around `u64`.
#[inline]
pub fn validate_ring3_user_ptr(addr: u64, size: usize, align: usize) -> Result<(), &'static str> {
    if addr == 0 {
        return Err("Ring-3 security violation: null pointer");
    }
    if addr < RING3_USER_VA_MIN || addr > RING3_USER_VA_MAX_INCLUSIVE {
        return Err("Ring-3 security violation: address outside canonical userspace");
    }
    if align > 1 && (addr as usize) % align != 0 {
        return Err("Ring-3 security violation: unaligned pointer");
    }
    let end = addr
        .checked_add(size as u64)
        .ok_or("Ring-3 security violation: address overflow")?;
    if end.saturating_sub(1) > RING3_USER_VA_MAX_INCLUSIVE {
        return Err("Ring-3 security violation: buffer crosses into kernel address space");
    }
    Ok(())
}

/// Validates ELF / AEP segment W^X discipline (never both Writable and Executable).
#[inline]
pub const fn verify_wx_flags(readable: bool, writable: bool, executable: bool) -> bool {
    let _ = readable;
    !(writable && executable)
}

/// Stack guard canary positioned at the bottom of a static Ring-3 task/stack guard frame.
#[repr(C, align(16))]
pub struct StackGuard {
    canary_lo: u64,
    canary_hi: u64,
    stack_bottom_addr: usize,
    stack_limit_bytes: usize,
}

impl StackGuard {
    pub const CANARY_MAGIC_LO: u64 = 0xAB47_5743_4B47_5244;
    pub const CANARY_MAGIC_HI: u64 = 0x5249_4E47_335F_5758;

    pub const fn new(stack_bottom_addr: usize, stack_limit_bytes: usize) -> Self {
        Self {
            canary_lo: Self::CANARY_MAGIC_LO,
            canary_hi: Self::CANARY_MAGIC_HI,
            stack_bottom_addr,
            stack_limit_bytes,
        }
    }

    pub fn is_intact(&self) -> bool {
        // Volatile reads prevent compiler dead-store elimination of canary checks.
        let lo = unsafe { core::ptr::read_volatile(&self.canary_lo) };
        let hi = unsafe { core::ptr::read_volatile(&self.canary_hi) };
        lo == Self::CANARY_MAGIC_LO && hi == Self::CANARY_MAGIC_HI
    }

    pub fn check_depth_bytes(&self, current_sp: usize) -> Result<usize, &'static str> {
        if !self.is_intact() {
            return Err("Stack canary corrupted");
        }
        if self.stack_bottom_addr > 0 && current_sp < self.stack_bottom_addr {
            return Err("Stack pointer underflowed stack guard");
        }
        let approx_top = self.stack_bottom_addr.saturating_add(self.stack_limit_bytes);
        if self.stack_bottom_addr > 0 && current_sp <= approx_top {
            let used = approx_top.saturating_sub(current_sp);
            if used > self.stack_limit_bytes {
                return Err("Stack budget exceeded");
            }
            return Ok(used);
        }
        Ok(0)
    }
}

// ============================================================================
// 10 Independent Subsystem Memory Budgets & Runtime Accounting
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum SubsystemId {
    HtmlParser = 0,
    Dom = 1,
    Cssom = 2,
    JsVm = 3,
    JsGc = 4,
    LayoutEngine = 5,
    DisplayList = 6,
    ImageDecoder = 7,
    Networking = 8,
    WasmRuntime = 9,
}

impl SubsystemId {
    pub const COUNT: usize = 10;

    pub const fn all() -> [SubsystemId; 10] {
        [
            Self::HtmlParser,
            Self::Dom,
            Self::Cssom,
            Self::JsVm,
            Self::JsGc,
            Self::LayoutEngine,
            Self::DisplayList,
            Self::ImageDecoder,
            Self::Networking,
            Self::WasmRuntime,
        ]
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::HtmlParser => "HTML Tokenizer & Parser",
            Self::Dom => "DOM Arena & Text",
            Self::Cssom => "CSSOM & Cascade",
            Self::JsVm => "JavaScript VM",
            Self::JsGc => "JS Garbage Collector",
            Self::LayoutEngine => "Layout Engine",
            Self::DisplayList => "Display List & Compositor",
            Self::ImageDecoder => "Image & Media Decoder",
            Self::Networking => "Networking & Cookies",
            Self::WasmRuntime => "WebAssembly Runtime",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetError {
    QuotaExceeded {
        subsystem: SubsystemId,
        requested: usize,
        available: usize,
    },
    ObjectLimitReached {
        subsystem: SubsystemId,
        limit: usize,
    },
    DepthLimitReached {
        subsystem: SubsystemId,
        limit: usize,
    },
    CapacityExceeded,
    OutOfMemory,
}

impl BudgetError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QuotaExceeded { .. } => "subsystem memory quota exceeded",
            Self::ObjectLimitReached { .. } => "subsystem object count limit reached",
            Self::DepthLimitReached { .. } => "subsystem recursion depth limit reached",
            Self::CapacityExceeded => "fixed collection capacity exceeded",
            Self::OutOfMemory => "static arena out of memory",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SubsystemUsage {
    pub budget_bytes: usize,
    pub live_bytes: usize,
    pub peak_bytes: usize,
    pub object_limit: usize,
    pub live_objects: usize,
    pub oom_rejections: usize,
}

#[derive(Debug, Clone, Copy)]
pub struct BudgetProfile {
    pub budgets_bytes: [usize; SubsystemId::COUNT],
    pub object_limits: [usize; SubsystemId::COUNT],
}

impl BudgetProfile {
    /// Compact 2 MiB Ring-3 profile fitting comfortably inside the 2 MiB `.bss` static pool.
    pub const fn ring3_compact() -> Self {
        Self {
            budgets_bytes: [
                128 * 1024, // HtmlParser
                256 * 1024, // Dom
                128 * 1024, // Cssom
                128 * 1024, // JsVm
                256 * 1024, // JsGc
                192 * 1024, // LayoutEngine
                320 * 1024, // DisplayList (adjusted -64 KiB so sum == 2 MiB exact)
                256 * 1024, // ImageDecoder
                128 * 1024, // Networking
                256 * 1024, // WasmRuntime (max 4 x 64 KiB pages)
            ],
            object_limits: [
                16_384, // HTML tokens/ops
                4_096,  // DOM nodes
                2_048,  // CSS rules/vars
                1_024,  // JS VM stack frames/vals
                2_048,  // JS GC live objects
                4_096,  // Layout boxes
                4_096,  // Display commands
                64,     // Decoded image/media surfaces
                256,    // Cookies / active streams
                512,    // WASM stack/frames
            ],
        }
    }

    /// Standard 4 MiB profile for rich desktop/multi-tab tests.
    pub const fn desktop_4mib() -> Self {
        Self {
            budgets_bytes: [
                256 * 1024,  // HtmlParser
                512 * 1024,  // Dom
                256 * 1024,  // Cssom
                256 * 1024,  // JsVm
                512 * 1024,  // JsGc
                256 * 1024,  // LayoutEngine
                512 * 1024,  // DisplayList
                512 * 1024,  // ImageDecoder
                256 * 1024,  // Networking
                1024 * 1024, // WasmRuntime (max 16 x 64 KiB pages)
            ],
            object_limits: [
                32_768, 8_192, 4_096, 2_048, 4_096, 8_192, 8_192, 128, 512, 1_024,
            ],
        }
    }

    /// Dynamic 128 MiB browser-grade profile backed by `sys_mmap` page arenas (`awe.adm`).
    /// Raises DOM / Layout / DisplayList limits to 65,536+ objects.
    pub const fn desktop_dynamic_128mib() -> Self {
        Self {
            budgets_bytes: [
                8 * 1024 * 1024,  // HtmlParser
                16 * 1024 * 1024, // Dom (65,536+ nodes)
                8 * 1024 * 1024,  // Cssom
                8 * 1024 * 1024,  // JsVm
                24 * 1024 * 1024, // JsGc
                12 * 1024 * 1024, // LayoutEngine
                16 * 1024 * 1024, // DisplayList & Compositor
                20 * 1024 * 1024, // Image/Video/Font Decoder
                8 * 1024 * 1024,  // Networking & Cookies
                8 * 1024 * 1024,  // WasmRuntime
            ],
            object_limits: [
                262_144, // HTML tokens/ops
                65_536,  // DOM nodes
                32_768,  // CSS rules/vars
                16_384,  // JS VM stack frames/vals
                65_536,  // JS GC live objects
                65_536,  // Layout boxes
                65_536,  // Display commands
                4_096,   // Decoded image/media/font surfaces
                4_096,   // Cookies / active streams
                8_192,   // WASM stack/frames
            ],
        }
    }

    /// High-capacity 512 MiB dynamic arena ceiling for heavy SPA & media workloads.
    pub const fn desktop_dynamic_512mib() -> Self {
        Self {
            budgets_bytes: [
                32 * 1024 * 1024, // HtmlParser
                64 * 1024 * 1024, // Dom (131,072+ nodes)
                32 * 1024 * 1024, // Cssom
                32 * 1024 * 1024, // JsVm
                96 * 1024 * 1024, // JsGc
                48 * 1024 * 1024, // LayoutEngine
                64 * 1024 * 1024, // DisplayList & Compositor
                80 * 1024 * 1024, // Image/Video/Font Decoder
                32 * 1024 * 1024, // Networking & Cookies
                32 * 1024 * 1024, // WasmRuntime
            ],
            object_limits: [
                1_048_576, // HTML tokens/ops
                131_072,   // DOM nodes
                65_536,    // CSS rules/vars
                32_768,    // JS VM stack frames/vals
                131_072,   // JS GC live objects
                131_072,   // Layout boxes
                131_072,   // Display commands
                16_384,    // Decoded image/media/font surfaces
                16_384,    // Cookies / active streams
                16_384,    // WASM stack/frames
            ],
        }
    }
}

#[derive(Debug, Clone)]
pub struct MemoryLedger {
    pub usages: [SubsystemUsage; SubsystemId::COUNT],
}

impl Default for MemoryLedger {
    fn default() -> Self {
        Self::new(BudgetProfile::ring3_compact())
    }
}

impl MemoryLedger {
    pub const fn new(profile: BudgetProfile) -> Self {
        let mut usages = [SubsystemUsage {
            budget_bytes: 0,
            live_bytes: 0,
            peak_bytes: 0,
            object_limit: 0,
            live_objects: 0,
            oom_rejections: 0,
        }; SubsystemId::COUNT];
        let mut i = 0;
        while i < SubsystemId::COUNT {
            usages[i].budget_bytes = profile.budgets_bytes[i];
            usages[i].object_limit = profile.object_limits[i];
            i += 1;
        }
        Self { usages }
    }

    pub fn try_alloc(
        &mut self,
        sub: SubsystemId,
        bytes: usize,
        objects: usize,
    ) -> Result<(), BudgetError> {
        let u = &mut self.usages[sub as usize];
        let next_bytes = u.live_bytes.saturating_add(bytes);
        if next_bytes > u.budget_bytes {
            u.oom_rejections = u.oom_rejections.saturating_add(1);
            return Err(BudgetError::QuotaExceeded {
                subsystem: sub,
                requested: bytes,
                available: u.budget_bytes.saturating_sub(u.live_bytes),
            });
        }
        let next_objs = u.live_objects.saturating_add(objects);
        if next_objs > u.object_limit {
            u.oom_rejections = u.oom_rejections.saturating_add(1);
            return Err(BudgetError::ObjectLimitReached {
                subsystem: sub,
                limit: u.object_limit,
            });
        }
        u.live_bytes = next_bytes;
        u.live_objects = next_objs;
        if u.live_bytes > u.peak_bytes {
            u.peak_bytes = u.live_bytes;
        }
        Ok(())
    }

    pub fn free(&mut self, sub: SubsystemId, bytes: usize, objects: usize) {
        let u = &mut self.usages[sub as usize];
        u.live_bytes = u.live_bytes.saturating_sub(bytes);
        u.live_objects = u.live_objects.saturating_sub(objects);
    }

    pub fn total_budget_bytes(&self) -> usize {
        self.usages.iter().map(|u| u.budget_bytes).sum()
    }

    pub fn total_live_bytes(&self) -> usize {
        self.usages.iter().map(|u| u.live_bytes).sum()
    }

    pub fn total_peak_bytes(&self) -> usize {
        self.usages.iter().map(|u| u.peak_bytes).sum()
    }

    pub fn total_oom_rejections(&self) -> usize {
        self.usages.iter().map(|u| u.oom_rejections).sum()
    }

    pub fn get(&self, sub: SubsystemId) -> SubsystemUsage {
        self.usages[sub as usize]
    }
}

// ============================================================================
// Zero-Heap Fixed-Capacity Collections (`core` only, zero `alloc` usage)
// ============================================================================

/// Fixed-capacity vector stored inline on stack or inside a static `.bss` arena.
pub struct FixedVec<T, const N: usize> {
    len: usize,
    buf: [MaybeUninit<T>; N],
}

impl<T, const N: usize> FixedVec<T, N> {
    pub const fn new() -> Self {
        Self {
            len: 0,
            buf: [const { MaybeUninit::uninit() }; N],
        }
    }

    pub const fn capacity(&self) -> usize {
        N
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn push(&mut self, val: T) -> Result<(), BudgetError> {
        if self.len >= N {
            return Err(BudgetError::CapacityExceeded);
        }
        self.buf[self.len].write(val);
        self.len += 1;
        Ok(())
    }

    pub fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        Some(unsafe { self.buf[self.len].assume_init_read() })
    }

    pub fn as_slice(&self) -> &[T] {
        unsafe { core::slice::from_raw_parts(self.buf.as_ptr() as *const T, self.len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [T] {
        unsafe { core::slice::from_raw_parts_mut(self.buf.as_mut_ptr() as *mut T, self.len) }
    }

    pub fn clear(&mut self) {
        while self.pop().is_some() {}
    }
}

impl<T, const N: usize> Drop for FixedVec<T, N> {
    fn drop(&mut self) {
        self.clear();
    }
}

impl<T, const N: usize> Default for FixedVec<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Fixed-capacity static object pool with deterministic O(1) slot reclamation and zero heap calls.
pub struct FixedArenaPool<T, const N: usize> {
    occupied: [bool; N],
    slots: [MaybeUninit<T>; N],
    live: usize,
    peak: usize,
}

impl<T, const N: usize> FixedArenaPool<T, N> {
    pub const fn new() -> Self {
        Self {
            occupied: [false; N],
            slots: [const { MaybeUninit::uninit() }; N],
            live: 0,
            peak: 0,
        }
    }

    pub const fn capacity(&self) -> usize {
        N
    }

    pub const fn live_count(&self) -> usize {
        self.live
    }

    pub const fn peak_count(&self) -> usize {
        self.peak
    }

    pub fn alloc(&mut self, value: T) -> Result<usize, BudgetError> {
        for idx in 0..N {
            if !self.occupied[idx] {
                self.occupied[idx] = true;
                self.slots[idx].write(value);
                self.live += 1;
                if self.live > self.peak {
                    self.peak = self.live;
                }
                return Ok(idx);
            }
        }
        Err(BudgetError::ObjectLimitReached {
            subsystem: SubsystemId::JsGc,
            limit: N,
        })
    }

    pub fn get(&self, idx: usize) -> Option<&T> {
        if idx < N && self.occupied[idx] {
            Some(unsafe { self.slots[idx].assume_init_ref() })
        } else {
            None
        }
    }

    pub fn get_mut(&mut self, idx: usize) -> Option<&mut T> {
        if idx < N && self.occupied[idx] {
            Some(unsafe { self.slots[idx].assume_init_mut() })
        } else {
            None
        }
    }

    pub fn free(&mut self, idx: usize) -> Option<T> {
        if idx < N && self.occupied[idx] {
            self.occupied[idx] = false;
            self.live = self.live.saturating_sub(1);
            Some(unsafe { self.slots[idx].assume_init_read() })
        } else {
            None
        }
    }
}

impl<T, const N: usize> Drop for FixedArenaPool<T, N> {
    fn drop(&mut self) {
        for idx in 0..N {
            if self.occupied[idx] {
                unsafe { self.slots[idx].assume_init_drop() };
                self.occupied[idx] = false;
            }
        }
        self.live = 0;
    }
}

impl<T, const N: usize> Default for FixedArenaPool<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Static `.bss` Coalescing Free-List `GlobalAlloc` (Zero OS/System Heap)
// ============================================================================

#[repr(C, align(16))]
struct BlockHeader {
    size: usize, // total block size including header, 16-byte aligned
    next: Option<*mut BlockHeader>,
    magic: u32,
    is_free: u32,
}

const BLOCK_MAGIC_ALLOC: u32 = 0xAB47_A110;
const BLOCK_MAGIC_FREE: u32 = 0xAB47_F2EE;
const HEADER_SIZE: usize = core::mem::size_of::<BlockHeader>();

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AllocatorTelemetry {
    pub arena_capacity_bytes: usize,
    pub live_bytes: usize,
    pub peak_bytes: usize,
    pub total_alloc_calls: usize,
    pub total_dealloc_calls: usize,
    pub failed_alloc_calls: usize,
}

/// Pure `#![no_std]` coalescing free-list allocator backed by a fixed static `[u8; N]` buffer.
/// Implements `GlobalAlloc` with real `dealloc()` reuse, block coalescing, and full telemetry.
/// Makes zero OS heap (`malloc`/`mmap`/`brk`/`sbrk`) calls.
#[repr(C, align(16))]
pub struct StaticFreeListAllocator<const N: usize> {
    lock: AtomicBool,
    initialized: AtomicBool,
    head: UnsafeCell<Option<*mut BlockHeader>>,
    live_bytes: AtomicUsize,
    peak_bytes: AtomicUsize,
    alloc_calls: AtomicUsize,
    dealloc_calls: AtomicUsize,
    failed_calls: AtomicUsize,
    buf: UnsafeCell<[u8; N]>,
}

unsafe impl<const N: usize> Sync for StaticFreeListAllocator<N> {}

impl<const N: usize> Default for StaticFreeListAllocator<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> StaticFreeListAllocator<N> {
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            initialized: AtomicBool::new(false),
            head: UnsafeCell::new(None),
            live_bytes: AtomicUsize::new(0),
            peak_bytes: AtomicUsize::new(0),
            alloc_calls: AtomicUsize::new(0),
            dealloc_calls: AtomicUsize::new(0),
            failed_calls: AtomicUsize::new(0),
            buf: UnsafeCell::new([0u8; N]),
        }
    }

    fn acquire_lock(&self) {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }

    fn release_lock(&self) {
        self.lock.store(false, Ordering::Release);
    }

    unsafe fn ensure_init(&self) {
        if self.initialized.load(Ordering::Acquire) {
            return;
        }
        let base = self.buf.get() as usize;
        let aligned = (base + 15) & !15;
        let lost = aligned - base;
        let usable = N.saturating_sub(lost) & !15;
        if usable > HEADER_SIZE + 16 {
            let hdr = aligned as *mut BlockHeader;
            unsafe {
                hdr.write(BlockHeader {
                    size: usable,
                    next: None,
                    magic: BLOCK_MAGIC_FREE,
                    is_free: 1,
                });
                *self.head.get() = Some(hdr);
            }
        }
        self.initialized.store(true, Ordering::Release);
    }

    pub fn reset(&self) {
        self.acquire_lock();
        self.initialized.store(false, Ordering::Release);
        unsafe { *self.head.get() = None };
        self.live_bytes.store(0, Ordering::Release);
        self.release_lock();
    }

    pub fn telemetry(&self) -> AllocatorTelemetry {
        AllocatorTelemetry {
            arena_capacity_bytes: N,
            live_bytes: self.live_bytes.load(Ordering::Acquire),
            peak_bytes: self.peak_bytes.load(Ordering::Acquire),
            total_alloc_calls: self.alloc_calls.load(Ordering::Acquire),
            total_dealloc_calls: self.dealloc_calls.load(Ordering::Acquire),
            failed_alloc_calls: self.failed_calls.load(Ordering::Acquire),
        }
    }

    unsafe fn coalesce_free_list(&self) {
        let mut cur = unsafe { *self.head.get() };
        while let Some(node) = cur {
            let node_ref = unsafe { &mut *node };
            if let Some(next_ptr) = node_ref.next {
                let node_end = (node as usize) + node_ref.size;
                if node_end == (next_ptr as usize) {
                    let next_ref = unsafe { &mut *next_ptr };
                    node_ref.size = node_ref.size.saturating_add(next_ref.size);
                    node_ref.next = next_ref.next;
                    continue;
                }
            }
            cur = node_ref.next;
        }
    }
}

unsafe impl<const N: usize> GlobalAlloc for StaticFreeListAllocator<N> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return layout.align().max(16) as *mut u8;
        }
        self.acquire_lock();
        unsafe { self.ensure_init() };

        let align = layout.align().max(16);
        let req_payload = (layout.size() + 15) & !15;
        let min_block = HEADER_SIZE + req_payload;

        let mut prev: Option<*mut BlockHeader> = None;
        let mut cur = unsafe { *self.head.get() };
        let mut result: *mut u8 = core::ptr::null_mut();

        while let Some(block_ptr) = cur {
            let block = unsafe { &mut *block_ptr };
            let block_addr = block_ptr as usize;
            let raw_payload_addr = block_addr + HEADER_SIZE;
            let mut aligned_payload_addr = (raw_payload_addr + align - 1) & !(align - 1);
            let mut align_pad = aligned_payload_addr - raw_payload_addr;
            while align_pad > 0 && align_pad < HEADER_SIZE + 16 {
                aligned_payload_addr = match aligned_payload_addr.checked_add(align) {
                    Some(v) => v,
                    None => break,
                };
                align_pad = aligned_payload_addr - raw_payload_addr;
            }

            // To keep header immediately adjacent before aligned_payload_addr when align > 16:
            // store a pointer-aligned header right before aligned_payload_addr (prefix_size >= HEADER_SIZE + 16).
            let total_needed = align_pad.saturating_add(min_block);

            if block.is_free == 1 && block.size >= total_needed {
                if align_pad == 0 {
                    let remainder = block.size - min_block;
                    let next_free = if remainder >= HEADER_SIZE + 16 {
                        let split_ptr = (block_addr + min_block) as *mut BlockHeader;
                        unsafe {
                            split_ptr.write(BlockHeader {
                                size: remainder,
                                next: block.next,
                                magic: BLOCK_MAGIC_FREE,
                                is_free: 1,
                            });
                        }
                        block.size = min_block;
                        Some(split_ptr)
                    } else {
                        block.next
                    };

                    if let Some(p) = prev {
                        unsafe { (*p).next = next_free };
                    } else {
                        unsafe { *self.head.get() = next_free };
                    }

                    block.magic = BLOCK_MAGIC_ALLOC;
                    block.is_free = 0;
                    block.next = None;

                    let live = self.live_bytes.fetch_add(block.size, Ordering::AcqRel) + block.size;
                    let mut peak = self.peak_bytes.load(Ordering::Relaxed);
                    while live > peak {
                        match self.peak_bytes.compare_exchange_weak(
                            peak,
                            live,
                            Ordering::AcqRel,
                            Ordering::Relaxed,
                        ) {
                            Ok(_) => break,
                            Err(actual) => peak = actual,
                        }
                    }
                    self.alloc_calls.fetch_add(1, Ordering::Relaxed);
                    result = (block_addr + HEADER_SIZE) as *mut u8;
                    break;
                } else {
                    // Split front padding as free block so aligned block header sits directly at aligned_payload_addr - HEADER_SIZE
                    let prefix_size = align_pad;
                    if prefix_size >= HEADER_SIZE + 16 && block.size >= prefix_size + min_block {
                        let alloc_hdr = (block_addr + prefix_size) as *mut BlockHeader;
                        let remainder = block.size - prefix_size - min_block;
                        let tail_next = if remainder >= HEADER_SIZE + 16 {
                            let tail_ptr = (block_addr + prefix_size + min_block) as *mut BlockHeader;
                            unsafe {
                                tail_ptr.write(BlockHeader {
                                    size: remainder,
                                    next: block.next,
                                    magic: BLOCK_MAGIC_FREE,
                                    is_free: 1,
                                });
                            }
                            unsafe {
                                alloc_hdr.write(BlockHeader {
                                    size: min_block,
                                    next: None,
                                    magic: BLOCK_MAGIC_ALLOC,
                                    is_free: 0,
                                });
                            }
                            Some(tail_ptr)
                        } else {
                            unsafe {
                                alloc_hdr.write(BlockHeader {
                                    size: block.size - prefix_size,
                                    next: None,
                                    magic: BLOCK_MAGIC_ALLOC,
                                    is_free: 0,
                                });
                            }
                            block.next
                        };
                        block.size = prefix_size;
                        block.next = tail_next;
                        let live = self.live_bytes.fetch_add(unsafe { (*alloc_hdr).size }, Ordering::AcqRel)
                            + unsafe { (*alloc_hdr).size };
                        let mut peak = self.peak_bytes.load(Ordering::Relaxed);
                        while live > peak {
                            match self.peak_bytes.compare_exchange_weak(
                                peak,
                                live,
                                Ordering::AcqRel,
                                Ordering::Relaxed,
                            ) {
                                Ok(_) => break,
                                Err(actual) => peak = actual,
                            }
                        }
                        self.alloc_calls.fetch_add(1, Ordering::Relaxed);
                        result = aligned_payload_addr as *mut u8;
                        break;
                    }
                }
            }

            prev = Some(block_ptr);
            cur = block.next;
        }

        if result.is_null() {
            self.failed_calls.fetch_add(1, Ordering::Relaxed);
        }
        self.release_lock();
        result
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() || layout.size() == 0 {
            return;
        }
        let base = self.buf.get() as usize;
        let end = base + N;
        let addr = ptr as usize;
        if addr < base + HEADER_SIZE || addr >= end {
            return;
        }

        self.acquire_lock();
        let hdr_ptr = (addr - HEADER_SIZE) as *mut BlockHeader;
        let hdr = unsafe { &mut *hdr_ptr };
        if hdr.magic != BLOCK_MAGIC_ALLOC || hdr.is_free != 0 {
            self.release_lock();
            return;
        }

        let freed_size = hdr.size;
        hdr.magic = BLOCK_MAGIC_FREE;
        hdr.is_free = 1;

        // Insert into address-ordered singly-linked free list
        let mut prev: Option<*mut BlockHeader> = None;
        let mut cur = unsafe { *self.head.get() };
        while let Some(c) = cur {
            if (c as usize) > (hdr_ptr as usize) {
                break;
            }
            prev = Some(c);
            cur = unsafe { (*c).next };
        }
        hdr.next = cur;
        if let Some(p) = prev {
            unsafe { (*p).next = Some(hdr_ptr) };
        } else {
            unsafe { *self.head.get() = Some(hdr_ptr) };
        }

        unsafe { self.coalesce_free_list() };
        self.live_bytes.fetch_sub(freed_size, Ordering::AcqRel);
        self.dealloc_calls.fetch_add(1, Ordering::Relaxed);
        self.release_lock();
    }
}

// ============================================================================
// Dynamic Kernel Page Arena `GlobalAlloc` (128 MiB -> 512 MiB via `sys_mmap`)
// ============================================================================

/// Callback returning `(page_aligned_ptr, actual_bytes)` from the kernel (`sys_mmap`).
/// Returns `(core::ptr::null_mut(), 0)` on exhaustion or unsupported host target.
pub type KernelPageProviderFn = fn(requested_bytes: usize) -> (*mut u8, usize);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DynamicArenaTelemetry {
    pub bootstrap_bytes: usize,
    pub mapped_capacity_bytes: usize,
    pub max_capacity_bytes: usize,
    pub live_bytes: usize,
    pub peak_bytes: usize,
    pub grow_calls: usize,
    pub total_alloc_calls: usize,
    pub total_dealloc_calls: usize,
    pub failed_alloc_calls: usize,
}

/// Pure `#![no_std]` coalescing free-list `GlobalAlloc` that starts with a small static
/// bootstrap `.bss` region and dynamically grows by requesting 4 MiB+ RW+NX chunks from
/// `abanto-kernel-v8.1` (`sys_mmap`) up to `max_capacity_bytes` (128 MiB default, 512 MiB ceiling).
#[repr(C, align(16))]
pub struct DynamicPageArenaAllocator<const BOOTSTRAP: usize> {
    lock: AtomicBool,
    initialized: AtomicBool,
    head: UnsafeCell<Option<*mut BlockHeader>>,
    page_provider: UnsafeCell<Option<KernelPageProviderFn>>,
    max_capacity_bytes: AtomicUsize,
    mapped_capacity_bytes: AtomicUsize,
    growth_chunk_bytes: AtomicUsize,
    grow_calls: AtomicUsize,
    live_bytes: AtomicUsize,
    peak_bytes: AtomicUsize,
    alloc_calls: AtomicUsize,
    dealloc_calls: AtomicUsize,
    failed_calls: AtomicUsize,
    bootstrap_buf: UnsafeCell<[u8; BOOTSTRAP]>,
}

unsafe impl<const BOOTSTRAP: usize> Sync for DynamicPageArenaAllocator<BOOTSTRAP> {}

impl<const BOOTSTRAP: usize> DynamicPageArenaAllocator<BOOTSTRAP> {
    pub const fn new(default_max_bytes: usize, growth_chunk_bytes: usize) -> Self {
        Self {
            lock: AtomicBool::new(false),
            initialized: AtomicBool::new(false),
            head: UnsafeCell::new(None),
            page_provider: UnsafeCell::new(None),
            max_capacity_bytes: AtomicUsize::new(default_max_bytes),
            mapped_capacity_bytes: AtomicUsize::new(BOOTSTRAP),
            growth_chunk_bytes: AtomicUsize::new(growth_chunk_bytes),
            grow_calls: AtomicUsize::new(0),
            live_bytes: AtomicUsize::new(0),
            peak_bytes: AtomicUsize::new(0),
            alloc_calls: AtomicUsize::new(0),
            dealloc_calls: AtomicUsize::new(0),
            failed_calls: AtomicUsize::new(0),
            bootstrap_buf: UnsafeCell::new([0u8; BOOTSTRAP]),
        }
    }

    pub fn register_page_provider(&self, provider: KernelPageProviderFn, max_bytes: usize) {
        self.acquire_lock();
        unsafe {
            *self.page_provider.get() = Some(provider);
        }
        let clamped = max_bytes.max(BOOTSTRAP).min(512 * 1024 * 1024);
        self.max_capacity_bytes.store(clamped, Ordering::Release);
        self.release_lock();
    }

    pub fn telemetry(&self) -> DynamicArenaTelemetry {
        DynamicArenaTelemetry {
            bootstrap_bytes: BOOTSTRAP,
            mapped_capacity_bytes: self.mapped_capacity_bytes.load(Ordering::Acquire),
            max_capacity_bytes: self.max_capacity_bytes.load(Ordering::Acquire),
            live_bytes: self.live_bytes.load(Ordering::Acquire),
            peak_bytes: self.peak_bytes.load(Ordering::Acquire),
            grow_calls: self.grow_calls.load(Ordering::Acquire),
            total_alloc_calls: self.alloc_calls.load(Ordering::Acquire),
            total_dealloc_calls: self.dealloc_calls.load(Ordering::Acquire),
            failed_alloc_calls: self.failed_calls.load(Ordering::Acquire),
        }
    }

    pub fn reset(&self) {
        self.acquire_lock();
        self.initialized.store(false, Ordering::Release);
        unsafe { *self.head.get() = None };
        self.mapped_capacity_bytes.store(BOOTSTRAP, Ordering::Release);
        self.live_bytes.store(0, Ordering::Release);
        self.release_lock();
    }

    fn acquire_lock(&self) {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }

    fn release_lock(&self) {
        self.lock.store(false, Ordering::Release);
    }

    unsafe fn insert_free_block_locked(&self, hdr_ptr: *mut BlockHeader) {
        let mut prev: Option<*mut BlockHeader> = None;
        let mut cur = unsafe { *self.head.get() };
        while let Some(c) = cur {
            if (c as usize) > (hdr_ptr as usize) {
                break;
            }
            prev = Some(c);
            cur = unsafe { (*c).next };
        }
        unsafe {
            (*hdr_ptr).next = cur;
            if let Some(p) = prev {
                (*p).next = Some(hdr_ptr);
            } else {
                *self.head.get() = Some(hdr_ptr);
            }
        }
        unsafe { self.coalesce_free_list_locked() };
    }

    unsafe fn coalesce_free_list_locked(&self) {
        let mut cur = unsafe { *self.head.get() };
        while let Some(node) = cur {
            let node_ref = unsafe { &mut *node };
            if let Some(next_ptr) = node_ref.next {
                let node_end = (node as usize) + node_ref.size;
                if node_end == (next_ptr as usize) {
                    let next_ref = unsafe { &mut *next_ptr };
                    node_ref.size = node_ref.size.saturating_add(next_ref.size);
                    node_ref.next = next_ref.next;
                    continue;
                }
            }
            cur = node_ref.next;
        }
    }

    unsafe fn ensure_init_locked(&self) {
        if self.initialized.load(Ordering::Acquire) {
            return;
        }
        let base = self.bootstrap_buf.get() as usize;
        let aligned = (base + 15) & !15;
        let lost = aligned - base;
        let usable = BOOTSTRAP.saturating_sub(lost) & !15;
        if usable > HEADER_SIZE + 16 {
            let hdr = aligned as *mut BlockHeader;
            unsafe {
                hdr.write(BlockHeader {
                    size: usable,
                    next: None,
                    magic: BLOCK_MAGIC_FREE,
                    is_free: 1,
                });
                *self.head.get() = Some(hdr);
            }
        }
        self.initialized.store(true, Ordering::Release);
    }

    unsafe fn try_grow_locked(&self, needed_block_bytes: usize) -> bool {
        let Some(provider) = (unsafe { *self.page_provider.get() }) else {
            return false;
        };
        let mapped = self.mapped_capacity_bytes.load(Ordering::Acquire);
        let max_cap = self.max_capacity_bytes.load(Ordering::Acquire);
        if mapped >= max_cap {
            return false;
        }
        let chunk = self
            .growth_chunk_bytes
            .load(Ordering::Relaxed)
            .max(needed_block_bytes + 64)
            .min(max_cap - mapped);
        if chunk <= HEADER_SIZE + 32 {
            return false;
        }
        let (ptr, actual_len) = provider(chunk);
        if ptr.is_null() || actual_len <= HEADER_SIZE + 32 {
            return false;
        }
        let base = ptr as usize;
        let aligned = (base + 15) & !15;
        let lost = aligned - base;
        let usable = actual_len.saturating_sub(lost) & !15;
        if usable <= HEADER_SIZE + 16 {
            return false;
        }
        let hdr = aligned as *mut BlockHeader;
        unsafe {
            hdr.write(BlockHeader {
                size: usable,
                next: None,
                magic: BLOCK_MAGIC_FREE,
                is_free: 1,
            });
            self.insert_free_block_locked(hdr);
        }
        self.mapped_capacity_bytes.fetch_add(actual_len, Ordering::AcqRel);
        self.grow_calls.fetch_add(1, Ordering::Relaxed);
        true
    }

    unsafe fn try_alloc_locked(&self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(16);
        let req_payload = (layout.size() + 15) & !15;
        let min_block = HEADER_SIZE + req_payload;

        let mut prev: Option<*mut BlockHeader> = None;
        let mut cur = unsafe { *self.head.get() };

        while let Some(block_ptr) = cur {
            let block = unsafe { &mut *block_ptr };
            let block_addr = block_ptr as usize;
            let raw_payload_addr = block_addr + HEADER_SIZE;
            let mut aligned_payload_addr = (raw_payload_addr + align - 1) & !(align - 1);
            let mut align_pad = aligned_payload_addr - raw_payload_addr;
            while align_pad > 0 && align_pad < HEADER_SIZE + 16 {
                aligned_payload_addr = match aligned_payload_addr.checked_add(align) {
                    Some(v) => v,
                    None => break,
                };
                align_pad = aligned_payload_addr - raw_payload_addr;
            }
            let total_needed = align_pad.saturating_add(min_block);

            if block.is_free == 1 && block.size >= total_needed {
                if align_pad == 0 {
                    let remainder = block.size - min_block;
                    let next_free = if remainder >= HEADER_SIZE + 16 {
                        let split_ptr = (block_addr + min_block) as *mut BlockHeader;
                        unsafe {
                            split_ptr.write(BlockHeader {
                                size: remainder,
                                next: block.next,
                                magic: BLOCK_MAGIC_FREE,
                                is_free: 1,
                            });
                        }
                        block.size = min_block;
                        Some(split_ptr)
                    } else {
                        block.next
                    };
                    if let Some(p) = prev {
                        unsafe { (*p).next = next_free };
                    } else {
                        unsafe { *self.head.get() = next_free };
                    }
                    block.magic = BLOCK_MAGIC_ALLOC;
                    block.is_free = 0;
                    block.next = None;
                    let live = self.live_bytes.fetch_add(block.size, Ordering::AcqRel) + block.size;
                    let mut peak = self.peak_bytes.load(Ordering::Relaxed);
                    while live > peak {
                        match self.peak_bytes.compare_exchange_weak(
                            peak,
                            live,
                            Ordering::AcqRel,
                            Ordering::Relaxed,
                        ) {
                            Ok(_) => break,
                            Err(actual) => peak = actual,
                        }
                    }
                    self.alloc_calls.fetch_add(1, Ordering::Relaxed);
                    return (block_addr + HEADER_SIZE) as *mut u8;
                } else if align_pad >= HEADER_SIZE + 16 && block.size >= align_pad + min_block {
                    let alloc_hdr = (block_addr + align_pad) as *mut BlockHeader;
                    let remainder = block.size - align_pad - min_block;
                    let tail_next = if remainder >= HEADER_SIZE + 16 {
                        let tail_ptr = (block_addr + align_pad + min_block) as *mut BlockHeader;
                        unsafe {
                            tail_ptr.write(BlockHeader {
                                size: remainder,
                                next: block.next,
                                magic: BLOCK_MAGIC_FREE,
                                is_free: 1,
                            });
                            alloc_hdr.write(BlockHeader {
                                size: min_block,
                                next: None,
                                magic: BLOCK_MAGIC_ALLOC,
                                is_free: 0,
                            });
                        }
                        Some(tail_ptr)
                    } else {
                        unsafe {
                            alloc_hdr.write(BlockHeader {
                                size: block.size - align_pad,
                                next: None,
                                magic: BLOCK_MAGIC_ALLOC,
                                is_free: 0,
                            });
                        }
                        block.next
                    };
                    block.size = align_pad;
                    block.next = tail_next;
                    let added = unsafe { (*alloc_hdr).size };
                    let live = self.live_bytes.fetch_add(added, Ordering::AcqRel) + added;
                    let mut peak = self.peak_bytes.load(Ordering::Relaxed);
                    while live > peak {
                        match self.peak_bytes.compare_exchange_weak(
                            peak,
                            live,
                            Ordering::AcqRel,
                            Ordering::Relaxed,
                        ) {
                            Ok(_) => break,
                            Err(actual) => peak = actual,
                        }
                    }
                    self.alloc_calls.fetch_add(1, Ordering::Relaxed);
                    return aligned_payload_addr as *mut u8;
                }
            }
            prev = Some(block_ptr);
            cur = block.next;
        }
        core::ptr::null_mut()
    }
}

unsafe impl<const BOOTSTRAP: usize> GlobalAlloc for DynamicPageArenaAllocator<BOOTSTRAP> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return layout.align().max(16) as *mut u8;
        }
        self.acquire_lock();
        unsafe { self.ensure_init_locked() };
        let mut ptr = unsafe { self.try_alloc_locked(layout) };
        if ptr.is_null() {
            let need = layout.size().saturating_add(layout.align()).saturating_add(HEADER_SIZE * 2);
            if unsafe { self.try_grow_locked(need) } {
                ptr = unsafe { self.try_alloc_locked(layout) };
            }
        }
        if ptr.is_null() {
            self.failed_calls.fetch_add(1, Ordering::Relaxed);
        }
        self.release_lock();
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() || layout.size() == 0 {
            return;
        }
        let addr = ptr as usize;
        if addr < HEADER_SIZE {
            return;
        }
        self.acquire_lock();
        let hdr_ptr = (addr - HEADER_SIZE) as *mut BlockHeader;
        let hdr = unsafe { &mut *hdr_ptr };
        if hdr.magic != BLOCK_MAGIC_ALLOC || hdr.is_free != 0 {
            self.release_lock();
            return;
        }
        let freed_size = hdr.size;
        hdr.magic = BLOCK_MAGIC_FREE;
        hdr.is_free = 1;
        unsafe { self.insert_free_block_locked(hdr_ptr) };
        self.live_bytes.fetch_sub(freed_size, Ordering::AcqRel);
        self.dealloc_calls.fetch_add(1, Ordering::Relaxed);
        self.release_lock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_allocator_reuses_coalesces_and_recovers_from_oom() {
        static POOL: StaticFreeListAllocator<4096> = StaticFreeListAllocator::new();
        POOL.reset();

        let l1 = Layout::from_size_align(1024, 8).unwrap();
        let l2 = Layout::from_size_align(1024, 16).unwrap();
        let l3 = Layout::from_size_align(1536, 32).unwrap();

        let p1 = unsafe { POOL.alloc(l1) };
        assert!(!p1.is_null());
        let p2 = unsafe { POOL.alloc(l2) };
        assert!(!p2.is_null());
        let p3 = unsafe { POOL.alloc(l3) };
        assert!(!p3.is_null());
        assert_eq!((p3 as usize) % 32, 0);

        // Exhaustion returns null cleanly and records failed_alloc_calls
        let oom = unsafe { POOL.alloc(Layout::from_size_align(1024, 8).unwrap()) };
        assert!(oom.is_null());
        assert!(POOL.telemetry().failed_alloc_calls >= 1);

        // Deallocating adjacent blocks coalesces them for a large contiguous allocation
        unsafe {
            POOL.dealloc(p1, l1);
            POOL.dealloc(p2, l2);
        }
        let merged = unsafe { POOL.alloc(Layout::from_size_align(1900, 16).unwrap()) };
        assert!(!merged.is_null());

        unsafe {
            POOL.dealloc(merged, Layout::from_size_align(1900, 16).unwrap());
            POOL.dealloc(p3, l3);
        }
        assert_eq!(POOL.telemetry().live_bytes, 0);
    }

    #[test]
    fn fixed_collections_enforce_bounds_without_heap() {
        let mut fv: FixedVec<u32, 3> = FixedVec::new();
        assert!(fv.push(10).is_ok());
        assert!(fv.push(20).is_ok());
        assert!(fv.push(30).is_ok());
        assert_eq!(fv.push(40), Err(BudgetError::CapacityExceeded));
        assert_eq!(fv.as_slice(), &[10, 20, 30]);
        assert_eq!(fv.pop(), Some(30));

        let mut arena: FixedArenaPool<u64, 2> = FixedArenaPool::new();
        let a = arena.alloc(100).unwrap();
        let b = arena.alloc(200).unwrap();
        assert!(arena.alloc(300).is_err());
        assert_eq!(arena.free(a), Some(100));
        let c = arena.alloc(300).unwrap();
        assert_eq!(arena.get(b), Some(&200));
        assert_eq!(arena.get(c), Some(&300));
    }

    #[test]
    fn ring3_guards_and_ledger_enforce_security_and_budgets() {
        assert!(validate_ring3_user_ptr(0, 8, 8).is_err());
        assert!(validate_ring3_user_ptr(0xFFFF_8000_0000_0000, 64, 8).is_err());
        assert!(validate_ring3_user_ptr(0x0000_7FFF_FFFF_FFF0, 64, 8).is_err());
        assert!(validate_ring3_user_ptr(0x0000_0000_0300_0004, 16, 8).is_err());
        assert!(validate_ring3_user_ptr(0x0000_0000_0300_0000, 64, 8).is_ok());

        assert!(verify_wx_flags(true, true, false));
        assert!(verify_wx_flags(true, false, true));
        assert!(!verify_wx_flags(true, true, true));

        let mut guard = StackGuard::new(0x0000_007A_0000_0000, 64 * 1024);
        assert!(guard.is_intact());
        assert!(guard.check_depth_bytes(0x0000_007A_0000_8000).is_ok());
        assert!(guard.check_depth_bytes(0x0000_0079_FFFF_FFF0).is_err());
        guard.canary_lo ^= 1;
        assert!(!guard.is_intact());

        let mut ledger = MemoryLedger::new(BudgetProfile::ring3_compact());
        assert!(ledger.try_alloc(SubsystemId::HtmlParser, 64 * 1024, 100).is_ok());
        assert!(ledger.try_alloc(SubsystemId::HtmlParser, 128 * 1024, 1).is_err());
        assert_eq!(ledger.get(SubsystemId::HtmlParser).oom_rejections, 1);
    }
}
