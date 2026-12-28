const std = @import("std");
const Io = std.Io;
const options_mod = @import("options.zig");
const block_mod = @import("block.zig");

const CacheKey = struct {
    file_num: u64,
    offset: u64,
};

pub const CachedBlock = struct {
    key: CacheKey,
    data: []u8,
    slot_idx: ?usize = null, // non-null when backed by shard's MmapArena
    shard_idx: u16,
    cache: *BlockCache,
    refcount: std.atomic.Value(u32),
    access_tick: std.atomic.Value(u64),
    referenced: std.atomic.Value(bool),
    // Optional back-pointer to SSTableReader's PointIndexEntry.cached_slot (cleared on eviction/evictFile under enterWriter!)
    direct_slot: ?*std.atomic.Value(u64) = null,
    // Intrusive circular CLOCK list pointers (guarded by shard's exclusive lock)
    clock_prev: ?*CachedBlock = null,
    clock_next: ?*CachedBlock = null,

    pub fn release(self: *CachedBlock) void {
        if (self.refcount.fetchSub(1, .acq_rel) == 1) {
            const cache = self.cache;
            if (self.slot_idx) |sidx| {
                const sh = &cache.shards[self.shard_idx];
                sh.mu.lockUncancelable(cache.io);
                if (sh.arena) |*ar| ar.freeSlot(cache.allocator, sidx);
                sh.mu.unlock(cache.io);
            } else {
                cache.allocator.free(self.data);
            }
            cache.allocator.destroy(self);
        }
    }

    fn releaseLocked(self: *CachedBlock, sh: *Shard) void {
        if (self.refcount.fetchSub(1, .acq_rel) == 1) {
            const cache = self.cache;
            if (self.slot_idx) |sidx| {
                if (sh.arena) |*ar| ar.freeSlot(cache.allocator, sidx);
            } else {
                cache.allocator.free(self.data);
            }
            cache.allocator.destroy(self);
        }
    }
};

/// Zero-copy handle to a decoded SSTable data block (either pinned in BlockCache or owned heap buffer).
pub const PinnedBlock = struct {
    data: []const u8,
    block: ?*CachedBlock = null,
    owned_allocator: ?std.mem.Allocator = null,

    pub fn release(self: *PinnedBlock) void {
        if (self.block) |cb| {
            cb.release();
            self.block = null;
        } else if (self.owned_allocator) |alloc| {
            alloc.free(self.data);
            self.owned_allocator = null;
        }
    }
};

/// Zero-copy view of a value slice residing either inside a pinned BlockCache block or an owned heap buffer.
pub const PinnedValue = struct {
    value: []const u8,
    pin: PinnedBlock = .{ .data = &.{} },

    pub fn release(self: *PinnedValue) void {
        self.pin.release();
    }
};

const MmapArena = struct {
    buf: []align(std.heap.page_size_min) u8,
    slot_size: usize,
    slot_count: usize,
    free_slots: std.ArrayList(usize),

    fn init(allocator: std.mem.Allocator, total_bytes: usize, slot_size: usize) !MmapArena {
        const ps = std.heap.pageSize();
        const actual_slot = std.mem.alignForward(usize, @max(slot_size, 4096), 64);
        const count = @max(total_bytes / actual_slot, 8);
        const alloc_len = std.mem.alignForward(usize, count * actual_slot, ps);
        const ptr = std.c.mmap(
            null,
            alloc_len,
            @bitCast(std.posix.PROT{ .READ = true, .WRITE = true }),
            .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
            -1,
            0,
        );
        if (ptr == std.c.MAP_FAILED) return error.OutOfMemory;
        const aligned: [*]align(std.heap.page_size_min) u8 = @ptrCast(@alignCast(ptr));
        var free_list: std.ArrayList(usize) = .empty;
        errdefer free_list.deinit(allocator);
        try free_list.ensureTotalCapacity(allocator, count);
        var i: usize = count;
        while (i > 0) {
            i -= 1;
            free_list.appendAssumeCapacity(i);
        }
        return .{
            .buf = aligned[0..alloc_len],
            .slot_size = actual_slot,
            .slot_count = count,
            .free_slots = free_list,
        };
    }

    fn deinit(self: *MmapArena, allocator: std.mem.Allocator) void {
        self.free_slots.deinit(allocator);
        _ = std.c.munmap(self.buf.ptr, self.buf.len);
    }

    fn allocSlot(self: *MmapArena, len: usize) ?struct { slice: []u8, idx: usize } {
        if (len > self.slot_size or self.free_slots.items.len == 0) return null;
        const idx = self.free_slots.pop().?;
        const off = idx * self.slot_size;
        return .{ .slice = self.buf[off .. off + len], .idx = idx };
    }

    fn freeSlot(self: *MmapArena, allocator: std.mem.Allocator, idx: usize) void {
        self.free_slots.append(allocator, idx) catch {};
    }
};

const num_shards: usize = 1024;
const max_hit_slots: usize = 128;

const CacheReaderSlot = struct {
    active_tag: std.atomic.Value(u32) align(64) = std.atomic.Value(u32).init(0),
    hits: u64 = 0, // owned exclusively by the thread holding reader_slot (0 atomics!)
};

const MapVal = struct {
    data: []u8, // stored inline to eliminate 160 MB *CachedBlock DRAM pointer hop on warm hits!
    cb: *CachedBlock,
};

const Shard = struct {
    mu: Io.RwLock align(64),
    map: std.AutoHashMap(CacheKey, MapVal),
    clock_hand: ?*CachedBlock = null,
    arena: ?MmapArena = null,
    bytes_used: usize,
    capacity: usize,
    tick: std.atomic.Value(u64),
    hits: std.atomic.Value(u64),
    misses: std.atomic.Value(u64),

    fn clockInsert(self: *Shard, cb: *CachedBlock) void {
        if (self.clock_hand) |hand| {
            const prev = hand.clock_prev.?;
            cb.clock_prev = prev;
            cb.clock_next = hand;
            prev.clock_next = cb;
            hand.clock_prev = cb;
        } else {
            cb.clock_prev = cb;
            cb.clock_next = cb;
            self.clock_hand = cb;
        }
    }

    fn clockUnlink(self: *Shard, cb: *CachedBlock) void {
        const next = cb.clock_next orelse return;
        const prev = cb.clock_prev orelse return;
        if (next == cb) {
            self.clock_hand = null;
        } else {
            prev.clock_next = next;
            next.clock_prev = prev;
            if (self.clock_hand == cb) self.clock_hand = next;
        }
        cb.clock_prev = null;
        cb.clock_next = null;
    }
};

/// 1024-shard zero-copy reference-counted SSTable block cache supporting O(1) CLOCK eviction,
/// lock-free per-reader-slot warm reads (0 shard mutex atomics!), inline `data` slices,
/// and Heap/Mmap memory arenas.
pub const BlockCache = struct {
    allocator: std.mem.Allocator,
    io: Io,
    policy: options_mod.BlockCachePolicy,
    memory_mode: options_mod.BlockCacheMemory,
    shards: [num_shards]Shard,
    global_writers: std.atomic.Value(u32) align(64),
    max_reader_slot: std.atomic.Value(usize),
    reader_slots: [max_hit_slots]CacheReaderSlot,
    total_bytes: std.atomic.Value(usize),

    pub fn create(allocator: std.mem.Allocator, io: Io, capacity_bytes: usize, policy: options_mod.BlockCachePolicy) !*BlockCache {
        return createWithMode(allocator, io, capacity_bytes, policy, .heap, 8192);
    }

    pub fn createWithMode(
        allocator: std.mem.Allocator,
        io: Io,
        capacity_bytes: usize,
        policy: options_mod.BlockCachePolicy,
        memory_mode: options_mod.BlockCacheMemory,
        slot_hint: usize,
    ) !*BlockCache {
        const bc = try allocator.create(BlockCache);
        errdefer allocator.destroy(bc);
        const per_shard = @max(capacity_bytes / num_shards, 8192);
        bc.* = .{
            .allocator = allocator,
            .io = io,
            .policy = policy,
            .memory_mode = memory_mode,
            .shards = undefined,
            .global_writers = std.atomic.Value(u32).init(0),
            .max_reader_slot = std.atomic.Value(usize).init(0),
            .reader_slots = @splat(.{}),
            .total_bytes = std.atomic.Value(usize).init(0),
        };
        for (&bc.shards) |*sh| {
            sh.* = .{
                .mu = Io.RwLock.init,
                .map = std.AutoHashMap(CacheKey, MapVal).init(allocator),
                .clock_hand = null,
                .arena = if (memory_mode == .mmap)
                    MmapArena.init(allocator, per_shard, @max(slot_hint * 2, 8192)) catch null
                else
                    null,
                .bytes_used = 0,
                .capacity = per_shard,
                .tick = std.atomic.Value(u64).init(0),
                .hits = std.atomic.Value(u64).init(0),
                .misses = std.atomic.Value(u64).init(0),
            };
        }
        return bc;
    }

    pub fn deinit(self: *BlockCache) void {
        for (&self.shards) |*sh| {
            var it = sh.map.valueIterator();
            while (it.next()) |mv| {
                mv.cb.releaseLocked(sh);
            }
            sh.map.deinit();
            if (sh.arena) |*ar| ar.deinit(self.allocator);
        }
        self.allocator.destroy(self);
    }

    pub fn totalHits(self: *const BlockCache) u64 {
        var sum: u64 = 0;
        for (&self.shards) |*sh| sum += sh.hits.load(.monotonic);
        for (&self.reader_slots) |*rs| sum += @atomicLoad(u64, &rs.hits, .monotonic);
        return sum;
    }

    pub fn totalMisses(self: *const BlockCache) u64 {
        var sum: u64 = 0;
        for (&self.shards) |*sh| sum += sh.misses.load(.monotonic);
        return sum;
    }

    pub inline fn shardIdx(file_num: u64, offset: u64) usize {
        const h = (file_num *% 0x9e3779b97f4a7c15) ^ ((offset >> 12) *% 0xbf58476d1ce4e5b9);
        return @intCast((h ^ (h >> 32)) & (num_shards - 1));
    }

    pub inline fn prefetchShard(self: *const BlockCache, file_num: u64, offset: u64) void {
        const sh = &self.shards[shardIdx(file_num, offset)];
        @prefetch(sh, .{ .rw = .read, .locality = 1, .cache = .data });
    }

    /// Enters lock-free read mode for `reader_slot` (ZERO shard mutex atomics across all 18 cores!).
    /// Returns `true` if lock-free mode is active (caller MUST call `exitLockFreeRead` before any `putAndPin`),
    /// or `false` if a cache writer is currently active (caller falls back to shard `lockShared`).
    pub inline fn enterLockFreeRead(self: *BlockCache, reader_slot: ?usize) bool {
        const sidx = reader_slot orelse return false;
        if (sidx >= max_hit_slots) return false;
        if (self.global_writers.load(.monotonic) != 0) return false;
        if (sidx + 1 > self.max_reader_slot.load(.monotonic)) {
            var cur = self.max_reader_slot.load(.monotonic);
            while (sidx + 1 > cur) {
                cur = self.max_reader_slot.cmpxchgWeak(cur, sidx + 1, .seq_cst, .monotonic) orelse break;
            }
        }
        const rs = &self.reader_slots[sidx];
        rs.active_tag.store(1, .seq_cst);
        if (self.global_writers.load(.seq_cst) == 0) {
            return true;
        }
        rs.active_tag.store(0, .release);
        return false;
    }

    pub inline fn exitLockFreeRead(self: *BlockCache, reader_slot: ?usize) void {
        const sidx = reader_slot orelse return;
        if (sidx < max_hit_slots) {
            self.reader_slots[sidx].active_tag.store(0, .release);
        }
    }

    pub const DirectSlot = union(enum) {
        empty,
        raw: []const u8,
        zfb: struct {
            entries_ptr: [*]const u8,
            count: usize,
            vlen: usize,
        },
    };

    /// Packs a cached block into a single 64-bit word for 0-miss direct-indexed lookup:
    /// - Bit 63 == 1: compact fixed-stride `ZFB1` block (`vlen_u7 << 56 | count_u8 << 48 | entries_ptr_u48`)
    /// - Bit 63 == 0: raw LevelDB block (`len_u15 << 48 | ptr_u48`)
    pub inline fn packDirectSlice(data: []const u8) u64 {
        if (block_mod.isZfbBlock(data)) {
            const count: u64 = std.mem.readInt(u16, data[4..6], .little);
            const vlen: u64 = std.mem.readInt(u16, data[6..8], .little);
            const entries_addr: usize = @intFromPtr(data.ptr + block_mod.zfb_header_size);
            if (count == 0 or count > 255 or vlen == 0 or vlen > 127 or (entries_addr >> 48) != 0) return 0;
            return (@as(u64, 1) << 63) | (vlen << 56) | (count << 48) | @as(u64, @intCast(entries_addr));
        }
        const addr: usize = @intFromPtr(data.ptr);
        if (data.len == 0 or data.len > 0x7FFF or (addr >> 48) != 0) return 0;
        return (@as(u64, @intCast(data.len)) << 48) | @as(u64, @intCast(addr));
    }

    pub inline fn unpackDirectSlot(packed_val: u64) DirectSlot {
        if (packed_val == 0) return .empty;
        const addr: usize = @intCast(packed_val & 0x0000_FFFF_FFFF_FFFF);
        const ptr: [*]const u8 = @ptrFromInt(addr);
        if ((packed_val >> 63) != 0) {
            return .{ .zfb = .{
                .entries_ptr = ptr,
                .count = @intCast((packed_val >> 48) & 0xFF),
                .vlen = @intCast((packed_val >> 56) & 0x7F),
            } };
        }
        const len: usize = @intCast((packed_val >> 48) & 0x7FFF);
        return .{ .raw = ptr[0..len] };
    }

    pub inline fn unpackDirectSlice(packed_val: u64) ?[]const u8 {
        return switch (unpackDirectSlot(packed_val)) {
            .raw => |d| d,
            .zfb => |z| blk: {
                const hdr = z.entries_ptr - block_mod.zfb_header_size;
                const flags = std.mem.readInt(u32, hdr[28..32], .little);
                const seqs_bytes: usize = if ((flags & block_mod.zfb_flag_mixed_seq) != 0) z.count * 8 else 0;
                break :blk hdr[0 .. block_mod.zfb_header_size + z.count * (8 + z.vlen) + seqs_bytes];
            },
            .empty => null,
        };
    }

    pub inline fn recordDirectHits(self: *BlockCache, reader_slot: ?usize, count: u64) void {
        if (reader_slot) |sidx| {
            if (sidx < max_hit_slots) self.reader_slots[sidx].hits += count;
        }
    }

    /// Lock-free inline slice lookup (ONLY valid while caller holds `enterLockFreeRead() == true`!).
    /// Zero shard locks, zero refcount atomics, zero `*CachedBlock` pointer dereference!
    pub inline fn getLockFreeSlice(self: *BlockCache, file_num: u64, offset: u64, reader_slot: ?usize) ?[]const u8 {
        const sh = &self.shards[shardIdx(file_num, offset)];
        if (sh.map.get(.{ .file_num = file_num, .offset = offset })) |mv| {
            if (reader_slot) |sidx| {
                if (sidx < max_hit_slots) self.reader_slots[sidx].hits += 1;
            }
            return mv.data;
        }
        _ = sh.misses.fetchAdd(1, .monotonic);
        return null;
    }

    inline fn enterWriter(self: *BlockCache) void {
        _ = self.global_writers.fetchAdd(1, .seq_cst);
        const hi = @min(self.max_reader_slot.load(.seq_cst), max_hit_slots);
        for (self.reader_slots[0..hi]) |*rs| {
            while (rs.active_tag.load(.seq_cst) != 0) {
                std.atomic.spinLoopHint();
            }
        }
    }

    inline fn exitWriter(self: *BlockCache) void {
        _ = self.global_writers.fetchSub(1, .seq_cst);
    }

    pub const BatchHit = struct {
        data: ?[]const u8 = null,
    };

    /// 8-wide pipelined zero-refcount batch lookup with Memory-Level Parallelism:
    /// Acquires shared locks on distinct shards in strictly ascending shard order (deadlock-free),
    /// resolves all `n <= 8` inline block slices and prefetches all data blocks in parallel from DRAM,
    /// invokes `onBatch(ctx, hits[0..n])` while locks are held, then releases all shared locks!
    pub fn visitBatch8(
        self: *BlockCache,
        file_nums: []const u64,
        offsets: []const u64,
        reader_slot: ?usize,
        ctx: anytype,
        comptime onBatch: fn (@TypeOf(ctx), []const BatchHit) anyerror!void,
    ) !void {
        const n = file_nums.len;
        std.debug.assert(n <= 8 and offsets.len == n);
        if (n == 0) return;

        var sidxs: [8]u16 = undefined;
        var sorted_shards: [8]u16 = undefined;
        for (0..n) |i| {
            const s: u16 = @intCast(shardIdx(file_nums[i], offsets[i]));
            sidxs[i] = s;
            sorted_shards[i] = s;
        }
        for (1..n) |i| {
            const v = sorted_shards[i];
            var j = i;
            while (j > 0 and sorted_shards[j - 1] > v) : (j -= 1) {
                sorted_shards[j] = sorted_shards[j - 1];
            }
            sorted_shards[j] = v;
        }

        var unique_shards: [8]u16 = undefined;
        var ucount: usize = 0;
        for (0..n) |i| {
            if (ucount == 0 or sorted_shards[i] != unique_shards[ucount - 1]) {
                unique_shards[ucount] = sorted_shards[i];
                ucount += 1;
            }
        }
        for (unique_shards[0..ucount]) |s| {
            self.shards[s].mu.lockSharedUncancelable(self.io);
        }
        defer {
            var k = ucount;
            while (k > 0) {
                k -= 1;
                self.shards[unique_shards[k]].mu.unlockShared(self.io);
            }
        }

        var hits: [8]BatchHit = @splat(.{});
        var hit_cnt: u64 = 0;
        for (0..n) |i| {
            const sh = &self.shards[sidxs[i]];
            if (sh.map.get(.{ .file_num = file_nums[i], .offset = offsets[i] })) |mv| {
                if (!mv.cb.referenced.load(.monotonic)) {
                    mv.cb.referenced.store(true, .monotonic);
                }
                const d = mv.data;
                hits[i] = .{ .data = d };
                hit_cnt += 1;
                if (d.len > 0) {
                    @prefetch(d.ptr, .{ .rw = .read, .locality = 1, .cache = .data });
                    if (d.len > 2048) @prefetch(d.ptr + 2048, .{ .rw = .read, .locality = 1, .cache = .data });
                    if (d.len > 64) @prefetch(d.ptr + d.len - 64, .{ .rw = .read, .locality = 1, .cache = .data });
                }
            } else {
                _ = sh.misses.fetchAdd(1, .monotonic);
            }
        }
        if (hit_cnt > 0) {
            if (reader_slot) |sidx| {
                if (sidx < max_hit_slots) self.reader_slots[sidx].hits += hit_cnt;
            }
        }

        try onBatch(ctx, hits[0..n]);
    }

    /// Zero-refcount, zero-copy cache hit visitor: holds shard shared lock across `visitFn`
    /// so `cb` cannot be evicted and NEVER dirties `cb.refcount` or `sh.hits`!
    /// Returns `true` if block was found in cache (and `visitFn` ran), `false` on cache miss.
    pub inline fn visitBlock(
        self: *BlockCache,
        file_num: u64,
        offset: u64,
        reader_slot: ?usize,
        ctx: anytype,
        comptime visitFn: fn (@TypeOf(ctx), []const u8) anyerror!void,
    ) !bool {
        const sh = &self.shards[shardIdx(file_num, offset)];
        sh.mu.lockSharedUncancelable(self.io);
        defer sh.mu.unlockShared(self.io);

        if (sh.map.get(.{ .file_num = file_num, .offset = offset })) |mv| {
            if (!mv.cb.referenced.load(.monotonic)) {
                mv.cb.referenced.store(true, .monotonic);
            }
            if (reader_slot) |sidx| {
                if (sidx < max_hit_slots) self.reader_slots[sidx].hits += 1;
            }
            try visitFn(ctx, mv.data);
            return true;
        }
        _ = sh.misses.fetchAdd(1, .monotonic);
        return false;
    }

    /// Zero-copy cache lookup returning a refcounted `PinnedBlock`.
    /// Uses shared RwLock and avoids dirtying warm cache lines (`referenced` only written if false).
    pub fn getPin(self: *BlockCache, file_num: u64, offset: u64) ?PinnedBlock {
        const sh = &self.shards[shardIdx(file_num, offset)];
        sh.mu.lockSharedUncancelable(self.io);
        defer sh.mu.unlockShared(self.io);

        if (sh.map.get(.{ .file_num = file_num, .offset = offset })) |mv| {
            _ = mv.cb.refcount.fetchAdd(1, .monotonic);
            if (!mv.cb.referenced.load(.monotonic)) {
                mv.cb.referenced.store(true, .monotonic);
            }
            return .{ .data = mv.data, .block = mv.cb, .owned_allocator = null };
        }
        _ = sh.misses.fetchAdd(1, .monotonic);
        return null;
    }

    /// Legacy copying lookup kept for iterators/tests that expect an owned buffer.
    pub fn get(self: *BlockCache, out_allocator: std.mem.Allocator, file_num: u64, offset: u64) ?[]u8 {
        var pin = self.getPin(file_num, offset) orelse return null;
        defer pin.release();
        return out_allocator.dupe(u8, pin.data) catch null;
    }

    pub fn put(self: *BlockCache, file_num: u64, offset: u64, data: []const u8) void {
        if (self.putAndPin(file_num, offset, data)) |pin_val| {
            var pin = pin_val;
            pin.release();
        }
    }

    /// Inserts `data` into the cache and returns a zero-copy `PinnedBlock` for the caller.
    pub fn putAndPin(self: *BlockCache, file_num: u64, offset: u64, data: []const u8) ?PinnedBlock {
        return self.putAndPinWithSlot(file_num, offset, data, null);
    }

    /// Inserts `data` into the cache, optionally linking an `SSTableReader` direct-index cache slot
    /// (populated under `enterWriter()` and atomically cleared on eviction or `evictFile`).
    pub fn putAndPinWithSlot(
        self: *BlockCache,
        file_num: u64,
        offset: u64,
        data: []const u8,
        direct_slot: ?*std.atomic.Value(u64),
    ) ?PinnedBlock {
        const sidx = shardIdx(file_num, offset);
        const sh = &self.shards[sidx];
        if (data.len > sh.capacity) return null;

        self.enterWriter();
        defer self.exitWriter();

        sh.mu.lockUncancelable(self.io);
        defer sh.mu.unlock(self.io);

        const key = CacheKey{ .file_num = file_num, .offset = offset };
        if (sh.map.get(key)) |existing| {
            if (direct_slot) |ds| {
                if (existing.cb.direct_slot == null) {
                    const p = packDirectSlice(existing.data);
                    if (p != 0) {
                        existing.cb.direct_slot = ds;
                        ds.store(p, .release);
                    }
                }
            }
            _ = existing.cb.refcount.fetchAdd(1, .monotonic);
            return .{ .data = existing.data, .block = existing.cb, .owned_allocator = null };
        }

        // O(1) amortized circular CLOCK eviction (never O(N) scans at 1GB–10GB cache sizes!)
        while (sh.bytes_used + data.len > sh.capacity and sh.clock_hand != null) {
            var hand = sh.clock_hand.?;
            var victim: *CachedBlock = hand;
            var scanned: usize = 0;
            const max_scan = sh.map.count() * 2 + 1;
            while (scanned < max_scan) : (scanned += 1) {
                if (!hand.referenced.load(.monotonic)) {
                    victim = hand;
                    break;
                }
                hand.referenced.store(false, .monotonic);
                hand = hand.clock_next orelse break;
            } else {
                victim = hand;
            }
            sh.clock_hand = victim.clock_next;
            sh.clockUnlink(victim);
            if (sh.map.fetchRemove(victim.key)) |removed| {
                if (removed.value.cb.direct_slot) |ds| {
                    ds.store(0, .release);
                    removed.value.cb.direct_slot = null;
                }
                sh.bytes_used -= removed.value.data.len;
                _ = self.total_bytes.fetchSub(removed.value.data.len, .monotonic);
                removed.value.cb.releaseLocked(sh);
            }
        }

        var stored_slice: []u8 = undefined;
        var slot_idx: ?usize = null;
        if (sh.arena) |*ar| {
            if (ar.allocSlot(data.len)) |slot| {
                @memcpy(slot.slice, data);
                stored_slice = slot.slice;
                slot_idx = slot.idx;
            } else {
                stored_slice = self.allocator.dupe(u8, data) catch return null;
            }
        } else {
            stored_slice = self.allocator.dupe(u8, data) catch return null;
        }

        const cb = self.allocator.create(CachedBlock) catch {
            if (slot_idx) |si| {
                if (sh.arena) |*ar| ar.freeSlot(self.allocator, si);
            } else {
                self.allocator.free(stored_slice);
            }
            return null;
        };
        const tk = sh.tick.fetchAdd(1, .monotonic) + 1;
        const packed_direct: u64 = if (direct_slot != null) packDirectSlice(stored_slice) else 0;
        cb.* = .{
            .key = key,
            .data = stored_slice,
            .slot_idx = slot_idx,
            .shard_idx = @intCast(sidx),
            .cache = self,
            .refcount = std.atomic.Value(u32).init(2), // 1 for map + 1 for returned PinnedBlock
            .access_tick = std.atomic.Value(u64).init(tk),
            .referenced = std.atomic.Value(bool).init(false),
            .direct_slot = if (packed_direct != 0) direct_slot else null,
        };

        sh.map.put(key, .{ .data = stored_slice, .cb = cb }) catch {
            if (slot_idx) |si| {
                if (sh.arena) |*ar| ar.freeSlot(self.allocator, si);
            } else {
                self.allocator.free(stored_slice);
            }
            self.allocator.destroy(cb);
            return null;
        };
        if (packed_direct != 0) {
            direct_slot.?.store(packed_direct, .release);
        }
        sh.clockInsert(cb);
        sh.bytes_used += stored_slice.len;
        _ = self.total_bytes.fetchAdd(stored_slice.len, .monotonic);
        return .{ .data = cb.data, .block = cb, .owned_allocator = null };
    }

    pub fn evictFile(self: *BlockCache, file_num: u64) void {
        self.enterWriter();
        defer self.exitWriter();

        for (&self.shards) |*sh| {
            sh.mu.lockUncancelable(self.io);
            defer sh.mu.unlock(self.io);
            var to_remove: std.ArrayList(CacheKey) = .empty;
            defer to_remove.deinit(self.allocator);
            var it = sh.map.keyIterator();
            while (it.next()) |k| {
                if (k.file_num == file_num) {
                    to_remove.append(self.allocator, k.*) catch {};
                }
            }
            for (to_remove.items) |k| {
                if (sh.map.fetchRemove(k)) |removed| {
                    if (removed.value.cb.direct_slot) |ds| {
                        ds.store(0, .release);
                        removed.value.cb.direct_slot = null;
                    }
                    sh.clockUnlink(removed.value.cb);
                    sh.bytes_used -= removed.value.data.len;
                    _ = self.total_bytes.fetchSub(removed.value.data.len, .monotonic);
                    removed.value.cb.releaseLocked(sh);
                }
            }
        }
    }
};

test "block cache put, get, eviction (heap and mmap arena)" {
    const gpa = std.testing.allocator;
    const bc = try BlockCache.create(gpa, std.testing.io, 16 * 1024, .lru);
    defer bc.deinit();

    bc.put(1, 0, "hello block");
    var pin = bc.getPin(1, 0).?;
    defer pin.release();
    try std.testing.expectEqualStrings("hello block", pin.data);

    const mbc = try BlockCache.createWithMode(gpa, std.testing.io, 2 * 1024 * 1024, .clock, .mmap, 4096);
    defer mbc.deinit();
    mbc.put(2, 4096, "mmap cached block");
    const got2 = mbc.get(gpa, 2, 4096).?;
    defer gpa.free(got2);
    try std.testing.expectEqualStrings("mmap cached block", got2);
    mbc.evictFile(2);
    try std.testing.expect(mbc.getPin(2, 4096) == null);
}
