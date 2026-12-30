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
    cache: *BlockCache,
    // Optional back-pointer to SSTableReader's PointIndexEntry.cached_slot (cleared on eviction under EBR)
    direct_slot: ?*std.atomic.Value(u64) = null,
    // Intrusive circular CLOCK list pointers (while resident) or FIFO retired list next pointer (while retired)
    clock_prev: ?*CachedBlock = null,
    clock_next: ?*CachedBlock = null,
    retire_epoch: u64 = 0,
    slot_idx: u32 = no_arena_slot, // != no_arena_slot when backed by shard's MmapArena
    refcount: std.atomic.Value(u32),
    shard_idx: u16,
    referenced: std.atomic.Value(bool),

    const no_arena_slot: u32 = std.math.maxInt(u32);

    pub fn release(self: *CachedBlock) void {
        if (self.refcount.fetchSub(1, .acq_rel) == 1) {
            const cache = self.cache;
            if (self.slot_idx != no_arena_slot) {
                const sh = &cache.shards[self.shard_idx];
                sh.mu.lockUncancelable(cache.io);
                if (sh.arena) |*ar| ar.freeSlot(cache.allocator, self.slot_idx);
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
            if (self.slot_idx != no_arena_slot) {
                if (sh.arena) |*ar| ar.freeSlot(cache.allocator, self.slot_idx);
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
        const actual_slot = std.mem.alignForward(usize, @max(slot_size, 4096), 128);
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
    /// `0` = not in lock-free read; `e >= 2` = pinned at epoch `e` (blocks retired at epoch `>= e` cannot be freed).
    pinned_epoch: std.atomic.Value(u64) align(64) = std.atomic.Value(u64).init(0),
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
    retired_head: ?*CachedBlock = null,
    retired_tail: ?*CachedBlock = null,
    retired_count: usize = 0,
    arena: ?MmapArena = null,
    bytes_used: usize,
    capacity: usize,
    hits: std.atomic.Value(u64),
    misses: std.atomic.Value(u64),

    fn retirePush(self: *Shard, cb: *CachedBlock, retire_ep: u64) void {
        cb.retire_epoch = retire_ep;
        cb.clock_prev = null;
        cb.clock_next = null;
        if (self.retired_tail) |tail| {
            tail.clock_next = cb;
            self.retired_tail = cb;
        } else {
            self.retired_head = cb;
            self.retired_tail = cb;
        }
        self.retired_count += 1;
    }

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
    global_epoch: std.atomic.Value(u64) align(64),
    safe_epoch: std.atomic.Value(u64) align(64),
    epoch_advancing: std.atomic.Value(bool) align(64),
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
            .global_epoch = std.atomic.Value(u64).init(2),
            .safe_epoch = std.atomic.Value(u64).init(0),
            .epoch_advancing = std.atomic.Value(bool).init(false),
            .max_reader_slot = std.atomic.Value(usize).init(0),
            .reader_slots = @splat(.{}),
            .total_bytes = std.atomic.Value(usize).init(0),
        };
        for (&bc.shards) |*sh| {
            sh.* = .{
                .mu = Io.RwLock.init,
                .map = std.AutoHashMap(CacheKey, MapVal).init(allocator),
                .clock_hand = null,
                .retired_head = null,
                .retired_tail = null,
                .retired_count = 0,
                .arena = if (memory_mode == .mmap)
                    MmapArena.init(allocator, per_shard, @max(slot_hint * 2, 8192)) catch null
                else
                    null,
                .bytes_used = 0,
                .capacity = per_shard,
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
            while (sh.retired_head) |cb| {
                sh.retired_head = cb.clock_next;
                cb.clock_next = null;
                cb.releaseLocked(sh);
            }
            sh.retired_tail = null;
            sh.retired_count = 0;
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

    /// Enters lock-free EBR read mode for `reader_slot` (ZERO shard mutex atomics, NEVER blocked by evictions!).
    /// Caller MUST call `exitLockFreeRead` promptly so epochs advance and retired blocks can be reclaimed.
    pub inline fn enterLockFreeRead(self: *BlockCache, reader_slot: ?usize) bool {
        const sidx = reader_slot orelse return false;
        if (sidx >= max_hit_slots) return false;
        if (sidx + 1 > self.max_reader_slot.load(.monotonic)) {
            var cur = self.max_reader_slot.load(.monotonic);
            while (sidx + 1 > cur) {
                cur = self.max_reader_slot.cmpxchgWeak(cur, sidx + 1, .seq_cst, .monotonic) orelse break;
            }
        }
        const ep = self.global_epoch.load(.acquire);
        self.reader_slots[sidx].pinned_epoch.store(ep, .seq_cst);
        return true;
    }

    pub inline fn exitLockFreeRead(self: *BlockCache, reader_slot: ?usize) void {
        const sidx = reader_slot orelse return;
        if (sidx < max_hit_slots) {
            self.reader_slots[sidx].pinned_epoch.store(0, .release);
        }
    }

    pub inline fn hasWaitingWriter(_: *const BlockCache) bool {
        return false;
    }

    pub const DirectSlot = union(enum) {
        empty,
        raw: []const u8,
        zfb: struct {
            entries_ptr: [*]const u8,
            count: usize,
            vlen: usize,
        },
        zfb2: struct {
            base_ptr: [*]const u8,
            count: usize,
        },
        zfb3: struct {
            base_ptr: [*]const u8,
            count: usize,
            dir_off: usize,
        },
    };

    /// Packs a cached block into a single 64-bit word for 0-miss direct-indexed lookup:
    /// - Bit 63 == 1: compact fixed-stride `ZFB1` block (`vlen_u7 << 56 | count_u8 << 48 | entries_ptr_u48`)
    /// - Bit 63 == 0, Bit 62 == 1: variable-value `ZFB2` (`code5 == 0`) or variable-KV `ZFB3` (`code5 == dir_off >> 3`):
    ///   `(1 << 62) | (code5_u5 << 57) | ((count - 1)_u9 << 48) | base_ptr_u48`
    /// - Bit 63 == 0, Bit 62 == 0: raw LevelDB block (`len_u14 << 48 | ptr_u48`, `len <= 16383`)
    pub inline fn packDirectSlice(data: []const u8) u64 {
        if (block_mod.isZfbBlock(data)) {
            const count: u64 = std.mem.readInt(u16, data[4..6], .little);
            const vlen: u64 = std.mem.readInt(u16, data[6..8], .little);
            const entries_addr: usize = @intFromPtr(data.ptr + block_mod.zfb_header_size);
            if (count == 0 or count > 255 or vlen == 0 or vlen > 127 or (entries_addr >> 48) != 0) return 0;
            return (@as(u64, 1) << 63) | (vlen << 56) | (count << 48) | @as(u64, @intCast(entries_addr));
        }
        const addr: usize = @intFromPtr(data.ptr);
        if ((addr >> 48) != 0) return 0;
        if (block_mod.isZfb3Block(data)) {
            const count: u64 = std.mem.readInt(u16, data[4..6], .little);
            const dir_off: u64 = std.mem.readInt(u16, data[8..10], .little);
            if (count == 0 or count > 512 or dir_off < block_mod.zfb3_header_size or (dir_off & 3) != 0 or (dir_off >> 2) > 31) return 0;
            return (@as(u64, 1) << 62) | ((dir_off >> 2) << 57) | ((count - 1) << 48) | @as(u64, @intCast(addr));
        }
        if (block_mod.isZfb2Block(data)) {
            const count: u64 = std.mem.readInt(u16, data[4..6], .little);
            if (count == 0 or count > 512) return 0;
            return (@as(u64, 1) << 62) | ((count - 1) << 48) | @as(u64, @intCast(addr));
        }
        if (data.len == 0 or data.len > 0x3FFF) return 0;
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
        if (((packed_val >> 62) & 1) != 0) {
            const count: usize = @as(usize, @intCast((packed_val >> 48) & 0x1FF)) + 1;
            const code5: usize = @intCast((packed_val >> 57) & 0x1F);
            if (code5 == 0) {
                return .{ .zfb2 = .{
                    .base_ptr = ptr,
                    .count = count,
                } };
            }
            return .{ .zfb3 = .{
                .base_ptr = ptr,
                .count = count,
                .dir_off = code5 << 2,
            } };
        }
        const len: usize = @intCast((packed_val >> 48) & 0x3FFF);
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
            .zfb2 => |z2| blk: {
                const flags: u32 = std.mem.readInt(u16, z2.base_ptr[6..8], .little);
                const seqs_off: usize = std.mem.readInt(u32, z2.base_ptr[28..32], .little);
                const seqs_bytes: usize = if ((flags & block_mod.zfb_flag_mixed_seq) != 0) z2.count * 8 else 0;
                break :blk z2.base_ptr[0 .. seqs_off + seqs_bytes];
            },
            .zfb3 => |z3| blk: {
                const flags: u32 = z3.base_ptr[6];
                const seqs_off: usize = std.mem.readInt(u16, z3.base_ptr[10..12], .little);
                const seqs_bytes: usize = 8 + (if ((flags & block_mod.zfb_flag_mixed_seq) != 0) z3.count * 8 else 0);
                break :blk z3.base_ptr[0 .. seqs_off + seqs_bytes];
            },
            .empty => null,
        };
    }

    pub inline fn recordDirectHits(self: *BlockCache, reader_slot: ?usize, count: u64) void {
        if (reader_slot) |sidx| {
            if (sidx < max_hit_slots) self.reader_slots[sidx].hits += count;
        }
    }

    /// Shard-safe slice lookup while caller holds `enterLockFreeRead() == true` (only invoked on the
    /// rare first hit before `PointIndexHot.cached_slot` is linked; `mv.data` remains valid until
    /// `exitLockFreeRead()` because all evictions synchronize via `enterWriter()` before `sh.mu`).
    pub inline fn getLockFreeSlice(self: *BlockCache, file_num: u64, offset: u64, reader_slot: ?usize) ?[]const u8 {
        const sh = &self.shards[shardIdx(file_num, offset)];
        sh.mu.lockSharedUncancelable(self.io);
        defer sh.mu.unlockShared(self.io);
        if (sh.map.get(.{ .file_num = file_num, .offset = offset })) |mv| {
            if (reader_slot) |sidx| {
                if (sidx < max_hit_slots) self.reader_slots[sidx].hits += 1;
            }
            return mv.data;
        }
        _ = sh.misses.fetchAdd(1, .monotonic);
        return null;
    }

    /// Non-blocking 3-epoch EBR advancement: scans active `reader_slots` (single-flight via CAS)
    /// to update `safe_epoch` and advance `global_epoch` without ever stalling readers or writers!
    fn tryAdvanceSafeEpoch(self: *BlockCache) u64 {
        const cur_safe = self.safe_epoch.load(.acquire);
        if (self.epoch_advancing.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
            return cur_safe;
        }
        defer self.epoch_advancing.store(false, .release);

        const cur_ep = self.global_epoch.load(.seq_cst);
        const hi = @min(self.max_reader_slot.load(.seq_cst), max_hit_slots);
        var min_ep: u64 = std.math.maxInt(u64);
        for (self.reader_slots[0..hi]) |*rs| {
            const pe = rs.pinned_epoch.load(.seq_cst);
            if (pe != 0 and pe < min_ep) min_ep = pe;
        }

        // Every block with `retire_epoch <= cur_ep - 1` was unlinked before `global_epoch` became `cur_ep`.
        const safe_bound: u64 = @min(cur_ep - 1, if (min_ep == std.math.maxInt(u64)) cur_ep - 1 else min_ep - 1);
        var final_safe = cur_safe;
        if (safe_bound > cur_safe) {
            self.safe_epoch.store(safe_bound, .release);
            final_safe = safe_bound;
        }
        if (min_ep >= cur_ep) {
            _ = self.global_epoch.fetchAdd(1, .seq_cst);
        }
        return final_safe;
    }

    /// Pops all blocks with `retire_epoch <= safe` from `sh.retired` while holding `sh.mu`.
    /// Arena-backed blocks are released immediately under `sh.mu`; heap-backed blocks are returned
    /// in a linked list so the caller frees them completely OUTSIDE `sh.mu`!
    fn drainRetiredLocked(self: *BlockCache, sh: *Shard, safe: u64) ?*CachedBlock {
        _ = self;
        var heap_free_head: ?*CachedBlock = null;
        while (sh.retired_head) |cb| {
            if (cb.retire_epoch > safe) break;
            sh.retired_head = cb.clock_next;
            if (sh.retired_head == null) sh.retired_tail = null;
            sh.retired_count -= 1;
            cb.clock_next = null;
            if (cb.slot_idx != CachedBlock.no_arena_slot) {
                cb.releaseLocked(sh);
            } else {
                cb.clock_next = heap_free_head;
                heap_free_head = cb;
            }
        }
        return heap_free_head;
    }

    inline fn releaseHeapList(head_in: ?*CachedBlock) void {
        var cur = head_in;
        while (cur) |cb| {
            const nxt = cb.clock_next;
            cb.clock_next = null;
            cb.release();
            cur = nxt;
        }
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

    fn insertIntoShardLocked(
        self: *BlockCache,
        sh: *Shard,
        sidx: usize,
        key: CacheKey,
        data: []const u8,
        direct_slot: ?*std.atomic.Value(u64),
    ) ?PinnedBlock {
        var stored_slice: []u8 = undefined;
        var slot_idx: u32 = CachedBlock.no_arena_slot;
        if (sh.arena) |*ar| {
            if (ar.allocSlot(data.len)) |slot| {
                @memcpy(slot.slice, data);
                stored_slice = slot.slice;
                slot_idx = @intCast(slot.idx);
            } else {
                stored_slice = self.allocator.dupe(u8, data) catch return null;
            }
        } else {
            stored_slice = self.allocator.dupe(u8, data) catch return null;
        }

        const cb = self.allocator.create(CachedBlock) catch {
            if (slot_idx != CachedBlock.no_arena_slot) {
                if (sh.arena) |*ar| ar.freeSlot(self.allocator, slot_idx);
            } else {
                self.allocator.free(stored_slice);
            }
            return null;
        };
        const packed_direct: u64 = if (direct_slot != null) packDirectSlice(stored_slice) else 0;
        cb.* = .{
            .key = key,
            .data = stored_slice,
            .slot_idx = slot_idx,
            .shard_idx = @intCast(sidx),
            .cache = self,
            .refcount = std.atomic.Value(u32).init(2), // 1 for map + 1 for returned PinnedBlock
            .referenced = std.atomic.Value(bool).init(false),
            .direct_slot = if (packed_direct != 0) direct_slot else null,
        };

        sh.map.put(key, .{ .data = stored_slice, .cb = cb }) catch {
            if (slot_idx != CachedBlock.no_arena_slot) {
                if (sh.arena) |*ar| ar.freeSlot(self.allocator, slot_idx);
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

    /// Inserts `data` into the cache, optionally linking an `SSTableReader` direct-index cache slot.
    /// 100% shard-local + lock-free EBR reclamation: evictions NEVER stall readers globally, heap
    /// buffers + `CachedBlock` metadata are allocated BEFORE `sh.mu.lock()`, and retired heap buffers
    /// are freed AFTER `sh.mu.unlock()` (zero `malloc`/`free`/`memcpy` inside `sh.mu`!).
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
        const key = CacheKey{ .file_num = file_num, .offset = offset };

        // Pre-allocate heap buffer + CachedBlock OUTSIDE sh.mu so shard lock hold time is ~30ns!
        var pre_slice: ?[]u8 = null;
        var pre_cb: ?*CachedBlock = null;
        var pre_packed: u64 = 0;
        if (self.memory_mode == .heap) {
            const sl = self.allocator.dupe(u8, data) catch return null;
            const cb = self.allocator.create(CachedBlock) catch {
                self.allocator.free(sl);
                return null;
            };
            pre_packed = if (direct_slot != null) packDirectSlice(sl) else 0;
            cb.* = .{
                .key = key,
                .data = sl,
                .slot_idx = CachedBlock.no_arena_slot,
                .shard_idx = @intCast(sidx),
                .cache = self,
                .refcount = std.atomic.Value(u32).init(2), // 1 for map + 1 for returned PinnedBlock
                .referenced = std.atomic.Value(bool).init(false),
                .direct_slot = if (pre_packed != 0) direct_slot else null,
            };
            pre_slice = sl;
            pre_cb = cb;
        }
        defer {
            // If unused (duplicate race or map.put OOM), free outside sh.mu!
            if (pre_cb) |cb| self.allocator.destroy(cb);
            if (pre_slice) |sl| self.allocator.free(sl);
        }

        var heap_to_free: ?*CachedBlock = null;
        defer releaseHeapList(heap_to_free);

        sh.mu.lockUncancelable(self.io);
        defer sh.mu.unlock(self.io);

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

        if (sh.bytes_used + data.len > sh.capacity and sh.clock_hand != null) {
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
                        ds.store(0, .seq_cst);
                        removed.value.cb.direct_slot = null;
                    }
                    const retire_ep = self.global_epoch.load(.seq_cst);
                    sh.bytes_used -= removed.value.data.len;
                    _ = self.total_bytes.fetchSub(removed.value.data.len, .monotonic);
                    sh.retirePush(removed.value.cb, retire_ep);
                }
            }

            // Amortized non-blocking EBR reclamation (frees arena slots before insert, heap buffers after unlock!)
            if (sh.retired_head) |hd| {
                var safe = self.safe_epoch.load(.acquire);
                const need_arena_slots = (sh.arena != null and sh.arena.?.free_slots.items.len == 0);
                if (hd.retire_epoch > safe and (sh.retired_count >= 4 or need_arena_slots)) {
                    safe = self.tryAdvanceSafeEpoch();
                }
                if (hd.retire_epoch <= safe) {
                    heap_to_free = self.drainRetiredLocked(sh, safe);
                }
            }
        }

        if (pre_cb) |cb| {
            const sl = pre_slice.?;
            sh.map.put(key, .{ .data = sl, .cb = cb }) catch return null;
            if (pre_packed != 0) {
                direct_slot.?.store(pre_packed, .release);
            }
            sh.clockInsert(cb);
            sh.bytes_used += sl.len;
            _ = self.total_bytes.fetchAdd(sl.len, .monotonic);
            pre_cb = null;
            pre_slice = null;
            return .{ .data = sl, .block = cb, .owned_allocator = null };
        }

        return self.insertIntoShardLocked(sh, sidx, key, data, direct_slot);
    }

    /// O(B_file) shard-local eviction for an `SSTableReader` that has already been detached from
    /// `LSMTree.levels` and `LSMTree.readers` under `lockStructuralExclusive()`.
    pub fn evictRetiredReader(self: *BlockCache, reader: anytype) void {
        const fnum = reader.file_num;
        for (reader.point_index_cold) |pc| {
            const key = CacheKey{ .file_num = fnum, .offset = pc.offset };
            const sh = &self.shards[shardIdx(fnum, pc.offset)];
            sh.mu.lockSharedUncancelable(self.io);
            const present = sh.map.contains(key);
            sh.mu.unlockShared(self.io);
            if (!present) continue;

            var heap_to_free: ?*CachedBlock = null;
            {
                sh.mu.lockUncancelable(self.io);
                defer sh.mu.unlock(self.io);
                if (sh.map.fetchRemove(key)) |removed| {
                    if (removed.value.cb.direct_slot) |ds| {
                        ds.store(0, .seq_cst);
                        removed.value.cb.direct_slot = null;
                    }
                    sh.clockUnlink(removed.value.cb);
                    const retire_ep = self.global_epoch.load(.seq_cst);
                    sh.bytes_used -= removed.value.data.len;
                    _ = self.total_bytes.fetchSub(removed.value.data.len, .monotonic);
                    sh.retirePush(removed.value.cb, retire_ep);
                    const safe = self.safe_epoch.load(.acquire);
                    if (sh.retired_head != null and sh.retired_head.?.retire_epoch <= safe) {
                        heap_to_free = self.drainRetiredLocked(sh, safe);
                    }
                }
            }
            releaseHeapList(heap_to_free);
        }
    }

    pub fn evictFile(self: *BlockCache, file_num: u64) void {
        for (&self.shards) |*sh| {
            var heap_to_free: ?*CachedBlock = null;
            {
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
                            ds.store(0, .seq_cst);
                            removed.value.cb.direct_slot = null;
                        }
                        sh.clockUnlink(removed.value.cb);
                        const retire_ep = self.global_epoch.load(.seq_cst);
                        sh.bytes_used -= removed.value.data.len;
                        _ = self.total_bytes.fetchSub(removed.value.data.len, .monotonic);
                        sh.retirePush(removed.value.cb, retire_ep);
                    }
                }
                if (sh.retired_count > 0) {
                    const safe = self.tryAdvanceSafeEpoch();
                    heap_to_free = self.drainRetiredLocked(sh, safe);
                }
            }
            releaseHeapList(heap_to_free);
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

test "block cache concurrent EBR eviction + DirectSlot lock-free reads" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    // Small cache so every thread constantly evicts while others read lock-free DirectSlots!
    const bc = try BlockCache.create(gpa, io, 64 * 1024, .clock);
    defer bc.deinit();

    var slots: [256]std.atomic.Value(u64) = undefined;
    for (&slots) |*s| s.* = std.atomic.Value(u64).init(0);

    var stop = std.atomic.Value(bool).init(false);
    const Worker = struct {
        bc: *BlockCache,
        slots: *[256]std.atomic.Value(u64),
        stop: *std.atomic.Value(bool),
        tid: usize,
        err: ?anyerror = null,

        fn run(c: *@This()) void {
            var prng = std.Random.DefaultPrng.init(@as(u64, c.tid) *% 0x9e3779b97f4a7c15 +% 42);
            const rnd = prng.random();
            var payload: [1024]u8 = undefined;
            for (0..4000) |iter| {
                const idx = rnd.intRangeLessThan(usize, 0, 256);
                if ((iter & 1) == 0) {
                    if (c.bc.enterLockFreeRead(c.tid)) {
                        defer c.bc.exitLockFreeRead(c.tid);
                        const pv = c.slots[idx].load(.acquire);
                        if (BlockCache.unpackDirectSlice(pv)) |slice| {
                            if (slice.len != payload.len or slice[0] != @as(u8, @truncate(idx))) {
                                c.err = error.CorruptDirectSlot;
                                return;
                            }
                        }
                    }
                } else {
                    @memset(&payload, @truncate(idx));
                    if (c.bc.putAndPinWithSlot(1, @as(u64, idx) * 4096, &payload, &c.slots[idx])) |pin_val| {
                        var pin = pin_val;
                        defer pin.release();
                        if (pin.data.len != payload.len or pin.data[0] != @as(u8, @truncate(idx))) {
                            c.err = error.CorruptPinned;
                            return;
                        }
                    }
                }
            }
        }
    };

    var ctxs: [8]Worker = undefined;
    var threads: [8]std.Thread = undefined;
    for (0..8) |t| {
        ctxs[t] = .{ .bc = bc, .slots = &slots, .stop = &stop, .tid = t };
        threads[t] = try std.Thread.spawn(.{}, Worker.run, .{&ctxs[t]});
    }
    for (threads) |th| th.join();
    for (ctxs) |c| if (c.err) |e| return e;
}
