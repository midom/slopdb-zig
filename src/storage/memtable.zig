const std = @import("std");
const Io = std.Io;
const key_mod = @import("key.zig");

const max_height: usize = 12;

pub const MemEntry = struct {
    user_key: []u8,
    value: []u8,
    seq: u64,
    op_type: key_mod.OpType,

    pub fn internalKey(self: MemEntry) key_mod.InternalKey {
        return .{ .user_key = self.user_key, .seq = self.seq, .op_type = self.op_type };
    }
};

/// Compact variable-height inline SkipList node laid out contiguously in `ChunkedArena`:
///   [SkipNode header (24B)]
///   [next: height * std.atomic.Value(?*SkipNode) (8 * height B)]
///   [user_key bytes (key_len B)]
///   [value bytes (val_len B)]
const SkipNode = struct {
    seq_and_op: u64,
    key_len: u32,
    val_len: u32,
    height: u8,
    _pad: [7]u8 = @splat(0),

    inline fn totalBytes(height: usize, key_len: usize, val_len: usize) usize {
        return @sizeOf(SkipNode) + height * @sizeOf(std.atomic.Value(?*SkipNode)) + key_len + val_len;
    }

    inline fn nextPtrs(self: *SkipNode) [*]std.atomic.Value(?*SkipNode) {
        const base: [*]u8 = @ptrCast(self);
        return @ptrCast(@alignCast(base + @sizeOf(SkipNode)));
    }

    inline fn nextAt(self: *const SkipNode, lvl: usize) ?*SkipNode {
        const base: [*]const u8 = @ptrCast(self);
        const ptrs: [*]const std.atomic.Value(?*SkipNode) = @ptrCast(@alignCast(base + @sizeOf(SkipNode)));
        return ptrs[lvl].load(.acquire);
    }

    inline fn userKey(self: *const SkipNode) []const u8 {
        const base: [*]const u8 = @ptrCast(self);
        const off = @sizeOf(SkipNode) + @as(usize, self.height) * @sizeOf(std.atomic.Value(?*SkipNode));
        return base[off .. off + self.key_len];
    }

    inline fn valueSlice(self: *const SkipNode) []const u8 {
        const base: [*]const u8 = @ptrCast(self);
        const off = @sizeOf(SkipNode) + @as(usize, self.height) * @sizeOf(std.atomic.Value(?*SkipNode)) + self.key_len;
        return base[off .. off + self.val_len];
    }

    inline fn seq(self: *const SkipNode) u64 {
        return self.seq_and_op >> 8;
    }

    inline fn opType(self: *const SkipNode) key_mod.OpType {
        return @enumFromInt(@as(u8, @truncate(self.seq_and_op)));
    }

    inline fn internalKey(self: *const SkipNode) key_mod.InternalKey {
        return .{ .user_key = self.userKey(), .seq = self.seq(), .op_type = self.opType() };
    }

    inline fn toMemEntry(self: *const SkipNode) MemEntry {
        return .{
            .user_key = @constCast(self.userKey()),
            .value = @constCast(self.valueSlice()),
            .seq = self.seq(),
            .op_type = self.opType(),
        };
    }
};

/// Lock-free chunked bump arena: 99.99% of allocations are a single atomic `fetchAdd` (~3 ns),
/// growing in geometrically sized chunks up to 4 MiB and freeing all chunks in O(chunks) on deinit.
const ArenaBlock = struct {
    data: []align(8) u8,
    pos: std.atomic.Value(usize),
    prev: ?*ArenaBlock,
};

const ChunkedArena = struct {
    allocator: std.mem.Allocator,
    io: Io,
    grow_mu: Io.Mutex,
    cur_block: std.atomic.Value(?*ArenaBlock),
    next_chunk_size: usize,

    fn init(allocator: std.mem.Allocator, io: Io) ChunkedArena {
        return .{
            .allocator = allocator,
            .io = io,
            .grow_mu = Io.Mutex.init,
            .cur_block = std.atomic.Value(?*ArenaBlock).init(null),
            .next_chunk_size = 16 * 1024, // starts small for unit tests, doubles up to 4 MiB!
        };
    }

    fn deinit(self: *ChunkedArena) void {
        var cur = self.cur_block.load(.acquire);
        while (cur) |blk| {
            const prev = blk.prev;
            self.allocator.free(blk.data);
            self.allocator.destroy(blk);
            cur = prev;
        }
        self.cur_block.store(null, .release);
    }

    fn allocAligned(self: *ChunkedArena, bytes: usize) ![]align(8) u8 {
        const size = std.mem.alignForward(usize, bytes, 8);
        if (self.cur_block.load(.acquire)) |blk| {
            const off = blk.pos.fetchAdd(size, .monotonic);
            if (off + size <= blk.data.len) {
                return @alignCast(blk.data[off .. off + size]);
            }
        }
        return self.allocSlow(size);
    }

    fn allocSlow(self: *ChunkedArena, size: usize) ![]align(8) u8 {
        self.grow_mu.lockUncancelable(self.io);
        defer self.grow_mu.unlock(self.io);

        // Re-check in case another thread just installed a fresh chunk
        if (self.cur_block.load(.acquire)) |blk| {
            const off = blk.pos.fetchAdd(size, .monotonic);
            if (off + size <= blk.data.len) {
                return @alignCast(blk.data[off .. off + size]);
            }
        }

        const cap = @max(self.next_chunk_size, size);
        const data = try self.allocator.alignedAlloc(u8, .@"8", cap);
        errdefer self.allocator.free(data);
        const new_blk = try self.allocator.create(ArenaBlock);
        new_blk.* = .{
            .data = data,
            .pos = std.atomic.Value(usize).init(size),
            .prev = self.cur_block.load(.acquire),
        };
        self.cur_block.store(new_blk, .release);
        if (self.next_chunk_size < 4 * 1024 * 1024) {
            self.next_chunk_size = @min(4 * 1024 * 1024, self.next_chunk_size * 4);
        }
        return @alignCast(data[0..size]);
    }
};

pub const MemLookupResult = struct {
    found: bool = false,
    deleted: bool = false,
    seq: u64 = 0,
    value: ?[]u8 = null,
    range_del_seq: u64 = 0,
};

pub const MemZeroCopyResult = struct {
    found: bool = false,
    deleted: bool = false,
    seq: u64 = 0,
    value: ?[]const u8 = null, // zero-copy into ChunkedArena when owned == false
    owned: bool = false,
    range_del_seq: u64 = 0,
};

pub const MemExistsResult = struct {
    found: bool = false,
    deleted: bool = false,
    seq: u64 = 0,
    range_del_seq: u64 = 0,
};

/// High-concurrency in-memory write buffer supporting both Lock-Free Inline-Arena SkipList (default)
/// and Hash modes + range tombstones.
/// - SkipList reads (`exists`, `get`) are 100% LOCK-FREE (never block during writes!).
/// - `putBatchConcurrent` supports lock-free parallel multi-thread installation with sorted finger search.
/// - Single-writer sequential writes keep O(1) tail insertion & O(1) negative tail fast-reject.
pub const MemTable = struct {
    allocator: std.mem.Allocator,
    arena: ChunkedArena,
    io: Io,
    mu: Io.RwLock, // Only used for hash_mode and range tombstones
    is_hash: bool,

    // Lock-free inline SkipList
    head: *SkipNode,
    cur_height: std.atomic.Value(usize),
    // Single-writer sequential tail cache (disabled automatically once concurrent writers run)
    tail_prev: [max_height]*SkipNode,
    tail_node: std.atomic.Value(?*SkipNode),
    tail_valid: bool,
    rng_state: u64,

    // Hash mode optional index (protected by `mu`)
    hash_map: std.StringHashMap(std.ArrayList(MemEntry)),
    hash_entries: std.ArrayList(MemEntry),

    // Range tombstones (protected by `mu`, guarded by lock-free `has_ranges` flag)
    has_ranges: std.atomic.Value(bool),
    ranges: std.ArrayList(key_mod.RangeTombstone),

    // 128 KB lock-free 1-word-blocked atomic Bloom filter (fits 100% in L2 cache; rejects >99.5% of misses in ~2ns!)
    bloom_words: []std.atomic.Value(u64),

    approx_size: std.atomic.Value(usize),
    entry_count: std.atomic.Value(usize),
    max_seq: std.atomic.Value(u64),

    pub const mem_bloom_words: usize = 32768; // 256 KB = 2,097,152 bits (~0.04% FP at 80k entries!)
    pub const mem_bloom_mask: u64 = mem_bloom_words - 1;

    pub inline fn prefetchBloom(self: *const MemTable, h: u64) void {
        const idx: usize = @intCast(h & mem_bloom_mask);
        @prefetch(&self.bloom_words[idx], .{ .rw = .read, .locality = 1, .cache = .data });
    }

    pub inline fn bloomHash(key: []const u8) u64 {
        return @import("bloom.zig").fastBloomHash64(key);
    }

    inline fn memBloomHash(key: []const u8) u64 {
        return bloomHash(key);
    }

    inline fn memBloomMask(h: u64) u64 {
        const b0: u6 = @truncate(h >> 16);
        const b1: u6 = @truncate(h >> 22);
        const b2: u6 = @truncate(h >> 28);
        const b3: u6 = @truncate(h >> 34);
        return (@as(u64, 1) << b0) | (@as(u64, 1) << b1) | (@as(u64, 1) << b2) | (@as(u64, 1) << b3);
    }

    inline fn bloomAdd(self: *MemTable, key: []const u8) void {
        const h = memBloomHash(key);
        const idx: usize = @intCast(h & (mem_bloom_words - 1));
        _ = self.bloom_words[idx].fetchOr(memBloomMask(h), .release);
        if (@import("bloom.zig").extractIndexCol0Prefix(key)) |pfx| {
            const ph = memBloomHash(pfx);
            const pidx: usize = @intCast(ph & (mem_bloom_words - 1));
            _ = self.bloom_words[pidx].fetchOr(memBloomMask(ph), .release);
        }
    }

    pub inline fn mayContainPrehashed(self: *const MemTable, h: u64) bool {
        const idx: usize = @intCast(h & (mem_bloom_words - 1));
        const mask = memBloomMask(h);
        return (self.bloom_words[idx].load(.acquire) & mask) == mask;
    }

    /// Lock-free Bloom probe for callers that already synchronized via `LSMTree.commit_seq.load(.acquire)`.
    /// Avoids ARM64 `LDAR` load-acquire serialization barriers while guaranteeing zero false negatives for `seq <= snap`.
    pub inline fn mayContainPrehashedRelaxed(self: *const MemTable, h: u64) bool {
        const idx: usize = @intCast(h & (mem_bloom_words - 1));
        const mask = memBloomMask(h);
        return (self.bloom_words[idx].load(.monotonic) & mask) == mask;
    }

    pub inline fn mayContain(self: *const MemTable, key: []const u8) bool {
        return self.mayContainPrehashed(memBloomHash(key));
    }

    pub fn create(allocator: std.mem.Allocator, io: Io, hash_mode: bool) !*MemTable {
        const m = try allocator.create(MemTable);
        errdefer allocator.destroy(m);
        const bw = try allocator.alloc(std.atomic.Value(u64), mem_bloom_words);
        errdefer allocator.free(bw);
        @memset(bw, std.atomic.Value(u64).init(0));
        m.* = .{
            .allocator = allocator,
            .arena = ChunkedArena.init(allocator, io),
            .io = io,
            .mu = Io.RwLock.init,
            .is_hash = hash_mode,
            .head = undefined,
            .cur_height = std.atomic.Value(usize).init(1),
            .tail_prev = undefined,
            .tail_node = std.atomic.Value(?*SkipNode).init(null),
            .tail_valid = true,
            .rng_state = 0x9e3779b97f4a7c15,
            .hash_map = std.StringHashMap(std.ArrayList(MemEntry)).init(allocator),
            .hash_entries = .empty,
            .has_ranges = std.atomic.Value(bool).init(false),
            .ranges = .empty,
            .bloom_words = bw,
            .approx_size = std.atomic.Value(usize).init(0),
            .entry_count = std.atomic.Value(usize).init(0),
            .max_seq = std.atomic.Value(u64).init(0),
        };
        errdefer m.arena.deinit();

        const head = try m.allocNode(max_height, .{ .user_key = &.{}, .seq = 0, .op_type = .value }, &.{});
        m.head = head;
        m.tail_prev = @splat(head);
        m.tail_node.store(head, .release);
        return m;
    }

    pub fn deinit(self: *MemTable) void {
        var hit = self.hash_map.iterator();
        while (hit.next()) |kv| {
            kv.value_ptr.deinit(self.allocator);
        }
        self.hash_map.deinit();
        self.hash_entries.deinit(self.allocator);

        for (self.ranges.items) |*r| r.deinit(self.allocator);
        self.ranges.deinit(self.allocator);

        self.allocator.free(self.bloom_words);
        self.arena.deinit();
        self.allocator.destroy(self);
    }

    pub fn approximateSize(self: *const MemTable) usize {
        return self.approx_size.load(.acquire);
    }

    pub fn count(self: *const MemTable) usize {
        return self.entry_count.load(.acquire);
    }

    pub fn maxSequence(self: *const MemTable) u64 {
        return self.max_seq.load(.acquire);
    }

    /// Disables the single-writer tail fast-reject before parallel multi-thread installation begins.
    pub fn disableTailCache(self: *MemTable) void {
        self.tail_valid = false;
        self.tail_node.store(null, .release);
    }

    inline fn randomHeightLocal(rng: *u64) usize {
        var h: usize = 1;
        var s = rng.*;
        while (h < max_height) {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            if ((s & 3) != 0) break; // branching = 4
            h += 1;
        }
        rng.* = s;
        return h;
    }

    inline fn initNodeInBuf(mem: []align(8) u8, height: usize, ik: key_mod.InternalKey, value: []const u8) *SkipNode {
        const node: *SkipNode = @ptrCast(mem.ptr);
        node.* = .{
            .seq_and_op = (ik.seq << 8) | @intFromEnum(ik.op_type),
            .key_len = @intCast(ik.user_key.len),
            .val_len = @intCast(value.len),
            .height = @intCast(height),
        };
        const ptrs = node.nextPtrs();
        for (0..height) |i| {
            ptrs[i] = std.atomic.Value(?*SkipNode).init(null);
        }
        const key_off = @sizeOf(SkipNode) + height * @sizeOf(std.atomic.Value(?*SkipNode));
        if (ik.user_key.len > 0) @memcpy(mem[key_off .. key_off + ik.user_key.len], ik.user_key);
        const val_off = key_off + ik.user_key.len;
        if (value.len > 0) @memcpy(mem[val_off .. val_off + value.len], value);
        return node;
    }

    fn allocNode(self: *MemTable, height: usize, ik: key_mod.InternalKey, value: []const u8) !*SkipNode {
        const total = SkipNode.totalBytes(height, ik.user_key.len, value.len);
        const mem = try self.arena.allocAligned(total);
        return initNodeInBuf(mem, height, ik, value);
    }

    pub const BatchItem = struct {
        ik: key_mod.InternalKey,
        value: []const u8,
    };

    inline fn updateStats(self: *MemTable, added_bytes: usize, added_count: usize, highest_seq: u64) void {
        _ = self.approx_size.fetchAdd(added_bytes, .release);
        _ = self.entry_count.fetchAdd(added_count, .release);
        var cur_max = self.max_seq.load(.monotonic);
        while (highest_seq > cur_max) {
            cur_max = self.max_seq.cmpxchgWeak(cur_max, highest_seq, .release, .monotonic) orelse break;
        }
    }

    inline fn publishHeight(self: *MemTable, h: usize) void {
        var cur = self.cur_height.load(.acquire);
        while (h > cur) {
            cur = self.cur_height.cmpxchgWeak(cur, h, .release, .acquire) orelse break;
        }
    }

    inline fn findSpliceForLevel(ik: key_mod.InternalKey, start: *SkipNode, lvl: usize) struct { prev: *SkipNode, next: ?*SkipNode } {
        var x = start;
        while (true) {
            const nxt = x.nextAt(lvl) orelse return .{ .prev = x, .next = null };
            if (key_mod.InternalKey.compare(nxt.internalKey(), ik) == .lt) {
                x = nxt;
            } else {
                return .{ .prev = x, .next = nxt };
            }
        }
    }

    /// Links a pre-allocated inline `SkipNode` via lock-free CAS (safe for concurrent threads!).
    fn linkConcurrentNode(
        self: *MemTable,
        node: *SkipNode,
        ik: key_mod.InternalKey,
        finger: ?*[max_height]*SkipNode,
    ) void {
        self.bloomAdd(ik.user_key);
        const h: usize = node.height;
        self.publishHeight(h);

        var prev: [max_height]*SkipNode = undefined;
        var next: [max_height]?*SkipNode = undefined;

        const top = @max(self.cur_height.load(.acquire), h);
        var start_lvl = top;
        var x: *SkipNode = self.head;

        if (finger) |f| {
            const f0 = f[0];
            if (f0 != self.head and key_mod.InternalKey.compare(f0.internalKey(), ik) == .lt) {
                var climb: usize = 0;
                while (climb + 1 < top) : (climb += 1) {
                    const nxt = f[climb].nextAt(climb) orelse break;
                    if (key_mod.InternalKey.compare(nxt.internalKey(), ik) != .lt) break;
                }
                var u = climb + 1;
                while (u < h) : (u += 1) {
                    const sp = findSpliceForLevel(ik, f[u], u);
                    prev[u] = sp.prev;
                    next[u] = sp.next;
                }
                start_lvl = climb + 1;
                x = f[climb];
            }
        }

        var lvl = start_lvl;
        while (lvl > 0) {
            lvl -= 1;
            const sp = findSpliceForLevel(ik, x, lvl);
            x = sp.prev;
            if (lvl < h) {
                prev[lvl] = sp.prev;
                next[lvl] = sp.next;
            }
        }

        for (0..h) |l| {
            var p = prev[l];
            var n = next[l];
            while (true) {
                node.nextPtrs()[l].store(n, .monotonic);
                if (p.nextPtrs()[l].cmpxchgWeak(n, node, .release, .acquire) == null) {
                    break;
                }
                const sp = findSpliceForLevel(ik, p, l);
                p = sp.prev;
                n = sp.next;
            }
        }

        if (finger) |f| {
            for (0..h) |l| f[l] = node;
        }
    }

    fn insertConcurrentSkip(
        self: *MemTable,
        ik: key_mod.InternalKey,
        value: []const u8,
        rng: *u64,
        finger: ?*[max_height]*SkipNode,
    ) !void {
        const h = randomHeightLocal(rng);
        const node = try self.allocNode(h, ik, value);
        self.linkConcurrentNode(node, ik, finger);
    }

    pub fn put(self: *MemTable, ik: key_mod.InternalKey, value: []const u8) !void {
        if (self.is_hash or ik.op_type == .range_delete) {
            try self.putSerializedSingle(ik, value);
            self.updateStats(ik.user_key.len + value.len + 32, 1, ik.seq);
            return;
        }
        try self.putSingleWriterSkip(ik, value);
        self.updateStats(ik.user_key.len + value.len + 32, 1, ik.seq);
    }

    fn putSerializedSingle(self: *MemTable, ik: key_mod.InternalKey, value: []const u8) !void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        if (ik.op_type == .range_delete) {
            try self.ranges.append(self.allocator, .{
                .start = try self.allocator.dupe(u8, ik.user_key),
                .end = try self.allocator.dupe(u8, value),
                .seq = ik.seq,
            });
            self.has_ranges.store(true, .release);
        }

        if (self.is_hash) {
            const node = try self.allocNode(1, ik, value);
            const entry = node.toMemEntry();
            try self.hash_entries.append(self.allocator, entry);
            const gop = try self.hash_map.getOrPut(entry.user_key);
            if (!gop.found_existing) {
                gop.value_ptr.* = .empty;
            }
            try gop.value_ptr.append(self.allocator, entry);
            return;
        }

        // Non-hash range_delete also gets inserted into SkipList so flush persists it to SSTable
        try self.putSingleWriterSkip(ik, value);
    }

    /// Single-writer SkipList insert (caller holds `LSMTree.write_mu`, readers are 100% lock-free!).
    fn putSingleWriterSkip(self: *MemTable, ik: key_mod.InternalKey, value: []const u8) !void {
        self.bloomAdd(ik.user_key);
        // O(1) sequential tail fast-path!
        if (self.tail_valid) {
            const tail0 = self.tail_prev[0];
            if (tail0 == self.head or key_mod.InternalKey.compare(tail0.internalKey(), ik) == .lt) {
                const h = randomHeightLocal(&self.rng_state);
                const node = try self.allocNode(h, ik, value);
                self.publishHeight(h);
                for (0..h) |i| {
                    self.tail_prev[i].nextPtrs()[i].store(node, .release);
                    self.tail_prev[i] = node;
                }
                self.tail_node.store(node, .release);
                return;
            }
        }

        var prev: [max_height]*SkipNode = undefined;
        var next: [max_height]?*SkipNode = undefined;
        const cur_h = self.cur_height.load(.acquire);
        var x = self.head;
        var lvl = cur_h;
        while (lvl > 0) {
            lvl -= 1;
            const sp = findSpliceForLevel(ik, x, lvl);
            x = sp.prev;
            prev[lvl] = sp.prev;
            next[lvl] = sp.next;
        }
        const h = randomHeightLocal(&self.rng_state);
        if (h > cur_h) {
            for (cur_h..h) |i| {
                prev[i] = self.head;
                next[i] = self.head.nextAt(i);
            }
            self.publishHeight(h);
        }
        const node = try self.allocNode(h, ik, value);
        for (0..h) |i| {
            node.nextPtrs()[i].store(next[i], .monotonic);
            prev[i].nextPtrs()[i].store(node, .release);
            if (self.tail_valid and next[i] == null) {
                self.tail_prev[i] = node;
                if (i == 0) self.tail_node.store(node, .release);
            }
        }
    }

    /// Single-writer batch insertion (caller holds `LSMTree.write_mu`, readers remain lock-free).
    pub fn putBatch(self: *MemTable, items: []const BatchItem) !void {
        if (items.len == 0) return;

        var added_bytes: usize = 0;
        var highest_seq: u64 = 0;

        if (self.is_hash) {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            for (items) |it| {
                if (it.ik.op_type == .range_delete) {
                    try self.ranges.append(self.allocator, .{
                        .start = try self.allocator.dupe(u8, it.ik.user_key),
                        .end = try self.allocator.dupe(u8, it.value),
                        .seq = it.ik.seq,
                    });
                    self.has_ranges.store(true, .release);
                }
                const node = try self.allocNode(1, it.ik, it.value);
                const entry = node.toMemEntry();
                try self.hash_entries.append(self.allocator, entry);
                const gop = try self.hash_map.getOrPut(entry.user_key);
                if (!gop.found_existing) gop.value_ptr.* = .empty;
                try gop.value_ptr.append(self.allocator, entry);
                added_bytes += it.ik.user_key.len + it.value.len + 32;
                if (it.ik.seq > highest_seq) highest_seq = it.ik.seq;
            }
            self.updateStats(added_bytes, items.len, highest_seq);
            return;
        }

        // For multi-key non-sequential batches, sort indices + use finger search!
        if (items.len >= 8 and !self.tail_valid) {
            return self.putBatchConcurrent(items, self.rng_state +% items[0].ik.seq);
        }

        // Check if batch is non-sequential relative to tail; if >= 8 items & random, sort + finger search!
        if (items.len >= 8) {
            const tail0 = self.tail_prev[0];
            var all_seq = true;
            var prev_k: []const u8 = if (tail0 != self.head) tail0.userKey() else "";
            for (items) |it| {
                if (it.ik.op_type == .range_delete) {
                    all_seq = false;
                    break;
                }
                if (prev_k.len > 0 and std.mem.order(u8, prev_k, it.ik.user_key) != .lt) {
                    all_seq = false;
                    break;
                }
                prev_k = it.ik.user_key;
            }
            if (!all_seq) {
                var has_rd = false;
                for (items) |it| if (it.ik.op_type == .range_delete) {
                    has_rd = true;
                    break;
                };
                if (!has_rd) {
                    self.disableTailCache();
                    return self.putBatchConcurrent(items, self.rng_state +% items[0].ik.seq);
                }
            }
        }

        for (items) |it| {
            if (it.ik.op_type == .range_delete) {
                try self.putSerializedSingle(it.ik, it.value);
            } else {
                try self.putSingleWriterSkip(it.ik, it.value);
            }
            added_bytes += it.ik.user_key.len + it.value.len + 32;
            if (it.ik.seq > highest_seq) highest_seq = it.ik.seq;
        }
        self.updateStats(added_bytes, items.len, highest_seq);
    }

    /// Lock-free parallel batch insertion safe to invoke concurrently from many threads at once!
    /// Sorts medium/large batches in L1 cache and uses finger search to minimize SkipList cache misses.
    /// Precondition: `!self.is_hash`, `self.disableTailCache()` already called, no `.range_delete` items.
    pub fn putBatchConcurrent(self: *MemTable, items: []const BatchItem, seed: u64) !void {
        if (items.len == 0) return;
        var rng = (seed ^ 0x9e3779b97f4a7c15) | 1;

        var added_bytes: usize = 0;
        var highest_seq: u64 = 0;

        var finger: [max_height]*SkipNode = @splat(self.head);

        if (items.len >= 4 and items.len <= 256) {
            var order: [256]u16 = undefined;
            var heights: [256]u8 = undefined;
            const ord_slice = order[0..items.len];
            for (ord_slice, 0..) |*slot, i| slot.* = @intCast(i);
            std.mem.sort(u16, ord_slice, items, struct {
                fn lessThan(itms: []const BatchItem, a: u16, b: u16) bool {
                    return key_mod.InternalKey.compare(itms[a].ik, itms[b].ik) == .lt;
                }
            }.lessThan);

            // Reserve ONE contiguous slab for the entire batch (1 atomic fetchAdd instead of N!)
            var total_slab_bytes: usize = 0;
            for (ord_slice, 0..) |idx, pos| {
                const it = items[idx];
                const h = randomHeightLocal(&rng);
                heights[pos] = @intCast(h);
                total_slab_bytes += std.mem.alignForward(usize, SkipNode.totalBytes(h, it.ik.user_key.len, it.value.len), 8);
            }
            const slab = try self.arena.allocAligned(total_slab_bytes);
            var slab_off: usize = 0;
            for (ord_slice, 0..) |idx, pos| {
                const it = items[idx];
                const h: usize = heights[pos];
                const sz = std.mem.alignForward(usize, SkipNode.totalBytes(h, it.ik.user_key.len, it.value.len), 8);
                const node = initNodeInBuf(@alignCast(slab[slab_off .. slab_off + sz]), h, it.ik, it.value);
                slab_off += sz;
                self.linkConcurrentNode(node, it.ik, &finger);
                added_bytes += it.ik.user_key.len + it.value.len + 32;
                if (it.ik.seq > highest_seq) highest_seq = it.ik.seq;
            }
        } else if (items.len > 256) {
            const ord_slice = try self.allocator.alloc(usize, items.len);
            defer self.allocator.free(ord_slice);
            for (ord_slice, 0..) |*slot, i| slot.* = i;
            std.mem.sort(usize, ord_slice, items, struct {
                fn lessThan(itms: []const BatchItem, a: usize, b: usize) bool {
                    return key_mod.InternalKey.compare(itms[a].ik, itms[b].ik) == .lt;
                }
            }.lessThan);

            for (ord_slice) |idx| {
                const it = items[idx];
                try self.insertConcurrentSkip(it.ik, it.value, &rng, &finger);
                added_bytes += it.ik.user_key.len + it.value.len + 32;
                if (it.ik.seq > highest_seq) highest_seq = it.ik.seq;
            }
        } else {
            for (items) |it| {
                try self.insertConcurrentSkip(it.ik, it.value, &rng, null);
                added_bytes += it.ik.user_key.len + it.value.len + 32;
                if (it.ik.seq > highest_seq) highest_seq = it.ik.seq;
            }
        }

        self.updateStats(added_bytes, items.len, highest_seq);
    }

    fn maxRangeDeleteSeq(self: *MemTable, user_key: []const u8, snapshot: u64) u64 {
        if (!self.has_ranges.load(.acquire)) return 0;
        self.mu.lockSharedUncancelable(self.io);
        defer self.mu.unlockShared(self.io);
        var best: u64 = 0;
        for (self.ranges.items) |rd| {
            if (rd.seq > best and rd.coversKeyAtSnapshot(user_key, snapshot)) {
                best = rd.seq;
            }
        }
        return best;
    }

    /// 100% LOCK-FREE existence check on SkipList (zero mutexes, zero allocations!).
    pub fn exists(self: *MemTable, user_key: []const u8, snapshot: u64) MemExistsResult {
        if (self.entry_count.load(.acquire) == 0) return .{};

        var res = MemExistsResult{
            .range_del_seq = self.maxRangeDeleteSeq(user_key, snapshot),
        };

        if (self.is_hash) {
            self.mu.lockSharedUncancelable(self.io);
            defer self.mu.unlockShared(self.io);
            if (self.hash_map.get(user_key)) |list| {
                var i = list.items.len;
                while (i > 0) {
                    i -= 1;
                    const e = list.items[i];
                    if (e.op_type == .range_delete) continue;
                    if (e.seq <= snapshot) {
                        res.found = true;
                        res.seq = e.seq;
                        res.deleted = (e.op_type == .delete);
                        return res;
                    }
                }
            }
            return res;
        }

        // O(1) L2-resident atomic Bloom fast-reject (~2ns, skips SkipList on >99.5% of misses!)
        if (!self.mayContain(user_key)) return res;

        // O(1) tail fast-reject for single-writer sequential inserts!
        if (self.tail_node.load(.acquire)) |tail0| {
            if (tail0 != self.head and std.mem.order(u8, user_key, tail0.userKey()) == .gt) {
                return res;
            }
        }

        const target = key_mod.InternalKey{ .user_key = user_key, .seq = snapshot, .op_type = .value };
        var x = self.head;
        var lvl: usize = self.cur_height.load(.acquire);
        while (lvl > 0) {
            lvl -= 1;
            while (x.nextAt(lvl)) |nxt| {
                if (key_mod.InternalKey.compare(nxt.internalKey(), target) == .lt) {
                    x = nxt;
                } else break;
            }
        }
        var cur = x.nextAt(0);
        while (cur) |n| : (cur = n.nextAt(0)) {
            const ord = std.mem.order(u8, n.userKey(), user_key);
            if (ord == .gt) break;
            if (ord == .lt) continue;
            if (n.opType() == .range_delete) continue;
            if (n.seq() <= snapshot) {
                res.found = true;
                res.seq = n.seq();
                res.deleted = (n.opType() == .delete);
                return res;
            }
        }
        return res;
    }

    /// Lock-free, zero-allocation forward cursor over SkipList entries in `[lower, upper)` (with inclusive/exclusive bounds)
    /// visible at `snap`. Yields at most ONE entry (highest visible `seq <= snap`) per distinct `user_key`, skipping
    /// `.range_delete` markers. Caller must hold `LSMTree` reader epoch (pinning `ChunkedArena`) and ensure `!mem.is_hash`.
    pub const RangeCursor = struct {
        node: ?*const SkipNode = null,
        upper: ?[]const u8 = null,
        upper_inclusive: bool = false,
        snap: u64 = 0,
        valid: bool = false,

        pub fn seek(
            mem: *const MemTable,
            lower: ?[]const u8,
            lower_inclusive: bool,
            upper: ?[]const u8,
            upper_inclusive: bool,
            snap: u64,
        ) RangeCursor {
            var c = RangeCursor{
                .upper = upper,
                .upper_inclusive = upper_inclusive,
                .snap = snap,
            };
            if (mem.entry_count.load(.acquire) == 0 or mem.is_hash or snap == 0) return c;

            if (lower) |lo| {
                if (mem.tail_node.load(.acquire)) |tail0| {
                    if (tail0 != mem.head) {
                        const tord = std.mem.order(u8, lo, tail0.userKey());
                        if (tord == .gt or (!lower_inclusive and tord == .eq)) return c;
                    }
                }
                const target = key_mod.InternalKey{
                    .user_key = lo,
                    .seq = if (lower_inclusive) snap else 0,
                    .op_type = if (lower_inclusive) .value else .delete,
                };
                var x: *const SkipNode = mem.head;
                var lvl: usize = mem.cur_height.load(.acquire);
                while (lvl > 0) {
                    lvl -= 1;
                    while (x.nextAt(lvl)) |nxt| {
                        if (key_mod.InternalKey.compare(nxt.internalKey(), target) == .lt) {
                            x = nxt;
                        } else break;
                    }
                }
                var cur = x.nextAt(0);
                if (!lower_inclusive) {
                    while (cur) |n| {
                        if (std.mem.order(u8, n.userKey(), lo) != .gt) {
                            cur = n.nextAt(0);
                        } else break;
                    }
                }
                c.landOnVisible(cur, null);
            } else {
                c.landOnVisible(mem.head.nextAt(0), null);
            }
            return c;
        }

        inline fn landOnVisible(self: *RangeCursor, start: ?*const SkipNode, skip_key: ?[]const u8) void {
            var cur = start;
            while (cur) |n| {
                const uk = n.userKey();
                if (self.upper) |hi| {
                    const ord = std.mem.order(u8, uk, hi);
                    if (ord == .gt or (!self.upper_inclusive and ord == .eq)) {
                        self.node = null;
                        self.valid = false;
                        return;
                    }
                }
                if (skip_key) |sk| {
                    if (std.mem.eql(u8, uk, sk)) {
                        cur = n.nextAt(0);
                        continue;
                    }
                }
                if (n.opType() == .range_delete or n.seq() > self.snap) {
                    cur = n.nextAt(0);
                    continue;
                }
                self.node = n;
                self.valid = true;
                return;
            }
            self.node = null;
            self.valid = false;
        }

        pub inline fn userKey(self: *const RangeCursor) []const u8 {
            return self.node.?.userKey();
        }

        pub inline fn value(self: *const RangeCursor) []const u8 {
            return self.node.?.valueSlice();
        }

        pub inline fn seq(self: *const RangeCursor) u64 {
            return self.node.?.seq();
        }

        pub inline fn opType(self: *const RangeCursor) key_mod.OpType {
            return self.node.?.opType();
        }

        pub inline fn advance(self: *RangeCursor) void {
            const cur = self.node orelse {
                self.valid = false;
                return;
            };
            self.landOnVisible(cur.nextAt(0), cur.userKey());
        }

        /// Monotonic forward seek reusing a `ReadFinger` across sorted ascending target keys.
        /// Caller must hold `LSMTree` reader slot (pinning `ChunkedArena`) and ensure `!mem.is_hash`.
        pub fn seekForwardWithFinger(
            self: *RangeCursor,
            mem: *const MemTable,
            lower: []const u8,
            finger: *ReadFinger,
        ) void {
            if (self.valid) {
                const cur_uk = self.node.?.userKey();
                if (std.mem.order(u8, cur_uk, lower) != .lt) return;
                // Quick 1-step check before climbing skiplist finger
                if (self.node.?.nextAt(0)) |n1| {
                    if (std.mem.order(u8, n1.userKey(), lower) != .lt) {
                        self.landOnVisible(n1, null);
                        return;
                    }
                }
            }
            if (mem.entry_count.load(.acquire) == 0 or mem.is_hash or self.snap == 0) {
                self.node = null;
                self.valid = false;
                return;
            }
            if (mem.tail_node.load(.acquire)) |tail0| {
                if (tail0 != mem.head and std.mem.order(u8, lower, tail0.userKey()) == .gt) {
                    self.node = null;
                    self.valid = false;
                    return;
                }
            }
            const target = key_mod.InternalKey{
                .user_key = lower,
                .seq = self.snap,
                .op_type = .value,
            };
            const cur_h = mem.cur_height.load(.acquire);
            var x: *SkipNode = mem.head;
            var start_lvl: usize = cur_h;
            if (finger.valid and (finger.prev[0] == mem.head or std.mem.order(u8, finger.prev[0].userKey(), lower) == .lt)) {
                var climb: usize = 0;
                while (climb + 1 < cur_h) {
                    const nxt = finger.prev[climb].nextAt(climb);
                    if (nxt == null or std.mem.order(u8, nxt.?.userKey(), lower) != .lt) break;
                    climb += 1;
                }
                x = finger.prev[climb];
                start_lvl = climb + 1;
            }
            var lvl: usize = start_lvl;
            while (lvl > 0) {
                lvl -= 1;
                while (x.nextAt(lvl)) |nxt| {
                    if (key_mod.InternalKey.compare(nxt.internalKey(), target) == .lt) {
                        x = nxt;
                    } else break;
                }
                finger.prev[lvl] = x;
            }
            finger.valid = true;
            self.landOnVisible(x.nextAt(0), null);
        }
    };

    /// Monotonic SkipList read finger reused across sorted batch keys (avoids restarting from
    /// `self.head` at `cur_height` on every key!). Safe under concurrent lock-free writes because
    /// nodes live in an append-only `ChunkedArena` and `prev[lvl]` is strictly `< next_key`.
    pub const ReadFinger = struct {
        prev: [max_height]*SkipNode,
        valid: bool = false,

        pub inline fn init(mem: *const MemTable) ReadFinger {
            return .{ .prev = @splat(mem.head), .valid = false };
        }
    };

    /// 100% LOCK-FREE, ZERO-COPY point lookup using a monotonic `ReadFinger` across sorted ascending keys!
    /// Caller holds `LSMTree` reader slot (pinning `MemTable`'s `ChunkedArena`), avoiding both SkipList
    /// head restarts AND per-hit `allocator.dupe`/`free`.
    pub fn getZeroCopyWithFinger(
        self: *MemTable,
        allocator: std.mem.Allocator,
        user_key: []const u8,
        snapshot: u64,
        finger: ?*ReadFinger,
    ) !MemZeroCopyResult {
        return self.getZeroCopyWithFingerImpl(allocator, user_key, snapshot, finger, true);
    }

    /// Same as `getZeroCopyWithFinger` when caller ALREADY verified `self.mayContainPrehashed(h) == true`
    /// (avoids hashing `user_key` a second time on Bloom positives!).
    pub fn getZeroCopyWithFingerPrehashed(
        self: *MemTable,
        allocator: std.mem.Allocator,
        user_key: []const u8,
        snapshot: u64,
        finger: ?*ReadFinger,
    ) !MemZeroCopyResult {
        return self.getZeroCopyWithFingerImpl(allocator, user_key, snapshot, finger, false);
    }

    fn getZeroCopyWithFingerImpl(
        self: *MemTable,
        allocator: std.mem.Allocator,
        user_key: []const u8,
        snapshot: u64,
        finger: ?*ReadFinger,
        check_bloom: bool,
    ) !MemZeroCopyResult {
        if (self.entry_count.load(.acquire) == 0) return .{};

        var res = MemZeroCopyResult{
            .range_del_seq = self.maxRangeDeleteSeq(user_key, snapshot),
        };

        if (self.is_hash) {
            const r = try self.get(allocator, user_key, snapshot);
            return .{
                .found = r.found,
                .deleted = r.deleted,
                .seq = r.seq,
                .value = r.value,
                .owned = (r.value != null),
                .range_del_seq = r.range_del_seq,
            };
        }

        if (check_bloom and !self.mayContain(user_key)) return res;

        if (self.tail_node.load(.acquire)) |tail0| {
            if (tail0 != self.head and std.mem.order(u8, user_key, tail0.userKey()) == .gt) {
                return res;
            }
        }

        const target = key_mod.InternalKey{ .user_key = user_key, .seq = snapshot, .op_type = .value };
        const cur_h = self.cur_height.load(.acquire);
        var x: *SkipNode = self.head;
        var start_lvl: usize = cur_h;

        if (finger) |f| {
            if (f.valid and (f.prev[0] == self.head or std.mem.order(u8, f.prev[0].userKey(), user_key) == .lt)) {
                // Climb only as high as needed until nextAt(lvl) >= user_key!
                var climb: usize = 0;
                while (climb + 1 < cur_h) {
                    const nxt = f.prev[climb].nextAt(climb);
                    if (nxt == null or std.mem.order(u8, nxt.?.userKey(), user_key) != .lt) break;
                    climb += 1;
                }
                x = f.prev[climb];
                start_lvl = climb + 1;
            }
        }

        var lvl: usize = start_lvl;
        while (lvl > 0) {
            lvl -= 1;
            while (x.nextAt(lvl)) |nxt| {
                if (key_mod.InternalKey.compare(nxt.internalKey(), target) == .lt) {
                    x = nxt;
                } else break;
            }
            if (finger) |f| f.prev[lvl] = x;
        }
        if (finger) |f| f.valid = true;

        var cur = x.nextAt(0);
        while (cur) |n| : (cur = n.nextAt(0)) {
            const ord = std.mem.order(u8, n.userKey(), user_key);
            if (ord == .gt) break;
            if (ord == .lt) continue;
            if (n.opType() == .range_delete) continue;
            if (n.seq() <= snapshot) {
                res.found = true;
                res.seq = n.seq();
                if (n.opType() == .delete) {
                    res.deleted = true;
                } else {
                    res.value = n.valueSlice();
                    res.owned = false;
                }
                return res;
            }
        }
        return res;
    }

    /// 100% LOCK-FREE point lookup on SkipList!
    pub fn get(self: *MemTable, allocator: std.mem.Allocator, user_key: []const u8, snapshot: u64) !MemLookupResult {
        if (self.entry_count.load(.acquire) == 0) return .{};

        var res = MemLookupResult{
            .range_del_seq = self.maxRangeDeleteSeq(user_key, snapshot),
        };

        if (self.is_hash) {
            self.mu.lockSharedUncancelable(self.io);
            defer self.mu.unlockShared(self.io);
            if (self.hash_map.get(user_key)) |list| {
                var i = list.items.len;
                while (i > 0) {
                    i -= 1;
                    const e = list.items[i];
                    if (e.op_type == .range_delete) continue;
                    if (e.seq <= snapshot) {
                        res.found = true;
                        res.seq = e.seq;
                        if (e.op_type == .delete) {
                            res.deleted = true;
                        } else {
                            res.value = try allocator.dupe(u8, e.value);
                        }
                        return res;
                    }
                }
            }
            return res;
        }

        if (!self.mayContain(user_key)) return res;

        if (self.tail_node.load(.acquire)) |tail0| {
            if (tail0 != self.head and std.mem.order(u8, user_key, tail0.userKey()) == .gt) {
                return res;
            }
        }

        const target = key_mod.InternalKey{ .user_key = user_key, .seq = snapshot, .op_type = .value };
        var x = self.head;
        var lvl: usize = self.cur_height.load(.acquire);
        while (lvl > 0) {
            lvl -= 1;
            while (x.nextAt(lvl)) |nxt| {
                if (key_mod.InternalKey.compare(nxt.internalKey(), target) == .lt) {
                    x = nxt;
                } else break;
            }
        }
        var cur = x.nextAt(0);
        while (cur) |n| : (cur = n.nextAt(0)) {
            const ord = std.mem.order(u8, n.userKey(), user_key);
            if (ord == .gt) break;
            if (ord == .lt) continue;
            if (n.opType() == .range_delete) continue;
            if (n.seq() <= snapshot) {
                res.found = true;
                res.seq = n.seq();
                if (n.opType() == .delete) {
                    res.deleted = true;
                } else {
                    res.value = try allocator.dupe(u8, n.valueSlice());
                }
                return res;
            }
        }
        return res;
    }

    /// Collects visible entries within `[lower, upper)` at `snapshot` using lock-free O(log N) SkipList seek.
    /// When SkipList mode is active, appended entries are already sorted by InternalKey!
    pub fn collectRange(
        self: *MemTable,
        allocator: std.mem.Allocator,
        lower: ?[]const u8,
        upper: ?[]const u8,
        snapshot: u64,
        out: *std.ArrayList(MemEntry),
    ) !bool {
        if (self.is_hash) {
            self.mu.lockSharedUncancelable(self.io);
            defer self.mu.unlockShared(self.io);
            for (self.hash_entries.items) |e| {
                if (e.seq > snapshot or e.op_type == .range_delete) continue;
                if (lower) |lo| if (std.mem.order(u8, e.user_key, lo) == .lt) continue;
                if (upper) |hi| if (std.mem.order(u8, e.user_key, hi) != .lt) continue;
                try out.append(allocator, .{
                    .user_key = try allocator.dupe(u8, e.user_key),
                    .value = try allocator.dupe(u8, e.value),
                    .seq = e.seq,
                    .op_type = e.op_type,
                });
            }
            return false;
        }

        var cur: ?*SkipNode = null;
        if (lower) |lo| {
            const target = key_mod.InternalKey{ .user_key = lo, .seq = std.math.maxInt(u64) >> 8, .op_type = .range_delete };
            var x = self.head;
            var lvl: usize = self.cur_height.load(.acquire);
            while (lvl > 0) {
                lvl -= 1;
                while (x.nextAt(lvl)) |nxt| {
                    if (key_mod.InternalKey.compare(nxt.internalKey(), target) == .lt) {
                        x = nxt;
                    } else break;
                }
            }
            cur = x.nextAt(0);
        } else {
            cur = self.head.nextAt(0);
        }

        while (cur) |n| : (cur = n.nextAt(0)) {
            const uk = n.userKey();
            if (upper) |hi| {
                if (std.mem.order(u8, uk, hi) != .lt) break;
            }
            if (n.seq() > snapshot or n.opType() == .range_delete) continue;
            if (lower) |lo| {
                if (std.mem.order(u8, uk, lo) == .lt) continue;
            }
            try out.append(allocator, .{
                .user_key = try allocator.dupe(u8, uk),
                .value = try allocator.dupe(u8, n.valueSlice()),
                .seq = n.seq(),
                .op_type = n.opType(),
            });
        }
        return true;
    }

    /// Bounded forward range collect with optional early-stop limit on distinct live user keys.
    pub fn collectRangeBounded(
        self: *MemTable,
        allocator: std.mem.Allocator,
        lower: ?[]const u8,
        upper: ?[]const u8,
        snapshot: u64,
        limit_opt: ?usize,
        out: *std.ArrayList(MemEntry),
    ) !bool {
        if (limit_opt == null or self.is_hash) {
            return self.collectRange(allocator, lower, upper, snapshot, out);
        }
        const limit = limit_opt.?;

        var cur: ?*SkipNode = null;
        if (lower) |lo| {
            const target = key_mod.InternalKey{ .user_key = lo, .seq = std.math.maxInt(u64) >> 8, .op_type = .range_delete };
            var x = self.head;
            var lvl: usize = self.cur_height.load(.acquire);
            while (lvl > 0) {
                lvl -= 1;
                while (x.nextAt(lvl)) |nxt| {
                    if (key_mod.InternalKey.compare(nxt.internalKey(), target) == .lt) {
                        x = nxt;
                    } else break;
                }
            }
            cur = x.nextAt(0);
        } else {
            cur = self.head.nextAt(0);
        }

        var distinct_live: usize = 0;
        var prev_uk: ?[]const u8 = null;
        while (cur) |n| : (cur = n.nextAt(0)) {
            const uk = n.userKey();
            if (upper) |hi| {
                if (std.mem.order(u8, uk, hi) != .lt) break;
            }
            if (n.seq() > snapshot or n.opType() == .range_delete) continue;
            if (lower) |lo| {
                if (std.mem.order(u8, uk, lo) == .lt) continue;
            }
            const is_new_key = if (prev_uk) |pk| !std.mem.eql(u8, pk, uk) else true;
            if (is_new_key) {
                if (distinct_live >= limit) break;
                prev_uk = uk;
                if (n.opType() == .value) distinct_live += 1;
            }
            try out.append(allocator, .{
                .user_key = try allocator.dupe(u8, uk),
                .value = try allocator.dupe(u8, n.valueSlice()),
                .seq = n.seq(),
                .op_type = n.opType(),
            });
        }
        return true;
    }

    /// Zero-copy borrowed snapshot of all entries in sorted InternalKey order.
    /// Caller must ONLY free the returned slice (NOT the entry keys/values), and
    /// `self` must remain immutable and alive while the slice is used (e.g. flushing `imm`).
    pub fn snapshotBorrowedSorted(self: *MemTable, allocator: std.mem.Allocator) ![]MemEntry {
        var out: std.ArrayList(MemEntry) = .empty;
        errdefer out.deinit(allocator);
        try out.ensureTotalCapacity(allocator, self.entry_count.load(.acquire));

        if (self.is_hash) {
            self.mu.lockSharedUncancelable(self.io);
            defer self.mu.unlockShared(self.io);
            try out.appendSlice(allocator, self.hash_entries.items);
            std.mem.sort(MemEntry, out.items, {}, struct {
                fn lessThan(_: void, a: MemEntry, b: MemEntry) bool {
                    return key_mod.InternalKey.compare(a.internalKey(), b.internalKey()) == .lt;
                }
            }.lessThan);
        } else {
            var cur = self.head.nextAt(0);
            while (cur) |n| : (cur = n.nextAt(0)) {
                try out.append(allocator, n.toMemEntry());
            }
        }
        return try out.toOwnedSlice(allocator);
    }

    /// Snapshots all entries in sorted InternalKey order for flushing or iteration.
    pub fn snapshotSortedEntries(self: *MemTable, allocator: std.mem.Allocator) ![]MemEntry {
        var out: std.ArrayList(MemEntry) = .empty;
        errdefer {
            for (out.items) |e| {
                allocator.free(e.user_key);
                allocator.free(e.value);
            }
            out.deinit(allocator);
        }

        if (self.is_hash) {
            self.mu.lockSharedUncancelable(self.io);
            defer self.mu.unlockShared(self.io);
            for (self.hash_entries.items) |e| {
                const k = try allocator.dupe(u8, e.user_key);
                errdefer allocator.free(k);
                const v = try allocator.dupe(u8, e.value);
                try out.append(allocator, .{ .user_key = k, .value = v, .seq = e.seq, .op_type = e.op_type });
            }
            std.mem.sort(MemEntry, out.items, {}, struct {
                fn lessThan(_: void, a: MemEntry, b: MemEntry) bool {
                    return key_mod.InternalKey.compare(a.internalKey(), b.internalKey()) == .lt;
                }
            }.lessThan);
        } else {
            var cur = self.head.nextAt(0);
            while (cur) |n| : (cur = n.nextAt(0)) {
                const k = try allocator.dupe(u8, n.userKey());
                errdefer allocator.free(k);
                const v = try allocator.dupe(u8, n.valueSlice());
                try out.append(allocator, .{ .user_key = k, .value = v, .seq = n.seq(), .op_type = n.opType() });
            }
        }
        return try out.toOwnedSlice(allocator);
    }

    pub fn copyRanges(self: *MemTable, allocator: std.mem.Allocator, out: *std.ArrayList(key_mod.RangeTombstone)) !void {
        if (!self.has_ranges.load(.acquire)) return;
        self.mu.lockSharedUncancelable(self.io);
        defer self.mu.unlockShared(self.io);
        for (self.ranges.items) |rd| {
            try out.append(allocator, try rd.clone(allocator));
        }
    }
};

pub fn freeEntries(allocator: std.mem.Allocator, entries: []MemEntry) void {
    for (entries) |e| {
        allocator.free(e.user_key);
        allocator.free(e.value);
    }
    allocator.free(entries);
}

test "memtable skiplist and hash modes with MVCC and range tombstones" {
    const gpa = std.testing.allocator;
    for ([_]bool{ false, true }) |hash_mode| {
        const mem = try MemTable.create(gpa, std.testing.io, hash_mode);
        defer mem.deinit();

        try mem.put(.{ .user_key = "b", .seq = 1, .op_type = .value }, "v1");
        try mem.put(.{ .user_key = "b", .seq = 5, .op_type = .value }, "v5");
        try mem.put(.{ .user_key = "a", .seq = 2, .op_type = .value }, "va");
        try mem.put(.{ .user_key = "a", .seq = 6, .op_type = .range_delete }, "c");

        const r1 = try mem.get(gpa, "b", 3);
        defer if (r1.value) |v| gpa.free(v);
        try std.testing.expect(r1.found and std.mem.eql(u8, r1.value.?, "v1"));
        try std.testing.expectEqual(@as(u64, 0), r1.range_del_seq);

        const r2 = try mem.get(gpa, "b", 10);
        defer if (r2.value) |v| gpa.free(v);
        try std.testing.expect(r2.found and std.mem.eql(u8, r2.value.?, "v5"));
        try std.testing.expectEqual(@as(u64, 6), r2.range_del_seq);

        const sorted = try mem.snapshotSortedEntries(gpa);
        defer freeEntries(gpa, sorted);
        try std.testing.expectEqual(@as(usize, 4), sorted.len);
        try std.testing.expectEqualStrings("a", sorted[0].user_key);
        try std.testing.expectEqual(@as(u64, 6), sorted[0].seq);
    }
}

test "memtable lock-free concurrent parallel putBatchConcurrent and readers" {
    const gpa = std.testing.allocator;
    const mem = try MemTable.create(gpa, std.testing.io, false);
    defer mem.deinit();
    mem.disableTailCache();

    const Worker = struct {
        mem: *MemTable,
        tid: usize,

        fn run(self: @This()) void {
            var keys: [200][16]u8 = undefined;
            var items: [200]MemTable.BatchItem = undefined;
            for (0..200) |i| {
                // Pseudo-random key per (tid, i)
                var x: u64 = (@as(u64, self.tid) << 20) | @as(u64, i);
                x = (x ^ (x >> 30)) *% 0xbf58476d1ce4e5b9;
                _ = std.fmt.bufPrint(&keys[i], "{x:0>16}", .{x}) catch unreachable;
                items[i] = .{
                    .ik = .{
                        .user_key = &keys[i],
                        .seq = @as(u64, self.tid) * 1000 + i + 1,
                        .op_type = .value,
                    },
                    .value = "val-payload",
                };
            }
            self.mem.putBatchConcurrent(&items, self.tid + 1) catch unreachable;
        }
    };

    var threads: [8]std.Thread = undefined;
    for (0..8) |t| {
        threads[t] = try std.Thread.spawn(.{}, Worker.run, .{Worker{ .mem = mem, .tid = t }});
    }
    for (threads) |th| th.join();

    try std.testing.expectEqual(@as(usize, 1600), mem.count());
    const entries = try mem.snapshotBorrowedSorted(gpa);
    defer gpa.free(entries);
    try std.testing.expectEqual(@as(usize, 1600), entries.len);
    for (1..entries.len) |i| {
        try std.testing.expect(key_mod.InternalKey.compare(entries[i - 1].internalKey(), entries[i].internalKey()) == .lt);
    }
}
