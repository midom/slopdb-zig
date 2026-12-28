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

const SkipNode = struct {
    entry: MemEntry,
    height: usize,
    next: [max_height]?*SkipNode,
};

pub const MemLookupResult = struct {
    found: bool = false,
    deleted: bool = false,
    seq: u64 = 0,
    value: ?[]u8 = null,
    range_del_seq: u64 = 0,
};

pub const MemExistsResult = struct {
    found: bool = false,
    deleted: bool = false,
    seq: u64 = 0,
    range_del_seq: u64 = 0,
};

/// In-memory write buffer supporting both SkipList (default) and Hash modes + range tombstones.
/// Uses an internal ArenaAllocator for zero-contention bump allocation and instant deinit,
/// plus an O(1) tail pointer cache for sequential inserts and fast negative lookups.
pub const MemTable = struct {
    allocator: std.mem.Allocator,
    arena: std.heap.ArenaAllocator,
    io: Io,
    mu: Io.RwLock,
    is_hash: bool,

    // SkipList storage + O(1) sequential tail invariant (`tail_prev[lvl].next[lvl] == null`)
    head: *SkipNode,
    tail_prev: [max_height]*SkipNode,
    cur_height: usize,
    rng_state: u64,

    // Hash mode optional index (maps user_key -> list of versions in descending seq order)
    hash_map: std.StringHashMap(std.ArrayList(MemEntry)),
    hash_entries: std.ArrayList(MemEntry),

    // Range tombstones
    ranges: std.ArrayList(key_mod.RangeTombstone),

    approx_size: std.atomic.Value(usize),
    entry_count: std.atomic.Value(usize),
    max_seq: std.atomic.Value(u64),

    pub fn create(allocator: std.mem.Allocator, io: Io, hash_mode: bool) !*MemTable {
        const m = try allocator.create(MemTable);
        errdefer allocator.destroy(m);
        m.allocator = allocator;
        m.arena = std.heap.ArenaAllocator.init(allocator);
        errdefer m.arena.deinit();
        const aa = m.arena.allocator();
        const head = try aa.create(SkipNode);
        head.* = .{
            .entry = .{ .user_key = &.{}, .value = &.{}, .seq = 0, .op_type = .value },
            .height = max_height,
            .next = @splat(null),
        };
        m.io = io;
        m.mu = Io.RwLock.init;
        m.is_hash = hash_mode;
        m.head = head;
        m.tail_prev = @splat(head);
        m.cur_height = 1;
        m.rng_state = 0x9e3779b97f4a7c15;
        m.hash_map = std.StringHashMap(std.ArrayList(MemEntry)).init(allocator);
        m.hash_entries = .empty;
        m.ranges = .empty;
        m.approx_size = std.atomic.Value(usize).init(0);
        m.entry_count = std.atomic.Value(usize).init(0);
        m.max_seq = std.atomic.Value(u64).init(0);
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

        // Frees ALL SkipNodes, keys, and values in one instant O(chunks) release!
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

    fn randomHeight(self: *MemTable) usize {
        var h: usize = 1;
        while (h < max_height) {
            self.rng_state ^= self.rng_state << 13;
            self.rng_state ^= self.rng_state >> 7;
            self.rng_state ^= self.rng_state << 17;
            if ((self.rng_state & 3) != 0) break; // branching = 4
            h += 1;
        }
        return h;
    }

    pub const BatchItem = struct {
        ik: key_mod.InternalKey,
        value: []const u8,
    };

    pub fn put(self: *MemTable, ik: key_mod.InternalKey, value: []const u8) !void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        try self.putLocked(ik, value);
        _ = self.approx_size.fetchAdd(ik.user_key.len + value.len + 32, .release);
        _ = self.entry_count.fetchAdd(1, .release);
        var cur_max = self.max_seq.load(.monotonic);
        while (ik.seq > cur_max) {
            cur_max = self.max_seq.cmpxchgWeak(cur_max, ik.seq, .release, .monotonic) orelse break;
        }
    }

    /// Acquires `mem.mu` ONCE for an entire batch of entries (group-commit / multi-row tx).
    pub fn putBatch(self: *MemTable, items: []const BatchItem) !void {
        if (items.len == 0) return;
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        var added_bytes: usize = 0;
        var highest_seq: u64 = 0;
        for (items) |it| {
            try self.putLocked(it.ik, it.value);
            added_bytes += it.ik.user_key.len + it.value.len + 32;
            if (it.ik.seq > highest_seq) highest_seq = it.ik.seq;
        }
        _ = self.approx_size.fetchAdd(added_bytes, .release);
        _ = self.entry_count.fetchAdd(items.len, .release);
        var cur_max = self.max_seq.load(.monotonic);
        while (highest_seq > cur_max) {
            cur_max = self.max_seq.cmpxchgWeak(cur_max, highest_seq, .release, .monotonic) orelse break;
        }
    }

    fn putLocked(self: *MemTable, ik: key_mod.InternalKey, value: []const u8) !void {
        const aa = self.arena.allocator();
        const k_dup = try aa.dupe(u8, ik.user_key);
        const v_dup = try aa.dupe(u8, value);

        const entry = MemEntry{
            .user_key = k_dup,
            .value = v_dup,
            .seq = ik.seq,
            .op_type = ik.op_type,
        };

        if (ik.op_type == .range_delete) {
            try self.ranges.append(self.allocator, .{
                .start = try self.allocator.dupe(u8, ik.user_key),
                .end = try self.allocator.dupe(u8, value),
                .seq = ik.seq,
            });
        }

        if (self.is_hash) {
            try self.hash_entries.append(self.allocator, entry);
            const gop = try self.hash_map.getOrPut(k_dup);
            if (!gop.found_existing) {
                gop.value_ptr.* = .empty;
            }
            try gop.value_ptr.append(self.allocator, entry);
            return;
        }

        // O(1) sequential tail fast-path!
        const tail0 = self.tail_prev[0];
        if (tail0 == self.head or key_mod.InternalKey.compare(tail0.entry.internalKey(), ik) == .lt) {
            const h = self.randomHeight();
            if (h > self.cur_height) self.cur_height = h;
            const node = try aa.create(SkipNode);
            node.* = .{ .entry = entry, .height = h, .next = @splat(null) };
            for (0..h) |i| {
                self.tail_prev[i].next[i] = node;
                self.tail_prev[i] = node;
            }
            return;
        }

        // General O(log N) random-key SkipList insert
        var prev: [max_height]*SkipNode = undefined;
        var x = self.head;
        var lvl: usize = self.cur_height;
        while (lvl > 0) {
            lvl -= 1;
            while (x.next[lvl]) |nxt| {
                if (key_mod.InternalKey.compare(nxt.entry.internalKey(), ik) == .lt) {
                    x = nxt;
                } else {
                    break;
                }
            }
            prev[lvl] = x;
        }
        const h = self.randomHeight();
        if (h > self.cur_height) {
            for (self.cur_height..h) |i| prev[i] = self.head;
            self.cur_height = h;
        }
        const node = try aa.create(SkipNode);
        node.* = .{ .entry = entry, .height = h, .next = @splat(null) };
        for (0..h) |i| {
            node.next[i] = prev[i].next[i];
            prev[i].next[i] = node;
            if (node.next[i] == null) {
                self.tail_prev[i] = node;
            }
        }
    }

    /// Zero-allocation existence check (O(1) fast-reject when `user_key > max_key`).
    pub fn exists(self: *MemTable, user_key: []const u8, snapshot: u64) MemExistsResult {
        if (self.entry_count.load(.acquire) == 0) return .{};
        self.mu.lockSharedUncancelable(self.io);
        defer self.mu.unlockShared(self.io);

        var res = MemExistsResult{};
        for (self.ranges.items) |rd| {
            if (rd.seq > res.range_del_seq and rd.coversKeyAtSnapshot(user_key, snapshot)) {
                res.range_del_seq = rd.seq;
            }
        }

        if (self.is_hash) {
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

        // O(1) tail fast-reject for sequential inserts!
        const tail0 = self.tail_prev[0];
        if (tail0 != self.head and std.mem.order(u8, user_key, tail0.entry.user_key) == .gt) {
            return res;
        }

        const target = key_mod.InternalKey{ .user_key = user_key, .seq = snapshot, .op_type = .value };
        var x = self.head;
        var lvl: usize = self.cur_height;
        while (lvl > 0) {
            lvl -= 1;
            while (x.next[lvl]) |nxt| {
                if (key_mod.InternalKey.compare(nxt.entry.internalKey(), target) == .lt) {
                    x = nxt;
                } else break;
            }
        }
        var cur = x.next[0];
        while (cur) |n| : (cur = n.next[0]) {
            const ord = std.mem.order(u8, n.entry.user_key, user_key);
            if (ord == .gt) break;
            if (ord == .lt) continue;
            if (n.entry.op_type == .range_delete) continue;
            if (n.entry.seq <= snapshot) {
                res.found = true;
                res.seq = n.entry.seq;
                res.deleted = (n.entry.op_type == .delete);
                return res;
            }
        }
        return res;
    }

    pub fn get(self: *MemTable, allocator: std.mem.Allocator, user_key: []const u8, snapshot: u64) !MemLookupResult {
        if (self.entry_count.load(.acquire) == 0) return .{};
        self.mu.lockSharedUncancelable(self.io);
        defer self.mu.unlockShared(self.io);

        var res = MemLookupResult{};
        for (self.ranges.items) |rd| {
            if (rd.seq > res.range_del_seq and rd.coversKeyAtSnapshot(user_key, snapshot)) {
                res.range_del_seq = rd.seq;
            }
        }

        if (!self.is_hash) {
            const tail0 = self.tail_prev[0];
            if (tail0 != self.head and std.mem.order(u8, user_key, tail0.entry.user_key) == .gt) {
                return res;
            }
        }

        if (self.is_hash) {
            if (self.hash_map.get(user_key)) |list| {
                // Versions appended in ascending seq order; scan backward for newest seq <= snapshot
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

        // SkipList seek to (user_key, snapshot, value)
        const target = key_mod.InternalKey{ .user_key = user_key, .seq = snapshot, .op_type = .value };
        var x = self.head;
        var lvl: usize = self.cur_height;
        while (lvl > 0) {
            lvl -= 1;
            while (x.next[lvl]) |nxt| {
                if (key_mod.InternalKey.compare(nxt.entry.internalKey(), target) == .lt) {
                    x = nxt;
                } else {
                    break;
                }
            }
        }
        var cur = x.next[0];
        while (cur) |n| : (cur = n.next[0]) {
            const ord = std.mem.order(u8, n.entry.user_key, user_key);
            if (ord == .gt) break;
            if (ord == .lt) continue;
            if (n.entry.op_type == .range_delete) continue;
            if (n.entry.seq <= snapshot) {
                res.found = true;
                res.seq = n.entry.seq;
                if (n.entry.op_type == .delete) {
                    res.deleted = true;
                } else {
                    res.value = try allocator.dupe(u8, n.entry.value);
                }
                return res;
            }
        }
        return res;
    }

    /// Collects visible entries within `[lower, upper)` at `snapshot` using O(log N) SkipList seek.
    /// When SkipList mode is active, appended entries are already sorted by InternalKey!
    pub fn collectRange(
        self: *MemTable,
        allocator: std.mem.Allocator,
        lower: ?[]const u8,
        upper: ?[]const u8,
        snapshot: u64,
        out: *std.ArrayList(MemEntry),
    ) !bool {
        self.mu.lockSharedUncancelable(self.io);
        defer self.mu.unlockShared(self.io);

        if (self.is_hash) {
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
            return false; // not sorted
        }

        // SkipList O(log N) seek to lower bound (highest seq for lower user_key)
        var cur: ?*SkipNode = null;
        if (lower) |lo| {
            const target = key_mod.InternalKey{ .user_key = lo, .seq = std.math.maxInt(u64) >> 8, .op_type = .range_delete };
            var x = self.head;
            var lvl: usize = self.cur_height;
            while (lvl > 0) {
                lvl -= 1;
                while (x.next[lvl]) |nxt| {
                    if (key_mod.InternalKey.compare(nxt.entry.internalKey(), target) == .lt) {
                        x = nxt;
                    } else {
                        break;
                    }
                }
            }
            cur = x.next[0];
        } else {
            cur = self.head.next[0];
        }

        while (cur) |n| : (cur = n.next[0]) {
            if (upper) |hi| {
                if (std.mem.order(u8, n.entry.user_key, hi) != .lt) break;
            }
            if (n.entry.seq > snapshot or n.entry.op_type == .range_delete) continue;
            if (lower) |lo| {
                if (std.mem.order(u8, n.entry.user_key, lo) == .lt) continue;
            }
            try out.append(allocator, .{
                .user_key = try allocator.dupe(u8, n.entry.user_key),
                .value = try allocator.dupe(u8, n.entry.value),
                .seq = n.entry.seq,
                .op_type = n.entry.op_type,
            });
        }
        return true; // already sorted by InternalKey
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
        self.mu.lockSharedUncancelable(self.io);
        defer self.mu.unlockShared(self.io);

        var cur: ?*SkipNode = null;
        if (lower) |lo| {
            const target = key_mod.InternalKey{ .user_key = lo, .seq = std.math.maxInt(u64) >> 8, .op_type = .range_delete };
            var x = self.head;
            var lvl: usize = self.cur_height;
            while (lvl > 0) {
                lvl -= 1;
                while (x.next[lvl]) |nxt| {
                    if (key_mod.InternalKey.compare(nxt.entry.internalKey(), target) == .lt) {
                        x = nxt;
                    } else break;
                }
            }
            cur = x.next[0];
        } else {
            cur = self.head.next[0];
        }

        var distinct_live: usize = 0;
        var prev_uk: ?[]const u8 = null;
        while (cur) |n| : (cur = n.next[0]) {
            if (upper) |hi| {
                if (std.mem.order(u8, n.entry.user_key, hi) != .lt) break;
            }
            if (n.entry.seq > snapshot or n.entry.op_type == .range_delete) continue;
            if (lower) |lo| {
                if (std.mem.order(u8, n.entry.user_key, lo) == .lt) continue;
            }
            const is_new_key = if (prev_uk) |pk| !std.mem.eql(u8, pk, n.entry.user_key) else true;
            if (is_new_key) {
                if (distinct_live >= limit) break;
                prev_uk = n.entry.user_key;
                if (n.entry.op_type == .value) distinct_live += 1;
            }
            try out.append(allocator, .{
                .user_key = try allocator.dupe(u8, n.entry.user_key),
                .value = try allocator.dupe(u8, n.entry.value),
                .seq = n.entry.seq,
                .op_type = n.entry.op_type,
            });
        }
        return true;
    }

    /// Zero-copy borrowed snapshot of all entries in sorted InternalKey order.
    /// Caller must ONLY free the returned slice (NOT the entry keys/values), and
    /// `self` must remain immutable and alive while the slice is used (e.g. flushing `imm`).
    pub fn snapshotBorrowedSorted(self: *MemTable, allocator: std.mem.Allocator) ![]MemEntry {
        self.mu.lockSharedUncancelable(self.io);
        defer self.mu.unlockShared(self.io);

        var out: std.ArrayList(MemEntry) = .empty;
        errdefer out.deinit(allocator);
        try out.ensureTotalCapacity(allocator, self.entry_count.load(.acquire));

        if (self.is_hash) {
            try out.appendSlice(allocator, self.hash_entries.items);
            std.mem.sort(MemEntry, out.items, {}, struct {
                fn lessThan(_: void, a: MemEntry, b: MemEntry) bool {
                    return key_mod.InternalKey.compare(a.internalKey(), b.internalKey()) == .lt;
                }
            }.lessThan);
        } else {
            var cur = self.head.next[0];
            while (cur) |n| : (cur = n.next[0]) {
                try out.append(allocator, n.entry);
            }
        }
        return try out.toOwnedSlice(allocator);
    }

    /// Snapshots all entries in sorted InternalKey order for flushing or iteration.
    pub fn snapshotSortedEntries(self: *MemTable, allocator: std.mem.Allocator) ![]MemEntry {
        self.mu.lockSharedUncancelable(self.io);
        defer self.mu.unlockShared(self.io);

        var out: std.ArrayList(MemEntry) = .empty;
        errdefer {
            for (out.items) |e| {
                allocator.free(e.user_key);
                allocator.free(e.value);
            }
            out.deinit(allocator);
        }

        if (self.is_hash) {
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
            var cur = self.head.next[0];
            while (cur) |n| : (cur = n.next[0]) {
                const k = try allocator.dupe(u8, n.entry.user_key);
                errdefer allocator.free(k);
                const v = try allocator.dupe(u8, n.entry.value);
                try out.append(allocator, .{ .user_key = k, .value = v, .seq = n.entry.seq, .op_type = n.entry.op_type });
            }
        }
        return try out.toOwnedSlice(allocator);
    }

    pub fn copyRanges(self: *MemTable, allocator: std.mem.Allocator, out: *std.ArrayList(key_mod.RangeTombstone)) !void {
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
