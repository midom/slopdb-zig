const std = @import("std");
const value_mod = @import("value.zig");
const lsm_mod = @import("../storage/lsm.zig");

const Value = value_mod.Value;

pub const ResultColumn = struct {
    name: []u8,
    table_name: []u8 = &.{},
    type_spec: value_mod.TypeSpec = .{},

    pub fn deinit(self: *ResultColumn, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        if (self.table_name.len > 0) allocator.free(self.table_name);
    }

    pub fn clone(self: ResultColumn, allocator: std.mem.Allocator) !ResultColumn {
        return .{
            .name = try allocator.dupe(u8, self.name),
            .table_name = if (self.table_name.len > 0) try allocator.dupe(u8, self.table_name) else &.{},
            .type_spec = self.type_spec,
        };
    }
};

pub const OperatorProfile = struct {
    id: i32 = 0,
    parent_id: i32 = -1,
    name: []u8,
    relation: []u8,
    rows_examined: u64 = 0,
    index_entries_examined: u64 = 0,
    point_lookups: u64 = 0,
    bytes_read: u64 = 0,
    elapsed_ms: f64 = 0.0,

    pub fn deinit(self: *OperatorProfile, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        allocator.free(self.relation);
    }
};

pub const QueryProfile = struct {
    rows_examined: u64 = 0,
    index_entries_examined: u64 = 0,
    point_lookups: u64 = 0,
    bytes_read: u64 = 0,
    elapsed_ms: f64 = 0.0,
    memory_limit_bytes: i64 = 0,
    peak_memory_bytes: u64 = 0,
    operators: std.ArrayList(OperatorProfile) = .empty,

    pub fn deinit(self: *QueryProfile, allocator: std.mem.Allocator) void {
        for (self.operators.items) |*op| op.deinit(allocator);
        self.operators.deinit(allocator);
    }

    pub fn recordOperator(
        self: *QueryProfile,
        allocator: std.mem.Allocator,
        name: []const u8,
        relation: []const u8,
        rows_examined: u64,
        index_entries: u64,
        point_lookups: u64,
        bytes_read: u64,
    ) void {
        self.rows_examined += rows_examined;
        self.index_entries_examined += index_entries;
        self.point_lookups += point_lookups;
        self.bytes_read += bytes_read;
        const n = allocator.dupe(u8, name) catch return;
        const r = allocator.dupe(u8, relation) catch {
            allocator.free(n);
            return;
        };
        const id: i32 = @intCast(self.operators.items.len);
        self.operators.append(allocator, .{
            .id = id,
            .parent_id = if (id == 0) -1 else id - 1,
            .name = n,
            .relation = r,
            .rows_examined = rows_examined,
            .index_entries_examined = index_entries,
            .point_lookups = point_lookups,
            .bytes_read = bytes_read,
        }) catch {
            allocator.free(n);
            allocator.free(r);
        };
    }
};

pub const ExecResult = struct {
    allocator: std.mem.Allocator,
    columns: std.ArrayList(ResultColumn),
    rows: std.ArrayList([]Value),
    affected_rows: i64 = 0,
    last_insert_id: i64 = 0,
    commit_position: ?[]u8 = null,
    profile: ?QueryProfile = null,

    pub fn init(allocator: std.mem.Allocator) ExecResult {
        return .{
            .allocator = allocator,
            .columns = .empty,
            .rows = .empty,
        };
    }

    pub fn deinit(self: *ExecResult) void {
        for (self.columns.items) |*c| c.deinit(self.allocator);
        self.columns.deinit(self.allocator);
        for (self.rows.items) |r| value_mod.freeRow(self.allocator, r);
        self.rows.deinit(self.allocator);
        if (self.commit_position) |cp| self.allocator.free(cp);
        if (self.profile) |*p| p.deinit(self.allocator);
    }

    pub fn addColumn(self: *ExecResult, name: []const u8, ts: value_mod.TypeSpec) !void {
        try self.columns.append(self.allocator, .{
            .name = try self.allocator.dupe(u8, name),
            .type_spec = ts,
        });
    }

    pub fn addRow(self: *ExecResult, row: []Value) !void {
        try self.rows.append(self.allocator, row);
    }
};

pub const TxWrite = struct {
    key: []u8,
    value: []u8,
    is_delete: bool,
    no_wal: bool = false,
};

pub const KVEntry = struct {
    key: []u8,
    value: []u8,
};

/// Buffers uncommitted transaction writes and merges them with a pinned LSMTree MVCC snapshot.
/// Uses an internal ArenaAllocator that retains capacity across transactions for zero-malloc/free batch commits.
pub const TxOverlay = struct {
    allocator: std.mem.Allocator,
    arena: std.heap.ArenaAllocator,
    writes: std.ArrayList(TxWrite),
    // Maps key -> index in `writes` of the most recent write for that key
    latest: std.StringHashMap(usize),

    pub fn init(allocator: std.mem.Allocator) TxOverlay {
        return .{
            .allocator = allocator,
            .arena = std.heap.ArenaAllocator.init(allocator),
            .writes = .empty,
            .latest = std.StringHashMap(usize).init(allocator),
        };
    }

    pub fn deinit(self: *TxOverlay) void {
        self.writes.deinit(self.allocator);
        self.latest.deinit();
        self.arena.deinit();
    }

    pub fn clear(self: *TxOverlay) void {
        self.writes.clearRetainingCapacity();
        self.latest.clearRetainingCapacity();
        _ = self.arena.reset(.retain_capacity);
    }

    pub fn mark(self: *const TxOverlay) usize {
        return self.writes.items.len;
    }

    /// Truncates writes back to `pos` (used for statement rollback & ROLLBACK TO SAVEPOINT).
    pub fn rollbackTo(self: *TxOverlay, pos: usize) !void {
        if (pos >= self.writes.items.len) return;
        self.writes.items.len = pos;
        self.latest.clearRetainingCapacity();
        if (pos == 0) {
            _ = self.arena.reset(.retain_capacity);
            return;
        }
        for (self.writes.items, 0..) |w, i| {
            try self.latest.put(w.key, i);
        }
    }

    pub fn put(self: *TxOverlay, key: []const u8, value: []const u8, no_wal: bool) !void {
        const aa = self.arena.allocator();
        const k = try aa.dupe(u8, key);
        const v = try aa.dupe(u8, value);
        const idx = self.writes.items.len;
        try self.writes.append(self.allocator, .{ .key = k, .value = v, .is_delete = false, .no_wal = no_wal });
        try self.latest.put(k, idx);
    }

    pub fn delete(self: *TxOverlay, key: []const u8, no_wal: bool) !void {
        const aa = self.arena.allocator();
        const k = try aa.dupe(u8, key);
        const idx = self.writes.items.len;
        try self.writes.append(self.allocator, .{ .key = k, .value = &.{}, .is_delete = true, .no_wal = no_wal });
        try self.latest.put(k, idx);
    }

    /// Zero-allocation existence check checking private writes first, then LSM via reader_slot.
    pub fn existsWithSlot(self: *const TxOverlay, lsm: *lsm_mod.LSMTree, snap: u64, key: []const u8, reader_slot: ?usize) !bool {
        if (self.writes.items.len > 0) {
            if (self.latest.get(key)) |idx| {
                return !self.writes.items[idx].is_delete;
            }
        }
        return lsm.existsWithSlot(key, snap, reader_slot);
    }

    /// Point lookup checking private writes first, then falling back to LSM at `snap`.
    pub fn get(self: *const TxOverlay, allocator: std.mem.Allocator, lsm: *lsm_mod.LSMTree, snap: u64, key: []const u8) !?[]u8 {
        return self.getWithSlot(allocator, lsm, snap, key, null);
    }

    pub fn getWithSlot(self: *const TxOverlay, allocator: std.mem.Allocator, lsm: *lsm_mod.LSMTree, snap: u64, key: []const u8, reader_slot: ?usize) !?[]u8 {
        if (self.writes.items.len > 0) {
            if (self.latest.get(key)) |idx| {
                const w = self.writes.items[idx];
                if (w.is_delete) return null;
                return try allocator.dupe(u8, w.value);
            }
        }
        return lsm.getAtWithSlot(allocator, key, snap, reader_slot);
    }

    /// Zero-copy point lookup returning a `PinnedValue` directly inside the BlockCache when possible.
    pub fn getPinnedWithSlot(self: *const TxOverlay, allocator: std.mem.Allocator, lsm: *lsm_mod.LSMTree, snap: u64, key: []const u8, reader_slot: ?usize) !?@import("../storage/cache.zig").PinnedValue {
        if (self.writes.items.len > 0) {
            if (self.latest.get(key)) |idx| {
                const w = self.writes.items[idx];
                if (w.is_delete) return null;
                return .{ .value = w.value };
            }
        }
        return lsm.getPinnedWithSlot(allocator, key, snap, reader_slot);
    }

    /// Scans `[lower, upper)` merging private writes over LSM snapshot `snap`, sorted ascending by key.
    pub fn scanRange(
        self: *const TxOverlay,
        allocator: std.mem.Allocator,
        lsm: *lsm_mod.LSMTree,
        snap: u64,
        lower: []const u8,
        upper: []const u8,
    ) !std.ArrayList(KVEntry) {
        var it = try lsm.newIteratorRange(allocator, snap, lower, upper);

        // Zero-copy fast path when transaction overlay has no pending writes!
        if (self.latest.count() == 0) {
            var result: std.ArrayList(KVEntry) = .empty;
            try result.ensureTotalCapacity(allocator, it.entries.items.len);
            for (it.entries.items) |e| {
                result.appendAssumeCapacity(.{ .key = e.key, .value = e.value });
            }
            // Transfer ownership of keys/values without freeing them
            it.entries.clearRetainingCapacity();
            it.deinit();
            return result;
        }

        defer it.deinit();
        var result: std.ArrayList(KVEntry) = .empty;
        errdefer {
            for (result.items) |e| {
                allocator.free(e.key);
                allocator.free(e.value);
            }
            result.deinit(allocator);
        }

        // 1. Steal committed LSM entries not overridden by overlay
        try result.ensureTotalCapacity(allocator, it.entries.items.len);
        for (it.entries.items) |*e| {
            if (self.latest.contains(e.key)) continue;
            result.appendAssumeCapacity(.{ .key = e.key, .value = e.value });
            e.key = &.{};
            e.value = &.{};
        }

        // 2. Add live overlay entries within [lower, upper)
        var added_overlay = false;
        var lit = self.latest.iterator();
        while (lit.next()) |kv| {
            const w = self.writes.items[kv.value_ptr.*];
            if (w.is_delete) continue;
            if (std.mem.order(u8, w.key, lower) == .lt or std.mem.order(u8, w.key, upper) != .lt) continue;
            try result.append(allocator, .{
                .key = try allocator.dupe(u8, w.key),
                .value = try allocator.dupe(u8, w.value),
            });
            added_overlay = true;
        }

        if (added_overlay) {
            std.mem.sort(KVEntry, result.items, {}, struct {
                fn lessThan(_: void, a: KVEntry, b: KVEntry) bool {
                    return std.mem.order(u8, a.key, b.key) == .lt;
                }
            }.lessThan);
        }
        return result;
    }

    /// Appends final deduplicated LSM mutations into a caller-reusable buffer (zero per-commit heap churn!).
    pub fn buildMutationsInto(self: *const TxOverlay, out: *std.ArrayList(lsm_mod.Mutation), allocator: std.mem.Allocator) !void {
        out.clearRetainingCapacity();
        const count = self.latest.count();
        if (count == 0) return;
        try out.ensureTotalCapacity(allocator, count);
        if (self.writes.items.len == count) {
            // Contiguous fast path when no duplicate keys occurred in this transaction!
            for (self.writes.items) |w| {
                out.appendAssumeCapacity(.{
                    .op_type = if (w.is_delete) .delete else .value,
                    .key = w.key,
                    .value = w.value,
                    .no_wal = w.no_wal,
                });
            }
            return;
        }
        var lit = self.latest.valueIterator();
        while (lit.next()) |idx| {
            const w = self.writes.items[idx.*];
            out.appendAssumeCapacity(.{
                .op_type = if (w.is_delete) .delete else .value,
                .key = w.key,
                .value = w.value,
                .no_wal = w.no_wal,
            });
        }
    }

    /// Builds final deduplicated LSM mutation batch for commit.
    pub fn buildMutations(self: *const TxOverlay, allocator: std.mem.Allocator) ![]lsm_mod.Mutation {
        var out: std.ArrayList(lsm_mod.Mutation) = .empty;
        errdefer out.deinit(allocator);
        try self.buildMutationsInto(&out, allocator);
        return try out.toOwnedSlice(allocator);
    }
};
