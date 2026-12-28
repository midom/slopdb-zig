const std = @import("std");
const Io = std.Io;
const virtual_catalogs = @import("../sql/virtual_catalogs.zig");

pub const ActivityState = enum(u8) {
    idle = 0,
    active = 1,
    idle_in_transaction = 2,
    idle_in_transaction_aborted = 3,

    pub fn label(self: ActivityState) []const u8 {
        return switch (self) {
            .idle => "idle",
            .active => "active",
            .idle_in_transaction => "idle in transaction",
            .idle_in_transaction_aborted => "idle in transaction (aborted)",
        };
    }
};

pub const ActivityRecord = struct {
    id: u64,
    user: []u8,
    database: []u8,
    state: std.atomic.Value(u8),
    query_mu: Io.Mutex = Io.Mutex.init,
    query_buf: [256]u8 = @splat(0),
    query_len: usize = 0,
    started_ns: i64 = 0,

    pub fn setStateFast(self: *ActivityRecord, st: ActivityState) void {
        self.state.store(@intFromEnum(st), .release);
    }

    pub fn setQueryFast(self: *ActivityRecord, io: Io, st: ActivityState, query: []const u8) void {
        self.state.store(@intFromEnum(st), .release);
        self.query_mu.lockUncancelable(io);
        const n = @min(query.len, self.query_buf.len);
        if (n > 0) @memcpy(self.query_buf[0..n], query[0..n]);
        self.query_len = n;
        self.query_mu.unlock(io);
    }
};

pub const ActivityRegistry = struct {
    allocator: std.mem.Allocator,
    io: Io,
    mu: Io.Mutex,
    next_id: std.atomic.Value(u64),
    records: std.AutoHashMap(u64, *ActivityRecord),

    pub fn init(allocator: std.mem.Allocator, io: Io) ActivityRegistry {
        return .{
            .allocator = allocator,
            .io = io,
            .mu = Io.Mutex.init,
            .next_id = std.atomic.Value(u64).init(1),
            .records = std.AutoHashMap(u64, *ActivityRecord).init(allocator),
        };
    }

    pub fn deinit(self: *ActivityRegistry) void {
        var it = self.records.valueIterator();
        while (it.next()) |r_ptr| {
            const r = r_ptr.*;
            self.allocator.free(r.user);
            self.allocator.free(r.database);
            self.allocator.destroy(r);
        }
        self.records.deinit();
    }

    pub fn reserveBackendId(self: *ActivityRegistry) u64 {
        return self.next_id.fetchAdd(1, .monotonic);
    }

    pub fn register(self: *ActivityRegistry, id: u64, user: []const u8, database: []const u8) !*ActivityRecord {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.records.get(id)) |existing| return existing;
        const now: i64 = @intCast(Io.Clock.real.now(self.io).nanoseconds);
        const rec = try self.allocator.create(ActivityRecord);
        errdefer self.allocator.destroy(rec);
        const u_dup = try self.allocator.dupe(u8, user);
        errdefer self.allocator.free(u_dup);
        const d_dup = try self.allocator.dupe(u8, database);
        errdefer self.allocator.free(d_dup);
        rec.* = .{
            .id = id,
            .user = u_dup,
            .database = d_dup,
            .state = std.atomic.Value(u8).init(@intFromEnum(ActivityState.idle)),
            .started_ns = now,
        };
        try self.records.put(id, rec);
        return rec;
    }

    pub fn unregister(self: *ActivityRegistry, id: u64) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.records.fetchRemove(id)) |rem| {
            self.allocator.free(rem.value.user);
            self.allocator.free(rem.value.database);
            self.allocator.destroy(rem.value);
        }
    }

    pub fn setQuery(self: *ActivityRegistry, id: u64, state: ActivityState, query: []const u8) void {
        self.mu.lockUncancelable(self.io);
        const rec = self.records.get(id);
        self.mu.unlock(self.io);
        if (rec) |r| {
            r.setQueryFast(self.io, state, query);
        }
    }

    pub fn snapshot(self: *ActivityRegistry, allocator: std.mem.Allocator) ![]virtual_catalogs.ActivityRow {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        var out: std.ArrayList(virtual_catalogs.ActivityRow) = .empty;
        errdefer {
            for (out.items) |r| {
                allocator.free(r.user);
                allocator.free(r.database);
                allocator.free(r.query);
            }
            out.deinit(allocator);
        }
        var it = self.records.valueIterator();
        while (it.next()) |r_ptr| {
            const r = r_ptr.*;
            const st: ActivityState = @enumFromInt(r.state.load(.acquire));
            r.query_mu.lockUncancelable(self.io);
            const qcopy = allocator.dupe(u8, r.query_buf[0..r.query_len]) catch |err| {
                r.query_mu.unlock(self.io);
                return err;
            };
            r.query_mu.unlock(self.io);
            errdefer allocator.free(qcopy);
            try out.append(allocator, .{
                .id = r.id,
                .user = try allocator.dupe(u8, r.user),
                .database = try allocator.dupe(u8, r.database),
                .state = st.label(),
                .query = qcopy,
            });
        }
        return try out.toOwnedSlice(allocator);
    }

    pub fn freeSnapshot(allocator: std.mem.Allocator, rows: []virtual_catalogs.ActivityRow) void {
        for (rows) |r| {
            allocator.free(r.user);
            allocator.free(r.database);
            allocator.free(r.query);
        }
        allocator.free(rows);
    }
};
