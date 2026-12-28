const std = @import("std");
const Io = std.Io;
const ast = @import("../sql/ast.zig");

pub const LockError = error{
    LockTimeout,
    LockNotAvailable,
    Deadlock,
    OutOfMemory,
};

pub const LockMode = enum { shared, exclusive };

pub const LockWaitInfo = struct {
    session_id: u64,
    blockers: []u64,
    resource_kind: []u8,
    resource: []u8,
    exclusive: bool,
    wait_ns: i64,

    pub fn deinit(self: *LockWaitInfo, allocator: std.mem.Allocator) void {
        allocator.free(self.blockers);
        allocator.free(self.resource_kind);
        allocator.free(self.resource);
    }
};

const LockEntry = struct {
    owners: std.AutoHashMap(u64, LockMode),
};

const WaitEntry = struct {
    session_id: u64,
    resource: []u8,
    mode: LockMode,
    started_ns: i64,
    blockers: std.ArrayList(u64),
};

pub const LockJournalEntry = struct {
    resource: []u8,
    prev_mode: ?LockMode, // null if newly acquired, .shared if upgraded from shared to exclusive
    stripe_idx: u8,
};

pub const OwnerLocks = struct {
    allocator: std.mem.Allocator,
    session_id: u64,
    journal: std.ArrayList(LockJournalEntry),

    pub fn init(allocator: std.mem.Allocator, session_id: u64) OwnerLocks {
        return .{
            .allocator = allocator,
            .session_id = session_id,
            .journal = .empty,
        };
    }

    pub fn deinit(self: *OwnerLocks) void {
        for (self.journal.items) |e| self.allocator.free(e.resource);
        self.journal.deinit(self.allocator);
    }

    pub fn mark(self: *const OwnerLocks) usize {
        return self.journal.items.len;
    }
};

const num_stripes: usize = 64;

const LockStripe = struct {
    mu: Io.Mutex,
    cond: Io.Condition,
    locks: std.StringHashMap(LockEntry),
    waiters: std.ArrayList(WaitEntry),

    fn init(allocator: std.mem.Allocator) LockStripe {
        return .{
            .mu = Io.Mutex.init,
            .cond = Io.Condition.init,
            .locks = std.StringHashMap(LockEntry).init(allocator),
            .waiters = .empty,
        };
    }

    fn deinit(self: *LockStripe, allocator: std.mem.Allocator) void {
        var it = self.locks.iterator();
        while (it.next()) |kv| {
            allocator.free(kv.key_ptr.*);
            kv.value_ptr.owners.deinit();
        }
        self.locks.deinit();
        for (self.waiters.items) |*w| {
            allocator.free(w.resource);
            w.blockers.deinit(allocator);
        }
        self.waiters.deinit(allocator);
    }
};

/// Transactional lock manager supporting catalog, row, and unique locks,
/// NOWAIT, SKIP LOCKED, configurable LockTimeout, savepoint lock rollback/downgrade,
/// deadlock detection, lock-free uncontended catalog-shared fast-path, and 64-way
/// striped row locking when deadlock detection is disabled.
pub const LockManager = struct {
    allocator: std.mem.Allocator,
    io: Io,
    stripes: [num_stripes]LockStripe,
    catalog_exclusive_count: std.atomic.Value(u32),
    active_locks: std.atomic.Value(u32),
    deadlock_detection: bool,
    lock_timeout_ns: u64,

    pub fn init(allocator: std.mem.Allocator, io: Io, deadlock_detection: bool, lock_timeout_ns: u64) LockManager {
        var lm = LockManager{
            .allocator = allocator,
            .io = io,
            .stripes = undefined,
            .catalog_exclusive_count = std.atomic.Value(u32).init(0),
            .active_locks = std.atomic.Value(u32).init(0),
            .deadlock_detection = deadlock_detection,
            .lock_timeout_ns = lock_timeout_ns,
        };
        for (&lm.stripes) |*s| s.* = LockStripe.init(allocator);
        return lm;
    }

    pub fn deinit(self: *LockManager) void {
        for (&self.stripes) |*s| s.deinit(self.allocator);
    }

    inline fn stripeIndex(self: *const LockManager, resource: []const u8) usize {
        // When deadlock detection is enabled, use stripe 0 so global wait-for DFS sees all waiters atomically.
        if (self.deadlock_detection) return 0;
        return @as(usize, @truncate(std.hash.Wyhash.hash(0, resource))) & (num_stripes - 1);
    }

    /// Acquires `mode` on `resource` for `owner`.
    /// Returns `false` ONLY when `wait_policy == .skip_locked` and the lock is contended.
    pub fn acquire(
        self: *LockManager,
        owner: *OwnerLocks,
        resource: []const u8,
        mode: LockMode,
        wait_policy: ast.LockWaitPolicy,
    ) LockError!bool {
        const sidx = self.stripeIndex(resource);
        const stripe = &self.stripes[sidx];
        stripe.mu.lockUncancelable(self.io);
        defer stripe.mu.unlock(self.io);

        // Fast path: uncontended grant with ZERO clock syscalls!
        if (try self.tryGrantLocked(stripe, @intCast(sidx), owner, resource, mode)) {
            return true;
        }

        if (wait_policy == .skip_locked) return false;
        if (wait_policy == .nowait) return error.LockNotAvailable;
        if (self.lock_timeout_ns == 0) return error.LockTimeout;

        const started_ns: i64 = @intCast(Io.Clock.awake.now(self.io).nanoseconds);
        const deadline_ns: i64 = started_ns + @as(i64, @intCast(self.lock_timeout_ns));

        while (true) {
            if (try self.tryGrantLocked(stripe, @intCast(sidx), owner, resource, mode)) {
                return true;
            }

            const now_ns: i64 = @intCast(Io.Clock.awake.now(self.io).nanoseconds);
            if (now_ns >= deadline_ns) return error.LockTimeout;

            var blockers: std.ArrayList(u64) = .empty;
            if (stripe.locks.getPtr(resource)) |entry| {
                var oit = entry.owners.iterator();
                while (oit.next()) |okv| {
                    if (okv.key_ptr.* == owner.session_id) continue;
                    if (mode == .exclusive or okv.value_ptr.* == .exclusive) {
                        blockers.append(self.allocator, okv.key_ptr.*) catch {};
                    }
                }
            }

            if (self.deadlock_detection and hasCycleLocked(stripe, owner.session_id, blockers.items)) {
                blockers.deinit(self.allocator);
                return error.Deadlock;
            }

            const res_dup = self.allocator.dupe(u8, resource) catch {
                blockers.deinit(self.allocator);
                return error.OutOfMemory;
            };
            stripe.waiters.append(self.allocator, .{
                .session_id = owner.session_id,
                .resource = res_dup,
                .mode = mode,
                .started_ns = started_ns,
                .blockers = blockers,
            }) catch {
                self.allocator.free(res_dup);
                blockers.deinit(self.allocator);
                return error.OutOfMemory;
            };

            const rem_ns: u64 = @intCast(@min(deadline_ns - now_ns, 50 * std.time.ns_per_ms));
            stripe.cond.waitTimeout(self.io, &stripe.mu, .{ .duration = .{ .raw = Io.Duration.fromNanoseconds(rem_ns), .clock = .awake } }) catch {};

            for (stripe.waiters.items, 0..) |*w, i| {
                if (w.session_id == owner.session_id and std.mem.eql(u8, w.resource, resource)) {
                    self.allocator.free(w.resource);
                    w.blockers.deinit(self.allocator);
                    _ = stripe.waiters.orderedRemove(i);
                    break;
                }
            }
        }
    }

    fn tryGrantLocked(self: *LockManager, stripe: *LockStripe, sidx: u8, owner: *OwnerLocks, resource: []const u8, mode: LockMode) LockError!bool {
        const is_cat = std.mem.eql(u8, resource, "catalog");
        if (stripe.locks.getPtr(resource)) |entry| {
            const existing = entry.owners.get(owner.session_id);
            if (existing) |cur| {
                if (cur == .exclusive or mode == .shared) return true;
                if (entry.owners.count() == 1) {
                    try entry.owners.put(owner.session_id, .exclusive);
                    if (is_cat) _ = self.catalog_exclusive_count.fetchAdd(1, .acq_rel);
                    try owner.journal.append(owner.allocator, .{
                        .resource = try owner.allocator.dupe(u8, resource),
                        .prev_mode = .shared,
                        .stripe_idx = sidx,
                    });
                    return true;
                }
                return false;
            }
            if (mode == .exclusive) {
                if (entry.owners.count() > 0) return false;
            } else {
                var oit = entry.owners.valueIterator();
                while (oit.next()) |om| {
                    if (om.* == .exclusive) return false;
                }
            }
            try entry.owners.put(owner.session_id, mode);
            _ = self.active_locks.fetchAdd(1, .acq_rel);
            if (is_cat and mode == .exclusive) _ = self.catalog_exclusive_count.fetchAdd(1, .acq_rel);
            try owner.journal.append(owner.allocator, .{
                .resource = try owner.allocator.dupe(u8, resource),
                .prev_mode = null,
                .stripe_idx = sidx,
            });
            return true;
        }

        const key_dup = try self.allocator.dupe(u8, resource);
        errdefer self.allocator.free(key_dup);
        var owners_map = std.AutoHashMap(u64, LockMode).init(self.allocator);
        errdefer owners_map.deinit();
        try owners_map.put(owner.session_id, mode);
        try stripe.locks.put(key_dup, .{ .owners = owners_map });
        _ = self.active_locks.fetchAdd(1, .acq_rel);
        if (is_cat and mode == .exclusive) _ = self.catalog_exclusive_count.fetchAdd(1, .acq_rel);
        try owner.journal.append(owner.allocator, .{
            .resource = try owner.allocator.dupe(u8, resource),
            .prev_mode = null,
            .stripe_idx = sidx,
        });
        return true;
    }

    fn hasCycleLocked(stripe: *const LockStripe, requester: u64, direct_blockers: []const u64) bool {
        var stack: [64]u64 = undefined;
        var sp: usize = 0;
        var visited: [64]u64 = undefined;
        var vcount: usize = 0;

        for (direct_blockers) |b| {
            if (b == requester) return true;
            if (sp < stack.len) {
                stack[sp] = b;
                sp += 1;
            }
        }
        while (sp > 0) {
            sp -= 1;
            const cur = stack[sp];
            var seen = false;
            for (visited[0..vcount]) |v| if (v == cur) {
                seen = true;
                break;
            };
            if (seen) continue;
            if (vcount < visited.len) {
                visited[vcount] = cur;
                vcount += 1;
            }
            for (stripe.waiters.items) |w| {
                if (w.session_id == cur) {
                    for (w.blockers.items) |next_b| {
                        if (next_b == requester) return true;
                        if (sp < stack.len) {
                            stack[sp] = next_b;
                            sp += 1;
                        }
                    }
                }
            }
        }
        return false;
    }

    /// Restores `owner` locks back to a savepoint `mark` (releases newly acquired locks, downgrades upgrades).
    pub fn restore(self: *LockManager, owner: *OwnerLocks, mark: usize) void {
        if (mark >= owner.journal.items.len) return;

        var i = owner.journal.items.len;
        while (i > mark) {
            i -= 1;
            const entry = owner.journal.items[i];
            const stripe = &self.stripes[entry.stripe_idx];
            stripe.mu.lockUncancelable(self.io);
            const is_cat = std.mem.eql(u8, entry.resource, "catalog");
            if (stripe.locks.getPtr(entry.resource)) |le| {
                const was_excl = if (le.owners.get(owner.session_id)) |m| m == .exclusive else false;
                if (entry.prev_mode) |pm| {
                    le.owners.put(owner.session_id, pm) catch {};
                    if (is_cat and was_excl and pm != .exclusive) {
                        _ = self.catalog_exclusive_count.fetchSub(1, .acq_rel);
                    }
                } else {
                    if (le.owners.remove(owner.session_id)) {
                        _ = self.active_locks.fetchSub(1, .acq_rel);
                    }
                    if (is_cat and was_excl) {
                        _ = self.catalog_exclusive_count.fetchSub(1, .acq_rel);
                    }
                    if (le.owners.count() == 0) {
                        if (stripe.locks.fetchRemove(entry.resource)) |rem| {
                            self.allocator.free(rem.key);
                            var v = rem.value;
                            v.owners.deinit();
                        }
                    }
                }
            }
            if (stripe.waiters.items.len > 0) {
                stripe.cond.broadcast(self.io);
            }
            stripe.mu.unlock(self.io);
            owner.allocator.free(entry.resource);
        }
        owner.journal.items.len = mark;
    }

    pub fn releaseAll(self: *LockManager, owner: *OwnerLocks) void {
        self.restore(owner, 0);
    }

    pub fn lockWaits(self: *LockManager, allocator: std.mem.Allocator) ![]LockWaitInfo {
        const now_ns: i64 = @intCast(Io.Clock.awake.now(self.io).nanoseconds);
        var out: std.ArrayList(LockWaitInfo) = .empty;
        errdefer {
            for (out.items) |*w| w.deinit(allocator);
            out.deinit(allocator);
        }
        for (&self.stripes) |*stripe| {
            stripe.mu.lockUncancelable(self.io);
            defer stripe.mu.unlock(self.io);
            for (stripe.waiters.items) |w| {
                const kind: []const u8 = if (std.mem.eql(u8, w.resource, "catalog"))
                    "catalog"
                else if (std.mem.startsWith(u8, w.resource, "row:"))
                    "row"
                else if (std.mem.startsWith(u8, w.resource, "unique:"))
                    "unique"
                else
                    "other";
                try out.append(allocator, .{
                    .session_id = w.session_id,
                    .blockers = try allocator.dupe(u64, w.blockers.items),
                    .resource_kind = try allocator.dupe(u8, kind),
                    .resource = try allocator.dupe(u8, w.resource),
                    .exclusive = (w.mode == .exclusive),
                    .wait_ns = @max(now_ns - w.started_ns, 0),
                });
            }
        }
        return try out.toOwnedSlice(allocator);
    }
};

test "lock manager shared/exclusive, NOWAIT, SKIP LOCKED, and savepoint downgrade" {
    const gpa = std.testing.allocator;
    var lm = LockManager.init(gpa, std.testing.io, true, 50 * std.time.ns_per_ms);
    defer lm.deinit();

    var a = OwnerLocks.init(gpa, 1);
    defer a.deinit();
    var b = OwnerLocks.init(gpa, 2);
    defer b.deinit();

    try std.testing.expect(try lm.acquire(&a, "row:1", .shared, .wait));
    try std.testing.expect(try lm.acquire(&b, "row:1", .shared, .wait));
    try std.testing.expectError(error.LockNotAvailable, lm.acquire(&a, "row:1", .exclusive, .nowait));
    try std.testing.expect(!(try lm.acquire(&a, "row:1", .exclusive, .skip_locked)));

    lm.releaseAll(&b);
    const sp = a.mark();
    try std.testing.expect(try lm.acquire(&a, "row:1", .exclusive, .nowait));
    try std.testing.expectError(error.LockNotAvailable, lm.acquire(&b, "row:1", .shared, .nowait));

    // Rollback to savepoint downgrades exclusive back to shared!
    lm.restore(&a, sp);
    try std.testing.expect(try lm.acquire(&b, "row:1", .shared, .nowait));
    lm.releaseAll(&a);
    lm.releaseAll(&b);
}
