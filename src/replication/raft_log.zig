const std = @import("std");
const Io = std.Io;
const lsm_mod = @import("../storage/lsm.zig");
const options_mod = @import("../storage/options.zig");

const LSMTree = lsm_mod.LSMTree;

pub const EntryType = enum(u8) {
    command = 0,
    noop = 1,
    config = 2,
};

pub const DurabilityMode = enum(u8) {
    sync = 0,
    async_mode = 1,

    pub fn toString(self: DurabilityMode) []const u8 {
        return switch (self) {
            .sync => "sync",
            .async_mode => "async",
        };
    }

    pub fn fromString(s: []const u8) !DurabilityMode {
        if (std.ascii.eqlIgnoreCase(s, "sync")) return .sync;
        if (std.ascii.eqlIgnoreCase(s, "async")) return .async_mode;
        return error.InvalidDurabilityMode;
    }
};

pub const Peer = struct {
    id: []u8,
    raft_addr: []u8,
    control_addr: []u8,
    is_voter: bool = true,
    logs_only: bool = false,

    pub fn clone(self: Peer, allocator: std.mem.Allocator) !Peer {
        return .{
            .id = try allocator.dupe(u8, self.id),
            .raft_addr = try allocator.dupe(u8, self.raft_addr),
            .control_addr = try allocator.dupe(u8, self.control_addr),
            .is_voter = self.is_voter,
            .logs_only = self.logs_only,
        };
    }

    pub fn deinit(self: *Peer, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.raft_addr);
        allocator.free(self.control_addr);
    }
};

pub const ClusterConfig = struct {
    peers: std.ArrayList(Peer),

    pub fn init() ClusterConfig {
        return .{ .peers = .empty };
    }

    pub fn deinit(self: *ClusterConfig, allocator: std.mem.Allocator) void {
        for (self.peers.items) |*p| p.deinit(allocator);
        self.peers.deinit(allocator);
    }

    pub fn clone(self: *const ClusterConfig, allocator: std.mem.Allocator) !ClusterConfig {
        var out = ClusterConfig.init();
        errdefer out.deinit(allocator);
        for (self.peers.items) |p| {
            try out.peers.append(allocator, try p.clone(allocator));
        }
        return out;
    }

    pub fn upsertPeer(self: *ClusterConfig, allocator: std.mem.Allocator, p: Peer) !void {
        for (self.peers.items) |*existing| {
            if (std.mem.eql(u8, existing.id, p.id)) {
                const cloned = try p.clone(allocator);
                existing.deinit(allocator);
                existing.* = cloned;
                return;
            }
        }
        try self.peers.append(allocator, try p.clone(allocator));
    }

    pub fn removePeer(self: *ClusterConfig, allocator: std.mem.Allocator, id: []const u8) bool {
        for (self.peers.items, 0..) |*p, i| {
            if (std.mem.eql(u8, p.id, id)) {
                p.deinit(allocator);
                _ = self.peers.orderedRemove(i);
                return true;
            }
        }
        return false;
    }

    pub fn findPeer(self: *const ClusterConfig, id: []const u8) ?*const Peer {
        for (self.peers.items) |*p| {
            if (std.mem.eql(u8, p.id, id)) return p;
        }
        return null;
    }

    pub fn voterCount(self: *const ClusterConfig) usize {
        var n: usize = 0;
        for (self.peers.items) |p| {
            if (p.is_voter) n += 1;
        }
        return n;
    }

    pub fn quorumSize(self: *const ClusterConfig) usize {
        return (self.voterCount() / 2) + 1;
    }

    pub fn encode(self: *const ClusterConfig, allocator: std.mem.Allocator) ![]u8 {
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(allocator);
        var n_b: [4]u8 = undefined;
        std.mem.writeInt(u32, &n_b, @intCast(self.peers.items.len), .big);
        try buf.appendSlice(allocator, &n_b);
        for (self.peers.items) |p| {
            try appendLenBytes(&buf, allocator, p.id);
            try appendLenBytes(&buf, allocator, p.raft_addr);
            try appendLenBytes(&buf, allocator, p.control_addr);
            var flags: u8 = 0;
            if (p.is_voter) flags |= 1;
            if (p.logs_only) flags |= 2;
            try buf.append(allocator, flags);
        }
        return buf.toOwnedSlice(allocator);
    }

    pub fn decode(allocator: std.mem.Allocator, data: []const u8) !ClusterConfig {
        var cfg = ClusterConfig.init();
        errdefer cfg.deinit(allocator);
        if (data.len < 4) return error.CorruptConfig;
        const n = std.mem.readInt(u32, data[0..4], .big);
        var pos: usize = 4;
        for (0..n) |_| {
            const id = try readLenBytes(data, &pos);
            const raddr = try readLenBytes(data, &pos);
            const caddr = try readLenBytes(data, &pos);
            if (pos >= data.len) return error.CorruptConfig;
            const flags = data[pos];
            pos += 1;
            try cfg.peers.append(allocator, .{
                .id = try allocator.dupe(u8, id),
                .raft_addr = try allocator.dupe(u8, raddr),
                .control_addr = try allocator.dupe(u8, caddr),
                .is_voter = (flags & 1) != 0,
                .logs_only = (flags & 2) != 0,
            });
        }
        return cfg;
    }
};

pub const LogEntry = struct {
    index: u64,
    term: u64,
    entry_type: EntryType,
    data: []u8,

    pub fn clone(self: LogEntry, allocator: std.mem.Allocator) !LogEntry {
        return .{
            .index = self.index,
            .term = self.term,
            .entry_type = self.entry_type,
            .data = try allocator.dupe(u8, self.data),
        };
    }

    pub fn deinit(self: *LogEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.data);
    }

    pub fn encode(self: LogEntry, allocator: std.mem.Allocator) ![]u8 {
        const out = try allocator.alloc(u8, 17 + self.data.len);
        std.mem.writeInt(u64, out[0..8], self.index, .big);
        std.mem.writeInt(u64, out[8..16], self.term, .big);
        out[16] = @intFromEnum(self.entry_type);
        if (self.data.len > 0) @memcpy(out[17..], self.data);
        return out;
    }

    pub fn decode(allocator: std.mem.Allocator, raw: []const u8) !LogEntry {
        if (raw.len < 17) return error.CorruptLogEntry;
        const etype: EntryType = switch (raw[16]) {
            0 => .command,
            1 => .noop,
            2 => .config,
            else => return error.CorruptLogEntry,
        };
        return .{
            .index = std.mem.readInt(u64, raw[0..8], .big),
            .term = std.mem.readInt(u64, raw[8..16], .big),
            .entry_type = etype,
            .data = try allocator.dupe(u8, raw[17..]),
        };
    }
};

pub const NodeMeta = struct {
    version: u32 = 2,
    node_id: []u8,
    cluster_id: []u8,
    raft_addr: []u8,
    control_addr: []u8,
    non_voting: bool = false,
    logs_only: bool = false,
    data_generation: u64 = 0,
    durability_mode: DurabilityMode = .sync,

    pub fn deinit(self: *NodeMeta, allocator: std.mem.Allocator) void {
        allocator.free(self.node_id);
        allocator.free(self.cluster_id);
        allocator.free(self.raft_addr);
        allocator.free(self.control_addr);
    }

    pub fn writeFile(self: *const NodeMeta, allocator: std.mem.Allocator, io: Io, path: []const u8) !void {
        const content = try std.fmt.allocPrint(allocator,
            "{{\n" ++
                "  \"version\": {d},\n" ++
                "  \"node_id\": \"{s}\",\n" ++
                "  \"cluster_id\": \"{s}\",\n" ++
                "  \"raft_addr\": \"{s}\",\n" ++
                "  \"control_addr\": \"{s}\",\n" ++
                "  \"non_voting\": {s},\n" ++
                "  \"logs_only\": {s},\n" ++
                "  \"data_generation\": {d},\n" ++
                "  \"durability_mode\": \"{s}\"\n" ++
                "}}\n",
            .{
                self.version,
                self.node_id,
                self.cluster_id,
                self.raft_addr,
                self.control_addr,
                if (self.non_voting) "true" else "false",
                if (self.logs_only) "true" else "false",
                self.data_generation,
                self.durability_mode.toString(),
            },
        );
        defer allocator.free(content);

        const tmp_path = try std.fmt.allocPrint(allocator, "{s}.tmp", .{path});
        defer allocator.free(tmp_path);
        var f = try Io.Dir.cwd().createFile(io, tmp_path, .{ .truncate = true });
        defer f.close(io);
        try f.writeStreamingAll(io, content);
        try f.sync(io);
        try Io.Dir.cwd().rename(tmp_path, Io.Dir.cwd(), path, io);
    }

    pub fn readFile(allocator: std.mem.Allocator, io: Io, path: []const u8) !NodeMeta {
        const raw = try Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1024 * 1024));
        defer allocator.free(raw);

        const parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
        defer parsed.deinit();
        if (parsed.value != .object) return error.CorruptNodeMeta;
        const obj = parsed.value.object;

        const node_id = if (obj.get("node_id")) |v| if (v == .string) try allocator.dupe(u8, v.string) else return error.CorruptNodeMeta else return error.CorruptNodeMeta;
        errdefer allocator.free(node_id);
        const cluster_id = if (obj.get("cluster_id")) |v| if (v == .string) try allocator.dupe(u8, v.string) else return error.CorruptNodeMeta else return error.CorruptNodeMeta;
        errdefer allocator.free(cluster_id);
        const raft_addr = if (obj.get("raft_addr")) |v| if (v == .string) try allocator.dupe(u8, v.string) else try allocator.dupe(u8, "") else try allocator.dupe(u8, "");
        errdefer allocator.free(raft_addr);
        const control_addr = if (obj.get("control_addr")) |v| if (v == .string) try allocator.dupe(u8, v.string) else try allocator.dupe(u8, "") else try allocator.dupe(u8, "");
        errdefer allocator.free(control_addr);

        const non_voting = if (obj.get("non_voting")) |v| (v == .bool and v.bool) else false;
        const logs_only = if (obj.get("logs_only")) |v| (v == .bool and v.bool) else false;
        const data_gen: u64 = if (obj.get("data_generation")) |v| if (v == .integer and v.integer >= 0) @intCast(v.integer) else 0 else 0;
        const version: u32 = if (obj.get("version")) |v| if (v == .integer and v.integer >= 0) @intCast(v.integer) else 2 else 2;
        const dur_mode: DurabilityMode = if (obj.get("durability_mode")) |v| if (v == .string) DurabilityMode.fromString(v.string) catch .sync else .sync else .sync;

        return .{
            .version = version,
            .node_id = node_id,
            .cluster_id = cluster_id,
            .raft_addr = raft_addr,
            .control_addr = control_addr,
            .non_voting = non_voting,
            .logs_only = logs_only,
            .data_generation = data_gen,
            .durability_mode = dur_mode,
        };
    }
};

/// Persistent Raft log, stable state, and chained SHA-256 hashes backed by a dedicated LSMTree.
pub const RaftStore = struct {
    allocator: std.mem.Allocator,
    io: Io,
    lsm: *LSMTree,
    mu: Io.Mutex,

    pub fn open(allocator: std.mem.Allocator, io: Io, dir_path: []const u8, disable_fsync: bool) !*RaftStore {
        const tree = try LSMTree.open(allocator, io, dir_path, .{
            .disable_wal_sync = disable_fsync,
            .sync_on_close = !disable_fsync,
        });
        const s = try allocator.create(RaftStore);
        s.* = .{
            .allocator = allocator,
            .io = io,
            .lsm = tree,
            .mu = Io.Mutex.init,
        };
        return s;
    }

    pub fn close(self: *RaftStore) !void {
        const alloc = self.allocator;
        try self.lsm.close();
        alloc.destroy(self);
    }

    pub fn getUint64(self: *RaftStore, key: []const u8) !u64 {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const full = try makeStableKey(self.allocator, key);
        defer self.allocator.free(full);
        const val = (try self.lsm.get(self.allocator, full)) orelse return 0;
        defer self.allocator.free(val);
        if (val.len != 8) return 0;
        return std.mem.readInt(u64, val[0..8], .big);
    }

    pub fn setUint64(self: *RaftStore, key: []const u8, val: u64) !void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const full = try makeStableKey(self.allocator, key);
        defer self.allocator.free(full);
        var buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &buf, val, .big);
        _ = try self.lsm.put(full, &buf);
    }

    pub fn getBytes(self: *RaftStore, key: []const u8) !?[]u8 {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const full = try makeStableKey(self.allocator, key);
        defer self.allocator.free(full);
        return self.lsm.get(self.allocator, full);
    }

    pub fn setBytes(self: *RaftStore, key: []const u8, val: []const u8) !void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const full = try makeStableKey(self.allocator, key);
        defer self.allocator.free(full);
        _ = try self.lsm.put(full, val);
    }

    pub fn firstIndex(self: *RaftStore) !u64 {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        var start_k: [9]u8 = undefined;
        start_k[0] = 'z';
        std.mem.writeInt(u64, start_k[1..9], 0, .big);
        var end_k: [1]u8 = .{'{'};
        var it = try self.lsm.newIteratorRange(self.allocator, self.lsm.currentSequence(), &start_k, &end_k);
        defer it.deinit();
        it.seekToFirst();
        if (it.isValid()) {
            const k = it.key();
            if (k.len == 9 and k[0] == 'z') {
                return std.mem.readInt(u64, k[1..9], .big);
            }
        }
        return 0;
    }

    pub fn lastIndex(self: *RaftStore) !u64 {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.lastIndexLocked();
    }

    fn lastIndexLocked(self: *RaftStore) !u64 {
        var start_k: [9]u8 = undefined;
        start_k[0] = 'z';
        std.mem.writeInt(u64, start_k[1..9], 0, .big);
        var end_k: [1]u8 = .{'{'};
        var it = try self.lsm.newIteratorRange(self.allocator, self.lsm.currentSequence(), &start_k, &end_k);
        defer it.deinit();
        it.seekToLast();
        if (it.isValid()) {
            const k = it.key();
            if (k.len == 9 and k[0] == 'z') {
                return std.mem.readInt(u64, k[1..9], .big);
            }
        }
        return 0;
    }

    pub fn getLog(self: *RaftStore, index: u64) !?LogEntry {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.getLogLocked(index);
    }

    fn getLogLocked(self: *RaftStore, index: u64) !?LogEntry {
        var k: [9]u8 = undefined;
        k[0] = 'z';
        std.mem.writeInt(u64, k[1..9], index, .big);
        const raw = (try self.lsm.get(self.allocator, &k)) orelse return null;
        defer self.allocator.free(raw);
        return try LogEntry.decode(self.allocator, raw);
    }

    pub fn getHash(self: *RaftStore, index: u64) !?[32]u8 {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.getHashLocked(index);
    }

    fn getHashLocked(self: *RaftStore, index: u64) !?[32]u8 {
        var k: [9]u8 = undefined;
        k[0] = 'h';
        std.mem.writeInt(u64, k[1..9], index, .big);
        const raw = (try self.lsm.get(self.allocator, &k)) orelse return null;
        defer self.allocator.free(raw);
        if (raw.len != 32) return null;
        var out: [32]u8 = undefined;
        @memcpy(&out, raw);
        return out;
    }

    /// Atomically appends log entries and records chained SHA-256 hashes ('h' || BE64(index)).
    pub fn storeLogs(self: *RaftStore, entries: []const LogEntry) !void {
        if (entries.len == 0) return;
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        var muts: std.ArrayList(lsm_mod.Mutation) = .empty;
        defer muts.deinit(self.allocator);
        var bufs: std.ArrayList([]u8) = .empty;
        defer {
            for (bufs.items) |b| self.allocator.free(b);
            bufs.deinit(self.allocator);
        }

        // Seed chained hash from entry[0].index - 1
        var prev_hash: [32]u8 = @splat(0);
        if (entries[0].index > 1) {
            if (try self.getHashLocked(entries[0].index - 1)) |ph| {
                prev_hash = ph;
            }
        }

        for (entries) |e| {
            const lk = try self.allocator.alloc(u8, 9);
            lk[0] = 'z';
            std.mem.writeInt(u64, lk[1..9], e.index, .big);
            try bufs.append(self.allocator, lk);

            const lv = try e.encode(self.allocator);
            try bufs.append(self.allocator, lv);
            try muts.append(self.allocator, .{ .op_type = .value, .key = lk, .value = lv });

            // Compute chained hash
            const h = computeChainedHash(&prev_hash, e);
            prev_hash = h;

            const hk = try self.allocator.alloc(u8, 9);
            hk[0] = 'h';
            std.mem.writeInt(u64, hk[1..9], e.index, .big);
            try bufs.append(self.allocator, hk);

            const hv = try self.allocator.dupe(u8, &h);
            try bufs.append(self.allocator, hv);
            try muts.append(self.allocator, .{ .op_type = .value, .key = hk, .value = hv });
        }

        _ = try self.lsm.writeBatch(muts.items);
    }

    pub fn deleteRange(self: *RaftStore, min_idx: u64, max_idx: u64) !void {
        if (min_idx > max_idx) return;
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        var z_start: [9]u8 = undefined;
        z_start[0] = 'z';
        std.mem.writeInt(u64, z_start[1..9], min_idx, .big);
        var z_end: [9]u8 = undefined;
        z_end[0] = 'z';
        std.mem.writeInt(u64, z_end[1..9], max_idx +| 1, .big);
        _ = try self.lsm.deleteRange(&z_start, &z_end, false);

        var h_start: [9]u8 = undefined;
        h_start[0] = 'h';
        std.mem.writeInt(u64, h_start[1..9], min_idx, .big);
        var h_end: [9]u8 = undefined;
        h_end[0] = 'h';
        std.mem.writeInt(u64, h_end[1..9], max_idx +| 1, .big);
        _ = try self.lsm.deleteRange(&h_start, &h_end, false);
    }

    /// Verifies chained SHA-256 log hashes across [from_idx..=to_idx].
    pub fn verifyHashChain(self: *RaftStore, from_idx: u64, to_idx: u64) !bool {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        var prev_hash: [32]u8 = @splat(0);
        if (from_idx > 1) {
            if (try self.getHashLocked(from_idx - 1)) |ph| {
                prev_hash = ph;
            }
        }
        var idx = from_idx;
        while (idx <= to_idx) : (idx += 1) {
            var entry = (try self.getLogLocked(idx)) orelse return false;
            defer entry.deinit(self.allocator);
            const expected = computeChainedHash(&prev_hash, entry);
            const stored = (try self.getHashLocked(idx)) orelse return false;
            if (!std.mem.eql(u8, &expected, &stored)) return false;
            prev_hash = expected;
        }
        return true;
    }
};

pub fn computeChainedHash(prev_hash: *const [32]u8, entry: LogEntry) [32]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update(prev_hash);
    var hdr: [17]u8 = undefined;
    std.mem.writeInt(u64, hdr[0..8], entry.index, .big);
    std.mem.writeInt(u64, hdr[8..16], entry.term, .big);
    hdr[16] = @intFromEnum(entry.entry_type);
    h.update(&hdr);
    h.update(entry.data);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

fn makeStableKey(allocator: std.mem.Allocator, key: []const u8) ![]u8 {
    const out = try allocator.alloc(u8, 1 + key.len);
    out[0] = 's';
    @memcpy(out[1..], key);
    return out;
}

fn appendLenBytes(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, s: []const u8) !void {
    var lb: [4]u8 = undefined;
    std.mem.writeInt(u32, &lb, @intCast(s.len), .big);
    try buf.appendSlice(allocator, &lb);
    try buf.appendSlice(allocator, s);
}

fn readLenBytes(data: []const u8, pos: *usize) ![]const u8 {
    if (pos.* + 4 > data.len) return error.CorruptConfig;
    const len = std.mem.readInt(u32, data[pos.*..][0..4], .big);
    pos.* += 4;
    if (pos.* + len > data.len) return error.CorruptConfig;
    const slice = data[pos.* .. pos.* + len];
    pos.* += len;
    return slice;
}

test "RaftStore log persistence, chained SHA-256 hash verification, and NodeMeta roundtrip" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const real_len = try tmp.dir.realPath(std.testing.io, &path_buf);
    const log_dir = try std.fmt.allocPrint(gpa, "{s}/raft-log", .{path_buf[0..real_len]});
    defer gpa.free(log_dir);
    const meta_path = try std.fmt.allocPrint(gpa, "{s}/node.json", .{path_buf[0..real_len]});
    defer gpa.free(meta_path);

    const store = try RaftStore.open(gpa, std.testing.io, log_dir, true);
    defer store.close() catch {};

    try store.setUint64("current_term", 3);
    try std.testing.expectEqual(@as(u64, 3), try store.getUint64("current_term"));

    const entries = [_]LogEntry{
        .{ .index = 1, .term = 1, .entry_type = .noop, .data = @constCast("") },
        .{ .index = 2, .term = 1, .entry_type = .command, .data = @constCast("cmd-a") },
        .{ .index = 3, .term = 2, .entry_type = .command, .data = @constCast("cmd-b") },
    };
    try store.storeLogs(&entries);
    try std.testing.expectEqual(@as(u64, 1), try store.firstIndex());
    try std.testing.expectEqual(@as(u64, 3), try store.lastIndex());
    try std.testing.expect(try store.verifyHashChain(1, 3));

    var meta = NodeMeta{
        .node_id = try gpa.dupe(u8, "node-1"),
        .cluster_id = try gpa.dupe(u8, "cluster-xyz"),
        .raft_addr = try gpa.dupe(u8, "127.0.0.1:9001"),
        .control_addr = try gpa.dupe(u8, "127.0.0.1:9101"),
        .durability_mode = .async_mode,
    };
    defer meta.deinit(gpa);
    try meta.writeFile(gpa, std.testing.io, meta_path);

    var loaded = try NodeMeta.readFile(gpa, std.testing.io, meta_path);
    defer loaded.deinit(gpa);
    try std.testing.expectEqualStrings("node-1", loaded.node_id);
    try std.testing.expectEqual(DurabilityMode.async_mode, loaded.durability_mode);
}
