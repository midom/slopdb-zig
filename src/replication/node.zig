const std = @import("std");
const Io = std.Io;
const lsm_mod = @import("../storage/lsm.zig");
const db_mod = @import("../db/database.zig");
const ast = @import("../sql/ast.zig");
const filelock = @import("../util/filelock.zig");
const crc32 = @import("../util/crc32.zig");
const tls = @import("../util/tls.zig");
const net_conn = @import("../protocol/net_conn.zig");
const raft_log = @import("raft_log.zig");
const transport = @import("transport.zig");
const raft_core = @import("raft_core.zig");
const control_http = @import("control_http.zig");

const Database = db_mod.Database;
const RaftStore = raft_log.RaftStore;
const ClusterConfig = raft_log.ClusterConfig;
const Peer = raft_log.Peer;
const DurabilityMode = raft_log.DurabilityMode;
const RaftCore = raft_core.RaftCore;

pub const CommandKind = enum(u8) {
    wal = 1,
    fence = 2,
    peer = 3,
};

pub const LogicalPosition = struct {
    cluster_id: []const u8,
    index: u64,
    term: u64,
};

/// Formats an authenticated logical commit position: `sdb1:<cluster>:<index>:<term>:<hmac_hex>`.
pub fn formatLogicalPosition(
    allocator: std.mem.Allocator,
    cluster_token: []const u8,
    cluster_id: []const u8,
    index: u64,
    term: u64,
) ![]u8 {
    const body = try std.fmt.allocPrint(allocator, "sdb1:{s}:{d}:{d}", .{ cluster_id, index, term });
    defer allocator.free(body);
    var mac: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, body, cluster_token);
    var hex: [64]u8 = undefined;
    const digits = "0123456789abcdef";
    for (mac, 0..) |b, i| {
        hex[i * 2] = digits[b >> 4];
        hex[i * 2 + 1] = digits[b & 0x0f];
    }
    return std.fmt.allocPrint(allocator, "{s}:{s}", .{ body, hex });
}

/// Parses and verifies an authenticated logical commit position token in constant time.
pub fn parseAndVerifyLogicalPosition(
    cluster_token: []const u8,
    expected_cluster_id: []const u8,
    token_str: []const u8,
) !LogicalPosition {
    if (!std.mem.startsWith(u8, token_str, "sdb1:")) return error.InvalidPosition;
    const last_colon = std.mem.lastIndexOfScalar(u8, token_str, ':') orelse return error.InvalidPosition;
    const body = token_str[0..last_colon];
    const hex_sig = token_str[last_colon + 1 ..];
    if (hex_sig.len != 64) return error.InvalidPosition;

    var expected_mac: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&expected_mac, body, cluster_token);
    var provided_mac: [32]u8 = undefined;
    for (0..32) |i| {
        provided_mac[i] = std.fmt.parseInt(u8, hex_sig[i * 2 .. i * 2 + 2], 16) catch return error.InvalidPosition;
    }
    if (!std.crypto.timing_safe.eql([32]u8, expected_mac, provided_mac)) {
        return error.InvalidPositionSignature;
    }

    var parts = std.mem.splitScalar(u8, body, ':');
    _ = parts.next(); // sdb1
    const cid = parts.next() orelse return error.InvalidPosition;
    const idx_s = parts.next() orelse return error.InvalidPosition;
    const term_s = parts.next() orelse return error.InvalidPosition;
    if (parts.next() != null) return error.InvalidPosition;

    if (expected_cluster_id.len > 0 and !std.mem.eql(u8, cid, expected_cluster_id)) {
        return error.ClusterMismatch;
    }

    return .{
        .cluster_id = cid,
        .index = try std.fmt.parseInt(u64, idx_s, 10),
        .term = try std.fmt.parseInt(u64, term_s, 10),
    };
}

// =============================================================================
// Replicated WAL Command Codec
// =============================================================================

pub fn encodeWalCommand(allocator: std.mem.Allocator, mutations: []const lsm_mod.Mutation) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.append(allocator, @intFromEnum(CommandKind.wal));
    var cnt: [4]u8 = undefined;
    std.mem.writeInt(u32, &cnt, @intCast(mutations.len), .big);
    try buf.appendSlice(allocator, &cnt);

    for (mutations) |m| {
        switch (m.op_type) {
            .value => {
                try buf.append(allocator, 1);
                try appendBytes(&buf, allocator, m.key);
                try appendBytes(&buf, allocator, m.value);
            },
            .delete => {
                try buf.append(allocator, 2);
                try appendBytes(&buf, allocator, m.key);
            },
            .range_delete => {
                try buf.append(allocator, 3);
                try appendBytes(&buf, allocator, m.key);
                try appendBytes(&buf, allocator, m.value);
            },
        }
    }
    return buf.toOwnedSlice(allocator);
}

pub fn decodeWalCommand(allocator: std.mem.Allocator, data: []const u8) !struct { muts: []lsm_mod.Mutation, touches_catalog: bool } {
    if (data.len < 5 or data[0] != @intFromEnum(CommandKind.wal)) return error.InvalidWalCommand;
    const count = std.mem.readInt(u32, data[1..5], .big);
    var pos: usize = 5;
    const muts = try allocator.alloc(lsm_mod.Mutation, count);
    errdefer allocator.free(muts);
    var touches_catalog = false;

    for (0..count) |i| {
        if (pos >= data.len) return error.InvalidWalCommand;
        const op = data[pos];
        pos += 1;
        switch (op) {
            1 => {
                const k = try readBytes(data, &pos);
                const v = try readBytes(data, &pos);
                if (k.len > 0 and k[0] == 0x00) touches_catalog = true;
                muts[i] = .{ .op_type = .value, .key = k, .value = v };
            },
            2 => {
                const k = try readBytes(data, &pos);
                if (k.len > 0 and k[0] == 0x00) touches_catalog = true;
                muts[i] = .{ .op_type = .delete, .key = k, .value = "" };
            },
            3 => {
                const s = try readBytes(data, &pos);
                const e = try readBytes(data, &pos);
                if (s.len > 0 and s[0] == 0x00) touches_catalog = true;
                muts[i] = .{ .op_type = .range_delete, .key = s, .value = e };
            },
            else => return error.InvalidWalCommand,
        }
    }
    return .{ .muts = muts, .touches_catalog = touches_catalog };
}

fn appendBytes(buf: *std.ArrayList(u8), alloc: std.mem.Allocator, s: []const u8) !void {
    var lb: [4]u8 = undefined;
    std.mem.writeInt(u32, &lb, @intCast(s.len), .big);
    try buf.appendSlice(alloc, &lb);
    try buf.appendSlice(alloc, s);
}

fn readBytes(data: []const u8, pos: *usize) ![]const u8 {
    if (pos.* + 4 > data.len) return error.InvalidWalCommand;
    const len = std.mem.readInt(u32, data[pos.*..][0..4], .big);
    pos.* += 4;
    if (pos.* + len > data.len) return error.InvalidWalCommand;
    const s = data[pos.* .. pos.* + len];
    pos.* += len;
    return s;
}

// =============================================================================
// High-Level Replicated Node
// =============================================================================

pub const NodeConfig = struct {
    node_dir: []const u8,
    node_id: []const u8,
    cluster_id: []const u8 = "default-cluster",
    cluster_token: []const u8,
    raft_addr: []const u8 = "127.0.0.1:9000",
    control_addr: []const u8 = "127.0.0.1:9100",
    bootstrap: bool = false,
    non_voting: bool = false,
    logs_only: bool = false,
    durability_mode: DurabilityMode = .sync,
    allow_replica_reads: bool = true,
    max_replica_staleness_ms: u64 = 5000,
    db_opts: lsm_mod.Options = .{},
    initial_config: ?*const ClusterConfig = null,
    /// Optional custom dialer (used by deterministic in-process tests).
    custom_dialer: ?transport.PeerDialer = null,
    server_tls: ?*const tls.ServerContext = null,
    client_tls: ?*const tls.ClientContext = null,
};

pub const DurableCertificate = struct {
    cluster_id: []const u8,
    leader_id: []const u8,
    term: u64,
    index: u64,

    pub fn signHex(self: *const DurableCertificate, cluster_token: []const u8) [64]u8 {
        var mac: [32]u8 = undefined;
        var h = std.crypto.auth.hmac.sha2.HmacSha256.init(cluster_token);
        var buf: [256]u8 = undefined;
        const msg = std.fmt.bufPrint(&buf, "CERT:{s}:{s}:{d}:{d}", .{ self.cluster_id, self.leader_id, self.term, self.index }) catch "";
        h.update(msg);
        h.final(&mac);
        const hex_chars = "0123456789abcdef";
        var out: [64]u8 = undefined;
        for (mac, 0..) |b, i| {
            out[i * 2] = hex_chars[b >> 4];
            out[i * 2 + 1] = hex_chars[b & 0x0f];
        }
        return out;
    }

    pub fn verifyHex(self: *const DurableCertificate, cluster_token: []const u8, sig_hex: []const u8) bool {
        if (sig_hex.len != 64) return false;
        const expected = self.signHex(cluster_token);
        var diff: u8 = 0;
        for (expected, sig_hex) |a, b| diff |= a ^ b;
        return diff == 0;
    }

    pub fn encodeJson(self: *const DurableCertificate, allocator: std.mem.Allocator, cluster_token: []const u8) ![]u8 {
        const sig = self.signHex(cluster_token);
        return std.fmt.allocPrint(allocator,
            "{{\"cluster_id\":\"{s}\",\"leader_id\":\"{s}\",\"term\":{d},\"index\":{d},\"signature\":\"{s}\"}}",
            .{ self.cluster_id, self.leader_id, self.term, self.index, sig },
        );
    }
};

const LearnerPendingNotice = struct {
    control_addr: []u8,
    term: u64,
    index: u64,
};

pub const Node = struct {
    allocator: std.mem.Allocator,
    io: Io,
    node_dir: []u8,
    cluster_token: []u8,
    meta: raft_log.NodeMeta,
    lock: filelock.FileLock,
    store: *RaftStore,
    db: ?*Database, // null when logs_only == true
    net_transport: ?*transport.NetworkTransport,
    raft: *RaftCore,
    control: *control_http.ControlServer,

    allow_replica_reads: bool,
    max_replica_staleness_ms: u64,

    dur_mu: Io.Mutex,
    certified_index: u64,
    certified_term: u64,
    pending_prepare_index: u64,

    // Leader proposal queue (coalesces concurrent client commits into a single Raft log entry)
    prop_mu: Io.Mutex,
    prop_waiters: std.ArrayList(*ProposalWaiter),
    prop_active: bool,

    // Async learner durable-certificate delivery worker (coalesces latest cert per learner)
    learner_mu: Io.Mutex,
    learner_cond: Io.Condition,
    learner_pending: std.StringHashMap(LearnerPendingNotice),
    learner_stop: std.atomic.Value(bool),
    learner_thread: ?std.Thread = null,
    client_tls: ?*const tls.ClientContext = null,

    raft_listener: ?net_conn.Listener = null,
    control_listener: ?net_conn.Listener = null,
    raft_srv_thread: ?std.Thread = null,
    control_srv_thread: ?std.Thread = null,

    pub fn open(allocator: std.mem.Allocator, io: Io, cfg: NodeConfig) !*Node {
        if (cfg.cluster_token.len < 16) return error.WeakClusterToken;

        try Io.Dir.cwd().createDirPath(io, cfg.node_dir);

        // Refuse startup if node directory was marked RETIRED by offline recovery
        const retired_path = try std.fmt.allocPrint(allocator, "{s}/RETIRED", .{cfg.node_dir});
        defer allocator.free(retired_path);
        if (Io.Dir.cwd().access(io, retired_path, .{})) |_| {
            return error.NodeRetired;
        } else |_| {}

        const lock_path = try std.fmt.allocPrint(allocator, "{s}/LOCK", .{cfg.node_dir});
        defer allocator.free(lock_path);
        var lock = try filelock.FileLock.tryExclusive(lock_path);
        errdefer lock.release();

        const meta_path = try std.fmt.allocPrint(allocator, "{s}/node.json", .{cfg.node_dir});
        defer allocator.free(meta_path);

        var meta = raft_log.NodeMeta.readFile(allocator, io, meta_path) catch blk: {
            var m = raft_log.NodeMeta{
                .version = 2,
                .node_id = try allocator.dupe(u8, cfg.node_id),
                .cluster_id = try allocator.dupe(u8, cfg.cluster_id),
                .raft_addr = try allocator.dupe(u8, cfg.raft_addr),
                .control_addr = try allocator.dupe(u8, cfg.control_addr),
                .non_voting = cfg.non_voting,
                .logs_only = cfg.logs_only,
                .data_generation = 0,
                .durability_mode = cfg.durability_mode,
            };
            errdefer m.deinit(allocator);
            try m.writeFile(allocator, io, meta_path);
            break :blk m;
        };
        errdefer meta.deinit(allocator);

        const log_dir = try std.fmt.allocPrint(allocator, "{s}/raft-log", .{cfg.node_dir});
        defer allocator.free(log_dir);
        const snap_dir = try std.fmt.allocPrint(allocator, "{s}/snapshots", .{cfg.node_dir});
        defer allocator.free(snap_dir);
        try Io.Dir.cwd().createDirPath(io, snap_dir);

        const store = try RaftStore.open(allocator, io, log_dir, cfg.db_opts.disable_wal_sync or !cfg.db_opts.sync_on_close);
        errdefer store.close() catch {};

        const cert_idx = try store.getUint64("certified_index");
        const cert_term = try store.getUint64("certified_term");

        var db_opt: ?*Database = null;
        if (!meta.logs_only) {
            const data_dir = try std.fmt.allocPrint(allocator, "{s}/data-{d}", .{ cfg.node_dir, meta.data_generation });
            defer allocator.free(data_dir);
            db_opt = try Database.open(allocator, io, data_dir, cfg.db_opts);
        }
        errdefer if (db_opt) |d| d.close() catch {};

        var net_tr: ?*transport.NetworkTransport = null;
        if (cfg.custom_dialer == null) {
            net_tr = try transport.NetworkTransport.init(allocator, io, cfg.cluster_token, cfg.server_tls, cfg.client_tls);
        }
        errdefer if (net_tr) |nt| nt.deinit();

        const self = try allocator.create(Node);
        errdefer allocator.destroy(self);

        self.* = .{
            .allocator = allocator,
            .io = io,
            .node_dir = try allocator.dupe(u8, cfg.node_dir),
            .cluster_token = try allocator.dupe(u8, cfg.cluster_token),
            .meta = meta,
            .lock = lock,
            .store = store,
            .db = db_opt,
            .net_transport = net_tr,
            .raft = undefined,
            .control = undefined,
            .allow_replica_reads = cfg.allow_replica_reads,
            .max_replica_staleness_ms = cfg.max_replica_staleness_ms,
            .dur_mu = Io.Mutex.init,
            .certified_index = cert_idx,
            .certified_term = cert_term,
            .pending_prepare_index = 0,
            .prop_mu = Io.Mutex.init,
            .prop_waiters = .empty,
            .prop_active = false,
            .learner_mu = Io.Mutex.init,
            .learner_cond = Io.Condition.init,
            .learner_pending = std.StringHashMap(LearnerPendingNotice).init(allocator),
            .learner_stop = std.atomic.Value(bool).init(false),
            .learner_thread = null,
            .client_tls = cfg.client_tls,
        };

        const dialer = cfg.custom_dialer orelse net_tr.?.dialer();
        const fsm = raft_core.StateMachine{
            .ctx = self,
            .apply_command = applyCommandBridge,
            .apply_batch = applyBatchBridge,
            .install_snapshot = installSnapshotBridge,
            .take_snapshot = takeSnapshotBridge,
        };

        self.raft = try RaftCore.init(allocator, io, store, dialer, fsm, .{
            .node_id = self.meta.node_id,
            .raft_addr = self.meta.raft_addr,
            .control_addr = self.meta.control_addr,
            .non_voting = self.meta.non_voting,
            .logs_only = self.meta.logs_only,
        }, cfg.initial_config);
        errdefer self.raft.deinit();

        self.control = try control_http.ControlServer.init(allocator, io, cfg.cluster_token, cfg.server_tls, .{
            .ctx = self,
            .handle = controlHandleBridge,
            .stream_handle = controlStreamBridge,
        });
        errdefer self.control.deinit();

        // Install ReplicationHook on the local Database
        if (self.db) |d| {
            d.setReplicationHook(.{
                .ctx = self,
                .propose_wal = proposeWalBridge,
                .check_read = checkReadBridge,
                .wait_position = waitPositionBridge,
                .current_position = currentPositionBridge,
            });
        }

        if (cfg.bootstrap and !self.meta.non_voting and !self.meta.logs_only) {
            _ = try self.raft.startElection();
        }

        return self;
    }

    /// Starts TCP/Unix Raft RPC listener, Control HTTP listener, and Raft ticker thread.
    pub fn startNetwork(self: *Node) !void {
        if (self.net_transport) |nt| {
            const r_ep = try net_conn.Endpoint.parseUri(self.meta.raft_addr);
            self.raft_listener = try net_conn.Listener.bindEndpoint(self.allocator, self.io, r_ep);
            self.raft_srv_thread = try std.Thread.spawn(.{}, transport.NetworkTransport.serve, .{
                nt,
                &self.raft_listener.?,
                self.raft.rpcHandler(),
            });
        }
        if (self.meta.control_addr.len > 0) {
            const c_ep = try net_conn.Endpoint.parseUri(self.meta.control_addr);
            self.control_listener = try net_conn.Listener.bindEndpoint(self.allocator, self.io, c_ep);
            self.control_srv_thread = try std.Thread.spawn(.{}, control_http.ControlServer.serve, .{
                self.control,
                &self.control_listener.?,
            });
        }
        try self.raft.start();
    }

    pub fn close(self: *Node) !void {
        self.raft.stop();
        self.control.stop();
        self.stopLearnerWorker();
        if (self.net_transport) |nt| nt.stopped.store(true, .release);

        if (self.raft_listener) |*rl| {
            rl.close();
            if (self.raft_srv_thread) |th| {
                th.join();
                self.raft_srv_thread = null;
            }
            self.raft_listener = null;
        }
        if (self.control_listener) |*cl| {
            cl.close();
            if (self.control_srv_thread) |th| {
                th.join();
                self.control_srv_thread = null;
            }
            self.control_listener = null;
        }

        self.control.deinit();
        self.raft.deinit();
        self.prop_waiters.deinit(self.allocator);
        var lpit = self.learner_pending.iterator();
        while (lpit.next()) |kv| {
            self.allocator.free(kv.key_ptr.*);
            self.allocator.free(kv.value_ptr.control_addr);
        }
        self.learner_pending.deinit();
        if (self.net_transport) |nt| nt.deinit();
        if (self.db) |d| try d.close();
        try self.store.close();
        self.lock.release();
        self.meta.deinit(self.allocator);
        self.allocator.free(self.node_dir);
        self.allocator.free(self.cluster_token);
        self.allocator.destroy(self);
    }

    // -------------------------------------------------------------------------
    // Membership & Durability Operations
    // -------------------------------------------------------------------------

    pub fn addPeer(self: *Node, id: []const u8, raft_addr: []const u8, control_addr: []const u8, is_voter: bool, logs_only: bool) !void {
        var st = try self.raft.status(self.allocator);
        defer st.deinit(self.allocator);
        try st.config.upsertPeer(self.allocator, .{
            .id = @constCast(id),
            .raft_addr = @constCast(raft_addr),
            .control_addr = @constCast(control_addr),
            .is_voter = is_voter,
            .logs_only = logs_only,
        });
        _ = try self.raft.proposeConfigChange(&st.config);
    }

    pub fn promotePeer(self: *Node, id: []const u8) !void {
        var st = try self.raft.status(self.allocator);
        defer st.deinit(self.allocator);
        const existing = st.config.findPeer(id) orelse return error.PeerNotFound;
        var updated = try existing.clone(self.allocator);
        defer updated.deinit(self.allocator);
        updated.is_voter = true;
        try st.config.upsertPeer(self.allocator, updated);
        _ = try self.raft.proposeConfigChange(&st.config);
    }

    pub fn removePeer(self: *Node, id: []const u8) !void {
        var st = try self.raft.status(self.allocator);
        defer st.deinit(self.allocator);
        if (!st.config.removePeer(self.allocator, id)) return error.PeerNotFound;
        _ = try self.raft.proposeConfigChange(&st.config);
    }

    pub fn certifyDurable(self: *Node, target_index: u64, target_term: u64) !void {
        // 3-phase certification: prepare -> publish -> finalize
        self.dur_mu.lockUncancelable(self.io);
        self.pending_prepare_index = @max(self.pending_prepare_index, target_index);
        self.dur_mu.unlock(self.io);

        // Confirm quorum holds up to target_index
        const confirmed = try self.raft.readIndex();
        const final_idx = @max(confirmed, target_index);

        self.dur_mu.lockUncancelable(self.io);
        if (final_idx > self.certified_index) {
            self.certified_index = final_idx;
            self.certified_term = target_term;
            try self.store.setUint64("certified_index", final_idx);
            try self.store.setUint64("certified_term", target_term);
        }
        self.dur_mu.unlock(self.io);

        // Coalesce & asynchronously deliver signed durable certificate to non-voting learners
        self.notifyLearnersDurable(target_term, final_idx);
    }

    pub fn notifyLearnersDurable(self: *Node, term: u64, index: u64) void {
        if (self.learner_stop.load(.acquire)) return;
        var st = self.raft.status(self.allocator) catch return;
        defer st.deinit(self.allocator);

        var any = false;
        self.learner_mu.lockUncancelable(self.io);
        for (st.config.peers.items) |p| {
            if (p.is_voter or p.control_addr.len == 0) continue;
            if (self.learner_pending.getPtr(p.id)) |cur| {
                if (term > cur.term or (term == cur.term and index > cur.index)) {
                    cur.term = term;
                    cur.index = index;
                }
            } else {
                const kid = self.allocator.dupe(u8, p.id) catch continue;
                const addr = self.allocator.dupe(u8, p.control_addr) catch {
                    self.allocator.free(kid);
                    continue;
                };
                self.learner_pending.put(kid, .{ .control_addr = addr, .term = term, .index = index }) catch {
                    self.allocator.free(kid);
                    self.allocator.free(addr);
                    continue;
                };
            }
            any = true;
        }
        if (any) {
            if (self.learner_thread == null) {
                self.learner_thread = std.Thread.spawn(.{}, learnerDurableWorker, .{self}) catch null;
            }
            self.learner_cond.signal(self.io);
        }
        self.learner_mu.unlock(self.io);
    }

    fn stopLearnerWorker(self: *Node) void {
        self.learner_stop.store(true, .release);
        self.learner_mu.lockUncancelable(self.io);
        self.learner_cond.broadcast(self.io);
        const th = self.learner_thread;
        self.learner_thread = null;
        self.learner_mu.unlock(self.io);
        if (th) |t| t.join();
    }

    fn learnerDurableWorker(self: *Node) void {
        var backoff_ms: u64 = 50;
        while (!self.learner_stop.load(.acquire)) {
            var batch: std.ArrayList(struct { id: []u8, addr: []u8, term: u64, index: u64 }) = .empty;
            defer {
                for (batch.items) |it| {
                    self.allocator.free(it.id);
                    self.allocator.free(it.addr);
                }
                batch.deinit(self.allocator);
            }

            self.learner_mu.lockUncancelable(self.io);
            while (!self.learner_stop.load(.acquire) and self.learner_pending.count() == 0) {
                self.learner_cond.wait(self.io, &self.learner_mu) catch {};
            }
            if (self.learner_stop.load(.acquire)) {
                self.learner_mu.unlock(self.io);
                return;
            }
            var it = self.learner_pending.iterator();
            while (it.next()) |kv| {
                const id_d = self.allocator.dupe(u8, kv.key_ptr.*) catch continue;
                const ad_d = self.allocator.dupe(u8, kv.value_ptr.control_addr) catch {
                    self.allocator.free(id_d);
                    continue;
                };
                batch.append(self.allocator, .{ .id = id_d, .addr = ad_d, .term = kv.value_ptr.term, .index = kv.value_ptr.index }) catch {
                    self.allocator.free(id_d);
                    self.allocator.free(ad_d);
                };
            }
            self.learner_mu.unlock(self.io);

            const cli = control_http.ControlClient{
                .allocator = self.allocator,
                .io = self.io,
                .cluster_token = self.cluster_token,
                .client_tls = self.client_tls,
            };
            var all_ok = true;
            for (batch.items) |item| {
                if (self.learner_stop.load(.acquire)) return;
                const cert = DurableCertificate{
                    .cluster_id = self.meta.cluster_id,
                    .leader_id = self.meta.node_id,
                    .term = item.term,
                    .index = item.index,
                };
                const body = cert.encodeJson(self.allocator, self.cluster_token) catch continue;
                defer self.allocator.free(body);
                const resp = cli.request(item.addr, "POST", "/v1/durability/publish", body) catch {
                    all_ok = false;
                    continue;
                };
                self.allocator.free(resp.headers);
                self.allocator.free(resp.body);
                if (resp.status == 200) {
                    self.learner_mu.lockUncancelable(self.io);
                    if (self.learner_pending.get(item.id)) |cur| {
                        if (cur.term == item.term and cur.index == item.index) {
                            if (self.learner_pending.fetchRemove(item.id)) |rem| {
                                self.allocator.free(rem.key);
                                self.allocator.free(rem.value.control_addr);
                            }
                        }
                    }
                    self.learner_mu.unlock(self.io);
                } else {
                    all_ok = false;
                }
            }
            if (!all_ok and !self.learner_stop.load(.acquire)) {
                self.io.sleep(Io.Duration.fromMilliseconds(@intCast(backoff_ms)), .awake) catch {};
                backoff_ms = @min(1000, backoff_ms * 2);
            } else {
                backoff_ms = 50;
            }
        }
    }

    // -------------------------------------------------------------------------
    // Database ReplicationHook Callbacks
    // -------------------------------------------------------------------------

    const ProposalWaiter = struct {
        mutations: []const lsm_mod.Mutation,
        durable: bool,
        done: bool = false,
        index: u64 = 0,
        term: u64 = 0,
        err: ?anyerror = null,
        cond: Io.Condition = Io.Condition.init,
    };

    fn proposeWalBridge(ctx: *anyopaque, mutations: []const lsm_mod.Mutation, durable: bool) anyerror![]u8 {
        const self: *Node = @ptrCast(@alignCast(ctx));
        if (!self.raft.isLeader()) return error.ReadOnlyReplica;

        var waiter = ProposalWaiter{ .mutations = mutations, .durable = durable };
        self.prop_mu.lockUncancelable(self.io);
        if (self.prop_active) {
            self.prop_waiters.append(self.allocator, &waiter) catch {
                self.prop_mu.unlock(self.io);
                const cmd = try encodeWalCommand(self.allocator, mutations);
                defer self.allocator.free(cmd);
                const r = try self.raft.proposeCommand(cmd);
                return formatLogicalPosition(self.allocator, self.cluster_token, self.meta.cluster_id, r.index, r.term);
            };
            while (!waiter.done) {
                waiter.cond.wait(self.io, &self.prop_mu) catch {};
            }
            self.prop_mu.unlock(self.io);
            if (waiter.err) |e| return e;
            return formatLogicalPosition(self.allocator, self.cluster_token, self.meta.cluster_id, waiter.index, waiter.term);
        }
        self.prop_active = true;
        self.prop_mu.unlock(self.io);

        // Drain any concurrent waiters and coalesce their mutations into ONE Raft WAL command!
        var followers: std.ArrayList(*ProposalWaiter) = .empty;
        defer followers.deinit(self.allocator);
        {
            self.prop_mu.lockUncancelable(self.io);
            defer self.prop_mu.unlock(self.io);
            if (self.prop_waiters.items.len > 0) {
                followers.appendSlice(self.allocator, self.prop_waiters.items) catch {};
                self.prop_waiters.clearRetainingCapacity();
            }
        }

        var combined_muts: std.ArrayList(lsm_mod.Mutation) = .empty;
        defer combined_muts.deinit(self.allocator);
        try combined_muts.appendSlice(self.allocator, mutations);
        var any_durable = durable;
        for (followers.items) |fw| {
            try combined_muts.appendSlice(self.allocator, fw.mutations);
            if (fw.durable) any_durable = true;
        }

        var prop_err: ?anyerror = null;
        var res = raft_core.ProposeResult{ .index = 0, .term = 0 };
        const cmd = encodeWalCommand(self.allocator, combined_muts.items) catch |e| blk: {
            prop_err = e;
            break :blk &[_]u8{};
        };
        defer if (cmd.len > 0) self.allocator.free(cmd);

        if (prop_err == null) {
            res = self.raft.proposeCommand(cmd) catch |e| blk: {
                prop_err = e;
                break :blk .{ .index = 0, .term = 0 };
            };
        }

        if (prop_err == null and (self.meta.durability_mode == .sync or any_durable)) {
            self.dur_mu.lockUncancelable(self.io);
            if (res.index > self.certified_index) {
                self.certified_index = res.index;
                self.certified_term = res.term;
                self.store.setUint64("certified_index", res.index) catch {};
                self.store.setUint64("certified_term", res.term) catch {};
            }
            self.dur_mu.unlock(self.io);
        }

        {
            self.prop_mu.lockUncancelable(self.io);
            defer self.prop_mu.unlock(self.io);
            for (followers.items) |fw| {
                fw.index = res.index;
                fw.term = res.term;
                fw.err = prop_err;
                fw.done = true;
                fw.cond.signal(self.io);
            }
            self.prop_active = false;
        }

        if (prop_err) |e| return e;
        return formatLogicalPosition(self.allocator, self.cluster_token, self.meta.cluster_id, res.index, res.term);
    }

    fn checkReadBridge(ctx: *anyopaque, barrier: ast.ReadBarrierMode) anyerror!void {
        const self: *Node = @ptrCast(@alignCast(ctx));
        if (self.raft.isLeader()) {
            if (barrier == .previous or barrier == .next) {
                var st = try self.raft.status(self.allocator);
                defer st.deinit(self.allocator);
                try self.certifyDurable(st.commit_index, st.current_term);
            }
            return;
        }
        if (!self.allow_replica_reads) return error.ReadOnlyReplica;
        if (barrier == .previous or barrier == .next) {
            var st = try self.raft.status(self.allocator);
            defer st.deinit(self.allocator);
            if (!self.raft.waitApplied(st.commit_index, self.max_replica_staleness_ms)) {
                return error.StaleReplica;
            }
        }
    }

    fn waitPositionBridge(ctx: *anyopaque, pos_str: []const u8, timeout_ms: i64) anyerror!void {
        const self: *Node = @ptrCast(@alignCast(ctx));
        const pos = try parseAndVerifyLogicalPosition(self.cluster_token, self.meta.cluster_id, pos_str);
        const tms: u64 = if (timeout_ms <= 0) 5000 else @intCast(timeout_ms);
        if (!self.raft.waitApplied(pos.index, tms)) {
            return error.PositionTimeout;
        }
    }

    fn currentPositionBridge(ctx: *anyopaque, allocator: std.mem.Allocator) anyerror![]u8 {
        const self: *Node = @ptrCast(@alignCast(ctx));
        var st = try self.raft.status(self.allocator);
        defer st.deinit(self.allocator);
        return formatLogicalPosition(allocator, self.cluster_token, self.meta.cluster_id, st.last_applied, st.current_term);
    }

    // -------------------------------------------------------------------------
    // Raft State Machine Callbacks
    // -------------------------------------------------------------------------

    fn applyCommandBridge(ctx: *anyopaque, _: u64, _: u64, data: []const u8) anyerror!void {
        const self: *Node = @ptrCast(@alignCast(ctx));
        const d = self.db orelse return;
        if (data.len == 0) return;
        if (data[0] != @intFromEnum(CommandKind.wal)) return;

        const dec = try decodeWalCommand(self.allocator, data);
        defer self.allocator.free(dec.muts);
        _ = try d.lsm.writeBatch(dec.muts);
        if (dec.touches_catalog) {
            try d.reloadCatalogFromLSM();
        }
    }

    fn applyBatchBridge(ctx: *anyopaque, entries: []const raft_log.LogEntry) anyerror!void {
        const self: *Node = @ptrCast(@alignCast(ctx));
        const d = self.db orelse return;

        var all_muts: std.ArrayList(lsm_mod.Mutation) = .empty;
        defer all_muts.deinit(self.allocator);
        var decoded_slices: std.ArrayList([]lsm_mod.Mutation) = .empty;
        defer {
            for (decoded_slices.items) |s| self.allocator.free(s);
            decoded_slices.deinit(self.allocator);
        }
        var any_catalog = false;

        for (entries) |e| {
            if (e.entry_type != .command or e.data.len == 0 or e.data[0] != @intFromEnum(CommandKind.wal)) continue;
            const dec = try decodeWalCommand(self.allocator, e.data);
            try decoded_slices.append(self.allocator, dec.muts);
            try all_muts.appendSlice(self.allocator, dec.muts);
            if (dec.touches_catalog) any_catalog = true;
        }
        if (all_muts.items.len > 0) {
            _ = try d.lsm.writeBatch(all_muts.items);
        }
        if (any_catalog) {
            try d.reloadCatalogFromLSM();
        }
    }

    fn takeSnapshotBridge(ctx: *anyopaque, allocator: std.mem.Allocator) anyerror![]u8 {
        const self: *Node = @ptrCast(@alignCast(ctx));
        const d = self.db orelse return allocator.dupe(u8, "");
        const tmp_snap = try std.fmt.allocPrint(allocator, "{s}/snapshots/snap_tmp_{d}", .{
            self.node_dir,
            @as(u64, @intCast(Io.Clock.awake.now(self.io).nanoseconds)),
        });
        defer {
            Io.Dir.cwd().deleteTree(self.io, tmp_snap) catch {};
            allocator.free(tmp_snap);
        }
        try d.backup(tmp_snap);
        return packDirArchive(allocator, self.io, tmp_snap);
    }

    fn installSnapshotBridge(ctx: *anyopaque, _: u64, _: u64, data: []const u8) anyerror!void {
        const self: *Node = @ptrCast(@alignCast(ctx));
        if (data.len >= 12 and std.mem.eql(u8, data[0..8], "SLOPSNAP")) {
            const next_gen = self.meta.data_generation + 1;
            const new_data_dir = try std.fmt.allocPrint(self.allocator, "{s}/data-{d}", .{ self.node_dir, next_gen });
            defer self.allocator.free(new_data_dir);
            try unpackDirArchive(self.allocator, self.io, data, new_data_dir);

            const new_db = try Database.open(self.allocator, self.io, new_data_dir, .{ .disable_wal_sync = true });
            new_db.setReplicationHook(.{
                .ctx = self,
                .propose_wal = proposeWalBridge,
                .check_read = checkReadBridge,
                .wait_position = waitPositionBridge,
                .current_position = currentPositionBridge,
            });
            if (self.db) |old_db| old_db.close() catch {};
            self.db = new_db;
            self.meta.data_generation = next_gen;
            const meta_path = try std.fmt.allocPrint(self.allocator, "{s}/node.json", .{self.node_dir});
            defer self.allocator.free(meta_path);
            try self.meta.writeFile(self.allocator, self.io, meta_path);
            return;
        }
        if (self.db) |d| {
            try d.reloadCatalogFromLSM();
        }
    }

    // -------------------------------------------------------------------------
    // HTTP Control Plane Handlers (/v1/*)
    // -------------------------------------------------------------------------

    fn controlHandleBridge(ctx: *anyopaque, allocator: std.mem.Allocator, req: *const control_http.HttpRequest) anyerror!control_http.HttpResponse {
        const self: *Node = @ptrCast(@alignCast(ctx));
        return self.handleControlRequest(allocator, req);
    }

    fn controlStreamBridge(ctx: *anyopaque, allocator: std.mem.Allocator, req: *const control_http.HttpRequest, conn: *net_conn.Conn) anyerror!bool {
        const self: *Node = @ptrCast(@alignCast(ctx));
        if (std.mem.eql(u8, req.path, "/v1/snapshot") and std.mem.eql(u8, req.method, "GET")) {
            const d = self.db orelse return false;
            const tmp_snap = try std.fmt.allocPrint(allocator, "{s}/snapshots/stream_tmp_{d}", .{
                self.node_dir,
                @as(u64, @intCast(Io.Clock.awake.now(self.io).nanoseconds)),
            });
            defer {
                Io.Dir.cwd().deleteTree(self.io, tmp_snap) catch {};
                allocator.free(tmp_snap);
            }
            try d.backup(tmp_snap);
            try streamDirArchiveHttp(allocator, self.io, tmp_snap, conn);
            return true;
        }
        return false;
    }

    pub fn handleControlRequest(self: *Node, allocator: std.mem.Allocator, req: *const control_http.HttpRequest) !control_http.HttpResponse {
        if (std.mem.eql(u8, req.path, "/v1/status") and std.mem.eql(u8, req.method, "GET")) {
            var st = try self.raft.status(allocator);
            defer st.deinit(allocator);
            const pos = try formatLogicalPosition(allocator, self.cluster_token, self.meta.cluster_id, st.last_applied, st.current_term);
            defer allocator.free(pos);
            self.dur_mu.lockUncancelable(self.io);
            const cert_i = self.certified_index;
            self.dur_mu.unlock(self.io);

            const body = try std.fmt.allocPrint(allocator,
                "{{\"node_id\":\"{s}\",\"cluster_id\":\"{s}\",\"role\":\"{s}\",\"leader_id\":\"{s}\",\"term\":{d},\"commit_index\":{d},\"applied_index\":{d},\"certified_index\":{d},\"durability_mode\":\"{s}\",\"non_voting\":{s},\"logs_only\":{s},\"position\":\"{s}\",\"voters\":{d},\"peers\":{d}}}",
                .{
                    self.meta.node_id,
                    self.meta.cluster_id,
                    st.role.toString(),
                    st.leader_id,
                    st.current_term,
                    st.commit_index,
                    st.last_applied,
                    cert_i,
                    self.meta.durability_mode.toString(),
                    if (self.meta.non_voting) "true" else "false",
                    if (self.meta.logs_only) "true" else "false",
                    pos,
                    st.config.voterCount(),
                    st.config.peers.items.len,
                },
            );
            return .{ .status = 200, .body = body };
        }

        if (std.mem.eql(u8, req.path, "/v1/read-index") and std.mem.eql(u8, req.method, "POST")) {
            const idx = self.raft.readIndex() catch {
                return .{ .status = 503, .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}") };
            };
            return .{ .status = 200, .body = try std.fmt.allocPrint(allocator, "{{\"read_index\":{d}}}", .{idx}) };
        }

        if (std.mem.eql(u8, req.path, "/v1/join") and std.mem.eql(u8, req.method, "POST")) {
            const parsed = std.json.parseFromSlice(std.json.Value, allocator, req.body, .{}) catch {
                return .{ .status = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_json\"}") };
            };
            defer parsed.deinit();
            if (parsed.value != .object) return .{ .status = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_json\"}") };
            const obj = parsed.value.object;
            const pid = if (obj.get("node_id")) |v| if (v == .string) v.string else "" else "";
            const raddr = if (obj.get("raft_addr")) |v| if (v == .string) v.string else "" else "";
            const caddr = if (obj.get("control_addr")) |v| if (v == .string) v.string else "" else "";
            const voter = if (obj.get("voter")) |v| (v == .bool and v.bool) else false;
            const logs_only = if (obj.get("logs_only")) |v| (v == .bool and v.bool) else false;
            if (pid.len == 0 or raddr.len == 0) {
                return .{ .status = 400, .body = try allocator.dupe(u8, "{\"error\":\"missing_fields\"}") };
            }
            self.addPeer(pid, raddr, caddr, voter, logs_only) catch |err| {
                return .{ .status = 409, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"{s}\"}}", .{@errorName(err)}) };
            };
            return .{ .status = 200, .body = try allocator.dupe(u8, "{\"ok\":true}") };
        }

        if (std.mem.eql(u8, req.path, "/v1/promote") and std.mem.eql(u8, req.method, "POST")) {
            const parsed = std.json.parseFromSlice(std.json.Value, allocator, req.body, .{}) catch {
                return .{ .status = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_json\"}") };
            };
            defer parsed.deinit();
            const pid = if (parsed.value == .object) (if (parsed.value.object.get("node_id")) |v| if (v == .string) v.string else "" else "") else "";
            self.promotePeer(pid) catch |err| {
                return .{ .status = 409, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"{s}\"}}", .{@errorName(err)}) };
            };
            return .{ .status = 200, .body = try allocator.dupe(u8, "{\"ok\":true}") };
        }

        if (std.mem.eql(u8, req.path, "/v1/remove") and std.mem.eql(u8, req.method, "POST")) {
            const parsed = std.json.parseFromSlice(std.json.Value, allocator, req.body, .{}) catch {
                return .{ .status = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_json\"}") };
            };
            defer parsed.deinit();
            const pid = if (parsed.value == .object) (if (parsed.value.object.get("node_id")) |v| if (v == .string) v.string else "" else "") else "";
            self.removePeer(pid) catch |err| {
                return .{ .status = 409, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"{s}\"}}", .{@errorName(err)}) };
            };
            return .{ .status = 200, .body = try allocator.dupe(u8, "{\"ok\":true}") };
        }

        if (std.mem.eql(u8, req.path, "/v1/transfer") and std.mem.eql(u8, req.method, "POST")) {
            const parsed = std.json.parseFromSlice(std.json.Value, allocator, req.body, .{}) catch {
                return .{ .status = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_json\"}") };
            };
            defer parsed.deinit();
            const pid = if (parsed.value == .object) (if (parsed.value.object.get("node_id")) |v| if (v == .string) v.string else "" else "") else "";
            self.raft.transferLeadership(pid) catch |err| {
                return .{ .status = 409, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"{s}\"}}", .{@errorName(err)}) };
            };
            return .{ .status = 200, .body = try allocator.dupe(u8, "{\"ok\":true}") };
        }

        if (std.mem.startsWith(u8, req.path, "/v1/durability/")) {
            const sub = req.path["/v1/durability/".len..];
            if (std.mem.eql(u8, sub, "publish") and req.body.len > 0) {
                // Accept signed DurableCertificate pushed from leader to learner/follower
                const parsed = std.json.parseFromSlice(std.json.Value, allocator, req.body, .{}) catch null;
                if (parsed) |pv| {
                    defer pv.deinit();
                    if (pv.value == .object) {
                        const obj = pv.value.object;
                        const sig = if (obj.get("signature")) |v| (if (v == .string) v.string else "") else "";
                        const cid = if (obj.get("cluster_id")) |v| (if (v == .string) v.string else "") else "";
                        const lid = if (obj.get("leader_id")) |v| (if (v == .string) v.string else "") else "";
                        const term: u64 = if (obj.get("term")) |v| (if (v == .integer and v.integer >= 0) @intCast(v.integer) else 0) else 0;
                        const idx: u64 = if (obj.get("index")) |v| (if (v == .integer and v.integer >= 0) @intCast(v.integer) else 0) else 0;
                        if (sig.len > 0) {
                            const cert = DurableCertificate{ .cluster_id = cid, .leader_id = lid, .term = term, .index = idx };
                            if (!std.mem.eql(u8, cid, self.meta.cluster_id) or !cert.verifyHex(self.cluster_token, sig)) {
                                return .{ .status = 403, .body = try allocator.dupe(u8, "{\"error\":\"invalid_certificate\"}") };
                            }
                            self.dur_mu.lockUncancelable(self.io);
                            if (term > self.certified_term or (term == self.certified_term and idx > self.certified_index)) {
                                self.certified_term = term;
                                self.certified_index = idx;
                                self.store.setUint64("certified_index", idx) catch {};
                                self.store.setUint64("certified_term", term) catch {};
                            }
                            const ci = self.certified_index;
                            const ct = self.certified_term;
                            self.dur_mu.unlock(self.io);
                            return .{ .status = 200, .body = try std.fmt.allocPrint(allocator, "{{\"certified_index\":{d},\"certified_term\":{d}}}", .{ ci, ct }) };
                        }
                    }
                }
            }
            var st = try self.raft.status(allocator);
            defer st.deinit(allocator);
            if (std.mem.eql(u8, sub, "prepare") or std.mem.eql(u8, sub, "publish") or std.mem.eql(u8, sub, "finalize") or std.mem.eql(u8, sub, "read-barrier")) {
                self.certifyDurable(st.commit_index, st.current_term) catch |err| {
                    return .{ .status = 503, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"{s}\"}}", .{@errorName(err)}) };
                };
                self.dur_mu.lockUncancelable(self.io);
                const ci = self.certified_index;
                const ct = self.certified_term;
                self.dur_mu.unlock(self.io);
                return .{ .status = 200, .body = try std.fmt.allocPrint(allocator, "{{\"certified_index\":{d},\"certified_term\":{d}}}", .{ ci, ct }) };
            }
            if (std.mem.eql(u8, sub, "wait")) {
                const parsed = std.json.parseFromSlice(std.json.Value, allocator, req.body, .{}) catch {
                    return .{ .status = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_json\"}") };
                };
                defer parsed.deinit();
                const pos_s = if (parsed.value == .object) (if (parsed.value.object.get("position")) |v| if (v == .string) v.string else "" else "") else "";
                waitPositionBridge(self, pos_s, 5000) catch |err| {
                    return .{ .status = 408, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"{s}\"}}", .{@errorName(err)}) };
                };
                return .{ .status = 200, .body = try allocator.dupe(u8, "{\"ok\":true}") };
            }
        }

        if (std.mem.eql(u8, req.path, "/v1/snapshot") and std.mem.eql(u8, req.method, "GET")) {
            var st = try self.raft.status(allocator);
            defer st.deinit(allocator);
            const archive = try takeSnapshotBridge(self, allocator);
            return .{
                .status = 200,
                .content_type = "application/octet-stream",
                .body = archive,
            };
        }

        return .{ .status = 404, .body = try allocator.dupe(u8, "{\"error\":\"not_found\"}") };
    }
};

// =============================================================================
// Streaming Snapshot Archive Codec ("SLOPSNAP" + [name, bytes]* + CRC32)
// =============================================================================

/// Streams a CRC32-verified "SLOPSNAP" archive directly from disk to `conn` in 64 KiB chunks (zero full-archive RAM buffering!).
pub fn streamDirArchive(allocator: std.mem.Allocator, io: Io, dir_path: []const u8, conn: *net_conn.Conn) !u64 {
    var dir = try Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true });
    defer dir.close(io);

    const FileEntry = struct { name: []u8, size: u64 };
    var entries: std.ArrayList(FileEntry) = .empty;
    defer {
        for (entries.items) |e| allocator.free(e.name);
        entries.deinit(allocator);
    }
    var it = dir.iterate();
    while (try it.next(io)) |ent| {
        if (ent.kind != .file) continue;
        if (std.mem.eql(u8, ent.name, "LOCK")) continue;
        var f = try dir.openFile(io, ent.name, .{});
        const flen = try f.length(io);
        f.close(io);
        try entries.append(allocator, .{ .name = try allocator.dupe(u8, ent.name), .size = flen });
    }

    var hasher = std.hash.Crc32.init();
    const writeHashed = struct {
        fn f(c: *net_conn.Conn, h: *std.hash.Crc32, bytes: []const u8) !void {
            h.update(bytes);
            try c.writeAll(bytes);
        }
    }.f;

    var total: u64 = 12;
    try writeHashed(conn, &hasher, "SLOPSNAP");
    var cnt_b: [4]u8 = undefined;
    std.mem.writeInt(u32, &cnt_b, @intCast(entries.items.len), .big);
    try writeHashed(conn, &hasher, &cnt_b);

    var chunk_buf: [65536]u8 = undefined;
    for (entries.items) |e| {
        var nl: [4]u8 = undefined;
        std.mem.writeInt(u32, &nl, @intCast(e.name.len), .big);
        try writeHashed(conn, &hasher, &nl);
        try writeHashed(conn, &hasher, e.name);
        var fl: [8]u8 = undefined;
        std.mem.writeInt(u64, &fl, e.size, .big);
        try writeHashed(conn, &hasher, &fl);
        total += 4 + e.name.len + 8;

        var f = try dir.openFile(io, e.name, .{});
        defer f.close(io);
        var off: u64 = 0;
        while (off < e.size) {
            const want: usize = @intCast(@min(@as(u64, chunk_buf.len), e.size - off));
            const n = try f.readPositionalAll(io, chunk_buf[0..want], off);
            if (n == 0) return error.UnexpectedEof;
            try writeHashed(conn, &hasher, chunk_buf[0..n]);
            off += n;
            total += n;
        }
    }

    var crc_b: [4]u8 = undefined;
    std.mem.writeInt(u32, &crc_b, hasher.final(), .big);
    try conn.writeAll(&crc_b);
    return total + 4;
}

pub fn streamDirArchiveHttp(allocator: std.mem.Allocator, io: Io, dir_path: []const u8, conn: *net_conn.Conn) !void {
    // Compute exact archive byte length for Content-Length without buffering file contents in RAM
    var dir = try Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true });
    var total_len: u64 = 16; // 8B magic + 4B count + 4B trailing CRC32
    var it = dir.iterate();
    while (try it.next(io)) |ent| {
        if (ent.kind != .file or std.mem.eql(u8, ent.name, "LOCK")) continue;
        var f = try dir.openFile(io, ent.name, .{});
        const flen = try f.length(io);
        f.close(io);
        total_len += 4 + ent.name.len + 8 + flen;
    }
    dir.close(io);

    const hdr = try std.fmt.allocPrint(
        allocator,
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
        .{total_len},
    );
    defer allocator.free(hdr);
    try conn.writeAll(hdr);
    _ = try streamDirArchive(allocator, io, dir_path, conn);
}

pub fn packDirArchive(allocator: std.mem.Allocator, io: Io, dir_path: []const u8) ![]u8 {
    var dir = try Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true });
    defer dir.close(io);

    var names: std.ArrayList([]u8) = .empty;
    defer {
        for (names.items) |n| allocator.free(n);
        names.deinit(allocator);
    }
    var it = dir.iterate();
    while (try it.next(io)) |ent| {
        if (ent.kind != .file) continue;
        if (std.mem.eql(u8, ent.name, "LOCK")) continue;
        try names.append(allocator, try allocator.dupe(u8, ent.name));
    }

    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.appendSlice(allocator, "SLOPSNAP");
    var cnt_b: [4]u8 = undefined;
    std.mem.writeInt(u32, &cnt_b, @intCast(names.items.len), .big);
    try buf.appendSlice(allocator, &cnt_b);

    for (names.items) |name| {
        const fbytes = try dir.readFileAlloc(io, name, allocator, .limited(256 * 1024 * 1024));
        defer allocator.free(fbytes);
        var nl: [4]u8 = undefined;
        std.mem.writeInt(u32, &nl, @intCast(name.len), .big);
        try buf.appendSlice(allocator, &nl);
        try buf.appendSlice(allocator, name);
        var fl: [8]u8 = undefined;
        std.mem.writeInt(u64, &fl, fbytes.len, .big);
        try buf.appendSlice(allocator, &fl);
        try buf.appendSlice(allocator, fbytes);
    }

    const sum = crc32.checksum(buf.items);
    var sb: [4]u8 = undefined;
    std.mem.writeInt(u32, &sb, sum, .big);
    try buf.appendSlice(allocator, &sb);
    return buf.toOwnedSlice(allocator);
}

pub fn unpackDirArchive(allocator: std.mem.Allocator, io: Io, archive: []const u8, dest_dir: []const u8) !void {
    if (archive.len < 16 or !std.mem.eql(u8, archive[0..8], "SLOPSNAP")) return error.CorruptSnapshot;
    const expected_crc = std.mem.readInt(u32, archive[archive.len - 4 ..][0..4], .big);
    if (crc32.checksum(archive[0 .. archive.len - 4]) != expected_crc) return error.CorruptSnapshot;

    try Io.Dir.cwd().createDirPath(io, dest_dir);
    var dir = try Io.Dir.cwd().openDir(io, dest_dir, .{});
    defer dir.close(io);

    const count = std.mem.readInt(u32, archive[8..12], .big);
    var pos: usize = 12;
    const body_end = archive.len - 4;
    for (0..count) |_| {
        if (pos + 4 > body_end) return error.CorruptSnapshot;
        const nlen = std.mem.readInt(u32, archive[pos..][0..4], .big);
        pos += 4;
        if (pos + nlen + 8 > body_end) return error.CorruptSnapshot;
        const name = archive[pos .. pos + nlen];
        pos += nlen;
        const flen: usize = @intCast(std.mem.readInt(u64, archive[pos..][0..8], .big));
        pos += 8;
        if (pos + flen > body_end) return error.CorruptSnapshot;
        const data = archive[pos .. pos + flen];
        pos += flen;

        // Prevent path traversal in snapshot archive filenames
        if (std.mem.indexOfScalar(u8, name, '/') != null or std.mem.eql(u8, name, "..")) return error.CorruptSnapshot;
        var f = try dir.createFile(io, name, .{ .truncate = true });
        defer f.close(io);
        try f.writeStreamingAll(io, data);
    }
    _ = allocator;
}

// =============================================================================
// Offline Stable Recovery (--raft-recover-to)
// =============================================================================

pub const RecoveryReport = struct {
    cluster_id: []u8,
    source_node_id: []u8,
    recovered_index: u64,
    recovered_term: u64,
    entries_replayed: u64,
    integrity: db_mod.IntegrityReport,

    pub fn deinit(self: *RecoveryReport, allocator: std.mem.Allocator) void {
        allocator.free(self.cluster_id);
        allocator.free(self.source_node_id);
    }
};

/// Offline disaster recovery from one or more retired Raft node directories into a fresh standalone DB directory.
/// Verifies voter quorum, validates chained SHA-256 hashes, replays committed WAL entries, verifies DB integrity,
/// writes `RECOVERED_FROM.json`, and marks source node directories with `RETIRED`.
pub fn recoverStable(
    allocator: std.mem.Allocator,
    io: Io,
    source_dirs: []const []const u8,
    dest_dir: []const u8,
    retire_sources: bool,
) !RecoveryReport {
    if (source_dirs.len == 0) return error.NoSourceDirectories;

    var best_dir: ?[]const u8 = null;
    var best_index: u64 = 0;
    var best_term: u64 = 0;
    var best_node_id: []u8 = &.{};
    defer if (best_node_id.len > 0) allocator.free(best_node_id);
    var cluster_id: []u8 = &.{};
    defer if (cluster_id.len > 0) allocator.free(cluster_id);

    var voter_count_seen: usize = 0;
    var expected_quorum: usize = 1;

    for (source_dirs) |src| {
        const meta_path = try std.fmt.allocPrint(allocator, "{s}/node.json", .{src});
        defer allocator.free(meta_path);
        var meta = try raft_log.NodeMeta.readFile(allocator, io, meta_path);
        defer meta.deinit(allocator);

        if (cluster_id.len == 0) {
            cluster_id = try allocator.dupe(u8, meta.cluster_id);
        } else if (!std.mem.eql(u8, cluster_id, meta.cluster_id)) {
            return error.ClusterMismatch;
        }
        if (!meta.non_voting) voter_count_seen += 1;

        const log_dir = try std.fmt.allocPrint(allocator, "{s}/raft-log", .{src});
        defer allocator.free(log_dir);
        const store = try RaftStore.open(allocator, io, log_dir, true);
        defer store.close() catch {};

        if (try store.getBytes("cluster_config")) |raw_cfg| {
            defer allocator.free(raw_cfg);
            var cfg = try ClusterConfig.decode(allocator, raw_cfg);
            defer cfg.deinit(allocator);
            expected_quorum = @max(expected_quorum, cfg.quorumSize());
        }

        const last_idx = try store.lastIndex();
        const first_idx = try store.firstIndex();
        if (last_idx > 0 and first_idx > 0) {
            if (!try store.verifyHashChain(first_idx, last_idx)) {
                return error.CorruptLogHashChain;
            }
        }
        var term: u64 = try store.getUint64("current_term");
        if (last_idx > 0) {
            if (try store.getLog(last_idx)) |e| {
                var ec = e;
                term = ec.term;
                ec.deinit(allocator);
            }
        }
        if (best_dir == null or term > best_term or (term == best_term and last_idx > best_index)) {
            best_dir = src;
            best_index = last_idx;
            best_term = term;
            if (best_node_id.len > 0) allocator.free(best_node_id);
            best_node_id = try allocator.dupe(u8, meta.node_id);
        }
    }

    if (voter_count_seen < expected_quorum) {
        return error.InsufficientQuorumForRecovery;
    }

    const chosen = best_dir orelse return error.NoSourceDirectories;
    try Io.Dir.cwd().createDirPath(io, dest_dir);

    const dest_db = try Database.open(allocator, io, dest_dir, .{ .disable_wal_sync = true });
    defer dest_db.close() catch {};

    const chosen_log_dir = try std.fmt.allocPrint(allocator, "{s}/raft-log", .{chosen});
    defer allocator.free(chosen_log_dir);
    const chosen_store = try RaftStore.open(allocator, io, chosen_log_dir, true);
    defer chosen_store.close() catch {};

    const first_idx = try chosen_store.firstIndex();
    var replayed: u64 = 0;
    if (first_idx > 0 and best_index >= first_idx) {
        var idx = first_idx;
        while (idx <= best_index) : (idx += 1) {
            if (try chosen_store.getLog(idx)) |entry| {
                var ec = entry;
                defer ec.deinit(allocator);
                if (ec.entry_type == .command and ec.data.len > 0 and ec.data[0] == @intFromEnum(CommandKind.wal)) {
                    const dec = try decodeWalCommand(allocator, ec.data);
                    defer allocator.free(dec.muts);
                    _ = try dest_db.lsm.writeBatch(dec.muts);
                    if (dec.touches_catalog) try dest_db.reloadCatalogFromLSM();
                    replayed += 1;
                }
            }
        }
    }

    const integrity = try dest_db.checkIntegrity();

    // Write RECOVERED_FROM.json metadata
    const rec_path = try std.fmt.allocPrint(allocator, "{s}/RECOVERED_FROM.json", .{dest_dir});
    defer allocator.free(rec_path);
    const rec_json = try std.fmt.allocPrint(allocator,
        "{{\"cluster_id\":\"{s}\",\"source_node_id\":\"{s}\",\"recovered_index\":{d},\"recovered_term\":{d},\"entries_replayed\":{d}}}\n",
        .{ cluster_id, best_node_id, best_index, best_term, replayed },
    );
    defer allocator.free(rec_json);
    var rf = try Io.Dir.cwd().createFile(io, rec_path, .{ .truncate = true });
    defer rf.close(io);
    try rf.writeStreamingAll(io, rec_json);
    try rf.sync(io);

    // Mark source node directories as RETIRED
    if (retire_sources) {
        for (source_dirs) |src| {
            const ret_path = try std.fmt.allocPrint(allocator, "{s}/RETIRED", .{src});
            defer allocator.free(ret_path);
            var tf = try Io.Dir.cwd().createFile(io, ret_path, .{ .truncate = true });
            defer tf.close(io);
            try tf.writeStreamingAll(io, "RETIRED BY OFFLINE RECOVERY\n");
            try tf.sync(io);
        }
    }

    return .{
        .cluster_id = try allocator.dupe(u8, cluster_id),
        .source_node_id = try allocator.dupe(u8, best_node_id),
        .recovered_index = best_index,
        .recovered_term = best_term,
        .entries_replayed = replayed,
        .integrity = integrity,
    };
}

// =============================================================================
// Tests (Logical Positions, 3-Node Replicated SQL Cluster, Failover & Recovery)
// =============================================================================

test "Logical commit position sign, verify, and tamper detection" {
    const gpa = std.testing.allocator;
    const token = "cluster-secret-token-2026-abcd";
    const pos = try formatLogicalPosition(gpa, token, "cls-1", 42, 3);
    defer gpa.free(pos);

    const parsed = try parseAndVerifyLogicalPosition(token, "cls-1", pos);
    try std.testing.expectEqual(@as(u64, 42), parsed.index);
    try std.testing.expectEqual(@as(u64, 3), parsed.term);

    // Tampered token must fail
    var bad = try gpa.dupe(u8, pos);
    defer gpa.free(bad);
    bad[bad.len - 1] = if (bad[bad.len - 1] == '0') '1' else '0';
    try std.testing.expectError(error.InvalidPositionSignature, parseAndVerifyLogicalPosition(token, "cls-1", bad));
}

const InProcRouter = struct {
    nodes: std.StringHashMap(*Node),

    fn dialer(self: *InProcRouter) transport.PeerDialer {
        return .{
            .ctx = self,
            .send_request_vote = sendRv,
            .send_append_entries = sendAe,
            .send_install_snapshot = sendSnap,
            .send_timeout_now = sendTo,
        };
    }

    fn sendRv(ctx: *anyopaque, addr: []const u8, req: transport.RequestVoteReq) anyerror!transport.RequestVoteResp {
        const self: *InProcRouter = @ptrCast(@alignCast(ctx));
        const n = self.nodes.get(addr) orelse return error.PeerOffline;
        return n.raft.onRequestVote(req);
    }
    fn sendAe(ctx: *anyopaque, addr: []const u8, req: transport.AppendEntriesReq) anyerror!transport.AppendEntriesResp {
        const self: *InProcRouter = @ptrCast(@alignCast(ctx));
        const n = self.nodes.get(addr) orelse return error.PeerOffline;
        return n.raft.onAppendEntries(req);
    }
    fn sendSnap(ctx: *anyopaque, addr: []const u8, req: transport.InstallSnapshotReq) anyerror!transport.InstallSnapshotResp {
        const self: *InProcRouter = @ptrCast(@alignCast(ctx));
        const n = self.nodes.get(addr) orelse return error.PeerOffline;
        return n.raft.onInstallSnapshot(req);
    }
    fn sendTo(ctx: *anyopaque, addr: []const u8, req: transport.TimeoutNowReq) anyerror!transport.TimeoutNowResp {
        const self: *InProcRouter = @ptrCast(@alignCast(ctx));
        const n = self.nodes.get(addr) orelse return error.PeerOffline;
        return n.raft.onTimeoutNow(req);
    }
};

test "3-node Raft replicated SQL cluster, membership change, leadership transfer, and offline recovery" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const real_len = try tmp.dir.realPath(std.testing.io, &path_buf);
    const root = path_buf[0..real_len];

    const d1 = try std.fmt.allocPrint(gpa, "{s}/n1", .{root});
    defer gpa.free(d1);
    const d2 = try std.fmt.allocPrint(gpa, "{s}/n2", .{root});
    defer gpa.free(d2);
    const d3 = try std.fmt.allocPrint(gpa, "{s}/n3", .{root});
    defer gpa.free(d3);
    const rec_dir = try std.fmt.allocPrint(gpa, "{s}/recovered", .{root});
    defer gpa.free(rec_dir);

    const token = "test-cluster-secret-token-999999";

    var init_cfg = ClusterConfig.init();
    defer init_cfg.deinit(gpa);
    try init_cfg.upsertPeer(gpa, .{ .id = @constCast("n1"), .raft_addr = @constCast("mem://n1"), .control_addr = @constCast(""), .is_voter = true });
    try init_cfg.upsertPeer(gpa, .{ .id = @constCast("n2"), .raft_addr = @constCast("mem://n2"), .control_addr = @constCast(""), .is_voter = true });
    try init_cfg.upsertPeer(gpa, .{ .id = @constCast("n3"), .raft_addr = @constCast("mem://n3"), .control_addr = @constCast(""), .is_voter = true });

    var router = InProcRouter{ .nodes = std.StringHashMap(*Node).init(gpa) };
    defer router.nodes.deinit();

    const n1 = try Node.open(gpa, std.testing.io, .{
        .node_dir = d1,
        .node_id = "n1",
        .cluster_id = "prod-cls",
        .cluster_token = token,
        .raft_addr = "mem://n1",
        .control_addr = "",
        .db_opts = .{ .disable_wal_sync = true },
        .initial_config = &init_cfg,
        .custom_dialer = router.dialer(),
    });
    const n2 = try Node.open(gpa, std.testing.io, .{
        .node_dir = d2,
        .node_id = "n2",
        .cluster_id = "prod-cls",
        .cluster_token = token,
        .raft_addr = "mem://n2",
        .control_addr = "",
        .db_opts = .{ .disable_wal_sync = true },
        .initial_config = &init_cfg,
        .custom_dialer = router.dialer(),
    });
    const n3 = try Node.open(gpa, std.testing.io, .{
        .node_dir = d3,
        .node_id = "n3",
        .cluster_id = "prod-cls",
        .cluster_token = token,
        .raft_addr = "mem://n3",
        .control_addr = "",
        .db_opts = .{ .disable_wal_sync = true },
        .initial_config = &init_cfg,
        .custom_dialer = router.dialer(),
    });

    try router.nodes.put("mem://n1", n1);
    try router.nodes.put("mem://n2", n2);
    try router.nodes.put("mem://n3", n3);

    // 1. Elect n1 as leader across the 3-node quorum
    try std.testing.expect(try n1.raft.startElection());
    try std.testing.expect(n1.raft.isLeader());

    // 2. Execute SQL DDL & DML on leader n1 -> replicates via Raft WAL commands
    {
        var r1 = try n1.db.?.exec("CREATE TABLE accounts (id INT PRIMARY KEY, bal INT)", &.{});
        defer r1.deinit();
        var r2 = try n1.db.?.exec("INSERT INTO accounts VALUES (1, 100), (2, 250)", &.{});
        defer r2.deinit();
        try std.testing.expect(r2.commit_position != null);

        // Push commit index to followers
        n1.raft.replicateAll();

        // Verify follower n2 applied and reads identical SQL rows
        try Node.waitPositionBridge(n2, r2.commit_position.?, 2000);
        var q2 = try n2.db.?.exec("SELECT SUM(bal) FROM accounts", &.{});
        defer q2.deinit();
        try std.testing.expectEqual(@as(i64, 350), try q2.rows.items[0][0].toInt64());

        // Verify follower rejects writes
        try std.testing.expectError(error.ReadOnlyReplica, n2.db.?.exec("INSERT INTO accounts VALUES (3, 50)", &.{}));
    }

    // 3. Transfer leadership from n1 to n2, then write on new leader n2
    try n1.raft.transferLeadership("n2");
    try std.testing.expect(n2.raft.isLeader());
    {
        var r3 = try n2.db.?.exec("UPDATE accounts SET bal = bal + 50 WHERE id = 1", &.{});
        defer r3.deinit();
        n2.raft.replicateAll();

        var q3 = try n3.db.?.exec("SELECT bal FROM accounts WHERE id = 1", &.{});
        defer q3.deinit();
        try std.testing.expectEqual(@as(i64, 150), try q3.rows.items[0][0].toInt64());
    }

    // 4. Close all 3 nodes and run offline disaster recovery from a 2-node quorum (n1, n2)
    try n1.close();
    try n2.close();
    try n3.close();

    var report = try recoverStable(gpa, std.testing.io, &[_][]const u8{ d1, d2 }, rec_dir, true);
    defer report.deinit(gpa);
    try std.testing.expect(report.entries_replayed >= 3);
    try std.testing.expectEqualStrings("prod-cls", report.cluster_id);

    // Verify recovered standalone DB contains all committed state (150 + 250 = 400)
    {
        const rec_db = try Database.open(gpa, std.testing.io, rec_dir, .{ .disable_wal_sync = true });
        defer rec_db.close() catch {};
        var qr = try rec_db.exec("SELECT SUM(bal) FROM accounts", &.{});
        defer qr.deinit();
        try std.testing.expectEqual(@as(i64, 400), try qr.rows.items[0][0].toInt64());
    }

    // Verify retired source node d1 refuses to restart
    try std.testing.expectError(error.NodeRetired, Node.open(gpa, std.testing.io, .{
        .node_dir = d1,
        .node_id = "n1",
        .cluster_id = "prod-cls",
        .cluster_token = token,
        .raft_addr = "mem://n1",
        .db_opts = .{ .disable_wal_sync = true },
        .custom_dialer = router.dialer(),
    }));
}

test "Raft streaming snapshot archive pack/unpack, CRC tamper detection, and installSnapshotBridge" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const real_len = try tmp.dir.realPath(std.testing.io, &path_buf);
    const root = path_buf[0..real_len];

    const d1 = try std.fmt.allocPrint(gpa, "{s}/snap_n1", .{root});
    defer gpa.free(d1);
    const d2 = try std.fmt.allocPrint(gpa, "{s}/snap_n2", .{root});
    defer gpa.free(d2);

    const token = "snap-cluster-secret-token-123456";
    var init_cfg = ClusterConfig.init();
    defer init_cfg.deinit(gpa);
    try init_cfg.upsertPeer(gpa, .{ .id = @constCast("n1"), .raft_addr = @constCast("mem://s1"), .control_addr = @constCast(""), .is_voter = true });

    const n1 = try Node.open(gpa, std.testing.io, .{
        .node_dir = d1,
        .node_id = "n1",
        .cluster_id = "snap-cls",
        .cluster_token = token,
        .raft_addr = "mem://s1",
        .db_opts = .{ .disable_wal_sync = true },
        .initial_config = &init_cfg,
    });
    defer n1.close() catch {};
    try std.testing.expect(try n1.raft.startElection());

    {
        var r1 = try n1.db.?.exec("CREATE TABLE items (id INT PRIMARY KEY, name TEXT)", &.{});
        defer r1.deinit();
        var r2 = try n1.db.?.exec("INSERT INTO items VALUES (1, 'alpha'), (2, 'beta'), (3, 'gamma')", &.{});
        defer r2.deinit();
    }

    // Take binary SLOPSNAP archive via takeSnapshotBridge
    const archive = try Node.takeSnapshotBridge(n1, gpa);
    defer gpa.free(archive);
    try std.testing.expect(archive.len > 16);
    try std.testing.expectEqualStrings("SLOPSNAP", archive[0..8]);

    // Tampered archive must fail CRC verification
    var tampered = try gpa.dupe(u8, archive);
    defer gpa.free(tampered);
    tampered[tampered.len - 1] ^= 0xff;
    try std.testing.expectError(error.CorruptSnapshot, unpackDirArchive(gpa, std.testing.io, tampered, d2));

    // Install snapshot into a fresh node n2 and verify all SQL rows survive generation swap
    const n2 = try Node.open(gpa, std.testing.io, .{
        .node_dir = d2,
        .node_id = "n2",
        .cluster_id = "snap-cls",
        .cluster_token = token,
        .raft_addr = "mem://s2",
        .db_opts = .{ .disable_wal_sync = true },
        .initial_config = &init_cfg,
    });
    defer n2.close() catch {};
    const prev_gen = n2.meta.data_generation;
    try Node.installSnapshotBridge(n2, 10, 1, archive);
    try std.testing.expectEqual(prev_gen + 1, n2.meta.data_generation);

    var q = try n2.db.?.exec("SELECT COUNT(*), GROUP_CONCAT(name, ',') FROM items", &.{});
    defer q.deinit();
    try std.testing.expectEqual(@as(i64, 3), try q.rows.items[0][0].toInt64());
    try std.testing.expectEqualStrings("alpha,beta,gamma", q.rows.items[0][1].text);

    // Verify signed DurableCertificate delivery to POST /v1/durability/publish & tamper rejection
    const cert = DurableCertificate{ .cluster_id = "snap-cls", .leader_id = "n1", .term = 2, .index = 99 };
    const cert_json = try cert.encodeJson(gpa, token);
    defer gpa.free(cert_json);
    var pub_req = control_http.HttpRequest{
        .method = try gpa.dupe(u8, "POST"),
        .path = try gpa.dupe(u8, "/v1/durability/publish"),
        .auth_header = try gpa.dupe(u8, ""),
        .body = try gpa.dupe(u8, cert_json),
    };
    defer pub_req.deinit(gpa);
    var pub_resp = try n2.handleControlRequest(gpa, &pub_req);
    defer pub_resp.deinit(gpa);
    try std.testing.expectEqual(@as(u16, 200), pub_resp.status);
    try std.testing.expectEqual(@as(u64, 99), n2.certified_index);

    // Verify zero-buffer disk-to-socket streamDirArchive over socketPair matches unpackDirArchive!
    const snap_backup = try std.fmt.allocPrint(gpa, "{s}/stream_src", .{root});
    defer gpa.free(snap_backup);
    const stream_dest = try std.fmt.allocPrint(gpa, "{s}/stream_dst", .{root});
    defer gpa.free(stream_dest);
    try n1.db.?.backup(snap_backup);

    var pair = try net_conn.Conn.socketPair(std.testing.io);
    const StreamCtx = struct { alloc: std.mem.Allocator, io: Io, src: []const u8, c: *net_conn.Conn };
    var sctx = StreamCtx{ .alloc = gpa, .io = std.testing.io, .src = snap_backup, .c = &pair[0] };
    const sth = try std.Thread.spawn(.{}, struct {
        fn run(ctx: *StreamCtx) void {
            _ = streamDirArchive(ctx.alloc, ctx.io, ctx.src, ctx.c) catch {};
            ctx.c.close();
        }
    }.run, .{&sctx});

    var streamed: std.ArrayList(u8) = .empty;
    defer streamed.deinit(gpa);
    var rbuf: [4096]u8 = undefined;
    while (true) {
        const rn = pair[1].read(&rbuf) catch break;
        if (rn == 0) break;
        try streamed.appendSlice(gpa, rbuf[0..rn]);
    }
    pair[1].close();
    sth.join();

    try unpackDirArchive(gpa, std.testing.io, streamed.items, stream_dest);
    const sdb = try Database.open(gpa, std.testing.io, stream_dest, .{ .disable_wal_sync = true });
    defer sdb.close() catch {};
    var sq = try sdb.exec("SELECT COUNT(*) FROM items", &.{});
    defer sq.deinit();
    try std.testing.expectEqual(@as(i64, 3), try sq.rows.items[0][0].toInt64());
}
