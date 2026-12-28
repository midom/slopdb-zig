const std = @import("std");
const Io = std.Io;
const raft_log = @import("raft_log.zig");
const transport = @import("transport.zig");

const RaftStore = raft_log.RaftStore;
const ClusterConfig = raft_log.ClusterConfig;
const Peer = raft_log.Peer;
const LogEntry = raft_log.LogEntry;

pub const Role = enum {
    follower,
    candidate,
    leader,

    pub fn toString(self: Role) []const u8 {
        return switch (self) {
            .follower => "follower",
            .candidate => "candidate",
            .leader => "leader",
        };
    }
};

pub const StateMachine = struct {
    ctx: *anyopaque,
    apply_command: *const fn (ctx: *anyopaque, index: u64, term: u64, data: []const u8) anyerror!void,
    apply_batch: ?*const fn (ctx: *anyopaque, entries: []const LogEntry) anyerror!void = null,
    install_snapshot: *const fn (ctx: *anyopaque, index: u64, term: u64, data: []const u8) anyerror!void,
    take_snapshot: ?*const fn (ctx: *anyopaque, allocator: std.mem.Allocator) anyerror![]u8 = null,
};

pub const Config = struct {
    node_id: []const u8,
    raft_addr: []const u8,
    control_addr: []const u8 = "",
    non_voting: bool = false,
    logs_only: bool = false,
    heartbeat_ms: u64 = 100,
    election_timeout_ms: u64 = 500,
};

pub const ProposeResult = struct {
    index: u64,
    term: u64,
};

pub const StatusSnapshot = struct {
    role: Role,
    current_term: u64,
    leader_id: []u8,
    commit_index: u64,
    last_applied: u64,
    last_log_index: u64,
    last_log_term: u64,
    config: ClusterConfig,

    pub fn deinit(self: *StatusSnapshot, allocator: std.mem.Allocator) void {
        allocator.free(self.leader_id);
        self.config.deinit(allocator);
    }
};

pub const RaftCore = struct {
    allocator: std.mem.Allocator,
    io: Io,
    store: *RaftStore,
    dialer: transport.PeerDialer,
    fsm: StateMachine,
    cfg: Config,
    node_id: []u8,

    mu: Io.Mutex,
    commit_cond: Io.Condition,

    role: Role,
    current_term: u64,
    voted_for: ?[]u8,
    leader_id: ?[]u8,

    commit_index: u64,
    last_applied: u64,
    last_snapshot_index: u64,
    last_snapshot_term: u64,
    last_log_index: u64,
    last_log_term: u64,

    cluster_config: ClusterConfig,
    next_index: std.StringHashMap(u64),
    match_index: std.StringHashMap(u64),

    last_contact_ns: i64,
    stopped: std.atomic.Value(bool),
    bg_thread: ?std.Thread = null,

    pub fn init(
        allocator: std.mem.Allocator,
        io: Io,
        store: *RaftStore,
        dialer: transport.PeerDialer,
        fsm: StateMachine,
        cfg: Config,
        initial_config: ?*const ClusterConfig,
    ) !*RaftCore {
        const self = try allocator.create(RaftCore);
        errdefer allocator.destroy(self);

        const term = try store.getUint64("current_term");
        const voted = try store.getBytes("voted_for");
        errdefer if (voted) |v| allocator.free(v);
        const snap_idx = try store.getUint64("last_snapshot_index");
        const snap_term = try store.getUint64("last_snapshot_term");
        const last_idx_log = try store.lastIndex();
        const last_idx = @max(last_idx_log, snap_idx);
        var last_term: u64 = snap_term;
        if (last_idx_log > 0) {
            if (try store.getLog(last_idx_log)) |e| {
                var ec = e;
                last_term = ec.term;
                ec.deinit(allocator);
            }
        }

        var cluster_cfg = ClusterConfig.init();
        errdefer cluster_cfg.deinit(allocator);
        if (try store.getBytes("cluster_config")) |raw_cfg| {
            defer allocator.free(raw_cfg);
            cluster_cfg = try ClusterConfig.decode(allocator, raw_cfg);
        } else if (initial_config) |ic| {
            cluster_cfg = try ic.clone(allocator);
            const enc = try cluster_cfg.encode(allocator);
            defer allocator.free(enc);
            try store.setBytes("cluster_config", enc);
        } else {
            try cluster_cfg.upsertPeer(allocator, .{
                .id = @constCast(cfg.node_id),
                .raft_addr = @constCast(cfg.raft_addr),
                .control_addr = @constCast(cfg.control_addr),
                .is_voter = !cfg.non_voting,
                .logs_only = cfg.logs_only,
            });
            const enc = try cluster_cfg.encode(allocator);
            defer allocator.free(enc);
            try store.setBytes("cluster_config", enc);
        }

        self.* = .{
            .allocator = allocator,
            .io = io,
            .store = store,
            .dialer = dialer,
            .fsm = fsm,
            .cfg = cfg,
            .node_id = try allocator.dupe(u8, cfg.node_id),
            .mu = Io.Mutex.init,
            .commit_cond = Io.Condition.init,
            .role = .follower,
            .current_term = term,
            .voted_for = voted,
            .leader_id = null,
            .commit_index = snap_idx,
            .last_applied = snap_idx,
            .last_snapshot_index = snap_idx,
            .last_snapshot_term = snap_term,
            .last_log_index = last_idx,
            .last_log_term = last_term,
            .cluster_config = cluster_cfg,
            .next_index = std.StringHashMap(u64).init(allocator),
            .match_index = std.StringHashMap(u64).init(allocator),
            .last_contact_ns = nowNs(io),
            .stopped = std.atomic.Value(bool).init(false),
        };
        return self;
    }

    pub fn deinit(self: *RaftCore) void {
        self.stop();
        self.allocator.free(self.node_id);
        if (self.voted_for) |v| self.allocator.free(v);
        if (self.leader_id) |l| self.allocator.free(l);
        self.cluster_config.deinit(self.allocator);
        var nit = self.next_index.keyIterator();
        while (nit.next()) |k| self.allocator.free(k.*);
        self.next_index.deinit();
        var mit = self.match_index.keyIterator();
        while (mit.next()) |k| self.allocator.free(k.*);
        self.match_index.deinit();
        self.allocator.destroy(self);
    }

    pub fn start(self: *RaftCore) !void {
        if (self.bg_thread != null) return;
        self.stopped.store(false, .release);
        self.bg_thread = try std.Thread.spawn(.{}, backgroundLoop, .{self});
    }

    pub fn stop(self: *RaftCore) void {
        self.stopped.store(true, .release);
        self.mu.lockUncancelable(self.io);
        self.commit_cond.broadcast(self.io);
        self.mu.unlock(self.io);
        if (self.bg_thread) |th| {
            th.join();
            self.bg_thread = null;
        }
    }

    pub fn rpcHandler(self: *RaftCore) transport.RpcHandler {
        return .{
            .ctx = self,
            .handle_request_vote = handleRvBridge,
            .handle_append_entries = handleAeBridge,
            .handle_install_snapshot = handleSnapBridge,
            .handle_timeout_now = handleToBridge,
        };
    }

    fn handleRvBridge(ctx: *anyopaque, req: transport.RequestVoteReq) transport.RequestVoteResp {
        const self: *RaftCore = @ptrCast(@alignCast(ctx));
        return self.onRequestVote(req);
    }

    fn handleAeBridge(ctx: *anyopaque, req: transport.AppendEntriesReq) transport.AppendEntriesResp {
        const self: *RaftCore = @ptrCast(@alignCast(ctx));
        return self.onAppendEntries(req);
    }

    fn handleSnapBridge(ctx: *anyopaque, req: transport.InstallSnapshotReq) transport.InstallSnapshotResp {
        const self: *RaftCore = @ptrCast(@alignCast(ctx));
        return self.onInstallSnapshot(req);
    }

    fn handleToBridge(ctx: *anyopaque, req: transport.TimeoutNowReq) transport.TimeoutNowResp {
        const self: *RaftCore = @ptrCast(@alignCast(ctx));
        return self.onTimeoutNow(req);
    }

    pub fn status(self: *RaftCore, allocator: std.mem.Allocator) !StatusSnapshot {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return .{
            .role = self.role,
            .current_term = self.current_term,
            .leader_id = if (self.leader_id) |l| try allocator.dupe(u8, l) else try allocator.dupe(u8, ""),
            .commit_index = self.commit_index,
            .last_applied = self.last_applied,
            .last_log_index = self.last_log_index,
            .last_log_term = self.last_log_term,
            .config = try self.cluster_config.clone(allocator),
        };
    }

    pub fn isLeader(self: *RaftCore) bool {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.role == .leader;
    }

    /// Background heartbeat + election timeout loop.
    fn backgroundLoop(self: *RaftCore) void {
        const hb_ns: i64 = @intCast(self.cfg.heartbeat_ms * 1_000_000);
        // Add small deterministic jitter per node ID so nodes don't split-vote endlessly
        var jitter: u64 = 0;
        for (self.node_id) |b| jitter = (jitter *% 31 +% b) % 250;
        const elec_ns: i64 = @intCast((self.cfg.election_timeout_ms + jitter) * 1_000_000);

        while (!self.stopped.load(.acquire)) {
            self.mu.lockUncancelable(self.io);
            const role = self.role;
            const elapsed = nowNs(self.io) - self.last_contact_ns;
            const can_elect = self.canBecomeLeaderLocked();
            self.mu.unlock(self.io);

            if (role == .leader) {
                self.replicateAll();
                self.sleepMs(self.cfg.heartbeat_ms);
            } else {
                if (can_elect and elapsed >= elec_ns) {
                    _ = self.startElection() catch {};
                }
                const step_ms = @max(@as(u64, 20), @as(u64, @intCast(@divTrunc(hb_ns, 2_000_000))));
                self.sleepMs(step_ms);
            }
        }
    }

    fn sleepMs(self: *RaftCore, ms: u64) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.commit_cond.waitTimeout(self.io, &self.mu, .{
            .duration = .{ .raw = Io.Duration.fromNanoseconds(@intCast(ms * 1_000_000)), .clock = .awake },
        }) catch {};
    }

    fn canBecomeLeaderLocked(self: *const RaftCore) bool {
        if (self.cfg.non_voting or self.cfg.logs_only) return false;
        if (self.cluster_config.findPeer(self.node_id)) |me| {
            return me.is_voter and !me.logs_only;
        }
        return false;
    }

    /// Triggers an election immediately (used by timeout, bootstrap, or TimeoutNow).
    pub fn startElection(self: *RaftCore) !bool {
        self.mu.lockUncancelable(self.io);
        if (!self.canBecomeLeaderLocked()) {
            self.mu.unlock(self.io);
            return false;
        }
        self.role = .candidate;
        self.current_term += 1;
        const term = self.current_term;
        try self.persistVoteLocked(term, self.node_id);
        self.last_contact_ns = nowNs(self.io);

        const last_idx = self.last_log_index;
        const last_term = self.last_log_term;
        const quorum = self.cluster_config.quorumSize();

        var peers = try self.cluster_config.clone(self.allocator);
        defer peers.deinit(self.allocator);
        self.mu.unlock(self.io);

        var votes: usize = 1; // self-vote
        if (votes >= quorum) {
            try self.becomeLeader(term);
            return true;
        }

        for (peers.peers.items) |p| {
            if (std.mem.eql(u8, p.id, self.node_id)) continue;
            if (!p.is_voter) continue;

            const resp = self.dialer.send_request_vote(self.dialer.ctx, p.raft_addr, .{
                .term = term,
                .candidate_id = self.node_id,
                .last_log_index = last_idx,
                .last_log_term = last_term,
                .pre_vote = false,
            }) catch continue;

            self.mu.lockUncancelable(self.io);
            if (resp.term > self.current_term) {
                self.stepDownLocked(resp.term, null) catch {};
                self.mu.unlock(self.io);
                return false;
            }
            if (self.role != .candidate or self.current_term != term) {
                self.mu.unlock(self.io);
                return false;
            }
            self.mu.unlock(self.io);

            if (resp.vote_granted) {
                votes += 1;
                if (votes >= quorum) {
                    try self.becomeLeader(term);
                    return true;
                }
            }
        }
        return false;
    }

    fn becomeLeader(self: *RaftCore, term: u64) !void {
        self.mu.lockUncancelable(self.io);
        if (self.current_term != term or !self.canBecomeLeaderLocked()) {
            self.mu.unlock(self.io);
            return;
        }
        self.role = .leader;
        if (self.leader_id) |old| self.allocator.free(old);
        self.leader_id = try self.allocator.dupe(u8, self.node_id);

        // Initialize next_index / match_index for all peers
        const next_idx = self.last_log_index + 1;
        for (self.cluster_config.peers.items) |p| {
            if (std.mem.eql(u8, p.id, self.node_id)) continue;
            try self.setPeerIndexLocked(&self.next_index, p.id, next_idx);
            try self.setPeerIndexLocked(&self.match_index, p.id, 0);
        }

        // Append a leader noop entry to commit previous-term entries safely
        const noop_idx = self.last_log_index + 1;
        const noop = LogEntry{ .index = noop_idx, .term = term, .entry_type = .noop, .data = @constCast("") };
        try self.store.storeLogs(&[_]LogEntry{noop});
        self.last_log_index = noop_idx;
        self.last_log_term = term;

        if (self.cluster_config.quorumSize() == 1) {
            self.commit_index = @max(self.commit_index, noop_idx);
        }
        self.mu.unlock(self.io);

        self.replicateAll();
        try self.applyCommitted();
    }

    /// Proposes a replicated command on the leader, waits for quorum commit & state-machine apply.
    pub fn proposeCommand(self: *RaftCore, data: []const u8) !ProposeResult {
        return self.proposeEntry(.command, data);
    }

    /// Proposes a replicated cluster membership configuration change.
    pub fn proposeConfigChange(self: *RaftCore, new_cfg: *const ClusterConfig) !ProposeResult {
        const enc = try new_cfg.encode(self.allocator);
        defer self.allocator.free(enc);
        return self.proposeEntry(.config, enc);
    }

    fn proposeEntry(self: *RaftCore, etype: raft_log.EntryType, data: []const u8) !ProposeResult {
        self.mu.lockUncancelable(self.io);
        if (self.role != .leader) {
            self.mu.unlock(self.io);
            return error.NotLeader;
        }
        const term = self.current_term;
        const idx = self.last_log_index + 1;
        const entry = LogEntry{
            .index = idx,
            .term = term,
            .entry_type = etype,
            .data = @constCast(data),
        };
        try self.store.storeLogs(&[_]LogEntry{entry});
        self.last_log_index = idx;
        self.last_log_term = term;

        if (etype == .config) {
            // Apply config immediately on leader (Raft single-server rule)
            const decoded = try ClusterConfig.decode(self.allocator, data);
            self.cluster_config.deinit(self.allocator);
            self.cluster_config = decoded;
            try self.store.setBytes("cluster_config", data);
            for (self.cluster_config.peers.items) |p| {
                if (std.mem.eql(u8, p.id, self.node_id)) continue;
                if (!self.next_index.contains(p.id)) {
                    try self.setPeerIndexLocked(&self.next_index, p.id, self.last_log_index);
                    try self.setPeerIndexLocked(&self.match_index, p.id, 0);
                }
            }
        }

        if (self.cluster_config.quorumSize() == 1) {
            self.commit_index = @max(self.commit_index, idx);
            self.commit_cond.broadcast(self.io);
        }
        self.mu.unlock(self.io);

        // Replicate to followers and wait for commit
        var attempts: usize = 0;
        while (attempts < 50) : (attempts += 1) {
            self.replicateAll();

            self.mu.lockUncancelable(self.io);
            if (self.role != .leader or self.current_term != term) {
                self.mu.unlock(self.io);
                return error.LeadershipLost;
            }
            const committed = self.commit_index >= idx;
            self.mu.unlock(self.io);

            if (committed) {
                try self.applyCommitted();
                return .{ .index = idx, .term = term };
            }
            self.sleepMs(10);
        }
        return error.QuorumTimeout;
    }

    /// Confirms leadership with a voter quorum and returns the linearizable commit index.
    pub fn readIndex(self: *RaftCore) !u64 {
        self.mu.lockUncancelable(self.io);
        if (self.role != .leader) {
            self.mu.unlock(self.io);
            return error.NotLeader;
        }
        const term = self.current_term;
        const cidx = self.commit_index;
        const quorum = self.cluster_config.quorumSize();
        var peers = try self.cluster_config.clone(self.allocator);
        defer peers.deinit(self.allocator);
        self.mu.unlock(self.io);

        if (quorum <= 1) return cidx;

        var acks: usize = 1;
        for (peers.peers.items) |p| {
            if (std.mem.eql(u8, p.id, self.node_id)) continue;
            if (!p.is_voter) continue;
            if (self.replicatePeer(p)) {
                acks += 1;
                if (acks >= quorum) return cidx;
            }
        }
        self.mu.lockUncancelable(self.io);
        const still_leader = (self.role == .leader and self.current_term == term);
        self.mu.unlock(self.io);
        if (!still_leader) return error.LeadershipLost;
        return error.QuorumUnavailable;
    }

    /// Transfers leadership to `target_id` by catching it up and sending TimeoutNow.
    pub fn transferLeadership(self: *RaftCore, target_id: []const u8) !void {
        self.mu.lockUncancelable(self.io);
        if (self.role != .leader) {
            self.mu.unlock(self.io);
            return error.NotLeader;
        }
        const term = self.current_term;
        const target = self.cluster_config.findPeer(target_id) orelse {
            self.mu.unlock(self.io);
            return error.PeerNotFound;
        };
        if (!target.is_voter or target.logs_only) {
            self.mu.unlock(self.io);
            return error.TargetCannotLead;
        }
        var target_copy = try target.clone(self.allocator);
        defer target_copy.deinit(self.allocator);
        self.mu.unlock(self.io);

        _ = self.replicatePeer(target_copy);
        const resp = try self.dialer.send_timeout_now(self.dialer.ctx, target_copy.raft_addr, .{
            .term = term,
            .leader_id = self.node_id,
        });
        if (!resp.success) return error.TransferRejected;
    }

    pub fn replicateAll(self: *RaftCore) void {
        self.mu.lockUncancelable(self.io);
        if (self.role != .leader) {
            self.mu.unlock(self.io);
            return;
        }
        var peers = self.cluster_config.clone(self.allocator) catch {
            self.mu.unlock(self.io);
            return;
        };
        defer peers.deinit(self.allocator);
        self.mu.unlock(self.io);

        for (peers.peers.items) |p| {
            if (std.mem.eql(u8, p.id, self.node_id)) continue;
            _ = self.replicatePeer(p);
        }
        self.advanceCommitIndex();
    }

    fn replicatePeer(self: *RaftCore, peer: Peer) bool {
        self.mu.lockUncancelable(self.io);
        if (self.role != .leader) {
            self.mu.unlock(self.io);
            return false;
        }
        const term = self.current_term;
        const leader_commit = self.commit_index;
        const next_idx = self.next_index.get(peer.id) orelse (self.last_log_index + 1);
        const snap_idx = self.last_snapshot_index;
        const snap_term = self.last_snapshot_term;
        const last_idx = self.last_log_index;

        // If peer lags behind our snapshot, send InstallSnapshot
        if (next_idx <= snap_idx and snap_idx > 0) {
            const cfg_bytes = self.cluster_config.encode(self.allocator) catch {
                self.mu.unlock(self.io);
                return false;
            };
            defer self.allocator.free(cfg_bytes);
            self.mu.unlock(self.io);

            const snap_bytes = if (self.fsm.take_snapshot) |ts|
                ts(self.fsm.ctx, self.allocator) catch return false
            else
                return false;
            defer self.allocator.free(snap_bytes);

            const sresp = self.dialer.send_install_snapshot(self.dialer.ctx, peer.raft_addr, .{
                .term = term,
                .leader_id = self.node_id,
                .last_included_index = snap_idx,
                .last_included_term = snap_term,
                .config_bytes = cfg_bytes,
                .snapshot_bytes = snap_bytes,
            }) catch return false;

            self.mu.lockUncancelable(self.io);
            if (sresp.term > self.current_term) {
                self.stepDownLocked(sresp.term, null) catch {};
                self.mu.unlock(self.io);
                return false;
            }
            if (sresp.success) {
                self.setPeerIndexLocked(&self.match_index, peer.id, snap_idx) catch {};
                self.setPeerIndexLocked(&self.next_index, peer.id, snap_idx + 1) catch {};
            }
            self.mu.unlock(self.io);
            return sresp.success;
        }

        const prev_idx = if (next_idx > 1) next_idx - 1 else 0;
        var prev_term: u64 = 0;
        if (prev_idx == snap_idx and snap_idx > 0) {
            prev_term = snap_term;
        } else if (prev_idx > 0) {
            if (self.store.getLog(prev_idx) catch null) |pe| {
                var pec = pe;
                prev_term = pec.term;
                pec.deinit(self.allocator);
            }
        }

        // Gather up to 64 entries starting at next_idx
        var batch: std.ArrayList(LogEntry) = .empty;
        defer {
            for (batch.items) |*e| e.deinit(self.allocator);
            batch.deinit(self.allocator);
        }
        var cur = next_idx;
        while (cur <= last_idx and batch.items.len < 64) : (cur += 1) {
            const opt_e = self.store.getLog(cur) catch break;
            if (opt_e) |e| {
                batch.append(self.allocator, e) catch {
                    var ec = e;
                    ec.deinit(self.allocator);
                    break;
                };
            } else break;
        }
        self.mu.unlock(self.io);

        const resp = self.dialer.send_append_entries(self.dialer.ctx, peer.raft_addr, .{
            .term = term,
            .leader_id = self.node_id,
            .prev_log_index = prev_idx,
            .prev_log_term = prev_term,
            .leader_commit = leader_commit,
            .entries = batch.items,
        }) catch return false;

        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (resp.term > self.current_term) {
            self.stepDownLocked(resp.term, null) catch {};
            return false;
        }
        if (self.role != .leader or self.current_term != term) return false;

        if (resp.success) {
            const matched = prev_idx + batch.items.len;
            const prev_match = self.match_index.get(peer.id) orelse 0;
            if (matched > prev_match) {
                self.setPeerIndexLocked(&self.match_index, peer.id, matched) catch {};
            }
            self.setPeerIndexLocked(&self.next_index, peer.id, matched + 1) catch {};
            return true;
        } else {
            const new_next = if (resp.conflict_index > 0)
                resp.conflict_index
            else if (next_idx > 1)
                next_idx - 1
            else
                1;
            self.setPeerIndexLocked(&self.next_index, peer.id, new_next) catch {};
            return false;
        }
    }

    fn advanceCommitIndex(self: *RaftCore) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.role != .leader) return;

        const quorum = self.cluster_config.quorumSize();
        var n = self.last_log_index;
        while (n > self.commit_index) : (n -= 1) {
            var count: usize = 0;
            for (self.cluster_config.peers.items) |p| {
                if (!p.is_voter) continue;
                if (std.mem.eql(u8, p.id, self.node_id)) {
                    count += 1;
                } else if ((self.match_index.get(p.id) orelse 0) >= n) {
                    count += 1;
                }
            }
            if (count >= quorum) {
                // Raft safety: only commit entries from current term
                if (self.store.getLog(n) catch null) |e| {
                    var ec = e;
                    const eterm = ec.term;
                    ec.deinit(self.allocator);
                    if (eterm == self.current_term) {
                        self.commit_index = n;
                        self.commit_cond.broadcast(self.io);
                        break;
                    }
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Incoming RPC Handlers
    // -------------------------------------------------------------------------

    pub fn onRequestVote(self: *RaftCore, req: transport.RequestVoteReq) transport.RequestVoteResp {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        if (req.term < self.current_term) {
            return .{ .term = self.current_term, .vote_granted = false };
        }
        if (req.term > self.current_term and !req.pre_vote) {
            self.stepDownLocked(req.term, null) catch {};
        }

        const up_to_date = (req.last_log_term > self.last_log_term) or
            (req.last_log_term == self.last_log_term and req.last_log_index >= self.last_log_index);

        const can_vote = up_to_date and
            (self.voted_for == null or std.mem.eql(u8, self.voted_for.?, req.candidate_id));

        if (can_vote) {
            if (!req.pre_vote) {
                self.persistVoteLocked(self.current_term, req.candidate_id) catch return .{ .term = self.current_term, .vote_granted = false };
                self.last_contact_ns = nowNs(self.io);
            }
            return .{ .term = self.current_term, .vote_granted = true };
        }
        return .{ .term = self.current_term, .vote_granted = false };
    }

    pub fn onAppendEntries(self: *RaftCore, req: transport.AppendEntriesReq) transport.AppendEntriesResp {
        self.mu.lockUncancelable(self.io);

        if (req.term < self.current_term) {
            const t = self.current_term;
            const li = self.last_log_index;
            self.mu.unlock(self.io);
            return .{ .term = t, .success = false, .last_log_index = li };
        }

        self.last_contact_ns = nowNs(self.io);
        if (req.term > self.current_term or self.role != .follower) {
            self.stepDownLocked(req.term, req.leader_id) catch {};
        } else if (self.leader_id == null or !std.mem.eql(u8, self.leader_id.?, req.leader_id)) {
            if (self.leader_id) |old| self.allocator.free(old);
            self.leader_id = self.allocator.dupe(u8, req.leader_id) catch null;
        }

        // Check prev_log consistency
        if (req.prev_log_index > 0) {
            if (req.prev_log_index > self.last_log_index) {
                const resp = transport.AppendEntriesResp{
                    .term = self.current_term,
                    .success = false,
                    .last_log_index = self.last_log_index,
                    .conflict_index = self.last_log_index + 1,
                };
                self.mu.unlock(self.io);
                return resp;
            }
            var local_term: u64 = 0;
            if (req.prev_log_index == self.last_snapshot_index) {
                local_term = self.last_snapshot_term;
            } else if (self.store.getLog(req.prev_log_index) catch null) |pe| {
                var pec = pe;
                local_term = pec.term;
                pec.deinit(self.allocator);
            }
            if (local_term != req.prev_log_term) {
                const resp = transport.AppendEntriesResp{
                    .term = self.current_term,
                    .success = false,
                    .last_log_index = self.last_log_index,
                    .conflict_index = @max(self.last_snapshot_index + 1, req.prev_log_index -| 1),
                };
                self.mu.unlock(self.io);
                return resp;
            }
        }

        // Append / reconcile new entries
        if (req.entries.len > 0) {
            // Check for conflicts with existing entries
            for (req.entries) |e| {
                if (e.index <= self.last_log_index) {
                    if (self.store.getLog(e.index) catch null) |existing| {
                        var ex = existing;
                        const differs = ex.term != e.term;
                        ex.deinit(self.allocator);
                        if (differs) {
                            self.store.deleteRange(e.index, self.last_log_index) catch {};
                            self.last_log_index = e.index - 1;
                            break;
                        }
                    }
                }
            }
            self.store.storeLogs(req.entries) catch {
                const t = self.current_term;
                const li = self.last_log_index;
                self.mu.unlock(self.io);
                return .{ .term = t, .success = false, .last_log_index = li };
            };
            const tail = req.entries[req.entries.len - 1];
            if (tail.index >= self.last_log_index) {
                self.last_log_index = tail.index;
                self.last_log_term = tail.term;
            }
            // Apply any config entries in the batch
            for (req.entries) |e| {
                if (e.entry_type == .config) {
                    if (ClusterConfig.decode(self.allocator, e.data)) |decoded| {
                        self.cluster_config.deinit(self.allocator);
                        self.cluster_config = decoded;
                        self.store.setBytes("cluster_config", e.data) catch {};
                    } else |_| {}
                }
            }
        }

        if (req.leader_commit > self.commit_index) {
            self.commit_index = @min(req.leader_commit, self.last_log_index);
            self.commit_cond.broadcast(self.io);
        }

        const resp = transport.AppendEntriesResp{
            .term = self.current_term,
            .success = true,
            .last_log_index = self.last_log_index,
        };
        self.mu.unlock(self.io);

        self.applyCommitted() catch {};
        return resp;
    }

    pub fn onInstallSnapshot(self: *RaftCore, req: transport.InstallSnapshotReq) transport.InstallSnapshotResp {
        self.mu.lockUncancelable(self.io);
        if (req.term < self.current_term) {
            const t = self.current_term;
            self.mu.unlock(self.io);
            return .{ .term = t, .success = false };
        }
        self.last_contact_ns = nowNs(self.io);
        if (req.term > self.current_term or self.role != .follower) {
            self.stepDownLocked(req.term, req.leader_id) catch {};
        }
        if (req.last_included_index <= self.last_snapshot_index) {
            const t = self.current_term;
            self.mu.unlock(self.io);
            return .{ .term = t, .success = true };
        }
        self.mu.unlock(self.io);

        if (!self.cfg.logs_only) {
            self.fsm.install_snapshot(self.fsm.ctx, req.last_included_index, req.last_included_term, req.snapshot_bytes) catch {
                self.mu.lockUncancelable(self.io);
                const t = self.current_term;
                self.mu.unlock(self.io);
                return .{ .term = t, .success = false };
            };
        }

        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.last_snapshot_index = req.last_included_index;
        self.last_snapshot_term = req.last_included_term;
        if (req.last_included_index > self.commit_index) self.commit_index = req.last_included_index;
        if (req.last_included_index > self.last_applied) self.last_applied = req.last_included_index;
        if (req.last_included_index > self.last_log_index) {
            self.last_log_index = req.last_included_index;
            self.last_log_term = req.last_included_term;
        }
        self.store.setUint64("last_snapshot_index", req.last_included_index) catch {};
        self.store.setUint64("last_snapshot_term", req.last_included_term) catch {};
        if (req.config_bytes.len > 0) {
            if (ClusterConfig.decode(self.allocator, req.config_bytes)) |decoded| {
                self.cluster_config.deinit(self.allocator);
                self.cluster_config = decoded;
                self.store.setBytes("cluster_config", req.config_bytes) catch {};
            } else |_| {}
        }
        self.commit_cond.broadcast(self.io);
        return .{ .term = self.current_term, .success = true };
    }

    pub fn onTimeoutNow(self: *RaftCore, req: transport.TimeoutNowReq) transport.TimeoutNowResp {
        self.mu.lockUncancelable(self.io);
        if (req.term < self.current_term or !self.canBecomeLeaderLocked()) {
            const t = self.current_term;
            self.mu.unlock(self.io);
            return .{ .term = t, .success = false };
        }
        self.mu.unlock(self.io);
        const won = self.startElection() catch false;
        self.mu.lockUncancelable(self.io);
        const t = self.current_term;
        self.mu.unlock(self.io);
        return .{ .term = t, .success = won };
    }

    /// Applies all committed but unapplied log entries to the state machine in index order
    /// (coalescing up to 64 consecutive command entries via `apply_batch` when installed!).
    pub fn applyCommitted(self: *RaftCore) !void {
        while (true) {
            self.mu.lockUncancelable(self.io);
            if (self.last_applied >= self.commit_index) {
                self.mu.unlock(self.io);
                return;
            }
            const start_idx = self.last_applied + 1;
            const end_idx = @min(self.commit_index, start_idx + 63);
            var batch: std.ArrayList(LogEntry) = .empty;
            var cur = start_idx;
            while (cur <= end_idx) : (cur += 1) {
                if (try self.store.getLog(cur)) |e| {
                    try batch.append(self.allocator, e);
                }
            }
            self.mu.unlock(self.io);
            defer {
                for (batch.items) |*e| e.deinit(self.allocator);
                batch.deinit(self.allocator);
            }

            if (!self.cfg.logs_only and batch.items.len > 0) {
                if (self.fsm.apply_batch) |ab| {
                    try ab(self.fsm.ctx, batch.items);
                } else {
                    for (batch.items) |ec| {
                        if (ec.entry_type == .command) {
                            try self.fsm.apply_command(self.fsm.ctx, ec.index, ec.term, ec.data);
                        }
                    }
                }
            }

            self.mu.lockUncancelable(self.io);
            if (self.last_applied < end_idx) self.last_applied = end_idx;
            self.commit_cond.broadcast(self.io);
            self.mu.unlock(self.io);
        }
    }

    pub fn waitApplied(self: *RaftCore, target_index: u64, timeout_ms: u64) bool {
        const deadline = nowNs(self.io) + @as(i64, @intCast(timeout_ms * 1_000_000));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        while (self.last_applied < target_index and !self.stopped.load(.acquire)) {
            const rem = deadline - nowNs(self.io);
            if (rem <= 0) return false;
            self.commit_cond.waitTimeout(self.io, &self.mu, .{
                .duration = .{ .raw = Io.Duration.fromNanoseconds(@intCast(rem)), .clock = .awake },
            }) catch {};
        }
        return self.last_applied >= target_index;
    }

    fn stepDownLocked(self: *RaftCore, new_term: u64, new_leader: ?[]const u8) !void {
        self.role = .follower;
        if (new_term > self.current_term) {
            self.current_term = new_term;
            if (self.voted_for) |v| self.allocator.free(v);
            self.voted_for = null;
            try self.store.setUint64("current_term", new_term);
            try self.store.setBytes("voted_for", "");
        }
        if (self.leader_id) |old| self.allocator.free(old);
        self.leader_id = if (new_leader) |nl| try self.allocator.dupe(u8, nl) else null;
    }

    fn persistVoteLocked(self: *RaftCore, term: u64, candidate_id: []const u8) !void {
        if (self.voted_for) |v| self.allocator.free(v);
        self.voted_for = try self.allocator.dupe(u8, candidate_id);
        try self.store.setUint64("current_term", term);
        try self.store.setBytes("voted_for", candidate_id);
    }

    fn setPeerIndexLocked(self: *RaftCore, map: *std.StringHashMap(u64), id: []const u8, val: u64) !void {
        if (map.getPtr(id)) |p| {
            p.* = val;
        } else {
            const k = try self.allocator.dupe(u8, id);
            try map.put(k, val);
        }
    }
};

fn nowNs(io: Io) i64 {
    return @intCast(Io.Clock.awake.now(io).nanoseconds);
}
