const std = @import("std");
const Io = std.Io;
const net_conn = @import("../protocol/net_conn.zig");
const tls = @import("../util/tls.zig");
const raft_log = @import("raft_log.zig");

pub const RpcType = enum(u8) {
    request_vote = 1,
    append_entries = 2,
    install_snapshot = 3,
    timeout_now = 4,
};

pub const RequestVoteReq = struct {
    term: u64,
    candidate_id: []const u8,
    last_log_index: u64,
    last_log_term: u64,
    pre_vote: bool = false,
};

pub const RequestVoteResp = struct {
    term: u64,
    vote_granted: bool,
};

pub const AppendEntriesReq = struct {
    term: u64,
    leader_id: []const u8,
    prev_log_index: u64,
    prev_log_term: u64,
    leader_commit: u64,
    entries: []const raft_log.LogEntry,
};

pub const AppendEntriesResp = struct {
    term: u64,
    success: bool,
    last_log_index: u64,
    conflict_index: u64 = 0,
};

pub const InstallSnapshotReq = struct {
    term: u64,
    leader_id: []const u8,
    last_included_index: u64,
    last_included_term: u64,
    config_bytes: []const u8,
    snapshot_bytes: []const u8,
};

pub const InstallSnapshotResp = struct {
    term: u64,
    success: bool,
};

pub const TimeoutNowReq = struct {
    term: u64,
    leader_id: []const u8,
};

pub const TimeoutNowResp = struct {
    term: u64,
    success: bool,
};

/// Mutual HMAC-SHA256 challenge-response authentication over a connection.
/// Both client and server exchange 32-byte nonces and prove knowledge of `cluster_token` (>= 16 bytes).
pub fn handshakeClient(io: Io, conn: *net_conn.Conn, cluster_token: []const u8) !void {
    if (cluster_token.len < 16) return error.WeakClusterToken;
    var c_nonce: [32]u8 = undefined;
    io.random(&c_nonce);
    try conn.writeAll(&c_nonce);

    var s_frame: [64]u8 = undefined;
    try conn.readExact(&s_frame);
    const s_nonce = s_frame[0..32];
    const s_mac = s_frame[32..64];

    const expected_s_mac = computeAuthMac(cluster_token, "server", s_nonce, &c_nonce);
    if (!std.crypto.timing_safe.eql([32]u8, s_mac.*, expected_s_mac)) {
        return error.AuthenticationFailed;
    }

    const c_mac = computeAuthMac(cluster_token, "client", &c_nonce, s_nonce);
    try conn.writeAll(&c_mac);
}

pub fn handshakeServer(io: Io, conn: *net_conn.Conn, cluster_token: []const u8) !void {
    if (cluster_token.len < 16) return error.WeakClusterToken;
    var c_nonce: [32]u8 = undefined;
    try conn.readExact(&c_nonce);

    var s_nonce: [32]u8 = undefined;
    io.random(&s_nonce);
    const s_mac = computeAuthMac(cluster_token, "server", &s_nonce, &c_nonce);

    var s_frame: [64]u8 = undefined;
    @memcpy(s_frame[0..32], &s_nonce);
    @memcpy(s_frame[32..64], &s_mac);
    try conn.writeAll(&s_frame);

    var c_mac: [32]u8 = undefined;
    try conn.readExact(&c_mac);
    const expected_c_mac = computeAuthMac(cluster_token, "client", &c_nonce, &s_nonce);
    if (!std.crypto.timing_safe.eql([32]u8, c_mac, expected_c_mac)) {
        return error.AuthenticationFailed;
    }
}

fn computeAuthMac(token: []const u8, role: []const u8, my_nonce: *const [32]u8, peer_nonce: *const [32]u8) [32]u8 {
    var h = std.crypto.auth.hmac.sha2.HmacSha256.init(token);
    h.update("slopdb-raft-v1:");
    h.update(role);
    h.update(my_nonce);
    h.update(peer_nonce);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

pub fn writeRpcFrame(conn: *net_conn.Conn, rpc_type: RpcType, payload: []const u8) !void {
    var hdr: [5]u8 = undefined;
    hdr[0] = @intFromEnum(rpc_type);
    std.mem.writeInt(u32, hdr[1..5], @intCast(payload.len), .big);
    try conn.writeAll(&hdr);
    if (payload.len > 0) try conn.writeAll(payload);
}

pub fn readRpcFrame(allocator: std.mem.Allocator, conn: *net_conn.Conn, max_bytes: usize) !struct { rpc_type: RpcType, payload: []u8 } {
    var hdr: [5]u8 = undefined;
    try conn.readExact(&hdr);
    const rpc_type: RpcType = switch (hdr[0]) {
        1 => .request_vote,
        2 => .append_entries,
        3 => .install_snapshot,
        4 => .timeout_now,
        else => return error.InvalidRpcType,
    };
    const len = std.mem.readInt(u32, hdr[1..5], .big);
    if (len > max_bytes) return error.FrameTooLarge;
    const payload = try allocator.alloc(u8, len);
    errdefer allocator.free(payload);
    if (len > 0) try conn.readExact(payload);
    return .{ .rpc_type = rpc_type, .payload = payload };
}

// =============================================================================
// RPC Codecs
// =============================================================================

pub fn encodeRequestVoteReq(allocator: std.mem.Allocator, req: RequestVoteReq) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try appendU64(&buf, allocator, req.term);
    try appendLenStr(&buf, allocator, req.candidate_id);
    try appendU64(&buf, allocator, req.last_log_index);
    try appendU64(&buf, allocator, req.last_log_term);
    try buf.append(allocator, if (req.pre_vote) 1 else 0);
    return buf.toOwnedSlice(allocator);
}

pub fn decodeRequestVoteReq(data: []const u8) !RequestVoteReq {
    var pos: usize = 0;
    const term = try readU64(data, &pos);
    const cid = try readLenStr(data, &pos);
    const lli = try readU64(data, &pos);
    const llt = try readU64(data, &pos);
    if (pos >= data.len) return error.TruncatedRpc;
    return .{
        .term = term,
        .candidate_id = cid,
        .last_log_index = lli,
        .last_log_term = llt,
        .pre_vote = data[pos] != 0,
    };
}

pub fn encodeRequestVoteResp(resp: RequestVoteResp) [9]u8 {
    var out: [9]u8 = undefined;
    std.mem.writeInt(u64, out[0..8], resp.term, .big);
    out[8] = if (resp.vote_granted) 1 else 0;
    return out;
}

pub fn decodeRequestVoteResp(data: []const u8) !RequestVoteResp {
    if (data.len < 9) return error.TruncatedRpc;
    return .{
        .term = std.mem.readInt(u64, data[0..8], .big),
        .vote_granted = data[8] != 0,
    };
}

pub fn encodeAppendEntriesReq(allocator: std.mem.Allocator, req: AppendEntriesReq) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try appendU64(&buf, allocator, req.term);
    try appendLenStr(&buf, allocator, req.leader_id);
    try appendU64(&buf, allocator, req.prev_log_index);
    try appendU64(&buf, allocator, req.prev_log_term);
    try appendU64(&buf, allocator, req.leader_commit);
    try appendU32(&buf, allocator, @intCast(req.entries.len));
    for (req.entries) |e| {
        const enc = try e.encode(allocator);
        defer allocator.free(enc);
        try appendLenStr(&buf, allocator, enc);
    }
    return buf.toOwnedSlice(allocator);
}

pub fn decodeAppendEntriesReq(allocator: std.mem.Allocator, data: []const u8) !struct { req: AppendEntriesReq, owned_entries: []raft_log.LogEntry } {
    var pos: usize = 0;
    const term = try readU64(data, &pos);
    const lid = try readLenStr(data, &pos);
    const pli = try readU64(data, &pos);
    const plt = try readU64(data, &pos);
    const lcommit = try readU64(data, &pos);
    const count = try readU32(data, &pos);
    const entries = try allocator.alloc(raft_log.LogEntry, count);
    var built: usize = 0;
    errdefer {
        for (entries[0..built]) |*e| e.deinit(allocator);
        allocator.free(entries);
    }
    for (0..count) |i| {
        const raw = try readLenStr(data, &pos);
        entries[i] = try raft_log.LogEntry.decode(allocator, raw);
        built += 1;
    }
    return .{
        .req = .{
            .term = term,
            .leader_id = lid,
            .prev_log_index = pli,
            .prev_log_term = plt,
            .leader_commit = lcommit,
            .entries = entries,
        },
        .owned_entries = entries,
    };
}

pub fn encodeAppendEntriesResp(resp: AppendEntriesResp) [25]u8 {
    var out: [25]u8 = undefined;
    std.mem.writeInt(u64, out[0..8], resp.term, .big);
    out[8] = if (resp.success) 1 else 0;
    std.mem.writeInt(u64, out[9..17], resp.last_log_index, .big);
    std.mem.writeInt(u64, out[17..25], resp.conflict_index, .big);
    return out;
}

pub fn decodeAppendEntriesResp(data: []const u8) !AppendEntriesResp {
    if (data.len < 25) return error.TruncatedRpc;
    return .{
        .term = std.mem.readInt(u64, data[0..8], .big),
        .success = data[8] != 0,
        .last_log_index = std.mem.readInt(u64, data[9..17], .big),
        .conflict_index = std.mem.readInt(u64, data[17..25], .big),
    };
}

pub fn encodeInstallSnapshotReq(allocator: std.mem.Allocator, req: InstallSnapshotReq) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try appendU64(&buf, allocator, req.term);
    try appendLenStr(&buf, allocator, req.leader_id);
    try appendU64(&buf, allocator, req.last_included_index);
    try appendU64(&buf, allocator, req.last_included_term);
    try appendLenStr(&buf, allocator, req.config_bytes);
    try appendLenStr(&buf, allocator, req.snapshot_bytes);
    return buf.toOwnedSlice(allocator);
}

pub fn decodeInstallSnapshotReq(data: []const u8) !InstallSnapshotReq {
    var pos: usize = 0;
    return .{
        .term = try readU64(data, &pos),
        .leader_id = try readLenStr(data, &pos),
        .last_included_index = try readU64(data, &pos),
        .last_included_term = try readU64(data, &pos),
        .config_bytes = try readLenStr(data, &pos),
        .snapshot_bytes = try readLenStr(data, &pos),
    };
}

pub fn encodeInstallSnapshotResp(resp: InstallSnapshotResp) [9]u8 {
    var out: [9]u8 = undefined;
    std.mem.writeInt(u64, out[0..8], resp.term, .big);
    out[8] = if (resp.success) 1 else 0;
    return out;
}

pub fn decodeInstallSnapshotResp(data: []const u8) !InstallSnapshotResp {
    if (data.len < 9) return error.TruncatedRpc;
    return .{
        .term = std.mem.readInt(u64, data[0..8], .big),
        .success = data[8] != 0,
    };
}

pub fn encodeTimeoutNowReq(allocator: std.mem.Allocator, req: TimeoutNowReq) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try appendU64(&buf, allocator, req.term);
    try appendLenStr(&buf, allocator, req.leader_id);
    return buf.toOwnedSlice(allocator);
}

pub fn decodeTimeoutNowReq(data: []const u8) !TimeoutNowReq {
    var pos: usize = 0;
    return .{
        .term = try readU64(data, &pos),
        .leader_id = try readLenStr(data, &pos),
    };
}

pub fn encodeTimeoutNowResp(resp: TimeoutNowResp) [9]u8 {
    var out: [9]u8 = undefined;
    std.mem.writeInt(u64, out[0..8], resp.term, .big);
    out[8] = if (resp.success) 1 else 0;
    return out;
}

pub fn decodeTimeoutNowResp(data: []const u8) !TimeoutNowResp {
    if (data.len < 9) return error.TruncatedRpc;
    return .{
        .term = std.mem.readInt(u64, data[0..8], .big),
        .success = data[8] != 0,
    };
}

// =============================================================================
// Abstract RPC Handler + Network Transport
// =============================================================================

pub const RpcHandler = struct {
    ctx: *anyopaque,
    handle_request_vote: *const fn (ctx: *anyopaque, req: RequestVoteReq) RequestVoteResp,
    handle_append_entries: *const fn (ctx: *anyopaque, req: AppendEntriesReq) AppendEntriesResp,
    handle_install_snapshot: *const fn (ctx: *anyopaque, req: InstallSnapshotReq) InstallSnapshotResp,
    handle_timeout_now: *const fn (ctx: *anyopaque, req: TimeoutNowReq) TimeoutNowResp,
};

pub const PeerDialer = struct {
    ctx: *anyopaque,
    send_request_vote: *const fn (ctx: *anyopaque, addr: []const u8, req: RequestVoteReq) anyerror!RequestVoteResp,
    send_append_entries: *const fn (ctx: *anyopaque, addr: []const u8, req: AppendEntriesReq) anyerror!AppendEntriesResp,
    send_install_snapshot: *const fn (ctx: *anyopaque, addr: []const u8, req: InstallSnapshotReq) anyerror!InstallSnapshotResp,
    send_timeout_now: *const fn (ctx: *anyopaque, addr: []const u8, req: TimeoutNowReq) anyerror!TimeoutNowResp,
};

pub const NetworkTransport = struct {
    allocator: std.mem.Allocator,
    io: Io,
    cluster_token: []u8,
    server_tls: ?*const tls.ServerContext = null,
    client_tls: ?*const tls.ClientContext = null,
    stopped: std.atomic.Value(bool),

    pub fn init(
        allocator: std.mem.Allocator,
        io: Io,
        cluster_token: []const u8,
        server_tls: ?*const tls.ServerContext,
        client_tls: ?*const tls.ClientContext,
    ) !*NetworkTransport {
        if (cluster_token.len < 16) return error.WeakClusterToken;
        const t = try allocator.create(NetworkTransport);
        t.* = .{
            .allocator = allocator,
            .io = io,
            .cluster_token = try allocator.dupe(u8, cluster_token),
            .server_tls = server_tls,
            .client_tls = client_tls,
            .stopped = std.atomic.Value(bool).init(false),
        };
        return t;
    }

    pub fn deinit(self: *NetworkTransport) void {
        self.stopped.store(true, .release);
        self.allocator.free(self.cluster_token);
        self.allocator.destroy(self);
    }

    pub fn dialer(self: *NetworkTransport) PeerDialer {
        return .{
            .ctx = self,
            .send_request_vote = sendRvImpl,
            .send_append_entries = sendAeImpl,
            .send_install_snapshot = sendSnapImpl,
            .send_timeout_now = sendToImpl,
        };
    }

    fn dialAndAuth(self: *NetworkTransport, addr: []const u8) !net_conn.Conn {
        const ep = try net_conn.Endpoint.parseUri(addr);
        var conn = try net_conn.Conn.dialEndpoint(self.io, ep);
        errdefer conn.close();
        if (self.client_tls) |cctx| {
            try conn.upgradeClientTls(cctx);
        }
        try handshakeClient(self.io, &conn, self.cluster_token);
        return conn;
    }

    fn sendRvImpl(ctx: *anyopaque, addr: []const u8, req: RequestVoteReq) anyerror!RequestVoteResp {
        const self: *NetworkTransport = @ptrCast(@alignCast(ctx));
        var conn = try self.dialAndAuth(addr);
        defer conn.close();
        const body = try encodeRequestVoteReq(self.allocator, req);
        defer self.allocator.free(body);
        try writeRpcFrame(&conn, .request_vote, body);
        const resp = try readRpcFrame(self.allocator, &conn, 65536);
        defer self.allocator.free(resp.payload);
        return decodeRequestVoteResp(resp.payload);
    }

    fn sendAeImpl(ctx: *anyopaque, addr: []const u8, req: AppendEntriesReq) anyerror!AppendEntriesResp {
        const self: *NetworkTransport = @ptrCast(@alignCast(ctx));
        var conn = try self.dialAndAuth(addr);
        defer conn.close();
        const body = try encodeAppendEntriesReq(self.allocator, req);
        defer self.allocator.free(body);
        try writeRpcFrame(&conn, .append_entries, body);
        const resp = try readRpcFrame(self.allocator, &conn, 65536);
        defer self.allocator.free(resp.payload);
        return decodeAppendEntriesResp(resp.payload);
    }

    fn sendSnapImpl(ctx: *anyopaque, addr: []const u8, req: InstallSnapshotReq) anyerror!InstallSnapshotResp {
        const self: *NetworkTransport = @ptrCast(@alignCast(ctx));
        var conn = try self.dialAndAuth(addr);
        defer conn.close();
        const body = try encodeInstallSnapshotReq(self.allocator, req);
        defer self.allocator.free(body);
        try writeRpcFrame(&conn, .install_snapshot, body);
        const resp = try readRpcFrame(self.allocator, &conn, 65536);
        defer self.allocator.free(resp.payload);
        return decodeInstallSnapshotResp(resp.payload);
    }

    fn sendToImpl(ctx: *anyopaque, addr: []const u8, req: TimeoutNowReq) anyerror!TimeoutNowResp {
        const self: *NetworkTransport = @ptrCast(@alignCast(ctx));
        var conn = try self.dialAndAuth(addr);
        defer conn.close();
        const body = try encodeTimeoutNowReq(self.allocator, req);
        defer self.allocator.free(body);
        try writeRpcFrame(&conn, .timeout_now, body);
        const resp = try readRpcFrame(self.allocator, &conn, 65536);
        defer self.allocator.free(resp.payload);
        return decodeTimeoutNowResp(resp.payload);
    }

    pub fn serveConn(self: *NetworkTransport, conn: *net_conn.Conn, handler: RpcHandler) void {
        if (self.server_tls) |sctx| {
            conn.upgradeServerTls(sctx) catch return;
        }
        handshakeServer(self.io, conn, self.cluster_token) catch return;

        while (!self.stopped.load(.acquire)) {
            const frame = readRpcFrame(self.allocator, conn, 64 * 1024 * 1024) catch return;
            defer self.allocator.free(frame.payload);
            switch (frame.rpc_type) {
                .request_vote => {
                    const req = decodeRequestVoteReq(frame.payload) catch return;
                    const resp = handler.handle_request_vote(handler.ctx, req);
                    const enc = encodeRequestVoteResp(resp);
                    writeRpcFrame(conn, .request_vote, &enc) catch return;
                },
                .append_entries => {
                    const dec = decodeAppendEntriesReq(self.allocator, frame.payload) catch return;
                    defer {
                        for (dec.owned_entries) |*e| e.deinit(self.allocator);
                        self.allocator.free(dec.owned_entries);
                    }
                    const resp = handler.handle_append_entries(handler.ctx, dec.req);
                    const enc = encodeAppendEntriesResp(resp);
                    writeRpcFrame(conn, .append_entries, &enc) catch return;
                },
                .install_snapshot => {
                    const req = decodeInstallSnapshotReq(frame.payload) catch return;
                    const resp = handler.handle_install_snapshot(handler.ctx, req);
                    const enc = encodeInstallSnapshotResp(resp);
                    writeRpcFrame(conn, .install_snapshot, &enc) catch return;
                },
                .timeout_now => {
                    const req = decodeTimeoutNowReq(frame.payload) catch return;
                    const resp = handler.handle_timeout_now(handler.ctx, req);
                    const enc = encodeTimeoutNowResp(resp);
                    writeRpcFrame(conn, .timeout_now, &enc) catch return;
                },
            }
        }
    }

    const WorkerCtx = struct {
        transport: *NetworkTransport,
        conn: net_conn.Conn,
        handler: RpcHandler,
    };

    fn workerThread(ctx: *WorkerCtx) void {
        const t = ctx.transport;
        var c = ctx.conn;
        const h = ctx.handler;
        t.allocator.destroy(ctx);
        defer c.close();
        t.serveConn(&c, h);
    }

    pub fn serve(self: *NetworkTransport, listener: *net_conn.Listener, handler: RpcHandler) void {
        while (!self.stopped.load(.acquire)) {
            const conn = listener.accept() catch {
                if (self.stopped.load(.acquire)) return;
                continue;
            };
            const ctx = self.allocator.create(WorkerCtx) catch {
                var c = conn;
                c.close();
                continue;
            };
            ctx.* = .{ .transport = self, .conn = conn, .handler = handler };
            const th = std.Thread.spawn(.{}, workerThread, .{ctx}) catch {
                ctx.conn.close();
                self.allocator.destroy(ctx);
                continue;
            };
            th.detach();
        }
    }
};

fn appendU32(buf: *std.ArrayList(u8), alloc: std.mem.Allocator, v: u32) !void {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, v, .big);
    try buf.appendSlice(alloc, &b);
}

fn appendU64(buf: *std.ArrayList(u8), alloc: std.mem.Allocator, v: u64) !void {
    var b: [8]u8 = undefined;
    std.mem.writeInt(u64, &b, v, .big);
    try buf.appendSlice(alloc, &b);
}

fn appendLenStr(buf: *std.ArrayList(u8), alloc: std.mem.Allocator, s: []const u8) !void {
    try appendU32(buf, alloc, @intCast(s.len));
    try buf.appendSlice(alloc, s);
}

fn readU32(data: []const u8, pos: *usize) !u32 {
    if (pos.* + 4 > data.len) return error.TruncatedRpc;
    const v = std.mem.readInt(u32, data[pos.*..][0..4], .big);
    pos.* += 4;
    return v;
}

fn readU64(data: []const u8, pos: *usize) !u64 {
    if (pos.* + 8 > data.len) return error.TruncatedRpc;
    const v = std.mem.readInt(u64, data[pos.*..][0..8], .big);
    pos.* += 8;
    return v;
}

fn readLenStr(data: []const u8, pos: *usize) ![]const u8 {
    const len = try readU32(data, pos);
    if (pos.* + len > data.len) return error.TruncatedRpc;
    const s = data[pos.* .. pos.* + len];
    pos.* += len;
    return s;
}

test "Raft transport mutual HMAC-SHA256 authentication over socketpair" {
    const token = "super-secret-cluster-token-2026";
    const pair = try net_conn.Conn.socketPair(std.testing.io);

    const SrvCtx = struct {
        conn: net_conn.Conn,
        token: []const u8,
        fn run(self: *@This()) void {
            defer self.conn.close();
            handshakeServer(std.testing.io, &self.conn, self.token) catch {};
            const frame = readRpcFrame(std.testing.allocator, &self.conn, 4096) catch return;
            defer std.testing.allocator.free(frame.payload);
            const enc = encodeRequestVoteResp(.{ .term = 7, .vote_granted = true });
            writeRpcFrame(&self.conn, .request_vote, &enc) catch {};
        }
    };
    var sctx = SrvCtx{ .conn = pair[0], .token = token };
    const th = try std.Thread.spawn(.{}, SrvCtx.run, .{&sctx});

    {
        var cli = pair[1];
        defer cli.close();
        try handshakeClient(std.testing.io, &cli, token);
        const req = try encodeRequestVoteReq(std.testing.allocator, .{
            .term = 7,
            .candidate_id = "n1",
            .last_log_index = 10,
            .last_log_term = 6,
        });
        defer std.testing.allocator.free(req);
        try writeRpcFrame(&cli, .request_vote, req);
        const resp_frame = try readRpcFrame(std.testing.allocator, &cli, 4096);
        defer std.testing.allocator.free(resp_frame.payload);
        const resp = try decodeRequestVoteResp(resp_frame.payload);
        try std.testing.expectEqual(@as(u64, 7), resp.term);
        try std.testing.expect(resp.vote_granted);
    }
    th.join();
}
