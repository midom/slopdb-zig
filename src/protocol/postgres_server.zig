const std = @import("std");
const Io = std.Io;
const db_mod = @import("../db/database.zig");
const value_mod = @import("../sql/value.zig");
const ast = @import("../sql/ast.zig");
const parser = @import("../sql/parser.zig");
const tokenizer = @import("../sql/tokenizer.zig");
const result_mod = @import("../sql/result.zig");
const catalog_mod = @import("../sql/catalog.zig");
const functions_mod = @import("../sql/functions.zig");
const tls = @import("../util/tls.zig");
const net_conn = @import("net_conn.zig");

const Database = db_mod.Database;
const Session = db_mod.Session;
const Value = value_mod.Value;

pub const PROTOCOL_V3: u32 = 196608;
pub const SSL_REQUEST_CODE: u32 = 80877103;
pub const GSSENC_REQUEST_CODE: u32 = 80877104;
pub const CANCEL_REQUEST_CODE: u32 = 80877102;

// PostgreSQL Type OIDs
pub const OID_BOOL: i32 = 16;
pub const OID_BYTEA: i32 = 17;
pub const OID_NAME: i32 = 19;
pub const OID_INT8: i32 = 20;
pub const OID_INT2: i32 = 21;
pub const OID_INT4: i32 = 23;
pub const OID_TEXT: i32 = 25;
pub const OID_OID: i32 = 26;
pub const OID_JSON: i32 = 114;
pub const OID_FLOAT4: i32 = 700;
pub const OID_FLOAT8: i32 = 701;
pub const OID_VARCHAR: i32 = 1043;
pub const OID_DATE: i32 = 1082;
pub const OID_TIME: i32 = 1083;
pub const OID_TIMESTAMP: i32 = 1114;
pub const OID_TIMESTAMPTZ: i32 = 1184;
pub const OID_INTERVAL: i32 = 1186;
pub const OID_TIMETZ: i32 = 1266;
pub const OID_NUMERIC: i32 = 1700;
pub const OID_UUID: i32 = 2950;
pub const OID_JSONB: i32 = 3802;

pub const PG_BINARY_HEADER = "PGCOPY\n\xff\r\n\x00";

pub const Config = struct {
    username: []const u8 = "slopdb",
    password: []const u8 = "",
    database: []const u8 = "slopdb",
    tls_ctx: ?*const tls.ServerContext = null,
    require_tls: bool = false,
    max_message_bytes: usize = 64 * 1024 * 1024,
    max_prepared_statements: usize = 1024,
    max_connections: usize = 1024,
};

const CancelEntry = struct {
    secret: i32,
    session: *Session,
};

const PreparedStmt = struct {
    sql_text: []u8,
    translated_sql: []u8,
    parsed: ast.ParsedStatement,
    /// Maps each internal `?` index to 0-based PG `$k` index (`k - 1`).
    param_map: []usize,
    declared_param_oids: []i32,
    pg_param_count: usize,

    fn deinit(self: *PreparedStmt, allocator: std.mem.Allocator) void {
        allocator.free(self.sql_text);
        allocator.free(self.translated_sql);
        self.parsed.deinit();
        allocator.free(self.param_map);
        allocator.free(self.declared_param_oids);
    }
};

const Portal = struct {
    stmt_name: []u8,
    bound_params: []Value,
    result_formats: []i16,
    cached_result: ?result_mod.ExecResult = null,
    cursor: usize = 0,
    executed: bool = false,

    fn deinit(self: *Portal, allocator: std.mem.Allocator) void {
        allocator.free(self.stmt_name);
        value_mod.freeRow(allocator, self.bound_params);
        allocator.free(self.result_formats);
        if (self.cached_result) |*r| r.deinit();
    }
};

pub const PostgresServer = struct {
    allocator: std.mem.Allocator,
    io: Io,
    db: *Database,
    cfg: Config,
    stopped: std.atomic.Value(bool),
    active_conns: std.atomic.Value(usize),
    next_pid: std.atomic.Value(i32),
    cancel_mu: Io.Mutex,
    cancel_map: std.AutoHashMap(i32, CancelEntry),

    pub fn init(allocator: std.mem.Allocator, io: Io, db: *Database, cfg: Config) !*PostgresServer {
        const s = try allocator.create(PostgresServer);
        s.* = .{
            .allocator = allocator,
            .io = io,
            .db = db,
            .cfg = cfg,
            .stopped = std.atomic.Value(bool).init(false),
            .active_conns = std.atomic.Value(usize).init(0),
            .next_pid = std.atomic.Value(i32).init(1000),
            .cancel_mu = Io.Mutex.init,
            .cancel_map = std.AutoHashMap(i32, CancelEntry).init(allocator),
        };
        return s;
    }

    pub fn deinit(self: *PostgresServer) void {
        self.stopped.store(true, .release);
        self.cancel_map.deinit();
        self.allocator.destroy(self);
    }

    pub fn stop(self: *PostgresServer) void {
        self.stopped.store(true, .release);
    }

    pub fn serveConn(self: *PostgresServer, conn: net_conn.Conn) void {
        var c = conn;
        _ = self.active_conns.fetchAdd(1, .acq_rel);
        defer {
            c.close();
            _ = self.active_conns.fetchSub(1, .acq_rel);
        }
        self.handleConnection(&c) catch {};
    }

    pub fn serve(self: *PostgresServer, listener: *net_conn.Listener) void {
        while (!self.stopped.load(.acquire)) {
            const conn = listener.accept() catch {
                if (self.stopped.load(.acquire)) return;
                continue;
            };
            if (self.active_conns.load(.acquire) >= self.cfg.max_connections) {
                var c = conn;
                c.close();
                continue;
            }
            const ctx = self.allocator.create(ConnWorkerCtx) catch {
                var c = conn;
                c.close();
                continue;
            };
            ctx.* = .{ .server = self, .conn = conn };
            const th = std.Thread.spawn(.{}, handleConnThread, .{ctx}) catch {
                ctx.conn.close();
                self.allocator.destroy(ctx);
                continue;
            };
            th.detach();
        }
    }

    const ConnWorkerCtx = struct {
        server: *PostgresServer,
        conn: net_conn.Conn,
    };

    fn handleConnThread(ctx: *ConnWorkerCtx) void {
        const srv = ctx.server;
        var conn = ctx.conn;
        srv.allocator.destroy(ctx);
        _ = srv.active_conns.fetchAdd(1, .acq_rel);
        defer {
            conn.close();
            _ = srv.active_conns.fetchSub(1, .acq_rel);
        }
        srv.handleConnection(&conn) catch {};
    }

    fn handleConnection(self: *PostgresServer, conn: *net_conn.Conn) !void {
        const alloc = self.allocator;

        // 1. Startup negotiation loop (SSLRequest / GSSENCRequest / CancelRequest / StartupMessage)
        var user: []u8 = &.{};
        defer if (user.len > 0) alloc.free(user);
        var database: []u8 = &.{};
        defer if (database.len > 0) alloc.free(database);
        var app_name: []u8 = &.{};
        defer if (app_name.len > 0) alloc.free(app_name);

        while (true) {
            var hdr: [8]u8 = undefined;
            conn.readExact(&hdr) catch return;
            const total_len = std.mem.readInt(u32, hdr[0..4], .big);
            const code = std.mem.readInt(u32, hdr[4..8], .big);
            if (total_len < 8 or total_len > 65536) return;

            if (code == SSL_REQUEST_CODE) {
                if (self.cfg.tls_ctx) |tctx| {
                    try conn.writeAll("S");
                    try conn.upgradeServerTls(tctx);
                } else {
                    try conn.writeAll("N");
                }
                continue;
            }
            if (code == GSSENC_REQUEST_CODE) {
                try conn.writeAll("N");
                continue;
            }
            if (code == CANCEL_REQUEST_CODE) {
                if (total_len == 16) {
                    var cbuf: [8]u8 = undefined;
                    conn.readExact(&cbuf) catch return;
                    const pid = std.mem.readInt(i32, cbuf[0..4], .big);
                    const secret = std.mem.readInt(i32, cbuf[4..8], .big);
                    self.cancel_mu.lockUncancelable(self.io);
                    if (self.cancel_map.get(pid)) |ce| {
                        if (ce.secret == secret) {
                            ce.session.cancel();
                        }
                    }
                    self.cancel_mu.unlock(self.io);
                }
                return;
            }
            if (code != PROTOCOL_V3) {
                try sendErrorResponse(alloc, conn, "0A000", "unsupported frontend protocol version");
                return;
            }

            const body_len = total_len - 8;
            const body = try alloc.alloc(u8, body_len);
            defer alloc.free(body);
            if (body_len > 0) try conn.readExact(body);

            // Parse key\0val\0...\0
            var pos: usize = 0;
            while (pos < body.len and body[pos] != 0) {
                const k_end = std.mem.indexOfScalarPos(u8, body, pos, 0) orelse break;
                const k = body[pos..k_end];
                pos = k_end + 1;
                if (pos >= body.len) break;
                const v_end = std.mem.indexOfScalarPos(u8, body, pos, 0) orelse break;
                const v = body[pos..v_end];
                pos = v_end + 1;
                if (std.mem.eql(u8, k, "user")) {
                    if (user.len > 0) alloc.free(user);
                    user = try alloc.dupe(u8, v);
                } else if (std.mem.eql(u8, k, "database")) {
                    if (database.len > 0) alloc.free(database);
                    database = try alloc.dupe(u8, v);
                } else if (std.mem.eql(u8, k, "application_name")) {
                    if (app_name.len > 0) alloc.free(app_name);
                    app_name = try alloc.dupe(u8, v);
                }
            }
            break;
        }

        if (self.cfg.require_tls and !conn.isTls()) {
            try sendErrorResponse(alloc, conn, "28000", "SSL/TLS connection is required");
            return;
        }

        // 2. Authentication (Trust when password empty, SCRAM-SHA-256 when set)
        if (self.cfg.password.len > 0) {
            const expected_user = self.cfg.username;
            if (expected_user.len > 0 and !std.mem.eql(u8, user, expected_user)) {
                try sendErrorResponse(alloc, conn, "28P01", "password authentication failed");
                return;
            }
            const ok = try self.performScramSha256(conn);
            if (!ok) {
                try sendErrorResponse(alloc, conn, "28P01", "password authentication failed");
                return;
            }
        }

        // Send AuthenticationOk
        try writeMsg(alloc, conn, 'R', &[_]u8{ 0, 0, 0, 0 });

        // 3. Create Session & register backend cancel key
        const sess = try self.db.newSession(.postgres);
        defer sess.close();
        if (database.len > 0) {
            try sess.setDatabase(database);
        } else if (self.cfg.database.len > 0) {
            try sess.setDatabase(self.cfg.database);
        }

        const pid = self.next_pid.fetchAdd(1, .acq_rel);
        var secret_bytes: [4]u8 = undefined;
        self.io.random(&secret_bytes);
        const secret = std.mem.readInt(i32, &secret_bytes, .big);

        self.cancel_mu.lockUncancelable(self.io);
        self.cancel_map.put(pid, .{ .secret = secret, .session = sess }) catch {};
        self.cancel_mu.unlock(self.io);
        defer {
            self.cancel_mu.lockUncancelable(self.io);
            _ = self.cancel_map.remove(pid);
            self.cancel_mu.unlock(self.io);
        }

        // 4. Send ParameterStatus messages + BackendKeyData + ReadyForQuery
        try sendParameterStatus(alloc, conn, "server_version", "15.0 (SlopDB)");
        try sendParameterStatus(alloc, conn, "server_encoding", "UTF8");
        try sendParameterStatus(alloc, conn, "client_encoding", "UTF8");
        try sendParameterStatus(alloc, conn, "DateStyle", "ISO, MDY");
        try sendParameterStatus(alloc, conn, "TimeZone", "UTC");
        try sendParameterStatus(alloc, conn, "integer_datetimes", "on");
        try sendParameterStatus(alloc, conn, "standard_conforming_strings", "on");
        try sendParameterStatus(alloc, conn, "application_name", if (app_name.len > 0) app_name else "");
        try sendParameterStatus(alloc, conn, "session_authorization", if (user.len > 0) user else self.cfg.username);

        var bkd: [8]u8 = undefined;
        std.mem.writeInt(i32, bkd[0..4], pid, .big);
        std.mem.writeInt(i32, bkd[4..8], secret, .big);
        try writeMsg(alloc, conn, 'K', &bkd);

        var state = ConnState{
            .server = self,
            .conn = conn,
            .session = sess,
            .stmts = std.StringHashMap(PreparedStmt).init(alloc),
            .portals = std.StringHashMap(Portal).init(alloc),
        };
        defer state.deinit();

        try state.sendReadyForQuery();

        // 5. Main message loop
        while (!self.stopped.load(.acquire)) {
            var mhdr: [5]u8 = undefined;
            conn.readExact(&mhdr) catch return;
            const msg_type = mhdr[0];
            const mlen = std.mem.readInt(u32, mhdr[1..5], .big);
            if (mlen < 4 or mlen - 4 > self.cfg.max_message_bytes) {
                try sendErrorResponse(alloc, conn, "08P01", "invalid message length");
                return;
            }
            const payload_len = mlen - 4;
            const payload = try alloc.alloc(u8, payload_len);
            defer alloc.free(payload);
            if (payload_len > 0) {
                conn.readExact(payload) catch return;
            }

            // If extended query pipeline hit an error, ignore messages until Sync ('S') or Terminate ('X')
            if (state.ignore_until_sync and msg_type != 'S' and msg_type != 'X' and msg_type != 'Q') {
                continue;
            }

            switch (msg_type) {
                'Q' => try state.handleSimpleQuery(payload),
                'P' => try state.handleParse(payload),
                'B' => try state.handleBind(payload),
                'D' => try state.handleDescribe(payload),
                'E' => try state.handleExecute(payload),
                'C' => try state.handleClose(payload),
                'H' => {}, // Flush
                'S' => {
                    state.ignore_until_sync = false;
                    try state.sendReadyForQuery();
                },
                'X' => return,
                else => {
                    try sendErrorResponse(alloc, conn, "08P01", "unsupported frontend message type");
                    try state.sendReadyForQuery();
                },
            }
        }
    }

    fn performScramSha256(self: *PostgresServer, conn: *net_conn.Conn) !bool {
        const alloc = self.allocator;

        // 1. AuthenticationSASL (10) listing SCRAM-SHA-256
        var sasl_init: [4 + 14 + 1]u8 = undefined;
        std.mem.writeInt(u32, sasl_init[0..4], 10, .big);
        @memcpy(sasl_init[4..18], "SCRAM-SHA-256\x00");
        sasl_init[18] = 0;
        try writeMsg(alloc, conn, 'R', &sasl_init);

        // 2. Read SASLInitialResponse ('p')
        var hdr: [5]u8 = undefined;
        conn.readExact(&hdr) catch return false;
        if (hdr[0] != 'p') return false;
        const mlen = std.mem.readInt(u32, hdr[1..5], .big);
        if (mlen < 4 or mlen > 65536) return false;
        const body = try alloc.alloc(u8, mlen - 4);
        defer alloc.free(body);
        conn.readExact(body) catch return false;

        const mech_end = std.mem.indexOfScalar(u8, body, 0) orelse return false;
        if (!std.mem.eql(u8, body[0..mech_end], "SCRAM-SHA-256")) return false;
        if (mech_end + 5 > body.len) return false;
        const resp_len = std.mem.readInt(i32, body[mech_end + 1 ..][0..4], .big);
        if (resp_len < 0 or mech_end + 5 + @as(usize, @intCast(resp_len)) > body.len) return false;
        const client_first = body[mech_end + 5 .. mech_end + 5 + @as(usize, @intCast(resp_len))];

        // Strip GS2 header (e.g. "n,,")
        const c1 = std.mem.indexOfScalar(u8, client_first, ',') orelse return false;
        const c2 = std.mem.indexOfScalarPos(u8, client_first, c1 + 1, ',') orelse return false;
        const client_first_bare = client_first[c2 + 1 ..];

        // Extract client nonce r=...
        const client_nonce = extractScramAttr(client_first_bare, 'r') orelse return false;

        // Generate 18-byte server nonce + 16-byte salt
        var snonce_raw: [18]u8 = undefined;
        var salt_raw: [16]u8 = undefined;
        self.io.random(&snonce_raw);
        self.io.random(&salt_raw);

        var snonce_b64: [24]u8 = undefined;
        const snonce = std.base64.standard.Encoder.encode(&snonce_b64, &snonce_raw);
        var salt_b64: [24]u8 = undefined;
        const salt_str = std.base64.standard.Encoder.encode(&salt_b64, &salt_raw);

        const combined_nonce = try std.fmt.allocPrint(alloc, "{s}{s}", .{ client_nonce, snonce });
        defer alloc.free(combined_nonce);

        const iterations: u32 = 4096;
        const server_first = try std.fmt.allocPrint(alloc, "r={s},s={s},i={d}", .{ combined_nonce, salt_str, iterations });
        defer alloc.free(server_first);

        // 3. Send AuthenticationSASLContinue (11)
        const cont_buf = try alloc.alloc(u8, 4 + server_first.len);
        defer alloc.free(cont_buf);
        std.mem.writeInt(u32, cont_buf[0..4], 11, .big);
        @memcpy(cont_buf[4..], server_first);
        try writeMsg(alloc, conn, 'R', cont_buf);

        // 4. Read SASLResponse ('p') -> client-final-message
        conn.readExact(&hdr) catch return false;
        if (hdr[0] != 'p') return false;
        const mlen2 = std.mem.readInt(u32, hdr[1..5], .big);
        if (mlen2 < 4 or mlen2 > 65536) return false;
        const client_final = try alloc.alloc(u8, mlen2 - 4);
        defer alloc.free(client_final);
        conn.readExact(client_final) catch return false;

        const r_attr = extractScramAttr(client_final, 'r') orelse return false;
        if (!std.mem.eql(u8, r_attr, combined_nonce)) return false;

        const p_pos = std.mem.indexOf(u8, client_final, ",p=") orelse return false;
        const client_final_no_proof = client_final[0..p_pos];
        const proof_b64 = client_final[p_pos + 3 ..];
        var client_proof: [32]u8 = undefined;
        const decoded_len = std.base64.standard.Decoder.calcSizeForSlice(proof_b64) catch return false;
        if (decoded_len != 32) return false;
        std.base64.standard.Decoder.decode(&client_proof, proof_b64) catch return false;

        // Compute PBKDF2-HMAC-SHA256
        var salted_pw: [32]u8 = undefined;
        std.crypto.pwhash.pbkdf2(&salted_pw, self.cfg.password, &salt_raw, iterations, std.crypto.auth.hmac.sha2.HmacSha256) catch return false;

        var client_key: [32]u8 = undefined;
        std.crypto.auth.hmac.sha2.HmacSha256.create(&client_key, "Client Key", &salted_pw);
        var stored_key: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(&client_key, &stored_key, .{});
        var server_key: [32]u8 = undefined;
        std.crypto.auth.hmac.sha2.HmacSha256.create(&server_key, "Server Key", &salted_pw);

        const auth_msg = try std.fmt.allocPrint(alloc, "{s},{s},{s}", .{ client_first_bare, server_first, client_final_no_proof });
        defer alloc.free(auth_msg);

        var client_sig: [32]u8 = undefined;
        std.crypto.auth.hmac.sha2.HmacSha256.create(&client_sig, auth_msg, &stored_key);

        var recovered_key: [32]u8 = undefined;
        for (0..32) |i| recovered_key[i] = client_proof[i] ^ client_sig[i];
        var check_stored: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(&recovered_key, &check_stored, .{});

        if (!std.crypto.timing_safe.eql([32]u8, check_stored, stored_key)) return false;

        var server_sig: [32]u8 = undefined;
        std.crypto.auth.hmac.sha2.HmacSha256.create(&server_sig, auth_msg, &server_key);
        var ssig_b64: [44]u8 = undefined;
        const ssig_str = std.base64.standard.Encoder.encode(&ssig_b64, &server_sig);

        const server_final = try std.fmt.allocPrint(alloc, "v={s}", .{ssig_str});
        defer alloc.free(server_final);

        // 5. Send AuthenticationSASLFinal (12)
        const fin_buf = try alloc.alloc(u8, 4 + server_final.len);
        defer alloc.free(fin_buf);
        std.mem.writeInt(u32, fin_buf[0..4], 12, .big);
        @memcpy(fin_buf[4..], server_final);
        try writeMsg(alloc, conn, 'R', fin_buf);

        return true;
    }
};

const ConnState = struct {
    server: *PostgresServer,
    conn: *net_conn.Conn,
    session: *Session,
    stmts: std.StringHashMap(PreparedStmt),
    portals: std.StringHashMap(Portal),
    tx_failed: bool = false,
    ignore_until_sync: bool = false,

    fn deinit(self: *ConnState) void {
        const alloc = self.server.allocator;
        var pit = self.portals.iterator();
        while (pit.next()) |e| {
            alloc.free(e.key_ptr.*);
            e.value_ptr.deinit(alloc);
        }
        self.portals.deinit();

        var sit = self.stmts.iterator();
        while (sit.next()) |e| {
            alloc.free(e.key_ptr.*);
            e.value_ptr.deinit(alloc);
        }
        self.stmts.deinit();
    }

    fn readyStatus(self: *const ConnState) u8 {
        if (self.tx_failed) return 'E';
        if (self.session.in_tx) return 'T';
        return 'I';
    }

    fn sendReadyForQuery(self: *ConnState) !void {
        const st = [_]u8{self.readyStatus()};
        try writeMsg(self.server.allocator, self.conn, 'Z', &st);
        try self.conn.flush();
    }

    fn handleSimpleQuery(self: *ConnState, payload: []const u8) !void {
        const alloc = self.server.allocator;
        const sql_raw = trimCString(payload);
        const trimmed = std.mem.trim(u8, sql_raw, " \t\r\n");
        if (trimmed.len == 0) {
            try writeMsg(alloc, self.conn, 'I', &.{});
            try self.sendReadyForQuery();
            return;
        }

        var stmts = try tokenizer.splitStatements(alloc, sql_raw, false);
        defer stmts.deinit(alloc);

        if (stmts.items.len == 0) {
            try writeMsg(alloc, self.conn, 'I', &.{});
            try self.sendReadyForQuery();
            return;
        }

        for (stmts.items) |stmt_sql| {
            const st = std.mem.trim(u8, stmt_sql, " \t\r\n;");
            if (st.len == 0) continue;

            if (self.tx_failed) {
                if (isRollbackStmt(st)) {
                    var res = self.session.exec(st, &.{}) catch |err| {
                        try self.sendSqlError(err);
                        break;
                    };
                    defer res.deinit();
                    if (!self.session.in_tx or isRollbackToSavepoint(st)) {
                        self.tx_failed = false;
                    }
                    try self.sendCommandComplete(st, &res);
                    continue;
                } else {
                    try sendErrorResponse(alloc, self.conn, "25P02", "current transaction is aborted, commands ignored until end of transaction block");
                    break;
                }
            }

            // COPY ... FROM STDIN / TO STDOUT
            if (std.ascii.startsWithIgnoreCase(st, "COPY ")) {
                if (try self.tryHandleCopy(st)) continue;
            }

            // PG compatibility no-op statements (SET extra_float_digits, DEALLOCATE, DISCARD ALL, etc.)
            if (try self.tryHandlePgCompat(st)) continue;

            var cursor = self.session.openCursor(st, &.{}) catch |err| {
                if (self.session.in_tx) self.tx_failed = true;
                try self.sendSqlError(err);
                break;
            };
            defer cursor.deinit();

            if (cursor.commitPosition()) |cp| {
                try sendParameterStatus(alloc, self.conn, "slopdb_commit_position", cp);
            }

            if (cursor.columns().len > 0) {
                switch (cursor) {
                    .buffered => |*b| try self.sendRowDescription(&b.res, &.{}),
                    .streaming => try self.sendRowDescriptionCols(cursor.columns(), &.{}),
                }
                while (try cursor.next()) |nr| {
                    defer if (nr.owned) value_mod.freeRow(alloc, @constCast(nr.values));
                    try self.sendSingleDataRow(nr.values, cursor.columns(), &.{});
                }
            }
            try self.sendCommandCompleteCursor(st, &cursor);
        }

        try self.sendReadyForQuery();
    }

    fn tryHandlePgCompat(self: *ConnState, st: []const u8) !bool {
        const alloc = self.server.allocator;
        if (std.ascii.startsWithIgnoreCase(st, "DEALLOCATE ")) {
            const rest = std.mem.trim(u8, st[11..], " \t;");
            if (std.ascii.eqlIgnoreCase(rest, "ALL")) {
                var sit = self.stmts.iterator();
                while (sit.next()) |e| {
                    alloc.free(e.key_ptr.*);
                    e.value_ptr.deinit(alloc);
                }
                self.stmts.clearRetainingCapacity();
            } else {
                const name = if (std.ascii.startsWithIgnoreCase(rest, "PREPARE ")) std.mem.trim(u8, rest[8..], " \t\"") else std.mem.trim(u8, rest, " \t\"");
                if (self.stmts.fetchRemove(name)) |rem| {
                    alloc.free(rem.key);
                    var v = rem.value;
                    v.deinit(alloc);
                }
            }
            try sendCommandCompleteTag(alloc, self.conn, "DEALLOCATE");
            return true;
        }
        if (std.ascii.eqlIgnoreCase(st, "DISCARD ALL")) {
            var pit = self.portals.iterator();
            while (pit.next()) |e| {
                alloc.free(e.key_ptr.*);
                e.value_ptr.deinit(alloc);
            }
            self.portals.clearRetainingCapacity();
            var sit = self.stmts.iterator();
            while (sit.next()) |e| {
                alloc.free(e.key_ptr.*);
                e.value_ptr.deinit(alloc);
            }
            self.stmts.clearRetainingCapacity();
            try sendCommandCompleteTag(alloc, self.conn, "DISCARD ALL");
            return true;
        }
        if (std.ascii.startsWithIgnoreCase(st, "SET ")) {
            const rest = std.mem.trim(u8, st[4..], " \t;");
            if (std.ascii.startsWithIgnoreCase(rest, "extra_float_digits") or
                std.ascii.startsWithIgnoreCase(rest, "client_encoding") or
                std.ascii.startsWithIgnoreCase(rest, "application_name") or
                std.ascii.startsWithIgnoreCase(rest, "search_path") or
                std.ascii.startsWithIgnoreCase(rest, "DateStyle") or
                std.ascii.startsWithIgnoreCase(rest, "TimeZone") or
                std.ascii.startsWithIgnoreCase(rest, "standard_conforming_strings"))
            {
                try sendCommandCompleteTag(alloc, self.conn, "SET");
                return true;
            }
        }
        return false;
    }

    // -------------------------------------------------------------------------
    // Extended Query Protocol (Parse / Bind / Describe / Execute / Close)
    // -------------------------------------------------------------------------

    fn handleParse(self: *ConnState, payload: []const u8) !void {
        const alloc = self.server.allocator;
        const name_end = std.mem.indexOfScalar(u8, payload, 0) orelse {
            try self.failExtended("08P01", "malformed Parse message");
            return;
        };
        const stmt_name = payload[0..name_end];
        var pos = name_end + 1;
        const q_end = std.mem.indexOfScalarPos(u8, payload, pos, 0) orelse {
            try self.failExtended("08P01", "malformed Parse query");
            return;
        };
        const sql_text = payload[pos..q_end];
        pos = q_end + 1;

        var n_oids: usize = 0;
        var oids: []i32 = &.{};
        if (pos + 2 <= payload.len) {
            n_oids = std.mem.readInt(u16, payload[pos..][0..2], .big);
            pos += 2;
            if (pos + n_oids * 4 <= payload.len and n_oids > 0) {
                oids = try alloc.alloc(i32, n_oids);
                for (0..n_oids) |i| {
                    oids[i] = std.mem.readInt(i32, payload[pos + i * 4 ..][0..4], .big);
                }
            }
        }
        errdefer if (oids.len > 0) alloc.free(oids);

        if (stmt_name.len > 0 and !self.stmts.contains(stmt_name) and self.stmts.count() >= self.server.cfg.max_prepared_statements) {
            try self.failExtended("54000", "max prepared statements reached");
            return;
        }

        // Translate PG $1..$n placeholders into ordered `?` with param_map
        const trans = translatePgPlaceholders(alloc, sql_text) catch {
            try self.failExtended("42601", "invalid parameter syntax");
            return;
        };
        errdefer {
            alloc.free(trans.sql);
            alloc.free(trans.param_map);
        }

        const parsed = parser.parse(alloc, trans.sql, .{ .dialect = .postgres }) catch |err| {
            alloc.free(trans.sql);
            alloc.free(trans.param_map);
            if (oids.len > 0) alloc.free(oids);
            try self.failExtendedSql(err);
            return;
        };

        const pg_count = @max(trans.max_param, n_oids);

        // Allocate final parameter OID slice of length pg_count and infer unspecified (0) OIDs from AST + catalog
        const final_oids = try alloc.alloc(i32, pg_count);
        errdefer alloc.free(final_oids);
        @memset(final_oids, 0);
        for (0..@min(oids.len, pg_count)) |i| final_oids[i] = oids[i];
        if (oids.len > 0) alloc.free(oids);
        if (pg_count > 0) {
            self.inferStatementParamOids(parsed.stmt, trans.param_map, final_oids);
        }

        // Replace existing statement of same name
        if (self.stmts.fetchRemove(stmt_name)) |rem| {
            alloc.free(rem.key);
            var old = rem.value;
            old.deinit(alloc);
        }

        const key_copy = try alloc.dupe(u8, stmt_name);
        try self.stmts.put(key_copy, .{
            .sql_text = try alloc.dupe(u8, sql_text),
            .translated_sql = trans.sql,
            .parsed = parsed,
            .param_map = trans.param_map,
            .declared_param_oids = final_oids,
            .pg_param_count = pg_count,
        });

        try writeMsg(alloc, self.conn, '1', &.{}); // ParseComplete
    }

    fn inferStatementParamOids(self: *ConnState, stmt: ast.Statement, param_map: []const usize, out_oids: []i32) void {
        self.server.db.catalog_mu.lockSharedUncancelable(self.server.io);
        defer self.server.db.catalog_mu.unlockShared(self.server.io);
        const cat = &self.server.db.catalog;
        const cur_schema = self.session.current_schema;

        switch (stmt) {
            .insert => |ins| {
                const canon = catalog_mod.Catalog.canonicalName(self.server.allocator, ins.schema, ins.table, cur_schema) catch return;
                defer self.server.allocator.free(canon);
                const tbl = cat.getTable(canon) orelse return;
                for (ins.values) |row_exprs| {
                    for (row_exprs, 0..) |e, ci| {
                        const col_opt: ?*const catalog_mod.ColumnInfo = if (ins.columns.len > 0) blk: {
                            if (ci >= ins.columns.len) break :blk null;
                            const idx = tbl.findColumnIndex(ins.columns[ci]) orelse break :blk null;
                            break :blk &tbl.columns.items[idx];
                        } else if (ci < tbl.columns.items.len) &tbl.columns.items[ci] else null;
                        if (col_opt) |col| {
                            inferExprParamOidWithTarget(e, typeSpecToOid(col.type_spec), tbl, param_map, out_oids);
                        } else {
                            inferExprParamOids(e, tbl, param_map, out_oids);
                        }
                    }
                }
                if (ins.select) |sq| self.inferQueryParamOids(sq, cat, cur_schema, param_map, out_oids);
            },
            .update => |upd| {
                const canon = catalog_mod.Catalog.canonicalName(self.server.allocator, upd.schema, upd.table, cur_schema) catch null;
                defer if (canon) |c| self.server.allocator.free(c);
                const tbl = if (canon) |c| cat.getTable(c) else null;
                for (upd.assignments) |asgn| {
                    if (tbl) |t| {
                        if (t.findColumnIndex(asgn.column)) |ci| {
                            inferExprParamOidWithTarget(asgn.value, typeSpecToOid(t.columns.items[ci].type_spec), t, param_map, out_oids);
                            continue;
                        }
                    }
                    inferExprParamOids(asgn.value, tbl, param_map, out_oids);
                }
                if (upd.where) |wh| inferExprParamOids(wh, tbl, param_map, out_oids);
                if (upd.limit) |lim| inferExprParamOidWithTarget(lim, OID_INT8, tbl, param_map, out_oids);
            },
            .delete => |del| {
                const canon = catalog_mod.Catalog.canonicalName(self.server.allocator, del.schema, del.table, cur_schema) catch null;
                defer if (canon) |c| self.server.allocator.free(c);
                const tbl = if (canon) |c| cat.getTable(c) else null;
                if (del.where) |wh| inferExprParamOids(wh, tbl, param_map, out_oids);
                if (del.limit) |lim| inferExprParamOidWithTarget(lim, OID_INT8, tbl, param_map, out_oids);
            },
            .query => |q| self.inferQueryParamOids(&q, cat, cur_schema, param_map, out_oids),
            else => {},
        }
    }

    fn inferQueryParamOids(self: *ConnState, q: *const ast.QueryStmt, cat: *const catalog_mod.Catalog, cur_schema: []const u8, param_map: []const usize, out_oids: []i32) void {
        switch (q.body) {
            .select => |sel| {
                var tbl: ?*const catalog_mod.TableInfo = null;
                if (sel.from) |fr| {
                    if (fr.* == .table) {
                        const canon = catalog_mod.Catalog.canonicalName(self.server.allocator, fr.table.schema, fr.table.name, cur_schema) catch null;
                        defer if (canon) |c| self.server.allocator.free(c);
                        if (canon) |c| tbl = cat.getTable(c);
                    }
                }
                for (sel.columns) |si| {
                    if (si == .expr) inferExprParamOids(si.expr.expr, tbl, param_map, out_oids);
                }
                if (sel.where) |wh| inferExprParamOids(wh, tbl, param_map, out_oids);
                if (sel.having) |hv| inferExprParamOids(hv, tbl, param_map, out_oids);
                if (sel.limit) |lim| inferExprParamOidWithTarget(lim, OID_INT8, tbl, param_map, out_oids);
                if (sel.offset) |off| inferExprParamOidWithTarget(off, OID_INT8, tbl, param_map, out_oids);
            },
            .compound => |cp| {
                const lq = ast.QueryStmt{ .body = cp.left.* };
                const rq = ast.QueryStmt{ .body = cp.right.* };
                self.inferQueryParamOids(&lq, cat, cur_schema, param_map, out_oids);
                self.inferQueryParamOids(&rq, cat, cur_schema, param_map, out_oids);
            },
        }
        if (q.limit) |lim| inferExprParamOidWithTarget(lim, OID_INT8, null, param_map, out_oids);
        if (q.offset) |off| inferExprParamOidWithTarget(off, OID_INT8, null, param_map, out_oids);
    }

    fn handleBind(self: *ConnState, payload: []const u8) !void {
        const alloc = self.server.allocator;
        const p_end = std.mem.indexOfScalar(u8, payload, 0) orelse {
            try self.failExtended("08P01", "malformed Bind message");
            return;
        };
        const portal_name = payload[0..p_end];
        var pos = p_end + 1;
        const s_end = std.mem.indexOfScalarPos(u8, payload, pos, 0) orelse {
            try self.failExtended("08P01", "malformed Bind message");
            return;
        };
        const stmt_name = payload[pos..s_end];
        pos = s_end + 1;

        const ps = self.stmts.getPtr(stmt_name) orelse {
            try self.failExtended("26000", "prepared statement does not exist");
            return;
        };

        if (pos + 2 > payload.len) {
            try self.failExtended("08P01", "truncated Bind");
            return;
        }
        const n_pfmt = std.mem.readInt(u16, payload[pos..][0..2], .big);
        pos += 2;
        var pfmts = try alloc.alloc(i16, n_pfmt);
        defer alloc.free(pfmts);
        for (0..n_pfmt) |i| {
            if (pos + 2 > payload.len) {
                try self.failExtended("08P01", "truncated Bind param formats");
                return;
            }
            pfmts[i] = std.mem.readInt(i16, payload[pos..][0..2], .big);
            pos += 2;
        }

        if (pos + 2 > payload.len) {
            try self.failExtended("08P01", "truncated Bind param count");
            return;
        }
        const n_pvals = std.mem.readInt(u16, payload[pos..][0..2], .big);
        pos += 2;

        var pg_vals = try alloc.alloc(Value, n_pvals);
        @memset(pg_vals, .null_val);
        defer value_mod.freeRow(alloc, pg_vals);

        for (0..n_pvals) |i| {
            if (pos + 4 > payload.len) {
                try self.failExtended("08P01", "truncated Bind param value");
                return;
            }
            const vlen = std.mem.readInt(i32, payload[pos..][0..4], .big);
            pos += 4;
            if (vlen < 0) {
                pg_vals[i] = .null_val;
                continue;
            }
            const ulen: usize = @intCast(vlen);
            if (pos + ulen > payload.len) {
                try self.failExtended("08P01", "truncated Bind param data");
                return;
            }
            const raw = payload[pos .. pos + ulen];
            pos += ulen;

            const fmt: i16 = if (n_pfmt == 0) 0 else if (n_pfmt == 1) pfmts[0] else if (i < n_pfmt) pfmts[i] else 0;
            const oid: i32 = if (i < ps.declared_param_oids.len) ps.declared_param_oids[i] else 0;
            pg_vals[i] = decodePgParam(alloc, raw, fmt, oid) catch {
                try self.failExtended("22P02", "invalid input syntax for parameter");
                return;
            };
        }

        var rfmts: []i16 = &.{};
        if (pos + 2 <= payload.len) {
            const n_rfmt = std.mem.readInt(u16, payload[pos..][0..2], .big);
            pos += 2;
            if (n_rfmt > 0 and pos + n_rfmt * 2 <= payload.len) {
                rfmts = try alloc.alloc(i16, n_rfmt);
                for (0..n_rfmt) |i| {
                    rfmts[i] = std.mem.readInt(i16, payload[pos + i * 2 ..][0..2], .big);
                }
            }
        }
        errdefer if (rfmts.len > 0) alloc.free(rfmts);

        // Map PG positional params ($1..$n) to internal ordered `?` params
        const bound = try alloc.alloc(Value, ps.param_map.len);
        @memset(bound, .null_val);
        errdefer value_mod.freeRow(alloc, bound);
        for (ps.param_map, 0..) |pg_idx, out_idx| {
            if (pg_idx < pg_vals.len) {
                bound[out_idx] = try pg_vals[pg_idx].clone(alloc);
            }
        }

        if (self.portals.fetchRemove(portal_name)) |rem| {
            alloc.free(rem.key);
            var old = rem.value;
            old.deinit(alloc);
        }

        const pkey = try alloc.dupe(u8, portal_name);
        try self.portals.put(pkey, .{
            .stmt_name = try alloc.dupe(u8, stmt_name),
            .bound_params = bound,
            .result_formats = rfmts,
        });

        try writeMsg(alloc, self.conn, '2', &.{}); // BindComplete
    }

    fn handleDescribe(self: *ConnState, payload: []const u8) !void {
        const alloc = self.server.allocator;
        if (payload.len < 2) {
            try self.failExtended("08P01", "malformed Describe");
            return;
        }
        const kind = payload[0];
        const name = trimCString(payload[1..]);

        if (kind == 'S') {
            const ps = self.stmts.getPtr(name) orelse {
                try self.failExtended("26000", "prepared statement does not exist");
                return;
            };
            // ParameterDescription ('t')
            var pbuf: std.ArrayList(u8) = .empty;
            defer pbuf.deinit(alloc);
            var cnt_b: [2]u8 = undefined;
            std.mem.writeInt(u16, &cnt_b, @intCast(ps.pg_param_count), .big);
            try pbuf.appendSlice(alloc, &cnt_b);
            for (0..ps.pg_param_count) |i| {
                const oid: i32 = if (i < ps.declared_param_oids.len and ps.declared_param_oids[i] != 0) ps.declared_param_oids[i] else OID_TEXT;
                var ob: [4]u8 = undefined;
                std.mem.writeInt(i32, &ob, oid, .big);
                try pbuf.appendSlice(alloc, &ob);
            }
            try writeMsg(alloc, self.conn, 't', pbuf.items);

            // RowDescription or NoData
            if (stmtReturnsRows(ps.parsed.stmt)) {
                try self.sendApproxRowDesc(ps.parsed.stmt);
            } else {
                try writeMsg(alloc, self.conn, 'n', &.{});
            }
        } else if (kind == 'P') {
            const portal = self.portals.getPtr(name) orelse {
                try self.failExtended("34000", "portal does not exist");
                return;
            };
            const ps = self.stmts.getPtr(portal.stmt_name) orelse {
                try self.failExtended("26000", "prepared statement does not exist");
                return;
            };
            if (!portal.executed and stmtReturnsRows(ps.parsed.stmt)) {
                // Execute lazily so we know exact column metadata (no side effects for pure SELECT)
                if (ps.parsed.stmt == .query) {
                    const res = self.session.execParsed(&ps.parsed, portal.bound_params) catch |err| {
                        try self.failExtendedSql(err);
                        return;
                    };
                    portal.cached_result = res;
                    portal.executed = true;
                }
            }
            if (portal.cached_result) |*cr| {
                if (cr.columns.items.len > 0) {
                    try self.sendRowDescription(cr, portal.result_formats);
                } else {
                    try writeMsg(alloc, self.conn, 'n', &.{});
                }
            } else if (stmtReturnsRows(ps.parsed.stmt)) {
                try self.sendApproxRowDesc(ps.parsed.stmt);
            } else {
                try writeMsg(alloc, self.conn, 'n', &.{});
            }
        } else {
            try self.failExtended("08P01", "invalid Describe target");
        }
    }

    fn handleExecute(self: *ConnState, payload: []const u8) !void {
        const alloc = self.server.allocator;
        const p_end = std.mem.indexOfScalar(u8, payload, 0) orelse {
            try self.failExtended("08P01", "malformed Execute");
            return;
        };
        const portal_name = payload[0..p_end];
        const max_rows: u32 = if (p_end + 5 <= payload.len) std.mem.readInt(u32, payload[p_end + 1 ..][0..4], .big) else 0;

        const portal = self.portals.getPtr(portal_name) orelse {
            try self.failExtended("34000", "portal does not exist");
            return;
        };
        const ps = self.stmts.getPtr(portal.stmt_name) orelse {
            try self.failExtended("26000", "prepared statement does not exist");
            return;
        };

        if (self.tx_failed and !isRollbackStmt(ps.sql_text)) {
            try self.failExtended("25P02", "current transaction is aborted, commands ignored until end of transaction block");
            return;
        }

        if (!portal.executed) {
            const res = self.session.execParsed(&ps.parsed, portal.bound_params) catch |err| {
                if (self.session.in_tx) self.tx_failed = true;
                try self.failExtendedSql(err);
                return;
            };
            if (isRollbackStmt(ps.sql_text) and (!self.session.in_tx or isRollbackToSavepoint(ps.sql_text))) {
                self.tx_failed = false;
            }
            portal.cached_result = res;
            portal.executed = true;
            if (portal.cached_result.?.commit_position) |cp| {
                try sendParameterStatus(alloc, self.conn, "slopdb_commit_position", cp);
            }
        }

        const res = &portal.cached_result.?;
        const total = res.rows.items.len;
        const start = portal.cursor;
        const end = if (max_rows == 0) total else @min(total, start + max_rows);

        if (res.columns.items.len > 0) {
            try self.sendDataRows(res, start, end, portal.result_formats);
        }
        portal.cursor = end;

        if (max_rows > 0 and portal.cursor < total) {
            try writeMsg(alloc, self.conn, 's', &.{}); // PortalSuspended
        } else {
            try self.sendCommandComplete(ps.sql_text, res);
        }
    }

    fn handleClose(self: *ConnState, payload: []const u8) !void {
        const alloc = self.server.allocator;
        if (payload.len < 2) {
            try self.failExtended("08P01", "malformed Close");
            return;
        }
        const kind = payload[0];
        const name = trimCString(payload[1..]);
        if (kind == 'S') {
            if (self.stmts.fetchRemove(name)) |rem| {
                alloc.free(rem.key);
                var old = rem.value;
                old.deinit(alloc);
            }
        } else if (kind == 'P') {
            if (self.portals.fetchRemove(name)) |rem| {
                alloc.free(rem.key);
                var old = rem.value;
                old.deinit(alloc);
            }
        }
        try writeMsg(alloc, self.conn, '3', &.{}); // CloseComplete
    }

    fn failExtended(self: *ConnState, sqlstate: []const u8, msg: []const u8) !void {
        self.ignore_until_sync = true;
        try sendErrorResponse(self.server.allocator, self.conn, sqlstate, msg);
    }

    fn failExtendedSql(self: *ConnState, err: anyerror) !void {
        self.ignore_until_sync = true;
        try self.sendSqlError(err);
    }

    // -------------------------------------------------------------------------
    // COPY FROM STDIN / TO STDOUT (text, csv, binary)
    // -------------------------------------------------------------------------

    const CopyFormat = enum { text, csv, binary };

    const CopyForceOpts = struct {
        force_quote_all: bool = false,
        force_quote_cols: std.ArrayList([]const u8) = .empty,
        force_null_cols: std.ArrayList([]const u8) = .empty,
        force_not_null_cols: std.ArrayList([]const u8) = .empty,

        fn deinit(self: *CopyForceOpts, alloc: std.mem.Allocator) void {
            self.force_quote_cols.deinit(alloc);
            self.force_null_cols.deinit(alloc);
            self.force_not_null_cols.deinit(alloc);
        }

        fn containsCol(list: []const []const u8, name: []const u8) bool {
            for (list) |c| if (std.ascii.eqlIgnoreCase(c, name)) return true;
            return false;
        }
    };

    fn parseCopyForceList(alloc: std.mem.Allocator, opts_part: []const u8, kw: []const u8, out: *std.ArrayList([]const u8), star_flag: ?*bool) !void {
        const pos = indexOfIgnoreCase(opts_part, kw) orelse return;
        const after = std.mem.trimStart(u8, opts_part[pos + kw.len ..], " \t");
        if (after.len == 0) return;
        if (after[0] == '*') {
            if (star_flag) |sf| sf.* = true;
            return;
        }
        if (after[0] == '(') {
            const rp = std.mem.indexOfScalar(u8, after, ')') orelse return;
            var it = std.mem.splitScalar(u8, after[1..rp], ',');
            while (it.next()) |raw_col| {
                const c = std.mem.trim(u8, raw_col, " \t\"");
                if (c.len > 0) try out.append(alloc, c);
            }
        }
    }

    fn tryHandleCopy(self: *ConnState, st: []const u8) !bool {
        const alloc = self.server.allocator;
        const rest = std.mem.trim(u8, st[5..], " \t\r\n;");

        const is_from_stdin = containsIgnoreCase(rest, "FROM STDIN");
        const is_to_stdout = containsIgnoreCase(rest, "TO STDOUT");
        if (!is_from_stdin and !is_to_stdout) return false;

        var format: CopyFormat = .text;
        var delimiter: u8 = '\t';
        var null_str: []const u8 = "\\N";
        var has_header = false;
        var force_opts = CopyForceOpts{};
        defer force_opts.deinit(alloc);

        // Parse COPY options after FROM STDIN / TO STDOUT
        const kw = if (is_from_stdin) "FROM STDIN" else "TO STDOUT";
        const kw_pos = indexOfIgnoreCase(rest, kw) orelse return false;
        const target_part = std.mem.trim(u8, rest[0..kw_pos], " \t");
        const opts_part = std.mem.trim(u8, rest[kw_pos + kw.len ..], " \t");

        if (containsIgnoreCase(opts_part, "CSV")) {
            format = .csv;
            delimiter = ',';
            null_str = "";
        } else if (containsIgnoreCase(opts_part, "BINARY")) {
            format = .binary;
        }
        if (containsIgnoreCase(opts_part, "HEADER")) {
            has_header = true;
        }
        if (indexOfIgnoreCase(opts_part, "DELIMITER")) |dp| {
            const after = opts_part[dp + 9 ..];
            if (std.mem.indexOfScalar(u8, after, '\'')) |q1| {
                if (q1 + 1 < after.len) delimiter = after[q1 + 1];
            }
        }
        try parseCopyForceList(alloc, opts_part, "FORCE_QUOTE", &force_opts.force_quote_cols, &force_opts.force_quote_all);
        try parseCopyForceList(alloc, opts_part, "FORCE_NOT_NULL", &force_opts.force_not_null_cols, null);
        try parseCopyForceList(alloc, opts_part, "FORCE_NULL", &force_opts.force_null_cols, null);

        if (is_to_stdout) {
            return try self.handleCopyToStdout(target_part, format, delimiter, null_str, has_header, &force_opts);
        } else {
            return try self.handleCopyFromStdin(target_part, format, delimiter, null_str, has_header, &force_opts);
        }
    }

    fn handleCopyToStdout(self: *ConnState, target: []const u8, format: CopyFormat, delimiter: u8, null_str: []const u8, has_header: bool, force_opts: *const CopyForceOpts) !bool {
        const alloc = self.server.allocator;
        const query_sql = if (target.len >= 2 and target[0] == '(' and target[target.len - 1] == ')')
            try alloc.dupe(u8, target[1 .. target.len - 1])
        else blk: {
            if (std.mem.indexOfScalar(u8, target, '(')) |lp| {
                const rp = std.mem.lastIndexOfScalar(u8, target, ')') orelse return false;
                const tbl = std.mem.trim(u8, target[0..lp], " \t\"");
                const cols = std.mem.trim(u8, target[lp + 1 .. rp], " \t");
                break :blk try std.fmt.allocPrint(alloc, "SELECT {s} FROM \"{s}\"", .{ cols, tbl });
            } else {
                const tbl = std.mem.trim(u8, target, " \t\"");
                break :blk try std.fmt.allocPrint(alloc, "SELECT * FROM \"{s}\"", .{tbl});
            }
        };
        defer alloc.free(query_sql);

        var res = self.session.exec(query_sql, &.{}) catch |err| {
            try self.sendSqlError(err);
            return true;
        };
        defer res.deinit();

        // Validate FORCE_QUOTE column names exist in output columns (SQLSTATE 42703)
        for (force_opts.force_quote_cols.items) |fc| {
            var found = false;
            for (res.columns.items) |c| if (std.ascii.eqlIgnoreCase(c.name, fc)) {
                found = true;
                break;
            };
            if (!found) {
                try sendErrorResponse(alloc, self.conn, "42703", "unknown COPY option column");
                return true;
            }
        }

        const ncols = res.columns.items.len;
        // Send CopyOutResponse ('H')
        var hdr: std.ArrayList(u8) = .empty;
        defer hdr.deinit(alloc);
        const fmt_byte: u8 = if (format == .binary) 1 else 0;
        try hdr.append(alloc, fmt_byte);
        var nc_b: [2]u8 = undefined;
        std.mem.writeInt(u16, &nc_b, @intCast(ncols), .big);
        try hdr.appendSlice(alloc, &nc_b);
        for (0..ncols) |_| {
            var fb: [2]u8 = undefined;
            std.mem.writeInt(i16, &fb, fmt_byte, .big);
            try hdr.appendSlice(alloc, &fb);
        }
        try writeMsg(alloc, self.conn, 'H', hdr.items);

        if (format == .binary) {
            var bbuf: std.ArrayList(u8) = .empty;
            defer bbuf.deinit(alloc);
            try bbuf.appendSlice(alloc, PG_BINARY_HEADER);
            try bbuf.appendSlice(alloc, &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0 }); // flags + ext len
            for (res.rows.items) |row| {
                var fc: [2]u8 = undefined;
                std.mem.writeInt(i16, &fc, @intCast(row.len), .big);
                try bbuf.appendSlice(alloc, &fc);
                for (row, 0..) |v, ci| {
                    if (v.isNull()) {
                        var nl: [4]u8 = undefined;
                        std.mem.writeInt(i32, &nl, -1, .big);
                        try bbuf.appendSlice(alloc, &nl);
                    } else {
                        const enc = try encodePgBinaryValue(alloc, v, effectiveOid(&res, ci));
                        defer alloc.free(enc);
                        var fl: [4]u8 = undefined;
                        std.mem.writeInt(i32, &fl, @intCast(enc.len), .big);
                        try bbuf.appendSlice(alloc, &fl);
                        try bbuf.appendSlice(alloc, enc);
                    }
                }
            }
            var trailer: [2]u8 = undefined;
            std.mem.writeInt(i16, &trailer, -1, .big);
            try bbuf.appendSlice(alloc, &trailer);
            try writeMsg(alloc, self.conn, 'd', bbuf.items);
        } else {
            var line: std.ArrayList(u8) = .empty;
            defer line.deinit(alloc);
            if (has_header) {
                for (res.columns.items, 0..) |c, i| {
                    if (i > 0) try line.append(alloc, delimiter);
                    try line.appendSlice(alloc, c.name);
                }
                try line.append(alloc, '\n');
                try writeMsg(alloc, self.conn, 'd', line.items);
                line.clearRetainingCapacity();
            }
            for (res.rows.items) |row| {
                line.clearRetainingCapacity();
                for (row, 0..) |v, i| {
                    if (i > 0) try line.append(alloc, delimiter);
                    if (v.isNull()) {
                        try line.appendSlice(alloc, null_str);
                    } else {
                        const s = try formatPgTextValue(alloc, v);
                        defer alloc.free(s);
                        if (format == .csv) {
                            const force_q = force_opts.force_quote_all or CopyForceOpts.containsCol(force_opts.force_quote_cols.items, res.columns.items[i].name);
                            try appendCsvEscapedForce(&line, alloc, s, delimiter, force_q);
                        } else {
                            try appendCopyTextEscaped(&line, alloc, s, delimiter);
                        }
                    }
                }
                try line.append(alloc, '\n');
                try writeMsg(alloc, self.conn, 'd', line.items);
            }
        }

        try writeMsg(alloc, self.conn, 'c', &.{}); // CopyDone
        const tag = try std.fmt.allocPrint(alloc, "COPY {d}", .{res.rows.items.len});
        defer alloc.free(tag);
        try sendCommandCompleteTag(alloc, self.conn, tag);
        return true;
    }

    fn handleCopyFromStdin(self: *ConnState, target: []const u8, format: CopyFormat, delimiter: u8, null_str: []const u8, has_header: bool, force_opts: *const CopyForceOpts) !bool {
        const alloc = self.server.allocator;

        var table_name: []const u8 = target;
        var col_list: ?[]const u8 = null;
        if (std.mem.indexOfScalar(u8, target, '(')) |lp| {
            const rp = std.mem.lastIndexOfScalar(u8, target, ')') orelse return false;
            table_name = std.mem.trim(u8, target[0..lp], " \t\"");
            col_list = std.mem.trim(u8, target[lp + 1 .. rp], " \t");
        } else {
            table_name = std.mem.trim(u8, target, " \t\"");
        }

        // Lookup table column count
        const tbl = self.server.db.catalog.getTable(table_name) orelse {
            try sendErrorResponse(alloc, self.conn, "42P01", "relation does not exist");
            return true;
        };
        var ncols: usize = tbl.columns.items.len;
        if (col_list) |cl| {
            ncols = 1;
            for (cl) |ch| if (ch == ',') {
                ncols += 1;
            };
        }

        // Send CopyInResponse ('G')
        var hdr: std.ArrayList(u8) = .empty;
        defer hdr.deinit(alloc);
        const fmt_byte: u8 = if (format == .binary) 1 else 0;
        try hdr.append(alloc, fmt_byte);
        var nc_b: [2]u8 = undefined;
        std.mem.writeInt(u16, &nc_b, @intCast(ncols), .big);
        try hdr.appendSlice(alloc, &nc_b);
        for (0..ncols) |_| {
            var fb: [2]u8 = undefined;
            std.mem.writeInt(i16, &fb, fmt_byte, .big);
            try hdr.appendSlice(alloc, &fb);
        }
        try writeMsg(alloc, self.conn, 'G', hdr.items);

        // Accumulate CopyData ('d') until CopyDone ('c') or CopyFail ('f')
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(alloc);
        var copy_failed = false;

        while (true) {
            var mhdr: [5]u8 = undefined;
            self.conn.readExact(&mhdr) catch return true;
            const mtype = mhdr[0];
            const mlen = std.mem.readInt(u32, mhdr[1..5], .big);
            if (mlen < 4 or mlen - 4 > self.server.cfg.max_message_bytes) return true;
            const plen = mlen - 4;
            const p = try alloc.alloc(u8, plen);
            defer alloc.free(p);
            if (plen > 0) self.conn.readExact(p) catch return true;

            switch (mtype) {
                'd' => try data.appendSlice(alloc, p),
                'c' => break,
                'f' => {
                    copy_failed = true;
                    break;
                },
                else => {},
            }
        }

        if (copy_failed) {
            try sendErrorResponse(alloc, self.conn, "57014", "COPY from stdin failed by client");
            return true;
        }

        // Build parameterized INSERT statement
        var ins_sql: std.ArrayList(u8) = .empty;
        defer ins_sql.deinit(alloc);
        try ins_sql.appendSlice(alloc, "INSERT INTO \"");
        try ins_sql.appendSlice(alloc, table_name);
        try ins_sql.append(alloc, '"');
        if (col_list) |cl| {
            try ins_sql.appendSlice(alloc, " (");
            try ins_sql.appendSlice(alloc, cl);
            try ins_sql.append(alloc, ')');
        }
        try ins_sql.appendSlice(alloc, " VALUES (");
        for (0..ncols) |i| {
            if (i > 0) try ins_sql.appendSlice(alloc, ", ");
            try ins_sql.append(alloc, '?');
        }
        try ins_sql.append(alloc, ')');

        var parsed = parser.parse(alloc, ins_sql.items, .{ .dialect = .postgres }) catch |err| {
            try self.sendSqlError(err);
            return true;
        };
        defer parsed.deinit();

        const started_implicit_tx = !self.session.in_tx;
        if (started_implicit_tx) {
            try self.session.begin(.{});
        }
        errdefer if (started_implicit_tx and self.session.in_tx) self.session.rollback();

        var inserted: usize = 0;

        if (format == .binary) {
            const raw = data.items;
            if (raw.len < PG_BINARY_HEADER.len + 8 or !std.mem.eql(u8, raw[0..PG_BINARY_HEADER.len], PG_BINARY_HEADER)) {
                if (started_implicit_tx) self.session.rollback();
                try sendErrorResponse(alloc, self.conn, "22P04", "invalid COPY binary signature");
                return true;
            }
            const ext_len = std.mem.readInt(u32, raw[PG_BINARY_HEADER.len + 4 ..][0..4], .big);
            var pos: usize = PG_BINARY_HEADER.len + 8 + ext_len;
            while (pos + 2 <= raw.len) {
                const fc = std.mem.readInt(i16, raw[pos..][0..2], .big);
                pos += 2;
                if (fc == -1) break;
                const ufc: usize = @intCast(fc);
                if (ufc != ncols) {
                    if (started_implicit_tx) self.session.rollback();
                    try sendErrorResponse(alloc, self.conn, "22P04", "COPY binary column count mismatch");
                    return true;
                }
                const params = try alloc.alloc(Value, ncols);
                @memset(params, .null_val);
                defer value_mod.freeRow(alloc, params);
                for (0..ncols) |ci| {
                    if (pos + 4 > raw.len) break;
                    const fl = std.mem.readInt(i32, raw[pos..][0..4], .big);
                    pos += 4;
                    if (fl < 0) {
                        params[ci] = .null_val;
                    } else {
                        const ufl: usize = @intCast(fl);
                        if (pos + ufl > raw.len) break;
                        const col_oid: i32 = if (ci < tbl.columns.items.len) typeSpecToOid(tbl.columns.items[ci].type_spec) else OID_TEXT;
                        params[ci] = try decodePgParam(alloc, raw[pos .. pos + ufl], 1, col_oid);
                        pos += ufl;
                    }
                }
                var r = self.session.execParsed(&parsed, params) catch |err| {
                    if (started_implicit_tx) self.session.rollback();
                    try self.sendSqlError(err);
                    return true;
                };
                r.deinit();
                inserted += 1;
            }
        } else {
            var line_it = std.mem.splitScalar(u8, data.items, '\n');
            var first_line = true;
            while (line_it.next()) |raw_line| {
                const line = std.mem.trimEnd(u8, raw_line, "\r");
                if (line.len == 0) continue;
                if (format == .text and std.mem.eql(u8, line, "\\.")) break;
                if (first_line and has_header) {
                    first_line = false;
                    continue;
                }
                first_line = false;

                var fields = try parseCopyLine(alloc, line, format, delimiter, null_str);
                defer {
                    for (fields.items) |f| if (f) |s| alloc.free(s);
                    fields.deinit(alloc);
                }
                if (fields.items.len != ncols) {
                    if (started_implicit_tx) self.session.rollback();
                    try sendErrorResponse(alloc, self.conn, "22P04", "extra or missing data for COPY column");
                    return true;
                }
                const params = try alloc.alloc(Value, ncols);
                @memset(params, .null_val);
                defer value_mod.freeRow(alloc, params);
                for (fields.items, 0..) |opt_s, ci| {
                    const col_name = if (ci < tbl.columns.items.len) tbl.columns.items[ci].name else "";
                    const is_fnull = CopyForceOpts.containsCol(force_opts.force_null_cols.items, col_name);
                    const is_fnnull = CopyForceOpts.containsCol(force_opts.force_not_null_cols.items, col_name);
                    if (opt_s) |s| {
                        if (is_fnull and std.mem.eql(u8, s, null_str)) {
                            params[ci] = .null_val;
                        } else {
                            params[ci] = .{ .text = try alloc.dupe(u8, s) };
                        }
                    } else {
                        if (is_fnnull) {
                            params[ci] = .{ .text = try alloc.dupe(u8, null_str) };
                        } else {
                            params[ci] = .null_val;
                        }
                    }
                }
                var r = self.session.execParsed(&parsed, params) catch |err| {
                    if (started_implicit_tx) self.session.rollback();
                    try self.sendSqlError(err);
                    return true;
                };
                r.deinit();
                inserted += 1;
            }
        }

        if (started_implicit_tx) {
            self.session.commit(.default) catch |err| {
                try self.sendSqlError(err);
                return true;
            };
        }

        const tag = try std.fmt.allocPrint(alloc, "COPY {d}", .{inserted});
        defer alloc.free(tag);
        try sendCommandCompleteTag(alloc, self.conn, tag);
        return true;
    }

    // -------------------------------------------------------------------------
    // RowDescription, DataRow, CommandComplete, ErrorResponse
    // -------------------------------------------------------------------------

    const DescCol = struct {
        name: []const u8,
        oid: i32,
    };

    fn inferExprResultOid(e: *const ast.Expr, tbl: ?*const catalog_mod.TableInfo) i32 {
        return switch (e.*) {
            .column_ref => |cr| blk: {
                if (tbl) |t| {
                    if (t.findColumnIndex(cr.column)) |ci| {
                        break :blk typeSpecToOid(t.columns.items[ci].type_spec);
                    }
                }
                break :blk OID_TEXT;
            },
            .cast => |c| typeSpecToOid(c.target),
            .bool_lit, .is_null, .between, .in_list, .in_subquery, .like, .exists => OID_BOOL,
            .int_lit, .uint_lit => OID_INT8,
            .float_lit => OID_FLOAT8,
            .decimal_lit => OID_NUMERIC,
            .blob_lit => OID_BYTEA,
            .unary => |u| switch (u.op) {
                .not => OID_BOOL,
                else => inferExprResultOid(u.operand, tbl),
            },
            .binary => |b| switch (b.op) {
                .eq, .neq, .lt, .lte, .gt, .gte, .is_distinct, .is_not_distinct, .and_op, .or_op, .regexp, .regexp_ci, .not_regexp, .not_regexp_ci => OID_BOOL,
                .concat, .json_get_text, .json_path_text => OID_TEXT,
                .json_get, .json_path => OID_JSON,
                else => inferExprResultOid(b.left, tbl),
            },
            .func_call => |fc| blk: {
                if (std.ascii.eqlIgnoreCase(fc.name, "COUNT") or std.ascii.eqlIgnoreCase(fc.name, "LENGTH") or std.ascii.eqlIgnoreCase(fc.name, "CHAR_LENGTH") or std.ascii.eqlIgnoreCase(fc.name, "OCTET_LENGTH") or std.ascii.eqlIgnoreCase(fc.name, "STRPOS") or std.ascii.eqlIgnoreCase(fc.name, "ROW_NUMBER") or std.ascii.eqlIgnoreCase(fc.name, "RANK") or std.ascii.eqlIgnoreCase(fc.name, "DENSE_RANK") or std.ascii.eqlIgnoreCase(fc.name, "NTILE") or std.ascii.eqlIgnoreCase(fc.name, "BIT_AND") or std.ascii.eqlIgnoreCase(fc.name, "BIT_OR") or std.ascii.eqlIgnoreCase(fc.name, "BIT_XOR")) {
                    break :blk OID_INT8;
                }
                if (std.ascii.eqlIgnoreCase(fc.name, "SUM")) {
                    if (fc.args.len > 0) {
                        const aoid = inferExprResultOid(fc.args[0], tbl);
                        break :blk switch (aoid) {
                            OID_INT2, OID_INT4, OID_INT8 => OID_INT8,
                            OID_FLOAT4, OID_FLOAT8 => OID_FLOAT8,
                            OID_NUMERIC => OID_NUMERIC,
                            else => OID_INT8,
                        };
                    }
                    break :blk OID_INT8;
                }
                if (std.ascii.eqlIgnoreCase(fc.name, "AVG")) break :blk OID_FLOAT8;
                if (std.ascii.eqlIgnoreCase(fc.name, "PG_TABLE_IS_VISIBLE") or std.ascii.eqlIgnoreCase(fc.name, "BOOL_AND") or std.ascii.eqlIgnoreCase(fc.name, "BOOL_OR") or std.ascii.eqlIgnoreCase(fc.name, "EVERY")) break :blk OID_BOOL;
                if (std.ascii.eqlIgnoreCase(fc.name, "MIN") or std.ascii.eqlIgnoreCase(fc.name, "MAX") or std.ascii.eqlIgnoreCase(fc.name, "COALESCE") or std.ascii.eqlIgnoreCase(fc.name, "NULLIF") or std.ascii.eqlIgnoreCase(fc.name, "ABS")) {
                    if (fc.args.len > 0) break :blk inferExprResultOid(fc.args[0], tbl);
                }
                break :blk OID_TEXT;
            },
            else => OID_TEXT,
        };
    }

    fn sendApproxRowDesc(self: *ConnState, stmt: ast.Statement) !void {
        const alloc = self.server.allocator;
        var cols: std.ArrayList(DescCol) = .empty;
        defer cols.deinit(alloc);

        self.server.db.catalog_mu.lockSharedUncancelable(self.server.io);
        defer self.server.db.catalog_mu.unlockShared(self.server.io);
        const cat = &self.server.db.catalog;
        const cur_schema = self.session.current_schema;

        switch (stmt) {
            .query => |q| {
                const sel = switch (q.body) {
                    .select => |s| s,
                    .compound => |cp| switch (cp.left.*) {
                        .select => |s| s,
                        else => {
                            try writeMsg(alloc, self.conn, 'n', &.{});
                            return;
                        },
                    },
                };
                var tbl: ?*const catalog_mod.TableInfo = null;
                if (sel.from) |fr| {
                    if (fr.* == .table) {
                        const canon = catalog_mod.Catalog.canonicalName(alloc, fr.table.schema, fr.table.name, cur_schema) catch null;
                        defer if (canon) |c| alloc.free(c);
                        if (canon) |c| tbl = cat.getTable(c);
                    }
                }
                for (sel.columns) |item| {
                    switch (item) {
                        .star, .qualified_star => {
                            if (tbl) |t| {
                                for (t.columns.items) |c| {
                                    try cols.append(alloc, .{ .name = c.name, .oid = typeSpecToOid(c.type_spec) });
                                }
                            } else {
                                try cols.append(alloc, .{ .name = "?column?", .oid = OID_TEXT });
                            }
                        },
                        .expr => |e| {
                            const cname: []const u8 = if (e.alias) |a| a else if (e.expr.* == .column_ref) e.expr.column_ref.column else "?column?";
                            const oid = inferExprResultOid(e.expr, tbl);
                            try cols.append(alloc, .{ .name = cname, .oid = oid });
                        },
                    }
                }
            },
            else => {
                try writeMsg(alloc, self.conn, 'n', &.{});
                return;
            },
        }
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(alloc);
        var cnt_b: [2]u8 = undefined;
        std.mem.writeInt(u16, &cnt_b, @intCast(cols.items.len), .big);
        try buf.appendSlice(alloc, &cnt_b);
        for (cols.items, 0..) |c, i| {
            try buf.appendSlice(alloc, c.name);
            try buf.append(alloc, 0);
            try appendI32(&buf, alloc, 0); // table oid
            try appendI16(&buf, alloc, @intCast(i + 1)); // attnum
            try appendI32(&buf, alloc, c.oid); // type oid
            try appendI16(&buf, alloc, oidSize(c.oid)); // typlen
            try appendI32(&buf, alloc, -1); // typmod
            try appendI16(&buf, alloc, 0); // text format
        }
        try writeMsg(alloc, self.conn, 'T', buf.items);
    }

    fn sendRowDescriptionCols(self: *ConnState, cols: []const result_mod.ResultColumn, result_formats: []const i16) !void {
        const alloc = self.server.allocator;
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(alloc);
        try appendI16(&buf, alloc, @intCast(cols.len));
        for (cols, 0..) |c, i| {
            const oid = typeSpecToOid(c.type_spec);
            const fmt: i16 = if (result_formats.len == 0) 0 else if (result_formats.len == 1) result_formats[0] else if (i < result_formats.len) result_formats[i] else 0;
            try buf.appendSlice(alloc, c.name);
            try buf.append(alloc, 0);
            try appendI32(&buf, alloc, 0);
            try appendI16(&buf, alloc, @intCast(i + 1));
            try appendI32(&buf, alloc, oid);
            try appendI16(&buf, alloc, oidSize(oid));
            try appendI32(&buf, alloc, -1);
            try appendI16(&buf, alloc, fmt);
        }
        try writeMsg(alloc, self.conn, 'T', buf.items);
    }

    fn sendSingleDataRow(self: *ConnState, row: []const Value, cols: []const result_mod.ResultColumn, result_formats: []const i16) !void {
        const alloc = self.server.allocator;
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(alloc);
        try appendI16(&buf, alloc, @intCast(row.len));
        for (row, 0..) |v, i| {
            if (v.isNull()) {
                try appendI32(&buf, alloc, -1);
                continue;
            }
            const fmt: i16 = if (result_formats.len == 0) 0 else if (result_formats.len == 1) result_formats[0] else if (i < result_formats.len) result_formats[i] else 0;
            if (fmt == 1) {
                const oid: i32 = if (i < cols.len) typeSpecToOid(cols[i].type_spec) else OID_TEXT;
                const enc = try encodePgBinaryValue(alloc, v, oid);
                defer alloc.free(enc);
                try appendI32(&buf, alloc, @intCast(enc.len));
                try buf.appendSlice(alloc, enc);
            } else {
                const oid: i32 = if (i < cols.len) typeSpecToOid(cols[i].type_spec) else OID_TEXT;
                const txt = try formatPgTextValueOid(alloc, v, oid);
                defer alloc.free(txt);
                try appendI32(&buf, alloc, @intCast(txt.len));
                try buf.appendSlice(alloc, txt);
            }
        }
        try writeMsg(alloc, self.conn, 'D', buf.items);
    }

    fn sendCommandCompleteCursor(self: *ConnState, sql_text: []const u8, cursor: *const db_mod.RowCursor) !void {
        switch (cursor.*) {
            .buffered => |*b| return self.sendCommandComplete(sql_text, &b.res),
            .streaming => |*s| {
                const alloc = self.server.allocator;
                const tag = try std.fmt.allocPrint(alloc, "SELECT {d}", .{s.rows_emitted});
                defer alloc.free(tag);
                try sendCommandCompleteTag(alloc, self.conn, tag);
            },
        }
    }

    fn sendRowDescription(self: *ConnState, res: *const result_mod.ExecResult, result_formats: []const i16) !void {
        const alloc = self.server.allocator;
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(alloc);

        const ncols = res.columns.items.len;
        try appendI16(&buf, alloc, @intCast(ncols));
        for (res.columns.items, 0..) |c, i| {
            const oid = effectiveOid(res, i);
            const fmt: i16 = if (result_formats.len == 0) 0 else if (result_formats.len == 1) result_formats[0] else if (i < result_formats.len) result_formats[i] else 0;
            try buf.appendSlice(alloc, c.name);
            try buf.append(alloc, 0);
            try appendI32(&buf, alloc, 0); // table oid
            try appendI16(&buf, alloc, @intCast(i + 1)); // attr num
            try appendI32(&buf, alloc, oid);
            try appendI16(&buf, alloc, oidSize(oid));
            try appendI32(&buf, alloc, -1); // typmod
            try appendI16(&buf, alloc, fmt);
        }
        try writeMsg(alloc, self.conn, 'T', buf.items);
    }

    fn sendDataRows(self: *ConnState, res: *const result_mod.ExecResult, start: usize, end: usize, result_formats: []const i16) !void {
        const alloc = self.server.allocator;
        for (res.rows.items[start..end]) |row| {
            var buf: std.ArrayList(u8) = .empty;
            defer buf.deinit(alloc);
            try appendI16(&buf, alloc, @intCast(row.len));
            for (row, 0..) |v, i| {
                if (v.isNull()) {
                    try appendI32(&buf, alloc, -1);
                    continue;
                }
                const fmt: i16 = if (result_formats.len == 0) 0 else if (result_formats.len == 1) result_formats[0] else if (i < result_formats.len) result_formats[i] else 0;
                if (fmt == 1) {
                    const oid = effectiveOid(res, i);
                    const enc = try encodePgBinaryValue(alloc, v, oid);
                    defer alloc.free(enc);
                    try appendI32(&buf, alloc, @intCast(enc.len));
                    try buf.appendSlice(alloc, enc);
                } else {
                    const oid = effectiveOid(res, i);
                    const txt = try formatPgTextValueOid(alloc, v, oid);
                    defer alloc.free(txt);
                    try appendI32(&buf, alloc, @intCast(txt.len));
                    try buf.appendSlice(alloc, txt);
                }
            }
            try writeMsg(alloc, self.conn, 'D', buf.items);
        }
    }

    fn sendCommandComplete(self: *ConnState, sql_text: []const u8, res: *const result_mod.ExecResult) !void {
        const alloc = self.server.allocator;
        const st = std.mem.trim(u8, sql_text, " \t\r\n;");
        const tag = if (std.ascii.startsWithIgnoreCase(st, "SELECT") or std.ascii.startsWithIgnoreCase(st, "WITH") or std.ascii.startsWithIgnoreCase(st, "VALUES") or std.ascii.startsWithIgnoreCase(st, "SHOW") or std.ascii.startsWithIgnoreCase(st, "EXPLAIN"))
            try std.fmt.allocPrint(alloc, "SELECT {d}", .{res.rows.items.len})
        else if (std.ascii.startsWithIgnoreCase(st, "INSERT"))
            try std.fmt.allocPrint(alloc, "INSERT 0 {d}", .{@max(res.affected_rows, 0)})
        else if (std.ascii.startsWithIgnoreCase(st, "UPDATE"))
            try std.fmt.allocPrint(alloc, "UPDATE {d}", .{@max(res.affected_rows, 0)})
        else if (std.ascii.startsWithIgnoreCase(st, "DELETE"))
            try std.fmt.allocPrint(alloc, "DELETE {d}", .{@max(res.affected_rows, 0)})
        else if (std.ascii.startsWithIgnoreCase(st, "BEGIN") or std.ascii.startsWithIgnoreCase(st, "START TRANSACTION"))
            try alloc.dupe(u8, "BEGIN")
        else if (std.ascii.startsWithIgnoreCase(st, "COMMIT"))
            try alloc.dupe(u8, "COMMIT")
        else if (std.ascii.startsWithIgnoreCase(st, "ROLLBACK"))
            try alloc.dupe(u8, "ROLLBACK")
        else if (std.ascii.startsWithIgnoreCase(st, "SAVEPOINT"))
            try alloc.dupe(u8, "SAVEPOINT")
        else if (std.ascii.startsWithIgnoreCase(st, "RELEASE"))
            try alloc.dupe(u8, "RELEASE")
        else if (std.ascii.startsWithIgnoreCase(st, "CREATE TABLE"))
            try alloc.dupe(u8, "CREATE TABLE")
        else if (std.ascii.startsWithIgnoreCase(st, "DROP TABLE"))
            try alloc.dupe(u8, "DROP TABLE")
        else if (std.ascii.startsWithIgnoreCase(st, "CREATE INDEX"))
            try alloc.dupe(u8, "CREATE INDEX")
        else if (std.ascii.startsWithIgnoreCase(st, "ALTER TABLE"))
            try alloc.dupe(u8, "ALTER TABLE")
        else
            try alloc.dupe(u8, "OK");
        defer alloc.free(tag);
        try sendCommandCompleteTag(alloc, self.conn, tag);
    }

    fn sendSqlError(self: *ConnState, err: anyerror) !void {
        const sqlstate = mapErrorToPgSqlState(err);
        try sendErrorResponse(self.server.allocator, self.conn, sqlstate, @errorName(err));
    }
};

// -----------------------------------------------------------------------------
// Wire Encoding Helpers
// -----------------------------------------------------------------------------

fn writeMsg(_: std.mem.Allocator, conn: *net_conn.Conn, msg_type: u8, payload: []const u8) !void {
    var hdr: [5]u8 = undefined;
    hdr[0] = msg_type;
    std.mem.writeInt(u32, hdr[1..5], @intCast(4 + payload.len), .big);
    try conn.writeBuffered(&hdr);
    if (payload.len > 0) try conn.writeBuffered(payload);
}

fn sendParameterStatus(allocator: std.mem.Allocator, conn: *net_conn.Conn, key: []const u8, val: []const u8) !void {
    const buf = try allocator.alloc(u8, key.len + 1 + val.len + 1);
    defer allocator.free(buf);
    @memcpy(buf[0..key.len], key);
    buf[key.len] = 0;
    @memcpy(buf[key.len + 1 .. key.len + 1 + val.len], val);
    buf[buf.len - 1] = 0;
    try writeMsg(allocator, conn, 'S', buf);
}

fn sendCommandCompleteTag(allocator: std.mem.Allocator, conn: *net_conn.Conn, tag: []const u8) !void {
    const buf = try allocator.alloc(u8, tag.len + 1);
    defer allocator.free(buf);
    @memcpy(buf[0..tag.len], tag);
    buf[tag.len] = 0;
    try writeMsg(allocator, conn, 'C', buf);
}

fn sendErrorResponse(allocator: std.mem.Allocator, conn: *net_conn.Conn, sqlstate: []const u8, message: []const u8) !void {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(allocator);
    try buf.append(allocator, 'S');
    try buf.appendSlice(allocator, "ERROR");
    try buf.append(allocator, 0);
    try buf.append(allocator, 'V');
    try buf.appendSlice(allocator, "ERROR");
    try buf.append(allocator, 0);
    try buf.append(allocator, 'C');
    try buf.appendSlice(allocator, sqlstate);
    try buf.append(allocator, 0);
    try buf.append(allocator, 'M');
    try buf.appendSlice(allocator, message);
    try buf.append(allocator, 0);
    try buf.append(allocator, 0); // terminator
    try writeMsg(allocator, conn, 'E', buf.items);
}

fn appendI16(buf: *std.ArrayList(u8), alloc: std.mem.Allocator, v: i16) !void {
    var b: [2]u8 = undefined;
    std.mem.writeInt(i16, &b, v, .big);
    try buf.appendSlice(alloc, &b);
}

fn appendI32(buf: *std.ArrayList(u8), alloc: std.mem.Allocator, v: i32) !void {
    var b: [4]u8 = undefined;
    std.mem.writeInt(i32, &b, v, .big);
    try buf.appendSlice(alloc, &b);
}

fn trimCString(s: []const u8) []const u8 {
    if (std.mem.indexOfScalar(u8, s, 0)) |nul| return s[0..nul];
    return s;
}

fn extractScramAttr(msg: []const u8, attr: u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, msg, ',');
    while (it.next()) |part| {
        if (part.len >= 2 and part[0] == attr and part[1] == '=') {
            return part[2..];
        }
    }
    return null;
}

const TranslatedSql = struct {
    sql: []u8,
    param_map: []usize,
    max_param: usize,
};

/// Translates PostgreSQL `$1`, `$2`, ... placeholders outside strings/comments into `?`,
/// returning `param_map` mapping each `?` index to its 0-based PG parameter index.
pub fn translatePgPlaceholders(allocator: std.mem.Allocator, sql_text: []const u8) !TranslatedSql {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var map: std.ArrayList(usize) = .empty;
    errdefer map.deinit(allocator);
    var max_param: usize = 0;

    var i: usize = 0;
    var in_sq = false;
    var in_dq = false;
    var in_line_comment = false;
    var in_block_comment = false;

    while (i < sql_text.len) {
        const c = sql_text[i];
        if (in_line_comment) {
            try out.append(allocator, c);
            if (c == '\n') in_line_comment = false;
            i += 1;
            continue;
        }
        if (in_block_comment) {
            try out.append(allocator, c);
            if (c == '*' and i + 1 < sql_text.len and sql_text[i + 1] == '/') {
                try out.append(allocator, '/');
                in_block_comment = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if (in_sq) {
            try out.append(allocator, c);
            if (c == '\'' and i + 1 < sql_text.len and sql_text[i + 1] == '\'') {
                try out.append(allocator, '\'');
                i += 2;
                continue;
            }
            if (c == '\'') in_sq = false;
            i += 1;
            continue;
        }
        if (in_dq) {
            try out.append(allocator, c);
            if (c == '"' and i + 1 < sql_text.len and sql_text[i + 1] == '"') {
                try out.append(allocator, '"');
                i += 2;
                continue;
            }
            if (c == '"') in_dq = false;
            i += 1;
            continue;
        }
        if (c == '-' and i + 1 < sql_text.len and sql_text[i + 1] == '-') {
            in_line_comment = true;
            try out.appendSlice(allocator, "--");
            i += 2;
            continue;
        }
        if (c == '/' and i + 1 < sql_text.len and sql_text[i + 1] == '*') {
            in_block_comment = true;
            try out.appendSlice(allocator, "/*");
            i += 2;
            continue;
        }
        if (c == '\'') {
            in_sq = true;
            try out.append(allocator, c);
            i += 1;
            continue;
        }
        if (c == '"') {
            in_dq = true;
            try out.append(allocator, c);
            i += 1;
            continue;
        }
        if (c == '$' and i + 1 < sql_text.len and std.ascii.isDigit(sql_text[i + 1])) {
            var j = i + 1;
            while (j < sql_text.len and std.ascii.isDigit(sql_text[j])) : (j += 1) {}
            const n = try std.fmt.parseInt(usize, sql_text[i + 1 .. j], 10);
            if (n == 0) return error.InvalidParamIndex;
            try map.append(allocator, n - 1);
            if (n > max_param) max_param = n;
            try out.append(allocator, '?');
            i = j;
            continue;
        }
        try out.append(allocator, c);
        i += 1;
    }

    return .{
        .sql = try out.toOwnedSlice(allocator),
        .param_map = try map.toOwnedSlice(allocator),
        .max_param = max_param,
    };
}

fn decodePgParam(allocator: std.mem.Allocator, raw: []const u8, fmt: i16, oid: i32) !Value {
    if (fmt == 1) {
        return switch (oid) {
            OID_BOOL => .{ .boolean = raw.len > 0 and raw[0] != 0 },
            OID_INT2 => if (raw.len == 2) .{ .integer = std.mem.readInt(i16, raw[0..2], .big) } else return error.InvalidBinary,
            OID_INT4 => if (raw.len == 4) .{ .integer = std.mem.readInt(i32, raw[0..4], .big) } else return error.InvalidBinary,
            OID_INT8 => if (raw.len == 8) .{ .integer = std.mem.readInt(i64, raw[0..8], .big) } else return error.InvalidBinary,
            OID_FLOAT4 => if (raw.len == 4) .{ .real = @floatCast(@as(f32, @bitCast(std.mem.readInt(u32, raw[0..4], .big)))) } else return error.InvalidBinary,
            OID_FLOAT8 => if (raw.len == 8) .{ .real = @bitCast(std.mem.readInt(u64, raw[0..8], .big)) } else return error.InvalidBinary,
            OID_BYTEA => .{ .blob = try allocator.dupe(u8, raw) },
            OID_UUID => if (raw.len == 16) .{ .text = try formatUuidBytes(allocator, raw[0..16]) } else .{ .text = try allocator.dupe(u8, raw) },
            OID_NUMERIC => .{ .decimal = try decodePgBinaryNumeric(allocator, raw) },
            OID_INTERVAL => .{ .text = try decodePgBinaryInterval(allocator, raw) },
            OID_JSON => .{ .json = try allocator.dupe(u8, raw) },
            OID_JSONB => .{ .json = try allocator.dupe(u8, if (raw.len >= 1 and raw[0] == 1) raw[1..] else raw) },
            else => .{ .text = try allocator.dupe(u8, raw) },
        };
    }
    // Text format
    return switch (oid) {
        OID_BOOL => .{ .boolean = std.mem.eql(u8, raw, "t") or std.ascii.eqlIgnoreCase(raw, "true") or std.mem.eql(u8, raw, "1") },
        OID_INT2, OID_INT4, OID_INT8 => .{ .integer = try std.fmt.parseInt(i64, raw, 10) },
        OID_FLOAT4, OID_FLOAT8 => .{ .real = try std.fmt.parseFloat(f64, raw) },
        OID_NUMERIC => .{ .decimal = try allocator.dupe(u8, raw) },
        OID_BYTEA => blk: {
            if (std.mem.startsWith(u8, raw, "\\x")) {
                const hex = raw[2..];
                if (hex.len % 2 != 0) return error.InvalidHex;
                const out = try allocator.alloc(u8, hex.len / 2);
                errdefer allocator.free(out);
                for (0..out.len) |i| {
                    out[i] = try std.fmt.parseInt(u8, hex[i * 2 .. i * 2 + 2], 16);
                }
                break :blk .{ .blob = out };
            }
            break :blk .{ .blob = try allocator.dupe(u8, raw) };
        },
        OID_JSON, OID_JSONB => .{ .json = try allocator.dupe(u8, raw) },
        else => .{ .text = try allocator.dupe(u8, raw) },
    };
}

fn formatUuidBytes(allocator: std.mem.Allocator, b: *const [16]u8) ![]u8 {
    return std.fmt.allocPrint(allocator, "{x:0>2}{x:0>2}{x:0>2}{x:0>2}-{x:0>2}{x:0>2}-{x:0>2}{x:0>2}-{x:0>2}{x:0>2}-{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}", .{
        b[0], b[1], b[2],  b[3],  b[4],  b[5],  b[6],  b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
    });
}

fn formatPgTextValueOid(allocator: std.mem.Allocator, v: Value, oid: i32) ![]u8 {
    if (oid == OID_BOOL) {
        return allocator.dupe(u8, if (v.isTruthy()) "t" else "f");
    }
    return formatPgTextValue(allocator, v);
}

fn formatPgTextValue(allocator: std.mem.Allocator, v: Value) ![]u8 {
    return switch (v) {
        .boolean => |b| try allocator.dupe(u8, if (b) "t" else "f"),
        .blob => |bl| blk: {
            var out = try allocator.alloc(u8, 2 + bl.len * 2);
            out[0] = '\\';
            out[1] = 'x';
            const hex = "0123456789abcdef";
            for (bl, 0..) |byte, i| {
                out[2 + i * 2] = hex[byte >> 4];
                out[2 + i * 2 + 1] = hex[byte & 0x0f];
            }
            break :blk out;
        },
        else => try v.toStringAlloc(allocator),
    };
}

fn encodePgBinaryValue(allocator: std.mem.Allocator, v: Value, oid: i32) ![]u8 {
    switch (oid) {
        OID_BOOL => {
            const out = try allocator.alloc(u8, 1);
            out[0] = if (v.isTruthy()) 1 else 0;
            return out;
        },
        OID_INT2 => {
            const iv: i16 = @intCast(try v.toInt64());
            const out = try allocator.alloc(u8, 2);
            std.mem.writeInt(i16, out[0..2], iv, .big);
            return out;
        },
        OID_INT4 => {
            const iv: i32 = @intCast(try v.toInt64());
            const out = try allocator.alloc(u8, 4);
            std.mem.writeInt(i32, out[0..4], iv, .big);
            return out;
        },
        OID_INT8 => {
            const iv: i64 = try v.toInt64();
            const out = try allocator.alloc(u8, 8);
            std.mem.writeInt(i64, out[0..8], iv, .big);
            return out;
        },
        OID_FLOAT4 => {
            const fv: f32 = @floatCast(try v.toFloat64());
            const out = try allocator.alloc(u8, 4);
            std.mem.writeInt(u32, out[0..4], @bitCast(fv), .big);
            return out;
        },
        OID_FLOAT8 => {
            const fv: f64 = try v.toFloat64();
            const out = try allocator.alloc(u8, 8);
            std.mem.writeInt(u64, out[0..8], @bitCast(fv), .big);
            return out;
        },
        OID_NUMERIC => {
            const s = try v.toStringAlloc(allocator);
            defer allocator.free(s);
            return encodePgBinaryNumeric(allocator, s);
        },
        OID_INTERVAL => {
            const s = try v.toStringAlloc(allocator);
            defer allocator.free(s);
            return encodePgBinaryInterval(allocator, s);
        },
        OID_JSONB => {
            const s = try v.toStringAlloc(allocator);
            defer allocator.free(s);
            const out = try allocator.alloc(u8, 1 + s.len);
            out[0] = 1; // JSONB binary wire version 1
            @memcpy(out[1..], s);
            return out;
        },
        OID_BYTEA => {
            return switch (v) {
                .blob => |bl| try allocator.dupe(u8, bl),
                else => try v.toStringAlloc(allocator),
            };
        },
        else => {},
    }
    return switch (v) {
        .boolean => |b| blk: {
            const out = try allocator.alloc(u8, 1);
            out[0] = if (b) 1 else 0;
            break :blk out;
        },
        .integer => |n| blk: {
            const out = try allocator.alloc(u8, 8);
            std.mem.writeInt(i64, out[0..8], n, .big);
            break :blk out;
        },
        .unsigned => |u| blk: {
            const out = try allocator.alloc(u8, 8);
            std.mem.writeInt(u64, out[0..8], u, .big);
            break :blk out;
        },
        .real => |f| blk: {
            const out = try allocator.alloc(u8, 8);
            std.mem.writeInt(u64, out[0..8], @bitCast(f), .big);
            break :blk out;
        },
        .decimal => |d| try encodePgBinaryNumeric(allocator, d),
        .blob => |bl| try allocator.dupe(u8, bl),
        else => try v.toStringAlloc(allocator),
    };
}

fn setInferredParamOid(param_index_1based: usize, oid: i32, param_map: []const usize, out_oids: []i32) void {
    if (oid == 0 or param_index_1based == 0) return;
    const qidx = param_index_1based - 1;
    if (qidx >= param_map.len) return;
    const pg_idx = param_map[qidx];
    if (pg_idx < out_oids.len and out_oids[pg_idx] == 0) {
        out_oids[pg_idx] = oid;
    }
}

fn inferExprParamOidWithTarget(e: *const ast.Expr, target_oid: i32, tbl: ?*const catalog_mod.TableInfo, param_map: []const usize, out_oids: []i32) void {
    if (e.* == .param) {
        setInferredParamOid(e.param.index, target_oid, param_map, out_oids);
        return;
    }
    inferExprParamOids(e, tbl, param_map, out_oids);
}

fn exprColumnOid(e: *const ast.Expr, tbl: ?*const catalog_mod.TableInfo) i32 {
    if (e.* == .column_ref) {
        if (tbl) |t| {
            if (t.findColumnIndex(e.column_ref.column)) |ci| {
                return typeSpecToOid(t.columns.items[ci].type_spec);
            }
        }
    }
    return 0;
}

fn inferExprParamOids(e: *const ast.Expr, tbl: ?*const catalog_mod.TableInfo, param_map: []const usize, out_oids: []i32) void {
    switch (e.*) {
        .unary => |u| inferExprParamOids(u.operand, tbl, param_map, out_oids),
        .binary => |b| {
            const l_oid = exprColumnOid(b.left, tbl);
            const r_oid = exprColumnOid(b.right, tbl);
            if (l_oid != 0 and b.right.* == .param) {
                setInferredParamOid(b.right.param.index, l_oid, param_map, out_oids);
            } else if (r_oid != 0 and b.left.* == .param) {
                setInferredParamOid(b.left.param.index, r_oid, param_map, out_oids);
            } else {
                inferExprParamOids(b.left, tbl, param_map, out_oids);
                inferExprParamOids(b.right, tbl, param_map, out_oids);
            }
        },
        .between => |bt| {
            const oid = exprColumnOid(bt.expr, tbl);
            inferExprParamOids(bt.expr, tbl, param_map, out_oids);
            inferExprParamOidWithTarget(bt.low, oid, tbl, param_map, out_oids);
            inferExprParamOidWithTarget(bt.high, oid, tbl, param_map, out_oids);
        },
        .in_list => |il| {
            const oid = exprColumnOid(il.expr, tbl);
            inferExprParamOids(il.expr, tbl, param_map, out_oids);
            for (il.values) |v| inferExprParamOidWithTarget(v, oid, tbl, param_map, out_oids);
        },
        .cast => |c| {
            if (c.expr.* == .param) {
                setInferredParamOid(c.expr.param.index, typeSpecToOid(c.target), param_map, out_oids);
            } else {
                inferExprParamOids(c.expr, tbl, param_map, out_oids);
            }
        },
        .collate => |c| inferExprParamOids(c.expr, tbl, param_map, out_oids),
        .is_null => |n| inferExprParamOids(n.expr, tbl, param_map, out_oids),
        .like => |l| {
            inferExprParamOids(l.expr, tbl, param_map, out_oids);
            inferExprParamOidWithTarget(l.pattern, OID_TEXT, tbl, param_map, out_oids);
        },
        .case_expr => |c| {
            if (c.operand) |op| inferExprParamOids(op, tbl, param_map, out_oids);
            for (c.whens) |w| {
                inferExprParamOids(w.cond, tbl, param_map, out_oids);
                inferExprParamOids(w.result, tbl, param_map, out_oids);
            }
            if (c.else_expr) |ee| inferExprParamOids(ee, tbl, param_map, out_oids);
        },
        .func_call => |fc| {
            for (fc.args) |a| inferExprParamOids(a, tbl, param_map, out_oids);
        },
        else => {},
    }
}

/// Encodes a PostgreSQL interval string into the 16-byte PG wire binary INTERVAL format.
pub fn encodePgBinaryInterval(allocator: std.mem.Allocator, interval_str: []const u8) ![]u8 {
    const iv = try functions_mod.PgInterval.parse(interval_str);
    const bytes = iv.encodeBinary();
    return allocator.dupe(u8, &bytes);
}

pub fn decodePgBinaryInterval(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    const iv = try functions_mod.PgInterval.decodeBinary(raw);
    return iv.format(allocator);
}

/// Encodes a decimal string into PostgreSQL's wire binary NUMERIC format:
/// [ndigits: u16 BE][weight: i16 BE][sign: u16 BE][dscale: u16 BE][digits: u16 BE * ndigits] (base 10000).
pub fn encodePgBinaryNumeric(allocator: std.mem.Allocator, dec_str: []const u8) ![]u8 {
    var s = std.mem.trim(u8, dec_str, " \t");
    var sign: u16 = 0x0000;
    if (std.ascii.eqlIgnoreCase(s, "NaN")) {
        const out = try allocator.alloc(u8, 8);
        std.mem.writeInt(u16, out[0..2], 0, .big);
        std.mem.writeInt(i16, out[2..4], 0, .big);
        std.mem.writeInt(u16, out[4..6], 0xC000, .big);
        std.mem.writeInt(u16, out[6..8], 0, .big);
        return out;
    }
    if (s.len > 0 and s[0] == '-') {
        sign = 0x4000;
        s = s[1..];
    } else if (s.len > 0 and s[0] == '+') {
        s = s[1..];
    }

    const dot = std.mem.indexOfScalar(u8, s, '.');
    var int_part = if (dot) |d| s[0..d] else s;
    const frac_part = if (dot) |d| s[d + 1 ..] else "";
    const dscale: u16 = @intCast(frac_part.len);

    // Strip leading zeros from int_part
    while (int_part.len > 0 and int_part[0] == '0') int_part = int_part[1..];

    var digits: std.ArrayList(u16) = .empty;
    defer digits.deinit(allocator);

    // Group int_part into base-10000 chunks from right to left (padded on left to multiple of 4)
    const int_groups = (int_part.len + 3) / 4;
    if (int_part.len > 0) {
        const first_len = if (int_part.len % 4 == 0) 4 else int_part.len % 4;
        var pos: usize = 0;
        for (0..int_groups) |gi| {
            const clen = if (gi == 0) first_len else 4;
            var val: u16 = 0;
            for (int_part[pos .. pos + clen]) |ch| {
                if (ch < '0' or ch > '9') return error.InvalidNumeric;
                val = val * 10 + (ch - '0');
            }
            try digits.append(allocator, val);
            pos += clen;
        }
    }

    // Group frac_part into base-10000 chunks from left to right (right-padded with 0s to multiple of 4)
    if (frac_part.len > 0) {
        var pos: usize = 0;
        while (pos < frac_part.len) : (pos += 4) {
            var val: u16 = 0;
            for (0..4) |k| {
                val *= 10;
                if (pos + k < frac_part.len) {
                    const ch = frac_part[pos + k];
                    if (ch < '0' or ch > '9') return error.InvalidNumeric;
                    val += (ch - '0');
                }
            }
            try digits.append(allocator, val);
        }
    }

    var weight: i16 = @as(i16, @intCast(int_groups)) - 1;
    // Trim leading zero base-10000 groups (adjusting weight down)
    var lead: usize = 0;
    while (lead < digits.items.len and digits.items[lead] == 0) : (lead += 1) {
        weight -= 1;
    }
    var trimmed = digits.items[lead..];
    // Trim trailing zero base-10000 groups
    while (trimmed.len > 0 and trimmed[trimmed.len - 1] == 0) {
        trimmed = trimmed[0 .. trimmed.len - 1];
    }
    if (trimmed.len == 0) {
        weight = 0;
        sign = 0x0000;
    }

    const out = try allocator.alloc(u8, 8 + trimmed.len * 2);
    std.mem.writeInt(u16, out[0..2], @intCast(trimmed.len), .big);
    std.mem.writeInt(i16, out[2..4], weight, .big);
    std.mem.writeInt(u16, out[4..6], sign, .big);
    std.mem.writeInt(u16, out[6..8], dscale, .big);
    for (trimmed, 0..) |d, i| {
        std.mem.writeInt(u16, out[8 + i * 2 ..][0..2], d, .big);
    }
    return out;
}

/// Decodes PostgreSQL wire binary NUMERIC into canonical decimal string.
pub fn decodePgBinaryNumeric(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    if (raw.len < 8) return error.InvalidBinary;
    const ndigits = std.mem.readInt(u16, raw[0..2], .big);
    const weight = std.mem.readInt(i16, raw[2..4], .big);
    const sign = std.mem.readInt(u16, raw[4..6], .big);
    const dscale = std.mem.readInt(u16, raw[6..8], .big);
    if (raw.len < 8 + @as(usize, ndigits) * 2) return error.InvalidBinary;

    if (sign == 0xC000) return allocator.dupe(u8, "NaN");

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    if (sign == 0x4000 and ndigits > 0) try out.append(allocator, '-');

    if (ndigits == 0) {
        try out.append(allocator, '0');
        if (dscale > 0) {
            try out.append(allocator, '.');
            try out.appendNTimes(allocator, '0', dscale);
        }
        return out.toOwnedSlice(allocator);
    }

    // Integer part: groups 0 .. weight (inclusive)
    if (weight < 0) {
        try out.append(allocator, '0');
    } else {
        var gi: i32 = 0;
        while (gi <= weight) : (gi += 1) {
            const d: u16 = if (gi < ndigits) std.mem.readInt(u16, raw[8 + @as(usize, @intCast(gi)) * 2 ..][0..2], .big) else 0;
            var tmp: [8]u8 = undefined;
            const part = if (gi == 0)
                std.fmt.bufPrint(&tmp, "{d}", .{d}) catch unreachable
            else
                std.fmt.bufPrint(&tmp, "{d:0>4}", .{d}) catch unreachable;
            try out.appendSlice(allocator, part);
        }
    }

    // Fractional part: `dscale` digits starting from group index `weight + 1`
    if (dscale > 0) {
        try out.append(allocator, '.');
        var frac_buf: std.ArrayList(u8) = .empty;
        defer frac_buf.deinit(allocator);
        if (weight < -1) {
            const lead_zero_groups: usize = @intCast(-1 - weight);
            try frac_buf.appendNTimes(allocator, '0', lead_zero_groups * 4);
        }
        const start_gi: usize = if (weight < 0) 0 else @intCast(weight + 1);
        var gi: usize = start_gi;
        while (frac_buf.items.len < dscale) : (gi += 1) {
            const d: u16 = if (gi < ndigits) std.mem.readInt(u16, raw[8 + gi * 2 ..][0..2], .big) else 0;
            var tmp: [8]u8 = undefined;
            const part = std.fmt.bufPrint(&tmp, "{d:0>4}", .{d}) catch unreachable;
            try frac_buf.appendSlice(allocator, part);
        }
        try out.appendSlice(allocator, frac_buf.items[0..dscale]);
    }

    return out.toOwnedSlice(allocator);
}

fn typeSpecToOid(ts: value_mod.TypeSpec) i32 {
    return switch (ts.logical_type) {
        .boolean => OID_BOOL,
        .int8, .int16 => OID_INT2,
        .int24, .int32 => OID_INT4,
        .int64, .uint8, .uint16, .uint24, .uint32, .uint64 => OID_INT8,
        .float32 => OID_FLOAT4,
        .float64 => OID_FLOAT8,
        .decimal => OID_NUMERIC,
        .varchar => OID_VARCHAR,
        .blob, .binary, .varbinary => OID_BYTEA,
        .json => OID_JSON,
        .jsonb => OID_JSONB,
        .uuid => OID_UUID,
        .date => OID_DATE,
        .time => OID_TIME,
        .timetz => OID_TIMETZ,
        .timestamp => OID_TIMESTAMP,
        .timestamptz => OID_TIMESTAMPTZ,
        .interval => OID_INTERVAL,
        .oid => OID_OID,
        .name_type => OID_NAME,
        else => switch (ts.col_type) {
            .integer, .unsigned => OID_INT8,
            .real => OID_FLOAT8,
            .decimal => OID_NUMERIC,
            .blob => OID_BYTEA,
            .json => OID_JSON,
            else => OID_TEXT,
        },
    };
}

fn effectiveOid(res: *const result_mod.ExecResult, col_idx: usize) i32 {
    const col = res.columns.items[col_idx];
    if (col.table_name.len > 0 or col.type_spec.col_type != .text) {
        return typeSpecToOid(col.type_spec);
    }
    for (res.rows.items) |row| {
        if (col_idx >= row.len) break;
        switch (row[col_idx]) {
            .null_val => continue,
            .boolean => return OID_BOOL,
            .integer, .unsigned => return OID_INT8,
            .real => return OID_FLOAT8,
            .decimal => return OID_NUMERIC,
            .blob => return OID_BYTEA,
            .json => return OID_JSON,
            .text => return OID_TEXT,
        }
    }
    return OID_TEXT;
}

fn oidSize(oid: i32) i16 {
    return switch (oid) {
        OID_BOOL => 1,
        OID_INT2 => 2,
        OID_INT4, OID_FLOAT4, OID_OID, OID_DATE => 4,
        OID_INT8, OID_FLOAT8, OID_TIME, OID_TIMESTAMP, OID_TIMESTAMPTZ => 8,
        OID_UUID, OID_INTERVAL => 16,
        else => -1,
    };
}

fn stmtReturnsRows(stmt: ast.Statement) bool {
    return switch (stmt) {
        .query, .show, .describe_table, .explain, .pragma => true,
        .insert => |ins| ins.returning.len > 0,
        .update => |upd| upd.returning.len > 0,
        .delete => |del| del.returning.len > 0,
        else => false,
    };
}

fn isRollbackStmt(st: []const u8) bool {
    return std.ascii.startsWithIgnoreCase(st, "ROLLBACK");
}

fn isRollbackToSavepoint(st: []const u8) bool {
    return containsIgnoreCase(st, " TO ");
}

fn indexOfIgnoreCase(haystack: []const u8, needle: []const u8) ?usize {
    if (needle.len == 0) return 0;
    if (haystack.len < needle.len) return null;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return i;
    }
    return null;
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    return indexOfIgnoreCase(haystack, needle) != null;
}

fn appendCopyTextEscaped(buf: *std.ArrayList(u8), alloc: std.mem.Allocator, s: []const u8, delim: u8) !void {
    for (s) |c| {
        if (c == '\\') {
            try buf.appendSlice(alloc, "\\\\");
        } else if (c == '\n') {
            try buf.appendSlice(alloc, "\\n");
        } else if (c == '\r') {
            try buf.appendSlice(alloc, "\\r");
        } else if (c == '\t' and delim == '\t') {
            try buf.appendSlice(alloc, "\\t");
        } else {
            try buf.append(alloc, c);
        }
    }
}

fn appendCsvEscaped(buf: *std.ArrayList(u8), alloc: std.mem.Allocator, s: []const u8, delim: u8) !void {
    return appendCsvEscapedForce(buf, alloc, s, delim, false);
}

fn appendCsvEscapedForce(buf: *std.ArrayList(u8), alloc: std.mem.Allocator, s: []const u8, delim: u8, force_quote: bool) !void {
    var need_quote = force_quote;
    if (!need_quote) {
        for (s) |c| {
            if (c == delim or c == '"' or c == '\n' or c == '\r') {
                need_quote = true;
                break;
            }
        }
    }
    if (!need_quote) {
        try buf.appendSlice(alloc, s);
        return;
    }
    try buf.append(alloc, '"');
    for (s) |c| {
        if (c == '"') try buf.append(alloc, '"');
        try buf.append(alloc, c);
    }
    try buf.append(alloc, '"');
}

fn parseCopyLine(allocator: std.mem.Allocator, line: []const u8, format: ConnState.CopyFormat, delim: u8, null_str: []const u8) !std.ArrayList(?[]u8) {
    var out: std.ArrayList(?[]u8) = .empty;
    errdefer {
        for (out.items) |f| if (f) |s| allocator.free(s);
        out.deinit(allocator);
    }
    if (format == .csv) {
        var i: usize = 0;
        while (true) {
            var field: std.ArrayList(u8) = .empty;
            errdefer field.deinit(allocator);
            var quoted = false;
            if (i < line.len and line[i] == '"') {
                quoted = true;
                i += 1;
                while (i < line.len) {
                    if (line[i] == '"') {
                        if (i + 1 < line.len and line[i + 1] == '"') {
                            try field.append(allocator, '"');
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    try field.append(allocator, line[i]);
                    i += 1;
                }
                while (i < line.len and line[i] != delim) : (i += 1) {}
            } else {
                const start = i;
                while (i < line.len and line[i] != delim) : (i += 1) {}
                try field.appendSlice(allocator, line[start..i]);
            }
            if (!quoted and std.mem.eql(u8, field.items, null_str)) {
                field.deinit(allocator);
                try out.append(allocator, null);
            } else {
                try out.append(allocator, try field.toOwnedSlice(allocator));
            }
            if (i < line.len and line[i] == delim) {
                i += 1;
            } else {
                break;
            }
        }
    } else {
        var it = std.mem.splitScalar(u8, line, delim);
        while (it.next()) |raw| {
            if (std.mem.eql(u8, raw, null_str)) {
                try out.append(allocator, null);
            } else {
                var field: std.ArrayList(u8) = .empty;
                errdefer field.deinit(allocator);
                var i: usize = 0;
                while (i < raw.len) {
                    if (raw[i] == '\\' and i + 1 < raw.len) {
                        i += 1;
                        switch (raw[i]) {
                            'n' => try field.append(allocator, '\n'),
                            'r' => try field.append(allocator, '\r'),
                            't' => try field.append(allocator, '\t'),
                            '\\' => try field.append(allocator, '\\'),
                            else => try field.append(allocator, raw[i]),
                        }
                    } else {
                        try field.append(allocator, raw[i]);
                    }
                    i += 1;
                }
                try out.append(allocator, try field.toOwnedSlice(allocator));
            }
        }
    }
    return out;
}

fn mapErrorToPgSqlState(err: anyerror) []const u8 {
    return switch (err) {
        error.Deadlock, error.DeadlockDetected => "40P01",
        error.SerializationFailure => "40001",
        error.LockNotAvailable, error.LockTimeout => "55P03",
        error.UniqueViolation, error.UniqueConstraintViolation => "23505",
        error.NotNullViolation, error.NotNullConstraintViolation => "23502",
        error.ForeignKeyViolation, error.ForeignKeyConstraintViolation => "23503",
        error.CheckViolation, error.CheckConstraintViolation => "23514",
        error.ConstraintViolation => "23000",
        error.ValueTooLong => "22001",
        error.InvalidDate, error.InvalidInput, error.InvalidNumber, error.InvalidJson, error.InvalidEnumValue => "22P02",
        error.TableNotFound => "42P01",
        error.ColumnNotFound => "42703",
        error.DuplicateColumn => "42701",
        error.AmbiguousColumn => "42702",
        error.TableAlreadyExists, error.IndexAlreadyExists => "42P07",
        error.IndexNotFound => "42704",
        error.DependentObjectsExist => "2BP01",
        error.QueryCanceled => "57014",
        error.NotInTransaction => "25P01",
        error.TransactionAborted => "25P02",
        error.DivisionByZero => "22012",
        error.IntegerOverflow, error.NumericOverflow => "22003",
        error.UnexpectedToken, error.SyntaxError => "42601",
        else => "XX000",
    };
}

// =============================================================================
// Tests
// =============================================================================

fn testReadPgMsg(alloc: std.mem.Allocator, cli: *net_conn.Conn) !struct { kind: u8, payload: []u8 } {
    var hdr: [5]u8 = undefined;
    try cli.readExact(&hdr);
    const len = std.mem.readInt(u32, hdr[1..5], .big);
    const payload = try alloc.alloc(u8, len - 4);
    if (payload.len > 0) try cli.readExact(payload);
    return .{ .kind = hdr[0], .payload = payload };
}

test "PG binary INTERVAL 16-byte wire codec roundtrip" {
    const gpa = std.testing.allocator;
    const raw = try encodePgBinaryInterval(gpa, "1 year 2 mons 3 days 04:05:06.5");
    defer gpa.free(raw);
    try std.testing.expectEqual(@as(usize, 16), raw.len);
    const decoded = try decodePgBinaryInterval(gpa, raw);
    defer gpa.free(decoded);
    try std.testing.expectEqualStrings("1 year 2 mons 3 days 04:05:06.500000", decoded);
}

test "PostgreSQL 3.0 wire protocol SCRAM-SHA-256, Simple, Extended, and COPY" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const real_len = try tmp.dir.realPath(std.testing.io, &path_buf);
    const db_dir = try std.fmt.allocPrint(gpa, "{s}/pg_wire_db", .{path_buf[0..real_len]});
    defer gpa.free(db_dir);

    const db = try Database.open(gpa, std.testing.io, db_dir, .{ .disable_wal_sync = true });
    defer db.close() catch {};

    const srv = try PostgresServer.init(gpa, std.testing.io, db, .{
        .username = "pguser",
        .password = "pgsecret",
        .database = "pgdb",
    });
    defer srv.deinit();

    const pair = try net_conn.Conn.socketPair(std.testing.io);
    const th = try std.Thread.spawn(.{}, PostgresServer.serveConn, .{ srv, pair[0] });

    {
        var cli = pair[1];
        defer cli.close();

        // 1. Send SSLRequest -> expect 'N'
        var ssl_req: [8]u8 = undefined;
        std.mem.writeInt(u32, ssl_req[0..4], 8, .big);
        std.mem.writeInt(u32, ssl_req[4..8], SSL_REQUEST_CODE, .big);
        try cli.writeAll(&ssl_req);
        var ssl_resp: [1]u8 = undefined;
        try cli.readExact(&ssl_resp);
        try std.testing.expectEqual(@as(u8, 'N'), ssl_resp[0]);

        // 2. Send StartupMessage v3.0
        const params_raw = "user\x00pguser\x00database\x00pgdb\x00\x00";
        var su: [8 + params_raw.len]u8 = undefined;
        std.mem.writeInt(u32, su[0..4], @intCast(su.len), .big);
        std.mem.writeInt(u32, su[4..8], PROTOCOL_V3, .big);
        @memcpy(su[8..], params_raw);
        try cli.writeAll(&su);

        // 3. Perform SCRAM-SHA-256 client handshake
        const m1 = try testReadPgMsg(gpa, &cli);
        defer gpa.free(m1.payload);
        try std.testing.expectEqual(@as(u8, 'R'), m1.kind);
        try std.testing.expectEqual(@as(u32, 10), std.mem.readInt(u32, m1.payload[0..4], .big));

        const client_nonce = "rOprNGfwEbeRWgbNEkqO";
        const client_first_bare = "n=,r=" ++ client_nonce;
        const client_first = "n,," ++ client_first_bare;
        const mech = "SCRAM-SHA-256\x00";
        var p1: std.ArrayList(u8) = .empty;
        defer p1.deinit(gpa);
        try p1.appendSlice(gpa, mech);
        try appendI32(&p1, gpa, @intCast(client_first.len));
        try p1.appendSlice(gpa, client_first);
        try writeMsg(gpa, &cli, 'p', p1.items);

        const m2 = try testReadPgMsg(gpa, &cli);
        defer gpa.free(m2.payload);
        try std.testing.expectEqual(@as(u8, 'R'), m2.kind);
        try std.testing.expectEqual(@as(u32, 11), std.mem.readInt(u32, m2.payload[0..4], .big));
        const server_first = m2.payload[4..];

        const comb_nonce = extractScramAttr(server_first, 'r').?;
        const salt_b64 = extractScramAttr(server_first, 's').?;
        const iter_s = extractScramAttr(server_first, 'i').?;
        const iter = try std.fmt.parseInt(u32, iter_s, 10);

        const salt_len = try std.base64.standard.Decoder.calcSizeForSlice(salt_b64);
        const salt = try gpa.alloc(u8, salt_len);
        defer gpa.free(salt);
        try std.base64.standard.Decoder.decode(salt, salt_b64);

        var salted_pw: [32]u8 = undefined;
        try std.crypto.pwhash.pbkdf2(&salted_pw, "pgsecret", salt, iter, std.crypto.auth.hmac.sha2.HmacSha256);
        var client_key: [32]u8 = undefined;
        std.crypto.auth.hmac.sha2.HmacSha256.create(&client_key, "Client Key", &salted_pw);
        var stored_key: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(&client_key, &stored_key, .{});

        const cf_no_proof = try std.fmt.allocPrint(gpa, "c=biws,r={s}", .{comb_nonce});
        defer gpa.free(cf_no_proof);
        const auth_msg = try std.fmt.allocPrint(gpa, "{s},{s},{s}", .{ client_first_bare, server_first, cf_no_proof });
        defer gpa.free(auth_msg);

        var client_sig: [32]u8 = undefined;
        std.crypto.auth.hmac.sha2.HmacSha256.create(&client_sig, auth_msg, &stored_key);
        var proof: [32]u8 = undefined;
        for (0..32) |i| proof[i] = client_key[i] ^ client_sig[i];
        var proof_b64: [44]u8 = undefined;
        const proof_str = std.base64.standard.Encoder.encode(&proof_b64, &proof);

        const client_final = try std.fmt.allocPrint(gpa, "{s},p={s}", .{ cf_no_proof, proof_str });
        defer gpa.free(client_final);
        try writeMsg(gpa, &cli, 'p', client_final);

        // Drain AuthenticationSASLFinal, AuthenticationOk, ParameterStatus*, BackendKeyData, until ReadyForQuery('I')
        while (true) {
            const msg = try testReadPgMsg(gpa, &cli);
            defer gpa.free(msg.payload);
            if (msg.kind == 'Z') {
                try std.testing.expectEqual(@as(u8, 'I'), msg.payload[0]);
                break;
            }
        }

        // 4. Simple Query: CREATE TABLE + INSERT
        try writeMsg(gpa, &cli, 'Q', "CREATE TABLE items (id INT PRIMARY KEY, name TEXT); INSERT INTO items VALUES (1, 'alpha');\x00");
        var saw_cc: usize = 0;
        while (true) {
            const msg = try testReadPgMsg(gpa, &cli);
            defer gpa.free(msg.payload);
            if (msg.kind == 'C') saw_cc += 1;
            if (msg.kind == 'Z') break;
        }
        try std.testing.expectEqual(@as(usize, 2), saw_cc);

        // 5. Extended Query with reordered/repeated placeholders: Parse -> Bind -> Execute -> Sync
        const parse_payload = "s1\x00SELECT $2 + $1 + $2\x00\x00\x02\x00\x00\x00\x14\x00\x00\x00\x14";
        try writeMsg(gpa, &cli, 'P', parse_payload);
        // Bind portal "p1" to "s1": 0 param fmts, 2 text params ("10", "5"), 0 result fmts
        var bind_p: std.ArrayList(u8) = .empty;
        defer bind_p.deinit(gpa);
        try bind_p.appendSlice(gpa, "p1\x00s1\x00");
        try appendI16(&bind_p, gpa, 0);
        try appendI16(&bind_p, gpa, 2);
        try appendI32(&bind_p, gpa, 2);
        try bind_p.appendSlice(gpa, "10");
        try appendI32(&bind_p, gpa, 1);
        try bind_p.appendSlice(gpa, "5");
        try appendI16(&bind_p, gpa, 0);
        try writeMsg(gpa, &cli, 'B', bind_p.items);
        // Execute p1 (max_rows = 0)
        try writeMsg(gpa, &cli, 'E', "p1\x00\x00\x00\x00\x00");
        // Sync
        try writeMsg(gpa, &cli, 'S', &.{});

        var got_val: ?[]u8 = null;
        defer if (got_val) |gv| gpa.free(gv);
        while (true) {
            const msg = try testReadPgMsg(gpa, &cli);
            defer gpa.free(msg.payload);
            if (msg.kind == 'D') {
                const flen = std.mem.readInt(i32, msg.payload[2..6], .big);
                got_val = try gpa.dupe(u8, msg.payload[6 .. 6 + @as(usize, @intCast(flen))]);
            }
            if (msg.kind == 'Z') break;
        }
        try std.testing.expectEqualStrings("20", got_val.?);

        // 6. COPY items FROM STDIN (CSV)
        try writeMsg(gpa, &cli, 'Q', "COPY items FROM STDIN WITH (FORMAT csv)\x00");
        const gin = try testReadPgMsg(gpa, &cli);
        defer gpa.free(gin.payload);
        try std.testing.expectEqual(@as(u8, 'G'), gin.kind);
        try writeMsg(gpa, &cli, 'd', "2,beta\n3,gamma\n");
        try writeMsg(gpa, &cli, 'c', &.{});
        while (true) {
            const msg = try testReadPgMsg(gpa, &cli);
            defer gpa.free(msg.payload);
            if (msg.kind == 'C') {
                try std.testing.expectEqualStrings("COPY 2", trimCString(msg.payload));
            }
            if (msg.kind == 'Z') break;
        }

        // 7. COPY items TO STDOUT (text)
        try writeMsg(gpa, &cli, 'Q', "COPY items TO STDOUT\x00");
        var out_rows: usize = 0;
        while (true) {
            const msg = try testReadPgMsg(gpa, &cli);
            defer gpa.free(msg.payload);
            if (msg.kind == 'd') out_rows += 1;
            if (msg.kind == 'Z') break;
        }
        try std.testing.expectEqual(@as(usize, 3), out_rows);

        // 8. Terminate
        try writeMsg(gpa, &cli, 'X', &.{});
    }

    srv.stop();
    th.join();
}

test "PostgreSQL binary NUMERIC wire codec roundtrip" {
    const gpa = std.testing.allocator;
    const cases = [_][]const u8{ "0", "0.00", "12345.6789", "-0.00050", "99999999999999999999.123456", "-42" };
    for (cases) |c| {
        const enc = try encodePgBinaryNumeric(gpa, c);
        defer gpa.free(enc);
        const dec = try decodePgBinaryNumeric(gpa, enc);
        defer gpa.free(dec);
        try std.testing.expectEqualStrings(c, dec);
    }
}
