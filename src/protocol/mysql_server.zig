const std = @import("std");
const Io = std.Io;
const db_mod = @import("../db/database.zig");
const value_mod = @import("../sql/value.zig");
const ast = @import("../sql/ast.zig");
const parser = @import("../sql/parser.zig");
const tokenizer = @import("../sql/tokenizer.zig");
const result_mod = @import("../sql/result.zig");
const tls = @import("../util/tls.zig");
const compression = @import("../util/compression.zig");
const changelog = @import("../storage/changelog.zig");
const net_conn = @import("net_conn.zig");
const binlog = @import("mysql_binlog.zig");

const Database = db_mod.Database;
const Session = db_mod.Session;
const Value = value_mod.Value;

pub const server_version = "5.7.44-SlopDB";

// MySQL capability flags
pub const CLIENT_LONG_PASSWORD: u32 = 1 << 0;
pub const CLIENT_FOUND_ROWS: u32 = 1 << 1;
pub const CLIENT_LONG_FLAG: u32 = 1 << 2;
pub const CLIENT_CONNECT_WITH_DB: u32 = 1 << 3;
pub const CLIENT_COMPRESS: u32 = 1 << 5;
pub const CLIENT_LOCAL_FILES: u32 = 1 << 7;
pub const CLIENT_PROTOCOL_41: u32 = 1 << 9;
pub const CLIENT_SSL: u32 = 1 << 11;
pub const CLIENT_TRANSACTIONS: u32 = 1 << 13;
pub const CLIENT_SECURE_CONNECTION: u32 = 1 << 15;
pub const CLIENT_MULTI_STATEMENTS: u32 = 1 << 16;
pub const CLIENT_MULTI_RESULTS: u32 = 1 << 17;
pub const CLIENT_PLUGIN_AUTH: u32 = 1 << 19;
pub const CLIENT_CONNECT_ATTRS: u32 = 1 << 20;
pub const CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA: u32 = 1 << 21;
pub const CLIENT_SESSION_TRACK: u32 = 1 << 23;
pub const CLIENT_DEPRECATE_EOF: u32 = 1 << 24;
pub const CLIENT_OPTIONAL_RESULTSET_METADATA: u32 = 1 << 25;

// MySQL server status flags
pub const SERVER_STATUS_IN_TRANS: u16 = 0x0001;
pub const SERVER_STATUS_AUTOCOMMIT: u16 = 0x0002;
pub const SERVER_MORE_RESULTS_EXISTS: u16 = 0x0008;
pub const SERVER_SESSION_STATE_CHANGED: u16 = 1 << 14;

// MySQL field types
pub const FIELD_TYPE_DECIMAL: u8 = 0x00;
pub const FIELD_TYPE_TINY: u8 = 0x01;
pub const FIELD_TYPE_SHORT: u8 = 0x02;
pub const FIELD_TYPE_LONG: u8 = 0x03;
pub const FIELD_TYPE_FLOAT: u8 = 0x04;
pub const FIELD_TYPE_DOUBLE: u8 = 0x05;
pub const FIELD_TYPE_NULL: u8 = 0x06;
pub const FIELD_TYPE_TIMESTAMP: u8 = 0x07;
pub const FIELD_TYPE_LONGLONG: u8 = 0x08;
pub const FIELD_TYPE_DATE: u8 = 0x0a;
pub const FIELD_TYPE_TIME: u8 = 0x0b;
pub const FIELD_TYPE_DATETIME: u8 = 0x0c;
pub const FIELD_TYPE_JSON: u8 = 0xf5;
pub const FIELD_TYPE_NEWDECIMAL: u8 = 0xf6;
pub const FIELD_TYPE_BLOB: u8 = 0xfc;
pub const FIELD_TYPE_VAR_STRING: u8 = 0xfd;
pub const FIELD_TYPE_STRING: u8 = 0xfe;

// MySQL commands
pub const COM_QUIT: u8 = 1;
pub const COM_INIT_DB: u8 = 2;
pub const COM_QUERY: u8 = 3;
pub const COM_PING: u8 = 14;
pub const COM_BINLOG_DUMP: u8 = 18;
pub const COM_REGISTER_SLAVE: u8 = 21;
pub const COM_STMT_PREPARE: u8 = 22;
pub const COM_STMT_EXECUTE: u8 = 23;
pub const COM_STMT_SEND_LONG_DATA: u8 = 24;
pub const COM_STMT_CLOSE: u8 = 25;
pub const COM_STMT_RESET: u8 = 26;
pub const COM_SET_OPTION: u8 = 27;
pub const COM_BINLOG_DUMP_GTID: u8 = 30;
pub const COM_RESET_CONNECTION: u8 = 31;

pub const Config = struct {
    username: []const u8 = "slopdb",
    password: []const u8 = "",
    database: []const u8 = "slopdb",
    tls_ctx: ?*const tls.ServerContext = null,
    require_tls: bool = false,
    max_packet_bytes: usize = 64 * 1024 * 1024,
    max_prepared_statements: usize = 1024,
    max_connections: usize = 1024,
};

const NamedLock = struct {
    owner_id: u64,
    count: usize,
};

const PreparedStmtEntry = struct {
    id: u32,
    sql_text: []u8,
    parsed: ast.ParsedStatement,
    long_data: std.AutoHashMap(u16, std.ArrayList(u8)),

    fn deinit(self: *PreparedStmtEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.sql_text);
        self.parsed.deinit();
        var it = self.long_data.valueIterator();
        while (it.next()) |buf| buf.deinit(allocator);
        self.long_data.deinit();
    }
};

pub const PrivilegeMask = packed struct(u8) {
    select: bool = false,
    insert: bool = false,
    update: bool = false,
    delete: bool = false,
    create: bool = false,
    drop: bool = false,
    alter: bool = false,
    super: bool = false,

    pub const all: PrivilegeMask = .{
        .select = true,
        .insert = true,
        .update = true,
        .delete = true,
        .create = true,
        .drop = true,
        .alter = true,
        .super = true,
    };
};

const WarningItem = struct {
    level: []const u8,
    code: u16,
    message: []u8,
};

pub const MySQLServer = struct {
    allocator: std.mem.Allocator,
    io: Io,
    db: *Database,
    cfg: Config,
    password_hash: [20]u8, // double-SHA1 verifier
    has_password: bool,
    stopped: std.atomic.Value(bool),
    active_conns: std.atomic.Value(usize),
    named_locks_mu: Io.Mutex,
    named_locks_cond: Io.Condition,
    named_locks: std.StringHashMap(NamedLock),
    accounts_mu: Io.Mutex,
    accounts: std.StringHashMap([20]u8), // username -> double-SHA1
    privileges: std.StringHashMap(PrivilegeMask), // "user@scope" -> mask

    pub fn init(allocator: std.mem.Allocator, io: Io, db: *Database, cfg: Config) !*MySQLServer {
        const srv = try allocator.create(MySQLServer);
        var ph: [20]u8 = @splat(0);
        const has_pw = cfg.password.len > 0;
        if (has_pw) {
            ph = doubleSha1(cfg.password);
        }
        srv.* = .{
            .allocator = allocator,
            .io = io,
            .db = db,
            .cfg = cfg,
            .password_hash = ph,
            .has_password = has_pw,
            .stopped = std.atomic.Value(bool).init(false),
            .active_conns = std.atomic.Value(usize).init(0),
            .named_locks_mu = Io.Mutex.init,
            .named_locks_cond = Io.Condition.init,
            .named_locks = std.StringHashMap(NamedLock).init(allocator),
            .accounts_mu = Io.Mutex.init,
            .accounts = std.StringHashMap([20]u8).init(allocator),
            .privileges = std.StringHashMap(PrivilegeMask).init(allocator),
        };
        return srv;
    }

    pub fn deinit(self: *MySQLServer) void {
        self.stopped.store(true, .release);
        var nit = self.named_locks.keyIterator();
        while (nit.next()) |k| self.allocator.free(k.*);
        self.named_locks.deinit();
        var ait = self.accounts.keyIterator();
        while (ait.next()) |k| self.allocator.free(k.*);
        self.accounts.deinit();
        var pit = self.privileges.keyIterator();
        while (pit.next()) |k| self.allocator.free(k.*);
        self.privileges.deinit();
        self.allocator.destroy(self);
    }

    fn checkPrivilege(self: *MySQLServer, user: []const u8, sql_text: []const u8) bool {
        // Configured primary admin user always has full privileges
        if (std.mem.eql(u8, user, self.cfg.username)) return true;
        const st = std.mem.trim(u8, sql_text, " \t\r\n;");
        if (std.ascii.startsWithIgnoreCase(st, "SET ") or std.ascii.startsWithIgnoreCase(st, "SHOW ") or std.ascii.startsWithIgnoreCase(st, "BEGIN") or std.ascii.startsWithIgnoreCase(st, "COMMIT") or std.ascii.startsWithIgnoreCase(st, "ROLLBACK")) {
            return true;
        }
        self.accounts_mu.lockUncancelable(self.io);
        defer self.accounts_mu.unlock(self.io);
        var key_buf: [256]u8 = undefined;
        const gkey = std.fmt.bufPrint(&key_buf, "{s}@*.*", .{user}) catch return false;
        const mask = self.privileges.get(gkey) orelse PrivilegeMask{};
        if (std.ascii.startsWithIgnoreCase(st, "SELECT") or std.ascii.startsWithIgnoreCase(st, "WITH") or std.ascii.startsWithIgnoreCase(st, "EXPLAIN") or std.ascii.startsWithIgnoreCase(st, "DESCRIBE")) return mask.select;
        if (std.ascii.startsWithIgnoreCase(st, "INSERT") or std.ascii.startsWithIgnoreCase(st, "REPLACE")) return mask.insert;
        if (std.ascii.startsWithIgnoreCase(st, "UPDATE")) return mask.update;
        if (std.ascii.startsWithIgnoreCase(st, "DELETE")) return mask.delete;
        if (std.ascii.startsWithIgnoreCase(st, "CREATE")) return mask.create;
        if (std.ascii.startsWithIgnoreCase(st, "DROP")) return mask.drop;
        if (std.ascii.startsWithIgnoreCase(st, "ALTER")) return mask.alter;
        return mask.super;
    }

    pub fn stop(self: *MySQLServer) void {
        self.stopped.store(true, .release);
    }

    pub fn serveConn(self: *MySQLServer, conn: net_conn.Conn) void {
        var c = conn;
        _ = self.active_conns.fetchAdd(1, .acq_rel);
        defer {
            c.close();
            _ = self.active_conns.fetchSub(1, .acq_rel);
        }
        self.handleConnection(&c) catch {};
    }

    pub fn serve(self: *MySQLServer, listener: *net_conn.Listener) void {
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
        server: *MySQLServer,
        conn: net_conn.Conn,
    };

    fn handleConnThread(ctx: *ConnWorkerCtx) void {
        const srv = ctx.server;
        var conn = ctx.conn;
        srv.allocator.destroy(ctx);

        _ = srv.active_conns.fetchAdd(1, .acq_rel);
        defer _ = srv.active_conns.fetchSub(1, .acq_rel);
        defer conn.close();

        srv.handleConnection(&conn) catch {};
    }

    fn handleConnection(self: *MySQLServer, conn: *net_conn.Conn) !void {
        const session = try self.db.newSession(.mysql);
        defer {
            self.releaseAllNamedLocks(session.session_id);
            session.close();
        }
        try session.setIdentity(self.cfg.username, self.cfg.database);

        var cstate = ConnState{
            .server = self,
            .conn = conn,
            .session = session,
            .seq = 0,
            .client_caps = 0,
            .compressed = false,
            .resultset_metadata = true,
            .next_stmt_id = 1,
            .stmts = std.AutoHashMap(u32, PreparedStmtEntry).init(self.allocator),
        };
        defer cstate.deinit();

        // 1. Send Initial Handshake Packet v10
        var scramble: [20]u8 = undefined;
        self.io.random(&scramble);
        for (&scramble) |*b| {
            if (b.* == 0) b.* = 1; // scramble bytes must be non-zero
        }
        try cstate.sendHandshake(&scramble);
        try cstate.conn.flush();

        // 2. Read HandshakeResponse41 (or SSLRequest followed by TLS upgrade + HandshakeResponse41)
        const auth_ok = try cstate.readAuthHandshake(&scramble);
        if (!auth_ok) return;
        try cstate.conn.flush();

        // 3. Command loop
        while (!self.stopped.load(.acquire)) {
            cstate.seq = 0;
            const pkt = cstate.readPacket() catch break;
            defer self.allocator.free(pkt);
            if (pkt.len == 0) break;

            const cmd = pkt[0];
            const body = pkt[1..];
            switch (cmd) {
                COM_QUIT => break,
                COM_PING => try cstate.sendOk(0, 0, null),
                COM_INIT_DB => {
                    if (std.ascii.eqlIgnoreCase(body, self.cfg.database) or std.ascii.eqlIgnoreCase(body, "main")) {
                        try session.setCurrentSchema("main");
                        try cstate.sendOk(0, 0, null);
                    } else {
                        session.setCurrentSchema(body) catch {
                            try cstate.sendErr(1049, "42000", "Unknown database");
                            try cstate.conn.flush();
                            continue;
                        };
                        try cstate.sendOk(0, 0, null);
                    }
                },
                COM_QUERY => try cstate.handleQuery(body),
                COM_STMT_PREPARE => try cstate.handleStmtPrepare(body),
                COM_STMT_EXECUTE => try cstate.handleStmtExecute(body),
                COM_STMT_SEND_LONG_DATA => cstate.handleStmtSendLongData(body),
                COM_STMT_CLOSE => cstate.handleStmtClose(body),
                COM_STMT_RESET => try cstate.handleStmtReset(body),
                COM_SET_OPTION => {
                    if (body.len >= 2) {
                        const opt = std.mem.readInt(u16, body[0..2], .little);
                        if (opt == 0) cstate.client_caps |= CLIENT_MULTI_STATEMENTS else cstate.client_caps &= ~CLIENT_MULTI_STATEMENTS;
                    }
                    try cstate.sendEofOrOk();
                },
                COM_RESET_CONNECTION => {
                    self.releaseAllNamedLocks(session.session_id);
                    if (session.in_tx) session.rollback();
                    session.autocommit = true;
                    cstate.resultset_metadata = true;
                    cstate.clearStmts();
                    try cstate.sendOk(0, 0, null);
                },
                COM_REGISTER_SLAVE => try cstate.sendOk(0, 0, null),
                COM_BINLOG_DUMP, COM_BINLOG_DUMP_GTID => {
                    try cstate.handleBinlogDump(cmd == COM_BINLOG_DUMP_GTID, body);
                },
                else => try cstate.sendErr(1047, "08S01", "Unknown command"),
            }
            try cstate.conn.flush();
        }
    }

    pub fn acquireNamedLock(self: *MySQLServer, owner_id: u64, name: []const u8, timeout_ms: u64) !i64 {
        if (name.len == 0 or name.len > 64) return error.InvalidLockName;
        const start_ns = Io.Clock.awake.now(self.io).nanoseconds;
        const deadline_ns = start_ns + @as(i96, @intCast(timeout_ms)) * std.time.ns_per_ms;

        self.named_locks_mu.lockUncancelable(self.io);
        defer self.named_locks_mu.unlock(self.io);

        while (true) {
            if (self.named_locks.getPtr(name)) |lock| {
                if (lock.owner_id == owner_id) {
                    lock.count += 1;
                    return 1;
                }
            } else {
                try self.named_locks.put(try self.allocator.dupe(u8, name), .{ .owner_id = owner_id, .count = 1 });
                return 1;
            }

            const now_ns = Io.Clock.awake.now(self.io).nanoseconds;
            if (now_ns >= deadline_ns) return 0;
            const rem_ns: u64 = @intCast(deadline_ns - now_ns);
            const wait_ns = @min(rem_ns, 5 * std.time.ns_per_ms);
            self.named_locks_mu.unlock(self.io);
            self.io.sleep(Io.Duration.fromNanoseconds(wait_ns), .awake) catch {};
            self.named_locks_mu.lockUncancelable(self.io);
        }
    }

    pub fn releaseNamedLock(self: *MySQLServer, owner_id: u64, name: []const u8) ?i64 {
        self.named_locks_mu.lockUncancelable(self.io);
        defer self.named_locks_mu.unlock(self.io);
        const lock = self.named_locks.getPtr(name) orelse return null;
        if (lock.owner_id != owner_id) return 0;
        if (lock.count > 1) {
            lock.count -= 1;
            return 1;
        }
        if (self.named_locks.fetchRemove(name)) |rem| {
            self.allocator.free(rem.key);
            self.named_locks_cond.broadcast(self.io);
        }
        return 1;
    }

    pub fn isFreeLock(self: *MySQLServer, name: []const u8) i64 {
        self.named_locks_mu.lockUncancelable(self.io);
        defer self.named_locks_mu.unlock(self.io);
        return if (self.named_locks.contains(name)) 0 else 1;
    }

    pub fn isUsedLock(self: *MySQLServer, name: []const u8) ?i64 {
        self.named_locks_mu.lockUncancelable(self.io);
        defer self.named_locks_mu.unlock(self.io);
        if (self.named_locks.get(name)) |lock| return @intCast(lock.owner_id);
        return null;
    }

    pub fn releaseAllNamedLocksCount(self: *MySQLServer, owner_id: u64) i64 {
        self.named_locks_mu.lockUncancelable(self.io);
        defer self.named_locks_mu.unlock(self.io);
        var to_del: std.ArrayList([]const u8) = .empty;
        defer to_del.deinit(self.allocator);
        var released: i64 = 0;
        var it = self.named_locks.iterator();
        while (it.next()) |kv| {
            if (kv.value_ptr.owner_id == owner_id) {
                released += @intCast(kv.value_ptr.count);
                to_del.append(self.allocator, kv.key_ptr.*) catch {};
            }
        }
        for (to_del.items) |k| {
            if (self.named_locks.fetchRemove(k)) |rem| self.allocator.free(rem.key);
        }
        if (to_del.items.len > 0) self.named_locks_cond.broadcast(self.io);
        return released;
    }

    fn releaseAllNamedLocks(self: *MySQLServer, owner_id: u64) void {
        _ = self.releaseAllNamedLocksCount(owner_id);
    }

    fn verifyPassword(self: *MySQLServer, user: []const u8, auth_resp: []const u8, scramble: *const [20]u8) bool {
        if (std.mem.eql(u8, user, self.cfg.username)) {
            if (!self.has_password) return auth_resp.len == 0;
            return verifyNativePassword(&self.password_hash, auth_resp, scramble);
        }
        self.accounts_mu.lockUncancelable(self.io);
        defer self.accounts_mu.unlock(self.io);
        if (self.accounts.get(user)) |hash| {
            return verifyNativePassword(&hash, auth_resp, scramble);
        }
        return false;
    }
};

const ConnState = struct {
    server: *MySQLServer,
    conn: *net_conn.Conn,
    session: *Session,
    seq: u8,
    client_caps: u32,
    compressed: bool,
    resultset_metadata: bool,
    next_stmt_id: u32,
    stmts: std.AutoHashMap(u32, PreparedStmtEntry),
    warnings: std.ArrayList(WarningItem) = .empty,
    net_read_timeout_s: u64 = 30,
    net_write_timeout_s: u64 = 60,
    wait_timeout_s: u64 = 28800,
    interactive_timeout_s: u64 = 28800,

    fn deinit(self: *ConnState) void {
        self.clearStmts();
        self.stmts.deinit();
        for (self.warnings.items) |w| self.server.allocator.free(w.message);
        self.warnings.deinit(self.server.allocator);
    }

    fn clearWarnings(self: *ConnState) void {
        for (self.warnings.items) |w| self.server.allocator.free(w.message);
        self.warnings.clearRetainingCapacity();
    }

    fn handleBinlogDump(self: *ConnState, is_gtid: bool, body: []const u8) !void {
        const alloc = self.server.allocator;
        _ = body;
        var pos: u32 = 4;

        // 1. Send synthetic ROTATE + FORMAT_DESCRIPTION_EVENT
        const rot = try binlog.encodeRotateEvent(alloc, 1, 4, binlog.DEFAULT_BINLOG_FILE);
        defer alloc.free(rot);
        try self.writeBinlogPacket(rot);

        const fde = try binlog.encodeFormatDescriptionEvent(alloc, 1, server_version);
        defer alloc.free(fde);
        pos += @intCast(fde.len);
        try self.writeBinlogPacket(fde);

        // 2. Stream any committed CDC ChangeRecords from LSM (`0x04 || BE64(seq)`)
        const start_k = changelog.makeRecordKey(0);
        const end_k = changelog.makeRecordKey(std.math.maxInt(u64));
        var sit = try self.server.db.lsm.newStreamingIterator(alloc, self.server.db.lsm.currentSequence(), &start_k, &end_k);
        defer sit.deinit();

        while (sit.isValid()) : (try sit.advance()) {
            var rec = changelog.decodeRecord(alloc, sit.value()) catch continue;
            defer rec.deinit(alloc);
            const ts: u32 = @intCast(@max(@divTrunc(rec.time_ns, std.time.ns_per_s), 0));

            if (is_gtid) {
                const gtid = try binlog.encodeGtidLogEvent(alloc, ts, 1, &binlog.DEFAULT_SERVER_UUID, rec.sequence, pos);
                defer alloc.free(gtid);
                pos += @intCast(gtid.len);
                try self.writeBinlogPacket(gtid);
            }

            // Map each row mutation to TABLE_MAP + WRITE/UPDATE/DELETE_ROWS_EVENTv2
            for (rec.mutations.items) |m| {
                if (m.key.len < 11 or m.key[0] != 0x01 or m.key[1] != 0xff) continue;
                const tid = std.mem.readInt(u64, m.key[2..10], .big);

                self.server.db.catalog_mu.lockSharedUncancelable(self.server.io);
                var tbl_copy: ?@import("../sql/catalog.zig").TableInfo = null;
                var tit = self.server.db.catalog.tables.valueIterator();
                while (tit.next()) |t| {
                    if (t.id == tid) {
                        tbl_copy = t.clone(alloc) catch null;
                        break;
                    }
                }
                self.server.db.catalog_mu.unlockShared(self.server.io);
                var tc = tbl_copy orelse continue;
                defer tc.deinit(alloc);

                const tmap = try binlog.encodeTableMapEvent(alloc, ts, 1, self.server.cfg.database, &tc, pos);
                defer alloc.free(tmap);
                pos += @intCast(tmap.len);
                try self.writeBinlogPacket(tmap);

                const before_row = if (m.before_exists and m.before.len > 0)
                    value_mod.decodeRow(alloc, m.before, tc.columns.items.len) catch null
                else
                    null;
                defer if (before_row) |br| value_mod.freeRow(alloc, br);
                const after_row = if (!m.is_delete and m.after.len > 0)
                    value_mod.decodeRow(alloc, m.after, tc.columns.items.len) catch null
                else
                    null;
                defer if (after_row) |ar| value_mod.freeRow(alloc, ar);

                const ev_type: u8 = if (m.is_delete)
                    binlog.EVENT_DELETE_ROWS_V2
                else if (m.before_exists)
                    binlog.EVENT_UPDATE_ROWS_V2
                else
                    binlog.EVENT_WRITE_ROWS_V2;
                const rev = try binlog.encodeRowsEvent(alloc, ts, 1, ev_type, &tc, before_row, after_row, pos);
                defer alloc.free(rev);
                pos += @intCast(rev.len);
                try self.writeBinlogPacket(rev);
            }

            const xid = try binlog.encodeXidEvent(alloc, ts, 1, rec.sequence, pos);
            defer alloc.free(xid);
            pos += @intCast(xid.len);
            try self.writeBinlogPacket(xid);
        }

        try self.sendEofOrOk();
    }

    fn writeBinlogPacket(self: *ConnState, event_bytes: []const u8) !void {
        const pkt = try self.server.allocator.alloc(u8, 1 + event_bytes.len);
        defer self.server.allocator.free(pkt);
        pkt[0] = 0x00;
        @memcpy(pkt[1..], event_bytes);
        try self.writePacket(pkt);
    }

    fn clearStmts(self: *ConnState) void {
        var it = self.stmts.valueIterator();
        while (it.next()) |s| s.deinit(self.server.allocator);
        self.stmts.clearRetainingCapacity();
    }

    fn serverCaps(self: *const ConnState) u32 {
        var caps = CLIENT_LONG_PASSWORD | CLIENT_FOUND_ROWS | CLIENT_LONG_FLAG |
            CLIENT_CONNECT_WITH_DB | CLIENT_COMPRESS | CLIENT_PROTOCOL_41 |
            CLIENT_TRANSACTIONS | CLIENT_SECURE_CONNECTION | CLIENT_MULTI_STATEMENTS |
            CLIENT_MULTI_RESULTS | CLIENT_PLUGIN_AUTH | CLIENT_CONNECT_ATTRS |
            CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA | CLIENT_SESSION_TRACK |
            CLIENT_DEPRECATE_EOF | CLIENT_OPTIONAL_RESULTSET_METADATA;
        if (self.server.cfg.tls_ctx != null) caps |= CLIENT_SSL;
        return caps;
    }

    fn statusFlags(self: *const ConnState) u16 {
        var st: u16 = 0;
        if (self.session.in_tx) st |= SERVER_STATUS_IN_TRANS;
        if (self.session.autocommit) st |= SERVER_STATUS_AUTOCOMMIT;
        return st;
    }

    fn writePacket(self: *ConnState, payload: []const u8) !void {
        const max_frame: usize = 0xffffff;
        var off: usize = 0;
        while (true) {
            const chunk = @min(payload.len - off, max_frame);
            var hdr: [4]u8 = undefined;
            hdr[0] = @truncate(chunk);
            hdr[1] = @truncate(chunk >> 8);
            hdr[2] = @truncate(chunk >> 16);
            hdr[3] = self.seq;
            self.seq +%= 1;

            if (self.compressed) {
                var raw_pkt = try self.server.allocator.alloc(u8, 4 + chunk);
                defer self.server.allocator.free(raw_pkt);
                @memcpy(raw_pkt[0..4], &hdr);
                @memcpy(raw_pkt[4..], payload[off .. off + chunk]);
                try self.writeCompressedFrame(raw_pkt);
            } else {
                try self.conn.writeBuffered(&hdr);
                if (chunk > 0) try self.conn.writeBuffered(payload[off .. off + chunk]);
            }
            off += chunk;
            if (chunk < max_frame) break;
        }
    }

    fn writeCompressedFrame(self: *ConnState, raw: []const u8) !void {
        var chdr: [7]u8 = undefined;
        if (raw.len >= 50) {
            const z = try compression.compressZlib(self.server.allocator, raw);
            defer self.server.allocator.free(z);
            if (z.len < raw.len) {
                chdr[0] = @truncate(z.len);
                chdr[1] = @truncate(z.len >> 8);
                chdr[2] = @truncate(z.len >> 16);
                chdr[3] = 0;
                chdr[4] = @truncate(raw.len);
                chdr[5] = @truncate(raw.len >> 8);
                chdr[6] = @truncate(raw.len >> 16);
                try self.conn.writeAll(&chdr);
                try self.conn.writeAll(z);
                return;
            }
        }
        chdr[0] = @truncate(raw.len);
        chdr[1] = @truncate(raw.len >> 8);
        chdr[2] = @truncate(raw.len >> 16);
        chdr[3] = 0;
        chdr[4] = 0;
        chdr[5] = 0;
        chdr[6] = 0;
        try self.conn.writeAll(&chdr);
        try self.conn.writeAll(raw);
    }

    fn readPacket(self: *ConnState) ![]u8 {
        if (self.compressed) {
            var chdr: [7]u8 = undefined;
            try self.conn.readExact(&chdr);
            const clen: usize = @as(usize, chdr[0]) | (@as(usize, chdr[1]) << 8) | (@as(usize, chdr[2]) << 16);
            const ulen: usize = @as(usize, chdr[4]) | (@as(usize, chdr[5]) << 8) | (@as(usize, chdr[6]) << 16);
            if (clen > self.server.cfg.max_packet_bytes) return error.PacketTooLarge;
            const cbuf = try self.server.allocator.alloc(u8, clen);
            defer self.server.allocator.free(cbuf);
            try self.conn.readExact(cbuf);
            const raw = if (ulen > 0) try compression.decompressZlib(self.server.allocator, cbuf) else try self.server.allocator.dupe(u8, cbuf);
            defer self.server.allocator.free(raw);
            if (raw.len < 4) return error.CorruptPacket;
            self.seq = raw[3] +% 1;
            return try self.server.allocator.dupe(u8, raw[4..]);
        }

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.server.allocator);
        while (true) {
            var hdr: [4]u8 = undefined;
            try self.conn.readExact(&hdr);
            const flen: usize = @as(usize, hdr[0]) | (@as(usize, hdr[1]) << 8) | (@as(usize, hdr[2]) << 16);
            self.seq = hdr[3] +% 1;
            if (out.items.len + flen > self.server.cfg.max_packet_bytes) return error.PacketTooLarge;
            const old_len = out.items.len;
            try out.resize(self.server.allocator, old_len + flen);
            if (flen > 0) try self.conn.readExact(out.items[old_len..]);
            if (flen < 0xffffff) break;
        }
        return try out.toOwnedSlice(self.server.allocator);
    }

    fn sendHandshake(self: *ConnState, scramble: *const [20]u8) !void {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(self.server.allocator);
        const alloc = self.server.allocator;

        const caps = self.serverCaps();
        try buf.append(alloc, 10); // protocol v10
        try buf.appendSlice(alloc, server_version);
        try buf.append(alloc, 0);
        var cid_b: [4]u8 = undefined;
        std.mem.writeInt(u32, &cid_b, @truncate(self.session.session_id), .little);
        try buf.appendSlice(alloc, &cid_b);
        try buf.appendSlice(alloc, scramble[0..8]);
        try buf.append(alloc, 0); // filler
        var cap_lo: [2]u8 = undefined;
        std.mem.writeInt(u16, &cap_lo, @truncate(caps), .little);
        try buf.appendSlice(alloc, &cap_lo);
        try buf.append(alloc, 45); // utf8mb4_general_ci
        var st_b: [2]u8 = undefined;
        std.mem.writeInt(u16, &st_b, self.statusFlags(), .little);
        try buf.appendSlice(alloc, &st_b);
        var cap_hi: [2]u8 = undefined;
        std.mem.writeInt(u16, &cap_hi, @truncate(caps >> 16), .little);
        try buf.appendSlice(alloc, &cap_hi);
        try buf.append(alloc, 21); // auth plugin data len (20 + NUL)
        try buf.appendNTimes(alloc, 0, 10); // reserved
        try buf.appendSlice(alloc, scramble[8..20]);
        try buf.append(alloc, 0);
        try buf.appendSlice(alloc, "mysql_native_password");
        try buf.append(alloc, 0);

        try self.writePacket(buf.items);
    }

    fn readAuthHandshake(self: *ConnState, scramble: *const [20]u8) !bool {
        var pkt = try self.readPacket();
        defer self.server.allocator.free(pkt);
        if (pkt.len < 32) {
            try self.sendErr(1043, "08S01", "Bad handshake");
            return false;
        }
        var caps = std.mem.readInt(u32, pkt[0..4], .little);

        // Handle 32-byte SSLRequest upgrade
        if ((caps & CLIENT_SSL) != 0 and pkt.len == 32) {
            const tls_ctx = self.server.cfg.tls_ctx orelse {
                try self.sendErr(3159, "HY000", "TLS not configured");
                return false;
            };
            try self.conn.upgradeServerTls(tls_ctx);
            self.server.allocator.free(pkt);
            pkt = try self.readPacket();
            if (pkt.len < 32) {
                try self.sendErr(1043, "08S01", "Bad handshake after TLS");
                return false;
            }
            caps = std.mem.readInt(u32, pkt[0..4], .little);
        } else if (self.server.cfg.require_tls and !self.conn.isTls()) {
            try self.sendErr(3159, "HY000", "Connections using insecure transport are prohibited");
            return false;
        }

        self.client_caps = caps;
        var pos: usize = 32;
        const user_end = std.mem.indexOfScalarPos(u8, pkt, pos, 0) orelse return false;
        const user = pkt[pos..user_end];
        pos = user_end + 1;

        var auth_resp: []const u8 = "";
        if (pos < pkt.len) {
            if ((caps & CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA) != 0) {
                const l = readLenEncInt(pkt[pos..]);
                pos += l.bytes;
                const alen: usize = @intCast(l.val);
                if (pos + alen <= pkt.len) {
                    auth_resp = pkt[pos .. pos + alen];
                    pos += alen;
                }
            } else if ((caps & CLIENT_SECURE_CONNECTION) != 0) {
                const alen = pkt[pos];
                pos += 1;
                if (pos + alen <= pkt.len) {
                    auth_resp = pkt[pos .. pos + alen];
                    pos += alen;
                }
            }
        }

        var db_name: []const u8 = self.server.cfg.database;
        if ((caps & CLIENT_CONNECT_WITH_DB) != 0 and pos < pkt.len) {
            const db_end = std.mem.indexOfScalarPos(u8, pkt, pos, 0) orelse pkt.len;
            if (db_end > pos) db_name = pkt[pos..db_end];
        }

        if (!self.server.verifyPassword(user, auth_resp, scramble)) {
            try self.sendErr(1045, "28000", "Access denied for user");
            return false;
        }
        try self.session.setIdentity(user, db_name);
        try self.sendOk(0, 0, null);
        if ((caps & CLIENT_COMPRESS) != 0) {
            self.compressed = true;
        }
        return true;
    }

    fn sendOk(self: *ConnState, affected: u64, last_id: u64, commit_pos: ?[]const u8) !void {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(self.server.allocator);
        const alloc = self.server.allocator;

        try buf.append(alloc, 0x00);
        try appendLenEncInt(&buf, alloc, affected);
        try appendLenEncInt(&buf, alloc, last_id);
        var st = self.statusFlags();
        if (commit_pos != null and (self.client_caps & CLIENT_SESSION_TRACK) != 0) {
            st |= SERVER_SESSION_STATE_CHANGED;
        }
        var st_b: [2]u8 = undefined;
        std.mem.writeInt(u16, &st_b, st, .little);
        try buf.appendSlice(alloc, &st_b);
        try buf.appendSlice(alloc, &[_]u8{ 0, 0 }); // warnings
        if (commit_pos) |cp| {
            const info = try std.fmt.allocPrint(alloc, "slopdb_commit_position={s}", .{cp});
            defer alloc.free(info);
            try appendLenEncStr(&buf, alloc, info);
        }
        try self.writePacket(buf.items);
    }

    fn sendEofOrOk(self: *ConnState) !void {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(self.server.allocator);
        const alloc = self.server.allocator;

        try buf.append(alloc, 0xfe);
        if ((self.client_caps & CLIENT_DEPRECATE_EOF) != 0) {
            try buf.append(alloc, 0); // affected
            try buf.append(alloc, 0); // last_id
            var st_b: [2]u8 = undefined;
            std.mem.writeInt(u16, &st_b, self.statusFlags(), .little);
            try buf.appendSlice(alloc, &st_b);
            try buf.appendSlice(alloc, &[_]u8{ 0, 0 }); // warnings
        } else {
            try buf.appendSlice(alloc, &[_]u8{ 0, 0 }); // warnings
            var st_b: [2]u8 = undefined;
            std.mem.writeInt(u16, &st_b, self.statusFlags(), .little);
            try buf.appendSlice(alloc, &st_b);
        }
        try self.writePacket(buf.items);
    }

    fn sendErr(self: *ConnState, code: u16, sqlstate: *const [5]u8, msg: []const u8) !void {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(self.server.allocator);
        const alloc = self.server.allocator;

        try buf.append(alloc, 0xff);
        var cb: [2]u8 = undefined;
        std.mem.writeInt(u16, &cb, code, .little);
        try buf.appendSlice(alloc, &cb);
        try buf.append(alloc, '#');
        try buf.appendSlice(alloc, sqlstate);
        try buf.appendSlice(alloc, msg);
        try self.writePacket(buf.items);
    }

    fn handleQuery(self: *ConnState, sql_text: []const u8) !void {
        var stmts = tokenizer.splitStatements(self.server.allocator, sql_text, true) catch {
            try self.sendErr(1064, "42000", "SQL syntax error");
            return;
        };
        defer stmts.deinit(self.server.allocator);
        if (stmts.items.len == 0) {
            try self.sendOk(0, 0, null);
            return;
        }
        if (stmts.items.len > 1 and (self.client_caps & CLIENT_MULTI_STATEMENTS) == 0) {
            try self.sendErr(1064, "42000", "Multiple statements disabled");
            return;
        }

        for (stmts.items) |single_sql| {
            // Handle MySQL control, admin, LOCAL INFILE, SHOW WARNINGS, SHOW MASTER STATUS, @@vars
            if (try self.tryHandleMySQLControl(single_sql)) continue;

            // Enforce account privileges
            if (!self.server.checkPrivilege(self.session.user_name, single_sql)) {
                try self.sendErr(1142, "42000", "command denied to user");
                return;
            }

            self.clearWarnings();
            var cursor = self.session.openCursor(single_sql, &.{}) catch |err| {
                const mapped = mapErrorToMySQL(err);
                try self.sendErr(mapped.code, mapped.state, @errorName(err));
                return;
            };
            defer cursor.deinit();

            if (cursor.columns().len > 0) {
                try self.sendTextCursorResultSet(&cursor);
            } else {
                try self.sendOk(@intCast(@max(cursor.affectedRows(), 0)), @intCast(@max(cursor.lastInsertId(), 0)), cursor.commitPosition());
            }
        }
    }

    fn tryHandleMySQLControl(self: *ConnState, sql_text: []const u8) !bool {
        const alloc = self.server.allocator;
        const trimmed = std.mem.trim(u8, sql_text, " \t\r\n;");

        // SHOW WARNINGS / SHOW ERRORS
        if (std.ascii.eqlIgnoreCase(trimmed, "SHOW WARNINGS") or std.ascii.eqlIgnoreCase(trimmed, "SHOW ERRORS")) {
            var res = result_mod.ExecResult.init(alloc);
            defer res.deinit();
            try res.addColumn("Level", .{});
            try res.addColumn("Code", .{ .col_type = .integer });
            try res.addColumn("Message", .{});
            for (self.warnings.items) |w| {
                const row = try alloc.alloc(Value, 3);
                row[0] = .{ .text = try alloc.dupe(u8, w.level) };
                row[1] = .{ .integer = w.code };
                row[2] = .{ .text = try alloc.dupe(u8, w.message) };
                try res.addRow(row);
            }
            try self.sendTextResultSet(&res);
            return true;
        }

        // SHOW MASTER STATUS / SHOW BINARY LOG STATUS
        if (std.ascii.eqlIgnoreCase(trimmed, "SHOW MASTER STATUS") or std.ascii.eqlIgnoreCase(trimmed, "SHOW BINARY LOG STATUS")) {
            var res = result_mod.ExecResult.init(alloc);
            defer res.deinit();
            try res.addColumn("File", .{});
            try res.addColumn("Position", .{ .col_type = .integer });
            try res.addColumn("Binlog_Do_DB", .{});
            try res.addColumn("Binlog_Ignore_DB", .{});
            try res.addColumn("Executed_Gtid_Set", .{});
            const uuid = binlog.formatServerUuid(&binlog.DEFAULT_SERVER_UUID);
            const gtid_set = if (self.server.db.lsm.change_seq > 0)
                try std.fmt.allocPrint(alloc, "{s}:1-{d}", .{ uuid, self.server.db.lsm.change_seq })
            else
                try alloc.dupe(u8, "");
            const row = try alloc.alloc(Value, 5);
            row[0] = .{ .text = try alloc.dupe(u8, binlog.DEFAULT_BINLOG_FILE) };
            row[1] = .{ .integer = @intCast(4 + self.server.db.lsm.change_seq * 64) };
            row[2] = .{ .text = try alloc.dupe(u8, "") };
            row[3] = .{ .text = try alloc.dupe(u8, "") };
            row[4] = .{ .text = gtid_set };
            try res.addRow(row);
            try self.sendTextResultSet(&res);
            return true;
        }

        // CREATE USER / DROP USER / GRANT / REVOKE
        if (std.ascii.startsWithIgnoreCase(trimmed, "CREATE USER ")) {
            try self.handleCreateUser(trimmed);
            return true;
        }
        if (std.ascii.startsWithIgnoreCase(trimmed, "DROP USER ")) {
            try self.handleDropUser(trimmed);
            return true;
        }
        if (std.ascii.startsWithIgnoreCase(trimmed, "GRANT ") or std.ascii.startsWithIgnoreCase(trimmed, "REVOKE ")) {
            try self.handleGrantRevoke(trimmed);
            return true;
        }

        // LOAD DATA LOCAL INFILE 'file' INTO TABLE tbl ...
        if (std.ascii.startsWithIgnoreCase(trimmed, "LOAD DATA LOCAL INFILE ")) {
            try self.handleLoadDataLocalInfile(trimmed);
            return true;
        }

        // SELECT @@<sysvar>
        if (std.ascii.startsWithIgnoreCase(trimmed, "SELECT @@")) {
            if (try self.tryHandleSelectSysVar(trimmed)) return true;
        }

        // MySQL Advisory Named Locks: SELECT GET_LOCK / RELEASE_LOCK / RELEASE_ALL_LOCKS / IS_FREE_LOCK / IS_USED_LOCK
        if (std.ascii.startsWithIgnoreCase(trimmed, "SELECT ")) {
            if (try self.tryHandleNamedLockQuery(trimmed)) return true;
        }

        if (std.ascii.startsWithIgnoreCase(trimmed, "SET ")) {
            const rest = std.mem.trim(u8, trimmed[4..], " \t");
            if (containsIgnoreCase(rest, "net_read_timeout") or containsIgnoreCase(rest, "net_write_timeout") or containsIgnoreCase(rest, "wait_timeout") or containsIgnoreCase(rest, "interactive_timeout")) {
                if (std.mem.indexOfScalar(u8, rest, '=')) |eq| {
                    const vstr = std.mem.trim(u8, rest[eq + 1 ..], " \t'\"");
                    const secs = std.fmt.parseInt(u64, vstr, 10) catch 30;
                    if (containsIgnoreCase(rest, "net_read_timeout")) {
                        self.net_read_timeout_s = secs;
                        self.conn.setReadTimeoutMs(secs * 1000);
                    } else if (containsIgnoreCase(rest, "net_write_timeout")) {
                        self.net_write_timeout_s = secs;
                        self.conn.setWriteTimeoutMs(secs * 1000);
                    } else if (containsIgnoreCase(rest, "wait_timeout")) {
                        self.wait_timeout_s = secs;
                        self.conn.setReadTimeoutMs(secs * 1000);
                    } else if (containsIgnoreCase(rest, "interactive_timeout")) {
                        self.interactive_timeout_s = secs;
                    }
                }
                try self.sendOk(0, 0, null);
                return true;
            }
            if (containsIgnoreCase(rest, "autocommit")) {
                const eq = std.mem.indexOfScalar(u8, rest, '=') orelse return false;
                const val = std.mem.trim(u8, rest[eq + 1 ..], " \t'\"");
                const on = std.mem.eql(u8, val, "1") or std.ascii.eqlIgnoreCase(val, "ON") or std.ascii.eqlIgnoreCase(val, "TRUE");
                if (on and self.session.in_tx) {
                    try self.session.commit(.default);
                }
                self.session.autocommit = on;
                try self.sendOk(0, 0, null);
                return true;
            }
            if (containsIgnoreCase(rest, "resultset_metadata")) {
                if ((self.client_caps & CLIENT_OPTIONAL_RESULTSET_METADATA) == 0) {
                    try self.sendErr(1231, "42000", "CLIENT_OPTIONAL_RESULTSET_METADATA not negotiated");
                    return true;
                }
                const eq = std.mem.indexOfScalar(u8, rest, '=') orelse return false;
                const val = std.mem.trim(u8, rest[eq + 1 ..], " \t'\"");
                self.resultset_metadata = !std.ascii.eqlIgnoreCase(val, "NONE");
                try self.sendOk(0, 0, null);
                return true;
            }
            if (containsIgnoreCase(rest, "sql_mode") or containsIgnoreCase(rest, "NAMES") or containsIgnoreCase(rest, "character_set") or containsIgnoreCase(rest, "time_zone") or containsIgnoreCase(rest, "wait_timeout")) {
                try self.sendOk(0, 0, null);
                return true;
            }
        }
        return false;
    }

    fn handleCreateUser(self: *ConnState, trimmed: []const u8) !void {
        if (!std.mem.eql(u8, self.session.user_name, self.server.cfg.username)) {
            try self.sendErr(1227, "42000", "Access denied; need CREATE USER privilege");
            return;
        }
        const q1 = std.mem.indexOfScalar(u8, trimmed, '\'') orelse {
            try self.sendErr(1064, "42000", "Expected username literal");
            return;
        };
        const q2 = std.mem.indexOfScalarPos(u8, trimmed, q1 + 1, '\'') orelse {
            try self.sendErr(1064, "42000", "Unterminated username");
            return;
        };
        const uname = trimmed[q1 + 1 .. q2];
        var pw: []const u8 = "";
        if (indexOfIgnoreCase(trimmed[q2 + 1 ..], "BY '")) |bi| {
            const pstart = q2 + 1 + bi + 4;
            if (std.mem.indexOfScalarPos(u8, trimmed, pstart, '\'')) |pend| {
                pw = trimmed[pstart..pend];
            }
        }
        const hash: [20]u8 = if (pw.len > 0) doubleSha1(pw) else @splat(0);
        self.server.accounts_mu.lockUncancelable(self.server.io);
        defer self.server.accounts_mu.unlock(self.server.io);
        if (self.server.accounts.fetchRemove(uname)) |old| self.server.allocator.free(old.key);
        try self.server.accounts.put(try self.server.allocator.dupe(u8, uname), hash);
        try self.sendOk(0, 0, null);
    }

    fn handleDropUser(self: *ConnState, trimmed: []const u8) !void {
        if (!std.mem.eql(u8, self.session.user_name, self.server.cfg.username)) {
            try self.sendErr(1227, "42000", "Access denied");
            return;
        }
        const q1 = std.mem.indexOfScalar(u8, trimmed, '\'') orelse {
            try self.sendErr(1064, "42000", "Expected username literal");
            return;
        };
        const q2 = std.mem.indexOfScalarPos(u8, trimmed, q1 + 1, '\'') orelse return;
        const uname = trimmed[q1 + 1 .. q2];
        self.server.accounts_mu.lockUncancelable(self.server.io);
        defer self.server.accounts_mu.unlock(self.server.io);
        if (self.server.accounts.fetchRemove(uname)) |old| self.server.allocator.free(old.key);
        try self.sendOk(0, 0, null);
    }

    fn handleGrantRevoke(self: *ConnState, trimmed: []const u8) !void {
        if (!std.mem.eql(u8, self.session.user_name, self.server.cfg.username)) {
            try self.sendErr(1227, "42000", "Access denied");
            return;
        }
        const is_grant = std.ascii.startsWithIgnoreCase(trimmed, "GRANT ");
        const kw = if (is_grant) " TO " else " FROM ";
        const kw_pos = indexOfIgnoreCase(trimmed, kw) orelse {
            try self.sendErr(1064, "42000", "Malformed GRANT/REVOKE");
            return;
        };
        const user_part = trimmed[kw_pos + kw.len ..];
        const q1 = std.mem.indexOfScalar(u8, user_part, '\'') orelse {
            try self.sendErr(1064, "42000", "Expected quoted user");
            return;
        };
        const q2 = std.mem.indexOfScalarPos(u8, user_part, q1 + 1, '\'') orelse return;
        const uname = user_part[q1 + 1 .. q2];
        const priv_part = trimmed[0..kw_pos];

        self.server.accounts_mu.lockUncancelable(self.server.io);
        defer self.server.accounts_mu.unlock(self.server.io);
        const gkey = try std.fmt.allocPrint(self.server.allocator, "{s}@*.*", .{uname});
        const gop = try self.server.privileges.getOrPut(gkey);
        if (gop.found_existing) {
            self.server.allocator.free(gkey);
        } else {
            gop.value_ptr.* = .{};
        }
        const m = gop.value_ptr;
        if (containsIgnoreCase(priv_part, "ALL")) {
            m.* = if (is_grant) PrivilegeMask.all else .{};
        } else {
            if (containsIgnoreCase(priv_part, "SELECT")) m.select = is_grant;
            if (containsIgnoreCase(priv_part, "INSERT")) m.insert = is_grant;
            if (containsIgnoreCase(priv_part, "UPDATE")) m.update = is_grant;
            if (containsIgnoreCase(priv_part, "DELETE")) m.delete = is_grant;
            if (containsIgnoreCase(priv_part, "CREATE")) m.create = is_grant;
            if (containsIgnoreCase(priv_part, "DROP")) m.drop = is_grant;
            if (containsIgnoreCase(priv_part, "ALTER")) m.alter = is_grant;
        }
        try self.sendOk(0, 0, null);
    }

    fn handleLoadDataLocalInfile(self: *ConnState, trimmed: []const u8) !void {
        const alloc = self.server.allocator;
        const q1 = std.mem.indexOfScalar(u8, trimmed, '\'') orelse {
            try self.sendErr(1064, "42000", "Missing filename");
            return;
        };
        const q2 = std.mem.indexOfScalarPos(u8, trimmed, q1 + 1, '\'') orelse {
            try self.sendErr(1064, "42000", "Unterminated filename");
            return;
        };
        const filename = trimmed[q1 + 1 .. q2];
        const into_pos = indexOfIgnoreCase(trimmed[q2 + 1 ..], "INTO TABLE ") orelse {
            try self.sendErr(1064, "42000", "Missing INTO TABLE");
            return;
        };
        const after_into = std.mem.trim(u8, trimmed[q2 + 1 + into_pos + 11 ..], " \t");
        const tbl_end = std.mem.indexOfAny(u8, after_into, " \t\r\n") orelse after_into.len;
        const tbl_name = std.mem.trim(u8, after_into[0..tbl_end], "`\"");

        var delim: u8 = '\t';
        if (indexOfIgnoreCase(after_into, "FIELDS TERMINATED BY '")) |dp| {
            const cpos = dp + 22;
            if (cpos < after_into.len) delim = after_into[cpos];
        }

        // Send LOCAL_INFILE_Request (0xfb || filename)
        const req = try alloc.alloc(u8, 1 + filename.len);
        defer alloc.free(req);
        req[0] = 0xfb;
        @memcpy(req[1..], filename);
        try self.writePacket(req);

        // Read client file chunks until empty packet
        var file_data: std.ArrayList(u8) = .empty;
        defer file_data.deinit(alloc);
        while (true) {
            const chunk = try self.readPacket();
            defer alloc.free(chunk);
            if (chunk.len == 0) break;
            try file_data.appendSlice(alloc, chunk);
        }

        // Parse and insert rows atomically
        const started_tx = !self.session.in_tx;
        if (started_tx) try self.session.begin(.{});
        errdefer if (started_tx and self.session.in_tx) self.session.rollback();

        var inserted: u64 = 0;
        var lines = std.mem.splitScalar(u8, file_data.items, '\n');
        while (lines.next()) |raw_line| {
            const line = std.mem.trimEnd(u8, raw_line, "\r");
            if (line.len == 0) continue;
            var fields: std.ArrayList([]const u8) = .empty;
            defer fields.deinit(alloc);
            var fit = std.mem.splitScalar(u8, line, delim);
            while (fit.next()) |f| try fields.append(alloc, f);

            var sql_buf: std.ArrayList(u8) = .empty;
            defer sql_buf.deinit(alloc);
            try sql_buf.appendSlice(alloc, "INSERT INTO \"");
            try sql_buf.appendSlice(alloc, tbl_name);
            try sql_buf.appendSlice(alloc, "\" VALUES (");
            const params = try alloc.alloc(Value, fields.items.len);
            defer value_mod.freeRow(alloc, params);
            for (fields.items, 0..) |f, i| {
                if (i > 0) try sql_buf.append(alloc, ',');
                try sql_buf.append(alloc, '?');
                params[i] = if (std.mem.eql(u8, f, "\\N")) .null_val else .{ .text = try alloc.dupe(u8, f) };
            }
            try sql_buf.append(alloc, ')');
            var r = try self.session.exec(sql_buf.items, params);
            r.deinit();
            inserted += 1;
        }
        if (started_tx) try self.session.commit(.default);
        try self.sendOk(inserted, 0, null);
    }

    fn tryHandleSelectSysVar(self: *ConnState, trimmed: []const u8) !bool {
        const alloc = self.server.allocator;
        // Single-variable `SELECT @@[global.|session.]<var>`
        if (std.mem.indexOfScalar(u8, trimmed, ',') != null) return false;
        const raw_var = std.mem.trim(u8, trimmed[9..], " \t;");
        const vname = if (std.ascii.startsWithIgnoreCase(raw_var, "global."))
            raw_var[7..]
        else if (std.ascii.startsWithIgnoreCase(raw_var, "session."))
            raw_var[8..]
        else
            raw_var;

        const val: ?Value = if (std.ascii.eqlIgnoreCase(vname, "version"))
            .{ .text = try alloc.dupe(u8, server_version) }
        else if (std.ascii.eqlIgnoreCase(vname, "version_comment"))
            .{ .text = try alloc.dupe(u8, "zlopdb Zig Edition") }
        else if (std.ascii.eqlIgnoreCase(vname, "autocommit"))
            .{ .integer = if (self.session.autocommit) 1 else 0 }
        else if (std.ascii.eqlIgnoreCase(vname, "max_allowed_packet"))
            .{ .integer = @intCast(self.server.cfg.max_packet_bytes) }
        else if (std.ascii.eqlIgnoreCase(vname, "sql_mode"))
            .{ .text = try alloc.dupe(u8, "STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION") }
        else if (std.ascii.eqlIgnoreCase(vname, "transaction_isolation") or std.ascii.eqlIgnoreCase(vname, "tx_isolation"))
            .{ .text = try alloc.dupe(u8, if (self.session.isolation == .repeatable_read) "REPEATABLE-READ" else "READ-COMMITTED") }
        else if (std.ascii.eqlIgnoreCase(vname, "binlog_format"))
            .{ .text = try alloc.dupe(u8, "ROW") }
        else if (std.ascii.eqlIgnoreCase(vname, "gtid_mode"))
            .{ .text = try alloc.dupe(u8, "ON") }
        else if (std.ascii.eqlIgnoreCase(vname, "server_uuid")) blk: {
            const u = binlog.formatServerUuid(&binlog.DEFAULT_SERVER_UUID);
            break :blk .{ .text = try alloc.dupe(u8, &u) };
        } else if (std.ascii.eqlIgnoreCase(vname, "warning_count"))
            .{ .integer = @intCast(self.warnings.items.len) }
        else if (std.ascii.eqlIgnoreCase(vname, "net_read_timeout"))
            .{ .integer = @intCast(self.net_read_timeout_s) }
        else if (std.ascii.eqlIgnoreCase(vname, "net_write_timeout"))
            .{ .integer = @intCast(self.net_write_timeout_s) }
        else if (std.ascii.eqlIgnoreCase(vname, "wait_timeout"))
            .{ .integer = @intCast(self.wait_timeout_s) }
        else if (std.ascii.eqlIgnoreCase(vname, "interactive_timeout"))
            .{ .integer = @intCast(self.interactive_timeout_s) }
        else if (std.ascii.eqlIgnoreCase(vname, "lower_case_table_names"))
            .{ .integer = 1 }
        else if (std.ascii.startsWithIgnoreCase(vname, "character_set_"))
            .{ .text = try alloc.dupe(u8, "utf8mb4") }
        else if (std.ascii.startsWithIgnoreCase(vname, "collation_"))
            .{ .text = try alloc.dupe(u8, "utf8mb4_general_ci") }
        else
            null;

        if (val) |v| {
            var res = result_mod.ExecResult.init(alloc);
            defer res.deinit();
            try res.addColumn(trimmed[7..], .{});
            const row = try alloc.alloc(Value, 1);
            row[0] = v;
            try res.addRow(row);
            try self.sendTextResultSet(&res);
            return true;
        }
        return false;
    }

    fn tryHandleNamedLockQuery(self: *ConnState, trimmed: []const u8) !bool {
        const alloc = self.server.allocator;
        const expr = std.mem.trim(u8, trimmed[7..], " \t;");
        const lp = std.mem.indexOfScalar(u8, expr, '(') orelse return false;
        const rp = std.mem.lastIndexOfScalar(u8, expr, ')') orelse return false;
        if (rp <= lp) return false;
        const fname = std.mem.trim(u8, expr[0..lp], " \t");
        const args_str = std.mem.trim(u8, expr[lp + 1 .. rp], " \t");

        var out_val: Value = .null_val;
        if (std.ascii.eqlIgnoreCase(fname, "RELEASE_ALL_LOCKS")) {
            out_val = .{ .integer = self.server.releaseAllNamedLocksCount(self.session.session_id) };
        } else if (std.ascii.eqlIgnoreCase(fname, "GET_LOCK")) {
            const comma = std.mem.lastIndexOfScalar(u8, args_str, ',') orelse return false;
            const lname = std.mem.trim(u8, args_str[0..comma], " \t'\"");
            const t_str = std.mem.trim(u8, args_str[comma + 1 ..], " \t");
            const secs = std.fmt.parseFloat(f64, t_str) catch 0.0;
            const tms: u64 = if (secs <= 0) 0 else @intFromFloat(@round(secs * 1000.0));
            const got = self.server.acquireNamedLock(self.session.session_id, lname, tms) catch {
                try self.sendErr(3057, "42000", "Incorrect user-level lock name");
                return true;
            };
            out_val = .{ .integer = got };
        } else if (std.ascii.eqlIgnoreCase(fname, "RELEASE_LOCK")) {
            const lname = std.mem.trim(u8, args_str, " \t'\"");
            if (self.server.releaseNamedLock(self.session.session_id, lname)) |r| out_val = .{ .integer = r };
        } else if (std.ascii.eqlIgnoreCase(fname, "IS_FREE_LOCK")) {
            const lname = std.mem.trim(u8, args_str, " \t'\"");
            out_val = .{ .integer = self.server.isFreeLock(lname) };
        } else if (std.ascii.eqlIgnoreCase(fname, "IS_USED_LOCK")) {
            const lname = std.mem.trim(u8, args_str, " \t'\"");
            if (self.server.isUsedLock(lname)) |owner| out_val = .{ .integer = owner };
        } else {
            return false;
        }

        var res = result_mod.ExecResult.init(alloc);
        defer res.deinit();
        try res.addColumn(expr, .{ .col_type = .integer });
        const row = try alloc.alloc(Value, 1);
        row[0] = out_val;
        try res.addRow(row);
        try self.sendTextResultSet(&res);
        return true;
    }

    fn sendColumnDefsForResult(self: *ConnState, res: *const result_mod.ExecResult) !void {
        const alloc = self.server.allocator;
        for (res.columns.items, 0..) |c, i| {
            var buf: std.ArrayList(u8) = .empty;
            defer buf.deinit(alloc);
            try appendLenEncStr(&buf, alloc, "def");
            try appendLenEncStr(&buf, alloc, self.session.database_name);
            try appendLenEncStr(&buf, alloc, c.table_name);
            try appendLenEncStr(&buf, alloc, c.table_name);
            try appendLenEncStr(&buf, alloc, c.name);
            try appendLenEncStr(&buf, alloc, c.name);
            try buf.append(alloc, 0x0c); // length of fixed fields
            try buf.appendSlice(alloc, &[_]u8{ 45, 0 }); // utf8mb4
            var col_len: [4]u8 = undefined;
            std.mem.writeInt(u32, &col_len, 255, .little);
            try buf.appendSlice(alloc, &col_len);
            const eff = effectiveColumnType(res, i);
            try buf.append(alloc, eff.ftype);
            var flags: u16 = 0;
            if (eff.is_unsigned) flags |= 0x0020;
            var fb: [2]u8 = undefined;
            std.mem.writeInt(u16, &fb, flags, .little);
            try buf.appendSlice(alloc, &fb);
            try buf.append(alloc, 0); // decimals
            try buf.appendSlice(alloc, &[_]u8{ 0, 0 }); // filler
            try self.writePacket(buf.items);
        }
    }

    fn sendColumnDefs(self: *ConnState, cols: []const result_mod.ResultColumn) !void {
        const alloc = self.server.allocator;
        for (cols) |c| {
            var buf: std.ArrayList(u8) = .empty;
            defer buf.deinit(alloc);
            try appendLenEncStr(&buf, alloc, "def");
            try appendLenEncStr(&buf, alloc, self.session.database_name);
            try appendLenEncStr(&buf, alloc, c.table_name);
            try appendLenEncStr(&buf, alloc, c.table_name);
            try appendLenEncStr(&buf, alloc, c.name);
            try appendLenEncStr(&buf, alloc, c.name);
            try buf.append(alloc, 0x0c); // length of fixed fields
            try buf.appendSlice(alloc, &[_]u8{ 45, 0 }); // utf8mb4
            var col_len: [4]u8 = undefined;
            std.mem.writeInt(u32, &col_len, 255, .little);
            try buf.appendSlice(alloc, &col_len);
            try buf.append(alloc, columnTypeToMySQL(c.type_spec));
            var flags: u16 = 0;
            if (c.type_spec.is_unsigned) flags |= 0x0020;
            var fb: [2]u8 = undefined;
            std.mem.writeInt(u16, &fb, flags, .little);
            try buf.appendSlice(alloc, &fb);
            try buf.append(alloc, 0); // decimals
            try buf.appendSlice(alloc, &[_]u8{ 0, 0 }); // filler
            try self.writePacket(buf.items);
        }
    }

    fn sendTextCursorResultSet(self: *ConnState, cursor: *db_mod.RowCursor) !void {
        const alloc = self.server.allocator;
        const cols = cursor.columns();
        var hdr: std.ArrayList(u8) = .empty;
        defer hdr.deinit(alloc);
        if ((self.client_caps & CLIENT_OPTIONAL_RESULTSET_METADATA) != 0) {
            try hdr.append(alloc, if (self.resultset_metadata) 1 else 0);
        }
        try appendLenEncInt(&hdr, alloc, cols.len);
        try self.writePacket(hdr.items);

        if (self.resultset_metadata) {
            try self.sendColumnDefs(cols);
            if ((self.client_caps & CLIENT_DEPRECATE_EOF) == 0) {
                try self.sendEofOrOk();
            }
        }

        while (try cursor.next()) |nr| {
            defer if (nr.owned) value_mod.freeRow(alloc, @constCast(nr.values));
            var rbuf: std.ArrayList(u8) = .empty;
            defer rbuf.deinit(alloc);
            for (nr.values) |v| {
                if (v.isNull()) {
                    try rbuf.append(alloc, 0xfb);
                } else {
                    const s = switch (v) {
                        .blob => |b| try alloc.dupe(u8, b),
                        else => try v.toStringAlloc(alloc),
                    };
                    defer alloc.free(s);
                    try appendLenEncStr(&rbuf, alloc, s);
                }
            }
            try self.writePacket(rbuf.items);
        }
        try self.sendEofOrOk();
    }

    fn sendTextResultSet(self: *ConnState, res: *const result_mod.ExecResult) !void {
        const alloc = self.server.allocator;
        var hdr: std.ArrayList(u8) = .empty;
        defer hdr.deinit(alloc);
        if ((self.client_caps & CLIENT_OPTIONAL_RESULTSET_METADATA) != 0) {
            try hdr.append(alloc, if (self.resultset_metadata) 1 else 0);
        }
        try appendLenEncInt(&hdr, alloc, res.columns.items.len);
        try self.writePacket(hdr.items);

        if (self.resultset_metadata) {
            try self.sendColumnDefs(res.columns.items);
            if ((self.client_caps & CLIENT_DEPRECATE_EOF) == 0) {
                try self.sendEofOrOk();
            }
        }

        for (res.rows.items) |row| {
            var rbuf: std.ArrayList(u8) = .empty;
            defer rbuf.deinit(alloc);
            for (row) |v| {
                if (v.isNull()) {
                    try rbuf.append(alloc, 0xfb);
                } else {
                    const s = switch (v) {
                        .blob => |b| try alloc.dupe(u8, b),
                        else => try v.toStringAlloc(alloc),
                    };
                    defer alloc.free(s);
                    try appendLenEncStr(&rbuf, alloc, s);
                }
            }
            try self.writePacket(rbuf.items);
        }
        try self.sendEofOrOk();
    }

    fn handleStmtPrepare(self: *ConnState, sql_text: []const u8) !void {
        const alloc = self.server.allocator;
        if (self.stmts.count() >= self.server.cfg.max_prepared_statements) {
            try self.sendErr(1461, "42000", "Can't create more than max_prepared_stmt_count statements");
            return;
        }
        var parsed = parser.parse(alloc, sql_text, .{ .dialect = .mysql, .mysql_quoting = true }) catch {
            try self.sendErr(1064, "42000", "SQL syntax error");
            return;
        };
        errdefer parsed.deinit();

        const stmt_id = self.next_stmt_id;
        self.next_stmt_id += 1;
        const num_params: u16 = @intCast(@min(parsed.param_count, 65535));
        const num_cols: u16 = if (parsed.stmt == .query and parsed.stmt.query.body == .select)
            @intCast(@min(parsed.stmt.query.body.select.columns.len, 65535))
        else
            0;

        try self.stmts.put(stmt_id, .{
            .id = stmt_id,
            .sql_text = try alloc.dupe(u8, sql_text),
            .parsed = parsed,
            .long_data = std.AutoHashMap(u16, std.ArrayList(u8)).init(alloc),
        });

        // COM_STMT_PREPARE_OK (12 bytes)
        var ok: [12]u8 = @splat(0);
        ok[0] = 0x00;
        std.mem.writeInt(u32, ok[1..5], stmt_id, .little);
        std.mem.writeInt(u16, ok[5..7], num_cols, .little);
        std.mem.writeInt(u16, ok[7..9], num_params, .little);
        ok[9] = 0;
        std.mem.writeInt(u16, ok[10..12], 0, .little);
        try self.writePacket(&ok);

        if (num_params > 0) {
            const pcols = try alloc.alloc(result_mod.ResultColumn, num_params);
            defer alloc.free(pcols);
            for (pcols) |*pc| pc.* = .{ .name = @constCast("?") };
            try self.sendColumnDefs(pcols);
            if ((self.client_caps & CLIENT_DEPRECATE_EOF) == 0) try self.sendEofOrOk();
        }
        if (num_cols > 0) {
            const rcols = try alloc.alloc(result_mod.ResultColumn, num_cols);
            defer alloc.free(rcols);
            for (rcols) |*rc| rc.* = .{ .name = @constCast("col") };
            try self.sendColumnDefs(rcols);
            if ((self.client_caps & CLIENT_DEPRECATE_EOF) == 0) try self.sendEofOrOk();
        }
    }

    fn handleStmtSendLongData(self: *ConnState, body: []const u8) void {
        if (body.len < 6) return;
        const stmt_id = std.mem.readInt(u32, body[0..4], .little);
        const param_id = std.mem.readInt(u16, body[4..6], .little);
        if (self.stmts.getPtr(stmt_id)) |entry| {
            const gop = entry.long_data.getOrPut(param_id) catch return;
            if (!gop.found_existing) gop.value_ptr.* = .empty;
            gop.value_ptr.appendSlice(self.server.allocator, body[6..]) catch {};
        }
    }

    fn handleStmtClose(self: *ConnState, body: []const u8) void {
        if (body.len < 4) return;
        const stmt_id = std.mem.readInt(u32, body[0..4], .little);
        if (self.stmts.fetchRemove(stmt_id)) |rem| {
            var v = rem.value;
            v.deinit(self.server.allocator);
        }
    }

    fn handleStmtReset(self: *ConnState, body: []const u8) !void {
        if (body.len < 4) {
            try self.sendErr(1243, "HY000", "Unknown prepared statement");
            return;
        }
        const stmt_id = std.mem.readInt(u32, body[0..4], .little);
        if (self.stmts.getPtr(stmt_id)) |entry| {
            var it = entry.long_data.valueIterator();
            while (it.next()) |buf| buf.clearRetainingCapacity();
            try self.sendOk(0, 0, null);
        } else {
            try self.sendErr(1243, "HY000", "Unknown prepared statement");
        }
    }

    fn handleStmtExecute(self: *ConnState, body: []const u8) !void {
        const alloc = self.server.allocator;
        if (body.len < 9) {
            try self.sendErr(1243, "HY000", "Malformed STMT_EXECUTE");
            return;
        }
        const stmt_id = std.mem.readInt(u32, body[0..4], .little);
        const entry = self.stmts.getPtr(stmt_id) orelse {
            try self.sendErr(1243, "HY000", "Unknown prepared statement");
            return;
        };

        const nparams = entry.parsed.param_count;
        var params = try alloc.alloc(Value, nparams);
        @memset(params, .null_val);
        defer value_mod.freeRow(alloc, params);

        if (nparams > 0) {
            var pos: usize = 9;
            const null_bm_len = (nparams + 7) / 8;
            if (pos + null_bm_len + 1 > body.len) {
                try self.sendErr(1210, "HY000", "Invalid parameter payload");
                return;
            }
            const null_bm = body[pos .. pos + null_bm_len];
            pos += null_bm_len;
            const new_bound = body[pos];
            pos += 1;

            var types = try alloc.alloc(u16, nparams);
            defer alloc.free(types);
            @memset(types, FIELD_TYPE_VAR_STRING);
            if (new_bound == 1) {
                if (pos + nparams * 2 > body.len) {
                    try self.sendErr(1210, "HY000", "Truncated parameter types");
                    return;
                }
                for (0..nparams) |i| {
                    types[i] = std.mem.readInt(u16, body[pos..][0..2], .little);
                    pos += 2;
                }
            }

            for (0..nparams) |i| {
                if ((null_bm[i / 8] & (@as(u8, 1) << @intCast(i % 8))) != 0) {
                    params[i] = .null_val;
                    continue;
                }
                if (entry.long_data.get(@intCast(i))) |ld| {
                    if (ld.items.len > 0) {
                        params[i] = .{ .blob = try alloc.dupe(u8, ld.items) };
                        continue;
                    }
                }
                const ftype: u8 = @truncate(types[i]);
                const is_unsigned = (types[i] & 0x8000) != 0;
                switch (ftype) {
                    FIELD_TYPE_NULL => params[i] = .null_val,
                    FIELD_TYPE_TINY => {
                        if (pos + 1 > body.len) return error.CorruptPacket;
                        params[i] = if (is_unsigned) .{ .unsigned = body[pos] } else .{ .integer = @as(i8, @bitCast(body[pos])) };
                        pos += 1;
                    },
                    FIELD_TYPE_SHORT => {
                        if (pos + 2 > body.len) return error.CorruptPacket;
                        const u = std.mem.readInt(u16, body[pos..][0..2], .little);
                        params[i] = if (is_unsigned) .{ .unsigned = u } else .{ .integer = @as(i16, @bitCast(u)) };
                        pos += 2;
                    },
                    FIELD_TYPE_LONG => {
                        if (pos + 4 > body.len) return error.CorruptPacket;
                        const u = std.mem.readInt(u32, body[pos..][0..4], .little);
                        params[i] = if (is_unsigned) .{ .unsigned = u } else .{ .integer = @as(i32, @bitCast(u)) };
                        pos += 4;
                    },
                    FIELD_TYPE_LONGLONG => {
                        if (pos + 8 > body.len) return error.CorruptPacket;
                        const u = std.mem.readInt(u64, body[pos..][0..8], .little);
                        params[i] = if (is_unsigned) .{ .unsigned = u } else .{ .integer = @as(i64, @bitCast(u)) };
                        pos += 8;
                    },
                    FIELD_TYPE_FLOAT => {
                        if (pos + 4 > body.len) return error.CorruptPacket;
                        const f: f32 = @bitCast(std.mem.readInt(u32, body[pos..][0..4], .little));
                        params[i] = .{ .real = @floatCast(f) };
                        pos += 4;
                    },
                    FIELD_TYPE_DOUBLE => {
                        if (pos + 8 > body.len) return error.CorruptPacket;
                        const f: f64 = @bitCast(std.mem.readInt(u64, body[pos..][0..8], .little));
                        params[i] = .{ .real = f };
                        pos += 8;
                    },
                    FIELD_TYPE_BLOB => {
                        const l = readLenEncInt(body[pos..]);
                        pos += l.bytes;
                        const blen: usize = @intCast(l.val);
                        if (pos + blen > body.len) return error.CorruptPacket;
                        params[i] = .{ .blob = try alloc.dupe(u8, body[pos .. pos + blen]) };
                        pos += blen;
                    },
                    else => {
                        const l = readLenEncInt(body[pos..]);
                        pos += l.bytes;
                        const slen: usize = @intCast(l.val);
                        if (pos + slen > body.len) return error.CorruptPacket;
                        params[i] = .{ .text = try alloc.dupe(u8, body[pos .. pos + slen]) };
                        pos += slen;
                    },
                }
            }
        }

        var res = self.session.execParsed(&entry.parsed, params) catch |err| {
            const mapped = mapErrorToMySQL(err);
            try self.sendErr(mapped.code, mapped.state, @errorName(err));
            return;
        };
        defer res.deinit();

        if (res.columns.items.len > 0) {
            try self.sendBinaryResultSet(&res);
        } else {
            try self.sendOk(@intCast(@max(res.affected_rows, 0)), @intCast(@max(res.last_insert_id, 0)), res.commit_position);
        }
    }

    fn sendBinaryResultSet(self: *ConnState, res: *const result_mod.ExecResult) !void {
        const alloc = self.server.allocator;
        var hdr: std.ArrayList(u8) = .empty;
        defer hdr.deinit(alloc);
        if ((self.client_caps & CLIENT_OPTIONAL_RESULTSET_METADATA) != 0) {
            try hdr.append(alloc, if (self.resultset_metadata) 1 else 0);
        }
        try appendLenEncInt(&hdr, alloc, res.columns.items.len);
        try self.writePacket(hdr.items);

        if (self.resultset_metadata) {
            try self.sendColumnDefsForResult(res);
            if ((self.client_caps & CLIENT_DEPRECATE_EOF) == 0) try self.sendEofOrOk();
        }

        const ncols = res.columns.items.len;
        const bm_len = (ncols + 9) / 8;

        for (res.rows.items) |row| {
            var rbuf: std.ArrayList(u8) = .empty;
            defer rbuf.deinit(alloc);
            try rbuf.append(alloc, 0x00); // binary row header
            const bm_start = rbuf.items.len;
            try rbuf.appendNTimes(alloc, 0, bm_len);

            for (row, 0..) |v, i| {
                if (v.isNull()) {
                    const bit_idx = i + 2;
                    rbuf.items[bm_start + bit_idx / 8] |= @as(u8, 1) << @intCast(bit_idx % 8);
                    continue;
                }
                const ftype = effectiveColumnType(res, i).ftype;
                switch (ftype) {
                    FIELD_TYPE_LONGLONG => {
                        var b: [8]u8 = undefined;
                        if (v == .unsigned) std.mem.writeInt(u64, &b, v.unsigned, .little) else std.mem.writeInt(i64, &b, v.toInt64() catch 0, .little);
                        try rbuf.appendSlice(alloc, &b);
                    },
                    FIELD_TYPE_DOUBLE => {
                        var b: [8]u8 = undefined;
                        std.mem.writeInt(u64, &b, @bitCast(v.toFloat64() catch 0.0), .little);
                        try rbuf.appendSlice(alloc, &b);
                    },
                    else => {
                        const s = switch (v) {
                            .blob => |bl| try alloc.dupe(u8, bl),
                            else => try v.toStringAlloc(alloc),
                        };
                        defer alloc.free(s);
                        try appendLenEncStr(&rbuf, alloc, s);
                    },
                }
            }
            try self.writePacket(rbuf.items);
        }
        try self.sendEofOrOk();
    }
};

fn effectiveColumnType(res: *const result_mod.ExecResult, col_idx: usize) struct { ftype: u8, is_unsigned: bool } {
    const col = res.columns.items[col_idx];
    if (col.table_name.len > 0 or col.type_spec.col_type != .text) {
        return .{ .ftype = columnTypeToMySQL(col.type_spec), .is_unsigned = col.type_spec.is_unsigned };
    }
    for (res.rows.items) |row| {
        if (col_idx >= row.len) break;
        switch (row[col_idx]) {
            .null_val => continue,
            .boolean, .integer => return .{ .ftype = FIELD_TYPE_LONGLONG, .is_unsigned = false },
            .unsigned => return .{ .ftype = FIELD_TYPE_LONGLONG, .is_unsigned = true },
            .real => return .{ .ftype = FIELD_TYPE_DOUBLE, .is_unsigned = false },
            .decimal => return .{ .ftype = FIELD_TYPE_NEWDECIMAL, .is_unsigned = false },
            .json => return .{ .ftype = FIELD_TYPE_JSON, .is_unsigned = false },
            .blob => return .{ .ftype = FIELD_TYPE_BLOB, .is_unsigned = false },
            .text => return .{ .ftype = FIELD_TYPE_VAR_STRING, .is_unsigned = false },
        }
    }
    return .{ .ftype = columnTypeToMySQL(col.type_spec), .is_unsigned = col.type_spec.is_unsigned };
}

fn columnTypeToMySQL(ts: value_mod.TypeSpec) u8 {
    return switch (ts.col_type) {
        .integer, .unsigned => FIELD_TYPE_LONGLONG,
        .real => FIELD_TYPE_DOUBLE,
        .decimal => FIELD_TYPE_NEWDECIMAL,
        .json => FIELD_TYPE_JSON,
        .blob => FIELD_TYPE_BLOB,
        else => FIELD_TYPE_VAR_STRING,
    };
}

pub fn doubleSha1(password: []const u8) [20]u8 {
    var stage1: [20]u8 = undefined;
    std.crypto.hash.Sha1.hash(password, &stage1, .{});
    var stage2: [20]u8 = undefined;
    std.crypto.hash.Sha1.hash(&stage1, &stage2, .{});
    return stage2;
}

pub fn computeNativeAuthResponse(password: []const u8, scramble: *const [20]u8) [20]u8 {
    var stage1: [20]u8 = undefined;
    std.crypto.hash.Sha1.hash(password, &stage1, .{});
    var stage2: [20]u8 = undefined;
    std.crypto.hash.Sha1.hash(&stage1, &stage2, .{});
    var h = std.crypto.hash.Sha1.init(.{});
    h.update(scramble);
    h.update(&stage2);
    var out: [20]u8 = undefined;
    h.final(&out);
    for (&out, stage1) |*o, s1| o.* ^= s1;
    return out;
}

fn verifyNativePassword(expected_stage2: *const [20]u8, client_resp: []const u8, scramble: *const [20]u8) bool {
    if (client_resp.len != 20) return false;
    var h = std.crypto.hash.Sha1.init(.{});
    h.update(scramble);
    h.update(expected_stage2);
    var mask: [20]u8 = undefined;
    h.final(&mask);

    var recovered_stage1: [20]u8 = undefined;
    for (0..20) |i| recovered_stage1[i] = client_resp[i] ^ mask[i];

    var actual_stage2: [20]u8 = undefined;
    std.crypto.hash.Sha1.hash(&recovered_stage1, &actual_stage2, .{});
    return std.crypto.timing_safe.eql([20]u8, actual_stage2, expected_stage2.*);
}

fn appendLenEncInt(buf: *std.ArrayList(u8), alloc: std.mem.Allocator, val: u64) !void {
    if (val < 251) {
        try buf.append(alloc, @intCast(val));
    } else if (val < (1 << 16)) {
        try buf.append(alloc, 0xfc);
        var b: [2]u8 = undefined;
        std.mem.writeInt(u16, &b, @intCast(val), .little);
        try buf.appendSlice(alloc, &b);
    } else if (val < (1 << 24)) {
        try buf.append(alloc, 0xfd);
        try buf.append(alloc, @truncate(val));
        try buf.append(alloc, @truncate(val >> 8));
        try buf.append(alloc, @truncate(val >> 16));
    } else {
        try buf.append(alloc, 0xfe);
        var b: [8]u8 = undefined;
        std.mem.writeInt(u64, &b, val, .little);
        try buf.appendSlice(alloc, &b);
    }
}

fn appendLenEncStr(buf: *std.ArrayList(u8), alloc: std.mem.Allocator, s: []const u8) !void {
    try appendLenEncInt(buf, alloc, s.len);
    try buf.appendSlice(alloc, s);
}

fn readLenEncInt(data: []const u8) struct { val: u64, bytes: usize } {
    if (data.len == 0) return .{ .val = 0, .bytes = 0 };
    const b0 = data[0];
    if (b0 < 251) return .{ .val = b0, .bytes = 1 };
    if (b0 == 0xfc and data.len >= 3) return .{ .val = std.mem.readInt(u16, data[1..3], .little), .bytes = 3 };
    if (b0 == 0xfd and data.len >= 4) return .{ .val = @as(u64, data[1]) | (@as(u64, data[2]) << 8) | (@as(u64, data[3]) << 16), .bytes = 4 };
    if (b0 == 0xfe and data.len >= 9) return .{ .val = std.mem.readInt(u64, data[1..9], .little), .bytes = 9 };
    return .{ .val = 0, .bytes = 1 };
}

fn mapErrorToMySQL(err: anyerror) struct { code: u16, state: *const [5]u8 } {
    return switch (err) {
        error.Deadlock, error.DeadlockDetected => .{ .code = 1213, .state = "40001" },
        error.LockTimeout => .{ .code = 1205, .state = "HY000" },
        error.LockNotAvailable => .{ .code = 3572, .state = "HY000" },
        error.SyntaxError, error.UnexpectedToken => .{ .code = 1064, .state = "42000" },
        error.UniqueViolation, error.UniqueConstraintViolation => .{ .code = 1062, .state = "23000" },
        error.NotNullViolation, error.NotNullConstraintViolation => .{ .code = 1048, .state = "23000" },
        error.ForeignKeyViolation, error.ForeignKeyConstraintViolation => .{ .code = 1452, .state = "23000" },
        error.CheckViolation, error.CheckConstraintViolation => .{ .code = 3819, .state = "HY000" },
        error.ValueTooLong => .{ .code = 1406, .state = "22001" },
        error.DivisionByZero => .{ .code = 1365, .state = "22012" },
        error.TableNotFound => .{ .code = 1146, .state = "42S02" },
        error.TableAlreadyExists => .{ .code = 1050, .state = "42S01" },
        error.ColumnNotFound => .{ .code = 1054, .state = "42S22" },
        error.DuplicateColumn => .{ .code = 1060, .state = "42S21" },
        error.AmbiguousColumn => .{ .code = 1052, .state = "23000" },
        error.IndexAlreadyExists => .{ .code = 1061, .state = "42000" },
        error.IndexNotFound => .{ .code = 1091, .state = "42000" },
        error.QueryCanceled => .{ .code = 1317, .state = "70100" },
        else => .{ .code = 1105, .state = "HY000" },
    };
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

test "MySQL 4.1 wire protocol handshake, auth, COM_PING, COM_QUERY, prepared stmt" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const real_len = try tmp.dir.realPath(std.testing.io, &path_buf);
    const db_dir = try std.fmt.allocPrint(gpa, "{s}/mysql_wire_db", .{path_buf[0..real_len]});
    defer gpa.free(db_dir);

    const db = try Database.open(gpa, std.testing.io, db_dir, .{ .disable_wal_sync = true });
    defer db.close() catch {};

    const srv = try MySQLServer.init(gpa, std.testing.io, db, .{
        .username = "app",
        .password = "secret123",
        .database = "appdb",
    });
    defer srv.deinit();

    const pair = try net_conn.Conn.socketPair(std.testing.io);
    const th = try std.Thread.spawn(.{}, MySQLServer.serveConn, .{ srv, pair[0] });

    // Client connects and speaks MySQL 4.1 wire protocol
    {
        var cli = pair[1];
        defer cli.close();

        // 1. Read handshake packet
        var hdr: [4]u8 = undefined;
        try cli.readExact(&hdr);
        const hlen: usize = @as(usize, hdr[0]) | (@as(usize, hdr[1]) << 8) | (@as(usize, hdr[2]) << 16);
        const hpkt = try gpa.alloc(u8, hlen);
        defer gpa.free(hpkt);
        try cli.readExact(hpkt);
        try std.testing.expectEqual(@as(u8, 10), hpkt[0]);

        // Extract 20-byte scramble
        const ver_end = std.mem.indexOfScalarPos(u8, hpkt, 1, 0).?;
        var scramble: [20]u8 = undefined;
        @memcpy(scramble[0..8], hpkt[ver_end + 5 .. ver_end + 13]);
        @memcpy(scramble[8..20], hpkt[ver_end + 32 .. ver_end + 44]);

        const auth_resp = computeNativeAuthResponse("secret123", &scramble);

        // 2. Send HandshakeResponse41
        var resp: std.ArrayList(u8) = .empty;
        defer resp.deinit(gpa);
        const caps = CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_CONNECT_WITH_DB | CLIENT_DEPRECATE_EOF;
        var cap_b: [4]u8 = undefined;
        std.mem.writeInt(u32, &cap_b, caps, .little);
        try resp.appendSlice(gpa, &cap_b);
        try resp.appendNTimes(gpa, 0, 4); // max packet
        try resp.append(gpa, 45); // charset
        try resp.appendNTimes(gpa, 0, 23); // reserved
        try resp.appendSlice(gpa, "app");
        try resp.append(gpa, 0);
        try resp.append(gpa, 20);
        try resp.appendSlice(gpa, &auth_resp);
        try resp.appendSlice(gpa, "appdb");
        try resp.append(gpa, 0);

        var rhdr: [4]u8 = .{ @truncate(resp.items.len), @truncate(resp.items.len >> 8), @truncate(resp.items.len >> 16), 1 };
        try cli.writeAll(&rhdr);
        try cli.writeAll(resp.items);

        // Read OK packet
        try cli.readExact(&hdr);
        const ok_len: usize = @as(usize, hdr[0]) | (@as(usize, hdr[1]) << 8) | (@as(usize, hdr[2]) << 16);
        const ok_pkt = try gpa.alloc(u8, ok_len);
        defer gpa.free(ok_pkt);
        try cli.readExact(ok_pkt);
        try std.testing.expectEqual(@as(u8, 0x00), ok_pkt[0]);

        // 3. Send COM_PING
        const ping_pkt = [_]u8{ 1, 0, 0, 0, COM_PING };
        try cli.writeAll(&ping_pkt);
        try cli.readExact(&hdr);
        const ping_len: usize = @as(usize, hdr[0]) | (@as(usize, hdr[1]) << 8) | (@as(usize, hdr[2]) << 16);
        const ping_ok = try gpa.alloc(u8, ping_len);
        defer gpa.free(ping_ok);
        try cli.readExact(ping_ok);
        try std.testing.expectEqual(@as(u8, 0x00), ping_ok[0]);

        // 4. Send COM_QUERY "SELECT 40 + 2"
        const q = "SELECT 40 + 2";
        var qhdr: [4]u8 = .{ @truncate(q.len + 1), 0, 0, 0 };
        try cli.writeAll(&qhdr);
        try cli.writeAll(&[_]u8{COM_QUERY});
        try cli.writeAll(q);

        // Read column count (1), 1 column def, 1 text row ("42"), 1 OK/EOF
        for (0..4) |pkt_idx| {
            try cli.readExact(&hdr);
            const plen: usize = @as(usize, hdr[0]) | (@as(usize, hdr[1]) << 8) | (@as(usize, hdr[2]) << 16);
            const p = try gpa.alloc(u8, plen);
            defer gpa.free(p);
            try cli.readExact(p);
            if (pkt_idx == 2) {
                try std.testing.expectEqualStrings("42", p[1..]);
            }
        }

        // 5. Send COM_STMT_PREPARE "SELECT ? + 10"
        const prep_sql = "SELECT ? + 10";
        var phdr: [4]u8 = .{ @truncate(prep_sql.len + 1), 0, 0, 0 };
        try cli.writeAll(&phdr);
        try cli.writeAll(&[_]u8{COM_STMT_PREPARE});
        try cli.writeAll(prep_sql);

        // Read PREPARE_OK
        try cli.readExact(&hdr);
        const prep_len: usize = @as(usize, hdr[0]) | (@as(usize, hdr[1]) << 8) | (@as(usize, hdr[2]) << 16);
        const prep_ok = try gpa.alloc(u8, prep_len);
        defer gpa.free(prep_ok);
        try cli.readExact(prep_ok);
        try std.testing.expectEqual(@as(u8, 0x00), prep_ok[0]);
        const stmt_id = std.mem.readInt(u32, prep_ok[1..5], .little);
        const num_cols = std.mem.readInt(u16, prep_ok[5..7], .little);
        const num_params = std.mem.readInt(u16, prep_ok[7..9], .little);
        try std.testing.expectEqual(@as(u16, 1), num_params);
        // Drain param + col defs (CLIENT_DEPRECATE_EOF so no intermediate EOF)
        for (0..(num_params + num_cols)) |_| {
            try cli.readExact(&hdr);
            const plen: usize = @as(usize, hdr[0]) | (@as(usize, hdr[1]) << 8) | (@as(usize, hdr[2]) << 16);
            const p = try gpa.alloc(u8, plen);
            defer gpa.free(p);
            try cli.readExact(p);
        }

        // 6. Send COM_STMT_EXECUTE with param = 32 (LONGLONG)
        var exec_body: std.ArrayList(u8) = .empty;
        defer exec_body.deinit(gpa);
        try exec_body.append(gpa, COM_STMT_EXECUTE);
        var sid_b: [4]u8 = undefined;
        std.mem.writeInt(u32, &sid_b, stmt_id, .little);
        try exec_body.appendSlice(gpa, &sid_b);
        try exec_body.append(gpa, 0); // flags
        try exec_body.appendSlice(gpa, &[_]u8{ 1, 0, 0, 0 }); // iteration count
        try exec_body.append(gpa, 0); // null bitmap (1 param, not null)
        try exec_body.append(gpa, 1); // new_params_bound_flag
        try exec_body.appendSlice(gpa, &[_]u8{ FIELD_TYPE_LONGLONG, 0 });
        var v32: [8]u8 = undefined;
        std.mem.writeInt(i64, &v32, 32, .little);
        try exec_body.appendSlice(gpa, &v32);
        var ehdr: [4]u8 = .{ @truncate(exec_body.items.len), 0, 0, 0 };
        try cli.writeAll(&ehdr);
        try cli.writeAll(exec_body.items);

        // Read column count (1), col def, binary row (0x00, null bitmap 0x00, i64 42), OK/EOF
        for (0..4) |pkt_idx| {
            try cli.readExact(&hdr);
            const plen: usize = @as(usize, hdr[0]) | (@as(usize, hdr[1]) << 8) | (@as(usize, hdr[2]) << 16);
            const p = try gpa.alloc(u8, plen);
            defer gpa.free(p);
            try cli.readExact(p);
            if (pkt_idx == 2) {
                try std.testing.expectEqual(@as(u8, 0x00), p[0]);
                const got_i64 = std.mem.readInt(i64, p[2..10], .little);
                try std.testing.expectEqual(@as(i64, 42), got_i64);
            }
        }

        // 7. Send COM_STMT_CLOSE & COM_QUIT
        var close_pkt: [9]u8 = .{ 5, 0, 0, 0, COM_STMT_CLOSE, 0, 0, 0, 0 };
        std.mem.writeInt(u32, close_pkt[5..9], stmt_id, .little);
        try cli.writeAll(&close_pkt);

        const quit_pkt = [_]u8{ 1, 0, 0, 0, COM_QUIT };
        try cli.writeAll(&quit_pkt);
    }

    srv.stop();
    th.join();
}

test "MySQL advisory named locks: re-entrancy, timeout, IS_FREE/IS_USED, and RELEASE_ALL_LOCKS" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const root = pbuf[0..try tmp.dir.realPath(std.testing.io, &pbuf)];

    const db = try Database.open(gpa, std.testing.io, root, .{ .disable_wal_sync = true });
    defer db.close() catch {};
    const srv = try MySQLServer.init(gpa, std.testing.io, db, .{});
    defer srv.deinit();

    try std.testing.expectEqual(@as(i64, 1), srv.isFreeLock("job:1"));
    try std.testing.expectEqual(@as(?i64, null), srv.isUsedLock("job:1"));

    // Owner 10 acquires re-entrantly (count=2)
    try std.testing.expectEqual(@as(i64, 1), try srv.acquireNamedLock(10, "job:1", 0));
    try std.testing.expectEqual(@as(i64, 1), try srv.acquireNamedLock(10, "job:1", 0));
    try std.testing.expectEqual(@as(i64, 0), srv.isFreeLock("job:1"));
    try std.testing.expectEqual(@as(?i64, 10), srv.isUsedLock("job:1"));

    // Owner 20 times out (15 ms) -> returns 0; cannot release owner 10's lock
    try std.testing.expectEqual(@as(i64, 0), try srv.acquireNamedLock(20, "job:1", 15));
    try std.testing.expectEqual(@as(?i64, 0), srv.releaseNamedLock(20, "job:1"));

    // Owner 10 releases once -> still held (re-entrant count 1), then releases all -> free!
    try std.testing.expectEqual(@as(?i64, 1), srv.releaseNamedLock(10, "job:1"));
    try std.testing.expectEqual(@as(i64, 0), srv.isFreeLock("job:1"));
    try std.testing.expectEqual(@as(i64, 1), srv.releaseAllNamedLocksCount(10));
    try std.testing.expectEqual(@as(i64, 1), srv.isFreeLock("job:1"));
    try std.testing.expectEqual(@as(?i64, null), srv.releaseNamedLock(10, "job:1"));
}
