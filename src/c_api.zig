const std = @import("std");
const Io = std.Io;
const db_mod = @import("db/database.zig");
const lsm_mod = @import("storage/lsm.zig");
const result_mod = @import("sql/result.zig");
const value_mod = @import("sql/value.zig");

const Value = value_mod.Value;
const c_alloc = std.heap.c_allocator;

pub const OPEN_NO_WAL_SYNC: c_int = 1 << 0;
pub const OPEN_NO_WAL: c_int = 1 << 1;
pub const OPEN_MMAP_CACHE: c_int = 1 << 2;
pub const OPEN_HASH_MEMTABLE: c_int = 1 << 3;

const ZlopHandle = struct {
    allocator: std.mem.Allocator,
    threaded_io: ?*Io.Threaded = null,
    io: Io,
    db: *db_mod.Database,
    session: *db_mod.Session,
    last_err: ?[:0]u8 = null,

    fn setErr(self: *ZlopHandle, err: anyerror) void {
        if (self.last_err) |e| self.allocator.free(e);
        const name = @errorName(err);
        const buf = self.allocator.allocSentinel(u8, name.len, 0) catch {
            self.last_err = null;
            return;
        };
        @memcpy(buf[0..name.len], name);
        self.last_err = buf;
    }

    fn clearErr(self: *ZlopHandle) void {
        if (self.last_err) |e| {
            self.allocator.free(e);
            self.last_err = null;
        }
    }
};

/// Per-thread independent session handle sharing a `ZlopHandle.db` across threads.
const ZlopSession = struct {
    allocator: std.mem.Allocator,
    session: *db_mod.Session,
    last_err: ?[:0]u8 = null,

    fn setErr(self: *ZlopSession, err: anyerror) void {
        if (self.last_err) |e| self.allocator.free(e);
        const name = @errorName(err);
        const buf = self.allocator.allocSentinel(u8, name.len, 0) catch {
            self.last_err = null;
            return;
        };
        @memcpy(buf[0..name.len], name);
        self.last_err = buf;
    }

    fn clearErr(self: *ZlopSession) void {
        if (self.last_err) |e| {
            self.allocator.free(e);
            self.last_err = null;
        }
    }
};

/// Per-session prepared statement with reusable bound parameter slots.
const ZlopStmt = struct {
    allocator: std.mem.Allocator,
    sess: *ZlopSession,
    stmt: *db_mod.PreparedStmt,
    params: std.ArrayList(Value),

    fn ensureSlot(self: *ZlopStmt, idx: usize) !void {
        while (self.params.items.len <= idx) {
            try self.params.append(self.allocator, .null_val);
        }
    }

    fn clearBindings(self: *ZlopStmt) void {
        for (self.params.items) |*v| {
            v.deinit(self.allocator);
            v.* = .null_val;
        }
    }
};

/// Result wrapper with lazy NUL-terminated string/column-name caches so integer/BLOB
/// point queries pay zero string-formatting overhead.
const ZlopResult = struct {
    allocator: std.mem.Allocator,
    res: result_mod.ExecResult,
    col_names: ?[][:0]u8 = null,
    cell_texts: ?[]?[:0]u8 = null,
    nrows: usize,
    ncols: usize,

    fn create(allocator: std.mem.Allocator, res_in: result_mod.ExecResult) !*ZlopResult {
        var r = res_in;
        errdefer r.deinit();

        const out = try allocator.create(ZlopResult);
        out.* = .{
            .allocator = allocator,
            .res = r,
            .nrows = r.rows.items.len,
            .ncols = r.columns.items.len,
        };
        return out;
    }

    fn destroy(self: *ZlopResult) void {
        const alloc = self.allocator;
        if (self.col_names) |cnames| {
            for (cnames) |cn| alloc.free(cn);
            alloc.free(cnames);
        }
        if (self.cell_texts) |ctexts| {
            for (ctexts) |opt| if (opt) |s| alloc.free(s);
            alloc.free(ctexts);
        }
        self.res.deinit();
        alloc.destroy(self);
    }

    fn getColName(self: *ZlopResult, col: usize) [*:0]const u8 {
        if (col >= self.ncols) return "";
        if (self.col_names == null) {
            const cnames = self.allocator.alloc([:0]u8, self.ncols) catch return "";
            for (self.res.columns.items, 0..) |c, i| {
                const z = self.allocator.allocSentinel(u8, c.name.len, 0) catch {
                    for (cnames[0..i]) |prev| self.allocator.free(prev);
                    self.allocator.free(cnames);
                    return "";
                };
                @memcpy(z[0..c.name.len], c.name);
                cnames[i] = z;
            }
            self.col_names = cnames;
        }
        return self.col_names.?[col].ptr;
    }

    fn getCellText(self: *ZlopResult, row: usize, col: usize) ?[*:0]const u8 {
        if (row >= self.nrows or col >= self.ncols) return null;
        const rslice = self.res.rows.items[row];
        if (col >= rslice.len or rslice[col].isNull()) return null;
        if (self.cell_texts == null) {
            const ct = self.allocator.alloc(?[:0]u8, self.nrows * self.ncols) catch return null;
            @memset(ct, null);
            self.cell_texts = ct;
        }
        const idx = row * self.ncols + col;
        if (self.cell_texts.?[idx]) |cached| return cached.ptr;
        const s = rslice[col].toStringAlloc(self.allocator) catch return null;
        defer self.allocator.free(s);
        const z = self.allocator.allocSentinel(u8, s.len, 0) catch return null;
        @memcpy(z[0..s.len], s);
        self.cell_texts.?[idx] = z;
        return z.ptr;
    }
};

export fn zlopdb_version() [*:0]const u8 {
    return "0.1.0";
}

fn openWithAllocator(allocator: std.mem.Allocator, io_opt: ?Io, path_z: [*:0]const u8, flags: c_int) ?*ZlopHandle {
    const path = std.mem.sliceTo(path_z, 0);
    var opts = lsm_mod.Options{};
    if ((flags & OPEN_NO_WAL_SYNC) != 0) opts.disable_wal_sync = true;
    if ((flags & OPEN_NO_WAL) != 0) opts.disable_wal = true;
    if ((flags & OPEN_MMAP_CACHE) != 0) opts.block_cache_memory = .mmap;
    if ((flags & OPEN_HASH_MEMTABLE) != 0) opts.hash_memtable = true;

    var threaded_ptr: ?*Io.Threaded = null;
    const io: Io = if (io_opt) |given| given else blk: {
        const th = allocator.create(Io.Threaded) catch return null;
        th.* = Io.Threaded.init(allocator, .{});
        threaded_ptr = th;
        break :blk th.io();
    };
    errdefer if (threaded_ptr) |th| {
        th.deinit();
        allocator.destroy(th);
    };

    const db = db_mod.Database.open(allocator, io, path, opts) catch {
        if (threaded_ptr) |th| {
            th.deinit();
            allocator.destroy(th);
        }
        return null;
    };
    const sess = db.newSession(.native) catch {
        db.close() catch {};
        if (threaded_ptr) |th| {
            th.deinit();
            allocator.destroy(th);
        }
        return null;
    };

    const handle = allocator.create(ZlopHandle) catch {
        sess.close();
        db.close() catch {};
        if (threaded_ptr) |th| {
            th.deinit();
            allocator.destroy(th);
        }
        return null;
    };
    handle.* = .{
        .allocator = allocator,
        .threaded_io = threaded_ptr,
        .io = io,
        .db = db,
        .session = sess,
    };
    return handle;
}

export fn zlopdb_open(path_z: [*:0]const u8, flags: c_int) ?*ZlopHandle {
    return openWithAllocator(c_alloc, null, path_z, flags);
}

export fn zlopdb_close(db_opt: ?*ZlopHandle) void {
    const h = db_opt orelse return;
    const alloc = h.allocator;
    h.clearErr();
    h.session.close();
    h.db.close() catch {};
    if (h.threaded_io) |th| {
        th.deinit();
        alloc.destroy(th);
    }
    alloc.destroy(h);
}

export fn zlopdb_last_error(db_opt: ?*const ZlopHandle) [*:0]const u8 {
    const h = db_opt orelse return "null handle";
    if (h.last_err) |e| return e.ptr;
    return "";
}

export fn zlopdb_begin(db_opt: ?*ZlopHandle) c_int {
    const h = db_opt orelse return -1;
    h.clearErr();
    h.session.begin(.{}) catch |err| {
        h.setErr(err);
        return -1;
    };
    return 0;
}

export fn zlopdb_commit(db_opt: ?*ZlopHandle) c_int {
    const h = db_opt orelse return -1;
    h.clearErr();
    h.session.commit(.default) catch |err| {
        h.setErr(err);
        return -1;
    };
    return 0;
}

export fn zlopdb_rollback(db_opt: ?*ZlopHandle) c_int {
    const h = db_opt orelse return -1;
    h.clearErr();
    h.session.rollback();
    return 0;
}

export fn zlopdb_exec(db_opt: ?*ZlopHandle, sql_z: [*:0]const u8) ?*ZlopResult {
    const h = db_opt orelse return null;
    h.clearErr();
    const sql_text = std.mem.sliceTo(sql_z, 0);
    const res = h.session.exec(sql_text, &.{}) catch |err| {
        h.setErr(err);
        return null;
    };
    return ZlopResult.create(h.allocator, res) catch |err| {
        h.setErr(err);
        return null;
    };
}

// =============================================================================
// Multi-Threaded Session & Prepared Statement C API
// =============================================================================

export fn zlopdb_session_open(db_opt: ?*ZlopHandle) ?*ZlopSession {
    const h = db_opt orelse return null;
    const s = h.db.newSession(.native) catch return null;
    const out = h.allocator.create(ZlopSession) catch {
        s.close();
        return null;
    };
    out.* = .{
        .allocator = h.allocator,
        .session = s,
    };
    return out;
}

export fn zlopdb_session_close(sess_opt: ?*ZlopSession) void {
    const s = sess_opt orelse return;
    const alloc = s.allocator;
    s.clearErr();
    s.session.close();
    alloc.destroy(s);
}

export fn zlopdb_session_last_error(sess_opt: ?*const ZlopSession) [*:0]const u8 {
    const s = sess_opt orelse return "null session";
    if (s.last_err) |e| return e.ptr;
    return "";
}

export fn zlopdb_session_begin(sess_opt: ?*ZlopSession) c_int {
    const s = sess_opt orelse return -1;
    s.clearErr();
    s.session.begin(.{}) catch |err| {
        s.setErr(err);
        return -1;
    };
    return 0;
}

export fn zlopdb_session_commit(sess_opt: ?*ZlopSession) c_int {
    const s = sess_opt orelse return -1;
    s.clearErr();
    s.session.commit(.default) catch |err| {
        s.setErr(err);
        return -1;
    };
    return 0;
}

export fn zlopdb_session_rollback(sess_opt: ?*ZlopSession) c_int {
    const s = sess_opt orelse return -1;
    s.clearErr();
    s.session.rollback();
    return 0;
}

export fn zlopdb_session_exec(sess_opt: ?*ZlopSession, sql_z: [*:0]const u8) ?*ZlopResult {
    const s = sess_opt orelse return null;
    s.clearErr();
    const sql_text = std.mem.sliceTo(sql_z, 0);
    const res = s.session.exec(sql_text, &.{}) catch |err| {
        s.setErr(err);
        return null;
    };
    return ZlopResult.create(s.allocator, res) catch |err| {
        s.setErr(err);
        return null;
    };
}

export fn zlopdb_prepare(sess_opt: ?*ZlopSession, sql_z: [*:0]const u8) ?*ZlopStmt {
    const s = sess_opt orelse return null;
    s.clearErr();
    const sql_text = std.mem.sliceTo(sql_z, 0);
    const ps = s.session.prepare(sql_text) catch |err| {
        s.setErr(err);
        return null;
    };
    const out = s.allocator.create(ZlopStmt) catch {
        ps.close();
        return null;
    };
    out.* = .{
        .allocator = s.allocator,
        .sess = s,
        .stmt = ps,
        .params = .empty,
    };
    return out;
}

export fn zlopdb_stmt_close(stmt_opt: ?*ZlopStmt) void {
    const st = stmt_opt orelse return;
    const alloc = st.allocator;
    st.clearBindings();
    st.params.deinit(alloc);
    st.stmt.close();
    alloc.destroy(st);
}

export fn zlopdb_stmt_clear_bindings(stmt_opt: ?*ZlopStmt) c_int {
    const st = stmt_opt orelse return -1;
    st.clearBindings();
    return 0;
}

export fn zlopdb_stmt_bind_int64(stmt_opt: ?*ZlopStmt, idx: usize, val: i64) c_int {
    const st = stmt_opt orelse return -1;
    st.ensureSlot(idx) catch |err| {
        st.sess.setErr(err);
        return -1;
    };
    st.params.items[idx].deinit(st.allocator);
    st.params.items[idx] = .{ .integer = val };
    return 0;
}

export fn zlopdb_stmt_bind_double(stmt_opt: ?*ZlopStmt, idx: usize, val: f64) c_int {
    const st = stmt_opt orelse return -1;
    st.ensureSlot(idx) catch |err| {
        st.sess.setErr(err);
        return -1;
    };
    st.params.items[idx].deinit(st.allocator);
    st.params.items[idx] = .{ .real = val };
    return 0;
}

export fn zlopdb_stmt_bind_text(stmt_opt: ?*ZlopStmt, idx: usize, s_ptr: ?[*]const u8, len: usize) c_int {
    const st = stmt_opt orelse return -1;
    st.ensureSlot(idx) catch |err| {
        st.sess.setErr(err);
        return -1;
    };
    const dup = if (s_ptr) |p| st.allocator.dupe(u8, p[0..len]) catch |err| {
        st.sess.setErr(err);
        return -1;
    } else st.allocator.dupe(u8, "") catch return -1;
    st.params.items[idx].deinit(st.allocator);
    st.params.items[idx] = .{ .text = dup };
    return 0;
}

export fn zlopdb_stmt_bind_blob(stmt_opt: ?*ZlopStmt, idx: usize, d_ptr: ?*const anyopaque, len: usize) c_int {
    const st = stmt_opt orelse return -1;
    st.ensureSlot(idx) catch |err| {
        st.sess.setErr(err);
        return -1;
    };
    const dup = if (d_ptr) |p| blk: {
        const bytes: [*]const u8 = @ptrCast(p);
        break :blk st.allocator.dupe(u8, bytes[0..len]) catch |err| {
            st.sess.setErr(err);
            return -1;
        };
    } else st.allocator.dupe(u8, "") catch return -1;
    st.params.items[idx].deinit(st.allocator);
    st.params.items[idx] = .{ .blob = dup };
    return 0;
}

export fn zlopdb_stmt_bind_null(stmt_opt: ?*ZlopStmt, idx: usize) c_int {
    const st = stmt_opt orelse return -1;
    st.ensureSlot(idx) catch |err| {
        st.sess.setErr(err);
        return -1;
    };
    st.params.items[idx].deinit(st.allocator);
    st.params.items[idx] = .null_val;
    return 0;
}

export fn zlopdb_stmt_exec(stmt_opt: ?*ZlopStmt) ?*ZlopResult {
    const st = stmt_opt orelse return null;
    st.sess.clearErr();
    const res = st.stmt.exec(st.params.items) catch |err| {
        st.sess.setErr(err);
        return null;
    };
    return ZlopResult.create(st.allocator, res) catch |err| {
        st.sess.setErr(err);
        return null;
    };
}

// =============================================================================
// Result Inspection
// =============================================================================

export fn zlopdb_result_rows(res_opt: ?*const ZlopResult) usize {
    const r = res_opt orelse return 0;
    return r.nrows;
}

export fn zlopdb_result_cols(res_opt: ?*const ZlopResult) usize {
    const r = res_opt orelse return 0;
    return r.ncols;
}

export fn zlopdb_result_affected(res_opt: ?*const ZlopResult) i64 {
    const r = res_opt orelse return 0;
    return @intCast(r.res.affected_rows);
}

export fn zlopdb_result_col_name(res_opt: ?*const ZlopResult, col: usize) [*:0]const u8 {
    const r = @constCast(res_opt orelse return "");
    return r.getColName(col);
}

export fn zlopdb_result_is_null(res_opt: ?*const ZlopResult, row: usize, col: usize) c_int {
    const r = res_opt orelse return 1;
    if (row >= r.nrows or col >= r.ncols) return 1;
    const rslice = r.res.rows.items[row];
    if (col >= rslice.len) return 1;
    return if (rslice[col].isNull()) 1 else 0;
}

export fn zlopdb_result_text(res_opt: ?*const ZlopResult, row: usize, col: usize) ?[*:0]const u8 {
    const r = @constCast(res_opt orelse return null);
    return r.getCellText(row, col);
}

export fn zlopdb_result_blob(res_opt: ?*const ZlopResult, row: usize, col: usize, out_len: ?*usize) ?*const anyopaque {
    const r = res_opt orelse {
        if (out_len) |ol| ol.* = 0;
        return null;
    };
    if (row >= r.nrows or col >= r.ncols) {
        if (out_len) |ol| ol.* = 0;
        return null;
    }
    const rslice = r.res.rows.items[row];
    if (col >= rslice.len) {
        if (out_len) |ol| ol.* = 0;
        return null;
    }
    switch (rslice[col]) {
        .blob => |b| {
            if (out_len) |ol| ol.* = b.len;
            return @ptrCast(b.ptr);
        },
        .text => |t| {
            if (out_len) |ol| ol.* = t.len;
            return @ptrCast(t.ptr);
        },
        else => {
            if (out_len) |ol| ol.* = 0;
            return null;
        },
    }
}

export fn zlopdb_result_int64(res_opt: ?*const ZlopResult, row: usize, col: usize) i64 {
    const r = res_opt orelse return 0;
    if (row >= r.nrows or col >= r.ncols) return 0;
    const rslice = r.res.rows.items[row];
    if (col >= rslice.len) return 0;
    return rslice[col].toInt64() catch 0;
}

export fn zlopdb_result_double(res_opt: ?*const ZlopResult, row: usize, col: usize) f64 {
    const r = res_opt orelse return 0.0;
    if (row >= r.nrows or col >= r.ncols) return 0.0;
    const rslice = r.res.rows.items[row];
    if (col >= rslice.len) return 0.0;
    return rslice[col].toFloat64() catch 0.0;
}

export fn zlopdb_result_free(res_opt: ?*ZlopResult) void {
    const r = res_opt orelse return;
    r.destroy();
}

test "C ABI multi-threaded sessions, prepared statements, and point reads" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const real_len = try tmp.dir.realPath(std.testing.io, &path_buf);
    const db_path = try std.fmt.allocPrintSentinel(gpa, "{s}/capi_mt", .{path_buf[0..real_len]}, 0);
    defer gpa.free(db_path);

    const h = openWithAllocator(gpa, std.testing.io, db_path.ptr, OPEN_NO_WAL_SYNC) orelse return error.OpenFailed;
    defer zlopdb_close(h);

    const r1 = zlopdb_exec(h, "CREATE TABLE t (id INTEGER PRIMARY KEY, v INTEGER, payload BLOB)") orelse return error.ExecFailed;
    zlopdb_result_free(r1);
    const r2 = zlopdb_exec(h, "INSERT INTO t VALUES (1, 10, X'deadbeef'), (2, 20, X'cafebabe')") orelse return error.ExecFailed;
    zlopdb_result_free(r2);

    const Worker = struct {
        handle: *ZlopHandle,
        ok: bool = false,
        fn run(self: *@This()) void {
            const s = zlopdb_session_open(self.handle) orelse return;
            defer zlopdb_session_close(s);
            const st = zlopdb_prepare(s, "SELECT id, v, payload FROM t WHERE id = ?") orelse return;
            defer zlopdb_stmt_close(st);
            for (0..50) |iter| {
                const target: i64 = if ((iter & 1) == 0) 1 else 2;
                if (zlopdb_stmt_bind_int64(st, 0, target) != 0) return;
                const res = zlopdb_stmt_exec(st) orelse return;
                defer zlopdb_result_free(res);
                if (zlopdb_result_rows(res) != 1) return;
                if (zlopdb_result_int64(res, 0, 1) != target * 10) return;
                var blen: usize = 0;
                const bptr = zlopdb_result_blob(res, 0, 2, &blen) orelse return;
                _ = bptr;
                if (blen != 4) return;
            }
            self.ok = true;
        }
    };

    var workers: [4]Worker = undefined;
    var threads: [4]std.Thread = undefined;
    for (0..4) |i| {
        workers[i] = .{ .handle = h };
        threads[i] = try std.Thread.spawn(.{}, Worker.run, .{&workers[i]});
    }
    for (threads) |t| t.join();
    for (workers) |w| try std.testing.expect(w.ok);
}
