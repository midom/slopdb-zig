const std = @import("std");
const Io = std.Io;
const db_mod = @import("db/database.zig");
const lsm_mod = @import("storage/lsm.zig");
const result_mod = @import("sql/result.zig");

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

const ZlopResult = struct {
    allocator: std.mem.Allocator,
    res: result_mod.ExecResult,
    col_names: [][:0]u8,
    cell_texts: []?[:0]u8, // rows * cols cache of NUL-terminated text representations
    nrows: usize,
    ncols: usize,

    fn create(allocator: std.mem.Allocator, res_in: result_mod.ExecResult) !*ZlopResult {
        var r = res_in;
        errdefer r.deinit();

        const nrows = r.rows.items.len;
        const ncols = r.columns.items.len;

        const cnames = try allocator.alloc([:0]u8, ncols);
        var built_cols: usize = 0;
        errdefer {
            for (cnames[0..built_cols]) |cn| allocator.free(cn);
            allocator.free(cnames);
        }
        for (r.columns.items, 0..) |col, i| {
            const z = try allocator.allocSentinel(u8, col.name.len, 0);
            @memcpy(z[0..col.name.len], col.name);
            cnames[i] = z;
            built_cols += 1;
        }

        const total_cells = nrows * ncols;
        const ctexts = try allocator.alloc(?[:0]u8, total_cells);
        @memset(ctexts, null);
        errdefer {
            for (ctexts) |opt| if (opt) |s| allocator.free(s);
            allocator.free(ctexts);
        }

        for (r.rows.items, 0..) |row, ri| {
            for (0..@min(ncols, row.len)) |ci| {
                const v = row[ci];
                if (v.isNull()) continue;
                const s = try v.toStringAlloc(allocator);
                defer allocator.free(s);
                const z = try allocator.allocSentinel(u8, s.len, 0);
                @memcpy(z[0..s.len], s);
                ctexts[ri * ncols + ci] = z;
            }
        }

        const out = try allocator.create(ZlopResult);
        out.* = .{
            .allocator = allocator,
            .res = r,
            .col_names = cnames,
            .cell_texts = ctexts,
            .nrows = nrows,
            .ncols = ncols,
        };
        return out;
    }

    fn destroy(self: *ZlopResult) void {
        const alloc = self.allocator;
        for (self.col_names) |cn| alloc.free(cn);
        alloc.free(self.col_names);
        for (self.cell_texts) |opt| if (opt) |s| alloc.free(s);
        alloc.free(self.cell_texts);
        self.res.deinit();
        alloc.destroy(self);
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
    const r = res_opt orelse return "";
    if (col >= r.col_names.len) return "";
    return r.col_names[col].ptr;
}

export fn zlopdb_result_is_null(res_opt: ?*const ZlopResult, row: usize, col: usize) c_int {
    const r = res_opt orelse return 1;
    if (row >= r.nrows or col >= r.ncols) return 1;
    return if (r.res.rows.items[row][col].isNull()) 1 else 0;
}

export fn zlopdb_result_text(res_opt: ?*const ZlopResult, row: usize, col: usize) ?[*:0]const u8 {
    const r = res_opt orelse return null;
    if (row >= r.nrows or col >= r.ncols) return null;
    if (r.cell_texts[row * r.ncols + col]) |s| return s.ptr;
    return null;
}

export fn zlopdb_result_int64(res_opt: ?*const ZlopResult, row: usize, col: usize) i64 {
    const r = res_opt orelse return 0;
    if (row >= r.nrows or col >= r.ncols) return 0;
    return r.res.rows.items[row][col].toInt64() catch 0;
}

export fn zlopdb_result_double(res_opt: ?*const ZlopResult, row: usize, col: usize) f64 {
    const r = res_opt orelse return 0.0;
    if (row >= r.nrows or col >= r.ncols) return 0.0;
    return r.res.rows.items[row][col].toFloat64() catch 0.0;
}

export fn zlopdb_result_free(res_opt: ?*ZlopResult) void {
    const r = res_opt orelse return;
    r.destroy();
}

test "C ABI lifecycle: open, transactions, exec, column accessors, error handling, close" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(std.testing.io, &pbuf);
    pbuf[len] = 0;

    const h = openWithAllocator(gpa, std.testing.io, pbuf[0..len :0], OPEN_NO_WAL_SYNC | OPEN_MMAP_CACHE) orelse return error.OpenFailed;
    defer zlopdb_close(h);

    const r1 = zlopdb_exec(h, "CREATE TABLE kv (id INT PRIMARY KEY, name TEXT, score REAL)") orelse return error.ExecFailed;
    zlopdb_result_free(r1);

    try std.testing.expectEqual(@as(c_int, 0), zlopdb_begin(h));
    const r2 = zlopdb_exec(h, "INSERT INTO kv VALUES (1, 'alice', 9.5), (2, NULL, 4.25)") orelse return error.ExecFailed;
    try std.testing.expectEqual(@as(i64, 2), zlopdb_result_affected(r2));
    zlopdb_result_free(r2);
    try std.testing.expectEqual(@as(c_int, 0), zlopdb_commit(h));

    const r3 = zlopdb_exec(h, "SELECT id, name, score FROM kv ORDER BY id") orelse return error.ExecFailed;
    defer zlopdb_result_free(r3);
    try std.testing.expectEqual(@as(usize, 2), zlopdb_result_rows(r3));
    try std.testing.expectEqual(@as(usize, 3), zlopdb_result_cols(r3));
    try std.testing.expectEqualStrings("name", std.mem.sliceTo(zlopdb_result_col_name(r3, 1), 0));
    try std.testing.expectEqual(@as(i64, 1), zlopdb_result_int64(r3, 0, 0));
    try std.testing.expectEqualStrings("alice", std.mem.sliceTo(zlopdb_result_text(r3, 0, 1).?, 0));
    try std.testing.expectApproxEqAbs(@as(f64, 9.5), zlopdb_result_double(r3, 0, 2), 0.001);
    try std.testing.expectEqual(@as(c_int, 1), zlopdb_result_is_null(r3, 1, 1));
    try std.testing.expect(zlopdb_result_text(r3, 1, 1) == null);

    // Invalid SQL records last_error
    try std.testing.expect(zlopdb_exec(h, "SELECT * FROM nonexistent_tbl") == null);
    try std.testing.expect(std.mem.sliceTo(zlopdb_last_error(h), 0).len > 0);
}
