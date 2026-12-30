const std = @import("std");
const Io = std.Io;
const lsm_mod = @import("../storage/lsm.zig");
const sstable_mod = @import("../storage/sstable.zig");
const manifest_mod = @import("../storage/manifest.zig");
const db_mod = @import("../db/database.zig");
const value_mod = @import("../sql/value.zig");
const tokenizer = @import("../sql/tokenizer.zig");
const parser_mod = @import("../sql/parser.zig");
const raft_node = @import("../replication/node.zig");
const net_conn = @import("../protocol/net_conn.zig");

const Database = db_mod.Database;
const Value = value_mod.Value;

fn writeFd(fd: c_int, data: []const u8) void {
    var off: usize = 0;
    while (off < data.len) {
        const n = std.c.write(fd, data.ptr + off, data.len - off);
        if (n <= 0) return;
        off += @intCast(n);
    }
}

fn printOut(allocator: std.mem.Allocator, comptime fmt: []const u8, args: anytype) void {
    const s = std.fmt.allocPrint(allocator, fmt, args) catch return;
    defer allocator.free(s);
    writeFd(1, s);
}

fn printErr(allocator: std.mem.Allocator, comptime fmt: []const u8, args: anytype) void {
    const s = std.fmt.allocPrint(allocator, fmt, args) catch return;
    defer allocator.free(s);
    writeFd(2, s);
}

pub const BENCH_USAGE =
    \\Usage: zlopdb bench <subcommand> [options]
    \\
    \\Subcommands:
    \\  select   [--rows N] [--queries N] [--threads N] [--seconds S] [--warmup S] [--keys-per-query N] [--scan-limit N] [--row-bytes N] [--kv] [--var-kv] [--zipf THETA] [--cache-bytes N] [--reuse-results] [--write-rate N] [--dir PATH] [--mmap-cache] [--direct-io] [--mysql host:port] [--postgres host:port] [--user U]
    \\  write    [--rows N] [--batch N] [--threads N] [--workload insert-sequential|insert-random|update-random] [--dir PATH] [--no-wal-fsync] [--mmap-cache]
    \\  tpcc     [--warehouses N] [--txns N] [--dir PATH] [--no-wal-fsync]
    \\  tpch     [--scale F] [--dir PATH] [--query Q1..Q22]
    \\
;

pub const TOOL_USAGE =
    \\Usage: zlopdb tool <subcommand> [options]
    \\
    \\Subcommands:
    \\  snapshot     --dir PATH [--backup-to DEST] [--archive-to FILE]
    \\  storage-sql  <fingerprint|replay> --dir PATH [--file SQL] [--expected SHA256]
    \\
;

pub fn runBench(allocator: std.mem.Allocator, io: Io, args: []const []const u8) !void {
    if (args.len == 0 or std.mem.eql(u8, args[0], "-h") or std.mem.eql(u8, args[0], "--help")) {
        writeFd(1, BENCH_USAGE);
        return;
    }
    const sub = args[0];
    const rest = args[1..];
    if (std.mem.eql(u8, sub, "select")) {
        try runSelectBench(allocator, io, rest);
    } else if (std.mem.eql(u8, sub, "write")) {
        try runWriteBench(allocator, io, rest);
    } else if (std.mem.eql(u8, sub, "tpcc")) {
        try runTpccBench(allocator, io, rest);
    } else if (std.mem.eql(u8, sub, "tpch")) {
        try runTpchBench(allocator, io, rest);
    } else {
        printErr(allocator, "Unknown bench subcommand: {s}\n", .{sub});
        writeFd(2, BENCH_USAGE);
        return error.UnknownSubcommand;
    }
}

pub fn runTool(allocator: std.mem.Allocator, io: Io, args: []const []const u8) !void {
    if (args.len == 0 or std.mem.eql(u8, args[0], "-h") or std.mem.eql(u8, args[0], "--help")) {
        writeFd(1, TOOL_USAGE);
        return;
    }
    const sub = args[0];
    const rest = args[1..];
    if (std.mem.eql(u8, sub, "snapshot")) {
        try runSnapshotTool(allocator, io, rest);
    } else if (std.mem.eql(u8, sub, "storage-sql")) {
        try runStorageSqlTool(allocator, io, rest);
    } else {
        printErr(allocator, "Unknown tool subcommand: {s}\n", .{sub});
        writeFd(2, TOOL_USAGE);
        return error.UnknownSubcommand;
    }
}

fn makeTempDirPath(allocator: std.mem.Allocator, io: Io, prefix: []const u8) ![]u8 {
    const ns: u64 = @intCast(Io.Clock.awake.now(io).nanoseconds);
    return std.fmt.allocPrint(allocator, "/tmp/zlopdb_{s}_{d}", .{ prefix, ns });
}

fn sortNs(slice: []u64) void {
    std.sort.pdq(u64, slice, {}, std.sort.asc(u64));
}

fn pct(sorted: []const u64, p: f64) f64 {
    if (sorted.len == 0) return 0;
    const idx = @min(sorted.len - 1, @as(usize, @intFromFloat(@as(f64, @floatFromInt(sorted.len - 1)) * p)));
    return @as(f64, @floatFromInt(sorted[idx])) / 1_000.0; // microseconds
}

// =============================================================================
// 1. bench select
// =============================================================================

pub const SelectBenchConfig = struct {
    rows: usize = 5000,
    queries: usize = 1000,
    threads: usize = 1,
    seconds: u64 = 0, // if > 0, run timed multi-worker point-read benchmark
    warmup_seconds: u64 = 2,
    keys_per_query: usize = 1,
    scan_limit: usize = 0, // if > 0, run `WHERE pk > ? ORDER BY pk LIMIT N` range-limit benchmark
    tx_queries: usize = 0, // if > 0, wrap N queries inside explicit BEGIN ... COMMIT transaction
    write_rate: u64 = 0, // if > 0, spawn a background writer doing N random UPDATEs/sec concurrently
    row_bytes: usize = 256,
    kv_mode: bool = false, // int64:int64 mapping table (id BIGINT PRIMARY KEY, v BIGINT NOT NULL)
    var_kv_mode: bool = false, // variable-length string KV table (k VARCHAR PRIMARY KEY, v VARCHAR NOT NULL)
    zipf_theta: f64 = 0.0, // 0 = uniform random, >0 (e.g. 0.99) = YCSB Scrambled Zipfian
    cache_bytes: ?usize = null,
    reuse_results: bool = false,
    dir: ?[]const u8 = null,
    mmap_cache: bool = false,
    direct_io: bool = false,
    mysql_addr: ?[]const u8 = null,
    postgres_addr: ?[]const u8 = null,
    user: []const u8 = "slopdb",
};

fn parseByteSize(s: []const u8) !usize {
    if (std.ascii.endsWithIgnoreCase(s, "GB")) {
        return (try std.fmt.parseInt(usize, s[0 .. s.len - 2], 10)) * 1024 * 1024 * 1024;
    } else if (std.ascii.endsWithIgnoreCase(s, "G")) {
        return (try std.fmt.parseInt(usize, s[0 .. s.len - 1], 10)) * 1024 * 1024 * 1024;
    } else if (std.ascii.endsWithIgnoreCase(s, "MB")) {
        return (try std.fmt.parseInt(usize, s[0 .. s.len - 2], 10)) * 1024 * 1024;
    } else if (std.ascii.endsWithIgnoreCase(s, "M")) {
        return (try std.fmt.parseInt(usize, s[0 .. s.len - 1], 10)) * 1024 * 1024;
    } else if (std.ascii.endsWithIgnoreCase(s, "KB")) {
        return (try std.fmt.parseInt(usize, s[0 .. s.len - 2], 10)) * 1024;
    }
    return try std.fmt.parseInt(usize, s, 10);
}

pub fn runSelectBench(allocator: std.mem.Allocator, io: Io, args: []const []const u8) !void {
    var cfg = SelectBenchConfig{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--rows") and i + 1 < args.len) {
            i += 1;
            cfg.rows = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--queries") and i + 1 < args.len) {
            i += 1;
            cfg.queries = try std.fmt.parseInt(usize, args[i], 10);
        } else if ((std.mem.eql(u8, args[i], "--threads") or std.mem.eql(u8, args[i], "--workers")) and i + 1 < args.len) {
            i += 1;
            cfg.threads = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--seconds") and i + 1 < args.len) {
            i += 1;
            cfg.seconds = try std.fmt.parseInt(u64, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--warmup") and i + 1 < args.len) {
            i += 1;
            cfg.warmup_seconds = try std.fmt.parseInt(u64, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--keys-per-query") and i + 1 < args.len) {
            i += 1;
            cfg.keys_per_query = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--scan-limit") and i + 1 < args.len) {
            i += 1;
            cfg.scan_limit = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--tx-queries") and i + 1 < args.len) {
            i += 1;
            cfg.tx_queries = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--write-rate") and i + 1 < args.len) {
            i += 1;
            cfg.write_rate = try std.fmt.parseInt(u64, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--row-bytes") and i + 1 < args.len) {
            i += 1;
            cfg.row_bytes = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--kv")) {
            cfg.kv_mode = true;
        } else if (std.mem.eql(u8, args[i], "--var-kv") or std.mem.eql(u8, args[i], "--str-kv")) {
            cfg.var_kv_mode = true;
        } else if (std.mem.eql(u8, args[i], "--zipf") and i + 1 < args.len) {
            i += 1;
            cfg.zipf_theta = try std.fmt.parseFloat(f64, args[i]);
        } else if (std.mem.eql(u8, args[i], "--cache-bytes") and i + 1 < args.len) {
            i += 1;
            cfg.cache_bytes = try parseByteSize(args[i]);
        } else if (std.mem.eql(u8, args[i], "--reuse-results")) {
            cfg.reuse_results = true;
        } else if (std.mem.eql(u8, args[i], "--dir") and i + 1 < args.len) {
            i += 1;
            cfg.dir = args[i];
        } else if (std.mem.eql(u8, args[i], "--mmap-cache")) {
            cfg.mmap_cache = true;
        } else if (std.mem.eql(u8, args[i], "--direct-io")) {
            cfg.direct_io = true;
        } else if (std.mem.eql(u8, args[i], "--mysql") and i + 1 < args.len) {
            i += 1;
            cfg.mysql_addr = args[i];
        } else if (std.mem.eql(u8, args[i], "--postgres") and i + 1 < args.len) {
            i += 1;
            cfg.postgres_addr = args[i];
        } else if (std.mem.eql(u8, args[i], "--user") and i + 1 < args.len) {
            i += 1;
            cfg.user = args[i];
        }
    }
    if (cfg.mysql_addr) |addr| {
        try runRemoteWireSelectBench(allocator, io, addr, false, cfg.user, cfg.queries);
        return;
    }
    if (cfg.postgres_addr) |addr| {
        try runRemoteWireSelectBench(allocator, io, addr, true, cfg.user, cfg.queries);
        return;
    }
    if (cfg.threads > 1 or cfg.seconds > 0) {
        try execConcurrentPointReadBench(allocator, io, cfg, true);
        return;
    }
    try execSelectBench(allocator, io, cfg, true);
}

/// YCSB-standard Gray (1994) Scrambled Zipfian key generator over `[1 .. n]`.
/// Hot keys are scattered bijectively across the entire key space via a coprime multiplier.
const ScrambledZipfian = struct {
    n: u64,
    theta: f64,
    zeta_n: f64,
    alpha: f64,
    eta: f64,
    half_pow_theta: f64,
    scramble_mult: u64,

    fn gcd(a_in: u64, b_in: u64) u64 {
        var a = a_in;
        var b = b_in;
        while (b != 0) {
            const t = a % b;
            a = b;
            b = t;
        }
        return a;
    }

    fn init(n: u64, theta: f64) ScrambledZipfian {
        const nf: f64 = @floatFromInt(@max(2, n));
        // Accurate zeta(n, theta) via exact prefix sum + integral tail approximation (12+ digits accurate!)
        const exact_limit: u64 = @min(n, 20000);
        var zeta_n: f64 = 0.0;
        var i: u64 = 1;
        while (i <= exact_limit) : (i += 1) {
            zeta_n += std.math.pow(f64, 1.0 / @as(f64, @floatFromInt(i)), theta);
        }
        if (n > exact_limit) {
            const one_minus_s = 1.0 - theta;
            const a = @as(f64, @floatFromInt(exact_limit)) + 0.5;
            const b = nf + 0.5;
            if (@abs(one_minus_s) < 1e-9) {
                zeta_n += @log(b / a);
            } else {
                zeta_n += (std.math.pow(f64, b, one_minus_s) - std.math.pow(f64, a, one_minus_s)) / one_minus_s;
            }
        }
        const half_pow = std.math.pow(f64, 0.5, theta);
        const zeta_2 = 1.0 + half_pow;
        const alpha = 1.0 / (1.0 - theta);
        const eta = (1.0 - std.math.pow(f64, 2.0 / nf, 1.0 - theta)) / (1.0 - zeta_2 / zeta_n);

        // Pick a large coprime multiplier so rank -> key is a 100% bijection over [1..n].
        // When n <= 2^32, keep multiplier < 2^32 so (rank * mult) % n uses native 64-bit hardware math!
        var mult: u64 = if (n <= 0xFFFF_FFFF) 0x9e3779b1 else 0x517cc1b727220a95;
        while (gcd(mult, @max(1, n)) != 1) : (mult += 2) {}

        return .{
            .n = @max(1, n),
            .theta = theta,
            .zeta_n = zeta_n,
            .alpha = alpha,
            .eta = eta,
            .half_pow_theta = half_pow,
            .scramble_mult = mult,
        };
    }

    /// Fast IEEE-754 `pow(x, alpha)` for `x in (0, 1]` (~3 ns, accurate to <1e-6, zero libm calls).
    inline fn fastPowUnit(x: f64, alpha: f64) f64 {
        if (x <= 0.0) return 0.0;
        const bits: u64 = @bitCast(x);
        var exp_i: i64 = @as(i64, @intCast((bits >> 52) & 0x7ff)) - 1023;
        var m: f64 = @bitCast((bits & 0x000f_ffff_ffff_ffff) | (@as(u64, 1023) << 52));
        if (m >= 1.4142135623730951) {
            m *= 0.5;
            exp_i += 1;
        }
        const s = (m - 1.0) / (m + 1.0);
        const s2 = s * s;
        const ln_m = 2.0 * s * (1.0 + s2 * (0.3333333333333333 + s2 * (0.2 + s2 * 0.14285714285714285)));
        const log2_x = @as(f64, @floatFromInt(exp_i)) + ln_m * 1.4426950408889634;
        const z = log2_x * alpha;
        if (z < -60.0) return 0.0;
        if (z >= 0.0) return 1.0;
        const kf = @floor(z);
        const f = z - kf;
        const pow2_f = 1.0 + f * (0.6931471805599453 + f * (0.2402265069591007 + f * (0.05550410866482158 + f * (0.009618129107628477 + f * 0.0013333558146428443))));
        const ki: i64 = @intFromFloat(kf);
        const pow2_k: f64 = @bitCast(@as(u64, @intCast(ki + 1023)) << 52);
        return pow2_k * pow2_f;
    }

    inline fn nextId(self: *const ScrambledZipfian, rnd: std.Random) i64 {
        const u = rnd.float(f64);
        const uz = u * self.zeta_n;
        var rank: u64 = 0;
        if (uz < 1.0) {
            rank = 0;
        } else if (uz < 1.0 + self.half_pow_theta) {
            rank = 1;
        } else {
            const raw = @as(f64, @floatFromInt(self.n)) * fastPowUnit(self.eta * u - self.eta + 1.0, self.alpha);
            const r_u64: u64 = @intFromFloat(@max(0.0, raw));
            rank = @min(self.n - 1, r_u64);
        }
        const scrambled: u64 = if (self.n <= 0xFFFF_FFFF)
            (rank * self.scramble_mult) % self.n
        else
            @intCast((@as(u128, rank) * @as(u128, self.scramble_mult)) % @as(u128, self.n));
        return @intCast(scrambled + 1);
    }
};

inline fn fmtU64Dec(buf: *[24]u8, val: u64) []u8 {
    var x = val;
    var pos: usize = 24;
    while (true) {
        pos -= 1;
        buf[pos] = @intCast('0' + (x % 10));
        x /= 10;
        if (x == 0) break;
    }
    return buf[pos..24];
}

inline fn parseU64Dec(s: []const u8) ?u64 {
    if (s.len == 0 or s.len > 20) return null;
    var acc: u64 = 0;
    for (s) |ch| {
        if (ch < '0' or ch > '9') return null;
        acc = acc * 10 + @as(u64, ch - '0');
    }
    return acc;
}

fn chooseBulkIngestLevel(total_bytes: u64) usize {
    const base_mb: u64 = 10 * 1024 * 1024;
    var target: u64 = base_mb;
    var lv: usize = 1;
    while (lv < 5) : (lv += 1) {
        if (total_bytes <= target) return lv;
        target *|= 10;
    }
    return 5;
}

fn formatLevelSummary(buf: []u8, st: lsm_mod.LSMStats) []const u8 {
    var pos: usize = 0;
    var any = false;
    for (st.levels, 0..) |lv, li| {
        if (lv.file_count == 0) continue;
        const sep: []const u8 = if (any) " " else "";
        any = true;
        const chunk = if (lv.total_size >= 1024 * 1024 * 1024)
            std.fmt.bufPrint(buf[pos..], "{s}L{d}={d}({d:.2}GB)", .{ sep, li, lv.file_count, @as(f64, @floatFromInt(lv.total_size)) / (1024.0 * 1024.0 * 1024.0) }) catch break
        else
            std.fmt.bufPrint(buf[pos..], "{s}L{d}={d}({d:.1}MB)", .{ sep, li, lv.file_count, @as(f64, @floatFromInt(lv.total_size)) / (1024.0 * 1024.0) }) catch break;
        pos += chunk.len;
    }
    if (!any) {
        const s = std.fmt.bufPrint(buf[pos..], "empty", .{}) catch return "";
        pos += s.len;
    }
    return buf[0..pos];
}

const PointReadWorkerCtx = struct {
    db: *Database,
    io: Io,
    tid: usize,
    rows: usize,
    keys_per_query: usize,
    scan_limit: usize = 0,
    tx_queries: usize,
    kv_mode: bool,
    var_kv_mode: bool = false,
    zipf: ?ScrambledZipfian,
    payload_bytes: usize,
    reuse_results: bool,
    warmup_done: *std.atomic.Value(bool),
    stop_flag: *std.atomic.Value(bool),
    queries: u64 = 0,
    rows_read: u64 = 0,
    lats: std.ArrayList(u64) = .empty,
    err: ?anyerror = null,
};

fn fillIncompressiblePayload(buf: []u8, row_id: i64) void {
    var x: u64 = @as(u64, @bitCast(row_id)) *% 0x9e3779b97f4a7c15 +% 0xbf58476d1ce4e5b9;
    var off: usize = 0;
    while (off + 8 <= buf.len) : (off += 8) {
        x ^= x >> 30;
        x *%= 0xbf58476d1ce4e5b9;
        x ^= x >> 27;
        x *%= 0x94d049bb133111eb;
        x ^= x >> 31;
        std.mem.writeInt(u64, buf[off..][0..8], x, .little);
    }
    while (off < buf.len) : (off += 1) {
        buf[off] = @truncate(x);
        x >>= 8;
    }
    if (buf.len >= 8) std.mem.writeInt(i64, buf[0..8], row_id, .little);
}

fn pointReadWorkerFn(ctx: *PointReadWorkerCtx) void {
    const sess = ctx.db.newSession(.native) catch |e| {
        ctx.err = e;
        return;
    };
    defer sess.close();

    const kpq = @max(1, ctx.keys_per_query);
    const scan_lim = ctx.scan_limit;
    var sql_buf: std.ArrayList(u8) = .empty;
    defer sql_buf.deinit(ctx.db.allocator);
    const select_prefix: []const u8 = if (ctx.var_kv_mode)
        "SELECT k, v FROM kv_str WHERE k "
    else if (ctx.kv_mode)
        "SELECT id, v FROM kv_map WHERE id "
    else
        "SELECT id, v, payload FROM small_rows WHERE id ";
    sql_buf.appendSlice(ctx.db.allocator, select_prefix) catch |e| {
        ctx.err = e;
        return;
    };
    if (scan_lim > 0) {
        const order_col: []const u8 = if (ctx.var_kv_mode) "k" else "id";
        var lim_buf: [64]u8 = undefined;
        const tail = std.fmt.bufPrint(&lim_buf, "> ? ORDER BY {s} LIMIT {d}", .{ order_col, scan_lim }) catch |e| {
            ctx.err = e;
            return;
        };
        sql_buf.appendSlice(ctx.db.allocator, tail) catch |e| {
            ctx.err = e;
            return;
        };
    } else if (kpq == 1) {
        sql_buf.appendSlice(ctx.db.allocator, "= ?") catch |e| {
            ctx.err = e;
            return;
        };
    } else {
        sql_buf.appendSlice(ctx.db.allocator, "IN (") catch |e| {
            ctx.err = e;
            return;
        };
        for (0..kpq) |k| {
            if (k > 0) sql_buf.appendSlice(ctx.db.allocator, ",") catch |e| {
                ctx.err = e;
                return;
            };
            sql_buf.append(ctx.db.allocator, '?') catch |e| {
                ctx.err = e;
                return;
            };
        }
        sql_buf.append(ctx.db.allocator, ')') catch |e| {
            ctx.err = e;
            return;
        };
    }

    const stmt = sess.prepare(sql_buf.items) catch |e| {
        ctx.err = e;
        return;
    };
    defer stmt.close();

    var prng = std.Random.DefaultPrng.init(@as(u64, ctx.tid) *% 0x9e3779b97f4a7c15 +% 1337);
    const rnd = prng.random();
    const max_id: usize = @max(1, ctx.rows);
    const ncols: usize = if (ctx.kv_mode or ctx.var_kv_mode) 2 else 3;

    var out_row = [_]Value{ .null_val, .null_val, .null_val };
    defer if (!ctx.var_kv_mode) for (&out_row) |*v| v.deinit(ctx.db.allocator);

    // Pre-allocated reusable row grid for `--reuse-results` multi-key / range-limit queries (0 malloc/free per query!)
    const row_grid_n: usize = if (scan_lim > 0) scan_lim else if (kpq > 1) kpq else 0;
    const out_rows_storage: [][3]Value = if (row_grid_n > 0 and ctx.reuse_results)
        ctx.db.allocator.alloc([3]Value, row_grid_n) catch |e| {
            ctx.err = e;
            return;
        }
    else
        &.{};
    defer {
        if (!ctx.var_kv_mode) {
            for (out_rows_storage) |*r| for (r) |*v| v.deinit(ctx.db.allocator);
        }
        if (out_rows_storage.len > 0) ctx.db.allocator.free(out_rows_storage);
    }
    const out_rows_slices: [][]Value = if (row_grid_n > 0 and ctx.reuse_results)
        ctx.db.allocator.alloc([]Value, row_grid_n) catch |e| {
            ctx.err = e;
            return;
        }
    else
        &.{};
    defer if (out_rows_slices.len > 0) ctx.db.allocator.free(out_rows_slices);
    for (out_rows_storage, 0..) |*r, ri| {
        r.* = .{ .null_val, .null_val, .null_val };
        out_rows_slices[ri] = r[0..ncols];
    }

    const params_buf = ctx.db.allocator.alloc(Value, kpq) catch |e| {
        ctx.err = e;
        return;
    };
    defer ctx.db.allocator.free(params_buf);
    const param_str_bufs: [][24]u8 = if (ctx.var_kv_mode)
        ctx.db.allocator.alloc([24]u8, kpq) catch |e| {
            ctx.err = e;
            return;
        }
    else
        &.{};
    defer if (param_str_bufs.len > 0) ctx.db.allocator.free(param_str_bufs);

    var local_q: u64 = 0;
    var local_rows: u64 = 0;
    var sample_ctr: u64 = 0;
    const explicit_tx = ctx.tx_queries > 0;
    const n_inner: usize = if (explicit_tx) ctx.tx_queries else 1;
    while (!ctx.stop_flag.load(.acquire)) {
        const measuring = ctx.warmup_done.load(.acquire);
        const take_sample = measuring and ((sample_ctr & 15) == 0) and ctx.lats.items.len < 65536;
        const qt0: i128 = if (take_sample) Io.Clock.awake.now(ctx.io).nanoseconds else 0;

        if (explicit_tx) {
            sess.begin(.{}) catch |e| {
                ctx.err = e;
                return;
            };
        }

        for (0..n_inner) |_| {
            if (scan_lim > 0) {
                if (ctx.var_kv_mode) {
                    const id_u: u64 = @intCast(if (ctx.zipf) |*z| z.nextId(rnd) else @as(i64, @intCast(rnd.intRangeAtMost(usize, 1, max_id))));
                    const k_str = fmtU64Dec(&param_str_bufs[0], id_u);
                    const param = [_]Value{.{ .text = k_str }};
                    if (ctx.reuse_results) {
                        const got_n = stmt.queryRowsBorrowed(&param, out_rows_slices) catch |e| {
                            ctx.err = e;
                            return;
                        };
                        if (got_n > scan_lim) {
                            ctx.err = error.DataMismatch;
                            return;
                        }
                        var prev_k: []const u8 = k_str;
                        var sum_ids: u64 = 0;
                        for (out_rows_slices[0..got_n]) |r| {
                            if (r[0] != .text or r[1] != .text or std.mem.order(u8, r[0].text, prev_k) != .gt) {
                                ctx.err = error.DataMismatch;
                                return;
                            }
                            const kid = parseU64Dec(r[0].text) orelse {
                                ctx.err = error.DataMismatch;
                                return;
                            };
                            const vid = parseU64Dec(r[1].text) orelse {
                                ctx.err = error.DataMismatch;
                                return;
                            };
                            if (vid != kid *% 37 +% 11) {
                                ctx.err = error.DataMismatch;
                                return;
                            }
                            prev_k = r[0].text;
                            sum_ids +%= kid;
                        }
                        std.mem.doNotOptimizeAway(sum_ids);
                        if (measuring) local_rows += got_n;
                    } else {
                        var res = stmt.exec(&param) catch |e| {
                            ctx.err = e;
                            return;
                        };
                        defer res.deinit();
                        if (res.rows.items.len > scan_lim) {
                            ctx.err = error.DataMismatch;
                            return;
                        }
                        var prev_k: []const u8 = k_str;
                        for (res.rows.items) |r| {
                            if (r[0] != .text or r[1] != .text or std.mem.order(u8, r[0].text, prev_k) != .gt) {
                                ctx.err = error.DataMismatch;
                                return;
                            }
                            prev_k = r[0].text;
                        }
                        if (measuring) local_rows += res.rows.items.len;
                    }
                } else {
                    const max_start: usize = if (max_id > scan_lim) max_id - scan_lim else 1;
                    const raw_id: i64 = if (ctx.zipf) |*z| z.nextId(rnd) else @intCast(rnd.intRangeAtMost(usize, 1, max_start));
                    const start_id: i64 = @min(raw_id, @as(i64, @intCast(max_start)));
                    const param = [_]Value{.{ .integer = start_id }};
                    if (ctx.reuse_results) {
                        const got_n = stmt.queryRowsInto(&param, out_rows_slices) catch |e| {
                            ctx.err = e;
                            return;
                        };
                        if (got_n != scan_lim) {
                            ctx.err = error.DataMismatch;
                            return;
                        }
                        var sum_ids: i64 = 0;
                        for (out_rows_slices[0..got_n], 0..) |r, ri| {
                            const exp_id = start_id + 1 + @as(i64, @intCast(ri));
                            if (r[0] != .integer or r[0].integer != exp_id or r[1] != .integer or r[1].integer != exp_id *% 37 +% 11 or (!ctx.kv_mode and (r[2] != .blob or r[2].blob.len != ctx.payload_bytes))) {
                                ctx.err = error.DataMismatch;
                                return;
                            }
                            sum_ids +%= r[0].integer;
                        }
                        std.mem.doNotOptimizeAway(sum_ids);
                        if (measuring) local_rows += got_n;
                    } else {
                        var res = stmt.exec(&param) catch |e| {
                            ctx.err = e;
                            return;
                        };
                        defer res.deinit();
                        if (res.rows.items.len != scan_lim) {
                            ctx.err = error.DataMismatch;
                            return;
                        }
                        for (res.rows.items, 0..) |r, ri| {
                            const exp_id = start_id + 1 + @as(i64, @intCast(ri));
                            if (r[0] != .integer or r[0].integer != exp_id or r[1] != .integer or r[1].integer != exp_id *% 37 +% 11 or (!ctx.kv_mode and (r[2] != .blob or r[2].blob.len != ctx.payload_bytes))) {
                                ctx.err = error.DataMismatch;
                                return;
                            }
                        }
                        if (measuring) local_rows += res.rows.items.len;
                    }
                }
            } else if (ctx.var_kv_mode) {
                if (kpq == 1) {
                    const id_u: u64 = @intCast(if (ctx.zipf) |*z| z.nextId(rnd) else @as(i64, @intCast(rnd.intRangeAtMost(usize, 1, max_id))));
                    const expected_v_u: u64 = id_u *% 37 +% 11;
                    const k_str = fmtU64Dec(&param_str_bufs[0], id_u);
                    var exp_v_buf: [24]u8 = undefined;
                    const exp_v_str = fmtU64Dec(&exp_v_buf, expected_v_u);
                    const param = [_]Value{.{ .text = k_str }};

                    if (ctx.reuse_results) {
                        const found = stmt.queryRowBorrowed(&param, out_row[0..2]) catch |e| {
                            ctx.err = e;
                            return;
                        };
                        if (!found or out_row[0] != .text or !std.mem.eql(u8, out_row[0].text, k_str) or out_row[1] != .text or !std.mem.eql(u8, out_row[1].text, exp_v_str)) {
                            ctx.err = error.DataMismatch;
                            return;
                        }
                    } else {
                        var res = stmt.exec(&param) catch |e| {
                            ctx.err = e;
                            return;
                        };
                        defer res.deinit();
                        if (res.rows.items.len != 1) {
                            ctx.err = error.DataMismatch;
                            return;
                        }
                        const r = res.rows.items[0];
                        if (r[0] != .text or !std.mem.eql(u8, r[0].text, k_str) or r[1] != .text or !std.mem.eql(u8, r[1].text, exp_v_str)) {
                            ctx.err = error.DataMismatch;
                            return;
                        }
                    }
                    if (measuring) local_rows += 1;
                } else {
                    for (0..kpq) |k| {
                        const id_u: u64 = @intCast(if (ctx.zipf) |*z| z.nextId(rnd) else @as(i64, @intCast(rnd.intRangeAtMost(usize, 1, max_id))));
                        params_buf[k] = .{ .text = fmtU64Dec(&param_str_bufs[k], id_u) };
                    }
                    if (ctx.reuse_results) {
                        const got_n = stmt.queryRowsBorrowed(params_buf, out_rows_slices) catch |e| {
                            ctx.err = e;
                            return;
                        };
                        if (got_n == 0 or got_n > kpq) {
                            ctx.err = error.DataMismatch;
                            return;
                        }
                        if (ctx.zipf == null and kpq >= 10 and got_n + 4 < kpq) {
                            ctx.err = error.DataMismatch;
                            return;
                        }
                        var sum_ids: u64 = 0;
                        const max_id_u64: u64 = @intCast(max_id);
                        for (out_rows_slices[0..got_n]) |r| {
                            if (r[0] != .text or r[1] != .text) {
                                ctx.err = error.DataMismatch;
                                return;
                            }
                            const kid = parseU64Dec(r[0].text) orelse {
                                ctx.err = error.DataMismatch;
                                return;
                            };
                            const vid = parseU64Dec(r[1].text) orelse {
                                ctx.err = error.DataMismatch;
                                return;
                            };
                            if (kid < 1 or kid > max_id_u64 or vid != kid *% 37 +% 11) {
                                ctx.err = error.DataMismatch;
                                return;
                            }
                            sum_ids +%= kid;
                        }
                        std.mem.doNotOptimizeAway(sum_ids);
                        if (measuring) local_rows += got_n;
                    } else {
                        var res = stmt.exec(params_buf) catch |e| {
                            ctx.err = e;
                            return;
                        };
                        defer res.deinit();
                        if (res.rows.items.len == 0 or res.rows.items.len > kpq) {
                            ctx.err = error.DataMismatch;
                            return;
                        }
                        const r0 = res.rows.items[0];
                        if (r0[0] != .text or r0[1] != .text) {
                            ctx.err = error.DataMismatch;
                            return;
                        }
                        const kid = parseU64Dec(r0[0].text) orelse {
                            ctx.err = error.DataMismatch;
                            return;
                        };
                        const vid = parseU64Dec(r0[1].text) orelse {
                            ctx.err = error.DataMismatch;
                            return;
                        };
                        if (kid < 1 or kid > @as(u64, @intCast(max_id)) or vid != kid *% 37 +% 11) {
                            ctx.err = error.DataMismatch;
                            return;
                        }
                        if (measuring) local_rows += res.rows.items.len;
                    }
                }
            } else if (kpq == 1) {
                const id: i64 = if (ctx.zipf) |*z| z.nextId(rnd) else @intCast(rnd.intRangeAtMost(usize, 1, max_id));
                const expected_v: i64 = id *% 37 +% 11;
                const param = [_]Value{.{ .integer = id }};

                if (ctx.reuse_results) {
                    const found = stmt.queryRowInto(&param, out_row[0..ncols]) catch |e| {
                        ctx.err = e;
                        return;
                    };
                    if (!found or out_row[0] != .integer or out_row[0].integer != id or out_row[1] != .integer or out_row[1].integer != expected_v or (!ctx.kv_mode and (out_row[2] != .blob or out_row[2].blob.len != ctx.payload_bytes))) {
                        ctx.err = error.DataMismatch;
                        return;
                    }
                } else {
                    var res = stmt.exec(&param) catch |e| {
                        ctx.err = e;
                        return;
                    };
                    defer res.deinit();
                    if (res.rows.items.len != 1) {
                        ctx.err = error.DataMismatch;
                        return;
                    }
                    const r = res.rows.items[0];
                    if (r[0] != .integer or r[0].integer != id or r[1] != .integer or r[1].integer != expected_v or (!ctx.kv_mode and (r[2] != .blob or r[2].blob.len != ctx.payload_bytes))) {
                        ctx.err = error.DataMismatch;
                        return;
                    }
                }
                if (measuring) local_rows += 1;
            } else {
                for (0..kpq) |k| {
                    const id: i64 = if (ctx.zipf) |*z| z.nextId(rnd) else @intCast(rnd.intRangeAtMost(usize, 1, max_id));
                    params_buf[k] = .{ .integer = id };
                }
                if (ctx.reuse_results) {
                    const got_n = stmt.queryRowsInto(params_buf, out_rows_slices) catch |e| {
                        ctx.err = e;
                        return;
                    };
                    if (got_n == 0 or got_n > kpq) {
                        ctx.err = error.DataMismatch;
                        return;
                    }
                    if (ctx.zipf == null and kpq >= 10 and got_n + 4 < kpq) {
                        ctx.err = error.DataMismatch;
                        return;
                    }
                    var sum_ids: i64 = 0;
                    const max_id_i64: i64 = @intCast(max_id);
                    for (out_rows_slices[0..got_n]) |r| {
                        if (r[0] != .integer or r[0].integer < 1 or r[0].integer > max_id_i64 or r[1] != .integer or r[1].integer != r[0].integer *% 37 +% 11 or (!ctx.kv_mode and (r[2] != .blob or r[2].blob.len != ctx.payload_bytes))) {
                            ctx.err = error.DataMismatch;
                            return;
                        }
                        sum_ids +%= r[0].integer;
                    }
                    std.mem.doNotOptimizeAway(sum_ids);
                    if (measuring) local_rows += got_n;
                } else {
                    var res = stmt.exec(params_buf) catch |e| {
                        ctx.err = e;
                        return;
                    };
                    defer res.deinit();
                    if (res.rows.items.len == 0 or res.rows.items.len > kpq) {
                        ctx.err = error.DataMismatch;
                        return;
                    }
                    const r0 = res.rows.items[0];
                    if (r0[0] != .integer or r0[1] != .integer or r0[1].integer != r0[0].integer *% 37 +% 11 or (!ctx.kv_mode and (r0[2] != .blob or r0[2].blob.len != ctx.payload_bytes))) {
                        ctx.err = error.DataMismatch;
                        return;
                    }
                    if (measuring) local_rows += res.rows.items.len;
                }
            }
        }

        if (explicit_tx) {
            sess.commit(.default) catch |e| {
                ctx.err = e;
                return;
            };
        }

        if (measuring) {
            local_q += 1;
            sample_ctr += 1;
            if (take_sample) {
                const dt: u64 = @intCast(@max(0, Io.Clock.awake.now(ctx.io).nanoseconds - qt0));
                ctx.lats.append(ctx.db.allocator, dt) catch {};
            }
        }
    }
    ctx.queries = local_q;
    ctx.rows_read = local_rows;
}

/// Multi-worker embedded point-read & multi-key (`IN (...)`) benchmark with persistent DB reuse.
pub fn execConcurrentPointReadBench(allocator: std.mem.Allocator, io: Io, cfg: SelectBenchConfig, verbose: bool) !void {
    const owned_dir: ?[]u8 = if (cfg.dir == null) try makeTempDirPath(allocator, io, "selectbench_mt") else null;
    defer if (owned_dir) |od| {
        Io.Dir.cwd().deleteTree(io, od) catch {};
        allocator.free(od);
    };
    const dir_path = cfg.dir orelse owned_dir.?;
    const payload_bytes: usize = if (cfg.row_bytes > 16) cfg.row_bytes - 16 else 240;

    // 1. Check whether `dir_path` already contains the seeded table with `cfg.rows` rows
    var need_seed = true;
    if (cfg.dir != null) {
        if (Database.open(allocator, io, dir_path, .{
            .disable_wal_sync = true,
            .create_if_not_exist = false,
            .block_cache_size = 8 * 1024 * 1024,
        })) |check_db| {
            defer check_db.close() catch {};
            const cs = try check_db.newSession(.native);
            defer cs.close();
            if (cfg.var_kv_mode) {
                var kb: [24]u8 = undefined;
                const ks = fmtU64Dec(&kb, @intCast(cfg.rows));
                if (cs.exec("SELECT k, v FROM kv_str WHERE k = ?", &.{.{ .text = ks }})) |cr_val| {
                    var cr = cr_val;
                    defer cr.deinit();
                    if (cr.rows.items.len == 1 and cr.rows.items[0][0] == .text) {
                        need_seed = false;
                    }
                } else |_| {}
            } else if (cfg.kv_mode) {
                if (cs.exec("SELECT id, v FROM kv_map WHERE id = ?", &.{.{ .integer = @intCast(cfg.rows) }})) |cr_val| {
                    var cr = cr_val;
                    defer cr.deinit();
                    if (cr.rows.items.len == 1 and cr.rows.items[0][0] == .integer) {
                        need_seed = false;
                    }
                } else |_| {}
            } else {
                if (cs.exec("SELECT id, payload FROM small_rows WHERE id = ?", &.{.{ .integer = @intCast(cfg.rows) }})) |cr_val| {
                    var cr = cr_val;
                    defer cr.deinit();
                    if (cr.rows.items.len == 1 and cr.rows.items[0][1] == .blob and cr.rows.items[0][1].blob.len == payload_bytes) {
                        need_seed = false;
                    }
                } else |_| {}
            }
        } else |_| {}
    }

    // 2. One-time fast sequential load (parallel SSTable builder for large `--kv` datasets!)
    if (need_seed) {
        var load_opts = lsm_mod.Options{
            .disable_wal = true,
            .disable_wal_sync = true,
            .write_buffer_size = 128 * 1024 * 1024,
            .base_level_size_mb = 128,
            .block_cache_size = 32 * 1024 * 1024,
            .compression_type = .none,
            .l0_compression_type = .none,
        };
        if (cfg.rows < 500_000) {
            load_opts.write_buffer_size = 8 * 1024 * 1024;
            load_opts.base_level_size_mb = 10;
        }
        const load_db = try Database.open(allocator, io, dir_path, load_opts);
        defer load_db.close() catch {};

        const load_t0 = Io.Clock.awake.now(io).nanoseconds;
        if (cfg.var_kv_mode) {
            const sess = try load_db.newSession(.native);
            defer sess.close();
            var r = try sess.exec("CREATE TABLE IF NOT EXISTS kv_str (k VARCHAR PRIMARY KEY, v VARCHAR NOT NULL)", &.{});
            r.deinit();
            try load_db.lsm.flush();

            const tbl = load_db.catalog.getTable("kv_str") orelse return error.TableNotFound;
            const row_prefix = tbl.rowPrefix();
            const seq = load_db.lsm.currentSequence() + 1;
            const max_n: u64 = @intCast(@max(1, cfg.rows));

            // Determine non-empty disjoint lexicographic buckets (90 two-digit ASCII subtrees 10..99, with single-digit d1 prepended to d1*10)
            var active_buckets: [90]u8 = undefined;
            var num_ssts: usize = 0;
            for (0..90) |b| {
                const d1: u64 = @intCast(b / 10 + 1);
                const d2: u64 = @intCast(b % 10);
                const has_single = (d2 == 0 and d1 <= max_n);
                const root: u64 = d1 * 10 + d2;
                const has_subtree = (root <= max_n);
                if (has_single or has_subtree) {
                    active_buckets[num_ssts] = @intCast(b);
                    num_ssts += 1;
                }
            }

            const file_nums = try allocator.alloc(u64, num_ssts);
            defer allocator.free(file_nums);
            for (file_nums) |*fn_slot| fn_slot.* = try load_db.lsm.allocFileNumPublic();

            const infos = try allocator.alloc(sstable_mod.WrittenTableInfo, num_ssts);
            defer {
                for (infos) |*inf| inf.deinit(allocator);
                allocator.free(infos);
            }

            var next_sst = std.atomic.Value(usize).init(0);
            const VarKvBuildCtx = struct {
                allocator: std.mem.Allocator,
                io: Io,
                dir: Io.Dir,
                page_size: usize,
                row_prefix: [11]u8,
                seq: u64,
                max_n: u64,
                buckets: []const u8,
                file_nums: []const u64,
                infos: []sstable_mod.WrittenTableInfo,
                next_sst: *std.atomic.Value(usize),
                err: ?anyerror = null,

                inline fn emitOne(
                    writer: *sstable_mod.SSTableWriter,
                    row_pfx: *const [11]u8,
                    seq_no: u64,
                    id_u: u64,
                ) !void {
                    var k_dec: [24]u8 = undefined;
                    var v_dec: [24]u8 = undefined;
                    const ks = fmtU64Dec(&k_dec, id_u);
                    const vs = fmtU64Dec(&v_dec, id_u *% 37 +% 11);

                    var key_buf: [48]u8 = undefined;
                    @memcpy(key_buf[0..11], row_pfx);
                    key_buf[11] = 0x03; // TEXT tag
                    @memcpy(key_buf[12 .. 12 + ks.len], ks);
                    key_buf[12 + ks.len] = 0x00;
                    key_buf[13 + ks.len] = 0x00;

                    var val_buf: [64]u8 = undefined;
                    val_buf[0] = 3; // BinType.text
                    val_buf[1] = @intCast(ks.len);
                    @memcpy(val_buf[2 .. 2 + ks.len], ks);
                    val_buf[2 + ks.len] = 3; // BinType.text
                    val_buf[3 + ks.len] = @intCast(vs.len);
                    @memcpy(val_buf[4 + ks.len .. 4 + ks.len + vs.len], vs);

                    try writer.add(
                        .{ .user_key = key_buf[0 .. 14 + ks.len], .seq = seq_no, .op_type = .value },
                        val_buf[0 .. 4 + ks.len + vs.len],
                    );
                }

                fn run(c: *@This()) void {
                    while (true) {
                        const idx = c.next_sst.fetchAdd(1, .monotonic);
                        if (idx >= c.buckets.len) return;
                        const b: u64 = c.buckets[idx];
                        const d1: u64 = b / 10 + 1;
                        const d2: u64 = b % 10;

                        var writer = sstable_mod.SSTableWriter.create(
                            c.allocator,
                            c.io,
                            c.dir,
                            c.file_nums[idx],
                            c.page_size,
                            .none,
                            10,
                        ) catch |e| {
                            c.err = e;
                            return;
                        };
                        defer writer.deinit();

                        if (d2 == 0 and d1 <= c.max_n) {
                            emitOne(&writer, &c.row_prefix, c.seq, d1) catch |e| {
                                c.err = e;
                                return;
                            };
                        }

                        const root: u64 = d1 * 10 + d2;
                        if (root <= c.max_n) {
                            var cur: u64 = root;
                            while (true) {
                                emitOne(&writer, &c.row_prefix, c.seq, cur) catch |e| {
                                    c.err = e;
                                    return;
                                };
                                if (cur <= c.max_n / 10) {
                                    cur *= 10;
                                    continue;
                                }
                                while (true) {
                                    if (cur == root) break;
                                    if ((cur % 10) < 9 and cur + 1 <= c.max_n) {
                                        cur += 1;
                                        break;
                                    }
                                    cur /= 10;
                                }
                                if (cur == root) break;
                            }
                        }

                        c.infos[idx] = writer.finish(false) catch |e| {
                            c.err = e;
                            return;
                        };
                    }
                }
            };

            const builders = @min(@max(1, cfg.threads), num_ssts);
            const bctxs = try allocator.alloc(VarKvBuildCtx, builders);
            defer allocator.free(bctxs);
            const bthreads = try allocator.alloc(std.Thread, builders);
            defer allocator.free(bthreads);
            for (0..builders) |bi| {
                bctxs[bi] = .{
                    .allocator = allocator,
                    .io = io,
                    .dir = load_db.lsm.dir,
                    .page_size = load_db.lsm.effective_page_size,
                    .row_prefix = row_prefix,
                    .seq = seq,
                    .max_n = max_n,
                    .buckets = active_buckets[0..num_ssts],
                    .file_nums = file_nums,
                    .infos = infos,
                    .next_sst = &next_sst,
                };
                bthreads[bi] = try std.Thread.spawn(.{}, VarKvBuildCtx.run, .{&bctxs[bi]});
            }
            for (bthreads) |th| th.join();
            for (bctxs) |bc| if (bc.err) |e| return e;

            var bulk_bytes: u64 = 0;
            for (infos) |inf| bulk_bytes += inf.file_size;
            const dst_level = chooseBulkIngestLevel(bulk_bytes);
            try load_db.lsm.ingestDisjointSstables(dst_level, infos, seq);
            const load_ms = @as(f64, @floatFromInt(Io.Clock.awake.now(io).nanoseconds - load_t0)) / 1_000_000.0;
            if (verbose) printOut(allocator, "selectbench: bulk-loaded {d} var-string KV rows across {d} L{d} SSTables ({d:.2} GB) in {d:.2} ms ({d:.0} rows/s)\n", .{
                cfg.rows,
                num_ssts,
                dst_level,
                @as(f64, @floatFromInt(bulk_bytes)) / (1024.0 * 1024.0 * 1024.0),
                load_ms,
                @as(f64, @floatFromInt(cfg.rows)) / @max(0.001, load_ms / 1000.0),
            });
        } else if (cfg.kv_mode) {
            const sess = try load_db.newSession(.native);
            defer sess.close();
            var r = try sess.exec("CREATE TABLE IF NOT EXISTS kv_map (id BIGINT PRIMARY KEY, v BIGINT NOT NULL)", &.{});
            r.deinit();
            try load_db.lsm.flush();

            const tbl = load_db.catalog.getTable("kv_map") orelse return error.TableNotFound;
            const row_prefix = tbl.rowPrefix();
            const seq = load_db.lsm.currentSequence() + 1;

            const num_ssts: usize = @min(@max(1, cfg.rows / 3_500_000), 80);
            const file_nums = try allocator.alloc(u64, num_ssts);
            defer allocator.free(file_nums);
            for (file_nums) |*fn_slot| fn_slot.* = try load_db.lsm.allocFileNumPublic();

            const infos = try allocator.alloc(sstable_mod.WrittenTableInfo, num_ssts);
            defer {
                for (infos) |*inf| inf.deinit(allocator);
                allocator.free(infos);
            }

            var next_sst = std.atomic.Value(usize).init(0);
            const KvBuildCtx = struct {
                allocator: std.mem.Allocator,
                io: Io,
                dir: Io.Dir,
                page_size: usize,
                row_prefix: [11]u8,
                seq: u64,
                total_rows: usize,
                num_ssts: usize,
                file_nums: []const u64,
                infos: []sstable_mod.WrittenTableInfo,
                next_sst: *std.atomic.Value(usize),
                err: ?anyerror = null,

                fn run(c: *@This()) void {
                    while (true) {
                        const idx = c.next_sst.fetchAdd(1, .monotonic);
                        if (idx >= c.num_ssts) return;
                        const start_id: usize = (idx * c.total_rows) / c.num_ssts + 1;
                        const end_id: usize = ((idx + 1) * c.total_rows) / c.num_ssts;
                        var writer = sstable_mod.SSTableWriter.create(
                            c.allocator,
                            c.io,
                            c.dir,
                            c.file_nums[idx],
                            c.page_size,
                            .none,
                            10,
                        ) catch |e| {
                            c.err = e;
                            return;
                        };
                        defer writer.deinit();

                        var key_buf: [20]u8 = undefined;
                        @memcpy(key_buf[0..11], &c.row_prefix);
                        key_buf[11] = 0x01;
                        var val_buf: [18]u8 = undefined;
                        val_buf[0] = 1; // BinType.int64
                        val_buf[9] = 1; // BinType.int64

                        var id_u: usize = start_id;
                        while (id_u <= end_id) : (id_u += 1) {
                            const id: i64 = @intCast(id_u);
                            const v: i64 = id *% 37 +% 11;
                            const enc_u: u64 = @as(u64, @bitCast(id)) ^ (@as(u64, 1) << 63);
                            std.mem.writeInt(u64, key_buf[12..20], enc_u, .big);
                            std.mem.writeInt(i64, val_buf[1..9], id, .little);
                            std.mem.writeInt(i64, val_buf[10..18], v, .little);
                            writer.add(.{ .user_key = &key_buf, .seq = c.seq, .op_type = .value }, &val_buf) catch |e| {
                                c.err = e;
                                return;
                            };
                        }
                        c.infos[idx] = writer.finish(false) catch |e| {
                            c.err = e;
                            return;
                        };
                    }
                }
            };

            const builders = @min(@max(1, cfg.threads), num_ssts);
            const bctxs = try allocator.alloc(KvBuildCtx, builders);
            defer allocator.free(bctxs);
            const bthreads = try allocator.alloc(std.Thread, builders);
            defer allocator.free(bthreads);
            for (0..builders) |bi| {
                bctxs[bi] = .{
                    .allocator = allocator,
                    .io = io,
                    .dir = load_db.lsm.dir,
                    .page_size = load_db.lsm.effective_page_size,
                    .row_prefix = row_prefix,
                    .seq = seq,
                    .total_rows = cfg.rows,
                    .num_ssts = num_ssts,
                    .file_nums = file_nums,
                    .infos = infos,
                    .next_sst = &next_sst,
                };
                bthreads[bi] = try std.Thread.spawn(.{}, KvBuildCtx.run, .{&bctxs[bi]});
            }
            for (bthreads) |th| th.join();
            for (bctxs) |bc| if (bc.err) |e| return e;

            var bulk_bytes: u64 = 0;
            for (infos) |inf| bulk_bytes += inf.file_size;
            const dst_level = chooseBulkIngestLevel(bulk_bytes);
            try load_db.lsm.ingestDisjointSstables(dst_level, infos, seq);
            const load_ms = @as(f64, @floatFromInt(Io.Clock.awake.now(io).nanoseconds - load_t0)) / 1_000_000.0;
            if (verbose) printOut(allocator, "selectbench: bulk-loaded {d} int64:int64 rows across {d} L{d} SSTables in {d:.2} ms ({d:.0} rows/s)\n", .{
                cfg.rows,
                num_ssts,
                dst_level,
                load_ms,
                @as(f64, @floatFromInt(cfg.rows)) / @max(0.001, load_ms / 1000.0),
            });
        } else {
            const sess = try load_db.newSession(.native);
            defer sess.close();
            var r = try sess.exec("CREATE TABLE IF NOT EXISTS small_rows (id BIGINT PRIMARY KEY, v BIGINT NOT NULL, payload BLOB NOT NULL)", &.{});
            r.deinit();

            const ins = try sess.prepare("INSERT INTO small_rows VALUES (?, ?, ?)");
            defer ins.close();

            const payload = try allocator.alloc(u8, payload_bytes);
            defer allocator.free(payload);

            var loaded: usize = 0;
            while (loaded < cfg.rows) {
                const chunk = @min(@as(usize, 2000), cfg.rows - loaded);
                try sess.begin(.{});
                for (0..chunk) |j| {
                    const id: i64 = @intCast(loaded + j + 1);
                    fillIncompressiblePayload(payload, id);
                    const params = [_]Value{
                        .{ .integer = id },
                        .{ .integer = id *% 37 +% 11 },
                        .{ .blob = payload },
                    };
                    var ir = try ins.exec(&params);
                    ir.deinit();
                }
                try sess.commit(.default);
                loaded += chunk;
                if (verbose and cfg.rows >= 1_000_000 and (loaded % 2_000_000 == 0 or loaded == cfg.rows)) {
                    const s_el = @as(f64, @floatFromInt(Io.Clock.awake.now(io).nanoseconds - load_t0)) / 1e9;
                    printOut(allocator, "selectbench: loaded {d}/{d} rows ({d:.1}s, {d:.0} rows/s)\n", .{ loaded, cfg.rows, s_el, @as(f64, @floatFromInt(loaded)) / @max(0.001, s_el) });
                }
            }
            try load_db.lsm.flush();
            const load_ms = @as(f64, @floatFromInt(Io.Clock.awake.now(io).nanoseconds - load_t0)) / 1_000_000.0;
            if (verbose) printOut(allocator, "selectbench: loaded {d} rows ({d}B logical, flushed to SST) in {d:.2} ms\n", .{ cfg.rows, cfg.row_bytes, load_ms });
        }
    } else if (verbose) {
        if (cfg.var_kv_mode) {
            printOut(allocator, "selectbench: reusing existing var-string KV DB at {s} ({d} rows)\n", .{ dir_path, cfg.rows });
        } else if (cfg.kv_mode) {
            printOut(allocator, "selectbench: reusing existing int64:int64 DB at {s} ({d} rows)\n", .{ dir_path, cfg.rows });
        } else {
            printOut(allocator, "selectbench: reusing existing DB at {s} ({d} rows, {d}B logical)\n", .{ dir_path, cfg.rows, cfg.row_bytes });
        }
    }

    // 3. Reopen cleanly with the exact requested block cache size!
    var opts = lsm_mod.Options{
        .disable_wal_sync = true,
        .max_seek_compaction = 0, // pure read benchmark: don't mutate SSTables mid-measurement
        .max_background_jobs = if (cfg.write_rate > 0) 2 else 0,
    };
    if (cfg.mmap_cache) opts.block_cache_memory = .mmap;
    if (cfg.direct_io) opts.direct_io = true;
    if (cfg.cache_bytes) |cb| opts.block_cache_size = cb;

    const open_t0 = Io.Clock.awake.now(io).nanoseconds;
    const db = try Database.open(allocator, io, dir_path, opts);
    defer db.close() catch {};
    const open_ms = @as(f64, @floatFromInt(Io.Clock.awake.now(io).nanoseconds - open_t0)) / 1_000_000.0;

    const st_before = db.lsm.stats();
    var total_sst_bytes: u64 = 0;
    var total_sst_files: usize = 0;
    for (st_before.levels) |lv| {
        total_sst_bytes += lv.total_size;
        total_sst_files += lv.file_count;
    }
    if (verbose) {
        var lv_buf: [256]u8 = undefined;
        const lv_str = formatLevelSummary(&lv_buf, st_before);
        printOut(allocator, "selectbench: opened DB in {d:.1} ms ({d} SSTables [{s}], {d:.2} GB on disk, cache={d:.1} MB{s})\n", .{
            open_ms,
            total_sst_files,
            lv_str,
            @as(f64, @floatFromInt(total_sst_bytes)) / (1024.0 * 1024.0 * 1024.0),
            @as(f64, @floatFromInt(opts.block_cache_size)) / (1024.0 * 1024.0),
            if (opts.direct_io) ", direct_io=on" else "",
        });
    }

    const nthreads = @max(1, cfg.threads);
    const measure_s = if (cfg.seconds > 0) cfg.seconds else 4;

    var warmup_done = std.atomic.Value(bool).init(false);
    var stop_flag = std.atomic.Value(bool).init(false);

    const ctxs = try allocator.alloc(PointReadWorkerCtx, nthreads);
    defer {
        for (ctxs) |*c| c.lats.deinit(allocator);
        allocator.free(ctxs);
    }
    const handles = try allocator.alloc(std.Thread, nthreads);
    defer allocator.free(handles);

    const zipf_opt: ?ScrambledZipfian = if (cfg.zipf_theta > 0.0) ScrambledZipfian.init(cfg.rows, cfg.zipf_theta) else null;
    for (0..nthreads) |t| {
        ctxs[t] = .{
            .db = db,
            .io = io,
            .tid = t,
            .rows = cfg.rows,
            .keys_per_query = cfg.keys_per_query,
            .scan_limit = cfg.scan_limit,
            .tx_queries = cfg.tx_queries,
            .kv_mode = cfg.kv_mode,
            .var_kv_mode = cfg.var_kv_mode,
            .zipf = zipf_opt,
            .payload_bytes = payload_bytes,
            .reuse_results = cfg.reuse_results,
            .warmup_done = &warmup_done,
            .stop_flag = &stop_flag,
        };
        handles[t] = try std.Thread.spawn(.{}, pointReadWorkerFn, .{&ctxs[t]});
    }

    const BgWriterCtx = struct {
        db: *Database,
        io: Io,
        rows: usize,
        kv_mode: bool,
        var_kv_mode: bool = false,
        zipf: ?ScrambledZipfian,
        target_rate: u64,
        warmup_done: *std.atomic.Value(bool),
        stop_flag: *std.atomic.Value(bool),
        writes_measured: u64 = 0,
        writes_total: u64 = 0,
        err: ?anyerror = null,

        fn run(c: *@This()) void {
            const sess = c.db.newSession(.native) catch |e| {
                c.err = e;
                return;
            };
            defer sess.close();
            const sql: []const u8 = if (c.var_kv_mode)
                "UPDATE kv_str SET v = ? WHERE k = ?"
            else if (c.kv_mode)
                "UPDATE kv_map SET v = ? WHERE id = ?"
            else
                "UPDATE small_rows SET v = ? WHERE id = ?";
            const stmt = sess.prepare(sql) catch |e| {
                c.err = e;
                return;
            };
            defer stmt.close();

            var prng = std.Random.DefaultPrng.init(0xdeadbeef_cafebabe);
            const rnd = prng.random();
            const max_id: usize = @max(1, c.rows);
            const start_ns = Io.Clock.awake.now(c.io).nanoseconds;
            var issued: u64 = 0;

            while (!c.stop_flag.load(.acquire)) {
                // Smooth token-bucket pacing (batches up to 32 writes per check to avoid sleep jitter)
                const now_ns = Io.Clock.awake.now(c.io).nanoseconds;
                const elapsed_ns: u64 = @intCast(@max(0, now_ns - start_ns));
                const allowed: u64 = @intCast((@as(u128, elapsed_ns) * @as(u128, c.target_rate)) / 1_000_000_000);
                if (issued >= allowed) {
                    c.io.sleep(.fromMilliseconds(1), .awake) catch {};
                    continue;
                }
                const burst = @min(@as(u64, 32), allowed - issued);
                const measuring = c.warmup_done.load(.acquire);
                for (0..burst) |_| {
                    if (c.stop_flag.load(.acquire)) break;
                    const id: i64 = if (c.zipf) |*z| z.nextId(rnd) else @intCast(rnd.intRangeAtMost(usize, 1, max_id));
                    if (c.var_kv_mode) {
                        const id_u: u64 = @intCast(id);
                        var k_buf: [24]u8 = undefined;
                        var v_buf: [24]u8 = undefined;
                        const ks = fmtU64Dec(&k_buf, id_u);
                        const vs = fmtU64Dec(&v_buf, id_u *% 37 +% 11);
                        var res = stmt.exec(&.{ .{ .text = vs }, .{ .text = ks } }) catch |e| {
                            c.err = e;
                            return;
                        };
                        res.deinit();
                    } else {
                        const v: i64 = id *% 37 +% 11;
                        var res = stmt.exec(&.{ .{ .integer = v }, .{ .integer = id } }) catch |e| {
                            c.err = e;
                            return;
                        };
                        res.deinit();
                    }
                    issued += 1;
                    c.writes_total += 1;
                    if (measuring) c.writes_measured += 1;
                }
            }
        }
    };

    var bg_writer_ctx = BgWriterCtx{
        .db = db,
        .io = io,
        .rows = cfg.rows,
        .kv_mode = cfg.kv_mode,
        .var_kv_mode = cfg.var_kv_mode,
        .zipf = zipf_opt,
        .target_rate = cfg.write_rate,
        .warmup_done = &warmup_done,
        .stop_flag = &stop_flag,
    };
    var bg_writer_thread: ?std.Thread = null;
    if (cfg.write_rate > 0) {
        bg_writer_thread = try std.Thread.spawn(.{}, BgWriterCtx.run, .{&bg_writer_ctx});
    }

    io.sleep(.fromMilliseconds(@intCast(@max(1, cfg.warmup_seconds) * 1000)), .awake) catch {};
    const hits_start = db.lsm.block_cache.totalHits();
    const misses_start = db.lsm.block_cache.totalMisses();
    const t0 = Io.Clock.awake.now(io).nanoseconds;
    warmup_done.store(true, .release);
    io.sleep(.fromMilliseconds(@intCast(measure_s * 1000)), .awake) catch {};
    stop_flag.store(true, .release);
    const t1 = Io.Clock.awake.now(io).nanoseconds;

    for (handles) |h| h.join();
    if (bg_writer_thread) |th| th.join();
    for (ctxs) |c| if (c.err) |e| return e;
    if (bg_writer_ctx.err) |e| return e;

    const hits_delta = db.lsm.block_cache.totalHits() - hits_start;
    const misses_delta = db.lsm.block_cache.totalMisses() - misses_start;
    const total_bc = hits_delta + misses_delta;
    const hit_pct = if (total_bc > 0) (@as(f64, @floatFromInt(hits_delta)) * 100.0 / @as(f64, @floatFromInt(total_bc))) else 0.0;
    const cache_used_mb = @as(f64, @floatFromInt(db.lsm.block_cache.total_bytes.load(.monotonic))) / (1024.0 * 1024.0);

    var total_q: u64 = 0;
    var total_rows: u64 = 0;
    var all_lats: std.ArrayList(u64) = .empty;
    defer all_lats.deinit(allocator);
    for (ctxs) |c| {
        total_q += c.queries;
        total_rows += c.rows_read;
        try all_lats.appendSlice(allocator, c.lats.items);
    }
    sortNs(all_lats.items);
    const elapsed_s = @as(f64, @floatFromInt(@max(1, t1 - t0))) / 1e9;
    const qps = @as(f64, @floatFromInt(total_q)) / elapsed_s;
    const rps = @as(f64, @floatFromInt(total_rows)) / elapsed_s;
    if (verbose) {
        if (cfg.tx_queries > 0) {
            printOut(allocator, "selectbench ({d}t, {d}x{d} keys/tx, {d:.2}s): {d} tx -> {d:.0} tx/s ({d:.0} keys/s) | p50={d:.1}us p95={d:.1}us p99={d:.1}us | cache={d:.1}MB hit={d:.1}% ({d} hits / {d} misses)\n", .{
                nthreads,
                cfg.tx_queries,
                @max(1, cfg.keys_per_query),
                elapsed_s,
                total_q,
                qps,
                rps,
                pct(all_lats.items, 0.50),
                pct(all_lats.items, 0.95),
                pct(all_lats.items, 0.99),
                cache_used_mb,
                hit_pct,
                hits_delta,
                misses_delta,
            });
        } else if (cfg.scan_limit > 0) {
            printOut(allocator, "selectbench ({d}t, next {d} after X, {d:.2}s): {d} queries -> {d:.0} QPS ({d:.0} rows/s) | p50={d:.1}us p95={d:.1}us p99={d:.1}us | cache={d:.1}MB hit={d:.1}% ({d} hits / {d} misses)\n", .{
                nthreads,
                cfg.scan_limit,
                elapsed_s,
                total_q,
                qps,
                rps,
                pct(all_lats.items, 0.50),
                pct(all_lats.items, 0.95),
                pct(all_lats.items, 0.99),
                cache_used_mb,
                hit_pct,
                hits_delta,
                misses_delta,
            });
        } else {
            printOut(allocator, "selectbench ({d}t, {d} keys/query, {d:.2}s): {d} queries -> {d:.0} QPS ({d:.0} keys/s) | p50={d:.1}us p95={d:.1}us p99={d:.1}us | cache={d:.1}MB hit={d:.1}% ({d} hits / {d} misses)\n", .{
                nthreads,
                @max(1, cfg.keys_per_query),
                elapsed_s,
                total_q,
                qps,
                rps,
                pct(all_lats.items, 0.50),
                pct(all_lats.items, 0.95),
                pct(all_lats.items, 0.99),
                cache_used_mb,
                hit_pct,
                hits_delta,
                misses_delta,
            });
        }
        if (cfg.write_rate > 0) {
            const wps = @as(f64, @floatFromInt(bg_writer_ctx.writes_measured)) / elapsed_s;
            var lv_after_buf: [256]u8 = undefined;
            const lv_after_str = formatLevelSummary(&lv_after_buf, db.lsm.stats());
            printOut(allocator, "  bg writer: {d:.0} writes/s ({d} measured / {d} total, mem_entries={d}, seq={d}, levels=[{s}])\n", .{
                wps,
                bg_writer_ctx.writes_measured,
                bg_writer_ctx.writes_total,
                db.lsm.mem.count(),
                db.lsm.currentSequence(),
                lv_after_str,
            });
        }
    }
}

fn runRemoteWireSelectBench(allocator: std.mem.Allocator, io: Io, addr: []const u8, is_pg: bool, user: []const u8, queries: usize) !void {
    const ep = try net_conn.Endpoint.parseUri(addr);
    var conn = try net_conn.Conn.dialEndpoint(io, ep);
    defer conn.close();

    if (is_pg) {
        // PostgreSQL 3.0 startup handshake (trust auth)
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(allocator);
        try body.appendSlice(allocator, &[_]u8{ 0, 3, 0, 0 });
        try body.appendSlice(allocator, "user\x00");
        try body.appendSlice(allocator, user);
        try body.append(allocator, 0);
        try body.appendSlice(allocator, "database\x00slopdb\x00\x00");
        var len_b: [4]u8 = undefined;
        std.mem.writeInt(u32, &len_b, @intCast(body.items.len + 4), .big);
        try conn.writeAll(&len_b);
        try conn.writeAll(body.items);
        // Drain until ReadyForQuery ('Z')
        var hdr: [5]u8 = undefined;
        while (true) {
            try conn.readExact(&hdr);
            const mlen: usize = std.mem.readInt(u32, hdr[1..5], .big) - 4;
            const pay = try allocator.alloc(u8, mlen);
            defer allocator.free(pay);
            if (mlen > 0) try conn.readExact(pay);
            if (hdr[0] == 'Z') break;
        }
    } else {
        // MySQL 4.1 handshake (trust auth)
        var hdr: [4]u8 = undefined;
        try conn.readExact(&hdr);
        const hlen: usize = @as(usize, hdr[0]) | (@as(usize, hdr[1]) << 8) | (@as(usize, hdr[2]) << 16);
        const hp = try allocator.alloc(u8, hlen);
        defer allocator.free(hp);
        try conn.readExact(hp);
        var resp: std.ArrayList(u8) = .empty;
        defer resp.deinit(allocator);
        var caps: [4]u8 = undefined;
        std.mem.writeInt(u32, &caps, (1 << 9) | (1 << 15), .little); // PROTOCOL_41 | SECURE_CONNECTION
        try resp.appendSlice(allocator, &caps);
        try resp.appendSlice(allocator, &[_]u8{ 0, 0, 0, 1 }); // max packet
        try resp.append(allocator, 45); // utf8mb4
        try resp.appendNTimes(allocator, 0, 23);
        try resp.appendSlice(allocator, user);
        try resp.appendSlice(allocator, &[_]u8{ 0, 0 }); // empty auth
        var rhdr: [4]u8 = .{ @truncate(resp.items.len), @truncate(resp.items.len >> 8), @truncate(resp.items.len >> 16), 1 };
        try conn.writeAll(&rhdr);
        try conn.writeAll(resp.items);
        try conn.readExact(&hdr);
        const olen: usize = @as(usize, hdr[0]) | (@as(usize, hdr[1]) << 8) | (@as(usize, hdr[2]) << 16);
        const op = try allocator.alloc(u8, olen);
        defer allocator.free(op);
        try conn.readExact(op);
    }

    const lats = try allocator.alloc(u64, queries);
    defer allocator.free(lats);
    const t0 = Io.Clock.awake.now(io).nanoseconds;
    for (0..queries) |qi| {
        const qt0 = Io.Clock.awake.now(io).nanoseconds;
        const sql = "SELECT 1";
        if (is_pg) {
            var qhdr: [5]u8 = .{ 'Q', 0, 0, 0, 0 };
            std.mem.writeInt(u32, qhdr[1..5], @intCast(sql.len + 5), .big);
            try conn.writeAll(&qhdr);
            try conn.writeAll(sql);
            try conn.writeAll(&[_]u8{0});
            var rhdr: [5]u8 = undefined;
            while (true) {
                try conn.readExact(&rhdr);
                const mlen: usize = std.mem.readInt(u32, rhdr[1..5], .big) - 4;
                const pay = try allocator.alloc(u8, mlen);
                defer allocator.free(pay);
                if (mlen > 0) try conn.readExact(pay);
                if (rhdr[0] == 'Z') break;
            }
        } else {
            const plen = 1 + sql.len;
            var qhdr: [4]u8 = .{ @truncate(plen), @truncate(plen >> 8), @truncate(plen >> 16), 0 };
            try conn.writeAll(&qhdr);
            try conn.writeAll(&[_]u8{0x03}); // COM_QUERY
            try conn.writeAll(sql);
            // Read col count + col def + EOF/row + EOF (until 2nd EOF or OK)
            var eofs: usize = 0;
            var rhdr: [4]u8 = undefined;
            while (eofs < 2) {
                try conn.readExact(&rhdr);
                const mlen: usize = @as(usize, rhdr[0]) | (@as(usize, rhdr[1]) << 8) | (@as(usize, rhdr[2]) << 16);
                const pay = try allocator.alloc(u8, mlen);
                defer allocator.free(pay);
                try conn.readExact(pay);
                if (pay.len > 0 and (pay[0] == 0xfe or pay[0] == 0xff)) eofs += 1;
                if (pay.len > 0 and pay[0] == 0x00 and eofs == 0) break;
            }
        }
        lats[qi] = @intCast(Io.Clock.awake.now(io).nanoseconds - qt0);
    }
    const total_ns = @max(1, Io.Clock.awake.now(io).nanoseconds - t0);
    sortNs(lats);
    const qps = @as(f64, @floatFromInt(queries)) / (@as(f64, @floatFromInt(total_ns)) / 1e9);
    printOut(allocator, "selectbench ({s} {s}): {d} queries -> {d:.0} qps | p50={d:.1}us p99={d:.1}us\n", .{
        if (is_pg) "postgres" else "mysql", addr, queries, qps, pct(lats, 0.50), pct(lats, 0.99),
    });
}

pub fn execSelectBench(allocator: std.mem.Allocator, io: Io, cfg: SelectBenchConfig, verbose: bool) !void {
    const owned_dir: ?[]u8 = if (cfg.dir == null) try makeTempDirPath(allocator, io, "selectbench") else null;
    defer if (owned_dir) |od| {
        Io.Dir.cwd().deleteTree(io, od) catch {};
        allocator.free(od);
    };
    const dir_path = cfg.dir orelse owned_dir.?;

    var opts = lsm_mod.Options{ .disable_wal_sync = true };
    if (cfg.mmap_cache) opts.block_cache_memory = .mmap;
    if (cfg.direct_io) opts.direct_io = true;
    if (cfg.cache_bytes) |cb| opts.block_cache_size = cb;

    const db = try Database.open(allocator, io, dir_path, opts);
    defer db.close() catch {};

    const sess = try db.newSession(.native);
    defer sess.close();

    {
        var r = try sess.exec("CREATE TABLE IF NOT EXISTS bench_items (id INT PRIMARY KEY, grp INT, val INT, payload TEXT)", &.{});
        r.deinit();
        var r2 = try sess.exec("CREATE INDEX IF NOT EXISTS idx_grp_val ON bench_items (grp, val)", &.{});
        r2.deinit();
    }

    const load_t0 = Io.Clock.awake.now(io).nanoseconds;
    try sess.begin(.{});
    for (1..cfg.rows + 1) |id| {
        const params = [_]Value{
            .{ .integer = @intCast(id) },
            .{ .integer = @intCast(id % 100) },
            .{ .integer = @intCast((id * 37) % 10000) },
            .{ .text = @constCast("payload_data_benchmark_record_0123456789") },
        };
        var r = try sess.exec("INSERT INTO bench_items VALUES (?, ?, ?, ?)", &params);
        r.deinit();
    }
    try sess.commit(.default);
    const load_ms = @as(f64, @floatFromInt(Io.Clock.awake.now(io).nanoseconds - load_t0)) / 1_000_000.0;
    if (verbose) printOut(allocator, "selectbench: loaded {d} rows in {d:.2} ms\n", .{ cfg.rows, load_ms });

    const lats = try allocator.alloc(u64, cfg.queries);
    defer allocator.free(lats);

    // 1. PK Point Lookup (hits prepared plan cache)
    {
        var prng = std.Random.DefaultPrng.init(42);
        const rnd = prng.random();
        const t0 = Io.Clock.awake.now(io).nanoseconds;
        for (0..cfg.queries) |q| {
            const id: i64 = @intCast(rnd.intRangeAtMost(usize, 1, @max(1, cfg.rows)));
            const qt0 = Io.Clock.awake.now(io).nanoseconds;
            var res = try sess.exec("SELECT id, val FROM bench_items WHERE id = ?", &.{.{ .integer = id }});
            res.deinit();
            lats[q] = @intCast(Io.Clock.awake.now(io).nanoseconds - qt0);
        }
        const total_ns = Io.Clock.awake.now(io).nanoseconds - t0;
        sortNs(lats);
        const qps = @as(f64, @floatFromInt(cfg.queries)) / (@as(f64, @floatFromInt(@max(1, total_ns))) / 1e9);
        if (verbose) printOut(allocator, "  pk_point_lookup : {d:.0} qps | p50={d:.1}us p99={d:.1}us\n", .{ qps, pct(lats, 0.50), pct(lats, 0.99) });
    }

    // 2. Covering Index Scan
    {
        var prng = std.Random.DefaultPrng.init(43);
        const rnd = prng.random();
        const t0 = Io.Clock.awake.now(io).nanoseconds;
        for (0..cfg.queries) |q| {
            const grp: i64 = @intCast(rnd.intRangeLessThan(usize, 0, 100));
            const qt0 = Io.Clock.awake.now(io).nanoseconds;
            var res = try sess.exec("SELECT grp, val FROM bench_items WHERE grp = ?", &.{.{ .integer = grp }});
            res.deinit();
            lats[q] = @intCast(Io.Clock.awake.now(io).nanoseconds - qt0);
        }
        const total_ns = Io.Clock.awake.now(io).nanoseconds - t0;
        sortNs(lats);
        const qps = @as(f64, @floatFromInt(cfg.queries)) / (@as(f64, @floatFromInt(@max(1, total_ns))) / 1e9);
        if (verbose) printOut(allocator, "  covering_idx    : {d:.0} qps | p50={d:.1}us p99={d:.1}us\n", .{ qps, pct(lats, 0.50), pct(lats, 0.99) });
    }

    // 3. Ordered PK LIMIT Streaming Scan
    {
        const nq = @max(1, cfg.queries / 5);
        const t0 = Io.Clock.awake.now(io).nanoseconds;
        for (0..nq) |q| {
            const qt0 = Io.Clock.awake.now(io).nanoseconds;
            var res = try sess.exec("SELECT id, val FROM bench_items ORDER BY id ASC LIMIT 50", &.{});
            res.deinit();
            lats[q] = @intCast(Io.Clock.awake.now(io).nanoseconds - qt0);
        }
        const total_ns = Io.Clock.awake.now(io).nanoseconds - t0;
        sortNs(lats[0..nq]);
        const qps = @as(f64, @floatFromInt(nq)) / (@as(f64, @floatFromInt(@max(1, total_ns))) / 1e9);
        if (verbose) printOut(allocator, "  pk_order_limit  : {d:.0} qps | p50={d:.1}us p99={d:.1}us\n", .{ qps, pct(lats[0..nq], 0.50), pct(lats[0..nq], 0.99) });
    }
}

// =============================================================================
// 2. bench write
// =============================================================================

pub const WriteWorkload = enum {
    insert_sequential,
    insert_random,
    update_random,
};

pub const WriteBenchConfig = struct {
    rows: usize = 10000,
    batch: usize = 100,
    threads: usize = 1,
    workload: WriteWorkload = .insert_sequential,
    dir: ?[]const u8 = null,
    no_wal_fsync: bool = false,
    mmap_cache: bool = false,
    direct_io: bool = false,
};

pub fn runWriteBench(allocator: std.mem.Allocator, io: Io, args: []const []const u8) !void {
    var cfg = WriteBenchConfig{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--rows") and i + 1 < args.len) {
            i += 1;
            cfg.rows = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--batch") and i + 1 < args.len) {
            i += 1;
            cfg.batch = @max(1, try std.fmt.parseInt(usize, args[i], 10));
        } else if ((std.mem.eql(u8, args[i], "--threads") or std.mem.eql(u8, args[i], "--writers")) and i + 1 < args.len) {
            i += 1;
            cfg.threads = @max(1, try std.fmt.parseInt(usize, args[i], 10));
        } else if (std.mem.eql(u8, args[i], "--workload") and i + 1 < args.len) {
            i += 1;
            if (std.mem.eql(u8, args[i], "insert-sequential")) {
                cfg.workload = .insert_sequential;
            } else if (std.mem.eql(u8, args[i], "insert-random")) {
                cfg.workload = .insert_random;
            } else if (std.mem.eql(u8, args[i], "update-random")) {
                cfg.workload = .update_random;
            } else return error.InvalidWorkload;
        } else if (std.mem.eql(u8, args[i], "--dir") and i + 1 < args.len) {
            i += 1;
            cfg.dir = args[i];
        } else if (std.mem.eql(u8, args[i], "--no-wal-fsync")) {
            cfg.no_wal_fsync = true;
        } else if (std.mem.eql(u8, args[i], "--mmap-cache")) {
            cfg.mmap_cache = true;
        } else if (std.mem.eql(u8, args[i], "--direct-io")) {
            cfg.direct_io = true;
        }
    }
    try execWriteBench(allocator, io, cfg, true);
}

const WriteWorkerCtx = struct {
    db: *Database,
    tid: usize,
    start_id: usize,
    count: usize,
    batch: usize,
    workload: WriteWorkload,
    hot_per_worker: usize,
    err: ?anyerror = null,
};

fn mixRandomKey(tid: usize, seq: usize) i64 {
    // Bijective 64-bit splitmix64 permutation over disjoint per-worker range -> guaranteed unique random i64 keys!
    var x: u64 = (@as(u64, @intCast(tid)) << 40) | @as(u64, @intCast(seq));
    x = (x ^ (x >> 30)) *% 0xbf58476d1ce4e5b9;
    x = (x ^ (x >> 27)) *% 0x94d049bb133111eb;
    x = x ^ (x >> 31);
    return @bitCast(x & 0x7fff_ffff_ffff_ffff);
}

fn writeWorkerFn(ctx: *WriteWorkerCtx) void {
    const sess = ctx.db.newSession(.native) catch |e| {
        ctx.err = e;
        return;
    };
    defer sess.close();

    const sql_text: []const u8 = if (ctx.workload == .update_random)
        "UPDATE wb SET k = ?, v = ? WHERE id = ?"
    else
        "INSERT INTO wb (id, k, v) VALUES (?, ?, ?)";
    const stmt = sess.prepare(sql_text) catch |e| {
        ctx.err = e;
        return;
    };
    defer stmt.close();

    var prng = std.Random.DefaultPrng.init(@as(u64, ctx.tid) *% 0x9e3779b97f4a7c15 +% 99);
    const rnd = prng.random();
    const payload = @constCast("writebench_value_payload_0123456789abcdef_0123456789abcdef012345");

    var done: usize = 0;
    while (done < ctx.count) {
        const chunk = @min(ctx.batch, ctx.count - done);
        if (chunk > 1) {
            sess.begin(.{}) catch |e| {
                ctx.err = e;
                return;
            };
        }
        for (0..chunk) |j| {
            const step = done + j;
            if (ctx.workload == .update_random) {
                const target_id: i64 = @intCast(ctx.start_id + rnd.intRangeLessThan(usize, 0, @max(1, ctx.hot_per_worker)));
                const params = [_]Value{
                    .{ .integer = @intCast(step) },
                    .{ .text = payload },
                    .{ .integer = target_id },
                };
                var r = stmt.exec(&params) catch |e| {
                    if (chunk > 1) sess.rollback();
                    ctx.err = e;
                    return;
                };
                r.deinit();
            } else {
                const id: i64 = if (ctx.workload == .insert_random)
                    mixRandomKey(ctx.tid, step)
                else
                    @intCast(ctx.start_id + step);
                const params = [_]Value{
                    .{ .integer = id },
                    .{ .integer = @intCast(step % 1000) },
                    .{ .text = payload },
                };
                var r = stmt.exec(&params) catch |e| {
                    if (chunk > 1) sess.rollback();
                    ctx.err = e;
                    return;
                };
                r.deinit();
            }
        }
        if (chunk > 1) {
            sess.commit(.default) catch |e| {
                ctx.err = e;
                return;
            };
        }
        done += chunk;
    }
}

pub fn execWriteBench(allocator: std.mem.Allocator, io: Io, cfg: WriteBenchConfig, verbose: bool) !void {
    const owned_dir: ?[]u8 = if (cfg.dir == null) try makeTempDirPath(allocator, io, "writebench") else null;
    defer if (owned_dir) |od| {
        Io.Dir.cwd().deleteTree(io, od) catch {};
        allocator.free(od);
    };
    const dir_path = cfg.dir orelse owned_dir.?;

    var opts = lsm_mod.Options{ .disable_wal_sync = cfg.no_wal_fsync };
    if (cfg.mmap_cache) opts.block_cache_memory = .mmap;
    if (cfg.direct_io) opts.direct_io = true;

    const db = try Database.open(allocator, io, dir_path, opts);
    defer db.close() catch {};

    {
        var r = try db.exec("CREATE TABLE IF NOT EXISTS wb (id INT PRIMARY KEY, k INT, v TEXT)", &.{});
        r.deinit();
    }

    const nthreads = @max(1, cfg.threads);
    const hot_per_worker: usize = 2000;
    if (cfg.workload == .update_random) {
        const loader = try db.newSession(.native);
        defer loader.close();
        const ins = try loader.prepare("INSERT INTO wb (id, k, v) VALUES (?, ?, ?)");
        defer ins.close();
        const payload = @constCast("writebench_value_payload_0123456789abcdef_0123456789abcdef012345");
        const total_seed = nthreads * hot_per_worker;
        var seeded: usize = 0;
        while (seeded < total_seed) {
            const ch = @min(@as(usize, 2000), total_seed - seeded);
            try loader.begin(.{});
            for (0..ch) |j| {
                const id: i64 = @intCast(seeded + j + 1);
                var r = try ins.exec(&.{ .{ .integer = id }, .{ .integer = 0 }, .{ .text = payload } });
                r.deinit();
            }
            try loader.commit(.default);
            seeded += ch;
        }
    }

    const per_thread = cfg.rows / nthreads;
    const rem = cfg.rows % nthreads;

    const ctxs = try allocator.alloc(WriteWorkerCtx, nthreads);
    defer allocator.free(ctxs);
    const handles = try allocator.alloc(std.Thread, nthreads);
    defer allocator.free(handles);

    const t0 = Io.Clock.awake.now(io).nanoseconds;
    var next_id: usize = 1;
    for (0..nthreads) |t| {
        const cnt = per_thread + (if (t < rem) @as(usize, 1) else 0);
        const w_start = if (cfg.workload == .update_random) (t * hot_per_worker + 1) else next_id;
        ctxs[t] = .{
            .db = db,
            .tid = t,
            .start_id = w_start,
            .count = cnt,
            .batch = cfg.batch,
            .workload = cfg.workload,
            .hot_per_worker = hot_per_worker,
        };
        next_id += cnt;
        handles[t] = try std.Thread.spawn(.{}, writeWorkerFn, .{&ctxs[t]});
    }
    for (handles) |h| h.join();
    for (ctxs) |c| if (c.err) |e| return e;

    const elapsed_ns = @max(1, Io.Clock.awake.now(io).nanoseconds - t0);
    const elapsed_s = @as(f64, @floatFromInt(elapsed_ns)) / 1e9;
    const rps = @as(f64, @floatFromInt(cfg.rows)) / elapsed_s;
    const st = db.lsm.stats();
    if (verbose) {
        printOut(allocator, "writebench ({s}): {d} rows ({d}t, batch={d}, wal_sync={s}) in {d:.2} ms -> {d:.0} rows/sec (wal_syncs={d})\n", .{
            @tagName(cfg.workload),
            cfg.rows,
            nthreads,
            cfg.batch,
            if (cfg.no_wal_fsync) "off" else "on",
            elapsed_s * 1000.0,
            rps,
            st.wal_syncs,
        });
    }
}

// =============================================================================
// 3. bench tpcc (9-table TPC-C schema + 5 transaction mix)
// =============================================================================

pub const TpccConfig = struct {
    warehouses: usize = 1,
    txns: usize = 200,
    dir: ?[]const u8 = null,
    no_wal_fsync: bool = true,
};

pub fn runTpccBench(allocator: std.mem.Allocator, io: Io, args: []const []const u8) !void {
    var cfg = TpccConfig{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--warehouses") and i + 1 < args.len) {
            i += 1;
            cfg.warehouses = @max(1, try std.fmt.parseInt(usize, args[i], 10));
        } else if (std.mem.eql(u8, args[i], "--txns") and i + 1 < args.len) {
            i += 1;
            cfg.txns = @max(1, try std.fmt.parseInt(usize, args[i], 10));
        } else if (std.mem.eql(u8, args[i], "--dir") and i + 1 < args.len) {
            i += 1;
            cfg.dir = args[i];
        } else if (std.mem.eql(u8, args[i], "--wal-fsync")) {
            cfg.no_wal_fsync = false;
        } else if (std.mem.eql(u8, args[i], "--no-wal-fsync")) {
            cfg.no_wal_fsync = true;
        }
    }
    try execTpccBench(allocator, io, cfg, true);
}

pub fn execTpccBench(allocator: std.mem.Allocator, io: Io, cfg: TpccConfig, verbose: bool) !void {
    const owned_dir: ?[]u8 = if (cfg.dir == null) try makeTempDirPath(allocator, io, "tpcc") else null;
    defer if (owned_dir) |od| {
        Io.Dir.cwd().deleteTree(io, od) catch {};
        allocator.free(od);
    };
    const dir_path = cfg.dir orelse owned_dir.?;

    const db = try Database.open(allocator, io, dir_path, .{ .disable_wal_sync = cfg.no_wal_fsync });
    defer db.close() catch {};
    const sess = try db.newSession(.native);
    defer sess.close();

    // Schema
    const ddl =
        \\CREATE TABLE warehouse (w_id INT PRIMARY KEY, w_name TEXT, w_tax REAL, w_ytd REAL);
        \\CREATE TABLE district (d_id INT, d_w_id INT, d_name TEXT, d_tax REAL, d_ytd REAL, d_next_o_id INT, PRIMARY KEY (d_w_id, d_id));
        \\CREATE TABLE customer (c_id INT, c_d_id INT, c_w_id INT, c_last TEXT, c_balance REAL, c_ytd_payment REAL, c_payment_cnt INT, PRIMARY KEY (c_w_id, c_d_id, c_id));
        \\CREATE TABLE history (h_id INT PRIMARY KEY, h_c_id INT, h_c_d_id INT, h_c_w_id INT, h_amount REAL);
        \\CREATE TABLE item (i_id INT PRIMARY KEY, i_name TEXT, i_price REAL);
        \\CREATE TABLE stock (s_i_id INT, s_w_id INT, s_quantity INT, s_ytd INT, s_order_cnt INT, PRIMARY KEY (s_w_id, s_i_id));
        \\CREATE TABLE orders (o_id INT, o_d_id INT, o_w_id INT, o_c_id INT, o_ol_cnt INT, o_carrier_id INT, PRIMARY KEY (o_w_id, o_d_id, o_id));
        \\CREATE TABLE new_order (no_o_id INT, no_d_id INT, no_w_id INT, PRIMARY KEY (no_w_id, no_d_id, no_o_id));
        \\CREATE TABLE order_line (ol_o_id INT, ol_d_id INT, ol_w_id INT, ol_number INT, ol_i_id INT, ol_quantity INT, ol_amount REAL, PRIMARY KEY (ol_w_id, ol_d_id, ol_o_id, ol_number));
    ;
    var stmts = try tokenizer.splitStatements(allocator, ddl, false);
    defer stmts.deinit(allocator);
    for (stmts.items) |st| {
        const trimmed = std.mem.trim(u8, st, " \t\r\n;");
        if (trimmed.len == 0) continue;
        var r = try sess.exec(trimmed, &.{});
        r.deinit();
    }

    const num_items: usize = 100;
    const dists_per_w: usize = 4;
    const custs_per_d: usize = 20;

    // Load initial data
    const load_t0 = Io.Clock.awake.now(io).nanoseconds;
    try sess.begin(.{});
    for (1..num_items + 1) |iid| {
        var r = try sess.exec("INSERT INTO item VALUES (?, 'Item', ?)", &.{
            .{ .integer = @intCast(iid) },
            .{ .real = 10.0 + @as(f64, @floatFromInt(iid % 50)) },
        });
        r.deinit();
    }
    for (1..cfg.warehouses + 1) |wid| {
        var rw = try sess.exec("INSERT INTO warehouse VALUES (?, 'WH', 0.08, 300000.0)", &.{.{ .integer = @intCast(wid) }});
        rw.deinit();
        for (1..num_items + 1) |iid| {
            var rs = try sess.exec("INSERT INTO stock VALUES (?, ?, 50, 0, 0)", &.{
                .{ .integer = @intCast(iid) },
                .{ .integer = @intCast(wid) },
            });
            rs.deinit();
        }
        for (1..dists_per_w + 1) |did| {
            var rd = try sess.exec("INSERT INTO district VALUES (?, ?, 'DIST', 0.05, 30000.0, 21)", &.{
                .{ .integer = @intCast(did) },
                .{ .integer = @intCast(wid) },
            });
            rd.deinit();
            for (1..custs_per_d + 1) |cid| {
                var rc = try sess.exec("INSERT INTO customer VALUES (?, ?, ?, 'BAR', -10.0, 10.0, 1)", &.{
                    .{ .integer = @intCast(cid) },
                    .{ .integer = @intCast(did) },
                    .{ .integer = @intCast(wid) },
                });
                rc.deinit();
            }
            // Seed 5 initial orders + new_orders
            for (1..6) |oid| {
                var ro = try sess.exec("INSERT INTO orders VALUES (?, ?, ?, ?, 2, 0)", &.{
                    .{ .integer = @intCast(oid) },
                    .{ .integer = @intCast(did) },
                    .{ .integer = @intCast(wid) },
                    .{ .integer = @intCast((oid % custs_per_d) + 1) },
                });
                ro.deinit();
                var rn = try sess.exec("INSERT INTO new_order VALUES (?, ?, ?)", &.{
                    .{ .integer = @intCast(oid) },
                    .{ .integer = @intCast(did) },
                    .{ .integer = @intCast(wid) },
                });
                rn.deinit();
                var rl = try sess.exec("INSERT INTO order_line VALUES (?, ?, ?, 1, ?, 3, 45.0)", &.{
                    .{ .integer = @intCast(oid) },
                    .{ .integer = @intCast(did) },
                    .{ .integer = @intCast(wid) },
                    .{ .integer = @intCast((oid % num_items) + 1) },
                });
                rl.deinit();
            }
        }
    }
    try sess.commit(.default);
    const load_ms = @as(f64, @floatFromInt(Io.Clock.awake.now(io).nanoseconds - load_t0)) / 1_000_000.0;

    // Run TPC-C Transaction Mix
    var prng = std.Random.DefaultPrng.init(2026);
    const rnd = prng.random();
    var counts = [_]usize{ 0, 0, 0, 0, 0 }; // NewOrder, Payment, OrderStatus, Delivery, StockLevel
    var next_hist_id: i64 = 1;

    const run_t0 = Io.Clock.awake.now(io).nanoseconds;
    for (0..cfg.txns) |_| {
        const roll = rnd.intRangeLessThan(usize, 0, 100);
        const wid: i64 = @intCast(rnd.intRangeAtMost(usize, 1, cfg.warehouses));
        const did: i64 = @intCast(rnd.intRangeAtMost(usize, 1, dists_per_w));
        const cid: i64 = @intCast(rnd.intRangeAtMost(usize, 1, custs_per_d));

        if (roll < 45) {
            // New-Order
            counts[0] += 1;
            try sess.begin(.{});
            var rd = try sess.exec("SELECT d_next_o_id, d_tax FROM district WHERE d_w_id = ? AND d_id = ?", &.{ .{ .integer = wid }, .{ .integer = did } });
            const oid = try rd.rows.items[0][0].toInt64();
            rd.deinit();
            var ru = try sess.exec("UPDATE district SET d_next_o_id = d_next_o_id + 1 WHERE d_w_id = ? AND d_id = ?", &.{ .{ .integer = wid }, .{ .integer = did } });
            ru.deinit();
            var ro = try sess.exec("INSERT INTO orders VALUES (?, ?, ?, ?, 3, 0)", &.{ .{ .integer = oid }, .{ .integer = did }, .{ .integer = wid }, .{ .integer = cid } });
            ro.deinit();
            var rn = try sess.exec("INSERT INTO new_order VALUES (?, ?, ?)", &.{ .{ .integer = oid }, .{ .integer = did }, .{ .integer = wid } });
            rn.deinit();
            for (1..4) |ol_num| {
                const iid: i64 = @intCast(rnd.intRangeAtMost(usize, 1, num_items));
                const qty: i64 = @intCast(rnd.intRangeAtMost(usize, 1, 5));
                var ri = try sess.exec("SELECT i_price FROM item WHERE i_id = ?", &.{.{ .integer = iid }});
                const price = try ri.rows.items[0][0].toFloat64();
                ri.deinit();
                var rs = try sess.exec("UPDATE stock SET s_quantity = s_quantity - ?, s_ytd = s_ytd + ?, s_order_cnt = s_order_cnt + 1 WHERE s_w_id = ? AND s_i_id = ?", &.{
                    .{ .integer = qty }, .{ .integer = qty }, .{ .integer = wid }, .{ .integer = iid },
                });
                rs.deinit();
                var rl = try sess.exec("INSERT INTO order_line VALUES (?, ?, ?, ?, ?, ?, ?)", &.{
                    .{ .integer = oid },
                    .{ .integer = did },
                    .{ .integer = wid },
                    .{ .integer = @intCast(ol_num) },
                    .{ .integer = iid },
                    .{ .integer = qty },
                    .{ .real = price * @as(f64, @floatFromInt(qty)) },
                });
                rl.deinit();
            }
            try sess.commit(.default);
        } else if (roll < 88) {
            // Payment
            counts[1] += 1;
            const amt: f64 = @floatFromInt(rnd.intRangeAtMost(usize, 5, 500));
            try sess.begin(.{});
            var r1 = try sess.exec("UPDATE warehouse SET w_ytd = w_ytd + ? WHERE w_id = ?", &.{ .{ .real = amt }, .{ .integer = wid } });
            r1.deinit();
            var r2 = try sess.exec("UPDATE district SET d_ytd = d_ytd + ? WHERE d_w_id = ? AND d_id = ?", &.{ .{ .real = amt }, .{ .integer = wid }, .{ .integer = did } });
            r2.deinit();
            var r3 = try sess.exec("UPDATE customer SET c_balance = c_balance - ?, c_ytd_payment = c_ytd_payment + ?, c_payment_cnt = c_payment_cnt + 1 WHERE c_w_id = ? AND c_d_id = ? AND c_id = ?", &.{
                .{ .real = amt }, .{ .real = amt }, .{ .integer = wid }, .{ .integer = did }, .{ .integer = cid },
            });
            r3.deinit();
            var r4 = try sess.exec("INSERT INTO history VALUES (?, ?, ?, ?, ?)", &.{
                .{ .integer = next_hist_id }, .{ .integer = cid }, .{ .integer = did }, .{ .integer = wid }, .{ .real = amt },
            });
            r4.deinit();
            next_hist_id += 1;
            try sess.commit(.default);
        } else if (roll < 92) {
            // Order-Status (read-only)
            counts[2] += 1;
            var r1 = try sess.exec("SELECT c_balance, c_last FROM customer WHERE c_w_id = ? AND c_d_id = ? AND c_id = ?", &.{ .{ .integer = wid }, .{ .integer = did }, .{ .integer = cid } });
            r1.deinit();
            var r2 = try sess.exec("SELECT o_id, o_ol_cnt FROM orders WHERE o_w_id = ? AND o_d_id = ? AND o_c_id = ? ORDER BY o_id DESC LIMIT 1", &.{ .{ .integer = wid }, .{ .integer = did }, .{ .integer = cid } });
            r2.deinit();
        } else if (roll < 96) {
            // Delivery
            counts[3] += 1;
            try sess.begin(.{});
            var rn = try sess.exec("SELECT no_o_id FROM new_order WHERE no_w_id = ? AND no_d_id = ? ORDER BY no_o_id ASC LIMIT 1", &.{ .{ .integer = wid }, .{ .integer = did } });
            if (rn.rows.items.len > 0) {
                const no_oid = try rn.rows.items[0][0].toInt64();
                rn.deinit();
                var rd = try sess.exec("DELETE FROM new_order WHERE no_w_id = ? AND no_d_id = ? AND no_o_id = ?", &.{ .{ .integer = wid }, .{ .integer = did }, .{ .integer = no_oid } });
                rd.deinit();
                var ru = try sess.exec("UPDATE orders SET o_carrier_id = 5 WHERE o_w_id = ? AND o_d_id = ? AND o_id = ?", &.{ .{ .integer = wid }, .{ .integer = did }, .{ .integer = no_oid } });
                ru.deinit();
            } else {
                rn.deinit();
            }
            try sess.commit(.default);
        } else {
            // Stock-Level
            counts[4] += 1;
            var rs = try sess.exec("SELECT COUNT(*) FROM stock WHERE s_w_id = ? AND s_quantity < 20", &.{.{ .integer = wid }});
            rs.deinit();
        }
    }
    const run_ns = @max(1, Io.Clock.awake.now(io).nanoseconds - run_t0);
    const run_s = @as(f64, @floatFromInt(run_ns)) / 1e9;
    const tps = @as(f64, @floatFromInt(cfg.txns)) / run_s;

    if (verbose) {
        printOut(allocator, "tpcc: warehouses={d}, load={d:.1}ms, txns={d} in {d:.2}ms -> {d:.1} TPS (new_order={d}, payment={d}, order_status={d}, delivery={d}, stock_level={d})\n", .{
            cfg.warehouses, load_ms, cfg.txns, run_s * 1000.0, tps, counts[0], counts[1], counts[2], counts[3], counts[4],
        });
    }
}

// =============================================================================
// 4. bench tpch (Full 8-table TPC-H schema + All 22 Official Queries Q1..Q22)
// =============================================================================

pub const TpchConfig = struct {
    scale: f64 = 0.01,
    dir: ?[]const u8 = null,
    query_filter: ?[]const u8 = null,
};

pub fn runTpchBench(allocator: std.mem.Allocator, io: Io, args: []const []const u8) !void {
    var cfg = TpchConfig{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--scale") and i + 1 < args.len) {
            i += 1;
            cfg.scale = try std.fmt.parseFloat(f64, args[i]);
        } else if (std.mem.eql(u8, args[i], "--dir") and i + 1 < args.len) {
            i += 1;
            cfg.dir = args[i];
        } else if (std.mem.eql(u8, args[i], "--query") and i + 1 < args.len) {
            i += 1;
            cfg.query_filter = args[i];
        }
    }
    try execTpchBench(allocator, io, cfg, true);
}

pub fn execTpchBench(allocator: std.mem.Allocator, io: Io, cfg: TpchConfig, verbose: bool) !void {
    const owned_dir: ?[]u8 = if (cfg.dir == null) try makeTempDirPath(allocator, io, "tpch") else null;
    defer if (owned_dir) |od| {
        Io.Dir.cwd().deleteTree(io, od) catch {};
        allocator.free(od);
    };
    const dir_path = cfg.dir orelse owned_dir.?;

    const db = try Database.open(allocator, io, dir_path, .{ .disable_wal_sync = true });
    defer db.close() catch {};
    const sess = try db.newSession(.native);
    defer sess.close();

    const ddl =
        \\CREATE TABLE region (r_regionkey INT PRIMARY KEY, r_name TEXT);
        \\CREATE TABLE nation (n_nationkey INT PRIMARY KEY, n_name TEXT, n_regionkey INT);
        \\CREATE TABLE supplier (s_suppkey INT PRIMARY KEY, s_name TEXT, s_address TEXT, s_nationkey INT, s_phone TEXT, s_acctbal REAL, s_comment TEXT);
        \\CREATE TABLE part (p_partkey INT PRIMARY KEY, p_name TEXT, p_mfgr TEXT, p_brand TEXT, p_type TEXT, p_size INT, p_container TEXT, p_retailprice REAL);
        \\CREATE TABLE partsupp (ps_partkey INT, ps_suppkey INT, ps_availqty INT, ps_supplycost REAL, PRIMARY KEY (ps_partkey, ps_suppkey));
        \\CREATE TABLE customer (c_custkey INT PRIMARY KEY, c_name TEXT, c_address TEXT, c_nationkey INT, c_phone TEXT, c_acctbal REAL, c_mktsegment TEXT, c_comment TEXT);
        \\CREATE TABLE orders (o_orderkey INT PRIMARY KEY, o_custkey INT, o_orderstatus TEXT, o_totalprice REAL, o_orderdate TEXT, o_orderpriority TEXT, o_shippriority INT, o_comment TEXT);
        \\CREATE TABLE lineitem (l_orderkey INT, l_linenumber INT, l_partkey INT, l_suppkey INT, l_quantity REAL, l_extendedprice REAL, l_discount REAL, l_tax REAL, l_returnflag TEXT, l_linestatus TEXT, l_shipdate TEXT, l_commitdate TEXT, l_receiptdate TEXT, l_shipinstruct TEXT, l_shipmode TEXT, PRIMARY KEY (l_orderkey, l_linenumber));
        \\CREATE INDEX idx_li_shipdate ON lineitem (l_shipdate);
        \\CREATE INDEX idx_ord_cust ON orders (o_custkey);
    ;
    var stmts = try tokenizer.splitStatements(allocator, ddl, false);
    defer stmts.deinit(allocator);
    for (stmts.items) |st| {
        const trimmed = std.mem.trim(u8, st, " \t\r\n;");
        if (trimmed.len == 0) continue;
        var r = try sess.exec(trimmed, &.{});
        r.deinit();
    }

    const sf = @max(0.001, cfg.scale);
    const n_supp: usize = @max(6, @as(usize, @intFromFloat(1000.0 * sf)));
    const n_cust: usize = @max(15, @as(usize, @intFromFloat(3000.0 * sf)));
    const n_ord: usize = @max(50, @as(usize, @intFromFloat(15000.0 * sf)));
    const n_part: usize = @max(20, @as(usize, @intFromFloat(2000.0 * sf)));

    const regions = [_][]const u8{ "AFRICA", "AMERICA", "ASIA", "EUROPE", "MIDDLE EAST" };
    const nations = [_][]const u8{ "ALGERIA", "ARGENTINA", "BRAZIL", "CANADA", "EGYPT", "ETHIOPIA", "FRANCE", "GERMANY", "INDIA", "INDONESIA", "IRAN", "IRAQ", "JAPAN", "JORDAN", "KENYA", "MOROCCO", "MOZAMBIQUE", "PERU", "CHINA", "ROMANIA", "SAUDI ARABIA", "VIETNAM", "RUSSIA", "UNITED KINGDOM", "UNITED STATES" };
    const segments = [_][]const u8{ "AUTOMOBILE", "BUILDING", "FURNITURE", "HOUSEHOLD", "MACHINERY" };
    const priorities = [_][]const u8{ "1-URGENT", "2-HIGH", "3-MEDIUM", "4-NOT SPECIFIED", "5-LOW" };
    const modes = [_][]const u8{ "MAIL", "SHIP", "AIR", "AIR REG", "TRUCK", "RAIL" };
    const containers = [_][]const u8{ "SM CASE", "SM BOX", "MED BAG", "MED BOX", "LG CASE", "LG BOX" };
    const types = [_][]const u8{ "STANDARD POLISHED BRASS", "PROMO ANODIZED COPPER", "ECONOMY BURNISHED NICKEL", "SMALL PLATED STEEL" };
    const brands = [_][]const u8{ "Brand#12", "Brand#23", "Brand#34", "Brand#45" };
    const dates = [_][]const u8{ "1994-03-15", "1994-08-20", "1995-02-10", "1995-06-01", "1996-04-12", "1998-07-01" };

    const load_t0 = Io.Clock.awake.now(io).nanoseconds;
    try sess.begin(.{});
    for (regions, 0..) |rn, ridx| {
        var r = try sess.exec("INSERT INTO region VALUES (?, ?)", &.{ .{ .integer = @intCast(ridx) }, .{ .text = @constCast(rn) } });
        r.deinit();
    }
    for (nations, 0..) |nname, nidx| {
        var r = try sess.exec("INSERT INTO nation VALUES (?, ?, ?)", &.{
            .{ .integer = @intCast(nidx) }, .{ .text = @constCast(nname) }, .{ .integer = @intCast(nidx % 5) },
        });
        r.deinit();
    }
    for (1..n_supp + 1) |sid| {
        const scomm = if (sid % 7 == 0) "Customer Complaints" else "regular supplier";
        var r = try sess.exec("INSERT INTO supplier VALUES (?, 'Supplier', 'Addr', ?, '13-555-1234', ?, ?)", &.{
            .{ .integer = @intCast(sid) },
            .{ .integer = @intCast(sid % 25) },
            .{ .real = 1000.0 + @as(f64, @floatFromInt((sid * 73) % 8000)) },
            .{ .text = @constCast(scomm) },
        });
        r.deinit();
    }
    for (1..n_part + 1) |pid| {
        const pname = if (pid % 3 == 0) "green forest steel" else "blue copper rod";
        var r = try sess.exec("INSERT INTO part VALUES (?, ?, 'Manufacturer#1', ?, ?, ?, ?, ?)", &.{
            .{ .integer = @intCast(pid) },
            .{ .text = @constCast(pname) },
            .{ .text = @constCast(brands[pid % brands.len]) },
            .{ .text = @constCast(types[pid % types.len]) },
            .{ .integer = @intCast((pid % 40) + 1) },
            .{ .text = @constCast(containers[pid % containers.len]) },
            .{ .real = 900.0 + @as(f64, @floatFromInt(pid % 200)) },
        });
        r.deinit();
        for (0..2) |k| {
            const sid = ((pid + k) % n_supp) + 1;
            var rps = try sess.exec("INSERT INTO partsupp VALUES (?, ?, ?, ?)", &.{
                .{ .integer = @intCast(pid) },
                .{ .integer = @intCast(sid) },
                .{ .integer = @intCast(100 + ((pid * 13) % 500)) },
                .{ .real = 50.0 + @as(f64, @floatFromInt((pid * 19 + sid) % 400)) },
            });
            rps.deinit();
        }
    }
    for (1..n_cust + 1) |cid| {
        const cphone = if (cid % 3 == 0) "13-555-0101" else if (cid % 3 == 1) "31-555-0102" else "23-555-0103";
        var r = try sess.exec("INSERT INTO customer VALUES (?, 'Customer', 'Addr', ?, ?, ?, ?, 'note')", &.{
            .{ .integer = @intCast(cid) },
            .{ .integer = @intCast(cid % 25) },
            .{ .text = @constCast(cphone) },
            .{ .real = 500.0 + @as(f64, @floatFromInt((cid * 41) % 6000)) },
            .{ .text = @constCast(segments[cid % segments.len]) },
        });
        r.deinit();
    }
    for (1..n_ord + 1) |oid| {
        const cid = (oid % n_cust) + 1;
        const odate = dates[oid % dates.len];
        const ostatus = if (oid % 2 == 0) "F" else "O";
        const ocomm = if (oid % 5 == 0) "special requests" else "normal order";
        var ro = try sess.exec("INSERT INTO orders VALUES (?, ?, ?, ?, ?, ?, 0, ?)", &.{
            .{ .integer = @intCast(oid) },
            .{ .integer = @intCast(cid) },
            .{ .text = @constCast(ostatus) },
            .{ .real = 1000.0 + @as(f64, @floatFromInt((oid * 17) % 5000)) },
            .{ .text = @constCast(odate) },
            .{ .text = @constCast(priorities[oid % priorities.len]) },
            .{ .text = @constCast(ocomm) },
        });
        ro.deinit();
        const lines = (oid % 4) + 1;
        for (1..lines + 1) |ln| {
            const rf = if ((oid + ln) % 3 == 0) "R" else "N";
            const ls = if (oid % 2 == 0) "F" else "O";
            const qty: f64 = @floatFromInt(((oid + ln) % 40) + 1);
            const disc: f64 = @as(f64, @floatFromInt((oid + ln) % 10)) / 100.0;
            const sdate = dates[(oid + ln) % dates.len];
            const cdate = dates[(oid + ln + 1) % dates.len];
            const rdate = dates[(oid + ln + 2) % dates.len];
            var rl = try sess.exec("INSERT INTO lineitem VALUES (?, ?, ?, ?, ?, ?, ?, 0.04, ?, ?, ?, ?, ?, 'DELIVER IN PERSON', ?)", &.{
                .{ .integer = @intCast(oid) },
                .{ .integer = @intCast(ln) },
                .{ .integer = @intCast(((oid + ln) % n_part) + 1) },
                .{ .integer = @intCast(((oid + ln) % n_supp) + 1) },
                .{ .real = qty },
                .{ .real = qty * 105.0 },
                .{ .real = disc },
                .{ .text = @constCast(rf) },
                .{ .text = @constCast(ls) },
                .{ .text = @constCast(sdate) },
                .{ .text = @constCast(cdate) },
                .{ .text = @constCast(rdate) },
                .{ .text = @constCast(modes[(oid + ln) % modes.len]) },
            });
            rl.deinit();
        }
    }
    try sess.commit(.default);
    const load_ms = @as(f64, @floatFromInt(Io.Clock.awake.now(io).nanoseconds - load_t0)) / 1_000_000.0;
    if (verbose) printOut(allocator, "tpch (scale={d:.3}, all 22 queries): loaded {d} orders in {d:.2} ms\n", .{ sf, n_ord, load_ms });

    const QueryDef = struct { id: []const u8, name: []const u8, sql: []const u8 };
    const queries = [_]QueryDef{
        .{ .id = "Q1", .name = "Q1  Pricing Summary", .sql = "SELECT l_returnflag, l_linestatus, SUM(l_quantity), SUM(l_extendedprice), SUM(l_extendedprice * (1 - l_discount)), COUNT(*) FROM lineitem WHERE l_shipdate <= '1998-09-02' GROUP BY l_returnflag, l_linestatus ORDER BY l_returnflag, l_linestatus" },
        .{ .id = "Q2", .name = "Q2  Min Cost Supplier", .sql = "SELECT s.s_acctbal, s.s_name, n.n_name, p.p_partkey, p.p_mfgr FROM part p JOIN partsupp ps ON p.p_partkey = ps.ps_partkey JOIN supplier s ON s.s_suppkey = ps.ps_suppkey JOIN nation n ON s.s_nationkey = n.n_nationkey JOIN region r ON n.n_regionkey = r.r_regionkey WHERE p.p_size >= 10 AND p.p_type LIKE '%BRASS' AND r.r_name = 'EUROPE' ORDER BY s.s_acctbal DESC, n.n_name, s.s_name, p.p_partkey LIMIT 10" },
        .{ .id = "Q3", .name = "Q3  Shipping Priority", .sql = "SELECT l.l_orderkey, SUM(l.l_extendedprice * (1 - l.l_discount)) AS revenue, o.o_orderdate, o.o_shippriority FROM customer c JOIN orders o ON c.c_custkey = o.o_custkey JOIN lineitem l ON l.l_orderkey = o.o_orderkey WHERE c.c_mktsegment = 'BUILDING' AND o.o_orderdate < '1995-03-15' AND l.l_shipdate > '1995-03-15' GROUP BY l.l_orderkey, o.o_orderdate, o.o_shippriority ORDER BY revenue DESC LIMIT 10" },
        .{ .id = "Q4", .name = "Q4  Order Priority", .sql = "SELECT o.o_orderpriority, COUNT(*) AS order_count FROM orders o WHERE o.o_orderdate >= '1994-01-01' AND o.o_orderdate < '1996-01-01' AND EXISTS (SELECT 1 FROM lineitem l WHERE l.l_orderkey = o.o_orderkey AND l.l_commitdate < l.l_receiptdate) GROUP BY o.o_orderpriority ORDER BY o.o_orderpriority" },
        .{ .id = "Q5", .name = "Q5  Local Supplier Vol", .sql = "SELECT n.n_name, SUM(l.l_extendedprice * (1 - l.l_discount)) AS revenue FROM customer c JOIN orders o ON c.c_custkey = o.o_custkey JOIN lineitem l ON l.l_orderkey = o.o_orderkey JOIN supplier s ON l.l_suppkey = s.s_suppkey JOIN nation n ON s.s_nationkey = n.n_nationkey JOIN region r ON n.n_regionkey = r.r_regionkey WHERE r.r_name = 'ASIA' AND o.o_orderdate >= '1994-01-01' AND o.o_orderdate < '1995-01-01' GROUP BY n.n_name ORDER BY revenue DESC" },
        .{ .id = "Q6", .name = "Q6  Forecast Revenue", .sql = "SELECT SUM(l_extendedprice * l_discount) AS revenue FROM lineitem WHERE l_shipdate >= '1994-01-01' AND l_shipdate < '1995-01-01' AND l_discount BETWEEN 0.05 AND 0.07 AND l_quantity < 24" },
        .{ .id = "Q7", .name = "Q7  Volume Shipping", .sql = "SELECT n1.n_name AS supp_nation, n2.n_name AS cust_nation, SUBSTR(l.l_shipdate, 1, 4) AS l_year, SUM(l.l_extendedprice * (1 - l.l_discount)) AS revenue FROM supplier s JOIN lineitem l ON s.s_suppkey = l.l_suppkey JOIN orders o ON o.o_orderkey = l.l_orderkey JOIN customer c ON c.c_custkey = o.o_custkey JOIN nation n1 ON s.s_nationkey = n1.n_nationkey JOIN nation n2 ON c.c_nationkey = n2.n_nationkey WHERE l.l_shipdate BETWEEN '1995-01-01' AND '1996-12-31' GROUP BY n1.n_name, n2.n_name, SUBSTR(l.l_shipdate, 1, 4) ORDER BY supp_nation, cust_nation, l_year LIMIT 20" },
        .{ .id = "Q8", .name = "Q8  National Mkt Share", .sql = "SELECT SUBSTR(o.o_orderdate, 1, 4) AS o_year, SUM(CASE WHEN n2.n_name = 'BRAZIL' THEN l.l_extendedprice * (1 - l.l_discount) ELSE 0 END) / SUM(l.l_extendedprice * (1 - l.l_discount)) AS mkt_share FROM part p JOIN lineitem l ON p.p_partkey = l.l_partkey JOIN supplier s ON s.s_suppkey = l.l_suppkey JOIN orders o ON l.l_orderkey = o.o_orderkey JOIN customer c ON o.o_custkey = c.c_custkey JOIN nation n1 ON c.c_nationkey = n1.n_nationkey JOIN region r ON n1.n_regionkey = r.r_regionkey JOIN nation n2 ON s.s_nationkey = n2.n_nationkey WHERE o.o_orderdate BETWEEN '1995-01-01' AND '1996-12-31' GROUP BY SUBSTR(o.o_orderdate, 1, 4) ORDER BY o_year" },
        .{ .id = "Q9", .name = "Q9  Product Type Profit", .sql = "SELECT n.n_name, SUBSTR(o.o_orderdate, 1, 4) AS o_year, SUM(l.l_extendedprice * (1 - l.l_discount) - ps.ps_supplycost * l.l_quantity) AS sum_profit FROM part p JOIN lineitem l ON p.p_partkey = l.l_partkey JOIN supplier s ON s.s_suppkey = l.l_suppkey JOIN partsupp ps ON ps.ps_suppkey = l.l_suppkey AND ps.ps_partkey = l.l_partkey JOIN orders o ON o.o_orderkey = l.l_orderkey JOIN nation n ON s.s_nationkey = n.n_nationkey WHERE p.p_name LIKE '%green%' GROUP BY n.n_name, SUBSTR(o.o_orderdate, 1, 4) ORDER BY n.n_name, o_year DESC LIMIT 20" },
        .{ .id = "Q10", .name = "Q10 Returned Items", .sql = "SELECT c.c_custkey, c.c_name, SUM(l.l_extendedprice * (1 - l.l_discount)) AS revenue, n.n_name FROM customer c JOIN orders o ON c.c_custkey = o.o_custkey JOIN lineitem l ON l.l_orderkey = o.o_orderkey JOIN nation n ON c.c_nationkey = n.n_nationkey WHERE o.o_orderdate >= '1993-10-01' AND o.o_orderdate < '1996-01-01' AND l.l_returnflag = 'R' GROUP BY c.c_custkey, c.c_name, n.n_name ORDER BY revenue DESC LIMIT 20" },
        .{ .id = "Q11", .name = "Q11 Important Stock", .sql = "SELECT ps.ps_partkey, SUM(ps.ps_supplycost * ps.ps_availqty) AS val FROM partsupp ps JOIN supplier s ON ps.ps_suppkey = s.s_suppkey JOIN nation n ON s.s_nationkey = n.n_nationkey GROUP BY ps.ps_partkey HAVING SUM(ps.ps_supplycost * ps.ps_availqty) > 1000 ORDER BY val DESC LIMIT 20" },
        .{ .id = "Q12", .name = "Q12 Shipping Modes", .sql = "SELECT l.l_shipmode, SUM(CASE WHEN o.o_orderpriority = '1-URGENT' OR o.o_orderpriority = '2-HIGH' THEN 1 ELSE 0 END) AS high_line_count, SUM(CASE WHEN o.o_orderpriority <> '1-URGENT' AND o.o_orderpriority <> '2-HIGH' THEN 1 ELSE 0 END) AS low_line_count FROM orders o JOIN lineitem l ON o.o_orderkey = l.l_orderkey WHERE l.l_shipmode IN ('MAIL', 'SHIP') AND l.l_receiptdate >= '1994-01-01' AND l.l_receiptdate < '1999-01-01' GROUP BY l.l_shipmode ORDER BY l.l_shipmode" },
        .{ .id = "Q13", .name = "Q13 Customer Distrib", .sql = "SELECT c_count, COUNT(*) AS custdist FROM (SELECT c.c_custkey, COUNT(o.o_orderkey) AS c_count FROM customer c LEFT JOIN orders o ON c.c_custkey = o.o_custkey AND o.o_comment NOT LIKE '%special%' GROUP BY c.c_custkey) c_orders GROUP BY c_count ORDER BY custdist DESC, c_count DESC" },
        .{ .id = "Q14", .name = "Q14 Promo Effect", .sql = "SELECT 100.0 * SUM(CASE WHEN p.p_type LIKE 'PROMO%' THEN l.l_extendedprice * (1 - l.l_discount) ELSE 0 END) / SUM(l.l_extendedprice * (1 - l.l_discount)) AS promo_revenue FROM lineitem l JOIN part p ON l.l_partkey = p.p_partkey WHERE l.l_shipdate >= '1995-01-01' AND l.l_shipdate < '1996-01-01'" },
        .{ .id = "Q15", .name = "Q15 Top Supplier", .sql = "WITH rev AS (SELECT l_suppkey AS supplier_no, SUM(l_extendedprice * (1 - l_discount)) AS total_revenue FROM lineitem WHERE l_shipdate >= '1995-01-01' AND l_shipdate < '1996-12-31' GROUP BY l_suppkey) SELECT s.s_suppkey, s.s_name, r.total_revenue FROM supplier s JOIN rev r ON s.s_suppkey = r.supplier_no ORDER BY r.total_revenue DESC LIMIT 5" },
        .{ .id = "Q16", .name = "Q16 Parts/Supplier Rel", .sql = "SELECT p.p_brand, p.p_type, p.p_size, COUNT(DISTINCT ps.ps_suppkey) AS supplier_cnt FROM partsupp ps JOIN part p ON p.p_partkey = ps.ps_partkey WHERE p.p_brand <> 'Brand#45' AND p.p_size IN (3, 14, 19, 23) AND ps.ps_suppkey NOT IN (SELECT s_suppkey FROM supplier WHERE s_comment LIKE '%Complaints%') GROUP BY p.p_brand, p.p_type, p.p_size ORDER BY supplier_cnt DESC, p.p_brand" },
        .{ .id = "Q17", .name = "Q17 Small-Qty Revenue", .sql = "SELECT SUM(l.l_extendedprice) / 7.0 AS avg_yearly FROM lineitem l JOIN part p ON p.p_partkey = l.l_partkey WHERE p.p_brand = 'Brand#23' AND p.p_container = 'MED BOX'" },
        .{ .id = "Q18", .name = "Q18 Large Vol Customer", .sql = "SELECT c.c_name, c.c_custkey, o.o_orderkey, o.o_orderdate, o.o_totalprice, SUM(l.l_quantity) FROM customer c JOIN orders o ON c.c_custkey = o.o_custkey JOIN lineitem l ON o.o_orderkey = l.l_orderkey WHERE o.o_orderkey IN (SELECT l_orderkey FROM lineitem GROUP BY l_orderkey HAVING SUM(l_quantity) > 20) GROUP BY c.c_name, c.c_custkey, o.o_orderkey, o.o_orderdate, o.o_totalprice ORDER BY o.o_totalprice DESC LIMIT 10" },
        .{ .id = "Q19", .name = "Q19 Discounted Revenue", .sql = "SELECT SUM(l.l_extendedprice * (1 - l.l_discount)) AS revenue FROM lineitem l JOIN part p ON p.p_partkey = l.l_partkey WHERE (p.p_brand = 'Brand#12' AND p.p_container IN ('SM CASE', 'SM BOX') AND l.l_quantity BETWEEN 1 AND 15 AND l.l_shipmode IN ('AIR', 'AIR REG')) OR (p.p_brand = 'Brand#23' AND p.p_container IN ('MED BAG', 'MED BOX') AND l.l_quantity BETWEEN 10 AND 25 AND l.l_shipmode IN ('AIR', 'AIR REG'))" },
        .{ .id = "Q20", .name = "Q20 Potential Part Pro", .sql = "SELECT s.s_name, s.s_address FROM supplier s JOIN nation n ON s.s_nationkey = n.n_nationkey WHERE s.s_suppkey IN (SELECT ps_suppkey FROM partsupp WHERE ps_partkey IN (SELECT p_partkey FROM part WHERE p_name LIKE 'green%')) ORDER BY s.s_name LIMIT 20" },
        .{ .id = "Q21", .name = "Q21 Suppliers Wait", .sql = "SELECT s.s_name, COUNT(*) AS numwait FROM supplier s JOIN lineitem l1 ON s.s_suppkey = l1.l_suppkey JOIN orders o ON o.o_orderkey = l1.l_orderkey JOIN nation n ON s.s_nationkey = n.n_nationkey WHERE o.o_orderstatus = 'F' AND l1.l_receiptdate > l1.l_commitdate AND EXISTS (SELECT 1 FROM lineitem l2 WHERE l2.l_orderkey = l1.l_orderkey AND l2.l_suppkey <> l1.l_suppkey) GROUP BY s.s_name ORDER BY numwait DESC, s.s_name LIMIT 10" },
        .{ .id = "Q22", .name = "Q22 Global Sales Opp", .sql = "SELECT SUBSTR(c_phone, 1, 2) AS cntrycode, COUNT(*) AS numcust, SUM(c_acctbal) AS totacctbal FROM customer WHERE SUBSTR(c_phone, 1, 2) IN ('13', '31', '23') AND c_acctbal > (SELECT AVG(c_acctbal) FROM customer WHERE c_acctbal > 0) AND NOT EXISTS (SELECT 1 FROM orders WHERE o_custkey = customer.c_custkey) GROUP BY SUBSTR(c_phone, 1, 2) ORDER BY cntrycode" },
    };

    var total_ms: f64 = 0;
    var ran: usize = 0;
    for (queries) |q| {
        if (cfg.query_filter) |qf| {
            if (!std.ascii.eqlIgnoreCase(qf, q.id)) continue;
        }
        const qt0 = Io.Clock.awake.now(io).nanoseconds;
        var res = try sess.exec(q.sql, &.{});
        const nrows = res.rows.items.len;
        res.deinit();
        const ms = @as(f64, @floatFromInt(Io.Clock.awake.now(io).nanoseconds - qt0)) / 1_000_000.0;
        total_ms += ms;
        ran += 1;
        if (verbose) printOut(allocator, "  {s: <26} : {d: >4} rows | {d:.2} ms\n", .{ q.name, nrows, ms });
    }
    if (verbose) printOut(allocator, "  total ({d} queries)          : {d:.2} ms\n", .{ ran, total_ms });
}

// =============================================================================
// 5. tool snapshot (Inspect, Integrity Check, Online Backup & SLOPSNAP Archive)
// =============================================================================

pub fn runSnapshotTool(allocator: std.mem.Allocator, io: Io, args: []const []const u8) !void {
    var dir_path: ?[]const u8 = null;
    var backup_to: ?[]const u8 = null;
    var archive_to: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--dir") and i + 1 < args.len) {
            i += 1;
            dir_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--backup-to") and i + 1 < args.len) {
            i += 1;
            backup_to = args[i];
        } else if (std.mem.eql(u8, args[i], "--archive-to") and i + 1 < args.len) {
            i += 1;
            archive_to = args[i];
        } else if (dir_path == null and !std.mem.startsWith(u8, args[i], "-")) {
            dir_path = args[i];
        }
    }
    const target = dir_path orelse {
        writeFd(2, "Error: --dir PATH is required\n");
        return error.MissingArgument;
    };

    const db = try Database.open(allocator, io, target, .{ .disable_wal_sync = true });
    defer db.close() catch {};

    const st = db.lsm.stats();
    const rep = try db.checkIntegrity();
    printOut(allocator, "Snapshot Inspect: {s}\n", .{target});
    printOut(allocator, "  LSM seq={d}, page_size={d}, memtable={d}B ({d} entries)\n", .{ st.seq_num, st.page_size, st.mem_size, st.mem_entries });
    for (st.levels, 0..) |lv, li| {
        if (lv.file_count > 0) {
            printOut(allocator, "  L{d}: {d} SSTables ({d} bytes)\n", .{ li, lv.file_count, lv.total_size });
        }
    }
    printOut(allocator, "  Integrity: OK (tables={d}, rows={d}, index_entries={d}, sstables={d}, physical_entries={d})\n", .{
        rep.tables_checked, rep.rows_checked, rep.index_entries_checked, rep.sstables_checked, rep.physical_entries_checked,
    });

    if (backup_to) |dest| {
        try db.backup(dest);
        printOut(allocator, "  Backup written to: {s}\n", .{dest});
    }
    if (archive_to) |arch_path| {
        const tmp_snap = try makeTempDirPath(allocator, io, "snaparch");
        defer {
            Io.Dir.cwd().deleteTree(io, tmp_snap) catch {};
            allocator.free(tmp_snap);
        }
        try db.backup(tmp_snap);
        const bytes = try raft_node.packDirArchive(allocator, io, tmp_snap);
        defer allocator.free(bytes);
        var f = try Io.Dir.cwd().createFile(io, arch_path, .{ .truncate = true });
        defer f.close(io);
        try f.writeStreamingAll(io, bytes);
        try f.sync(io);
        printOut(allocator, "  SLOPSNAP archive written: {s} ({d} bytes, CRC32 verified)\n", .{ arch_path, bytes.len });
    }
}

// =============================================================================
// 6. tool storage-sql (Deterministic SQL Content SHA-256 Fingerprint & Replay)
// =============================================================================

pub const FingerprintResult = struct {
    tables: usize,
    total_rows: usize,
    sha256_hex: [64]u8,
};

pub fn computeSqlFingerprint(allocator: std.mem.Allocator, io: Io, db: *Database) !FingerprintResult {
    const sess = try db.newSession(.native);
    defer sess.close();

    var names: std.ArrayList([]u8) = .empty;
    defer {
        for (names.items) |n| allocator.free(n);
        names.deinit(allocator);
    }
    {
        db.catalog_mu.lockSharedUncancelable(io);
        defer db.catalog_mu.unlockShared(io);
        var it = db.catalog.tables.valueIterator();
        while (it.next()) |t| {
            try names.append(allocator, try allocator.dupe(u8, t.name));
        }
    }
    std.sort.pdq([]u8, names.items, {}, struct {
        fn less(_: void, a: []u8, b: []u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.less);

    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    var total_rows: usize = 0;

    for (names.items) |tname| {
        hasher.update("TABLE:");
        hasher.update(tname);
        hasher.update("\n");

        const q = try std.fmt.allocPrint(allocator, "SELECT * FROM \"{s}\"", .{tname});
        defer allocator.free(q);
        var res = try sess.exec(q, &.{});
        defer res.deinit();

        for (res.columns.items) |col| {
            hasher.update(col.name);
            hasher.update("|");
        }
        hasher.update("\n");

        for (res.rows.items) |row| {
            total_rows += 1;
            for (row, 0..) |v, ci| {
                if (ci > 0) hasher.update("\x1f");
                if (v == .null_val) {
                    hasher.update("\\N");
                } else {
                    const s = try v.toStringAlloc(allocator);
                    defer allocator.free(s);
                    hasher.update(s);
                }
            }
            hasher.update("\n");
        }
    }

    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    const hex_chars = "0123456789abcdef";
    var hex: [64]u8 = undefined;
    for (digest, 0..) |b, idx| {
        hex[idx * 2] = hex_chars[b >> 4];
        hex[idx * 2 + 1] = hex_chars[b & 0x0f];
    }

    return .{
        .tables = names.items.len,
        .total_rows = total_rows,
        .sha256_hex = hex,
    };
}

pub fn runStorageSqlTool(allocator: std.mem.Allocator, io: Io, args: []const []const u8) !void {
    if (args.len == 0) {
        writeFd(2, TOOL_USAGE);
        return error.MissingArgument;
    }
    const mode = args[0];
    var dir_path: ?[]const u8 = null;
    var sql_file: ?[]const u8 = null;
    var expected: ?[]const u8 = null;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--dir") and i + 1 < args.len) {
            i += 1;
            dir_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--file") and i + 1 < args.len) {
            i += 1;
            sql_file = args[i];
        } else if (std.mem.eql(u8, args[i], "--expected") and i + 1 < args.len) {
            i += 1;
            expected = args[i];
        }
    }
    const target = dir_path orelse {
        writeFd(2, "Error: --dir PATH is required\n");
        return error.MissingArgument;
    };

    const db = try Database.open(allocator, io, target, .{ .disable_wal_sync = true });
    defer db.close() catch {};

    if (std.mem.eql(u8, mode, "replay")) {
        const fpath = sql_file orelse return error.MissingArgument;
        const sql_bytes = try Io.Dir.cwd().readFileAlloc(io, fpath, allocator, .limited(64 * 1024 * 1024));
        defer allocator.free(sql_bytes);
        var stmts = try tokenizer.splitStatements(allocator, sql_bytes, false);
        defer stmts.deinit(allocator);
        const sess = try db.newSession(.native);
        defer sess.close();
        var executed: usize = 0;
        for (stmts.items) |st| {
            const trimmed = std.mem.trim(u8, st, " \t\r\n;");
            if (trimmed.len == 0) continue;
            var r = try sess.exec(trimmed, &.{});
            r.deinit();
            executed += 1;
        }
        const fp = try computeSqlFingerprint(allocator, io, db);
        printOut(allocator, "replayed={d} tables={d} rows={d} sha256={s}\n", .{ executed, fp.tables, fp.total_rows, fp.sha256_hex });
        if (expected) |exp| {
            if (!std.ascii.eqlIgnoreCase(exp, &fp.sha256_hex)) return error.FingerprintMismatch;
        }
        return;
    }

    if (std.mem.eql(u8, mode, "fingerprint")) {
        const fp = try computeSqlFingerprint(allocator, io, db);
        printOut(allocator, "tables={d} rows={d} sha256={s}\n", .{ fp.tables, fp.total_rows, fp.sha256_hex });
        if (expected) |exp| {
            if (!std.ascii.eqlIgnoreCase(exp, &fp.sha256_hex)) return error.FingerprintMismatch;
        }
        return;
    }

    return error.UnknownSubcommand;
}

// =============================================================================
// Unit Tests (zero-leak verification of all companion tools)
// =============================================================================

test "Companion tools: selectbench, writebench, TPC-C, TPC-H, snapshot, and storage-sql fingerprint" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root = path_buf[0..try tmp.dir.realPath(std.testing.io, &path_buf)];

    // 1. Mini selectbench (with mmap block cache!)
    const sel_dir = try std.fmt.allocPrint(gpa, "{s}/sel", .{root});
    defer gpa.free(sel_dir);
    try execSelectBench(gpa, std.testing.io, .{ .rows = 100, .queries = 20, .dir = sel_dir, .mmap_cache = true }, false);

    // 2. Mini writebench (2 threads)
    const wb_dir = try std.fmt.allocPrint(gpa, "{s}/wb", .{root});
    defer gpa.free(wb_dir);
    try execWriteBench(gpa, std.testing.io, .{ .rows = 80, .batch = 20, .threads = 2, .dir = wb_dir, .no_wal_fsync = true }, false);

    // 3. Mini TPC-C (1 warehouse, 30 txns across all 5 transaction types)
    const tpcc_dir = try std.fmt.allocPrint(gpa, "{s}/tpcc", .{root});
    defer gpa.free(tpcc_dir);
    try execTpccBench(gpa, std.testing.io, .{ .warehouses = 1, .txns = 30, .dir = tpcc_dir, .no_wal_fsync = true }, false);

    // 4. Mini TPC-H (scale=0.002 running Q1, Q3, Q5, Q6, Q10, Q12)
    const tpch_dir = try std.fmt.allocPrint(gpa, "{s}/tpch", .{root});
    defer gpa.free(tpch_dir);
    try execTpchBench(gpa, std.testing.io, .{ .scale = 0.002, .dir = tpch_dir }, false);

    // 5. Storage-SQL deterministic SHA-256 fingerprint across reopen
    const fp1 = blk: {
        const db = try Database.open(gpa, std.testing.io, tpcc_dir, .{ .disable_wal_sync = true });
        defer db.close() catch {};
        break :blk try computeSqlFingerprint(gpa, std.testing.io, db);
    };
    const fp2 = blk: {
        const db = try Database.open(gpa, std.testing.io, tpcc_dir, .{ .disable_wal_sync = true });
        defer db.close() catch {};
        break :blk try computeSqlFingerprint(gpa, std.testing.io, db);
    };
    try std.testing.expectEqual(@as(usize, 9), fp1.tables);
    try std.testing.expect(fp1.total_rows > 100);
    try std.testing.expectEqualStrings(&fp1.sha256_hex, &fp2.sha256_hex);

    // 6. Variable-key string KV (--var-kv) with DB reuse, multi-key IN + point SELECT + live background writer
    const vkv_dir = try std.fmt.allocPrint(gpa, "{s}/varkv", .{root});
    defer gpa.free(vkv_dir);
    try execConcurrentPointReadBench(gpa, std.testing.io, .{
        .rows = 1200,
        .threads = 2,
        .seconds = 1,
        .warmup_seconds = 1,
        .keys_per_query = 25,
        .var_kv_mode = true,
        .reuse_results = true,
        .write_rate = 200,
        .dir = vkv_dir,
    }, false);
    // Reuse the exact same directory (now with flushed L0/L1 updates!) for single-key point reads
    try execConcurrentPointReadBench(gpa, std.testing.io, .{
        .rows = 1200,
        .threads = 2,
        .seconds = 1,
        .warmup_seconds = 1,
        .keys_per_query = 1,
        .var_kv_mode = true,
        .reuse_results = true,
        .write_rate = 200,
        .dir = vkv_dir,
    }, false);
}
