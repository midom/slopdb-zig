const std = @import("std");
const Io = std.Io;
const options_mod = @import("../storage/options.zig");
const lsm_mod = @import("../storage/lsm.zig");
const manifest_mod = @import("../storage/manifest.zig");
const db_mod = @import("../db/database.zig");
const value_mod = @import("../sql/value.zig");
const tokenizer = @import("../sql/tokenizer.zig");
const parser = @import("../sql/parser.zig");
const tls = @import("../util/tls.zig");
const net_conn = @import("../protocol/net_conn.zig");
const mysql_server = @import("../protocol/mysql_server.zig");
const postgres_server = @import("../protocol/postgres_server.zig");
const raft_log = @import("../replication/raft_log.zig");
const raft_node = @import("../replication/node.zig");
const control_http = @import("../replication/control_http.zig");
const formatter = @import("formatter.zig");
const readline = @import("readline.zig");
const tools = @import("tools.zig");

const Database = db_mod.Database;
const Session = db_mod.Session;

pub const VERSION = "zlopdb 0.1.0 (SlopDB-compatible Zig edition)";

extern "c" fn isatty(fd: c_int) c_int;
extern "c" fn chdir(path: [*:0]const u8) c_int;
extern "c" fn system(cmd: [*:0]const u8) c_int;

var g_shutdown_requested: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);

fn handleSignal(_: std.posix.SIG) callconv(.c) void {
    g_shutdown_requested.store(true, .release);
}

fn installSignalHandlers() void {
    const act = std.posix.Sigaction{
        .handler = .{ .handler = handleSignal },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.INT, &act, null);
    std.posix.sigaction(std.posix.SIG.TERM, &act, null);
}

pub const CliConfig = struct {
    // Database & engine options
    db_path: ?[]const u8 = null,
    exec_sql: ?[]const u8 = null,
    db_opts: lsm_mod.Options = .{},
    allow_dot_commands: bool = false,
    show_help: bool = false,
    show_version: bool = false,

    // MySQL server options
    mysql_listen: ?[]const u8 = null,
    mysql_socket: ?[]const u8 = null,
    mysql_user: []const u8 = "slopdb",
    mysql_password: []const u8 = "",
    mysql_database: []const u8 = "slopdb",
    mysql_tls_cert: ?[]const u8 = null,
    mysql_tls_key: ?[]const u8 = null,
    mysql_tls_client_ca: ?[]const u8 = null,
    mysql_require_tls: bool = false,

    // PostgreSQL server options
    pg_listen: ?[]const u8 = null,
    pg_socket: ?[]const u8 = null,
    pg_user: []const u8 = "slopdb",
    pg_password: []const u8 = "",
    pg_database: []const u8 = "slopdb",
    pg_tls_cert: ?[]const u8 = null,
    pg_tls_key: ?[]const u8 = null,
    pg_tls_client_ca: ?[]const u8 = null,
    pg_require_tls: bool = false,

    // Raft replication options
    raft_node_id: ?[]const u8 = null,
    raft_cluster_id: []const u8 = "default-cluster",
    raft_token: ?[]const u8 = null,
    raft_listen: ?[]const u8 = null,
    raft_control_listen: ?[]const u8 = null,
    raft_bootstrap: bool = false,
    raft_join: ?[]const u8 = null,
    raft_non_voting: bool = false,
    raft_logs_only: bool = false,
    raft_durability: raft_log.DurabilityMode = .sync,
    raft_allow_replica_reads: bool = true,
    raft_tls_cert: ?[]const u8 = null,
    raft_tls_key: ?[]const u8 = null,
    raft_tls_ca: ?[]const u8 = null,

    // Offline recovery mode
    raft_recover_to: ?[]const u8 = null,
    raft_recover_retire: bool = true,
    positional: std.ArrayList([]const u8) = .empty,

    pub fn deinit(self: *CliConfig, allocator: std.mem.Allocator) void {
        self.positional.deinit(allocator);
    }

    pub fn hasWireServer(self: *const CliConfig) bool {
        return self.mysql_listen != null or self.mysql_socket != null or self.pg_listen != null or self.pg_socket != null;
    }

    pub fn hasRaft(self: *const CliConfig) bool {
        return self.raft_node_id != null or self.raft_listen != null or self.raft_bootstrap or self.raft_join != null;
    }
};

fn getEnvSlice(name: []const u8) ?[]const u8 {
    var zbuf: [256]u8 = undefined;
    if (name.len >= zbuf.len) return null;
    @memcpy(zbuf[0..name.len], name);
    zbuf[name.len] = 0;
    const raw = std.c.getenv(@ptrCast(&zbuf)) orelse return null;
    return std.mem.span(raw);
}

fn parseDurationNs(s: []const u8) !u64 {
    if (std.mem.eql(u8, s, "0")) return 0;
    if (std.mem.endsWith(u8, s, "ns")) {
        return try std.fmt.parseInt(u64, s[0 .. s.len - 2], 10);
    } else if (std.mem.endsWith(u8, s, "us")) {
        return (try std.fmt.parseInt(u64, s[0 .. s.len - 2], 10)) * std.time.ns_per_us;
    } else if (std.mem.endsWith(u8, s, "ms")) {
        return (try std.fmt.parseInt(u64, s[0 .. s.len - 2], 10)) * std.time.ns_per_ms;
    } else if (std.mem.endsWith(u8, s, "s")) {
        return (try std.fmt.parseInt(u64, s[0 .. s.len - 1], 10)) * std.time.ns_per_s;
    } else if (std.mem.endsWith(u8, s, "m")) {
        return (try std.fmt.parseInt(u64, s[0 .. s.len - 1], 10)) * std.time.ns_per_min;
    } else if (std.mem.endsWith(u8, s, "h")) {
        return (try std.fmt.parseInt(u64, s[0 .. s.len - 1], 10)) * std.time.ns_per_hour;
    }
    return (try std.fmt.parseInt(u64, s, 10)) * std.time.ns_per_ms;
}

pub fn parseArgs(allocator: std.mem.Allocator, argv: []const []const u8) !CliConfig {
    var cfg = CliConfig{};
    errdefer cfg.deinit(allocator);

    var i: usize = 1;
    while (i < argv.len) : (i += 1) {
        const raw_arg = argv[i];
        if (!std.mem.startsWith(u8, raw_arg, "-") or std.mem.eql(u8, raw_arg, "-")) {
            try cfg.positional.append(allocator, raw_arg);
            continue;
        }
        if (std.mem.eql(u8, raw_arg, "--")) {
            i += 1;
            while (i < argv.len) : (i += 1) try cfg.positional.append(allocator, argv[i]);
            break;
        }

        // Normalize Go flag syntax: -flag, --flag, -flag=val, --flag=val
        const stripped = if (std.mem.startsWith(u8, raw_arg, "--")) raw_arg[2..] else raw_arg[1..];
        const eq_pos = std.mem.indexOfScalar(u8, stripped, '=');
        const flag_name = if (eq_pos) |ep| stripped[0..ep] else stripped;
        const inline_val: ?[]const u8 = if (eq_pos) |ep| stripped[ep + 1 ..] else null;

        const nextVal = struct {
            fn get(iv: ?[]const u8, av: []const []const u8, idx: *usize) ![]const u8 {
                if (iv) |v| return v;
                idx.* += 1;
                if (idx.* >= av.len) return error.MissingFlagValue;
                return av[idx.*];
            }
        }.get;

        const boolVal = struct {
            fn get(iv: ?[]const u8) bool {
                if (iv) |v| return !(std.ascii.eqlIgnoreCase(v, "false") or std.mem.eql(u8, v, "0"));
                return true;
            }
        }.get;

        if (std.mem.eql(u8, flag_name, "h") or std.mem.eql(u8, flag_name, "help")) {
            cfg.show_help = true;
        } else if (std.mem.eql(u8, flag_name, "v") or std.mem.eql(u8, flag_name, "version")) {
            cfg.show_version = true;
        } else if (std.mem.eql(u8, flag_name, "c") or std.mem.eql(u8, flag_name, "command")) {
            cfg.exec_sql = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "no-wal")) {
            cfg.db_opts.disable_wal = boolVal(inline_val);
        } else if (std.mem.eql(u8, flag_name, "no-wal-fsync")) {
            cfg.db_opts.disable_wal_sync = boolVal(inline_val);
        } else if (std.mem.eql(u8, flag_name, "no-fsync")) {
            const b = boolVal(inline_val);
            cfg.db_opts.disable_wal_sync = b;
            cfg.db_opts.sync_on_close = !b;
        } else if (std.mem.eql(u8, flag_name, "no-autoincrement-persistence")) {
            cfg.db_opts.disable_autoincrement_persistence = boolVal(inline_val);
        } else if (std.mem.eql(u8, flag_name, "hash-memtable")) {
            cfg.db_opts.hash_memtable = boolVal(inline_val);
        } else if (std.mem.eql(u8, flag_name, "parallel-memtable-writes")) {
            cfg.db_opts.parallel_memtable_writes = boolVal(inline_val);
        } else if (std.mem.eql(u8, flag_name, "mysql-quoting")) {
            cfg.db_opts.mysql_quoting = boolVal(inline_val);
        } else if (std.mem.eql(u8, flag_name, "deadlock-detection")) {
            cfg.db_opts.deadlock_detection = boolVal(inline_val);
        } else if (std.mem.eql(u8, flag_name, "allow-dot-commands")) {
            cfg.allow_dot_commands = boolVal(inline_val);
        } else if (std.mem.eql(u8, flag_name, "compression")) {
            cfg.db_opts.compression_type = try parseCompression(try nextVal(inline_val, argv, &i));
        } else if (std.mem.eql(u8, flag_name, "l0-compression")) {
            cfg.db_opts.l0_compression_type = try parseCompression(try nextVal(inline_val, argv, &i));
        } else if (std.mem.eql(u8, flag_name, "page-size")) {
            cfg.db_opts.page_size = try std.fmt.parseInt(usize, try nextVal(inline_val, argv, &i), 10);
        } else if (std.mem.eql(u8, flag_name, "block-cache-size")) {
            cfg.db_opts.block_cache_size = try std.fmt.parseInt(usize, try nextVal(inline_val, argv, &i), 10);
        } else if (std.mem.eql(u8, flag_name, "mmap-cache")) {
            cfg.db_opts.block_cache_memory = .mmap;
        } else if (std.mem.eql(u8, flag_name, "direct-io")) {
            cfg.db_opts.direct_io = boolVal(inline_val);
        } else if (std.mem.eql(u8, flag_name, "query-memory")) {
            cfg.db_opts.query_memory_bytes = try std.fmt.parseInt(i64, try nextVal(inline_val, argv, &i), 10);
        } else if (std.mem.eql(u8, flag_name, "query-temp-dir")) {
            cfg.db_opts.query_temp_dir = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "query-timeout")) {
            cfg.db_opts.query_timeout_ns = try parseDurationNs(try nextVal(inline_val, argv, &i));
        } else if (std.mem.eql(u8, flag_name, "lock-timeout")) {
            cfg.db_opts.lock_timeout_ns = try parseDurationNs(try nextVal(inline_val, argv, &i));
        } else if (std.mem.eql(u8, flag_name, "mysql-listen") or std.mem.eql(u8, flag_name, "mysql-tcp")) {
            cfg.mysql_listen = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "mysql-socket")) {
            cfg.mysql_socket = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "mysql-user")) {
            cfg.mysql_user = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "mysql-password")) {
            cfg.mysql_password = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "mysql-password-env")) {
            const env_name = try nextVal(inline_val, argv, &i);
            cfg.mysql_password = getEnvSlice(env_name) orelse "";
        } else if (std.mem.eql(u8, flag_name, "mysql-database")) {
            cfg.mysql_database = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "mysql-tls-cert")) {
            cfg.mysql_tls_cert = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "mysql-tls-key")) {
            cfg.mysql_tls_key = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "mysql-tls-client-ca") or std.mem.eql(u8, flag_name, "mysql-tls-ca")) {
            cfg.mysql_tls_client_ca = try nextVal(inline_val, argv, &i);
            cfg.mysql_require_tls = true;
        } else if (std.mem.eql(u8, flag_name, "mysql-require-tls")) {
            cfg.mysql_require_tls = boolVal(inline_val);
        } else if (std.mem.eql(u8, flag_name, "postgres-listen") or std.mem.eql(u8, flag_name, "postgres-tcp")) {
            cfg.pg_listen = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "postgres-socket")) {
            cfg.pg_socket = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "postgres-user")) {
            cfg.pg_user = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "postgres-password")) {
            cfg.pg_password = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "postgres-password-env")) {
            const env_name = try nextVal(inline_val, argv, &i);
            cfg.pg_password = getEnvSlice(env_name) orelse "";
        } else if (std.mem.eql(u8, flag_name, "postgres-database")) {
            cfg.pg_database = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "postgres-tls-cert")) {
            cfg.pg_tls_cert = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "postgres-tls-key")) {
            cfg.pg_tls_key = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "postgres-tls-client-ca") or std.mem.eql(u8, flag_name, "postgres-tls-ca")) {
            cfg.pg_tls_client_ca = try nextVal(inline_val, argv, &i);
            cfg.pg_require_tls = true;
        } else if (std.mem.eql(u8, flag_name, "postgres-require-tls")) {
            cfg.pg_require_tls = boolVal(inline_val);
        } else if (std.mem.eql(u8, flag_name, "raft-node-id") or std.mem.eql(u8, flag_name, "raft-id")) {
            cfg.raft_node_id = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "raft-cluster-id")) {
            cfg.raft_cluster_id = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "raft-token")) {
            cfg.raft_token = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "raft-token-env")) {
            const env_name = try nextVal(inline_val, argv, &i);
            cfg.raft_token = getEnvSlice(env_name);
        } else if (std.mem.eql(u8, flag_name, "raft-listen")) {
            cfg.raft_listen = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "raft-control-listen") or std.mem.eql(u8, flag_name, "raft-control")) {
            cfg.raft_control_listen = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "raft-bootstrap")) {
            cfg.raft_bootstrap = boolVal(inline_val);
        } else if (std.mem.eql(u8, flag_name, "raft-join")) {
            cfg.raft_join = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "raft-non-voting")) {
            cfg.raft_non_voting = boolVal(inline_val);
        } else if (std.mem.eql(u8, flag_name, "raft-logs-only")) {
            cfg.raft_logs_only = boolVal(inline_val);
        } else if (std.mem.eql(u8, flag_name, "raft-durability")) {
            cfg.raft_durability = try raft_log.DurabilityMode.fromString(try nextVal(inline_val, argv, &i));
        } else if (std.mem.eql(u8, flag_name, "raft-allow-replica-reads")) {
            cfg.raft_allow_replica_reads = boolVal(inline_val);
        } else if (std.mem.eql(u8, flag_name, "raft-tls-cert")) {
            cfg.raft_tls_cert = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "raft-tls-key")) {
            cfg.raft_tls_key = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "raft-tls-ca")) {
            cfg.raft_tls_ca = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "raft-recover-to")) {
            cfg.raft_recover_to = try nextVal(inline_val, argv, &i);
        } else if (std.mem.eql(u8, flag_name, "raft-recover-no-retire")) {
            cfg.raft_recover_retire = !boolVal(inline_val);
        } else {
            return error.UnknownFlag;
        }
    }

    if (cfg.positional.items.len > 0 and cfg.raft_recover_to == null) {
        cfg.db_path = cfg.positional.items[0];
    }
    return cfg;
}

fn parseCompression(s: []const u8) !options_mod.CompressionType {
    if (std.ascii.eqlIgnoreCase(s, "auto")) return .auto;
    if (std.ascii.eqlIgnoreCase(s, "none")) return .none;
    if (std.ascii.eqlIgnoreCase(s, "gzip")) return .gzip;
    if (std.ascii.eqlIgnoreCase(s, "zstd")) return .zstd;
    if (std.ascii.eqlIgnoreCase(s, "snappy")) return .snappy;
    if (std.ascii.eqlIgnoreCase(s, "lz4")) return .lz4;
    return error.InvalidCompression;
}

// =============================================================================
// Interactive / Script Shell State & Dot Commands
// =============================================================================

pub const ShellState = struct {
    allocator: std.mem.Allocator,
    io: Io,
    db: *Database,
    db_path: []u8,
    db_opts: lsm_mod.Options,
    session: *Session,
    fmt: formatter.FormatOptions = .{},
    echo: bool = false,
    trace: bool = false,
    timer: bool = false,
    bail: bool = false,
    show_changes: bool = false,
    allow_dot_commands: bool = true,
    output_file: ?[]u8 = null,
    once_file: ?[]u8 = null,
    should_exit: bool = false,
    owns_db: bool = true,

    pub fn init(allocator: std.mem.Allocator, io: Io, db: *Database, db_path: []const u8, db_opts: lsm_mod.Options, allow_dot: bool) !ShellState {
        const sess = try db.newSession(.native);
        return .{
            .allocator = allocator,
            .io = io,
            .db = db,
            .db_path = try allocator.dupe(u8, db_path),
            .db_opts = db_opts,
            .session = sess,
            .allow_dot_commands = allow_dot,
        };
    }

    pub fn deinit(self: *ShellState) void {
        self.session.close();
        if (self.owns_db) {
            self.db.close() catch {};
        }
        self.allocator.free(self.db_path);
        if (!std.mem.eql(u8, self.fmt.null_value, "NULL")) {
            self.allocator.free(self.fmt.null_value);
        }
        if (self.output_file) |of| self.allocator.free(of);
        if (self.once_file) |of| self.allocator.free(of);
    }

    pub fn writeOutput(self: *ShellState, text: []const u8) !void {
        if (text.len == 0) return;
        const target = self.once_file orelse self.output_file;
        if (target) |path| {
            var f = try Io.Dir.cwd().createFile(self.io, path, .{ .truncate = true });
            defer f.close(self.io);
            try f.writeStreamingAll(self.io, text);
            if (self.once_file) |of| {
                self.allocator.free(of);
                self.once_file = null;
            }
            return;
        }
        writeFd(1, text);
    }

    pub fn runInput(self: *ShellState, input: []const u8) anyerror!bool {
        var had_error = false;
        var sql_buf: std.ArrayList(u8) = .empty;
        defer sql_buf.deinit(self.allocator);

        var lines = std.mem.splitScalar(u8, input, '\n');
        while (lines.next()) |raw_line| {
            if (self.should_exit) break;
            const line = std.mem.trimEnd(u8, raw_line, "\r");
            const trimmed = std.mem.trim(u8, line, " \t");

            if (sql_buf.items.len == 0 and trimmed.len > 0 and trimmed[0] == '.') {
                if (!self.allow_dot_commands) {
                    writeErr("Error: dot commands are disabled in non-interactive mode (pass --allow-dot-commands)\n");
                    had_error = true;
                    if (self.bail) return false;
                    continue;
                }
                self.execDotCommand(trimmed) catch |err| {
                    var eb: [256]u8 = undefined;
                    const msg = std.fmt.bufPrint(&eb, "Error: {s}\n", .{@errorName(err)}) catch "Error\n";
                    writeErr(msg);
                    had_error = true;
                    if (self.bail) return false;
                };
                continue;
            }

            if (sql_buf.items.len > 0) try sql_buf.append(self.allocator, '\n');
            try sql_buf.appendSlice(self.allocator, line);

            if (isCompleteSql(sql_buf.items)) {
                const ok = try self.execSqlChunk(sql_buf.items);
                sql_buf.clearRetainingCapacity();
                if (!ok) {
                    had_error = true;
                    if (self.bail) return false;
                }
            }
        }

        if (!self.should_exit and std.mem.trim(u8, sql_buf.items, " \t\r\n").len > 0) {
            const ok = try self.execSqlChunk(sql_buf.items);
            if (!ok) had_error = true;
        }
        return !had_error;
    }

    pub fn execSqlChunk(self: *ShellState, sql_text: []const u8) !bool {
        var stmts = try tokenizer.splitStatements(self.allocator, sql_text, self.db_opts.mysql_quoting);
        defer stmts.deinit(self.allocator);

        var all_ok = true;
        for (stmts.items) |stmt| {
            const st = std.mem.trim(u8, stmt, " \t\r\n;");
            if (st.len == 0) continue;

            if (self.echo) {
                try self.writeOutput(st);
                try self.writeOutput(";\n");
            }
            if (self.trace) {
                writeErr("-- TRACE: ");
                writeErr(st);
                writeErr("\n");
            }

            const t0 = Io.Clock.awake.now(self.io).nanoseconds;
            var res = self.session.exec(st, &.{}) catch |err| {
                var eb: [256]u8 = undefined;
                const msg = std.fmt.bufPrint(&eb, "Error: {s}\n", .{@errorName(err)}) catch "Error\n";
                writeErr(msg);
                all_ok = false;
                if (self.bail) return false;
                continue;
            };
            defer res.deinit();
            const elapsed_ns = Io.Clock.awake.now(self.io).nanoseconds - t0;

            if (res.columns.items.len > 0) {
                const formatted = try formatter.formatResult(self.allocator, &res, self.fmt);
                defer self.allocator.free(formatted);
                try self.writeOutput(formatted);
            } else if (self.show_changes) {
                const ch = try std.fmt.allocPrint(self.allocator, "changes: {d}\n", .{res.affected_rows});
                defer self.allocator.free(ch);
                try self.writeOutput(ch);
            }

            if (self.timer) {
                const ms = @as(f64, @floatFromInt(elapsed_ns)) / 1_000_000.0;
                const tm = try std.fmt.allocPrint(self.allocator, "Run Time: {d:.3} ms\n", .{ms});
                defer self.allocator.free(tm);
                writeErr(tm);
            }
        }
        return all_ok;
    }

    pub fn execDotCommand(self: *ShellState, line: []const u8) !void {
        const alloc = self.allocator;
        const space_idx = std.mem.indexOfAny(u8, line, " \t") orelse line.len;
        const cmd = line[0..space_idx];
        const arg = if (space_idx < line.len) std.mem.trim(u8, line[space_idx + 1 ..], " \t") else "";

        if (std.ascii.eqlIgnoreCase(cmd, ".quit") or std.ascii.eqlIgnoreCase(cmd, ".exit")) {
            self.should_exit = true;
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".dialect")) {
            if (std.ascii.eqlIgnoreCase(arg, "postgres") or std.ascii.eqlIgnoreCase(arg, "postgresql")) {
                self.session.dialect = .postgres;
                self.session.mysql_quoting = false;
            } else if (std.ascii.eqlIgnoreCase(arg, "mysql")) {
                self.session.dialect = .mysql;
                self.session.mysql_quoting = true;
            } else if (std.ascii.eqlIgnoreCase(arg, "native")) {
                self.session.dialect = .native;
                self.session.mysql_quoting = false;
            } else return error.InvalidDialect;
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".version")) {
            try self.writeOutput(VERSION ++ "\n");
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".help")) {
            try self.writeOutput(DOT_HELP);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".tables")) {
            const q = if (arg.len > 0)
                try std.fmt.allocPrint(alloc, "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE '{s}' ORDER BY name", .{arg})
            else
                try alloc.dupe(u8, "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name");
            defer alloc.free(q);
            _ = try self.execSqlChunk(q);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".views")) {
            const q = if (arg.len > 0)
                try std.fmt.allocPrint(alloc, "SELECT name FROM sqlite_master WHERE type='view' AND name LIKE '{s}' ORDER BY name", .{arg})
            else
                try alloc.dupe(u8, "SELECT name FROM sqlite_master WHERE type='view' ORDER BY name");
            defer alloc.free(q);
            _ = try self.execSqlChunk(q);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".indexes")) {
            const q = if (arg.len > 0)
                try std.fmt.allocPrint(alloc, "SELECT name, tbl_name FROM sqlite_master WHERE type='index' AND tbl_name='{s}' ORDER BY name", .{arg})
            else
                try alloc.dupe(u8, "SELECT name, tbl_name FROM sqlite_master WHERE type='index' ORDER BY name");
            defer alloc.free(q);
            _ = try self.execSqlChunk(q);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".triggers")) {
            const q = if (arg.len > 0)
                try std.fmt.allocPrint(alloc, "SELECT name, tbl_name FROM sqlite_master WHERE type='trigger' AND tbl_name='{s}' ORDER BY name", .{arg})
            else
                try alloc.dupe(u8, "SELECT name, tbl_name FROM sqlite_master WHERE type='trigger' ORDER BY name");
            defer alloc.free(q);
            _ = try self.execSqlChunk(q);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".schema") or std.ascii.eqlIgnoreCase(cmd, ".fullschema")) {
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(alloc);
            self.db.catalog_mu.lockSharedUncancelable(self.io);
            defer self.db.catalog_mu.unlockShared(self.io);
            var tit = self.db.catalog.tables.valueIterator();
            while (tit.next()) |t| {
                if (arg.len > 0 and !std.ascii.eqlIgnoreCase(t.name, arg)) continue;
                try appendCreateTableDdl(&out, alloc, t);
            }
            var vit = self.db.catalog.views.valueIterator();
            while (vit.next()) |v| {
                if (arg.len > 0 and !std.ascii.eqlIgnoreCase(v.name, arg)) continue;
                try out.appendSlice(alloc, "CREATE VIEW ");
                try out.appendSlice(alloc, v.name);
                try out.appendSlice(alloc, " AS ");
                try out.appendSlice(alloc, v.query_sql);
                try out.appendSlice(alloc, ";\n");
            }
            try self.writeOutput(out.items);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".databases")) {
            const msg = try std.fmt.allocPrint(alloc, "main: {s}\n", .{self.db_path});
            defer alloc.free(msg);
            try self.writeOutput(msg);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".dump")) {
            try self.dotDump(arg);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".integrity") or std.ascii.eqlIgnoreCase(cmd, ".check")) {
            const rep = try self.db.checkIntegrity();
            const msg = try std.fmt.allocPrint(
                alloc,
                "OK (tables={d}, rows={d}, index_entries={d}, sstables={d}, physical_entries={d})\n",
                .{ rep.tables_checked, rep.rows_checked, rep.index_entries_checked, rep.sstables_checked, rep.physical_entries_checked },
            );
            defer alloc.free(msg);
            try self.writeOutput(msg);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".manifest")) {
            var dir = try Io.Dir.cwd().openDir(self.io, self.db_path, .{});
            defer dir.close(self.io);
            const mf_opt = try manifest_mod.readFile(alloc, self.io, dir);
            if (mf_opt == null) {
                try self.writeOutput("No MANIFEST file yet (all data currently in memtable/WAL).\n");
                return;
            }
            var mf = mf_opt.?;
            defer mf.deinit(alloc);
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(alloc);
            try out.appendSlice(alloc, "MANIFEST v2:\n");
            for (mf.levels, 0..) |lvl, i| {
                const line_s = try std.fmt.allocPrint(alloc, "  L{d}: {d} files\n", .{ i, lvl.items.len });
                defer alloc.free(line_s);
                try out.appendSlice(alloc, line_s);
                for (lvl.items) |fm| {
                    const fs = try std.fmt.allocPrint(alloc, "    #{d} size={d} max_seq={d}\n", .{ fm.number, fm.file_size, fm.max_seq });
                    defer alloc.free(fs);
                    try out.appendSlice(alloc, fs);
                }
            }
            try self.writeOutput(out.items);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".status") or std.ascii.eqlIgnoreCase(cmd, ".stats")) {
            const st = self.db.lsm.stats();
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(alloc);
            const s1 = try std.fmt.allocPrint(alloc,
                "Path: {s}\nPage Size: {d}\nSequence: {d}\nWAL Enabled: {s} (records={d}, syncs={d})\nMemtable: {d} bytes ({d} entries)\nFlushes: {d}, Compactions: {d}\nBlock Cache: {d} bytes (hits={d}, misses={d})\nActive Snapshots: {d}\n",
                .{
                    self.db_path,
                    st.page_size,
                    st.seq_num,
                    if (st.wal_enabled) "yes" else "no",
                    st.wal_records,
                    st.wal_syncs,
                    st.mem_size,
                    st.mem_entries,
                    st.completed_flushes,
                    st.completed_compactions,
                    st.block_cache_bytes,
                    st.block_cache_hits,
                    st.block_cache_misses,
                    st.snapshot_pins,
                },
            );
            defer alloc.free(s1);
            try out.appendSlice(alloc, s1);
            for (st.levels, 0..) |lv, i| {
                if (lv.file_count > 0) {
                    const ls = try std.fmt.allocPrint(alloc, "  L{d}: {d} files, {d} bytes\n", .{ i, lv.file_count, lv.total_size });
                    defer alloc.free(ls);
                    try out.appendSlice(alloc, ls);
                }
            }
            try self.writeOutput(out.items);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".locks")) {
            const waits = try self.db.lockWaits(alloc);
            defer {
                for (waits) |*w| w.deinit(alloc);
                alloc.free(waits);
            }
            if (waits.len == 0) {
                try self.writeOutput("No active lock waits.\n");
            } else {
                for (waits) |w| {
                    const ls = try std.fmt.allocPrint(alloc, "session={d} kind={s} exclusive={s} blockers={d}\n", .{
                        w.session_id, w.resource_kind, if (w.exclusive) "yes" else "no", w.blockers.len,
                    });
                    defer alloc.free(ls);
                    try self.writeOutput(ls);
                }
            }
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".explain") or std.ascii.eqlIgnoreCase(cmd, ".plan")) {
            if (arg.len == 0) return error.MissingArgument;
            const q = try std.fmt.allocPrint(alloc, "EXPLAIN {s}", .{arg});
            defer alloc.free(q);
            _ = try self.execSqlChunk(q);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".backup") or std.ascii.eqlIgnoreCase(cmd, ".save")) {
            if (arg.len == 0) return error.MissingArgument;
            try self.db.backup(arg);
            const msg = try std.fmt.allocPrint(alloc, "Backup written to {s}\n", .{arg});
            defer alloc.free(msg);
            try self.writeOutput(msg);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".import")) {
            var it = std.mem.tokenizeAny(u8, arg, " \t");
            const file_path = it.next() orelse return error.MissingArgument;
            const tbl_name = it.next() orelse return error.MissingArgument;
            try self.dotImport(file_path, tbl_name);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".read")) {
            if (arg.len == 0) return error.MissingArgument;
            const content = try Io.Dir.cwd().readFileAlloc(self.io, arg, alloc, .limited(64 * 1024 * 1024));
            defer alloc.free(content);
            _ = try self.runInput(content);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".open")) {
            if (arg.len == 0) return error.MissingArgument;
            const new_db = try Database.open(alloc, self.io, arg, self.db_opts);
            const new_sess = try new_db.newSession(.native);
            self.session.close();
            if (self.owns_db) self.db.close() catch {};
            self.db = new_db;
            self.session = new_sess;
            self.owns_db = true;
            alloc.free(self.db_path);
            self.db_path = try alloc.dupe(u8, arg);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".cd")) {
            if (arg.len == 0) return error.MissingArgument;
            var pb: [std.fs.max_path_bytes]u8 = undefined;
            if (arg.len >= pb.len) return error.NameTooLong;
            @memcpy(pb[0..arg.len], arg);
            pb[arg.len] = 0;
            if (chdir(pb[0..arg.len :0]) != 0) return error.ChdirFailed;
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".output")) {
            if (self.output_file) |of| {
                alloc.free(of);
                self.output_file = null;
            }
            if (arg.len > 0 and !std.ascii.eqlIgnoreCase(arg, "stdout")) {
                self.output_file = try alloc.dupe(u8, arg);
            }
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".once")) {
            if (self.once_file) |of| {
                alloc.free(of);
                self.once_file = null;
            }
            if (arg.len > 0) self.once_file = try alloc.dupe(u8, arg);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".print")) {
            try self.writeOutput(arg);
            try self.writeOutput("\n");
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".mode")) {
            if (arg.len == 0) {
                const msg = try std.fmt.allocPrint(alloc, "current output mode: {s}\n", .{self.fmt.mode.toString()});
                defer alloc.free(msg);
                try self.writeOutput(msg);
            } else {
                self.fmt.mode = try formatter.OutputMode.fromString(arg);
            }
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".nullvalue")) {
            if (!std.mem.eql(u8, self.fmt.null_value, "NULL")) {
                alloc.free(self.fmt.null_value);
            }
            self.fmt.null_value = try alloc.dupe(u8, arg);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".echo")) {
            self.echo = parseOnOff(arg, !self.echo);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".trace")) {
            self.trace = parseOnOff(arg, !self.trace);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".timer")) {
            self.timer = parseOnOff(arg, !self.timer);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".bail")) {
            self.bail = parseOnOff(arg, !self.bail);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".changes")) {
            self.show_changes = parseOnOff(arg, !self.show_changes);
            return;
        }
        if (std.ascii.eqlIgnoreCase(cmd, ".shell") or std.ascii.eqlIgnoreCase(cmd, ".system")) {
            if (arg.len == 0) return error.MissingArgument;
            const cz = try alloc.alloc(u8, arg.len + 1);
            defer alloc.free(cz);
            @memcpy(cz[0..arg.len], arg);
            cz[arg.len] = 0;
            _ = system(cz[0..arg.len :0]);
            return;
        }

        return error.UnknownDotCommand;
    }

    fn dotDump(self: *ShellState, table_filter: []const u8) !void {
        const alloc = self.allocator;
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(alloc);
        try out.appendSlice(alloc, "BEGIN TRANSACTION;\n");

        var table_names: std.ArrayList([]u8) = .empty;
        defer {
            for (table_names.items) |n| alloc.free(n);
            table_names.deinit(alloc);
        }

        {
            self.db.catalog_mu.lockSharedUncancelable(self.io);
            defer self.db.catalog_mu.unlockShared(self.io);
            var tit = self.db.catalog.tables.valueIterator();
            while (tit.next()) |t| {
                if (table_filter.len > 0 and !std.ascii.eqlIgnoreCase(t.name, table_filter)) continue;
                try appendCreateTableDdl(&out, alloc, t);
                try table_names.append(alloc, try alloc.dupe(u8, t.name));
            }
        }

        for (table_names.items) |tname| {
            const q = try std.fmt.allocPrint(alloc, "SELECT * FROM \"{s}\"", .{tname});
            defer alloc.free(q);
            var res = try self.session.exec(q, &.{});
            defer res.deinit();
            for (res.rows.items) |row| {
                try out.appendSlice(alloc, "INSERT INTO \"");
                try out.appendSlice(alloc, tname);
                try out.appendSlice(alloc, "\" VALUES(");
                for (row, 0..) |v, i| {
                    if (i > 0) try out.append(alloc, ',');
                    switch (v) {
                        .null_val => try out.appendSlice(alloc, "NULL"),
                        .boolean => |b| try out.appendSlice(alloc, if (b) "1" else "0"),
                        .integer, .unsigned, .real => {
                            const s = try v.toStringAlloc(alloc);
                            defer alloc.free(s);
                            try out.appendSlice(alloc, s);
                        },
                        else => {
                            const s = try v.toStringAlloc(alloc);
                            defer alloc.free(s);
                            try out.append(alloc, '\'');
                            for (s) |ch| {
                                if (ch == '\'') try out.append(alloc, '\'');
                                try out.append(alloc, ch);
                            }
                            try out.append(alloc, '\'');
                        },
                    }
                }
                try out.appendSlice(alloc, ");\n");
            }
        }

        try out.appendSlice(alloc, "COMMIT;\n");
        try self.writeOutput(out.items);
    }

    fn dotImport(self: *ShellState, file_path: []const u8, tbl_name: []const u8) !void {
        const alloc = self.allocator;
        const raw = try Io.Dir.cwd().readFileAlloc(self.io, file_path, alloc, .limited(64 * 1024 * 1024));
        defer alloc.free(raw);

        const delim: u8 = if (self.fmt.mode == .tabs) '\t' else ',';
        var lines = std.mem.splitScalar(u8, raw, '\n');
        var imported: usize = 0;

        try self.session.begin(.{});
        errdefer self.session.rollback();

        while (lines.next()) |raw_line| {
            const line = std.mem.trimEnd(u8, raw_line, "\r");
            if (line.len == 0) continue;

            var fields: std.ArrayList([]const u8) = .empty;
            defer fields.deinit(alloc);
            var fit = std.mem.splitScalar(u8, line, delim);
            while (fit.next()) |f| try fields.append(alloc, std.mem.trim(u8, f, "\""));

            var sql_buf: std.ArrayList(u8) = .empty;
            defer sql_buf.deinit(alloc);
            try sql_buf.appendSlice(alloc, "INSERT INTO \"");
            try sql_buf.appendSlice(alloc, tbl_name);
            try sql_buf.appendSlice(alloc, "\" VALUES (");
            const params = try alloc.alloc(value_mod.Value, fields.items.len);
            defer value_mod.freeRow(alloc, params);
            for (fields.items, 0..) |f, i| {
                if (i > 0) try sql_buf.append(alloc, ',');
                try sql_buf.append(alloc, '?');
                params[i] = .{ .text = try alloc.dupe(u8, f) };
            }
            try sql_buf.append(alloc, ')');

            var res = try self.session.exec(sql_buf.items, params);
            res.deinit();
            imported += 1;
        }
        try self.session.commit(.default);
        const msg = try std.fmt.allocPrint(alloc, "Imported {d} rows into {s}\n", .{ imported, tbl_name });
        defer alloc.free(msg);
        try self.writeOutput(msg);
    }
};

fn appendCreateTableDdl(out: *std.ArrayList(u8), alloc: std.mem.Allocator, t: *const @import("../sql/catalog.zig").TableInfo) !void {
    try out.appendSlice(alloc, "CREATE TABLE \"");
    try out.appendSlice(alloc, t.name);
    try out.appendSlice(alloc, "\" (");
    for (t.columns.items, 0..) |c, i| {
        if (i > 0) try out.appendSlice(alloc, ", ");
        try out.append(alloc, '"');
        try out.appendSlice(alloc, c.name);
        try out.appendSlice(alloc, "\" ");
        try out.appendSlice(alloc, c.declared_sql);
        if (c.primary_key) try out.appendSlice(alloc, " PRIMARY KEY");
        if (c.not_null) try out.appendSlice(alloc, " NOT NULL");
    }
    try out.appendSlice(alloc, ");\n");
}

fn parseOnOff(arg: []const u8, toggle: bool) bool {
    if (arg.len == 0) return toggle;
    return std.ascii.eqlIgnoreCase(arg, "on") or std.mem.eql(u8, arg, "1") or std.ascii.eqlIgnoreCase(arg, "true");
}

fn isCompleteSql(s: []const u8) bool {
    const trimmed = std.mem.trim(u8, s, " \t\r\n");
    if (trimmed.len == 0) return false;
    var in_sq = false;
    var in_dq = false;
    var in_line_comment = false;
    var in_block_comment = false;
    var is_trigger = false;
    var block_depth: i32 = 0;

    var i: usize = 0;
    while (i < trimmed.len) {
        const c = trimmed[i];
        if (in_line_comment) {
            if (c == '\n') in_line_comment = false;
            i += 1;
            continue;
        }
        if (in_block_comment) {
            if (c == '*' and i + 1 < trimmed.len and trimmed[i + 1] == '/') {
                in_block_comment = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if (in_sq) {
            if (c == '\'' and i + 1 < trimmed.len and trimmed[i + 1] == '\'') {
                i += 2;
                continue;
            }
            if (c == '\'') in_sq = false;
            i += 1;
            continue;
        }
        if (in_dq) {
            if (c == '"') in_dq = false;
            i += 1;
            continue;
        }
        if (c == '-' and i + 1 < trimmed.len and trimmed[i + 1] == '-') {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if (c == '/' and i + 1 < trimmed.len and trimmed[i + 1] == '*') {
            in_block_comment = true;
            i += 2;
            continue;
        }
        if (c == '\'') {
            in_sq = true;
            i += 1;
            continue;
        }
        if (c == '"') {
            in_dq = true;
            i += 1;
            continue;
        }
        if (std.ascii.isAlphabetic(c) or c == '_') {
            const start = i;
            while (i < trimmed.len and (std.ascii.isAlphanumeric(trimmed[i]) or trimmed[i] == '_')) : (i += 1) {}
            const word = trimmed[start..i];
            if (std.ascii.eqlIgnoreCase(word, "TRIGGER")) {
                is_trigger = true;
            } else if (is_trigger and (std.ascii.eqlIgnoreCase(word, "BEGIN") or std.ascii.eqlIgnoreCase(word, "CASE"))) {
                block_depth += 1;
            } else if (is_trigger and std.ascii.eqlIgnoreCase(word, "END")) {
                if (block_depth > 0) block_depth -= 1;
            }
            continue;
        }
        i += 1;
    }
    if (in_sq or in_dq or in_block_comment) return false;
    if (is_trigger and block_depth > 0) return false;
    return trimmed[trimmed.len - 1] == ';';
}

// =============================================================================
// Top-Level CLI Entrypoint (All 5 Modes)
// =============================================================================

pub fn run(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;

    const argv = try init.minimal.args.toSlice(init.arena.allocator());

    // Companion Benchmark & Inspection Subcommands (zlopdb bench ... / zlopdb tool ...)
    if (argv.len >= 2 and std.mem.eql(u8, argv[1], "bench")) {
        tools.runBench(allocator, io, argv[2..]) catch |err| {
            var eb: [256]u8 = undefined;
            const msg = std.fmt.bufPrint(&eb, "bench error: {s}\n", .{@errorName(err)}) catch "";
            writeErr(msg);
            std.process.exit(1);
        };
        return;
    }
    if (argv.len >= 2 and std.mem.eql(u8, argv[1], "tool")) {
        tools.runTool(allocator, io, argv[2..]) catch |err| {
            var eb: [256]u8 = undefined;
            const msg = std.fmt.bufPrint(&eb, "tool error: {s}\n", .{@errorName(err)}) catch "";
            writeErr(msg);
            std.process.exit(1);
        };
        return;
    }

    var cfg = parseArgs(allocator, argv) catch |err| {
        var eb: [256]u8 = undefined;
        const msg = std.fmt.bufPrint(&eb, "Error parsing arguments: {s}\nRun 'zlopdb --help' for usage.\n", .{@errorName(err)}) catch "";
        writeErr(msg);
        std.process.exit(2);
    };
    defer cfg.deinit(allocator);

    if (cfg.show_help) {
        writeFd(1, USAGE_TEXT);
        return;
    }
    if (cfg.show_version) {
        writeFd(1, VERSION ++ "\n");
        return;
    }

    // Mode 1: Offline Raft Disaster Recovery (--raft-recover-to)
    if (cfg.raft_recover_to) |dest_dir| {
        if (cfg.positional.items.len == 0) {
            writeErr("Error: --raft-recover-to requires at least one source Raft node directory\n");
            std.process.exit(1);
        }
        var report = try raft_node.recoverStable(allocator, io, cfg.positional.items, dest_dir, cfg.raft_recover_retire);
        defer report.deinit(allocator);
        const msg = try std.fmt.allocPrint(
            allocator,
            "Recovered cluster '{s}' from node '{s}' (index={d}, term={d}, entries={d}, tables={d}, rows={d}) into {s}\n",
            .{ report.cluster_id, report.source_node_id, report.recovered_index, report.recovered_term, report.entries_replayed, report.integrity.tables_checked, report.integrity.rows_checked, dest_dir },
        );
        defer allocator.free(msg);
        writeFd(1, msg);
        return;
    }

    const db_path = cfg.db_path orelse "./zlopdb.data";

    // Optional Raft Node startup (Mode 2 or Mode 3)
    var rnode: ?*raft_node.Node = null;
    defer if (rnode) |n| n.close() catch {};
    var raft_srv_tls: ?tls.ServerContext = null;
    defer if (raft_srv_tls) |*t| t.deinit();
    var raft_cli_tls: ?tls.ClientContext = null;
    defer if (raft_cli_tls) |*t| t.deinit();

    var standalone_db: ?*Database = null;
    defer if (standalone_db) |d| d.close() catch {};

    if (cfg.hasRaft()) {
        const tok = cfg.raft_token orelse {
            writeErr("Error: --raft-token (>= 16 chars) is required when Raft is enabled\n");
            std.process.exit(1);
        };
        if (cfg.raft_tls_cert != null and cfg.raft_tls_key != null) {
            raft_srv_tls = try tls.ServerContext.init(.{
                .cert_path = cfg.raft_tls_cert.?,
                .key_path = cfg.raft_tls_key.?,
                .ca_path = cfg.raft_tls_ca,
                .require_client_cert = cfg.raft_tls_ca != null,
            });
        }
        if (cfg.raft_tls_ca != null) {
            raft_cli_tls = try tls.ClientContext.init(.{
                .ca_path = cfg.raft_tls_ca,
                .cert_path = cfg.raft_tls_cert,
                .key_path = cfg.raft_tls_key,
            });
        }
        rnode = try raft_node.Node.open(allocator, io, .{
            .node_dir = db_path,
            .node_id = cfg.raft_node_id orelse "node-1",
            .cluster_id = cfg.raft_cluster_id,
            .cluster_token = tok,
            .raft_addr = cfg.raft_listen orelse "127.0.0.1:9000",
            .control_addr = cfg.raft_control_listen orelse "127.0.0.1:9100",
            .bootstrap = cfg.raft_bootstrap,
            .non_voting = cfg.raft_non_voting,
            .logs_only = cfg.raft_logs_only,
            .durability_mode = cfg.raft_durability,
            .allow_replica_reads = cfg.raft_allow_replica_reads,
            .db_opts = cfg.db_opts,
            .server_tls = if (raft_srv_tls != null) &raft_srv_tls.? else null,
            .client_tls = if (raft_cli_tls != null) &raft_cli_tls.? else null,
        });
        try rnode.?.startNetwork();

        if (cfg.raft_join) |join_addr| {
            const cli = control_http.ControlClient{
                .allocator = allocator,
                .io = io,
                .cluster_token = tok,
                .client_tls = if (raft_cli_tls != null) &raft_cli_tls.? else null,
            };
            const body = try std.fmt.allocPrint(allocator, "{{\"node_id\":\"{s}\",\"raft_addr\":\"{s}\",\"control_addr\":\"{s}\",\"voter\":{s},\"logs_only\":{s}}}", .{
                rnode.?.meta.node_id,
                rnode.?.meta.raft_addr,
                rnode.?.meta.control_addr,
                if (cfg.raft_non_voting) "false" else "true",
                if (cfg.raft_logs_only) "true" else "false",
            });
            defer allocator.free(body);
            const resp = try cli.request(join_addr, "POST", "/v1/join", body);
            defer allocator.free(resp.headers);
            defer allocator.free(resp.body);
        }
    } else {
        standalone_db = try Database.open(allocator, io, db_path, cfg.db_opts);
    }

    const active_db: ?*Database = if (rnode) |n| n.db else standalone_db;

    // Mode 2: Wire Server Mode (MySQL and/or PostgreSQL simultaneously)
    if (cfg.hasWireServer()) {
        const db = active_db orelse {
            writeErr("Error: --raft-logs-only node cannot serve SQL wire protocols\n");
            std.process.exit(1);
        };
        installSignalHandlers();

        var mysql_tls_ctx: ?tls.ServerContext = null;
        defer if (mysql_tls_ctx) |*t| t.deinit();
        if (cfg.mysql_tls_cert != null and cfg.mysql_tls_key != null) {
            mysql_tls_ctx = try tls.ServerContext.init(.{
                .cert_path = cfg.mysql_tls_cert.?,
                .key_path = cfg.mysql_tls_key.?,
                .ca_path = cfg.mysql_tls_client_ca,
                .require_client_cert = cfg.mysql_tls_client_ca != null,
            });
        }

        var pg_tls_ctx: ?tls.ServerContext = null;
        defer if (pg_tls_ctx) |*t| t.deinit();
        if (cfg.pg_tls_cert != null and cfg.pg_tls_key != null) {
            pg_tls_ctx = try tls.ServerContext.init(.{
                .cert_path = cfg.pg_tls_cert.?,
                .key_path = cfg.pg_tls_key.?,
                .ca_path = cfg.pg_tls_client_ca,
                .require_client_cert = cfg.pg_tls_client_ca != null,
            });
        }

        var msrv: ?*mysql_server.MySQLServer = null;
        defer if (msrv) |s| s.deinit();
        var m_tcp_listener: ?net_conn.Listener = null;
        var m_unix_listener: ?net_conn.Listener = null;
        var m_tcp_th: ?std.Thread = null;
        var m_unix_th: ?std.Thread = null;

        if (cfg.mysql_listen != null or cfg.mysql_socket != null) {
            msrv = try mysql_server.MySQLServer.init(allocator, io, db, .{
                .username = cfg.mysql_user,
                .password = cfg.mysql_password,
                .database = cfg.mysql_database,
                .tls_ctx = if (mysql_tls_ctx != null) &mysql_tls_ctx.? else null,
                .require_tls = cfg.mysql_require_tls,
            });
            if (cfg.mysql_listen) |addr| {
                const ep = try net_conn.Endpoint.parseTcp(addr);
                m_tcp_listener = try net_conn.Listener.bindEndpoint(allocator, io, ep);
                m_tcp_th = try std.Thread.spawn(.{}, mysql_server.MySQLServer.serve, .{ msrv.?, &m_tcp_listener.? });
                const info = try std.fmt.allocPrint(allocator, "MySQL server listening on {s}\n", .{addr});
                defer allocator.free(info);
                writeErr(info);
            }
            if (cfg.mysql_socket) |sp| {
                m_unix_listener = try net_conn.Listener.bindUnix(allocator, io, sp);
                m_unix_th = try std.Thread.spawn(.{}, mysql_server.MySQLServer.serve, .{ msrv.?, &m_unix_listener.? });
                const info = try std.fmt.allocPrint(allocator, "MySQL server listening on unix://{s}\n", .{sp});
                defer allocator.free(info);
                writeErr(info);
            }
        }

        var psrv: ?*postgres_server.PostgresServer = null;
        defer if (psrv) |s| s.deinit();
        var p_tcp_listener: ?net_conn.Listener = null;
        var p_unix_listener: ?net_conn.Listener = null;
        var p_tcp_th: ?std.Thread = null;
        var p_unix_th: ?std.Thread = null;

        if (cfg.pg_listen != null or cfg.pg_socket != null) {
            psrv = try postgres_server.PostgresServer.init(allocator, io, db, .{
                .username = cfg.pg_user,
                .password = cfg.pg_password,
                .database = cfg.pg_database,
                .tls_ctx = if (pg_tls_ctx != null) &pg_tls_ctx.? else null,
                .require_tls = cfg.pg_require_tls,
            });
            if (cfg.pg_listen) |addr| {
                const ep = try net_conn.Endpoint.parseTcp(addr);
                p_tcp_listener = try net_conn.Listener.bindEndpoint(allocator, io, ep);
                p_tcp_th = try std.Thread.spawn(.{}, postgres_server.PostgresServer.serve, .{ psrv.?, &p_tcp_listener.? });
                const info = try std.fmt.allocPrint(allocator, "PostgreSQL server listening on {s}\n", .{addr});
                defer allocator.free(info);
                writeErr(info);
            }
            if (cfg.pg_socket) |sp| {
                p_unix_listener = try net_conn.Listener.bindUnix(allocator, io, sp);
                p_unix_th = try std.Thread.spawn(.{}, postgres_server.PostgresServer.serve, .{ psrv.?, &p_unix_listener.? });
                const info = try std.fmt.allocPrint(allocator, "PostgreSQL server listening on unix://{s}\n", .{sp});
                defer allocator.free(info);
                writeErr(info);
            }
        }

        // Wait until SIGINT/SIGTERM
        while (!g_shutdown_requested.load(.acquire)) {
            io.sleep(Io.Duration.fromMilliseconds(100), .awake) catch {};
        }

        if (msrv) |s| s.stop();
        if (psrv) |s| s.stop();
        if (m_tcp_listener) |*l| l.close();
        if (m_unix_listener) |*l| l.close();
        if (p_tcp_listener) |*l| l.close();
        if (p_unix_listener) |*l| l.close();
        if (m_tcp_th) |th| th.join();
        if (m_unix_th) |th| th.join();
        if (p_tcp_th) |th| th.join();
        if (p_unix_th) |th| th.join();
        return;
    }

    // Mode 3: Replicated-only node (no wire server, no -c command)
    if (rnode != null and cfg.exec_sql == null and isatty(0) != 0) {
        installSignalHandlers();
        writeErr("Raft node running (Ctrl+C to stop)...\n");
        while (!g_shutdown_requested.load(.acquire)) {
            io.sleep(Io.Duration.fromMilliseconds(100), .awake) catch {};
        }
        return;
    }

    const db = active_db orelse {
        writeErr("Error: no SQL database available\n");
        std.process.exit(1);
    };

    const interactive = (cfg.exec_sql == null) and (isatty(0) != 0);
    var shell = try ShellState.init(allocator, io, db, db_path, cfg.db_opts, interactive or cfg.allow_dot_commands);
    shell.owns_db = false; // closed by defer above
    defer shell.deinit();

    // Mode 5a: One-shot -c <sql>
    if (cfg.exec_sql) |sql_cmd| {
        const ok = try shell.runInput(sql_cmd);
        if (!ok) std.process.exit(1);
        return;
    }

    // Mode 4: Interactive REPL (raw-mode readline with history & SQL/table tab completion)
    if (interactive) {
        writeFd(1, VERSION ++ "\nEnter \".help\" for usage hints.\n");
        var editor = readline.LineEditor.init(allocator, io);
        defer editor.deinit();

        var sql_buf: std.ArrayList(u8) = .empty;
        defer sql_buf.deinit(allocator);

        while (!shell.should_exit) {
            const prompt = if (sql_buf.items.len == 0) "zlopdb> " else "   ..> ";

            // Collect live table & view names for Tab completion
            var idents: std.ArrayList([]const u8) = .empty;
            defer idents.deinit(allocator);
            {
                shell.db.catalog_mu.lockSharedUncancelable(io);
                defer shell.db.catalog_mu.unlockShared(io);
                var tit = shell.db.catalog.tables.valueIterator();
                while (tit.next()) |t| idents.append(allocator, t.name) catch {};
                var vit = shell.db.catalog.views.valueIterator();
                while (vit.next()) |v| idents.append(allocator, v.name) catch {};
            }

            const rr = try editor.readLine(prompt, idents.items);
            switch (rr) {
                .eof => break,
                .interrupted => {
                    sql_buf.clearRetainingCapacity();
                    continue;
                },
                .line => |owned_line| {
                    defer allocator.free(owned_line);
                    const line = std.mem.trimEnd(u8, owned_line, "\r\n");
                    const trimmed = std.mem.trim(u8, line, " \t");
                    if (trimmed.len > 0) editor.addHistory(trimmed) catch {};

                    if (sql_buf.items.len == 0 and trimmed.len > 0 and trimmed[0] == '.') {
                        shell.execDotCommand(trimmed) catch |err| {
                            var eb: [256]u8 = undefined;
                            const msg = std.fmt.bufPrint(&eb, "Error: {s}\n", .{@errorName(err)}) catch "Error\n";
                            writeErr(msg);
                        };
                        continue;
                    }
                    if (sql_buf.items.len > 0) try sql_buf.append(allocator, '\n');
                    try sql_buf.appendSlice(allocator, line);
                    if (isCompleteSql(sql_buf.items)) {
                        _ = try shell.execSqlChunk(sql_buf.items);
                        sql_buf.clearRetainingCapacity();
                    }
                },
            }
        }
        return;
    }

    // Mode 5b: Piped / non-interactive stdin
    var stdin_all: std.ArrayList(u8) = .empty;
    defer stdin_all.deinit(allocator);
    var rbuf: [4096]u8 = undefined;
    while (true) {
        const n = std.c.read(0, &rbuf, rbuf.len);
        if (n <= 0) break;
        try stdin_all.appendSlice(allocator, rbuf[0..@intCast(n)]);
    }
    const ok = try shell.runInput(stdin_all.items);
    if (!ok) std.process.exit(1);
}

fn readLineFd(fd: c_int, allocator: std.mem.Allocator, out: *std.ArrayList(u8)) bool {
    var b: [1]u8 = undefined;
    var any = false;
    while (true) {
        const n = std.c.read(fd, &b, 1);
        if (n <= 0) return any;
        any = true;
        out.append(allocator, b[0]) catch return false;
        if (b[0] == '\n') return true;
    }
}

fn writeFd(fd: c_int, data: []const u8) void {
    var off: usize = 0;
    while (off < data.len) {
        const n = std.c.write(fd, data.ptr + off, data.len - off);
        if (n <= 0) return;
        off += @intCast(n);
    }
}

fn writeErr(data: []const u8) void {
    writeFd(2, data);
}

const USAGE_TEXT =
    \\Usage: zlopdb [options] [database_dir]
    \\
    \\General Options:
    \\  -h, --help                         Show this help message
    \\  -v, --version                      Show version
    \\  -c, --command <sql>                Execute SQL and exit
    \\  --allow-dot-commands               Allow dot commands in piped/script mode
    \\
    \\Storage & SQL Options:
    \\  --no-wal                           Disable write-ahead log
    \\  --no-wal-fsync                     Disable fsync on WAL writes
    \\  --no-fsync                         Disable all fsyncs
    \\  --no-autoincrement-persistence     Do not persist AUTOINCREMENT counters
    \\  --hash-memtable                    Use hash memtable instead of skiplist
    \\  --parallel-memtable-writes         Enable parallel memtable writes
    \\  --mysql-quoting                    Enable MySQL backtick quoting in native mode
    \\  --compression <codec>              SSTable compression (auto|none|gzip|zstd|snappy|lz4)
    \\  --l0-compression <codec>           L0 compression codec
    \\  --page-size <bytes>                SSTable block/page size (default 4096)
    \\  --block-cache-size <bytes>         Block cache size in bytes
    \\  --mmap-cache                       Use POSIX mmap slab-backed block cache
    \\  --direct-io                        Bypass OS page cache on SSTable reads (F_NOCACHE on macOS, O_DIRECT on Linux)
    \\  --query-memory <bytes>             Memory limit before spilling sorts to disk
    \\  --query-temp-dir <dir>             Temp directory for external spill sorts
    \\  --query-timeout <ms>               Statement timeout in milliseconds
    \\  --lock-timeout <ms>                Row lock timeout in milliseconds
    \\  --deadlock-detection               Enable lock wait-for-graph deadlock detection
    \\
    \\MySQL 4.1 Wire Server Options:
    \\  --mysql-listen <host:port>         Listen for MySQL TCP connections
    \\  --mysql-socket <path>              Listen for MySQL Unix domain socket connections
    \\  --mysql-user <user>                MySQL username (default slopdb)
    \\  --mysql-password <pass>            MySQL password (empty = trust)
    \\  --mysql-database <db>              Default MySQL database
    \\  --mysql-tls-cert/key/client-ca     TLS server certificate, key, and optional mTLS CA
    \\  --mysql-require-tls                Reject non-TLS MySQL clients
    \\
    \\PostgreSQL 3.0 Wire Server Options:
    \\  --postgres-listen <host:port>      Listen for PostgreSQL TCP connections
    \\  --postgres-socket <path>           Listen for PostgreSQL Unix socket connections
    \\  --postgres-user <user>             PostgreSQL username (default slopdb)
    \\  --postgres-password <pass>         PostgreSQL password (SCRAM-SHA-256 when set)
    \\  --postgres-database <db>           Default PostgreSQL database
    \\  --postgres-tls-cert/key/client-ca  TLS server certificate, key, and optional mTLS CA
    \\  --postgres-require-tls             Reject non-TLS PostgreSQL clients
    \\
    \\Raft Replication & Recovery Options:
    \\  --raft-node-id <id>                Unique Raft node ID
    \\  --raft-cluster-id <id>             Cluster identifier
    \\  --raft-token <secret>              Cluster shared secret (>= 16 chars)
    \\  --raft-listen <addr>               Raft RPC listen address
    \\  --raft-control-listen <addr>       Control HTTP API listen address
    \\  --raft-bootstrap                   Bootstrap a new single-node cluster
    \\  --raft-join <control_addr>         Join an existing cluster via control API
    \\  --raft-non-voting                  Run as a non-voting learner replica
    \\  --raft-logs-only                   Run as a logs-only witness voter
    \\  --raft-durability <sync|async>     Commit durability mode
    \\  --raft-recover-to <dest_dir> ...   Offline stable recovery from node directories
    \\
    \\Companion Benchmark & Inspection Tools:
    \\  zlopdb bench <select|write|tpcc|tpch> [options]
    \\  zlopdb tool <snapshot|storage-sql> [options]
    \\
;

const DOT_HELP =
    \\.backup <dest>         Online backup database to <dest>
    \\.bail on|off           Stop after hitting an error
    \\.cd <dir>              Change working directory
    \\.changes on|off        Show number of rows changed by SQL
    \\.databases             List open database path
    \\.dump [table]          Render database content as SQL
    \\.echo on|off           Echo statements before execution
    \\.exit / .quit          Exit this program
    \\.explain <sql>         Show query execution plan
    \\.fullschema            Show full database schema
    \\.help                  Show this help message
    \\.import <file> <table> Import delimited data into table
    \\.indexes [table]       List indexes
    \\.integrity             Run physical + SQL integrity check
    \\.locks                 Show active row lock waits
    \\.manifest              Display LSM MANIFEST metadata
    \\.mode <mode>           Set output mode (table|csv|json|line|markdown|box|tabs)
    \\.nullvalue <str>       Set string displayed for NULL values
    \\.once <file>           Send next command output to file
    \\.open <dir>            Close existing database and open <dir>
    \\.output [file|stdout]  Redirect output to file or stdout
    \\.plan <sql>            Alias for .explain
    \\.print <text>          Print literal text
    \\.read <file>           Execute SQL statements from file
    \\.save <dest>           Alias for .backup
    \\.schema [name]         Show CREATE statements
    \\.shell / .system <cmd> Run system shell command
    \\.stats / .status       Show LSM storage & cache statistics
    \\.tables [pattern]      List tables
    \\.timer on|off          Show query elapsed time
    \\.trace on|off          Trace executed statements to stderr
    \\.triggers [table]      List triggers
    \\.version               Print zlopdb version
    \\.views [pattern]       List views
    \\
;

test "CLI argument parsing and ShellState dot commands (.mode, .dump, .integrity, .backup, .stats)" {
    const gpa = std.testing.allocator;
    const argv = [_][]const u8{
        "zlopdb",
        "--no-wal-fsync",
        "--compression",
        "zstd",
        "--mysql-listen",
        "127.0.0.1:3306",
        "--postgres-listen",
        "127.0.0.1:5432",
        "--allow-dot-commands",
        "/tmp/demo",
    };
    var cfg = try parseArgs(gpa, &argv);
    defer cfg.deinit(gpa);
    try std.testing.expect(cfg.db_opts.disable_wal_sync);
    try std.testing.expectEqual(options_mod.CompressionType.zstd, cfg.db_opts.compression_type);
    try std.testing.expectEqualStrings("127.0.0.1:3306", cfg.mysql_listen.?);
    try std.testing.expectEqualStrings("127.0.0.1:5432", cfg.pg_listen.?);
    try std.testing.expectEqualStrings("/tmp/demo", cfg.db_path.?);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const plen = try tmp.dir.realPath(std.testing.io, &pbuf);
    const db_dir = try std.fmt.allocPrint(gpa, "{s}/cli_db", .{pbuf[0..plen]});
    defer gpa.free(db_dir);
    const out_file = try std.fmt.allocPrint(gpa, "{s}/dump.sql", .{pbuf[0..plen]});
    defer gpa.free(out_file);
    const bak_dir = try std.fmt.allocPrint(gpa, "{s}/bak_db", .{pbuf[0..plen]});
    defer gpa.free(bak_dir);

    const db = try Database.open(gpa, std.testing.io, db_dir, .{ .disable_wal_sync = true });
    var shell = try ShellState.init(gpa, std.testing.io, db, db_dir, .{ .disable_wal_sync = true }, true);
    defer shell.deinit();

    const script = try std.fmt.allocPrint(gpa,
        "CREATE TABLE kv (k INT PRIMARY KEY, v TEXT);\n" ++
            "INSERT INTO kv VALUES (1, 'hello'), (2, 'world');\n" ++
            ".once {s}\n" ++
            ".dump\n" ++
            ".once {s}.bakout\n" ++
            ".backup {s}\n" ++
            ".once {s}.intout\n" ++
            ".integrity\n",
        .{ out_file, out_file, bak_dir, out_file },
    );
    defer gpa.free(script);

    try std.testing.expect(try shell.runInput(script));

    const dumped = try Io.Dir.cwd().readFileAlloc(std.testing.io, out_file, gpa, .limited(1024 * 1024));
    defer gpa.free(dumped);
    try std.testing.expect(std.mem.indexOf(u8, dumped, "INSERT INTO \"kv\" VALUES(1,'hello');") != null);

    const int_path = try std.fmt.allocPrint(gpa, "{s}.intout", .{out_file});
    defer gpa.free(int_path);
    const int_out = try Io.Dir.cwd().readFileAlloc(std.testing.io, int_path, gpa, .limited(4096));
    defer gpa.free(int_out);
    try std.testing.expect(std.mem.startsWith(u8, int_out, "OK ("));
}
