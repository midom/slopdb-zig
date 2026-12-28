const std = @import("std");
const Io = std.Io;
const value_mod = @import("value.zig");
const Collation = @import("collation.zig").Collation;
const Decimal = @import("../util/decimal.zig").Decimal;
const json_mod = @import("../util/json.zig");
const regex_mod = @import("../util/regex.zig");
const unicode = @import("../util/unicode.zig");
const crc32 = @import("../util/crc32.zig");
const compression = @import("../util/compression.zig");
const fulltext = @import("fulltext.zig");
const pg_mysql_funcs = @import("pg_mysql_funcs.zig");

const Value = value_mod.Value;
const Dialect = value_mod.Dialect;

pub const SessionInfo = struct {
    dialect: Dialect = .native,
    database: []const u8 = "main",
    current_schema: []const u8 = "main",
    user: []const u8 = "slopdb",
    connection_id: u64 = 1,
    last_insert_rowid: i64 = 0,
    changes: i64 = 0,
    found_rows: i64 = 0,
    collation: Collation = .binary,
    now_ns: i64 = 0,
    io: ?Io = null,
};

pub fn evalScalarFunction(
    allocator: std.mem.Allocator,
    raw_name: []const u8,
    args: []const Value,
    session: *const SessionInfo,
) !Value {
    var upper_buf: [64]u8 = undefined;
    const nlen = @min(raw_name.len, upper_buf.len);
    for (raw_name[0..nlen], 0..) |ch, i| upper_buf[i] = std.ascii.toUpper(ch);
    const name = upper_buf[0..nlen];

    // Check extended MySQL 8.0 & PostgreSQL 16 functions first (allows PG overrides for TO_TIMESTAMP/TO_CHAR/DATE_TRUNC/DATE_PART/REGEXP_*/FORMAT)
    if (try pg_mysql_funcs.evalExtendedFunction(allocator, name, args, session)) |ext_val| {
        return ext_val;
    }

    // ---- Null / Conditional ----
    if (std.mem.eql(u8, name, "COALESCE")) {
        if (args.len == 0) return error.InvalidArguments;
        for (args) |a| if (!a.isNull()) return a.clone(allocator);
        return .null_val;
    }
    if (std.mem.eql(u8, name, "IFNULL")) {
        if (args.len != 2) return error.InvalidArguments;
        return if (!args[0].isNull()) args[0].clone(allocator) else args[1].clone(allocator);
    }
    if (std.mem.eql(u8, name, "NULLIF")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        if (!args[1].isNull() and (try Value.compare(allocator, args[0], args[1], session.collation)) == .eq) return .null_val;
        return args[0].clone(allocator);
    }
    if (std.mem.eql(u8, name, "IIF") or std.mem.eql(u8, name, "IF")) {
        if (args.len != 3) return error.InvalidArguments;
        return if (args[0].isTruthy()) args[1].clone(allocator) else args[2].clone(allocator);
    }
    if (std.mem.eql(u8, name, "ISNULL")) {
        if (args.len != 1) return error.InvalidArguments;
        return .{ .integer = if (args[0].isNull()) 1 else 0 };
    }
    if (std.mem.eql(u8, name, "GREATEST") or (std.mem.eql(u8, name, "MAX") and args.len >= 2)) {
        if (args.len == 0) return error.InvalidArguments;
        var best: ?Value = null;
        for (args) |a| {
            if (a.isNull()) {
                if (session.dialect != .postgres) return .null_val;
                continue;
            }
            if (best == null or (try Value.compare(allocator, a, best.?, session.collation)) == .gt) {
                best = a;
            }
        }
        return if (best) |b| b.clone(allocator) else .null_val;
    }
    if (std.mem.eql(u8, name, "LEAST") or (std.mem.eql(u8, name, "MIN") and args.len >= 2)) {
        if (args.len == 0) return error.InvalidArguments;
        var best: ?Value = null;
        for (args) |a| {
            if (a.isNull()) {
                if (session.dialect != .postgres) return .null_val;
                continue;
            }
            if (best == null or (try Value.compare(allocator, a, best.?, session.collation)) == .lt) {
                best = a;
            }
        }
        return if (best) |b| b.clone(allocator) else .null_val;
    }
    if (std.mem.eql(u8, name, "NUM_NULLS")) {
        var c: i64 = 0;
        for (args) |a| if (a.isNull()) { c += 1; };
        return .{ .integer = c };
    }
    if (std.mem.eql(u8, name, "NUM_NONNULLS")) {
        var c: i64 = 0;
        for (args) |a| if (!a.isNull()) { c += 1; };
        return .{ .integer = c };
    }

    // ---- Type & Session ----
    if (std.mem.eql(u8, name, "TYPEOF")) {
        if (args.len != 1) return error.InvalidArguments;
        return .{ .text = try allocator.dupe(u8, args[0].typeofName()) };
    }
    if (std.mem.eql(u8, name, "VERSION")) {
        const ver = switch (session.dialect) {
            .mysql => "5.7.44-SlopDB",
            .postgres => "PostgreSQL 15.0 (ZlopDB)",
            .native => "ZlopDB 1.0",
        };
        return .{ .text = try allocator.dupe(u8, ver) };
    }
    if (std.mem.eql(u8, name, "DATABASE") or std.mem.eql(u8, name, "SCHEMA") or std.mem.eql(u8, name, "CURRENT_DATABASE")) {
        return .{ .text = try allocator.dupe(u8, session.database) };
    }
    if (std.mem.eql(u8, name, "CURRENT_SCHEMA")) {
        const sc = if (session.dialect == .postgres and std.mem.eql(u8, session.current_schema, "main")) "public" else session.current_schema;
        return .{ .text = try allocator.dupe(u8, sc) };
    }
    if (std.mem.eql(u8, name, "FORMAT_TYPE")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const oid: u32 = @intCast(@max(0, try args[0].toInt64()));
        const typmod: i64 = if (args[1].isNull()) -1 else try args[1].toInt64();
        return .{ .text = try @import("virtual_catalogs.zig").formatPgType(allocator, oid, typmod) };
    }
    if (std.mem.eql(u8, name, "CURRENT_USER") or std.mem.eql(u8, name, "USER") or std.mem.eql(u8, name, "SESSION_USER") or std.mem.eql(u8, name, "SYSTEM_USER")) {
        return .{ .text = try allocator.dupe(u8, session.user) };
    }
    if (std.mem.eql(u8, name, "CONNECTION_ID") or std.mem.eql(u8, name, "PG_BACKEND_PID")) {
        return .{ .integer = @intCast(session.connection_id) };
    }
    if (std.mem.eql(u8, name, "LAST_INSERT_ROWID") or std.mem.eql(u8, name, "LAST_INSERT_ID")) {
        return .{ .integer = session.last_insert_rowid };
    }
    if (std.mem.eql(u8, name, "CHANGES") or std.mem.eql(u8, name, "ROW_COUNT")) {
        return .{ .integer = session.changes };
    }
    if (std.mem.eql(u8, name, "FOUND_ROWS")) {
        return .{ .integer = session.found_rows };
    }
    if (std.mem.eql(u8, name, "PG_CLIENT_ENCODING") or std.mem.eql(u8, name, "CHARSET")) {
        return .{ .text = try allocator.dupe(u8, if (session.dialect == .postgres) "UTF8" else "utf8mb4") };
    }
    if (std.mem.eql(u8, name, "COLLATION")) {
        return .{ .text = try allocator.dupe(u8, session.collation.name()) };
    }
    if (std.mem.eql(u8, name, "CURRENT_SETTING")) {
        if (args.len < 1 or args.len > 2) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const k = try args[0].toStringAlloc(allocator);
        defer allocator.free(k);
        if (std.ascii.eqlIgnoreCase(k, "server_version")) return .{ .text = try allocator.dupe(u8, "15.0") };
        if (std.ascii.eqlIgnoreCase(k, "server_encoding") or std.ascii.eqlIgnoreCase(k, "client_encoding")) return .{ .text = try allocator.dupe(u8, "UTF8") };
        if (std.ascii.eqlIgnoreCase(k, "TimeZone")) return .{ .text = try allocator.dupe(u8, "UTC") };
        if (std.ascii.eqlIgnoreCase(k, "DateStyle")) return .{ .text = try allocator.dupe(u8, "ISO, MDY") };
        if (std.ascii.eqlIgnoreCase(k, "standard_conforming_strings")) return .{ .text = try allocator.dupe(u8, "on") };
        if (std.ascii.eqlIgnoreCase(k, "search_path")) return .{ .text = try allocator.dupe(u8, "public") };
        if (args.len == 2 and args[1].isTruthy()) return .null_val;
        return error.UnknownSetting;
    }

    // ---- Strings ----
    if (std.mem.eql(u8, name, "LENGTH")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        return switch (args[0]) {
            .blob => |b| .{ .integer = @intCast(b.len) },
            else => blk: {
                const s = try args[0].toStringAlloc(allocator);
                defer allocator.free(s);
                const len = if (session.dialect == .mysql) s.len else unicode.runeCount(s);
                break :blk .{ .integer = @intCast(len) };
            },
        };
    }
    if (std.mem.eql(u8, name, "CHAR_LENGTH") or std.mem.eql(u8, name, "CHARACTER_LENGTH")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        return .{ .integer = @intCast(unicode.runeCount(s)) };
    }
    if (std.mem.eql(u8, name, "OCTET_LENGTH")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = switch (args[0]) {
            .blob => |b| b,
            .text => |t| t,
            else => {
                const tmp = try args[0].toStringAlloc(allocator);
                defer allocator.free(tmp);
                return .{ .integer = @intCast(tmp.len) };
            },
        };
        return .{ .integer = @intCast(s.len) };
    }
    if (std.mem.eql(u8, name, "BIT_LENGTH")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        return .{ .integer = @intCast(s.len * 8) };
    }
    if (std.mem.eql(u8, name, "UPPER") or std.mem.eql(u8, name, "UCASE")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        return .{ .text = try unicode.toUpperUtf8(allocator, s) };
    }
    if (std.mem.eql(u8, name, "LOWER") or std.mem.eql(u8, name, "LCASE")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        return .{ .text = try unicode.toLowerUtf8(allocator, s) };
    }
    if (std.mem.eql(u8, name, "CONCAT")) {
        if (session.dialect == .postgres and args.len == 0) return error.InvalidArguments;
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        for (args) |a| {
            if (a.isNull()) {
                if (session.dialect == .postgres) continue;
                out.deinit(allocator);
                return .null_val;
            }
            const s = try a.toStringAlloc(allocator);
            defer allocator.free(s);
            try out.appendSlice(allocator, s);
        }
        return .{ .text = try out.toOwnedSlice(allocator) };
    }
    if (std.mem.eql(u8, name, "CONCAT_WS")) {
        if (args.len < 1 or (session.dialect == .postgres and args.len < 2)) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const sep = try args[0].toStringAlloc(allocator);
        defer allocator.free(sep);
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var first = true;
        for (args[1..]) |a| {
            if (a.isNull()) continue;
            if (!first) try out.appendSlice(allocator, sep);
            first = false;
            const s = try a.toStringAlloc(allocator);
            defer allocator.free(s);
            try out.appendSlice(allocator, s);
        }
        return .{ .text = try out.toOwnedSlice(allocator) };
    }
    if (std.mem.eql(u8, name, "SUBSTR") or std.mem.eql(u8, name, "SUBSTRING") or std.mem.eql(u8, name, "MID")) {
        if (args.len < 2 or args.len > 3) return error.InvalidArguments;
        for (args) |a| if (a.isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        // PostgreSQL 2-arg regex SUBSTRING(str, pattern)
        if (session.dialect == .postgres and std.mem.eql(u8, name, "SUBSTRING") and args.len == 2 and args[1] == .text) {
            var re = try regex_mod.Regex.compile(allocator, args[1].text, .{ .dot_all = true });
            defer re.deinit();
            const m = (try re.find(s, 0)) orelse return .null_val;
            if (re.num_groups > 1) {
                if (m.groups[1]) |g| return .{ .text = try allocator.dupe(u8, s[g.start..g.end]) };
                return .null_val;
            }
            return .{ .text = try allocator.dupe(u8, s[m.start..m.end]) };
        }
        const start_arg = try args[1].toInt64();
        const len_arg: ?i64 = if (args.len == 3) try args[2].toInt64() else null;
        if (session.dialect == .postgres) {
            if (len_arg) |la| if (la < 0) return error.InvalidArguments;
            if (start_arg <= 0) {
                if (len_arg) |la| {
                    const eff_len = la + start_arg - 1;
                    if (eff_len <= 0) return .{ .text = try allocator.dupe(u8, "") };
                    return .{ .text = try substrUtf8(allocator, s, 1, eff_len) };
                }
                return .{ .text = try allocator.dupe(u8, s) };
            }
        }
        return .{ .text = try substrUtf8(allocator, s, start_arg, len_arg) };
    }
    if (std.mem.eql(u8, name, "LEFT")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const n = try args[1].toInt64();
        if (n < 0) {
            if (session.dialect == .postgres) {
                const total = unicode.runeCount(s);
                const drop: usize = @intCast(-n);
                if (drop >= total) return .{ .text = try allocator.dupe(u8, "") };
                return .{ .text = try allocator.dupe(u8, unicode.truncateRunes(s, total - drop)) };
            }
            return .{ .text = try allocator.dupe(u8, "") };
        }
        if (n == 0) return .{ .text = try allocator.dupe(u8, "") };
        return .{ .text = try allocator.dupe(u8, unicode.truncateRunes(s, @intCast(n))) };
    }
    if (std.mem.eql(u8, name, "RIGHT")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const n = try args[1].toInt64();
        const total = unicode.runeCount(s);
        if (n < 0) {
            if (session.dialect == .postgres) {
                const drop: usize = @intCast(-n);
                if (drop >= total) return .{ .text = try allocator.dupe(u8, "") };
                return .{ .text = try substrUtf8(allocator, s, @intCast(drop + 1), @intCast(total - drop)) };
            }
            return .{ .text = try allocator.dupe(u8, "") };
        }
        if (n == 0) return .{ .text = try allocator.dupe(u8, "") };
        const want: usize = @intCast(n);
        if (want >= total) return .{ .text = try allocator.dupe(u8, s) };
        return .{ .text = try substrUtf8(allocator, s, @intCast(total - want + 1), @intCast(want)) };
    }
    if (std.mem.eql(u8, name, "REPLACE")) {
        if (args.len != 3) return error.InvalidArguments;
        for (args) |a| if (a.isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const old = try args[1].toStringAlloc(allocator);
        defer allocator.free(old);
        const new = try args[2].toStringAlloc(allocator);
        defer allocator.free(new);
        if (old.len == 0) return .{ .text = try allocator.dupe(u8, s) };
        return .{ .text = try std.mem.replaceOwned(u8, allocator, s, old, new) };
    }
    if (std.mem.eql(u8, name, "TRIM") or std.mem.eql(u8, name, "BTRIM") or std.mem.eql(u8, name, "LTRIM") or std.mem.eql(u8, name, "RTRIM")) {
        if (args.len < 1 or args.len > 2) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const chars = if (args.len == 2) blk: {
            if (args[1].isNull()) return .null_val;
            break :blk try args[1].toStringAlloc(allocator);
        } else try allocator.dupe(u8, " ");
        defer allocator.free(chars);

        const res = if (std.mem.eql(u8, name, "LTRIM"))
            std.mem.trimStart(u8, s, chars)
        else if (std.mem.eql(u8, name, "RTRIM"))
            std.mem.trimEnd(u8, s, chars)
        else
            std.mem.trim(u8, s, chars);
        return .{ .text = try allocator.dupe(u8, res) };
    }
    if (std.mem.eql(u8, name, "INSTR") or std.mem.eql(u8, name, "STRPOS")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const hay = try args[0].toStringAlloc(allocator);
        defer allocator.free(hay);
        const needle = try args[1].toStringAlloc(allocator);
        defer allocator.free(needle);
        if (needle.len == 0) return .{ .integer = 1 };
        const idx = std.mem.indexOf(u8, hay, needle) orelse return .{ .integer = 0 };
        return .{ .integer = @intCast(unicode.runeCount(hay[0..idx]) + 1) };
    }
    if (std.mem.eql(u8, name, "POSITION") or std.mem.eql(u8, name, "LOCATE")) {
        if (args.len < 2 or args.len > 3) return error.InvalidArguments;
        for (args) |a| if (a.isNull()) return .null_val;
        const needle = try args[0].toStringAlloc(allocator);
        defer allocator.free(needle);
        const hay = try args[1].toStringAlloc(allocator);
        defer allocator.free(hay);
        var start_rune: usize = 0;
        if (args.len == 3) {
            const p = try args[2].toInt64();
            if (p <= 0) return .{ .integer = 0 };
            start_rune = @intCast(p - 1);
        }
        // Advance byte offset to start_rune
        var byte_off: usize = 0;
        var r_i: usize = 0;
        while (r_i < start_rune and byte_off < hay.len) : (r_i += 1) {
            const step = std.unicode.utf8ByteSequenceLength(hay[byte_off]) catch 1;
            byte_off = @min(byte_off + step, hay.len);
        }
        if (r_i < start_rune) return .{ .integer = 0 };
        if (needle.len == 0) return .{ .integer = @intCast(start_rune + 1) };
        const rel_idx = std.mem.indexOf(u8, hay[byte_off..], needle) orelse return .{ .integer = 0 };
        return .{ .integer = @intCast(start_rune + unicode.runeCount(hay[byte_off .. byte_off + rel_idx]) + 1) };
    }
    if (std.mem.eql(u8, name, "SUBSTRING_INDEX")) {
        if (args.len != 3) return error.InvalidArguments;
        for (args) |a| if (a.isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const delim = try args[1].toStringAlloc(allocator);
        defer allocator.free(delim);
        const count = try args[2].toInt64();
        if (count == 0 or delim.len == 0) return .{ .text = try allocator.dupe(u8, "") };
        if (count > 0) {
            var pos: usize = 0;
            var found: i64 = 0;
            while (std.mem.indexOfPos(u8, s, pos, delim)) |idx| {
                found += 1;
                if (found == count) return .{ .text = try allocator.dupe(u8, s[0..idx]) };
                pos = idx + delim.len;
            }
            return .{ .text = try allocator.dupe(u8, s) };
        } else {
            const need: usize = @intCast(-count);
            // MySQL scans left-to-right non-overlapping occurrences even for negative counts!
            var matches: std.ArrayList(usize) = .empty;
            defer matches.deinit(allocator);
            var pos: usize = 0;
            while (std.mem.indexOfPos(u8, s, pos, delim)) |idx| {
                try matches.append(allocator, idx);
                pos = idx + delim.len;
            }
            if (matches.items.len < need) return .{ .text = try allocator.dupe(u8, s) };
            const cut = matches.items[matches.items.len - need];
            return .{ .text = try allocator.dupe(u8, s[cut + delim.len ..]) };
        }
    }
    if (std.mem.eql(u8, name, "STRCMP")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const a = try args[0].toStringAlloc(allocator);
        defer allocator.free(a);
        const b = try args[1].toStringAlloc(allocator);
        defer allocator.free(b);
        const ord = try session.collation.compare(allocator, a, b);
        return .{ .integer = switch (ord) {
            .lt => -1,
            .eq => 0,
            .gt => 1,
        } };
    }
    if (std.mem.eql(u8, name, "INSERT")) {
        if (args.len != 4) return error.InvalidArguments;
        for (args) |a| if (a.isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const pos = try args[1].toInt64();
        const len = try args[2].toInt64();
        const newstr = try args[3].toStringAlloc(allocator);
        defer allocator.free(newstr);
        const total = unicode.runeCount(s);
        if (pos < 1 or @as(usize, @intCast(pos)) > total) return .{ .text = try allocator.dupe(u8, s) };
        const p0: usize = @intCast(pos - 1);
        const prefix = unicode.truncateRunes(s, p0);
        const rest_start = if (len < 0) s.len else blk: {
            const after = unicode.truncateRunes(s, @min(total, p0 + @as(usize, @intCast(len))));
            break :blk after.len;
        };
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, prefix);
        try out.appendSlice(allocator, newstr);
        try out.appendSlice(allocator, s[rest_start..]);
        return .{ .text = try out.toOwnedSlice(allocator) };
    }
    if (std.mem.eql(u8, name, "MAKE_SET")) {
        if (args.len < 2) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const bits: u64 = @bitCast(try args[0].toInt64());
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var first = true;
        for (args[1..], 0..) |a, i| {
            if (i >= 64) break;
            if ((bits & (@as(u64, 1) << @intCast(i))) == 0 or a.isNull()) continue;
            if (!first) try out.append(allocator, ',');
            first = false;
            const s = try a.toStringAlloc(allocator);
            defer allocator.free(s);
            try out.appendSlice(allocator, s);
        }
        return .{ .text = try out.toOwnedSlice(allocator) };
    }
    if (std.mem.eql(u8, name, "EXPORT_SET")) {
        if (args.len < 3 or args.len > 5) return error.InvalidArguments;
        for (args) |a| if (a.isNull()) return .null_val;
        const bits: u64 = @bitCast(try args[0].toInt64());
        const on_s = try args[1].toStringAlloc(allocator);
        defer allocator.free(on_s);
        const off_s = try args[2].toStringAlloc(allocator);
        defer allocator.free(off_s);
        const sep = if (args.len >= 4) try args[3].toStringAlloc(allocator) else try allocator.dupe(u8, ",");
        defer allocator.free(sep);
        var nbits: usize = 64;
        if (args.len == 5) {
            const nb = try args[4].toInt64();
            nbits = if (nb < 0 or nb > 64) 64 else @intCast(nb);
        }
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        for (0..nbits) |i| {
            if (i > 0) try out.appendSlice(allocator, sep);
            const set = (bits & (@as(u64, 1) << @intCast(i))) != 0;
            try out.appendSlice(allocator, if (set) on_s else off_s);
        }
        return .{ .text = try out.toOwnedSlice(allocator) };
    }
    if (std.mem.eql(u8, name, "SOUNDEX")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        return .{ .text = try mysqlSoundex(allocator, s) };
    }
    if (std.mem.eql(u8, name, "REPEAT")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const n = try args[1].toInt64();
        if (n <= 0) return .{ .text = try allocator.dupe(u8, "") };
        const cnt: usize = @intCast(n);
        if (s.len * cnt > 16 * 1024 * 1024) return error.ValueTooLong;
        var out = try allocator.alloc(u8, s.len * cnt);
        for (0..cnt) |i| @memcpy(out[i * s.len .. (i + 1) * s.len], s);
        return .{ .text = out };
    }
    if (std.mem.eql(u8, name, "REVERSE")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        var out = try allocator.alloc(u8, s.len);
        var src: usize = 0;
        var dst: usize = s.len;
        while (src < s.len) {
            const clen = std.unicode.utf8ByteSequenceLength(s[src]) catch 1;
            const step = @min(clen, s.len - src);
            dst -= step;
            @memcpy(out[dst .. dst + step], s[src .. src + step]);
            src += step;
        }
        return .{ .text = out };
    }
    if (std.mem.eql(u8, name, "SPACE")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const n = try args[0].toInt64();
        if (n <= 0) return .{ .text = try allocator.dupe(u8, "") };
        const out = try allocator.alloc(u8, @intCast(n));
        @memset(out, ' ');
        return .{ .text = out };
    }
    if (std.mem.eql(u8, name, "LPAD") or std.mem.eql(u8, name, "RPAD")) {
        if (args.len < 2 or args.len > 3) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const target_len = try args[1].toInt64();
        if (target_len <= 0) return .{ .text = try allocator.dupe(u8, "") };
        const pad = if (args.len == 3) blk: {
            if (args[2].isNull()) return .null_val;
            break :blk try args[2].toStringAlloc(allocator);
        } else try allocator.dupe(u8, " ");
        defer allocator.free(pad);

        const want: usize = @intCast(target_len);
        const cur_len = unicode.runeCount(s);
        if (cur_len >= want) return .{ .text = try allocator.dupe(u8, unicode.truncateRunes(s, want)) };
        if (pad.len == 0) return .{ .text = try allocator.dupe(u8, if (session.dialect == .postgres) s else "") };

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        const need = want - cur_len;
        if (std.mem.eql(u8, name, "RPAD")) try out.appendSlice(allocator, s);
        var added: usize = 0;
        while (added < need) {
            const rem = need - added;
            const take = unicode.truncateRunes(pad, rem);
            try out.appendSlice(allocator, take);
            added += unicode.runeCount(take);
        }
        if (std.mem.eql(u8, name, "LPAD")) try out.appendSlice(allocator, s);
        return .{ .text = try out.toOwnedSlice(allocator) };
    }
    if (std.mem.eql(u8, name, "STARTS_WITH")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const p = try args[1].toStringAlloc(allocator);
        defer allocator.free(p);
        return .{ .boolean = std.mem.startsWith(u8, s, p) };
    }
    if (std.mem.eql(u8, name, "SPLIT_PART")) {
        if (args.len != 3) return error.InvalidArguments;
        for (args) |a| if (a.isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const delim = try args[1].toStringAlloc(allocator);
        defer allocator.free(delim);
        const field = try args[2].toInt64();
        if (field == 0) return error.InvalidArguments;
        if (delim.len == 0) {
            return .{ .text = try allocator.dupe(u8, if (field == 1 or field == -1) s else "") };
        }
        var parts: std.ArrayList([]const u8) = .empty;
        defer parts.deinit(allocator);
        var it = std.mem.splitSequence(u8, s, delim);
        while (it.next()) |part| try parts.append(allocator, part);
        const idx_opt: ?usize = if (field > 0) blk: {
            const u: usize = @intCast(field - 1);
            break :blk if (u < parts.items.len) u else null;
        } else blk: {
            const abs: usize = @intCast(-field);
            break :blk if (abs <= parts.items.len) parts.items.len - abs else null;
        };
        return .{ .text = try allocator.dupe(u8, if (idx_opt) |ui| parts.items[ui] else "") };
    }
    if (std.mem.eql(u8, name, "ASCII")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        if (s.len == 0) return .{ .integer = 0 };
        if (session.dialect == .postgres) {
            const clen = std.unicode.utf8ByteSequenceLength(s[0]) catch 1;
            const cp = std.unicode.utf8Decode(s[0..@min(clen, s.len)]) catch s[0];
            return .{ .integer = @intCast(cp) };
        }
        return .{ .integer = @intCast(s[0]) };
    }
    if (std.mem.eql(u8, name, "ORD")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        if (args[0] == .blob) {
            return .{ .integer = if (args[0].blob.len == 0) 0 else @intCast(args[0].blob[0]) };
        }
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        if (s.len == 0) return .{ .integer = 0 };
        const clen = std.unicode.utf8ByteSequenceLength(s[0]) catch 1;
        const n = @min(clen, s.len);
        var acc: i64 = 0;
        for (s[0..n]) |b| acc = (acc << 8) | @as(i64, b);
        return .{ .integer = acc };
    }
    if (std.mem.eql(u8, name, "CHR") or std.mem.eql(u8, name, "CHAR")) {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        for (args) |a| {
            if (a.isNull()) continue;
            const iv = try a.toInt64();
            if (session.dialect == .postgres and (iv <= 0 or (iv >= 0xD800 and iv <= 0xDFFF))) return error.InvalidArguments;
            if (iv < 0 or iv > 0x10FFFF) return error.InvalidArguments;
            var ubuf: [4]u8 = undefined;
            const n = std.unicode.utf8Encode(@intCast(iv), &ubuf) catch return error.InvalidArguments;
            try out.appendSlice(allocator, ubuf[0..n]);
        }
        return .{ .text = try out.toOwnedSlice(allocator) };
    }
    if (std.mem.eql(u8, name, "HEX") or std.mem.eql(u8, name, "TO_HEX")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        if (std.mem.eql(u8, name, "TO_HEX") or (session.dialect == .mysql and (args[0] == .integer or args[0] == .unsigned))) {
            const uv: u64 = if (args[0] == .unsigned) args[0].unsigned else @bitCast(try args[0].toInt64());
            return .{ .text = if (session.dialect == .postgres)
                try std.fmt.allocPrint(allocator, "{x}", .{uv})
            else
                try std.fmt.allocPrint(allocator, "{X}", .{uv}) };
        }
        const bytes = switch (args[0]) {
            .blob => |b| b,
            .text => |t| t,
            else => {
                const tmp = try args[0].toStringAlloc(allocator);
                defer allocator.free(tmp);
                return .{ .text = try encodeHex(allocator, tmp, true) };
            },
        };
        return .{ .text = try encodeHex(allocator, bytes, true) };
    }
    if (std.mem.eql(u8, name, "UNHEX")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        if ((s.len & 1) != 0) return .null_val;
        const out = try allocator.alloc(u8, s.len / 2);
        errdefer allocator.free(out);
        for (0..out.len) |i| {
            const hi = std.fmt.charToDigit(s[i * 2], 16) catch return .null_val;
            const lo = std.fmt.charToDigit(s[i * 2 + 1], 16) catch return .null_val;
            out[i] = (hi << 4) | lo;
        }
        return .{ .blob = out };
    }
    if (std.mem.eql(u8, name, "TO_BASE64")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = switch (args[0]) {
            .blob => |b| b,
            .text => |t| t,
            else => {
                const tmp = try args[0].toStringAlloc(allocator);
                defer allocator.free(tmp);
                return .{ .text = try encodeBase64(allocator, tmp) };
            },
        };
        return .{ .text = try encodeBase64(allocator, s) };
    }
    if (std.mem.eql(u8, name, "FROM_BASE64")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const len = std.base64.standard.Decoder.calcSizeForSlice(s) catch return .null_val;
        const out = try allocator.alloc(u8, len);
        errdefer allocator.free(out);
        std.base64.standard.Decoder.decode(out, s) catch return .null_val;
        return .{ .blob = out };
    }
    if (std.mem.eql(u8, name, "QUOTE") or std.mem.eql(u8, name, "QUOTE_LITERAL") or std.mem.eql(u8, name, "QUOTE_NULLABLE")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) {
            if (std.mem.eql(u8, name, "QUOTE_LITERAL")) return .null_val;
            return .{ .text = try allocator.dupe(u8, "NULL") };
        }
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.append(allocator, '\'');
        for (s) |ch| {
            if (ch == '\'') try out.appendSlice(allocator, "''") else try out.append(allocator, ch);
        }
        try out.append(allocator, '\'');
        return .{ .text = try out.toOwnedSlice(allocator) };
    }
    if (std.mem.eql(u8, name, "QUOTE_IDENT")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        if (session.dialect == .postgres) return .{ .text = try pg_mysql_funcs.pgQuoteIdent(allocator, s) };
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.append(allocator, '"');
        for (s) |ch| {
            if (ch == '"') try out.appendSlice(allocator, "\"\"") else try out.append(allocator, ch);
        }
        try out.append(allocator, '"');
        return .{ .text = try out.toOwnedSlice(allocator) };
    }

    // ---- Regex Functions ----
    if (std.mem.eql(u8, name, "REGEXP_LIKE")) {
        if (args.len < 2 or args.len > 3) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const pat = try args[1].toStringAlloc(allocator);
        defer allocator.free(pat);
        const flags = parseRegexFlags(if (args.len == 3 and !args[2].isNull()) try args[2].toStringAlloc(allocator) else null, allocator);
        var re = try regex_mod.Regex.compile(allocator, pat, flags);
        defer re.deinit();
        const hit = try re.isMatch(s);
        return if (session.dialect == .postgres) .{ .boolean = hit } else .{ .integer = if (hit) 1 else 0 };
    }
    if (std.mem.eql(u8, name, "REGEXP_COUNT")) {
        if (args.len < 2 or args.len > 3) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const pat = try args[1].toStringAlloc(allocator);
        defer allocator.free(pat);
        var re = try regex_mod.Regex.compile(allocator, pat, .{});
        defer re.deinit();
        return .{ .integer = @intCast(try re.count(s)) };
    }
    if (std.mem.eql(u8, name, "REGEXP_INSTR")) {
        if (args.len < 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const pat = try args[1].toStringAlloc(allocator);
        defer allocator.free(pat);
        var re = try regex_mod.Regex.compile(allocator, pat, .{});
        defer re.deinit();
        const m = (try re.find(s, 0)) orelse return .{ .integer = 0 };
        return .{ .integer = @intCast(unicode.runeCount(s[0..m.start]) + 1) };
    }
    if (std.mem.eql(u8, name, "REGEXP_SUBSTR")) {
        if (args.len < 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const pat = try args[1].toStringAlloc(allocator);
        defer allocator.free(pat);
        var re = try regex_mod.Regex.compile(allocator, pat, .{});
        defer re.deinit();
        const m = (try re.find(s, 0)) orelse return .null_val;
        return .{ .text = try allocator.dupe(u8, s[m.start..m.end]) };
    }
    if (std.mem.eql(u8, name, "REGEXP_REPLACE")) {
        if (args.len < 3) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull() or args[2].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const pat = try args[1].toStringAlloc(allocator);
        defer allocator.free(pat);
        const rep = try args[2].toStringAlloc(allocator);
        defer allocator.free(rep);
        var re = try regex_mod.Regex.compile(allocator, pat, .{});
        defer re.deinit();
        return .{ .text = try re.replaceAll(allocator, s, rep, null) };
    }

    // ---- Math & Exact Numeric ----
    if (std.mem.eql(u8, name, "ABS")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        return switch (args[0]) {
            .integer => |i| if (i == std.math.minInt(i64)) error.IntegerOverflow else .{ .integer = @intCast(@abs(i)) },
            .unsigned => |u| .{ .unsigned = u },
            .decimal => |s| .{ .decimal = try allocator.dupe(u8, if (s.len > 0 and s[0] == '-') s[1..] else s) },
            else => .{ .real = @abs(try args[0].toFloat64()) },
        };
    }
    if (std.mem.eql(u8, name, "SIGN")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const f = try args[0].toFloat64();
        return .{ .integer = if (f > 0) 1 else if (f < 0) -1 else 0 };
    }
    if (std.mem.eql(u8, name, "ROUND")) {
        if (args.len < 1 or args.len > 2) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const digits: i32 = if (args.len == 2) blk: {
            if (args[1].isNull()) return .null_val;
            break :blk @intCast(try args[1].toInt64());
        } else 0;
        if (args[0] == .decimal) {
            var d = try Decimal.parse(allocator, args[0].decimal);
            defer d.deinit();
            var r = try d.round(allocator, digits);
            defer r.deinit();
            return .{ .decimal = try r.toString(allocator) };
        }
        const f = try args[0].toFloat64();
        const factor = std.math.pow(f64, 10.0, @floatFromInt(digits));
        return .{ .real = @round(f * factor) / factor };
    }
    if (std.mem.eql(u8, name, "TRUNC") or std.mem.eql(u8, name, "TRUNCATE")) {
        if (args.len < 1 or args.len > 2) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const digits: i32 = if (args.len == 2) @intCast(try args[1].toInt64()) else 0;
        if (args[0] == .decimal) {
            var d = try Decimal.parse(allocator, args[0].decimal);
            defer d.deinit();
            var r = try d.trunc(allocator, digits);
            defer r.deinit();
            return .{ .decimal = try r.toString(allocator) };
        }
        const f = try args[0].toFloat64();
        const factor = std.math.pow(f64, 10.0, @floatFromInt(digits));
        return .{ .real = @trunc(f * factor) / factor };
    }
    if (std.mem.eql(u8, name, "CEIL") or std.mem.eql(u8, name, "CEILING")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        return .{ .integer = @intFromFloat(@ceil(try args[0].toFloat64())) };
    }
    if (std.mem.eql(u8, name, "FLOOR")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        return .{ .integer = @intFromFloat(@floor(try args[0].toFloat64())) };
    }
    if (std.mem.eql(u8, name, "MOD")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const a = try args[0].toInt64();
        const b = try args[1].toInt64();
        if (b == 0) return error.DivisionByZero;
        return .{ .integer = @rem(a, b) };
    }
    if (std.mem.eql(u8, name, "DIV")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const a = try args[0].toInt64();
        const b = try args[1].toInt64();
        if (b == 0) return error.DivisionByZero;
        return .{ .integer = @divTrunc(a, b) };
    }
    if (std.mem.eql(u8, name, "PI")) return .{ .real = std.math.pi };
    if (std.mem.eql(u8, name, "POW") or std.mem.eql(u8, name, "POWER")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        return .{ .real = std.math.pow(f64, try args[0].toFloat64(), try args[1].toFloat64()) };
    }
    if (std.mem.eql(u8, name, "SQRT")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const f = try args[0].toFloat64();
        if (f < 0) return error.InvalidArguments;
        return .{ .real = @sqrt(f) };
    }
    if (std.mem.eql(u8, name, "CBRT")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        return .{ .real = std.math.cbrt(try args[0].toFloat64()) };
    }
    if (std.mem.eql(u8, name, "EXP")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        return .{ .real = @exp(try args[0].toFloat64()) };
    }
    if (std.mem.eql(u8, name, "LN")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const v = try args[0].toFloat64();
        if (v <= 0) return error.InvalidArguments;
        return .{ .real = @log(v) };
    }
    if (std.mem.eql(u8, name, "LOG")) {
        if (args.len == 1) {
            if (args[0].isNull()) return .null_val;
            const v = try args[0].toFloat64();
            if (v <= 0) return error.InvalidArguments;
            return .{ .real = if (session.dialect == .postgres) @log10(v) else @log(v) };
        }
        if (args.len == 2) {
            if (args[0].isNull() or args[1].isNull()) return .null_val;
            const b = try args[0].toFloat64();
            const v = try args[1].toFloat64();
            if (b <= 0 or b == 1.0 or v <= 0) return error.InvalidArguments;
            return .{ .real = @log(v) / @log(b) };
        }
        return error.InvalidArguments;
    }
    if (std.mem.eql(u8, name, "LOG2")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const v = try args[0].toFloat64();
        if (v <= 0) return error.InvalidArguments;
        return .{ .real = @log2(v) };
    }
    if (std.mem.eql(u8, name, "LOG10")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const v = try args[0].toFloat64();
        if (v <= 0) return error.InvalidArguments;
        return .{ .real = @log10(v) };
    }
    if (std.mem.eql(u8, name, "SIN")) return .{ .real = @sin(try args[0].toFloat64()) };
    if (std.mem.eql(u8, name, "COS")) return .{ .real = @cos(try args[0].toFloat64()) };
    if (std.mem.eql(u8, name, "TAN")) return .{ .real = @tan(try args[0].toFloat64()) };
    if (std.mem.eql(u8, name, "ASIN")) {
        const v = try args[0].toFloat64();
        if (v < -1.0 or v > 1.0) return error.InvalidArguments;
        return .{ .real = std.math.asin(v) };
    }
    if (std.mem.eql(u8, name, "ACOS")) {
        const v = try args[0].toFloat64();
        if (v < -1.0 or v > 1.0) return error.InvalidArguments;
        return .{ .real = std.math.acos(v) };
    }
    if (std.mem.eql(u8, name, "ATAN")) return .{ .real = std.math.atan(try args[0].toFloat64()) };
    if (std.mem.eql(u8, name, "ATAN2")) return .{ .real = std.math.atan2(try args[0].toFloat64(), try args[1].toFloat64()) };
    if (std.mem.eql(u8, name, "DEGREES")) return .{ .real = (try args[0].toFloat64()) * 180.0 / std.math.pi };
    if (std.mem.eql(u8, name, "RADIANS")) return .{ .real = (try args[0].toFloat64()) * std.math.pi / 180.0 };
    if (std.mem.eql(u8, name, "CRC32")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        return .{ .integer = @intCast(crc32.checksum(s)) };
    }
    if (std.mem.eql(u8, name, "RANDOM") or std.mem.eql(u8, name, "RAND")) {
        var bytes: [8]u8 = undefined;
        if (session.io) |io| {
            io.random(&bytes);
        } else {
            @memset(&bytes, 0x42);
        }
        if (std.mem.eql(u8, name, "RANDOM")) {
            return .{ .integer = @bitCast(bytes) };
        }
        const u = std.mem.readInt(u64, &bytes, .little);
        return .{ .real = @as(f64, @floatFromInt(u >> 11)) / @as(f64, @floatFromInt(@as(u64, 1) << 53)) };
    }
    if (std.mem.eql(u8, name, "GCD")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        if (args[0] == .decimal or args[1] == .decimal) {
            var da = try args[0].toDecimal(allocator);
            defer da.deinit();
            var db = try args[1].toDecimal(allocator);
            defer db.deinit();
            const max_sc = @max(da.scale, db.scale);
            var ai: u64 = @intCast(@abs(da.coeff.toInt(i64) catch return error.IntegerOverflow));
            var bi: u64 = @intCast(@abs(db.coeff.toInt(i64) catch return error.IntegerOverflow));
            var sa = da.scale;
            while (sa < max_sc) : (sa += 1) ai *= 10;
            var sb = db.scale;
            while (sb < max_sc) : (sb += 1) bi *= 10;
            while (bi != 0) {
                const t = ai % bi;
                ai = bi;
                bi = t;
            }
            var res_d = Decimal{
                .coeff = try std.math.big.int.Managed.initSet(allocator, ai),
                .scale = max_sc,
            };
            defer res_d.deinit();
            return .{ .decimal = try res_d.toString(allocator) };
        }
        var a: u64 = @intCast(@abs(try args[0].toInt64()));
        var b: u64 = @intCast(@abs(try args[1].toInt64()));
        while (b != 0) {
            const t = a % b;
            a = b;
            b = t;
        }
        return .{ .integer = @intCast(a) };
    }
    if (std.mem.eql(u8, name, "LCM")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const a: u64 = @intCast(@abs(try args[0].toInt64()));
        const b: u64 = @intCast(@abs(try args[1].toInt64()));
        if (a == 0 or b == 0) return .{ .integer = 0 };
        var x = a;
        var y = b;
        while (y != 0) {
            const t = x % y;
            x = y;
            y = t;
        }
        return .{ .integer = @intCast((a / x) * b) };
    }

    // ---- Crypto / Compression / UUID ----
    if (std.mem.eql(u8, name, "MD5")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        var digest: [16]u8 = undefined;
        std.crypto.hash.Md5.hash(s, &digest, .{});
        return .{ .text = try encodeHex(allocator, &digest, false) };
    }
    if (std.mem.eql(u8, name, "SHA") or std.mem.eql(u8, name, "SHA1")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        var digest: [20]u8 = undefined;
        std.crypto.hash.Sha1.hash(s, &digest, .{});
        return .{ .text = try encodeHex(allocator, &digest, false) };
    }
    if (std.mem.eql(u8, name, "SHA256")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = switch (args[0]) {
            .blob => |b| b,
            .text => |t| t,
            else => {
                const tmp = try args[0].toStringAlloc(allocator);
                defer allocator.free(tmp);
                var digest: [32]u8 = undefined;
                std.crypto.hash.sha2.Sha256.hash(tmp, &digest, .{});
                return .{ .blob = try allocator.dupe(u8, &digest) };
            },
        };
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(s, &digest, .{});
        return .{ .blob = try allocator.dupe(u8, &digest) };
    }
    if (std.mem.eql(u8, name, "SHA2")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const bits = try args[1].toInt64();
        switch (bits) {
            0, 256 => {
                var d: [32]u8 = undefined;
                std.crypto.hash.sha2.Sha256.hash(s, &d, .{});
                return .{ .text = try encodeHex(allocator, &d, false) };
            },
            224 => {
                var d: [28]u8 = undefined;
                std.crypto.hash.sha2.Sha224.hash(s, &d, .{});
                return .{ .text = try encodeHex(allocator, &d, false) };
            },
            384 => {
                var d: [48]u8 = undefined;
                std.crypto.hash.sha2.Sha384.hash(s, &d, .{});
                return .{ .text = try encodeHex(allocator, &d, false) };
            },
            512 => {
                var d: [64]u8 = undefined;
                std.crypto.hash.sha2.Sha512.hash(s, &d, .{});
                return .{ .text = try encodeHex(allocator, &d, false) };
            },
            else => return .null_val,
        }
    }
    if (std.mem.eql(u8, name, "COMPRESS")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        if (s.len == 0) return .{ .blob = try allocator.dupe(u8, "") };
        const z = try compression.compressZlib(allocator, s);
        defer allocator.free(z);
        const out = try allocator.alloc(u8, 4 + z.len);
        std.mem.writeInt(u32, out[0..4], @intCast(s.len), .little);
        @memcpy(out[4..], z);
        return .{ .blob = out };
    }
    if (std.mem.eql(u8, name, "UNCOMPRESS")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const b = switch (args[0]) {
            .blob => |bl| bl,
            else => return .null_val,
        };
        if (b.len == 0) return .{ .blob = try allocator.dupe(u8, "") };
        if (b.len < 4) return .null_val;
        const raw = compression.decompressZlib(allocator, b[4..]) catch return .null_val;
        return .{ .blob = raw };
    }
    if (std.mem.eql(u8, name, "UUID") or std.mem.eql(u8, name, "GEN_RANDOM_UUID")) {
        var bytes: [16]u8 = undefined;
        if (session.io) |io| io.random(&bytes) else @memset(&bytes, 0x55);
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        return .{ .text = try formatUuid(allocator, bytes) };
    }

    // ---- Date & Time ----
    if (std.mem.eql(u8, name, "NOW") or std.mem.eql(u8, name, "CURRENT_TIMESTAMP") or
        std.mem.eql(u8, name, "SYSDATE") or std.mem.eql(u8, name, "UTC_TIMESTAMP") or
        std.mem.eql(u8, name, "LOCALTIMESTAMP") or std.mem.eql(u8, name, "CLOCK_TIMESTAMP") or
        std.mem.eql(u8, name, "STATEMENT_TIMESTAMP") or std.mem.eql(u8, name, "TRANSACTION_TIMESTAMP"))
    {
        const sec: i64 = @divFloor(session.now_ns, std.time.ns_per_s);
        return .{ .text = try formatUnixUtc(allocator, sec, .datetime) };
    }
    if (std.mem.eql(u8, name, "CURRENT_DATE") or std.mem.eql(u8, name, "CURDATE") or std.mem.eql(u8, name, "UTC_DATE")) {
        const sec: i64 = @divFloor(session.now_ns, std.time.ns_per_s);
        return .{ .text = try formatUnixUtc(allocator, sec, .date) };
    }
    if (std.mem.eql(u8, name, "CURRENT_TIME") or std.mem.eql(u8, name, "CURTIME") or std.mem.eql(u8, name, "UTC_TIME") or std.mem.eql(u8, name, "LOCALTIME")) {
        const sec: i64 = @divFloor(session.now_ns, std.time.ns_per_s);
        return .{ .text = try formatUnixUtc(allocator, sec, .time) };
    }
    if (std.mem.eql(u8, name, "UNIX_TIMESTAMP")) {
        if (args.len == 0) return .{ .integer = @divFloor(session.now_ns, std.time.ns_per_s) };
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        return .{ .integer = parseDateTimeUnix(s) catch return .null_val };
    }
    if (std.mem.eql(u8, name, "FROM_UNIXTIME") or std.mem.eql(u8, name, "TO_TIMESTAMP")) {
        if (args.len < 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const sec = try args[0].toInt64();
        return .{ .text = try formatUnixUtc(allocator, sec, .datetime) };
    }
    if (std.mem.eql(u8, name, "DATE") or std.mem.eql(u8, name, "DATETIME") or std.mem.eql(u8, name, "TIME")) {
        const sec = if (args.len == 0)
            @divFloor(session.now_ns, std.time.ns_per_s)
        else blk: {
            if (args[0].isNull()) return .null_val;
            const s = try args[0].toStringAlloc(allocator);
            defer allocator.free(s);
            if (std.ascii.eqlIgnoreCase(s, "now")) break :blk @divFloor(session.now_ns, std.time.ns_per_s);
            break :blk parseDateTimeUnix(s) catch return .null_val;
        };
        const kind: DateFmtKind = if (std.mem.eql(u8, name, "DATE")) .date else if (std.mem.eql(u8, name, "TIME")) .time else .datetime;
        return .{ .text = try formatUnixUtc(allocator, sec, kind) };
    }
    if (std.mem.eql(u8, name, "YEAR") or std.mem.eql(u8, name, "MONTH") or std.mem.eql(u8, name, "DAY") or
        std.mem.eql(u8, name, "DAYOFMONTH") or std.mem.eql(u8, name, "HOUR") or std.mem.eql(u8, name, "MINUTE") or std.mem.eql(u8, name, "SECOND"))
    {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const dt = parseDateParts(s) catch return .null_val;
        if (std.mem.eql(u8, name, "YEAR")) return .{ .integer = dt.year };
        if (std.mem.eql(u8, name, "MONTH")) return .{ .integer = dt.month };
        if (std.mem.eql(u8, name, "DAY") or std.mem.eql(u8, name, "DAYOFMONTH")) return .{ .integer = dt.day };
        if (std.mem.eql(u8, name, "HOUR")) return .{ .integer = dt.hour };
        if (std.mem.eql(u8, name, "MINUTE")) return .{ .integer = dt.minute };
        return .{ .integer = dt.second };
    }
    if (std.mem.eql(u8, name, "EXTRACT") or std.mem.eql(u8, name, "DATE_PART")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const unit = try args[0].toStringAlloc(allocator);
        defer allocator.free(unit);
        const s = try args[1].toStringAlloc(allocator);
        defer allocator.free(s);
        const dt = parseDateParts(s) catch return .null_val;
        if (std.ascii.eqlIgnoreCase(unit, "YEAR")) return .{ .integer = dt.year };
        if (std.ascii.eqlIgnoreCase(unit, "MONTH")) return .{ .integer = dt.month };
        if (std.ascii.eqlIgnoreCase(unit, "DAY")) return .{ .integer = dt.day };
        if (std.ascii.eqlIgnoreCase(unit, "HOUR")) return .{ .integer = dt.hour };
        if (std.ascii.eqlIgnoreCase(unit, "MINUTE")) return .{ .integer = dt.minute };
        if (std.ascii.eqlIgnoreCase(unit, "SECOND")) return .{ .integer = dt.second };
        if (std.ascii.eqlIgnoreCase(unit, "EPOCH")) return .{ .integer = parseDateTimeUnix(s) catch 0 };
        return .null_val;
    }
    if (std.mem.eql(u8, name, "DATEDIFF")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const s1 = try args[0].toStringAlloc(allocator);
        defer allocator.free(s1);
        const s2 = try args[1].toStringAlloc(allocator);
        defer allocator.free(s2);
        const ts1 = parseDateTimeUnix(s1) catch return .null_val;
        const ts2 = parseDateTimeUnix(s2) catch return .null_val;
        return .{ .integer = @divTrunc(ts1 - ts2, 86400) };
    }

    // ---- Extended MySQL & PostgreSQL Temporal Formatters ----
    if (std.mem.eql(u8, name, "DATE_FORMAT")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const ds = try args[0].toStringAlloc(allocator);
        defer allocator.free(ds);
        const fmt = try args[1].toStringAlloc(allocator);
        defer allocator.free(fmt);
        const dt = parseDateParts(ds) catch return .null_val;
        return .{ .text = try formatMySQLDate(allocator, dt, fmt) };
    }
    if (std.mem.eql(u8, name, "TO_CHAR")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const ds = try args[0].toStringAlloc(allocator);
        defer allocator.free(ds);
        const fmt = try args[1].toStringAlloc(allocator);
        defer allocator.free(fmt);
        if (parseDateParts(ds)) |dt| {
            return .{ .text = try formatPgDate(allocator, dt, fmt) };
        } else |_| {
            return .{ .text = try allocator.dupe(u8, ds) };
        }
    }
    if (std.mem.eql(u8, name, "FROM_UNIXTIME")) {
        if (args.len < 1 or args.len > 2) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const sec = try args[0].toInt64();
        const formatted = try formatUnixTimestamp(allocator, sec);
        if (args.len == 2 and !args[1].isNull()) {
            defer allocator.free(formatted);
            const fmt = try args[1].toStringAlloc(allocator);
            defer allocator.free(fmt);
            const dt = parseDateParts(formatted) catch return .null_val;
            return .{ .text = try formatMySQLDate(allocator, dt, fmt) };
        }
        return .{ .text = formatted };
    }
    if (std.mem.eql(u8, name, "UNIX_TIMESTAMP")) {
        if (args.len == 0) {
            const ns = if (session.io) |io| Io.Clock.real.now(io).nanoseconds else 0;
            return .{ .integer = @intCast(@divTrunc(ns, std.time.ns_per_s)) };
        }
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        return .{ .integer = parseDateTimeUnix(s) catch 0 };
    }
    if (std.mem.eql(u8, name, "TIMESTAMPDIFF")) {
        if (args.len != 3) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull() or args[2].isNull()) return .null_val;
        const unit = try args[0].toStringAlloc(allocator);
        defer allocator.free(unit);
        const s1 = try args[1].toStringAlloc(allocator);
        defer allocator.free(s1);
        const s2 = try args[2].toStringAlloc(allocator);
        defer allocator.free(s2);
        const t1 = parseDateTimeUnix(s1) catch return .null_val;
        const t2 = parseDateTimeUnix(s2) catch return .null_val;
        const diff = t2 - t1;
        if (std.ascii.eqlIgnoreCase(unit, "SECOND")) return .{ .integer = diff };
        if (std.ascii.eqlIgnoreCase(unit, "MINUTE")) return .{ .integer = @divTrunc(diff, 60) };
        if (std.ascii.eqlIgnoreCase(unit, "HOUR")) return .{ .integer = @divTrunc(diff, 3600) };
        if (std.ascii.eqlIgnoreCase(unit, "DAY")) return .{ .integer = @divTrunc(diff, 86400) };
        if (std.ascii.eqlIgnoreCase(unit, "WEEK")) return .{ .integer = @divTrunc(diff, 86400 * 7) };
        if (std.ascii.eqlIgnoreCase(unit, "MONTH")) return .{ .integer = @divTrunc(diff, 86400 * 30) };
        if (std.ascii.eqlIgnoreCase(unit, "YEAR")) return .{ .integer = @divTrunc(diff, 86400 * 365) };
        return .null_val;
    }
    if (std.mem.eql(u8, name, "TIMESTAMPADD")) {
        if (args.len != 3) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull() or args[2].isNull()) return .null_val;
        const unit = try args[0].toStringAlloc(allocator);
        defer allocator.free(unit);
        const delta = try args[1].toInt64();
        const s = try args[2].toStringAlloc(allocator);
        defer allocator.free(s);
        const base = parseDateTimeUnix(s) catch return .null_val;
        const mul: i64 = if (std.ascii.eqlIgnoreCase(unit, "SECOND")) 1 else if (std.ascii.eqlIgnoreCase(unit, "MINUTE")) 60 else if (std.ascii.eqlIgnoreCase(unit, "HOUR")) 3600 else if (std.ascii.eqlIgnoreCase(unit, "DAY")) 86400 else if (std.ascii.eqlIgnoreCase(unit, "WEEK")) 86400 * 7 else if (std.ascii.eqlIgnoreCase(unit, "MONTH")) 86400 * 30 else if (std.ascii.eqlIgnoreCase(unit, "YEAR")) 86400 * 365 else return .null_val;
        return .{ .text = try formatUnixTimestamp(allocator, base + delta * mul) };
    }
    if (std.mem.eql(u8, name, "DATE_TRUNC")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const unit = try args[0].toStringAlloc(allocator);
        defer allocator.free(unit);
        const s = try args[1].toStringAlloc(allocator);
        defer allocator.free(s);
        var dt = parseDateParts(s) catch return .null_val;
        if (std.ascii.eqlIgnoreCase(unit, "year")) {
            dt.month = 1;
            dt.day = 1;
            dt.hour = 0;
            dt.minute = 0;
            dt.second = 0;
        } else if (std.ascii.eqlIgnoreCase(unit, "month")) {
            dt.day = 1;
            dt.hour = 0;
            dt.minute = 0;
            dt.second = 0;
        } else if (std.ascii.eqlIgnoreCase(unit, "day")) {
            dt.hour = 0;
            dt.minute = 0;
            dt.second = 0;
        } else if (std.ascii.eqlIgnoreCase(unit, "hour")) {
            dt.minute = 0;
            dt.second = 0;
        } else if (std.ascii.eqlIgnoreCase(unit, "minute")) {
            dt.second = 0;
        }
        return .{ .text = try std.fmt.allocPrint(allocator, "{d:0>4}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}:{d:0>2}", .{
            @as(u32, @intCast(@max(dt.year, 0))), @as(u32, @intCast(dt.month)), @as(u32, @intCast(dt.day)),
            @as(u32, @intCast(dt.hour)), @as(u32, @intCast(dt.minute)), @as(u32, @intCast(dt.second)),
        }) };
    }
    if (std.mem.eql(u8, name, "STR_TO_DATE") or std.mem.eql(u8, name, "TO_TIMESTAMP") or std.mem.eql(u8, name, "TO_DATE")) {
        if (args.len < 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const dt = parseDateParts(s) catch return .null_val;
        if (std.mem.eql(u8, name, "TO_DATE")) {
            return .{ .text = try std.fmt.allocPrint(allocator, "{d:0>4}-{d:0>2}-{d:0>2}", .{ @as(u32, @intCast(@max(dt.year, 0))), @as(u32, @intCast(dt.month)), @as(u32, @intCast(dt.day)) }) };
        }
        return .{ .text = try std.fmt.allocPrint(allocator, "{d:0>4}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}:{d:0>2}", .{
            @as(u32, @intCast(@max(dt.year, 0))), @as(u32, @intCast(dt.month)), @as(u32, @intCast(dt.day)),
            @as(u32, @intCast(dt.hour)), @as(u32, @intCast(dt.minute)), @as(u32, @intCast(dt.second)),
        }) };
    }
    if (std.mem.eql(u8, name, "AGE")) {
        if (args.len < 1 or args.len > 2) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s1 = try args[0].toStringAlloc(allocator);
        defer allocator.free(s1);
        const t1 = parseDateTimeUnix(s1) catch return .null_val;
        const t2 = if (args.len == 2 and !args[1].isNull()) blk: {
            const s2 = try args[1].toStringAlloc(allocator);
            defer allocator.free(s2);
            break :blk parseDateTimeUnix(s2) catch return .null_val;
        } else blk: {
            const ns = if (session.io) |io| Io.Clock.real.now(io).nanoseconds else 0;
            break :blk @as(i64, @intCast(@divTrunc(ns, std.time.ns_per_s)));
        };
        const diff = t1 - t2;
        const days = @divTrunc(diff, 86400);
        const rem = @abs(@rem(diff, 86400));
        return .{ .text = try std.fmt.allocPrint(allocator, "{d} days {d:0>2}:{d:0>2}:{d:0>2}", .{ days, rem / 3600, (rem % 3600) / 60, rem % 60 }) };
    }

    // ---- Extended String & Regex Helpers ----
    if (std.mem.eql(u8, name, "INITCAP")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        var out = try allocator.alloc(u8, s.len);
        var new_word = true;
        for (s, 0..) |c, i| {
            if (std.ascii.isAlphanumeric(c)) {
                out[i] = if (new_word) std.ascii.toUpper(c) else std.ascii.toLower(c);
                new_word = false;
            } else {
                out[i] = c;
                new_word = true;
            }
        }
        return .{ .text = out };
    }
    if (std.mem.eql(u8, name, "SPLIT_PART")) {
        if (args.len != 3) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull() or args[2].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const delim = try args[1].toStringAlloc(allocator);
        defer allocator.free(delim);
        const field = try args[2].toInt64();
        if (field <= 0) return error.InvalidArguments;
        var it = std.mem.splitSequence(u8, s, delim);
        var idx: i64 = 1;
        while (it.next()) |part| : (idx += 1) {
            if (idx == field) return .{ .text = try allocator.dupe(u8, part) };
        }
        return .{ .text = try allocator.dupe(u8, "") };
    }
    if (std.mem.eql(u8, name, "FIND_IN_SET")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const needle = try args[0].toStringAlloc(allocator);
        defer allocator.free(needle);
        const hay = try args[1].toStringAlloc(allocator);
        defer allocator.free(hay);
        if (hay.len == 0) return .{ .integer = 0 };
        var it = std.mem.splitScalar(u8, hay, ',');
        var idx: i64 = 1;
        while (it.next()) |p| : (idx += 1) {
            if (std.mem.eql(u8, p, needle)) return .{ .integer = idx };
        }
        return .{ .integer = 0 };
    }
    if (std.mem.eql(u8, name, "ELT")) {
        if (args.len < 2) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const n = try args[0].toInt64();
        if (n < 1 or @as(usize, @intCast(n)) >= args.len) return .null_val;
        return args[@intCast(n)].clone(allocator);
    }
    if (std.mem.eql(u8, name, "FIELD")) {
        if (args.len < 2) return error.InvalidArguments;
        if (args[0].isNull()) return .{ .integer = 0 };
        for (args[1..], 1..) |a, i| {
            if (!a.isNull() and (try Value.compare(allocator, args[0], a, session.collation)) == .eq) {
                return .{ .integer = @intCast(i) };
            }
        }
        return .{ .integer = 0 };
    }
    if (std.mem.eql(u8, name, "QUOTE_IDENT")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(allocator);
        try buf.append(allocator, '"');
        for (s) |c| {
            if (c == '"') try buf.append(allocator, '"');
            try buf.append(allocator, c);
        }
        try buf.append(allocator, '"');
        return .{ .text = try buf.toOwnedSlice(allocator) };
    }
    if (std.mem.eql(u8, name, "QUOTE_LITERAL") or std.mem.eql(u8, name, "QUOTE_NULLABLE")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return if (std.mem.eql(u8, name, "QUOTE_NULLABLE")) .{ .text = try allocator.dupe(u8, "NULL") } else .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(allocator);
        try buf.append(allocator, '\'');
        for (s) |c| {
            if (c == '\'') try buf.append(allocator, '\'');
            try buf.append(allocator, c);
        }
        try buf.append(allocator, '\'');
        return .{ .text = try buf.toOwnedSlice(allocator) };
    }
    if (std.mem.eql(u8, name, "REGEXP_SUBSTR") or std.mem.eql(u8, name, "REGEXP_INSTR") or std.mem.eql(u8, name, "REGEXP_COUNT")) {
        if (args.len < 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const pat = try args[1].toStringAlloc(allocator);
        defer allocator.free(pat);
        var re = try regex_mod.Regex.compile(allocator, pat, .{});
        defer re.deinit();
        if (std.mem.eql(u8, name, "REGEXP_COUNT")) {
            return .{ .integer = @intCast(try re.count(s)) };
        }
        if (try re.find(s, 0)) |m| {
            if (std.mem.eql(u8, name, "REGEXP_INSTR")) {
                return .{ .integer = @intCast(m.start + 1) };
            }
            return .{ .text = try allocator.dupe(u8, s[m.start..m.end]) };
        }
        return if (std.mem.eql(u8, name, "REGEXP_INSTR")) .{ .integer = 0 } else .null_val;
    }

    // ---- PostgreSQL pg_catalog Compatibility Functions ----
    if (std.mem.eql(u8, name, "PG_GET_USERBYID")) {
        return .{ .text = try allocator.dupe(u8, if (session.user.len > 0) session.user else "slopdb") };
    }
    if (std.mem.eql(u8, name, "PG_TABLE_IS_VISIBLE") or std.mem.eql(u8, name, "HAS_TABLE_PRIVILEGE") or std.mem.eql(u8, name, "HAS_SCHEMA_PRIVILEGE")) {
        return .{ .boolean = true };
    }
    if (std.mem.eql(u8, name, "PG_IS_IN_RECOVERY")) {
        return .{ .boolean = false };
    }
    if (std.mem.eql(u8, name, "FORMAT_TYPE")) {
        if (args.len < 1 or args[0].isNull()) return .null_val;
        const oid = args[0].toInt64() catch 25;
        const tname: []const u8 = switch (oid) {
            16 => "boolean",
            17 => "bytea",
            20 => "bigint",
            21 => "smallint",
            23 => "integer",
            25 => "text",
            114 => "json",
            700 => "real",
            701 => "double precision",
            1043 => "character varying",
            1082 => "date",
            1114 => "timestamp without time zone",
            1184 => "timestamp with time zone",
            1700 => "numeric",
            2950 => "uuid",
            3802 => "jsonb",
            else => "text",
        };
        return .{ .text = try allocator.dupe(u8, tname) };
    }
    if (std.mem.eql(u8, name, "OBJ_DESCRIPTION") or std.mem.eql(u8, name, "COL_DESCRIPTION") or std.mem.eql(u8, name, "PG_GET_EXPR") or std.mem.eql(u8, name, "PG_GET_INDEXDEF") or std.mem.eql(u8, name, "PG_GET_VIEWDEF")) {
        return .null_val;
    }
    if (std.mem.eql(u8, name, "CURRENT_SCHEMAS")) {
        return .{ .text = try allocator.dupe(u8, "{public}") };
    }
    if (std.mem.eql(u8, name, "PG_BACKEND_PID") or std.mem.eql(u8, name, "TXID_CURRENT")) {
        return .{ .integer = @intCast(session.connection_id) };
    }
    if (std.mem.eql(u8, name, "PG_ENCODING_TO_CHAR")) {
        return .{ .text = try allocator.dupe(u8, "UTF8") };
    }

    // ---- Fulltext Scalar ----
    if (std.mem.eql(u8, name, "FULLTEXT_MATCH")) {
        if (args.len < 2 or args.len > 3) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .{ .real = 0.0 };
        const doc_s = try args[0].toStringAlloc(allocator);
        defer allocator.free(doc_s);
        const q_s = try args[1].toStringAlloc(allocator);
        defer allocator.free(q_s);
        var mode: @import("ast.zig").FulltextMode = .natural_language;
        if (args.len == 3 and !args[2].isNull()) {
            const ms = try args[2].toStringAlloc(allocator);
            defer allocator.free(ms);
            if (std.ascii.eqlIgnoreCase(ms, "boolean")) mode = .boolean;
        }
        const cfg = fulltext.Config{ .min_token_length = 1, .stopword_mode = .none };
        const sc = try fulltext.scoreDocument(allocator, &[_][]const u8{doc_s}, q_s, mode, &cfg);
        return .{ .real = sc };
    }

    // ---- PostgreSQL INTERVAL Functions ----
    if (std.mem.eql(u8, name, "MAKE_INTERVAL")) {
        const years: i32 = if (args.len > 0 and !args[0].isNull()) @intCast(try args[0].toInt64()) else 0;
        const months: i32 = if (args.len > 1 and !args[1].isNull()) @intCast(try args[1].toInt64()) else 0;
        const weeks: i32 = if (args.len > 2 and !args[2].isNull()) @intCast(try args[2].toInt64()) else 0;
        const days: i32 = if (args.len > 3 and !args[3].isNull()) @intCast(try args[3].toInt64()) else 0;
        const hours: i64 = if (args.len > 4 and !args[4].isNull()) try args[4].toInt64() else 0;
        const mins: i64 = if (args.len > 5 and !args[5].isNull()) try args[5].toInt64() else 0;
        const secs: f64 = if (args.len > 6 and !args[6].isNull()) try args[6].toFloat64() else 0.0;
        const iv = PgInterval{
            .months = years * 12 + months,
            .days = weeks * 7 + days,
            .micros = hours * 3_600_000_000 + mins * 60_000_000 + @as(i64, @intFromFloat(@round(secs * 1_000_000.0))),
        };
        return .{ .text = try iv.format(allocator) };
    }
    if (std.mem.eql(u8, name, "JUSTIFY_DAYS") or std.mem.eql(u8, name, "JUSTIFY_HOURS") or std.mem.eql(u8, name, "JUSTIFY_INTERVAL")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        var iv = try PgInterval.parse(s);
        if (std.mem.eql(u8, name, "JUSTIFY_DAYS")) iv = iv.justifyDays() else if (std.mem.eql(u8, name, "JUSTIFY_HOURS")) iv = iv.justifyHours() else iv = iv.justifyInterval();
        return .{ .text = try iv.format(allocator) };
    }

    // ---- JSON Functions ----
    if (std.mem.startsWith(u8, name, "JSON") or std.mem.eql(u8, name, "TO_JSON") or std.mem.eql(u8, name, "TO_JSONB")) {
        return evalJsonFunction(allocator, name, args, session.dialect);
    }

    return error.UnknownFunction;
}

fn evalJsonFunction(allocator: std.mem.Allocator, name: []const u8, args: []const Value, dialect: Dialect) !Value {
    if (std.mem.eql(u8, name, "JSON") or std.mem.eql(u8, name, "JSONB")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        var jv = try json_mod.parse(allocator, s);
        defer jv.deinit(allocator);
        return .{ .json = try json_mod.stringify(allocator, &jv, false) };
    }
    if (std.mem.eql(u8, name, "JSON_VALID")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = switch (args[0]) {
            .text => |t| t,
            .json => |j| j,
            else => return .{ .integer = 0 },
        };
        if (json_mod.parse(allocator, s)) |jv_val| {
            var jv = jv_val;
            jv.deinit(allocator);
            return .{ .integer = 1 };
        } else |_| {
            return .{ .integer = 0 };
        }
    }
    if (std.mem.eql(u8, name, "JSON_TYPE") or std.mem.eql(u8, name, "JSON_TYPEOF") or std.mem.eql(u8, name, "JSONB_TYPEOF")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        var jv = try parseValueAsJson(allocator, args[0]);
        defer jv.deinit(allocator);
        const tn = if (std.mem.eql(u8, name, "JSON_TYPE")) jv.typeNameMySQL() else jv.typeNamePG();
        return .{ .text = try allocator.dupe(u8, tn) };
    }
    if (std.mem.eql(u8, name, "JSON_QUOTE")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        var jv = json_mod.JsonValue{ .string = try allocator.dupe(u8, s) };
        defer jv.deinit(allocator);
        return .{ .text = try json_mod.stringify(allocator, &jv, false) };
    }
    if (std.mem.eql(u8, name, "JSON_UNQUOTE")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        if (s.len >= 2 and s[0] == '"' and s[s.len - 1] == '"') {
            var jv = json_mod.parse(allocator, s) catch return error.InvalidJson;
            defer jv.deinit(allocator);
            if (jv == .string) return .{ .text = try allocator.dupe(u8, jv.string) };
            return error.InvalidJson;
        }
        return .{ .text = try allocator.dupe(u8, s) };
    }
    if (std.mem.eql(u8, name, "JSON_PRETTY") or std.mem.eql(u8, name, "JSONB_PRETTY")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        var jv = try parseValueAsJson(allocator, args[0]);
        defer jv.deinit(allocator);
        return .{ .text = try json_mod.stringify(allocator, &jv, true) };
    }
    if (std.mem.eql(u8, name, "JSON_ARRAY") or std.mem.eql(u8, name, "JSON_BUILD_ARRAY") or std.mem.eql(u8, name, "JSONB_BUILD_ARRAY")) {
        var arr = json_mod.JsonValue{ .array = .empty };
        defer arr.deinit(allocator);
        for (args) |a| {
            try arr.array.append(allocator, try valueToJsonValue(allocator, a));
        }
        return .{ .json = try json_mod.stringify(allocator, &arr, false) };
    }
    if (std.mem.eql(u8, name, "JSON_OBJECT") or std.mem.eql(u8, name, "JSON_BUILD_OBJECT") or std.mem.eql(u8, name, "JSONB_BUILD_OBJECT")) {
        if ((args.len & 1) != 0) return error.InvalidArguments;
        var obj = json_mod.JsonValue{ .object = .empty };
        defer obj.deinit(allocator);
        var i: usize = 0;
        while (i < args.len) : (i += 2) {
            if (args[i].isNull()) return error.InvalidArguments;
            const k = try args[i].toStringAlloc(allocator);
            defer allocator.free(k);
            const v = try valueToJsonValue(allocator, args[i + 1]);
            try obj.objectPut(allocator, k, v);
        }
        return .{ .json = try json_mod.stringify(allocator, &obj, false) };
    }
    if (std.mem.eql(u8, name, "TO_JSON") or std.mem.eql(u8, name, "TO_JSONB")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        var jv = try valueToJsonValue(allocator, args[0]);
        defer jv.deinit(allocator);
        return .{ .json = try json_mod.stringify(allocator, &jv, false) };
    }
    if (std.mem.eql(u8, name, "JSON_LENGTH") or std.mem.eql(u8, name, "JSON_ARRAY_LENGTH") or std.mem.eql(u8, name, "JSONB_ARRAY_LENGTH")) {
        if (args.len < 1 or args.len > 2) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        var jv = try parseValueAsJson(allocator, args[0]);
        defer jv.deinit(allocator);
        if ((std.mem.eql(u8, name, "JSON_ARRAY_LENGTH") or std.mem.eql(u8, name, "JSONB_ARRAY_LENGTH")) and jv != .array) {
            return error.InvalidArguments;
        }
        _ = dialect;
        if (args.len == 2) {
            if (args[1].isNull()) return .null_val;
            const ps = try args[1].toStringAlloc(allocator);
            defer allocator.free(ps);
            const steps = try json_mod.parseMySQLPath(allocator, ps);
            defer json_mod.freePath(allocator, steps);
            var matches = try json_mod.extractMatches(allocator, &jv, steps);
            defer matches.deinit(allocator);
            if (matches.items.len == 0) return .null_val;
            return .{ .integer = @intCast(matches.items[0].length()) };
        }
        return .{ .integer = @intCast(jv.length()) };
    }
    if (std.mem.eql(u8, name, "JSON_DEPTH")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        var jv = try parseValueAsJson(allocator, args[0]);
        defer jv.deinit(allocator);
        return .{ .integer = @intCast(jv.depth()) };
    }
    if (std.mem.eql(u8, name, "JSON_KEYS")) {
        if (args.len < 1 or args.len > 2) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        var jv = try parseValueAsJson(allocator, args[0]);
        defer jv.deinit(allocator);
        var target: *const json_mod.JsonValue = &jv;
        if (args.len == 2) {
            if (args[1].isNull()) return .null_val;
            const ps = try args[1].toStringAlloc(allocator);
            defer allocator.free(ps);
            const steps = try json_mod.parseMySQLPath(allocator, ps);
            defer json_mod.freePath(allocator, steps);
            var matches = try json_mod.extractMatches(allocator, &jv, steps);
            defer matches.deinit(allocator);
            if (matches.items.len == 0) return .null_val;
            target = matches.items[0];
        }
        if (target.* != .object) return .null_val;
        const keys = try allocator.alloc([]const u8, target.object.items.len);
        defer allocator.free(keys);
        for (target.object.items, 0..) |e, i| keys[i] = e.key;
        std.mem.sort([]const u8, keys, {}, struct {
            fn less(_: void, a: []const u8, b: []const u8) bool {
                return std.mem.order(u8, a, b) == .lt;
            }
        }.less);
        var arr = json_mod.JsonValue{ .array = .empty };
        defer arr.deinit(allocator);
        for (keys) |k| try arr.array.append(allocator, .{ .string = try allocator.dupe(u8, k) });
        return .{ .json = try json_mod.stringify(allocator, &arr, false) };
    }
    if (std.mem.eql(u8, name, "JSON_EXTRACT") or std.mem.eql(u8, name, "JSON_VALUE")) {
        if (args.len < 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        var jv = try parseValueAsJson(allocator, args[0]);
        defer jv.deinit(allocator);
        var all: std.ArrayList(*const json_mod.JsonValue) = .empty;
        defer all.deinit(allocator);
        for (args[1..]) |pa| {
            if (pa.isNull()) return .null_val;
            const ps = try pa.toStringAlloc(allocator);
            defer allocator.free(ps);
            const steps = try json_mod.parseMySQLPath(allocator, ps);
            defer json_mod.freePath(allocator, steps);
            var matches = try json_mod.extractMatches(allocator, &jv, steps);
            defer matches.deinit(allocator);
            try all.appendSlice(allocator, matches.items);
        }
        if (all.items.len == 0) return .null_val;
        if (std.mem.eql(u8, name, "JSON_VALUE")) {
            return switch (all.items[0].*) {
                .null_val => .null_val,
                .string => |s| .{ .text = try allocator.dupe(u8, s) },
                else => .{ .text = try json_mod.stringify(allocator, all.items[0], false) },
            };
        }
        if (all.items.len == 1) {
            return .{ .json = try json_mod.stringify(allocator, all.items[0], false) };
        }
        var wrap = json_mod.JsonValue{ .array = .empty };
        defer wrap.deinit(allocator);
        for (all.items) |m| try wrap.array.append(allocator, try m.clone(allocator));
        return .{ .json = try json_mod.stringify(allocator, &wrap, false) };
    }
    if (std.mem.eql(u8, name, "JSON_SET") or std.mem.eql(u8, name, "JSON_INSERT") or std.mem.eql(u8, name, "JSON_REPLACE")) {
        if (args.len < 3 or ((args.len - 1) & 1) != 0) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        var doc = try parseValueAsJson(allocator, args[0]);
        defer doc.deinit(allocator);
        const mode: json_mod.MutateMode = if (std.mem.eql(u8, name, "JSON_SET")) .set else if (std.mem.eql(u8, name, "JSON_INSERT")) .insert else .replace;
        var i: usize = 1;
        while (i < args.len) : (i += 2) {
            if (args[i].isNull()) return .null_val;
            const ps = try args[i].toStringAlloc(allocator);
            defer allocator.free(ps);
            const steps = try json_mod.parseMySQLPath(allocator, ps);
            defer json_mod.freePath(allocator, steps);
            if (json_mod.pathHasWildcard(steps)) return error.InvalidJsonPath;
            var nv = try valueToJsonValue(allocator, args[i + 1]);
            defer nv.deinit(allocator);
            try json_mod.mutatePath(allocator, &doc, steps, &nv, mode);
        }
        return .{ .json = try json_mod.stringify(allocator, &doc, false) };
    }
    if (std.mem.eql(u8, name, "JSON_ARRAY_APPEND") or std.mem.eql(u8, name, "JSON_ARRAY_INSERT")) {
        if (args.len < 3 or ((args.len - 1) & 1) != 0) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        var doc = try parseValueAsJson(allocator, args[0]);
        defer doc.deinit(allocator);
        const is_append = std.mem.eql(u8, name, "JSON_ARRAY_APPEND");
        var i: usize = 1;
        while (i < args.len) : (i += 2) {
            if (args[i].isNull()) return .null_val;
            const ps = try args[i].toStringAlloc(allocator);
            defer allocator.free(ps);
            const steps = try json_mod.parseMySQLPath(allocator, ps);
            defer json_mod.freePath(allocator, steps);
            if (json_mod.pathHasWildcard(steps)) return error.InvalidJsonPath;
            var nv = try valueToJsonValue(allocator, args[i + 1]);
            defer nv.deinit(allocator);
            if (is_append) {
                try json_mod.arrayAppendPath(allocator, &doc, steps, &nv);
            } else {
                try json_mod.arrayInsertPath(allocator, &doc, steps, &nv);
            }
        }
        return .{ .json = try json_mod.stringify(allocator, &doc, false) };
    }
    if (std.mem.eql(u8, name, "JSON_REMOVE")) {
        if (args.len < 2) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        var doc = try parseValueAsJson(allocator, args[0]);
        defer doc.deinit(allocator);
        for (args[1..]) |pa| {
            if (pa.isNull()) return .null_val;
            const ps = try pa.toStringAlloc(allocator);
            defer allocator.free(ps);
            const steps = try json_mod.parseMySQLPath(allocator, ps);
            defer json_mod.freePath(allocator, steps);
            if (steps.len == 0 or json_mod.pathHasWildcard(steps)) return error.InvalidJsonPath;
            json_mod.removePath(allocator, &doc, steps);
        }
        return .{ .json = try json_mod.stringify(allocator, &doc, false) };
    }
    if (std.mem.eql(u8, name, "JSON_CONTAINS")) {
        if (args.len < 2 or args.len > 3) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        var target = try parseValueAsJson(allocator, args[0]);
        defer target.deinit(allocator);
        var cand = try parseValueAsJson(allocator, args[1]);
        defer cand.deinit(allocator);
        if (args.len == 3) {
            if (args[2].isNull()) return .null_val;
            const ps = try args[2].toStringAlloc(allocator);
            defer allocator.free(ps);
            const steps = try json_mod.parseMySQLPath(allocator, ps);
            defer json_mod.freePath(allocator, steps);
            if (json_mod.pathHasWildcard(steps)) return error.InvalidJsonPath;
            var matches = try json_mod.extractMatches(allocator, &target, steps);
            defer matches.deinit(allocator);
            if (matches.items.len == 0) return .null_val;
            const hit = try json_mod.contains(allocator, matches.items[0], &cand);
            return .{ .integer = if (hit) 1 else 0 };
        }
        const hit = try json_mod.contains(allocator, &target, &cand);
        return .{ .integer = if (hit) 1 else 0 };
    }
    if (std.mem.eql(u8, name, "JSON_CONTAINS_PATH")) {
        if (args.len < 3) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        var doc = try parseValueAsJson(allocator, args[0]);
        defer doc.deinit(allocator);
        const mode_s = try args[1].toStringAlloc(allocator);
        defer allocator.free(mode_s);
        const is_one = std.ascii.eqlIgnoreCase(mode_s, "one");
        const is_all = std.ascii.eqlIgnoreCase(mode_s, "all");
        if (!is_one and !is_all) return error.InvalidArguments;
        for (args[2..]) |pa| {
            if (pa.isNull()) return .null_val;
            const ps = try pa.toStringAlloc(allocator);
            defer allocator.free(ps);
            const steps = try json_mod.parseMySQLPath(allocator, ps);
            defer json_mod.freePath(allocator, steps);
            var matches = try json_mod.extractMatches(allocator, &doc, steps);
            defer matches.deinit(allocator);
            if (is_one and matches.items.len > 0) return .{ .integer = 1 };
            if (is_all and matches.items.len == 0) return .{ .integer = 0 };
        }
        return .{ .integer = if (is_all) 1 else 0 };
    }
    if (std.mem.eql(u8, name, "JSON_OVERLAPS")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        var a = try parseValueAsJson(allocator, args[0]);
        defer a.deinit(allocator);
        var b = try parseValueAsJson(allocator, args[1]);
        defer b.deinit(allocator);
        return .{ .integer = if (try json_mod.overlaps(allocator, &a, &b)) 1 else 0 };
    }
    if (std.mem.eql(u8, name, "JSON_MERGE_PATCH")) {
        if (args.len < 2) return error.InvalidArguments;
        var acc = try parseValueAsJson(allocator, args[0]);
        defer acc.deinit(allocator);
        for (args[1..]) |a| {
            var patch = try parseValueAsJson(allocator, a);
            defer patch.deinit(allocator);
            const next = try json_mod.mergePatch(allocator, &acc, &patch);
            acc.deinit(allocator);
            acc = next;
        }
        return .{ .json = try json_mod.stringify(allocator, &acc, false) };
    }
    if (std.mem.eql(u8, name, "JSON_MERGE_PRESERVE") or std.mem.eql(u8, name, "JSON_MERGE")) {
        if (args.len < 2) return error.InvalidArguments;
        var acc = try parseValueAsJson(allocator, args[0]);
        defer acc.deinit(allocator);
        for (args[1..]) |a| {
            var rhs = try parseValueAsJson(allocator, a);
            defer rhs.deinit(allocator);
            const next = try json_mod.mergePreserve(allocator, &acc, &rhs);
            acc.deinit(allocator);
            acc = next;
        }
        return .{ .json = try json_mod.stringify(allocator, &acc, false) };
    }
    if (std.mem.eql(u8, name, "JSON_STORAGE_SIZE")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        return .{ .integer = @intCast(s.len) };
    }
    return error.UnknownFunction;
}

/// Exact PostgreSQL INTERVAL representation retaining calendar months, days, and elapsed microseconds.
pub const PgInterval = struct {
    months: i32 = 0,
    days: i32 = 0,
    micros: i64 = 0,

    pub fn parse(input: []const u8) !PgInterval {
        var s = std.mem.trim(u8, input, " \t\r\n");
        if (s.len > 0 and s[0] == '@') s = std.mem.trimStart(u8, s[1..], " \t");
        if (s.len == 0) return error.InvalidInterval;

        var iv = PgInterval{};
        var tokens: [64][]const u8 = undefined;
        var ntok: usize = 0;
        var it = std.mem.tokenizeAny(u8, s, " \t\r\n");
        while (it.next()) |tok| {
            if (ntok >= tokens.len) return error.InvalidInterval;
            tokens[ntok] = tok;
            ntok += 1;
        }
        if (ntok == 0) return error.InvalidInterval;

        var ago = false;
        if (std.ascii.eqlIgnoreCase(tokens[ntok - 1], "ago")) {
            ago = true;
            ntok -= 1;
        }

        var i: usize = 0;
        while (i < ntok) : (i += 1) {
            const tok = tokens[i];
            if (std.mem.indexOfScalar(u8, tok, ':') != null) {
                // HH:MM[:SS[.ffffff]]
                var sign: i64 = 1;
                var rest = tok;
                if (rest[0] == '-') {
                    sign = -1;
                    rest = rest[1..];
                } else if (rest[0] == '+') {
                    rest = rest[1..];
                }
                var pit = std.mem.splitScalar(u8, rest, ':');
                const hs = pit.next() orelse return error.InvalidInterval;
                const ms = pit.next() orelse return error.InvalidInterval;
                const ss = pit.next() orelse "0";
                if (pit.next() != null) return error.InvalidInterval;
                const h = try std.fmt.parseInt(i64, hs, 10);
                const m = try std.fmt.parseInt(i64, ms, 10);
                const sec_f = try std.fmt.parseFloat(f64, ss);
                const us = h * 3_600_000_000 + m * 60_000_000 + @as(i64, @intFromFloat(@round(sec_f * 1_000_000.0)));
                iv.micros += sign * us;
                continue;
            }
            const qty = try std.fmt.parseFloat(f64, tok);
            var unit: []const u8 = "second";
            if (i + 1 < ntok) {
                i += 1;
                unit = tokens[i];
            }
            if (std.ascii.startsWithIgnoreCase(unit, "year") or std.ascii.eqlIgnoreCase(unit, "yr") or std.ascii.eqlIgnoreCase(unit, "yrs") or std.ascii.eqlIgnoreCase(unit, "y")) {
                iv.months += @intFromFloat(@round(qty * 12.0));
            } else if (std.ascii.startsWithIgnoreCase(unit, "mon")) {
                iv.months += @intFromFloat(@round(qty));
            } else if (std.ascii.startsWithIgnoreCase(unit, "week") or std.ascii.eqlIgnoreCase(unit, "w")) {
                iv.days += @intFromFloat(@round(qty * 7.0));
            } else if (std.ascii.startsWithIgnoreCase(unit, "day") or std.ascii.eqlIgnoreCase(unit, "d")) {
                iv.days += @intFromFloat(@round(qty));
            } else if (std.ascii.startsWithIgnoreCase(unit, "hour") or std.ascii.eqlIgnoreCase(unit, "hr") or std.ascii.eqlIgnoreCase(unit, "hrs") or std.ascii.eqlIgnoreCase(unit, "h")) {
                iv.micros += @intFromFloat(@round(qty * 3_600_000_000.0));
            } else if (std.ascii.startsWithIgnoreCase(unit, "min") or std.ascii.eqlIgnoreCase(unit, "m")) {
                iv.micros += @intFromFloat(@round(qty * 60_000_000.0));
            } else if (std.ascii.startsWithIgnoreCase(unit, "sec") or std.ascii.eqlIgnoreCase(unit, "s")) {
                iv.micros += @intFromFloat(@round(qty * 1_000_000.0));
            } else if (std.ascii.startsWithIgnoreCase(unit, "milli") or std.ascii.eqlIgnoreCase(unit, "ms")) {
                iv.micros += @intFromFloat(@round(qty * 1_000.0));
            } else if (std.ascii.startsWithIgnoreCase(unit, "micro") or std.ascii.eqlIgnoreCase(unit, "us")) {
                iv.micros += @intFromFloat(@round(qty));
            } else {
                return error.InvalidInterval;
            }
        }
        if (ago) {
            iv.months = -iv.months;
            iv.days = -iv.days;
            iv.micros = -iv.micros;
        }
        return iv;
    }

    pub fn justifyDays(self: PgInterval) PgInterval {
        const extra_mons: i32 = @divTrunc(self.days, 30);
        return .{ .months = self.months + extra_mons, .days = @rem(self.days, 30), .micros = self.micros };
    }

    pub fn justifyHours(self: PgInterval) PgInterval {
        const day_us: i64 = 86_400_000_000;
        const extra_days: i32 = @intCast(@divTrunc(self.micros, day_us));
        return .{ .months = self.months, .days = self.days + extra_days, .micros = @rem(self.micros, day_us) };
    }

    pub fn justifyInterval(self: PgInterval) PgInterval {
        return self.justifyHours().justifyDays();
    }

    pub fn encodeBinary(self: PgInterval) [16]u8 {
        var out: [16]u8 = undefined;
        std.mem.writeInt(i64, out[0..8], self.micros, .big);
        std.mem.writeInt(i32, out[8..12], self.days, .big);
        std.mem.writeInt(i32, out[12..16], self.months, .big);
        return out;
    }

    pub fn decodeBinary(raw: []const u8) !PgInterval {
        if (raw.len != 16) return error.InvalidBinary;
        return .{
            .micros = std.mem.readInt(i64, raw[0..8], .big),
            .days = std.mem.readInt(i32, raw[8..12], .big),
            .months = std.mem.readInt(i32, raw[12..16], .big),
        };
    }

    pub fn format(self: PgInterval, allocator: std.mem.Allocator) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        const years = @divTrunc(self.months, 12);
        const mons = @rem(self.months, 12);
        if (years != 0) {
            const s = try std.fmt.allocPrint(allocator, "{d} {s}", .{ years, if (years == 1 or years == -1) "year" else "years" });
            defer allocator.free(s);
            try out.appendSlice(allocator, s);
        }
        if (mons != 0) {
            if (out.items.len > 0) try out.append(allocator, ' ');
            const s = try std.fmt.allocPrint(allocator, "{d} {s}", .{ mons, if (mons == 1 or mons == -1) "mon" else "mons" });
            defer allocator.free(s);
            try out.appendSlice(allocator, s);
        }
        if (self.days != 0) {
            if (out.items.len > 0) try out.append(allocator, ' ');
            const s = try std.fmt.allocPrint(allocator, "{d} {s}", .{ self.days, if (self.days == 1 or self.days == -1) "day" else "days" });
            defer allocator.free(s);
            try out.appendSlice(allocator, s);
        }
        if (self.micros != 0 or out.items.len == 0) {
            if (out.items.len > 0) try out.append(allocator, ' ');
            const neg = self.micros < 0;
            const abs_us: u64 = @abs(self.micros);
            const total_sec = abs_us / 1_000_000;
            const frac_us = abs_us % 1_000_000;
            const hh = total_sec / 3600;
            const mm = (total_sec % 3600) / 60;
            const ss = total_sec % 60;
            if (neg) try out.append(allocator, '-');
            if (frac_us == 0) {
                const s = try std.fmt.allocPrint(allocator, "{d:0>2}:{d:0>2}:{d:0>2}", .{ hh, mm, ss });
                defer allocator.free(s);
                try out.appendSlice(allocator, s);
            } else {
                const s = try std.fmt.allocPrint(allocator, "{d:0>2}:{d:0>2}:{d:0>2}.{d:0>6}", .{ hh, mm, ss, frac_us });
                defer allocator.free(s);
                try out.appendSlice(allocator, s);
            }
        }
        return out.toOwnedSlice(allocator);
    }
};

pub fn parseValueAsJson(allocator: std.mem.Allocator, v: Value) !json_mod.JsonValue {
    return switch (v) {
        .json => |j| json_mod.parse(allocator, j),
        .text => |t| json_mod.parse(allocator, t),
        else => valueToJsonValue(allocator, v),
    };
}

pub fn valueToJsonValue(allocator: std.mem.Allocator, v: Value) !json_mod.JsonValue {
    return switch (v) {
        .null_val => .null_val,
        .boolean => |b| .{ .bool_val = b },
        .integer => |i| .{ .number = try std.fmt.allocPrint(allocator, "{d}", .{i}) },
        .unsigned => |u| .{ .number = try std.fmt.allocPrint(allocator, "{d}", .{u}) },
        .real => |r| .{ .number = try std.fmt.allocPrint(allocator, "{d}", .{r}) },
        .decimal => |d| .{ .number = try allocator.dupe(u8, d) },
        .text => |t| .{ .string = try allocator.dupe(u8, t) },
        .blob => |b| .{ .string = try encodeBase64(allocator, b) },
        .json => |j| json_mod.parse(allocator, j),
    };
}

fn substrUtf8(allocator: std.mem.Allocator, s: []const u8, start_in: i64, len_in: ?i64) ![]u8 {
    // Collect codepoint byte offsets
    var offsets: std.ArrayList(usize) = .empty;
    defer offsets.deinit(allocator);
    var i: usize = 0;
    while (i < s.len) {
        try offsets.append(allocator, i);
        const step = std.unicode.utf8ByteSequenceLength(s[i]) catch 1;
        i = @min(i + step, s.len);
    }
    const n: i64 = @intCast(offsets.items.len);
    var start0: i64 = if (start_in > 0) start_in - 1 else if (start_in < 0) n + start_in else 0;
    var count: i64 = len_in orelse (n - start0);
    if (start0 < 0) {
        count += start0;
        start0 = 0;
    }
    if (count <= 0 or start0 >= n) return try allocator.dupe(u8, "");
    const u_start: usize = @intCast(start0);
    const u_end: usize = @intCast(@min(start0 + count, n));
    const byte_start = offsets.items[u_start];
    const byte_end = if (u_end < offsets.items.len) offsets.items[u_end] else s.len;
    return try allocator.dupe(u8, s[byte_start..byte_end]);
}

fn encodeHex(allocator: std.mem.Allocator, bytes: []const u8, upper: bool) ![]u8 {
    const digits = if (upper) "0123456789ABCDEF" else "0123456789abcdef";
    const out = try allocator.alloc(u8, bytes.len * 2);
    for (bytes, 0..) |b, i| {
        out[i * 2] = digits[b >> 4];
        out[i * 2 + 1] = digits[b & 0x0f];
    }
    return out;
}

fn encodeBase64(allocator: std.mem.Allocator, bytes: []const u8) ![]u8 {
    const len = std.base64.standard.Encoder.calcSize(bytes.len);
    const out = try allocator.alloc(u8, len);
    _ = std.base64.standard.Encoder.encode(out, bytes);
    return out;
}

fn formatUuid(allocator: std.mem.Allocator, b: [16]u8) ![]u8 {
    return std.fmt.allocPrint(allocator, "{x:0>2}{x:0>2}{x:0>2}{x:0>2}-{x:0>2}{x:0>2}-{x:0>2}{x:0>2}-{x:0>2}{x:0>2}-{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}", .{
        b[0], b[1], b[2],  b[3],  b[4],  b[5],  b[6],  b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
    });
}

fn parseRegexFlags(opt_str: ?[]u8, allocator: std.mem.Allocator) regex_mod.Flags {
    var f = regex_mod.Flags{};
    if (opt_str) |s| {
        defer allocator.free(s);
        for (s) |ch| switch (ch) {
            'i' => f.case_insensitive = true,
            'c' => f.case_insensitive = false,
            'm' => f.multiline = true,
            'n', 's' => f.dot_all = true,
            else => {},
        };
    }
    return f;
}

const DateFmtKind = enum { date, time, datetime };
const DateParts = struct { year: i32, month: i32, day: i32, hour: i32, minute: i32, second: i32 };

fn formatUnixTimestamp(allocator: std.mem.Allocator, sec: i64) ![]u8 {
    return formatUnixUtc(allocator, sec, .datetime);
}

fn formatMySQLDate(allocator: std.mem.Allocator, dt: DateParts, fmt: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < fmt.len) {
        if (fmt[i] == '%' and i + 1 < fmt.len) {
            i += 1;
            var tmp: [16]u8 = undefined;
            const s: []const u8 = switch (fmt[i]) {
                'Y' => std.fmt.bufPrint(&tmp, "{d:0>4}", .{@as(u32, @intCast(@max(dt.year, 0)))}) catch "",
                'y' => std.fmt.bufPrint(&tmp, "{d:0>2}", .{@as(u32, @intCast(@mod(@max(dt.year, 0), 100)))}) catch "",
                'm' => std.fmt.bufPrint(&tmp, "{d:0>2}", .{@as(u32, @intCast(dt.month))}) catch "",
                'c' => std.fmt.bufPrint(&tmp, "{d}", .{dt.month}) catch "",
                'd' => std.fmt.bufPrint(&tmp, "{d:0>2}", .{@as(u32, @intCast(dt.day))}) catch "",
                'e' => std.fmt.bufPrint(&tmp, "{d}", .{dt.day}) catch "",
                'H' => std.fmt.bufPrint(&tmp, "{d:0>2}", .{@as(u32, @intCast(dt.hour))}) catch "",
                'k' => std.fmt.bufPrint(&tmp, "{d}", .{dt.hour}) catch "",
                'i' => std.fmt.bufPrint(&tmp, "{d:0>2}", .{@as(u32, @intCast(dt.minute))}) catch "",
                's', 'S' => std.fmt.bufPrint(&tmp, "{d:0>2}", .{@as(u32, @intCast(dt.second))}) catch "",
                '%' => "%",
                else => blk: {
                    tmp[0] = fmt[i];
                    break :blk tmp[0..1];
                },
            };
            try out.appendSlice(allocator, s);
            i += 1;
        } else {
            try out.append(allocator, fmt[i]);
            i += 1;
        }
    }
    return out.toOwnedSlice(allocator);
}

fn formatPgDate(allocator: std.mem.Allocator, dt: DateParts, fmt: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < fmt.len) {
        var tmp: [16]u8 = undefined;
        if (i + 4 <= fmt.len and std.ascii.eqlIgnoreCase(fmt[i .. i + 4], "YYYY")) {
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d:0>4}", .{@as(u32, @intCast(@max(dt.year, 0)))}) catch "");
            i += 4;
        } else if (i + 4 <= fmt.len and std.ascii.eqlIgnoreCase(fmt[i .. i + 4], "HH24")) {
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d:0>2}", .{@as(u32, @intCast(dt.hour))}) catch "");
            i += 4;
        } else if (i + 2 <= fmt.len and std.ascii.eqlIgnoreCase(fmt[i .. i + 2], "YY")) {
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d:0>2}", .{@as(u32, @intCast(@mod(@max(dt.year, 0), 100)))}) catch "");
            i += 2;
        } else if (i + 2 <= fmt.len and std.ascii.eqlIgnoreCase(fmt[i .. i + 2], "MM")) {
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d:0>2}", .{@as(u32, @intCast(dt.month))}) catch "");
            i += 2;
        } else if (i + 2 <= fmt.len and std.ascii.eqlIgnoreCase(fmt[i .. i + 2], "DD")) {
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d:0>2}", .{@as(u32, @intCast(dt.day))}) catch "");
            i += 2;
        } else if (i + 2 <= fmt.len and std.ascii.eqlIgnoreCase(fmt[i .. i + 2], "MI")) {
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d:0>2}", .{@as(u32, @intCast(dt.minute))}) catch "");
            i += 2;
        } else if (i + 2 <= fmt.len and std.ascii.eqlIgnoreCase(fmt[i .. i + 2], "SS")) {
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d:0>2}", .{@as(u32, @intCast(dt.second))}) catch "");
            i += 2;
        } else if (i + 2 <= fmt.len and std.ascii.eqlIgnoreCase(fmt[i .. i + 2], "HH")) {
            const h12: u32 = @intCast(if (@mod(dt.hour, 12) == 0) 12 else @mod(dt.hour, 12));
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d:0>2}", .{h12}) catch "");
            i += 2;
        } else {
            try out.append(allocator, fmt[i]);
            i += 1;
        }
    }
    return out.toOwnedSlice(allocator);
}

fn mysqlSoundex(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    // MySQL SOUNDEX: keeps first alphabetic character (uppercased for ASCII), maps subsequent ASCII letters to 1-6, collapses adjacent equal codes, pads with '0' to >= 4 chars
    const mapCode = struct {
        fn f(ch: u8) u8 {
            return switch (std.ascii.toUpper(ch)) {
                'B', 'F', 'P', 'V' => '1',
                'C', 'G', 'J', 'K', 'Q', 'S', 'X', 'Z' => '2',
                'D', 'T' => '3',
                'L' => '4',
                'M', 'N' => '5',
                'R' => '6',
                else => 0,
            };
        }
    }.f;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var pos: usize = 0;
    var first_code: u8 = 0;
    var found_first = false;
    while (pos < input.len) {
        const clen = std.unicode.utf8ByteSequenceLength(input[pos]) catch 1;
        const step = @min(clen, input.len - pos);
        const is_alpha = if (step == 1) std.ascii.isAlphabetic(input[pos]) else true;
        if (is_alpha) {
            if (step == 1) {
                const up = std.ascii.toUpper(input[pos]);
                try out.append(allocator, up);
                first_code = mapCode(up);
            } else {
                try out.appendSlice(allocator, input[pos .. pos + step]);
                first_code = 0;
            }
            pos += step;
            found_first = true;
            break;
        }
        pos += step;
    }
    if (!found_first) return allocator.dupe(u8, "");

    var prev = first_code;
    while (pos < input.len) : (pos += 1) {
        const ch = input[pos];
        if (!std.ascii.isAlphabetic(ch)) continue;
        const code = mapCode(ch);
        if (code != 0) {
            if (code != prev) {
                try out.append(allocator, code);
                prev = code;
            }
        }
    }
    while (unicode.runeCount(out.items) < 4) {
        try out.append(allocator, '0');
    }
    return out.toOwnedSlice(allocator);
}

fn formatUnixUtc(allocator: std.mem.Allocator, unix_sec: i64, kind: DateFmtKind) ![]u8 {
    const es = std.time.epoch.EpochSeconds{ .secs = @intCast(@max(unix_sec, 0)) };
    const day_secs = es.getDaySeconds();
    const epoch_day = es.getEpochDay();
    const yd = epoch_day.calculateYearDay();
    const md = yd.calculateMonthDay();
    return switch (kind) {
        .date => std.fmt.allocPrint(allocator, "{d:0>4}-{d:0>2}-{d:0>2}", .{ yd.year, md.month.numeric(), md.day_index + 1 }),
        .time => std.fmt.allocPrint(allocator, "{d:0>2}:{d:0>2}:{d:0>2}", .{ day_secs.getHoursIntoDay(), day_secs.getMinutesIntoHour(), day_secs.getSecondsIntoMinute() }),
        .datetime => std.fmt.allocPrint(allocator, "{d:0>4}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}:{d:0>2}", .{
            yd.year, md.month.numeric(), md.day_index + 1,
            day_secs.getHoursIntoDay(), day_secs.getMinutesIntoHour(), day_secs.getSecondsIntoMinute(),
        }),
    };
}

fn parseDateParts(s: []const u8) !DateParts {
    const t = std.mem.trim(u8, s, " \t");
    if (t.len < 10) return error.InvalidDate;
    const year = try std.fmt.parseInt(i32, t[0..4], 10);
    const month = try std.fmt.parseInt(i32, t[5..7], 10);
    const day = try std.fmt.parseInt(i32, t[8..10], 10);
    var hour: i32 = 0;
    var minute: i32 = 0;
    var second: i32 = 0;
    if (t.len >= 19) {
        hour = try std.fmt.parseInt(i32, t[11..13], 10);
        minute = try std.fmt.parseInt(i32, t[14..16], 10);
        second = try std.fmt.parseInt(i32, t[17..19], 10);
    }
    return .{ .year = year, .month = month, .day = day, .hour = hour, .minute = minute, .second = second };
}

fn parseDateTimeUnix(s: []const u8) !i64 {
    const p = try parseDateParts(s);
    // Howard Hinnant civil-from-days inverse (UTC)
    const y: i64 = p.year - @as(i64, if (p.month <= 2) 1 else 0);
    const era = @divFloor(y, 400);
    const yoe: i64 = y - era * 400;
    const m: i64 = p.month;
    const doy: i64 = @divTrunc(153 * (m + (if (m > 2) @as(i64, -3) else 9)) + 2, 5) + p.day - 1;
    const doe: i64 = yoe * 365 + @divTrunc(yoe, 4) - @divTrunc(yoe, 100) + doy;
    const days = era * 146097 + doe - 719468;
    return days * 86400 + @as(i64, p.hour) * 3600 + @as(i64, p.minute) * 60 + p.second;
}

test "built-in scalar functions: strings, math, json, crypto, date" {
    const gpa = std.testing.allocator;
    const sess = SessionInfo{ .dialect = .native, .now_ns = 1700000000 * std.time.ns_per_s };

    var v1 = try evalScalarFunction(gpa, "CONCAT", &[_]Value{ .{ .text = @constCast("hi ") }, .{ .integer = 42 } }, &sess);
    defer v1.deinit(gpa);
    try std.testing.expectEqualStrings("hi 42", v1.text);

    var v2 = try evalScalarFunction(gpa, "JSON_EXTRACT", &[_]Value{ .{ .text = @constCast("{\"a\":[10,20]}") }, .{ .text = @constCast("$.a[1]") } }, &sess);
    defer v2.deinit(gpa);
    try std.testing.expectEqualStrings("20", v2.json);

    var v3 = try evalScalarFunction(gpa, "DATEDIFF", &[_]Value{ .{ .text = @constCast("2026-12-27") }, .{ .text = @constCast("2026-12-20") } }, &sess);
    defer v3.deinit(gpa);
    try std.testing.expectEqual(@as(i64, 7), v3.integer);
}
