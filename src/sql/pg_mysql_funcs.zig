const std = @import("std");
const value_mod = @import("value.zig");
const functions = @import("functions.zig");
const coll_mod = @import("collation.zig");
const Decimal = @import("../util/decimal.zig").Decimal;
const json_mod = @import("../util/json.zig");
const regex_mod = @import("../util/regex.zig");
const unicode = @import("../util/unicode.zig");

const Value = value_mod.Value;
const SessionInfo = functions.SessionInfo;

/// Evaluates extended MySQL 8.0 & PostgreSQL 16 scalar functions; returns `null` if `name` is not handled here.
pub fn evalExtendedFunction(
    allocator: std.mem.Allocator,
    name: []const u8,
    args: []const Value,
    session: *const SessionInfo,
) !?Value {
    // =========================================================================
    // MySQL Extra Functions (GET_FORMAT, CONVERT_TZ, JSON_SEARCH)
    // =========================================================================
    if (std.mem.eql(u8, name, "GET_FORMAT")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const kind = try args[0].toStringAlloc(allocator);
        defer allocator.free(kind);
        const fmt = try args[1].toStringAlloc(allocator);
        defer allocator.free(fmt);
        const res: ?[]const u8 = if (std.ascii.eqlIgnoreCase(kind, "DATE")) blk: {
            if (std.ascii.eqlIgnoreCase(fmt, "USA")) break :blk "%m.%d.%Y";
            if (std.ascii.eqlIgnoreCase(fmt, "JIS") or std.ascii.eqlIgnoreCase(fmt, "ISO")) break :blk "%Y-%m-%d";
            if (std.ascii.eqlIgnoreCase(fmt, "EUR")) break :blk "%d.%m.%Y";
            if (std.ascii.eqlIgnoreCase(fmt, "INTERNAL")) break :blk "%Y%m%d";
            break :blk null;
        } else if (std.ascii.eqlIgnoreCase(kind, "DATETIME") or std.ascii.eqlIgnoreCase(kind, "TIMESTAMP")) blk: {
            if (std.ascii.eqlIgnoreCase(fmt, "USA") or std.ascii.eqlIgnoreCase(fmt, "EUR")) break :blk "%Y-%m-%d %H.%i.%s";
            if (std.ascii.eqlIgnoreCase(fmt, "JIS") or std.ascii.eqlIgnoreCase(fmt, "ISO")) break :blk "%Y-%m-%d %H:%i:%s";
            if (std.ascii.eqlIgnoreCase(fmt, "INTERNAL")) break :blk "%Y%m%d%H%i%s";
            break :blk null;
        } else if (std.ascii.eqlIgnoreCase(kind, "TIME")) blk: {
            if (std.ascii.eqlIgnoreCase(fmt, "USA")) break :blk "%h:%i:%s %p";
            if (std.ascii.eqlIgnoreCase(fmt, "JIS") or std.ascii.eqlIgnoreCase(fmt, "ISO")) break :blk "%H:%i:%s";
            if (std.ascii.eqlIgnoreCase(fmt, "EUR")) break :blk "%H.%i.%s";
            if (std.ascii.eqlIgnoreCase(fmt, "INTERNAL")) break :blk "%H%i%s";
            break :blk null;
        } else null;
        return if (res) |r| .{ .text = try allocator.dupe(u8, r) } else .null_val;
    }

    if (std.mem.eql(u8, name, "CONVERT_TZ")) {
        if (args.len != 3) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull() or args[2].isNull()) return .null_val;
        const dt_s = try args[0].toStringAlloc(allocator);
        defer allocator.free(dt_s);
        const from_s = try args[1].toStringAlloc(allocator);
        defer allocator.free(from_s);
        const to_s = try args[2].toStringAlloc(allocator);
        defer allocator.free(to_s);

        const from_off = parseTzOffset(from_s) orelse return .null_val;
        const to_off = parseTzOffset(to_s) orelse return .null_val;
        const parsed = parseTimestampFull(dt_s) orelse return .null_val;
        const epoch = civilToUnix(parsed.y, parsed.m, parsed.d, parsed.h, parsed.min, parsed.sec);
        // MySQL CONVERT_TZ leaves pre-1970 timestamps unchanged
        const new_epoch = if (epoch < 0) epoch else epoch - from_off + to_off;
        return .{ .text = try formatCivilFromUnix(allocator, new_epoch, parsed.frac, false) };
    }

    if (std.mem.eql(u8, name, "JSON_SEARCH")) {
        if (args.len < 3) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull() or args[2].isNull()) return .null_val;
        var doc = try functions.parseValueAsJson(allocator, args[0]);
        defer doc.deinit(allocator);
        const mode_s = try args[1].toStringAlloc(allocator);
        defer allocator.free(mode_s);
        const one_only = std.ascii.eqlIgnoreCase(mode_s, "one");
        const is_all = std.ascii.eqlIgnoreCase(mode_s, "all");
        if (!one_only and !is_all) return error.InvalidArguments;

        const needle = try args[2].toStringAlloc(allocator);
        defer allocator.free(needle);
        var esc: u8 = '\\';
        if (args.len >= 4 and !args[3].isNull()) {
            const es = try args[3].toStringAlloc(allocator);
            defer allocator.free(es);
            if (es.len > 1) return error.InvalidArguments;
            if (es.len == 1) esc = es[0];
        }

        var found: std.ArrayList([]u8) = .empty;
        defer {
            for (found.items) |p| allocator.free(p);
            found.deinit(allocator);
        }

        if (args.len >= 5) {
            for (args[4..]) |pa| {
                if (pa.isNull()) return .null_val;
                const ps = try pa.toStringAlloc(allocator);
                defer allocator.free(ps);
                const steps = try json_mod.parseMySQLPath(allocator, ps);
                defer json_mod.freePath(allocator, steps);
                try jsonSearchAtSteps(allocator, &doc, steps, "$", needle, esc, one_only, &found);
                if (one_only and found.items.len > 0) break;
            }
        } else {
            try jsonSearchWalk(allocator, &doc, "$", needle, esc, one_only, &found);
        }

        if (found.items.len == 0) return .null_val;
        if (found.items.len == 1) {
            var jv = json_mod.JsonValue{ .string = found.items[0] };
            return .{ .json = try json_mod.stringify(allocator, &jv, false) };
        }
        var arr = json_mod.JsonValue{ .array = .empty };
        defer arr.deinit(allocator);
        for (found.items) |p| try arr.array.append(allocator, .{ .string = try allocator.dupe(u8, p) });
        return .{ .json = try json_mod.stringify(allocator, &arr, false) };
    }

    // =========================================================================
    // PostgreSQL String, Format, Encoding, Binary & Crypto Functions
    // =========================================================================
    if (std.mem.eql(u8, name, "TRANSLATE")) {
        if (args.len != 3) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull() or args[2].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const from_s = try args[1].toStringAlloc(allocator);
        defer allocator.free(from_s);
        const to_s = try args[2].toStringAlloc(allocator);
        defer allocator.free(to_s);

        var from_cp: std.ArrayList(u21) = .empty;
        defer from_cp.deinit(allocator);
        var fit = (std.unicode.Utf8View.init(from_s) catch return error.InvalidArguments).iterator();
        while (fit.nextCodepoint()) |cp| try from_cp.append(allocator, cp);

        var to_cp: std.ArrayList(u21) = .empty;
        defer to_cp.deinit(allocator);
        var tit = (std.unicode.Utf8View.init(to_s) catch return error.InvalidArguments).iterator();
        while (tit.nextCodepoint()) |cp| try to_cp.append(allocator, cp);

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var sit = (std.unicode.Utf8View.init(s) catch return error.InvalidArguments).iterator();
        while (sit.nextCodepoint()) |cp| {
            var mapped: ?u21 = cp;
            for (from_cp.items, 0..) |fc, i| {
                if (fc == cp) {
                    mapped = if (i < to_cp.items.len) to_cp.items[i] else null;
                    break;
                }
            }
            if (mapped) |out_cp| {
                var ubuf: [4]u8 = undefined;
                const n = std.unicode.utf8Encode(out_cp, &ubuf) catch continue;
                try out.appendSlice(allocator, ubuf[0..n]);
            }
        }
        return .{ .text = try out.toOwnedSlice(allocator) };
    }

    if (std.mem.eql(u8, name, "OVERLAY")) {
        if (args.len < 3 or args.len > 4) return error.InvalidArguments;
        for (args) |a| if (a.isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const rep = try args[1].toStringAlloc(allocator);
        defer allocator.free(rep);
        const start = try args[2].toInt64();
        if (start <= 0) return error.InvalidArguments;
        const count: i64 = if (args.len == 4) try args[3].toInt64() else @intCast(unicode.runeCount(rep));
        if (count < 0) return error.InvalidArguments;

        const total = unicode.runeCount(s);
        const s0: usize = @min(total, @as(usize, @intCast(start - 1)));
        const e0: usize = @min(total, s0 + @as(usize, @intCast(count)));
        const pfx = unicode.truncateRunes(s, s0);
        const mid_end = unicode.truncateRunes(s, e0);
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, pfx);
        try out.appendSlice(allocator, rep);
        try out.appendSlice(allocator, s[mid_end.len..]);
        return .{ .text = try out.toOwnedSlice(allocator) };
    }

    if (std.mem.eql(u8, name, "FORMAT")) {
        if (session.dialect == .postgres) {
            if (args.len < 1) return error.InvalidArguments;
            if (args[0].isNull()) return .null_val;
            const fmt = try args[0].toStringAlloc(allocator);
            defer allocator.free(fmt);
            return .{ .text = try pgFormat(allocator, fmt, args[1..]) };
        }
        return null; // MySQL FORMAT(num, decimals) handled in functions.zig!
    }

    if (std.mem.eql(u8, name, "ENCODE")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const bytes = switch (args[0]) {
            .blob => |b| b,
            .text => |t| t,
            else => return error.InvalidArguments,
        };
        const enc = try args[1].toStringAlloc(allocator);
        defer allocator.free(enc);
        if (std.ascii.eqlIgnoreCase(enc, "hex")) {
            const hex = "0123456789abcdef";
            var out = try allocator.alloc(u8, bytes.len * 2);
            for (bytes, 0..) |b, i| {
                out[i * 2] = hex[b >> 4];
                out[i * 2 + 1] = hex[b & 0x0f];
            }
            return .{ .text = out };
        }
        if (std.ascii.eqlIgnoreCase(enc, "base64")) {
            const n = std.base64.standard.Encoder.calcSize(bytes.len);
            const out = try allocator.alloc(u8, n);
            _ = std.base64.standard.Encoder.encode(out, bytes);
            return .{ .text = out };
        }
        if (std.ascii.eqlIgnoreCase(enc, "escape")) {
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            for (bytes) |b| {
                if (b == '\\') {
                    try out.appendSlice(allocator, "\\\\");
                } else if (b < 0x20 or b >= 0x7f) {
                    var ob: [4]u8 = undefined;
                    ob[0] = '\\';
                    ob[1] = '0' + ((b >> 6) & 7);
                    ob[2] = '0' + ((b >> 3) & 7);
                    ob[3] = '0' + (b & 7);
                    try out.appendSlice(allocator, &ob);
                } else {
                    try out.append(allocator, b);
                }
            }
            return .{ .text = try out.toOwnedSlice(allocator) };
        }
        return error.InvalidArguments;
    }

    if (std.mem.eql(u8, name, "DECODE")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const enc = try args[1].toStringAlloc(allocator);
        defer allocator.free(enc);
        if (std.ascii.eqlIgnoreCase(enc, "hex")) {
            if ((s.len & 1) != 0) return error.InvalidArguments;
            const out = try allocator.alloc(u8, s.len / 2);
            errdefer allocator.free(out);
            for (0..out.len) |i| {
                const hi = std.fmt.charToDigit(s[i * 2], 16) catch return error.InvalidArguments;
                const lo = std.fmt.charToDigit(s[i * 2 + 1], 16) catch return error.InvalidArguments;
                out[i] = (hi << 4) | lo;
            }
            return .{ .blob = out };
        }
        if (std.ascii.eqlIgnoreCase(enc, "base64")) {
            // Strip whitespace
            var clean: std.ArrayList(u8) = .empty;
            defer clean.deinit(allocator);
            for (s) |c| if (!std.ascii.isWhitespace(c)) try clean.append(allocator, c);
            const n = std.base64.standard.Decoder.calcSizeForSlice(clean.items) catch return error.InvalidArguments;
            const out = try allocator.alloc(u8, n);
            errdefer allocator.free(out);
            std.base64.standard.Decoder.decode(out, clean.items) catch return error.InvalidArguments;
            return .{ .blob = out };
        }
        if (std.ascii.eqlIgnoreCase(enc, "escape")) {
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            var i: usize = 0;
            while (i < s.len) {
                if (s[i] == '\\' and i + 1 < s.len) {
                    if (s[i + 1] == '\\') {
                        try out.append(allocator, '\\');
                        i += 2;
                        continue;
                    }
                    if (i + 3 < s.len and s[i + 1] >= '0' and s[i + 1] <= '3' and s[i + 2] >= '0' and s[i + 2] <= '7' and s[i + 3] >= '0' and s[i + 3] <= '7') {
                        const val = (@as(u8, s[i + 1] - '0') << 6) | (@as(u8, s[i + 2] - '0') << 3) | @as(u8, s[i + 3] - '0');
                        try out.append(allocator, val);
                        i += 4;
                        continue;
                    }
                    return error.InvalidArguments;
                }
                try out.append(allocator, s[i]);
                i += 1;
            }
            return .{ .blob = try out.toOwnedSlice(allocator) };
        }
        return error.InvalidArguments;
    }

    if (std.mem.eql(u8, name, "GET_BYTE") or std.mem.eql(u8, name, "SET_BYTE") or std.mem.eql(u8, name, "GET_BIT") or std.mem.eql(u8, name, "SET_BIT")) {
        const is_set = (name[0] == 'S');
        const is_bit = (name[4] == 'B' and name[5] == 'I');
        const expect_len: usize = if (is_set) 3 else 2;
        if (args.len != expect_len) return error.InvalidArguments;
        for (args) |a| if (a.isNull()) return .null_val;
        const bytes = switch (args[0]) {
            .blob => |b| b,
            .text => |t| t,
            else => return error.InvalidArguments,
        };
        const idx = try args[1].toInt64();
        if (idx < 0) return error.InvalidArguments;
        if (!is_bit) {
            if (@as(usize, @intCast(idx)) >= bytes.len) return error.InvalidArguments;
            if (!is_set) return .{ .integer = @intCast(bytes[@intCast(idx)]) };
            const nv = try args[2].toInt64();
            const out = try allocator.dupe(u8, bytes);
            out[@intCast(idx)] = @truncate(@as(u64, @bitCast(nv)));
            return .{ .blob = out };
        } else {
            const uidx: usize = @intCast(idx);
            const byte_i = uidx / 8;
            const bit_i: u3 = @intCast(uidx % 8);
            if (byte_i >= bytes.len) return error.InvalidArguments;
            if (!is_set) return .{ .integer = @intCast((bytes[byte_i] >> bit_i) & 1) };
            const bv = try args[2].toInt64();
            if (bv != 0 and bv != 1) return error.InvalidArguments;
            const out = try allocator.dupe(u8, bytes);
            if (bv == 1) out[byte_i] |= (@as(u8, 1) << bit_i) else out[byte_i] &= ~(@as(u8, 1) << bit_i);
            return .{ .blob = out };
        }
    }

    if (std.mem.eql(u8, name, "CONVERT_FROM")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const bytes = switch (args[0]) {
            .blob => |b| b,
            .text => |t| t,
            else => return error.InvalidArguments,
        };
        const enc = try args[1].toStringAlloc(allocator);
        defer allocator.free(enc);
        if (!std.ascii.eqlIgnoreCase(enc, "UTF8") and !std.ascii.eqlIgnoreCase(enc, "UTF-8") and !std.ascii.eqlIgnoreCase(enc, "SQL_ASCII")) {
            return error.InvalidArguments;
        }
        if (std.ascii.eqlIgnoreCase(enc, "UTF8") or std.ascii.eqlIgnoreCase(enc, "UTF-8")) {
            if (!std.unicode.utf8ValidateSlice(bytes)) return error.InvalidArguments;
        }
        return .{ .text = try allocator.dupe(u8, bytes) };
    }

    if (std.mem.eql(u8, name, "CONVERT_TO")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const enc = try args[1].toStringAlloc(allocator);
        defer allocator.free(enc);
        if (!std.ascii.eqlIgnoreCase(enc, "UTF8") and !std.ascii.eqlIgnoreCase(enc, "UTF-8")) return error.InvalidArguments;
        return .{ .blob = try allocator.dupe(u8, s) };
    }

    if (std.mem.eql(u8, name, "BIT_COUNT")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        if (args[0] == .blob) {
            var cnt: i64 = 0;
            for (args[0].blob) |b| cnt += @popCount(b);
            return .{ .integer = cnt };
        }
        const uv: u64 = @bitCast(try args[0].toInt64());
        return .{ .integer = @popCount(uv) };
    }

    if (std.mem.eql(u8, name, "SHA224") or std.mem.eql(u8, name, "SHA256") or std.mem.eql(u8, name, "SHA384") or std.mem.eql(u8, name, "SHA512")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const data: []const u8 = switch (args[0]) {
            .blob => |b| b,
            .text => |t| t,
            else => return error.InvalidArguments,
        };
        if (std.mem.eql(u8, name, "SHA224")) {
            var d: [28]u8 = undefined;
            std.crypto.hash.sha2.Sha224.hash(data, &d, .{});
            return .{ .blob = try allocator.dupe(u8, &d) };
        } else if (std.mem.eql(u8, name, "SHA256")) {
            var d: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(data, &d, .{});
            return .{ .blob = try allocator.dupe(u8, &d) };
        } else if (std.mem.eql(u8, name, "SHA384")) {
            var d: [48]u8 = undefined;
            std.crypto.hash.sha2.Sha384.hash(data, &d, .{});
            return .{ .blob = try allocator.dupe(u8, &d) };
        } else {
            var d: [64]u8 = undefined;
            std.crypto.hash.sha2.Sha512.hash(data, &d, .{});
            return .{ .blob = try allocator.dupe(u8, &d) };
        }
    }

    if (std.mem.eql(u8, name, "NORMALIZE") or std.mem.eql(u8, name, "IS_NORMALIZED")) {
        if (args.len < 1 or args.len > 2) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        var form: []const u8 = "NFC";
        var form_owned: ?[]u8 = null;
        defer if (form_owned) |fo| allocator.free(fo);
        if (args.len == 2) {
            if (args[1].isNull()) return .null_val;
            form_owned = try args[1].toStringAlloc(allocator);
            form = form_owned.?;
        }
        const norm = if (std.ascii.eqlIgnoreCase(form, "NFC"))
            try unicode.normalize(allocator, s, .nfc, false)
        else if (std.ascii.eqlIgnoreCase(form, "NFD"))
            try unicode.normalize(allocator, s, .nfd, false)
        else if (std.ascii.eqlIgnoreCase(form, "NFKC"))
            try unicode.normalize(allocator, s, .nfkc, false)
        else if (std.ascii.eqlIgnoreCase(form, "NFKD"))
            try unicode.normalize(allocator, s, .nfkd, false)
        else
            return error.InvalidArguments;
        if (std.mem.eql(u8, name, "IS_NORMALIZED")) {
            defer allocator.free(norm);
            const eq = std.mem.eql(u8, s, norm);
            return if (session.dialect == .postgres) .{ .boolean = eq } else .{ .integer = if (eq) 1 else 0 };
        }
        return .{ .text = norm };
    }

    if (std.mem.eql(u8, name, "UNISTR")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        return .{ .text = try decodeUnistr(allocator, s) };
    }

    // =========================================================================
    // PostgreSQL Math & Decimal Functions
    // =========================================================================
    if (std.mem.eql(u8, name, "SCALE") or std.mem.eql(u8, name, "MIN_SCALE") or std.mem.eql(u8, name, "TRIM_SCALE")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        var d = try args[0].toDecimal(allocator);
        defer d.deinit();
        if (std.mem.eql(u8, name, "SCALE")) {
            return .{ .integer = @intCast(@max(0, d.scale)) };
        }
        const ds = try d.toString(allocator);
        defer allocator.free(ds);
        if (std.mem.indexOfScalar(u8, ds, '.')) |dot| {
            var end = ds.len;
            while (end > dot + 1 and ds[end - 1] == '0') : (end -= 1) {}
            const frac_len = if (end == dot + 1 and ds[end - 1] == '0') 0 else (end - dot - 1);
            if (std.mem.eql(u8, name, "MIN_SCALE")) return .{ .integer = @intCast(frac_len) };
            const trim_end = if (frac_len == 0) dot else end;
            return .{ .decimal = try allocator.dupe(u8, ds[0..trim_end]) };
        }
        if (std.mem.eql(u8, name, "MIN_SCALE")) return .{ .integer = 0 };
        return .{ .decimal = try allocator.dupe(u8, ds) };
    }

    if (std.mem.eql(u8, name, "FACTORIAL")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const n = try args[0].toInt64();
        if (n < 0) return error.InvalidArguments;
        if (n <= 20) {
            var acc: i64 = 1;
            var k: i64 = 2;
            while (k <= n) : (k += 1) acc *= k;
            return .{ .integer = acc };
        }
        var acc = try Decimal.fromInt(allocator, 1);
        errdefer acc.deinit();
        var k: i64 = 2;
        while (k <= n) : (k += 1) {
            var kv = try Decimal.fromInt(allocator, k);
            defer kv.deinit();
            const nxt = try Decimal.mul(allocator, &acc, &kv);
            acc.deinit();
            acc = nxt;
        }
        defer acc.deinit();
        return .{ .decimal = try acc.toString(allocator) };
    }

    if (std.mem.eql(u8, name, "WIDTH_BUCKET")) {
        if (args.len != 4) return error.InvalidArguments;
        for (args) |a| if (a.isNull()) return .null_val;
        const op = try args[0].toFloat64();
        const b1 = try args[1].toFloat64();
        const b2 = try args[2].toFloat64();
        const cnt = try args[3].toInt64();
        if (cnt <= 0 or b1 == b2 or std.math.isNan(b1) or std.math.isNan(b2)) return error.InvalidArguments;
        if (std.math.isNan(op)) return .{ .integer = cnt + 1 };
        if (b1 < b2) {
            if (op < b1) return .{ .integer = 0 };
            if (op >= b2) return .{ .integer = cnt + 1 };
            const pos = @floor(((op - b1) / (b2 - b1)) * @as(f64, @floatFromInt(cnt))) + 1.0;
            return .{ .integer = @min(cnt, @max(1, @as(i64, @intFromFloat(pos)))) };
        } else {
            if (op > b1) return .{ .integer = 0 };
            if (op <= b2) return .{ .integer = cnt + 1 };
            const pos = @floor(((b1 - op) / (b1 - b2)) * @as(f64, @floatFromInt(cnt))) + 1.0;
            return .{ .integer = @min(cnt, @max(1, @as(i64, @intFromFloat(pos)))) };
        }
    }

    if (std.mem.eql(u8, name, "CBRT")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const x = try args[0].toFloat64();
        return .{ .real = std.math.cbrt(x) };
    }

    if (std.mem.eql(u8, name, "SIND") or std.mem.eql(u8, name, "COSD") or std.mem.eql(u8, name, "TAND") or std.mem.eql(u8, name, "ASIND") or std.mem.eql(u8, name, "ACOSD") or std.mem.eql(u8, name, "ATAND")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const x = try args[0].toFloat64();
        const deg2rad = std.math.pi / 180.0;
        if (std.mem.eql(u8, name, "SIND")) {
            const m = @mod(x, 360.0);
            if (m == 0.0 or m == 180.0) return .{ .real = 0.0 };
            if (m == 90.0) return .{ .real = 1.0 };
            if (m == 270.0) return .{ .real = -1.0 };
            return .{ .real = @sin(x * deg2rad) };
        }
        if (std.mem.eql(u8, name, "COSD")) {
            const m = @mod(x, 360.0);
            if (m == 90.0 or m == 270.0) return .{ .real = 0.0 };
            if (m == 0.0) return .{ .real = 1.0 };
            if (m == 180.0) return .{ .real = -1.0 };
            return .{ .real = @cos(x * deg2rad) };
        }
        if (std.mem.eql(u8, name, "TAND")) return .{ .real = @tan(x * deg2rad) };
        if (std.mem.eql(u8, name, "ASIND")) {
            if (x < -1.0 or x > 1.0) return error.InvalidArguments;
            return .{ .real = std.math.asin(x) / deg2rad };
        }
        if (std.mem.eql(u8, name, "ACOSD")) {
            if (x < -1.0 or x > 1.0) return error.InvalidArguments;
            return .{ .real = std.math.acos(x) / deg2rad };
        }
        return .{ .real = std.math.atan(x) / deg2rad };
    }

    if (std.mem.eql(u8, name, "ATAN2D")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const y = try args[0].toFloat64();
        const x = try args[1].toFloat64();
        return .{ .real = std.math.atan2(y, x) * (180.0 / std.math.pi) };
    }

    // =========================================================================
    // PostgreSQL JSON / JSONB Path & Mutation Functions
    // =========================================================================
    if (std.mem.eql(u8, name, "JSON_EXTRACT_PATH") or std.mem.eql(u8, name, "JSONB_EXTRACT_PATH") or
        std.mem.eql(u8, name, "JSON_EXTRACT_PATH_TEXT") or std.mem.eql(u8, name, "JSONB_EXTRACT_PATH_TEXT"))
    {
        if (args.len < 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        var doc = try functions.parseValueAsJson(allocator, args[0]);
        defer doc.deinit(allocator);
        var cur: *const json_mod.JsonValue = &doc;
        for (args[1..]) |pa| {
            if (pa.isNull()) return .null_val;
            const part = try pa.toStringAlloc(allocator);
            defer allocator.free(part);
            cur = stepPgJson(cur, part) orelse return .null_val;
        }
        const want_text = std.mem.endsWith(u8, name, "_TEXT");
        if (want_text) {
            return switch (cur.*) {
                .null_val => .null_val,
                .string => |s| .{ .text = try allocator.dupe(u8, s) },
                else => .{ .text = try json_mod.stringify(allocator, cur, false) },
            };
        }
        return .{ .json = try json_mod.stringify(allocator, cur, false) };
    }

    if (std.mem.eql(u8, name, "JSON_STRIP_NULLS") or std.mem.eql(u8, name, "JSONB_STRIP_NULLS")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        var doc = try functions.parseValueAsJson(allocator, args[0]);
        defer doc.deinit(allocator);
        stripJsonNulls(allocator, &doc);
        return .{ .json = try json_mod.stringify(allocator, &doc, false) };
    }

    if (std.mem.eql(u8, name, "JSONB_SET") or std.mem.eql(u8, name, "JSONB_SET_LAX") or std.mem.eql(u8, name, "JSONB_INSERT")) {
        const is_lax = std.mem.eql(u8, name, "JSONB_SET_LAX");
        const is_ins = std.mem.eql(u8, name, "JSONB_INSERT");
        const max_args: usize = if (is_lax) 5 else 4;
        if (args.len < 3 or args.len > max_args) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        if (is_lax and args.len >= 5 and args[4].isNull()) return error.InvalidArguments;
        if (!is_lax and args[2].isNull()) return .null_val;

        var doc = try functions.parseValueAsJson(allocator, args[0]);
        defer doc.deinit(allocator);
        const pstr = try args[1].toStringAlloc(allocator);
        defer allocator.free(pstr);
        const parts = try json_mod.parsePGPath(allocator, pstr);
        defer {
            for (parts) |p| allocator.free(p);
            allocator.free(parts);
        }
        var flag = if (is_ins) false else true; // insert_after default false; create_if_missing default true
        if (args.len >= 4) {
            if (args[3].isNull()) return .null_val;
            flag = args[3].isTruthy();
        }
        var null_action: []const u8 = "use_json_null";
        var na_owned: ?[]u8 = null;
        defer if (na_owned) |no| allocator.free(no);
        if (is_lax and args.len == 5) {
            na_owned = try args[4].toStringAlloc(allocator);
            null_action = na_owned.?;
            if (!std.ascii.eqlIgnoreCase(null_action, "use_json_null") and
                !std.ascii.eqlIgnoreCase(null_action, "raise_exception") and
                !std.ascii.eqlIgnoreCase(null_action, "return_target") and
                !std.ascii.eqlIgnoreCase(null_action, "delete_key"))
            {
                return error.InvalidArguments;
            }
        }
        if (parts.len > 0 and doc != .object and doc != .array) return error.InvalidArguments;

        if (is_lax and args[2].isNull()) {
            if (std.ascii.eqlIgnoreCase(null_action, "raise_exception")) return error.NullValue;
            if (std.ascii.eqlIgnoreCase(null_action, "return_target")) {
                return .{ .json = try json_mod.stringify(allocator, &doc, false) };
            }
            if (std.ascii.eqlIgnoreCase(null_action, "delete_key")) {
                try pgJsonbDelete(allocator, &doc, parts);
                return .{ .json = try json_mod.stringify(allocator, &doc, false) };
            }
            // use_json_null
            var jnull: json_mod.JsonValue = .null_val;
            try pgJsonbSet(allocator, &doc, parts, &jnull, flag, false);
            return .{ .json = try json_mod.stringify(allocator, &doc, false) };
        }

        var nv = try functions.parseValueAsJson(allocator, args[2]);
        defer nv.deinit(allocator);
        try pgJsonbSet(allocator, &doc, parts, &nv, flag, is_ins);
        return .{ .json = try json_mod.stringify(allocator, &doc, false) };
    }

    // =========================================================================
    // PostgreSQL Temporal Functions (MAKE_DATE, MAKE_TIME, MAKE_TIMESTAMP, DATE_PART, DATE_TRUNC, TO_TIMESTAMP, TO_DATE, TO_CHAR)
    // =========================================================================
    if (session.dialect == .postgres and std.mem.eql(u8, name, "TO_TIMESTAMP")) {
        if (args.len < 1 or args.len > 2) return error.InvalidArguments;
        for (args) |a| if (a.isNull()) return .null_val;
        if (args.len == 1) {
            const ep = try args[0].toFloat64();
            const total_us: i64 = @intFromFloat(@round(ep * 1_000_000.0));
            const sec = @divFloor(total_us, 1_000_000);
            const us: u64 = @intCast(@mod(total_us, 1_000_000));
            if (us == 0) return .{ .text = try formatCivilFromUnix(allocator, sec, "", true) };
            var fb: [6]u8 = undefined;
            _ = std.fmt.bufPrint(&fb, "{d:0>6}", .{us}) catch unreachable;
            var flen: usize = 6;
            while (flen > 0 and fb[flen - 1] == '0') : (flen -= 1) {}
            return .{ .text = try formatCivilFromUnix(allocator, sec, fb[0..flen], true) };
        }
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const fmt = try args[1].toStringAlloc(allocator);
        defer allocator.free(fmt);
        const p = parsePgFormattedDate(s, fmt) orelse return error.InvalidDate;
        const sec = civilToUnix(p.y, p.m, p.d, p.h, p.min, p.sec);
        return .{ .text = try formatCivilFromUnix(allocator, sec, p.frac, true) };
    }

    if (session.dialect == .postgres and std.mem.eql(u8, name, "TO_DATE")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const fmt = try args[1].toStringAlloc(allocator);
        defer allocator.free(fmt);
        const p = parsePgFormattedDate(s, fmt) orelse return error.InvalidDate;
        return .{ .text = try std.fmt.allocPrint(allocator, "{d:0>4}-{d:0>2}-{d:0>2}", .{ @as(u32, @intCast(p.y)), @as(u32, @intCast(p.m)), @as(u32, @intCast(p.d)) }) };
    }

    if (session.dialect == .postgres and std.mem.eql(u8, name, "TO_CHAR")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const fmt = try args[1].toStringAlloc(allocator);
        defer allocator.free(fmt);
        const p = parseTimestampFull(s) orelse return error.InvalidDate;
        return .{ .text = try formatPgToChar(allocator, p, fmt) };
    }

    if (session.dialect == .postgres and std.mem.eql(u8, name, "DATE_TRUNC")) {
        if (args.len < 2 or args.len > 3) return error.InvalidArguments;
        for (args) |a| if (a.isNull()) return .null_val;
        const unit = try args[0].toStringAlloc(allocator);
        defer allocator.free(unit);
        const s = try args[1].toStringAlloc(allocator);
        defer allocator.free(s);
        var p = parseTimestampFull(s) orelse return error.InvalidDate;
        var tz_off: i64 = 0;
        if (args.len == 3) {
            const tz = try args[2].toStringAlloc(allocator);
            defer allocator.free(tz);
            tz_off = resolveNamedTzOffset(tz, p.m) orelse return error.InvalidArguments;
            const local_ep = civilToUnix(p.y, p.m, p.d, p.h, p.min, p.sec) + tz_off;
            const ld = daysToCivil(@divFloor(local_ep, 86400));
            const rem = @mod(local_ep, 86400);
            p.y = ld.y;
            p.m = ld.m;
            p.d = ld.d;
            p.h = @intCast(@divTrunc(rem, 3600));
            p.min = @intCast(@divTrunc(@mod(rem, 3600), 60));
            p.sec = @intCast(@mod(rem, 60));
        }
        if (std.ascii.eqlIgnoreCase(unit, "century")) {
            p.y = @divFloor(p.y - 1, 100) * 100 + 1;
            p.m = 1;
            p.d = 1;
            p.h = 0;
            p.min = 0;
            p.sec = 0;
        } else if (std.ascii.eqlIgnoreCase(unit, "decade")) {
            p.y = @divFloor(p.y, 10) * 10;
            p.m = 1;
            p.d = 1;
            p.h = 0;
            p.min = 0;
            p.sec = 0;
        } else if (std.ascii.eqlIgnoreCase(unit, "year")) {
            p.m = 1;
            p.d = 1;
            p.h = 0;
            p.min = 0;
            p.sec = 0;
        } else if (std.ascii.eqlIgnoreCase(unit, "quarter")) {
            p.m = @divTrunc(p.m - 1, 3) * 3 + 1;
            p.d = 1;
            p.h = 0;
            p.min = 0;
            p.sec = 0;
        } else if (std.ascii.eqlIgnoreCase(unit, "month")) {
            p.d = 1;
            p.h = 0;
            p.min = 0;
            p.sec = 0;
        } else if (std.ascii.eqlIgnoreCase(unit, "week")) {
            const dow = isoDayOfWeek(p.y, p.m, p.d);
            const mon = daysToCivil(civilToDays(p.y, p.m, p.d) - (dow - 1));
            p.y = mon.y;
            p.m = mon.m;
            p.d = mon.d;
            p.h = 0;
            p.min = 0;
            p.sec = 0;
        } else if (std.ascii.eqlIgnoreCase(unit, "day")) {
            p.h = 0;
            p.min = 0;
            p.sec = 0;
        } else if (std.ascii.eqlIgnoreCase(unit, "hour")) {
            p.min = 0;
            p.sec = 0;
        } else if (std.ascii.eqlIgnoreCase(unit, "minute")) {
            p.sec = 0;
        } else if (std.ascii.eqlIgnoreCase(unit, "second") or std.ascii.eqlIgnoreCase(unit, "milliseconds") or std.ascii.eqlIgnoreCase(unit, "microseconds")) {
            // keep
        } else {
            return error.InvalidArguments;
        }
        const final_ep = civilToUnix(p.y, p.m, p.d, p.h, p.min, p.sec) - tz_off;
        return .{ .text = try formatCivilFromUnix(allocator, final_ep, "", p.has_tz or args.len == 3) };
    }

    // =========================================================================
    // PostgreSQL Enhanced Regex Functions
    // =========================================================================
    if (session.dialect == .postgres and (std.mem.eql(u8, name, "REGEXP_COUNT") or std.mem.eql(u8, name, "REGEXP_SUBSTR") or std.mem.eql(u8, name, "REGEXP_INSTR") or std.mem.eql(u8, name, "REGEXP_REPLACE") or std.mem.eql(u8, name, "REGEXP_LIKE"))) {
        return try evalPgRegexFunc(allocator, name, args);
    }

    if (std.mem.eql(u8, name, "MAKE_DATE")) {
        if (args.len != 3) return error.InvalidArguments;
        for (args) |a| if (a.isNull()) return .null_val;
        const y: i32 = @intCast(try args[0].toInt64());
        const m: i32 = @intCast(try args[1].toInt64());
        const d: i32 = @intCast(try args[2].toInt64());
        if (!isValidDate(y, m, d)) return error.InvalidDate;
        return .{ .text = try std.fmt.allocPrint(allocator, "{d:0>4}-{d:0>2}-{d:0>2}", .{ @as(u32, @intCast(y)), @as(u32, @intCast(m)), @as(u32, @intCast(d)) }) };
    }

    if (std.mem.eql(u8, name, "MAKE_TIME")) {
        if (args.len != 3) return error.InvalidArguments;
        for (args) |a| if (a.isNull()) return .null_val;
        const h = try args[0].toInt64();
        const m = try args[1].toInt64();
        const s = try args[2].toFloat64();
        if (h < 0 or h > 24 or m < 0 or m > 59 or s < 0.0 or s >= 60.0 or (h == 24 and (m > 0 or s > 0))) return error.InvalidDate;
        return .{ .text = try formatTimeWithFrac(allocator, @intCast(h), @intCast(m), s) };
    }

    if (std.mem.eql(u8, name, "MAKE_TIMESTAMP")) {
        if (args.len != 6) return error.InvalidArguments;
        for (args) |a| if (a.isNull()) return .null_val;
        const y: i32 = @intCast(try args[0].toInt64());
        const mo: i32 = @intCast(try args[1].toInt64());
        const d: i32 = @intCast(try args[2].toInt64());
        const h = try args[3].toInt64();
        const mi = try args[4].toInt64();
        const s = try args[5].toFloat64();
        if (!isValidDate(y, mo, d) or h < 0 or h > 23 or mi < 0 or mi > 59 or s < 0.0 or s >= 60.0) return error.InvalidDate;
        const ts = try formatTimeWithFrac(allocator, @intCast(h), @intCast(mi), s);
        defer allocator.free(ts);
        return .{ .text = try std.fmt.allocPrint(allocator, "{d:0>4}-{d:0>2}-{d:0>2} {s}", .{ @as(u32, @intCast(y)), @as(u32, @intCast(mo)), @as(u32, @intCast(d)), ts }) };
    }

    if (std.mem.eql(u8, name, "DATE_PART")) {
        if (args.len != 2) return error.InvalidArguments;
        if (args[0].isNull() or args[1].isNull()) return .null_val;
        const field = try args[0].toStringAlloc(allocator);
        defer allocator.free(field);
        const s = try args[1].toStringAlloc(allocator);
        defer allocator.free(s);
        const p = parseTimestampFull(s) orelse return error.InvalidDate;
        if (std.ascii.eqlIgnoreCase(field, "year")) return .{ .real = @floatFromInt(p.y) };
        if (std.ascii.eqlIgnoreCase(field, "month")) return .{ .real = @floatFromInt(p.m) };
        if (std.ascii.eqlIgnoreCase(field, "day")) return .{ .real = @floatFromInt(p.d) };
        if (std.ascii.eqlIgnoreCase(field, "hour")) return .{ .real = @floatFromInt(p.h) };
        if (std.ascii.eqlIgnoreCase(field, "minute")) return .{ .real = @floatFromInt(p.min) };
        if (std.ascii.eqlIgnoreCase(field, "second")) return .{ .real = @as(f64, @floatFromInt(p.sec)) + @as(f64, @floatFromInt(p.frac_us)) / 1_000_000.0 };
        if (std.ascii.eqlIgnoreCase(field, "microseconds")) return .{ .real = @floatFromInt(@as(i64, p.sec) * 1_000_000 + p.frac_us) };
        if (std.ascii.eqlIgnoreCase(field, "milliseconds")) return .{ .real = @as(f64, @floatFromInt(p.sec)) * 1000.0 + @as(f64, @floatFromInt(p.frac_us)) / 1000.0 };
        if (std.ascii.eqlIgnoreCase(field, "quarter")) return .{ .real = @floatFromInt(@divTrunc(p.m - 1, 3) + 1) };
        if (std.ascii.eqlIgnoreCase(field, "doy")) return .{ .real = @floatFromInt(dayOfYear(p.y, p.m, p.d)) };
        if (std.ascii.eqlIgnoreCase(field, "dow")) return .{ .real = @floatFromInt(dayOfWeekSun0(p.y, p.m, p.d)) };
        if (std.ascii.eqlIgnoreCase(field, "isodow")) return .{ .real = @floatFromInt(isoDayOfWeek(p.y, p.m, p.d)) };
        if (std.ascii.eqlIgnoreCase(field, "week")) return .{ .real = @floatFromInt(isoWeekYear(p.y, p.m, p.d).week) };
        if (std.ascii.eqlIgnoreCase(field, "isoyear")) return .{ .real = @floatFromInt(isoWeekYear(p.y, p.m, p.d).year) };
        if (std.ascii.eqlIgnoreCase(field, "epoch")) return .{ .real = @as(f64, @floatFromInt(civilToUnix(p.y, p.m, p.d, p.h, p.min, p.sec))) + @as(f64, @floatFromInt(p.frac_us)) / 1_000_000.0 };
        return error.InvalidArguments;
    }

    return null;
}

// ============================================================================
// Helpers
// ============================================================================

fn parseTzOffset(s: []const u8) ?i64 {
    if (std.ascii.eqlIgnoreCase(s, "UTC") or std.ascii.eqlIgnoreCase(s, "GMT") or std.mem.eql(u8, s, "Z")) return 0;
    if (s.len < 6 or (s[0] != '+' and s[0] != '-') or s[3] != ':') return null;
    const sign: i64 = if (s[0] == '-') -1 else 1;
    const hh = std.fmt.parseInt(i64, s[1..3], 10) catch return null;
    const mm = std.fmt.parseInt(i64, s[4..6], 10) catch return null;
    if (mm < 0 or mm > 59) return null;
    const total = sign * (hh * 3600 + mm * 60);
    // MySQL valid offset range: -13:59 to +14:00 (strictly > -14:00 and <= +14:00)
    if (total <= -14 * 3600 or total > 14 * 3600) return null;
    return total;
}

pub const ParsedTs = struct {
    y: i32,
    m: i32,
    d: i32,
    h: i32 = 0,
    min: i32 = 0,
    sec: i32 = 0,
    frac: []const u8 = "",
    frac_us: i64 = 0,
    has_tz: bool = false,
};

pub fn isLeapYear(y: i32) bool {
    return (@mod(y, 4) == 0 and @mod(y, 100) != 0) or (@mod(y, 400) == 0);
}

pub fn daysInMonth(y: i32, m: i32) i32 {
    return switch (m) {
        1, 3, 5, 7, 8, 10, 12 => 31,
        4, 6, 9, 11 => 30,
        2 => if (isLeapYear(y)) 29 else 28,
        else => 0,
    };
}

pub fn isValidDate(y: i32, m: i32, d: i32) bool {
    if (m < 1 or m > 12) return false;
    const dim = daysInMonth(y, m);
    return d >= 1 and d <= dim;
}

pub fn parseTimestampFull(raw: []const u8) ?ParsedTs {
    const s = std.mem.trim(u8, raw, " \t\r\n");
    if (s.len < 10 or s[4] != '-' or s[7] != '-') return null;
    const y = std.fmt.parseInt(i32, s[0..4], 10) catch return null;
    const m = std.fmt.parseInt(i32, s[5..7], 10) catch return null;
    const d = std.fmt.parseInt(i32, s[8..10], 10) catch return null;
    if (!isValidDate(y, m, d)) return null;
    var out = ParsedTs{ .y = y, .m = m, .d = d };
    if (s.len >= 19 and (s[10] == ' ' or s[10] == 'T')) {
        if (s[13] != ':' or s[16] != ':') return null;
        out.h = std.fmt.parseInt(i32, s[11..13], 10) catch return null;
        out.min = std.fmt.parseInt(i32, s[14..16], 10) catch return null;
        out.sec = std.fmt.parseInt(i32, s[17..19], 10) catch return null;
        if (out.h < 0 or out.h > 23 or out.min < 0 or out.min > 59 or out.sec < 0 or out.sec > 59) return null;
        var pos: usize = 19;
        if (pos < s.len and s[pos] == '.') {
            pos += 1;
            const fs = pos;
            while (pos < s.len and std.ascii.isDigit(s[pos])) : (pos += 1) {}
            out.frac = s[fs..pos];
            // Convert fractional digits to microseconds
            var us: i64 = 0;
            var scale: i64 = 100_000;
            for (out.frac) |ch| {
                if (scale == 0) break;
                us += @as(i64, ch - '0') * scale;
                scale = @divTrunc(scale, 10);
            }
            out.frac_us = us;
        }
        if (pos < s.len and (s[pos] == '+' or s[pos] == '-' or s[pos] == 'Z')) {
            out.has_tz = true;
        }
    }
    return out;
}

pub fn civilToDays(y_in: i32, m_in: i32, d_in: i32) i64 {
    const y: i64 = @as(i64, y_in) - @as(i64, if (m_in <= 2) 1 else 0);
    const era = @divFloor(y, 400);
    const yoe: i64 = y - era * 400;
    const m: i64 = m_in;
    const doy: i64 = @divTrunc(153 * (m + (if (m > 2) @as(i64, -3) else 9)) + 2, 5) + d_in - 1;
    const doe: i64 = yoe * 365 + @divTrunc(yoe, 4) - @divTrunc(yoe, 100) + doy;
    return era * 146097 + doe - 719468;
}

pub fn civilToUnix(y: i32, m: i32, d: i32, h: i32, min: i32, sec: i32) i64 {
    return civilToDays(y, m, d) * 86400 + @as(i64, h) * 3600 + @as(i64, min) * 60 + sec;
}

pub fn daysToCivil(z_in: i64) struct { y: i32, m: i32, d: i32 } {
    const z = z_in + 719468;
    const era = @divFloor(z, 146097);
    const doe = z - era * 146097;
    const yoe = @divFloor(doe - @divFloor(doe, 1460) + @divFloor(doe, 36524) - @divFloor(doe, 146096), 365);
    const y = yoe + era * 400;
    const doy = doe - (365 * yoe + @divFloor(yoe, 4) - @divFloor(yoe, 100));
    const mp = @divFloor(5 * doy + 2, 153);
    const d = doy - @divFloor(153 * mp + 2, 5) + 1;
    const m = mp + @as(i64, if (mp < 10) 3 else -9);
    return .{
        .y = @intCast(y + @as(i64, if (m <= 2) 1 else 0)),
        .m = @intCast(m),
        .d = @intCast(d),
    };
}

pub fn formatCivilFromUnix(allocator: std.mem.Allocator, unix_sec: i64, frac: []const u8, with_utc_tz: bool) ![]u8 {
    const days = @divFloor(unix_sec, 86400);
    const rem = @mod(unix_sec, 86400);
    const h: u32 = @intCast(@divTrunc(rem, 3600));
    const mi: u32 = @intCast(@divTrunc(@mod(rem, 3600), 60));
    const s: u32 = @intCast(@mod(rem, 60));
    const c = daysToCivil(days);
    const suffix = if (with_utc_tz) "+00" else "";
    if (frac.len > 0) {
        return std.fmt.allocPrint(allocator, "{d:0>4}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}:{d:0>2}.{s}{s}", .{
            @as(u32, @intCast(c.y)), @as(u32, @intCast(c.m)), @as(u32, @intCast(c.d)), h, mi, s, frac, suffix,
        });
    }
    return std.fmt.allocPrint(allocator, "{d:0>4}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}:{d:0>2}{s}", .{
        @as(u32, @intCast(c.y)), @as(u32, @intCast(c.m)), @as(u32, @intCast(c.d)), h, mi, s, suffix,
    });
}

fn formatTimeWithFrac(allocator: std.mem.Allocator, h: u32, mi: u32, sec_f: f64) ![]u8 {
    const whole: u32 = @intFromFloat(@floor(sec_f));
    const us: u32 = @intFromFloat(@round((sec_f - @floor(sec_f)) * 1_000_000.0));
    if (us == 0) {
        return std.fmt.allocPrint(allocator, "{d:0>2}:{d:0>2}:{d:0>2}", .{ h, mi, whole });
    }
    var fb: [6]u8 = undefined;
    _ = std.fmt.bufPrint(&fb, "{d:0>6}", .{us}) catch unreachable;
    var flen: usize = 6;
    while (flen > 0 and fb[flen - 1] == '0') : (flen -= 1) {}
    return std.fmt.allocPrint(allocator, "{d:0>2}:{d:0>2}:{d:0>2}.{s}", .{ h, mi, whole, fb[0..flen] });
}

pub fn dayOfYear(y: i32, m: i32, d: i32) i32 {
    return @intCast(civilToDays(y, m, d) - civilToDays(y, 1, 1) + 1);
}

pub fn dayOfWeekSun0(y: i32, m: i32, d: i32) i32 {
    // 1970-01-01 was Thursday (4)
    return @intCast(@mod(civilToDays(y, m, d) + 4, 7));
}

pub fn isoDayOfWeek(y: i32, m: i32, d: i32) i32 {
    const s = dayOfWeekSun0(y, m, d);
    return if (s == 0) 7 else s;
}

pub fn isoWeekYear(y: i32, m: i32, d: i32) struct { year: i32, week: i32 } {
    const dow = isoDayOfWeek(y, m, d);
    const thu_days = civilToDays(y, m, d) + (4 - dow);
    const thu = daysToCivil(thu_days);
    const jan1 = civilToDays(thu.y, 1, 1);
    const week: i32 = @intCast(@divFloor(thu_days - jan1, 7) + 1);
    return .{ .year = thu.y, .week = week };
}

fn pgFormat(allocator: std.mem.Allocator, fmt: []const u8, args: []const Value) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    var next_arg: usize = 0;
    while (i < fmt.len) {
        if (fmt[i] != '%') {
            try out.append(allocator, fmt[i]);
            i += 1;
            continue;
        }
        i += 1;
        if (i >= fmt.len) return error.InvalidArguments;
        if (fmt[i] == '%') {
            try out.append(allocator, '%');
            i += 1;
            continue;
        }
        // Optional position `n$`
        var pos_idx: ?usize = null;
        const start_d = i;
        while (i < fmt.len and std.ascii.isDigit(fmt[i])) : (i += 1) {}
        if (i > start_d and i < fmt.len and fmt[i] == '$') {
            const p = std.fmt.parseInt(usize, fmt[start_d..i], 10) catch return error.InvalidArguments;
            if (p == 0) return error.InvalidArguments;
            pos_idx = p - 1;
            i += 1;
        } else {
            i = start_d;
        }
        // Optional flags (`-`)
        var left_align = false;
        if (i < fmt.len and fmt[i] == '-') {
            left_align = true;
            i += 1;
        }
        // Optional width (`digits` or `*` or `*n$`)
        var width: i64 = 0;
        if (i < fmt.len and fmt[i] == '*') {
            i += 1;
            const wd_start = i;
            while (i < fmt.len and std.ascii.isDigit(fmt[i])) : (i += 1) {}
            var w_arg_idx: usize = undefined;
            if (i > wd_start and i < fmt.len and fmt[i] == '$') {
                const wp = std.fmt.parseInt(usize, fmt[wd_start..i], 10) catch return error.InvalidArguments;
                if (wp == 0) return error.InvalidArguments;
                w_arg_idx = wp - 1;
                i += 1;
            } else {
                i = wd_start;
                w_arg_idx = next_arg;
                next_arg += 1;
            }
            if (w_arg_idx >= args.len) return error.InvalidArguments;
            if (!args[w_arg_idx].isNull()) {
                width = try args[w_arg_idx].toInt64();
            }
        } else {
            const w_start = i;
            while (i < fmt.len and std.ascii.isDigit(fmt[i])) : (i += 1) {}
            if (i > w_start) {
                width = std.fmt.parseInt(i64, fmt[w_start..i], 10) catch return error.InvalidArguments;
            }
        }
        if (width < 0) {
            left_align = true;
            width = -width;
        }
        if (i >= fmt.len) return error.InvalidArguments;
        const spec = fmt[i];
        i += 1;
        if (spec != 's' and spec != 'I' and spec != 'L') return error.InvalidArguments;

        const aidx = if (pos_idx) |pi| blk: {
            next_arg = pi + 1;
            break :blk pi;
        } else blk: {
            const cur = next_arg;
            next_arg += 1;
            break :blk cur;
        };
        if (aidx >= args.len) return error.InvalidArguments;
        const val = args[aidx];

        const piece: []u8 = switch (spec) {
            's' => if (val.isNull()) try allocator.dupe(u8, "") else try val.toStringAlloc(allocator),
            'I' => blk: {
                if (val.isNull()) return error.NullValue;
                const s = try val.toStringAlloc(allocator);
                defer allocator.free(s);
                break :blk try pgQuoteIdent(allocator, s);
            },
            'L' => blk: {
                if (val.isNull()) break :blk try allocator.dupe(u8, "NULL");
                const s = try val.toStringAlloc(allocator);
                defer allocator.free(s);
                var b: std.ArrayList(u8) = .empty;
                errdefer b.deinit(allocator);
                try b.append(allocator, '\'');
                for (s) |c| {
                    if (c == '\'') try b.appendSlice(allocator, "''") else try b.append(allocator, c);
                }
                try b.append(allocator, '\'');
                break :blk try b.toOwnedSlice(allocator);
            },
            else => unreachable,
        };
        defer allocator.free(piece);

        const rlen = unicode.runeCount(piece);
        const w: usize = @intCast(@max(0, width));
        if (w > rlen) {
            const pad = w - rlen;
            if (left_align) {
                try out.appendSlice(allocator, piece);
                try out.appendNTimes(allocator, ' ', pad);
            } else {
                try out.appendNTimes(allocator, ' ', pad);
                try out.appendSlice(allocator, piece);
            }
        } else {
            try out.appendSlice(allocator, piece);
        }
    }
    return out.toOwnedSlice(allocator);
}

pub fn pgQuoteIdent(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
    var needs_quote = (s.len == 0);
    if (!needs_quote) {
        if (!(s[0] >= 'a' and s[0] <= 'z') and s[0] != '_') needs_quote = true;
        for (s) |c| {
            if (!((c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '_')) {
                needs_quote = true;
                break;
            }
        }
    }
    if (!needs_quote and isPgReservedOrTypeKw(s)) needs_quote = true;
    if (!needs_quote) return allocator.dupe(u8, s);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.append(allocator, '"');
    for (s) |c| {
        if (c == '"') try out.appendSlice(allocator, "\"\"") else try out.append(allocator, c);
    }
    try out.append(allocator, '"');
    return out.toOwnedSlice(allocator);
}

fn isPgReservedOrTypeKw(s: []const u8) bool {
    const kws = [_][]const u8{
        "all", "analyse", "analyze", "and", "any", "array", "as", "asc", "asymmetric", "both",
        "boolean", "case", "cast", "check", "collate", "column", "constraint", "create", "current_catalog",
        "current_date", "current_role", "current_time", "current_timestamp", "current_user", "default",
        "deferrable", "desc", "distinct", "do", "else", "end", "except", "false", "fetch", "for",
        "foreign", "from", "grant", "group", "having", "in", "initially", "int", "integer", "intersect",
        "into", "lateral", "leading", "limit", "localtime", "localtimestamp", "not", "null", "offset",
        "on", "only", "or", "order", "placing", "primary", "references", "returning", "select",
        "session_user", "some", "symmetric", "table", "then", "to", "trailing", "true", "union",
        "unique", "user", "using", "variadic", "when", "where", "window", "with",
    };
    for (kws) |k| if (std.mem.eql(u8, s, k)) return true;
    return false;
}

fn decodeUnistr(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < s.len) {
        if (s[i] != '\\') {
            try out.append(allocator, s[i]);
            i += 1;
            continue;
        }
        i += 1;
        if (i >= s.len) return error.InvalidArguments;
        if (s[i] == '\\') {
            try out.append(allocator, '\\');
            i += 1;
            continue;
        }
        var cp: u32 = 0;
        if (s[i] == '+') {
            i += 1;
            if (i + 6 > s.len) return error.InvalidArguments;
            cp = std.fmt.parseInt(u32, s[i .. i + 6], 16) catch return error.InvalidArguments;
            i += 6;
        } else if (s[i] == 'u') {
            i += 1;
            if (i + 4 > s.len) return error.InvalidArguments;
            cp = std.fmt.parseInt(u32, s[i .. i + 4], 16) catch return error.InvalidArguments;
            i += 4;
        } else if (s[i] == 'U') {
            i += 1;
            if (i + 8 > s.len) return error.InvalidArguments;
            cp = std.fmt.parseInt(u32, s[i .. i + 8], 16) catch return error.InvalidArguments;
            i += 8;
        } else {
            if (i + 4 > s.len) return error.InvalidArguments;
            cp = std.fmt.parseInt(u32, s[i .. i + 4], 16) catch return error.InvalidArguments;
            i += 4;
        }
        if (cp == 0 or cp > 0x10FFFF) return error.InvalidArguments;
        // Handle UTF-16 surrogate pair
        if (cp >= 0xD800 and cp <= 0xDBFF) {
            if (i + 2 >= s.len or s[i] != '\\') return error.InvalidArguments;
            i += 1;
            var low: u32 = 0;
            if (s[i] == 'u') {
                i += 1;
                if (i + 4 > s.len) return error.InvalidArguments;
                low = std.fmt.parseInt(u32, s[i .. i + 4], 16) catch return error.InvalidArguments;
                i += 4;
            } else {
                if (i + 4 > s.len) return error.InvalidArguments;
                low = std.fmt.parseInt(u32, s[i .. i + 4], 16) catch return error.InvalidArguments;
                i += 4;
            }
            if (low < 0xDC00 or low > 0xDFFF) return error.InvalidArguments;
            cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
        } else if (cp >= 0xDC00 and cp <= 0xDFFF) {
            return error.InvalidArguments;
        }
        var ubuf: [4]u8 = undefined;
        const n = std.unicode.utf8Encode(@intCast(cp), &ubuf) catch return error.InvalidArguments;
        try out.appendSlice(allocator, ubuf[0..n]);
    }
    return out.toOwnedSlice(allocator);
}

fn stepPgJson(cur: *const json_mod.JsonValue, part: []const u8) ?*const json_mod.JsonValue {
    switch (cur.*) {
        .object => return cur.objectGet(part),
        .array => |*arr| {
            const idx = std.fmt.parseInt(i64, part, 10) catch return null;
            const n: i64 = @intCast(arr.items.len);
            const r = if (idx >= 0) idx else n + idx;
            if (r < 0 or r >= n) return null;
            return &arr.items[@intCast(r)];
        },
        else => return null,
    }
}

fn stripJsonNulls(allocator: std.mem.Allocator, cur: *json_mod.JsonValue) void {
    switch (cur.*) {
        .object => |*obj| {
            var i: usize = 0;
            while (i < obj.items.len) {
                if (obj.items[i].value == .null_val) {
                    allocator.free(obj.items[i].key);
                    obj.items[i].value.deinit(allocator);
                    _ = obj.orderedRemove(i);
                } else {
                    stripJsonNulls(allocator, &obj.items[i].value);
                    i += 1;
                }
            }
        },
        .array => |*arr| {
            for (arr.items) |*item| stripJsonNulls(allocator, item);
        },
        else => {},
    }
}

fn pgJsonbDelete(allocator: std.mem.Allocator, cur: *json_mod.JsonValue, parts: []const []u8) !void {
    if (parts.len == 0) return;
    if (parts.len == 1) {
        switch (cur.*) {
            .object => |*obj| {
                for (obj.items, 0..) |*e, i| {
                    if (std.mem.eql(u8, e.key, parts[0])) {
                        allocator.free(e.key);
                        e.value.deinit(allocator);
                        _ = obj.orderedRemove(i);
                        return;
                    }
                }
            },
            .array => |*arr| {
                const idx = std.fmt.parseInt(i64, parts[0], 10) catch return error.InvalidArguments;
                const n: i64 = @intCast(arr.items.len);
                const r = if (idx >= 0) idx else n + idx;
                if (r >= 0 and r < n) {
                    var rem = arr.orderedRemove(@intCast(r));
                    rem.deinit(allocator);
                }
            },
            else => return error.InvalidArguments,
        }
        return;
    }
    switch (cur.*) {
        .object => {
            if (cur.objectGetMut(parts[0])) |child| try pgJsonbDelete(allocator, child, parts[1..]);
        },
        .array => |*arr| {
            const idx = std.fmt.parseInt(i64, parts[0], 10) catch return error.InvalidArguments;
            const n: i64 = @intCast(arr.items.len);
            const r = if (idx >= 0) idx else n + idx;
            if (r >= 0 and r < n) try pgJsonbDelete(allocator, &arr.items[@intCast(r)], parts[1..]);
        },
        else => {},
    }
}

fn pgJsonbSet(allocator: std.mem.Allocator, cur: *json_mod.JsonValue, parts: []const []u8, new_val: *const json_mod.JsonValue, flag: bool, is_insert: bool) !void {
    if (parts.len == 0) {
        if (is_insert) return error.InvalidArguments;
        const c = try new_val.clone(allocator);
        cur.deinit(allocator);
        cur.* = c;
        return;
    }
    if (parts.len == 1) {
        switch (cur.*) {
            .object => {
                if (cur.objectGetMut(parts[0])) |existing| {
                    if (is_insert) return error.InvalidArguments;
                    const c = try new_val.clone(allocator);
                    existing.deinit(allocator);
                    existing.* = c;
                } else {
                    if (is_insert or flag) {
                        try cur.objectPut(allocator, parts[0], try new_val.clone(allocator));
                    }
                }
            },
            .array => |*arr| {
                const idx = std.fmt.parseInt(i64, parts[0], 10) catch return error.InvalidArguments;
                const n: i64 = @intCast(arr.items.len);
                if (is_insert) {
                    // flag = insert_after
                    var pos: i64 = if (idx >= 0) idx else n + idx;
                    if (flag) pos += 1;
                    const upos: usize = if (pos <= 0) 0 else @min(@as(usize, @intCast(pos)), arr.items.len);
                    try arr.insert(allocator, upos, try new_val.clone(allocator));
                } else {
                    const r = if (idx >= 0) idx else n + idx;
                    if (r >= 0 and r < n) {
                        const c = try new_val.clone(allocator);
                        arr.items[@intCast(r)].deinit(allocator);
                        arr.items[@intCast(r)] = c;
                    } else if (flag) {
                        if (r < 0) {
                            try arr.insert(allocator, 0, try new_val.clone(allocator));
                        } else {
                            try arr.append(allocator, try new_val.clone(allocator));
                        }
                    }
                }
            },
            else => return error.InvalidArguments,
        }
        return;
    }
    switch (cur.*) {
        .object => {
            if (cur.objectGetMut(parts[0])) |child| {
                try pgJsonbSet(allocator, child, parts[1..], new_val, flag, is_insert);
            }
        },
        .array => |*arr| {
            const idx = std.fmt.parseInt(i64, parts[0], 10) catch return error.InvalidArguments;
            const n: i64 = @intCast(arr.items.len);
            const r = if (idx >= 0) idx else n + idx;
            if (r >= 0 and r < n) {
                try pgJsonbSet(allocator, &arr.items[@intCast(r)], parts[1..], new_val, flag, is_insert);
            }
        },
        else => {},
    }
}

fn resolveNamedTzOffset(tz: []const u8, month: i32) ?i64 {
    if (parseTzOffset(tz)) |off| return off;
    if (std.ascii.eqlIgnoreCase(tz, "America/New_York")) return if (month >= 4 and month <= 10) -4 * 3600 else -5 * 3600;
    if (std.ascii.eqlIgnoreCase(tz, "America/Chicago")) return if (month >= 4 and month <= 10) -5 * 3600 else -6 * 3600;
    if (std.ascii.eqlIgnoreCase(tz, "America/Los_Angeles")) return if (month >= 4 and month <= 10) -7 * 3600 else -8 * 3600;
    if (std.ascii.eqlIgnoreCase(tz, "Europe/London")) return 0;
    if (std.ascii.eqlIgnoreCase(tz, "Europe/Berlin") or std.ascii.eqlIgnoreCase(tz, "Europe/Paris")) return 3600;
    if (std.ascii.eqlIgnoreCase(tz, "Asia/Tokyo")) return 9 * 3600;
    return null;
}

const month_names = [_][]const u8{
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
};
const day_names = [_][]const u8{
    "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday",
};

fn parseMonthAbbr(s: []const u8) ?i32 {
    if (s.len < 3) return null;
    for (month_names, 1..) |mn, idx| {
        if (std.ascii.eqlIgnoreCase(s[0..3], mn[0..3])) return @intCast(idx);
    }
    return null;
}

fn parsePgFormattedDate(s: []const u8, fmt: []const u8) ?ParsedTs {
    var out = ParsedTs{ .y = 1970, .m = 1, .d = 1 };
    var si: usize = 0;
    var fi: usize = 0;
    while (fi < fmt.len) {
        if (fi + 4 <= fmt.len and std.ascii.eqlIgnoreCase(fmt[fi .. fi + 4], "YYYY")) {
            if (si + 4 > s.len) return null;
            out.y = std.fmt.parseInt(i32, s[si .. si + 4], 10) catch return null;
            si += 4;
            fi += 4;
        } else if (fi + 4 <= fmt.len and std.ascii.eqlIgnoreCase(fmt[fi .. fi + 4], "HH24")) {
            if (si + 2 > s.len) return null;
            out.h = std.fmt.parseInt(i32, s[si .. si + 2], 10) catch return null;
            si += 2;
            fi += 4;
        } else if (fi + 3 <= fmt.len and std.ascii.eqlIgnoreCase(fmt[fi .. fi + 3], "Mon")) {
            if (si + 3 > s.len) return null;
            out.m = parseMonthAbbr(s[si .. si + 3]) orelse return null;
            si += 3;
            fi += 3;
        } else if (fi + 2 <= fmt.len and std.ascii.eqlIgnoreCase(fmt[fi .. fi + 2], "MM")) {
            if (si + 2 > s.len) return null;
            out.m = std.fmt.parseInt(i32, s[si .. si + 2], 10) catch return null;
            si += 2;
            fi += 2;
        } else if (fi + 2 <= fmt.len and std.ascii.eqlIgnoreCase(fmt[fi .. fi + 2], "DD")) {
            if (si + 2 > s.len) return null;
            out.d = std.fmt.parseInt(i32, s[si .. si + 2], 10) catch return null;
            si += 2;
            fi += 2;
        } else if (fi + 2 <= fmt.len and std.ascii.eqlIgnoreCase(fmt[fi .. fi + 2], "MI")) {
            if (si + 2 > s.len) return null;
            out.min = std.fmt.parseInt(i32, s[si .. si + 2], 10) catch return null;
            si += 2;
            fi += 2;
        } else if (fi + 2 <= fmt.len and std.ascii.eqlIgnoreCase(fmt[fi .. fi + 2], "SS")) {
            if (si + 2 > s.len) return null;
            out.sec = std.fmt.parseInt(i32, s[si .. si + 2], 10) catch return null;
            si += 2;
            fi += 2;
        } else if (fi + 2 <= fmt.len and std.ascii.eqlIgnoreCase(fmt[fi .. fi + 2], "US")) {
            const fs = si;
            while (si < s.len and std.ascii.isDigit(s[si]) and si - fs < 6) : (si += 1) {}
            out.frac = s[fs..si];
            fi += 2;
        } else {
            if (si < s.len) si += 1;
            fi += 1;
        }
    }
    if (!isValidDate(out.y, out.m, out.d)) return null;
    if (out.h < 0 or out.h > 23 or out.min < 0 or out.min > 59 or out.sec < 0 or out.sec > 59) return null;
    return out;
}

fn formatPgToChar(allocator: std.mem.Allocator, p: ParsedTs, fmt: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var tmp: [32]u8 = undefined;
    var i: usize = 0;
    while (i < fmt.len) {
        var fm = false;
        if (i + 2 <= fmt.len and std.ascii.eqlIgnoreCase(fmt[i .. i + 2], "FM")) {
            fm = true;
            i += 2;
        }
        if (i + 5 <= fmt.len and std.mem.eql(u8, fmt[i .. i + 5], "Month")) {
            const mn = month_names[@intCast(@max(0, p.m - 1))];
            try out.appendSlice(allocator, mn);
            if (!fm and mn.len < 9) try out.appendNTimes(allocator, ' ', 9 - mn.len);
            i += 5;
        } else if (i + 4 <= fmt.len and std.mem.eql(u8, fmt[i .. i + 4], "YYYY")) {
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d:0>4}", .{@as(u32, @intCast(p.y))}) catch "");
            i += 4;
        } else if (i + 4 <= fmt.len and std.mem.eql(u8, fmt[i .. i + 4], "IYYY")) {
            const iw = isoWeekYear(p.y, p.m, p.d);
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d:0>4}", .{@as(u32, @intCast(iw.year))}) catch "");
            i += 4;
        } else if (i + 4 <= fmt.len and std.mem.eql(u8, fmt[i .. i + 4], "HH24")) {
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d:0>2}", .{@as(u32, @intCast(p.h))}) catch "");
            i += 4;
        } else if (i + 3 <= fmt.len and std.mem.eql(u8, fmt[i .. i + 3], "Day")) {
            const dn = day_names[@intCast(dayOfWeekSun0(p.y, p.m, p.d))];
            try out.appendSlice(allocator, dn);
            if (!fm and dn.len < 9) try out.appendNTimes(allocator, ' ', 9 - dn.len);
            i += 3;
        } else if (i + 3 <= fmt.len and std.mem.eql(u8, fmt[i .. i + 3], "DDD")) {
            const doy = dayOfYear(p.y, p.m, p.d);
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d:0>3}", .{@as(u32, @intCast(doy))}) catch "");
            i += 3;
        } else if (i + 4 <= fmt.len and std.mem.eql(u8, fmt[i .. i + 4], "DDth")) {
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d:0>2}", .{@as(u32, @intCast(p.d))}) catch "");
            const suf: []const u8 = if (p.d >= 11 and p.d <= 13) "th" else switch (@mod(p.d, 10)) {
                1 => "st",
                2 => "nd",
                3 => "rd",
                else => "th",
            };
            try out.appendSlice(allocator, suf);
            i += 4;
        } else if (i + 2 <= fmt.len and std.mem.eql(u8, fmt[i .. i + 2], "MM")) {
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d:0>2}", .{@as(u32, @intCast(p.m))}) catch "");
            i += 2;
        } else if (i + 2 <= fmt.len and std.mem.eql(u8, fmt[i .. i + 2], "DD")) {
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d:0>2}", .{@as(u32, @intCast(p.d))}) catch "");
            i += 2;
        } else if (i + 2 <= fmt.len and std.mem.eql(u8, fmt[i .. i + 2], "MI")) {
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d:0>2}", .{@as(u32, @intCast(p.min))}) catch "");
            i += 2;
        } else if (i + 2 <= fmt.len and std.mem.eql(u8, fmt[i .. i + 2], "SS")) {
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d:0>2}", .{@as(u32, @intCast(p.sec))}) catch "");
            i += 2;
        } else if (i + 2 <= fmt.len and std.mem.eql(u8, fmt[i .. i + 2], "US")) {
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d:0>6}", .{@as(u64, @intCast(@max(0, p.frac_us)))}) catch "");
            i += 2;
        } else if (i + 2 <= fmt.len and std.mem.eql(u8, fmt[i .. i + 2], "IW")) {
            const iw = isoWeekYear(p.y, p.m, p.d);
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d:0>2}", .{@as(u32, @intCast(iw.week))}) catch "");
            i += 2;
        } else if (i + 2 <= fmt.len and std.mem.eql(u8, fmt[i .. i + 2], "ID")) {
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d}", .{isoDayOfWeek(p.y, p.m, p.d)}) catch "");
            i += 2;
        } else if (fmt[i] == 'Q') {
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d}", .{@divTrunc(p.m - 1, 3) + 1}) catch "");
            i += 1;
        } else if (fmt[i] == 'D') {
            try out.appendSlice(allocator, std.fmt.bufPrint(&tmp, "{d}", .{dayOfWeekSun0(p.y, p.m, p.d) + 1}) catch "");
            i += 1;
        } else {
            try out.append(allocator, fmt[i]);
            i += 1;
        }
    }
    return out.toOwnedSlice(allocator);
}

const PgRegexOpts = struct {
    flags: regex_mod.Flags = .{ .dot_all = true },
    global: bool = false,
    quote_literal: bool = false,
    extended_x: bool = false,
};

fn parsePgRegexFlags(flag_str: []const u8, allow_g: bool) !PgRegexOpts {
    var o = PgRegexOpts{};
    for (flag_str) |c| {
        switch (c) {
            'i' => o.flags.case_insensitive = true,
            'c' => o.flags.case_insensitive = false,
            's' => o.flags.dot_all = true,
            'n' => {
                o.flags.dot_all = false;
                o.flags.multiline = true;
            },
            'm' => o.flags.multiline = true,
            'p' => o.flags.dot_all = false,
            'w' => o.flags.multiline = true,
            'g' => {
                if (!allow_g) return error.InvalidArguments;
                o.global = true;
            },
            'q' => o.quote_literal = true,
            'x' => o.extended_x = true,
            else => return error.InvalidArguments,
        }
    }
    return o;
}

fn preprocessPgPattern(allocator: std.mem.Allocator, pat: []const u8, opts: PgRegexOpts) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    if (opts.quote_literal) {
        for (pat) |c| {
            if (std.mem.indexOfScalar(u8, ".+*?^$()[]{}|\\", c) != null) try out.append(allocator, '\\');
            try out.append(allocator, c);
        }
        return out.toOwnedSlice(allocator);
    }
    if (!opts.extended_x) return allocator.dupe(u8, pat);
    var in_class = false;
    var i: usize = 0;
    while (i < pat.len) {
        const c = pat[i];
        if (c == '\\' and i + 1 < pat.len) {
            try out.appendSlice(allocator, pat[i .. i + 2]);
            i += 2;
            continue;
        }
        if (c == '[') in_class = true else if (c == ']') in_class = false;
        if (!in_class) {
            if (c == '#') {
                while (i < pat.len and pat[i] != '\n') : (i += 1) {}
                continue;
            }
            if (std.ascii.isWhitespace(c)) {
                i += 1;
                continue;
            }
        }
        try out.append(allocator, c);
        i += 1;
    }
    return out.toOwnedSlice(allocator);
}

fn runeOffsetToByte(s: []const u8, start_1based: i64) !?usize {
    if (start_1based <= 0) return error.InvalidArguments;
    const target: usize = @intCast(start_1based - 1);
    var r: usize = 0;
    var b: usize = 0;
    while (r < target and b < s.len) : (r += 1) {
        const step = std.unicode.utf8ByteSequenceLength(s[b]) catch 1;
        b = @min(b + step, s.len);
    }
    if (r < target) return null;
    return b;
}

fn expandPgReplacement(allocator: std.mem.Allocator, rep: []const u8, text: []const u8, m: regex_mod.Match, out: *std.ArrayList(u8)) !void {
    var i: usize = 0;
    while (i < rep.len) {
        if (rep[i] == '\\' and i + 1 < rep.len) {
            const nxt = rep[i + 1];
            if (nxt == '&') {
                try out.appendSlice(allocator, text[m.start..m.end]);
                i += 2;
                continue;
            }
            if (nxt >= '1' and nxt <= '9') {
                const gid: usize = nxt - '0';
                if (gid < regex_mod.MAX_GROUPS) {
                    if (m.groups[gid]) |g| try out.appendSlice(allocator, text[g.start..g.end]);
                }
                i += 2;
                continue;
            }
            if (nxt == '\\') {
                try out.append(allocator, '\\');
                i += 2;
                continue;
            }
            // Unknown escape `\q` preserves `\q` in PG!
            try out.append(allocator, '\\');
            try out.append(allocator, nxt);
            i += 2;
            continue;
        }
        try out.append(allocator, rep[i]);
        i += 1;
    }
}

fn evalPgRegexFunc(allocator: std.mem.Allocator, name: []const u8, args: []const Value) !Value {
    if (std.mem.eql(u8, name, "REGEXP_LIKE")) {
        if (args.len < 2 or args.len > 3) return error.InvalidArguments;
        for (args) |a| if (a.isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const pat = try args[1].toStringAlloc(allocator);
        defer allocator.free(pat);
        const fstr = if (args.len == 3) try args[2].toStringAlloc(allocator) else try allocator.dupe(u8, "");
        defer allocator.free(fstr);
        const opts = try parsePgRegexFlags(fstr, false);
        const pre = try preprocessPgPattern(allocator, pat, opts);
        defer allocator.free(pre);
        var re = try regex_mod.Regex.compile(allocator, pre, opts.flags);
        defer re.deinit();
        return .{ .integer = if (try re.isMatch(s)) 1 else 0 };
    }

    if (std.mem.eql(u8, name, "REGEXP_COUNT")) {
        if (args.len < 2 or args.len > 4) return error.InvalidArguments;
        for (args) |a| if (a.isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const pat = try args[1].toStringAlloc(allocator);
        defer allocator.free(pat);
        const start_arg: i64 = if (args.len >= 3) try args[2].toInt64() else 1;
        const fstr = if (args.len == 4) try args[3].toStringAlloc(allocator) else try allocator.dupe(u8, "");
        defer allocator.free(fstr);
        const opts = try parsePgRegexFlags(fstr, false);
        const start_b = (try runeOffsetToByte(s, start_arg)) orelse return .{ .integer = 0 };
        const pre = try preprocessPgPattern(allocator, pat, opts);
        defer allocator.free(pre);
        var re = try regex_mod.Regex.compile(allocator, pre, opts.flags);
        defer re.deinit();
        return .{ .integer = @intCast(try re.count(s[start_b..])) };
    }

    if (std.mem.eql(u8, name, "REGEXP_SUBSTR") or std.mem.eql(u8, name, "REGEXP_INSTR")) {
        const is_instr = std.mem.eql(u8, name, "REGEXP_INSTR");
        const max_a: usize = if (is_instr) 7 else 6;
        if (args.len < 2 or args.len > max_a) return error.InvalidArguments;
        for (args) |a| if (a.isNull()) return .null_val;
        const s = try args[0].toStringAlloc(allocator);
        defer allocator.free(s);
        const pat = try args[1].toStringAlloc(allocator);
        defer allocator.free(pat);
        const start_arg: i64 = if (args.len >= 3) try args[2].toInt64() else 1;
        const occ_arg: i64 = if (args.len >= 4) try args[3].toInt64() else 1;
        if (occ_arg <= 0) return error.InvalidArguments;
        var endopt: i64 = 0;
        var fstr_idx: usize = 4;
        var sub_idx: usize = 5;
        if (is_instr) {
            if (args.len >= 5) {
                endopt = try args[4].toInt64();
                if (endopt != 0 and endopt != 1) return error.InvalidArguments;
            }
            fstr_idx = 5;
            sub_idx = 6;
        }
        const fstr = if (args.len > fstr_idx) try args[fstr_idx].toStringAlloc(allocator) else try allocator.dupe(u8, "");
        defer allocator.free(fstr);
        const subexpr: i64 = if (args.len > sub_idx) try args[sub_idx].toInt64() else 0;
        if (subexpr < 0) return error.InvalidArguments;
        const opts = try parsePgRegexFlags(fstr, false);
        const start_b = (try runeOffsetToByte(s, start_arg)) orelse return if (is_instr) .{ .integer = 0 } else .null_val;
        const pre = try preprocessPgPattern(allocator, pat, opts);
        defer allocator.free(pre);
        var re = try regex_mod.Regex.compile(allocator, pre, opts.flags);
        defer re.deinit();

        var pos: usize = start_b;
        var seen: i64 = 0;
        var found_m: ?regex_mod.Match = null;
        while (pos <= s.len) {
            const m = (try re.find(s, pos)) orelse break;
            seen += 1;
            if (seen == occ_arg) {
                found_m = m;
                break;
            }
            if (m.end > m.start) {
                pos = m.end;
            } else {
                if (m.end == s.len) break;
                const step = std.unicode.utf8ByteSequenceLength(s[m.end]) catch 1;
                pos = @min(m.end + step, s.len);
            }
        }
        const fm = found_m orelse return if (is_instr) .{ .integer = 0 } else .null_val;
        const gid: usize = @intCast(subexpr);
        const span: regex_mod.GroupSpan = if (gid == 0)
            .{ .start = fm.start, .end = fm.end }
        else if (gid < regex_mod.MAX_GROUPS)
            (fm.groups[gid] orelse return if (is_instr) .{ .integer = 0 } else .null_val)
        else
            return if (is_instr) .{ .integer = 0 } else .null_val;

        if (is_instr) {
            const byte_pos = if (endopt == 1) span.end else span.start;
            return .{ .integer = @intCast(unicode.runeCount(s[0..byte_pos]) + 1) };
        }
        return .{ .text = try allocator.dupe(u8, s[span.start..span.end]) };
    }

    // REGEXP_REPLACE(source, pattern, replacement [, flags | start [, N [, flags]]])
    if (args.len < 3 or args.len > 6) return error.InvalidArguments;
    for (args) |a| if (a.isNull()) return .null_val;
    const s = try args[0].toStringAlloc(allocator);
    defer allocator.free(s);
    const pat = try args[1].toStringAlloc(allocator);
    defer allocator.free(pat);
    const rep = try args[2].toStringAlloc(allocator);
    defer allocator.free(rep);

    var start_arg: i64 = 1;
    var n_arg: i64 = 1; // 0 = all, >0 = specific occurrence
    var fstr: []u8 = try allocator.dupe(u8, "");
    defer allocator.free(fstr);

    if (args.len == 4) {
        if (args[3] == .text) {
            allocator.free(fstr);
            fstr = try allocator.dupe(u8, args[3].text);
        } else {
            start_arg = try args[3].toInt64();
            n_arg = 0; // PG 4-arg integer form replaces ALL occurrences starting at start!
        }
    } else if (args.len >= 5) {
        start_arg = try args[3].toInt64();
        n_arg = try args[4].toInt64();
        if (n_arg < 0) return error.InvalidArguments;
        if (args.len == 6) {
            allocator.free(fstr);
            fstr = try args[5].toStringAlloc(allocator);
        }
    }
    const opts = try parsePgRegexFlags(fstr, true);
    if (opts.global) n_arg = 0;
    const start_b = (try runeOffsetToByte(s, start_arg)) orelse return .{ .text = try allocator.dupe(u8, s) };
    const pre = try preprocessPgPattern(allocator, pat, opts);
    defer allocator.free(pre);
    var re = try regex_mod.Regex.compile(allocator, pre, opts.flags);
    defer re.deinit();

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, s[0..start_b]);

    var pos: usize = start_b;
    var occ: i64 = 0;
    while (pos <= s.len) {
        const m = (try re.find(s, pos)) orelse break;
        occ += 1;
        try out.appendSlice(allocator, s[pos..m.start]);
        if (n_arg == 0 or occ == n_arg) {
            try expandPgReplacement(allocator, rep, s, m, &out);
        } else {
            try out.appendSlice(allocator, s[m.start..m.end]);
        }
        if (n_arg > 0 and occ == n_arg) {
            pos = m.end;
            break;
        }
        if (m.end > m.start) {
            pos = m.end;
        } else {
            if (m.end == s.len) {
                pos = s.len + 1;
                break;
            }
            const step = std.unicode.utf8ByteSequenceLength(s[m.end]) catch 1;
            const next_p = @min(m.end + step, s.len);
            try out.appendSlice(allocator, s[m.end..next_p]);
            pos = next_p;
        }
    }
    if (pos <= s.len) try out.appendSlice(allocator, s[pos..]);
    return .{ .text = try out.toOwnedSlice(allocator) };
}

fn formatJsonPathMember(allocator: std.mem.Allocator, prefix: []const u8, key: []const u8) ![]u8 {
    var simple = (key.len > 0 and (std.ascii.isAlphabetic(key[0]) or key[0] == '_'));
    if (simple) {
        for (key[1..]) |c| {
            if (!std.ascii.isAlphanumeric(c) and c != '_') {
                simple = false;
                break;
            }
        }
    }
    if (simple) {
        return std.fmt.allocPrint(allocator, "{s}.{s}", .{ prefix, key });
    }
    var jv = json_mod.JsonValue{ .string = @constCast(key) };
    const qk = try json_mod.stringify(allocator, &jv, false);
    defer allocator.free(qk);
    return std.fmt.allocPrint(allocator, "{s}.{s}", .{ prefix, qk });
}

fn jsonSearchWalk(
    allocator: std.mem.Allocator,
    cur: *const json_mod.JsonValue,
    cur_path: []const u8,
    needle: []const u8,
    esc: u8,
    one_only: bool,
    out: *std.ArrayList([]u8),
) !void {
    if (one_only and out.items.len > 0) return;
    switch (cur.*) {
        .string => |s| {
            if (coll_mod.likeMatchRaw(s, needle, esc)) {
                try out.append(allocator, try allocator.dupe(u8, cur_path));
            }
        },
        .array => |*arr| {
            for (arr.items, 0..) |*item, i| {
                const sub = try std.fmt.allocPrint(allocator, "{s}[{d}]", .{ cur_path, i });
                defer allocator.free(sub);
                try jsonSearchWalk(allocator, item, sub, needle, esc, one_only, out);
                if (one_only and out.items.len > 0) return;
            }
        },
        .object => |*obj| {
            for (obj.items) |*e| {
                const sub = try formatJsonPathMember(allocator, cur_path, e.key);
                defer allocator.free(sub);
                try jsonSearchWalk(allocator, &e.value, sub, needle, esc, one_only, out);
                if (one_only and out.items.len > 0) return;
            }
        },
        else => {},
    }
}

fn jsonSearchAtSteps(
    allocator: std.mem.Allocator,
    cur: *const json_mod.JsonValue,
    steps: []const json_mod.PathStep,
    cur_path: []const u8,
    needle: []const u8,
    esc: u8,
    one_only: bool,
    out: *std.ArrayList([]u8),
) !void {
    if (one_only and out.items.len > 0) return;
    if (steps.len == 0) {
        try jsonSearchWalk(allocator, cur, cur_path, needle, esc, one_only, out);
        return;
    }
    const head = steps[0];
    const tail = steps[1..];
    switch (head) {
        .member => |k| {
            if (cur.* != .object) return;
            const child = cur.objectGet(k) orelse return;
            const sub = try formatJsonPathMember(allocator, cur_path, k);
            defer allocator.free(sub);
            try jsonSearchAtSteps(allocator, child, tail, sub, needle, esc, one_only, out);
        },
        .index => |idx| {
            if (cur.* != .array) return;
            const n = cur.array.items.len;
            const u: usize = if (idx >= 0) @intCast(idx) else blk: {
                const a = @as(i64, @intCast(n)) + idx;
                if (a < 0) return;
                break :blk @intCast(a);
            };
            if (u >= n) return;
            const sub = try std.fmt.allocPrint(allocator, "{s}[{d}]", .{ cur_path, u });
            defer allocator.free(sub);
            try jsonSearchAtSteps(allocator, &cur.array.items[u], tail, sub, needle, esc, one_only, out);
        },
        .last_offset => |off| {
            if (cur.* != .array or cur.array.items.len <= off) return;
            const u = cur.array.items.len - 1 - off;
            const sub = if (off == 0)
                try std.fmt.allocPrint(allocator, "{s}[last]", .{cur_path})
            else
                try std.fmt.allocPrint(allocator, "{s}[last-{d}]", .{ cur_path, off });
            defer allocator.free(sub);
            try jsonSearchAtSteps(allocator, &cur.array.items[u], tail, sub, needle, esc, one_only, out);
        },
        .wildcard_index => {
            if (cur.* != .array) return;
            for (cur.array.items, 0..) |*item, i| {
                const sub = try std.fmt.allocPrint(allocator, "{s}[{d}]", .{ cur_path, i });
                defer allocator.free(sub);
                try jsonSearchAtSteps(allocator, item, tail, sub, needle, esc, one_only, out);
                if (one_only and out.items.len > 0) return;
            }
        },
        .wildcard_member => {
            if (cur.* != .object) return;
            for (cur.object.items) |*e| {
                const sub = try formatJsonPathMember(allocator, cur_path, e.key);
                defer allocator.free(sub);
                try jsonSearchAtSteps(allocator, &e.value, tail, sub, needle, esc, one_only, out);
                if (one_only and out.items.len > 0) return;
            }
        },
        .recursive_wildcard => {
            try jsonSearchAtSteps(allocator, cur, tail, cur_path, needle, esc, one_only, out);
            if (one_only and out.items.len > 0) return;
            switch (cur.*) {
                .array => |*arr| {
                    for (arr.items, 0..) |*item, i| {
                        const sub = try std.fmt.allocPrint(allocator, "{s}[{d}]", .{ cur_path, i });
                        defer allocator.free(sub);
                        try jsonSearchAtSteps(allocator, item, steps, sub, needle, esc, one_only, out);
                        if (one_only and out.items.len > 0) return;
                    }
                },
                .object => |*obj| {
                    for (obj.items) |*e| {
                        const sub = try formatJsonPathMember(allocator, cur_path, e.key);
                        defer allocator.free(sub);
                        try jsonSearchAtSteps(allocator, &e.value, steps, sub, needle, esc, one_only, out);
                        if (one_only and out.items.len > 0) return;
                    }
                },
                else => {},
            }
        },
    }
}
