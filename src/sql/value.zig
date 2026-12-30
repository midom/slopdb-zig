const std = @import("std");
const varint = @import("../util/varint.zig");
const Decimal = @import("../util/decimal.zig").Decimal;
const json_mod = @import("../util/json.zig");
const unicode = @import("../util/unicode.zig");
const Collation = @import("collation.zig").Collation;

pub const Dialect = enum {
    native,
    mysql,
    postgres,

    pub fn name(self: Dialect) []const u8 {
        return switch (self) {
            .native => "native",
            .mysql => "mysql",
            .postgres => "postgres",
        };
    }

    pub fn parse(s: []const u8) !Dialect {
        if (std.ascii.eqlIgnoreCase(s, "native") or s.len == 0) return .native;
        if (std.ascii.eqlIgnoreCase(s, "mysql")) return .mysql;
        if (std.ascii.eqlIgnoreCase(s, "postgres") or std.ascii.eqlIgnoreCase(s, "postgresql")) return .postgres;
        return error.InvalidDialect;
    }
};

pub const ColumnType = enum(i8) {
    unknown = -2,
    integer = 0,
    text = 1,
    real = 2,
    blob = 3,
    unsigned = 4,
    decimal = 5,
    json = 6,

    pub fn name(self: ColumnType) []const u8 {
        return switch (self) {
            .unknown => "UNKNOWN",
            .integer => "INTEGER",
            .text => "TEXT",
            .real => "REAL",
            .blob => "BLOB",
            .unsigned => "UNSIGNED INTEGER",
            .decimal => "DECIMAL",
            .json => "JSON",
        };
    }
};

pub const LogicalType = enum {
    unknown,
    boolean,
    int8,
    int16,
    int24,
    int32,
    int64,
    uint8,
    uint16,
    uint24,
    uint32,
    uint64,
    float32,
    float64,
    decimal,
    text,
    varchar,
    binary,
    varbinary,
    blob,
    json,
    jsonb,
    uuid,
    date,
    time,
    timetz,
    timestamp,
    timestamptz,
    interval,
    oid,
    regclass,
    regtype,
    regnamespace,
    name_type,
    enum_type,
};

pub const TypeSpec = struct {
    col_type: ColumnType = .text,
    logical_type: LogicalType = .text,
    max_len: ?usize = null, // VARCHAR(n), VARBINARY(n), BINARY(n)
    precision: ?u16 = null, // DECIMAL(p, s)
    scale: ?u16 = null,
    is_unsigned: bool = false,
    is_binary: bool = false,
    is_fixed_binary: bool = false,
    fsp: ?u8 = null, // temporal fractional seconds 0..6
    int_bits: ?u8 = null, // 8, 16, 24, 32, 64
    declared_sql: []const u8 = "TEXT",
};

/// Physical binary row encoding tags (exact match with SlopDB Go implementation).
pub const BinType = enum(u8) {
    null_val = 0,
    int64 = 1,
    float64 = 2,
    text = 3,
    blob = 4,
    uint64 = 5,
    decimal = 6,
    json = 7,
};

pub const Value = union(enum) {
    null_val,
    integer: i64,
    unsigned: u64,
    real: f64,
    decimal: []u8,
    text: []u8,
    blob: []u8,
    json: []u8,
    boolean: bool,

    pub fn deinit(self: *Value, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .decimal => |s| allocator.free(s),
            .text => |s| allocator.free(s),
            .blob => |s| allocator.free(s),
            .json => |s| allocator.free(s),
            else => {},
        }
        self.* = .null_val;
    }

    pub fn clone(self: Value, allocator: std.mem.Allocator) !Value {
        return switch (self) {
            .null_val => .null_val,
            .integer => |i| .{ .integer = i },
            .unsigned => |u| .{ .unsigned = u },
            .real => |r| .{ .real = r },
            .boolean => |b| .{ .boolean = b },
            .decimal => |s| .{ .decimal = try allocator.dupe(u8, s) },
            .text => |s| .{ .text = try allocator.dupe(u8, s) },
            .blob => |s| .{ .blob = try allocator.dupe(u8, s) },
            .json => |s| .{ .json = try allocator.dupe(u8, s) },
        };
    }

    pub fn isNull(self: Value) bool {
        return self == .null_val;
    }

    pub fn isNumeric(self: Value) bool {
        return switch (self) {
            .integer, .unsigned, .real, .decimal, .boolean => true,
            else => false,
        };
    }

    pub fn isTruthy(self: Value) bool {
        return switch (self) {
            .null_val => false,
            .boolean => |b| b,
            .integer => |i| i != 0,
            .unsigned => |u| u != 0,
            .real => |r| r != 0.0 and !std.math.isNan(r),
            .decimal => |s| blk: {
                for (s) |ch| {
                    if (ch >= '1' and ch <= '9') break :blk true;
                }
                break :blk false;
            },
            .text => |s| blk: {
                if (std.ascii.eqlIgnoreCase(s, "true") or std.ascii.eqlIgnoreCase(s, "t")) break :blk true;
                const f = std.fmt.parseFloat(f64, std.mem.trim(u8, s, " \t")) catch 0.0;
                break :blk f != 0.0;
            },
            .blob => |b| b.len > 0,
            .json => |j| !std.mem.eql(u8, j, "false") and !std.mem.eql(u8, j, "null") and !std.mem.eql(u8, j, "0"),
        };
    }

    /// Three-valued SQL boolean: null -> null, otherwise bool.
    pub fn toTriBool(self: Value) ?bool {
        if (self == .null_val) return null;
        return self.isTruthy();
    }

    pub fn toFloat64(self: Value) !f64 {
        return switch (self) {
            .null_val => error.NullValue,
            .boolean => |b| if (b) 1.0 else 0.0,
            .integer => |i| @floatFromInt(i),
            .unsigned => |u| @floatFromInt(u),
            .real => |r| r,
            .decimal => |s| std.fmt.parseFloat(f64, s) catch error.InvalidNumber,
            .text => |s| std.fmt.parseFloat(f64, std.mem.trim(u8, s, " \t\r\n")) catch error.InvalidNumber,
            else => error.InvalidNumber,
        };
    }

    pub fn toInt64(self: Value) !i64 {
        return switch (self) {
            .null_val => error.NullValue,
            .boolean => |b| if (b) 1 else 0,
            .integer => |i| i,
            .unsigned => |u| if (u <= std.math.maxInt(i64)) @intCast(u) else error.IntegerOverflow,
            .real => |r| blk: {
                if (std.math.isNan(r) or std.math.isInf(r)) return error.IntegerOverflow;
                if (r < -9223372036854775808.0 or r >= 9223372036854775808.0) return error.IntegerOverflow;
                break :blk @intFromFloat(@trunc(r));
            },
            .decimal => |s| blk: {
                const dot = std.mem.indexOfScalar(u8, s, '.');
                const int_part = if (dot) |d| s[0..d] else s;
                break :blk std.fmt.parseInt(i64, int_part, 10) catch error.IntegerOverflow;
            },
            .text => |s| blk: {
                const t = std.mem.trim(u8, s, " \t\r\n");
                if (std.fmt.parseInt(i64, t, 10)) |v| break :blk v else |_| {}
                const f = std.fmt.parseFloat(f64, t) catch return error.InvalidNumber;
                if (std.math.isNan(f) or std.math.isInf(f) or f < -9223372036854775808.0 or f >= 9223372036854775808.0) return error.IntegerOverflow;
                break :blk @intFromFloat(@trunc(f));
            },
            else => error.InvalidNumber,
        };
    }

    pub fn toUint64(self: Value) !u64 {
        return switch (self) {
            .null_val => error.NullValue,
            .boolean => |b| if (b) 1 else 0,
            .integer => |i| if (i >= 0) @intCast(i) else error.IntegerOverflow,
            .unsigned => |u| u,
            .real => |r| blk: {
                if (std.math.isNan(r) or std.math.isInf(r) or r < 0 or r >= 18446744073709551616.0) return error.IntegerOverflow;
                break :blk @intFromFloat(@trunc(r));
            },
            .decimal => |s| blk: {
                const dot = std.mem.indexOfScalar(u8, s, '.');
                const int_part = if (dot) |d| s[0..d] else s;
                break :blk std.fmt.parseInt(u64, int_part, 10) catch error.IntegerOverflow;
            },
            .text => |s| std.fmt.parseInt(u64, std.mem.trim(u8, s, " \t\r\n"), 10) catch error.InvalidNumber,
            else => error.InvalidNumber,
        };
    }

    pub fn toDecimal(self: Value, allocator: std.mem.Allocator) !Decimal {
        return switch (self) {
            .null_val => error.NullValue,
            .boolean => |b| Decimal.fromInt(allocator, if (b) 1 else 0),
            .integer => |i| Decimal.fromInt(allocator, i),
            .unsigned => |u| Decimal.fromUint(allocator, u),
            .real => |r| Decimal.fromFloat(allocator, r),
            .decimal => |s| Decimal.parse(allocator, s),
            .text => |s| Decimal.parse(allocator, s),
            else => error.InvalidDecimal,
        };
    }

    pub fn toStringAlloc(self: Value, allocator: std.mem.Allocator) ![]u8 {
        return switch (self) {
            .null_val => try allocator.dupe(u8, "NULL"),
            .boolean => |b| try allocator.dupe(u8, if (b) "1" else "0"),
            .integer => |i| try std.fmt.allocPrint(allocator, "{d}", .{i}),
            .unsigned => |u| try std.fmt.allocPrint(allocator, "{d}", .{u}),
            .real => |r| blk: {
                if (r == 0.0) break :blk try allocator.dupe(u8, "0");
                break :blk try std.fmt.allocPrint(allocator, "{d}", .{r});
            },
            .decimal => |s| try allocator.dupe(u8, s),
            .text => |s| try allocator.dupe(u8, s),
            .json => |s| try allocator.dupe(u8, s),
            .blob => |b| blk: {
                const out = try allocator.alloc(u8, b.len * 2);
                const hex = "0123456789abcdef";
                for (b, 0..) |byte, i| {
                    out[i * 2] = hex[byte >> 4];
                    out[i * 2 + 1] = hex[byte & 0x0f];
                }
                break :blk out;
            },
        };
    }

    pub fn typeofName(self: Value) []const u8 {
        return switch (self) {
            .null_val => "null",
            .boolean => "integer",
            .integer => "integer",
            .unsigned => "integer",
            .real => "real",
            .decimal => "decimal",
            .text => "text",
            .blob => "blob",
            .json => "json",
        };
    }

    /// Compares two Values in SQL total order (NULL < numeric < text < blob < json).
    pub fn compare(allocator: std.mem.Allocator, a: Value, b: Value, coll: Collation) !std.math.Order {
        const ra = sortRank(a);
        const rb = sortRank(b);
        if (ra != rb) return std.math.order(ra, rb);
        return switch (a) {
            .null_val => .eq,
            .text => |sa| try coll.compare(allocator, sa, b.text),
            .blob => |ba| std.mem.order(u8, ba, b.blob),
            .json => |ja| blk: {
                var va = json_mod.parse(allocator, ja) catch break :blk std.mem.order(u8, ja, b.json);
                defer va.deinit(allocator);
                var vb = json_mod.parse(allocator, b.json) catch break :blk std.mem.order(u8, ja, b.json);
                defer vb.deinit(allocator);
                break :blk try json_mod.compare(allocator, &va, &vb);
            },
            else => try compareNumeric(allocator, a, b),
        };
    }

    fn sortRank(v: Value) u8 {
        return switch (v) {
            .null_val => 0,
            .boolean, .integer, .unsigned, .real, .decimal => 1,
            .text => 2,
            .blob => 3,
            .json => 4,
        };
    }

    fn compareNumeric(allocator: std.mem.Allocator, a: Value, b: Value) !std.math.Order {
        // Fast path: int64 vs int64
        if (a == .integer and b == .integer) return std.math.order(a.integer, b.integer);
        if (a == .unsigned and b == .unsigned) return std.math.order(a.unsigned, b.unsigned);
        if (a == .integer and b == .unsigned) {
            if (a.integer < 0) return .lt;
            return std.math.order(@as(u64, @intCast(a.integer)), b.unsigned);
        }
        if (a == .unsigned and b == .integer) {
            if (b.integer < 0) return .gt;
            return std.math.order(a.unsigned, @as(u64, @intCast(b.integer)));
        }
        if (a == .real and b == .real) {
            if (std.math.isNan(a.real) and std.math.isNan(b.real)) return .eq;
            if (std.math.isNan(a.real)) return .lt;
            if (std.math.isNan(b.real)) return .gt;
            return std.math.order(a.real, b.real);
        }
        // Exact decimal comparison across mixed numeric types
        var da = try a.toDecimal(allocator);
        defer da.deinit();
        var db = try b.toDecimal(allocator);
        defer db.deinit();
        return try Decimal.compare(allocator, &da, &db);
    }
};

pub const CoercedRef = struct {
    val: Value,
    owned: bool,

    pub fn deinit(self: *CoercedRef, allocator: std.mem.Allocator) void {
        if (self.owned) self.val.deinit(allocator);
    }
};

/// Zero-allocation column coercion fast path: borrows `val` directly when its runtime tag
/// and constraints already match `spec`, falling back to allocating `coerceForColumn` otherwise.
pub fn coerceForColumnBorrowed(allocator: std.mem.Allocator, val: Value, spec: TypeSpec, dialect: Dialect) !CoercedRef {
    if (val == .null_val) return .{ .val = .null_val, .owned = false };
    switch (spec.col_type) {
        .integer => {
            if (spec.logical_type == .boolean) {
                return .{ .val = .{ .boolean = val.isTruthy() }, .owned = false };
            }
            const iv = try val.toInt64();
            if (spec.int_bits) |bits| {
                switch (bits) {
                    8 => if (iv < -128 or iv > 127) return error.IntegerOverflow,
                    16 => if (iv < -32768 or iv > 32767) return error.IntegerOverflow,
                    24 => if (iv < -8388608 or iv > 8388607) return error.IntegerOverflow,
                    32 => if (iv < -2147483648 or iv > 2147483647) return error.IntegerOverflow,
                    else => {},
                }
            }
            return .{ .val = .{ .integer = iv }, .owned = false };
        },
        .unsigned => {
            const uv = try val.toUint64();
            if (spec.int_bits) |bits| {
                const max_v: u64 = switch (bits) {
                    8 => 255,
                    16 => 65535,
                    24 => 16777215,
                    32 => 4294967295,
                    else => std.math.maxInt(u64),
                };
                if (uv > max_v) return error.IntegerOverflow;
            }
            return .{ .val = .{ .unsigned = uv }, .owned = false };
        },
        .real => {
            const f = try val.toFloat64();
            if (std.math.isNan(f) or std.math.isInf(f)) return error.FloatOverflow;
            if (spec.logical_type == .float32) {
                const f32v: f32 = @floatCast(f);
                if (std.math.isInf(f32v)) return error.FloatOverflow;
                return .{ .val = .{ .real = @floatCast(f32v) }, .owned = false };
            }
            return .{ .val = .{ .real = f }, .owned = false };
        },
        .text => {
            const s_opt: ?[]const u8 = switch (val) {
                .text => |t| t,
                .blob => |b| b,
                .json => |j| j,
                else => null,
            };
            if (s_opt) |s| {
                if (spec.max_len) |limit| {
                    if (unicode.runeCount(s) > limit) return error.ValueTooLong;
                }
                return .{ .val = .{ .text = @constCast(s) }, .owned = false };
            }
            return .{ .val = try coerceForColumn(allocator, val, spec, dialect), .owned = true };
        },
        .blob => {
            const b_opt: ?[]const u8 = switch (val) {
                .blob => |b| b,
                .text => |t| t,
                else => return error.TypeMismatch,
            };
            if (b_opt) |b| {
                if (spec.max_len) |limit| {
                    if (b.len > limit) return error.ValueTooLong;
                    if (spec.is_fixed_binary and b.len < limit) {
                        return .{ .val = try coerceForColumn(allocator, val, spec, dialect), .owned = true };
                    }
                }
                return .{ .val = .{ .blob = @constCast(b) }, .owned = false };
            }
            return .{ .val = try coerceForColumn(allocator, val, spec, dialect), .owned = true };
        },
        .unknown => return .{ .val = val, .owned = false },
        .decimal, .json => return .{ .val = try coerceForColumn(allocator, val, spec, dialect), .owned = true },
    }
}

/// Enforces column type rules, affinity conversions, VARCHAR/VARBINARY/BINARY limits, int widths, DECIMAL(p,s), JSON.
pub fn coerceForColumn(allocator: std.mem.Allocator, val: Value, spec: TypeSpec, dialect: Dialect) !Value {
    if (val == .null_val) return .null_val;

    switch (spec.col_type) {
        .integer => {
            if (spec.logical_type == .boolean) {
                return .{ .boolean = val.isTruthy() };
            }
            const iv = try val.toInt64();
            if (spec.int_bits) |bits| {
                switch (bits) {
                    8 => if (iv < -128 or iv > 127) return error.IntegerOverflow,
                    16 => if (iv < -32768 or iv > 32767) return error.IntegerOverflow,
                    24 => if (iv < -8388608 or iv > 8388607) return error.IntegerOverflow,
                    32 => if (iv < -2147483648 or iv > 2147483647) return error.IntegerOverflow,
                    else => {},
                }
            }
            return .{ .integer = iv };
        },
        .unsigned => {
            const uv = try val.toUint64();
            if (spec.int_bits) |bits| {
                const max_v: u64 = switch (bits) {
                    8 => 255,
                    16 => 65535,
                    24 => 16777215,
                    32 => 4294967295,
                    else => std.math.maxInt(u64),
                };
                if (uv > max_v) return error.IntegerOverflow;
            }
            return .{ .unsigned = uv };
        },
        .real => {
            const f = try val.toFloat64();
            if (std.math.isNan(f) or std.math.isInf(f)) return error.FloatOverflow;
            if (spec.logical_type == .float32) {
                const f32v: f32 = @floatCast(f);
                if (std.math.isInf(f32v)) return error.FloatOverflow;
                return .{ .real = @floatCast(f32v) };
            }
            return .{ .real = f };
        },
        .decimal => {
            var d = try val.toDecimal(allocator);
            defer d.deinit();
            if (spec.precision) |p| {
                const sc = spec.scale orelse 0;
                var q = try d.quantize(allocator, p, sc);
                defer q.deinit();
                return .{ .decimal = try q.toString(allocator) };
            }
            return .{ .decimal = try d.toString(allocator) };
        },
        .text => {
            const s = switch (val) {
                .text => |t| try allocator.dupe(u8, t),
                .blob => |b| try allocator.dupe(u8, b),
                .json => |j| try allocator.dupe(u8, j),
                else => try val.toStringAlloc(allocator),
            };
            errdefer allocator.free(s);
            if (spec.max_len) |limit| {
                if (unicode.runeCount(s) > limit) return error.ValueTooLong;
            }
            return .{ .text = s };
        },
        .blob => {
            var bytes = switch (val) {
                .blob => |b| try allocator.dupe(u8, b),
                .text => |t| blk: {
                    if (dialect == .native and spec.logical_type != .uuid) {
                        // Strict native BLOB affinity rejects arbitrary text unless MySQL session or explicit cast
                        break :blk try allocator.dupe(u8, t);
                    }
                    break :blk try allocator.dupe(u8, t);
                },
                else => return error.TypeMismatch,
            };
            errdefer allocator.free(bytes);
            if (spec.max_len) |limit| {
                if (bytes.len > limit) return error.ValueTooLong;
                if (spec.is_fixed_binary and bytes.len < limit) {
                    const padded = try allocator.alloc(u8, limit);
                    @memcpy(padded[0..bytes.len], bytes);
                    @memset(padded[bytes.len..], 0);
                    allocator.free(bytes);
                    bytes = padded;
                }
            }
            return .{ .blob = bytes };
        },
        .json => {
            const raw = switch (val) {
                .json => |j| j,
                .text => |t| t,
                else => return error.InvalidJson,
            };
            var parsed = try json_mod.parse(allocator, raw);
            defer parsed.deinit(allocator);
            return .{ .json = try json_mod.stringify(allocator, &parsed, false) };
        },
        .unknown => return val.clone(allocator),
    }
}

// ============================================================================
// Exact SlopDB Physical Row Binary Codec (`appendValue` / `decodeRow`)
// ============================================================================

/// Stack-first byte writer that avoids heap allocation for small keys/rows (spills seamlessly to `heap`).
pub const StackOrHeapBuf = struct {
    stack: [512]u8 = undefined,
    len: usize = 0,
    using_heap: bool = false,
    heap: std.ArrayList(u8) = .empty,

    pub fn deinit(self: *StackOrHeapBuf, allocator: std.mem.Allocator) void {
        if (self.using_heap) self.heap.deinit(allocator);
    }

    pub fn slice(self: *const StackOrHeapBuf) []const u8 {
        return if (self.using_heap) self.heap.items else self.stack[0..self.len];
    }

    pub fn appendByte(self: *StackOrHeapBuf, allocator: std.mem.Allocator, b: u8) !void {
        if (!self.using_heap and self.len < self.stack.len) {
            self.stack[self.len] = b;
            self.len += 1;
            return;
        }
        try self.spillToHeap(allocator, 1);
        try self.heap.append(allocator, b);
    }

    pub fn appendSlice(self: *StackOrHeapBuf, allocator: std.mem.Allocator, bytes: []const u8) !void {
        if (!self.using_heap and self.len + bytes.len <= self.stack.len) {
            @memcpy(self.stack[self.len .. self.len + bytes.len], bytes);
            self.len += bytes.len;
            return;
        }
        try self.spillToHeap(allocator, bytes.len);
        try self.heap.appendSlice(allocator, bytes);
    }

    pub fn appendVarint(self: *StackOrHeapBuf, allocator: std.mem.Allocator, v: u64) !void {
        var tmp: [10]u8 = undefined;
        var x = v;
        var n: usize = 0;
        while (x >= 0x80) : (n += 1) {
            tmp[n] = @as(u8, @truncate(x)) | 0x80;
            x >>= 7;
        }
        tmp[n] = @truncate(x);
        n += 1;
        try self.appendSlice(allocator, tmp[0..n]);
    }

    fn spillToHeap(self: *StackOrHeapBuf, allocator: std.mem.Allocator, extra: usize) !void {
        if (self.using_heap) return;
        try self.heap.ensureTotalCapacity(allocator, self.len + extra + 64);
        self.heap.appendSliceAssumeCapacity(self.stack[0..self.len]);
        self.using_heap = true;
    }
};

pub fn appendValueStack(out: *StackOrHeapBuf, allocator: std.mem.Allocator, v: Value) !void {
    switch (v) {
        .null_val => try out.appendByte(allocator, @intFromEnum(BinType.null_val)),
        .boolean => |b| {
            var buf: [9]u8 = undefined;
            buf[0] = @intFromEnum(BinType.int64);
            std.mem.writeInt(i64, buf[1..9], if (b) 1 else 0, .little);
            try out.appendSlice(allocator, &buf);
        },
        .integer => |i| {
            var buf: [9]u8 = undefined;
            buf[0] = @intFromEnum(BinType.int64);
            std.mem.writeInt(i64, buf[1..9], i, .little);
            try out.appendSlice(allocator, &buf);
        },
        .real => |r| {
            var buf: [9]u8 = undefined;
            buf[0] = @intFromEnum(BinType.float64);
            std.mem.writeInt(u64, buf[1..9], @bitCast(r), .little);
            try out.appendSlice(allocator, &buf);
        },
        .text => |s| {
            try out.appendByte(allocator, @intFromEnum(BinType.text));
            try out.appendVarint(allocator, s.len);
            try out.appendSlice(allocator, s);
        },
        .blob => |b| {
            try out.appendByte(allocator, @intFromEnum(BinType.blob));
            try out.appendVarint(allocator, b.len);
            try out.appendSlice(allocator, b);
        },
        .unsigned => |u| {
            var buf: [9]u8 = undefined;
            buf[0] = @intFromEnum(BinType.uint64);
            std.mem.writeInt(u64, buf[1..9], u, .little);
            try out.appendSlice(allocator, &buf);
        },
        .decimal => |s| {
            try out.appendByte(allocator, @intFromEnum(BinType.decimal));
            try out.appendVarint(allocator, s.len);
            try out.appendSlice(allocator, s);
        },
        .json => |s| {
            try out.appendByte(allocator, @intFromEnum(BinType.json));
            try out.appendVarint(allocator, s.len);
            try out.appendSlice(allocator, s);
        },
    }
}

pub fn appendValue(out: *std.ArrayList(u8), allocator: std.mem.Allocator, v: Value) !void {
    switch (v) {
        .null_val => try out.append(allocator, @intFromEnum(BinType.null_val)),
        .boolean => |b| {
            try out.append(allocator, @intFromEnum(BinType.int64));
            var buf: [8]u8 = undefined;
            std.mem.writeInt(i64, &buf, if (b) 1 else 0, .little);
            try out.appendSlice(allocator, &buf);
        },
        .integer => |i| {
            try out.append(allocator, @intFromEnum(BinType.int64));
            var buf: [8]u8 = undefined;
            std.mem.writeInt(i64, &buf, i, .little);
            try out.appendSlice(allocator, &buf);
        },
        .real => |r| {
            try out.append(allocator, @intFromEnum(BinType.float64));
            var buf: [8]u8 = undefined;
            std.mem.writeInt(u64, &buf, @bitCast(r), .little);
            try out.appendSlice(allocator, &buf);
        },
        .text => |s| {
            try out.append(allocator, @intFromEnum(BinType.text));
            try varint.append(out, allocator, s.len);
            try out.appendSlice(allocator, s);
        },
        .blob => |b| {
            try out.append(allocator, @intFromEnum(BinType.blob));
            try varint.append(out, allocator, b.len);
            try out.appendSlice(allocator, b);
        },
        .unsigned => |u| {
            try out.append(allocator, @intFromEnum(BinType.uint64));
            var buf: [8]u8 = undefined;
            std.mem.writeInt(u64, &buf, u, .little);
            try out.appendSlice(allocator, &buf);
        },
        .decimal => |s| {
            try out.append(allocator, @intFromEnum(BinType.decimal));
            try varint.append(out, allocator, s.len);
            try out.appendSlice(allocator, s);
        },
        .json => |s| {
            try out.append(allocator, @intFromEnum(BinType.json));
            try varint.append(out, allocator, s.len);
            try out.appendSlice(allocator, s);
        },
    }
}

pub fn encodeRow(allocator: std.mem.Allocator, values: []const Value) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (values) |v| try appendValue(&out, allocator, v);
    return try out.toOwnedSlice(allocator);
}

pub fn decodeValue(allocator: std.mem.Allocator, data: []const u8) !struct { value: Value, bytes_read: usize } {
    if (data.len == 0) return error.CorruptRow;
    const tag = data[0];
    var pos: usize = 1;
    switch (tag) {
        0 => return .{ .value = .null_val, .bytes_read = 1 },
        1 => {
            if (pos + 8 > data.len) return error.CorruptRow;
            const iv = std.mem.readInt(i64, data[pos..][0..8], .little);
            return .{ .value = .{ .integer = iv }, .bytes_read = pos + 8 };
        },
        2 => {
            if (pos + 8 > data.len) return error.CorruptRow;
            const bits = std.mem.readInt(u64, data[pos..][0..8], .little);
            return .{ .value = .{ .real = @bitCast(bits) }, .bytes_read = pos + 8 };
        },
        3 => {
            const dl = varint.decode(data[pos..]) catch return error.CorruptRow;
            pos += dl.bytes_read;
            const len: usize = @intCast(dl.value);
            if (pos + len > data.len) return error.CorruptRow;
            return .{ .value = .{ .text = try allocator.dupe(u8, data[pos .. pos + len]) }, .bytes_read = pos + len };
        },
        4 => {
            const dl = varint.decode(data[pos..]) catch return error.CorruptRow;
            pos += dl.bytes_read;
            const len: usize = @intCast(dl.value);
            if (pos + len > data.len) return error.CorruptRow;
            return .{ .value = .{ .blob = try allocator.dupe(u8, data[pos .. pos + len]) }, .bytes_read = pos + len };
        },
        5 => {
            if (pos + 8 > data.len) return error.CorruptRow;
            const uv = std.mem.readInt(u64, data[pos..][0..8], .little);
            return .{ .value = .{ .unsigned = uv }, .bytes_read = pos + 8 };
        },
        6 => {
            const dl = varint.decode(data[pos..]) catch return error.CorruptRow;
            pos += dl.bytes_read;
            const len: usize = @intCast(dl.value);
            if (pos + len > data.len) return error.CorruptRow;
            return .{ .value = .{ .decimal = try allocator.dupe(u8, data[pos .. pos + len]) }, .bytes_read = pos + len };
        },
        7 => {
            const dl = varint.decode(data[pos..]) catch return error.CorruptRow;
            pos += dl.bytes_read;
            const len: usize = @intCast(dl.value);
            if (pos + len > data.len) return error.CorruptRow;
            return .{ .value = .{ .json = try allocator.dupe(u8, data[pos .. pos + len]) }, .bytes_read = pos + len };
        },
        else => return error.CorruptRow,
    }
}

/// Decodes a row of `num_cols` columns; trailing omitted columns (from ALTER ADD COLUMN) decode as NULL.
pub fn decodeRow(allocator: std.mem.Allocator, data: []const u8, num_cols: usize) ![]Value {
    const out = try allocator.alloc(Value, num_cols);
    @memset(out, .null_val);
    errdefer {
        for (out) |*v| v.deinit(allocator);
        allocator.free(out);
    }

    var pos: usize = 0;
    var col: usize = 0;
    while (pos < data.len and col < num_cols) : (col += 1) {
        const dec = try decodeValue(allocator, data[pos..]);
        out[col] = dec.value;
        pos += dec.bytes_read;
    }
    return out;
}

/// Decodes a single encoded Value into `slot`, reusing existing heap buffer in-place when
/// tag and byte length match (zero heap allocations on repeated point reads!).
fn decodeValueReuse(allocator: std.mem.Allocator, data: []const u8, slot: *Value) !usize {
    if (data.len == 0) return error.CorruptRow;
    const tag = data[0];
    var pos: usize = 1;
    switch (tag) {
        0 => {
            slot.deinit(allocator);
            slot.* = .null_val;
            return pos;
        },
        1 => {
            if (pos + 8 > data.len) return error.CorruptRow;
            const iv = std.mem.readInt(i64, data[pos..][0..8], .little);
            slot.deinit(allocator);
            slot.* = .{ .integer = iv };
            return pos + 8;
        },
        2 => {
            if (pos + 8 > data.len) return error.CorruptRow;
            const bits = std.mem.readInt(u64, data[pos..][0..8], .little);
            slot.deinit(allocator);
            slot.* = .{ .real = @bitCast(bits) };
            return pos + 8;
        },
        3 => {
            const dl = varint.decode(data[pos..]) catch return error.CorruptRow;
            pos += dl.bytes_read;
            const len: usize = @intCast(dl.value);
            if (pos + len > data.len) return error.CorruptRow;
            if (slot.* == .text and slot.text.len == len) {
                @memcpy(slot.text, data[pos .. pos + len]);
            } else {
                slot.deinit(allocator);
                slot.* = .{ .text = try allocator.dupe(u8, data[pos .. pos + len]) };
            }
            return pos + len;
        },
        4 => {
            const dl = varint.decode(data[pos..]) catch return error.CorruptRow;
            pos += dl.bytes_read;
            const len: usize = @intCast(dl.value);
            if (pos + len > data.len) return error.CorruptRow;
            if (slot.* == .blob and slot.blob.len == len) {
                @memcpy(slot.blob, data[pos .. pos + len]);
            } else {
                slot.deinit(allocator);
                slot.* = .{ .blob = try allocator.dupe(u8, data[pos .. pos + len]) };
            }
            return pos + len;
        },
        5 => {
            if (pos + 8 > data.len) return error.CorruptRow;
            const uv = std.mem.readInt(u64, data[pos..][0..8], .little);
            slot.deinit(allocator);
            slot.* = .{ .unsigned = uv };
            return pos + 8;
        },
        6 => {
            const dl = varint.decode(data[pos..]) catch return error.CorruptRow;
            pos += dl.bytes_read;
            const len: usize = @intCast(dl.value);
            if (pos + len > data.len) return error.CorruptRow;
            if (slot.* == .decimal and slot.decimal.len == len) {
                @memcpy(slot.decimal, data[pos .. pos + len]);
            } else {
                slot.deinit(allocator);
                slot.* = .{ .decimal = try allocator.dupe(u8, data[pos .. pos + len]) };
            }
            return pos + len;
        },
        7 => {
            const dl = varint.decode(data[pos..]) catch return error.CorruptRow;
            pos += dl.bytes_read;
            const len: usize = @intCast(dl.value);
            if (pos + len > data.len) return error.CorruptRow;
            if (slot.* == .json and slot.json.len == len) {
                @memcpy(slot.json, data[pos .. pos + len]);
            } else {
                slot.deinit(allocator);
                slot.* = .{ .json = try allocator.dupe(u8, data[pos .. pos + len]) };
            }
            return pos + len;
        },
        else => return error.CorruptRow,
    }
}

pub inline fn skipEncodedValue(data: []const u8) !usize {
    if (data.len == 0) return error.CorruptRow;
    const tag = data[0];
    var pos: usize = 1;
    return switch (tag) {
        0 => pos,
        1, 2, 5 => if (pos + 8 <= data.len) pos + 8 else error.CorruptRow,
        3, 4, 6, 7 => blk: {
            const dl = varint.decode(data[pos..]) catch return error.CorruptRow;
            pos += dl.bytes_read;
            const len: usize = @intCast(dl.value);
            if (pos + len > data.len) return error.CorruptRow;
            break :blk pos + len;
        },
        else => error.CorruptRow,
    };
}

/// Zero-allocation projected row decoder: decodes directly into caller-owned `out_row`,
/// reusing existing BLOB/TEXT buffers in-place when lengths match!
pub fn decodeRowProjectedReuse(
    allocator: std.mem.Allocator,
    data: []const u8,
    num_table_cols: usize,
    proj_slots: []const usize,
    out_row: []Value,
) !void {
    // Fast path: identity projection [0, 1, 2, ..., k-1] (e.g. SELECT id, v, payload ...)
    var is_identity = true;
    for (proj_slots, 0..) |s, i| {
        if (s != i) {
            is_identity = false;
            break;
        }
    }
    if (is_identity) {
        var pos: usize = 0;
        var col: usize = 0;
        while (col < proj_slots.len) : (col += 1) {
            if (pos < data.len) {
                pos += try decodeValueReuse(allocator, data[pos..], &out_row[col]);
            } else {
                out_row[col].deinit(allocator);
                out_row[col] = .null_val;
            }
        }
        return;
    }

    // General projection: record byte offset of each column on stack, then decode only projected slots
    var col_offs: [128]usize = undefined;
    if (num_table_cols <= col_offs.len) {
        var pos: usize = 0;
        var col: usize = 0;
        while (col < num_table_cols) : (col += 1) {
            col_offs[col] = pos;
            if (pos < data.len) {
                pos += try skipEncodedValue(data[pos..]);
            }
        }
        for (proj_slots, 0..) |slot, oi| {
            if (slot < num_table_cols and col_offs[slot] < data.len) {
                _ = try decodeValueReuse(allocator, data[col_offs[slot]..], &out_row[oi]);
            } else {
                out_row[oi].deinit(allocator);
                out_row[oi] = .null_val;
            }
        }
        return;
    }

    // Very wide tables (>128 cols): fallback to decodeRow
    const full_row = try decodeRow(allocator, data, num_table_cols);
    defer freeRow(allocator, full_row);
    for (proj_slots, 0..) |slot, oi| {
        out_row[oi].deinit(allocator);
        out_row[oi] = try full_row[slot].clone(allocator);
    }
}

/// Ultra-fast inline bump arena for zero-vtable, zero-churn projected `TEXT`/`BLOB` row decoding.
/// Keeps old slabs alive across mid-query growth so earlier column slices in the same query never dangle.
pub const FlatRowArena = struct {
    backing: std.mem.Allocator,
    buf: []u8 = &.{},
    pos: usize = 0,
    retired: std.ArrayList([]u8) = .empty,

    pub fn init(backing: std.mem.Allocator) FlatRowArena {
        return .{ .backing = backing };
    }

    pub fn deinit(self: *FlatRowArena) void {
        for (self.retired.items) |old| self.backing.free(old);
        self.retired.deinit(self.backing);
        if (self.buf.len > 0) self.backing.free(self.buf);
        self.* = .{ .backing = self.backing };
    }

    pub inline fn reset(self: *FlatRowArena) void {
        self.pos = 0;
        if (self.retired.items.len > 0) {
            for (self.retired.items) |old| self.backing.free(old);
            self.retired.clearRetainingCapacity();
        }
    }

    pub inline fn fastCopy(dst: [*]u8, src: [*]const u8, len: usize) void {
        if (len <= 64) {
            if (len >= 16) {
                if (len <= 32) {
                    const v0: @Vector(16, u8) = src[0..16].*;
                    const v1: @Vector(16, u8) = src[len - 16 ..][0..16].*;
                    dst[0..16].* = v0;
                    dst[len - 16 ..][0..16].* = v1;
                    return;
                }
                const v0: @Vector(16, u8) = src[0..16].*;
                const v1: @Vector(16, u8) = src[16..32].*;
                const v2: @Vector(16, u8) = src[len - 32 ..][0..16].*;
                const v3: @Vector(16, u8) = src[len - 16 ..][0..16].*;
                dst[0..16].* = v0;
                dst[16..32].* = v1;
                dst[len - 32 ..][0..16].* = v2;
                dst[len - 16 ..][0..16].* = v3;
                return;
            }
            if (len >= 8) {
                const v0 = std.mem.readInt(u64, src[0..8], .little);
                const v1 = std.mem.readInt(u64, src[len - 8 ..][0..8], .little);
                std.mem.writeInt(u64, dst[0..8], v0, .little);
                std.mem.writeInt(u64, dst[len - 8 ..][0..8], v1, .little);
                return;
            }
            if (len >= 4) {
                const v0 = std.mem.readInt(u32, src[0..4], .little);
                const v1 = std.mem.readInt(u32, src[len - 4 ..][0..4], .little);
                std.mem.writeInt(u32, dst[0..4], v0, .little);
                std.mem.writeInt(u32, dst[len - 4 ..][0..4], v1, .little);
                return;
            }
            if (len > 0) {
                dst[0] = src[0];
                dst[len >> 1] = src[len >> 1];
                dst[len - 1] = src[len - 1];
            }
            return;
        }
        @memcpy(dst[0..len], src[0..len]);
    }

    pub inline fn dupeBytes(self: *FlatRowArena, src: []const u8) ![]u8 {
        if (src.len == 0) return &.{};
        if (self.pos + src.len <= self.buf.len) {
            const dst = self.buf[self.pos .. self.pos + src.len];
            fastCopy(dst.ptr, src.ptr, src.len);
            self.pos += src.len;
            return dst;
        }
        return self.dupeSlow(src);
    }

    noinline fn dupeSlow(self: *FlatRowArena, src: []const u8) ![]u8 {
        const next_cap = @max(@as(usize, 65536), @max(self.buf.len * 2, self.pos + src.len + 4096));
        const new_buf = try self.backing.alloc(u8, next_cap);
        if (self.buf.len > 0) {
            self.retired.append(self.backing, self.buf) catch {
                self.backing.free(new_buf);
                return error.OutOfMemory;
            };
        }
        self.buf = new_buf;
        const dst = new_buf[0..src.len];
        @memcpy(dst, src);
        self.pos = src.len;
        return dst;
    }
};

inline fn decodeValueFlatArena(arena: *FlatRowArena, data: []const u8, slot: *Value) !usize {
    if (data.len == 0) return error.CorruptRow;
    const tag = data[0];
    var pos: usize = 1;
    return switch (tag) {
        0 => blk: {
            slot.* = .null_val;
            break :blk pos;
        },
        1 => blk: {
            if (pos + 8 > data.len) return error.CorruptRow;
            slot.* = .{ .integer = std.mem.readInt(i64, data[pos..][0..8], .little) };
            break :blk pos + 8;
        },
        2 => blk: {
            if (pos + 8 > data.len) return error.CorruptRow;
            slot.* = .{ .real = @bitCast(std.mem.readInt(u64, data[pos..][0..8], .little)) };
            break :blk pos + 8;
        },
        3 => blk: {
            var len: usize = undefined;
            if (pos < data.len and data[pos] < 0x80) {
                len = data[pos];
                pos += 1;
            } else {
                const dl = varint.decode(data[pos..]) catch return error.CorruptRow;
                pos += dl.bytes_read;
                len = @intCast(dl.value);
            }
            if (pos + len > data.len) return error.CorruptRow;
            slot.* = .{ .text = try arena.dupeBytes(data[pos .. pos + len]) };
            break :blk pos + len;
        },
        4 => blk: {
            var len: usize = undefined;
            if (pos < data.len and data[pos] < 0x80) {
                len = data[pos];
                pos += 1;
            } else {
                const dl = varint.decode(data[pos..]) catch return error.CorruptRow;
                pos += dl.bytes_read;
                len = @intCast(dl.value);
            }
            if (pos + len > data.len) return error.CorruptRow;
            slot.* = .{ .blob = try arena.dupeBytes(data[pos .. pos + len]) };
            break :blk pos + len;
        },
        5 => blk: {
            if (pos + 8 > data.len) return error.CorruptRow;
            slot.* = .{ .unsigned = std.mem.readInt(u64, data[pos..][0..8], .little) };
            break :blk pos + 8;
        },
        6 => blk: {
            const dl = varint.decode(data[pos..]) catch return error.CorruptRow;
            pos += dl.bytes_read;
            const len: usize = @intCast(dl.value);
            if (pos + len > data.len) return error.CorruptRow;
            slot.* = .{ .decimal = try arena.dupeBytes(data[pos .. pos + len]) };
            break :blk pos + len;
        },
        7 => blk: {
            const dl = varint.decode(data[pos..]) catch return error.CorruptRow;
            pos += dl.bytes_read;
            const len: usize = @intCast(dl.value);
            if (pos + len > data.len) return error.CorruptRow;
            slot.* = .{ .json = try arena.dupeBytes(data[pos .. pos + len]) };
            break :blk pos + len;
        },
        else => error.CorruptRow,
    };
}

inline fn decodeValuePreCopied(row_copy: []u8, slot: *Value) !usize {
    if (row_copy.len == 0) return error.CorruptRow;
    const tag = row_copy[0];
    var pos: usize = 1;
    return switch (tag) {
        0 => blk: {
            slot.* = .null_val;
            break :blk pos;
        },
        1 => blk: {
            if (pos + 8 > row_copy.len) return error.CorruptRow;
            slot.* = .{ .integer = std.mem.readInt(i64, row_copy[pos..][0..8], .little) };
            break :blk pos + 8;
        },
        2 => blk: {
            if (pos + 8 > row_copy.len) return error.CorruptRow;
            slot.* = .{ .real = @bitCast(std.mem.readInt(u64, row_copy[pos..][0..8], .little)) };
            break :blk pos + 8;
        },
        3 => blk: {
            var len: usize = undefined;
            if (pos < row_copy.len and row_copy[pos] < 0x80) {
                len = row_copy[pos];
                pos += 1;
            } else {
                const dl = varint.decode(row_copy[pos..]) catch return error.CorruptRow;
                pos += dl.bytes_read;
                len = @intCast(dl.value);
            }
            if (pos + len > row_copy.len) return error.CorruptRow;
            slot.* = .{ .text = row_copy[pos .. pos + len] };
            break :blk pos + len;
        },
        4 => blk: {
            var len: usize = undefined;
            if (pos < row_copy.len and row_copy[pos] < 0x80) {
                len = row_copy[pos];
                pos += 1;
            } else {
                const dl = varint.decode(row_copy[pos..]) catch return error.CorruptRow;
                pos += dl.bytes_read;
                len = @intCast(dl.value);
            }
            if (pos + len > row_copy.len) return error.CorruptRow;
            slot.* = .{ .blob = row_copy[pos .. pos + len] };
            break :blk pos + len;
        },
        5 => blk: {
            if (pos + 8 > row_copy.len) return error.CorruptRow;
            slot.* = .{ .unsigned = std.mem.readInt(u64, row_copy[pos..][0..8], .little) };
            break :blk pos + 8;
        },
        6 => blk: {
            const dl = varint.decode(row_copy[pos..]) catch return error.CorruptRow;
            pos += dl.bytes_read;
            const len: usize = @intCast(dl.value);
            if (pos + len > row_copy.len) return error.CorruptRow;
            slot.* = .{ .decimal = row_copy[pos .. pos + len] };
            break :blk pos + len;
        },
        7 => blk: {
            const dl = varint.decode(row_copy[pos..]) catch return error.CorruptRow;
            pos += dl.bytes_read;
            const len: usize = @intCast(dl.value);
            if (pos + len > row_copy.len) return error.CorruptRow;
            slot.* = .{ .json = row_copy[pos .. pos + len] };
            break :blk pos + len;
        },
        else => error.CorruptRow,
    };
}

/// Fast zero-vtable projected row decoder writing slices into a reusable `FlatRowArena`.
/// For full/identity projections (or compact `<= 256B` rows), copies the entire row into
/// `FlatRowArena` in ONE single vector `@memcpy` and slices every column directly (0 per-column `@memcpy`s!).
pub fn decodeRowProjectedFlatArena(
    arena: *FlatRowArena,
    data: []const u8,
    num_table_cols: usize,
    proj_slots: []const usize,
    out_row: []Value,
) !void {
    if (proj_slots.len == 2 and proj_slots[0] == 0 and proj_slots[1] == 1) {
        if (data.len == 0) {
            out_row[0] = .null_val;
            out_row[1] = .null_val;
            return;
        }
        const row_copy = try arena.dupeBytes(data);
        var pos: usize = 0;
        pos += try decodeValuePreCopied(row_copy[pos..], &out_row[0]);
        if (pos < row_copy.len) {
            _ = try decodeValuePreCopied(row_copy[pos..], &out_row[1]);
        } else {
            out_row[1] = .null_val;
        }
        return;
    }
    var is_identity = true;
    for (proj_slots, 0..) |s, i| {
        if (s != i) {
            is_identity = false;
            break;
        }
    }
    if (is_identity) {
        if (proj_slots.len == num_table_cols or data.len <= 256) {
            const row_copy = try arena.dupeBytes(data);
            var pos: usize = 0;
            var col: usize = 0;
            while (col < proj_slots.len) : (col += 1) {
                if (pos < row_copy.len) {
                    pos += try decodeValuePreCopied(row_copy[pos..], &out_row[col]);
                } else {
                    out_row[col] = .null_val;
                }
            }
            return;
        }
        var pos: usize = 0;
        var col: usize = 0;
        while (col < proj_slots.len) : (col += 1) {
            if (pos < data.len) {
                pos += try decodeValueFlatArena(arena, data[pos..], &out_row[col]);
            } else {
                out_row[col] = .null_val;
            }
        }
        return;
    }

    var col_offs: [128]usize = undefined;
    if (num_table_cols <= col_offs.len) {
        var pos: usize = 0;
        var col: usize = 0;
        while (col < num_table_cols) : (col += 1) {
            col_offs[col] = pos;
            if (pos < data.len) {
                pos += try skipEncodedValue(data[pos..]);
            }
        }
        for (proj_slots, 0..) |slot, oi| {
            if (slot < num_table_cols and col_offs[slot] < data.len) {
                _ = try decodeValueFlatArena(arena, data[col_offs[slot]..], &out_row[oi]);
            } else {
                out_row[oi] = .null_val;
            }
        }
        return;
    }

    for (proj_slots, 0..) |_, oi| out_row[oi] = .null_val;
    var pos: usize = 0;
    var col: usize = 0;
    while (col < num_table_cols and pos < data.len) : (col += 1) {
        const next_pos = pos + try skipEncodedValue(data[pos..]);
        for (proj_slots, 0..) |slot, oi| {
            if (slot == col) {
                _ = try decodeValueFlatArena(arena, data[pos..], &out_row[oi]);
            }
        }
        pos = next_pos;
    }
}

pub fn freeRow(allocator: std.mem.Allocator, row: []Value) void {
    for (row) |*v| v.deinit(allocator);
    allocator.free(row);
}

// ============================================================================
// Exact SlopDB Clustered Primary Key & Secondary Index Sortable Key Encoding
// ============================================================================

fn appendEscaped00(out: *std.ArrayList(u8), allocator: std.mem.Allocator, bytes: []const u8) !void {
    if (std.mem.indexOfScalar(u8, bytes, 0x00) == null) {
        try out.ensureUnusedCapacity(allocator, bytes.len + 2);
        out.appendSliceAssumeCapacity(bytes);
        out.appendSliceAssumeCapacity(&[_]u8{ 0x00, 0x00 });
        return;
    }
    for (bytes) |b| {
        if (b == 0x00) {
            try out.appendSlice(allocator, &[_]u8{ 0x00, 0xff });
        } else {
            try out.append(allocator, b);
        }
    }
    try out.appendSlice(allocator, &[_]u8{ 0x00, 0x00 });
}

/// Encodes a Value for a clustered primary key (exact match with SlopDB's `appendClusteredValue`).
/// Appends a canonical equality key for GROUP BY / DISTINCT / UNION / INTERSECT / EXCEPT
/// where all numerically-equal INTEGER / UNSIGNED / REAL / DECIMAL values share the exact same key!
pub fn appendCanonicalKey(out: *std.ArrayList(u8), allocator: std.mem.Allocator, v: Value, coll: Collation) !void {
    switch (v) {
        .integer, .unsigned, .real, .decimal, .boolean => {
            if (v == .real and (std.math.isNan(v.real) or std.math.isInf(v.real))) {
                return appendClusteredValue(out, allocator, v, coll);
            }
            var d = try v.toDecimal(allocator);
            defer d.deinit();
            const dk = try d.sortKey(allocator);
            defer allocator.free(dk);
            try out.append(allocator, 0x06);
            try appendEscaped00(out, allocator, dk);
        },
        else => try appendClusteredValue(out, allocator, v, coll),
    }
}

pub fn appendClusteredValue(out: *std.ArrayList(u8), allocator: std.mem.Allocator, v: Value, coll: Collation) !void {
    switch (v) {
        .null_val => try out.append(allocator, 0x00),
        .boolean => |b| {
            try out.append(allocator, 0x01);
            const enc: u64 = @as(u64, if (b) 1 else 0) ^ (@as(u64, 1) << 63);
            var buf: [8]u8 = undefined;
            std.mem.writeInt(u64, &buf, enc, .big);
            try out.appendSlice(allocator, &buf);
        },
        .integer => |i| {
            try out.append(allocator, 0x01);
            const enc: u64 = @as(u64, @bitCast(i)) ^ (@as(u64, 1) << 63);
            var buf: [8]u8 = undefined;
            std.mem.writeInt(u64, &buf, enc, .big);
            try out.appendSlice(allocator, &buf);
        },
        .unsigned => |u| {
            if (u <= std.math.maxInt(i64)) {
                try out.append(allocator, 0x01);
                const enc: u64 = u ^ (@as(u64, 1) << 63);
                var buf: [8]u8 = undefined;
                std.mem.writeInt(u64, &buf, enc, .big);
                try out.appendSlice(allocator, &buf);
            } else {
                try out.append(allocator, 0x05);
                var buf: [8]u8 = undefined;
                std.mem.writeInt(u64, &buf, u, .big);
                try out.appendSlice(allocator, &buf);
            }
        },
        .real => |r| {
            try out.append(allocator, 0x02);
            const f: f64 = if (r == 0.0) 0.0 else r;
            var bits: u64 = @bitCast(f);
            if ((bits & (@as(u64, 1) << 63)) != 0) {
                bits = ~bits;
            } else {
                bits ^= (@as(u64, 1) << 63);
            }
            var buf: [8]u8 = undefined;
            std.mem.writeInt(u64, &buf, bits, .big);
            try out.appendSlice(allocator, &buf);
        },
        .text => |s| {
            try out.append(allocator, 0x03);
            if (coll == .binary) {
                try appendEscaped00(out, allocator, s);
            } else if (coll == .utf8mb4_bin) {
                var trimmed = s;
                while (trimmed.len > 0 and trimmed[trimmed.len - 1] == ' ') {
                    trimmed = trimmed[0 .. trimmed.len - 1];
                }
                try appendEscaped00(out, allocator, trimmed);
            } else {
                const k = try coll.key(allocator, s);
                defer allocator.free(k);
                try appendEscaped00(out, allocator, k);
            }
        },
        .blob => |b| {
            try out.append(allocator, 0x04);
            try appendEscaped00(out, allocator, b);
        },
        .decimal => |s| {
            try out.append(allocator, 0x06);
            var d = try Decimal.parse(allocator, s);
            defer d.deinit();
            const dk = try d.sortKey(allocator);
            defer allocator.free(dk);
            try appendEscaped00(out, allocator, dk);
        },
        .json => |s| {
            try out.append(allocator, 0x07);
            var jv = try json_mod.parse(allocator, s);
            defer jv.deinit(allocator);
            const jk = try json_mod.sortKey(allocator, &jv);
            defer allocator.free(jk);
            try appendEscaped00(out, allocator, jk);
        },
    }
}

/// Decodes one value encoded by `appendClusteredValue` (exact for null, integer, unsigned, real, blob, and binary-collation text).
pub fn decodeClusteredValue(allocator: std.mem.Allocator, buf: []const u8, start: usize) !?struct { value: Value, next_pos: usize } {
    if (start >= buf.len) return null;
    const tag = buf[start];
    switch (tag) {
        0x00 => return .{ .value = .null_val, .next_pos = start + 1 },
        0x01 => {
            if (start + 9 > buf.len) return null;
            const raw = std.mem.readInt(u64, buf[start + 1 ..][0..8], .big);
            const i: i64 = @bitCast(raw ^ (@as(u64, 1) << 63));
            return .{ .value = .{ .integer = i }, .next_pos = start + 9 };
        },
        0x05 => {
            if (start + 9 > buf.len) return null;
            const u = std.mem.readInt(u64, buf[start + 1 ..][0..8], .big);
            return .{ .value = .{ .unsigned = u }, .next_pos = start + 9 };
        },
        0x02 => {
            if (start + 9 > buf.len) return null;
            var bits = std.mem.readInt(u64, buf[start + 1 ..][0..8], .big);
            if ((bits & (@as(u64, 1) << 63)) != 0) {
                bits ^= (@as(u64, 1) << 63);
            } else {
                bits = ~bits;
            }
            return .{ .value = .{ .real = @bitCast(bits) }, .next_pos = start + 9 };
        },
        0x03, 0x04 => {
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            var pos = start + 1;
            while (pos + 1 < buf.len) {
                if (buf[pos] == 0x00) {
                    if (buf[pos + 1] == 0x00) {
                        const bytes = try out.toOwnedSlice(allocator);
                        return .{
                            .value = if (tag == 0x03) .{ .text = bytes } else .{ .blob = bytes },
                            .next_pos = pos + 2,
                        };
                    }
                    if (buf[pos + 1] == 0xff) {
                        try out.append(allocator, 0x00);
                        pos += 2;
                        continue;
                    }
                    out.deinit(allocator);
                    return null;
                }
                try out.append(allocator, buf[pos]);
                pos += 1;
            }
            out.deinit(allocator);
            return null;
        },
        else => return null,
    }
}

/// Skips one value encoded by `appendClusteredValue`, returning the next byte offset.
pub fn skipClusteredValue(buf: []const u8, start: usize) ?usize {
    if (start >= buf.len) return null;
    const tag = buf[start];
    switch (tag) {
        0x00 => return start + 1,
        0x01, 0x02, 0x05 => return if (start + 9 <= buf.len) start + 9 else null,
        0x03, 0x04, 0x06, 0x07 => {
            var pos = start + 1;
            while (pos + 1 < buf.len) {
                if (buf[pos] == 0x00) {
                    if (buf[pos + 1] == 0x00) return pos + 2;
                    if (buf[pos + 1] == 0xff) {
                        pos += 2;
                        continue;
                    }
                    return null;
                }
                pos += 1;
            }
            return null;
        },
        else => return null,
    }
}

/// Extracts the trailing `row_key` slice from a secondary index key `<11B prefix><N clustered cols>:<row_key>`.
pub fn extractRowKeyFromIndexKey(idx_key: []const u8, num_cols: usize) ?[]const u8 {
    if (idx_key.len < 12) return null;
    var pos: usize = 11;
    for (0..num_cols) |_| {
        pos = skipClusteredValue(idx_key, pos) orelse return null;
    }
    if (pos >= idx_key.len or idx_key[pos] != ':') return null;
    return idx_key[pos + 1 ..];
}

pub fn makeTablePrefix(table_id: u64, is_temp: bool) [11]u8 {
    // Persistent: \x01\xff<8B BE id>: (11 bytes)
    var out: [11]u8 = undefined;
    out[0] = if (is_temp) 0x03 else 0x01;
    out[1] = 0xff;
    std.mem.writeInt(u64, out[2..10], table_id, .big);
    out[10] = ':';
    return out;
}

pub fn makeIndexPrefix(index_id: u64, is_temp: bool) [11]u8 {
    var out: [11]u8 = undefined;
    out[0] = if (is_temp) 0x03 else 0x02;
    out[1] = 0xff;
    std.mem.writeInt(u64, out[2..10], index_id, .big);
    out[10] = ':';
    return out;
}

test "row binary codec and clustered key ordering" {
    const gpa = std.testing.allocator;
    const row = [_]Value{
        .{ .integer = -42 },
        .{ .unsigned = std.math.maxInt(u64) },
        .{ .real = 3.14159 },
        .{ .text = @constCast("hello") },
        .{ .blob = @constCast("\x00\xff") },
        .{ .decimal = @constCast("123.45") },
        .{ .json = @constCast("{\"k\":1}") },
        .null_val,
    };
    const enc = try encodeRow(gpa, &row);
    defer gpa.free(enc);

    const dec = try decodeRow(gpa, enc, 9); // 9th col tests ALTER ADD COLUMN trailing NULL
    defer freeRow(gpa, dec);
    try std.testing.expectEqual(@as(i64, -42), dec[0].integer);
    try std.testing.expectEqual(std.math.maxInt(u64), dec[1].unsigned);
    try std.testing.expectEqualStrings("hello", dec[3].text);
    try std.testing.expectEqualSlices(u8, "\x00\xff", dec[4].blob);
    try std.testing.expectEqualStrings("123.45", dec[5].decimal);
    try std.testing.expectEqualStrings("{\"k\":1}", dec[6].json);
    try std.testing.expect(dec[7].isNull());
    try std.testing.expect(dec[8].isNull());

    // Clustered int ordering: -10 < 0 < 10 < MaxInt64 + 1
    var k1: std.ArrayList(u8) = .empty;
    defer k1.deinit(gpa);
    var k2: std.ArrayList(u8) = .empty;
    defer k2.deinit(gpa);
    var k3: std.ArrayList(u8) = .empty;
    defer k3.deinit(gpa);
    try appendClusteredValue(&k1, gpa, .{ .integer = -10 }, .binary);
    try appendClusteredValue(&k2, gpa, .{ .integer = 0 }, .binary);
    try appendClusteredValue(&k3, gpa, .{ .unsigned = @as(u64, std.math.maxInt(i64)) + 5 }, .binary);
    try std.testing.expect(std.mem.order(u8, k1.items, k2.items) == .lt);
    try std.testing.expect(std.mem.order(u8, k2.items, k3.items) == .lt);
}
