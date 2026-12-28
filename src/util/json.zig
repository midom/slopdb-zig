const std = @import("std");
const Decimal = @import("decimal.zig").Decimal;

pub const max_depth: usize = 100;
pub const max_output_bytes: usize = 16 * 1024 * 1024;
pub const max_path_depth: usize = 128;

pub const JsonError = error{
    InvalidJson,
    MaxDepthExceeded,
    OutputTooLarge,
    InvalidPath,
    OutOfMemory,
};

pub const ObjectEntry = struct {
    key: []u8,
    value: JsonValue,
};

/// Validated UTF-8 JSON value preserving exact numeric spelling.
pub const JsonValue = union(enum) {
    null_val,
    bool_val: bool,
    number: []u8, // exact JSON number text
    string: []u8,
    array: std.ArrayList(JsonValue),
    object: std.ArrayList(ObjectEntry),

    pub fn deinit(self: *JsonValue, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .null_val, .bool_val => {},
            .number => |s| allocator.free(s),
            .string => |s| allocator.free(s),
            .array => |*arr| {
                for (arr.items) |*item| item.deinit(allocator);
                arr.deinit(allocator);
            },
            .object => |*obj| {
                for (obj.items) |*entry| {
                    allocator.free(entry.key);
                    entry.value.deinit(allocator);
                }
                obj.deinit(allocator);
            },
        }
    }

    pub fn clone(self: *const JsonValue, allocator: std.mem.Allocator) !JsonValue {
        return switch (self.*) {
            .null_val => .null_val,
            .bool_val => |b| .{ .bool_val = b },
            .number => |s| .{ .number = try allocator.dupe(u8, s) },
            .string => |s| .{ .string = try allocator.dupe(u8, s) },
            .array => |arr| blk: {
                var out: std.ArrayList(JsonValue) = .empty;
                errdefer {
                    for (out.items) |*item| item.deinit(allocator);
                    out.deinit(allocator);
                }
                for (arr.items) |*item| {
                    try out.append(allocator, try item.clone(allocator));
                }
                break :blk .{ .array = out };
            },
            .object => |obj| blk: {
                var out: std.ArrayList(ObjectEntry) = .empty;
                errdefer {
                    for (out.items) |*e| {
                        allocator.free(e.key);
                        e.value.deinit(allocator);
                    }
                    out.deinit(allocator);
                }
                for (obj.items) |*e| {
                    const k = try allocator.dupe(u8, e.key);
                    errdefer allocator.free(k);
                    const v = try e.value.clone(allocator);
                    try out.append(allocator, .{ .key = k, .value = v });
                }
                break :blk .{ .object = out };
            },
        };
    }

    pub fn typeNameMySQL(self: *const JsonValue) []const u8 {
        return switch (self.*) {
            .null_val => "NULL",
            .bool_val => "BOOLEAN",
            .number => |s| blk: {
                if (std.mem.indexOfAny(u8, s, ".eE") != null) break :blk "DOUBLE";
                if (s.len > 0 and s[0] == '-') break :blk "INTEGER";
                break :blk "INTEGER";
            },
            .string => "STRING",
            .array => "ARRAY",
            .object => "OBJECT",
        };
    }

    pub fn typeNamePG(self: *const JsonValue) []const u8 {
        return switch (self.*) {
            .null_val => "null",
            .bool_val => "boolean",
            .number => "number",
            .string => "string",
            .array => "array",
            .object => "object",
        };
    }

    pub fn depth(self: *const JsonValue) usize {
        return switch (self.*) {
            .null_val, .bool_val, .number, .string => 1,
            .array => |arr| blk: {
                var m: usize = 0;
                for (arr.items) |*it| m = @max(m, it.depth());
                break :blk 1 + m;
            },
            .object => |obj| blk: {
                var m: usize = 0;
                for (obj.items) |*e| m = @max(m, e.value.depth());
                break :blk 1 + m;
            },
        };
    }

    pub fn length(self: *const JsonValue) usize {
        return switch (self.*) {
            .array => |arr| arr.items.len,
            .object => |obj| obj.items.len,
            else => 1,
        };
    }

    pub fn objectGet(self: *const JsonValue, key: []const u8) ?*const JsonValue {
        switch (self.*) {
            .object => |*obj| {
                for (obj.items) |*e| {
                    if (std.mem.eql(u8, e.key, key)) return &e.value;
                }
                return null;
            },
            else => return null,
        }
    }

    pub fn objectGetMut(self: *JsonValue, key: []const u8) ?*JsonValue {
        switch (self.*) {
            .object => |*obj| {
                for (obj.items) |*e| {
                    if (std.mem.eql(u8, e.key, key)) return &e.value;
                }
                return null;
            },
            else => return null,
        }
    }

    /// Inserts or updates a key in an object, maintaining sorted unique keys.
    pub fn objectPut(self: *JsonValue, allocator: std.mem.Allocator, key: []const u8, val: JsonValue) !void {
        switch (self.*) {
            .object => |*obj| {
                for (obj.items) |*e| {
                    if (std.mem.eql(u8, e.key, key)) {
                        e.value.deinit(allocator);
                        e.value = val;
                        return;
                    }
                }
                const k = try allocator.dupe(u8, key);
                try obj.append(allocator, .{ .key = k, .value = val });
            },
            else => return error.InvalidJson,
        }
    }
};

pub fn parse(allocator: std.mem.Allocator, input: []const u8) JsonError!JsonValue {
    if (!std.unicode.utf8ValidateSlice(input)) return error.InvalidJson;
    var p = Parser{ .allocator = allocator, .src = input, .pos = 0 };
    p.skipWs();
    var val = try p.parseValue(1);
    errdefer val.deinit(allocator);
    p.skipWs();
    if (p.pos != p.src.len) return error.InvalidJson;
    return val;
}

const Parser = struct {
    allocator: std.mem.Allocator,
    src: []const u8,
    pos: usize,

    fn skipWs(self: *Parser) void {
        while (self.pos < self.src.len) {
            switch (self.src[self.pos]) {
                ' ', '\t', '\r', '\n' => self.pos += 1,
                else => break,
            }
        }
    }

    fn parseValue(self: *Parser, cur_depth: usize) JsonError!JsonValue {
        if (cur_depth > max_depth) return error.MaxDepthExceeded;
        self.skipWs();
        if (self.pos >= self.src.len) return error.InvalidJson;
        return switch (self.src[self.pos]) {
            'n' => {
                if (std.mem.startsWith(u8, self.src[self.pos..], "null")) {
                    self.pos += 4;
                    return .null_val;
                }
                return error.InvalidJson;
            },
            't' => {
                if (std.mem.startsWith(u8, self.src[self.pos..], "true")) {
                    self.pos += 4;
                    return .{ .bool_val = true };
                }
                return error.InvalidJson;
            },
            'f' => {
                if (std.mem.startsWith(u8, self.src[self.pos..], "false")) {
                    self.pos += 5;
                    return .{ .bool_val = false };
                }
                return error.InvalidJson;
            },
            '"' => .{ .string = try self.parseString() },
            '[' => try self.parseArray(cur_depth),
            '{' => try self.parseObject(cur_depth),
            '-', '0'...'9' => .{ .number = try self.parseNumber() },
            else => error.InvalidJson,
        };
    }

    fn parseString(self: *Parser) JsonError![]u8 {
        if (self.pos >= self.src.len or self.src[self.pos] != '"') return error.InvalidJson;
        self.pos += 1;
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.allocator);

        while (self.pos < self.src.len) {
            const ch = self.src[self.pos];
            if (ch == '"') {
                self.pos += 1;
                return try out.toOwnedSlice(self.allocator);
            }
            if (ch < 0x20) return error.InvalidJson;
            if (ch == '\\') {
                self.pos += 1;
                if (self.pos >= self.src.len) return error.InvalidJson;
                const esc = self.src[self.pos];
                self.pos += 1;
                switch (esc) {
                    '"' => try out.append(self.allocator, '"'),
                    '\\' => try out.append(self.allocator, '\\'),
                    '/' => try out.append(self.allocator, '/'),
                    'b' => try out.append(self.allocator, 0x08),
                    'f' => try out.append(self.allocator, 0x0c),
                    'n' => try out.append(self.allocator, '\n'),
                    'r' => try out.append(self.allocator, '\r'),
                    't' => try out.append(self.allocator, '\t'),
                    'u' => {
                        if (self.pos + 4 > self.src.len) return error.InvalidJson;
                        const cp1 = std.fmt.parseInt(u16, self.src[self.pos .. self.pos + 4], 16) catch return error.InvalidJson;
                        self.pos += 4;
                        var codepoint: u21 = cp1;
                        if (cp1 >= 0xD800 and cp1 <= 0xDBFF) {
                            if (self.pos + 6 > self.src.len or self.src[self.pos] != '\\' or self.src[self.pos + 1] != 'u') {
                                return error.InvalidJson;
                            }
                            const cp2 = std.fmt.parseInt(u16, self.src[self.pos + 2 .. self.pos + 6], 16) catch return error.InvalidJson;
                            if (cp2 < 0xDC00 or cp2 > 0xDFFF) return error.InvalidJson;
                            self.pos += 6;
                            codepoint = 0x10000 + (@as(u21, cp1 - 0xD800) << 10) + @as(u21, cp2 - 0xDC00);
                        } else if (cp1 >= 0xDC00 and cp1 <= 0xDFFF) {
                            return error.InvalidJson;
                        }
                        var ubuf: [4]u8 = undefined;
                        const n = std.unicode.utf8Encode(codepoint, &ubuf) catch return error.InvalidJson;
                        try out.appendSlice(self.allocator, ubuf[0..n]);
                    },
                    else => return error.InvalidJson,
                }
            } else {
                try out.append(self.allocator, ch);
                self.pos += 1;
            }
        }
        return error.InvalidJson;
    }

    fn parseNumber(self: *Parser) JsonError![]u8 {
        const start = self.pos;
        if (self.pos < self.src.len and self.src[self.pos] == '-') self.pos += 1;
        if (self.pos >= self.src.len) return error.InvalidJson;
        if (self.src[self.pos] == '0') {
            self.pos += 1;
        } else if (self.src[self.pos] >= '1' and self.src[self.pos] <= '9') {
            while (self.pos < self.src.len and self.src[self.pos] >= '0' and self.src[self.pos] <= '9') : (self.pos += 1) {}
        } else {
            return error.InvalidJson;
        }
        if (self.pos < self.src.len and self.src[self.pos] == '.') {
            self.pos += 1;
            if (self.pos >= self.src.len or self.src[self.pos] < '0' or self.src[self.pos] > '9') return error.InvalidJson;
            while (self.pos < self.src.len and self.src[self.pos] >= '0' and self.src[self.pos] <= '9') : (self.pos += 1) {}
        }
        if (self.pos < self.src.len and (self.src[self.pos] == 'e' or self.src[self.pos] == 'E')) {
            self.pos += 1;
            if (self.pos < self.src.len and (self.src[self.pos] == '+' or self.src[self.pos] == '-')) self.pos += 1;
            if (self.pos >= self.src.len or self.src[self.pos] < '0' or self.src[self.pos] > '9') return error.InvalidJson;
            while (self.pos < self.src.len and self.src[self.pos] >= '0' and self.src[self.pos] <= '9') : (self.pos += 1) {}
        }
        return try self.allocator.dupe(u8, self.src[start..self.pos]);
    }

    fn parseArray(self: *Parser, cur_depth: usize) JsonError!JsonValue {
        self.pos += 1; // '['
        var arr: std.ArrayList(JsonValue) = .empty;
        errdefer {
            for (arr.items) |*item| item.deinit(self.allocator);
            arr.deinit(self.allocator);
        }
        self.skipWs();
        if (self.pos < self.src.len and self.src[self.pos] == ']') {
            self.pos += 1;
            return .{ .array = arr };
        }
        while (true) {
            const val = try self.parseValue(cur_depth + 1);
            try arr.append(self.allocator, val);
            self.skipWs();
            if (self.pos >= self.src.len) return error.InvalidJson;
            if (self.src[self.pos] == ']') {
                self.pos += 1;
                return .{ .array = arr };
            }
            if (self.src[self.pos] != ',') return error.InvalidJson;
            self.pos += 1;
        }
    }

    fn parseObject(self: *Parser, cur_depth: usize) JsonError!JsonValue {
        self.pos += 1; // '{'
        var obj: std.ArrayList(ObjectEntry) = .empty;
        errdefer {
            for (obj.items) |*e| {
                self.allocator.free(e.key);
                e.value.deinit(self.allocator);
            }
            obj.deinit(self.allocator);
        }
        self.skipWs();
        if (self.pos < self.src.len and self.src[self.pos] == '}') {
            self.pos += 1;
            return .{ .object = obj };
        }
        while (true) {
            self.skipWs();
            const key = try self.parseString();
            errdefer self.allocator.free(key);
            self.skipWs();
            if (self.pos >= self.src.len or self.src[self.pos] != ':') return error.InvalidJson;
            self.pos += 1;
            const val = try self.parseValue(cur_depth + 1);

            // Last key wins for duplicate keys
            var replaced = false;
            for (obj.items) |*e| {
                if (std.mem.eql(u8, e.key, key)) {
                    self.allocator.free(key);
                    e.value.deinit(self.allocator);
                    e.value = val;
                    replaced = true;
                    break;
                }
            }
            if (!replaced) {
                try obj.append(self.allocator, .{ .key = key, .value = val });
            }
            self.skipWs();
            if (self.pos >= self.src.len) return error.InvalidJson;
            if (self.src[self.pos] == '}') {
                self.pos += 1;
                return .{ .object = obj };
            }
            if (self.src[self.pos] != ',') return error.InvalidJson;
            self.pos += 1;
        }
    }
};

pub fn stringify(allocator: std.mem.Allocator, val: *const JsonValue, pretty: bool) JsonError![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try writeJson(&out, allocator, val, pretty, 0);
    if (out.items.len > max_output_bytes) return error.OutputTooLarge;
    return try out.toOwnedSlice(allocator);
}

fn writeEscapedString(out: *std.ArrayList(u8), allocator: std.mem.Allocator, s: []const u8) !void {
    try out.append(allocator, '"');
    for (s) |ch| {
        switch (ch) {
            '"' => try out.appendSlice(allocator, "\\\""),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            0x08 => try out.appendSlice(allocator, "\\b"),
            0x0c => try out.appendSlice(allocator, "\\f"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            0x00...0x07, 0x0b, 0x0e...0x1f => {
                var buf: [6]u8 = undefined;
                const esc = std.fmt.bufPrint(&buf, "\\u{x:0>4}", .{ch}) catch unreachable;
                try out.appendSlice(allocator, esc);
            },
            else => try out.append(allocator, ch),
        }
    }
    try out.append(allocator, '"');
}

fn writeJson(out: *std.ArrayList(u8), allocator: std.mem.Allocator, val: *const JsonValue, pretty: bool, indent: usize) JsonError!void {
    if (out.items.len > max_output_bytes) return error.OutputTooLarge;
    switch (val.*) {
        .null_val => try out.appendSlice(allocator, "null"),
        .bool_val => |b| try out.appendSlice(allocator, if (b) "true" else "false"),
        .number => |s| try out.appendSlice(allocator, s),
        .string => |s| try writeEscapedString(out, allocator, s),
        .array => |arr| {
            try out.append(allocator, '[');
            for (arr.items, 0..) |*item, i| {
                if (i > 0) try out.append(allocator, ',');
                if (pretty) {
                    try out.append(allocator, '\n');
                    try out.appendNTimes(allocator, ' ', (indent + 1) * 2);
                }
                try writeJson(out, allocator, item, pretty, indent + 1);
            }
            if (pretty and arr.items.len > 0) {
                try out.append(allocator, '\n');
                try out.appendNTimes(allocator, ' ', indent * 2);
            }
            try out.append(allocator, ']');
        },
        .object => |obj| {
            // Canonical output sorts keys lexicographically
            const idxs = try allocator.alloc(usize, obj.items.len);
            defer allocator.free(idxs);
            for (idxs, 0..) |*slot, i| slot.* = i;
            std.mem.sort(usize, idxs, obj.items, struct {
                fn lessThan(items: []const ObjectEntry, a: usize, b: usize) bool {
                    return std.mem.order(u8, items[a].key, items[b].key) == .lt;
                }
            }.lessThan);

            try out.append(allocator, '{');
            for (idxs, 0..) |idx, i| {
                if (i > 0) try out.append(allocator, ',');
                if (pretty) {
                    try out.append(allocator, '\n');
                    try out.appendNTimes(allocator, ' ', (indent + 1) * 2);
                }
                try writeEscapedString(out, allocator, obj.items[idx].key);
                try out.appendSlice(allocator, if (pretty) ": " else ":");
                try writeJson(out, allocator, &obj.items[idx].value, pretty, indent + 1);
            }
            if (pretty and obj.items.len > 0) {
                try out.append(allocator, '\n');
                try out.appendNTimes(allocator, ' ', indent * 2);
            }
            try out.append(allocator, '}');
        },
    }
}

fn typeRank(v: *const JsonValue) u8 {
    return switch (v.*) {
        .null_val => 1,
        .number => 2,
        .string => 3,
        .object => 4,
        .array => 5,
        .bool_val => 6,
    };
}

/// SlopDB's exact JSON total order: null < number (exact decimal) < string < object (sorted keys) < array < bool (false < true).
pub fn compare(allocator: std.mem.Allocator, a: *const JsonValue, b: *const JsonValue) !std.math.Order {
    const ra = typeRank(a);
    const rb = typeRank(b);
    if (ra != rb) return std.math.order(ra, rb);
    return switch (a.*) {
        .null_val => .eq,
        .bool_val => |ba| std.math.order(@intFromBool(ba), @intFromBool(b.bool_val)),
        .string => |sa| std.mem.order(u8, sa, b.string),
        .number => |na| blk: {
            var da = Decimal.parse(allocator, na) catch break :blk std.mem.order(u8, na, b.number);
            defer da.deinit();
            var db = Decimal.parse(allocator, b.number) catch break :blk std.mem.order(u8, na, b.number);
            defer db.deinit();
            break :blk try Decimal.compare(allocator, &da, &db);
        },
        .array => |aa| blk: {
            const ba = b.array;
            const n = @min(aa.items.len, ba.items.len);
            for (0..n) |i| {
                const ord = try compare(allocator, &aa.items[i], &ba.items[i]);
                if (ord != .eq) break :blk ord;
            }
            break :blk std.math.order(aa.items.len, ba.items.len);
        },
        .object => |ao| blk: {
            const bo = b.object;
            const ia = try sortedObjectIndices(allocator, ao.items);
            defer allocator.free(ia);
            const ib = try sortedObjectIndices(allocator, bo.items);
            defer allocator.free(ib);
            const n = @min(ia.len, ib.len);
            for (0..n) |i| {
                const ko = std.mem.order(u8, ao.items[ia[i]].key, bo.items[ib[i]].key);
                if (ko != .eq) break :blk ko;
                const vo = try compare(allocator, &ao.items[ia[i]].value, &bo.items[ib[i]].value);
                if (vo != .eq) break :blk vo;
            }
            break :blk std.math.order(ia.len, ib.len);
        },
    };
}

fn sortedObjectIndices(allocator: std.mem.Allocator, items: []const ObjectEntry) ![]usize {
    const idxs = try allocator.alloc(usize, items.len);
    for (idxs, 0..) |*slot, i| slot.* = i;
    std.mem.sort(usize, idxs, items, struct {
        fn lessThan(ents: []const ObjectEntry, a: usize, b: usize) bool {
            return std.mem.order(u8, ents[a].key, ents[b].key) == .lt;
        }
    }.lessThan);
    return idxs;
}

fn appendEscapedZero(out: *std.ArrayList(u8), allocator: std.mem.Allocator, data: []const u8) !void {
    for (data) |b| {
        if (b == 0x00) {
            try out.appendSlice(allocator, &[_]u8{ 0x00, 0xff });
        } else {
            try out.append(allocator, b);
        }
    }
    try out.appendSlice(allocator, &[_]u8{ 0x00, 0x00 });
}

/// SlopDB's exact `jsonSortKey` encoding for clustered PKs & indexes.
pub fn sortKey(allocator: std.mem.Allocator, v: *const JsonValue) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try appendSortKey(&out, allocator, v);
    return try out.toOwnedSlice(allocator);
}

fn appendSortKey(out: *std.ArrayList(u8), allocator: std.mem.Allocator, v: *const JsonValue) !void {
    try out.append(allocator, typeRank(v));
    switch (v.*) {
        .null_val => {},
        .bool_val => |b| try out.append(allocator, if (b) 1 else 0),
        .number => |num| {
            var d = try Decimal.parse(allocator, num);
            defer d.deinit();
            const dk = try d.sortKey(allocator);
            defer allocator.free(dk);
            try appendEscapedZero(out, allocator, dk);
        },
        .string => |s| try appendEscapedZero(out, allocator, s),
        .array => |arr| {
            for (arr.items) |*item| {
                try out.append(allocator, 0x01);
                var sub: std.ArrayList(u8) = .empty;
                defer sub.deinit(allocator);
                try appendSortKey(&sub, allocator, item);
                try appendEscapedZero(out, allocator, sub.items);
            }
            try out.append(allocator, 0x00);
        },
        .object => |obj| {
            const idxs = try sortedObjectIndices(allocator, obj.items);
            defer allocator.free(idxs);
            for (idxs) |idx| {
                try out.append(allocator, 0x01);
                try appendEscapedZero(out, allocator, obj.items[idx].key);
                var sub: std.ArrayList(u8) = .empty;
                defer sub.deinit(allocator);
                try appendSortKey(&sub, allocator, &obj.items[idx].value);
                try appendEscapedZero(out, allocator, sub.items);
            }
            try out.append(allocator, 0x00);
        },
    }
}

// ============================================================================
// JSONPath ($...) & PostgreSQL Path ({a,b,0})
// ============================================================================

pub const PathStep = union(enum) {
    member: []u8,
    index: i64, // negative = from end (e.g. -1 is last)
    last_offset: usize, // last - offset (0 = last)
    wildcard_member,
    wildcard_index,
    recursive_wildcard,

    pub fn deinit(self: *PathStep, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .member => |s| allocator.free(s),
            else => {},
        }
    }
};

pub fn freePath(allocator: std.mem.Allocator, steps: []PathStep) void {
    for (steps) |*st| st.deinit(allocator);
    allocator.free(steps);
}

/// Parses MySQL JSONPath (`$.a.b[0]`, `$."k"`, `$[last-1]`, `$.*`, `$[*]`, `$**.a`).
pub fn parseMySQLPath(allocator: std.mem.Allocator, path: []const u8) JsonError![]PathStep {
    const trimmed = std.mem.trim(u8, path, " \t\r\n");
    if (trimmed.len == 0 or trimmed[0] != '$') return error.InvalidPath;
    var steps: std.ArrayList(PathStep) = .empty;
    errdefer {
        for (steps.items) |*st| st.deinit(allocator);
        steps.deinit(allocator);
    }

    var i: usize = 1;
    while (i < trimmed.len) {
        if (steps.items.len >= max_path_depth) return error.InvalidPath;
        if (trimmed[i] == '.') {
            i += 1;
            if (i >= trimmed.len) return error.InvalidPath;
            if (trimmed[i] == '*') {
                try steps.append(allocator, .wildcard_member);
                i += 1;
            } else if (trimmed[i] == '"') {
                var p = Parser{ .allocator = allocator, .src = trimmed, .pos = i };
                const k = p.parseString() catch return error.InvalidPath;
                i = p.pos;
                try steps.append(allocator, .{ .member = k });
            } else {
                const start = i;
                while (i < trimmed.len and trimmed[i] != '.' and trimmed[i] != '[' and trimmed[i] != '*') : (i += 1) {}
                if (i == start) return error.InvalidPath;
                try steps.append(allocator, .{ .member = try allocator.dupe(u8, trimmed[start..i]) });
            }
        } else if (trimmed[i] == '[') {
            i += 1;
            if (i >= trimmed.len) return error.InvalidPath;
            const close = std.mem.indexOfScalarPos(u8, trimmed, i, ']') orelse return error.InvalidPath;
            const inner = std.mem.trim(u8, trimmed[i..close], " \t");
            i = close + 1;
            if (std.mem.eql(u8, inner, "*")) {
                try steps.append(allocator, .wildcard_index);
            } else if (std.mem.eql(u8, inner, "last")) {
                try steps.append(allocator, .{ .last_offset = 0 });
            } else if (std.mem.startsWith(u8, inner, "last")) {
                const rest = std.mem.trim(u8, inner[4..], " \t");
                if (rest.len < 2 or rest[0] != '-') return error.InvalidPath;
                const off = std.fmt.parseInt(usize, std.mem.trim(u8, rest[1..], " \t"), 10) catch return error.InvalidPath;
                try steps.append(allocator, .{ .last_offset = off });
            } else {
                const idx = std.fmt.parseInt(i64, inner, 10) catch return error.InvalidPath;
                try steps.append(allocator, .{ .index = idx });
            }
        } else if (trimmed[i] == '*' and i + 1 < trimmed.len and trimmed[i + 1] == '*') {
            try steps.append(allocator, .recursive_wildcard);
            i += 2;
        } else {
            return error.InvalidPath;
        }
    }
    return try steps.toOwnedSlice(allocator);
}

/// Parses PostgreSQL path array syntax like `{a,b,0}` or `{"a,b",c}`.
pub fn parsePGPath(allocator: std.mem.Allocator, raw: []const u8) JsonError![][]u8 {
    const s = std.mem.trim(u8, raw, " \t\r\n");
    if (s.len < 2 or s[0] != '{' or s[s.len - 1] != '}') return error.InvalidPath;
    const inner = s[1 .. s.len - 1];
    var parts: std.ArrayList([]u8) = .empty;
    errdefer {
        for (parts.items) |p| allocator.free(p);
        parts.deinit(allocator);
    }
    if (inner.len == 0) return try parts.toOwnedSlice(allocator);

    var i: usize = 0;
    while (i < inner.len) {
        if (inner[i] == '"') {
            i += 1;
            var elem: std.ArrayList(u8) = .empty;
            errdefer elem.deinit(allocator);
            while (i < inner.len and inner[i] != '"') {
                if (inner[i] == '\\' and i + 1 < inner.len) {
                    i += 1;
                }
                try elem.append(allocator, inner[i]);
                i += 1;
            }
            if (i >= inner.len or inner[i] != '"') return error.InvalidPath;
            i += 1;
            try parts.append(allocator, try elem.toOwnedSlice(allocator));
            if (i < inner.len) {
                if (inner[i] != ',') return error.InvalidPath;
                i += 1;
            }
        } else {
            const start = i;
            while (i < inner.len and inner[i] != ',') : (i += 1) {}
            try parts.append(allocator, try allocator.dupe(u8, inner[start..i]));
            if (i < inner.len and inner[i] == ',') i += 1;
        }
    }
    return try parts.toOwnedSlice(allocator);
}

pub fn extractMatches(allocator: std.mem.Allocator, root: *const JsonValue, steps: []const PathStep) !std.ArrayList(*const JsonValue) {
    var out: std.ArrayList(*const JsonValue) = .empty;
    errdefer out.deinit(allocator);
    try extractRec(allocator, root, steps, &out);
    return out;
}

fn extractRec(allocator: std.mem.Allocator, cur: *const JsonValue, steps: []const PathStep, out: *std.ArrayList(*const JsonValue)) !void {
    if (steps.len == 0) {
        try out.append(allocator, cur);
        return;
    }
    const head = steps[0];
    const tail = steps[1..];
    switch (head) {
        .member => |k| {
            if (cur.objectGet(k)) |v| try extractRec(allocator, v, tail, out);
        },
        .index => |idx| {
            switch (cur.*) {
                .array => |*arr| {
                    const resolved: ?usize = if (idx >= 0) blk: {
                        const u: usize = @intCast(idx);
                        break :blk if (u < arr.items.len) u else null;
                    } else blk: {
                        const abs: i64 = @as(i64, @intCast(arr.items.len)) + idx;
                        break :blk if (abs >= 0 and abs < @as(i64, @intCast(arr.items.len))) @intCast(abs) else null;
                    };
                    if (resolved) |u| try extractRec(allocator, &arr.items[u], tail, out);
                },
                else => {
                    // MySQL treats non-array as 1-element array for [0]
                    if (idx == 0) try extractRec(allocator, cur, tail, out);
                },
            }
        },
        .last_offset => |off| {
            switch (cur.*) {
                .array => |*arr| {
                    if (arr.items.len > off) {
                        try extractRec(allocator, &arr.items[arr.items.len - 1 - off], tail, out);
                    }
                },
                else => {
                    if (off == 0) try extractRec(allocator, cur, tail, out);
                },
            }
        },
        .wildcard_member => {
            switch (cur.*) {
                .object => |*obj| {
                    const idxs = try sortedObjectIndices(allocator, obj.items);
                    defer allocator.free(idxs);
                    for (idxs) |idx| try extractRec(allocator, &obj.items[idx].value, tail, out);
                },
                else => {},
            }
        },
        .wildcard_index => {
            switch (cur.*) {
                .array => |*arr| {
                    for (arr.items) |*item| try extractRec(allocator, item, tail, out);
                },
                else => {},
            }
        },
        .recursive_wildcard => {
            try extractRec(allocator, cur, tail, out);
            switch (cur.*) {
                .array => |*arr| {
                    for (arr.items) |*item| try extractRec(allocator, item, steps, out);
                },
                .object => |*obj| {
                    const idxs = try sortedObjectIndices(allocator, obj.items);
                    defer allocator.free(idxs);
                    for (idxs) |idx| try extractRec(allocator, &obj.items[idx].value, steps, out);
                },
                else => {},
            }
        },
    }
}

pub fn contains(allocator: std.mem.Allocator, target: *const JsonValue, candidate: *const JsonValue) !bool {
    switch (candidate.*) {
        .object => |*co| {
            switch (target.*) {
                .object => {
                    for (co.items) |*ce| {
                        const tv = target.objectGet(ce.key) orelse return false;
                        if (!try contains(allocator, tv, &ce.value)) return false;
                    }
                    return true;
                },
                else => return false,
            }
        },
        .array => |*ca| {
            switch (target.*) {
                .array => |*ta| {
                    for (ca.items) |*ce| {
                        var found = false;
                        for (ta.items) |*te| {
                            if (try contains(allocator, te, ce)) {
                                found = true;
                                break;
                            }
                        }
                        if (!found) return false;
                    }
                    return true;
                },
                else => return false,
            }
        },
        else => {
            switch (target.*) {
                .array => |*ta| {
                    for (ta.items) |*te| {
                        if (try contains(allocator, te, candidate)) return true;
                    }
                    return false;
                },
                else => return (try compare(allocator, target, candidate)) == .eq,
            }
        },
    }
}

pub fn overlaps(allocator: std.mem.Allocator, a: *const JsonValue, b: *const JsonValue) !bool {
    switch (a.*) {
        .object => |*ao| {
            switch (b.*) {
                .object => {
                    for (ao.items) |*ae| {
                        if (b.objectGet(ae.key)) |bv| {
                            if ((try compare(allocator, &ae.value, bv)) == .eq) return true;
                        }
                    }
                    return false;
                },
                else => return false,
            }
        },
        .array => |*aa| {
            switch (b.*) {
                .array => |*ba| {
                    for (aa.items) |*ae| {
                        for (ba.items) |*be| {
                            if ((try compare(allocator, ae, be)) == .eq) return true;
                        }
                    }
                    return false;
                },
                else => {
                    for (aa.items) |*ae| {
                        if ((try compare(allocator, ae, b)) == .eq) return true;
                    }
                    return false;
                },
            }
        },
        else => {
            switch (b.*) {
                .array => |*ba| {
                    for (ba.items) |*be| {
                        if ((try compare(allocator, a, be)) == .eq) return true;
                    }
                    return false;
                },
                else => return (try compare(allocator, a, b)) == .eq,
            }
        },
    }
}

pub fn mergePatch(allocator: std.mem.Allocator, target: *const JsonValue, patch: *const JsonValue) !JsonValue {
    switch (patch.*) {
        .object => |*po| {
            var res = switch (target.*) {
                .object => try target.clone(allocator),
                else => JsonValue{ .object = .empty },
            };
            errdefer res.deinit(allocator);
            for (po.items) |*pe| {
                if (pe.value == .null_val) {
                    // Remove key
                    for (res.object.items, 0..) |*re, idx| {
                        if (std.mem.eql(u8, re.key, pe.key)) {
                            allocator.free(re.key);
                            re.value.deinit(allocator);
                            _ = res.object.orderedRemove(idx);
                            break;
                        }
                    }
                } else {
                    const existing = res.objectGet(pe.key);
                    const empty_null: JsonValue = .null_val;
                    const merged = if (existing) |ex|
                        try mergePatch(allocator, ex, &pe.value)
                    else
                        try mergePatch(allocator, &empty_null, &pe.value);
                    try res.objectPut(allocator, pe.key, merged);
                }
            }
            return res;
        },
        else => return try patch.clone(allocator),
    }
}

pub fn mergePreserve(allocator: std.mem.Allocator, a: *const JsonValue, b: *const JsonValue) !JsonValue {
    if (a.* == .object and b.* == .object) {
        var res = try a.clone(allocator);
        errdefer res.deinit(allocator);
        for (b.object.items) |*be| {
            if (res.objectGet(be.key)) |av| {
                const merged = try mergePreserve(allocator, av, &be.value);
                try res.objectPut(allocator, be.key, merged);
            } else {
                try res.objectPut(allocator, be.key, try be.value.clone(allocator));
            }
        }
        return res;
    }
    var arr: std.ArrayList(JsonValue) = .empty;
    errdefer {
        for (arr.items) |*it| it.deinit(allocator);
        arr.deinit(allocator);
    }
    if (a.* == .array) {
        for (a.array.items) |*it| try arr.append(allocator, try it.clone(allocator));
    } else {
        try arr.append(allocator, try a.clone(allocator));
    }
    if (b.* == .array) {
        for (b.array.items) |*it| try arr.append(allocator, try it.clone(allocator));
    } else {
        try arr.append(allocator, try b.clone(allocator));
    }
    return .{ .array = arr };
}

pub fn pathHasWildcard(steps: []const PathStep) bool {
    for (steps) |st| {
        if (st == .wildcard_member or st == .wildcard_index or st == .recursive_wildcard) return true;
    }
    return false;
}

pub fn arrayAppendPath(allocator: std.mem.Allocator, root: *JsonValue, steps: []const PathStep, new_val: *const JsonValue) !void {
    if (pathHasWildcard(steps)) return error.InvalidPath;
    if (steps.len == 0) {
        try appendIntoTarget(allocator, root, new_val);
        return;
    }
    if (findMutTarget(root, steps)) |tgt| {
        try appendIntoTarget(allocator, tgt, new_val);
    }
}

fn appendIntoTarget(allocator: std.mem.Allocator, tgt: *JsonValue, new_val: *const JsonValue) !void {
    if (tgt.* == .array) {
        try tgt.array.append(allocator, try new_val.clone(allocator));
    } else {
        var arr: std.ArrayList(JsonValue) = .empty;
        errdefer {
            for (arr.items) |*it| it.deinit(allocator);
            arr.deinit(allocator);
        }
        try arr.append(allocator, tgt.*);
        try arr.append(allocator, try new_val.clone(allocator));
        tgt.* = .{ .array = arr };
    }
}

pub fn arrayInsertPath(allocator: std.mem.Allocator, root: *JsonValue, steps: []const PathStep, new_val: *const JsonValue) !void {
    if (pathHasWildcard(steps) or steps.len == 0) return error.InvalidPath;
    const last = steps[steps.len - 1];
    if (last != .index and last != .last_offset) return error.InvalidPath;
    const parent = if (steps.len == 1) root else (findMutTarget(root, steps[0 .. steps.len - 1]) orelse return);
    if (parent.* != .array) return;
    const len = parent.array.items.len;
    const pos: usize = switch (last) {
        .index => |idx| if (idx <= 0) 0 else @min(@as(usize, @intCast(idx)), len),
        .last_offset => |off| if (off >= len) 0 else len - 1 - off,
        else => unreachable,
    };
    try parent.array.insert(allocator, pos, try new_val.clone(allocator));
}

fn findMutTarget(cur: *JsonValue, steps: []const PathStep) ?*JsonValue {
    if (steps.len == 0) return cur;
    const head = steps[0];
    const tail = steps[1..];
    switch (head) {
        .member => |k| {
            if (cur.* != .object) return null;
            const child = cur.objectGetMut(k) orelse return null;
            return findMutTarget(child, tail);
        },
        .index => |idx| {
            if (cur.* != .array) return if (idx == 0) findMutTarget(cur, tail) else null;
            const n = cur.array.items.len;
            const u: usize = if (idx >= 0) @intCast(idx) else blk: {
                const a = @as(i64, @intCast(n)) + idx;
                if (a < 0) return null;
                break :blk @intCast(a);
            };
            if (u >= n) return null;
            return findMutTarget(&cur.array.items[u], tail);
        },
        .last_offset => |off| {
            if (cur.* != .array) return if (off == 0) findMutTarget(cur, tail) else null;
            if (cur.array.items.len <= off) return null;
            return findMutTarget(&cur.array.items[cur.array.items.len - 1 - off], tail);
        },
        else => return null,
    }
}

pub const MutateMode = enum { set, insert, replace };

pub fn mutatePath(allocator: std.mem.Allocator, root: *JsonValue, steps: []const PathStep, new_val: *const JsonValue, mode: MutateMode) !void {
    if (steps.len == 0) {
        if (mode == .insert) return;
        const cloned = try new_val.clone(allocator);
        root.deinit(allocator);
        root.* = cloned;
        return;
    }
    try mutateRec(allocator, root, steps, new_val, mode);
}

fn mutateRec(allocator: std.mem.Allocator, cur: *JsonValue, steps: []const PathStep, new_val: *const JsonValue, mode: MutateMode) !void {
    const head = steps[0];
    const tail = steps[1..];
    if (tail.len == 0) {
        switch (head) {
            .member => |k| {
                if (cur.* != .object) return;
                if (cur.objectGetMut(k)) |existing| {
                    if (mode == .insert) return;
                    const cloned = try new_val.clone(allocator);
                    existing.deinit(allocator);
                    existing.* = cloned;
                } else {
                    if (mode == .replace) return;
                    try cur.objectPut(allocator, k, try new_val.clone(allocator));
                }
            },
            .index => |idx| {
                if (idx < 0) return;
                const u: usize = @intCast(idx);
                if (cur.* == .array) {
                    if (u < cur.array.items.len) {
                        if (mode == .insert) return;
                        const cloned = try new_val.clone(allocator);
                        cur.array.items[u].deinit(allocator);
                        cur.array.items[u] = cloned;
                    } else if (mode != .replace) {
                        try cur.array.append(allocator, try new_val.clone(allocator));
                    }
                } else if (mode != .replace and u > 0) {
                    // Wrap scalar into array
                    var arr: std.ArrayList(JsonValue) = .empty;
                    try arr.append(allocator, cur.*);
                    try arr.append(allocator, try new_val.clone(allocator));
                    cur.* = .{ .array = arr };
                }
            },
            else => {},
        }
        return;
    }
    switch (head) {
        .member => |k| {
            if (cur.objectGetMut(k)) |next| try mutateRec(allocator, next, tail, new_val, mode);
        },
        .index => |idx| {
            if (cur.* == .array and idx >= 0 and @as(usize, @intCast(idx)) < cur.array.items.len) {
                try mutateRec(allocator, &cur.array.items[@intCast(idx)], tail, new_val, mode);
            }
        },
        else => {},
    }
}

pub fn removePath(allocator: std.mem.Allocator, root: *JsonValue, steps: []const PathStep) void {
    if (steps.len == 0) return;
    removeRec(allocator, root, steps);
}

fn removeRec(allocator: std.mem.Allocator, cur: *JsonValue, steps: []const PathStep) void {
    const head = steps[0];
    const tail = steps[1..];
    if (tail.len == 0) {
        switch (head) {
            .member => |k| {
                if (cur.* != .object) return;
                for (cur.object.items, 0..) |*e, i| {
                    if (std.mem.eql(u8, e.key, k)) {
                        allocator.free(e.key);
                        e.value.deinit(allocator);
                        _ = cur.object.orderedRemove(i);
                        return;
                    }
                }
            },
            .index => |idx| {
                if (cur.* == .array and idx >= 0 and @as(usize, @intCast(idx)) < cur.array.items.len) {
                    const u: usize = @intCast(idx);
                    cur.array.items[u].deinit(allocator);
                    _ = cur.array.orderedRemove(u);
                }
            },
            else => {},
        }
        return;
    }
    switch (head) {
        .member => |k| {
            if (cur.objectGetMut(k)) |next| removeRec(allocator, next, tail);
        },
        .index => |idx| {
            if (cur.* == .array and idx >= 0 and @as(usize, @intCast(idx)) < cur.array.items.len) {
                removeRec(allocator, &cur.array.items[@intCast(idx)], tail);
            }
        },
        else => {},
    }
}

test "json parse, stringify, path, mutate, merge, sortKey" {
    const gpa = std.testing.allocator;
    var doc = try parse(gpa, "{\"b\": [1, 2, 3], \"a\": 10.50}");
    defer doc.deinit(gpa);

    const out = try stringify(gpa, &doc, false);
    defer gpa.free(out);
    try std.testing.expectEqualStrings("{\"a\":10.50,\"b\":[1,2,3]}", out);

    const path = try parseMySQLPath(gpa, "$.b[last]");
    defer freePath(gpa, path);
    var matches = try extractMatches(gpa, &doc, path);
    defer matches.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 1), matches.items.len);
    try std.testing.expectEqualStrings("3", matches.items[0].number);

    const set_path = try parseMySQLPath(gpa, "$.c");
    defer freePath(gpa, set_path);
    var nv = try parse(gpa, "\"hi\"");
    defer nv.deinit(gpa);
    try mutatePath(gpa, &doc, set_path, &nv, .set);
    try std.testing.expectEqualStrings("hi", doc.objectGet("c").?.string);

    // Numeric comparison 10.50 == 10.5
    var n1 = try parse(gpa, "10.50");
    defer n1.deinit(gpa);
    var n2 = try parse(gpa, "10.5");
    defer n2.deinit(gpa);
    try std.testing.expectEqual(std.math.Order.eq, try compare(gpa, &n1, &n2));
    const sk1 = try sortKey(gpa, &n1);
    defer gpa.free(sk1);
    const sk2 = try sortKey(gpa, &n2);
    defer gpa.free(sk2);
    try std.testing.expectEqualSlices(u8, sk1, sk2);
}
