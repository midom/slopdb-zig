const std = @import("std");
const unicode = @import("../util/unicode.zig");
const result_mod = @import("../sql/result.zig");
const value_mod = @import("../sql/value.zig");

const ExecResult = result_mod.ExecResult;
const Value = value_mod.Value;

pub const OutputMode = enum {
    table,
    csv,
    json,
    line,
    markdown,
    box,
    tabs,

    pub fn fromString(s: []const u8) !OutputMode {
        if (std.ascii.eqlIgnoreCase(s, "table")) return .table;
        if (std.ascii.eqlIgnoreCase(s, "csv")) return .csv;
        if (std.ascii.eqlIgnoreCase(s, "json")) return .json;
        if (std.ascii.eqlIgnoreCase(s, "line")) return .line;
        if (std.ascii.eqlIgnoreCase(s, "markdown") or std.ascii.eqlIgnoreCase(s, "md")) return .markdown;
        if (std.ascii.eqlIgnoreCase(s, "box")) return .box;
        if (std.ascii.eqlIgnoreCase(s, "tabs") or std.ascii.eqlIgnoreCase(s, "tsv")) return .tabs;
        return error.InvalidOutputMode;
    }

    pub fn toString(self: OutputMode) []const u8 {
        return switch (self) {
            .table => "table",
            .csv => "csv",
            .json => "json",
            .line => "line",
            .markdown => "markdown",
            .box => "box",
            .tabs => "tabs",
        };
    }
};

pub const FormatOptions = struct {
    mode: OutputMode = .table,
    null_value: []const u8 = "NULL",
};

pub fn formatResult(allocator: std.mem.Allocator, res: *const ExecResult, opts: FormatOptions) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    const ncols = res.columns.items.len;
    if (ncols == 0) return out.toOwnedSlice(allocator);

    switch (opts.mode) {
        .table => try formatTable(allocator, &out, res, opts.null_value, false),
        .box => try formatTable(allocator, &out, res, opts.null_value, true),
        .markdown => try formatMarkdown(allocator, &out, res, opts.null_value),
        .csv => try formatCsv(allocator, &out, res, if (std.mem.eql(u8, opts.null_value, "NULL")) "" else opts.null_value),
        .tabs => try formatTabs(allocator, &out, res, if (std.mem.eql(u8, opts.null_value, "NULL")) "" else opts.null_value),
        .line => try formatLine(allocator, &out, res, opts.null_value),
        .json => try formatJson(allocator, &out, res),
    }
    return out.toOwnedSlice(allocator);
}

fn cellText(allocator: std.mem.Allocator, v: Value, null_value: []const u8) ![]u8 {
    if (v.isNull()) return allocator.dupe(u8, null_value);
    return v.toStringAlloc(allocator);
}

fn formatTable(allocator: std.mem.Allocator, out: *std.ArrayList(u8), res: *const ExecResult, null_value: []const u8, boxed: bool) !void {
    const ncols = res.columns.items.len;
    const nrows = res.rows.items.len;

    const widths = try allocator.alloc(usize, ncols);
    defer allocator.free(widths);
    for (res.columns.items, 0..) |c, i| {
        widths[i] = unicode.displayWidth(c.name);
    }

    const cells = try allocator.alloc([]u8, nrows * ncols);
    @memset(cells, &.{});
    defer {
        for (cells) |c| if (c.len > 0) allocator.free(c);
        allocator.free(cells);
    }

    for (res.rows.items, 0..) |row, r| {
        for (0..ncols) |c| {
            const v = if (c < row.len) row[c] else Value.null_val;
            const s = try cellText(allocator, v, null_value);
            cells[r * ncols + c] = s;
            const w = unicode.displayWidth(s);
            if (w > widths[c]) widths[c] = w;
        }
    }

    if (boxed) {
        try appendBorder(out, allocator, widths, "┌", "─", "┬", "┐");
        try out.appendSlice(allocator, "│");
        for (res.columns.items, 0..) |col, i| {
            try out.append(allocator, ' ');
            try out.appendSlice(allocator, col.name);
            const pad = widths[i] -| unicode.displayWidth(col.name);
            try out.appendNTimes(allocator, ' ', pad + 1);
            try out.appendSlice(allocator, "│");
        }
        try out.append(allocator, '\n');
        try appendBorder(out, allocator, widths, "├", "─", "┼", "┤");

        for (0..nrows) |r| {
            try out.appendSlice(allocator, "│");
            for (0..ncols) |c| {
                const s = cells[r * ncols + c];
                try out.append(allocator, ' ');
                try out.appendSlice(allocator, s);
                const pad = widths[c] -| unicode.displayWidth(s);
                try out.appendNTimes(allocator, ' ', pad + 1);
                try out.appendSlice(allocator, "│");
            }
            try out.append(allocator, '\n');
        }
        try appendBorder(out, allocator, widths, "└", "─", "┴", "┘");
    } else {
        try appendBorder(out, allocator, widths, "+", "-", "+", "+");
        try out.append(allocator, '|');
        for (res.columns.items, 0..) |col, i| {
            try out.append(allocator, ' ');
            try out.appendSlice(allocator, col.name);
            const pad = widths[i] -| unicode.displayWidth(col.name);
            try out.appendNTimes(allocator, ' ', pad + 1);
            try out.append(allocator, '|');
        }
        try out.append(allocator, '\n');
        try appendBorder(out, allocator, widths, "+", "-", "+", "+");

        for (0..nrows) |r| {
            try out.append(allocator, '|');
            for (0..ncols) |c| {
                const s = cells[r * ncols + c];
                try out.append(allocator, ' ');
                try out.appendSlice(allocator, s);
                const pad = widths[c] -| unicode.displayWidth(s);
                try out.appendNTimes(allocator, ' ', pad + 1);
                try out.append(allocator, '|');
            }
            try out.append(allocator, '\n');
        }
        try appendBorder(out, allocator, widths, "+", "-", "+", "+");
    }
}

fn appendBorder(out: *std.ArrayList(u8), alloc: std.mem.Allocator, widths: []const usize, left: []const u8, fill: []const u8, mid: []const u8, right: []const u8) !void {
    try out.appendSlice(alloc, left);
    for (widths, 0..) |w, i| {
        if (i > 0) try out.appendSlice(alloc, mid);
        for (0..(w + 2)) |_| try out.appendSlice(alloc, fill);
    }
    try out.appendSlice(alloc, right);
    try out.append(alloc, '\n');
}

fn formatMarkdown(allocator: std.mem.Allocator, out: *std.ArrayList(u8), res: *const ExecResult, null_value: []const u8) !void {
    const ncols = res.columns.items.len;
    try out.append(allocator, '|');
    for (res.columns.items) |c| {
        try out.append(allocator, ' ');
        try out.appendSlice(allocator, c.name);
        try out.appendSlice(allocator, " |");
    }
    try out.append(allocator, '\n');

    try out.append(allocator, '|');
    for (0..ncols) |_| try out.appendSlice(allocator, " --- |");
    try out.append(allocator, '\n');

    for (res.rows.items) |row| {
        try out.append(allocator, '|');
        for (0..ncols) |i| {
            const v = if (i < row.len) row[i] else Value.null_val;
            const s = try cellText(allocator, v, null_value);
            defer allocator.free(s);
            try out.append(allocator, ' ');
            for (s) |ch| {
                if (ch == '|') try out.appendSlice(allocator, "\\|") else try out.append(allocator, ch);
            }
            try out.appendSlice(allocator, " |");
        }
        try out.append(allocator, '\n');
    }
}

fn formatCsv(allocator: std.mem.Allocator, out: *std.ArrayList(u8), res: *const ExecResult, null_value: []const u8) !void {
    const ncols = res.columns.items.len;
    for (res.columns.items, 0..) |c, i| {
        if (i > 0) try out.append(allocator, ',');
        try appendCsvField(out, allocator, c.name);
    }
    try out.append(allocator, '\n');

    for (res.rows.items) |row| {
        for (0..ncols) |i| {
            if (i > 0) try out.append(allocator, ',');
            const v = if (i < row.len) row[i] else Value.null_val;
            const s = try cellText(allocator, v, null_value);
            defer allocator.free(s);
            try appendCsvField(out, allocator, s);
        }
        try out.append(allocator, '\n');
    }
}

fn appendCsvField(out: *std.ArrayList(u8), alloc: std.mem.Allocator, s: []const u8) !void {
    var quote = false;
    for (s) |c| {
        if (c == ',' or c == '"' or c == '\n' or c == '\r') {
            quote = true;
            break;
        }
    }
    if (!quote) {
        try out.appendSlice(alloc, s);
        return;
    }
    try out.append(alloc, '"');
    for (s) |c| {
        if (c == '"') try out.append(alloc, '"');
        try out.append(alloc, c);
    }
    try out.append(alloc, '"');
}

fn formatTabs(allocator: std.mem.Allocator, out: *std.ArrayList(u8), res: *const ExecResult, null_value: []const u8) !void {
    const ncols = res.columns.items.len;
    for (res.columns.items, 0..) |c, i| {
        if (i > 0) try out.append(allocator, '\t');
        try out.appendSlice(allocator, c.name);
    }
    try out.append(allocator, '\n');
    for (res.rows.items) |row| {
        for (0..ncols) |i| {
            if (i > 0) try out.append(allocator, '\t');
            const v = if (i < row.len) row[i] else Value.null_val;
            const s = try cellText(allocator, v, null_value);
            defer allocator.free(s);
            try out.appendSlice(allocator, s);
        }
        try out.append(allocator, '\n');
    }
}

fn formatLine(allocator: std.mem.Allocator, out: *std.ArrayList(u8), res: *const ExecResult, null_value: []const u8) !void {
    var max_name: usize = 0;
    for (res.columns.items) |c| {
        if (c.name.len > max_name) max_name = c.name.len;
    }
    for (res.rows.items, 0..) |row, r| {
        if (r > 0) try out.append(allocator, '\n');
        for (res.columns.items, 0..) |c, i| {
            const pad = max_name -| c.name.len;
            try out.appendNTimes(allocator, ' ', pad);
            try out.appendSlice(allocator, c.name);
            try out.appendSlice(allocator, " = ");
            const v = if (i < row.len) row[i] else Value.null_val;
            const s = try cellText(allocator, v, null_value);
            defer allocator.free(s);
            try out.appendSlice(allocator, s);
            try out.append(allocator, '\n');
        }
    }
}

fn formatJson(allocator: std.mem.Allocator, out: *std.ArrayList(u8), res: *const ExecResult) !void {
    try out.append(allocator, '[');
    for (res.rows.items, 0..) |row, r| {
        if (r > 0) try out.append(allocator, ',');
        try out.append(allocator, '{');
        for (res.columns.items, 0..) |c, i| {
            if (i > 0) try out.append(allocator, ',');
            try appendJsonString(out, allocator, c.name);
            try out.append(allocator, ':');
            const v = if (i < row.len) row[i] else Value.null_val;
            switch (v) {
                .null_val => try out.appendSlice(allocator, "null"),
                .boolean => |b| try out.appendSlice(allocator, if (b) "true" else "false"),
                .integer => |n| {
                    var b: [32]u8 = undefined;
                    const s = std.fmt.bufPrint(&b, "{d}", .{n}) catch "0";
                    try out.appendSlice(allocator, s);
                },
                .unsigned => |u| {
                    var b: [32]u8 = undefined;
                    const s = std.fmt.bufPrint(&b, "{d}", .{u}) catch "0";
                    try out.appendSlice(allocator, s);
                },
                .real => |f| {
                    if (std.math.isNan(f) or std.math.isInf(f)) {
                        try out.appendSlice(allocator, "null");
                    } else {
                        var b: [64]u8 = undefined;
                        const s = std.fmt.bufPrint(&b, "{d}", .{f}) catch "0";
                        try out.appendSlice(allocator, s);
                    }
                },
                .json => |j| try out.appendSlice(allocator, j),
                else => {
                    const s = try v.toStringAlloc(allocator);
                    defer allocator.free(s);
                    try appendJsonString(out, allocator, s);
                },
            }
        }
        try out.append(allocator, '}');
    }
    try out.appendSlice(allocator, "]\n");
}

fn appendJsonString(out: *std.ArrayList(u8), alloc: std.mem.Allocator, s: []const u8) !void {
    try out.append(alloc, '"');
    for (s) |c| {
        switch (c) {
            '"' => try out.appendSlice(alloc, "\\\""),
            '\\' => try out.appendSlice(alloc, "\\\\"),
            '\n' => try out.appendSlice(alloc, "\\n"),
            '\r' => try out.appendSlice(alloc, "\\r"),
            '\t' => try out.appendSlice(alloc, "\\t"),
            else => {
                if (c < 0x20) {
                    var b: [6]u8 = undefined;
                    const esc = std.fmt.bufPrint(&b, "\\u{x:0>4}", .{c}) catch "";
                    try out.appendSlice(alloc, esc);
                } else {
                    try out.append(alloc, c);
                }
            },
        }
    }
    try out.append(alloc, '"');
}

test "CLI output formatters (table, box, csv, json, line, markdown, tabs)" {
    const gpa = std.testing.allocator;
    var res = ExecResult.init(gpa);
    defer res.deinit();
    try res.columns.append(gpa, .{ .name = try gpa.dupe(u8, "id") });
    try res.columns.append(gpa, .{ .name = try gpa.dupe(u8, "name") });

    const r1 = try gpa.alloc(Value, 2);
    r1[0] = .{ .integer = 1 };
    r1[1] = .{ .text = try gpa.dupe(u8, "a,b") };
    try res.rows.append(gpa, r1);

    const r2 = try gpa.alloc(Value, 2);
    r2[0] = .{ .integer = 2 };
    r2[1] = .null_val;
    try res.rows.append(gpa, r2);

    const t = try formatResult(gpa, &res, .{ .mode = .table });
    defer gpa.free(t);
    try std.testing.expect(std.mem.indexOf(u8, t, "| 1  | a,b  |") != null);

    const j = try formatResult(gpa, &res, .{ .mode = .json });
    defer gpa.free(j);
    try std.testing.expectEqualStrings("[{\"id\":1,\"name\":\"a,b\"},{\"id\":2,\"name\":null}]\n", j);

    const c = try formatResult(gpa, &res, .{ .mode = .csv });
    defer gpa.free(c);
    try std.testing.expectEqualStrings("id,name\n1,\"a,b\"\n2,\n", c);

    const b = try formatResult(gpa, &res, .{ .mode = .box });
    defer gpa.free(b);
    try std.testing.expect(std.mem.indexOf(u8, b, "┌") != null);
}
