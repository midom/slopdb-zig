const std = @import("std");
const crc32 = @import("../util/crc32.zig");
const changelog = @import("../storage/changelog.zig");
const catalog_mod = @import("../sql/catalog.zig");
const value_mod = @import("../sql/value.zig");

pub const EVENT_ROTATE: u8 = 4;
pub const EVENT_FORMAT_DESCRIPTION: u8 = 15;
pub const EVENT_XID: u8 = 16;
pub const EVENT_TABLE_MAP: u8 = 19;
pub const EVENT_WRITE_ROWS_V2: u8 = 30;
pub const EVENT_UPDATE_ROWS_V2: u8 = 31;
pub const EVENT_DELETE_ROWS_V2: u8 = 32;
pub const EVENT_GTID_LOG: u8 = 33;

pub const DEFAULT_BINLOG_FILE = "slopdb-bin.000001";
pub const DEFAULT_SERVER_UUID = [16]u8{ 0x51, 0x0b, 0xdb, 0x01, 0x20, 0x26, 0x40, 0x00, 0x80, 0x00, 0x7a, 0x6c, 0x6f, 0x70, 0x64, 0x62 };

/// Wraps a MySQL v4 binlog event payload with its 19-byte header and trailing 4-byte CRC32 checksum.
pub fn frameBinlogEvent(
    allocator: std.mem.Allocator,
    timestamp_sec: u32,
    event_type: u8,
    server_id: u32,
    next_pos: u32,
    flags: u16,
    payload: []const u8,
) ![]u8 {
    const total_len: usize = 19 + payload.len + 4;
    const out = try allocator.alloc(u8, total_len);
    std.mem.writeInt(u32, out[0..4], timestamp_sec, .little);
    out[4] = event_type;
    std.mem.writeInt(u32, out[5..9], server_id, .little);
    std.mem.writeInt(u32, out[9..13], @intCast(total_len), .little);
    std.mem.writeInt(u32, out[13..17], next_pos, .little);
    std.mem.writeInt(u16, out[17..19], flags, .little);
    if (payload.len > 0) @memcpy(out[19 .. 19 + payload.len], payload);
    const sum = crc32.checksum(out[0 .. total_len - 4]);
    std.mem.writeInt(u32, out[total_len - 4 ..][0..4], sum, .little);
    return out;
}

pub fn encodeRotateEvent(allocator: std.mem.Allocator, server_id: u32, position: u64, filename: []const u8) ![]u8 {
    const payload = try allocator.alloc(u8, 8 + filename.len);
    defer allocator.free(payload);
    std.mem.writeInt(u64, payload[0..8], position, .little);
    @memcpy(payload[8..], filename);
    return frameBinlogEvent(allocator, 0, EVENT_ROTATE, server_id, 0, 0x0020, payload);
}

pub fn encodeFormatDescriptionEvent(allocator: std.mem.Allocator, server_id: u32, server_ver: []const u8) ![]u8 {
    var p: std.ArrayList(u8) = .empty;
    defer p.deinit(allocator);
    // binlog-version = 4
    try p.appendSlice(allocator, &[_]u8{ 4, 0 });
    // 50-byte NUL-padded server version
    var vbuf: [50]u8 = @splat(0);
    const vl = @min(server_ver.len, 50);
    @memcpy(vbuf[0..vl], server_ver[0..vl]);
    try p.appendSlice(allocator, &vbuf);
    // create_timestamp = 0, event_header_length = 19
    try p.appendSlice(allocator, &[_]u8{ 0, 0, 0, 0, 19 });
    // post-header lengths (38 event types)
    const ph_lens = [_]u8{
        56, 13, 0, 8, 0, 1, 0, 4, 4, 4, 4, 18, 0, 0, 95, 0, 4, 26, 8, 0,
        0,  0,  8, 8, 8, 2, 0, 10, 10, 10, 10, 10, 42, 0, 0, 0, 0, 0,
    };
    try p.appendSlice(allocator, &ph_lens);
    // checksum algorithm = CRC32 (1)
    try p.append(allocator, 1);
    return frameBinlogEvent(allocator, 0, EVENT_FORMAT_DESCRIPTION, server_id, 4, 0, p.items);
}

pub fn encodeGtidLogEvent(allocator: std.mem.Allocator, ts: u32, server_id: u32, uuid: *const [16]u8, gno: u64, next_pos: u32) ![]u8 {
    var p: [1 + 16 + 8 + 1 + 8 + 8]u8 = @splat(0);
    p[0] = 0; // commit flag
    @memcpy(p[1..17], uuid);
    std.mem.writeInt(u64, p[17..25], gno, .little);
    p[25] = 2; // logical timestamp type
    std.mem.writeInt(u64, p[26..34], if (gno > 0) gno - 1 else 0, .little);
    std.mem.writeInt(u64, p[34..42], gno, .little);
    return frameBinlogEvent(allocator, ts, EVENT_GTID_LOG, server_id, next_pos, 0, &p);
}

pub fn encodeTableMapEvent(
    allocator: std.mem.Allocator,
    ts: u32,
    server_id: u32,
    db_name: []const u8,
    tbl: *const catalog_mod.TableInfo,
    next_pos: u32,
) ![]u8 {
    var p: std.ArrayList(u8) = .empty;
    defer p.deinit(allocator);

    // 6-byte table ID + 2-byte flags
    var tid: [8]u8 = undefined;
    std.mem.writeInt(u64, &tid, tbl.id, .little);
    try p.appendSlice(allocator, tid[0..6]);
    try p.appendSlice(allocator, &[_]u8{ 1, 0 });

    // schema name len + bytes + NUL
    try p.append(allocator, @intCast(@min(db_name.len, 255)));
    try p.appendSlice(allocator, db_name[0..@min(db_name.len, 255)]);
    try p.append(allocator, 0);

    // table name len + bytes + NUL
    try p.append(allocator, @intCast(@min(tbl.name.len, 255)));
    try p.appendSlice(allocator, tbl.name[0..@min(tbl.name.len, 255)]);
    try p.append(allocator, 0);

    const ncols = tbl.columns.items.len;
    try p.append(allocator, @intCast(@min(ncols, 250)));

    var meta: std.ArrayList(u8) = .empty;
    defer meta.deinit(allocator);
    for (tbl.columns.items) |c| {
        switch (c.type_spec.col_type) {
            .integer, .unsigned => try p.append(allocator, 0x08), // LONGLONG
            .real => {
                try p.append(allocator, 0x05); // DOUBLE
                try meta.append(allocator, 8);
            },
            .blob => {
                try p.append(allocator, 0xfc); // BLOB
                try meta.append(allocator, 4);
            },
            else => {
                try p.append(allocator, 0x0f); // VARCHAR
                try meta.appendSlice(allocator, &[_]u8{ 0xff, 0xff });
            },
        }
    }

    try p.append(allocator, @intCast(@min(meta.items.len, 250)));
    try p.appendSlice(allocator, meta.items);

    const bm_len = (ncols + 7) / 8;
    try p.appendNTimes(allocator, 0xff, bm_len); // nullable bitmap

    return frameBinlogEvent(allocator, ts, EVENT_TABLE_MAP, server_id, next_pos, 0, p.items);
}

pub fn encodeRowsEvent(
    allocator: std.mem.Allocator,
    ts: u32,
    server_id: u32,
    event_type: u8,
    tbl: *const catalog_mod.TableInfo,
    before_row: ?[]const value_mod.Value,
    after_row: ?[]const value_mod.Value,
    next_pos: u32,
) ![]u8 {
    var p: std.ArrayList(u8) = .empty;
    defer p.deinit(allocator);

    var tid: [8]u8 = undefined;
    std.mem.writeInt(u64, &tid, tbl.id, .little);
    try p.appendSlice(allocator, tid[0..6]);
    try p.appendSlice(allocator, &[_]u8{ 1, 0 }); // flags (end-of-stmt)
    try p.appendSlice(allocator, &[_]u8{ 2, 0 }); // extra_data_length = 2 (v2 header)

    const ncols = tbl.columns.items.len;
    try p.append(allocator, @intCast(@min(ncols, 250)));
    const bm_len = (ncols + 7) / 8;
    try p.appendNTimes(allocator, 0xff, bm_len); // cols_present_bitmap1
    if (event_type == EVENT_UPDATE_ROWS_V2) {
        try p.appendNTimes(allocator, 0xff, bm_len); // cols_present_bitmap2
    }

    if (before_row) |br| try appendRowImage(&p, allocator, tbl, br);
    if (after_row) |ar| try appendRowImage(&p, allocator, tbl, ar);

    return frameBinlogEvent(allocator, ts, event_type, server_id, next_pos, 0, p.items);
}

fn appendRowImage(p: *std.ArrayList(u8), allocator: std.mem.Allocator, tbl: *const catalog_mod.TableInfo, row: []const value_mod.Value) !void {
    const ncols = tbl.columns.items.len;
    const bm_len = (ncols + 7) / 8;
    const bm_start = p.items.len;
    try p.appendNTimes(allocator, 0, bm_len);

    for (tbl.columns.items, 0..) |c, i| {
        const v = if (i < row.len) row[i] else value_mod.Value.null_val;
        if (v.isNull()) {
            p.items[bm_start + i / 8] |= @as(u8, 1) << @intCast(i % 8);
            continue;
        }
        switch (c.type_spec.col_type) {
            .integer, .unsigned => {
                var b8: [8]u8 = undefined;
                if (v == .unsigned) std.mem.writeInt(u64, &b8, v.unsigned, .little) else std.mem.writeInt(i64, &b8, v.toInt64() catch 0, .little);
                try p.appendSlice(allocator, &b8);
            },
            .real => {
                var b8: [8]u8 = undefined;
                std.mem.writeInt(u64, &b8, @bitCast(v.toFloat64() catch 0.0), .little);
                try p.appendSlice(allocator, &b8);
            },
            .blob => {
                const s = if (v == .blob) try allocator.dupe(u8, v.blob) else try v.toStringAlloc(allocator);
                defer allocator.free(s);
                var lb: [4]u8 = undefined;
                std.mem.writeInt(u32, &lb, @intCast(s.len), .little);
                try p.appendSlice(allocator, &lb);
                try p.appendSlice(allocator, s);
            },
            else => {
                const s = try v.toStringAlloc(allocator);
                defer allocator.free(s);
                const sl = @min(s.len, 65535);
                var lb: [2]u8 = undefined;
                std.mem.writeInt(u16, &lb, @intCast(sl), .little);
                try p.appendSlice(allocator, &lb);
                try p.appendSlice(allocator, s[0..sl]);
            },
        }
    }
}

pub fn encodeXidEvent(allocator: std.mem.Allocator, ts: u32, server_id: u32, xid: u64, next_pos: u32) ![]u8 {
    var p: [8]u8 = undefined;
    std.mem.writeInt(u64, &p, xid, .little);
    return frameBinlogEvent(allocator, ts, EVENT_XID, server_id, next_pos, 0, &p);
}

pub fn formatServerUuid(uuid: *const [16]u8) [36]u8 {
    var out: [36]u8 = undefined;
    _ = std.fmt.bufPrint(&out, "{x:0>2}{x:0>2}{x:0>2}{x:0>2}-{x:0>2}{x:0>2}-{x:0>2}{x:0>2}-{x:0>2}{x:0>2}-{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}", .{
        uuid[0], uuid[1], uuid[2],  uuid[3],  uuid[4],  uuid[5],  uuid[6],  uuid[7],
        uuid[8], uuid[9], uuid[10], uuid[11], uuid[12], uuid[13], uuid[14], uuid[15],
    }) catch unreachable;
    return out;
}

test "MySQL v4 binlog event framing and CRC32 verification" {
    const gpa = std.testing.allocator;
    const fde = try encodeFormatDescriptionEvent(gpa, 1, "5.7.44-SlopDB");
    defer gpa.free(fde);
    try std.testing.expectEqual(EVENT_FORMAT_DESCRIPTION, fde[4]);
    const calc = crc32.checksum(fde[0 .. fde.len - 4]);
    const stored = std.mem.readInt(u32, fde[fde.len - 4 ..][0..4], .little);
    try std.testing.expectEqual(calc, stored);

    const gtid = try encodeGtidLogEvent(gpa, 1700000000, 1, &DEFAULT_SERVER_UUID, 1, 200);
    defer gpa.free(gtid);
    try std.testing.expectEqual(EVENT_GTID_LOG, gtid[4]);

    const xid = try encodeXidEvent(gpa, 1700000000, 1, 99, 250);
    defer gpa.free(xid);
    try std.testing.expectEqual(EVENT_XID, xid[4]);
}
