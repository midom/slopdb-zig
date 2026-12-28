const std = @import("std");
const varint = @import("../util/varint.zig");

pub const key_change_log_header = "\x00__change_log_v1__";
pub const key_change_sequence = "\x00__change_sequence_v1__";
pub const key_change_clock = "\x00__change_clock_v1__";
pub const prefix_change_record: u8 = 0x04;
pub const prefix_change_catalog: u8 = 0x05;

pub const max_change_log_value_bytes: usize = (256 * 1024 * 1024) - 1024;
pub const record_version: u8 = 0x01;

pub const ChangeMutation = struct {
    before_exists: bool,
    is_delete: bool,
    key: []u8,
    before: []u8,
    after: []u8,

    pub fn deinit(self: *ChangeMutation, allocator: std.mem.Allocator) void {
        allocator.free(self.key);
        allocator.free(self.before);
        allocator.free(self.after);
    }
};

pub const ChangeRecord = struct {
    sequence: u64,
    time_ns: i64,
    mutations: std.ArrayList(ChangeMutation),

    pub fn deinit(self: *ChangeRecord, allocator: std.mem.Allocator) void {
        for (self.mutations.items) |*m| m.deinit(allocator);
        self.mutations.deinit(allocator);
    }
};

pub fn makeRecordKey(seq: u64) [9]u8 {
    var k: [9]u8 = undefined;
    k[0] = prefix_change_record;
    std.mem.writeInt(u64, k[1..9], seq, .big);
    return k;
}

pub fn makeCatalogCheckpointKey(seq: u64) [9]u8 {
    var k: [9]u8 = undefined;
    k[0] = prefix_change_catalog;
    std.mem.writeInt(u64, k[1..9], seq, .big);
    return k;
}

pub fn isTrackedKey(key: []const u8) bool {
    if (isCatalogKey(key)) return true;
    // Persistent SQL row keys: len >= 10 && key[0] == 1 && key[1] == 0xff
    return key.len >= 10 and key[0] == 0x01 and key[1] == 0xff;
}

pub fn isCatalogKey(key: []const u8) bool {
    return std.mem.startsWith(u8, key, "\x00__schema") or
        std.mem.eql(u8, key, "\x00__namespaces_v1__");
}

pub fn encodeRecord(allocator: std.mem.Allocator, rec: *const ChangeRecord) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    try out.append(allocator, record_version);
    var hdr: [16]u8 = undefined;
    std.mem.writeInt(u64, hdr[0..8], rec.sequence, .big);
    std.mem.writeInt(i64, hdr[8..16], rec.time_ns, .big);
    try out.appendSlice(allocator, &hdr);
    try varint.append(&out, allocator, rec.mutations.items.len);

    for (rec.mutations.items) |m| {
        var flags: u8 = 0;
        if (m.before_exists) flags |= 0x01;
        if (m.is_delete) flags |= 0x02;
        try out.append(allocator, flags);

        try varint.append(&out, allocator, m.key.len);
        try out.appendSlice(allocator, m.key);
        try varint.append(&out, allocator, m.before.len);
        try out.appendSlice(allocator, m.before);
        try varint.append(&out, allocator, m.after.len);
        try out.appendSlice(allocator, m.after);
    }

    if (out.items.len > max_change_log_value_bytes) return error.ChangeRecordTooLarge;
    return try out.toOwnedSlice(allocator);
}

pub fn decodeRecord(allocator: std.mem.Allocator, data: []const u8) !ChangeRecord {
    if (data.len < 18 or data[0] != record_version) return error.CorruptChangeRecord;
    const seq = std.mem.readInt(u64, data[1..9], .big);
    const ts = std.mem.readInt(i64, data[9..17], .big);
    var pos: usize = 17;
    const dcnt = varint.decode(data[pos..]) catch return error.CorruptChangeRecord;
    pos += dcnt.bytes_read;
    const cnt: usize = @intCast(dcnt.value);

    var muts: std.ArrayList(ChangeMutation) = .empty;
    errdefer {
        for (muts.items) |*m| m.deinit(allocator);
        muts.deinit(allocator);
    }

    for (0..cnt) |_| {
        if (pos >= data.len) return error.CorruptChangeRecord;
        const flags = data[pos];
        pos += 1;

        const dk = varint.decode(data[pos..]) catch return error.CorruptChangeRecord;
        pos += dk.bytes_read;
        const klen: usize = @intCast(dk.value);
        if (pos + klen > data.len) return error.CorruptChangeRecord;
        const k = data[pos .. pos + klen];
        pos += klen;

        const db = varint.decode(data[pos..]) catch return error.CorruptChangeRecord;
        pos += db.bytes_read;
        const blen: usize = @intCast(db.value);
        if (pos + blen > data.len) return error.CorruptChangeRecord;
        const before = data[pos .. pos + blen];
        pos += blen;

        const da = varint.decode(data[pos..]) catch return error.CorruptChangeRecord;
        pos += da.bytes_read;
        const alen: usize = @intCast(da.value);
        if (pos + alen > data.len) return error.CorruptChangeRecord;
        const after = data[pos .. pos + alen];
        pos += alen;

        const k_dup = try allocator.dupe(u8, k);
        errdefer allocator.free(k_dup);
        const b_dup = try allocator.dupe(u8, before);
        errdefer allocator.free(b_dup);
        const a_dup = try allocator.dupe(u8, after);

        try muts.append(allocator, .{
            .before_exists = (flags & 0x01) != 0,
            .is_delete = (flags & 0x02) != 0,
            .key = k_dup,
            .before = b_dup,
            .after = a_dup,
        });
    }
    if (pos != data.len) return error.CorruptChangeRecord;
    return .{
        .sequence = seq,
        .time_ns = ts,
        .mutations = muts,
    };
}

pub fn validateChangeEntry(allocator: std.mem.Allocator, key: []const u8, data: []const u8) !void {
    if (key.len == 9 and key[0] == prefix_change_record) {
        const key_seq = std.mem.readInt(u64, key[1..9], .big);
        var rec = try decodeRecord(allocator, data);
        defer rec.deinit(allocator);
        if (rec.sequence != key_seq) return error.CorruptChangeRecord;
    } else if (key.len == 9 and key[0] == prefix_change_catalog) {
        // Must be valid JSON object
        const json_mod = @import("../util/json.zig");
        var v = json_mod.parse(allocator, data) catch return error.CorruptChangeRecord;
        defer v.deinit(allocator);
        if (v != .object) return error.CorruptChangeRecord;
    }
}

test "changelog record encode/decode roundtrip" {
    const gpa = std.testing.allocator;
    var rec = ChangeRecord{ .sequence = 7, .time_ns = 1700000000_000000000, .mutations = .empty };
    defer rec.deinit(gpa);

    try rec.mutations.append(gpa, .{
        .before_exists = true,
        .is_delete = false,
        .key = try gpa.dupe(u8, "\x01\xff00000001:row1"),
        .before = try gpa.dupe(u8, "old"),
        .after = try gpa.dupe(u8, "new"),
    });

    const enc = try encodeRecord(gpa, &rec);
    defer gpa.free(enc);
    const rk = makeRecordKey(7);
    try validateChangeEntry(gpa, &rk, enc);

    var dec = try decodeRecord(gpa, enc);
    defer dec.deinit(gpa);
    try std.testing.expectEqual(@as(u64, 7), dec.sequence);
    try std.testing.expectEqual(@as(usize, 1), dec.mutations.items.len);
    try std.testing.expectEqualStrings("new", dec.mutations.items[0].after);
}
