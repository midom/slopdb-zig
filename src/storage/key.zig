const std = @import("std");

pub const OpType = enum(u8) {
    delete = 0,
    value = 1,
    range_delete = 2,

    pub fn fromByte(b: u8) !OpType {
        return switch (b) {
            0 => .delete,
            1 => .value,
            2 => .range_delete,
            else => error.InvalidOpType,
        };
    }
};

pub const max_sequence_number: u64 = (@as(u64, 1) << 56) - 1;

pub const InternalKey = struct {
    user_key: []const u8,
    seq: u64,
    op_type: OpType,

    pub fn encodedLen(self: InternalKey) usize {
        return self.user_key.len + 8;
    }

    /// Binary encoding: [UserKey][tag: uint64 LE], where tag = (seq << 8) | op_type.
    pub fn encodeAlloc(self: InternalKey, allocator: std.mem.Allocator) ![]u8 {
        const out = try allocator.alloc(u8, self.user_key.len + 8);
        @memcpy(out[0..self.user_key.len], self.user_key);
        const tag: u64 = (self.seq << 8) | @intFromEnum(self.op_type);
        std.mem.writeInt(u64, out[self.user_key.len..][0..8], tag, .little);
        return out;
    }

    pub fn encodeAppend(self: InternalKey, out: *std.ArrayList(u8), allocator: std.mem.Allocator) !void {
        try out.ensureUnusedCapacity(allocator, self.user_key.len + 8);
        out.appendSliceAssumeCapacity(self.user_key);
        var tag_bytes: [8]u8 = undefined;
        const tag: u64 = (self.seq << 8) | @intFromEnum(self.op_type);
        std.mem.writeInt(u64, &tag_bytes, tag, .little);
        out.appendSliceAssumeCapacity(&tag_bytes);
    }

    pub fn decode(data: []const u8) !InternalKey {
        if (data.len < 8) return error.CorruptInternalKey;
        const uk_len = data.len - 8;
        const tag = std.mem.readInt(u64, data[uk_len..][0..8], .little);
        const op = try OpType.fromByte(@truncate(tag));
        const seq = tag >> 8;
        if (seq > max_sequence_number) return error.CorruptInternalKey;
        return .{
            .user_key = data[0..uk_len],
            .seq = seq,
            .op_type = op,
        };
    }

    /// Comparison order: UserKey ascending, then SeqNum descending.
    pub fn compare(a: InternalKey, b: InternalKey) std.math.Order {
        const uk = std.mem.order(u8, a.user_key, b.user_key);
        if (uk != .eq) return uk;
        // Higher sequence sorts earlier
        if (a.seq > b.seq) return .lt;
        if (a.seq < b.seq) return .gt;
        return .eq;
    }

    pub fn compareEncoded(a_bytes: []const u8, b_bytes: []const u8) std.math.Order {
        const a = decode(a_bytes) catch return std.mem.order(u8, a_bytes, b_bytes);
        const b = decode(b_bytes) catch return std.mem.order(u8, a_bytes, b_bytes);
        return compare(a, b);
    }
};

pub const OwnedInternalKey = struct {
    user_key: []u8,
    seq: u64,
    op_type: OpType,

    pub fn cloneFrom(allocator: std.mem.Allocator, ik: InternalKey) !OwnedInternalKey {
        return .{
            .user_key = try allocator.dupe(u8, ik.user_key),
            .seq = ik.seq,
            .op_type = ik.op_type,
        };
    }

    pub fn asView(self: OwnedInternalKey) InternalKey {
        return .{
            .user_key = self.user_key,
            .seq = self.seq,
            .op_type = self.op_type,
        };
    }

    pub fn deinit(self: *OwnedInternalKey, allocator: std.mem.Allocator) void {
        allocator.free(self.user_key);
    }
};

pub const RangeTombstone = struct {
    start: []u8, // inclusive
    end: []u8, // exclusive
    seq: u64,

    pub fn deinit(self: *RangeTombstone, allocator: std.mem.Allocator) void {
        allocator.free(self.start);
        allocator.free(self.end);
    }

    pub fn clone(self: RangeTombstone, allocator: std.mem.Allocator) !RangeTombstone {
        const s = try allocator.dupe(u8, self.start);
        errdefer allocator.free(s);
        const e = try allocator.dupe(u8, self.end);
        return .{ .start = s, .end = e, .seq = self.seq };
    }

    /// Returns true if this range tombstone deletes `user_key` at `key_seq` under `snapshot`.
    pub fn covers(self: RangeTombstone, user_key: []const u8, key_seq: u64, snapshot: u64) bool {
        if (self.seq > snapshot or self.seq <= key_seq) return false;
        if (self.end.len == 0 or std.mem.order(u8, self.start, self.end) != .lt) return false;
        return std.mem.order(u8, user_key, self.start) != .lt and std.mem.order(u8, user_key, self.end) == .lt;
    }

    pub fn coversKeyAtSnapshot(self: RangeTombstone, user_key: []const u8, snapshot: u64) bool {
        if (self.seq > snapshot) return false;
        if (self.end.len == 0 or std.mem.order(u8, self.start, self.end) != .lt) return false;
        return std.mem.order(u8, user_key, self.start) != .lt and std.mem.order(u8, user_key, self.end) == .lt;
    }
};

test "internal key encode, decode, ordering" {
    const gpa = std.testing.allocator;
    const k1 = InternalKey{ .user_key = "apple", .seq = 100, .op_type = .value };
    const k2 = InternalKey{ .user_key = "apple", .seq = 50, .op_type = .delete };
    const k3 = InternalKey{ .user_key = "banana", .seq = 200, .op_type = .value };

    const e1 = try k1.encodeAlloc(gpa);
    defer gpa.free(e1);
    const d1 = try InternalKey.decode(e1);
    try std.testing.expectEqualStrings("apple", d1.user_key);
    try std.testing.expectEqual(@as(u64, 100), d1.seq);
    try std.testing.expectEqual(OpType.value, d1.op_type);

    try std.testing.expectEqual(std.math.Order.lt, InternalKey.compare(k1, k2));
    try std.testing.expectEqual(std.math.Order.lt, InternalKey.compare(k2, k3));
}
