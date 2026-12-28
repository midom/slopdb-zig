const std = @import("std");

pub const max_varint_len64: usize = 10;

pub const DecodeError = error{
    UnexpectedEof,
    Overflow,
};

pub const Decoded = struct {
    value: u64,
    bytes_read: usize,
};

/// Encodes a u64 as an unsigned LEB128 varint (exact match for Go's binary.PutUvarint).
pub fn encode(buf: []u8, value: u64) usize {
    var x = value;
    var i: usize = 0;
    while (x >= 0x80) {
        buf[i] = @as(u8, @truncate(x)) | 0x80;
        x >>= 7;
        i += 1;
    }
    buf[i] = @truncate(x);
    return i + 1;
}

pub fn append(list: *std.ArrayList(u8), allocator: std.mem.Allocator, value: u64) !void {
    var tmp: [max_varint_len64]u8 = undefined;
    const n = encode(&tmp, value);
    try list.appendSlice(allocator, tmp[0..n]);
}

/// Decodes an unsigned LEB128 varint (exact match for Go's binary.Uvarint).
pub fn decode(buf: []const u8) DecodeError!Decoded {
    var x: u64 = 0;
    var s: u6 = 0;
    for (buf, 0..) |b, i| {
        if (i == max_varint_len64) {
            return error.Overflow;
        }
        if (b < 0x80) {
            if (i == max_varint_len64 - 1 and b > 1) {
                return error.Overflow;
            }
            return .{
                .value = x | (@as(u64, b) << s),
                .bytes_read = i + 1,
            };
        }
        x |= @as(u64, b & 0x7f) << s;
        s += 7;
    }
    return error.UnexpectedEof;
}

pub fn encodedLen(value: u64) usize {
    var x = value;
    var n: usize = 1;
    while (x >= 0x80) : (x >>= 7) {
        n += 1;
    }
    return n;
}

test "varint roundtrip and boundaries" {
    const cases = [_]u64{
        0,
        1,
        127,
        128,
        255,
        16383,
        16384,
        std.math.maxInt(u32),
        std.math.maxInt(u64) - 1,
        std.math.maxInt(u64),
    };
    var buf: [max_varint_len64]u8 = undefined;
    for (cases) |v| {
        const n = encode(&buf, v);
        try std.testing.expectEqual(encodedLen(v), n);
        const dec = try decode(buf[0..n]);
        try std.testing.expectEqual(v, dec.value);
        try std.testing.expectEqual(n, dec.bytes_read);
    }

    // Overflow: 10th byte > 1
    const bad = [_]u8{ 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02 };
    try std.testing.expectError(error.Overflow, decode(&bad));
    try std.testing.expectError(error.UnexpectedEof, decode(&[_]u8{0x80}));
}
