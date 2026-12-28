const std = @import("std");

pub const Crc32 = std.hash.Crc32;

pub fn checksum(data: []const u8) u32 {
    return Crc32.hash(data);
}

pub fn update(prev: u32, data: []const u8) u32 {
    var hasher = Crc32.init();
    hasher.crc = prev ^ 0xffffffff;
    hasher.update(data);
    return hasher.final();
}

/// WAL fragment CRC32: IEEE CRC32 over payload first, then updated with the 1-byte fragment type.
pub fn walFragment(payload: []const u8, frag_type: u8) u32 {
    var hasher = Crc32.init();
    hasher.update(payload);
    hasher.update(&[_]u8{frag_type});
    return hasher.final();
}

test "crc32 checksum and update" {
    const full = checksum("hello world");
    const split = update(checksum("hello "), "world");
    try std.testing.expectEqual(full, split);
    try std.testing.expectEqual(@as(u32, 0x0d4a1185), full);

    const w1 = walFragment("abc", 1);
    const w2 = checksum("abc\x01");
    try std.testing.expectEqual(w1, w2);
}
