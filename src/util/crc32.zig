const std = @import("std");
const builtin = @import("builtin");

pub const Crc32 = std.hash.Crc32;

const use_arm64_crc = builtin.cpu.arch == .aarch64 and
    std.Target.aarch64.featureSetHas(builtin.cpu.features, .crc);

fn updateArm64(crc_in: u32, data: []const u8) u32 {
    var crc: u32 = crc_in;
    var i: usize = 0;
    const n = data.len;
    while (i + 8 <= n) : (i += 8) {
        const v = std.mem.readInt(u64, data[i..][0..8], .little);
        crc = asm ("crc32x %[out:w], %[in:w], %[val:x]"
            : [out] "=r" (-> u32),
            : [in] "r" (crc),
              [val] "r" (v),
        );
    }
    if (i + 4 <= n) {
        const v = std.mem.readInt(u32, data[i..][0..4], .little);
        crc = asm ("crc32w %[out:w], %[in:w], %[val:w]"
            : [out] "=r" (-> u32),
            : [in] "r" (crc),
              [val] "r" (v),
        );
        i += 4;
    }
    if (i + 2 <= n) {
        const v = std.mem.readInt(u16, data[i..][0..2], .little);
        crc = asm ("crc32h %[out:w], %[in:w], %[val:w]"
            : [out] "=r" (-> u32),
            : [in] "r" (crc),
              [val] "r" (v),
        );
        i += 2;
    }
    if (i < n) {
        const v: u32 = data[i];
        crc = asm ("crc32b %[out:w], %[in:w], %[val:w]"
            : [out] "=r" (-> u32),
            : [in] "r" (crc),
              [val] "r" (v),
        );
    }
    return crc;
}

pub fn checksum(data: []const u8) u32 {
    if (comptime use_arm64_crc) {
        return updateArm64(0xffffffff, data) ^ 0xffffffff;
    }
    return Crc32.hash(data);
}

pub fn update(prev: u32, data: []const u8) u32 {
    if (comptime use_arm64_crc) {
        return updateArm64(prev ^ 0xffffffff, data) ^ 0xffffffff;
    }
    var hasher = Crc32.init();
    hasher.crc = prev ^ 0xffffffff;
    hasher.update(data);
    return hasher.final();
}

/// WAL fragment CRC32: IEEE CRC32 over payload first, then updated with the 1-byte fragment type.
pub fn walFragment(payload: []const u8, frag_type: u8) u32 {
    if (comptime use_arm64_crc) {
        const c1 = updateArm64(0xffffffff, payload);
        const ft: u32 = frag_type;
        const c2 = asm ("crc32b %[out:w], %[in:w], %[val:w]"
            : [out] "=r" (-> u32),
            : [in] "r" (c1),
              [val] "r" (ft),
        );
        return c2 ^ 0xffffffff;
    }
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
