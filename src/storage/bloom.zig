const std = @import("std");

const fnv_offset32: u32 = 2166136261;
const fnv_prime32: u32 = 16777619;
const bloom_rotated_delta: u8 = 0x80;

/// Extracts `[index_prefix:11B][clustered_col0]` from any secondary-index key
/// (`0x02 0xFF <8B id> ':' <col0>...` or temp `0x03 0xFF <8B id> ':' <col0>...`),
/// returning `null` for non-index keys. Handles all SQL clustered encodings
/// (NULL, INTEGER, REAL, UNSIGNED, TEXT, BLOB, DECIMAL, JSON).
pub inline fn extractIndexCol0Prefix(user_key: []const u8) ?[]const u8 {
    if (user_key.len < 12) return null;
    if ((user_key[0] != 0x02 and user_key[0] != 0x03) or user_key[1] != 0xFF or user_key[10] != ':') return null;
    switch (user_key[11]) {
        0x00 => return user_key[0..12],
        0x01, 0x02, 0x05 => return if (user_key.len >= 20) user_key[0..20] else null,
        0x03, 0x04, 0x06, 0x07 => {
            var pos: usize = 12;
            while (pos < user_key.len) : (pos += 1) {
                if (user_key[pos] == 0x00) {
                    if (pos + 1 >= user_key.len) return null;
                    if (user_key[pos + 1] == 0x00) return user_key[0 .. pos + 2];
                    pos += 1; // skip escaped 0x00 0xFF
                }
            }
            return null;
        },
        else => return null,
    }
}

/// Fast 64-bit hash shared by MemTable's 1-word blocked Bloom and upper-level SSTable `fast_bloom`
/// (computed ONCE per key and reused across MemTable, imm, L0, L1, L2, L3 — 0 FNV-1a byte loops!).
pub inline fn fastBloomHash64(key: []const u8) u64 {
    if (key.len == 20) {
        const a = std.mem.readInt(u64, key[0..8], .little);
        const b = std.mem.readInt(u64, key[8..16], .little);
        const c = @as(u64, std.mem.readInt(u32, key[16..20], .little));
        var h = (a ^ (b *% 0x9e3779b97f4a7c15)) +% (c *% 0xbf58476d1ce4e5b9);
        h ^= h >> 30;
        h *%= 0xbf58476d1ce4e5b9;
        h ^= h >> 27;
        h *%= 0x94d049bb133111eb;
        return h ^ (h >> 31);
    }
    if (key.len >= 16 and key.len <= 32) {
        const w0 = std.mem.readInt(u64, key[0..8], .little);
        const w1 = std.mem.readInt(u64, key[8..16], .little);
        const w2 = std.mem.readInt(u64, key[key.len - 16 ..][0..8], .little);
        const w3 = std.mem.readInt(u64, key[key.len - 8 ..][0..8], .little);
        var h = (w0 ^ (w1 *% 0x9e3779b97f4a7c15)) +% (w2 *% 0xbf58476d1ce4e5b9) +% ((w3 ^ @as(u64, key.len)) *% 0x94d049bb133111eb);
        h ^= h >> 30;
        h *%= 0xbf58476d1ce4e5b9;
        h ^= h >> 27;
        h *%= 0x94d049bb133111eb;
        return h ^ (h >> 31);
    }
    return std.hash.Wyhash.hash(0x9e3779b97f4a7c15, key);
}

/// Register-only exact equivalent of `fastBloomHash64(prefix12 ++ be64(ku64))` (0 stack writes, 0 store-to-load stalls!).
pub inline fn fastBloomHash64U20(pfx_a: u64, pfx_b_lo: u64, ku64: u64) u64 {
    const be = @byteSwap(ku64);
    const b = pfx_b_lo | ((be & 0xFFFF_FFFF) << 32);
    const c = be >> 32;
    var h = (pfx_a ^ (b *% 0x9e3779b97f4a7c15)) +% (c *% 0xbf58476d1ce4e5b9);
    h ^= h >> 30;
    h *%= 0xbf58476d1ce4e5b9;
    h ^= h >> 27;
    h *%= 0x94d049bb133111eb;
    return h ^ (h >> 31);
}

/// 5-bit register Bloom mask extracted from independent high bits [20..49] of `fastBloomHash64`
/// (zero overlap with low [0..19] word index up to 1M words = 8 MB).
pub inline fn fastBloomMask5(h: u64) u64 {
    const b0: u6 = @truncate(h >> 20);
    const b1: u6 = @truncate(h >> 26);
    const b2: u6 = @truncate(h >> 32);
    const b3: u6 = @truncate(h >> 38);
    const b4: u6 = @truncate(h >> 44);
    return (@as(u64, 1) << b0) | (@as(u64, 1) << b1) | (@as(u64, 1) << b2) | (@as(u64, 1) << b3) | (@as(u64, 1) << b4);
}

pub inline fn fnv1a32Continue(seed: u32, data: []const u8) u32 {
    var h: u32 = seed;
    for (data) |b| {
        h ^= b;
        h *%= fnv_prime32;
    }
    return h;
}

pub fn fnv1a32(data: []const u8) u32 {
    return fnv1a32Continue(fnv_offset32, data);
}

/// Builds a SlopDB-exact Bloom filter directly from precomputed FNV-1a 32-bit key hashes
/// (avoids storing/duplicating every user key in memory during SSTable construction!).
pub fn buildFromHashes(allocator: std.mem.Allocator, hashes: []const u32, bits_per_key: usize) ![]u8 {
    const bpk = if (bits_per_key == 0) 10 else bits_per_key;
    var bits: usize = hashes.len * bpk;
    if (bits < 64) bits = 64;
    const size_bytes = (bits + 7) / 8;
    const num_bits: u32 = @intCast(size_bytes * 8);

    const k_raw: usize = @intFromFloat(@as(f64, @floatFromInt(bpk)) * 0.69);
    const k: u8 = @intCast(std.math.clamp(k_raw, 1, 30));

    const out = try allocator.alloc(u8, size_bytes + 1);
    @memset(out, 0);
    out[size_bytes] = k | bloom_rotated_delta;

    for (hashes) |h0| {
        var h = h0;
        const delta = (h >> 17) | (h << 15);
        for (0..k) |_| {
            const bit_pos: usize = @intCast(h % num_bits);
            out[bit_pos / 8] |= @as(u8, 1) << @as(u3, @intCast(bit_pos % 8));
            h +%= delta;
        }
    }
    return out;
}

/// Builds a SlopDB-exact Bloom filter over `keys`:
/// [bitArray: sizeBytes][tag: byte(k | 0x80)]
pub fn build(allocator: std.mem.Allocator, keys: []const []const u8, bits_per_key: usize) ![]u8 {
    const bpk = if (bits_per_key == 0) 10 else bits_per_key;
    var bits: usize = keys.len * bpk;
    if (bits < 64) bits = 64;
    const size_bytes = (bits + 7) / 8;
    const num_bits: u32 = @intCast(size_bytes * 8);

    const k_raw: usize = @intFromFloat(@as(f64, @floatFromInt(bpk)) * 0.69);
    const k: u8 = @intCast(std.math.clamp(k_raw, 1, 30));

    const out = try allocator.alloc(u8, size_bytes + 1);
    @memset(out, 0);
    out[size_bytes] = k | bloom_rotated_delta;

    for (keys) |key| {
        var h = fnv1a32(key);
        const delta = (h >> 17) | (h << 15);
        for (0..k) |_| {
            const bit_pos: usize = @intCast(h % num_bits);
            out[bit_pos / 8] |= @as(u8, 1) << @as(u3, @intCast(bit_pos % 8));
            h +%= delta;
        }
    }
    return out;
}

pub const PreparedFilter = struct {
    num_bits: u32 = 0,
    lemire_magic: u64 = 0,
    k: u8 = 0,
    rotated: bool = true,
    always_true: bool = true,

    pub fn init(filter: []const u8) PreparedFilter {
        if (filter.len < 2) return .{};
        const size_bytes = filter.len - 1;
        if (size_bytes > (std.math.maxInt(u32) / 8)) return .{};
        const tag = filter[size_bytes];
        const k = tag & 0x7f;
        if (k == 0 or k > 30) return .{};
        const num_bits: u32 = @intCast(size_bytes * 8);
        if (num_bits < 2) return .{};
        return .{
            .num_bits = num_bits,
            .lemire_magic = (@as(u64, 0xFFFF_FFFF_FFFF_FFFF) / @as(u64, num_bits)) + 1,
            .k = k,
            .rotated = (tag & bloom_rotated_delta) != 0,
            .always_true = false,
        };
    }
};

/// Exact division-free `h % num_bits` via Lemire's 64-bit reciprocal Remainder theorem (`num_bits >= 2`).
pub inline fn fastMod32(h: u32, magic: u64, num_bits: u32) u32 {
    const lowbits: u64 = magic *% @as(u64, h);
    return @intCast((@as(u128, lowbits) * @as(u128, num_bits)) >> 64);
}

/// Division-free, parallel 4-bit branchless Bloom probe using `PreparedFilter` metadata stored inline on `SSTableReader`.
/// Issues 4 L2 cache loads in parallel and rejects 93.75% of absent keys in ONE predictable branch (~8x fewer mispredicts!).
pub inline fn mayContainPrepared(filter: []const u8, prep: PreparedFilter, h0: u32) bool {
    if (prep.always_true) return true;
    const delta = if (prep.rotated) (h0 >> 17) | (h0 << 15) else (h0 >> 15) | (h0 << 17);
    const k = prep.k;
    const magic = prep.lemire_magic;
    const nb = prep.num_bits;
    var h = h0;
    if (k >= 4) {
        const h1 = h +% delta;
        const h2 = h1 +% delta;
        const h3 = h2 +% delta;
        const p0: usize = fastMod32(h, magic, nb);
        const p1: usize = fastMod32(h1, magic, nb);
        const p2: usize = fastMod32(h2, magic, nb);
        const p3: usize = fastMod32(h3, magic, nb);
        const b0 = (filter[p0 >> 3] >> @as(u3, @truncate(p0))) & 1;
        const b1 = (filter[p1 >> 3] >> @as(u3, @truncate(p1))) & 1;
        const b2 = (filter[p2 >> 3] >> @as(u3, @truncate(p2))) & 1;
        const b3 = (filter[p3 >> 3] >> @as(u3, @truncate(p3))) & 1;
        if ((b0 & b1 & b2 & b3) == 0) return false;
        h = h3 +% delta;
        var rem: u8 = k - 4;
        while (rem > 0) : (rem -= 1) {
            const bit_pos: usize = fastMod32(h, magic, nb);
            if ((filter[bit_pos >> 3] & (@as(u8, 1) << @as(u3, @truncate(bit_pos)))) == 0) {
                return false;
            }
            h +%= delta;
        }
        return true;
    }
    for (0..k) |_| {
        const bit_pos: usize = fastMod32(h, magic, nb);
        if ((filter[bit_pos >> 3] & (@as(u8, 1) << @as(u3, @truncate(bit_pos)))) == 0) {
            return false;
        }
        h +%= delta;
    }
    return true;
}

/// Tests whether `key` may be in the filter using a precomputed FNV-1a 32-bit hash.
pub inline fn mayContainHash(filter: []const u8, h0: u32) bool {
    if (filter.len < 2) return true;
    const size_bytes = filter.len - 1;
    const tag = filter[size_bytes];
    const rotated = (tag & bloom_rotated_delta) != 0;
    const k = tag & 0x7f;
    if (k == 0 or k > 30) return true;

    const num_bits: u32 = @intCast(size_bytes * 8);
    var h = h0;
    const delta = if (rotated) (h >> 17) | (h << 15) else (h >> 15) | (h << 17);
    for (0..k) |_| {
        const bit_pos: usize = @intCast(h % num_bits);
        if ((filter[bit_pos / 8] & (@as(u8, 1) << @as(u3, @intCast(bit_pos % 8)))) == 0) {
            return false;
        }
        h +%= delta;
    }
    return true;
}

/// Tests whether `key` may be in the filter (zero false negatives).
pub fn mayContain(filter: []const u8, key: []const u8) bool {
    if (filter.len < 2) return true;
    return mayContainHash(filter, fnv1a32(key));
}

test "bloom filter zero false negatives and low false positives" {
    const gpa = std.testing.allocator;
    var keys_owned: [200][]u8 = undefined;
    var keys: [200][]const u8 = undefined;
    for (0..200) |i| {
        keys_owned[i] = try std.fmt.allocPrint(gpa, "key-{d:0>6}", .{i});
        keys[i] = keys_owned[i];
    }
    defer for (keys_owned) |k| gpa.free(k);

    const filter = try build(gpa, &keys, 10);
    defer gpa.free(filter);

    for (keys) |k| {
        try std.testing.expect(mayContain(filter, k));
        try std.testing.expect(mayContainPrepared(filter, PreparedFilter.init(filter), fnv1a32(k)));
    }

    var fps: usize = 0;
    for (200..1200) |i| {
        var buf: [32]u8 = undefined;
        const missing = try std.fmt.bufPrint(&buf, "key-{d:0>6}", .{i});
        if (mayContain(filter, missing)) fps += 1;
    }
    try std.testing.expect(fps < 50); // ~1% expected at 10 bpk
}
