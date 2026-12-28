const std = @import("std");

const fnv_offset32: u32 = 2166136261;
const fnv_prime32: u32 = 16777619;
const bloom_rotated_delta: u8 = 0x80;

pub fn fnv1a32(data: []const u8) u32 {
    var h: u32 = fnv_offset32;
    for (data) |b| {
        h ^= b;
        h *%= fnv_prime32;
    }
    return h;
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
    }

    var fps: usize = 0;
    for (200..1200) |i| {
        var buf: [32]u8 = undefined;
        const missing = try std.fmt.bufPrint(&buf, "key-{d:0>6}", .{i});
        if (mayContain(filter, missing)) fps += 1;
    }
    try std.testing.expect(fps < 50); // ~1% expected at 10 bpk
}
