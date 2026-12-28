const std = @import("std");
const flate = std.compress.flate;
const Io = std.Io;
const varint = @import("varint.zig");

const ZSTD_DStream = opaque {};
const ZSTD_inBuffer = extern struct {
    src: ?*const anyopaque,
    size: usize,
    pos: usize,
};
const ZSTD_outBuffer = extern struct {
    dst: ?*anyopaque,
    size: usize,
    pos: usize,
};
const ZSTD_CONTENTSIZE_UNKNOWN: u64 = std.math.maxInt(u64);
const ZSTD_CONTENTSIZE_ERROR: u64 = std.math.maxInt(u64) - 1;

extern "c" fn ZSTD_compressBound(srcSize: usize) usize;
extern "c" fn ZSTD_compress(dst: [*]u8, dstCapacity: usize, src: [*]const u8, srcSize: usize, compressionLevel: c_int) usize;
extern "c" fn ZSTD_decompress(dst: [*]u8, dstCapacity: usize, src: [*]const u8, compressedSize: usize) usize;
extern "c" fn ZSTD_getFrameContentSize(src: [*]const u8, srcSize: usize) u64;
extern "c" fn ZSTD_isError(code: usize) c_uint;
extern "c" fn ZSTD_createDStream() ?*ZSTD_DStream;
extern "c" fn ZSTD_freeDStream(zds: *ZSTD_DStream) usize;
extern "c" fn ZSTD_initDStream(zds: *ZSTD_DStream) usize;
extern "c" fn ZSTD_decompressStream(zds: *ZSTD_DStream, output: *ZSTD_outBuffer, input: *ZSTD_inBuffer) usize;

pub const CodecId = enum(u8) {
    none = 0,
    gzip = 1,
    zstd = 2,
    snappy = 3,
    lz4 = 4,

    pub fn fromByte(b: u8) !CodecId {
        return switch (b) {
            0 => .none,
            1 => .gzip,
            2 => .zstd,
            3 => .snappy,
            4 => .lz4,
            else => error.InvalidCompressionCodec,
        };
    }
};

pub const CompressionType = enum {
    auto,
    none,
    gzip,
    zstd,
    snappy,
    lz4,

    pub fn parse(s: []const u8) !CompressionType {
        if (s.len == 0 or std.mem.eql(u8, s, "auto")) return .auto;
        if (std.mem.eql(u8, s, "none")) return .none;
        if (std.mem.eql(u8, s, "gzip")) return .gzip;
        if (std.mem.eql(u8, s, "zstd")) return .zstd;
        if (std.mem.eql(u8, s, "snappy")) return .snappy;
        if (std.mem.eql(u8, s, "lz4")) return .lz4;
        return error.InvalidCompressionType;
    }

    pub fn name(self: CompressionType) []const u8 {
        return switch (self) {
            .auto => "auto",
            .none => "none",
            .gzip => "gzip",
            .zstd => "zstd",
            .snappy => "snappy",
            .lz4 => "lz4",
        };
    }

    pub fn toCodecId(self: CompressionType, level: usize) CodecId {
        return switch (self) {
            .auto => if (level == 0) .none else .zstd,
            .none => .none,
            .gzip => .gzip,
            .zstd => .zstd,
            .snappy => .snappy,
            .lz4 => .lz4,
        };
    }
};

pub fn compress(allocator: std.mem.Allocator, codec: CodecId, input: []const u8) ![]u8 {
    return switch (codec) {
        .none => try allocator.dupe(u8, input),
        .gzip => try compressFlate(allocator, input, .gzip),
        .zstd => try compressZstd(allocator, input),
        .snappy => try compressSnappy(allocator, input),
        .lz4 => try compressLz4Frame(allocator, input),
    };
}

pub fn decompress(allocator: std.mem.Allocator, codec: CodecId, input: []const u8) ![]u8 {
    return switch (codec) {
        .none => try allocator.dupe(u8, input),
        .gzip => try decompressFlate(allocator, input, .gzip),
        .zstd => try decompressZstd(allocator, input),
        .snappy => try decompressSnappy(allocator, input),
        .lz4 => try decompressLz4Frame(allocator, input),
    };
}

pub fn compressZlib(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    return compressFlate(allocator, input, .zlib);
}

pub fn decompressZlib(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    return decompressFlate(allocator, input, .zlib);
}

fn compressFlate(allocator: std.mem.Allocator, input: []const u8, container: flate.Container) ![]u8 {
    var out: Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    // Ensure output writer has >8 bytes buffer capacity before flate.Compress.init
    try out.ensureTotalCapacity(64);

    const window_buf = try allocator.alloc(u8, flate.max_window_len);
    defer allocator.free(window_buf);

    var comp = try flate.Compress.init(&out.writer, window_buf, container, .default);
    try comp.writer.writeAll(input);
    try comp.finish();
    return try out.toOwnedSlice();
}

fn decompressFlate(allocator: std.mem.Allocator, input: []const u8, container: flate.Container) ![]u8 {
    var reader = Io.Reader.fixed(input);
    const window_buf = try allocator.alloc(u8, flate.max_window_len);
    defer allocator.free(window_buf);

    var decomp = flate.Decompress.init(&reader, container, window_buf);
    var out: Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    _ = try decomp.reader.streamRemaining(&out.writer);
    return try out.toOwnedSlice();
}

fn compressZstd(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    const bound = ZSTD_compressBound(input.len);
    const dst = try allocator.alloc(u8, bound);
    errdefer allocator.free(dst);
    const res = ZSTD_compress(dst.ptr, dst.len, input.ptr, input.len, 3);
    if (ZSTD_isError(res) != 0) {
        return error.ZstdCompressFailed;
    }
    return try allocator.realloc(dst, res);
}

fn decompressZstd(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    const content_size = ZSTD_getFrameContentSize(input.ptr, input.len);
    if (content_size == ZSTD_CONTENTSIZE_ERROR) {
        return error.InvalidZstdFrame;
    }
    if (content_size != ZSTD_CONTENTSIZE_UNKNOWN) {
        if (content_size > 256 * 1024 * 1024) return error.DecompressedTooLarge;
        const size: usize = @intCast(content_size);
        const dst = try allocator.alloc(u8, size);
        errdefer allocator.free(dst);
        const res = ZSTD_decompress(dst.ptr, dst.len, input.ptr, input.len);
        if (ZSTD_isError(res) != 0) return error.ZstdDecompressFailed;
        return try allocator.realloc(dst, res);
    }
    const dstream = ZSTD_createDStream() orelse return error.OutOfMemory;
    defer _ = ZSTD_freeDStream(dstream);
    _ = ZSTD_initDStream(dstream);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var in_buf = ZSTD_inBuffer{ .src = input.ptr, .size = input.len, .pos = 0 };
    var chunk: [65536]u8 = undefined;
    while (in_buf.pos < in_buf.size) {
        var out_buf = ZSTD_outBuffer{ .dst = &chunk, .size = chunk.len, .pos = 0 };
        const ret = ZSTD_decompressStream(dstream, &out_buf, &in_buf);
        if (ZSTD_isError(ret) != 0) return error.ZstdDecompressFailed;
        try out.appendSlice(allocator, chunk[0..out_buf.pos]);
        if (ret == 0 and in_buf.pos == in_buf.size) break;
    }
    return try out.toOwnedSlice(allocator);
}

// ============================================================================
// Pure-Zig Snappy Block Format (100% compatible with Google Snappy / klauspost)
// ============================================================================

fn emitSnappyLiteral(out: *std.ArrayList(u8), allocator: std.mem.Allocator, lit: []const u8) !void {
    if (lit.len == 0) return;
    const n = lit.len - 1;
    if (n < 60) {
        try out.append(allocator, @as(u8, @intCast(n)) << 2);
    } else if (n < (1 << 8)) {
        try out.append(allocator, 60 << 2);
        try out.append(allocator, @intCast(n));
    } else if (n < (1 << 16)) {
        try out.append(allocator, 61 << 2);
        try out.append(allocator, @truncate(n));
        try out.append(allocator, @truncate(n >> 8));
    } else if (n < (1 << 24)) {
        try out.append(allocator, 62 << 2);
        try out.append(allocator, @truncate(n));
        try out.append(allocator, @truncate(n >> 8));
        try out.append(allocator, @truncate(n >> 16));
    } else {
        try out.append(allocator, 63 << 2);
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, @intCast(n), .little);
        try out.appendSlice(allocator, &b);
    }
    try out.appendSlice(allocator, lit);
}

fn emitSnappyCopy(out: *std.ArrayList(u8), allocator: std.mem.Allocator, offset: usize, length: usize) !void {
    var rem = length;
    while (rem > 0) {
        const chunk = @min(rem, 64);
        if (chunk <= 11 and offset < 2048 and chunk >= 4) {
            const len_bits: u8 = @intCast(chunk - 4);
            const off_hi: u8 = @intCast(offset >> 8);
            const tag: u8 = 0x01 | (len_bits << 2) | (off_hi << 5);
            try out.append(allocator, tag);
            try out.append(allocator, @truncate(offset));
        } else if (offset < 65536) {
            const len_bits: u8 = @intCast(chunk - 1);
            const tag: u8 = 0x02 | (len_bits << 2);
            try out.append(allocator, tag);
            try out.append(allocator, @truncate(offset));
            try out.append(allocator, @truncate(offset >> 8));
        } else {
            const len_bits: u8 = @intCast(chunk - 1);
            const tag: u8 = 0x03 | (len_bits << 2);
            try out.append(allocator, tag);
            var b: [4]u8 = undefined;
            std.mem.writeInt(u32, &b, @intCast(offset), .little);
            try out.appendSlice(allocator, &b);
        }
        rem -= chunk;
    }
}

pub fn compressSnappy(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try varint.append(&out, allocator, input.len);
    if (input.len == 0) return try out.toOwnedSlice(allocator);

    const table_bits = 12;
    const table_size = 1 << table_bits;
    var table: [table_size]u32 = @splat(0);

    var next_emit: usize = 0;
    var ip: usize = 0;
    if (input.len >= 15) {
        const ip_limit = input.len - 15;
        ip = 1;
        while (ip < ip_limit) {
            const v = std.mem.readInt(u32, input[ip..][0..4], .little);
            const h: usize = @intCast((v *% 0x1e35a7bd) >> (32 - table_bits));
            const candidate: usize = table[h];
            table[h] = @intCast(ip);

            if (candidate < ip and (ip - candidate) < 65535 and
                std.mem.readInt(u32, input[candidate..][0..4], .little) == v)
            {
                try emitSnappyLiteral(&out, allocator, input[next_emit..ip]);
                var match_len: usize = 4;
                while (ip + match_len < input.len and input[candidate + match_len] == input[ip + match_len]) {
                    match_len += 1;
                }
                try emitSnappyCopy(&out, allocator, ip - candidate, match_len);
                ip += match_len;
                next_emit = ip;
            } else {
                ip += 1;
            }
        }
    }
    if (next_emit < input.len) {
        try emitSnappyLiteral(&out, allocator, input[next_emit..]);
    }
    return try out.toOwnedSlice(allocator);
}

pub fn decompressSnappy(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    const hdr = varint.decode(input) catch return error.InvalidSnappyData;
    if (hdr.value > 256 * 1024 * 1024) return error.DecompressedTooLarge;
    const expected_len: usize = @intCast(hdr.value);
    const dst = try allocator.alloc(u8, expected_len);
    errdefer allocator.free(dst);

    var s: usize = hdr.bytes_read;
    var d: usize = 0;
    while (s < input.len) {
        const tag = input[s];
        s += 1;
        switch (tag & 0x03) {
            0x00 => { // Literal
                var len: usize = (tag >> 2) + 1;
                if (len > 60) {
                    const extra = len - 60;
                    if (s + extra > input.len) return error.InvalidSnappyData;
                    len = 0;
                    for (0..extra) |i| {
                        len |= @as(usize, input[s + i]) << @intCast(8 * i);
                    }
                    len += 1;
                    s += extra;
                }
                if (s + len > input.len or d + len > expected_len) return error.InvalidSnappyData;
                @memcpy(dst[d .. d + len], input[s .. s + len]);
                s += len;
                d += len;
            },
            0x01 => { // Copy with 1-byte offset
                if (s >= input.len) return error.InvalidSnappyData;
                const len: usize = ((tag >> 2) & 0x07) + 4;
                const offset: usize = (@as(usize, tag & 0xe0) << 3) | input[s];
                s += 1;
                if (offset == 0 or offset > d or d + len > expected_len) return error.InvalidSnappyData;
                for (0..len) |i| {
                    dst[d + i] = dst[d + i - offset];
                }
                d += len;
            },
            0x02 => { // Copy with 2-byte offset
                if (s + 2 > input.len) return error.InvalidSnappyData;
                const len: usize = (tag >> 2) + 1;
                const offset: usize = std.mem.readInt(u16, input[s..][0..2], .little);
                s += 2;
                if (offset == 0 or offset > d or d + len > expected_len) return error.InvalidSnappyData;
                for (0..len) |i| {
                    dst[d + i] = dst[d + i - offset];
                }
                d += len;
            },
            0x03 => { // Copy with 4-byte offset
                if (s + 4 > input.len) return error.InvalidSnappyData;
                const len: usize = (tag >> 2) + 1;
                const offset: usize = std.mem.readInt(u32, input[s..][0..4], .little);
                s += 4;
                if (offset == 0 or offset > d or d + len > expected_len) return error.InvalidSnappyData;
                for (0..len) |i| {
                    dst[d + i] = dst[d + i - offset];
                }
                d += len;
            },
            else => unreachable,
        }
    }
    if (d != expected_len) return error.InvalidSnappyData;
    return dst;
}

// ============================================================================
// Pure-Zig LZ4 Frame Format (compatible with pierrec/lz4/v4 & standard LZ4)
// ============================================================================

const lz4_frame_magic: u32 = 0x184D2204;

fn lz4CompressBlock(allocator: std.mem.Allocator, src: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    if (src.len == 0) return try out.toOwnedSlice(allocator);

    const hash_bits = 12;
    var table: [1 << hash_bits]u32 = @splat(0);
    var anchor: usize = 0;
    var ip: usize = 0;

    if (src.len >= 12) {
        const mflimit = src.len - 12;
        const matchlimit = src.len - 5;
        ip = 1;
        while (ip < mflimit) {
            const v = std.mem.readInt(u32, src[ip..][0..4], .little);
            const h: usize = @intCast((v *% 2654435761) >> (32 - hash_bits));
            const ref: usize = table[h];
            table[h] = @intCast(ip);

            if (ref < ip and (ip - ref) <= 65535 and std.mem.readInt(u32, src[ref..][0..4], .little) == v) {
                var match_len: usize = 4;
                while (ip + match_len < matchlimit and src[ref + match_len] == src[ip + match_len]) {
                    match_len += 1;
                }
                const lit_len = ip - anchor;
                const ml_code = match_len - 4;
                const token: u8 = (@as(u8, @intCast(@min(lit_len, 15))) << 4) | @as(u8, @intCast(@min(ml_code, 15)));
                try out.append(allocator, token);
                if (lit_len >= 15) {
                    var rem = lit_len - 15;
                    while (rem >= 255) : (rem -= 255) try out.append(allocator, 255);
                    try out.append(allocator, @intCast(rem));
                }
                try out.appendSlice(allocator, src[anchor..ip]);
                const offset: u16 = @intCast(ip - ref);
                try out.append(allocator, @truncate(offset));
                try out.append(allocator, @truncate(offset >> 8));
                if (ml_code >= 15) {
                    var rem = ml_code - 15;
                    while (rem >= 255) : (rem -= 255) try out.append(allocator, 255);
                    try out.append(allocator, @intCast(rem));
                }
                ip += match_len;
                anchor = ip;
            } else {
                ip += 1;
            }
        }
    }
    // Emit final literals
    const lit_len = src.len - anchor;
    const token: u8 = @as(u8, @intCast(@min(lit_len, 15))) << 4;
    try out.append(allocator, token);
    if (lit_len >= 15) {
        var rem = lit_len - 15;
        while (rem >= 255) : (rem -= 255) try out.append(allocator, 255);
        try out.append(allocator, @intCast(rem));
    }
    try out.appendSlice(allocator, src[anchor..]);
    return try out.toOwnedSlice(allocator);
}

fn lz4DecompressBlock(out: *std.ArrayList(u8), allocator: std.mem.Allocator, src: []const u8) !void {
    var s: usize = 0;
    while (s < src.len) {
        const token = src[s];
        s += 1;
        var lit_len: usize = token >> 4;
        if (lit_len == 15) {
            while (true) {
                if (s >= src.len) return error.InvalidLz4Data;
                const b = src[s];
                s += 1;
                lit_len += b;
                if (b != 255) break;
            }
        }
        if (s + lit_len > src.len) return error.InvalidLz4Data;
        try out.appendSlice(allocator, src[s .. s + lit_len]);
        s += lit_len;
        if (s == src.len) break;

        if (s + 2 > src.len) return error.InvalidLz4Data;
        const offset: usize = std.mem.readInt(u16, src[s..][0..2], .little);
        s += 2;
        if (offset == 0 or offset > out.items.len) return error.InvalidLz4Data;

        var match_len: usize = (token & 0x0f) + 4;
        if ((token & 0x0f) == 15) {
            while (true) {
                if (s >= src.len) return error.InvalidLz4Data;
                const b = src[s];
                s += 1;
                match_len += b;
                if (b != 255) break;
            }
        }
        try out.ensureUnusedCapacity(allocator, match_len);
        for (0..match_len) |_| {
            const b = out.items[out.items.len - offset];
            out.appendAssumeCapacity(b);
        }
    }
}

pub fn compressLz4Frame(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    // Frame header: Magic (4B) + FLG (0x60: version=01, B.Indep=1) + BD (0x40: 64KiB blocks) + HC (xxHash32>>8)
    var magic_b: [4]u8 = undefined;
    std.mem.writeInt(u32, &magic_b, lz4_frame_magic, .little);
    try out.appendSlice(allocator, &magic_b);
    const flg: u8 = 0x60; // version=01, block independent=1, no checksums
    const bd: u8 = 0x40; // 64 KiB max block size
    const hc: u8 = @truncate(std.hash.XxHash32.hash(0, &[_]u8{ flg, bd }) >> 8);
    try out.appendSlice(allocator, &[_]u8{ flg, bd, hc });

    const max_block: usize = 65536;
    var off: usize = 0;
    while (off < input.len) {
        const chunk = input[off..@min(off + max_block, input.len)];
        const compressed = try lz4CompressBlock(allocator, chunk);
        defer allocator.free(compressed);
        var sz_b: [4]u8 = undefined;
        if (compressed.len < chunk.len) {
            std.mem.writeInt(u32, &sz_b, @intCast(compressed.len), .little);
            try out.appendSlice(allocator, &sz_b);
            try out.appendSlice(allocator, compressed);
        } else {
            std.mem.writeInt(u32, &sz_b, @as(u32, @intCast(chunk.len)) | 0x80000000, .little);
            try out.appendSlice(allocator, &sz_b);
            try out.appendSlice(allocator, chunk);
        }
        off += chunk.len;
    }

    // EndMark (0x00000000)
    try out.appendSlice(allocator, &[_]u8{ 0, 0, 0, 0 });
    return try out.toOwnedSlice(allocator);
}

pub fn decompressLz4Frame(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    if (input.len < 7) return error.InvalidLz4Data;
    const magic = std.mem.readInt(u32, input[0..4], .little);
    if (magic != lz4_frame_magic) return error.InvalidLz4Data;

    const flg = input[4];
    const has_block_checksum = (flg & 0x10) != 0;
    const has_content_size = (flg & 0x08) != 0;
    const has_content_checksum = (flg & 0x04) != 0;
    const has_dict_id = (flg & 0x01) != 0;

    var pos: usize = 6;
    if (has_content_size) pos += 8;
    if (has_dict_id) pos += 4;
    if (pos + 1 > input.len) return error.InvalidLz4Data;
    // Verify header checksum
    const expected_hc: u8 = @truncate(std.hash.XxHash32.hash(0, input[4..pos]) >> 8);
    if (input[pos] != expected_hc) return error.InvalidLz4Data;
    pos += 1;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    while (true) {
        if (pos + 4 > input.len) return error.InvalidLz4Data;
        const block_hdr = std.mem.readInt(u32, input[pos..][0..4], .little);
        pos += 4;
        if (block_hdr == 0) break;
        const uncompressed = (block_hdr & 0x80000000) != 0;
        const block_len: usize = block_hdr & 0x7fffffff;
        if (pos + block_len > input.len) return error.InvalidLz4Data;
        const block_data = input[pos .. pos + block_len];
        pos += block_len;
        if (has_block_checksum) {
            if (pos + 4 > input.len) return error.InvalidLz4Data;
            const csum = std.mem.readInt(u32, input[pos..][0..4], .little);
            if (std.hash.XxHash32.hash(0, block_data) != csum) return error.InvalidLz4Data;
            pos += 4;
        }
        if (uncompressed) {
            try out.appendSlice(allocator, block_data);
        } else {
            try lz4DecompressBlock(&out, allocator, block_data);
        }
    }

    if (has_content_checksum) {
        if (pos + 4 > input.len) return error.InvalidLz4Data;
        const csum = std.mem.readInt(u32, input[pos..][0..4], .little);
        if (std.hash.XxHash32.hash(0, out.items) != csum) return error.InvalidLz4Data;
    }

    return try out.toOwnedSlice(allocator);
}

test "all compression codecs roundtrip" {
    const gpa = std.testing.allocator;
    var sample_list: std.ArrayList(u8) = .empty;
    defer sample_list.deinit(gpa);
    for (0..40) |_| try sample_list.appendSlice(gpa, "The quick brown fox jumps over the lazy dog. ");
    for (0..20) |_| try sample_list.appendSlice(gpa, "1234567890");
    const sample = sample_list.items;
    const codecs = [_]CodecId{ .none, .gzip, .zstd, .snappy, .lz4 };
    for (codecs) |codec| {
        const comp = try compress(gpa, codec, sample);
        defer gpa.free(comp);
        if (codec != .none) {
            try std.testing.expect(comp.len < sample.len);
        }
        const decomp = try decompress(gpa, codec, comp);
        defer gpa.free(decomp);
        try std.testing.expectEqualStrings(sample, decomp);
    }

    const zcomp = try compressZlib(gpa, sample);
    defer gpa.free(zcomp);
    const zdecomp = try decompressZlib(gpa, zcomp);
    defer gpa.free(zdecomp);
    try std.testing.expectEqualStrings(sample, zdecomp);

    // Empty input
    for (codecs) |codec| {
        const comp = try compress(gpa, codec, "");
        defer gpa.free(comp);
        const decomp = try decompress(gpa, codec, comp);
        defer gpa.free(decomp);
        try std.testing.expectEqual(@as(usize, 0), decomp.len);
    }
}
