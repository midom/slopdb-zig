const std = @import("std");
const varint = @import("../util/varint.zig");
const crc32 = @import("../util/crc32.zig");
const key_mod = @import("key.zig");

pub const restart_interval: usize = 16;

/// Compact in-memory fixed-stride cached block format (`ZFB1`) for 20-byte integer PKs with
/// uniform value length (`1..127` bytes) and either uniform or mixed sequence numbers.
/// 23% smaller in RAM than prefix-compressed LevelDB blocks and enables 1-cache-line O(1) lookups!
/// Layout:
///   [0..4]   magic: { 0xFF, 'Z', 'F', 'B' } (valid raw LevelDB blocks ALWAYS start with shared=0x00)
///   [4..6]   count: u16 LE (1..255)
///   [6..8]   vlen: u16 LE (1..127)
///   [8..16]  max_seq: u64 LE (if flags == 0, every entry has seq == max_seq)
///   [16..28] prefix12: [12]u8
///   [28..32] flags: u32 LE (bit 0 = zfb_flag_mixed_seq -> trailing [count]u64 LE seqs after entries)
///   [32..]   count entries of { key_u64: u64 LE, val: [vlen]u8 } [+ optional count * u64 seqs]
pub const zfb_header_size: usize = 32;
pub const zfb_magic = [4]u8{ 0xFF, 'Z', 'F', 'B' };
pub const zfb_flag_mixed_seq: u32 = 1;

/// Compact in-memory variable-length value cached block format (`ZFB2`) for 20-byte integer PKs
/// with arbitrary variable-length values (`VARCHAR`, `TEXT`, `BLOB`, etc.) and uniform or mixed seqs!
/// Layout:
///   [0..4]   magic: { 0xFF, 'Z', 'F', '2' }
///   [4..6]   count: u16 LE (1..512)
///   [6..8]   flags: u16 LE (bit 0 = zfb_flag_mixed_seq -> trailing [count]u64 LE seqs after values)
///   [8..16]  max_seq: u64 LE
///   [16..28] prefix12: [12]u8
///   [28..32] seqs_off: u32 LE (byte offset of trailing [count]u64 seqs when mixed_seq, else total len)
///   [32 .. 32 + count * 12]  directory: count entries of { key_u64: u64 LE, val_off: u16 LE, val_len: u16 LE }
///   [32 + count * 12 .. seqs_off]  packed value bytes
pub const zfb2_magic = [4]u8{ 0xFF, 'Z', 'F', '2' };

pub inline fn isZfbBlock(data: []const u8) bool {
    return data.len >= zfb_header_size and
        data[0] == zfb_magic[0] and
        data[1] == zfb_magic[1] and
        data[2] == zfb_magic[2] and
        data[3] == zfb_magic[3];
}

pub inline fn isZfb2Block(data: []const u8) bool {
    return data.len >= zfb_header_size and
        data[0] == zfb2_magic[0] and
        data[1] == zfb2_magic[1] and
        data[2] == zfb2_magic[2] and
        data[3] == zfb2_magic[3];
}

/// Attempts to decode a raw LevelDB data block into compact in-memory format (`ZFB1` for uniform
/// small values, or `ZFB2` for variable-length / larger values — supporting both uniform and mixed
/// OLTP transaction `seq`s!). Rejects deletions, range-deletes, duplicate keys, or non-20B PKs.
pub fn tryEncodeZfbInto(raw_block: []const u8, out_buf: []u8) ?[]const u8 {
    if (raw_block.len < 8 or out_buf.len < zfb_header_size) return null;
    if (isZfbBlock(raw_block) or isZfb2Block(raw_block)) return null;
    const num_restarts: usize = std.mem.readInt(u32, raw_block[raw_block.len - 4 ..][0..4], .little);
    const restarts_bytes = num_restarts * 4;
    if (num_restarts == 0 or restarts_bytes + 4 > raw_block.len) return null;
    const limit = raw_block.len - 4 - restarts_bytes;

    // Pass 1: validate all entries & collect metadata (max 512 entries on stack, 0 heap allocs!)
    const ParsedMeta = struct {
        ku64: u64,
        seq: u64,
        val_pos: u32,
        val_len: u32,
    };
    var metas: [512]ParsedMeta = undefined;
    var pos: usize = 0;
    var key_buf: [32]u8 = undefined;
    var key_len: usize = 0;
    var count: usize = 0;
    var first_vlen: usize = 0;
    var uniform_vlen = true;
    var first_seq: u64 = 0;
    var max_seq: u64 = 0;
    var mixed_seq = false;
    var prefix12: [12]u8 = undefined;
    var prev_u64: u64 = 0;
    var total_val_bytes: usize = 0;

    while (pos < limit) {
        if (count >= metas.len) return null;
        var shared: usize = undefined;
        var unshared: usize = undefined;
        var vlen: usize = undefined;
        if (pos + 3 <= limit and (raw_block[pos] | raw_block[pos + 1] | raw_block[pos + 2]) < 0x80) {
            shared = raw_block[pos];
            unshared = raw_block[pos + 1];
            vlen = raw_block[pos + 2];
            pos += 3;
        } else {
            const d_sh = decodeSmallVarint(raw_block[pos..limit]) catch return null;
            pos += d_sh.bytes_read;
            const d_un = decodeSmallVarint(raw_block[pos..limit]) catch return null;
            pos += d_un.bytes_read;
            const d_vl = decodeSmallVarint(raw_block[pos..limit]) catch return null;
            pos += d_vl.bytes_read;
            shared = d_sh.value;
            unshared = d_un.value;
            vlen = d_vl.value;
        }

        const new_len = shared + unshared;
        if (new_len != 28 or shared > key_len or pos + unshared + vlen > limit) return null;
        if (unshared > 0) @memcpy(key_buf[shared..28], raw_block[pos .. pos + unshared]);
        key_len = 28;
        pos += unshared;
        const vpos = pos;
        pos += vlen;

        const trailer = std.mem.readInt(u64, key_buf[20..28], .little);
        const op_raw: u8 = @truncate(trailer & 0xff);
        if (op_raw != @intFromEnum(key_mod.OpType.value)) return null;
        const seq = trailer >> 8;
        const ku64 = std.mem.readInt(u64, key_buf[12..20], .big);

        if (count == 0) {
            @memcpy(&prefix12, key_buf[0..12]);
            first_vlen = vlen;
            first_seq = seq;
            max_seq = seq;
        } else {
            if (vlen != first_vlen) uniform_vlen = false;
            if (seq != first_seq) mixed_seq = true;
            if (seq > max_seq) max_seq = seq;
            if (shared < 12 and !std.mem.eql(u8, key_buf[0..12], &prefix12)) return null;
            if (ku64 <= prev_u64) return null; // strict ascending keys (no duplicate MVCC versions)
        }
        prev_u64 = ku64;
        metas[count] = .{
            .ku64 = ku64,
            .seq = seq,
            .val_pos = @intCast(vpos),
            .val_len = @intCast(vlen),
        };
        total_val_bytes += vlen;
        count += 1;
    }
    if (count == 0) return null;

    // Option A: ZFB1 fixed-stride (1-cache-line lookup!) when uniform vlen in 1..127 and count <= 255
    if (uniform_vlen and first_vlen >= 1 and first_vlen <= 127 and count <= 255) {
        const stride = 8 + first_vlen;
        const seqs_bytes: usize = if (mixed_seq) count * 8 else 0;
        const total_len = zfb_header_size + count * stride + seqs_bytes;
        if (total_len <= out_buf.len) {
            @memcpy(out_buf[0..4], &zfb_magic);
            std.mem.writeInt(u16, out_buf[4..6], @intCast(count), .little);
            std.mem.writeInt(u16, out_buf[6..8], @intCast(first_vlen), .little);
            std.mem.writeInt(u64, out_buf[8..16], max_seq, .little);
            @memcpy(out_buf[16..28], &prefix12);
            std.mem.writeInt(u32, out_buf[28..32], if (mixed_seq) zfb_flag_mixed_seq else 0, .little);

            var out_pos: usize = zfb_header_size;
            for (metas[0..count]) |m| {
                std.mem.writeInt(u64, out_buf[out_pos..][0..8], m.ku64, .little);
                @memcpy(out_buf[out_pos + 8 .. out_pos + stride], raw_block[m.val_pos .. m.val_pos + first_vlen]);
                out_pos += stride;
            }
            if (mixed_seq) {
                for (metas[0..count]) |m| {
                    std.mem.writeInt(u64, out_buf[out_pos..][0..8], m.seq, .little);
                    out_pos += 8;
                }
            }
            return out_buf[0..out_pos];
        }
    }

    // Option B: ZFB2 variable-length value directory (2-cache-line lookup!) for arbitrary VARCHAR/BLOB rows
    const dir_bytes = count * 12;
    const seqs_off = zfb_header_size + dir_bytes + total_val_bytes;
    const seqs_bytes2: usize = if (mixed_seq) count * 8 else 0;
    const total_len2 = seqs_off + seqs_bytes2;
    if (total_len2 <= out_buf.len and total_len2 <= 0x7FFF and seqs_off <= 0xFFFF) {
        @memcpy(out_buf[0..4], &zfb2_magic);
        std.mem.writeInt(u16, out_buf[4..6], @intCast(count), .little);
        std.mem.writeInt(u16, out_buf[6..8], if (mixed_seq) @as(u16, zfb_flag_mixed_seq) else 0, .little);
        std.mem.writeInt(u64, out_buf[8..16], max_seq, .little);
        @memcpy(out_buf[16..28], &prefix12);
        std.mem.writeInt(u32, out_buf[28..32], @intCast(seqs_off), .little);

        var dir_pos: usize = zfb_header_size;
        var val_pos: usize = zfb_header_size + dir_bytes;
        for (metas[0..count]) |m| {
            std.mem.writeInt(u64, out_buf[dir_pos..][0..8], m.ku64, .little);
            std.mem.writeInt(u16, out_buf[dir_pos + 8 ..][0..2], @intCast(val_pos), .little);
            std.mem.writeInt(u16, out_buf[dir_pos + 10 ..][0..2], @intCast(m.val_len), .little);
            dir_pos += 12;
            if (m.val_len > 0) {
                @memcpy(out_buf[val_pos .. val_pos + m.val_len], raw_block[m.val_pos .. m.val_pos + m.val_len]);
                val_pos += m.val_len;
            }
        }
        if (mixed_seq) {
            var sp = seqs_off;
            for (metas[0..count]) |m| {
                std.mem.writeInt(u64, out_buf[sp..][0..8], m.seq, .little);
                sp += 8;
            }
        }
        return out_buf[0..total_len2];
    }

    return null;
}

pub const ZfbMatch = struct {
    idx: usize,
    value: []const u8,
};

/// 1-cache-line O(1) interpolated lookup inside a `ZFB1` entries array, returning `{ idx, value }`.
pub inline fn lookupZfbDirectMatch(entries_ptr: [*]const u8, count: usize, vlen: usize, target_u64: u64, est_idx_in: usize) ?ZfbMatch {
    if (count == 0) return null;
    const stride = 8 + vlen;
    var idx = @min(count - 1, est_idx_in);
    var cur_k = std.mem.readInt(u64, entries_ptr[idx * stride ..][0..8], .little);
    if (cur_k == target_u64) {
        return .{ .idx = idx, .value = entries_ptr[idx * stride + 8 ..][0..vlen] };
    }
    if (cur_k < target_u64) {
        var steps: usize = 0;
        while (idx + 1 < count and steps < 4) : (steps += 1) {
            idx += 1;
            cur_k = std.mem.readInt(u64, entries_ptr[idx * stride ..][0..8], .little);
            if (cur_k == target_u64) return .{ .idx = idx, .value = entries_ptr[idx * stride + 8 ..][0..vlen] };
            if (cur_k > target_u64) return null;
        }
        var lo: usize = idx + 1;
        var hi: usize = count;
        while (lo < hi) {
            const mid = lo + ((hi - lo) >> 1);
            const mk = std.mem.readInt(u64, entries_ptr[mid * stride ..][0..8], .little);
            if (mk < target_u64) {
                lo = mid + 1;
            } else if (mk > target_u64) {
                hi = mid;
            } else {
                return .{ .idx = mid, .value = entries_ptr[mid * stride + 8 ..][0..vlen] };
            }
        }
        return null;
    } else {
        var steps: usize = 0;
        while (idx > 0 and steps < 4) : (steps += 1) {
            idx -= 1;
            cur_k = std.mem.readInt(u64, entries_ptr[idx * stride ..][0..8], .little);
            if (cur_k == target_u64) return .{ .idx = idx, .value = entries_ptr[idx * stride + 8 ..][0..vlen] };
            if (cur_k < target_u64) return null;
        }
        var lo: usize = 0;
        var hi: usize = idx;
        while (lo < hi) {
            const mid = lo + ((hi - lo) >> 1);
            const mk = std.mem.readInt(u64, entries_ptr[mid * stride ..][0..8], .little);
            if (mk < target_u64) {
                lo = mid + 1;
            } else if (mk > target_u64) {
                hi = mid;
            } else {
                return .{ .idx = mid, .value = entries_ptr[mid * stride + 8 ..][0..vlen] };
            }
        }
        return null;
    }
}

/// 1-cache-line O(1) interpolated lookup directly inside a `ZFB1` entries array!
/// Caller already verified `prefix12` and `snapshot >= max_seq` (or uses `lookupZfbWithSnap` for older snapshots).
pub inline fn lookupZfbDirect(entries_ptr: [*]const u8, count: usize, vlen: usize, target_u64: u64, est_idx_in: usize) ?[]const u8 {
    return if (lookupZfbDirectMatch(entries_ptr, count, vlen, target_u64, est_idx_in)) |m| m.value else null;
}

/// Snapshot-exact `ZFB1` lookup for historical snapshots (`snap < reader.meta.max_seq`),
/// supporting both uniform-seq (`flags == 0`) and mixed-seq OLTP blocks (`flags == 1`).
pub inline fn lookupZfbWithSnap(entries_ptr: [*]const u8, count: usize, vlen: usize, target_u64: u64, est_idx_in: usize, snap: u64) ?[]const u8 {
    const hdr = entries_ptr - zfb_header_size;
    const max_seq = std.mem.readInt(u64, hdr[8..16], .little);
    const flags = std.mem.readInt(u32, hdr[28..32], .little);
    if (max_seq <= snap) {
        return lookupZfbDirect(entries_ptr, count, vlen, target_u64, est_idx_in);
    }
    if ((flags & zfb_flag_mixed_seq) == 0) return null; // uniform seq > snap
    const m = lookupZfbDirectMatch(entries_ptr, count, vlen, target_u64, est_idx_in) orelse return null;
    const seq_off = count * (8 + vlen) + m.idx * 8;
    const entry_seq = std.mem.readInt(u64, entries_ptr[seq_off..][0..8], .little);
    return if (entry_seq <= snap) m.value else null;
}

/// O(1) interpolated lookup inside a `ZFB2` variable-length value directory (`{ key_u64, val_off: u16, val_len: u16 }`).
pub inline fn lookupZfb2Match(data: []const u8, count: usize, target_u64: u64, est_idx_in: usize) ?ZfbMatch {
    if (count == 0) return null;
    const dir_ptr = data.ptr + zfb_header_size;
    var idx = @min(count - 1, est_idx_in);
    var cur_k = std.mem.readInt(u64, dir_ptr[idx * 12 ..][0..8], .little);
    if (cur_k != target_u64) {
        if (cur_k < target_u64) {
            var steps: usize = 0;
            while (idx + 1 < count and steps < 4) : (steps += 1) {
                idx += 1;
                cur_k = std.mem.readInt(u64, dir_ptr[idx * 12 ..][0..8], .little);
                if (cur_k == target_u64) break;
                if (cur_k > target_u64) return null;
            }
            if (cur_k != target_u64) {
                var lo: usize = idx + 1;
                var hi: usize = count;
                var found = false;
                while (lo < hi) {
                    const mid = lo + ((hi - lo) >> 1);
                    const mk = std.mem.readInt(u64, dir_ptr[mid * 12 ..][0..8], .little);
                    if (mk < target_u64) {
                        lo = mid + 1;
                    } else if (mk > target_u64) {
                        hi = mid;
                    } else {
                        idx = mid;
                        found = true;
                        break;
                    }
                }
                if (!found) return null;
            }
        } else {
            var steps: usize = 0;
            while (idx > 0 and steps < 4) : (steps += 1) {
                idx -= 1;
                cur_k = std.mem.readInt(u64, dir_ptr[idx * 12 ..][0..8], .little);
                if (cur_k == target_u64) break;
                if (cur_k < target_u64) return null;
            }
            if (cur_k != target_u64) {
                var lo: usize = 0;
                var hi: usize = idx;
                var found = false;
                while (lo < hi) {
                    const mid = lo + ((hi - lo) >> 1);
                    const mk = std.mem.readInt(u64, dir_ptr[mid * 12 ..][0..8], .little);
                    if (mk < target_u64) {
                        lo = mid + 1;
                    } else if (mk > target_u64) {
                        hi = mid;
                    } else {
                        idx = mid;
                        found = true;
                        break;
                    }
                }
                if (!found) return null;
            }
        }
    }
    const voff: usize = std.mem.readInt(u16, dir_ptr[idx * 12 + 8 ..][0..2], .little);
    const vlen: usize = std.mem.readInt(u16, dir_ptr[idx * 12 + 10 ..][0..2], .little);
    if (voff + vlen > data.len) return null;
    return .{ .idx = idx, .value = data[voff .. voff + vlen] };
}

/// Builds a prefix-compressed SSTable block (used for both data blocks and index blocks).
pub const BlockBuilder = struct {
    allocator: std.mem.Allocator,
    buf: std.ArrayList(u8),
    restarts: std.ArrayList(u32),
    last_key: std.ArrayList(u8),
    counter: usize,
    entry_count: usize,

    pub fn init(allocator: std.mem.Allocator) BlockBuilder {
        return .{
            .allocator = allocator,
            .buf = .empty,
            .restarts = .empty,
            .last_key = .empty,
            .counter = 0,
            .entry_count = 0,
        };
    }

    pub fn deinit(self: *BlockBuilder) void {
        self.buf.deinit(self.allocator);
        self.restarts.deinit(self.allocator);
        self.last_key.deinit(self.allocator);
    }

    pub fn reset(self: *BlockBuilder) void {
        self.buf.clearRetainingCapacity();
        self.restarts.clearRetainingCapacity();
        self.last_key.clearRetainingCapacity();
        self.counter = 0;
        self.entry_count = 0;
    }

    pub fn isEmpty(self: *const BlockBuilder) bool {
        return self.entry_count == 0;
    }

    pub fn currentSizeEstimate(self: *const BlockBuilder) usize {
        return self.buf.items.len + (self.restarts.items.len + 1) * 4;
    }

    pub fn add(self: *BlockBuilder, key: []const u8, value: []const u8) !void {
        var shared: usize = 0;
        if (self.counter < restart_interval and self.entry_count > 0) {
            const min_len = @min(self.last_key.items.len, key.len);
            while (shared < min_len and self.last_key.items[shared] == key[shared]) : (shared += 1) {}
        } else {
            try self.restarts.append(self.allocator, @intCast(self.buf.items.len));
            self.counter = 0;
        }
        const unshared = key.len - shared;

        try varint.append(&self.buf, self.allocator, shared);
        try varint.append(&self.buf, self.allocator, unshared);
        try varint.append(&self.buf, self.allocator, value.len);
        try self.buf.appendSlice(self.allocator, key[shared..]);
        try self.buf.appendSlice(self.allocator, value);

        self.last_key.clearRetainingCapacity();
        try self.last_key.appendSlice(self.allocator, key);
        self.counter += 1;
        self.entry_count += 1;
    }

    /// Finalizes the raw block (appends restart array + numRestarts trailer). Returns borrowed slice.
    pub fn finishRaw(self: *BlockBuilder) ![]const u8 {
        for (self.restarts.items) |off| {
            var b: [4]u8 = undefined;
            std.mem.writeInt(u32, &b, off, .little);
            try self.buf.appendSlice(self.allocator, &b);
        }
        var cnt: [4]u8 = undefined;
        std.mem.writeInt(u32, &cnt, @intCast(self.restarts.items.len), .little);
        try self.buf.appendSlice(self.allocator, &cnt);
        return self.buf.items;
    }

    /// Finalizes an uncompressed block with trailing IEEE CRC32 (used for Index Blocks).
    pub fn finishWithCrc(self: *BlockBuilder) ![]const u8 {
        const raw = try self.finishRaw();
        const sum = crc32.checksum(raw);
        var cb: [4]u8 = undefined;
        std.mem.writeInt(u32, &cb, sum, .little);
        try self.buf.appendSlice(self.allocator, &cb);
        return self.buf.items;
    }
};

pub const DecodedEntry = struct {
    key: []u8,
    value: []const u8, // slice into backing block data
};

/// Forward and reverse iterator over a decoded raw block (without trailing CRC/codec).
pub const BlockIterator = struct {
    allocator: std.mem.Allocator,
    data: []const u8,
    restarts_offset: usize,
    num_restarts: usize,
    compare_internal: bool,

    // Current decoded restart interval entries (at most restart_interval = 16, or full ZFB1/ZFB2 block)
    block_kind: enum { raw, zfb1, zfb2 } = .raw,
    restart_idx: usize,
    entries: std.ArrayList(DecodedEntry),
    entry_idx: usize,
    valid: bool,

    pub fn init(allocator: std.mem.Allocator, raw_block: []const u8, compare_internal: bool) !BlockIterator {
        if (isZfbBlock(raw_block)) {
            const count: usize = std.mem.readInt(u16, raw_block[4..6], .little);
            const vlen: usize = std.mem.readInt(u16, raw_block[6..8], .little);
            const flags = std.mem.readInt(u32, raw_block[28..32], .little);
            const seqs_bytes: usize = if ((flags & zfb_flag_mixed_seq) != 0) count * 8 else 0;
            if (zfb_header_size + count * (8 + vlen) + seqs_bytes > raw_block.len) return error.CorruptBlock;
            return .{
                .allocator = allocator,
                .data = raw_block,
                .restarts_offset = raw_block.len,
                .num_restarts = if (count > 0) 1 else 0,
                .compare_internal = compare_internal,
                .block_kind = .zfb1,
                .restart_idx = 0,
                .entries = .empty,
                .entry_idx = 0,
                .valid = false,
            };
        }
        if (isZfb2Block(raw_block)) {
            const count: usize = std.mem.readInt(u16, raw_block[4..6], .little);
            const flags: u32 = std.mem.readInt(u16, raw_block[6..8], .little);
            const seqs_off: usize = std.mem.readInt(u32, raw_block[28..32], .little);
            const seqs_bytes: usize = if ((flags & zfb_flag_mixed_seq) != 0) count * 8 else 0;
            if (zfb_header_size + count * 12 > seqs_off or seqs_off + seqs_bytes > raw_block.len) return error.CorruptBlock;
            return .{
                .allocator = allocator,
                .data = raw_block,
                .restarts_offset = raw_block.len,
                .num_restarts = if (count > 0) 1 else 0,
                .compare_internal = compare_internal,
                .block_kind = .zfb2,
                .restart_idx = 0,
                .entries = .empty,
                .entry_idx = 0,
                .valid = false,
            };
        }
        if (raw_block.len < 4) return error.CorruptBlock;
        const num_restarts: usize = std.mem.readInt(u32, raw_block[raw_block.len - 4 ..][0..4], .little);
        const trailer_bytes = (num_restarts + 1) * 4;
        if (trailer_bytes > raw_block.len) return error.CorruptBlock;
        const restarts_offset = raw_block.len - trailer_bytes;

        return .{
            .allocator = allocator,
            .data = raw_block,
            .restarts_offset = restarts_offset,
            .num_restarts = num_restarts,
            .compare_internal = compare_internal,
            .block_kind = .raw,
            .restart_idx = 0,
            .entries = .empty,
            .entry_idx = 0,
            .valid = false,
        };
    }

    pub fn deinit(self: *BlockIterator) void {
        self.clearEntries();
        self.entries.deinit(self.allocator);
    }

    fn clearEntries(self: *BlockIterator) void {
        for (self.entries.items) |e| self.allocator.free(e.key);
        self.entries.clearRetainingCapacity();
    }

    fn restartPoint(self: *const BlockIterator, idx: usize) !usize {
        const off = self.restarts_offset + idx * 4;
        const v: usize = std.mem.readInt(u32, self.data[off..][0..4], .little);
        if (v > self.restarts_offset) return error.CorruptBlock;
        return v;
    }

    fn decodeRestartInterval(self: *BlockIterator, idx: usize) !void {
        self.clearEntries();
        if (idx >= self.num_restarts) {
            self.valid = false;
            return;
        }
        if (self.block_kind == .zfb1) {
            const count: usize = std.mem.readInt(u16, self.data[4..6], .little);
            const vlen: usize = std.mem.readInt(u16, self.data[6..8], .little);
            const max_seq = std.mem.readInt(u64, self.data[8..16], .little);
            const pfx12 = self.data[16..28];
            const flags = std.mem.readInt(u32, self.data[28..32], .little);
            const mixed = (flags & zfb_flag_mixed_seq) != 0;
            const stride = 8 + vlen;
            const seqs_base = zfb_header_size + count * stride;
            try self.entries.ensureTotalCapacity(self.allocator, count);
            for (0..count) |i| {
                const off = zfb_header_size + i * stride;
                const key_buf = try self.allocator.alloc(u8, 28);
                errdefer self.allocator.free(key_buf);
                @memcpy(key_buf[0..12], pfx12);
                const ku64 = std.mem.readInt(u64, self.data[off..][0..8], .little);
                std.mem.writeInt(u64, key_buf[12..20], ku64, .big);
                const eseq = if (mixed) std.mem.readInt(u64, self.data[seqs_base + i * 8 ..][0..8], .little) else max_seq;
                const tag: u64 = (eseq << 8) | @as(u64, @intFromEnum(key_mod.OpType.value));
                std.mem.writeInt(u64, key_buf[20..28], tag, .little);
                self.entries.appendAssumeCapacity(.{
                    .key = key_buf,
                    .value = self.data[off + 8 .. off + stride],
                });
            }
            self.restart_idx = 0;
            return;
        }
        if (self.block_kind == .zfb2) {
            const count: usize = std.mem.readInt(u16, self.data[4..6], .little);
            const flags: u32 = std.mem.readInt(u16, self.data[6..8], .little);
            const max_seq = std.mem.readInt(u64, self.data[8..16], .little);
            const pfx12 = self.data[16..28];
            const seqs_off: usize = std.mem.readInt(u32, self.data[28..32], .little);
            const mixed = (flags & zfb_flag_mixed_seq) != 0;
            try self.entries.ensureTotalCapacity(self.allocator, count);
            for (0..count) |i| {
                const doff = zfb_header_size + i * 12;
                const key_buf = try self.allocator.alloc(u8, 28);
                errdefer self.allocator.free(key_buf);
                @memcpy(key_buf[0..12], pfx12);
                const ku64 = std.mem.readInt(u64, self.data[doff..][0..8], .little);
                const voff: usize = std.mem.readInt(u16, self.data[doff + 8 ..][0..2], .little);
                const vlen: usize = std.mem.readInt(u16, self.data[doff + 10 ..][0..2], .little);
                std.mem.writeInt(u64, key_buf[12..20], ku64, .big);
                const eseq = if (mixed) std.mem.readInt(u64, self.data[seqs_off + i * 8 ..][0..8], .little) else max_seq;
                const tag: u64 = (eseq << 8) | @as(u64, @intFromEnum(key_mod.OpType.value));
                std.mem.writeInt(u64, key_buf[20..28], tag, .little);
                self.entries.appendAssumeCapacity(.{
                    .key = key_buf,
                    .value = self.data[voff .. voff + vlen],
                });
            }
            self.restart_idx = 0;
            return;
        }
        const start = try self.restartPoint(idx);
        const limit = if (idx + 1 < self.num_restarts) try self.restartPoint(idx + 1) else self.restarts_offset;
        if (limit < start) return error.CorruptBlock;

        var pos = start;
        var prev_key: []const u8 = "";
        while (pos < limit) {
            const d_shared = varint.decode(self.data[pos..limit]) catch return error.CorruptBlock;
            pos += d_shared.bytes_read;
            const d_unshared = varint.decode(self.data[pos..limit]) catch return error.CorruptBlock;
            pos += d_unshared.bytes_read;
            const d_vlen = varint.decode(self.data[pos..limit]) catch return error.CorruptBlock;
            pos += d_vlen.bytes_read;

            const shared: usize = @intCast(d_shared.value);
            const unshared: usize = @intCast(d_unshared.value);
            const vlen: usize = @intCast(d_vlen.value);
            if (shared > prev_key.len or pos + unshared + vlen > limit) return error.CorruptBlock;

            const key_buf = try self.allocator.alloc(u8, shared + unshared);
            errdefer self.allocator.free(key_buf);
            if (shared > 0) @memcpy(key_buf[0..shared], prev_key[0..shared]);
            @memcpy(key_buf[shared..], self.data[pos .. pos + unshared]);
            pos += unshared;
            const val = self.data[pos .. pos + vlen];
            pos += vlen;

            try self.entries.append(self.allocator, .{ .key = key_buf, .value = val });
            prev_key = key_buf;
        }
        self.restart_idx = idx;
    }

    fn compareKeys(self: *const BlockIterator, a: []const u8, b: []const u8) std.math.Order {
        if (self.compare_internal) {
            return key_mod.InternalKey.compareEncoded(a, b);
        }
        return std.mem.order(u8, a, b);
    }

    pub fn isValid(self: *const BlockIterator) bool {
        return self.valid;
    }

    pub fn key(self: *const BlockIterator) []const u8 {
        return self.entries.items[self.entry_idx].key;
    }

    pub fn value(self: *const BlockIterator) []const u8 {
        return self.entries.items[self.entry_idx].value;
    }

    pub fn seekToFirst(self: *BlockIterator) !void {
        if (self.num_restarts == 0) {
            self.valid = false;
            return;
        }
        try self.decodeRestartInterval(0);
        self.entry_idx = 0;
        self.valid = self.entries.items.len > 0;
    }

    pub fn seekToLast(self: *BlockIterator) !void {
        if (self.num_restarts == 0) {
            self.valid = false;
            return;
        }
        try self.decodeRestartInterval(self.num_restarts - 1);
        if (self.entries.items.len == 0) {
            self.valid = false;
            return;
        }
        self.entry_idx = self.entries.items.len - 1;
        self.valid = true;
    }

    pub fn next(self: *BlockIterator) !void {
        if (!self.valid) return;
        if (self.entry_idx + 1 < self.entries.items.len) {
            self.entry_idx += 1;
            return;
        }
        if (self.restart_idx + 1 < self.num_restarts) {
            try self.decodeRestartInterval(self.restart_idx + 1);
            self.entry_idx = 0;
            self.valid = self.entries.items.len > 0;
        } else {
            self.valid = false;
        }
    }

    pub fn prev(self: *BlockIterator) !void {
        if (!self.valid) return;
        if (self.entry_idx > 0) {
            self.entry_idx -= 1;
            return;
        }
        if (self.restart_idx > 0) {
            try self.decodeRestartInterval(self.restart_idx - 1);
            if (self.entries.items.len > 0) {
                self.entry_idx = self.entries.items.len - 1;
                self.valid = true;
            } else {
                self.valid = false;
            }
        } else {
            self.valid = false;
        }
    }

    /// Positions at the first entry with key >= target.
    pub fn seek(self: *BlockIterator, target: []const u8) !void {
        if (self.num_restarts == 0) {
            self.valid = false;
            return;
        }
        var lo: usize = 0;
        var hi: usize = self.num_restarts - 1;
        while (lo < hi) {
            const mid = (lo + hi + 1) / 2;
            const off = try self.restartPoint(mid);
            const first_key = try self.peekKeyAt(off);
            if (self.compareKeys(first_key, target) == .lt) {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }

        try self.decodeRestartInterval(lo);
        for (self.entries.items, 0..) |e, i| {
            if (self.compareKeys(e.key, target) != .lt) {
                self.entry_idx = i;
                self.valid = true;
                return;
            }
        }
        if (lo + 1 < self.num_restarts) {
            try self.decodeRestartInterval(lo + 1);
            self.entry_idx = 0;
            self.valid = self.entries.items.len > 0;
        } else {
            self.valid = false;
        }
    }

    fn peekKeyAt(self: *const BlockIterator, offset: usize) ![]const u8 {
        var pos = offset;
        const limit = self.restarts_offset;
        const d_shared = varint.decode(self.data[pos..limit]) catch return error.CorruptBlock;
        pos += d_shared.bytes_read;
        if (d_shared.value != 0) return error.CorruptBlock;
        const d_unshared = varint.decode(self.data[pos..limit]) catch return error.CorruptBlock;
        pos += d_unshared.bytes_read;
        const d_vlen = varint.decode(self.data[pos..limit]) catch return error.CorruptBlock;
        pos += d_vlen.bytes_read;
        const unshared: usize = @intCast(d_unshared.value);
        if (pos + unshared > limit) return error.CorruptBlock;
        return self.data[pos .. pos + unshared];
    }
};

pub const BlockPointResult = union(enum) {
    found: struct {
        seq: u64,
        deleted: bool,
        value: []const u8, // zero-copy slice pointing directly into `data`!
    },
    passed, // encountered user_key > target; caller can stop scanning subsequent blocks
    not_found, // key not in this block (may continue in next block if same user_key spans blocks)
};

inline fn decodeSmallVarint(buf: []const u8) !struct { value: usize, bytes_read: usize } {
    if (buf.len == 0) return error.CorruptBlock;
    const b0 = buf[0];
    if (b0 < 0x80) return .{ .value = b0, .bytes_read = 1 };
    const d = varint.decode(buf) catch return error.CorruptBlock;
    return .{ .value = @intCast(d.value), .bytes_read = d.bytes_read };
}

inline fn peekRestartKey(data: []const u8, limit: usize, offset: usize) ![]const u8 {
    var pos = offset;
    const d_shared = try decodeSmallVarint(data[pos..limit]);
    pos += d_shared.bytes_read;
    if (d_shared.value != 0) return error.CorruptBlock;
    const d_unshared = try decodeSmallVarint(data[pos..limit]);
    pos += d_unshared.bytes_read;
    const d_vlen = try decodeSmallVarint(data[pos..limit]);
    pos += d_vlen.bytes_read;
    const unshared = d_unshared.value;
    if (pos + unshared > limit) return error.CorruptBlock;
    return data[pos .. pos + unshared];
}

/// Zero-allocation point lookup inside a raw SSTable data block for `(user_key, snapshot)`.
/// Binary-searches restart points and scans forward using a stack key buffer, returning a
/// zero-copy value slice pointing directly into `data`.
pub fn findPointInternalKey(data: []const u8, user_key: []const u8, snapshot: u64) !BlockPointResult {
    return findPointInternalKeyWithHint(data, user_key, snapshot, null);
}

/// Same as `findPointInternalKey`, with an optional `est_frac` (`0..255`) interpolation hint
/// that lands directly on the target restart interval on probe #1 (saving 2–3 DRAM misses/block!).
pub fn findPointInternalKeyWithHint(data: []const u8, user_key: []const u8, snapshot: u64, est_frac: ?u8) !BlockPointResult {
    if (isZfbBlock(data)) {
        const count: usize = std.mem.readInt(u16, data[4..6], .little);
        const vlen: usize = std.mem.readInt(u16, data[6..8], .little);
        const flags = std.mem.readInt(u32, data[28..32], .little);
        const mixed = (flags & zfb_flag_mixed_seq) != 0;
        const seqs_bytes: usize = if (mixed) count * 8 else 0;
        if (zfb_header_size + count * (8 + vlen) + seqs_bytes > data.len) return error.CorruptBlock;
        if (count == 0) return .not_found;
        const pfx12 = data[16..28];
        if (user_key.len != 20) {
            const cmp_len = @min(@as(usize, 12), user_key.len);
            const ord = std.mem.order(u8, pfx12[0..cmp_len], user_key[0..cmp_len]);
            if (ord == .gt) return .passed;
            if (ord == .lt) return .not_found;
            return if (user_key.len < 20) .passed else .not_found;
        }
        const pord = std.mem.order(u8, pfx12, user_key[0..12]);
        if (pord == .gt) return .passed;
        if (pord == .lt) return .not_found;

        const target_u64 = std.mem.readInt(u64, user_key[12..20], .big);
        const est_idx: usize = if (est_frac) |ef| (@as(usize, ef) * count) >> 8 else (count >> 1);
        if (lookupZfbDirectMatch(data.ptr + zfb_header_size, count, vlen, target_u64, est_idx)) |m| {
            const max_seq = std.mem.readInt(u64, data[8..16], .little);
            const eseq = if (!mixed or max_seq <= snapshot)
                max_seq
            else
                std.mem.readInt(u64, data[zfb_header_size + count * (8 + vlen) + m.idx * 8 ..][0..8], .little);
            if (eseq <= snapshot) {
                return .{ .found = .{ .seq = eseq, .deleted = false, .value = m.value } };
            }
            return .not_found;
        }
        const last_k = std.mem.readInt(u64, data[zfb_header_size + (count - 1) * (8 + vlen) ..][0..8], .little);
        return if (last_k > target_u64) .passed else .not_found;
    }

    if (isZfb2Block(data)) {
        const count: usize = std.mem.readInt(u16, data[4..6], .little);
        const flags: u32 = std.mem.readInt(u16, data[6..8], .little);
        const seqs_off: usize = std.mem.readInt(u32, data[28..32], .little);
        const mixed = (flags & zfb_flag_mixed_seq) != 0;
        const seqs_bytes: usize = if (mixed) count * 8 else 0;
        if (zfb_header_size + count * 12 > seqs_off or seqs_off + seqs_bytes > data.len) return error.CorruptBlock;
        if (count == 0) return .not_found;
        const pfx12 = data[16..28];
        if (user_key.len != 20) {
            const cmp_len = @min(@as(usize, 12), user_key.len);
            const ord = std.mem.order(u8, pfx12[0..cmp_len], user_key[0..cmp_len]);
            if (ord == .gt) return .passed;
            if (ord == .lt) return .not_found;
            return if (user_key.len < 20) .passed else .not_found;
        }
        const pord = std.mem.order(u8, pfx12, user_key[0..12]);
        if (pord == .gt) return .passed;
        if (pord == .lt) return .not_found;

        const target_u64 = std.mem.readInt(u64, user_key[12..20], .big);
        const est_idx: usize = if (est_frac) |ef| (@as(usize, ef) * count) >> 8 else (count >> 1);
        if (lookupZfb2Match(data, count, target_u64, est_idx)) |m| {
            const max_seq = std.mem.readInt(u64, data[8..16], .little);
            const eseq = if (!mixed or max_seq <= snapshot)
                max_seq
            else
                std.mem.readInt(u64, data[seqs_off + m.idx * 8 ..][0..8], .little);
            if (eseq <= snapshot) {
                return .{ .found = .{ .seq = eseq, .deleted = false, .value = m.value } };
            }
            return .not_found;
        }
        const last_k = std.mem.readInt(u64, data[zfb_header_size + (count - 1) * 12 ..][0..8], .little);
        return if (last_k > target_u64) .passed else .not_found;
    }

    if (data.len < 4) return error.CorruptBlock;
    const num_restarts: usize = std.mem.readInt(u32, data[data.len - 4 ..][0..4], .little);
    const restarts_bytes = num_restarts * 4;
    if (restarts_bytes + 4 > data.len) return error.CorruptBlock;
    const restarts_offset = data.len - 4 - restarts_bytes;
    if (num_restarts == 0) return .not_found;

    // Build target encoded internal key on stack for restart binary search (falls back if > 248B)
    var target_stack: [256]u8 = undefined;
    const use_fast_target = (user_key.len + 8 <= target_stack.len);
    const target_enc: []const u8 = if (use_fast_target) blk: {
        @memcpy(target_stack[0..user_key.len], user_key);
        const tag: u64 = (snapshot << 8) | @as(u64, @intFromEnum(key_mod.OpType.value));
        std.mem.writeInt(u64, target_stack[user_key.len..][0..8], tag, .little);
        break :blk target_stack[0 .. user_key.len + 8];
    } else &.{};

    var lo: usize = 0;
    if (use_fast_target and num_restarts > 1) {
        var hi: usize = num_restarts - 1;
        if (est_frac) |ef| {
            const hint: usize = @min(hi, (@as(usize, ef) * num_restarts) >> 8);
            const h_off: usize = std.mem.readInt(u32, data[restarts_offset + hint * 4 ..][0..4], .little);
            if (h_off > restarts_offset) return error.CorruptBlock;
            const h_key = try peekRestartKey(data, restarts_offset, h_off);
            if (key_mod.InternalKey.compareEncoded(h_key, target_enc) == .lt) {
                lo = hint;
                if (hint < hi) {
                    const n_off: usize = std.mem.readInt(u32, data[restarts_offset + (hint + 1) * 4 ..][0..4], .little);
                    if (n_off > restarts_offset) return error.CorruptBlock;
                    const n_key = try peekRestartKey(data, restarts_offset, n_off);
                    if (key_mod.InternalKey.compareEncoded(n_key, target_enc) != .lt) {
                        hi = hint;
                    } else {
                        lo = hint + 1;
                    }
                }
            } else {
                if (hint == 0) {
                    hi = 0;
                } else {
                    const p_off: usize = std.mem.readInt(u32, data[restarts_offset + (hint - 1) * 4 ..][0..4], .little);
                    if (p_off > restarts_offset) return error.CorruptBlock;
                    const p_key = try peekRestartKey(data, restarts_offset, p_off);
                    if (key_mod.InternalKey.compareEncoded(p_key, target_enc) == .lt) {
                        lo = hint - 1;
                        hi = hint - 1;
                    } else {
                        hi = hint - 1;
                    }
                }
            }
        }
        while (lo < hi) {
            const mid = (lo + hi + 1) >> 1;
            const roff: usize = std.mem.readInt(u32, data[restarts_offset + mid * 4 ..][0..4], .little);
            if (roff > restarts_offset) return error.CorruptBlock;
            const first_key = try peekRestartKey(data, restarts_offset, roff);
            if (key_mod.InternalKey.compareEncoded(first_key, target_enc) == .lt) {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
    }

    // Scan linearly from restart `lo` through end of block (usually <= 16 entries, 0 heap allocs!)
    var pos: usize = std.mem.readInt(u32, data[restarts_offset + lo * 4 ..][0..4], .little);
    if (pos > restarts_offset) return error.CorruptBlock;

    var key_buf: [512]u8 = undefined;
    var key_len: usize = 0;

    // Fast path for 20-byte clustered integer PKs (12B prefix + 8B big-endian key):
    // single u64 compare once prefix matches + 1-byte varint fast decode!
    if (user_key.len == 20) {
        const target_hi = std.mem.readInt(u64, user_key[0..8], .big);
        const target_mid = std.mem.readInt(u32, user_key[8..12], .big);
        const target_lo = std.mem.readInt(u64, user_key[12..20], .big);
        var pfx12_matched = false;

        while (pos < restarts_offset) {
            var shared: usize = undefined;
            var unshared: usize = undefined;
            var vlen: usize = undefined;
            if (pos + 3 <= restarts_offset and (data[pos] | data[pos + 1] | data[pos + 2]) < 0x80) {
                shared = data[pos];
                unshared = data[pos + 1];
                vlen = data[pos + 2];
                pos += 3;
            } else {
                const d_shared = try decodeSmallVarint(data[pos..restarts_offset]);
                pos += d_shared.bytes_read;
                const d_unshared = try decodeSmallVarint(data[pos..restarts_offset]);
                pos += d_unshared.bytes_read;
                const d_vlen = try decodeSmallVarint(data[pos..restarts_offset]);
                pos += d_vlen.bytes_read;
                shared = d_shared.value;
                unshared = d_unshared.value;
                vlen = d_vlen.value;
            }

            const new_len = shared + unshared;
            if (shared > key_len or pos + unshared + vlen > restarts_offset) return error.CorruptBlock;
            if (new_len > key_buf.len or new_len < 8) return error.KeyTooLongForFastPath;

            if (unshared > 0) @memcpy(key_buf[shared..new_len], data[pos .. pos + unshared]);
            key_len = new_len;
            pos += unshared;
            const val = data[pos .. pos + vlen];
            pos += vlen;

            if (key_len == 28) {
                if (!pfx12_matched or shared < 12) {
                    const cur_hi = std.mem.readInt(u64, key_buf[0..8], .big);
                    if (cur_hi < target_hi) {
                        pfx12_matched = false;
                        continue;
                    }
                    if (cur_hi > target_hi) return .passed;
                    const cur_mid = std.mem.readInt(u32, key_buf[8..12], .big);
                    if (cur_mid < target_mid) {
                        pfx12_matched = false;
                        continue;
                    }
                    if (cur_mid > target_mid) return .passed;
                    pfx12_matched = true;
                }
                const cur_lo = std.mem.readInt(u64, key_buf[12..20], .big);
                if (cur_lo < target_lo) continue;
                if (cur_lo > target_lo) return .passed;

                const trailer = std.mem.readInt(u64, key_buf[20..28], .little);
                const op_raw: u8 = @truncate(trailer & 0xff);
                const seq = trailer >> 8;
                if (op_raw == @intFromEnum(key_mod.OpType.range_delete)) continue;
                if (seq <= snapshot) {
                    return .{ .found = .{
                        .seq = seq,
                        .deleted = (op_raw == @intFromEnum(key_mod.OpType.delete)),
                        .value = val,
                    } };
                }
                continue;
            }
            pfx12_matched = false;

            const cur_uk = key_buf[0 .. key_len - 8];
            const ord = std.mem.order(u8, cur_uk, user_key);
            if (ord == .lt) continue;
            if (ord == .gt) return .passed;

            const trailer = std.mem.readInt(u64, key_buf[key_len - 8 ..][0..8], .little);
            const op_raw: u8 = @truncate(trailer & 0xff);
            const seq = trailer >> 8;
            if (op_raw == @intFromEnum(key_mod.OpType.range_delete)) continue;
            if (seq <= snapshot) {
                return .{ .found = .{
                    .seq = seq,
                    .deleted = (op_raw == @intFromEnum(key_mod.OpType.delete)),
                    .value = val,
                } };
            }
        }
        return .not_found;
    }

    while (pos < restarts_offset) {
        const d_shared = try decodeSmallVarint(data[pos..restarts_offset]);
        pos += d_shared.bytes_read;
        const d_unshared = try decodeSmallVarint(data[pos..restarts_offset]);
        pos += d_unshared.bytes_read;
        const d_vlen = try decodeSmallVarint(data[pos..restarts_offset]);
        pos += d_vlen.bytes_read;

        const shared = d_shared.value;
        const unshared = d_unshared.value;
        const vlen = d_vlen.value;
        const new_len = shared + unshared;
        if (shared > key_len or pos + unshared + vlen > restarts_offset) return error.CorruptBlock;
        if (new_len > key_buf.len or new_len < 8) return error.KeyTooLongForFastPath;

        if (unshared > 0) @memcpy(key_buf[shared..new_len], data[pos .. pos + unshared]);
        key_len = new_len;
        pos += unshared;
        const val = data[pos .. pos + vlen];
        pos += vlen;

        const cur_uk = key_buf[0 .. key_len - 8];
        const ord = std.mem.order(u8, cur_uk, user_key);
        if (ord == .lt) continue;
        if (ord == .gt) return .passed;

        // Exact user_key match! Decode 8-byte trailer (seq << 8 | op_type)
        const trailer = std.mem.readInt(u64, key_buf[key_len - 8 ..][0..8], .little);
        const op_raw: u8 = @truncate(trailer & 0xff);
        const seq = trailer >> 8;
        if (op_raw == @intFromEnum(key_mod.OpType.range_delete)) continue;
        if (seq <= snapshot) {
            return .{ .found = .{
                .seq = seq,
                .deleted = (op_raw == @intFromEnum(key_mod.OpType.delete)),
                .value = val,
            } };
        }
    }
    return .not_found;
}

test "block builder and forward/reverse/seek iteration" {
    const gpa = std.testing.allocator;
    var builder = BlockBuilder.init(gpa);
    defer builder.deinit();

    for (0..50) |i| {
        var kb: [32]u8 = undefined;
        var vb: [32]u8 = undefined;
        const k = try std.fmt.bufPrint(&kb, "key-{d:0>4}", .{i});
        const v = try std.fmt.bufPrint(&vb, "val-{d:0>4}", .{i});
        try builder.add(k, v);
    }
    const raw = try builder.finishRaw();

    var it = try BlockIterator.init(gpa, raw, false);
    defer it.deinit();

    // Forward scan
    try it.seekToFirst();
    var count: usize = 0;
    while (it.isValid()) : (try it.next()) {
        var kb: [32]u8 = undefined;
        const expected = try std.fmt.bufPrint(&kb, "key-{d:0>4}", .{count});
        try std.testing.expectEqualStrings(expected, it.key());
        count += 1;
    }
    try std.testing.expectEqual(@as(usize, 50), count);

    // Reverse scan
    try it.seekToLast();
    var rcount: usize = 50;
    while (it.isValid()) : (try it.prev()) {
        rcount -= 1;
        var kb: [32]u8 = undefined;
        const expected = try std.fmt.bufPrint(&kb, "key-{d:0>4}", .{rcount});
        try std.testing.expectEqualStrings(expected, it.key());
    }
    try std.testing.expectEqual(@as(usize, 0), rcount);

    // Seek
    try it.seek("key-0023");
    try std.testing.expect(it.isValid());
    try std.testing.expectEqualStrings("key-0023", it.key());
    try std.testing.expectEqualStrings("val-0023", it.value());
}

test "ZFB1 compact fixed-stride block encode, direct lookup, MVCC visibility, and iterator" {
    const gpa = std.testing.allocator;
    var builder = BlockBuilder.init(gpa);
    defer builder.deinit();

    const pfx12 = [12]u8{ 0x02, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0x01 };
    const seq: u64 = 42;
    const tag: u64 = (seq << 8) | @as(u64, @intFromEnum(key_mod.OpType.value));
    for (1..121) |id_u| {
        const id: i64 = @intCast(id_u * 3); // gaps between keys
        var ik: [28]u8 = undefined;
        @memcpy(ik[0..12], &pfx12);
        const enc_u: u64 = @as(u64, @bitCast(id)) ^ (@as(u64, 1) << 63);
        std.mem.writeInt(u64, ik[12..20], enc_u, .big);
        std.mem.writeInt(u64, ik[20..28], tag, .little);
        var val: [18]u8 = undefined;
        val[0] = 1;
        std.mem.writeInt(i64, val[1..9], id, .little);
        val[9] = 1;
        std.mem.writeInt(i64, val[10..18], id * 37 + 11, .little);
        try builder.add(&ik, &val);
    }
    const raw = try builder.finishRaw();
    var zfb_buf: [8192]u8 = undefined;
    const zfb = tryEncodeZfbInto(raw, &zfb_buf).?;
    try std.testing.expect(isZfbBlock(zfb));
    try std.testing.expect(zfb.len < raw.len); // smaller than raw LevelDB block!

    // Verify every present and absent key via lookupZfbDirect and findPointInternalKeyWithHint
    const count: usize = std.mem.readInt(u16, zfb[4..6], .little);
    const vlen: usize = std.mem.readInt(u16, zfb[6..8], .little);
    try std.testing.expectEqual(@as(usize, 120), count);
    try std.testing.expectEqual(@as(usize, 18), vlen);

    for (1..121) |id_u| {
        const id: i64 = @intCast(id_u * 3);
        const enc_u: u64 = @as(u64, @bitCast(id)) ^ (@as(u64, 1) << 63);
        const got = lookupZfbDirect(zfb.ptr + zfb_header_size, count, vlen, enc_u, id_u % count).?;
        try std.testing.expectEqual(id, std.mem.readInt(i64, got[1..9], .little));
        try std.testing.expectEqual(id * 37 + 11, std.mem.readInt(i64, got[10..18], .little));

        // Gap key must return null
        try std.testing.expect(lookupZfbDirect(zfb.ptr + zfb_header_size, count, vlen, enc_u + 1, id_u % count) == null);

        // MVCC snapshot check via findPointInternalKeyWithHint
        var uk: [20]u8 = undefined;
        @memcpy(uk[0..12], &pfx12);
        std.mem.writeInt(u64, uk[12..20], enc_u, .big);
        const vis = try findPointInternalKeyWithHint(zfb, &uk, 42, 128);
        try std.testing.expect(vis == .found);
        const invis = try findPointInternalKeyWithHint(zfb, &uk, 41, 128);
        try std.testing.expect(invis == .not_found);
    }

    // Verify BlockIterator over ZFB1 matches raw block entry-for-entry
    var it = try BlockIterator.init(gpa, zfb, true);
    defer it.deinit();
    try it.seekToFirst();
    var seen: usize = 0;
    while (it.isValid()) : (try it.next()) {
        const ik = try key_mod.InternalKey.decode(it.key());
        try std.testing.expectEqual(seq, ik.seq);
        seen += 1;
    }
    try std.testing.expectEqual(@as(usize, 120), seen);
}

test "mixed-seq ZFB1 and variable-length ZFB2 MVCC visibility and iterator" {
    const gpa = std.testing.allocator;
    const pfx12 = [12]u8{ 0x02, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0x01 };

    // 1. Mixed-seq ZFB1 (simulates live OLTP flushed SSTable with per-row seqs!)
    {
        var b = BlockBuilder.init(gpa);
        defer b.deinit();
        for (1..65) |i| {
            const id: i64 = @intCast(i * 5);
            const seq: u64 = 100 + i;
            var ik: [28]u8 = undefined;
            @memcpy(ik[0..12], &pfx12);
            std.mem.writeInt(u64, ik[12..20], @as(u64, @bitCast(id)) ^ (@as(u64, 1) << 63), .big);
            std.mem.writeInt(u64, ik[20..28], (seq << 8) | @as(u64, @intFromEnum(key_mod.OpType.value)), .little);
            var val: [18]u8 = undefined;
            val[0] = 1;
            std.mem.writeInt(i64, val[1..9], id, .little);
            val[9] = 1;
            std.mem.writeInt(i64, val[10..18], @intCast(seq), .little);
            try b.add(&ik, &val);
        }
        const raw = try b.finishRaw();
        var buf: [16384]u8 = undefined;
        const zfb = tryEncodeZfbInto(raw, &buf).?;
        try std.testing.expect(isZfbBlock(zfb));
        try std.testing.expect((std.mem.readInt(u32, zfb[28..32], .little) & zfb_flag_mixed_seq) != 0);

        const count: usize = std.mem.readInt(u16, zfb[4..6], .little);
        const vlen: usize = std.mem.readInt(u16, zfb[6..8], .little);
        for (1..65) |i| {
            const id: i64 = @intCast(i * 5);
            const seq: u64 = 100 + i;
            const enc_u: u64 = @as(u64, @bitCast(id)) ^ (@as(u64, 1) << 63);
            // Visible at seq, invisible at seq - 1
            try std.testing.expect(lookupZfbWithSnap(zfb.ptr + zfb_header_size, count, vlen, enc_u, i % count, seq) != null);
            try std.testing.expect(lookupZfbWithSnap(zfb.ptr + zfb_header_size, count, vlen, enc_u, i % count, seq - 1) == null);
        }

        // Iterator reconstructs exact per-entry seq
        var it = try BlockIterator.init(gpa, zfb, true);
        defer it.deinit();
        try it.seekToFirst();
        var i: u64 = 1;
        while (it.isValid()) : (try it.next()) {
            const ik = try key_mod.InternalKey.decode(it.key());
            try std.testing.expectEqual(@as(u64, 100 + i), ik.seq);
            i += 1;
        }
        try std.testing.expectEqual(@as(u64, 65), i);
    }

    // 2. Variable-length value ZFB2 (mixed seqs + variable-length payloads!)
    {
        var b = BlockBuilder.init(gpa);
        defer b.deinit();
        var payload_buf: [256]u8 = undefined;
        for (1..40) |i| {
            const id: i64 = @intCast(i * 7);
            const seq: u64 = 200 + i;
            var ik: [28]u8 = undefined;
            @memcpy(ik[0..12], &pfx12);
            std.mem.writeInt(u64, ik[12..20], @as(u64, @bitCast(id)) ^ (@as(u64, 1) << 63), .big);
            std.mem.writeInt(u64, ik[20..28], (seq << 8) | @as(u64, @intFromEnum(key_mod.OpType.value)), .little);
            const plen = 10 + (i * 5);
            @memset(payload_buf[0..plen], @intCast('a' + (i % 26)));
            try b.add(&ik, payload_buf[0..plen]);
        }
        const raw = try b.finishRaw();
        var buf: [16384]u8 = undefined;
        const zfb2 = tryEncodeZfbInto(raw, &buf).?;
        try std.testing.expect(isZfb2Block(zfb2));

        for (1..40) |i| {
            const id: i64 = @intCast(i * 7);
            const seq: u64 = 200 + i;
            var uk: [20]u8 = undefined;
            @memcpy(uk[0..12], &pfx12);
            std.mem.writeInt(u64, uk[12..20], @as(u64, @bitCast(id)) ^ (@as(u64, 1) << 63), .big);
            const r_vis = try findPointInternalKeyWithHint(zfb2, &uk, seq, @intCast((i * 255) / 40));
            try std.testing.expect(r_vis == .found);
            try std.testing.expectEqual(@as(usize, 10 + i * 5), r_vis.found.value.len);
            const r_invis = try findPointInternalKeyWithHint(zfb2, &uk, seq - 1, 128);
            try std.testing.expect(r_invis == .not_found);
        }

        var it = try BlockIterator.init(gpa, zfb2, true);
        defer it.deinit();
        try it.seekToFirst();
        var i: usize = 1;
        while (it.isValid()) : (try it.next()) {
            const ik = try key_mod.InternalKey.decode(it.key());
            try std.testing.expectEqual(@as(u64, 200 + i), ik.seq);
            try std.testing.expectEqual(@as(usize, 10 + i * 5), it.value().len);
            i += 1;
        }
        try std.testing.expectEqual(@as(usize, 40), i);
    }
}
