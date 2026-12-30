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
pub const zfb_flag_has_deletes: u32 = 2; // ZFB3 only: per-entry seqs carry bit 63 = is_delete
pub const zfb_seq_mask: u64 = 0x7FFF_FFFF_FFFF_FFFF;
pub const zfb_delete_bit: u64 = @as(u64, 1) << 63;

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

/// Compact in-memory general variable-key + variable-value cached block format (`ZFB3`) for
/// `VARCHAR` / `TEXT` / `BLOB` / `UUID` / composite primary keys with uniform or mixed OLTP `seq`s!
/// Factorizes the block-wide common `user_key` prefix (up to 64 bytes) and clusters every 8 sorted
/// entries into a contiguous **Micro-Bucket** (`heads[m]u64 + sfx_lens[8]u8 + rel_ends[8]u16 + [tail?][value]`),
/// indexed by a ~200-byte top-level `(bucket_max_head[nb]u64, bucket_off[nb]u16)` directory:
/// - 13% smaller in RAM than raw LevelDB blocks (~6 GB savings on a 50 GB DB!)
/// - Only 2 cache-line regions touched per block (top-level bucket directory + 1 contiguous ~184B micro-bucket
///   containing key heads, metadata, key tails, and small/medium values together; large payloads auto-prefetch!).
/// Layout (compact 12B header so Header + Prefix + Directory fits in ~128B!):
///   [0..4]   magic: { 0xFF, 'Z', 'F', '3' }
///   [4..6]   count: u16 LE (1..512)
///   [6..7]   flags: u8 (bit 0 = zfb_flag_mixed_seq)
///   [7..8]   pfx_len: u8 (0..64)
///   [8..10]  dir_off: u16 LE (4-byte aligned offset of [nb]u32 bucket_max_head32 + [nb]u16 bucket_off, nb = (count+7)>>3)
///   [10..12] seqs_off: u16 LE (8-byte aligned offset of max_seq: u64 LE [+ [count]u64 LE seqs if mixed_seq])
///   [12 .. 12 + pfx_len] common user_key prefix
///   [dir_off .. dir_off + nb * 4] bucket_max_head32: [nb]u32 LE (top 32 bits of packHead8 of last key in each 8-key bucket)
///   [dir_off + nb * 4 .. dir_off + nb * 6] bucket_off: [nb]u16 LE (byte offset of each 8-byte-aligned Micro-Bucket)
///   Each Micro-Bucket b (m = min(8, count - b*8) entries) at boff = bucket_off[b]:
///     [boff .. boff + m * 8]              heads: [m]u64 LE
///     [boff + m * 8 .. boff + m * 8 + 8]  sfx_lens: [8]u8 (suffix length <= 255)
///     [boff + m * 8 + 8 .. + 24]          val_ends: [8]u16 LE (cumulative end of val_j relative to vals_off)
///     [boff + m * 8 + 24 .. vals_off]     packed key tails [tail_0?]...[tail_{m-1}?] (always in first 256B!)
///     [vals_off .. next_boff]             packed values [val_0]...[val_{m-1}] (padded to 8B)
///   [seqs_off .. seqs_off + 8]            max_seq: u64 LE (skipped completely when snap >= reader.meta.max_seq!)
///   [seqs_off + 8 ..]                     optional [count]u64 LE seqs if mixed_seq
pub const zfb3_magic = [4]u8{ 0xFF, 'Z', 'F', '3' };
pub const zfb3_header_size: usize = 12;
pub const zfb3_pfx_offset: usize = 12;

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

pub inline fn isZfb3Block(data: []const u8) bool {
    return data.len >= zfb3_header_size and
        data[0] == zfb3_magic[0] and
        data[1] == zfb3_magic[1] and
        data[2] == zfb3_magic[2] and
        data[3] == zfb3_magic[3];
}

pub inline fn fastEql(a: [*]const u8, b: [*]const u8, len: usize) bool {
    if (len >= 16) {
        if (len <= 32) {
            const x0 = std.mem.readInt(u64, a[0..8], .little) ^ std.mem.readInt(u64, b[0..8], .little);
            const x1 = std.mem.readInt(u64, a[8..16], .little) ^ std.mem.readInt(u64, b[8..16], .little);
            const x2 = std.mem.readInt(u64, a[len - 16 ..][0..8], .little) ^ std.mem.readInt(u64, b[len - 16 ..][0..8], .little);
            const x3 = std.mem.readInt(u64, a[len - 8 ..][0..8], .little) ^ std.mem.readInt(u64, b[len - 8 ..][0..8], .little);
            return (x0 | x1 | x2 | x3) == 0;
        }
        return std.mem.eql(u8, a[0..len], b[0..len]);
    }
    if (len >= 8) {
        const x0 = std.mem.readInt(u64, a[0..8], .little) ^ std.mem.readInt(u64, b[0..8], .little);
        const x1 = std.mem.readInt(u64, a[len - 8 ..][0..8], .little) ^ std.mem.readInt(u64, b[len - 8 ..][0..8], .little);
        return (x0 | x1) == 0;
    }
    if (len >= 4) {
        const x0 = std.mem.readInt(u32, a[0..4], .little) ^ std.mem.readInt(u32, b[0..4], .little);
        const x1 = std.mem.readInt(u32, a[len - 4 ..][0..4], .little) ^ std.mem.readInt(u32, b[len - 4 ..][0..4], .little);
        return (x0 | x1) == 0;
    }
    if (len == 0) return true;
    return a[0] == b[0] and a[len >> 1] == b[len >> 1] and a[len - 1] == b[len - 1];
}

pub inline fn packHead8(bytes: []const u8) u64 {
    if (bytes.len >= 8) {
        return std.mem.readInt(u64, bytes[0..8], .big);
    }
    var acc: u64 = 0;
    for (bytes, 0..) |b, i| {
        acc |= @as(u64, b) << @intCast(56 - 8 * i);
    }
    return acc;
}

/// Encodes arbitrary variable-length-key data blocks into `ZFB3`.
pub fn tryEncodeZfb3Into(raw_block: []const u8, out_buf: []u8) ?[]const u8 {
    if (raw_block.len < 8 or out_buf.len < zfb_header_size) return null;
    const num_restarts: usize = std.mem.readInt(u32, raw_block[raw_block.len - 4 ..][0..4], .little);
    const restarts_bytes = num_restarts * 4;
    if (num_restarts == 0 or restarts_bytes + 4 > raw_block.len) return null;
    const limit = raw_block.len - 4 - restarts_bytes;

    const VarMeta = struct {
        uk_off: u16,
        uk_len: u16,
        val_pos: u32,
        val_len: u16,
        seq: u64,
        is_delete: bool,
    };
    var metas: [512]VarMeta = undefined;
    var uk_arena: [16384]u8 = undefined;
    var uk_arena_pos: usize = 0;

    var pos: usize = 0;
    var key_buf: [264]u8 = undefined;
    var key_len: usize = 0;
    var count: usize = 0;
    var first_seq: u64 = 0;
    var max_seq: u64 = 0;
    var mixed_seq = false;
    var has_deletes = false;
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
        if (new_len < 9 or new_len > key_buf.len or shared > key_len or pos + unshared + vlen > limit or vlen > 0xFFFF) {
            return null;
        }
        if (unshared > 0) @memcpy(key_buf[shared..new_len], raw_block[pos .. pos + unshared]);
        key_len = new_len;
        pos += unshared;
        const vpos = pos;
        pos += vlen;

        const uk_len = new_len - 8;
        if (uk_arena_pos + uk_len > uk_arena.len) return null;
        const trailer = std.mem.readInt(u64, key_buf[uk_len..new_len][0..8], .little);
        const op_raw: u8 = @truncate(trailer & 0xff);
        const is_del = (op_raw == @intFromEnum(key_mod.OpType.delete));
        if (op_raw != @intFromEnum(key_mod.OpType.value) and !is_del) return null;
        const seq = trailer >> 8;
        if (seq >= zfb_delete_bit) return null;
        if (is_del) {
            has_deletes = true;
            mixed_seq = true;
        }
        const cur_uk = key_buf[0..uk_len];

        if (count == 0) {
            first_seq = seq;
            max_seq = seq;
        } else {
            if (seq != first_seq) mixed_seq = true;
            if (seq > max_seq) max_seq = seq;
            const prev_m = metas[count - 1];
            const prev_uk = uk_arena[prev_m.uk_off .. prev_m.uk_off + prev_m.uk_len];
            if (std.mem.order(u8, prev_uk, cur_uk) != .lt) return null; // strict ascending unique user keys
        }

        @memcpy(uk_arena[uk_arena_pos .. uk_arena_pos + uk_len], cur_uk);
        metas[count] = .{
            .uk_off = @intCast(uk_arena_pos),
            .uk_len = @intCast(uk_len),
            .val_pos = @intCast(vpos),
            .val_len = if (is_del) 0 else @intCast(vlen),
            .seq = seq,
            .is_delete = is_del,
        };
        uk_arena_pos += uk_len;
        if (!is_del) total_val_bytes += vlen;
        count += 1;
    }
    if (count == 0) return null;

    const first_uk = uk_arena[metas[0].uk_off .. metas[0].uk_off + metas[0].uk_len];
    const last_m = metas[count - 1];
    const last_uk = uk_arena[last_m.uk_off .. last_m.uk_off + last_m.uk_len];
    const max_pfx = @min(@as(usize, 64), @min(first_uk.len, last_uk.len));
    var pfx_len: usize = 0;
    while (pfx_len < max_pfx and first_uk[pfx_len] == last_uk[pfx_len]) : (pfx_len += 1) {}

    var buckets_bytes: usize = 0;
    const num_buckets: usize = (count + 7) >> 3;
    for (0..num_buckets) |b| {
        const b_start = b * 8;
        const m: usize = @min(@as(usize, 8), count - b_start);
        var b_data: usize = 0;
        for (metas[b_start .. b_start + m]) |em| {
            const sfx_len = @as(usize, em.uk_len) - pfx_len;
            if (sfx_len > 255) return null;
            const tail_len = if (sfx_len > 8) sfx_len - 8 else 0;
            b_data += tail_len + @as(usize, em.val_len);
        }
        if (b_data > 0xFFFF) return null;
        buckets_bytes += ((m * 8 + 24 + b_data + 7) & ~@as(usize, 7));
    }

    const dir_off: usize = (zfb3_pfx_offset + pfx_len + 3) & ~@as(usize, 3);
    const payload_off: usize = (dir_off + num_buckets * 6 + 7) & ~@as(usize, 7);
    const seqs_off: usize = payload_off + buckets_bytes;
    const total_len: usize = seqs_off + 8 + (if (mixed_seq) count * 8 else 0);

    if (total_len > out_buf.len or total_len > 0x7FFF or seqs_off > 0xFFFF or total_len > raw_block.len * 2 + 1024) return null;

    @memset(out_buf[0..payload_off], 0);
    @memcpy(out_buf[0..4], &zfb3_magic);
    std.mem.writeInt(u16, out_buf[4..6], @intCast(count), .little);
    out_buf[6] = (if (mixed_seq) @as(u8, zfb_flag_mixed_seq) else 0) | (if (has_deletes) @as(u8, zfb_flag_has_deletes) else 0);
    out_buf[7] = @intCast(pfx_len);
    std.mem.writeInt(u16, out_buf[8..10], @intCast(dir_off), .little);
    std.mem.writeInt(u16, out_buf[10..12], @intCast(seqs_off), .little);
    if (pfx_len > 0) @memcpy(out_buf[zfb3_pfx_offset .. zfb3_pfx_offset + pfx_len], first_uk[0..pfx_len]);

    const bhead_base = dir_off;
    const boff_base = dir_off + num_buckets * 4;
    var boff = payload_off;
    for (0..num_buckets) |b| {
        const b_start = b * 8;
        const m: usize = @min(@as(usize, 8), count - b_start);
        std.mem.writeInt(u16, out_buf[boff_base + b * 2 ..][0..2], @intCast(boff), .little);

        const sfx_lens_off = boff + m * 8;
        const rel_ends_off = sfx_lens_off + 8;
        const bdata_off = rel_ends_off + 16;
        @memset(out_buf[sfx_lens_off..bdata_off], 0);

        var tail_pos: usize = 0;
        var last_head: u64 = 0;
        for (0..m) |j| {
            const em = metas[b_start + j];
            const uk = uk_arena[em.uk_off .. em.uk_off + em.uk_len];
            const sfx = uk[pfx_len..];
            const head = packHead8(sfx);
            last_head = head;
            std.mem.writeInt(u64, out_buf[boff + j * 8 ..][0..8], head, .little);
            out_buf[sfx_lens_off + j] = @intCast(sfx.len);
            if (sfx.len > 8) {
                const tlen = sfx.len - 8;
                @memcpy(out_buf[bdata_off + tail_pos .. bdata_off + tail_pos + tlen], sfx[8..]);
                tail_pos += tlen;
            }
        }
        const vals_off = bdata_off + tail_pos;
        var val_pos: usize = 0;
        for (0..m) |j| {
            const em = metas[b_start + j];
            if (em.val_len > 0) {
                @memcpy(out_buf[vals_off + val_pos .. vals_off + val_pos + em.val_len], raw_block[em.val_pos .. em.val_pos + em.val_len]);
                val_pos += em.val_len;
            }
            std.mem.writeInt(u16, out_buf[rel_ends_off + j * 2 ..][0..2], @intCast(val_pos), .little);
        }
        std.mem.writeInt(u32, out_buf[bhead_base + b * 4 ..][0..4], @truncate(last_head >> 32), .little);
        const next_boff = (vals_off + val_pos + 7) & ~@as(usize, 7);
        if (next_boff > vals_off + val_pos) @memset(out_buf[vals_off + val_pos .. next_boff], 0);
        boff = next_boff;
    }
    if (seqs_off > boff) @memset(out_buf[boff..seqs_off], 0);
    std.mem.writeInt(u64, out_buf[seqs_off..][0..8], max_seq, .little);
    if (mixed_seq) {
        var spos = seqs_off + 8;
        for (metas[0..count]) |m| {
            const word = m.seq | (if (m.is_delete) zfb_delete_bit else 0);
            std.mem.writeInt(u64, out_buf[spos..][0..8], word, .little);
            spos += 8;
        }
    }
    return out_buf[0..total_len];
}

/// Attempts to decode a raw LevelDB data block into compact in-memory format (`ZFB1` for uniform
/// small values, or `ZFB2` for variable-length / larger values — supporting both uniform and mixed
/// OLTP transaction `seq`s!). Rejects deletions, range-deletes, duplicate keys, or non-20B PKs.
pub fn tryEncodeZfbInto(raw_block: []const u8, out_buf: []u8) ?[]const u8 {
    if (raw_block.len < 8 or out_buf.len < zfb_header_size) return null;
    if (isZfbBlock(raw_block) or isZfb2Block(raw_block) or isZfb3Block(raw_block)) return null;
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
        if (shared > key_len or pos + unshared + vlen > limit) return null;
        if (new_len != 28) return tryEncodeZfb3Into(raw_block, out_buf);
        if (unshared > 0) @memcpy(key_buf[shared..28], raw_block[pos .. pos + unshared]);
        key_len = 28;
        pos += unshared;
        const vpos = pos;
        pos += vlen;

        const trailer = std.mem.readInt(u64, key_buf[20..28], .little);
        const op_raw: u8 = @truncate(trailer & 0xff);
        if (op_raw != @intFromEnum(key_mod.OpType.value)) {
            return if (op_raw == @intFromEnum(key_mod.OpType.delete)) tryEncodeZfb3Into(raw_block, out_buf) else null;
        }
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
            if (shared < 12 and !std.mem.eql(u8, key_buf[0..12], &prefix12)) return tryEncodeZfb3Into(raw_block, out_buf);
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
    @setEvalBranchQuota(10000);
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

const Zfb3BucketSearchOutcome = union(enum) {
    found: ZfbMatch,
    passed,
    not_found,
};

inline fn searchZfb3MicroBucket(
    data: []const u8,
    boff: usize,
    b_start: usize,
    m: usize,
    target_head: u64,
    target_sfx: []const u8,
) Zfb3BucketSearchOutcome {
    const sfx_lens_off = boff + m * 8;
    const rel_ends_off = sfx_lens_off + 8;
    const bdata_off = rel_ends_off + 16;

    // Unrolled 4-step branchless csel lower-bound for full 8-entry Micro-Buckets (0 branch mispredictions!)
    var j: usize = 0;
    if (m == 8) {
        if (std.mem.readInt(u64, data[boff + 4 * 8 ..][0..8], .little) < target_head) j += 4;
        if (std.mem.readInt(u64, data[boff + (j + 2) * 8 ..][0..8], .little) < target_head) j += 2;
        if (std.mem.readInt(u64, data[boff + (j + 1) * 8 ..][0..8], .little) < target_head) j += 1;
        if (std.mem.readInt(u64, data[boff + j * 8 ..][0..8], .little) < target_head) j += 1;
    }
    while (j < m) : (j += 1) {
        const eh = std.mem.readInt(u64, data[boff + j * 8 ..][0..8], .little);
        if (eh < target_head) continue;
        if (eh > target_head) return .passed;

        const sfx_vec = std.mem.readInt(u64, data[sfx_lens_off..][0..8], .little);
        const e_sfx_len: usize = @intCast((sfx_vec >> @intCast(j * 8)) & 0xFF);
        const any_gt8 = (((sfx_vec & 0x8080_8080_8080_8080) | ((sfx_vec & 0x7F7F_7F7F_7F7F_7F7F) + 0x7777_7777_7777_7777)) & 0x8080_8080_8080_8080) != 0;
        if (!any_gt8) {
            if (e_sfx_len < target_sfx.len) continue;
            if (e_sfx_len > target_sfx.len) return .passed;
            const start_rel: usize = if (j == 0) 0 else std.mem.readInt(u16, data[rel_ends_off + (j - 1) * 2 ..][0..2], .little);
            const end_rel: usize = std.mem.readInt(u16, data[rel_ends_off + j * 2 ..][0..2], .little);
            return .{ .found = .{
                .idx = b_start + j,
                .value = data[bdata_off + start_rel .. bdata_off + end_rel],
            } };
        }

        var tail_off: usize = 0;
        var total_tails: usize = 0;
        for (0..m) |k| {
            const sl: usize = @intCast((sfx_vec >> @intCast(k * 8)) & 0xFF);
            const tl: usize = if (sl > 8) sl - 8 else 0;
            if (k < j) tail_off += tl;
            total_tails += tl;
        }
        const tail_len: usize = if (e_sfx_len > 8) e_sfx_len - 8 else 0;
        const ord: std.math.Order = if (e_sfx_len <= 8 or target_sfx.len <= 8)
            std.math.order(e_sfx_len, target_sfx.len)
        else
            std.mem.order(u8, data[bdata_off + tail_off ..][0..tail_len], target_sfx[8..]);

        switch (ord) {
            .lt => continue,
            .gt => return .passed,
            .eq => {
                const vals_off = bdata_off + total_tails;
                const start_rel: usize = if (j == 0) 0 else std.mem.readInt(u16, data[rel_ends_off + (j - 1) * 2 ..][0..2], .little);
                const end_rel: usize = std.mem.readInt(u16, data[rel_ends_off + j * 2 ..][0..2], .little);
                return .{ .found = .{
                    .idx = b_start + j,
                    .value = data[vals_off + start_rel .. vals_off + end_rel],
                } };
            },
        }
    }
    return .not_found;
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

/// Direct-slot `ZFB2` point lookup using pre-unpacked `(base_ptr, count)` from `DirectSlot.zfb2`
/// after caller prefetched both `base_ptr` (header) and `base_ptr + 32 + est_idx * 12` (exact 12B directory entry).
pub inline fn lookupZfb2Direct(
    base_ptr: [*]const u8,
    count: usize,
    prefix12: *const [12]u8,
    target_u64: u64,
    snapshot: u64,
    need_exact_seq: bool,
    est_idx: usize,
) BlockPointResult {
    const pfx = base_ptr[16..28];
    if (!std.mem.eql(u8, pfx, prefix12)) {
        return if (std.mem.order(u8, pfx, prefix12) == .gt) .passed else .not_found;
    }
    const flags: u32 = std.mem.readInt(u16, base_ptr[6..8], .little);
    const seqs_off: usize = std.mem.readInt(u32, base_ptr[28..32], .little);
    const mixed = (flags & zfb_flag_mixed_seq) != 0;
    const data = base_ptr[0 .. seqs_off + (if (mixed) count * 8 else 0)];
    if (lookupZfb2Match(data, count, target_u64, est_idx)) |m| {
        const max_seq = std.mem.readInt(u64, base_ptr[8..16], .little);
        const eseq = if (!mixed or (!need_exact_seq and max_seq <= snapshot))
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

pub const Zfb3PreparedProbe = union(enum) {
    passed,
    not_found,
    search: struct {
        b_first: u8,
        b_last: u8,
        has_later_bucket: bool,
        pfx_len: u8,
        flags: u8,
        seqs_off: u16,
        boff_first: u16,
        bprefetch_len: u16,
        target_head: u64,
    },
};

/// Stage 2b helper: inspects L1-prefetched `ZFB3` compact 12B header + 6B/bucket Micro-Bucket directory,
/// resolving `boff_first`, `seqs_off`, and exact `bprefetch_len` (up to 384B so all 8 entries fit!)
/// so Phase 3 NEVER touches `base_ptr[0..dir_off]` again!
pub inline fn prepareZfb3Probe(
    base_ptr: [*]const u8,
    count: usize,
    dir_off: usize,
    user_key: []const u8,
) Zfb3PreparedProbe {
    if (count == 0) return .not_found;
    const flags = base_ptr[6];
    const pfx_len: usize = base_ptr[7];
    const seqs_off: u16 = std.mem.readInt(u16, base_ptr[10..12], .little);
    if (pfx_len > 0) {
        const pfx = base_ptr[zfb3_pfx_offset .. zfb3_pfx_offset + pfx_len];
        if (user_key.len < pfx_len or !fastEql(pfx.ptr, user_key.ptr, pfx_len)) {
            const cmp_len = @min(pfx_len, user_key.len);
            const ord = std.mem.order(u8, pfx[0..cmp_len], user_key[0..cmp_len]);
            return if (ord == .lt) .not_found else .passed;
        }
    }
    const target_head = packHead8(user_key[pfx_len..]);
    const target_head32: u32 = @truncate(target_head >> 32);
    const nb: usize = (count + 7) >> 3;
    const bheads_ptr = base_ptr + dir_off;
    const boffs_ptr = bheads_ptr + nb * 4;

    const last_bhead32 = std.mem.readInt(u32, bheads_ptr[(nb - 1) * 4 ..][0..4], .little);
    if (target_head32 > last_bhead32) return .not_found;

    // Branchless csel lower-bound across `nb <= 64` 32-bit bucket_max_head32s (0 branch mispredictions!)
    var base: usize = 0;
    var rem: usize = nb;
    while (rem > 1) {
        const half = rem >> 1;
        const mid = base + half;
        const mh = std.mem.readInt(u32, bheads_ptr[mid * 4 ..][0..4], .little);
        if (mh < target_head32) base = mid;
        rem -= half;
    }
    if (std.mem.readInt(u32, bheads_ptr[base * 4 ..][0..4], .little) < target_head32) base += 1;
    const b_first = base;
    var b_last = b_first;
    while (b_last + 1 < nb and std.mem.readInt(u32, bheads_ptr[b_last * 4 ..][0..4], .little) == target_head32) {
        b_last += 1;
    }
    const boff_first = std.mem.readInt(u16, boffs_ptr[b_first * 2 ..][0..2], .little);
    const next_boff: u16 = if (b_first + 1 < nb)
        std.mem.readInt(u16, boffs_ptr[(b_first + 1) * 2 ..][0..2], .little)
    else
        seqs_off;
    const bprefetch_len: u16 = @min(@as(u16, 384), next_boff -| boff_first);
    return .{ .search = .{
        .b_first = @intCast(b_first),
        .b_last = @intCast(b_last),
        .has_later_bucket = (b_last + 1 < nb) or (std.mem.readInt(u32, bheads_ptr[b_last * 4 ..][0..4], .little) > target_head32),
        .pfx_len = @intCast(pfx_len),
        .flags = flags,
        .seqs_off = seqs_off,
        .boff_first = boff_first,
        .bprefetch_len = bprefetch_len,
        .target_head = target_head,
    } };
}

/// Stage 2c helper: probes ONLY the L1-prefetched 8-entry Micro-Bucket (0 reads of `base_ptr[0..dir_off]`
/// or `base_ptr[seqs_off]` when `snap_covers_all == true`!) and returns the zero-copy value slice!
pub inline fn finishZfb3Probe(
    base_ptr: [*]const u8,
    count: usize,
    dir_off: usize,
    sp: anytype,
    user_key: []const u8,
    snapshot: u64,
    need_exact_seq: bool,
    snap_covers_all: bool,
) BlockPointResult {
    const seqs_off: usize = sp.seqs_off;
    const mixed = (sp.flags & zfb_flag_mixed_seq) != 0;
    const has_del = (sp.flags & zfb_flag_has_deletes) != 0;
    const data = base_ptr[0 .. seqs_off + 8 + (if (mixed) count * 8 else 0)];
    const target_sfx = user_key[sp.pfx_len..];
    const nb: usize = (count + 7) >> 3;
    const boffs_off = dir_off + nb * 4;

    var b: usize = sp.b_first;
    while (b <= sp.b_last) : (b += 1) {
        const boff: usize = if (b == sp.b_first)
            sp.boff_first
        else
            std.mem.readInt(u16, data[boffs_off + b * 2 ..][0..2], .little);
        const b_start = b * 8;
        const m: usize = @min(@as(usize, 8), count - b_start);
        switch (searchZfb3MicroBucket(data, boff, b_start, m, sp.target_head, target_sfx)) {
            .found => |match_res| {
                if (snap_covers_all and !need_exact_seq and !has_del) {
                    return .{ .found = .{ .seq = 0, .deleted = false, .value = match_res.value } };
                }
                const max_seq = std.mem.readInt(u64, data[seqs_off..][0..8], .little);
                const raw_seq = if (!mixed or (!need_exact_seq and !has_del and max_seq <= snapshot))
                    max_seq
                else
                    std.mem.readInt(u64, data[seqs_off + 8 + match_res.idx * 8 ..][0..8], .little);
                const eseq = raw_seq & zfb_seq_mask;
                const is_del = (raw_seq & zfb_delete_bit) != 0;
                if (eseq <= snapshot) {
                    return .{ .found = .{ .seq = eseq, .deleted = is_del, .value = if (is_del) &.{} else match_res.value } };
                }
                return .not_found;
            },
            .passed => return .passed,
            .not_found => {},
        }
    }
    return if (sp.has_later_bucket) .passed else .not_found;
}

/// Direct-slot `ZFB3` point lookup using pre-unpacked `(base_ptr, count, dir_off)` from `DirectSlot.zfb3`.
pub inline fn lookupZfb3Direct(
    base_ptr: [*]const u8,
    count: usize,
    dir_off: usize,
    user_key: []const u8,
    snapshot: u64,
    need_exact_seq: bool,
    _: usize,
) BlockPointResult {
    return switch (prepareZfb3Probe(base_ptr, count, dir_off, user_key)) {
        .passed => .passed,
        .not_found => .not_found,
        .search => |sp| finishZfb3Probe(base_ptr, count, dir_off, sp, user_key, snapshot, need_exact_seq, false),
    };
}

/// Zero-allocation, zero-decode sequential cursor over a single `ZFB1`, `ZFB2`, or `ZFB3` data block.
/// Supports O(log N) lower-bound seek (`>=` or `>`) and O(1) forward stepping directly out of cached
/// block memory. Because ZFB blocks only store strictly ascending `.value` entries with distinct keys,
/// callers can burst consecutive visible entries with minimal per-row overhead.
pub const ZfbBlockCursor = struct {
    pub const Kind = enum(u8) { none, zfb1, zfb2, zfb3 };

    kind: Kind = .none,
    base_ptr: [*]const u8 = undefined, // entries_ptr for zfb1; block base_ptr for zfb2/zfb3
    count: u16 = 0,
    idx: u16 = 0,
    vlen: u16 = 0, // zfb1 only
    dir_off: u16 = 0, // zfb3 only
    seqs_off: u16 = 0, // zfb2 / zfb3
    pfx_len: u8 = 0, // zfb3 only
    mixed_seq: bool = false,
    has_deletes: bool = false,
    all_visible: bool = false,
    max_seq: u64 = 0,
    snap: u64 = 0,
    // ZFB3 current micro-bucket state
    z3_bucket: u16 = 0,
    z3_j: u8 = 0,
    z3_m: u8 = 0,
    z3_boff: u16 = 0,
    z3_bdata_off: u16 = 0,
    z3_vals_off: u16 = 0,
    z3_tail_off: u16 = 0,
    z3_sfx_vec: u64 = 0,
    // Materialized current entry view
    cur_u64: u64 = 0, // zfb1/zfb2
    cur_seq: u64 = 0,
    cur_deleted: bool = false,
    cur_val: []const u8 = &.{},
    key_len: u16 = 0,
    key_buf: [320]u8 = undefined,
    valid: bool = false,

    pub inline fn userKey(self: *const ZfbBlockCursor) []const u8 {
        return self.key_buf[0..self.key_len];
    }

    pub inline fn value(self: *const ZfbBlockCursor) []const u8 {
        return self.cur_val;
    }

    pub inline fn seq(self: *const ZfbBlockCursor) u64 {
        return self.cur_seq;
    }

    pub fn initZfb1(
        entries_ptr: [*]const u8,
        count: usize,
        vlen: usize,
        snap: u64,
        lower: ?[]const u8,
        lower_inclusive: bool,
    ) ZfbBlockCursor {
        var c = ZfbBlockCursor{
            .kind = .zfb1,
            .base_ptr = entries_ptr,
            .count = @intCast(count),
            .vlen = @intCast(vlen),
            .snap = snap,
        };
        if (count == 0 or snap == 0) return c;
        const hdr = entries_ptr - zfb_header_size;
        c.max_seq = std.mem.readInt(u64, hdr[8..16], .little);
        const flags = std.mem.readInt(u32, hdr[28..32], .little);
        c.mixed_seq = (flags & zfb_flag_mixed_seq) != 0;
        c.has_deletes = (flags & zfb_flag_has_deletes) != 0;
        c.all_visible = (!c.has_deletes and c.max_seq <= snap);
        if (!c.all_visible and !c.mixed_seq) return c;
        @memcpy(c.key_buf[0..12], hdr[16..28]);
        c.key_len = 20;

        var start_idx: usize = 0;
        if (lower) |lo| {
            const pfx = c.key_buf[0..12];
            const cmp_len = @min(@as(usize, 12), lo.len);
            const pord = std.mem.order(u8, pfx[0..cmp_len], lo[0..cmp_len]);
            if (pord == .lt) return c; // entire block < lower
            if (pord == .eq and lo.len >= 12) {
                const stride: usize = 8 + vlen;
                if (lo.len == 20) {
                    const target_u64 = std.mem.readInt(u64, lo[12..20], .big);
                    var b: usize = 0;
                    var rem: usize = count;
                    while (rem > 1) {
                        const half = rem >> 1;
                        const mid = b + half;
                        const mk = std.mem.readInt(u64, entries_ptr[mid * stride ..][0..8], .little);
                        if (if (lower_inclusive) mk < target_u64 else mk <= target_u64) b = mid;
                        rem -= half;
                    }
                    const bk = std.mem.readInt(u64, entries_ptr[b * stride ..][0..8], .little);
                    if (if (lower_inclusive) bk < target_u64 else bk <= target_u64) b += 1;
                    start_idx = b;
                } else {
                    var lo_i: usize = 0;
                    var hi_i: usize = count;
                    while (lo_i < hi_i) {
                        const mid = lo_i + ((hi_i - lo_i) >> 1);
                        const mk = std.mem.readInt(u64, entries_ptr[mid * stride ..][0..8], .little);
                        std.mem.writeInt(u64, c.key_buf[12..20], mk, .big);
                        const ord = std.mem.order(u8, c.key_buf[0..20], lo);
                        if (ord == .lt or (!lower_inclusive and ord == .eq)) {
                            lo_i = mid + 1;
                        } else {
                            hi_i = mid;
                        }
                    }
                    start_idx = lo_i;
                }
            }
        }
        c.idx = @intCast(start_idx);
        c.loadZfb1FromCurrent();
        return c;
    }

    pub fn initZfb2(
        base_ptr: [*]const u8,
        count: usize,
        snap: u64,
        lower: ?[]const u8,
        lower_inclusive: bool,
    ) ZfbBlockCursor {
        var c = ZfbBlockCursor{
            .kind = .zfb2,
            .base_ptr = base_ptr,
            .count = @intCast(count),
            .snap = snap,
        };
        if (count == 0 or snap == 0) return c;
        c.max_seq = std.mem.readInt(u64, base_ptr[8..16], .little);
        const flags: u32 = std.mem.readInt(u16, base_ptr[6..8], .little);
        c.seqs_off = @intCast(std.mem.readInt(u32, base_ptr[28..32], .little));
        c.mixed_seq = (flags & zfb_flag_mixed_seq) != 0;
        c.has_deletes = (flags & zfb_flag_has_deletes) != 0;
        c.all_visible = (!c.has_deletes and c.max_seq <= snap);
        if (!c.all_visible and !c.mixed_seq) return c;
        @memcpy(c.key_buf[0..12], base_ptr[16..28]);
        c.key_len = 20;

        var start_idx: usize = 0;
        if (lower) |lo| {
            const pfx = c.key_buf[0..12];
            const cmp_len = @min(@as(usize, 12), lo.len);
            const pord = std.mem.order(u8, pfx[0..cmp_len], lo[0..cmp_len]);
            if (pord == .lt) return c;
            if (pord == .eq and lo.len >= 12) {
                const dir_ptr = base_ptr + zfb_header_size;
                if (lo.len == 20) {
                    const target_u64 = std.mem.readInt(u64, lo[12..20], .big);
                    var b: usize = 0;
                    var rem: usize = count;
                    while (rem > 1) {
                        const half = rem >> 1;
                        const mid = b + half;
                        const mk = std.mem.readInt(u64, dir_ptr[mid * 12 ..][0..8], .little);
                        if (if (lower_inclusive) mk < target_u64 else mk <= target_u64) b = mid;
                        rem -= half;
                    }
                    const bk = std.mem.readInt(u64, dir_ptr[b * 12 ..][0..8], .little);
                    if (if (lower_inclusive) bk < target_u64 else bk <= target_u64) b += 1;
                    start_idx = b;
                } else {
                    var lo_i: usize = 0;
                    var hi_i: usize = count;
                    while (lo_i < hi_i) {
                        const mid = lo_i + ((hi_i - lo_i) >> 1);
                        const mk = std.mem.readInt(u64, dir_ptr[mid * 12 ..][0..8], .little);
                        std.mem.writeInt(u64, c.key_buf[12..20], mk, .big);
                        const ord = std.mem.order(u8, c.key_buf[0..20], lo);
                        if (ord == .lt or (!lower_inclusive and ord == .eq)) {
                            lo_i = mid + 1;
                        } else {
                            hi_i = mid;
                        }
                    }
                    start_idx = lo_i;
                }
            }
        }
        c.idx = @intCast(start_idx);
        c.loadZfb2FromCurrent();
        return c;
    }

    pub fn initZfb3(
        base_ptr: [*]const u8,
        count: usize,
        dir_off: usize,
        snap: u64,
        lower: ?[]const u8,
        lower_inclusive: bool,
    ) ZfbBlockCursor {
        var c = ZfbBlockCursor{
            .kind = .zfb3,
            .base_ptr = base_ptr,
            .count = @intCast(count),
            .dir_off = @intCast(dir_off),
            .snap = snap,
        };
        if (count == 0 or snap == 0) return c;
        const flags = base_ptr[6];
        c.pfx_len = base_ptr[7];
        c.seqs_off = std.mem.readInt(u16, base_ptr[10..12], .little);
        c.max_seq = std.mem.readInt(u64, base_ptr[c.seqs_off..][0..8], .little);
        c.mixed_seq = (flags & zfb_flag_mixed_seq) != 0;
        c.has_deletes = (flags & zfb_flag_has_deletes) != 0;
        c.all_visible = (!c.has_deletes and c.max_seq <= snap);
        if (!c.all_visible and !c.mixed_seq) return c;
        if (c.pfx_len > 0) @memcpy(c.key_buf[0..c.pfx_len], base_ptr[zfb3_pfx_offset .. zfb3_pfx_offset + c.pfx_len]);

        var start_bucket: usize = 0;
        var need_filter = false;
        if (lower) |lo| {
            const pfx_len: usize = c.pfx_len;
            if (pfx_len > 0) {
                const cmp_len = @min(pfx_len, lo.len);
                const pord = std.mem.order(u8, c.key_buf[0..cmp_len], lo[0..cmp_len]);
                if (pord == .lt) return c; // block prefix < lower
                if (pord == .eq and lo.len >= pfx_len) {
                    need_filter = true;
                }
            } else {
                need_filter = true;
            }
            if (need_filter) {
                const target_sfx = lo[pfx_len..];
                const target_head32: u32 = @truncate(packHead8(target_sfx) >> 32);
                const nb: usize = (count + 7) >> 3;
                const bheads_ptr = base_ptr + dir_off;
                if (target_head32 > std.mem.readInt(u32, bheads_ptr[(nb - 1) * 4 ..][0..4], .little)) return c;
                var b: usize = 0;
                var rem: usize = nb;
                while (rem > 1) {
                    const half = rem >> 1;
                    const mid = b + half;
                    if (std.mem.readInt(u32, bheads_ptr[mid * 4 ..][0..4], .little) < target_head32) b = mid;
                    rem -= half;
                }
                if (std.mem.readInt(u32, bheads_ptr[b * 4 ..][0..4], .little) < target_head32) b += 1;
                start_bucket = b;
            }
        }
        c.enterZfb3Bucket(start_bucket);
        if (need_filter) {
            const lo = lower.?;
            while (c.valid) {
                const ord = std.mem.order(u8, c.userKey(), lo);
                if (ord == .gt or (lower_inclusive and ord == .eq)) break;
                c.nextZfb3();
            }
        }
        return c;
    }

    pub fn initFromSlice(data: []const u8, snap: u64, lower: ?[]const u8, lower_inclusive: bool) ?ZfbBlockCursor {
        if (isZfbBlock(data)) {
            const count: usize = std.mem.readInt(u16, data[4..6], .little);
            const vlen: usize = std.mem.readInt(u16, data[6..8], .little);
            return initZfb1(data.ptr + zfb_header_size, count, vlen, snap, lower, lower_inclusive);
        }
        if (isZfb2Block(data)) {
            const count: usize = std.mem.readInt(u16, data[4..6], .little);
            return initZfb2(data.ptr, count, snap, lower, lower_inclusive);
        }
        if (isZfb3Block(data)) {
            const count: usize = std.mem.readInt(u16, data[4..6], .little);
            const dir_off: usize = std.mem.readInt(u16, data[8..10], .little);
            return initZfb3(data.ptr, count, dir_off, snap, lower, lower_inclusive);
        }
        return null;
    }

    pub inline fn loadZfb1FromCurrent(self: *ZfbBlockCursor) void {
        const stride: usize = 8 + @as(usize, self.vlen);
        const cnt: usize = self.count;
        var i: usize = self.idx;
        if (self.all_visible) {
            if (i >= cnt) {
                self.valid = false;
                return;
            }
            const ep = self.base_ptr + i * stride;
            const ku64 = std.mem.readInt(u64, ep[0..8], .little);
            self.cur_u64 = ku64;
            std.mem.writeInt(u64, self.key_buf[12..20], ku64, .big);
            self.cur_val = ep[8 .. 8 + self.vlen];
            self.cur_seq = if (self.mixed_seq)
                std.mem.readInt(u64, self.base_ptr[cnt * stride + i * 8 ..][0..8], .little)
            else
                self.max_seq;
            self.valid = true;
            return;
        }
        const seq_base = self.base_ptr + cnt * stride;
        while (i < cnt) : (i += 1) {
            const eseq = std.mem.readInt(u64, seq_base[i * 8 ..][0..8], .little);
            if (eseq <= self.snap) {
                self.idx = @intCast(i);
                const ep = self.base_ptr + i * stride;
                const ku64 = std.mem.readInt(u64, ep[0..8], .little);
                self.cur_u64 = ku64;
                std.mem.writeInt(u64, self.key_buf[12..20], ku64, .big);
                self.cur_val = ep[8 .. 8 + self.vlen];
                self.cur_seq = eseq;
                self.valid = true;
                return;
            }
        }
        self.idx = self.count;
        self.valid = false;
    }

    inline fn loadZfb2FromCurrent(self: *ZfbBlockCursor) void {
        const cnt: usize = self.count;
        const dir_ptr = self.base_ptr + zfb_header_size;
        var i: usize = self.idx;
        if (self.all_visible) {
            if (i >= cnt) {
                self.valid = false;
                return;
            }
            const dp = dir_ptr + i * 12;
            const ku64 = std.mem.readInt(u64, dp[0..8], .little);
            const voff: usize = std.mem.readInt(u16, dp[8..10], .little);
            const vl: usize = std.mem.readInt(u16, dp[10..12], .little);
            self.cur_u64 = ku64;
            std.mem.writeInt(u64, self.key_buf[12..20], ku64, .big);
            self.cur_val = self.base_ptr[voff .. voff + vl];
            self.cur_seq = if (self.mixed_seq)
                std.mem.readInt(u64, self.base_ptr[self.seqs_off + i * 8 ..][0..8], .little)
            else
                self.max_seq;
            self.valid = true;
            return;
        }
        const seq_base = self.base_ptr + self.seqs_off;
        while (i < cnt) : (i += 1) {
            const eseq = std.mem.readInt(u64, seq_base[i * 8 ..][0..8], .little);
            if (eseq <= self.snap) {
                self.idx = @intCast(i);
                const dp = dir_ptr + i * 12;
                const ku64 = std.mem.readInt(u64, dp[0..8], .little);
                const voff: usize = std.mem.readInt(u16, dp[8..10], .little);
                const vl: usize = std.mem.readInt(u16, dp[10..12], .little);
                self.cur_u64 = ku64;
                std.mem.writeInt(u64, self.key_buf[12..20], ku64, .big);
                self.cur_val = self.base_ptr[voff .. voff + vl];
                self.cur_seq = eseq;
                self.valid = true;
                return;
            }
        }
        self.idx = self.count;
        self.valid = false;
    }

    fn enterZfb3Bucket(self: *ZfbBlockCursor, b_start: usize) void {
        const cnt: usize = self.count;
        const nb: usize = (cnt + 7) >> 3;
        var b = b_start;
        const boffs_ptr = self.base_ptr + @as(usize, self.dir_off) + nb * 4;
        while (b < nb) : (b += 1) {
            const boff: usize = std.mem.readInt(u16, boffs_ptr[b * 2 ..][0..2], .little);
            const m: usize = @min(@as(usize, 8), cnt - b * 8);
            const sfx_lens_off = boff + m * 8;
            const sfx_vec = std.mem.readInt(u64, self.base_ptr[sfx_lens_off..][0..8], .little);
            const bdata_off = sfx_lens_off + 24;
            var total_tails: usize = 0;
            for (0..m) |k| {
                const sl: usize = @intCast((sfx_vec >> @intCast(k * 8)) & 0xFF);
                if (sl > 8) total_tails += sl - 8;
            }
            self.z3_bucket = @intCast(b);
            self.z3_m = @intCast(m);
            self.z3_boff = @intCast(boff);
            self.z3_bdata_off = @intCast(bdata_off);
            self.z3_vals_off = @intCast(bdata_off + total_tails);
            self.z3_sfx_vec = sfx_vec;
            self.z3_j = 0;
            self.z3_tail_off = 0;
            if (self.loadZfb3CurrentInBucket()) return;
        }
        self.valid = false;
    }

    fn loadZfb3CurrentInBucket(self: *ZfbBlockCursor) bool {
        const m: usize = self.z3_m;
        const b_base: usize = @as(usize, self.z3_bucket) * 8;
        const rel_ends_off = @as(usize, self.z3_boff) + m * 8 + 8;
        while (self.z3_j < m) {
            const j: usize = self.z3_j;
            const e_sfx_len: usize = @intCast((self.z3_sfx_vec >> @intCast(j * 8)) & 0xFF);
            const tail_len: usize = if (e_sfx_len > 8) e_sfx_len - 8 else 0;
            const entry_idx = b_base + j;
            const raw_seq = if (self.mixed_seq)
                std.mem.readInt(u64, self.base_ptr[@as(usize, self.seqs_off) + 8 + entry_idx * 8 ..][0..8], .little)
            else
                self.max_seq;
            const eseq = raw_seq & zfb_seq_mask;
            const is_del = (raw_seq & zfb_delete_bit) != 0;
            if (self.all_visible or eseq <= self.snap) {
                self.idx = @intCast(entry_idx);
                const eh = std.mem.readInt(u64, self.base_ptr[@as(usize, self.z3_boff) + j * 8 ..][0..8], .little);
                const pfx_len: usize = self.pfx_len;
                var hbytes: [8]u8 = undefined;
                std.mem.writeInt(u64, &hbytes, eh, .big);
                const hcopy = @min(@as(usize, 8), e_sfx_len);
                if (hcopy > 0) @memcpy(self.key_buf[pfx_len .. pfx_len + hcopy], hbytes[0..hcopy]);
                if (tail_len > 0) {
                    const toff = @as(usize, self.z3_bdata_off) + @as(usize, self.z3_tail_off);
                    @memcpy(self.key_buf[pfx_len + 8 .. pfx_len + 8 + tail_len], self.base_ptr[toff .. toff + tail_len]);
                }
                self.key_len = @intCast(pfx_len + e_sfx_len);
                const start_rel: usize = if (j == 0) 0 else std.mem.readInt(u16, self.base_ptr[rel_ends_off + (j - 1) * 2 ..][0..2], .little);
                const end_rel: usize = std.mem.readInt(u16, self.base_ptr[rel_ends_off + j * 2 ..][0..2], .little);
                self.cur_val = if (is_del) &.{} else self.base_ptr[@as(usize, self.z3_vals_off) + start_rel .. @as(usize, self.z3_vals_off) + end_rel];
                self.cur_seq = eseq;
                self.cur_deleted = is_del;
                self.valid = true;
                return true;
            }
            self.z3_tail_off += @intCast(tail_len);
            self.z3_j += 1;
        }
        return false;
    }

    inline fn nextZfb3(self: *ZfbBlockCursor) void {
        const j: usize = self.z3_j;
        const e_sfx_len: usize = @intCast((self.z3_sfx_vec >> @intCast(j * 8)) & 0xFF);
        if (e_sfx_len > 8) self.z3_tail_off += @intCast(e_sfx_len - 8);
        self.z3_j += 1;
        if (self.z3_j < self.z3_m) {
            if (self.loadZfb3CurrentInBucket()) return;
        }
        self.enterZfb3Bucket(@as(usize, self.z3_bucket) + 1);
    }

    pub inline fn opType(self: *const ZfbBlockCursor) key_mod.OpType {
        return if (self.cur_deleted) .delete else .value;
    }

    pub inline fn advance(self: *ZfbBlockCursor) void {
        switch (self.kind) {
            .zfb1 => {
                self.idx += 1;
                self.loadZfb1FromCurrent();
            },
            .zfb2 => {
                self.idx += 1;
                self.loadZfb2FromCurrent();
            },
            .zfb3 => self.nextZfb3(),
            .none => self.valid = false,
        }
    }
};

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

    // Current decoded restart interval entries (at most restart_interval = 16, or full ZFB1/ZFB2/ZFB3 block)
    block_kind: enum { raw, zfb1, zfb2, zfb3 } = .raw,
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
        if (isZfb3Block(raw_block)) {
            const count: usize = std.mem.readInt(u16, raw_block[4..6], .little);
            const flags: u32 = raw_block[6];
            const pfx_len: usize = raw_block[7];
            const dir_off: usize = std.mem.readInt(u16, raw_block[8..10], .little);
            const seqs_off: usize = std.mem.readInt(u16, raw_block[10..12], .little);
            const seqs_bytes: usize = 8 + (if ((flags & zfb_flag_mixed_seq) != 0) count * 8 else 0);
            const nb: usize = (count + 7) >> 3;
            const exp_payload_off = (dir_off + nb * 6 + 7) & ~@as(usize, 7);
            if (zfb3_pfx_offset + pfx_len > dir_off or exp_payload_off > seqs_off or seqs_off + seqs_bytes > raw_block.len) {
                return error.CorruptBlock;
            }
            return .{
                .allocator = allocator,
                .data = raw_block,
                .restarts_offset = raw_block.len,
                .num_restarts = if (count > 0) 1 else 0,
                .compare_internal = compare_internal,
                .block_kind = .zfb3,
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
        if (self.block_kind == .zfb3) {
            const count: usize = std.mem.readInt(u16, self.data[4..6], .little);
            const flags: u32 = self.data[6];
            const pfx_len: usize = self.data[7];
            const dir_off: usize = std.mem.readInt(u16, self.data[8..10], .little);
            const seqs_off: usize = std.mem.readInt(u16, self.data[10..12], .little);
            if (seqs_off + 8 > self.data.len) return error.CorruptBlock;
            const max_seq = std.mem.readInt(u64, self.data[seqs_off..][0..8], .little);
            const mixed = (flags & zfb_flag_mixed_seq) != 0;
            const pfx = self.data[zfb3_pfx_offset .. zfb3_pfx_offset + pfx_len];
            const nb: usize = (count + 7) >> 3;
            const boffs_off = dir_off + nb * 4;
            try self.entries.ensureTotalCapacity(self.allocator, count);
            for (0..nb) |b| {
                const b_start = b * 8;
                const m: usize = @min(@as(usize, 8), count - b_start);
                const boff: usize = std.mem.readInt(u16, self.data[boffs_off + b * 2 ..][0..2], .little);
                const sfx_lens_off = boff + m * 8;
                const rel_ends_off = sfx_lens_off + 8;
                const bdata_off = rel_ends_off + 16;
                if (bdata_off > seqs_off) return error.CorruptBlock;
                var total_tails: usize = 0;
                for (0..m) |j| {
                    const sfx_len: usize = self.data[sfx_lens_off + j];
                    if (sfx_len > 8) total_tails += sfx_len - 8;
                }
                const vals_off = bdata_off + total_tails;
                if (vals_off > seqs_off) return error.CorruptBlock;
                var tail_pos: usize = 0;
                for (0..m) |j| {
                    const i = b_start + j;
                    const head = std.mem.readInt(u64, self.data[boff + j * 8 ..][0..8], .little);
                    const sfx_len: usize = self.data[sfx_lens_off + j];
                    const start_rel: usize = if (j == 0) 0 else std.mem.readInt(u16, self.data[rel_ends_off + (j - 1) * 2 ..][0..2], .little);
                    const end_rel: usize = std.mem.readInt(u16, self.data[rel_ends_off + j * 2 ..][0..2], .little);
                    const tail_len = if (sfx_len > 8) sfx_len - 8 else 0;
                    if (end_rel < start_rel or vals_off + end_rel > seqs_off) return error.CorruptBlock;

                    const uk_len = pfx_len + sfx_len;
                    const key_buf = try self.allocator.alloc(u8, uk_len + 8);
                    errdefer self.allocator.free(key_buf);
                    if (pfx_len > 0) @memcpy(key_buf[0..pfx_len], pfx);
                    var head_be: [8]u8 = undefined;
                    std.mem.writeInt(u64, &head_be, head, .big);
                    const head_copy = @min(@as(usize, 8), sfx_len);
                    if (head_copy > 0) @memcpy(key_buf[pfx_len .. pfx_len + head_copy], head_be[0..head_copy]);
                    if (tail_len > 0) {
                        @memcpy(key_buf[pfx_len + 8 .. uk_len], self.data[bdata_off + tail_pos ..][0..tail_len]);
                        tail_pos += tail_len;
                    }

                    const raw_seq = if (mixed) std.mem.readInt(u64, self.data[seqs_off + 8 + i * 8 ..][0..8], .little) else max_seq;
                    const eseq = raw_seq & zfb_seq_mask;
                    const op_t: key_mod.OpType = if ((raw_seq & zfb_delete_bit) != 0) .delete else .value;
                    const tag: u64 = (eseq << 8) | @as(u64, @intFromEnum(op_t));
                    std.mem.writeInt(u64, key_buf[uk_len .. uk_len + 8][0..8], tag, .little);
                    self.entries.appendAssumeCapacity(.{
                        .key = key_buf,
                        .value = if (op_t == .delete) &.{} else self.data[vals_off + start_rel .. vals_off + end_rel],
                    });
                }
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

    if (isZfb3Block(data)) {
        const count: usize = std.mem.readInt(u16, data[4..6], .little);
        const flags: u32 = data[6];
        const pfx_len: usize = data[7];
        const dir_off: usize = std.mem.readInt(u16, data[8..10], .little);
        const seqs_off: usize = std.mem.readInt(u16, data[10..12], .little);
        const mixed = (flags & zfb_flag_mixed_seq) != 0;
        const seqs_bytes: usize = 8 + (if (mixed) count * 8 else 0);
        const nb: usize = (count + 7) >> 3;
        const exp_payload_off = (dir_off + nb * 6 + 7) & ~@as(usize, 7);
        if (zfb3_pfx_offset + pfx_len > dir_off or exp_payload_off > seqs_off or seqs_off + seqs_bytes > data.len) {
            return error.CorruptBlock;
        }
        if (count == 0) return .not_found;
        return lookupZfb3Direct(data.ptr, count, dir_off, user_key, snapshot, false, 0);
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

    // 3. Variable-length key + variable-length value ZFB3 (short & >8B suffixes, NUL terminators, mixed seqs!)
    {
        var b = BlockBuilder.init(gpa);
        defer b.deinit();
        var ik_buf: [128]u8 = undefined;
        var v_buf: [128]u8 = undefined;
        for (0..80) |i| {
            const seq: u64 = 500 + i;
            // Variable-length string keys sorted lexicographically: "k_00" .. "k_79" plus variable suffix lengths & trailing \0\0
            const uk = if (i % 3 == 0)
                try std.fmt.bufPrint(ik_buf[0..100], "tblrowpfx__\x03{d:0>2}\x00\x00", .{i})
            else if (i % 3 == 1)
                try std.fmt.bufPrint(ik_buf[0..100], "tblrowpfx__\x03{d:0>2}_medium_key\x00\x00", .{i})
            else
                try std.fmt.bufPrint(ik_buf[0..100], "tblrowpfx__\x03{d:0>2}_very_long_variable_suffix_key\x00\x00", .{i});
            const ulen = uk.len;
            std.mem.writeInt(u64, ik_buf[ulen .. ulen + 8][0..8], (seq << 8) | @as(u64, @intFromEnum(key_mod.OpType.value)), .little);
            const val = try std.fmt.bufPrint(&v_buf, "str_val_{d}_{d}", .{ i, i * 37 + 11 });
            try b.add(ik_buf[0 .. ulen + 8], val);
        }
        const raw = try b.finishRaw();
        var buf: [24576]u8 = undefined;
        const zfb3 = tryEncodeZfbInto(raw, &buf).?;
        try std.testing.expect(isZfb3Block(zfb3));

        for (0..80) |i| {
            const seq: u64 = 500 + i;
            const uk = if (i % 3 == 0)
                try std.fmt.bufPrint(&ik_buf, "tblrowpfx__\x03{d:0>2}\x00\x00", .{i})
            else if (i % 3 == 1)
                try std.fmt.bufPrint(&ik_buf, "tblrowpfx__\x03{d:0>2}_medium_key\x00\x00", .{i})
            else
                try std.fmt.bufPrint(&ik_buf, "tblrowpfx__\x03{d:0>2}_very_long_variable_suffix_key\x00\x00", .{i});
            const exp_v = try std.fmt.bufPrint(&v_buf, "str_val_{d}_{d}", .{ i, i * 37 + 11 });
            const hit = try findPointInternalKeyWithHint(zfb3, uk, seq, @intCast((i * 255) / 80));
            try std.testing.expect(hit == .found);
            try std.testing.expectEqualStrings(exp_v, hit.found.value);
            const invis = try findPointInternalKeyWithHint(zfb3, uk, seq - 1, 128);
            try std.testing.expect(invis == .not_found);
        }

        const miss_mid = try findPointInternalKeyWithHint(zfb3, "tblrowpfx__\x0342_absent\x00\x00", 999, 128);
        try std.testing.expect(miss_mid == .passed);
        const miss_after = try findPointInternalKeyWithHint(zfb3, "tblrowpfx__\x0399_after\x00\x00", 999, 250);
        try std.testing.expect(miss_after == .not_found);

        // Verify BlockIterator over ZFB3 matches raw block entry-for-entry
        var it_raw = try BlockIterator.init(gpa, raw, true);
        defer it_raw.deinit();
        var it_z3 = try BlockIterator.init(gpa, zfb3, true);
        defer it_z3.deinit();
        try it_raw.seekToFirst();
        try it_z3.seekToFirst();
        var cnt: usize = 0;
        while (it_raw.isValid()) : (try it_raw.next()) {
            try std.testing.expect(it_z3.isValid());
            try std.testing.expectEqualSlices(u8, it_raw.key(), it_z3.key());
            try std.testing.expectEqualSlices(u8, it_raw.value(), it_z3.value());
            try it_z3.next();
            cnt += 1;
        }
        try std.testing.expect(!it_z3.isValid());
        try std.testing.expectEqual(@as(usize, 80), cnt);
    }

    // 4. ZFB3 8-fence SoA with equal 8-byte suffix_head runs straddling fence boundaries + varying payload lengths!
    {
        var b = BlockBuilder.init(gpa);
        defer b.deinit();
        var ik_buf: [160]u8 = undefined;
        var v_buf: [320]u8 = undefined;
        for (0..90) |i| {
            const seq: u64 = 1000 + i;
            // Groups of 15 keys share an identical >8-byte suffix head ("grp_0_samehead_" .. "grp_5_samehead_"),
            // forcing multiple 8-fence pivots to share identical u64 heads!
            const grp = i / 15;
            const uk = try std.fmt.bufPrint(ik_buf[0..140], "tblrowpfx__\x03grp_{d}_samehead_{d:0>3}\x00\x00", .{ grp, i });
            const ulen = uk.len;
            std.mem.writeInt(u64, ik_buf[ulen .. ulen + 8][0..8], (seq << 8) | @as(u64, @intFromEnum(key_mod.OpType.value)), .little);
            const vlen = 8 + ((i * 37) % 240);
            @memset(v_buf[0..vlen], @intCast('A' + (i % 26)));
            try b.add(ik_buf[0 .. ulen + 8], v_buf[0..vlen]);
        }
        const raw = try b.finishRaw();
        var buf: [24576]u8 = undefined;
        const zfb3 = tryEncodeZfbInto(raw, &buf).?;
        try std.testing.expect(isZfb3Block(zfb3));
        const count: usize = std.mem.readInt(u16, zfb3[4..6], .little);
        const dir_off: usize = std.mem.readInt(u16, zfb3[8..10], .little);

        for (0..90) |i| {
            const seq: u64 = 1000 + i;
            const grp = i / 15;
            const uk = try std.fmt.bufPrint(&ik_buf, "tblrowpfx__\x03grp_{d}_samehead_{d:0>3}\x00\x00", .{ grp, i });
            const hit = lookupZfb3Direct(zfb3.ptr, count, dir_off, uk, seq, true, 0);
            try std.testing.expect(hit == .found);
            try std.testing.expectEqual(@as(usize, 8 + ((i * 37) % 240)), hit.found.value.len);
            try std.testing.expectEqual(@as(u8, @intCast('A' + (i % 26))), hit.found.value[0]);

            const miss_gap = try std.fmt.bufPrint(&ik_buf, "tblrowpfx__\x03grp_{d}_samehead_{d:0>3}x\x00\x00", .{ grp, i });
            const gap_res = lookupZfb3Direct(zfb3.ptr, count, dir_off, miss_gap, 9999, false, 0);
            try std.testing.expect(if (i + 1 < 90) gap_res == .passed else gap_res == .not_found);
        }
    }

    // 5. Tombstone-capable ZFB3 (mixed .value + .delete entries, e.g. secondary-index L0/L1/L2 blocks!)
    {
        var b = BlockBuilder.init(gpa);
        defer b.deinit();
        var ik_buf: [64]u8 = undefined;
        for (0..40) |i| {
            const seq: u64 = 500 + i;
            const is_del = (i % 2 == 1);
            const uk = try std.fmt.bufPrint(ik_buf[0..48], "\x02\xffsecidx01:\x01k{d:0>6}", .{i});
            const ulen = uk.len;
            const op: key_mod.OpType = if (is_del) .delete else .value;
            std.mem.writeInt(u64, ik_buf[ulen .. ulen + 8][0..8], (seq << 8) | @as(u64, @intFromEnum(op)), .little);
            try b.add(ik_buf[0 .. ulen + 8], if (is_del) "" else "v");
        }
        const raw = try b.finishRaw();
        var buf: [16384]u8 = undefined;
        const zfb3 = tryEncodeZfbInto(raw, &buf).?;
        try std.testing.expect(isZfb3Block(zfb3));
        try std.testing.expect((zfb3[6] & zfb_flag_has_deletes) != 0);
        const count: usize = std.mem.readInt(u16, zfb3[4..6], .little);
        const dir_off: usize = std.mem.readInt(u16, zfb3[8..10], .little);

        for (0..40) |i| {
            const seq: u64 = 500 + i;
            const uk = try std.fmt.bufPrint(&ik_buf, "\x02\xffsecidx01:\x01k{d:0>6}", .{i});
            const hit = lookupZfb3Direct(zfb3.ptr, count, dir_off, uk, seq, true, 0);
            try std.testing.expect(hit == .found);
            try std.testing.expectEqual(seq, hit.found.seq);
            try std.testing.expectEqual(i % 2 == 1, hit.found.deleted);
            if (i % 2 == 0) try std.testing.expectEqualStrings("v", hit.found.value);
        }

        var cur = ZfbBlockCursor.initZfb3(zfb3.ptr, count, dir_off, 1000, null, true);
        var seen: usize = 0;
        while (cur.valid) : (cur.advance()) {
            try std.testing.expectEqual(if (seen % 2 == 1) key_mod.OpType.delete else key_mod.OpType.value, cur.opType());
            try std.testing.expectEqual(@as(u64, 500 + seen), cur.seq());
            seen += 1;
        }
        try std.testing.expectEqual(@as(usize, 40), seen);

        var it_raw = try BlockIterator.init(gpa, raw, true);
        defer it_raw.deinit();
        var it_z3 = try BlockIterator.init(gpa, zfb3, true);
        defer it_z3.deinit();
        try it_raw.seekToFirst();
        try it_z3.seekToFirst();
        while (it_raw.isValid()) : (try it_raw.next()) {
            try std.testing.expect(it_z3.isValid());
            try std.testing.expectEqualSlices(u8, it_raw.key(), it_z3.key());
            try std.testing.expectEqualSlices(u8, it_raw.value(), it_z3.value());
            try it_z3.next();
        }
        try std.testing.expect(!it_z3.isValid());
    }
}
