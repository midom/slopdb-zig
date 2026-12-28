const std = @import("std");
const varint = @import("../util/varint.zig");
const crc32 = @import("../util/crc32.zig");
const key_mod = @import("key.zig");

pub const restart_interval: usize = 16;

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

    // Current decoded restart interval entries (at most restart_interval = 16)
    restart_idx: usize,
    entries: std.ArrayList(DecodedEntry),
    entry_idx: usize,
    valid: bool,

    pub fn init(allocator: std.mem.Allocator, raw_block: []const u8, compare_internal: bool) !BlockIterator {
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
