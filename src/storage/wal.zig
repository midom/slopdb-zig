const std = @import("std");
const Io = std.Io;
const crc32 = @import("../util/crc32.zig");
const varint = @import("../util/varint.zig");
const key_mod = @import("key.zig");

pub const k_block_size: usize = 32768;
pub const k_header_size: usize = 7;

pub const FragType = enum(u8) {
    full = 1,
    first = 2,
    middle = 3,
    last = 4,
};

pub const batch_record_tag: u8 = 0x03;

pub const WalEntry = struct {
    op_type: key_mod.OpType,
    key: []const u8,
    value: []const u8,
    seq: u64,
};

pub fn appendSingleRecord(out: *std.ArrayList(u8), allocator: std.mem.Allocator, entry: WalEntry) !void {
    try out.append(allocator, @intFromEnum(entry.op_type));
    try varint.append(out, allocator, entry.key.len);
    try out.appendSlice(allocator, entry.key);
    try varint.append(out, allocator, entry.value.len);
    try out.appendSlice(allocator, entry.value);
    var seq_b: [8]u8 = undefined;
    std.mem.writeInt(u64, &seq_b, entry.seq, .little);
    try out.appendSlice(allocator, &seq_b);
}

pub fn decodeSingleRecord(data: []const u8) !WalEntry {
    if (data.len < 11) return error.CorruptWalRecord;
    const op = try key_mod.OpType.fromByte(data[0]);
    var pos: usize = 1;
    const dk = varint.decode(data[pos..]) catch return error.CorruptWalRecord;
    pos += dk.bytes_read;
    const klen: usize = @intCast(dk.value);
    if (pos + klen > data.len) return error.CorruptWalRecord;
    const k = data[pos .. pos + klen];
    pos += klen;

    const dv = varint.decode(data[pos..]) catch return error.CorruptWalRecord;
    pos += dv.bytes_read;
    const vlen: usize = @intCast(dv.value);
    if (pos + vlen + 8 != data.len) return error.CorruptWalRecord;
    const v = data[pos .. pos + vlen];
    pos += vlen;

    const seq = std.mem.readInt(u64, data[pos..][0..8], .little);
    if (seq == 0 or seq > key_mod.max_sequence_number) return error.CorruptWalRecord;
    return .{
        .op_type = op,
        .key = k,
        .value = v,
        .seq = seq,
    };
}

inline fn varintLen(v: u64) usize {
    var x = v;
    var n: usize = 1;
    while (x >= 0x80) : (x >>= 7) n += 1;
    return n;
}

inline fn writeVarintDirect(dst: [*]u8, v: u64) usize {
    var x = v;
    var n: usize = 0;
    while (x >= 0x80) : (n += 1) {
        dst[n] = @as(u8, @truncate(x)) | 0x80;
        x >>= 7;
    }
    dst[n] = @truncate(x);
    return n + 1;
}

pub fn encodeBatchRecordInto(out: *std.ArrayList(u8), allocator: std.mem.Allocator, entries: []const WalEntry) !void {
    out.clearRetainingCapacity();
    var total_bytes: usize = 1; // batch_record_tag
    for (entries) |entry| {
        const elen: usize = 1 + varintLen(entry.key.len) + entry.key.len + varintLen(entry.value.len) + entry.value.len + 8;
        total_bytes += varintLen(elen) + elen;
    }
    try out.ensureTotalCapacity(allocator, total_bytes);
    out.items.len = total_bytes;
    const buf = out.items.ptr;
    buf[0] = batch_record_tag;
    var pos: usize = 1;
    for (entries) |entry| {
        const elen: usize = 1 + varintLen(entry.key.len) + entry.key.len + varintLen(entry.value.len) + entry.value.len + 8;
        pos += writeVarintDirect(buf + pos, elen);
        buf[pos] = @intFromEnum(entry.op_type);
        pos += 1;
        pos += writeVarintDirect(buf + pos, entry.key.len);
        if (entry.key.len > 0) {
            @memcpy(buf[pos .. pos + entry.key.len], entry.key);
            pos += entry.key.len;
        }
        pos += writeVarintDirect(buf + pos, entry.value.len);
        if (entry.value.len > 0) {
            @memcpy(buf[pos .. pos + entry.value.len], entry.value);
            pos += entry.value.len;
        }
        std.mem.writeInt(u64, buf[pos..][0..8], entry.seq, .little);
        pos += 8;
    }
}

pub fn encodeBatchRecord(allocator: std.mem.Allocator, entries: []const WalEntry) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try encodeBatchRecordInto(&out, allocator, entries);
    return try out.toOwnedSlice(allocator);
}

pub fn decodeRecordPayload(allocator: std.mem.Allocator, payload: []const u8) ![]WalEntry {
    if (payload.len == 0) return error.CorruptWalRecord;
    var out: std.ArrayList(WalEntry) = .empty;
    errdefer out.deinit(allocator);

    if (payload[0] == batch_record_tag) {
        var pos: usize = 1;
        while (pos < payload.len) {
            const dlen = varint.decode(payload[pos..]) catch return error.CorruptWalRecord;
            pos += dlen.bytes_read;
            const elen: usize = @intCast(dlen.value);
            if (pos + elen > payload.len) return error.CorruptWalRecord;
            const entry = try decodeSingleRecord(payload[pos .. pos + elen]);
            try out.append(allocator, entry);
            pos += elen;
        }
        return try out.toOwnedSlice(allocator);
    }
    const single = try decodeSingleRecord(payload);
    try out.append(allocator, single);
    return try out.toOwnedSlice(allocator);
}

pub const WalWriter = struct {
    io: Io,
    dir: Io.Dir,
    file: Io.File,
    file_num: u64,
    block_offset: usize,
    directory_synced: bool,
    disable_sync: bool,
    wbuf: [262144]u8 = undefined,
    wlen: usize = 0,

    pub fn create(io: Io, dir: Io.Dir, file_num: u64, disable_sync: bool) !WalWriter {
        var name_buf: [64]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buf, "WAL-{d}.log", .{file_num});
        const file = try dir.createFile(io, name, .{ .truncate = true });
        return .{
            .io = io,
            .dir = dir,
            .file = file,
            .file_num = file_num,
            .block_offset = 0,
            .directory_synced = false,
            .disable_sync = disable_sync,
        };
    }

    fn writeBuffered(self: *WalWriter, bytes: []const u8) !void {
        if (bytes.len == 0) return;
        if (self.wlen + bytes.len <= self.wbuf.len) {
            @memcpy(self.wbuf[self.wlen .. self.wlen + bytes.len], bytes);
            self.wlen += bytes.len;
            return;
        }
        try self.flush();
        if (bytes.len < self.wbuf.len) {
            @memcpy(self.wbuf[0..bytes.len], bytes);
            self.wlen = bytes.len;
        } else {
            try self.file.writeStreamingAll(self.io, bytes);
        }
    }

    pub fn flush(self: *WalWriter) !void {
        if (self.wlen == 0) return;
        const n = self.wlen;
        self.wlen = 0;
        try self.file.writeStreamingAll(self.io, self.wbuf[0..n]);
    }

    pub fn addRecord(self: *WalWriter, payload: []const u8) !void {
        var remaining = payload;
        var begin = true;
        while (true) {
            const leftover = k_block_size - self.block_offset;
            if (leftover < k_header_size) {
                if (leftover > 0) {
                    const zeros: [k_header_size]u8 = @splat(0);
                    try self.writeBuffered(zeros[0..leftover]);
                }
                self.block_offset = 0;
            }
            const avail = k_block_size - self.block_offset - k_header_size;
            const frag_len = @min(remaining.len, avail);
            const end = (frag_len == remaining.len);
            const frag_type: FragType = if (begin and end)
                .full
            else if (begin)
                .first
            else if (end)
                .last
            else
                .middle;

            try self.emitFragment(frag_type, remaining[0..frag_len]);
            remaining = remaining[frag_len..];
            begin = false;
            if (end) break;
        }
        // In durable mode, flush into OS page cache immediately (1 syscall for header+payload);
        // in --no-wal-fsync mode, coalesce up to 64 KiB before hitting the kernel!
        if (!self.disable_sync) {
            try self.flush();
        }
    }

    fn emitFragment(self: *WalWriter, frag_type: FragType, data: []const u8) !void {
        var hdr: [k_header_size]u8 = undefined;
        const sum = crc32.walFragment(data, @intFromEnum(frag_type));
        std.mem.writeInt(u32, hdr[0..4], sum, .little);
        std.mem.writeInt(u16, hdr[4..6], @intCast(data.len), .little);
        hdr[6] = @intFromEnum(frag_type);

        try self.writeBuffered(&hdr);
        if (data.len > 0) {
            try self.writeBuffered(data);
        }
        self.block_offset += k_header_size + data.len;
    }

    pub fn sync(self: *WalWriter) !void {
        try self.flush();
        if (self.disable_sync) return;
        try self.file.sync(self.io);
        if (!self.directory_synced) {
            _ = std.c.fsync(self.dir.handle);
            self.directory_synced = true;
        }
    }

    pub fn close(self: *WalWriter) void {
        self.flush() catch {};
        self.file.close(self.io);
    }
};

/// Reads all logical records from a WAL file buffer, honoring zero-tail / truncation rules on the newest WAL.
pub fn readWalRecords(allocator: std.mem.Allocator, data: []const u8, allow_zero_tail: bool) !std.ArrayList([]u8) {
    var records: std.ArrayList([]u8) = .empty;
    errdefer {
        for (records.items) |r| allocator.free(r);
        records.deinit(allocator);
    }

    var scratch: std.ArrayList(u8) = .empty;
    defer scratch.deinit(allocator);
    var in_fragmented = false;

    var pos: usize = 0;
    while (pos < data.len) {
        const block_off = pos % k_block_size;
        const rem_in_block = k_block_size - block_off;
        if (rem_in_block < k_header_size) {
            const pad_len = @min(rem_in_block, data.len - pos);
            for (data[pos .. pos + pad_len]) |b| {
                if (b != 0) return error.CorruptWal;
            }
            pos += pad_len;
            continue;
        }

        if (pos + k_header_size > data.len) {
            if (allow_zero_tail) break;
            return error.UnexpectedEof;
        }

        const hdr = data[pos .. pos + k_header_size];
        if (std.mem.allEqual(u8, hdr, 0)) {
            // Check if rest of file is all zeros
            if (!allow_zero_tail) return error.CorruptWal;
            for (data[pos..]) |b| {
                if (b != 0) return error.CorruptWal;
            }
            break;
        }

        const expected_crc = std.mem.readInt(u32, hdr[0..4], .little);
        const frag_len: usize = std.mem.readInt(u16, hdr[4..6], .little);
        const frag_type_byte = hdr[6];
        pos += k_header_size;

        if (frag_len > rem_in_block - k_header_size) return error.CorruptWal;
        if (pos + frag_len > data.len) {
            if (allow_zero_tail) break;
            return error.UnexpectedEof;
        }

        const frag_data = data[pos .. pos + frag_len];
        pos += frag_len;

        const actual_crc = crc32.walFragment(frag_data, frag_type_byte);
        if (actual_crc != expected_crc) return error.CorruptWal;

        switch (frag_type_byte) {
            1 => { // full
                if (in_fragmented) return error.CorruptWal;
                try records.append(allocator, try allocator.dupe(u8, frag_data));
            },
            2 => { // first
                if (in_fragmented) return error.CorruptWal;
                scratch.clearRetainingCapacity();
                try scratch.appendSlice(allocator, frag_data);
                in_fragmented = true;
            },
            3 => { // middle
                if (!in_fragmented) return error.CorruptWal;
                try scratch.appendSlice(allocator, frag_data);
            },
            4 => { // last
                if (!in_fragmented) return error.CorruptWal;
                try scratch.appendSlice(allocator, frag_data);
                try records.append(allocator, try allocator.dupe(u8, scratch.items));
                scratch.clearRetainingCapacity();
                in_fragmented = false;
            },
            else => return error.CorruptWal,
        }
    }

    if (in_fragmented and !allow_zero_tail) return error.UnexpectedEof;
    return records;
}

test "WAL write, fragmentation across 32KiB block, batch decode, and zero-tail recovery" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var w = try WalWriter.create(std.testing.io, tmp.dir, 1, true);
    const big_val = try gpa.alloc(u8, 45000);
    defer gpa.free(big_val);
    @memset(big_val, 'A');

    const batch = [_]WalEntry{
        .{ .op_type = .value, .key = "k1", .value = "v1", .seq = 1 },
        .{ .op_type = .value, .key = "k2", .value = big_val, .seq = 2 },
        .{ .op_type = .delete, .key = "k1", .value = "", .seq = 3 },
    };
    const encoded = try encodeBatchRecord(gpa, &batch);
    defer gpa.free(encoded);
    try w.addRecord(encoded);
    w.close();

    // Read file back
    var f = try tmp.dir.openFile(std.testing.io, "WAL-1.log", .{});
    defer f.close(std.testing.io);
    const file_len: usize = @intCast(try f.length(std.testing.io));
    const buf = try gpa.alloc(u8, file_len + 64);
    defer gpa.free(buf);
    _ = try f.readPositionalAll(std.testing.io, buf[0..file_len], 0);
    @memset(buf[file_len..], 0); // zero tail

    var recs = try readWalRecords(gpa, buf, true);
    defer {
        for (recs.items) |r| gpa.free(r);
        recs.deinit(gpa);
    }
    try std.testing.expectEqual(@as(usize, 1), recs.items.len);
    const decoded = try decodeRecordPayload(gpa, recs.items[0]);
    defer gpa.free(decoded);
    try std.testing.expectEqual(@as(usize, 3), decoded.len);
    try std.testing.expectEqualStrings("k2", decoded[1].key);
    try std.testing.expectEqual(@as(usize, 45000), decoded[1].value.len);
}
