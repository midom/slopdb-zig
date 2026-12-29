const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const crc32 = @import("../util/crc32.zig");
const varint = @import("../util/varint.zig");
const compression = @import("../util/compression.zig");
const key_mod = @import("key.zig");
const bloom = @import("bloom.zig");
const block = @import("block.zig");
const cache_mod = @import("cache.zig");

pub const table_magic: u64 = 0xdb4775248b80fb57;
pub const footer_size: usize = 48;
pub const meta_magic = "GDBMETA1";

pub const BlockHandle = struct {
    offset: u64,
    size: u64,

    pub fn encodeAppend(self: BlockHandle, out: *std.ArrayList(u8), allocator: std.mem.Allocator) !void {
        try varint.append(out, allocator, self.offset);
        try varint.append(out, allocator, self.size);
    }

    pub fn encodeBuf(self: BlockHandle, buf: []u8) usize {
        const n1 = varint.encode(buf, self.offset);
        const n2 = varint.encode(buf[n1..], self.size);
        return n1 + n2;
    }

    pub fn decode(data: []const u8) !struct { handle: BlockHandle, bytes_read: usize } {
        const d1 = varint.decode(data) catch return error.CorruptBlockHandle;
        const d2 = varint.decode(data[d1.bytes_read..]) catch return error.CorruptBlockHandle;
        return .{
            .handle = .{ .offset = d1.value, .size = d2.value },
            .bytes_read = d1.bytes_read + d2.bytes_read,
        };
    }
};

pub const IndexEntry = struct {
    last_user_key: []u8,
    handle: BlockHandle,
};

pub const TableMeta = struct {
    max_seq: u64,
    filter_crc: u32,
    first_key: key_mod.OwnedInternalKey,
    last_key: key_mod.OwnedInternalKey,
    range_deletes: std.ArrayList(key_mod.RangeTombstone),

    pub fn deinit(self: *TableMeta, allocator: std.mem.Allocator) void {
        self.first_key.deinit(allocator);
        self.last_key.deinit(allocator);
        for (self.range_deletes.items) |*rd| rd.deinit(allocator);
        self.range_deletes.deinit(allocator);
    }
};

pub const WrittenTableInfo = struct {
    file_num: u64,
    file_size: u64,
    smallest: key_mod.OwnedInternalKey,
    largest: key_mod.OwnedInternalKey,
    max_seq: u64,
    has_range_deletes: bool,
    entry_count: usize,

    pub fn deinit(self: *WrittenTableInfo, allocator: std.mem.Allocator) void {
        self.smallest.deinit(allocator);
        self.largest.deinit(allocator);
    }
};

/// Writes an immutable SSTable in SlopDB's exact binary format:
/// [Data Blocks][Bloom Filter Block][Index Block][Table Metadata Block ("GDBMETA1")][Footer (48B)]
pub const SSTableWriter = struct {
    allocator: std.mem.Allocator,
    io: Io,
    file: Io.File,
    file_num: u64,
    block_size: usize,
    codec: compression.CodecId,
    bloom_bits_per_key: usize,

    offset: u64,
    wbuf: [65536]u8 = undefined,
    wlen: usize = 0,
    cur_block: block.BlockBuilder,
    index_block: block.BlockBuilder,
    last_block_user_key: std.ArrayList(u8),
    enc_key_buf: std.ArrayList(u8),
    bloom_hashes: std.ArrayList(u32),
    range_deletes: std.ArrayList(key_mod.RangeTombstone),

    first_key: ?key_mod.OwnedInternalKey,
    last_key_user: std.ArrayList(u8),
    last_key_seq: u64,
    last_key_op: key_mod.OpType,
    has_last_key: bool,
    max_seq: u64,
    entry_count: usize,
    closed: bool,

    pub fn create(
        allocator: std.mem.Allocator,
        io: Io,
        dir: Io.Dir,
        file_num: u64,
        block_size: usize,
        codec: compression.CodecId,
        bloom_bits_per_key: usize,
    ) !SSTableWriter {
        var name_buf: [64]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buf, "{d}.sst", .{file_num});
        const file = try dir.createFile(io, name, .{ .truncate = true });
        return .{
            .allocator = allocator,
            .io = io,
            .file = file,
            .file_num = file_num,
            .block_size = if (block_size == 0) 4096 else block_size,
            .codec = codec,
            .bloom_bits_per_key = bloom_bits_per_key,
            .offset = 0,
            .cur_block = block.BlockBuilder.init(allocator),
            .index_block = block.BlockBuilder.init(allocator),
            .last_block_user_key = .empty,
            .enc_key_buf = .empty,
            .bloom_hashes = .empty,
            .range_deletes = .empty,
            .first_key = null,
            .last_key_user = .empty,
            .last_key_seq = 0,
            .last_key_op = .value,
            .has_last_key = false,
            .max_seq = 0,
            .entry_count = 0,
            .closed = false,
        };
    }

    pub fn deinit(self: *SSTableWriter) void {
        if (!self.closed) {
            self.file.close(self.io);
            self.closed = true;
        }
        self.cur_block.deinit();
        self.index_block.deinit();
        self.last_block_user_key.deinit(self.allocator);
        self.enc_key_buf.deinit(self.allocator);
        self.bloom_hashes.deinit(self.allocator);
        for (self.range_deletes.items) |*rd| rd.deinit(self.allocator);
        self.range_deletes.deinit(self.allocator);
        if (self.first_key) |*fk| fk.deinit(self.allocator);
        self.last_key_user.deinit(self.allocator);
    }

    fn writeBuffered(self: *SSTableWriter, bytes: []const u8) !void {
        if (bytes.len == 0) return;
        if (self.wlen + bytes.len <= self.wbuf.len) {
            @memcpy(self.wbuf[self.wlen .. self.wlen + bytes.len], bytes);
            self.wlen += bytes.len;
            return;
        }
        try self.flushWriteBuf();
        if (bytes.len < self.wbuf.len) {
            @memcpy(self.wbuf[0..bytes.len], bytes);
            self.wlen = bytes.len;
        } else {
            try self.file.writeStreamingAll(self.io, bytes);
        }
    }

    fn flushWriteBuf(self: *SSTableWriter) !void {
        if (self.wlen == 0) return;
        const n = self.wlen;
        self.wlen = 0;
        try self.file.writeStreamingAll(self.io, self.wbuf[0..n]);
    }

    /// Adds entries in strictly ascending InternalKey order.
    pub fn add(self: *SSTableWriter, ik: key_mod.InternalKey, value: []const u8) !void {
        if (ik.seq > self.max_seq) self.max_seq = ik.seq;

        if (self.first_key == null) {
            self.first_key = try key_mod.OwnedInternalKey.cloneFrom(self.allocator, ik);
        }

        if (ik.op_type == .range_delete) {
            try self.range_deletes.append(self.allocator, .{
                .start = try self.allocator.dupe(u8, ik.user_key),
                .end = try self.allocator.dupe(u8, value),
                .seq = ik.seq,
            });
        } else {
            // Track unique user key hashes for bloom filter (entries arrive in sorted user_key order)
            if (!self.has_last_key or self.last_key_op == .range_delete or !std.mem.eql(u8, self.last_key_user.items, ik.user_key)) {
                try self.bloom_hashes.append(self.allocator, bloom.fnv1a32(ik.user_key));
            }
        }

        self.last_key_user.clearRetainingCapacity();
        try self.last_key_user.appendSlice(self.allocator, ik.user_key);
        self.last_key_seq = ik.seq;
        self.last_key_op = ik.op_type;
        self.has_last_key = true;

        self.enc_key_buf.clearRetainingCapacity();
        try self.enc_key_buf.ensureTotalCapacity(self.allocator, ik.user_key.len + 8);
        self.enc_key_buf.appendSliceAssumeCapacity(ik.user_key);
        var tag_b: [8]u8 = undefined;
        std.mem.writeInt(u64, &tag_b, (ik.seq << 8) | @intFromEnum(ik.op_type), .little);
        self.enc_key_buf.appendSliceAssumeCapacity(&tag_b);

        try self.cur_block.add(self.enc_key_buf.items, value);
        self.last_block_user_key.clearRetainingCapacity();
        try self.last_block_user_key.appendSlice(self.allocator, ik.user_key);
        self.entry_count += 1;

        if (self.cur_block.currentSizeEstimate() >= self.block_size) {
            try self.flushDataBlock();
        }
    }

    fn flushDataBlock(self: *SSTableWriter) !void {
        if (self.cur_block.isEmpty()) return;
        const raw = try self.cur_block.finishRaw();

        var chosen_codec: compression.CodecId = .none;
        var payload_owned: ?[]u8 = null;
        defer if (payload_owned) |p| self.allocator.free(p);

        var payload: []const u8 = raw;
        if (self.codec != .none) {
            const comp = try compression.compress(self.allocator, self.codec, raw);
            if (comp.len < raw.len) {
                payload_owned = comp;
                payload = comp;
                chosen_codec = self.codec;
            } else {
                self.allocator.free(comp);
            }
        }

        const block_offset = self.offset;
        const sum = crc32.checksum(payload);
        var trailer: [5]u8 = undefined;
        std.mem.writeInt(u32, trailer[0..4], sum, .little);
        trailer[4] = @intFromEnum(chosen_codec);

        try self.writeBuffered(payload);
        try self.writeBuffered(&trailer);
        const total_size: u64 = payload.len + 5;
        self.offset += total_size;

        const handle = BlockHandle{ .offset = block_offset, .size = total_size };
        var hbuf: [20]u8 = undefined;
        const hlen = handle.encodeBuf(&hbuf);
        try self.index_block.add(self.last_block_user_key.items, hbuf[0..hlen]);

        self.cur_block.reset();
    }

    pub fn finish(self: *SSTableWriter, sync_fs: bool) !WrittenTableInfo {
        if (self.entry_count == 0) return error.EmptySSTable;
        try self.flushDataBlock();

        // 1. Bloom filter block
        const filter_offset = self.offset;
        const filter_bytes = try bloom.buildFromHashes(self.allocator, self.bloom_hashes.items, self.bloom_bits_per_key);
        defer self.allocator.free(filter_bytes);
        const filter_crc = crc32.checksum(filter_bytes);
        try self.writeBuffered(filter_bytes);
        self.offset += filter_bytes.len;
        const filter_handle = BlockHandle{ .offset = filter_offset, .size = filter_bytes.len };

        // 2. Index block (uncompressed + 4B CRC32)
        const index_offset = self.offset;
        const index_bytes = try self.index_block.finishWithCrc();
        try self.writeBuffered(index_bytes);
        self.offset += index_bytes.len;
        const index_handle = BlockHandle{ .offset = index_offset, .size = index_bytes.len };

        // 3. Table Metadata Block ("GDBMETA1")
        var meta_buf: std.ArrayList(u8) = .empty;
        defer meta_buf.deinit(self.allocator);
        try meta_buf.appendSlice(self.allocator, meta_magic);
        var hdr_b: [12]u8 = undefined;
        std.mem.writeInt(u64, hdr_b[0..8], self.max_seq, .little);
        std.mem.writeInt(u32, hdr_b[8..12], filter_crc, .little);
        try meta_buf.appendSlice(self.allocator, &hdr_b);

        const fk_enc = try self.first_key.?.asView().encodeAlloc(self.allocator);
        defer self.allocator.free(fk_enc);
        try varint.append(&meta_buf, self.allocator, fk_enc.len);
        try meta_buf.appendSlice(self.allocator, fk_enc);

        const last_ik_view = key_mod.InternalKey{
            .user_key = self.last_key_user.items,
            .seq = self.last_key_seq,
            .op_type = self.last_key_op,
        };
        const lk_enc = try last_ik_view.encodeAlloc(self.allocator);
        defer self.allocator.free(lk_enc);
        try varint.append(&meta_buf, self.allocator, lk_enc.len);
        try meta_buf.appendSlice(self.allocator, lk_enc);

        var rdc_b: [4]u8 = undefined;
        std.mem.writeInt(u32, &rdc_b, @intCast(self.range_deletes.items.len), .little);
        try meta_buf.appendSlice(self.allocator, &rdc_b);
        for (self.range_deletes.items) |rd| {
            const rd_ik = key_mod.InternalKey{ .user_key = rd.start, .seq = rd.seq, .op_type = .range_delete };
            const rd_enc = try rd_ik.encodeAlloc(self.allocator);
            defer self.allocator.free(rd_enc);
            try varint.append(&meta_buf, self.allocator, rd_enc.len);
            try meta_buf.appendSlice(self.allocator, rd_enc);
            try varint.append(&meta_buf, self.allocator, rd.end.len);
            try meta_buf.appendSlice(self.allocator, rd.end);
        }
        const meta_crc = crc32.checksum(meta_buf.items);
        var mc_b: [4]u8 = undefined;
        std.mem.writeInt(u32, &mc_b, meta_crc, .little);
        try meta_buf.appendSlice(self.allocator, &mc_b);
        try self.writeBuffered(meta_buf.items);
        self.offset += meta_buf.items.len;

        // 4. Footer (fixed 48 bytes)
        var footer: [footer_size]u8 = @splat(0);
        _ = index_handle.encodeBuf(footer[0..20]);
        _ = filter_handle.encodeBuf(footer[20..40]);
        std.mem.writeInt(u64, footer[40..48], table_magic, .little);
        try self.writeBuffered(&footer);
        self.offset += footer_size;
        try self.flushWriteBuf();

        if (sync_fs) try self.file.sync(self.io);
        self.file.close(self.io);
        self.closed = true;

        var sm = try key_mod.OwnedInternalKey.cloneFrom(self.allocator, self.first_key.?.asView());
        errdefer sm.deinit(self.allocator);
        const lg = try key_mod.OwnedInternalKey.cloneFrom(self.allocator, last_ik_view);
        return .{
            .file_num = self.file_num,
            .file_size = self.offset,
            .smallest = sm,
            .largest = lg,
            .max_seq = self.max_seq,
            .has_range_deletes = self.range_deletes.items.len > 0,
            .entry_count = self.entry_count,
        };
    }
};

pub const PointLookupResult = struct {
    found: bool = false,
    deleted: bool = false,
    seq: u64 = 0,
    value: ?[]u8 = null,
    range_del_seq: u64 = 0,
};

/// 16-byte hot index entry (4 entries per 64B cache line; 2.5M blocks = 40 MB fits inside SLC!).
pub const PointIndexHot = struct {
    leading: u64,
    cached_slot: std.atomic.Value(u64) = std.atomic.Value(u64).init(0), // packed direct cache slot (ZFB1 or raw)
};

/// 16-byte cold index metadata (only touched on cache misses, tie-breaking, or range scans!).
pub const PointIndexCold = struct {
    offset: u64,
    size: u32,
    key_end: u32,

    pub inline fn handle(self: PointIndexCold) BlockHandle {
        return .{ .offset = self.offset, .size = self.size };
    }
};

fn pointLeading(key: []const u8) u64 {
    if (key.len >= 8) {
        return std.mem.readInt(u64, key[0..8], .big);
    }
    var leading: u64 = 0;
    for (key, 0..) |b, i| {
        leading |= @as(u64, b) << @intCast(56 - 8 * i);
    }
    return leading;
}

fn enableDirectIoOnFd(fd: std.posix.fd_t) bool {
    if (comptime builtin.os.tag.isDarwin()) {
        // macOS equivalent of O_DIRECT: F_NOCACHE avoids OS Unified Buffer Cache double-buffering,
        // and F_RDAHEAD=0 disables speculative kernel read-ahead on random SSTable block reads.
        const f_nocache: c_int = if (@hasDecl(std.c.F, "NOCACHE")) std.c.F.NOCACHE else 48;
        const f_rdahead: c_int = if (@hasDecl(std.c.F, "RDAHEAD")) std.c.F.RDAHEAD else 45;
        const r1 = std.c.fcntl(fd, f_nocache, @as(c_int, 1));
        _ = std.c.fcntl(fd, f_rdahead, @as(c_int, 0));
        return r1 != -1;
    } else if (comptime builtin.os.tag == .linux) {
        const flags = std.c.fcntl(fd, std.c.F.GETFL, @as(c_int, 0));
        if (flags < 0) return false;
        const o_direct: c_int = @bitCast(std.c.O{ .DIRECT = true });
        return std.c.fcntl(fd, std.c.F.SETFL, flags | o_direct) != -1;
    }
    return false;
}

pub const SSTableReader = struct {
    allocator: std.mem.Allocator,
    io: Io,
    file: Io.File,
    direct_io: bool = false,
    file_num: u64,
    file_size: u64,
    filter: []u8,
    point_index: []PointIndexHot,
    point_index_cold: []PointIndexCold,
    point_index_keys: []u8,
    point_index_prefix_len: usize,
    point_index_first_l: u64,
    point_index_last_l: u64,
    point_index_inv_span: f64,
    uniform_20b_prefix: bool,
    prefix12: [12]u8,
    min_u64: u64,
    max_u64: u64,
    index_bytes: usize,
    meta: TableMeta,

    pub inline fn pointIndexKey(self: *const SSTableReader, i: usize) []const u8 {
        const start: usize = if (i == 0) 0 else self.point_index_cold[i - 1].key_end;
        return self.point_index_keys[start..self.point_index_cold[i].key_end];
    }

    /// 1-cycle hardware `fmul` interpolation guess for `uniform_20b_prefix` integer-PK SSTables!
    pub inline fn pointIndexGuessU64(self: *const SSTableReader, key_u64: u64) usize {
        const n = self.point_index.len;
        if (n <= 16 or self.point_index_inv_span == 0.0) return n >> 1;
        if (key_u64 <= self.point_index_first_l) return 0;
        if (key_u64 >= self.point_index_last_l) return n - 1;
        const fguess = @as(f64, @floatFromInt(key_u64 - self.point_index_first_l)) * self.point_index_inv_span;
        return @min(n - 1, @as(usize, @intFromFloat(fguess)));
    }

    /// 0-memcmp exact block seek for `uniform_20b_prefix` SSTables starting from a prefetched `guess`!
    pub inline fn pointIndexSeekU64FromGuess(self: *const SSTableReader, key_u64: u64, guess_in: usize) usize {
        const n = self.point_index.len;
        if (n == 0) return 0;
        var lo: usize = 0;
        var hi: usize = n;
        const pidx = self.point_index;

        if (n > 16 and guess_in < n) {
            if (pidx[guess_in].leading < key_u64) {
                lo = guess_in + 1;
                if (lo < hi and pidx[lo].leading >= key_u64) return lo; // fast ±1 exact hit!
                var step: usize = 2;
                while (lo + step < hi) {
                    const probe = lo + step;
                    if (pidx[probe].leading < key_u64) {
                        lo = probe + 1;
                        step <<= 1;
                    } else {
                        hi = probe;
                        break;
                    }
                }
            } else {
                hi = guess_in;
                if (hi > 0 and pidx[hi - 1].leading < key_u64) return hi; // fast ±0 exact hit!
                var step: usize = 2;
                while (hi > step) {
                    const probe = hi - step;
                    if (pidx[probe].leading < key_u64) {
                        lo = probe + 1;
                        break;
                    } else {
                        hi = probe;
                        step <<= 1;
                    }
                }
            }
        }

        while (lo < hi) {
            const mid = lo + ((hi - lo) >> 1);
            if (pidx[mid].leading < key_u64) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        return lo;
    }

    /// Fast `est_frac` (`0..255`) directly from `u64` key & adjacent L1-hot `point_index` entries!
    pub inline fn estimateBlockFracU64(self: *const SSTableReader, blk_idx: usize, key_u64: u64) u8 {
        if (blk_idx == 0 or blk_idx >= self.point_index.len) return 128;
        const prev_l = self.point_index[blk_idx - 1].leading;
        const cur_l = self.point_index[blk_idx].leading;
        if (cur_l <= prev_l or key_u64 <= prev_l) return 0;
        if (key_u64 >= cur_l) return 240;
        const diff = key_u64 - prev_l;
        const span = cur_l - prev_l;
        if (span <= 0x00FF_FFFF_FFFF_FFFF) {
            return @intCast(@min(@as(u64, 255), (diff * 255) / span));
        }
        return @intFromFloat((@as(f64, @floatFromInt(diff)) / @as(f64, @floatFromInt(span))) * 255.0);
    }

    /// 1-cycle hardware `fmul` interpolation guess for `point_index` (ideal for 8/16-wide `@prefetch`).
    pub inline fn pointIndexGuess(self: *const SSTableReader, user_key: []const u8) usize {
        const n = self.point_index.len;
        if (n <= 16 or self.point_index_inv_span == 0.0 or user_key.len <= self.point_index_prefix_len) {
            return n >> 1;
        }
        const leading = pointLeading(user_key[self.point_index_prefix_len..]);
        if (leading <= self.point_index_first_l) return 0;
        if (leading >= self.point_index_last_l) return n - 1;
        const fguess = @as(f64, @floatFromInt(leading - self.point_index_first_l)) * self.point_index_inv_span;
        return @min(n - 1, @as(usize, @intFromFloat(fguess)));
    }

    /// Estimates the key's byte-offset fraction (`0..255`) inside `point_index[blk_idx]`
    /// using the already-L1-hot adjacent `point_index[blk_idx - 1]` and `point_index[blk_idx]` entries!
    pub inline fn estimateBlockFrac(self: *const SSTableReader, blk_idx: usize, user_key: []const u8) u8 {
        if (blk_idx == 0 or blk_idx >= self.point_index.len or user_key.len <= self.point_index_prefix_len) return 128;
        const prev_l = self.point_index[blk_idx - 1].leading;
        const cur_l = self.point_index[blk_idx].leading;
        const key_l = pointLeading(user_key[self.point_index_prefix_len..]);
        if (cur_l <= prev_l or key_l <= prev_l) return 0;
        if (key_l >= cur_l) return 240;
        const ratio = (@as(f64, @floatFromInt(key_l - prev_l)) / @as(f64, @floatFromInt(cur_l - prev_l))) * 255.0;
        return @intFromFloat(ratio);
    }

    /// Resolves the exact block index starting from a precomputed/prefetched `guess`!
    pub fn pointIndexSeekFromGuess(self: *const SSTableReader, user_key: []const u8, guess_in: usize) usize {
        const n = self.point_index.len;
        if (n == 0) return 0;
        const pfx = self.point_index_keys[0..self.point_index_prefix_len];
        const cmp_len = @min(pfx.len, user_key.len);
        const ord = std.mem.order(u8, user_key[0..cmp_len], pfx[0..cmp_len]);
        if (ord == .lt or (ord == .eq and user_key.len < pfx.len)) return 0;
        if (ord == .gt) return n;

        const leading = pointLeading(user_key[pfx.len..]);
        var lo: usize = 0;
        var hi: usize = n;

        if (n > 16 and guess_in < n) {
            const ge = self.point_index[guess_in].leading;
            if (ge < leading or (ge == leading and std.mem.order(u8, self.pointIndexKey(guess_in), user_key) == .lt)) {
                lo = guess_in + 1;
                var step: usize = 1;
                while (lo + step < hi) {
                    const probe = lo + step;
                    const pe = self.point_index[probe].leading;
                    if (pe < leading or (pe == leading and std.mem.order(u8, self.pointIndexKey(probe), user_key) == .lt)) {
                        lo = probe + 1;
                        step <<= 1;
                    } else {
                        hi = probe;
                        break;
                    }
                }
            } else {
                hi = guess_in;
                var step: usize = 1;
                while (hi > step) {
                    const probe = hi - step;
                    const pe = self.point_index[probe].leading;
                    if (pe < leading or (pe == leading and std.mem.order(u8, self.pointIndexKey(probe), user_key) == .lt)) {
                        lo = probe + 1;
                        break;
                    } else {
                        hi = probe;
                        step <<= 1;
                    }
                }
            }
        }

        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            const e = self.point_index[mid].leading;
            if (e < leading or (e == leading and std.mem.order(u8, self.pointIndexKey(mid), user_key) == .lt)) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        return lo;
    }

    pub fn pointIndexSeek(self: *const SSTableReader, user_key: []const u8) usize {
        return self.pointIndexSeekFromGuess(user_key, self.pointIndexGuess(user_key));
    }

    pub fn open(allocator: std.mem.Allocator, io: Io, dir: Io.Dir, file_num: u64) !*SSTableReader {
        return openWithOptions(allocator, io, dir, file_num, false);
    }

    pub fn openWithOptions(allocator: std.mem.Allocator, io: Io, dir: Io.Dir, file_num: u64, direct_io: bool) !*SSTableReader {
        var name_buf: [64]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buf, "{d}.sst", .{file_num});
        const file = try dir.openFile(io, name, .{});
        errdefer file.close(io);

        const file_size = try file.length(io);
        if (file_size < footer_size) return error.CorruptSSTable;

        var footer: [footer_size]u8 = undefined;
        const fn_read = try file.readPositionalAll(io, &footer, file_size - footer_size);
        if (fn_read != footer_size) return error.CorruptSSTable;

        const magic = std.mem.readInt(u64, footer[40..48], .little);
        if (magic != table_magic) return error.CorruptSSTable;

        const idx_dec = try BlockHandle.decode(footer[0..20]);
        const flt_dec = try BlockHandle.decode(footer[20..40]);
        const index_handle = idx_dec.handle;
        const filter_handle = flt_dec.handle;

        if (filter_handle.offset + filter_handle.size > file_size - footer_size) return error.CorruptSSTable;
        if (index_handle.offset + index_handle.size > file_size - footer_size) return error.CorruptSSTable;

        // Read bloom filter
        const filter_buf = try allocator.alloc(u8, @intCast(filter_handle.size));
        errdefer allocator.free(filter_buf);
        if (filter_buf.len > 0) {
            const n = try file.readPositionalAll(io, filter_buf, filter_handle.offset);
            if (n != filter_buf.len) return error.CorruptSSTable;
        }

        // Read & verify index block
        if (index_handle.size < 4) return error.CorruptSSTable;
        const index_buf = try allocator.alloc(u8, @intCast(index_handle.size));
        defer allocator.free(index_buf);
        const idx_n = try file.readPositionalAll(io, index_buf, index_handle.offset);
        if (idx_n != index_buf.len) return error.CorruptSSTable;

        const idx_payload = index_buf[0 .. index_buf.len - 4];
        const idx_crc = std.mem.readInt(u32, index_buf[index_buf.len - 4 ..][0..4], .little);
        if (idx_crc != crc32.checksum(idx_payload)) return error.CorruptSSTable;

        var pidx_hot: std.ArrayList(PointIndexHot) = .empty;
        errdefer pidx_hot.deinit(allocator);
        var pidx_cold: std.ArrayList(PointIndexCold) = .empty;
        errdefer pidx_cold.deinit(allocator);
        var pidx_keys: std.ArrayList(u8) = .empty;
        errdefer pidx_keys.deinit(allocator);
        {
            var bit = try block.BlockIterator.init(allocator, idx_payload, false);
            defer bit.deinit();
            try bit.seekToFirst();
            while (bit.isValid()) : (try bit.next()) {
                const hd = try BlockHandle.decode(bit.value());
                if (hd.handle.offset + hd.handle.size > file_size - footer_size) return error.CorruptSSTable;
                try pidx_keys.appendSlice(allocator, bit.key());
                try pidx_hot.append(allocator, .{ .leading = 0 });
                try pidx_cold.append(allocator, .{
                    .offset = hd.handle.offset,
                    .size = @intCast(hd.handle.size),
                    .key_end = @intCast(pidx_keys.items.len),
                });
            }
        }

        // Read & verify Table Metadata Block ("GDBMETA1") before prefix analysis so we can verify first/last keys too!
        const meta_off = index_handle.offset + index_handle.size;
        const meta_end = file_size - footer_size;
        if (meta_end < meta_off + 24) return error.CorruptSSTable;
        const meta_buf = try allocator.alloc(u8, @intCast(meta_end - meta_off));
        defer allocator.free(meta_buf);
        const mn = try file.readPositionalAll(io, meta_buf, meta_off);
        if (mn != meta_buf.len) return error.CorruptSSTable;

        var meta = try decodeTableMeta(allocator, meta_buf);
        errdefer meta.deinit(allocator);

        if (meta.filter_crc != crc32.checksum(filter_buf)) return error.CorruptSSTable;

        var uniform_20b = false;
        var prefix12: [12]u8 = @splat(0);
        var min_u64: u64 = 0;
        var max_u64: u64 = 0;
        if (pidx_hot.items.len > 0 and meta.first_key.user_key.len == 20 and meta.last_key.user_key.len == 20 and
            std.mem.eql(u8, meta.first_key.user_key[0..12], meta.last_key.user_key[0..12]))
        {
            @memcpy(&prefix12, meta.first_key.user_key[0..12]);
            var all_20 = true;
            var prev_e: usize = 0;
            for (pidx_cold.items) |pc| {
                const k = pidx_keys.items[prev_e..pc.key_end];
                if (k.len != 20 or !std.mem.eql(u8, k[0..12], &prefix12)) {
                    all_20 = false;
                    break;
                }
                prev_e = pc.key_end;
            }
            if (all_20) {
                uniform_20b = true;
                min_u64 = std.mem.readInt(u64, meta.first_key.user_key[12..20], .big);
                max_u64 = std.mem.readInt(u64, meta.last_key.user_key[12..20], .big);
            }
        }

        var prefix_len: usize = 0;
        if (pidx_hot.items.len > 0) {
            if (uniform_20b) {
                prefix_len = 12;
                var prev_end: usize = 0;
                for (pidx_hot.items, 0..) |*ph, i| {
                    const k = pidx_keys.items[prev_end..pidx_cold.items[i].key_end];
                    ph.leading = std.mem.readInt(u64, k[12..20], .big);
                    prev_end = pidx_cold.items[i].key_end;
                }
            } else {
                const first = pidx_keys.items[0..pidx_cold.items[0].key_end];
                const last_start: usize = if (pidx_cold.items.len == 1) 0 else pidx_cold.items[pidx_cold.items.len - 2].key_end;
                const last = pidx_keys.items[last_start..pidx_cold.items[pidx_cold.items.len - 1].key_end];
                while (prefix_len < first.len and prefix_len < last.len and first[prefix_len] == last[prefix_len]) : (prefix_len += 1) {}
                var prev_end: usize = 0;
                for (pidx_hot.items, 0..) |*ph, i| {
                    const k = pidx_keys.items[prev_end..pidx_cold.items[i].key_end];
                    ph.leading = pointLeading(k[prefix_len..]);
                    prev_end = pidx_cold.items[i].key_end;
                }
            }
        }

        var first_l: u64 = 0;
        var last_l: u64 = 0;
        var inv_span: f64 = 0.0;
        if (pidx_hot.items.len > 0) {
            first_l = pidx_hot.items[0].leading;
            last_l = pidx_hot.items[pidx_hot.items.len - 1].leading;
            if (pidx_hot.items.len > 16 and last_l > first_l) {
                inv_span = @as(f64, @floatFromInt(pidx_hot.items.len - 1)) / @as(f64, @floatFromInt(last_l - first_l));
            }
        }

        const direct_io_active = if (direct_io) enableDirectIoOnFd(file.handle) else false;

        const reader = try allocator.create(SSTableReader);
        reader.* = .{
            .allocator = allocator,
            .io = io,
            .file = file,
            .direct_io = direct_io_active,
            .file_num = file_num,
            .file_size = file_size,
            .filter = filter_buf,
            .point_index = try pidx_hot.toOwnedSlice(allocator),
            .point_index_cold = try pidx_cold.toOwnedSlice(allocator),
            .point_index_keys = try pidx_keys.toOwnedSlice(allocator),
            .point_index_prefix_len = prefix_len,
            .point_index_first_l = first_l,
            .point_index_last_l = last_l,
            .point_index_inv_span = inv_span,
            .uniform_20b_prefix = uniform_20b,
            .prefix12 = prefix12,
            .min_u64 = min_u64,
            .max_u64 = max_u64,
            .index_bytes = @intCast(index_handle.size),
            .meta = meta,
        };
        return reader;
    }

    pub fn deinit(self: *SSTableReader) void {
        self.file.close(self.io);
        self.allocator.free(self.filter);
        self.allocator.free(self.point_index);
        self.allocator.free(self.point_index_cold);
        self.allocator.free(self.point_index_keys);
        self.meta.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    fn readRawPositional(self: *const SSTableReader, dst: []u8, offset: u64) !usize {
        if (comptime builtin.os.tag == .linux) {
            if (self.direct_io) {
                const align_bytes: u64 = 4096;
                const aligned_off = offset & ~(align_bytes - 1);
                const lead: usize = @intCast(offset - aligned_off);
                const total_unaligned = lead + dst.len;
                const aligned_len = (total_unaligned + align_bytes - 1) & ~(align_bytes - 1);
                var stack_aligned: [24576]u8 align(4096) = undefined;
                var heap_aligned: ?[]align(4096) u8 = null;
                defer if (heap_aligned) |ha| self.allocator.free(ha);
                const buf: []u8 = if (aligned_len <= stack_aligned.len) stack_aligned[0..aligned_len] else blk: {
                    const ha = try self.allocator.alignedAlloc(u8, .fromByteUnits(4096), aligned_len);
                    heap_aligned = ha;
                    break :blk ha;
                };
                const n = try self.file.readPositionalAll(self.io, buf, aligned_off);
                if (n < lead) return 0;
                const avail = @min(dst.len, n - lead);
                @memcpy(dst[0..avail], buf[lead .. lead + avail]);
                return avail;
            }
        }
        return self.file.readPositionalAll(self.io, dst, offset);
    }

    /// Disk read + verify + cache insert after caller already verified a cache miss
    /// (avoids double-probing `BlockCache` and double-counting `misses`!).
    pub fn readDataBlockPinnedAfterMiss(self: *const SSTableReader, handle: BlockHandle, bcache: ?*cache_mod.BlockCache) !cache_mod.PinnedBlock {
        return self.readDataBlockPinnedAfterMissWithSlot(handle, bcache, null);
    }

    pub fn readDataBlockPinnedAfterMissWithSlot(
        self: *const SSTableReader,
        handle: BlockHandle,
        bcache: ?*cache_mod.BlockCache,
        direct_slot: ?*std.atomic.Value(u64),
    ) !cache_mod.PinnedBlock {
        if (handle.size < 5 or handle.offset + handle.size > self.file_size - footer_size) {
            return error.CorruptBlock;
        }
        const sz: usize = @intCast(handle.size);
        var stack_buf: [16384]u8 = undefined;
        var heap_buf: ?[]u8 = null;
        defer if (heap_buf) |hb| self.allocator.free(hb);
        const disk_buf: []u8 = if (sz <= stack_buf.len) stack_buf[0..sz] else blk: {
            const hb = try self.allocator.alloc(u8, sz);
            heap_buf = hb;
            break :blk hb;
        };

        const n = try self.readRawPositional(disk_buf, handle.offset);
        if (n != disk_buf.len) return error.CorruptBlock;

        const payload = disk_buf[0 .. disk_buf.len - 5];
        const stored_crc = std.mem.readInt(u32, disk_buf[disk_buf.len - 5 ..][0..4], .little);
        const codec = try compression.CodecId.fromByte(disk_buf[disk_buf.len - 1]);
        if (stored_crc != crc32.checksum(payload)) return error.CorruptBlock;

        if (codec == .none) {
            if (bcache) |bc| {
                var zfb_buf: [16384]u8 = undefined;
                const to_cache = if (self.uniform_20b_prefix and payload.len <= zfb_buf.len)
                    (block.tryEncodeZfbInto(payload, &zfb_buf) orelse payload)
                else
                    payload;
                if (bc.putAndPinWithSlot(self.file_num, handle.offset, to_cache, direct_slot)) |pinned| {
                    return pinned;
                }
            }
            const raw = try self.allocator.dupe(u8, payload);
            return .{ .data = raw, .block = null, .owned_allocator = self.allocator };
        }

        const raw = try compression.decompress(self.allocator, codec, payload);
        if (bcache) |bc| {
            var zfb_buf: [16384]u8 = undefined;
            const to_cache = if (self.uniform_20b_prefix and raw.len <= zfb_buf.len)
                (block.tryEncodeZfbInto(raw, &zfb_buf) orelse raw)
            else
                raw;
            if (bc.putAndPinWithSlot(self.file_num, handle.offset, to_cache, direct_slot)) |pinned| {
                self.allocator.free(raw);
                return pinned;
            }
        }
        return .{ .data = raw, .block = null, .owned_allocator = self.allocator };
    }

    /// Zero-copy pinned data block read via BlockCache (avoids copying 4KB blocks on cache hits
    /// and uses a stack read buffer + zero-copy `.none` path to eliminate extra allocs on cache misses!).
    pub fn readDataBlockPinned(self: *const SSTableReader, handle: BlockHandle, bcache: ?*cache_mod.BlockCache) !cache_mod.PinnedBlock {
        if (bcache) |bc| {
            if (bc.getPin(self.file_num, handle.offset)) |pinned| {
                return pinned;
            }
        }
        return self.readDataBlockPinnedAfterMiss(handle, bcache);
    }

    pub fn readDataBlockPinnedWithSlot(self: *const SSTableReader, blk_idx: usize, bcache: ?*cache_mod.BlockCache) !cache_mod.PinnedBlock {
        const handle = self.point_index_cold[blk_idx].handle();
        if (bcache) |bc| {
            if (bc.getPin(self.file_num, handle.offset)) |pinned| {
                return pinned;
            }
        }
        return self.readDataBlockPinnedAfterMissWithSlot(handle, bcache, &self.point_index[blk_idx].cached_slot);
    }

    /// Reads and decompresses a data block, optionally using a shared BlockCache.
    pub fn readDataBlock(self: *const SSTableReader, handle: BlockHandle, bcache: ?*cache_mod.BlockCache) ![]u8 {
        if (bcache) |bc| {
            if (bc.get(self.allocator, self.file_num, handle.offset)) |cached| {
                return cached;
            }
        }
        if (handle.size < 5 or handle.offset + handle.size > self.file_size - footer_size) {
            return error.CorruptBlock;
        }
        const disk_buf = try self.allocator.alloc(u8, @intCast(handle.size));
        defer self.allocator.free(disk_buf);
        const n = try self.readRawPositional(disk_buf, handle.offset);
        if (n != disk_buf.len) return error.CorruptBlock;

        const payload = disk_buf[0 .. disk_buf.len - 5];
        const stored_crc = std.mem.readInt(u32, disk_buf[disk_buf.len - 5 ..][0..4], .little);
        const codec = try compression.CodecId.fromByte(disk_buf[disk_buf.len - 1]);
        if (stored_crc != crc32.checksum(payload)) return error.CorruptBlock;

        const raw = try compression.decompress(self.allocator, codec, payload);
        if (bcache) |bc| {
            bc.put(self.file_num, handle.offset, raw);
        }
        return raw;
    }

    pub fn maxRangeDeleteSeq(self: *const SSTableReader, user_key: []const u8, snapshot: u64) u64 {
        var best: u64 = 0;
        for (self.meta.range_deletes.items) |rd| {
            if (rd.seq > best and rd.coversKeyAtSnapshot(user_key, snapshot)) {
                best = rd.seq;
            }
        }
        return best;
    }

    pub const ExistsResult = struct {
        found: bool = false,
        deleted: bool = false,
        seq: u64 = 0,
        range_del_seq: u64 = 0,
    };

    /// Zero-allocation point existence check using a precomputed Bloom hash.
    pub fn existsWithHash(
        self: *const SSTableReader,
        user_key: []const u8,
        key_hash: u32,
        snapshot: u64,
        bcache: ?*cache_mod.BlockCache,
    ) !ExistsResult {
        var res = ExistsResult{
            .range_del_seq = self.maxRangeDeleteSeq(user_key, snapshot),
        };

        if (std.mem.order(u8, user_key, self.meta.first_key.user_key) == .lt or
            std.mem.order(u8, user_key, self.meta.last_key.user_key) == .gt)
        {
            return res;
        }

        if (!bloom.mayContainHash(self.filter, key_hash)) {
            return res;
        }

        const lo = self.pointIndexSeek(user_key);
        if (lo >= self.point_index.len) return res;

        var blk_idx = lo;
        while (blk_idx < self.point_index.len) : (blk_idx += 1) {
            var pinned = try self.readDataBlockPinnedWithSlot(blk_idx, bcache);
            if (block.findPointInternalKey(pinned.data, user_key, snapshot)) |fp| {
                pinned.release();
                switch (fp) {
                    .found => |f| {
                        res.found = true;
                        res.seq = f.seq;
                        res.deleted = f.deleted;
                        return res;
                    },
                    .passed => return res,
                    .not_found => {},
                }
            } else |err| {
                pinned.release();
                if (err != error.KeyTooLongForFastPath) return err;
                const fallback = try self.get(self.allocator, user_key, snapshot, bcache);
                if (fallback.value) |v| self.allocator.free(v);
                res.found = fallback.found;
                res.deleted = fallback.deleted;
                res.seq = fallback.seq;
                return res;
            }
            if (std.mem.order(u8, self.pointIndexKey(blk_idx), user_key) == .gt) break;
        }
        return res;
    }

    /// Zero-allocation point existence check (min/max -> Bloom -> pinned block binary search).
    pub fn exists(
        self: *const SSTableReader,
        user_key: []const u8,
        snapshot: u64,
        bcache: ?*cache_mod.BlockCache,
    ) !ExistsResult {
        return self.existsWithHash(user_key, bloom.fnv1a32(user_key), snapshot, bcache);
    }

    /// Zero-refcount, zero-copy point lookup starting at a pre-resolved `start_blk` index.
    /// Calls `onFound(ctx, value_slice)` while holding only the BlockCache shard shared lock
    /// (zero `cb.refcount` atomics, zero `sh.hits` atomics, zero heap copies on cache hits!).
    pub fn visitBlockAt(
        self: *const SSTableReader,
        allocator: std.mem.Allocator,
        start_blk: usize,
        user_key: []const u8,
        snapshot: u64,
        bcache: ?*cache_mod.BlockCache,
        reader_slot: ?usize,
        ctx: anytype,
        comptime onFound: fn (@TypeOf(ctx), []const u8) anyerror!void,
    ) !void {
        var blk_idx = start_blk;
        while (blk_idx < self.point_index.len) : (blk_idx += 1) {
            const handle = self.point_index_cold[blk_idx].handle();
            const VisitState = struct {
                uk: []const u8,
                snap: u64,
                user_ctx: @TypeOf(ctx),
                status: enum { not_found, done, fallback } = .not_found,

                fn run(st: *@This(), data: []const u8) !void {
                    if (block.findPointInternalKey(data, st.uk, st.snap)) |fp| {
                        switch (fp) {
                            .found => |f| {
                                if (!f.deleted) try onFound(st.user_ctx, f.value);
                                st.status = .done;
                            },
                            .passed => st.status = .done,
                            .not_found => st.status = .not_found,
                        }
                    } else |err| {
                        if (err != error.KeyTooLongForFastPath) return err;
                        st.status = .fallback;
                    }
                }
            };

            var vs = VisitState{ .uk = user_key, .snap = snapshot, .user_ctx = ctx };
            const hit = if (bcache) |bc|
                try bc.visitBlock(self.file_num, handle.offset, reader_slot, &vs, VisitState.run)
            else
                false;

            if (!hit) {
                var pinned = try self.readDataBlockPinnedAfterMissWithSlot(handle, bcache, &self.point_index[blk_idx].cached_slot);
                defer pinned.release();
                try VisitState.run(&vs, pinned.data);
            }

            switch (vs.status) {
                .done => return,
                .fallback => {
                    const fb = try self.get(allocator, user_key, snapshot, bcache);
                    defer if (fb.value) |v| allocator.free(v);
                    if (fb.found and !fb.deleted) {
                        if (fb.value) |v| try onFound(ctx, v);
                    }
                    return;
                },
                .not_found => {},
            }
            if (std.mem.order(u8, self.pointIndexKey(blk_idx), user_key) == .gt) break;
        }
    }

    pub const PinnedLookupResult = struct {
        found: bool = false,
        deleted: bool = false,
        seq: u64 = 0,
        pinned: cache_mod.PinnedValue = .{ .value = &.{} },
        range_del_seq: u64 = 0,

        pub fn release(self: *PinnedLookupResult) void {
            self.pinned.release();
        }
    };

    /// Zero-copy point lookup returning a value slice directly inside the pinned BlockCache block!
    pub fn getPinned(
        self: *const SSTableReader,
        allocator: std.mem.Allocator,
        user_key: []const u8,
        snapshot: u64,
        bcache: ?*cache_mod.BlockCache,
    ) !PinnedLookupResult {
        var res = PinnedLookupResult{
            .range_del_seq = self.maxRangeDeleteSeq(user_key, snapshot),
        };

        if (std.mem.order(u8, user_key, self.meta.first_key.user_key) == .lt or
            std.mem.order(u8, user_key, self.meta.last_key.user_key) == .gt)
        {
            return res;
        }

        if (!bloom.mayContain(self.filter, user_key)) {
            return res;
        }

        const lo = self.pointIndexSeek(user_key);
        if (lo >= self.point_index.len) return res;

        var blk_idx = lo;
        while (blk_idx < self.point_index.len) : (blk_idx += 1) {
            var pinned = try self.readDataBlockPinnedWithSlot(blk_idx, bcache);
            if (block.findPointInternalKey(pinned.data, user_key, snapshot)) |fp| {
                switch (fp) {
                    .found => |f| {
                        res.found = true;
                        res.seq = f.seq;
                        res.deleted = f.deleted;
                        if (f.deleted) {
                            pinned.release();
                        } else {
                            res.pinned = .{ .value = f.value, .pin = pinned };
                        }
                        return res;
                    },
                    .passed => {
                        pinned.release();
                        return res;
                    },
                    .not_found => {
                        pinned.release();
                    },
                }
            } else |err| {
                pinned.release();
                if (err != error.KeyTooLongForFastPath) return err;
                const fallback = try self.get(allocator, user_key, snapshot, bcache);
                res.found = fallback.found;
                res.deleted = fallback.deleted;
                res.seq = fallback.seq;
                if (fallback.value) |v| {
                    res.pinned = .{ .value = v, .pin = .{ .data = v, .owned_allocator = allocator } };
                }
                return res;
            }
            if (std.mem.order(u8, self.pointIndexKey(blk_idx), user_key) == .gt) break;
        }
        return res;
    }

    /// Point lookup for `user_key` at `snapshot` (returning the highest-seq visible version).
    pub fn get(
        self: *const SSTableReader,
        allocator: std.mem.Allocator,
        user_key: []const u8,
        snapshot: u64,
        bcache: ?*cache_mod.BlockCache,
    ) !PointLookupResult {
        var res = PointLookupResult{
            .range_del_seq = self.maxRangeDeleteSeq(user_key, snapshot),
        };

        if (std.mem.order(u8, user_key, self.meta.first_key.user_key) == .lt or
            std.mem.order(u8, user_key, self.meta.last_key.user_key) == .gt)
        {
            return res;
        }

        if (!bloom.mayContain(self.filter, user_key)) {
            return res;
        }

        // Binary search pointer-free flat point_index using u64 leading prefix!
        const lo = self.pointIndexSeek(user_key);
        if (lo >= self.point_index.len) return res;

        // Target internal key: (user_key, snapshot, value) sorts right before any seq <= snapshot
        var stack_enc: [256]u8 = undefined;
        var heap_enc: ?[]u8 = null;
        defer if (heap_enc) |he| allocator.free(he);
        const target_enc: []const u8 = if (user_key.len + 8 <= stack_enc.len) blk: {
            @memcpy(stack_enc[0..user_key.len], user_key);
            const tag: u64 = (snapshot << 8) | @as(u64, @intFromEnum(key_mod.OpType.value));
            std.mem.writeInt(u64, stack_enc[user_key.len..][0..8], tag, .little);
            break :blk stack_enc[0 .. user_key.len + 8];
        } else blk: {
            const target_ik = key_mod.InternalKey{ .user_key = user_key, .seq = snapshot, .op_type = .value };
            heap_enc = try target_ik.encodeAlloc(allocator);
            break :blk heap_enc.?;
        };

        var blk_idx = lo;
        while (blk_idx < self.point_index.len) : (blk_idx += 1) {
            var pinned = try self.readDataBlockPinnedWithSlot(blk_idx, bcache);
            defer pinned.release();
            const raw = pinned.data;

            // Fast zero-allocation block point search (falls back to BlockIterator only for >504B keys)
            if (block.findPointInternalKey(raw, user_key, snapshot)) |fp| {
                switch (fp) {
                    .found => |f| {
                        res.found = true;
                        res.seq = f.seq;
                        res.deleted = f.deleted;
                        if (!f.deleted) {
                            res.value = try allocator.dupe(u8, f.value);
                        }
                        return res;
                    },
                    .passed => return res,
                    .not_found => {},
                }
            } else |err| {
                if (err != error.KeyTooLongForFastPath) return err;
                var bit = try block.BlockIterator.init(allocator, raw, true);
                defer bit.deinit();
                if (blk_idx == lo) {
                    try bit.seek(target_enc);
                } else {
                    try bit.seekToFirst();
                }

                while (bit.isValid()) : (try bit.next()) {
                    const ik = try key_mod.InternalKey.decode(bit.key());
                    const ord = std.mem.order(u8, ik.user_key, user_key);
                    if (ord == .gt) return res;
                    if (ord == .lt) continue;
                    if (ik.op_type == .range_delete) continue;
                    if (ik.seq <= snapshot) {
                        res.found = true;
                        res.seq = ik.seq;
                        if (ik.op_type == .delete) {
                            res.deleted = true;
                        } else {
                            res.value = try allocator.dupe(u8, bit.value());
                        }
                        return res;
                    }
                }
            }
            // If last_user_key of this block > user_key, no more versions in later blocks
            if (std.mem.order(u8, self.pointIndexKey(blk_idx), user_key) == .gt) break;
        }
        return res;
    }

    pub fn iterator(self: *const SSTableReader, allocator: std.mem.Allocator, bcache: ?*cache_mod.BlockCache) TableIterator {
        return .{
            .allocator = allocator,
            .reader = self,
            .bcache = bcache,
            .block_idx = 0,
            .raw_block = null,
            .block_iter = null,
            .valid = false,
        };
    }

    /// Full uncached integrity verification (CRC, strict InternalKey order, Bloom zero false negatives, bounds, maxSeq).
    pub fn verifyIntegrity(self: *const SSTableReader, allocator: std.mem.Allocator) !u64 {
        var total_entries: u64 = 0;
        var prev_key: ?key_mod.OwnedInternalKey = null;
        defer if (prev_key) |*pk| pk.deinit(allocator);
        var observed_max_seq: u64 = 0;
        var first_seen: ?key_mod.OwnedInternalKey = null;
        defer if (first_seen) |*fk| fk.deinit(allocator);

        for (self.point_index_cold) |pe| {
            const raw = try self.readDataBlock(pe.handle(), null);
            defer self.allocator.free(raw);

            var bit = try block.BlockIterator.init(allocator, raw, true);
            defer bit.deinit();
            try bit.seekToFirst();
            while (bit.isValid()) : (try bit.next()) {
                const ik = try key_mod.InternalKey.decode(bit.key());
                if (ik.seq > observed_max_seq) observed_max_seq = ik.seq;
                if (prev_key) |pk| {
                    if (key_mod.InternalKey.compare(pk.asView(), ik) != .lt) {
                        return error.CorruptSSTableOrder;
                    }
                }
                if (ik.op_type != .range_delete) {
                    if (!bloom.mayContain(self.filter, ik.user_key)) {
                        return error.BloomFilterFalseNegative;
                    }
                }
                if (first_seen == null) {
                    first_seen = try key_mod.OwnedInternalKey.cloneFrom(allocator, ik);
                }
                if (prev_key) |*pk| pk.deinit(allocator);
                prev_key = try key_mod.OwnedInternalKey.cloneFrom(allocator, ik);
                total_entries += 1;
            }
        }

        if (total_entries == 0) return error.CorruptSSTable;
        if (observed_max_seq != self.meta.max_seq) return error.CorruptSSTableMetadata;
        if (key_mod.InternalKey.compare(first_seen.?.asView(), self.meta.first_key.asView()) != .eq) {
            return error.CorruptSSTableMetadata;
        }
        if (key_mod.InternalKey.compare(prev_key.?.asView(), self.meta.last_key.asView()) != .eq) {
            return error.CorruptSSTableMetadata;
        }
        return total_entries;
    }
};

pub const TableIterator = struct {
    allocator: std.mem.Allocator,
    reader: *const SSTableReader,
    bcache: ?*cache_mod.BlockCache,
    block_idx: usize,
    raw_block: ?[]u8,
    block_iter: ?block.BlockIterator,
    valid: bool,

    pub fn deinit(self: *TableIterator) void {
        self.clearBlock();
    }

    fn clearBlock(self: *TableIterator) void {
        if (self.block_iter) |*bi| bi.deinit();
        self.block_iter = null;
        if (self.raw_block) |rb| self.reader.allocator.free(rb);
        self.raw_block = null;
        self.valid = false;
    }

    fn loadBlock(self: *TableIterator, idx: usize) !void {
        self.clearBlock();
        if (idx >= self.reader.point_index.len) return;
        const raw = try self.reader.readDataBlock(self.reader.point_index_cold[idx].handle(), self.bcache);
        errdefer self.reader.allocator.free(raw);
        const bi = try block.BlockIterator.init(self.allocator, raw, true);
        self.block_idx = idx;
        self.raw_block = raw;
        self.block_iter = bi;
    }

    pub fn isValid(self: *const TableIterator) bool {
        return self.valid;
    }

    pub fn internalKey(self: *const TableIterator) !key_mod.InternalKey {
        return try key_mod.InternalKey.decode(self.block_iter.?.key());
    }

    pub fn rawKey(self: *const TableIterator) []const u8 {
        return self.block_iter.?.key();
    }

    pub fn value(self: *const TableIterator) []const u8 {
        return self.block_iter.?.value();
    }

    pub fn seekToFirst(self: *TableIterator) !void {
        if (self.reader.point_index.len == 0) {
            self.clearBlock();
            return;
        }
        try self.loadBlock(0);
        try self.block_iter.?.seekToFirst();
        self.valid = self.block_iter.?.isValid();
    }

    pub fn seekToLast(self: *TableIterator) !void {
        if (self.reader.point_index.len == 0) {
            self.clearBlock();
            return;
        }
        try self.loadBlock(self.reader.point_index.len - 1);
        try self.block_iter.?.seekToLast();
        self.valid = self.block_iter.?.isValid();
    }

    pub fn seekUserKey(self: *TableIterator, target_user_key: []const u8) !void {
        if (self.reader.point_index.len == 0) {
            self.clearBlock();
            return;
        }
        const lo = self.reader.pointIndexSeek(target_user_key);
        if (lo >= self.reader.point_index.len) {
            self.clearBlock();
            return;
        }
        try self.loadBlock(lo);
        const target_ik = key_mod.InternalKey{ .user_key = target_user_key, .seq = key_mod.max_sequence_number, .op_type = .value };
        const enc = try target_ik.encodeAlloc(self.allocator);
        defer self.allocator.free(enc);
        try self.block_iter.?.seek(enc);
        if (self.block_iter.?.isValid()) {
            self.valid = true;
            return;
        }
        if (lo + 1 < self.reader.point_index.len) {
            try self.loadBlock(lo + 1);
            try self.block_iter.?.seekToFirst();
            self.valid = self.block_iter.?.isValid();
        } else {
            self.valid = false;
        }
    }

    pub fn next(self: *TableIterator) !void {
        if (!self.valid) return;
        try self.block_iter.?.next();
        if (self.block_iter.?.isValid()) return;
        if (self.block_idx + 1 < self.reader.point_index.len) {
            try self.loadBlock(self.block_idx + 1);
            try self.block_iter.?.seekToFirst();
            self.valid = self.block_iter.?.isValid();
        } else {
            self.valid = false;
        }
    }

    pub fn prev(self: *TableIterator) !void {
        if (!self.valid) return;
        try self.block_iter.?.prev();
        if (self.block_iter.?.isValid()) return;
        if (self.block_idx > 0) {
            try self.loadBlock(self.block_idx - 1);
            try self.block_iter.?.seekToLast();
            self.valid = self.block_iter.?.isValid();
        } else {
            self.valid = false;
        }
    }
};

fn decodeTableMeta(allocator: std.mem.Allocator, data: []const u8) !TableMeta {
    if (data.len < 24) return error.CorruptSSTable;
    if (!std.mem.eql(u8, data[0..8], meta_magic)) return error.CorruptSSTable;

    const payload = data[0 .. data.len - 4];
    const stored_crc = std.mem.readInt(u32, data[data.len - 4 ..][0..4], .little);
    if (stored_crc != crc32.checksum(payload)) return error.CorruptSSTable;

    const max_seq = std.mem.readInt(u64, payload[8..16], .little);
    if (max_seq > key_mod.max_sequence_number) return error.CorruptSSTable;
    const filter_crc = std.mem.readInt(u32, payload[16..20], .little);

    var pos: usize = 20;
    const dfk = varint.decode(payload[pos..]) catch return error.CorruptSSTable;
    pos += dfk.bytes_read;
    const flen: usize = @intCast(dfk.value);
    if (pos + flen > payload.len) return error.CorruptSSTable;
    const fk_view = key_mod.InternalKey.decode(payload[pos .. pos + flen]) catch return error.CorruptSSTable;
    pos += flen;

    const dlk = varint.decode(payload[pos..]) catch return error.CorruptSSTable;
    pos += dlk.bytes_read;
    const llen: usize = @intCast(dlk.value);
    if (pos + llen > payload.len) return error.CorruptSSTable;
    const lk_view = key_mod.InternalKey.decode(payload[pos .. pos + llen]) catch return error.CorruptSSTable;
    pos += llen;

    if (key_mod.InternalKey.compare(fk_view, lk_view) == .gt) return error.CorruptSSTable;
    if (fk_view.seq > max_seq or lk_view.seq > max_seq) return error.CorruptSSTable;

    if (pos + 4 > payload.len) return error.CorruptSSTable;
    const rd_count = std.mem.readInt(u32, payload[pos..][0..4], .little);
    pos += 4;

    var rds: std.ArrayList(key_mod.RangeTombstone) = .empty;
    errdefer {
        for (rds.items) |*rd| rd.deinit(allocator);
        rds.deinit(allocator);
    }
    for (0..rd_count) |_| {
        const dk = varint.decode(payload[pos..]) catch return error.CorruptSSTable;
        pos += dk.bytes_read;
        const klen: usize = @intCast(dk.value);
        if (pos + klen > payload.len) return error.CorruptSSTable;
        const rdk = key_mod.InternalKey.decode(payload[pos .. pos + klen]) catch return error.CorruptSSTable;
        if (rdk.op_type != .range_delete or rdk.seq > max_seq) return error.CorruptSSTable;
        pos += klen;

        const dv = varint.decode(payload[pos..]) catch return error.CorruptSSTable;
        pos += dv.bytes_read;
        const vlen: usize = @intCast(dv.value);
        if (pos + vlen > payload.len) return error.CorruptSSTable;
        const end_bytes = payload[pos .. pos + vlen];
        pos += vlen;

        try rds.append(allocator, .{
            .start = try allocator.dupe(u8, rdk.user_key),
            .end = try allocator.dupe(u8, end_bytes),
            .seq = rdk.seq,
        });
    }
    if (pos != payload.len) return error.CorruptSSTable;

    var fk = try key_mod.OwnedInternalKey.cloneFrom(allocator, fk_view);
    errdefer fk.deinit(allocator);
    const lk = try key_mod.OwnedInternalKey.cloneFrom(allocator, lk_view);
    return .{
        .max_seq = max_seq,
        .filter_crc = filter_crc,
        .first_key = fk,
        .last_key = lk,
        .range_deletes = rds,
    };
}

test "SSTable write, open, point lookup, iterate, verifyIntegrity" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var writer = try SSTableWriter.create(gpa, std.testing.io, tmp.dir, 7, 256, .zstd, 10);
    defer writer.deinit();

    for (0..100) |i| {
        var kb: [32]u8 = undefined;
        var vb: [64]u8 = undefined;
        const k = try std.fmt.bufPrint(&kb, "user-{d:0>5}", .{i});
        const v = try std.fmt.bufPrint(&vb, "payload-value-for-user-{d:0>5}", .{i});
        try writer.add(.{ .user_key = k, .seq = @intCast(i + 1), .op_type = .value }, v);
    }
    var info = try writer.finish(false);
    defer info.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 100), info.entry_count);

    const reader = try SSTableReader.open(gpa, std.testing.io, tmp.dir, 7);
    defer reader.deinit();

    const verified = try reader.verifyIntegrity(gpa);
    try std.testing.expectEqual(@as(u64, 100), verified);

    const hit = try reader.get(gpa, "user-00042", 200, null);
    defer if (hit.value) |v| gpa.free(v);
    try std.testing.expect(hit.found and !hit.deleted);
    try std.testing.expectEqualStrings("payload-value-for-user-00042", hit.value.?);

    const miss = try reader.get(gpa, "user-99999", 200, null);
    try std.testing.expect(!miss.found);

    // Reverse iteration
    var it = reader.iterator(gpa, null);
    defer it.deinit();
    try it.seekToLast();
    var count: usize = 0;
    while (it.isValid()) : (try it.prev()) {
        count += 1;
    }
    try std.testing.expectEqual(@as(usize, 100), count);

    // Direct I/O mode (F_NOCACHE + F_RDAHEAD=0 on macOS, O_DIRECT on Linux)
    const dio_reader = try SSTableReader.openWithOptions(gpa, std.testing.io, tmp.dir, 7, true);
    defer dio_reader.deinit();
    const dio_hit = try dio_reader.get(gpa, "user-00077", 200, null);
    defer if (dio_hit.value) |v| gpa.free(v);
    try std.testing.expect(dio_hit.found and !dio_hit.deleted);
    try std.testing.expectEqualStrings("payload-value-for-user-00077", dio_hit.value.?);
}
