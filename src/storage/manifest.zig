const std = @import("std");
const Io = std.Io;
const crc32 = @import("../util/crc32.zig");
const varint = @import("../util/varint.zig");
const key_mod = @import("key.zig");
const options_mod = @import("options.zig");

pub const manifest_magic: u32 = 0x4D414E49; // "MANI"
pub const manifest_version_v1: u32 = 1;
pub const manifest_version_v2: u32 = 2;
pub const manifest_file_name = "MANIFEST";

pub const FileMeta = struct {
    number: u64,
    file_size: u64,
    smallest: key_mod.OwnedInternalKey,
    largest: key_mod.OwnedInternalKey,
    max_seq: u64 = 0,
    has_range_deletes: bool = false,
    seeks: usize = 0,
    reader_ptr: ?*anyopaque = null, // non-owning cached *SSTableReader (lifetime owned by LSMTree.readers)

    pub fn clone(self: FileMeta, allocator: std.mem.Allocator) !FileMeta {
        var sm = try key_mod.OwnedInternalKey.cloneFrom(allocator, self.smallest.asView());
        errdefer sm.deinit(allocator);
        const lg = try key_mod.OwnedInternalKey.cloneFrom(allocator, self.largest.asView());
        return .{
            .number = self.number,
            .file_size = self.file_size,
            .smallest = sm,
            .largest = lg,
            .max_seq = self.max_seq,
            .has_range_deletes = self.has_range_deletes,
            .seeks = self.seeks,
            .reader_ptr = self.reader_ptr,
        };
    }

    pub fn deinit(self: *FileMeta, allocator: std.mem.Allocator) void {
        self.smallest.deinit(allocator);
        self.largest.deinit(allocator);
    }
};

pub const ManifestData = struct {
    levels: [options_mod.max_levels]std.ArrayList(FileMeta),

    pub fn init() ManifestData {
        return .{ .levels = @splat(.empty) };
    }

    pub fn deinit(self: *ManifestData, allocator: std.mem.Allocator) void {
        for (&self.levels) |*lvl| {
            for (lvl.items) |*fm| fm.deinit(allocator);
            lvl.deinit(allocator);
        }
    }
};

pub fn encode(allocator: std.mem.Allocator, levels: *const [options_mod.max_levels]std.ArrayList(FileMeta)) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var hdr: [12]u8 = undefined;
    std.mem.writeInt(u32, hdr[0..4], manifest_magic, .little);
    std.mem.writeInt(u32, hdr[4..8], manifest_version_v2, .little);
    std.mem.writeInt(u32, hdr[8..12], @intCast(options_mod.max_levels), .little);
    try out.appendSlice(allocator, &hdr);

    for (levels) |lvl| {
        var fc: [4]u8 = undefined;
        std.mem.writeInt(u32, &fc, @intCast(lvl.items.len), .little);
        try out.appendSlice(allocator, &fc);
        for (lvl.items) |fm| {
            var meta_b: [16]u8 = undefined;
            std.mem.writeInt(u64, meta_b[0..8], fm.number, .little);
            std.mem.writeInt(u64, meta_b[8..16], fm.file_size, .little);
            try out.appendSlice(allocator, &meta_b);

            const sm = try fm.smallest.asView().encodeAlloc(allocator);
            defer allocator.free(sm);
            try varint.append(&out, allocator, sm.len);
            try out.appendSlice(allocator, sm);

            const lg = try fm.largest.asView().encodeAlloc(allocator);
            defer allocator.free(lg);
            try varint.append(&out, allocator, lg.len);
            try out.appendSlice(allocator, lg);
        }
    }

    const sum = crc32.checksum(out.items);
    var cb: [4]u8 = undefined;
    std.mem.writeInt(u32, &cb, sum, .little);
    try out.appendSlice(allocator, &cb);
    return try out.toOwnedSlice(allocator);
}

pub fn decode(allocator: std.mem.Allocator, data: []const u8) !ManifestData {
    if (data.len < 12) return error.CorruptManifest;
    const magic = std.mem.readInt(u32, data[0..4], .little);
    if (magic != manifest_magic) return error.CorruptManifest;
    const ver = std.mem.readInt(u32, data[4..8], .little);
    if (ver != manifest_version_v1 and ver != manifest_version_v2) return error.CorruptManifest;

    var payload = data;
    if (ver == manifest_version_v2) {
        if (data.len < 16) return error.CorruptManifest;
        const stored_crc = std.mem.readInt(u32, data[data.len - 4 ..][0..4], .little);
        payload = data[0 .. data.len - 4];
        if (stored_crc != crc32.checksum(payload)) return error.CorruptManifest;
    }

    const num_levels = std.mem.readInt(u32, payload[8..12], .little);
    if (num_levels != options_mod.max_levels) return error.CorruptManifest;

    var res = ManifestData.init();
    errdefer res.deinit(allocator);

    var seen = std.AutoHashMap(u64, void).init(allocator);
    defer seen.deinit();

    var pos: usize = 12;
    for (0..options_mod.max_levels) |lv| {
        if (pos + 4 > payload.len) return error.CorruptManifest;
        const file_count = std.mem.readInt(u32, payload[pos..][0..4], .little);
        pos += 4;
        for (0..file_count) |_| {
            if (pos + 16 > payload.len) return error.CorruptManifest;
            const num = std.mem.readInt(u64, payload[pos..][0..8], .little);
            const fsize = std.mem.readInt(u64, payload[pos + 8 ..][0..8], .little);
            pos += 16;

            if (num == 0 or num == std.math.maxInt(u64) or fsize == 0) return error.CorruptManifest;
            if (seen.contains(num)) return error.CorruptManifest;
            try seen.put(num, {});

            const ds = varint.decode(payload[pos..]) catch return error.CorruptManifest;
            pos += ds.bytes_read;
            const slen: usize = @intCast(ds.value);
            if (pos + slen > payload.len) return error.CorruptManifest;
            const sm_view = key_mod.InternalKey.decode(payload[pos .. pos + slen]) catch return error.CorruptManifest;
            pos += slen;

            const dl = varint.decode(payload[pos..]) catch return error.CorruptManifest;
            pos += dl.bytes_read;
            const llen: usize = @intCast(dl.value);
            if (pos + llen > payload.len) return error.CorruptManifest;
            const lg_view = key_mod.InternalKey.decode(payload[pos .. pos + llen]) catch return error.CorruptManifest;
            pos += llen;

            if (key_mod.InternalKey.compare(sm_view, lg_view) == .gt) return error.CorruptManifest;

            var sm = try key_mod.OwnedInternalKey.cloneFrom(allocator, sm_view);
            errdefer sm.deinit(allocator);
            const lg = try key_mod.OwnedInternalKey.cloneFrom(allocator, lg_view);
            try res.levels[lv].append(allocator, .{
                .number = num,
                .file_size = fsize,
                .smallest = sm,
                .largest = lg,
            });
        }
    }
    if (pos != payload.len) return error.CorruptManifest;
    return res;
}

pub fn writeEncodedAtomic(
    io: Io,
    dir: Io.Dir,
    encoded: []const u8,
    tmp_id: u64,
    sync_fs: bool,
) !void {
    var tmp_buf: [64]u8 = undefined;
    const tmp_name = try std.fmt.bufPrint(&tmp_buf, "MANIFEST-{d}.tmp", .{tmp_id});
    {
        var f = try dir.createFile(io, tmp_name, .{ .truncate = true });
        defer f.close(io);
        try f.writeStreamingAll(io, encoded);
        if (sync_fs) try f.sync(io);
    }
    try dir.rename(tmp_name, dir, manifest_file_name, io);
    if (sync_fs) {
        _ = std.c.fsync(dir.handle);
    }
}

pub fn writeAtomic(
    allocator: std.mem.Allocator,
    io: Io,
    dir: Io.Dir,
    levels: *const [options_mod.max_levels]std.ArrayList(FileMeta),
    tmp_id: u64,
    sync_fs: bool,
) !void {
    const encoded = try encode(allocator, levels);
    defer allocator.free(encoded);
    try writeEncodedAtomic(io, dir, encoded, tmp_id, sync_fs);
}

pub fn readFile(allocator: std.mem.Allocator, io: Io, dir: Io.Dir) !?ManifestData {
    var f = dir.openFile(io, manifest_file_name, .{}) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer f.close(io);
    const len: usize = @intCast(try f.length(io));
    const buf = try allocator.alloc(u8, len);
    defer allocator.free(buf);
    _ = try f.readPositionalAll(io, buf, 0);
    return try decode(allocator, buf);
}

test "manifest encode, decode, atomic write" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var data = ManifestData.init();
    defer data.deinit(gpa);

    try data.levels[0].append(gpa, .{
        .number = 42,
        .file_size = 12345,
        .smallest = try key_mod.OwnedInternalKey.cloneFrom(gpa, .{ .user_key = "a", .seq = 10, .op_type = .value }),
        .largest = try key_mod.OwnedInternalKey.cloneFrom(gpa, .{ .user_key = "z", .seq = 5, .op_type = .value }),
    });

    try writeAtomic(gpa, std.testing.io, tmp.dir, &data.levels, 99, false);
    var loaded = (try readFile(gpa, std.testing.io, tmp.dir)).?;
    defer loaded.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 1), loaded.levels[0].items.len);
    try std.testing.expectEqual(@as(u64, 42), loaded.levels[0].items[0].number);
    try std.testing.expectEqualStrings("a", loaded.levels[0].items[0].smallest.user_key);
}
