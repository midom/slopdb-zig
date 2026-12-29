const std = @import("std");
const Io = std.Io;
const compression = @import("../util/compression.zig");
const crc32 = @import("../util/crc32.zig");

pub const CompressionType = compression.CompressionType;
pub const CodecId = compression.CodecId;

pub const BlockCachePolicy = enum {
    lru,
    clock,
};

pub const BlockCacheMemory = enum {
    mmap,
    heap,
};

pub const default_page_size: usize = 4096;
pub const min_page_size: usize = 512;
pub const max_page_size: usize = 64 * 1024 * 1024;
pub const max_levels: usize = 7;

pub const options_file_name = "OPTIONS";
const options_magic = "SLOPPAGE";
const options_version: u32 = 1;

pub const Options = struct {
    replica: bool = false,
    mysql_quoting: bool = false,
    query_memory_bytes: i64 = 64 * 1024 * 1024,
    query_temp_dir: ?[]const u8 = null,
    max_cte_iterations: i64 = 100_000,
    max_cte_rows: i64 = 1_000_000,
    hash_memtable: bool = false,
    write_buffer_size: usize = 8 * 1024 * 1024,
    block_size: usize = default_page_size,
    page_size: usize = 0, // 0 = reuse stored setting or default 4096
    max_levels: usize = max_levels,
    bloom_bits_per_key: usize = 10,
    block_cache_size: usize = 128 * 1024 * 1024,
    block_cache_policy: BlockCachePolicy = .lru,
    block_cache_memory: BlockCacheMemory = .heap,
    direct_io: bool = false,
    verify_sstable_changes: bool = false,
    verify_indexes_on_open: bool = false,
    max_open_files: usize = 500,
    compaction_l0_trigger: usize = 4,
    base_level_size_mb: u64 = 10,
    max_seek_compaction: usize = 100,
    max_background_jobs: usize = 2,
    compression_type: CompressionType = .auto,
    l0_compression_type: CompressionType = .auto,
    disable_wal: bool = false,
    disable_wal_sync: bool = false,
    sync_on_close: bool = true,
    create_if_not_exist: bool = true,
    error_if_exists: bool = false,
    query_timeout_ns: u64 = 0,
    lock_timeout_ns: u64 = 30 * std.time.ns_per_s,
    deadlock_detection: bool = false,
    parallel_memtable_writes: bool = false,
    disable_autoincrement_persistence: bool = false,

    pub fn effectiveCompression(self: *const Options, level: usize) CodecId {
        if (level == 0 and self.l0_compression_type != .auto) {
            return self.l0_compression_type.toCodecId(0);
        }
        return self.compression_type.toCodecId(level);
    }

    pub fn levelTargetBytes(self: *const Options, level: usize) u64 {
        if (level == 0) return 0;
        var mult: u64 = 1;
        var i: usize = 1;
        while (i < level) : (i += 1) {
            mult *|= 10;
        }
        return self.base_level_size_mb *| (1024 * 1024) *| mult;
    }
};

pub fn validateExplicitPageSize(size: usize) !void {
    if (size < min_page_size or size > max_page_size) return error.InvalidPageSize;
    if ((size & (size - 1)) != 0) return error.InvalidPageSize;
}

pub fn encodeOptionsFile(page_size: u64) [24]u8 {
    var buf: [24]u8 = undefined;
    @memcpy(buf[0..8], options_magic);
    std.mem.writeInt(u32, buf[8..12], options_version, .little);
    std.mem.writeInt(u64, buf[12..20], page_size, .little);
    const sum = crc32.checksum(buf[0..20]);
    std.mem.writeInt(u32, buf[20..24], sum, .little);
    return buf;
}

pub fn decodeOptionsFile(data: []const u8) !u64 {
    if (data.len != 24) return error.CorruptOptionsFile;
    if (!std.mem.eql(u8, data[0..8], options_magic)) return error.CorruptOptionsFile;
    const ver = std.mem.readInt(u32, data[8..12], .little);
    if (ver != options_version) return error.CorruptOptionsFile;
    const stored_crc = std.mem.readInt(u32, data[20..24], .little);
    if (stored_crc != crc32.checksum(data[0..20])) return error.CorruptOptionsFile;
    const ps = std.mem.readInt(u64, data[12..20], .little);
    if (ps < 1 or ps > max_page_size) return error.CorruptOptionsFile;
    return ps;
}

pub fn writeOptionsAtomic(io: Io, dir: Io.Dir, page_size: u64, sync_fs: bool) !void {
    const encoded = encodeOptionsFile(page_size);
    const tmp_name = ".OPTIONS-tmp";
    {
        var f = try dir.createFile(io, tmp_name, .{ .truncate = true });
        defer f.close(io);
        try f.writeStreamingAll(io, &encoded);
        if (sync_fs) try f.sync(io);
    }
    try dir.rename(tmp_name, dir, options_file_name, io);
    if (sync_fs) {
        _ = std.c.fsync(dir.handle);
    }
}

pub fn readOptionsFile(io: Io, dir: Io.Dir) !?u64 {
    var f = dir.openFile(io, options_file_name, .{}) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer f.close(io);
    var buf: [32]u8 = undefined;
    const n = try f.readPositionalAll(io, &buf, 0);
    return try decodeOptionsFile(buf[0..n]);
}

test "OPTIONS file roundtrip and CRC validation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try writeOptionsAtomic(std.testing.io, tmp.dir, 8192, false);
    const got = try readOptionsFile(std.testing.io, tmp.dir);
    try std.testing.expectEqual(@as(?u64, 8192), got);

    var bad = encodeOptionsFile(4096);
    bad[14] ^= 0xff;
    try std.testing.expectError(error.CorruptOptionsFile, decodeOptionsFile(&bad));
}
