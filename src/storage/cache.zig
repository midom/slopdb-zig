const std = @import("std");
const Io = std.Io;
const options_mod = @import("options.zig");

const CacheKey = struct {
    file_num: u64,
    offset: u64,
};

const CacheEntry = struct {
    data: []u8,
    slot_idx: ?usize = null, // non-null when backed by mmap slab arena
    access_tick: u64,
    referenced: bool,
};

const MmapArena = struct {
    buf: []align(std.heap.page_size_min) u8,
    slot_size: usize,
    slot_count: usize,
    free_slots: std.ArrayList(usize),

    fn init(allocator: std.mem.Allocator, total_bytes: usize, slot_size: usize) !MmapArena {
        const ps = std.heap.pageSize();
        const actual_slot = std.mem.alignForward(usize, @max(slot_size, 4096), 64);
        const count = @max(total_bytes / actual_slot, 8);
        const alloc_len = std.mem.alignForward(usize, count * actual_slot, ps);
        const ptr = std.c.mmap(
            null,
            alloc_len,
            @bitCast(std.posix.PROT{ .READ = true, .WRITE = true }),
            .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
            -1,
            0,
        );
        if (ptr == std.c.MAP_FAILED) return error.OutOfMemory;
        const aligned: [*]align(std.heap.page_size_min) u8 = @ptrCast(@alignCast(ptr));
        var free_list: std.ArrayList(usize) = .empty;
        errdefer free_list.deinit(allocator);
        try free_list.ensureTotalCapacity(allocator, count);
        var i: usize = count;
        while (i > 0) {
            i -= 1;
            free_list.appendAssumeCapacity(i);
        }
        return .{
            .buf = aligned[0..alloc_len],
            .slot_size = actual_slot,
            .slot_count = count,
            .free_slots = free_list,
        };
    }

    fn deinit(self: *MmapArena, allocator: std.mem.Allocator) void {
        self.free_slots.deinit(allocator);
        _ = std.c.munmap(self.buf.ptr, self.buf.len);
    }

    fn allocSlot(self: *MmapArena, len: usize) ?struct { slice: []u8, idx: usize } {
        if (len > self.slot_size or self.free_slots.items.len == 0) return null;
        const idx = self.free_slots.pop().?;
        const off = idx * self.slot_size;
        return .{ .slice = self.buf[off .. off + len], .idx = idx };
    }

    fn freeSlot(self: *MmapArena, allocator: std.mem.Allocator, idx: usize) void {
        self.free_slots.append(allocator, idx) catch {};
    }
};

const num_shards: usize = 32;

const Shard = struct {
    mu: Io.Mutex,
    map: std.AutoHashMap(CacheKey, CacheEntry),
    arena: ?MmapArena = null,
    bytes_used: usize,
    capacity: usize,
    tick: u64,
};

/// Sharded decoded SSTable block cache supporting LRU/CLOCK eviction and Heap/Mmap memory arenas.
pub const BlockCache = struct {
    allocator: std.mem.Allocator,
    io: Io,
    policy: options_mod.BlockCachePolicy,
    memory_mode: options_mod.BlockCacheMemory,
    shards: [num_shards]Shard,
    hits: std.atomic.Value(u64),
    misses: std.atomic.Value(u64),
    total_bytes: std.atomic.Value(usize),

    pub fn create(allocator: std.mem.Allocator, io: Io, capacity_bytes: usize, policy: options_mod.BlockCachePolicy) !*BlockCache {
        return createWithMode(allocator, io, capacity_bytes, policy, .heap, 8192);
    }

    pub fn createWithMode(
        allocator: std.mem.Allocator,
        io: Io,
        capacity_bytes: usize,
        policy: options_mod.BlockCachePolicy,
        memory_mode: options_mod.BlockCacheMemory,
        slot_hint: usize,
    ) !*BlockCache {
        const bc = try allocator.create(BlockCache);
        errdefer allocator.destroy(bc);
        const per_shard = @max(capacity_bytes / num_shards, 4096);
        bc.* = .{
            .allocator = allocator,
            .io = io,
            .policy = policy,
            .memory_mode = memory_mode,
            .shards = undefined,
            .hits = std.atomic.Value(u64).init(0),
            .misses = std.atomic.Value(u64).init(0),
            .total_bytes = std.atomic.Value(usize).init(0),
        };
        for (&bc.shards) |*sh| {
            sh.* = .{
                .mu = Io.Mutex.init,
                .map = std.AutoHashMap(CacheKey, CacheEntry).init(allocator),
                .arena = if (memory_mode == .mmap)
                    MmapArena.init(allocator, per_shard, @max(slot_hint * 2, 8192)) catch null
                else
                    null,
                .bytes_used = 0,
                .capacity = per_shard,
                .tick = 0,
            };
        }
        return bc;
    }

    pub fn deinit(self: *BlockCache) void {
        for (&self.shards) |*sh| {
            var it = sh.map.valueIterator();
            while (it.next()) |e| {
                if (e.slot_idx == null) self.allocator.free(e.data);
            }
            sh.map.deinit();
            if (sh.arena) |*ar| ar.deinit(self.allocator);
        }
        self.allocator.destroy(self);
    }

    fn shardIdx(file_num: u64, offset: u64) usize {
        const h = (file_num *% 0x9e3779b97f4a7c15) ^ (offset >> 12);
        return @intCast(h % num_shards);
    }

    pub fn get(self: *BlockCache, out_allocator: std.mem.Allocator, file_num: u64, offset: u64) ?[]u8 {
        const sh = &self.shards[shardIdx(file_num, offset)];
        sh.mu.lockUncancelable(self.io);
        defer sh.mu.unlock(self.io);

        if (sh.map.getPtr(.{ .file_num = file_num, .offset = offset })) |entry| {
            sh.tick += 1;
            entry.access_tick = sh.tick;
            entry.referenced = true;
            _ = self.hits.fetchAdd(1, .monotonic);
            return out_allocator.dupe(u8, entry.data) catch null;
        }
        _ = self.misses.fetchAdd(1, .monotonic);
        return null;
    }

    pub fn put(self: *BlockCache, file_num: u64, offset: u64, data: []const u8) void {
        const sh = &self.shards[shardIdx(file_num, offset)];
        if (data.len > sh.capacity) return;

        sh.mu.lockUncancelable(self.io);
        defer sh.mu.unlock(self.io);

        const key = CacheKey{ .file_num = file_num, .offset = offset };
        if (sh.map.contains(key)) return;

        // Evict while over budget
        while (sh.bytes_used + data.len > sh.capacity and sh.map.count() > 0) {
            var victim_key: ?CacheKey = null;
            var min_tick: u64 = std.math.maxInt(u64);
            var it = sh.map.iterator();
            while (it.next()) |kv| {
                if (self.policy == .clock) {
                    if (!kv.value_ptr.referenced) {
                        victim_key = kv.key_ptr.*;
                        break;
                    }
                    kv.value_ptr.referenced = false;
                }
                if (kv.value_ptr.access_tick < min_tick) {
                    min_tick = kv.value_ptr.access_tick;
                    victim_key = kv.key_ptr.*;
                }
            }
            if (victim_key) |vk| {
                if (sh.map.fetchRemove(vk)) |removed| {
                    sh.bytes_used -= removed.value.data.len;
                    _ = self.total_bytes.fetchSub(removed.value.data.len, .monotonic);
                    if (removed.value.slot_idx) |sidx| {
                        if (sh.arena) |*ar| ar.freeSlot(self.allocator, sidx);
                    } else {
                        self.allocator.free(removed.value.data);
                    }
                }
            } else break;
        }

        var stored_slice: []u8 = undefined;
        var slot_idx: ?usize = null;
        if (sh.arena) |*ar| {
            if (ar.allocSlot(data.len)) |slot| {
                @memcpy(slot.slice, data);
                stored_slice = slot.slice;
                slot_idx = slot.idx;
            } else {
                stored_slice = self.allocator.dupe(u8, data) catch return;
            }
        } else {
            stored_slice = self.allocator.dupe(u8, data) catch return;
        }

        sh.tick += 1;
        sh.map.put(key, .{ .data = stored_slice, .slot_idx = slot_idx, .access_tick = sh.tick, .referenced = true }) catch {
            if (slot_idx) |sidx| {
                if (sh.arena) |*ar| ar.freeSlot(self.allocator, sidx);
            } else {
                self.allocator.free(stored_slice);
            }
            return;
        };
        sh.bytes_used += stored_slice.len;
        _ = self.total_bytes.fetchAdd(stored_slice.len, .monotonic);
    }

    pub fn evictFile(self: *BlockCache, file_num: u64) void {
        for (&self.shards) |*sh| {
            sh.mu.lockUncancelable(self.io);
            defer sh.mu.unlock(self.io);
            var to_remove: std.ArrayList(CacheKey) = .empty;
            defer to_remove.deinit(self.allocator);
            var it = sh.map.keyIterator();
            while (it.next()) |k| {
                if (k.file_num == file_num) {
                    to_remove.append(self.allocator, k.*) catch {};
                }
            }
            for (to_remove.items) |k| {
                if (sh.map.fetchRemove(k)) |removed| {
                    sh.bytes_used -= removed.value.data.len;
                    _ = self.total_bytes.fetchSub(removed.value.data.len, .monotonic);
                    if (removed.value.slot_idx) |sidx| {
                        if (sh.arena) |*ar| ar.freeSlot(self.allocator, sidx);
                    } else {
                        self.allocator.free(removed.value.data);
                    }
                }
            }
        }
    }
};

test "block cache put, get, eviction (heap and mmap arena)" {
    const gpa = std.testing.allocator;
    const bc = try BlockCache.create(gpa, std.testing.io, 16 * 1024, .lru);
    defer bc.deinit();

    bc.put(1, 0, "block-zero");
    const hit = bc.get(gpa, 1, 0).?;
    defer gpa.free(hit);
    try std.testing.expectEqualStrings("block-zero", hit);
    try std.testing.expectEqual(@as(u64, 1), bc.hits.load(.monotonic));

    const mbc = try BlockCache.createWithMode(gpa, std.testing.io, 256 * 1024, .clock, .mmap, 4096);
    defer mbc.deinit();
    mbc.put(2, 4096, "mmap-block-payload");
    const mhit = mbc.get(gpa, 2, 4096).?;
    defer gpa.free(mhit);
    try std.testing.expectEqualStrings("mmap-block-payload", mhit);
    mbc.evictFile(2);
    try std.testing.expect(mbc.get(gpa, 2, 4096) == null);
}
