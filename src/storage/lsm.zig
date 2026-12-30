const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;

const cpu_cache_line: usize = if (builtin.os.tag == .macos and builtin.cpu.arch == .aarch64) 128 else 64;

inline fn acquireBarrier() void {
    if (comptime builtin.cpu.arch == .aarch64) {
        asm volatile ("dmb ishld" ::: .{ .memory = true });
    } else {
        asm volatile ("" ::: .{ .memory = true });
    }
}

inline fn prefetchCacheLines(ptr: [*]const u8, len: usize) void {
    if (len == 0) return;
    const start = @intFromPtr(ptr);
    const end = start + len - 1;
    const line0 = start & ~(cpu_cache_line - 1);
    const line_last = end & ~(cpu_cache_line - 1);
    @prefetch(ptr, .{ .rw = .read, .locality = 1, .cache = .data });
    if (line_last > line0) {
        var addr = line0 + cpu_cache_line;
        var extra: usize = 0;
        while (addr <= line_last and extra < 3) : ({
            addr += cpu_cache_line;
            extra += 1;
        }) {
            @prefetch(@as([*]const u8, @ptrFromInt(addr)), .{ .rw = .read, .locality = 1, .cache = .data });
        }
    }
}
const filelock = @import("../util/filelock.zig");
const compression = @import("../util/compression.zig");
const options_mod = @import("options.zig");
const key_mod = @import("key.zig");
const wal_mod = @import("wal.zig");
const manifest_mod = @import("manifest.zig");
const sstable_mod = @import("sstable.zig");
const block_mod = @import("block.zig");
const bloom_mod = @import("bloom.zig");
const memtable_mod = @import("memtable.zig");
const cache_mod = @import("cache.zig");
const changelog = @import("changelog.zig");

pub const Options = options_mod.Options;
pub const FileMeta = manifest_mod.FileMeta;
pub const OpType = key_mod.OpType;

pub const Mutation = struct {
    op_type: OpType = .value,
    key: []const u8,
    value: []const u8 = "",
    no_wal: bool = false,
};

pub const PointValue = struct {
    found: bool = false,
    value: ?[]u8 = null,
};

pub const RangeEstimate = struct {
    disk_bytes: u64 = 0,
    memory_bytes: u64 = 0,
    rows: u64 = 0,
    value_bytes: u64 = 0,
    sampled_blocks: u64 = 0,
};

pub const IntegrityReport = struct {
    tables: usize = 0,
    entries: u64 = 0,
};

pub const LevelStats = struct {
    file_count: usize = 0,
    total_size: u64 = 0,
    target_bytes: u64 = 0,
    write_compression: compression.CodecId = .none,
};

pub const LSMStats = struct {
    dir: []const u8 = "",
    page_size: usize = options_mod.default_page_size,
    seq_num: u64 = 0,
    file_num: u64 = 0,
    wal_enabled: bool = true,
    wal_sync_disabled: bool = false,
    wal_file_number: u64 = 0,
    mem_size: usize = 0,
    mem_entries: usize = 0,
    imm_size: usize = 0,
    completed_flushes: u64 = 0,
    completed_compactions: u64 = 0,
    wal_records: u64 = 0,
    wal_syncs: u64 = 0,
    block_cache_bytes: usize = 0,
    block_cache_hits: u64 = 0,
    block_cache_misses: u64 = 0,
    snapshot_pins: usize = 0,
    levels: [options_mod.max_levels]LevelStats = @splat(.{}),
};

const EntryKV = struct {
    key: []u8,
    value: []u8,
};

/// MVCC Snapshot-isolated forward/reverse iterator over a pinned point-in-time state of LSMTree.
pub const Iterator = struct {
    allocator: std.mem.Allocator,
    entries: std.ArrayList(EntryKV),
    index: usize,
    valid: bool,
    lower: ?[]u8,
    upper: ?[]u8,

    pub fn deinit(self: *Iterator) void {
        for (self.entries.items) |e| {
            self.allocator.free(e.key);
            self.allocator.free(e.value);
        }
        self.entries.deinit(self.allocator);
        if (self.lower) |l| self.allocator.free(l);
        if (self.upper) |u| self.allocator.free(u);
    }

    pub fn isValid(self: *const Iterator) bool {
        return self.valid and self.index < self.entries.items.len;
    }

    pub fn key(self: *const Iterator) []const u8 {
        return self.entries.items[self.index].key;
    }

    pub fn value(self: *const Iterator) []const u8 {
        return self.entries.items[self.index].value;
    }

    pub fn seekToFirst(self: *Iterator) void {
        if (self.entries.items.len == 0) {
            self.valid = false;
            return;
        }
        self.index = 0;
        self.valid = true;
    }

    pub fn seekToLast(self: *Iterator) void {
        if (self.entries.items.len == 0) {
            self.valid = false;
            return;
        }
        self.index = self.entries.items.len - 1;
        self.valid = true;
    }

    pub fn seek(self: *Iterator, target: []const u8) void {
        var lo: usize = 0;
        var hi: usize = self.entries.items.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (std.mem.order(u8, self.entries.items[mid].key, target) == .lt) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if (lo < self.entries.items.len) {
            self.index = lo;
            self.valid = true;
        } else {
            self.valid = false;
        }
    }

    /// Positions at the largest key strictly less than `target`.
    pub fn seekBefore(self: *Iterator, target: []const u8) void {
        var lo: usize = 0;
        var hi: usize = self.entries.items.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (std.mem.order(u8, self.entries.items[mid].key, target) == .lt) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if (lo > 0) {
            self.index = lo - 1;
            self.valid = true;
        } else {
            self.valid = false;
        }
    }

    pub fn next(self: *Iterator) void {
        if (!self.valid) return;
        if (self.index + 1 < self.entries.items.len) {
            self.index += 1;
        } else {
            self.valid = false;
        }
    }

    pub fn prev(self: *Iterator) void {
        if (!self.valid) return;
        if (self.index > 0) {
            self.index -= 1;
        } else {
            self.valid = false;
        }
    }
};

/// True lazy k-way streaming merge iterator over MemTable + Immutable MemTable + SSTables.
/// Yields live MVCC keys in ascending (or reverse) order without pre-materializing entire SSTable ranges!
pub const StreamingIterator = struct {
    allocator: std.mem.Allocator,
    snap: u64,
    lower: ?[]u8,
    upper: ?[]u8,
    reverse: bool,

    // Memtable sources (already sorted by InternalKey)
    mem_entries: std.ArrayList(memtable_mod.MemEntry),
    mem_idx: usize,
    // Lazy SSTable block iterators (read one block at a time on demand!)
    sst_iters: std.ArrayList(sstable_mod.TableIterator),
    ranges: std.ArrayList(key_mod.RangeTombstone),

    cur_key: ?[]u8,
    cur_val: ?[]u8,
    exhausted: bool,

    pub fn deinit(self: *StreamingIterator) void {
        if (self.cur_key) |k| self.allocator.free(k);
        if (self.cur_val) |v| self.allocator.free(v);
        for (self.mem_entries.items) |e| {
            self.allocator.free(e.user_key);
            self.allocator.free(e.value);
        }
        self.mem_entries.deinit(self.allocator);
        for (self.sst_iters.items) |*sit| sit.deinit();
        self.sst_iters.deinit(self.allocator);
        for (self.ranges.items) |*r| r.deinit(self.allocator);
        self.ranges.deinit(self.allocator);
        if (self.lower) |l| self.allocator.free(l);
        if (self.upper) |u| self.allocator.free(u);
    }

    pub fn isValid(self: *const StreamingIterator) bool {
        return !self.exhausted and self.cur_key != null;
    }

    pub fn key(self: *const StreamingIterator) []const u8 {
        return self.cur_key.?;
    }

    pub fn value(self: *const StreamingIterator) []const u8 {
        return self.cur_val.?;
    }

    pub fn advance(self: *StreamingIterator) !void {
        if (self.cur_key) |k| {
            self.allocator.free(k);
            self.cur_key = null;
        }
        if (self.cur_val) |v| {
            self.allocator.free(v);
            self.cur_val = null;
        }
        if (self.exhausted) return;

        while (true) {
            // Find winning (smallest InternalKey in forward mode, largest user_key with highest seq in reverse mode)
            var best_src: ?isize = null; // -1 = mem_entries, >= 0 = sst_iters[i]
            var best_ik: key_mod.InternalKey = undefined;
            var best_val: []const u8 = "";

            // Candidate from mem_entries
            while (self.mem_idx < self.mem_entries.items.len) {
                const e = self.mem_entries.items[self.mem_idx];
                if (e.seq > self.snap or e.op_type == .range_delete) {
                    self.mem_idx += 1;
                    continue;
                }
                if (self.upper) |hi| if (std.mem.order(u8, e.user_key, hi) != .lt) {
                    self.mem_idx = self.mem_entries.items.len;
                    break;
                };
                best_src = -1;
                best_ik = e.internalKey();
                best_val = e.value;
                break;
            }

            // Candidates from lazy SSTable iterators
            for (self.sst_iters.items, 0..) |*sit, si| {
                while (sit.isValid()) {
                    const ik = try sit.internalKey();
                    if (self.upper) |hi| if (std.mem.order(u8, ik.user_key, hi) != .lt) {
                        sit.valid = false;
                        break;
                    };
                    if (ik.seq > self.snap or ik.op_type == .range_delete) {
                        try sit.next();
                        continue;
                    }
                    if (self.lower) |lo| if (std.mem.order(u8, ik.user_key, lo) == .lt) {
                        try sit.next();
                        continue;
                    };
                    if (best_src == null or key_mod.InternalKey.compare(ik, best_ik) == .lt) {
                        best_src = @intCast(si);
                        best_ik = ik;
                        best_val = sit.value();
                    }
                    break;
                }
            }

            const winner = best_src orelse {
                self.exhausted = true;
                return;
            };

            const win_uk = try self.allocator.dupe(u8, best_ik.user_key);
            const win_seq = best_ik.seq;
            const win_op = best_ik.op_type;
            const win_val = if (win_op == .value) try self.allocator.dupe(u8, best_val) else null;

            // Advance winner AND skip any older versions of the same user_key across all sources!
            if (winner == -1) {
                self.mem_idx += 1;
            } else {
                try self.sst_iters.items[@intCast(winner)].next();
            }
            while (self.mem_idx < self.mem_entries.items.len and std.mem.eql(u8, self.mem_entries.items[self.mem_idx].user_key, win_uk)) {
                self.mem_idx += 1;
            }
            for (self.sst_iters.items) |*sit| {
                while (sit.isValid()) {
                    const ik = try sit.internalKey();
                    if (std.mem.eql(u8, ik.user_key, win_uk)) {
                        try sit.next();
                    } else break;
                }
            }

            if (win_op == .delete) {
                self.allocator.free(win_uk);
                if (win_val) |v| self.allocator.free(v);
                continue;
            }

            var shadowed = false;
            for (self.ranges.items) |rd| {
                if (rd.covers(win_uk, win_seq, self.snap)) {
                    shadowed = true;
                    break;
                }
            }
            if (shadowed) {
                self.allocator.free(win_uk);
                if (win_val) |v| self.allocator.free(v);
                continue;
            }

            self.cur_key = win_uk;
            self.cur_val = win_val.?;
            return;
        }
    }
};

const ParallelInstallGroup = struct {
    mem: *memtable_mod.MemTable,
    remaining: std.atomic.Value(usize),
    err_flag: std.atomic.Value(bool),
};

const GroupCommitWaiter = struct {
    mutations: []const Mutation,
    sync_wal: bool,
    record_cdc: bool,
    require_absent_since: ?u64 = null,
    // 0 = waiting, 1 = done, 2 = leader, 3 = parallel_install
    state: std.atomic.Value(u8) = std.atomic.Value(u8).init(0),
    sleeping: bool = false, // guarded by gq_mu
    install_group: ?*ParallelInstallGroup = null,
    install_items: []const memtable_mod.MemTable.BatchItem = &.{},
    install_seed: u64 = 0,
    seq: u64 = 0,
    err: ?anyerror = null,
    cond: Io.Condition = Io.Condition.init,
};

pub const SnapshotHandle = struct {
    seq: u64,
    slot: ?usize = null,
    is_reader_slot: bool = false,
};

const fast_snap_slots: usize = 64;
pub const max_reader_slots: usize = 128;

/// Cache-line-isolated per-session reader slot eliminating cross-core atomic cache-line bouncing
/// for both MVCC snapshot pinning and LSMTree structural read synchronization.
pub const LsmReaderSlot = struct {
    claimed: std.atomic.Value(bool) align(64),
    active: std.atomic.Value(u8),
    pinned_seq: std.atomic.Value(u64),
};

const max_io_wave: usize = 128;

const IoWaveItem = struct {
    reader: *const sstable_mod.SSTableReader,
    blk_idx: usize,
};

const IoWave = struct {
    items: []const IoWaveItem,
    results: []?cache_mod.PinnedBlock,
    bcache: ?*cache_mod.BlockCache,
    seq: u64 = 0,
    next_idx: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    has_err: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    err_slot: ?anyerror = null,
    active_helpers: usize = 0, // guarded by pool.mu
    max_helpers: usize = 48, // guarded by pool.mu
    removed: bool = false, // guarded by pool.mu
    done_cond: Io.Condition = Io.Condition.init,
};

/// Lazy-initialized parallel block I/O pool for multi-key (`IN (...)`) cache misses.
/// Fans out deduplicated SSTable block reads across ~48 worker threads (plus the caller)
/// so even low-concurrency SQL queries saturate high-QD NVMe SSDs (~250k+ random IOPS
/// under F_NOCACHE/O_DIRECT) while imposing zero overhead on 100%-cached workloads.
const BlockIoPool = struct {
    const max_active_waves: usize = 64;

    allocator: std.mem.Allocator,
    io: Io,
    mu: Io.Mutex = Io.Mutex.init,
    cond: Io.Condition = Io.Condition.init,
    stop: bool = false,
    sleeping_workers: usize = 0,
    waves: [max_active_waves]?*IoWave = @splat(null),
    active_wave_count: usize = 0,
    next_wave_seq: u64 = 0,
    threads: []std.Thread,
    worker_args: []WorkerArg,

    const WorkerArg = struct {
        pool: *BlockIoPool,
        wid: usize,
    };

    fn create(allocator: std.mem.Allocator, io: Io, nworkers: usize) !*BlockIoPool {
        const pool = try allocator.create(BlockIoPool);
        errdefer allocator.destroy(pool);
        const threads = try allocator.alloc(std.Thread, nworkers);
        errdefer allocator.free(threads);
        const wargs = try allocator.alloc(WorkerArg, nworkers);
        errdefer allocator.free(wargs);

        pool.* = .{
            .allocator = allocator,
            .io = io,
            .threads = threads,
            .worker_args = wargs,
        };

        var spawned: usize = 0;
        errdefer {
            pool.mu.lockUncancelable(io);
            pool.stop = true;
            pool.cond.broadcast(io);
            pool.mu.unlock(io);
            for (threads[0..spawned]) |th| th.join();
        }
        for (0..nworkers) |i| {
            wargs[i] = .{ .pool = pool, .wid = i };
            threads[i] = try std.Thread.spawn(.{}, workerMain, .{&wargs[i]});
            spawned += 1;
        }
        return pool;
    }

    fn deinit(self: *BlockIoPool) void {
        {
            self.mu.lockUncancelable(self.io);
            self.stop = true;
            self.cond.broadcast(self.io);
            self.mu.unlock(self.io);
        }
        for (self.threads) |th| th.join();
        self.allocator.free(self.worker_args);
        self.allocator.free(self.threads);
        self.allocator.destroy(self);
    }

    inline fn processWaveItems(wave: *IoWave) void {
        while (true) {
            const idx = wave.next_idx.fetchAdd(1, .monotonic);
            if (idx >= wave.items.len) break;
            const it = wave.items[idx];
            if (it.reader.readDataBlockPinnedAfterMissWithSlot(
                it.reader.point_index_cold[it.blk_idx].handle(),
                wave.bcache,
                &it.reader.point_index[it.blk_idx].cached_slot,
            )) |pinned| {
                wave.results[idx] = pinned;
            } else |e| {
                if (!wave.has_err.swap(true, .acq_rel)) {
                    wave.err_slot = e;
                }
            }
        }
    }

    fn workerMain(arg: *const WorkerArg) void {
        const self = arg.pool;
        self.mu.lockUncancelable(self.io);
        while (!self.stop) {
            var found_wave: ?*IoWave = null;
            if (self.active_wave_count > 0) {
                var best_seq: u64 = std.math.maxInt(u64);
                for (self.waves) |w_opt| {
                    if (w_opt) |w| {
                        if (w.seq < best_seq and w.active_helpers < w.max_helpers and w.next_idx.load(.monotonic) < w.items.len) {
                            best_seq = w.seq;
                            found_wave = w;
                        }
                    }
                }
                if (found_wave) |w| {
                    w.active_helpers += 1;
                }
            }
            if (found_wave) |w| {
                self.mu.unlock(self.io);
                processWaveItems(w);
                self.mu.lockUncancelable(self.io);
                w.active_helpers -= 1;
                if (w.removed and w.active_helpers == 0) {
                    w.done_cond.signal(self.io);
                }
            } else {
                self.sleeping_workers += 1;
                self.cond.wait(self.io, &self.mu) catch break;
                self.sleeping_workers -= 1;
            }
        }
        self.mu.unlock(self.io);
    }

    fn readWave(
        self: *BlockIoPool,
        items: []const IoWaveItem,
        results: []?cache_mod.PinnedBlock,
        bcache: ?*cache_mod.BlockCache,
        max_helpers_in: usize,
    ) !void {
        const helper_cap = @min(items.len -| 1, max_helpers_in);
        if (helper_cap == 0) {
            for (items, 0..) |it, idx| {
                results[idx] = try it.reader.readDataBlockPinnedAfterMissWithSlot(
                    it.reader.point_index_cold[it.blk_idx].handle(),
                    bcache,
                    &it.reader.point_index[it.blk_idx].cached_slot,
                );
            }
            return;
        }
        var wave = IoWave{
            .items = items,
            .results = results,
            .bcache = bcache,
            .max_helpers = helper_cap,
        };

        var reg_slot: ?usize = null;
        {
            self.mu.lockUncancelable(self.io);
            for (0..max_active_waves) |s| {
                if (self.waves[s] == null) {
                    self.next_wave_seq +%= 1;
                    wave.seq = self.next_wave_seq;
                    self.waves[s] = &wave;
                    self.active_wave_count += 1;
                    reg_slot = s;
                    break;
                }
            }
            if (reg_slot != null and self.sleeping_workers > 0) {
                const want_wake = @min(helper_cap, self.sleeping_workers);
                for (0..want_wake) |_| self.cond.signal(self.io);
            }
            self.mu.unlock(self.io);
        }

        // Caller participates directly in lock-free block claims alongside pool workers
        processWaveItems(&wave);

        if (reg_slot) |s| {
            self.mu.lockUncancelable(self.io);
            self.waves[s] = null;
            self.active_wave_count -= 1;
            wave.removed = true;
            while (wave.active_helpers > 0) {
                wave.done_cond.wait(self.io, &self.mu) catch break;
            }
            self.mu.unlock(self.io);
        }

        if (wave.has_err.load(.acquire)) {
            return wave.err_slot.?;
        }
    }
};

const IntBlockTarget = struct {
    reader: *const sstable_mod.SSTableReader,
    blk_idx: usize,
    key_u64: u64,
    est_frac: u8,
};

const VarBlockTarget = struct {
    reader: *const sstable_mod.SSTableReader,
    blk_idx: usize,
    key_idx: usize,
    key_leading: u64,
};

pub const LSMTree = struct {
    allocator: std.mem.Allocator,
    io: Io,
    dir_path: []u8,
    dir: Io.Dir,
    lock_file: filelock.FileLock,
    opts: Options,
    effective_page_size: usize,

    mu: Io.RwLock, // Protects structural state (mem, imm, levels, readers, wal)
    writer_waiting: std.atomic.Value(u32), // Non-zero when structural writer is draining reader_slots
    reader_slots: [max_reader_slots]LsmReaderSlot,
    write_mu: Io.Mutex, // Serializes write batches, WAL appends, memtable writes, and CDC sequence updates
    flush_mu: Io.Mutex, // Serializes imm->L0 flushes (NEVER nested with write_mu or compaction_mu)
    compaction_mu: Io.Mutex, // Serializes level compactions (NEVER nested with write_mu or flush_mu)
    manifest_mu: Io.Mutex, // Serializes MANIFEST snapshots + out-of-lock atomic MANIFEST disk writes

    // Reusable scratch buffers protected by write_mu (zero per-batch heap churn)
    wal_entries_scratch: std.ArrayList(wal_mod.WalEntry),
    wal_enc_scratch: std.ArrayList(u8),
    mem_batch_scratch: std.ArrayList(memtable_mod.MemTable.BatchItem),

    // Group commit write queue (coalesces concurrent writers into one WAL write + one fsync)
    gq_mu: Io.Mutex,
    gq_waiters: std.ArrayList(*GroupCommitWaiter),
    gq_writer_active: bool,

    // Dedicated background flush worker (imm -> L0)
    bg_mu: Io.Mutex,
    bg_cond: Io.Condition,
    bg_stop: bool,
    bg_has_imm: bool,
    bg_thread: ?std.Thread,

    // Dedicated background compaction worker (L0 -> L1 -> ... -> L6, never stalls flushes!)
    compact_mu: Io.Mutex,
    compact_cond: Io.Condition,
    compact_stop: bool,
    compact_abort: std.atomic.Value(bool),
    compact_pending_level: ?usize,
    compact_thread: ?std.Thread,

    mem: *memtable_mod.MemTable,
    mem_min_seq: u64,
    imm: ?*memtable_mod.MemTable,
    imm_wal_num: ?u64,
    wal: ?wal_mod.WalWriter,
    levels: [options_mod.max_levels]std.ArrayList(FileMeta),
    readers: std.AutoHashMap(u64, *sstable_mod.SSTableReader),
    block_cache: *cache_mod.BlockCache,
    block_io_pool_mu: Io.Mutex,
    block_io_pool: std.atomic.Value(?*BlockIoPool),
    active_io_callers: std.atomic.Value(usize),
    io_cpu_count: usize,
    has_any_range_deletes: std.atomic.Value(bool),

    seq_num: std.atomic.Value(u64),
    file_num: std.atomic.Value(u64),
    closed: bool,

    // Lock-free fast snapshot pinning + dedicated overflow mutex (never touches LSMTree.mu!)
    snap_mu: Io.Mutex,
    snapshots: std.AutoHashMap(u64, usize),
    fast_snaps: [fast_snap_slots]std.atomic.Value(u64),
    snap_hint: std.atomic.Value(u32),

    // CDC state
    change_log_enabled: bool,
    change_seq: u64,

    // Metrics
    completed_flushes: std.atomic.Value(u64),
    completed_compactions: std.atomic.Value(u64),
    wal_records: std.atomic.Value(u64),
    wal_syncs: std.atomic.Value(u64),

    pub fn open(allocator: std.mem.Allocator, io: Io, dir_path: []const u8, opts_in: Options) !*LSMTree {
        const opts = opts_in;
        if (opts.page_size != 0) {
            try options_mod.validateExplicitPageSize(opts.page_size);
        }

        // Ensure directory exists or check ErrorIfExists
        var dir = Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true }) catch |err| switch (err) {
            error.FileNotFound => blk: {
                if (!opts.create_if_not_exist) return error.DatabaseNotFound;
                try Io.Dir.cwd().createDirPath(io, dir_path);
                break :blk try Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true });
            },
            else => return err,
        };
        errdefer dir.close(io);

        // Acquire exclusive LOCK
        const lock_path = try std.fmt.allocPrint(allocator, "{s}/LOCK", .{dir_path});
        defer allocator.free(lock_path);
        var fl = try filelock.FileLock.tryExclusive(lock_path);
        errdefer fl.release();

        // Check whether DB already exists
        const db_exists = try checkDbExists(io, dir);
        if (db_exists and opts.error_if_exists) return error.DatabaseAlreadyExists;

        // Read or write OPTIONS (page size)
        var effective_ps: usize = options_mod.default_page_size;
        if (try options_mod.readOptionsFile(io, dir)) |stored_ps| {
            if (opts.page_size != 0) {
                effective_ps = opts.page_size;
                if (effective_ps != stored_ps) {
                    try options_mod.writeOptionsAtomic(io, dir, effective_ps, !opts.disable_wal_sync);
                }
            } else {
                effective_ps = @intCast(stored_ps);
            }
        } else {
            effective_ps = if (opts.page_size != 0) opts.page_size else if (opts.block_size != 0) opts.block_size else options_mod.default_page_size;
            try options_mod.writeOptionsAtomic(io, dir, effective_ps, !opts.disable_wal_sync);
        }

        const bc = try cache_mod.BlockCache.createWithMode(
            allocator,
            io,
            opts.block_cache_size,
            opts.block_cache_policy,
            opts.block_cache_memory,
            effective_ps,
        );
        errdefer bc.deinit();

        const mem = try memtable_mod.MemTable.create(allocator, io, opts.hash_memtable);
        errdefer mem.deinit();

        const tree = try allocator.create(LSMTree);
        errdefer allocator.destroy(tree);

        tree.* = .{
            .allocator = allocator,
            .io = io,
            .dir_path = try allocator.dupe(u8, dir_path),
            .dir = dir,
            .lock_file = fl,
            .opts = opts,
            .effective_page_size = effective_ps,
            .mu = Io.RwLock.init,
            .writer_waiting = std.atomic.Value(u32).init(0),
            .reader_slots = @splat(.{
                .claimed = std.atomic.Value(bool).init(false),
                .active = std.atomic.Value(u8).init(0),
                .pinned_seq = std.atomic.Value(u64).init(std.math.maxInt(u64)),
            }),
            .write_mu = Io.Mutex.init,
            .flush_mu = Io.Mutex.init,
            .compaction_mu = Io.Mutex.init,
            .manifest_mu = Io.Mutex.init,
            .wal_entries_scratch = .empty,
            .wal_enc_scratch = .empty,
            .mem_batch_scratch = .empty,
            .gq_mu = Io.Mutex.init,
            .gq_waiters = .empty,
            .gq_writer_active = false,
            .bg_mu = Io.Mutex.init,
            .bg_cond = Io.Condition.init,
            .bg_stop = false,
            .bg_has_imm = false,
            .bg_thread = null,
            .compact_mu = Io.Mutex.init,
            .compact_cond = Io.Condition.init,
            .compact_stop = false,
            .compact_abort = std.atomic.Value(bool).init(false),
            .compact_pending_level = null,
            .compact_thread = null,
            .mem = mem,
            .mem_min_seq = 0,
            .imm = null,
            .imm_wal_num = null,
            .wal = null,
            .levels = @splat(.empty),
            .readers = std.AutoHashMap(u64, *sstable_mod.SSTableReader).init(allocator),
            .block_cache = bc,
            .block_io_pool_mu = Io.Mutex.init,
            .block_io_pool = std.atomic.Value(?*BlockIoPool).init(null),
            .active_io_callers = std.atomic.Value(usize).init(0),
            .io_cpu_count = std.Thread.getCpuCount() catch 8,
            .has_any_range_deletes = std.atomic.Value(bool).init(false),
            .seq_num = std.atomic.Value(u64).init(0),
            .file_num = std.atomic.Value(u64).init(1),
            .closed = false,
            .snap_mu = Io.Mutex.init,
            .snapshots = std.AutoHashMap(u64, usize).init(allocator),
            .fast_snaps = @splat(std.atomic.Value(u64).init(std.math.maxInt(u64))),
            .snap_hint = std.atomic.Value(u32).init(0),
            .change_log_enabled = false,
            .change_seq = 0,
            .completed_flushes = std.atomic.Value(u64).init(0),
            .completed_compactions = std.atomic.Value(u64).init(0),
            .wal_records = std.atomic.Value(u64).init(0),
            .wal_syncs = std.atomic.Value(u64).init(0),
        };
        errdefer tree.deinitResources();

        try tree.recoverState();

        // Detect CDC state
        if (try tree.get(allocator, changelog.key_change_log_header)) |hdr| {
            allocator.free(hdr);
            tree.change_log_enabled = true;
            if (try tree.get(allocator, changelog.key_change_sequence)) |sb| {
                defer allocator.free(sb);
                if (sb.len == 8) {
                    tree.change_seq = std.mem.readInt(u64, sb[0..8], .big);
                }
            }
        }

        if (opts.max_background_jobs > 0) {
            tree.bg_thread = std.Thread.spawn(.{}, backgroundFlushWorker, .{tree}) catch null;
            tree.compact_thread = std.Thread.spawn(.{}, backgroundCompactWorker, .{tree}) catch null;
        }

        return tree;
    }

    fn backgroundFlushWorker(self: *LSMTree) void {
        while (true) {
            {
                self.bg_mu.lockUncancelable(self.io);
                defer self.bg_mu.unlock(self.io);
                while (!self.bg_stop and !self.bg_has_imm) {
                    self.bg_cond.wait(self.io, &self.bg_mu) catch break;
                }
                if (self.bg_stop and !self.bg_has_imm) return;
            }
            var trigger_l0 = false;
            {
                self.flush_mu.lockUncancelable(self.io);
                trigger_l0 = self.flushImmutableFlushLocked() catch false;
                self.flush_mu.unlock(self.io);
            }
            if (trigger_l0) {
                self.scheduleCompaction(0);
            }
        }
    }

    fn backgroundCompactWorker(self: *LSMTree) void {
        while (true) {
            var lv_opt: ?usize = null;
            {
                self.compact_mu.lockUncancelable(self.io);
                defer self.compact_mu.unlock(self.io);
                while (!self.compact_stop and self.compact_pending_level == null) {
                    self.compact_cond.wait(self.io, &self.compact_mu) catch break;
                }
                if (self.compact_stop) return;
                lv_opt = self.compact_pending_level;
                self.compact_pending_level = null;
            }
            if (lv_opt) |lv| {
                self.compaction_mu.lockUncancelable(self.io);
                self.compactLevelCompactionLocked(lv) catch {};
                self.compaction_mu.unlock(self.io);
            }
        }
    }

    fn scheduleCompaction(self: *LSMTree, level: usize) void {
        if (self.compact_thread != null) {
            self.compact_mu.lockUncancelable(self.io);
            if (self.compact_pending_level == null or level < self.compact_pending_level.?) {
                self.compact_pending_level = level;
                self.compact_cond.signal(self.io);
            }
            self.compact_mu.unlock(self.io);
        } else {
            self.compaction_mu.lockUncancelable(self.io);
            self.compactLevelCompactionLocked(level) catch {};
            self.compaction_mu.unlock(self.io);
        }
    }

    fn getOrInitBlockIoPool(self: *LSMTree) ?*BlockIoPool {
        if (self.block_io_pool.load(.acquire)) |p| return p;
        self.block_io_pool_mu.lockUncancelable(self.io);
        defer self.block_io_pool_mu.unlock(self.io);
        if (self.block_io_pool.load(.monotonic)) |p| return p;
        const cpus = std.Thread.getCpuCount() catch 8;
        const nworkers = @min(@as(usize, 48), @max(@as(usize, 8), cpus * 3));
        const p = BlockIoPool.create(self.allocator, self.io, nworkers) catch return null;
        self.block_io_pool.store(p, .release);
        return p;
    }

    fn readMissWave(self: *LSMTree, items: []const IoWaveItem, results: []?cache_mod.PinnedBlock) !void {
        if (items.len == 0) return;
        if (items.len == 1) {
            const it = items[0];
            results[0] = try it.reader.readDataBlockPinnedAfterMissWithSlot(
                it.reader.point_index_cold[it.blk_idx].handle(),
                self.block_cache,
                &it.reader.point_index[it.blk_idx].cached_slot,
            );
            return;
        }

        const active = self.active_io_callers.fetchAdd(1, .monotonic) + 1;
        defer _ = self.active_io_callers.fetchSub(1, .monotonic);

        const max_helpers: usize = if (self.opts.direct_io)
            @as(usize, 48) -| active
        else if (active <= 4)
            @min(@as(usize, 16), self.io_cpu_count) -| active
        else
            0;

        if (max_helpers > 0) {
            if (self.getOrInitBlockIoPool()) |pool| {
                try pool.readWave(items, results, self.block_cache, max_helpers);
                return;
            }
        }
        for (items, 0..) |it, idx| {
            results[idx] = try it.reader.readDataBlockPinnedAfterMissWithSlot(
                it.reader.point_index_cold[it.blk_idx].handle(),
                self.block_cache,
                &it.reader.point_index[it.blk_idx].cached_slot,
            );
        }
    }

    fn flushDeferredIntMisses(
        self: *LSMTree,
        allocator: std.mem.Allocator,
        prefix12: *const [12]u8,
        misses: []IntBlockTarget,
        snap: u64,
        reader_slot: ?usize,
        ctx: anytype,
        comptime onFound: fn (@TypeOf(ctx), []const u8) anyerror!void,
    ) !void {
        if (misses.len == 0) return;

        // Sort & deduplicate identical (reader, blk_idx) blocks so each missing block is read once!
        if (misses.len > 1) {
            const Cmp = struct {
                fn less(_: void, a: IntBlockTarget, b: IntBlockTarget) bool {
                    const pa = @intFromPtr(a.reader);
                    const pb = @intFromPtr(b.reader);
                    if (pa != pb) return pa < pb;
                    return a.blk_idx < b.blk_idx;
                }
            };
            std.sort.insertion(IntBlockTarget, misses, {}, Cmp.less);
        }

        var unique_items: [max_io_wave]IoWaveItem = undefined;
        var group_end: [max_io_wave]u16 = undefined;
        var ucount: usize = 0;
        {
            var i: usize = 0;
            while (i < misses.len) {
                const r = misses[i].reader;
                const bi = misses[i].blk_idx;
                var j = i + 1;
                while (j < misses.len and misses[j].reader == r and misses[j].blk_idx == bi) : (j += 1) {}
                unique_items[ucount] = .{ .reader = r, .blk_idx = bi };
                group_end[ucount] = @intCast(j);
                ucount += 1;
                i = j;
            }
        }

        var results: [max_io_wave]?cache_mod.PinnedBlock = undefined;
        @memset(results[0..ucount], null);
        defer for (results[0..ucount]) |*r| {
            if (r.*) |*p| p.release();
        };

        try self.readMissWave(unique_items[0..ucount], results[0..ucount]);

        var uk_buf: [20]u8 = undefined;
        @memcpy(uk_buf[0..12], prefix12);
        var g_start: usize = 0;
        for (0..ucount) |u| {
            const g_end: usize = group_end[u];
            const pinned = results[u].?;
            var cont_mask: [max_io_wave]u16 = undefined;
            var cont_count: usize = 0;
            var fb_mask: [max_io_wave]u16 = undefined;
            var fb_count: usize = 0;

            for (g_start..g_end) |mi| {
                const t = misses[mi];
                std.mem.writeInt(u64, uk_buf[12..20], t.key_u64, .big);
                if (@import("block.zig").findPointInternalKeyWithHint(pinned.data, &uk_buf, snap, t.est_frac)) |fp| {
                    switch (fp) {
                        .found => |f| {
                            if (!f.deleted) try onFound(ctx, f.value);
                        },
                        .passed => {},
                        .not_found => {
                            cont_mask[cont_count] = @intCast(mi);
                            cont_count += 1;
                        },
                    }
                } else |err| {
                    if (err != error.KeyTooLongForFastPath) return err;
                    fb_mask[fb_count] = @intCast(mi);
                    fb_count += 1;
                }
            }
            // Release pin immediately before any fallback / next-block reads!
            results[u].?.release();
            results[u] = null;

            for (fb_mask[0..fb_count]) |mi| {
                const t = misses[mi];
                std.mem.writeInt(u64, uk_buf[12..20], t.key_u64, .big);
                const fb = try t.reader.get(allocator, &uk_buf, snap, self.block_cache);
                defer if (fb.value) |v| allocator.free(v);
                if (fb.found and !fb.deleted) if (fb.value) |v| try onFound(ctx, v);
            }
            for (cont_mask[0..cont_count]) |mi| {
                const t = misses[mi];
                std.mem.writeInt(u64, uk_buf[12..20], t.key_u64, .big);
                if (t.blk_idx + 1 < t.reader.point_index.len and std.mem.order(u8, t.reader.pointIndexKey(t.blk_idx), &uk_buf) != .gt) {
                    try t.reader.visitBlockAt(allocator, t.blk_idx + 1, &uk_buf, snap, self.block_cache, reader_slot, ctx, onFound);
                }
            }
            g_start = g_end;
        }
    }

    fn flushDeferredVarMisses(
        self: *LSMTree,
        allocator: std.mem.Allocator,
        sorted_keys: []const []const u8,
        all_misses: []VarBlockTarget,
        snap: u64,
        reader_slot: ?usize,
        ctx: anytype,
        comptime onFound: fn (@TypeOf(ctx), []const u8) anyerror!void,
    ) !void {
        if (all_misses.len == 0) return;
        var w_off: usize = 0;
        while (w_off < all_misses.len) {
            const w_len = @min(max_io_wave, all_misses.len - w_off);
            const misses = all_misses[w_off .. w_off + w_len];
            w_off += w_len;

        if (misses.len > 1) {
            const Cmp = struct {
                fn less(_: void, a: VarBlockTarget, b: VarBlockTarget) bool {
                    const pa = @intFromPtr(a.reader);
                    const pb = @intFromPtr(b.reader);
                    if (pa != pb) return pa < pb;
                    return a.blk_idx < b.blk_idx;
                }
            };
            std.sort.insertion(VarBlockTarget, misses, {}, Cmp.less);
        }

        var unique_items: [max_io_wave]IoWaveItem = undefined;
        var group_end: [max_io_wave]u16 = undefined;
        var ucount: usize = 0;
        {
            var i: usize = 0;
            while (i < misses.len) {
                const r = misses[i].reader;
                const bi = misses[i].blk_idx;
                var j = i + 1;
                while (j < misses.len and misses[j].reader == r and misses[j].blk_idx == bi) : (j += 1) {}
                unique_items[ucount] = .{ .reader = r, .blk_idx = bi };
                group_end[ucount] = @intCast(j);
                ucount += 1;
                i = j;
            }
        }

        var results: [max_io_wave]?cache_mod.PinnedBlock = undefined;
        @memset(results[0..ucount], null);
        defer for (results[0..ucount]) |*r| {
            if (r.*) |*p| p.release();
        };

        try self.readMissWave(unique_items[0..ucount], results[0..ucount]);

        var g_start: usize = 0;
        for (0..ucount) |u| {
            const g_end: usize = group_end[u];
            const pinned = results[u].?;
            var cont_mask: [max_io_wave]u16 = undefined;
            var cont_count: usize = 0;
            var fb_mask: [max_io_wave]u16 = undefined;
            var fb_count: usize = 0;

            for (g_start..g_end) |mi| {
                const t = misses[mi];
                const uk = sorted_keys[t.key_idx];
                const ef = t.reader.estimateBlockFracWithLeading(t.blk_idx, t.key_leading);
                if (@import("block.zig").findPointInternalKeyWithHint(pinned.data, uk, snap, ef)) |fp| {
                    switch (fp) {
                        .found => |f| {
                            if (!f.deleted) try onFound(ctx, f.value);
                        },
                        .passed => {},
                        .not_found => {
                            cont_mask[cont_count] = @intCast(mi);
                            cont_count += 1;
                        },
                    }
                } else |err| {
                    if (err != error.KeyTooLongForFastPath) return err;
                    fb_mask[fb_count] = @intCast(mi);
                    fb_count += 1;
                }
            }
            results[u].?.release();
            results[u] = null;

            for (fb_mask[0..fb_count]) |mi| {
                const t = misses[mi];
                const uk = sorted_keys[t.key_idx];
                const fb = try t.reader.get(allocator, uk, snap, self.block_cache);
                defer if (fb.value) |v| allocator.free(v);
                if (fb.found and !fb.deleted) if (fb.value) |v| try onFound(ctx, v);
            }
            for (cont_mask[0..cont_count]) |mi| {
                const t = misses[mi];
                const uk = sorted_keys[t.key_idx];
                if (t.blk_idx + 1 < t.reader.point_index.len and std.mem.order(u8, t.reader.pointIndexKey(t.blk_idx), uk) != .gt) {
                    try t.reader.visitBlockAt(allocator, t.blk_idx + 1, uk, snap, self.block_cache, reader_slot, ctx, onFound);
                }
            }
            g_start = g_end;
        }
        }
    }

    fn deinitResources(self: *LSMTree) void {
        if (self.block_io_pool.swap(null, .acq_rel)) |p| p.deinit();
        if (self.wal) |*w| {
            w.close();
            self.wal = null;
        }
        // Destroy BlockCache before readers so no CachedBlock outlives SSTableReader.point_index.
        self.block_cache.deinit();
        var rit = self.readers.valueIterator();
        while (rit.next()) |r| r.*.deinit();
        self.readers.deinit();
        for (&self.levels) |*lvl| {
            for (lvl.items) |*fm| fm.deinit(self.allocator);
            lvl.deinit(self.allocator);
        }
        self.snapshots.deinit();
        self.gq_waiters.deinit(self.allocator);
        self.wal_entries_scratch.deinit(self.allocator);
        self.wal_enc_scratch.deinit(self.allocator);
        self.mem_batch_scratch.deinit(self.allocator);
        if (self.imm) |im| im.deinit();
        self.mem.deinit();
        self.allocator.free(self.dir_path);
        self.dir.close(self.io);
        self.lock_file.release();
    }

    pub fn close(self: *LSMTree) !void {
        // Stop background flush & compaction workers cleanly
        {
            self.bg_mu.lockUncancelable(self.io);
            self.bg_stop = true;
            self.bg_cond.broadcast(self.io);
            self.bg_mu.unlock(self.io);
        }
        if (self.bg_thread) |th| {
            th.join();
            self.bg_thread = null;
        }
        self.compact_abort.store(true, .release);
        {
            self.compact_mu.lockUncancelable(self.io);
            self.compact_stop = true;
            self.compact_cond.broadcast(self.io);
            self.compact_mu.unlock(self.io);
        }
        if (self.compact_thread) |th| {
            th.join();
            self.compact_thread = null;
        }
        {
            self.flush_mu.lockUncancelable(self.io);
            defer self.flush_mu.unlock(self.io);
            if (self.imm != null) {
                _ = try self.flushImmutableFlushLocked();
            }
        }
        var need_final_flush = false;
        {
            self.write_mu.lockUncancelable(self.io);
            defer self.write_mu.unlock(self.io);
            if (self.closed) return;

            if (self.mem.count() > 0 and (self.opts.sync_on_close or self.opts.disable_wal)) {
                try self.freezeMemtableLocked();
                need_final_flush = true;
            } else if (self.wal) |*w| {
                if (!self.opts.disable_wal_sync) {
                    try w.sync();
                } else {
                    try w.flush();
                }
            }
            self.closed = true;
        }
        if (need_final_flush) {
            self.flush_mu.lockUncancelable(self.io);
            defer self.flush_mu.unlock(self.io);
            _ = try self.flushImmutableFlushLocked();
        }
        const alloc = self.allocator;
        self.deinitResources();
        alloc.destroy(self);
    }

    fn checkDbExists(io: Io, dir: Io.Dir) !bool {
        var it = dir.iterate();
        while (try it.next(io)) |ent| {
            if (std.mem.eql(u8, ent.name, manifest_mod.manifest_file_name) or
                std.mem.eql(u8, ent.name, options_mod.options_file_name) or
                std.mem.endsWith(u8, ent.name, ".sst") or
                std.mem.startsWith(u8, ent.name, "WAL-"))
            {
                return true;
            }
        }
        return false;
    }

    fn recoverState(self: *LSMTree) !void {
        // Scan directory for existing *.sst and WAL-*.log numbers
        var sst_nums: std.ArrayList(u64) = .empty;
        defer sst_nums.deinit(self.allocator);
        var wal_nums: std.ArrayList(u64) = .empty;
        defer wal_nums.deinit(self.allocator);

        var max_file_num: u64 = 0;
        var it = self.dir.iterate();
        while (try it.next(self.io)) |ent| {
            if (std.mem.endsWith(u8, ent.name, ".sst")) {
                const stem = ent.name[0 .. ent.name.len - 4];
                if (std.fmt.parseInt(u64, stem, 10)) |num| {
                    try sst_nums.append(self.allocator, num);
                    if (num > max_file_num) max_file_num = num;
                } else |_| {}
            } else if (std.mem.startsWith(u8, ent.name, "WAL-") and std.mem.endsWith(u8, ent.name, ".log")) {
                const stem = ent.name[4 .. ent.name.len - 4];
                if (std.fmt.parseInt(u64, stem, 10)) |num| {
                    try wal_nums.append(self.allocator, num);
                    if (num > max_file_num) max_file_num = num;
                } else |_| {}
            }
        }

        // Load MANIFEST or recover SSTables from directory
        if (try manifest_mod.readFile(self.allocator, self.io, self.dir)) |man_val| {
            var man = man_val;
            defer man.deinit(self.allocator);
            for (0..options_mod.max_levels) |lv| {
                for (man.levels[lv].items) |fm| {
                    if (fm.number > max_file_num) max_file_num = fm.number;
                    const reader = try sstable_mod.SSTableReader.openWithOptions(self.allocator, self.io, self.dir, fm.number, self.opts.direct_io);
                    errdefer reader.deinit();
                    if (reader.file_size != fm.file_size) return error.CorruptManifest;
                    if (lv < 4 and reader.file_size <= 32 * 1024 * 1024) {
                        reader.initFastBloom() catch {};
                    }
                    if (reader.meta.max_seq > self.seq_num.load(.monotonic)) self.seq_num.store(reader.meta.max_seq, .release);
                    try self.readers.put(fm.number, reader);

                    var fm_copy = try fm.clone(self.allocator);
                    fm_copy.max_seq = reader.meta.max_seq;
                    fm_copy.has_range_deletes = reader.meta.range_deletes.items.len > 0;
                    if (fm_copy.has_range_deletes) self.has_any_range_deletes.store(true, .release);
                    fm_copy.reader_ptr = reader;
                    try self.levels[lv].append(self.allocator, fm_copy);
                }
            }
        } else if (sst_nums.items.len > 0) {
            // Recover all *.sst into L0
            std.mem.sort(u64, sst_nums.items, {}, std.sort.asc(u64));
            for (sst_nums.items) |num| {
                const reader = try sstable_mod.SSTableReader.openWithOptions(self.allocator, self.io, self.dir, num, self.opts.direct_io);
                errdefer reader.deinit();
                if (reader.meta.max_seq > self.seq_num.load(.monotonic)) self.seq_num.store(reader.meta.max_seq, .release);
                try self.readers.put(num, reader);
                const has_rd = reader.meta.range_deletes.items.len > 0;
                if (has_rd) self.has_any_range_deletes.store(true, .release);
                try self.levels[0].append(self.allocator, .{
                    .number = num,
                    .file_size = reader.file_size,
                    .smallest = try key_mod.OwnedInternalKey.cloneFrom(self.allocator, reader.meta.first_key.asView()),
                    .largest = try key_mod.OwnedInternalKey.cloneFrom(self.allocator, reader.meta.last_key.asView()),
                    .max_seq = reader.meta.max_seq,
                    .has_range_deletes = has_rd,
                    .reader_ptr = reader,
                });
            }
        }

        if (max_file_num == std.math.maxInt(u64)) return error.FileNumbersExhausted;
        self.file_num.store(max_file_num + 1, .release);

        // Replay WAL files in ascending numeric order
        std.mem.sort(u64, wal_nums.items, {}, std.sort.asc(u64));
        var replayed_any = false;
        for (wal_nums.items, 0..) |wnum, idx| {
            const is_newest = (idx + 1 == wal_nums.items.len);
            var name_buf: [64]u8 = undefined;
            const name = try std.fmt.bufPrint(&name_buf, "WAL-{d}.log", .{wnum});
            var f = try self.dir.openFile(self.io, name, .{});
            defer f.close(self.io);
            const flen: usize = @intCast(try f.length(self.io));
            const data = try self.allocator.alloc(u8, flen);
            defer self.allocator.free(data);
            _ = try f.readPositionalAll(self.io, data, 0);

            var recs = try wal_mod.readWalRecords(self.allocator, data, is_newest);
            defer {
                for (recs.items) |r| self.allocator.free(r);
                recs.deinit(self.allocator);
            }
            for (recs.items) |payload| {
                const entries = try wal_mod.decodeRecordPayload(self.allocator, payload);
                defer self.allocator.free(entries);
                for (entries) |e| {
                    try self.mem.put(.{ .user_key = e.key, .seq = e.seq, .op_type = e.op_type }, e.value);
                    if (e.seq > self.seq_num.load(.monotonic)) self.seq_num.store(e.seq, .release);
                    replayed_any = true;
                }
            }
        }

        // Durability before unlinking old WALs
        if (replayed_any and self.mem.count() > 0) {
            if (self.opts.disable_wal or self.opts.disable_wal_sync) {
                try self.flush();
            } else {
                const new_wal_num = try self.allocFileNum();
                var new_wal = try wal_mod.WalWriter.create(self.io, self.dir, new_wal_num, self.opts.disable_wal_sync);
                const entries = try self.mem.snapshotSortedEntries(self.allocator);
                defer memtable_mod.freeEntries(self.allocator, entries);
                var wal_entries = try self.allocator.alloc(wal_mod.WalEntry, entries.len);
                defer self.allocator.free(wal_entries);
                for (entries, 0..) |e, i| {
                    wal_entries[i] = .{ .op_type = e.op_type, .key = e.user_key, .value = e.value, .seq = e.seq };
                }
                const batch_enc = try wal_mod.encodeBatchRecord(self.allocator, wal_entries);
                defer self.allocator.free(batch_enc);
                try new_wal.addRecord(batch_enc);
                try new_wal.sync();
                self.wal = new_wal;
            }
        } else if (!self.opts.disable_wal) {
            const new_wal_num = try self.allocFileNum();
            self.wal = try wal_mod.WalWriter.create(self.io, self.dir, new_wal_num, self.opts.disable_wal_sync);
        }

        // Unlink pre-existing WAL files now that state is durable
        for (wal_nums.items) |wnum| {
            var name_buf: [64]u8 = undefined;
            const name = try std.fmt.bufPrint(&name_buf, "WAL-{d}.log", .{wnum});
            self.dir.deleteFile(self.io, name) catch {};
        }
    }

    pub fn allocFileNumPublic(self: *LSMTree) !u64 {
        return self.allocFileNum();
    }

    /// Registers a set of already-written disjoint SSTable files directly into `dst_level`
    /// and updates MANIFEST + sequence number (fast parallel offline bulk load).
    pub fn ingestDisjointSstables(self: *LSMTree, dst_level: usize, infos: []const sstable_mod.WrittenTableInfo, seq: u64) !void {
        self.compaction_mu.lockUncancelable(self.io);
        defer self.compaction_mu.unlock(self.io);

        var new_readers = try self.allocator.alloc(*sstable_mod.SSTableReader, infos.len);
        defer self.allocator.free(new_readers);
        var opened: usize = 0;
        errdefer for (new_readers[0..opened]) |r| r.deinit();
        for (infos, 0..) |info, i| {
            new_readers[i] = try sstable_mod.SSTableReader.openWithOptions(self.allocator, self.io, self.dir, info.file_num, self.opts.direct_io);
            opened += 1;
        }

        self.manifest_mu.lockUncancelable(self.io);
        defer self.manifest_mu.unlock(self.io);

        var manifest_bytes: []u8 = &.{};
        defer if (manifest_bytes.len > 0) self.allocator.free(manifest_bytes);
        const manifest_tmp = try self.allocFileNum();
        {
            self.lockStructuralExclusive();
            defer self.unlockStructuralExclusive();
            for (infos, 0..) |info, i| {
                if (info.has_range_deletes) self.has_any_range_deletes.store(true, .release);
                try self.readers.put(info.file_num, new_readers[i]);
                try self.levels[dst_level].append(self.allocator, .{
                    .number = info.file_num,
                    .file_size = info.file_size,
                    .smallest = try key_mod.OwnedInternalKey.cloneFrom(self.allocator, info.smallest.asView()),
                    .largest = try key_mod.OwnedInternalKey.cloneFrom(self.allocator, info.largest.asView()),
                    .max_seq = info.max_seq,
                    .has_range_deletes = info.has_range_deletes,
                    .reader_ptr = new_readers[i],
                });
            }
            sortLevelBySmallest(self.levels[dst_level].items);
            if (seq > self.seq_num.load(.acquire)) {
                self.seq_num.store(seq, .release);
            }
            manifest_bytes = try manifest_mod.encode(self.allocator, &self.levels);
        }
        try manifest_mod.writeEncodedAtomic(self.io, self.dir, manifest_bytes, manifest_tmp, !self.opts.disable_wal_sync);
    }

    fn allocFileNum(self: *LSMTree) !u64 {
        const n = self.file_num.fetchAdd(1, .acq_rel);
        if (n == std.math.maxInt(u64)) return error.FileNumbersExhausted;
        return n;
    }

    pub fn currentSequence(self: *LSMTree) u64 {
        return self.seq_num.load(.acquire);
    }

    /// Lock-free MVCC snapshot acquisition for high-concurrency read queries (zero LSMTree.mu locks!).
    pub fn acquireFastSnapshot(self: *LSMTree) !SnapshotHandle {
        const start = self.snap_hint.fetchAdd(1, .monotonic) & (fast_snap_slots - 1);
        var probe: usize = 0;
        while (probe < 8) : (probe += 1) {
            const idx = (start + probe) & (fast_snap_slots - 1);
            const cur = self.seq_num.load(.acquire);
            if (self.fast_snaps[idx].cmpxchgWeak(std.math.maxInt(u64), cur, .acq_rel, .monotonic) == null) {
                const cur2 = self.seq_num.load(.acquire);
                if (cur2 != cur) self.fast_snaps[idx].store(cur2, .release);
                return .{ .seq = cur2, .slot = idx };
            }
        }
        const s = try self.snapshot();
        return .{ .seq = s, .slot = null };
    }

    pub fn claimReaderSlot(self: *LSMTree) ?usize {
        for (&self.reader_slots, 0..) |*s, idx| {
            if (!s.claimed.load(.monotonic)) {
                if (s.claimed.cmpxchgStrong(false, true, .acq_rel, .monotonic) == null) {
                    s.active.store(0, .release);
                    s.pinned_seq.store(std.math.maxInt(u64), .release);
                    return idx;
                }
            }
        }
        return null;
    }

    pub fn releaseReaderSlot(self: *LSMTree, slot: usize) void {
        if (slot >= max_reader_slots) return;
        self.reader_slots[slot].pinned_seq.store(std.math.maxInt(u64), .release);
        self.reader_slots[slot].active.store(0, .release);
        self.reader_slots[slot].claimed.store(false, .release);
    }

    fn lockStructuralExclusive(self: *LSMTree) void {
        self.mu.lockUncancelable(self.io);
        _ = self.writer_waiting.fetchAdd(1, .seq_cst);
        // Drain any in-flight per-slot readers (microsecond point reads)
        for (&self.reader_slots) |*s| {
            while (s.active.load(.acquire) != 0) {
                std.atomic.spinLoopHint();
            }
        }
    }

    fn unlockStructuralExclusive(self: *LSMTree) void {
        _ = self.writer_waiting.fetchSub(1, .seq_cst);
        self.mu.unlock(self.io);
    }

    /// Zero-contention snapshot acquisition using the session's private cache-line-aligned reader slot.
    pub fn acquireSlotSnapshot(self: *LSMTree, slot_opt: ?usize) !SnapshotHandle {
        if (slot_opt) |idx| {
            const s = &self.reader_slots[idx];
            const cur = self.seq_num.load(.acquire);
            s.pinned_seq.store(cur, .release);
            return .{ .seq = cur, .slot = idx, .is_reader_slot = true };
        }
        return self.acquireFastSnapshot();
    }

    pub fn releaseFastSnapshot(self: *LSMTree, h: SnapshotHandle) void {
        if (h.slot) |idx| {
            if (h.is_reader_slot) {
                self.reader_slots[idx].pinned_seq.store(std.math.maxInt(u64), .release);
            } else {
                self.fast_snaps[idx].store(std.math.maxInt(u64), .release);
            }
        } else {
            self.releaseSnapshot(h.seq);
        }
    }

    pub fn snapshot(self: *LSMTree) !u64 {
        self.snap_mu.lockUncancelable(self.io);
        defer self.snap_mu.unlock(self.io);
        const s = self.seq_num.load(.acquire);
        const gop = try self.snapshots.getOrPut(s);
        if (!gop.found_existing) {
            gop.value_ptr.* = 1;
        } else {
            gop.value_ptr.* += 1;
        }
        return s;
    }

    pub fn releaseSnapshot(self: *LSMTree, seq: u64) void {
        self.snap_mu.lockUncancelable(self.io);
        defer self.snap_mu.unlock(self.io);
        if (self.snapshots.getPtr(seq)) |cnt| {
            if (cnt.* <= 1) {
                _ = self.snapshots.remove(seq);
            } else {
                cnt.* -= 1;
            }
        }
    }

    fn oldestSnapshotLocked(self: *LSMTree) u64 {
        var oldest = self.seq_num.load(.acquire);
        for (&self.reader_slots) |*s| {
            const v = s.pinned_seq.load(.acquire);
            if (v < oldest) oldest = v;
        }
        for (&self.fast_snaps) |*slot| {
            const v = slot.load(.acquire);
            if (v < oldest) oldest = v;
        }
        self.snap_mu.lockUncancelable(self.io);
        defer self.snap_mu.unlock(self.io);
        var it = self.snapshots.keyIterator();
        while (it.next()) |k| {
            if (k.* < oldest) oldest = k.*;
        }
        return oldest;
    }

    pub fn put(self: *LSMTree, key: []const u8, value: []const u8) !u64 {
        return self.writeBatchInternal(&[_]Mutation{.{ .op_type = .value, .key = key, .value = value }}, false, null);
    }

    pub fn delete(self: *LSMTree, key: []const u8) !u64 {
        return self.writeBatchInternal(&[_]Mutation{.{ .op_type = .delete, .key = key }}, false, null);
    }

    pub fn deleteRange(self: *LSMTree, start: []const u8, end: []const u8, no_wal: bool) !u64 {
        self.has_any_range_deletes.store(true, .release);
        return self.writeBatchInternal(&[_]Mutation{.{ .op_type = .range_delete, .key = start, .value = end, .no_wal = no_wal }}, false, null);
    }

    pub fn writeBatch(self: *LSMTree, mutations: []const Mutation) !u64 {
        return self.writeBatchInternal(mutations, true, null);
    }

    pub fn writeBatchNoSync(self: *LSMTree, mutations: []const Mutation) !u64 {
        return self.writeBatchInternal(mutations, false, null);
    }

    /// Linearizable single-row unique INSERT participating in the group-commit queue.
    /// Caller pre-checked that `key` did not exist at `precheck_snap`; under `write_mu`,
    /// this verifies no concurrent write inserted `key` after `precheck_snap`.
    pub fn writeInsertUnique(self: *LSMTree, key: []const u8, value: []const u8, no_wal: bool, precheck_snap: u64) !u64 {
        const muts = [_]Mutation{.{ .op_type = .value, .key = key, .value = value, .no_wal = no_wal }};
        return self.writeBatchInternal(&muts, true, precheck_snap);
    }

    pub fn enableChangeLog(self: *LSMTree, source_id: []const u8) !void {
        self.write_mu.lockUncancelable(self.io);
        defer self.write_mu.unlock(self.io);
        if (self.change_log_enabled) return;

        const hdr_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"version\":1,\"source_id\":\"{s}\",\"start_sequence\":0,\"catalog\":{{}}}}",
            .{source_id},
        );
        defer self.allocator.free(hdr_json);

        var seq_buf: [8]u8 = @splat(0);
        const muts = [_]Mutation{
            .{ .op_type = .value, .key = changelog.key_change_log_header, .value = hdr_json },
            .{ .op_type = .value, .key = changelog.key_change_sequence, .value = &seq_buf },
        };
        var need_sync_flush = false;
        _ = try self.writeBatchLocked(&muts, true, false, null, &need_sync_flush);
        self.change_log_enabled = true;
        self.change_seq = 0;
    }

    fn hasConcurrentDuplicateLocked(
        self: *LSMTree,
        key: []const u8,
        precheck_snap: u64,
        base_seq: u64,
        batch_so_far: []const memtable_mod.MemTable.BatchItem,
    ) !bool {
        for (batch_so_far) |bi| {
            if (bi.ik.op_type == .value and std.mem.eql(u8, bi.ik.user_key, key)) return true;
        }
        if (base_seq <= precheck_snap) return false;
        if (precheck_snap >= self.mem_min_seq) {
            const mr = self.mem.exists(key, base_seq);
            if (mr.found and mr.seq > precheck_snap) {
                return !mr.deleted and mr.range_del_seq <= mr.seq;
            }
            return false;
        }
        return self.existsWithSlot(key, base_seq, null);
    }

    /// Group-commit write queue: concurrent callers coalesce into a single WAL write + single fsync!
    fn writeBatchInternal(self: *LSMTree, mutations: []const Mutation, sync_wal: bool, require_absent_since: ?u64) !u64 {
        var waiter = GroupCommitWaiter{
            .mutations = mutations,
            .sync_wal = sync_wal,
            .record_cdc = self.change_log_enabled,
            .require_absent_since = require_absent_since,
        };

        self.gq_mu.lockUncancelable(self.io);
        if (self.gq_writer_active) {
            self.gq_waiters.append(self.allocator, &waiter) catch {
                self.gq_mu.unlock(self.io);
                var need_sync_flush = false;
                const seq = blk: {
                    self.write_mu.lockUncancelable(self.io);
                    defer self.write_mu.unlock(self.io);
                    break :blk try self.writeBatchLocked(mutations, sync_wal, self.change_log_enabled, require_absent_since, &need_sync_flush);
                };
                if (need_sync_flush) self.flush() catch {};
                return seq;
            };
            self.gq_mu.unlock(self.io);

            // Adaptive spin-wait loop supporting parallel MemTable install (state == 3)!
            var cur_expected: u8 = 0;
            while (true) {
                var spins: usize = 0;
                while (spins < 4096) : (spins += 1) {
                    if (waiter.state.load(.acquire) != cur_expected) break;
                    std.atomic.spinLoopHint();
                }
                var st = waiter.state.load(.acquire);
                if (st == cur_expected) {
                    self.gq_mu.lockUncancelable(self.io);
                    st = waiter.state.load(.acquire);
                    if (st == cur_expected) {
                        waiter.sleeping = true;
                        while (true) {
                            st = waiter.state.load(.acquire);
                            if (st != cur_expected) break;
                            waiter.cond.wait(self.io, &self.gq_mu) catch {};
                        }
                        waiter.sleeping = false;
                    }
                    self.gq_mu.unlock(self.io);
                }
                if (st == 3) {
                    // Parallel MemTable installation: install our own slice into the lock-free SkipList!
                    const pg = waiter.install_group.?;
                    pg.mem.putBatchConcurrent(waiter.install_items, waiter.install_seed) catch |e| {
                        waiter.err = e;
                        pg.err_flag.store(true, .release);
                    };
                    _ = pg.remaining.fetchSub(1, .acq_rel);
                    // Wait for leader to publish seq_num and transition state 3 -> 1 (done)
                    cur_expected = 3;
                    continue;
                }
                if (st == 1) {
                    if (waiter.err) |e| return e;
                    return waiter.seq;
                }
                // st == 2: we were handed leadership explicitly (`gq_writer_active` remains true)!
                break;
            }
        } else {
            self.gq_writer_active = true;
            self.gq_mu.unlock(self.io);
        }

        // We are the group-commit leader: execute our batch + any followers that arrived!
        self.write_mu.lockUncancelable(self.io);
        var my_err: ?anyerror = null;
        var my_seq: u64 = 0;
        var need_sync_flush = false;

        // Drain any queued waiters to coalesce into one WAL write + one memtable batch + one optional fsync
        var stack_followers: [64]*GroupCommitWaiter = undefined;
        var heap_followers: std.ArrayList(*GroupCommitWaiter) = .empty;
        defer heap_followers.deinit(self.allocator);
        var followers: []*GroupCommitWaiter = stack_followers[0..0];
        {
            self.gq_mu.lockUncancelable(self.io);
            defer self.gq_mu.unlock(self.io);
            const n = self.gq_waiters.items.len;
            if (n > 0) {
                if (n <= stack_followers.len) {
                    @memcpy(stack_followers[0..n], self.gq_waiters.items);
                    followers = stack_followers[0..n];
                    self.gq_waiters.clearRetainingCapacity();
                } else {
                    if (heap_followers.appendSlice(self.allocator, self.gq_waiters.items)) |_| {
                        followers = heap_followers.items;
                        self.gq_waiters.clearRetainingCapacity();
                    } else |_| {}
                }
            }
        }

        if (followers.len == 0) {
            my_seq = self.writeBatchLocked(mutations, sync_wal, self.change_log_enabled, require_absent_since, &need_sync_flush) catch |e| blk: {
                my_err = e;
                break :blk 0;
            };
        } else if (!self.change_log_enabled and !self.closed) {
            // Coalesced group commit: ONE WAL batch record + ONE memtable putBatch + ONE optional fsync!
            var any_sync = sync_wal;
            var total_muts: usize = mutations.len;
            for (followers) |fw| {
                if (fw.sync_wal) any_sync = true;
                total_muts += fw.mutations.len;
            }
            const base_seq = self.seq_num.load(.acquire);
            if (base_seq + total_muts > key_mod.max_sequence_number) {
                my_err = error.SequenceExhausted;
                for (followers) |fw| fw.err = error.SequenceExhausted;
            } else {
                var group_err: ?anyerror = null;
                self.wal_entries_scratch.clearRetainingCapacity();
                self.mem_batch_scratch.clearRetainingCapacity();
                self.wal_entries_scratch.ensureTotalCapacity(self.allocator, total_muts) catch |e| {
                    group_err = e;
                };
                if (group_err == null) {
                    self.mem_batch_scratch.ensureTotalCapacity(self.allocator, total_muts) catch |e| {
                        group_err = e;
                    };
                }

                var next_seq = base_seq;
                var any_range_del = false;
                var leader_item_end: usize = 0;
                var active_parallel_followers: usize = 0;
                if (group_err == null) {
                    var leader_ok = true;
                    if (require_absent_since) |pre_snap| {
                        if (mutations.len == 1) {
                            const dup = self.hasConcurrentDuplicateLocked(mutations[0].key, pre_snap, base_seq, self.mem_batch_scratch.items) catch |e| blk: {
                                my_err = e;
                                leader_ok = false;
                                break :blk false;
                            };
                            if (dup) {
                                my_err = error.PrimaryKeyViolation;
                                leader_ok = false;
                            }
                        }
                    }
                    if (leader_ok) {
                        for (mutations) |m| {
                            next_seq += 1;
                            if (m.op_type == .range_delete) any_range_del = true;
                            if (!m.no_wal) self.wal_entries_scratch.appendAssumeCapacity(.{ .op_type = m.op_type, .key = m.key, .value = m.value, .seq = next_seq });
                            self.mem_batch_scratch.appendAssumeCapacity(.{ .ik = .{ .user_key = m.key, .seq = next_seq, .op_type = m.op_type }, .value = m.value });
                        }
                        my_seq = next_seq;
                        leader_item_end = self.mem_batch_scratch.items.len;
                    }
                    for (followers) |fw| {
                        fw.install_items = &.{};
                        var fw_ok = true;
                        if (fw.require_absent_since) |pre_snap| {
                            if (fw.mutations.len == 1) {
                                const dup = self.hasConcurrentDuplicateLocked(fw.mutations[0].key, pre_snap, base_seq, self.mem_batch_scratch.items) catch |e| blk: {
                                    fw.err = e;
                                    fw_ok = false;
                                    break :blk false;
                                };
                                if (dup) {
                                    fw.err = error.PrimaryKeyViolation;
                                    fw_ok = false;
                                }
                            }
                        }
                        if (!fw_ok) continue;
                        const fw_start_idx = self.mem_batch_scratch.items.len;
                        fw.install_seed = next_seq +% 1;
                        for (fw.mutations) |m| {
                            next_seq += 1;
                            if (m.op_type == .range_delete) any_range_del = true;
                            if (!m.no_wal) self.wal_entries_scratch.appendAssumeCapacity(.{ .op_type = m.op_type, .key = m.key, .value = m.value, .seq = next_seq });
                            self.mem_batch_scratch.appendAssumeCapacity(.{ .ik = .{ .user_key = m.key, .seq = next_seq, .op_type = m.op_type }, .value = m.value });
                        }
                        fw.seq = next_seq;
                        fw.install_items = self.mem_batch_scratch.items[fw_start_idx..self.mem_batch_scratch.items.len];
                        if (fw.install_items.len > 0) active_parallel_followers += 1;
                    }
                }

                if (group_err == null and self.mem_batch_scratch.items.len > 0) {
                    if (!self.opts.disable_wal and self.wal_entries_scratch.items.len > 0) {
                        if (self.wal == null) {
                            if (self.allocFileNum()) |wn| {
                                self.wal = wal_mod.WalWriter.create(self.io, self.dir, wn, self.opts.disable_wal_sync) catch |e| blk: {
                                    group_err = e;
                                    break :blk null;
                                };
                            } else |e| {
                                group_err = e;
                            }
                        }
                        if (group_err == null) {
                            wal_mod.encodeBatchRecordInto(&self.wal_enc_scratch, self.allocator, self.wal_entries_scratch.items) catch |e| {
                                group_err = e;
                            };
                            if (group_err == null) {
                                self.wal.?.addRecord(self.wal_enc_scratch.items) catch |e| {
                                    group_err = e;
                                };
                                if (group_err == null) {
                                    _ = self.wal_records.fetchAdd(1, .monotonic);
                                    if (any_sync and !self.opts.disable_wal_sync) {
                                        self.wal.?.sync() catch |e| {
                                            group_err = e;
                                        };
                                        _ = self.wal_syncs.fetchAdd(1, .monotonic);
                                    }
                                }
                            }
                        }
                    }

                    if (group_err == null) {
                        const use_parallel = !self.mem.is_hash and !any_range_del and active_parallel_followers > 0 and self.mem_batch_scratch.items.len >= 64;
                        if (use_parallel) {
                            // Parallel lock-free SkipList install across all participating writer cores!
                            self.mem.disableTailCache();
                            var pgroup = ParallelInstallGroup{
                                .mem = self.mem,
                                .remaining = std.atomic.Value(usize).init(active_parallel_followers),
                                .err_flag = std.atomic.Value(bool).init(false),
                            };
                            {
                                self.gq_mu.lockUncancelable(self.io);
                                defer self.gq_mu.unlock(self.io);
                                for (followers) |fw| {
                                    if (fw.install_items.len > 0) {
                                        fw.install_group = &pgroup;
                                        if (fw.sleeping) {
                                            fw.state.store(3, .release);
                                            fw.cond.signal(self.io);
                                        } else {
                                            fw.state.store(3, .release);
                                        }
                                    }
                                }
                            }
                            // Leader installs its own slice concurrently with all followers!
                            if (leader_item_end > 0) {
                                self.mem.putBatchConcurrent(self.mem_batch_scratch.items[0..leader_item_end], base_seq +% 1) catch |e| {
                                    my_err = e;
                                };
                            }
                            while (pgroup.remaining.load(.acquire) > 0) {
                                std.atomic.spinLoopHint();
                            }
                        } else {
                            self.mem.putBatch(self.mem_batch_scratch.items) catch |e| {
                                group_err = e;
                            };
                        }
                    }
                }

                if (group_err) |e| {
                    if (my_err == null) my_err = e;
                    for (followers) |fw| if (fw.err == null) {
                        fw.err = e;
                    };
                } else if (next_seq > base_seq) {
                    self.seq_num.store(next_seq, .release);
                    self.maybeTriggerFlushLocked(&need_sync_flush);
                }
            }
        } else {
            var any_sync = sync_wal;
            for (followers) |fw| if (fw.sync_wal) {
                any_sync = true;
            };
            my_seq = self.writeBatchLocked(mutations, false, self.change_log_enabled, require_absent_since, &need_sync_flush) catch |e| blk: {
                my_err = e;
                break :blk 0;
            };
            for (followers) |fw| {
                fw.seq = self.writeBatchLocked(fw.mutations, false, fw.record_cdc, fw.require_absent_since, &need_sync_flush) catch |e| blk: {
                    fw.err = e;
                    break :blk 0;
                };
            }
            if (any_sync and !self.opts.disable_wal and !self.opts.disable_wal_sync) {
                if (self.wal) |*w| {
                    w.sync() catch |e| {
                        if (my_err == null) my_err = e;
                        for (followers) |fw| if (fw.err == null) {
                            fw.err = e;
                        };
                    };
                    _ = self.wal_syncs.fetchAdd(1, .monotonic);
                }
            }
        }
        self.write_mu.unlock(self.io);

        // Wake followers and hand off leadership cleanly (zero syscalls when waiters are spinning!)
        {
            self.gq_mu.lockUncancelable(self.io);
            defer self.gq_mu.unlock(self.io);
            for (followers) |fw| {
                if (fw.sleeping) {
                    fw.state.store(1, .release);
                    fw.cond.signal(self.io);
                } else {
                    // Spinning follower may exit & pop its stack frame immediately after store!
                    fw.state.store(1, .release);
                }
            }
            if (self.gq_waiters.items.len > 0) {
                // Keep `gq_writer_active = true` and explicitly promote the oldest waiter to leader
                const next_w = self.gq_waiters.orderedRemove(0);
                if (next_w.sleeping) {
                    next_w.state.store(2, .release);
                    next_w.cond.signal(self.io);
                } else {
                    next_w.state.store(2, .release);
                }
            } else {
                self.gq_writer_active = false;
            }
        }

        if (need_sync_flush) {
            self.flush() catch {};
        }

        if (my_err) |e| return e;
        return my_seq;
    }

    fn maybeTriggerFlushLocked(self: *LSMTree, need_sync_flush: *bool) void {
        if (self.mem.approximateSize() < self.opts.write_buffer_size) return;
        if (self.bg_thread != null) {
            // Wait only if a previous imm is still flushing (backgroundWorker NEVER locks write_mu!)
            self.bg_mu.lockUncancelable(self.io);
            while (self.bg_has_imm and !self.bg_stop) {
                self.bg_cond.wait(self.io, &self.bg_mu) catch break;
            }
            self.bg_mu.unlock(self.io);
            if (self.imm == null) {
                self.freezeMemtableLocked() catch {};
            }
        } else {
            need_sync_flush.* = true;
        }
    }

    fn writeBatchLocked(self: *LSMTree, mutations: []const Mutation, sync_wal: bool, record_cdc: bool, require_absent_since: ?u64, need_sync_flush: *bool) !u64 {
        if (self.closed) return error.DatabaseClosed;
        if (mutations.len == 0) return self.currentSequence();

        if (require_absent_since) |pre_snap| {
            if (mutations.len == 1) {
                const cur_seq = self.seq_num.load(.acquire);
                if (try self.hasConcurrentDuplicateLocked(mutations[0].key, pre_snap, cur_seq, &.{})) {
                    return error.PrimaryKeyViolation;
                }
            }
        }

        // Optional CDC record assembly (captured atomically in the same WAL record & sequence batch)
        var extra_muts: std.ArrayList(Mutation) = .empty;
        defer extra_muts.deinit(self.allocator);
        var owned_bufs: std.ArrayList([]u8) = .empty;
        defer {
            for (owned_bufs.items) |b| self.allocator.free(b);
            owned_bufs.deinit(self.allocator);
        }

        if (record_cdc) {
            var rec = changelog.ChangeRecord{
                .sequence = self.change_seq + 1,
                .time_ns = @intCast(Io.Clock.real.now(self.io).nanoseconds),
                .mutations = .empty,
            };
            defer rec.deinit(self.allocator);

            const snap = self.currentSequence();
            for (mutations) |m| {
                if (m.no_wal) continue;
                if (m.op_type == .range_delete) continue;
                if (!changelog.isTrackedKey(m.key)) continue;

                const before_val = try self.getAt(self.allocator, m.key, snap);
                defer if (before_val) |bv| self.allocator.free(bv);

                try rec.mutations.append(self.allocator, .{
                    .before_exists = before_val != null,
                    .is_delete = (m.op_type == .delete),
                    .key = try self.allocator.dupe(u8, m.key),
                    .before = try self.allocator.dupe(u8, before_val orelse ""),
                    .after = if (m.op_type == .delete) try self.allocator.dupe(u8, "") else try self.allocator.dupe(u8, m.value),
                });
            }

            if (rec.mutations.items.len > 0) {
                const enc = try changelog.encodeRecord(self.allocator, &rec);
                try owned_bufs.append(self.allocator, enc);

                const rk_arr = changelog.makeRecordKey(rec.sequence);
                const rk = try self.allocator.dupe(u8, &rk_arr);
                try owned_bufs.append(self.allocator, rk);

                const seq_val = try self.allocator.alloc(u8, 8);
                std.mem.writeInt(u64, seq_val[0..8], rec.sequence, .big);
                try owned_bufs.append(self.allocator, seq_val);

                try extra_muts.append(self.allocator, .{ .op_type = .value, .key = rk, .value = enc });
                try extra_muts.append(self.allocator, .{ .op_type = .value, .key = changelog.key_change_sequence, .value = seq_val });
                self.change_seq = rec.sequence;
            }
        }

        const total_count = mutations.len + extra_muts.items.len;
        const base_seq = self.currentSequence();
        if (base_seq + total_count > key_mod.max_sequence_number) return error.SequenceExhausted;

        // Reuse scratch buffers for WAL + MemTable batch (zero per-batch heap allocations!)
        self.wal_entries_scratch.clearRetainingCapacity();
        self.mem_batch_scratch.clearRetainingCapacity();
        try self.wal_entries_scratch.ensureTotalCapacity(self.allocator, total_count);
        try self.mem_batch_scratch.ensureTotalCapacity(self.allocator, total_count);

        var next_seq = base_seq;
        for (mutations) |m| {
            next_seq += 1;
            if (!m.no_wal) {
                self.wal_entries_scratch.appendAssumeCapacity(.{
                    .op_type = m.op_type,
                    .key = m.key,
                    .value = m.value,
                    .seq = next_seq,
                });
            }
            self.mem_batch_scratch.appendAssumeCapacity(.{
                .ik = .{ .user_key = m.key, .seq = next_seq, .op_type = m.op_type },
                .value = m.value,
            });
        }
        for (extra_muts.items) |m| {
            next_seq += 1;
            self.wal_entries_scratch.appendAssumeCapacity(.{
                .op_type = m.op_type,
                .key = m.key,
                .value = m.value,
                .seq = next_seq,
            });
            self.mem_batch_scratch.appendAssumeCapacity(.{
                .ik = .{ .user_key = m.key, .seq = next_seq, .op_type = m.op_type },
                .value = m.value,
            });
        }

        // Write WAL
        if (!self.opts.disable_wal and self.wal_entries_scratch.items.len > 0) {
            if (self.wal == null) {
                const wn = try self.allocFileNum();
                self.wal = try wal_mod.WalWriter.create(self.io, self.dir, wn, self.opts.disable_wal_sync);
            }
            try wal_mod.encodeBatchRecordInto(&self.wal_enc_scratch, self.allocator, self.wal_entries_scratch.items);
            try self.wal.?.addRecord(self.wal_enc_scratch.items);
            _ = self.wal_records.fetchAdd(1, .monotonic);
            if (sync_wal and !self.opts.disable_wal_sync) {
                try self.wal.?.sync();
                _ = self.wal_syncs.fetchAdd(1, .monotonic);
            }
        }

        // Insert entire batch into MemTable under ONE lock acquisition and publish sequence!
        try self.mem.putBatch(self.mem_batch_scratch.items);
        self.seq_num.store(next_seq, .release);

        self.maybeTriggerFlushLocked(need_sync_flush);
        return next_seq;
    }

    fn freezeMemtableLocked(self: *LSMTree) !void {
        const new_mem = try memtable_mod.MemTable.create(self.allocator, self.io, self.opts.hash_memtable);
        errdefer new_mem.deinit();

        var old_wal_num: ?u64 = null;
        if (self.wal) |*w| {
            old_wal_num = w.file_num;
            w.close();
            self.wal = null;
        }
        if (!self.opts.disable_wal) {
            const new_wn = try self.allocFileNum();
            self.wal = try wal_mod.WalWriter.create(self.io, self.dir, new_wn, self.opts.disable_wal_sync);
        }

        {
            self.lockStructuralExclusive();
            defer self.unlockStructuralExclusive();
            self.imm = self.mem;
            self.imm_wal_num = old_wal_num;
            self.mem = new_mem;
            self.mem_min_seq = self.seq_num.load(.acquire);
        }

        self.bg_mu.lockUncancelable(self.io);
        self.bg_has_imm = true;
        self.bg_cond.broadcast(self.io);
        self.bg_mu.unlock(self.io);
    }

    /// Runs under `flush_mu` ONLY (never blocks foreground WAL/MemTable writes OR L0->L1 compactions!).
    /// Returns true if L0 file count reached `compaction_l0_trigger`.
    fn flushImmutableFlushLocked(self: *LSMTree) !bool {
        const im = blk: {
            self.mu.lockSharedUncancelable(self.io);
            defer self.mu.unlockShared(self.io);
            break :blk self.imm;
        } orelse {
            self.bg_mu.lockUncancelable(self.io);
            self.bg_has_imm = false;
            self.bg_cond.broadcast(self.io);
            self.bg_mu.unlock(self.io);
            return false;
        };

        // Zero-copy borrowed sorted view of immutable memtable arena!
        const entries = try im.snapshotBorrowedSorted(self.allocator);
        defer self.allocator.free(entries);
        if (entries.len == 0) {
            self.lockStructuralExclusive();
            if (self.imm) |imm_ptr| {
                imm_ptr.deinit();
                self.imm = null;
            }
            self.imm_wal_num = null;
            self.unlockStructuralExclusive();
            self.bg_mu.lockUncancelable(self.io);
            self.bg_has_imm = false;
            self.bg_cond.broadcast(self.io);
            self.bg_mu.unlock(self.io);
            return false;
        }

        const sst_num = try self.allocFileNum();
        const codec = self.opts.effectiveCompression(0);
        var writer = try sstable_mod.SSTableWriter.create(
            self.allocator,
            self.io,
            self.dir,
            sst_num,
            self.effective_page_size,
            codec,
            @max(self.opts.bloom_bits_per_key, @as(usize, 18)),
        );
        defer writer.deinit();

        const oldest_snap = blk: {
            self.mu.lockSharedUncancelable(self.io);
            defer self.mu.unlockShared(self.io);
            break :blk self.oldestSnapshotLocked();
        };

        var prev_uk: ?[]const u8 = null;
        var kept_le_oldest = false;
        for (entries) |e| {
            if (e.op_type == .range_delete) {
                try writer.add(e.internalKey(), e.value);
                continue;
            }
            if (prev_uk == null or !std.mem.eql(u8, prev_uk.?, e.user_key)) {
                prev_uk = e.user_key;
                kept_le_oldest = false;
            }
            if (e.seq > oldest_snap) {
                try writer.add(e.internalKey(), e.value);
            } else if (!kept_le_oldest) {
                try writer.add(e.internalKey(), e.value);
                kept_le_oldest = true;
            }
        }
        var info = try writer.finish(!self.opts.disable_wal_sync);
        defer info.deinit(self.allocator);
        const reader = try sstable_mod.SSTableReader.openWithOptions(self.allocator, self.io, self.dir, sst_num, self.opts.direct_io);
        errdefer reader.deinit();
        if (reader.file_size <= 32 * 1024 * 1024) {
            reader.initFastBloom() catch {};
        }

        var old_wal: ?u64 = null;
        var old_imm: ?*memtable_mod.MemTable = null;
        var l0_count: usize = 0;
        {
            self.manifest_mu.lockUncancelable(self.io);
            defer self.manifest_mu.unlock(self.io);

            var manifest_bytes: []u8 = &.{};
            defer if (manifest_bytes.len > 0) self.allocator.free(manifest_bytes);
            {
                self.lockStructuralExclusive();
                defer self.unlockStructuralExclusive();
                try self.readers.put(sst_num, reader);
                if (info.has_range_deletes) self.has_any_range_deletes.store(true, .release);
                try self.levels[0].append(self.allocator, .{
                    .number = sst_num,
                    .file_size = info.file_size,
                    .smallest = try key_mod.OwnedInternalKey.cloneFrom(self.allocator, info.smallest.asView()),
                    .largest = try key_mod.OwnedInternalKey.cloneFrom(self.allocator, info.largest.asView()),
                    .max_seq = info.max_seq,
                    .has_range_deletes = info.has_range_deletes,
                    .reader_ptr = reader,
                });
                manifest_bytes = try manifest_mod.encode(self.allocator, &self.levels);
                old_imm = self.imm;
                self.imm = null;
                old_wal = self.imm_wal_num;
                self.imm_wal_num = null;
                l0_count = self.levels[0].items.len;
            }
            try manifest_mod.writeEncodedAtomic(self.io, self.dir, manifest_bytes, sst_num, !self.opts.disable_wal_sync);
        }
        // Wake any foreground writer waiting to freeze its next memtable, and free old_imm outside all locks!
        self.bg_mu.lockUncancelable(self.io);
        self.bg_has_imm = false;
        self.bg_cond.broadcast(self.io);
        self.bg_mu.unlock(self.io);
        if (old_imm) |imm_ptr| imm_ptr.deinit();

        if (old_wal) |wn| {
            var name_buf: [64]u8 = undefined;
            const name = try std.fmt.bufPrint(&name_buf, "WAL-{d}.log", .{wn});
            self.dir.deleteFile(self.io, name) catch {};
        }
        _ = self.completed_flushes.fetchAdd(1, .monotonic);
        return l0_count >= self.opts.compaction_l0_trigger;
    }

    /// Zero-allocation existence check using session's lock-free reader slot, MemTable O(1) atomic Bloom,
    /// and lock-free DirectSlot ZFB1/ZFB2/ZFB3 lookup across L0..L6!
    pub fn existsWithSlot(self: *LSMTree, user_key: []const u8, snapshot_in: u64, reader_slot: ?usize) !bool {
        if (!self.has_any_range_deletes.load(.acquire)) {
            const Noop = struct {
                fn run(_: void, _: []const u8) anyerror!void {}
            };
            return self.visitPoint20BWithSlot(self.allocator, user_key, snapshot_in, reader_slot, {}, Noop.run);
        }
        var used_slot = false;
        if (reader_slot) |sidx| {
            self.reader_slots[sidx].active.store(1, .seq_cst);
            if (self.writer_waiting.load(.seq_cst) == 0) {
                used_slot = true;
            } else {
                self.reader_slots[sidx].active.store(0, .release);
                self.mu.lockSharedUncancelable(self.io);
            }
        } else {
            self.mu.lockSharedUncancelable(self.io);
        }
        defer {
            if (used_slot) {
                self.reader_slots[reader_slot.?].active.store(0, .release);
            } else {
                self.mu.unlockShared(self.io);
            }
        }

        const snap = @min(snapshot_in, self.seq_num.load(.acquire));
        var best_found = false;
        var best_deleted = false;
        var best_seq: u64 = 0;
        var best_range_seq: u64 = 0;

        if (self.mem.count() > 0) {
            const mr = self.mem.exists(user_key, snap);
            if (mr.range_del_seq > best_range_seq) best_range_seq = mr.range_del_seq;
            if (mr.found) {
                best_found = true;
                best_deleted = mr.deleted;
                best_seq = mr.seq;
            }
        }
        if (self.imm) |im| {
            const ir = im.exists(user_key, snap);
            if (ir.range_del_seq > best_range_seq) best_range_seq = ir.range_del_seq;
            if (ir.found and (!best_found or ir.seq > best_seq)) {
                best_found = true;
                best_deleted = ir.deleted;
                best_seq = ir.seq;
            }
        }

        var key_hash: ?u32 = null;
        for (0..options_mod.max_levels) |lv| {
            const files = self.levels[lv].items;
            if (files.len == 0) continue;

            // L1..L6 are non-overlapping & sorted by smallest.user_key: O(log F) binary search!
            if (lv > 0 and files.len > 2) {
                var any_rd = false;
                for (files) |*f| if (f.has_range_deletes) {
                    any_rd = true;
                    break;
                };
                if (!any_rd) {
                    // Find rightmost file with smallest.user_key <= user_key
                    var lo: usize = 0;
                    var hi: usize = files.len;
                    while (lo < hi) {
                        const mid = lo + (hi - lo) / 2;
                        if (std.mem.order(u8, files[mid].smallest.user_key, user_key) != .gt) {
                            lo = mid + 1;
                        } else {
                            hi = mid;
                        }
                    }
                    if (lo == 0) continue;
                    const fm = &files[lo - 1];
                    if (best_found and fm.max_seq <= best_seq) continue;
                    if (std.mem.order(u8, user_key, fm.largest.user_key) == .gt) continue;
                    const reader = self.fileReader(fm) orelse continue;
                    const kh = key_hash orelse blk: {
                        const h = bloom_mod.fnv1a32(user_key);
                        key_hash = h;
                        break :blk h;
                    };
                    const tr = try reader.existsWithHash(user_key, kh, snap, self.block_cache);
                    if (tr.range_del_seq > best_range_seq) best_range_seq = tr.range_del_seq;
                    if (tr.found and (!best_found or tr.seq > best_seq)) {
                        best_found = true;
                        best_deleted = tr.deleted;
                        best_seq = tr.seq;
                    }
                    continue;
                }
            }

            var i: usize = files.len;
            while (i > 0) {
                i -= 1;
                const fm = &files[i];
                if (best_found and fm.max_seq <= best_seq and !fm.has_range_deletes) continue;
                if (std.mem.order(u8, user_key, fm.smallest.user_key) == .lt) continue;
                if (!fm.has_range_deletes and std.mem.order(u8, user_key, fm.largest.user_key) == .gt) continue;
                const reader = self.fileReader(fm) orelse continue;
                const kh = key_hash orelse blk: {
                    const h = bloom_mod.fnv1a32(user_key);
                    key_hash = h;
                    break :blk h;
                };
                const tr = try reader.existsWithHash(user_key, kh, snap, self.block_cache);
                if (tr.range_del_seq > best_range_seq) best_range_seq = tr.range_del_seq;
                if (tr.found and (!best_found or tr.seq > best_seq)) {
                    best_found = true;
                    best_deleted = tr.deleted;
                    best_seq = tr.seq;
                }
            }
        }

        if (!best_found or best_deleted or best_range_seq > best_seq) return false;
        return true;
    }

    pub fn get(self: *LSMTree, allocator: std.mem.Allocator, user_key: []const u8) !?[]u8 {
        return self.getAt(allocator, user_key, self.currentSequence());
    }

    inline fn fileReader(self: *const LSMTree, fm: *const FileMeta) ?*sstable_mod.SSTableReader {
        if (fm.reader_ptr) |p| return @ptrCast(@alignCast(p));
        return self.readers.get(fm.number);
    }

    /// Batched 2-stage pipelined point visitor for sorted 20-byte keys (e.g. `WHERE pk IN (k1..k100)`).
    /// Acquires `reader_slot` ONCE for all keys, uses monotonic SSTable cursor + zero-refcount
    /// `BlockCache.visitBlock` + shard prefetching to maximize Memory-Level Parallelism!
    pub fn multiVisitSorted20BKeysWithSlot(
        self: *LSMTree,
        allocator: std.mem.Allocator,
        keys: []const [20]u8,
        snapshot_in: u64,
        reader_slot: ?usize,
        ctx: anytype,
        comptime onFound: fn (@TypeOf(ctx), []const u8) anyerror!void,
    ) !void {
        if (keys.len == 0) return;

        var used_slot = false;
        if (reader_slot) |sidx| {
            self.reader_slots[sidx].active.store(1, .seq_cst);
            if (self.writer_waiting.load(.seq_cst) == 0) {
                used_slot = true;
            } else {
                self.reader_slots[sidx].active.store(0, .release);
                self.mu.lockSharedUncancelable(self.io);
            }
        } else {
            self.mu.lockSharedUncancelable(self.io);
        }
        defer {
            if (used_slot) {
                self.reader_slots[reader_slot.?].active.store(0, .release);
            } else {
                self.mu.unlockShared(self.io);
            }
        }

        const snap = @min(snapshot_in, self.seq_num.load(.acquire));
        const min_k: []const u8 = &keys[0];
        const max_k: []const u8 = &keys[keys.len - 1];

        // Fast multi-level L1..L6 16-wide super-chunked pipelined path when mem/imm are empty!
        // Stage 1a: 16-wide interpolation guess + `@prefetch(point_index[guess])`
        // Stage 1b: 16-wide exact block + `est_frac` resolution (leaving `point_index[blk_idx]` hot in L1!)
        // Stage 2:  16-wide lock-free direct-indexed `cached_slot` read (0 AutoHashMap probes!) +
        //           targeted `d.ptr + est_off` prefetch + interpolated intra-block scan!
        if (self.mem.count() == 0 and self.imm == null) {
            var l0_ov_idx: [32]usize = undefined;
            var l0_ov_count: usize = 0;
            var l0_too_many = false;
            for (self.levels[0].items, 0..) |*fm, idx| {
                if (std.mem.order(u8, max_k, fm.smallest.user_key) == .lt) continue;
                if (!fm.has_range_deletes and std.mem.order(u8, min_k, fm.largest.user_key) == .gt) continue;
                if (l0_ov_count < l0_ov_idx.len) {
                    l0_ov_idx[l0_ov_count] = idx;
                    l0_ov_count += 1;
                } else {
                    l0_too_many = true;
                    break;
                }
            }

            if (!l0_too_many) {
                var active_levels: [options_mod.max_levels]usize = undefined;
                var active_count: usize = 0;
                const check_rd = self.has_any_range_deletes.load(.acquire);
                var has_rd = false;
                for (1..options_mod.max_levels) |lv| {
                    const files = self.levels[lv].items;
                    if (files.len == 0) continue;
                    if (!check_rd) {
                        if (std.mem.order(u8, max_k, files[0].smallest.user_key) == .lt) continue;
                        if (std.mem.order(u8, min_k, files[files.len - 1].largest.user_key) == .gt) continue;
                        active_levels[active_count] = lv;
                        active_count += 1;
                    } else {
                        var lv_overlaps = false;
                        for (files) |*fm| {
                            if (std.mem.order(u8, max_k, fm.smallest.user_key) == .lt) continue;
                            if (fm.has_range_deletes) {
                                has_rd = true;
                                lv_overlaps = true;
                                break;
                            }
                            if (std.mem.order(u8, min_k, fm.largest.user_key) != .gt) {
                                lv_overlaps = true;
                            }
                        }
                        if (lv_overlaps) {
                            active_levels[active_count] = lv;
                            active_count += 1;
                        }
                    }
                }

                if (!has_rd) {
                    const GuessItem = struct {
                        reader: *const sstable_mod.SSTableReader,
                        guess: usize,
                        key_idx: usize,
                    };
                    const BlockTarget = struct {
                        reader: *const sstable_mod.SSTableReader,
                        blk_idx: usize,
                        key_idx: usize,
                        est_frac: u8,
                    };

                    var cursors: [options_mod.max_levels]usize = @splat(0);
                    var allow_lockfree = (reader_slot != null);
                    var ki_base: usize = 0;
                    while (ki_base < keys.len) {
                        const kchunk = @min(@as(usize, 16), keys.len - ki_base);
                        var guesses: [16]GuessItem = undefined;
                        var gcount: usize = 0;
                        var fallback_keys: [16]usize = undefined;
                        var fcount: usize = 0;

                        // Stage 1a: Resolve single SSTable reader + 1-cycle inv_span guess + 16-wide prefetch!
                        for (0..kchunk) |j| {
                            const ki = ki_base + j;
                            const uk: []const u8 = &keys[ki];
                            if (l0_ov_count > 0) {
                                var in_l0 = false;
                                for (l0_ov_idx[0..l0_ov_count]) |l0i| {
                                    const fm0 = &self.levels[0].items[l0i];
                                    if (std.mem.order(u8, uk, fm0.smallest.user_key) == .lt) continue;
                                    if (!fm0.has_range_deletes and std.mem.order(u8, uk, fm0.largest.user_key) == .gt) continue;
                                    in_l0 = true;
                                    break;
                                }
                                if (in_l0) {
                                    fallback_keys[fcount] = ki;
                                    fcount += 1;
                                    continue;
                                }
                            }

                            var single_reader: ?*const sstable_mod.SSTableReader = null;
                            var multi_match = false;
                            for (active_levels[0..active_count]) |lv| {
                                const files = self.levels[lv].items;
                                var fi = cursors[lv];
                                if (fi < files.len and std.mem.order(u8, uk, files[fi].largest.user_key) == .gt) {
                                    fi += 1;
                                    if (fi < files.len and std.mem.order(u8, uk, files[fi].largest.user_key) == .gt) {
                                        var lo: usize = fi;
                                        var hi: usize = files.len;
                                        while (lo < hi) {
                                            const mid = lo + (hi - lo) / 2;
                                            if (std.mem.order(u8, files[mid].largest.user_key, uk) == .lt) {
                                                lo = mid + 1;
                                            } else {
                                                hi = mid;
                                            }
                                        }
                                        fi = lo;
                                    }
                                    cursors[lv] = fi;
                                }
                                if (fi >= files.len) continue;
                                const fm = &files[fi];
                                if (std.mem.order(u8, uk, fm.smallest.user_key) == .lt) continue;
                                const r = self.fileReader(fm) orelse continue;
                                if (single_reader == null) {
                                    single_reader = r;
                                } else {
                                    multi_match = true;
                                    break;
                                }
                            }

                            if (multi_match) {
                                fallback_keys[fcount] = ki;
                                fcount += 1;
                            } else if (single_reader) |reader| {
                                if (reader.point_index.len > 0) {
                                    const guess = reader.pointIndexGuess(uk);
                                    @prefetch(&reader.point_index[guess], .{ .rw = .read, .locality = 1, .cache = .data });
                                    guesses[gcount] = .{ .reader = reader, .guess = guess, .key_idx = ki };
                                    gcount += 1;
                                }
                            }
                        }

                        // Stage 1b: Resolve exact `blk_idx` & `est_frac` from L1-prefetched `point_index[guess]`!
                        var targets: [16]BlockTarget = undefined;
                        var tcount: usize = 0;
                        for (guesses[0..gcount]) |g| {
                            const uk: []const u8 = &keys[g.key_idx];
                            const blk_idx = g.reader.pointIndexSeekFromGuess(uk, g.guess);
                            if (blk_idx < g.reader.point_index.len) {
                                targets[tcount] = .{
                                    .reader = g.reader,
                                    .blk_idx = blk_idx,
                                    .key_idx = g.key_idx,
                                    .est_frac = g.reader.estimateBlockFrac(blk_idx, uk),
                                };
                                tcount += 1;
                            }
                        }

                        // Stage 2: 16-wide lock-free direct-indexed BlockCache lookup (`cached_slot` is STILL in L1!)
                        // + targeted intra-block prefetch + interpolated restart search!
                        if (tcount > 0) {
                            var need_miss: [16]bool = @splat(false);
                            var need_next_blk: [16]bool = @splat(false);

                            if (allow_lockfree and self.block_cache.enterLockFreeRead(reader_slot)) {
                                {
                                    defer self.block_cache.exitLockFreeRead(reader_slot);
                                    var slices: [16]?[]const u8 = @splat(null);
                                    var direct_hits: u64 = 0;
                                    for (0..tcount) |j| {
                                        const t = targets[j];
                                        const p_direct = t.reader.point_index[t.blk_idx].cached_slot.load(.acquire);
                                        var sl = cache_mod.BlockCache.unpackDirectSlice(p_direct);
                                        if (sl != null) {
                                            direct_hits += 1;
                                        } else {
                                            sl = self.block_cache.getLockFreeSlice(
                                                t.reader.file_num,
                                                t.reader.point_index_cold[t.blk_idx].offset,
                                                reader_slot,
                                            );
                                        }
                                        slices[j] = sl;
                                        if (sl) |d| {
                                            if (d.len > 0) {
                                                const est_off: usize = (@as(usize, t.est_frac) * d.len) >> 8;
                                                const clamped_off = @min(est_off, d.len - 1);
                                                if (d.len > 64) @prefetch(d.ptr + d.len - 64, .{ .rw = .read, .locality = 1, .cache = .data });
                                                @prefetch(d.ptr + clamped_off, .{ .rw = .read, .locality = 1, .cache = .data });
                                                if (clamped_off + 64 < d.len) @prefetch(d.ptr + clamped_off + 64, .{ .rw = .read, .locality = 1, .cache = .data });
                                            }
                                        } else {
                                            need_miss[j] = true;
                                            allow_lockfree = false;
                                        }
                                    }
                                    if (direct_hits > 0) {
                                    acquireBarrier();
                                    self.block_cache.recordDirectHits(reader_slot, direct_hits);
                                }

                                    for (0..tcount) |j| {
                                        const data = slices[j] orelse continue;
                                        const t = targets[j];
                                        const uk: []const u8 = &keys[t.key_idx];
                                        if (@import("block.zig").findPointInternalKeyWithHint(data, uk, snap, t.est_frac)) |fp| {
                                            switch (fp) {
                                                .found => |f| {
                                                    if (!f.deleted) try onFound(ctx, f.value);
                                                },
                                                .passed => {},
                                                .not_found => need_next_blk[j] = true,
                                            }
                                        } else |err| {
                                            if (err != error.KeyTooLongForFastPath) return err;
                                            need_next_blk[j] = true;
                                        }
                                    }
                                }
                            } else {
                                var sub_base: usize = 0;
                                while (sub_base < tcount) {
                                    const sub_chunk = @min(@as(usize, 8), tcount - sub_base);
                                    var fnums: [8]u64 = undefined;
                                    var offs: [8]u64 = undefined;
                                    for (0..sub_chunk) |j| {
                                        const t = targets[sub_base + j];
                                        fnums[j] = t.reader.file_num;
                                        offs[j] = t.reader.point_index_cold[t.blk_idx].offset;
                                    }

                                    const BatchState = struct {
                                        keys: []const [20]u8,
                                        targets: []const BlockTarget,
                                        snap: u64,
                                        user_ctx: @TypeOf(ctx),
                                        need_miss: []bool,
                                        need_next_blk: []bool,

                                        fn run(st: *@This(), hits: []const cache_mod.BlockCache.BatchHit) !void {
                                            for (hits, 0..) |h, j| {
                                                const data = h.data orelse {
                                                    st.need_miss[j] = true;
                                                    continue;
                                                };
                                                const t = st.targets[j];
                                                const uk: []const u8 = &st.keys[t.key_idx];
                                                if (@import("block.zig").findPointInternalKeyWithHint(data, uk, st.snap, t.est_frac)) |fp| {
                                                    switch (fp) {
                                                        .found => |f| {
                                                            if (!f.deleted) try onFound(st.user_ctx, f.value);
                                                        },
                                                        .passed => {},
                                                        .not_found => st.need_next_blk[j] = true,
                                                    }
                                                } else |err| {
                                                    if (err != error.KeyTooLongForFastPath) return err;
                                                    st.need_next_blk[j] = true;
                                                }
                                            }
                                        }
                                    };

                                    var bst = BatchState{
                                        .keys = keys,
                                        .targets = targets[sub_base .. sub_base + sub_chunk],
                                        .snap = snap,
                                        .user_ctx = ctx,
                                        .need_miss = need_miss[sub_base .. sub_base + sub_chunk],
                                        .need_next_blk = need_next_blk[sub_base .. sub_base + sub_chunk],
                                    };
                                    try self.block_cache.visitBatch8(fnums[0..sub_chunk], offs[0..sub_chunk], reader_slot, &bst, BatchState.run);
                                    sub_base += sub_chunk;
                                }
                            }

                            // Handle any cache misses or multi-block continuations outside lock-free & shard locks!
                            for (0..tcount) |j| {
                                const t = targets[j];
                                const uk: []const u8 = &keys[t.key_idx];
                                if (need_miss[j]) {
                                    var pinned = try t.reader.readDataBlockPinnedAfterMissWithSlot(
                                        t.reader.point_index_cold[t.blk_idx].handle(),
                                        self.block_cache,
                                        &t.reader.point_index[t.blk_idx].cached_slot,
                                    );
                                    var next_blk = false;
                                    if (@import("block.zig").findPointInternalKeyWithHint(pinned.data, uk, snap, t.est_frac)) |fp| {
                                        switch (fp) {
                                            .found => |f| {
                                                if (!f.deleted) try onFound(ctx, f.value);
                                            },
                                            .passed => {},
                                            .not_found => next_blk = true,
                                        }
                                    } else |err| {
                                        pinned.release();
                                        if (err != error.KeyTooLongForFastPath) return err;
                                        const fb = try t.reader.get(allocator, uk, snap, self.block_cache);
                                        defer if (fb.value) |v| allocator.free(v);
                                        if (fb.found and !fb.deleted) if (fb.value) |v| try onFound(ctx, v);
                                        continue;
                                    }
                                    pinned.release();
                                    if (next_blk and t.blk_idx + 1 < t.reader.point_index.len and std.mem.order(u8, t.reader.pointIndexKey(t.blk_idx), uk) != .gt) {
                                        try t.reader.visitBlockAt(allocator, t.blk_idx + 1, uk, snap, self.block_cache, reader_slot, ctx, onFound);
                                    }
                                } else if (need_next_blk[j]) {
                                    if (t.blk_idx + 1 < t.reader.point_index.len and std.mem.order(u8, t.reader.pointIndexKey(t.blk_idx), uk) != .gt) {
                                        try t.reader.visitBlockAt(allocator, t.blk_idx + 1, uk, snap, self.block_cache, reader_slot, ctx, onFound);
                                    }
                                }
                            }
                        }

                        // Handle any keys in this chunk overlapping L0 or multiple levels with exact MVCC precedence
                        for (fallback_keys[0..fcount]) |ki| {
                            if (try self.getPinnedLocked(allocator, &keys[ki], snap)) |pin_val| {
                                var pin = pin_val;
                                defer pin.release();
                                try onFound(ctx, pin.value);
                            }
                        }
                        ki_base += kchunk;
                    }
                    return;
                }
            }
        }

        // General multi-level / active-memtable fallback (still reuses single slot acquisition!)
        for (keys) |*k_arr| {
            if (try self.getPinnedLocked(allocator, k_arr, snap)) |pin_val| {
                var pin = pin_val;
                defer pin.release();
                try onFound(ctx, pin.value);
            }
        }
    }

    const LockFreeSstOutcome = enum { found, deleted, not_in_sst, need_fallback };

    inline fn tryVisitSingleSstLockFree(
        self: *LSMTree,
        r: *const sstable_mod.SSTableReader,
        user_key: []const u8,
        key_u64: u64,
        is_u20: bool,
        snap: u64,
        lower_max_seq: u64,
        reader_slot: ?usize,
        already_lockfree: bool,
        ctx: anytype,
        comptime onFound: fn (@TypeOf(ctx), []const u8) anyerror!void,
    ) !LockFreeSstOutcome {
        var blk_idx: usize = undefined;
        var est_frac: u8 = undefined;
        if (is_u20) {
            blk_idx = r.pointIndexSeekU64FromGuess(key_u64, r.pointIndexGuessU64(key_u64));
            if (blk_idx >= r.point_index.len) return .not_in_sst;
            est_frac = r.estimateBlockFracU64(blk_idx, key_u64);
        } else {
            const pg = r.pointIndexGuessBounded(user_key);
            blk_idx = r.pointIndexSeekFromBoundedGuess(user_key, pg);
            if (blk_idx >= r.point_index.len) return .not_in_sst;
            est_frac = r.estimateBlockFracWithLeading(blk_idx, pg.leading);
        }

        if (!already_lockfree) {
            if (!self.block_cache.enterLockFreeRead(reader_slot)) return .need_fallback;
        }
        defer if (!already_lockfree) self.block_cache.exitLockFreeRead(reader_slot);

        const p_direct = r.point_index[blk_idx].cached_slot.load(.acquire);
        switch (cache_mod.BlockCache.unpackDirectSlot(p_direct)) {
            .zfb => |z| {
                self.block_cache.recordDirectHits(reader_slot, 1);
                if (!is_u20) return .need_fallback;
                const hdr = z.entries_ptr - @import("block.zig").zfb_header_size;
                const flags = std.mem.readInt(u32, hdr[28..32], .little);
                const mixed = (flags & @import("block.zig").zfb_flag_mixed_seq) != 0;
                if (!mixed and r.meta.max_seq <= lower_max_seq) return .need_fallback;
                const est_idx = @min(z.count - 1, (@as(usize, est_frac) * z.count) >> 8);
                if (!mixed and snap >= r.meta.max_seq) {
                    if (@import("block.zig").lookupZfbDirect(z.entries_ptr, z.count, z.vlen, key_u64, est_idx)) |val| {
                        try onFound(ctx, val);
                        return .found;
                    }
                    return .not_in_sst;
                }
                if (@import("block.zig").lookupZfbDirectMatch(z.entries_ptr, z.count, z.vlen, key_u64, est_idx)) |m| {
                    const eseq = if (!mixed)
                        r.meta.max_seq
                    else
                        std.mem.readInt(u64, z.entries_ptr[z.count * (8 + z.vlen) + m.idx * 8 ..][0..8], .little);
                    if (eseq > snap) return .need_fallback;
                    if (eseq <= lower_max_seq) return .need_fallback;
                    try onFound(ctx, m.value);
                    return .found;
                }
                return .not_in_sst;
            },
            .zfb2 => |z2| {
                self.block_cache.recordDirectHits(reader_slot, 1);
                if (!is_u20) return .need_fallback;
                const est_idx = @min(z2.count - 1, (@as(usize, est_frac) * z2.count) >> 8);
                return switch (@import("block.zig").lookupZfb2Direct(z2.base_ptr, z2.count, user_key[0..12], key_u64, snap, lower_max_seq > 0, est_idx)) {
                    .found => |f| if (f.seq <= lower_max_seq)
                        .need_fallback
                    else if (f.deleted)
                        .deleted
                    else blk: {
                        try onFound(ctx, f.value);
                        break :blk .found;
                    },
                    .passed => .not_in_sst,
                    .not_found => .need_fallback,
                };
            },
            .zfb3 => |z3| {
                self.block_cache.recordDirectHits(reader_slot, 1);
                const est_idx = @min(z3.count - 1, (@as(usize, est_frac) * z3.count) >> 8);
                return switch (@import("block.zig").lookupZfb3Direct(z3.base_ptr, z3.count, z3.dir_off, user_key, snap, lower_max_seq > 0, est_idx)) {
                    .found => |f| if (f.seq <= lower_max_seq)
                        .need_fallback
                    else if (f.deleted)
                        .deleted
                    else blk: {
                        try onFound(ctx, f.value);
                        break :blk .found;
                    },
                    .passed => .not_in_sst,
                    .not_found => .need_fallback,
                };
            },
            .raw => |data| {
                self.block_cache.recordDirectHits(reader_slot, 1);
                if (@import("block.zig").findPointInternalKeyWithHint(data, user_key, snap, est_frac)) |fp| {
                    return switch (fp) {
                        .found => |f| if (f.seq <= lower_max_seq)
                            .need_fallback
                        else if (f.deleted)
                            .deleted
                        else blk: {
                            try onFound(ctx, f.value);
                            break :blk .found;
                        },
                        .passed => .not_in_sst,
                        .not_found => .need_fallback,
                    };
                } else |_| return .need_fallback;
            },
            .empty => {
                if (self.block_cache.getLockFreeSlice(r.file_num, r.point_index_cold[blk_idx].offset, reader_slot)) |data| {
                    if (@import("block.zig").findPointInternalKeyWithHint(data, user_key, snap, est_frac)) |fp| {
                        return switch (fp) {
                            .found => |f| if (f.seq <= lower_max_seq)
                                .need_fallback
                            else if (f.deleted)
                                .deleted
                            else blk: {
                                try onFound(ctx, f.value);
                                break :blk .found;
                            },
                            .passed => .not_in_sst,
                            .not_found => .need_fallback,
                        };
                    } else |_| return .need_fallback;
                }
                return .need_fallback;
            },
        }
    }

    /// Ultra-hot 32-wide pipelined batched visitor for sorted, deduplicated 64-bit integer PKs
    /// (`prefix12 ++ big_endian(enc_u64)`):
    /// - 0-memcmp `u64` SSTable routing + 1-cycle `inv_span` interpolation + 32-wide SLC `point_index` prefetch
    /// - 1-cache-line `ZFB1` direct-indexed lookup (0 `AutoHashMap` probes, 0 `ZFB1` header reads when `snap >= max_seq`)!
    pub fn multiVisitSortedIntKeysWithSlot(
        self: *LSMTree,
        allocator: std.mem.Allocator,
        prefix12: [12]u8,
        sorted_enc_u64s: []const u64,
        snapshot_in: u64,
        reader_slot: ?usize,
        ctx: anytype,
        comptime onFound: fn (@TypeOf(ctx), []const u8) anyerror!void,
    ) !void {
        if (sorted_enc_u64s.len == 0) return;

        var used_slot = false;
        if (reader_slot) |sidx| {
            self.reader_slots[sidx].active.store(1, .seq_cst);
            if (self.writer_waiting.load(.seq_cst) == 0) {
                used_slot = true;
            } else {
                self.reader_slots[sidx].active.store(0, .release);
                self.mu.lockSharedUncancelable(self.io);
            }
        } else {
            self.mu.lockSharedUncancelable(self.io);
        }
        defer {
            if (used_slot) {
                self.reader_slots[reader_slot.?].active.store(0, .release);
            } else {
                self.mu.unlockShared(self.io);
            }
        }

        const snap = @min(snapshot_in, self.seq_num.load(.acquire));
        var min_k_buf: [20]u8 = undefined;
        var max_k_buf: [20]u8 = undefined;
        @memcpy(min_k_buf[0..12], &prefix12);
        std.mem.writeInt(u64, min_k_buf[12..20], sorted_enc_u64s[0], .big);
        @memcpy(max_k_buf[0..12], &prefix12);
        std.mem.writeInt(u64, max_k_buf[12..20], sorted_enc_u64s[sorted_enc_u64s.len - 1], .big);
        const min_k: []const u8 = &min_k_buf;
        const max_k: []const u8 = &max_k_buf;
        const has_mem = (self.mem.count() > 0);
        const has_imm = (self.imm != null);
        const check_mem = has_mem or has_imm;

        if (!self.has_any_range_deletes.load(.acquire)) {
            var l0_ov_idx: [32]usize = undefined;
            var l0_ov_count: usize = 0;
            var l0_too_many = false;
            for (self.levels[0].items, 0..) |*fm, idx| {
                if (std.mem.order(u8, max_k, fm.smallest.user_key) == .lt) continue;
                if (!fm.has_range_deletes and std.mem.order(u8, min_k, fm.largest.user_key) == .gt) continue;
                if (l0_ov_count < l0_ov_idx.len) {
                    l0_ov_idx[l0_ov_count] = idx;
                    l0_ov_count += 1;
                } else {
                    l0_too_many = true;
                    break;
                }
            }

            if (!l0_too_many) {
                var active_levels: [options_mod.max_levels]usize = undefined;
                var active_count: usize = 0;
                for (1..options_mod.max_levels) |lv| {
                    const files = self.levels[lv].items;
                    if (files.len == 0) continue;
                    if (std.mem.order(u8, max_k, files[0].smallest.user_key) == .lt) continue;
                    if (std.mem.order(u8, min_k, files[files.len - 1].largest.user_key) == .gt) continue;
                    active_levels[active_count] = lv;
                    active_count += 1;
                }

                // Fast check: when the bottom active level has all uniform_20b SSTables with matching prefix12,
                // keep the 0-memcmp u64 bottom-level router active EVEN when overlapping L0 AND L1..L4 SSTables exist
                // (filtering L0 and upper levels via L2-resident Bloom + inline lock-free DirectSlot!).
                var bottom_uniform_level: ?usize = null;
                if (active_count >= 1) {
                    const blv = active_levels[active_count - 1];
                    var all_u20 = true;
                    for (self.levels[blv].items) |*fm| {
                        const r = self.fileReader(fm) orelse {
                            all_u20 = false;
                            break;
                        };
                        if (!r.uniform_20b_prefix or !std.mem.eql(u8, &r.prefix12, &prefix12)) {
                            all_u20 = false;
                            break;
                        }
                    }
                    if (all_u20) bottom_uniform_level = blv;
                }

                var level_max_seq: [options_mod.max_levels]u64 = @splat(0);
                for (active_levels[0..active_count], 0..) |lv, li| {
                    var mx: u64 = 0;
                    for (self.levels[lv].items) |*fm| {
                        if (fm.max_seq > mx) mx = fm.max_seq;
                    }
                    level_max_seq[li] = mx;
                }
                var level_lower_max_seq: [options_mod.max_levels]u64 = @splat(0);
                if (active_count > 1) {
                    var acc: u64 = 0;
                    var li: usize = active_count;
                    while (li > 0) {
                        li -= 1;
                        level_lower_max_seq[li] = acc;
                        if (level_max_seq[li] > acc) acc = level_max_seq[li];
                    }
                }
                const all_active_max_seq: u64 = if (active_count > 0) @max(level_max_seq[0], level_lower_max_seq[0]) else 0;

                var l0_readers: [32]?*const sstable_mod.SSTableReader = @splat(null);
                var l0_older_max_seq: [32]u64 = @splat(all_active_max_seq);
                var l0_is_u20: [32]bool = @splat(false);
                var need_bloom_hash = false;
                var need_fast_hash = check_mem;
                {
                    var run_max: u64 = all_active_max_seq;
                    for (l0_ov_idx[0..l0_ov_count], 0..) |l0i, idx| {
                        const fm0 = &self.levels[0].items[l0i];
                        const r0 = self.fileReader(fm0);
                        l0_readers[idx] = r0;
                        l0_older_max_seq[idx] = run_max;
                        if (r0) |rr| {
                            if (rr.hasFastBloom()) need_fast_hash = true else need_bloom_hash = true;
                            l0_is_u20[idx] = rr.uniform_20b_prefix and std.mem.eql(u8, &rr.prefix12, &prefix12);
                        } else {
                            need_bloom_hash = true;
                        }
                        if (fm0.max_seq > run_max) run_max = fm0.max_seq;
                    }
                }
                var upper_all_u20: [options_mod.max_levels]bool = @splat(false);
                if (active_count > 1) {
                    for (active_levels[0 .. active_count - 1], 0..) |lv, li| {
                        var all_u = true;
                        for (self.levels[lv].items) |*fm| {
                            if (self.fileReader(fm)) |r| {
                                if (r.hasFastBloom()) need_fast_hash = true else need_bloom_hash = true;
                                if (!r.uniform_20b_prefix or !std.mem.eql(u8, &r.prefix12, &prefix12)) all_u = false;
                            } else {
                                need_bloom_hash = true;
                                all_u = false;
                            }
                        }
                        upper_all_u20[li] = all_u;
                    }
                }
                const fnv_pfx12: u32 = if (need_bloom_hash) @import("bloom.zig").fnv1a32(&prefix12) else 0;
                const pfx_h_a: u64 = std.mem.readInt(u64, prefix12[0..8], .little);
                const pfx_h_b_lo: u64 = @as(u64, std.mem.readInt(u32, prefix12[8..12], .little));

                const GuessItem = struct {
                    reader: *const sstable_mod.SSTableReader,
                    guess: usize,
                    key_u64: u64,
                };
                const BlockTarget = IntBlockTarget;
                const ResolvedSlot = union(enum) {
                    none,
                    zfb: struct {
                        entries_ptr: [*]const u8,
                        count: usize,
                        vlen: usize,
                        est_idx: usize,
                    },
                    zfb2: struct {
                        base_ptr: [*]const u8,
                        count: usize,
                        est_idx: usize,
                    },
                    raw: []const u8,
                };

                var cursors: [options_mod.max_levels]usize = @splat(0);
                var mem_finger = memtable_mod.MemTable.ReadFinger.init(self.mem);
                var imm_finger = if (self.imm) |im| memtable_mod.MemTable.ReadFinger.init(im) else memtable_mod.MemTable.ReadFinger.init(self.mem);
                const allow_lockfree = (reader_slot != null);
                var deferred_misses: [max_io_wave + 128]BlockTarget = undefined;
                var deferred_count: usize = 0;
                const wave_limit: usize = @min(max_io_wave, @max(@as(usize, 16), self.opts.block_cache_size / (64 * 1024)));
                var batch_lf_active = allow_lockfree and self.block_cache.enterLockFreeRead(reader_slot);
                defer if (batch_lf_active) self.block_cache.exitLockFreeRead(reader_slot);
                var ki_base: usize = 0;

                while (ki_base < sorted_enc_u64s.len) {
                    if (batch_lf_active and self.block_cache.hasWaitingWriter()) {
                        self.block_cache.exitLockFreeRead(reader_slot);
                        batch_lf_active = false;
                    } else if (!batch_lf_active and allow_lockfree and !self.block_cache.hasWaitingWriter()) {
                        batch_lf_active = self.block_cache.enterLockFreeRead(reader_slot);
                    }
                    const kchunk = @min(@as(usize, 32), sorted_enc_u64s.len - ki_base);
                    var guesses: [32]GuessItem = undefined;
                    var gcount: usize = 0;
                    var fallback_u64s: [32]u64 = undefined;
                    var fcount: usize = 0;

                    // Stage 1a: 32-wide SSTable routing + 1-cycle inv_span guess + SLC point_index prefetch!
                    // Uses L2-resident MemTable atomic Bloom (~2ns) + zero-copy monotonic SkipList ReadFinger +
                    // inline lock-free L0 & upper-level (L1..L4) Bloom & DirectSlot lookup!
                    if (bottom_uniform_level) |ulv| {
                        const files = self.levels[ulv].items;
                        var fi = cursors[ulv];
                        const has_upper_levels = (active_count > 1);
                        const need_uk_buf = check_mem or (l0_ov_count > 0) or has_upper_levels;
                        var uk_mem: [20]u8 = undefined;
                        if (need_uk_buf) @memcpy(uk_mem[0..12], &prefix12);

                        const single_u1_fb: ?*const sstable_mod.SSTableReader = if (has_upper_levels and self.levels[active_levels[0]].items.len == 1) blk: {
                            const rr = self.fileReader(&self.levels[active_levels[0]].items[0]);
                            break :blk if (rr != null and rr.?.hasFastBloom()) rr else null;
                        } else null;

                        // Register-only 64-bit hash + 32-key Bloom prefetch (0 uk_mem writes, 0 store-to-load stalls!)
                        var mhs: [32]u64 = undefined;
                        if (need_fast_hash) {
                            for (0..kchunk) |j| {
                                const mh = bloom_mod.fastBloomHash64U20(pfx_h_a, pfx_h_b_lo, sorted_enc_u64s[ki_base + j]);
                                mhs[j] = mh;
                                if (check_mem) {
                                    if (has_mem) self.mem.prefetchBloom(mh);
                                    if (has_imm) self.imm.?.prefetchBloom(mh);
                                }
                                for (0..l0_ov_count) |idx| {
                                    if (l0_readers[idx]) |r0| r0.prefetchFastBloom(mh);
                                }
                                if (single_u1_fb) |r1| r1.prefetchFastBloom(mh);
                            }
                        }

                        var cur_r: ?*const sstable_mod.SSTableReader = if (fi < files.len) self.fileReader(&files[fi]) else null;
                        var cur_max_u64: u64 = if (cur_r) |rr| rr.max_u64 else 0;
                        var cur_min_u64: u64 = if (cur_r) |rr| rr.min_u64 else 0;

                        for (0..kchunk) |j| {
                            const ku64 = sorted_enc_u64s[ki_base + j];
                            if (need_uk_buf) {
                                const mh: u64 = if (need_fast_hash) mhs[j] else 0;
                                var uk_written = false;
                                if (check_mem) {
                                    var mem_hit = false;
                                    var mem_rd = false;
                                    if (has_mem and self.mem.mayContainPrehashedRelaxed(mh)) {
                                        std.mem.writeInt(u64, uk_mem[12..20], ku64, .big);
                                        uk_written = true;
                                        const mr = try self.mem.getZeroCopyWithFingerPrehashed(allocator, &uk_mem, snap, &mem_finger);
                                        if (mr.range_del_seq > 0) {
                                            if (mr.owned) if (mr.value) |v| allocator.free(v);
                                            mem_rd = true;
                                        } else if (mr.found) {
                                            defer if (mr.owned) if (mr.value) |v| allocator.free(v);
                                            if (!mr.deleted) if (mr.value) |v| try onFound(ctx, v);
                                            mem_hit = true;
                                        }
                                    }
                                    if (!mem_hit and !mem_rd and has_imm and self.imm.?.mayContainPrehashedRelaxed(mh)) {
                                        if (!uk_written) {
                                            std.mem.writeInt(u64, uk_mem[12..20], ku64, .big);
                                            uk_written = true;
                                        }
                                        const ir = try self.imm.?.getZeroCopyWithFingerPrehashed(allocator, &uk_mem, snap, &imm_finger);
                                        if (ir.range_del_seq > 0) {
                                            if (ir.owned) if (ir.value) |v| allocator.free(v);
                                            mem_rd = true;
                                        } else if (ir.found) {
                                            defer if (ir.owned) if (ir.value) |v| allocator.free(v);
                                            if (!ir.deleted) if (ir.value) |v| try onFound(ctx, v);
                                            mem_hit = true;
                                        }
                                    }
                                    if (mem_rd) {
                                        fallback_u64s[fcount] = ku64;
                                        fcount += 1;
                                        continue;
                                    }
                                    if (mem_hit) continue;
                                }

                                var kh: u32 = 0;
                                if (need_bloom_hash) {
                                    if (!uk_written) {
                                        std.mem.writeInt(u64, uk_mem[12..20], ku64, .big);
                                        uk_written = true;
                                    }
                                    kh = @import("bloom.zig").fnv1a32Continue(fnv_pfx12, uk_mem[12..20]);
                                }

                                if (l0_ov_count > 0) {
                                    var resolved_l0 = false;
                                    var idx: usize = l0_ov_count;
                                    while (idx > 0) {
                                        idx -= 1;
                                        const fm0 = &self.levels[0].items[l0_ov_idx[idx]];
                                        if (fm0.has_range_deletes) {
                                            fallback_u64s[fcount] = ku64;
                                            fcount += 1;
                                            resolved_l0 = true;
                                            break;
                                        }
                                        if (l0_readers[idx]) |r0| {
                                            if (r0.hasFastBloom()) {
                                                if (!r0.mayContainFastHash(mh)) continue;
                                            } else if (!r0.mayContainBloomHash(kh)) continue;
                                            if (!uk_written) {
                                                std.mem.writeInt(u64, uk_mem[12..20], ku64, .big);
                                                uk_written = true;
                                            }
                                            const is_u20 = l0_is_u20[idx];
                                            if (is_u20) {
                                                if (ku64 < r0.min_u64 or ku64 > r0.max_u64) continue;
                                            } else {
                                                if (std.mem.order(u8, &uk_mem, fm0.smallest.user_key) == .lt or
                                                    std.mem.order(u8, &uk_mem, fm0.largest.user_key) == .gt) continue;
                                            }
                                            switch (try self.tryVisitSingleSstLockFree(r0, &uk_mem, ku64, is_u20, snap, l0_older_max_seq[idx], reader_slot, batch_lf_active, ctx, onFound)) {
                                                .found, .deleted => {
                                                    resolved_l0 = true;
                                                    break;
                                                },
                                                .not_in_sst => continue,
                                                .need_fallback => {
                                                    fallback_u64s[fcount] = ku64;
                                                    fcount += 1;
                                                    resolved_l0 = true;
                                                    break;
                                                },
                                            }
                                        } else {
                                            if (!uk_written) {
                                                std.mem.writeInt(u64, uk_mem[12..20], ku64, .big);
                                                uk_written = true;
                                            }
                                            if (std.mem.order(u8, &uk_mem, fm0.smallest.user_key) == .lt or
                                                std.mem.order(u8, &uk_mem, fm0.largest.user_key) == .gt) continue;
                                            fallback_u64s[fcount] = ku64;
                                            fcount += 1;
                                            resolved_l0 = true;
                                            break;
                                        }
                                    }
                                    if (resolved_l0) continue;
                                }

                                if (has_upper_levels) {
                                    var resolved_upper = false;
                                    for (active_levels[0 .. active_count - 1], 0..) |lv, li| {
                                        const ufiles = self.levels[lv].items;
                                        if (upper_all_u20[li]) {
                                            var ur: *const sstable_mod.SSTableReader = undefined;
                                            if (ufiles.len == 1) {
                                                ur = self.fileReader(&ufiles[0]).?;
                                                if (ur.hasFastBloom()) {
                                                    if (!ur.mayContainFastHash(mh)) continue;
                                                } else if (!ur.mayContainBloomHash(kh)) continue;
                                                if (ku64 < ur.min_u64 or ku64 > ur.max_u64) continue;
                                            } else {
                                                var ufi = cursors[lv];
                                                while (ufi < ufiles.len and ku64 > self.fileReader(&ufiles[ufi]).?.max_u64) {
                                                    ufi += 1;
                                                    if (ufi < ufiles.len and ku64 > self.fileReader(&ufiles[ufi]).?.max_u64) {
                                                        var lo: usize = ufi;
                                                        var hi: usize = ufiles.len;
                                                        while (lo < hi) {
                                                            const mid = lo + ((hi - lo) >> 1);
                                                            if (self.fileReader(&ufiles[mid]).?.max_u64 < ku64) {
                                                                lo = mid + 1;
                                                            } else {
                                                                hi = mid;
                                                            }
                                                        }
                                                        ufi = lo;
                                                        break;
                                                    }
                                                }
                                                cursors[lv] = ufi;
                                                if (ufi >= ufiles.len) continue;
                                                ur = self.fileReader(&ufiles[ufi]).?;
                                                if (ku64 < ur.min_u64) continue;
                                                if (ur.hasFastBloom()) {
                                                    if (!ur.mayContainFastHash(mh)) continue;
                                                } else if (!ur.mayContainBloomHash(kh)) continue;
                                            }
                                            if (!uk_written) {
                                                std.mem.writeInt(u64, uk_mem[12..20], ku64, .big);
                                                uk_written = true;
                                            }
                                            switch (try self.tryVisitSingleSstLockFree(ur, &uk_mem, ku64, true, snap, level_lower_max_seq[li], reader_slot, batch_lf_active, ctx, onFound)) {
                                                .found, .deleted => {
                                                    resolved_upper = true;
                                                    break;
                                                },
                                                .not_in_sst => continue,
                                                .need_fallback => {
                                                    fallback_u64s[fcount] = ku64;
                                                    fcount += 1;
                                                    resolved_upper = true;
                                                    break;
                                                },
                                            }
                                        } else {
                                            if (!uk_written) {
                                                std.mem.writeInt(u64, uk_mem[12..20], ku64, .big);
                                                uk_written = true;
                                            }
                                            var ufi = cursors[lv];
                                            if (ufi < ufiles.len and std.mem.order(u8, &uk_mem, ufiles[ufi].largest.user_key) == .gt) {
                                                ufi += 1;
                                                if (ufi < ufiles.len and std.mem.order(u8, &uk_mem, ufiles[ufi].largest.user_key) == .gt) {
                                                    var lo: usize = ufi;
                                                    var hi: usize = ufiles.len;
                                                    while (lo < hi) {
                                                        const mid = lo + ((hi - lo) >> 1);
                                                        if (std.mem.order(u8, ufiles[mid].largest.user_key, &uk_mem) == .lt) {
                                                            lo = mid + 1;
                                                        } else {
                                                            hi = mid;
                                                        }
                                                    }
                                                    ufi = lo;
                                                }
                                                cursors[lv] = ufi;
                                            }
                                            if (ufi >= ufiles.len) continue;
                                            const ufm = &ufiles[ufi];
                                            const ur = self.fileReader(ufm) orelse continue;
                                            if (ur.hasFastBloom()) {
                                                if (!ur.mayContainFastHash(mh)) continue;
                                            } else if (!ur.mayContainBloomHash(kh)) continue;
                                            if (std.mem.order(u8, &uk_mem, ufm.smallest.user_key) == .lt) continue;
                                            const is_u20 = ur.uniform_20b_prefix and std.mem.eql(u8, &ur.prefix12, &prefix12);
                                            switch (try self.tryVisitSingleSstLockFree(ur, &uk_mem, ku64, is_u20, snap, level_lower_max_seq[li], reader_slot, batch_lf_active, ctx, onFound)) {
                                                .found, .deleted => {
                                                    resolved_upper = true;
                                                    break;
                                                },
                                                .not_in_sst => continue,
                                                .need_fallback => {
                                                    fallback_u64s[fcount] = ku64;
                                                    fcount += 1;
                                                    resolved_upper = true;
                                                    break;
                                                },
                                            }
                                        }
                                    }
                                    if (resolved_upper) continue;
                                }
                            }
                            if (cur_r != null and ku64 > cur_max_u64) {
                                while (fi < files.len) {
                                    const r = self.fileReader(&files[fi]).?;
                                    if (ku64 <= r.max_u64) break;
                                    fi += 1;
                                    if (fi < files.len and ku64 > self.fileReader(&files[fi]).?.max_u64) {
                                        var lo: usize = fi;
                                        var hi: usize = files.len;
                                        while (lo < hi) {
                                            const mid = lo + ((hi - lo) >> 1);
                                            if (self.fileReader(&files[mid]).?.max_u64 < ku64) {
                                                lo = mid + 1;
                                            } else {
                                                hi = mid;
                                            }
                                        }
                                        fi = lo;
                                        break;
                                    }
                                }
                                if (fi < files.len) {
                                    const rr = self.fileReader(&files[fi]).?;
                                    cur_r = rr;
                                    cur_max_u64 = rr.max_u64;
                                    cur_min_u64 = rr.min_u64;
                                } else {
                                    cur_r = null;
                                }
                            }
                            const r = cur_r orelse continue;
                            if (ku64 < cur_min_u64 or r.point_index.len == 0) continue;
                            const guess = r.pointIndexGuessU64(ku64);
                            @prefetch(&r.point_index[guess], .{ .rw = .read, .locality = 1, .cache = .data });
                            guesses[gcount] = .{ .reader = r, .guess = guess, .key_u64 = ku64 };
                            gcount += 1;
                        }
                        cursors[ulv] = fi;
                    } else {
                        var uk_buf: [20]u8 = undefined;
                        @memcpy(uk_buf[0..12], &prefix12);
                        for (0..kchunk) |j| {
                            const ku64 = sorted_enc_u64s[ki_base + j];
                            std.mem.writeInt(u64, uk_buf[12..20], ku64, .big);
                            const uk: []const u8 = &uk_buf;
                            const mh: u64 = if (need_fast_hash) bloom_mod.fastBloomHash64(uk) else 0;
                            if (check_mem) {
                                var mem_hit = false;
                                var mem_rd = false;
                                if (has_mem and self.mem.mayContainPrehashedRelaxed(mh)) {
                                    const mr = try self.mem.getZeroCopyWithFingerPrehashed(allocator, uk, snap, &mem_finger);
                                    if (mr.range_del_seq > 0) {
                                        if (mr.owned) if (mr.value) |v| allocator.free(v);
                                        mem_rd = true;
                                    } else if (mr.found) {
                                        defer if (mr.owned) if (mr.value) |v| allocator.free(v);
                                        if (!mr.deleted) if (mr.value) |v| try onFound(ctx, v);
                                        mem_hit = true;
                                    }
                                }
                                if (!mem_hit and !mem_rd and has_imm and self.imm.?.mayContainPrehashedRelaxed(mh)) {
                                    const ir = try self.imm.?.getZeroCopyWithFingerPrehashed(allocator, uk, snap, &imm_finger);
                                    if (ir.range_del_seq > 0) {
                                        if (ir.owned) if (ir.value) |v| allocator.free(v);
                                        mem_rd = true;
                                    } else if (ir.found) {
                                        defer if (ir.owned) if (ir.value) |v| allocator.free(v);
                                        if (!ir.deleted) if (ir.value) |v| try onFound(ctx, v);
                                        mem_hit = true;
                                    }
                                }
                                if (mem_rd) {
                                    fallback_u64s[fcount] = ku64;
                                    fcount += 1;
                                    continue;
                                }
                                if (mem_hit) continue;
                            }
                            const kh: u32 = if (need_bloom_hash) @import("bloom.zig").fnv1a32Continue(fnv_pfx12, uk[12..20]) else 0;
                            if (l0_ov_count > 0) {
                                var resolved_l0 = false;
                                var idx: usize = l0_ov_count;
                                while (idx > 0) {
                                    idx -= 1;
                                    const fm0 = &self.levels[0].items[l0_ov_idx[idx]];
                                    if (!fm0.has_range_deletes) {
                                        if (l0_readers[idx]) |r0| {
                                            if (r0.hasFastBloom()) {
                                                if (!r0.mayContainFastHash(mh)) continue;
                                            } else if (!r0.mayContainBloomHash(kh)) continue;
                                            if (std.mem.order(u8, uk, fm0.smallest.user_key) == .lt or
                                                std.mem.order(u8, uk, fm0.largest.user_key) == .gt) continue;
                                            const is_u20 = l0_is_u20[idx];
                                            switch (try self.tryVisitSingleSstLockFree(r0, uk, ku64, is_u20, snap, l0_older_max_seq[idx], reader_slot, batch_lf_active, ctx, onFound)) {
                                                .found, .deleted => {
                                                    resolved_l0 = true;
                                                    break;
                                                },
                                                .not_in_sst => continue,
                                                .need_fallback => {},
                                            }
                                        }
                                    } else {
                                        if (std.mem.order(u8, uk, fm0.smallest.user_key) == .lt) continue;
                                    }
                                    fallback_u64s[fcount] = ku64;
                                    fcount += 1;
                                    resolved_l0 = true;
                                    break;
                                }
                                if (resolved_l0) continue;
                            }

                            var bottom_reader: ?*const sstable_mod.SSTableReader = null;
                            var resolved_level = false;
                            for (active_levels[0..active_count], 0..) |lv, li| {
                                const files = self.levels[lv].items;
                                var fi = cursors[lv];
                                if (fi < files.len and std.mem.order(u8, uk, files[fi].largest.user_key) == .gt) {
                                    fi += 1;
                                    if (fi < files.len and std.mem.order(u8, uk, files[fi].largest.user_key) == .gt) {
                                        var lo: usize = fi;
                                        var hi: usize = files.len;
                                        while (lo < hi) {
                                            const mid = lo + ((hi - lo) >> 1);
                                            if (std.mem.order(u8, files[mid].largest.user_key, uk) == .lt) {
                                                lo = mid + 1;
                                            } else {
                                                hi = mid;
                                            }
                                        }
                                        fi = lo;
                                    }
                                    cursors[lv] = fi;
                                }
                                if (fi >= files.len) continue;
                                const fm = &files[fi];
                                const r = self.fileReader(fm) orelse continue;
                                if (li + 1 < active_count) {
                                    if (r.hasFastBloom()) {
                                        if (!r.mayContainFastHash(mh)) continue;
                                    } else if (!r.mayContainBloomHash(kh)) continue;
                                    if (std.mem.order(u8, uk, fm.smallest.user_key) == .lt) continue;
                                    const is_u20 = r.uniform_20b_prefix and std.mem.eql(u8, &r.prefix12, &prefix12);
                                    switch (try self.tryVisitSingleSstLockFree(r, uk, ku64, is_u20, snap, level_lower_max_seq[li], reader_slot, batch_lf_active, ctx, onFound)) {
                                        .found, .deleted => {
                                            resolved_level = true;
                                            break;
                                        },
                                        .not_in_sst => continue,
                                        .need_fallback => {
                                            fallback_u64s[fcount] = ku64;
                                            fcount += 1;
                                            resolved_level = true;
                                            break;
                                        },
                                    }
                                } else {
                                    if (std.mem.order(u8, uk, fm.smallest.user_key) == .lt) continue;
                                    bottom_reader = r;
                                }
                            }
                            if (!resolved_level) {
                                if (bottom_reader) |r| {
                                    if (r.point_index.len > 0) {
                                        const guess = if (r.uniform_20b_prefix and std.mem.eql(u8, &r.prefix12, &prefix12))
                                            r.pointIndexGuessU64(ku64)
                                        else
                                            r.pointIndexGuess(uk);
                                        @prefetch(&r.point_index[guess], .{ .rw = .read, .locality = 1, .cache = .data });
                                        guesses[gcount] = .{ .reader = r, .guess = guess, .key_u64 = ku64 };
                                        gcount += 1;
                                    }
                                }
                            }
                        }
                    }

                    // Stage 1b: 32-wide exact block + est_frac resolution (leaves point_index[blk_idx] hot in L1!)
                    var targets: [32]BlockTarget = undefined;
                    var tcount: usize = 0;
                    for (guesses[0..gcount]) |g| {
                        const blk_idx = if (g.reader.uniform_20b_prefix and std.mem.eql(u8, &g.reader.prefix12, &prefix12))
                            g.reader.pointIndexSeekU64FromGuess(g.key_u64, g.guess)
                        else blk: {
                            var uk_buf: [20]u8 = undefined;
                            @memcpy(uk_buf[0..12], &prefix12);
                            std.mem.writeInt(u64, uk_buf[12..20], g.key_u64, .big);
                            break :blk g.reader.pointIndexSeekFromGuess(&uk_buf, g.guess);
                        };
                        if (blk_idx < g.reader.point_index.len) {
                            const ef = if (g.reader.uniform_20b_prefix and std.mem.eql(u8, &g.reader.prefix12, &prefix12))
                                g.reader.estimateBlockFracU64(blk_idx, g.key_u64)
                            else blk: {
                                var uk_buf: [20]u8 = undefined;
                                @memcpy(uk_buf[0..12], &prefix12);
                                std.mem.writeInt(u64, uk_buf[12..20], g.key_u64, .big);
                                break :blk g.reader.estimateBlockFrac(blk_idx, &uk_buf);
                            };
                            targets[tcount] = .{ .reader = g.reader, .blk_idx = blk_idx, .key_u64 = g.key_u64, .est_frac = ef };
                            tcount += 1;
                        }
                    }

                    // Stage 2: 32-wide lock-free 1-cache-line ZFB1 direct lookup!
                    if (tcount > 0) {
                        var need_miss: [32]bool = @splat(false);
                        var need_next_blk: [32]bool = @splat(false);

                        if (batch_lf_active or (allow_lockfree and self.block_cache.enterLockFreeRead(reader_slot))) {
                            if (!batch_lf_active) batch_lf_active = true;
                            {
                                var resolved: [32]ResolvedSlot = @splat(.none);
                                var direct_hits: u64 = 0;

                                // Sub-loop 2a: load cached_slot from L1 (.monotonic + single acquire fence) + fire 1-cache-line ZFB1 prefetch!
                                for (0..tcount) |j| {
                                    const t = targets[j];
                                    const p_direct = t.reader.point_index[t.blk_idx].cached_slot.load(.monotonic);
                                    switch (cache_mod.BlockCache.unpackDirectSlot(p_direct)) {
                                        .zfb => |z| {
                                            direct_hits += 1;
                                            const est_idx = @min(z.count - 1, (@as(usize, t.est_frac) * z.count) >> 8);
                                            const stride = 8 + z.vlen;
                                            const off = est_idx * stride;
                                            const eptr = z.entries_ptr + off;
                                            @prefetch(eptr, .{ .rw = .read, .locality = 1, .cache = .data });
                                            if (((@intFromPtr(eptr) & (cpu_cache_line - 1)) + stride) > cpu_cache_line) {
                                                @prefetch(eptr + cpu_cache_line, .{ .rw = .read, .locality = 1, .cache = .data });
                                            }
                                            resolved[j] = .{ .zfb = .{
                                                .entries_ptr = z.entries_ptr,
                                                .count = z.count,
                                                .vlen = z.vlen,
                                                .est_idx = est_idx,
                                            } };
                                        },
                                        .zfb2 => |z2| {
                                            direct_hits += 1;
                                            const est_idx = @min(z2.count - 1, (@as(usize, t.est_frac) * z2.count) >> 8);
                                            @prefetch(z2.base_ptr, .{ .rw = .read, .locality = 1, .cache = .data });
                                            @prefetch(z2.base_ptr + @import("block.zig").zfb_header_size + est_idx * 12, .{ .rw = .read, .locality = 1, .cache = .data });
                                            resolved[j] = .{ .zfb2 = .{
                                                .base_ptr = z2.base_ptr,
                                                .count = z2.count,
                                                .est_idx = est_idx,
                                            } };
                                        },
                                        .zfb3 => |z3| {
                                            direct_hits += 1;
                                            const d = cache_mod.BlockCache.unpackDirectSlice(p_direct).?;
                                            const est_idx = @min(z3.count - 1, (@as(usize, t.est_frac) * z3.count) >> 8);
                                            @prefetch(z3.base_ptr, .{ .rw = .read, .locality = 1, .cache = .data });
                                            @prefetch(z3.base_ptr + z3.dir_off + est_idx * 16, .{ .rw = .read, .locality = 1, .cache = .data });
                                            resolved[j] = .{ .raw = d };
                                        },
                                        .raw => |d| {
                                            direct_hits += 1;
                                            if (d.len > 0) {
                                                const est_off: usize = (@as(usize, t.est_frac) * d.len) >> 8;
                                                const clamped = @min(est_off, d.len - 1);
                                                if (d.len > 64) @prefetch(d.ptr + d.len - 64, .{ .rw = .read, .locality = 1, .cache = .data });
                                                @prefetch(d.ptr + clamped, .{ .rw = .read, .locality = 1, .cache = .data });
                                            }
                                            resolved[j] = .{ .raw = d };
                                        },
                                        .empty => {
                                            if (self.block_cache.getLockFreeSlice(
                                                t.reader.file_num,
                                                t.reader.point_index_cold[t.blk_idx].offset,
                                                reader_slot,
                                            )) |d| {
                                                if (d.len > 0) {
                                                    const est_off: usize = (@as(usize, t.est_frac) * d.len) >> 8;
                                                    const clamped = @min(est_off, d.len - 1);
                                                    if (d.len > 64) @prefetch(d.ptr + d.len - 64, .{ .rw = .read, .locality = 1, .cache = .data });
                                                    @prefetch(d.ptr + clamped, .{ .rw = .read, .locality = 1, .cache = .data });
                                                }
                                                resolved[j] = .{ .raw = d };
                                            } else {
                                                need_miss[j] = true;
                                            }
                                        },
                                    }
                                }
                                if (direct_hits > 0) {
                                    acquireBarrier();
                                    self.block_cache.recordDirectHits(reader_slot, direct_hits);
                                }

                                // Sub-loop 2b: O(1) 1-cache-line ZFB1 value extraction (+ 2-stage ZFB2 payload prefetch for variable-length values)!
                                var uk_buf: [20]u8 = undefined;
                                @memcpy(uk_buf[0..12], &prefix12);
                                var deferred_vals: [32]?[]const u8 = @splat(null);
                                var has_deferred_vals = false;
                                for (0..tcount) |j| {
                                    const t = targets[j];
                                    switch (resolved[j]) {
                                        .none => continue,
                                        .zfb => |z| {
                                            if (snap >= t.reader.meta.max_seq) {
                                                if (@import("block.zig").lookupZfbDirect(z.entries_ptr, z.count, z.vlen, t.key_u64, z.est_idx)) |val| {
                                                    try onFound(ctx, val);
                                                }
                                            } else {
                                                if (@import("block.zig").lookupZfbWithSnap(z.entries_ptr, z.count, z.vlen, t.key_u64, z.est_idx, snap)) |val| {
                                                    try onFound(ctx, val);
                                                }
                                            }
                                        },
                                        .zfb2 => |z2| {
                                            switch (@import("block.zig").lookupZfb2Direct(z2.base_ptr, z2.count, &prefix12, t.key_u64, snap, false, z2.est_idx)) {
                                                .found => |f| {
                                                    if (!f.deleted) {
                                                        deferred_vals[j] = f.value;
                                                        has_deferred_vals = true;
                                                        if (f.value.len > 0) {
                                                            @prefetch(f.value.ptr, .{ .rw = .read, .locality = 1, .cache = .data });
                                                            if (f.value.len > 48) {
                                                                @prefetch(f.value.ptr + 64, .{ .rw = .read, .locality = 1, .cache = .data });
                                                            }
                                                        }
                                                    }
                                                },
                                                .passed => {},
                                                .not_found => need_next_blk[j] = true,
                                            }
                                        },
                                        .raw => |data| {
                                            std.mem.writeInt(u64, uk_buf[12..20], t.key_u64, .big);
                                            if (@import("block.zig").findPointInternalKeyWithHint(data, &uk_buf, snap, t.est_frac)) |fp| {
                                                switch (fp) {
                                                    .found => |f| {
                                                        if (!f.deleted) {
                                                            deferred_vals[j] = f.value;
                                                            has_deferred_vals = true;
                                                            if (f.value.len > 0) {
                                                                @prefetch(f.value.ptr, .{ .rw = .read, .locality = 1, .cache = .data });
                                                                if (f.value.len > 48) {
                                                                    @prefetch(f.value.ptr + 64, .{ .rw = .read, .locality = 1, .cache = .data });
                                                                }
                                                            }
                                                        }
                                                    },
                                                    .passed => {},
                                                    .not_found => need_next_blk[j] = true,
                                                }
                                            } else |err| {
                                                if (err != error.KeyTooLongForFastPath) return err;
                                                need_next_blk[j] = true;
                                            }
                                        },
                                    }
                                }
                                if (has_deferred_vals) {
                                    for (0..tcount) |j| {
                                        if (deferred_vals[j]) |val| try onFound(ctx, val);
                                    }
                                }
                            }
                        } else {
                            var sub_base: usize = 0;
                            while (sub_base < tcount) {
                                const sub_chunk = @min(@as(usize, 8), tcount - sub_base);
                                var fnums: [8]u64 = undefined;
                                var offs: [8]u64 = undefined;
                                for (0..sub_chunk) |j| {
                                    const t = targets[sub_base + j];
                                    fnums[j] = t.reader.file_num;
                                    offs[j] = t.reader.point_index_cold[t.blk_idx].offset;
                                }

                                const BatchState = struct {
                                    prefix12: [12]u8,
                                    targets: []const BlockTarget,
                                    snap: u64,
                                    user_ctx: @TypeOf(ctx),
                                    need_miss: []bool,
                                    need_next_blk: []bool,

                                    fn run(st: *@This(), hits: []const cache_mod.BlockCache.BatchHit) !void {
                                        var uk_b: [20]u8 = undefined;
                                        @memcpy(uk_b[0..12], &st.prefix12);
                                        for (hits, 0..) |h, j| {
                                            const data = h.data orelse {
                                                st.need_miss[j] = true;
                                                continue;
                                            };
                                            const t = st.targets[j];
                                            std.mem.writeInt(u64, uk_b[12..20], t.key_u64, .big);
                                            if (@import("block.zig").findPointInternalKeyWithHint(data, &uk_b, st.snap, t.est_frac)) |fp| {
                                                switch (fp) {
                                                    .found => |f| {
                                                        if (!f.deleted) try onFound(st.user_ctx, f.value);
                                                    },
                                                    .passed => {},
                                                    .not_found => st.need_next_blk[j] = true,
                                                }
                                            } else |err| {
                                                if (err != error.KeyTooLongForFastPath) return err;
                                                st.need_next_blk[j] = true;
                                            }
                                        }
                                    }
                                };
                                var bst = BatchState{
                                    .prefix12 = prefix12,
                                    .targets = targets[sub_base .. sub_base + sub_chunk],
                                    .snap = snap,
                                    .user_ctx = ctx,
                                    .need_miss = need_miss[sub_base .. sub_base + sub_chunk],
                                    .need_next_blk = need_next_blk[sub_base .. sub_base + sub_chunk],
                                };
                                try self.block_cache.visitBatch8(fnums[0..sub_chunk], offs[0..sub_chunk], reader_slot, &bst, BatchState.run);
                                sub_base += sub_chunk;
                            }
                        }

                        // Defer cache misses for deduplicated parallel NVMe fan-out; handle continuations inline!
                        var uk_b2: [20]u8 = undefined;
                        @memcpy(uk_b2[0..12], &prefix12);
                        for (0..tcount) |j| {
                            const t = targets[j];
                            if (need_miss[j]) {
                                deferred_misses[deferred_count] = t;
                                deferred_count += 1;
                                if (deferred_count >= wave_limit) {
                                    if (batch_lf_active) {
                                        self.block_cache.exitLockFreeRead(reader_slot);
                                        batch_lf_active = false;
                                    }
                                    try self.flushDeferredIntMisses(allocator, &prefix12, deferred_misses[0..deferred_count], snap, reader_slot, ctx, onFound);
                                    deferred_count = 0;
                                }
                            } else if (need_next_blk[j]) {
                                std.mem.writeInt(u64, uk_b2[12..20], t.key_u64, .big);
                                if (t.blk_idx + 1 < t.reader.point_index.len and std.mem.order(u8, t.reader.pointIndexKey(t.blk_idx), &uk_b2) != .gt) {
                                    if (batch_lf_active) {
                                        self.block_cache.exitLockFreeRead(reader_slot);
                                        batch_lf_active = false;
                                    }
                                    try t.reader.visitBlockAt(allocator, t.blk_idx + 1, &uk_b2, snap, self.block_cache, reader_slot, ctx, onFound);
                                }
                            }
                        }
                    }

                    if (fcount > 0) {
                        if (batch_lf_active) {
                            self.block_cache.exitLockFreeRead(reader_slot);
                            batch_lf_active = false;
                        }
                        var uk_fb: [20]u8 = undefined;
                        @memcpy(uk_fb[0..12], &prefix12);
                        for (fallback_u64s[0..fcount]) |ku64| {
                            std.mem.writeInt(u64, uk_fb[12..20], ku64, .big);
                            if (try self.getPinnedLocked(allocator, &uk_fb, snap)) |pin_val| {
                                var pin = pin_val;
                                defer pin.release();
                                try onFound(ctx, pin.value);
                            }
                        }
                    }

                    ki_base += kchunk;
                }
                if (deferred_count > 0) {
                    if (batch_lf_active) {
                        self.block_cache.exitLockFreeRead(reader_slot);
                        batch_lf_active = false;
                    }
                    try self.flushDeferredIntMisses(allocator, &prefix12, deferred_misses[0..deferred_count], snap, reader_slot, ctx, onFound);
                }
                return;
            }
        }

        var uk_gen: [20]u8 = undefined;
        @memcpy(uk_gen[0..12], &prefix12);
        for (sorted_enc_u64s) |ku64| {
            std.mem.writeInt(u64, uk_gen[12..20], ku64, .big);
            if (try self.getPinnedLocked(allocator, &uk_gen, snap)) |pin_val| {
                var pin = pin_val;
                defer pin.release();
                try onFound(ctx, pin.value);
            }
        }
    }

    /// 16-wide pipelined batched visitor for arbitrary sorted, deduplicated variable-length keys
    /// (`VARCHAR`, `TEXT`, `UUID`, composite PKs): live `MemTable`/`imm` aware, 16-byte hot SLC
    /// `point_index` prefetch, lock-free `DirectSlot` lookup (0 `AutoHashMap` probes!), and targeted
    /// intra-block prefetch!
    pub fn multiVisitSortedVarKeysWithSlot(
        self: *LSMTree,
        allocator: std.mem.Allocator,
        sorted_keys: []const []const u8,
        snapshot_in: u64,
        reader_slot: ?usize,
        ctx: anytype,
        comptime onFound: fn (@TypeOf(ctx), []const u8) anyerror!void,
    ) !void {
        if (sorted_keys.len == 0) return;

        var used_slot = false;
        if (reader_slot) |sidx| {
            self.reader_slots[sidx].active.store(1, .seq_cst);
            if (self.writer_waiting.load(.seq_cst) == 0) {
                used_slot = true;
            } else {
                self.reader_slots[sidx].active.store(0, .release);
                self.mu.lockSharedUncancelable(self.io);
            }
        } else {
            self.mu.lockSharedUncancelable(self.io);
        }
        defer {
            if (used_slot) {
                self.reader_slots[reader_slot.?].active.store(0, .release);
            } else {
                self.mu.unlockShared(self.io);
            }
        }

        const snap = @min(snapshot_in, self.seq_num.load(.acquire));
        const min_k = sorted_keys[0];
        const max_k = sorted_keys[sorted_keys.len - 1];
        const has_mem = (self.mem.count() > 0);
        const has_imm = (self.imm != null);
        const check_mem = has_mem or has_imm;

        if (!self.has_any_range_deletes.load(.acquire)) {
            var l0_ov_idx: [32]usize = undefined;
            var l0_ov_count: usize = 0;
            var l0_too_many = false;
            for (self.levels[0].items, 0..) |*fm, idx| {
                if (std.mem.order(u8, max_k, fm.smallest.user_key) == .lt) continue;
                if (!fm.has_range_deletes and std.mem.order(u8, min_k, fm.largest.user_key) == .gt) continue;
                if (l0_ov_count < l0_ov_idx.len) {
                    l0_ov_idx[l0_ov_count] = idx;
                    l0_ov_count += 1;
                } else {
                    l0_too_many = true;
                    break;
                }
            }

            if (!l0_too_many) {
                var active_levels: [options_mod.max_levels]usize = undefined;
                var active_count: usize = 0;
                for (1..options_mod.max_levels) |lv| {
                    const files = self.levels[lv].items;
                    if (files.len == 0) continue;
                    if (std.mem.order(u8, max_k, files[0].smallest.user_key) == .lt) continue;
                    if (std.mem.order(u8, min_k, files[files.len - 1].largest.user_key) == .gt) continue;
                    active_levels[active_count] = lv;
                    active_count += 1;
                }

                var level_max_seq: [options_mod.max_levels]u64 = @splat(0);
                for (active_levels[0..active_count], 0..) |lv, li| {
                    var mx: u64 = 0;
                    for (self.levels[lv].items) |*fm| {
                        if (fm.max_seq > mx) mx = fm.max_seq;
                    }
                    level_max_seq[li] = mx;
                }
                var level_lower_max_seq: [options_mod.max_levels]u64 = @splat(0);
                if (active_count > 1) {
                    var acc: u64 = 0;
                    var li: usize = active_count;
                    while (li > 0) {
                        li -= 1;
                        level_lower_max_seq[li] = acc;
                        if (level_max_seq[li] > acc) acc = level_max_seq[li];
                    }
                }
                const all_active_max_seq: u64 = if (active_count > 0) @max(level_max_seq[0], level_lower_max_seq[0]) else 0;

                const batch_has_pfx12 = (min_k.len >= 12 and max_k.len >= 12 and std.mem.eql(u8, min_k[0..12], max_k[0..12]));
                var batch_pfx12: [12]u8 = @splat(0);
                if (batch_has_pfx12) @memcpy(&batch_pfx12, min_k[0..12]);

                var l0_readers: [32]?*const sstable_mod.SSTableReader = @splat(null);
                var l0_older_max_seq: [32]u64 = @splat(all_active_max_seq);
                var l0_same_pfx12: [32]bool = @splat(false);
                var need_bloom_hash = false;
                var need_fast_hash = check_mem;
                {
                    var run_max: u64 = all_active_max_seq;
                    for (l0_ov_idx[0..l0_ov_count], 0..) |l0i, idx| {
                        const fm0 = &self.levels[0].items[l0i];
                        const r0 = self.fileReader(fm0);
                        l0_readers[idx] = r0;
                        l0_older_max_seq[idx] = run_max;
                        if (r0) |rr| {
                            if (rr.hasFastBloom()) need_fast_hash = true else need_bloom_hash = true;
                            if (batch_has_pfx12 and !fm0.has_range_deletes) {
                                l0_same_pfx12[idx] = rr.shared_pfx12 and std.mem.eql(u8, &rr.prefix12, &batch_pfx12);
                            }
                        } else {
                            need_bloom_hash = true;
                        }
                        if (fm0.max_seq > run_max) run_max = fm0.max_seq;
                    }
                }
                if (active_count > 1) {
                    for (active_levels[0 .. active_count - 1]) |lv| {
                        for (self.levels[lv].items) |*fm| {
                            if (self.fileReader(fm)) |r| {
                                if (r.hasFastBloom()) need_fast_hash = true else need_bloom_hash = true;
                            } else {
                                need_bloom_hash = true;
                            }
                        }
                    }
                }
                const batch_fnv_seed: u32 = if (need_bloom_hash and batch_has_pfx12) @import("bloom.zig").fnv1a32(&batch_pfx12) else 0;

                var level_all_same_pfx12: [options_mod.max_levels]bool = @splat(false);
                if (batch_has_pfx12) {
                    for (active_levels[0..active_count], 0..) |lv, li| {
                        var all_match = true;
                        for (self.levels[lv].items) |*fm| {
                            const r = self.fileReader(fm) orelse {
                                all_match = false;
                                break;
                            };
                            if (!r.shared_pfx12 or !std.mem.eql(u8, &r.prefix12, &batch_pfx12)) {
                                all_match = false;
                                break;
                            }
                        }
                        level_all_same_pfx12[li] = all_match;
                    }
                }

                const GuessItem = struct {
                    reader: *const sstable_mod.SSTableReader,
                    pg: sstable_mod.SSTableReader.PointBoundedGuess,
                    key_idx: usize,
                };
                const BlockTarget = VarBlockTarget;

                const VarResolvedSlot = union(enum) {
                    none,
                    zfb3: struct {
                        base_ptr: [*]const u8,
                        count: usize,
                        dir_off: usize,
                    },
                    raw: []const u8,
                };
                const ChunkSlot = struct {
                    guesses: [32]GuessItem = undefined,
                    gcount: usize = 0,
                    targets: [32]BlockTarget = undefined,
                    tcount: usize = 0,
                    resolved: [32]VarResolvedSlot = @splat(.none),
                    z3_probes: [32]@import("block.zig").Zfb3PreparedProbe = @splat(.passed),
                    need_miss: [32]bool = @splat(false),
                };

                var cursors: [options_mod.max_levels]usize = @splat(0);
                var mem_finger = memtable_mod.MemTable.ReadFinger.init(self.mem);
                var imm_finger = if (self.imm) |im| memtable_mod.MemTable.ReadFinger.init(im) else memtable_mod.MemTable.ReadFinger.init(self.mem);
                const allow_lockfree = (reader_slot != null);
                var deferred_misses: [max_io_wave + 128]BlockTarget = undefined;
                var deferred_count: usize = 0;
                const wave_limit: usize = @min(max_io_wave, @max(@as(usize, 16), self.opts.block_cache_size / (64 * 1024)));
                var batch_lf_active = allow_lockfree and self.block_cache.enterLockFreeRead(reader_slot);
                defer if (batch_lf_active) self.block_cache.exitLockFreeRead(reader_slot);

                // 4-slot (4x32 = 128-key) modulo-scheduled software pipeline when lock-free DirectSlot is active!
                // Separates every DRAM @prefetch (Phase 0: point_index -> Phase 1: ZFB3 header/index -> Phase 2: Micro-Bucket -> Phase 3: decode)
                // by 3 full chunk phases (~1,300 ns of useful CPU work!) while keeping L1d footprint <= 26 KB and MSHRs <= 32-64 lines!
                var slots: [4]ChunkSlot = undefined;
                const num_chunks: usize = (sorted_keys.len + 31) >> 5;
                var base_step: usize = 0;

                while (base_step < num_chunks) {
                    if (!batch_lf_active and allow_lockfree and !self.block_cache.hasWaitingWriter()) {
                        batch_lf_active = self.block_cache.enterLockFreeRead(reader_slot);
                    }

                    // Fallback non-lockfree single-chunk path when a cache writer is actively evicting
                    if (!batch_lf_active) {
                        const ki_base = base_step * 32;
                        const kchunk = @min(@as(usize, 32), sorted_keys.len - ki_base);
                        for (sorted_keys[ki_base .. ki_base + kchunk]) |uk| {
                            if (try self.getPinnedLocked(allocator, uk, snap)) |pin_val| {
                                var pin = pin_val;
                                defer pin.release();
                                try onFound(ctx, pin.value);
                            }
                        }
                        base_step += 1;
                        continue;
                    }

                    var batch_fallbacks: [128]usize = undefined;
                    var bf_count: usize = 0;
                    var batch_next_blks: [128]BlockTarget = undefined;
                    var bn_count: usize = 0;
                    var run_end: usize = num_chunks;
                    var local_step: usize = base_step;
                    while (local_step < run_end + 3) : (local_step += 1) {
                        // Phase 0: 2-sub-loop pipelined routing!
                        // Sub-loop 0a prefetches MemTable/L0/L1/L2 fast_blooms AND bottom-level 3-level B-tree L2 leaves in parallel;
                        // Sub-loop 0b consumes L1-hot Blooms + finishes 4-cycle NEON B-tree L2 + prefetches 1-line point_index!
                        if (local_step < run_end) {
                            const sl0 = &slots[local_step & 3];
                            sl0.gcount = 0;
                            sl0.tcount = 0;
                            const ki_base = local_step * 32;
                            const kchunk = @min(@as(usize, 32), sorted_keys.len - ki_base);

                            var mhs: [32]u64 = undefined;
                            var uk_heads: [32]u64 = undefined;
                            var upper_readers: [options_mod.max_levels][32]?*const sstable_mod.SSTableReader = undefined;
                            var bot_readers: [32]?*const sstable_mod.SSTableReader = undefined;
                            var l2_preps: [32]sstable_mod.SSTableReader.AnchorL2Prep = undefined;
                            const has_bottom_lvl = (active_count > 0);
                            const bot_li = if (has_bottom_lvl) active_count - 1 else 0;
                            const bot_lv = if (has_bottom_lvl) active_levels[bot_li] else 0;
                            const bot_files = if (has_bottom_lvl) self.levels[bot_lv].items else &.{};
                            const bot_same_pfx12 = has_bottom_lvl and level_all_same_pfx12[bot_li];
                            const num_upper = if (active_count > 1) active_count - 1 else 0;

                            // Sub-loop 0a: hash all 32 keys, resolve ALL upper-level (L1..L4) + L5 cursors,
                            // and prefetch Mem/L0/L1/L2/L3 fast_blooms + L5 B-tree L2 leaf IN PARALLEL!
                            var bot_fi = if (has_bottom_lvl) cursors[bot_lv] else 0;
                            var bot_cur_r: ?*const sstable_mod.SSTableReader = if (has_bottom_lvl and bot_fi < bot_files.len) self.fileReader(&bot_files[bot_fi]) else null;
                            var bot_cur_max_h: u64 = if (bot_cur_r) |rr| rr.max_after12_head else 0;
                            var bot_cur_min_h: u64 = if (bot_cur_r) |rr| rr.min_after12_head else 0;
                            for (0..kchunk) |j| {
                                const uk = sorted_keys[ki_base + j];
                                const mh: u64 = if (need_fast_hash) bloom_mod.fastBloomHash64(uk) else 0;
                                mhs[j] = mh;
                                if (check_mem) {
                                    if (has_mem) self.mem.prefetchBloom(mh);
                                    if (has_imm) self.imm.?.prefetchBloom(mh);
                                }
                                for (0..l0_ov_count) |idx| {
                                    if (l0_readers[idx]) |r0| r0.prefetchFastBloom(mh);
                                }

                                const uk_head: u64 = if (batch_has_pfx12) sstable_mod.SSTableReader.pointLeadingAfter12(uk) else 0;
                                uk_heads[j] = uk_head;

                                for (0..num_upper) |li| {
                                    const lv = active_levels[li];
                                    const files = self.levels[lv].items;
                                    var ur: ?*const sstable_mod.SSTableReader = null;
                                    if (files.len == 1 and level_all_same_pfx12[li]) {
                                        const fm0 = &files[0];
                                        const r0 = self.fileReader(fm0).?;
                                        if (uk_head > r0.min_after12_head and uk_head < r0.max_after12_head) {
                                            ur = r0;
                                            r0.prefetchFastBloom(mh);
                                        } else if (uk_head >= r0.min_after12_head and uk_head <= r0.max_after12_head) {
                                            if ((uk_head > r0.min_after12_head or std.mem.order(u8, uk[12..], fm0.smallest.user_key[12..]) != .lt) and
                                                (uk_head < r0.max_after12_head or std.mem.order(u8, uk[12..], fm0.largest.user_key[12..]) != .gt))
                                            {
                                                ur = r0;
                                                r0.prefetchFastBloom(mh);
                                            }
                                        }
                                        upper_readers[li][j] = ur;
                                        continue;
                                    }
                                    var fi = cursors[lv];
                                    if (level_all_same_pfx12[li]) {
                                        while (fi < files.len) {
                                            const r_cur = self.fileReader(&files[fi]).?;
                                            if (uk_head < r_cur.max_after12_head) break;
                                            if (uk_head == r_cur.max_after12_head and std.mem.order(u8, uk[12..], files[fi].largest.user_key[12..]) != .gt) break;
                                            fi += 1;
                                            if (fi < files.len) {
                                                const r_nxt = self.fileReader(&files[fi]).?;
                                                if (uk_head > r_nxt.max_after12_head or
                                                    (uk_head == r_nxt.max_after12_head and std.mem.order(u8, uk[12..], files[fi].largest.user_key[12..]) == .gt))
                                                {
                                                    var lo: usize = fi;
                                                    var hi: usize = files.len;
                                                    while (lo < hi) {
                                                        const mid = lo + ((hi - lo) >> 1);
                                                        const rm = self.fileReader(&files[mid]).?;
                                                        if (rm.max_after12_head < uk_head or
                                                            (rm.max_after12_head == uk_head and std.mem.order(u8, files[mid].largest.user_key[12..], uk[12..]) == .lt))
                                                        {
                                                            lo = mid + 1;
                                                        } else {
                                                            hi = mid;
                                                        }
                                                    }
                                                    fi = lo;
                                                    break;
                                                }
                                            }
                                        }
                                        cursors[lv] = fi;
                                        if (fi < files.len) {
                                            const fm = &files[fi];
                                            const r = self.fileReader(fm).?;
                                            if (uk_head > r.min_after12_head or
                                                (uk_head == r.min_after12_head and std.mem.order(u8, uk[12..], fm.smallest.user_key[12..]) != .lt))
                                            {
                                                ur = r;
                                                r.prefetchFastBloom(mh);
                                            }
                                        }
                                    } else {
                                        if (fi < files.len and std.mem.order(u8, uk, files[fi].largest.user_key) == .gt) {
                                            fi += 1;
                                            if (fi < files.len and std.mem.order(u8, uk, files[fi].largest.user_key) == .gt) {
                                                var lo: usize = fi;
                                                var hi: usize = files.len;
                                                while (lo < hi) {
                                                    const mid = lo + ((hi - lo) >> 1);
                                                    if (std.mem.order(u8, files[mid].largest.user_key, uk) == .lt) {
                                                        lo = mid + 1;
                                                    } else {
                                                        hi = mid;
                                                    }
                                                }
                                                fi = lo;
                                            }
                                            cursors[lv] = fi;
                                        }
                                        if (fi < files.len and std.mem.order(u8, uk, files[fi].smallest.user_key) != .lt) {
                                            if (self.fileReader(&files[fi])) |r| {
                                                ur = r;
                                                r.prefetchFastBloom(mh);
                                            }
                                        }
                                    }
                                    upper_readers[li][j] = ur;
                                }

                                var br: ?*const sstable_mod.SSTableReader = null;
                                if (has_bottom_lvl) {
                                    if (bot_same_pfx12) {
                                        if (bot_cur_r != null and uk_head >= bot_cur_max_h) {
                                            while (bot_fi < bot_files.len) {
                                                const r_cur = self.fileReader(&bot_files[bot_fi]).?;
                                                if (uk_head < r_cur.max_after12_head) break;
                                                if (uk_head == r_cur.max_after12_head and std.mem.order(u8, uk[12..], bot_files[bot_fi].largest.user_key[12..]) != .gt) break;
                                                bot_fi += 1;
                                                if (bot_fi < bot_files.len) {
                                                    const r_nxt = self.fileReader(&bot_files[bot_fi]).?;
                                                    if (uk_head > r_nxt.max_after12_head or
                                                        (uk_head == r_nxt.max_after12_head and std.mem.order(u8, uk[12..], bot_files[bot_fi].largest.user_key[12..]) == .gt))
                                                    {
                                                        var lo: usize = bot_fi;
                                                        var hi: usize = bot_files.len;
                                                        while (lo < hi) {
                                                            const mid = lo + ((hi - lo) >> 1);
                                                            const rm = self.fileReader(&bot_files[mid]).?;
                                                            if (rm.max_after12_head < uk_head or
                                                                (rm.max_after12_head == uk_head and std.mem.order(u8, bot_files[mid].largest.user_key[12..], uk[12..]) == .lt))
                                                            {
                                                                lo = mid + 1;
                                                            } else {
                                                                hi = mid;
                                                            }
                                                        }
                                                        bot_fi = lo;
                                                        break;
                                                    }
                                                }
                                            }
                                            if (bot_fi < bot_files.len) {
                                                const rr = self.fileReader(&bot_files[bot_fi]).?;
                                                bot_cur_r = rr;
                                                bot_cur_max_h = rr.max_after12_head;
                                                bot_cur_min_h = rr.min_after12_head;
                                            } else {
                                                bot_cur_r = null;
                                            }
                                        }
                                        if (bot_cur_r) |r| {
                                            if (uk_head > bot_cur_min_h or
                                                (uk_head == bot_cur_min_h and std.mem.order(u8, uk[12..], bot_files[bot_fi].smallest.user_key[12..]) != .lt))
                                            {
                                                br = r;
                                                l2_preps[j] = r.prepareAnchorL2(uk);
                                            }
                                        }
                                    } else {
                                        if (bot_fi < bot_files.len and std.mem.order(u8, uk, bot_files[bot_fi].largest.user_key) == .gt) {
                                            bot_fi += 1;
                                            if (bot_fi < bot_files.len and std.mem.order(u8, uk, bot_files[bot_fi].largest.user_key) == .gt) {
                                                var lo: usize = bot_fi;
                                                var hi: usize = bot_files.len;
                                                while (lo < hi) {
                                                    const mid = lo + ((hi - lo) >> 1);
                                                    if (std.mem.order(u8, bot_files[mid].largest.user_key, uk) == .lt) {
                                                        lo = mid + 1;
                                                    } else {
                                                        hi = mid;
                                                    }
                                                }
                                                bot_fi = lo;
                                            }
                                        }
                                        if (bot_fi < bot_files.len and std.mem.order(u8, uk, bot_files[bot_fi].smallest.user_key) != .lt) {
                                            if (self.fileReader(&bot_files[bot_fi])) |r| {
                                                br = r;
                                                l2_preps[j] = r.prepareAnchorL2(uk);
                                            }
                                        }
                                    }
                                }
                                bot_readers[j] = br;
                            }
                            if (has_bottom_lvl) cursors[bot_lv] = bot_fi;

                            // Sub-loop 0b: consume L1-hot Blooms + finish 4-cycle NEON B-tree L2 + prefetch 1-line point_index!
                            for (0..kchunk) |j| {
                                const ki = ki_base + j;
                                const uk = sorted_keys[ki];
                                const mh = mhs[j];
                                if (check_mem) {
                                    var mem_hit = false;
                                    var mem_rd = false;
                                    if (has_mem and self.mem.mayContainPrehashedRelaxed(mh)) {
                                        const mr = try self.mem.getZeroCopyWithFingerPrehashed(allocator, uk, snap, &mem_finger);
                                        if (mr.range_del_seq > 0) {
                                            if (mr.owned) if (mr.value) |v| allocator.free(v);
                                            mem_rd = true;
                                        } else if (mr.found) {
                                            defer if (mr.owned) if (mr.value) |v| allocator.free(v);
                                            if (!mr.deleted) if (mr.value) |v| try onFound(ctx, v);
                                            mem_hit = true;
                                        }
                                    }
                                    if (!mem_hit and !mem_rd and has_imm and self.imm.?.mayContainPrehashedRelaxed(mh)) {
                                        const ir = try self.imm.?.getZeroCopyWithFingerPrehashed(allocator, uk, snap, &imm_finger);
                                        if (ir.range_del_seq > 0) {
                                            if (ir.owned) if (ir.value) |v| allocator.free(v);
                                            mem_rd = true;
                                        } else if (ir.found) {
                                            defer if (ir.owned) if (ir.value) |v| allocator.free(v);
                                            if (!ir.deleted) if (ir.value) |v| try onFound(ctx, v);
                                            mem_hit = true;
                                        }
                                    }
                                    if (mem_rd) {
                                        batch_fallbacks[bf_count] = ki;
                                        bf_count += 1;
                                        continue;
                                    }
                                    if (mem_hit) continue;
                                }

                                const uk_head = uk_heads[j];
                                const kh = if (need_bloom_hash)
                                    (if (batch_has_pfx12) @import("bloom.zig").fnv1a32Continue(batch_fnv_seed, uk[12..]) else @import("bloom.zig").fnv1a32(uk))
                                else
                                    0;

                                if (l0_ov_count > 0) {
                                    var resolved_l0 = false;
                                    var idx: usize = l0_ov_count;
                                    while (idx > 0) {
                                        idx -= 1;
                                        if (l0_same_pfx12[idx]) {
                                            const r0 = l0_readers[idx].?;
                                            // Check L1-prefetched 1-word register Bloom FIRST (rejects 99.994% in 1 cycle before loading bounds!)
                                            if (r0.hasFastBloom()) {
                                                if (!r0.mayContainFastHash(mh)) continue;
                                            } else if (!r0.mayContainBloomHash(kh)) continue;
                                            const fm0 = &self.levels[0].items[l0_ov_idx[idx]];
                                            if (uk_head < r0.min_after12_head or uk_head > r0.max_after12_head) continue;
                                            if (uk_head == r0.min_after12_head and std.mem.order(u8, uk[12..], fm0.smallest.user_key[12..]) == .lt) continue;
                                            if (uk_head == r0.max_after12_head and std.mem.order(u8, uk[12..], fm0.largest.user_key[12..]) == .gt) continue;
                                            switch (try self.tryVisitSingleSstLockFree(r0, uk, 0, false, snap, l0_older_max_seq[idx], reader_slot, true, ctx, onFound)) {
                                                .found, .deleted => {
                                                    resolved_l0 = true;
                                                    break;
                                                },
                                                .not_in_sst => continue,
                                                .need_fallback => {},
                                            }
                                        } else {
                                            const fm0 = &self.levels[0].items[l0_ov_idx[idx]];
                                            if (std.mem.order(u8, uk, fm0.smallest.user_key) == .lt) continue;
                                            if (!fm0.has_range_deletes and std.mem.order(u8, uk, fm0.largest.user_key) == .gt) continue;
                                            if (!fm0.has_range_deletes) {
                                                if (l0_readers[idx]) |r0| {
                                                    if (r0.hasFastBloom()) {
                                                        if (!r0.mayContainFastHash(mh)) continue;
                                                    } else if (!r0.mayContainBloomHash(kh)) continue;
                                                    switch (try self.tryVisitSingleSstLockFree(r0, uk, 0, false, snap, l0_older_max_seq[idx], reader_slot, true, ctx, onFound)) {
                                                        .found, .deleted => {
                                                            resolved_l0 = true;
                                                            break;
                                                        },
                                                        .not_in_sst => continue,
                                                        .need_fallback => {},
                                                    }
                                                }
                                            }
                                        }
                                        batch_fallbacks[bf_count] = ki;
                                        bf_count += 1;
                                        resolved_l0 = true;
                                        break;
                                    }
                                    if (resolved_l0) continue;
                                }

                                var resolved_level = false;
                                for (0..num_upper) |li| {
                                    const r = upper_readers[li][j] orelse continue;
                                    if (r.hasFastBloom()) {
                                        if (!r.mayContainFastHash(mh)) continue;
                                    } else if (!r.mayContainBloomHash(kh)) continue;
                                    switch (try self.tryVisitSingleSstLockFree(r, uk, 0, false, snap, level_lower_max_seq[li], reader_slot, true, ctx, onFound)) {
                                        .found, .deleted => {
                                            resolved_level = true;
                                            break;
                                        },
                                        .not_in_sst => continue,
                                        .need_fallback => {
                                            batch_fallbacks[bf_count] = ki;
                                            bf_count += 1;
                                            resolved_level = true;
                                            break;
                                        },
                                    }
                                }

                                if (!resolved_level) {
                                    if (bot_readers[j]) |r| {
                                        if (r.point_index.len > 0) {
                                            const pg = r.finishAnchorL2(uk, l2_preps[j]);
                                            if (pg.status != .after_all) {
                                                if (pg.hi > pg.lo and pg.hi - pg.lo <= 16) {
                                                    prefetchCacheLines(@ptrCast(&r.point_index[pg.lo]), (pg.hi - pg.lo) * @sizeOf(sstable_mod.PointIndexHot));
                                                } else {
                                                    @prefetch(&r.point_index[pg.guess], .{ .rw = .read, .locality = 1, .cache = .data });
                                                }
                                                sl0.guesses[sl0.gcount] = .{ .reader = r, .pg = pg, .key_idx = ki };
                                                sl0.gcount += 1;
                                            }
                                        }
                                    }
                                }
                            }
                            if (bf_count >= 32 or self.block_cache.hasWaitingWriter()) {
                                run_end = local_step + 1;
                            }
                        }

                        // Phase 1: Fused seek L1-prefetched point_index + immediate cached_slot unpack + ZFB3 header prefetch!
                        if (local_step >= base_step + 1 and local_step - 1 < run_end) {
                            const sl1 = &slots[(local_step - 1) & 3];
                            var tcnt: usize = 0;
                            var direct_hits: u64 = 0;
                            for (sl1.guesses[0..sl1.gcount]) |g| {
                                const uk = sorted_keys[g.key_idx];
                                const blk_idx = g.reader.pointIndexSeekFromBoundedGuess(uk, g.pg);
                                if (blk_idx >= g.reader.point_index.len) continue;
                                const j = tcnt;
                                tcnt += 1;
                                sl1.targets[j] = .{
                                    .reader = g.reader,
                                    .blk_idx = blk_idx,
                                    .key_idx = g.key_idx,
                                    .key_leading = g.pg.leading,
                                };
                                sl1.need_miss[j] = false;
                                sl1.resolved[j] = .none;

                                const p_direct = g.reader.point_index[blk_idx].cached_slot.load(.monotonic);
                                switch (cache_mod.BlockCache.unpackDirectSlot(p_direct)) {
                                    .zfb3 => |z3| {
                                        direct_hits += 1;
                                        const nb = (z3.count + 7) >> 3;
                                        const idx_end = z3.dir_off + nb * 6;
                                        prefetchCacheLines(z3.base_ptr, idx_end);
                                        sl1.resolved[j] = .{ .zfb3 = .{
                                            .base_ptr = z3.base_ptr,
                                            .count = z3.count,
                                            .dir_off = z3.dir_off,
                                        } };
                                    },
                                    .zfb2 => |z2| {
                                        direct_hits += 1;
                                        const ef = g.reader.estimateBlockFracWithLeading(blk_idx, g.pg.leading);
                                        const est_idx = @min(z2.count - 1, (@as(usize, ef) * z2.count) >> 8);
                                        @prefetch(z2.base_ptr, .{ .rw = .read, .locality = 1, .cache = .data });
                                        @prefetch(z2.base_ptr + @import("block.zig").zfb_header_size + est_idx * 12, .{ .rw = .read, .locality = 1, .cache = .data });
                                        sl1.resolved[j] = .{ .raw = cache_mod.BlockCache.unpackDirectSlice(p_direct).? };
                                    },
                                    .zfb => |z| {
                                        direct_hits += 1;
                                        const ef = g.reader.estimateBlockFracWithLeading(blk_idx, g.pg.leading);
                                        const est_idx = @min(z.count - 1, (@as(usize, ef) * z.count) >> 8);
                                        @prefetch(z.entries_ptr + est_idx * (8 + z.vlen), .{ .rw = .read, .locality = 1, .cache = .data });
                                        sl1.resolved[j] = .{ .raw = cache_mod.BlockCache.unpackDirectSlice(p_direct).? };
                                    },
                                    .raw => |d| {
                                        direct_hits += 1;
                                        if (d.len > 0) {
                                            const ef = g.reader.estimateBlockFracWithLeading(blk_idx, g.pg.leading);
                                            @prefetch(d.ptr, .{ .rw = .read, .locality = 1, .cache = .data });
                                            if (d.len > 64) @prefetch(d.ptr + d.len - 64, .{ .rw = .read, .locality = 1, .cache = .data });
                                            const est_off = @min(d.len - 1, (@as(usize, ef) * d.len) >> 8);
                                            @prefetch(d.ptr + est_off, .{ .rw = .read, .locality = 1, .cache = .data });
                                        }
                                        sl1.resolved[j] = .{ .raw = d };
                                    },
                                    .empty => {
                                        if (self.block_cache.getLockFreeSlice(
                                            g.reader.file_num,
                                            g.reader.point_index_cold[blk_idx].offset,
                                            reader_slot,
                                        )) |d| {
                                            if (d.len > 0) {
                                                const ef = g.reader.estimateBlockFracWithLeading(blk_idx, g.pg.leading);
                                                @prefetch(d.ptr, .{ .rw = .read, .locality = 1, .cache = .data });
                                                if (d.len > 64) @prefetch(d.ptr + d.len - 64, .{ .rw = .read, .locality = 1, .cache = .data });
                                                const est_off = @min(d.len - 1, (@as(usize, ef) * d.len) >> 8);
                                                @prefetch(d.ptr + est_off, .{ .rw = .read, .locality = 1, .cache = .data });
                                            }
                                            sl1.resolved[j] = .{ .raw = d };
                                        } else {
                                            sl1.need_miss[j] = true;
                                        }
                                    },
                                }
                            }
                            sl1.tcount = tcnt;
                            // Single acquire fence per 32-key chunk synchronizes all monotonic cached_slot loads with putAndPinWithSlot(.release)
                            // (eliminates 32 ARM64 LDAR barriers per chunk that serialized pointIndexSeekFromBoundedGuess!).
                            if (direct_hits > 0) {
                                acquireBarrier();
                                self.block_cache.recordDirectHits(reader_slot, direct_hits);
                            }
                        }

                        // Phase 2: Read L1-hot ZFB3 header/index (prefetched ~1,300ns ago!) & prefetch exact 8-key Micro-Bucket!
                        if (local_step >= base_step + 2 and local_step - 2 < run_end) {
                            const sl2 = &slots[(local_step - 2) & 3];
                            for (0..sl2.tcount) |j| {
                                switch (sl2.resolved[j]) {
                                    .zfb3 => |z3| {
                                        const uk = sorted_keys[sl2.targets[j].key_idx];
                                        const pr = @import("block.zig").prepareZfb3Probe(z3.base_ptr, z3.count, z3.dir_off, uk);
                                        sl2.z3_probes[j] = pr;
                                        switch (pr) {
                                            .passed => {},
                                            .not_found => {
                                                const t2 = sl2.targets[j];
                                                if (t2.blk_idx + 1 < t2.reader.point_index.len and std.mem.order(u8, t2.reader.pointIndexKey(t2.blk_idx), uk) != .gt) {
                                                    if (bn_count < batch_next_blks.len) {
                                                        batch_next_blks[bn_count] = t2;
                                                        bn_count += 1;
                                                    }
                                                    if (bn_count >= 32 and run_end > local_step + 1) run_end = local_step + 1;
                                                }
                                            },
                                            .search => |sp| {
                                                const bptr = z3.base_ptr + sp.boff_first;
                                                prefetchCacheLines(bptr, sp.bprefetch_len);
                                            },
                                        }
                                    },
                                    else => {},
                                }
                            }
                        }

                        // Phase 3: Probe L1-hot 8-key Micro-Bucket (prefetched ~1,300ns ago!) & deliver decoded rows!
                        if (local_step >= base_step + 3 and local_step - 3 < run_end) {
                            const sl3 = &slots[(local_step - 3) & 3];
                            var deferred_vals: [32]?[]const u8 = @splat(null);
                            var has_deferred_vals = false;
                            for (0..sl3.tcount) |j| {
                                const t = sl3.targets[j];
                                const uk = sorted_keys[t.key_idx];
                                switch (sl3.resolved[j]) {
                                    .none => continue,
                                    .zfb3 => |z3| {
                                        switch (sl3.z3_probes[j]) {
                                            .passed, .not_found => {},
                                            .search => |sp| {
                                                switch (@import("block.zig").finishZfb3Probe(z3.base_ptr, z3.count, z3.dir_off, sp, uk, snap, false, snap >= t.reader.meta.max_seq)) {
                                                    .found => |f| {
                                                        if (!f.deleted) {
                                                            const b_end_prefetched = @intFromPtr(z3.base_ptr) + sp.boff_first + sp.bprefetch_len;
                                                            if (f.value.len > 0 and @intFromPtr(f.value.ptr) + f.value.len > b_end_prefetched) {
                                                                deferred_vals[j] = f.value;
                                                                has_deferred_vals = true;
                                                                prefetchCacheLines(f.value.ptr, @min(f.value.len, 512));
                                                            } else {
                                                                try onFound(ctx, f.value);
                                                            }
                                                        }
                                                    },
                                                    .passed => {},
                                                    .not_found => {
                                                        if (t.blk_idx + 1 < t.reader.point_index.len and std.mem.order(u8, t.reader.pointIndexKey(t.blk_idx), uk) != .gt) {
                                                            if (bn_count < batch_next_blks.len) {
                                                                batch_next_blks[bn_count] = t;
                                                                bn_count += 1;
                                                            }
                                                        }
                                                    },
                                                }
                                            },
                                        }
                                    },
                                    .raw => |data| {
                                        const ef = t.reader.estimateBlockFracWithLeading(t.blk_idx, t.key_leading);
                                        if (@import("block.zig").findPointInternalKeyWithHint(data, uk, snap, ef)) |fp| {
                                            switch (fp) {
                                                .found => |f| {
                                                    if (!f.deleted) {
                                                        deferred_vals[j] = f.value;
                                                        has_deferred_vals = true;
                                                        if (f.value.len > 0) {
                                                            prefetchCacheLines(f.value.ptr, @min(f.value.len, 512));
                                                        }
                                                    }
                                                },
                                                .passed => {},
                                                .not_found => {
                                                    if (t.blk_idx + 1 < t.reader.point_index.len and std.mem.order(u8, t.reader.pointIndexKey(t.blk_idx), uk) != .gt) {
                                                        if (bn_count < batch_next_blks.len) {
                                                            batch_next_blks[bn_count] = t;
                                                            bn_count += 1;
                                                        }
                                                    }
                                                },
                                            }
                                        } else |err| {
                                            if (err != error.KeyTooLongForFastPath) return err;
                                            if (bn_count < batch_next_blks.len) {
                                                batch_next_blks[bn_count] = t;
                                                bn_count += 1;
                                            }
                                        }
                                    },
                                }
                            }
                            if (has_deferred_vals) {
                                for (0..sl3.tcount) |j| {
                                    if (deferred_vals[j]) |val| try onFound(ctx, val);
                                }
                            }

                            var must_drain = (bn_count >= 32);
                            for (0..sl3.tcount) |j| {
                                if (sl3.need_miss[j]) {
                                    if (deferred_count < deferred_misses.len) {
                                        deferred_misses[deferred_count] = sl3.targets[j];
                                        deferred_count += 1;
                                    }
                                    if (deferred_count >= wave_limit) must_drain = true;
                                }
                            }
                            if (must_drain and run_end > local_step + 1) {
                                run_end = local_step + 1;
                            }
                        }
                    }

                    // Drain any rare slow-path actions (cache misses approaching wave_limit, multi-block continuations, or fallbacks)
                    // AFTER all in-flight lock-free pointers have completed Phase 3!
                    const flush_misses = (deferred_count >= wave_limit);
                    if (flush_misses or bn_count > 0 or bf_count > 0 or self.block_cache.hasWaitingWriter()) {
                        self.block_cache.exitLockFreeRead(reader_slot);
                        batch_lf_active = false;
                        if (deferred_count > 0 and (flush_misses or self.block_cache.hasWaitingWriter())) {
                            try self.flushDeferredVarMisses(allocator, sorted_keys, deferred_misses[0..deferred_count], snap, reader_slot, ctx, onFound);
                            deferred_count = 0;
                        }
                        for (batch_next_blks[0..bn_count]) |t| {
                            const uk = sorted_keys[t.key_idx];
                            try t.reader.visitBlockAt(allocator, t.blk_idx + 1, uk, snap, self.block_cache, reader_slot, ctx, onFound);
                        }
                        for (batch_fallbacks[0..bf_count]) |ki| {
                            if (try self.getPinnedLocked(allocator, sorted_keys[ki], snap)) |pin_val| {
                                var pin = pin_val;
                                defer pin.release();
                                try onFound(ctx, pin.value);
                            }
                        }
                    }
                    base_step = run_end;
                }
                if (deferred_count > 0) {
                    if (batch_lf_active) {
                        self.block_cache.exitLockFreeRead(reader_slot);
                        batch_lf_active = false;
                    }
                    try self.flushDeferredVarMisses(allocator, sorted_keys, deferred_misses[0..deferred_count], snap, reader_slot, ctx, onFound);
                }
                return;
            }
        }

        for (sorted_keys) |uk| {
            if (try self.getPinnedLocked(allocator, uk, snap)) |pin_val| {
                var pin = pin_val;
                defer pin.release();
                try onFound(ctx, pin.value);
            }
        }
    }

    /// Lock-free, zero-refcount, direct-indexed single-key point visitor for BOTH 20-byte integer PKs
    /// (`ZFB1`/`ZFB2`) AND arbitrary variable-length keys (`VARCHAR`, `UUID`, composite PKs), with live
    /// `MemTable`/`imm` awareness under concurrent writes!
    pub fn visitPoint20BWithSlot(
        self: *LSMTree,
        allocator: std.mem.Allocator,
        user_key: []const u8,
        snapshot_in: u64,
        reader_slot: ?usize,
        ctx: anytype,
        comptime onFound: fn (@TypeOf(ctx), []const u8) anyerror!void,
    ) !bool {
        var used_slot = false;
        if (reader_slot) |sidx| {
            self.reader_slots[sidx].active.store(1, .seq_cst);
            if (self.writer_waiting.load(.seq_cst) == 0) {
                used_slot = true;
            } else {
                self.reader_slots[sidx].active.store(0, .release);
                self.mu.lockSharedUncancelable(self.io);
            }
        } else {
            self.mu.lockSharedUncancelable(self.io);
        }
        defer {
            if (used_slot) {
                self.reader_slots[reader_slot.?].active.store(0, .release);
            } else {
                self.mu.unlockShared(self.io);
            }
        }

        const snap = @min(snapshot_in, self.seq_num.load(.acquire));

        if (!self.has_any_range_deletes.load(.acquire)) {
            // Check live MemTable / Imm zero-copy first without bailing out of the lock-free SSTable path!
            var mem_rd = false;
            if (self.mem.count() > 0 and self.mem.mayContain(user_key)) {
                const mr = try self.mem.getZeroCopyWithFinger(allocator, user_key, snap, null);
                if (mr.range_del_seq > 0) {
                    if (mr.owned) if (mr.value) |v| allocator.free(v);
                    mem_rd = true;
                } else if (mr.found) {
                    defer if (mr.owned) if (mr.value) |v| allocator.free(v);
                    if (!mr.deleted) {
                        if (mr.value) |v| {
                            try onFound(ctx, v);
                            return true;
                        }
                    }
                    return false;
                }
            }
            if (!mem_rd) if (self.imm) |im| {
                if (im.mayContain(user_key)) {
                    const ir = try im.getZeroCopyWithFinger(allocator, user_key, snap, null);
                    if (ir.range_del_seq > 0) {
                        if (ir.owned) if (ir.value) |v| allocator.free(v);
                        mem_rd = true;
                    } else if (ir.found) {
                        defer if (ir.owned) if (ir.value) |v| allocator.free(v);
                        if (!ir.deleted) {
                            if (ir.value) |v| {
                                try onFound(ctx, v);
                                return true;
                            }
                        }
                        return false;
                    }
                }
            };

            if (!mem_rd) {
                // Find the deepest active L1..L6 level so L0 and upper levels (L1..L_{bottom-1}) can be
                // filtered via L2-resident Bloom + inline lock-free DirectSlot without falling back!
                var bottom_lv: usize = 0;
                var level_max_seq: [options_mod.max_levels]u64 = @splat(0);
                for (1..options_mod.max_levels) |lv| {
                    const files = self.levels[lv].items;
                    if (files.len == 0) continue;
                    bottom_lv = lv;
                    var mx: u64 = 0;
                    for (files) |*fm| if (fm.max_seq > mx) {
                        mx = fm.max_seq;
                    };
                    level_max_seq[lv] = mx;
                }
                var lower_max_seq: [options_mod.max_levels]u64 = @splat(0);
                {
                    var acc: u64 = 0;
                    var lv: usize = options_mod.max_levels;
                    while (lv > 1) {
                        lv -= 1;
                        lower_max_seq[lv] = acc;
                        if (level_max_seq[lv] > acc) acc = level_max_seq[lv];
                    }
                    lower_max_seq[0] = acc;
                }

                var need_fallback = false;
                var key_hash: ?u32 = null;

                if (self.levels[0].items.len > 0) {
                    const l0 = self.levels[0].items;
                    var l0_older_max: [64]u64 = undefined;
                    if (l0.len <= l0_older_max.len) {
                        var run_max = lower_max_seq[0];
                        for (l0, 0..) |*fm0, idx| {
                            l0_older_max[idx] = run_max;
                            if (fm0.max_seq > run_max) run_max = fm0.max_seq;
                        }
                        var idx: usize = l0.len;
                        while (idx > 0) {
                            idx -= 1;
                            const fm0 = &l0[idx];
                            if (std.mem.order(u8, user_key, fm0.smallest.user_key) == .lt) continue;
                            if (!fm0.has_range_deletes and std.mem.order(u8, user_key, fm0.largest.user_key) == .gt) continue;
                            if (!fm0.has_range_deletes) {
                                if (self.fileReader(fm0)) |r0| {
                                    const kh = key_hash orelse blk: {
                                        const h = @import("bloom.zig").fnv1a32(user_key);
                                        key_hash = h;
                                        break :blk h;
                                    };
                                    if (!r0.mayContainBloomHash(kh)) continue;
                                    const is_u20 = user_key.len == 20 and r0.uniform_20b_prefix and std.mem.eql(u8, &r0.prefix12, user_key[0..12]);
                                    const ku64: u64 = if (is_u20) std.mem.readInt(u64, user_key[12..20], .big) else 0;
                                    switch (try self.tryVisitSingleSstLockFree(r0, user_key, ku64, is_u20, snap, l0_older_max[idx], reader_slot, false, ctx, onFound)) {
                                        .found => return true,
                                        .deleted => return false,
                                        .not_in_sst => continue,
                                        .need_fallback => {},
                                    }
                                }
                            }
                            need_fallback = true;
                            break;
                        }
                    } else {
                        need_fallback = true;
                    }
                }

                var single_reader: ?*const sstable_mod.SSTableReader = null;
                if (!need_fallback and bottom_lv > 0) {
                    for (1..bottom_lv + 1) |lv| {
                        const files = self.levels[lv].items;
                        if (files.len == 0) continue;
                        var lo: usize = 0;
                        var hi: usize = files.len;
                        while (lo < hi) {
                            const mid = lo + (hi - lo) / 2;
                            if (std.mem.order(u8, files[mid].smallest.user_key, user_key) != .gt) {
                                lo = mid + 1;
                            } else {
                                hi = mid;
                            }
                        }
                        if (lo == 0) continue;
                        const fm = &files[lo - 1];
                        if (std.mem.order(u8, user_key, fm.largest.user_key) == .gt) continue;
                        const r = self.fileReader(fm) orelse continue;
                        if (lv < bottom_lv) {
                            const kh = key_hash orelse blk: {
                                const h = @import("bloom.zig").fnv1a32(user_key);
                                key_hash = h;
                                break :blk h;
                            };
                            if (!r.mayContainBloomHash(kh)) continue;
                            const is_u20 = user_key.len == 20 and r.uniform_20b_prefix and std.mem.eql(u8, &r.prefix12, user_key[0..12]);
                            const ku64: u64 = if (is_u20) std.mem.readInt(u64, user_key[12..20], .big) else 0;
                            switch (try self.tryVisitSingleSstLockFree(r, user_key, ku64, is_u20, snap, lower_max_seq[lv], reader_slot, false, ctx, onFound)) {
                                .found => return true,
                                .deleted => return false,
                                .not_in_sst => continue,
                                .need_fallback => {
                                    need_fallback = true;
                                    break;
                                },
                            }
                        } else {
                            single_reader = r;
                        }
                    }
                }

                if (!need_fallback) {
                    const reader = single_reader orelse return false;
                    const is_u20 = user_key.len == 20 and reader.uniform_20b_prefix and std.mem.eql(u8, &reader.prefix12, user_key[0..12]);
                    const key_u64: u64 = if (is_u20) std.mem.readInt(u64, user_key[12..20], .big) else 0;
                    const blk_idx = if (is_u20)
                        reader.pointIndexSeekU64FromGuess(key_u64, reader.pointIndexGuessU64(key_u64))
                    else
                        reader.pointIndexSeek(user_key);
                    if (blk_idx >= reader.point_index.len) return false;
                    const est_frac = if (is_u20)
                        reader.estimateBlockFracU64(blk_idx, key_u64)
                    else
                        reader.estimateBlockFrac(blk_idx, user_key);

                    var need_miss = false;
                    var need_next_blk = false;
                    var found_res = false;
                    var tried_lockfree = false;

                    if (self.block_cache.enterLockFreeRead(reader_slot)) {
                        tried_lockfree = true;
                        defer self.block_cache.exitLockFreeRead(reader_slot);
                        const p_direct = reader.point_index[blk_idx].cached_slot.load(.acquire);
                        switch (cache_mod.BlockCache.unpackDirectSlot(p_direct)) {
                            .zfb => |z| {
                                self.block_cache.recordDirectHits(reader_slot, 1);
                                if (is_u20) {
                                    const est_idx = @min(z.count - 1, (@as(usize, est_frac) * z.count) >> 8);
                                    if (snap >= reader.meta.max_seq) {
                                        if (@import("block.zig").lookupZfbDirect(z.entries_ptr, z.count, z.vlen, key_u64, est_idx)) |val| {
                                            try onFound(ctx, val);
                                            found_res = true;
                                        }
                                    } else {
                                        if (@import("block.zig").lookupZfbWithSnap(z.entries_ptr, z.count, z.vlen, key_u64, est_idx, snap)) |val| {
                                            try onFound(ctx, val);
                                            found_res = true;
                                        }
                                    }
                                }
                            },
                            .zfb2 => |z2| {
                                self.block_cache.recordDirectHits(reader_slot, 1);
                                if (is_u20) {
                                    const est_idx = @min(z2.count - 1, (@as(usize, est_frac) * z2.count) >> 8);
                                    switch (@import("block.zig").lookupZfb2Direct(z2.base_ptr, z2.count, user_key[0..12], key_u64, snap, false, est_idx)) {
                                        .found => |f| {
                                            if (!f.deleted) {
                                                try onFound(ctx, f.value);
                                                found_res = true;
                                            }
                                        },
                                        .passed => {},
                                        .not_found => need_next_blk = true,
                                    }
                                } else {
                                    need_next_blk = true;
                                }
                            },
                            .zfb3 => |z3| {
                                self.block_cache.recordDirectHits(reader_slot, 1);
                                const est_idx = @min(z3.count - 1, (@as(usize, est_frac) * z3.count) >> 8);
                                switch (@import("block.zig").lookupZfb3Direct(z3.base_ptr, z3.count, z3.dir_off, user_key, snap, false, est_idx)) {
                                    .found => |f| {
                                        if (!f.deleted) {
                                            try onFound(ctx, f.value);
                                            found_res = true;
                                        }
                                    },
                                    .passed => {},
                                    .not_found => need_next_blk = true,
                                }
                            },
                            .raw => |data| {
                                self.block_cache.recordDirectHits(reader_slot, 1);
                                if (@import("block.zig").findPointInternalKeyWithHint(data, user_key, snap, est_frac)) |fp| {
                                    switch (fp) {
                                        .found => |f| {
                                            if (!f.deleted) {
                                                try onFound(ctx, f.value);
                                                found_res = true;
                                            }
                                        },
                                        .passed => {},
                                        .not_found => need_next_blk = true,
                                    }
                                } else |err| {
                                    if (err != error.KeyTooLongForFastPath) return err;
                                    need_next_blk = true;
                                }
                            },
                            .empty => {
                                if (self.block_cache.getLockFreeSlice(reader.file_num, reader.point_index_cold[blk_idx].offset, reader_slot)) |data| {
                                    if (@import("block.zig").findPointInternalKeyWithHint(data, user_key, snap, est_frac)) |fp| {
                                        switch (fp) {
                                            .found => |f| {
                                                if (!f.deleted) {
                                                    try onFound(ctx, f.value);
                                                    found_res = true;
                                                }
                                            },
                                            .passed => {},
                                            .not_found => need_next_blk = true,
                                        }
                                    } else |err| {
                                        if (err != error.KeyTooLongForFastPath) return err;
                                        need_next_blk = true;
                                    }
                                } else {
                                    need_miss = true;
                                }
                            },
                        }
                    }

                    if (tried_lockfree and !need_miss and !need_next_blk) {
                        return found_res;
                    }

                    if (!tried_lockfree) {
                        const VisitCtx = struct {
                            uk: []const u8,
                            snap: u64,
                            est_frac: u8,
                            user_ctx: @TypeOf(ctx),
                            found: bool = false,
                            next_blk: bool = false,
                            fn run(st: *@This(), data: []const u8) !void {
                                if (@import("block.zig").findPointInternalKeyWithHint(data, st.uk, st.snap, st.est_frac)) |fp| {
                                    switch (fp) {
                                        .found => |f| {
                                            if (!f.deleted) {
                                                try onFound(st.user_ctx, f.value);
                                                st.found = true;
                                            }
                                        },
                                        .passed => {},
                                        .not_found => st.next_blk = true,
                                    }
                                } else |err| {
                                    if (err != error.KeyTooLongForFastPath) return err;
                                    st.next_blk = true;
                                }
                            }
                        };
                        var vctx = VisitCtx{ .uk = user_key, .snap = snap, .est_frac = est_frac, .user_ctx = ctx };
                        const hit = try self.block_cache.visitBlock(
                            reader.file_num,
                            reader.point_index_cold[blk_idx].offset,
                            reader_slot,
                            &vctx,
                            VisitCtx.run,
                        );
                        if (hit) {
                            if (!vctx.next_blk) return vctx.found;
                            need_next_blk = true;
                        } else {
                            need_miss = true;
                        }
                    }

                    if (need_miss) {
                        if (!@import("bloom.zig").mayContain(reader.filter, user_key)) return false;
                        var pinned = try reader.readDataBlockPinnedAfterMissWithSlot(
                            reader.point_index_cold[blk_idx].handle(),
                            self.block_cache,
                            &reader.point_index[blk_idx].cached_slot,
                        );
                        var next_blk = false;
                        if (@import("block.zig").findPointInternalKeyWithHint(pinned.data, user_key, snap, est_frac)) |fp| {
                            switch (fp) {
                                .found => |f| {
                                    if (!f.deleted) {
                                        try onFound(ctx, f.value);
                                        found_res = true;
                                    }
                                },
                                .passed => {},
                                .not_found => next_blk = true,
                            }
                        } else |err| {
                            pinned.release();
                            if (err != error.KeyTooLongForFastPath) return err;
                            const fb = try reader.get(allocator, user_key, snap, self.block_cache);
                            defer if (fb.value) |v| allocator.free(v);
                            if (fb.found and !fb.deleted) {
                                if (fb.value) |v| {
                                    try onFound(ctx, v);
                                    return true;
                                }
                            }
                            return false;
                        }
                        pinned.release();
                        if (!next_blk) return found_res;
                        need_next_blk = true;
                    }

                    if (need_next_blk and blk_idx + 1 < reader.point_index.len and std.mem.order(u8, reader.pointIndexKey(blk_idx), user_key) != .gt) {
                        const NextCtx = struct {
                            user_ctx: @TypeOf(ctx),
                            found: bool = false,
                            fn onNext(c: *@This(), v: []const u8) !void {
                                try onFound(c.user_ctx, v);
                                c.found = true;
                            }
                        };
                        var nctx = NextCtx{ .user_ctx = ctx };
                        try reader.visitBlockAt(allocator, blk_idx + 1, user_key, snap, self.block_cache, reader_slot, &nctx, NextCtx.onNext);
                        return nctx.found;
                    }
                    return found_res;
                }
            }
        }

        if (try self.getPinnedLocked(allocator, user_key, snap)) |pin_val| {
            var pin = pin_val;
            defer pin.release();
            try onFound(ctx, pin.value);
            return true;
        }
        return false;
    }

    /// Zero-copy point lookup returning a `PinnedValue` pointing directly into the BlockCache
    /// (zero heap allocations on SSTable cache hits!).
    pub fn getPinnedWithSlot(self: *LSMTree, allocator: std.mem.Allocator, user_key: []const u8, snapshot_in: u64, reader_slot: ?usize) !?cache_mod.PinnedValue {
        var used_slot = false;
        if (reader_slot) |sidx| {
            self.reader_slots[sidx].active.store(1, .seq_cst);
            if (self.writer_waiting.load(.seq_cst) == 0) {
                used_slot = true;
            } else {
                self.reader_slots[sidx].active.store(0, .release);
                self.mu.lockSharedUncancelable(self.io);
            }
        } else {
            self.mu.lockSharedUncancelable(self.io);
        }
        defer {
            if (used_slot) {
                self.reader_slots[reader_slot.?].active.store(0, .release);
            } else {
                self.mu.unlockShared(self.io);
            }
        }

        const snap = @min(snapshot_in, self.seq_num.load(.acquire));
        return self.getPinnedLocked(allocator, user_key, snap);
    }

    fn getPinnedLocked(self: *LSMTree, allocator: std.mem.Allocator, user_key: []const u8, snap: u64) !?cache_mod.PinnedValue {
        var best_found = false;
        var best_deleted = false;
        var best_seq: u64 = 0;
        var best_pin: cache_mod.PinnedValue = .{ .value = &.{} };
        errdefer best_pin.release();
        var best_range_seq: u64 = 0;

        // 1. Active Memtable + Immutable Memtable (zero-cost skip when empty!)
        if (self.mem.count() > 0) {
            const mr = try self.mem.get(allocator, user_key, snap);
            if (mr.range_del_seq > best_range_seq) best_range_seq = mr.range_del_seq;
            if (mr.found) {
                best_found = true;
                best_deleted = mr.deleted;
                best_seq = mr.seq;
                if (mr.value) |v| {
                    best_pin = .{ .value = v, .pin = .{ .data = v, .owned_allocator = allocator } };
                }
            }
        }
        if (self.imm) |im| {
            const ir = try im.get(allocator, user_key, snap);
            if (ir.range_del_seq > best_range_seq) best_range_seq = ir.range_del_seq;
            if (ir.found) {
                if (!best_found or ir.seq > best_seq) {
                    best_pin.release();
                    best_pin = .{ .value = &.{} };
                    best_found = true;
                    best_deleted = ir.deleted;
                    best_seq = ir.seq;
                    if (ir.value) |v| {
                        best_pin = .{ .value = v, .pin = .{ .data = v, .owned_allocator = allocator } };
                    }
                } else if (ir.value) |v| {
                    allocator.free(v);
                }
            }
        }

        // 2. Levels L0..L6 (zero-copy pinned reads + O(log F) binary search on sorted L1..L6!)
        var trigger_seek_level: ?usize = null;
        for (0..options_mod.max_levels) |lv| {
            const files = self.levels[lv].items;
            if (files.len == 0) continue;

            if (lv > 0 and files.len > 2) {
                var any_rd = false;
                for (files) |*f| if (f.has_range_deletes) {
                    any_rd = true;
                    break;
                };
                if (!any_rd) {
                    var lo: usize = 0;
                    var hi: usize = files.len;
                    while (lo < hi) {
                        const mid = lo + (hi - lo) / 2;
                        if (std.mem.order(u8, files[mid].smallest.user_key, user_key) != .gt) {
                            lo = mid + 1;
                        } else {
                            hi = mid;
                        }
                    }
                    if (lo == 0) continue;
                    const fm = &files[lo - 1];
                    if (best_found and fm.max_seq <= best_seq) continue;
                    if (std.mem.order(u8, user_key, fm.largest.user_key) == .gt) continue;
                    const reader = self.fileReader(fm) orelse continue;
                    var tr = try reader.getPinned(allocator, user_key, snap, self.block_cache);
                    if (tr.range_del_seq > best_range_seq) best_range_seq = tr.range_del_seq;
                    if (tr.found) {
                        if (!best_found or tr.seq > best_seq) {
                            best_pin.release();
                            best_found = true;
                            best_deleted = tr.deleted;
                            best_seq = tr.seq;
                            best_pin = tr.pinned;
                        } else {
                            tr.release();
                        }
                    }
                    continue;
                }
            }

            var i: usize = files.len;
            while (i > 0) {
                i -= 1;
                const fm = &files[i];
                if (best_found and fm.max_seq <= best_seq and !fm.has_range_deletes) continue;
                if (std.mem.order(u8, user_key, fm.smallest.user_key) == .lt) continue;
                if (!fm.has_range_deletes and std.mem.order(u8, user_key, fm.largest.user_key) == .gt) continue;
                const reader = self.fileReader(fm) orelse continue;
                var tr = try reader.getPinned(allocator, user_key, snap, self.block_cache);
                if (tr.range_del_seq > best_range_seq) best_range_seq = tr.range_del_seq;
                if (tr.found) {
                    if (!best_found or tr.seq > best_seq) {
                        best_pin.release();
                        best_found = true;
                        best_deleted = tr.deleted;
                        best_seq = tr.seq;
                        best_pin = tr.pinned;
                    } else {
                        tr.release();
                    }
                } else if (self.opts.max_seek_compaction > 0 and lv + 1 < options_mod.max_levels) {
                    const prev_seeks = @atomicRmw(u64, &fm.seeks, .Add, 1, .monotonic);
                    if (prev_seeks + 1 >= self.opts.max_seek_compaction) {
                        @atomicStore(u64, &fm.seeks, 0, .monotonic);
                        trigger_seek_level = lv;
                    }
                }
            }
        }

        if (trigger_seek_level) |slv| {
            if (self.compact_thread != null) {
                self.scheduleCompaction(slv);
            }
        }

        if (!best_found or best_deleted or best_range_seq > best_seq) {
            best_pin.release();
            return null;
        }
        return best_pin;
    }

    pub fn getAt(self: *LSMTree, allocator: std.mem.Allocator, user_key: []const u8, snapshot_in: u64) !?[]u8 {
        return self.getAtWithSlot(allocator, user_key, snapshot_in, null);
    }

    pub fn getAtWithSlot(self: *LSMTree, allocator: std.mem.Allocator, user_key: []const u8, snapshot_in: u64, reader_slot: ?usize) !?[]u8 {
        var used_slot = false;
        if (reader_slot) |sidx| {
            self.reader_slots[sidx].active.store(1, .seq_cst);
            if (self.writer_waiting.load(.seq_cst) == 0) {
                used_slot = true;
            } else {
                self.reader_slots[sidx].active.store(0, .release);
                self.mu.lockSharedUncancelable(self.io);
            }
        } else {
            self.mu.lockSharedUncancelable(self.io);
        }
        defer {
            if (used_slot) {
                self.reader_slots[reader_slot.?].active.store(0, .release);
            } else {
                self.mu.unlockShared(self.io);
            }
        }

        const snap = @min(snapshot_in, self.seq_num.load(.acquire));
        var best_found = false;
        var best_deleted = false;
        var best_seq: u64 = 0;
        var best_val: ?[]u8 = null;
        errdefer if (best_val) |v| allocator.free(v);
        var best_range_seq: u64 = 0;

        // 1. Active Memtable + Immutable Memtable (if flushing in background)
        const mr = try self.mem.get(allocator, user_key, snap);
        if (mr.range_del_seq > best_range_seq) best_range_seq = mr.range_del_seq;
        if (mr.found) {
            best_found = true;
            best_deleted = mr.deleted;
            best_seq = mr.seq;
            best_val = mr.value;
        }

        if (self.imm) |im| {
            const ir = try im.get(allocator, user_key, snap);
            if (ir.range_del_seq > best_range_seq) best_range_seq = ir.range_del_seq;
            if (ir.found) {
                if (!best_found or ir.seq > best_seq) {
                    if (best_val) |v| allocator.free(v);
                    best_found = true;
                    best_deleted = ir.deleted;
                    best_seq = ir.seq;
                    best_val = ir.value;
                } else if (ir.value) |v| {
                    allocator.free(v);
                }
            }
        }

        // 2. Levels L0..L6 (with seek-triggered compaction tracking!)
        var trigger_seek_level: ?usize = null;
        for (0..options_mod.max_levels) |lv| {
            // In L0, newer files are appended at the end (scan in reverse for newest first)
            const files = self.levels[lv].items;
            var i: usize = files.len;
            while (i > 0) {
                i -= 1;
                const fm = &files[i];
                if (best_found and fm.max_seq <= best_seq and !fm.has_range_deletes) continue;
                if (std.mem.order(u8, user_key, fm.smallest.user_key) == .lt) continue;
                if (!fm.has_range_deletes and std.mem.order(u8, user_key, fm.largest.user_key) == .gt) continue;
                const reader = self.fileReader(fm) orelse continue;
                const tr = try reader.get(allocator, user_key, snap, self.block_cache);
                if (tr.range_del_seq > best_range_seq) best_range_seq = tr.range_del_seq;
                if (tr.found) {
                    if (!best_found or tr.seq > best_seq) {
                        if (best_val) |v| allocator.free(v);
                        best_found = true;
                        best_deleted = tr.deleted;
                        best_seq = tr.seq;
                        best_val = tr.value;
                    } else if (tr.value) |v| {
                        allocator.free(v);
                    }
                } else if (self.opts.max_seek_compaction > 0 and lv + 1 < options_mod.max_levels) {
                    const prev_seeks = @atomicRmw(u64, &fm.seeks, .Add, 1, .monotonic);
                    if (prev_seeks + 1 >= self.opts.max_seek_compaction) {
                        @atomicStore(u64, &fm.seeks, 0, .monotonic);
                        trigger_seek_level = lv;
                    }
                }
            }
        }

        if (trigger_seek_level) |slv| {
            if (self.compact_thread != null) {
                self.scheduleCompaction(slv);
            }
        }

        if (!best_found or best_deleted or best_range_seq > best_seq) {
            if (best_val) |v| allocator.free(v);
            return null;
        }
        return best_val;
    }

    /// Sorted-key, deduplicated MultiGet for cache-friendly batched point lookups.
    pub fn multiGetAt(self: *LSMTree, allocator: std.mem.Allocator, keys: []const []const u8, snap: u64) ![]PointValue {
        const out = try allocator.alloc(PointValue, keys.len);
        @memset(out, .{});
        errdefer {
            for (out) |pv| if (pv.value) |v| allocator.free(v);
            allocator.free(out);
        }
        if (keys.len == 0) return out;

        const order = try allocator.alloc(usize, keys.len);
        defer allocator.free(order);
        for (order, 0..) |*slot, i| slot.* = i;
        std.mem.sort(usize, order, keys, struct {
            fn lessThan(ks: []const []const u8, a: usize, b: usize) bool {
                return std.mem.order(u8, ks[a], ks[b]) == .lt;
            }
        }.lessThan);

        var prev_idx: ?usize = null;
        for (order) |idx| {
            if (prev_idx) |pi| {
                if (std.mem.eql(u8, keys[pi], keys[idx])) {
                    if (out[pi].found) {
                        out[idx] = .{ .found = true, .value = try allocator.dupe(u8, out[pi].value.?) };
                    }
                    continue;
                }
            }
            if (try self.getAt(allocator, keys[idx], snap)) |v| {
                out[idx] = .{ .found = true, .value = v };
            }
            prev_idx = idx;
        }
        return out;
    }

    /// Returns true if `user_key` has any committed version or range tombstone with seq > `snap`.
    pub fn changedSince(self: *LSMTree, user_key: []const u8, snap: u64) !bool {
        self.mu.lockSharedUncancelable(self.io);
        defer self.mu.unlockShared(self.io);

        const latest = self.seq_num.load(.acquire);
        if (latest <= snap) return false;

        const mr = try self.mem.get(self.allocator, user_key, latest);
        if (mr.value) |v| self.allocator.free(v);
        if (mr.range_del_seq > snap or (mr.found and mr.seq > snap)) return true;

        for (0..options_mod.max_levels) |lv| {
            for (self.levels[lv].items) |fm| {
                if (fm.max_seq <= snap) continue;
                const reader = self.readers.get(fm.number) orelse continue;
                const tr = try reader.get(self.allocator, user_key, latest, self.block_cache);
                if (tr.value) |v| self.allocator.free(v);
                if (tr.range_del_seq > snap or (tr.found and tr.seq > snap)) return true;
            }
        }
        return false;
    }

    /// Sub-linear O(log B) range size and cardinality estimator (samples up to 8 interior blocks per SSTable).
    pub fn estimateRangeBytes(self: *LSMTree, lower: ?[]const u8, upper: ?[]const u8) !RangeEstimate {
        return self.estimateRangeImpl(self.allocator, lower, upper, self.currentSequence(), false);
    }

    pub fn estimateRange(
        self: *LSMTree,
        allocator: std.mem.Allocator,
        snapshot_in: u64,
        lower: ?[]const u8,
        upper: ?[]const u8,
    ) !RangeEstimate {
        return self.estimateRangeImpl(allocator, lower, upper, snapshot_in, true);
    }

    fn estimateRangeImpl(
        self: *LSMTree,
        allocator: std.mem.Allocator,
        lower: ?[]const u8,
        upper: ?[]const u8,
        snapshot_in: u64,
        count_rows: bool,
    ) !RangeEstimate {
        self.mu.lockSharedUncancelable(self.io);
        defer self.mu.unlockShared(self.io);

        const snap = @min(snapshot_in, self.seq_num.load(.acquire));
        var est = RangeEstimate{};

        // 1. Sample active & immutable memtables (bounded exact scan up to 512 entries)
        const mems = [_]?*memtable_mod.MemTable{ self.mem, self.imm };
        for (mems) |m_opt| {
            const m = m_opt orelse continue;
            var entries: std.ArrayList(memtable_mod.MemEntry) = .empty;
            defer {
                for (entries.items) |e| {
                    allocator.free(e.user_key);
                    allocator.free(e.value);
                }
                entries.deinit(allocator);
            }
            const got_all = try m.collectRangeBounded(allocator, lower, upper, snap, 512, &entries);
            var mem_b: u64 = 0;
            var mem_rows: u64 = 0;
            var mem_vb: u64 = 0;
            for (entries.items) |e| {
                mem_b += e.user_key.len + e.value.len + 16;
                if (e.op_type == .value) {
                    mem_rows += 1;
                    mem_vb += e.value.len;
                }
            }
            if (!got_all and entries.items.len > 0 and m.approximateSize() > mem_b) {
                const scale: u64 = @max(1, m.approximateSize() / @max(1, mem_b));
                est.memory_bytes += m.approximateSize();
                if (count_rows) {
                    est.rows += mem_rows *| scale;
                    est.value_bytes += mem_vb *| scale;
                }
            } else {
                est.memory_bytes += mem_b;
                if (count_rows) {
                    est.rows += mem_rows;
                    est.value_bytes += mem_vb;
                }
            }
        }

        // 2. Estimate overlapping SSTable blocks via flat pointIndexSeek (reads at most 8 sampled blocks/SSTable)
        const max_block_samples: usize = 8;
        for (0..options_mod.max_levels) |lv| {
            for (self.levels[lv].items) |fm| {
                if (upper) |u| if (std.mem.order(u8, fm.smallest.user_key, u) != .lt) continue;
                if (lower) |l| if (std.mem.order(u8, fm.largest.user_key, l) == .lt) continue;
                const reader = self.readers.get(fm.number) orelse continue;
                const nblks = reader.point_index.len;
                if (nblks == 0) continue;

                const lo_blk: usize = if (lower) |l| @min(nblks, reader.pointIndexSeek(l)) else 0;
                if (lo_blk >= nblks) continue;
                var hi_blk: usize = if (upper) |u| @min(nblks, reader.pointIndexSeek(u) + 1) else nblks;
                if (hi_blk <= lo_blk) hi_blk = @min(nblks, lo_blk + 1);

                var span_bytes: u64 = 0;
                for (lo_blk..hi_blk) |bi| span_bytes += reader.point_index_cold[bi].size;
                est.disk_bytes += span_bytes;

                if (!count_rows) continue;

                const total_blks = hi_blk - lo_blk;
                const samples = @min(total_blks, max_block_samples);
                var sampled_rows: u64 = 0;
                var sampled_vbytes: u64 = 0;
                for (0..samples) |si| {
                    const bi = lo_blk + (si * total_blks) / samples;
                    const raw = reader.readDataBlock(reader.point_index_cold[bi].handle(), self.block_cache) catch continue;
                    defer reader.allocator.free(raw);
                    var bit = @import("block.zig").BlockIterator.init(allocator, raw, true) catch continue;
                    defer bit.deinit();
                    bit.seekToFirst() catch continue;
                    var prev_uk: []const u8 = "";
                    while (bit.isValid()) : (bit.next() catch break) {
                        const ik = key_mod.InternalKey.decode(bit.key()) catch continue;
                        if (ik.seq > snap) continue;
                        if (lower) |l| if (std.mem.order(u8, ik.user_key, l) == .lt) continue;
                        if (upper) |u| if (std.mem.order(u8, ik.user_key, u) != .lt) break;
                        if (prev_uk.len > 0 and std.mem.eql(u8, prev_uk, ik.user_key)) continue;
                        prev_uk = ik.user_key;
                        if (ik.op_type == .value) {
                            sampled_rows += 1;
                            sampled_vbytes += bit.value().len;
                        }
                    }
                    est.sampled_blocks += 1;
                }
                est.rows += (sampled_rows * total_blks) / @max(1, samples);
                est.value_bytes += (sampled_vbytes * total_blks) / @max(1, samples);
            }
        }
        return est;
    }

    /// Creates a consistent MVCC iterator over `[lower, upper)` at `snapshot_in`.
    pub fn newIteratorRange(
        self: *LSMTree,
        allocator: std.mem.Allocator,
        snapshot_in: u64,
        lower: ?[]const u8,
        upper: ?[]const u8,
    ) !Iterator {
        self.mu.lockSharedUncancelable(self.io);
        defer self.mu.unlockShared(self.io);

        const snap = @min(snapshot_in, self.seq_num.load(.acquire));

        // Collect all visible raw entries and range tombstones within [lower, upper)
        var raw_entries: std.ArrayList(memtable_mod.MemEntry) = .empty;
        defer {
            for (raw_entries.items) |e| {
                allocator.free(e.user_key);
                allocator.free(e.value);
            }
            raw_entries.deinit(allocator);
        }
        var ranges: std.ArrayList(key_mod.RangeTombstone) = .empty;
        defer {
            for (ranges.items) |*r| r.deinit(allocator);
            ranges.deinit(allocator);
        }

        // 1. Memtable + Immutable Memtable entries & range tombstones via O(log M) SkipList seek
        try self.mem.copyRanges(allocator, &ranges);
        var already_sorted = try self.mem.collectRange(allocator, lower, upper, snap, &raw_entries);
        if (self.imm) |im| {
            try im.copyRanges(allocator, &ranges);
            _ = try im.collectRange(allocator, lower, upper, snap, &raw_entries);
            already_sorted = false;
        }

        // 2. SSTable entries & range tombstones
        for (0..options_mod.max_levels) |lv| {
            for (self.levels[lv].items) |fm| {
                const reader = self.readers.get(fm.number) orelse continue;
                for (reader.meta.range_deletes.items) |rd| {
                    if (rd.seq <= snap) {
                        try ranges.append(allocator, try rd.clone(allocator));
                    }
                }
                if (lower) |lo| {
                    if (std.mem.order(u8, fm.largest.user_key, lo) == .lt) continue;
                }
                if (upper) |hi| {
                    if (std.mem.order(u8, fm.smallest.user_key, hi) != .lt) continue;
                }

                var tit = reader.iterator(allocator, self.block_cache);
                defer tit.deinit();
                if (lower) |lo| {
                    try tit.seekUserKey(lo);
                } else {
                    try tit.seekToFirst();
                }
                while (tit.isValid()) : (try tit.next()) {
                    const ik = try tit.internalKey();
                    if (upper) |hi| {
                        if (std.mem.order(u8, ik.user_key, hi) != .lt) break;
                    }
                    if (ik.seq > snap or ik.op_type == .range_delete) continue;
                    if (lower) |lo| {
                        if (std.mem.order(u8, ik.user_key, lo) == .lt) continue;
                    }
                    try raw_entries.append(allocator, .{
                        .user_key = try allocator.dupe(u8, ik.user_key),
                        .value = try allocator.dupe(u8, tit.value()),
                        .seq = ik.seq,
                        .op_type = ik.op_type,
                    });
                    already_sorted = false;
                }
            }
        }

        // Sort by InternalKey (user_key asc, seq desc) only if needed
        if (!already_sorted and raw_entries.items.len > 1) {
            std.mem.sort(memtable_mod.MemEntry, raw_entries.items, {}, struct {
                fn lessThan(_: void, a: memtable_mod.MemEntry, b: memtable_mod.MemEntry) bool {
                    return key_mod.InternalKey.compare(a.internalKey(), b.internalKey()) == .lt;
                }
            }.lessThan);
        }

        var out: std.ArrayList(EntryKV) = .empty;
        errdefer {
            for (out.items) |e| {
                allocator.free(e.key);
                allocator.free(e.value);
            }
            out.deinit(allocator);
        }
        try out.ensureTotalCapacity(allocator, raw_entries.items.len);

        var prev_user_key: ?[]const u8 = null;
        for (raw_entries.items) |*e| {
            if (prev_user_key) |pk| {
                if (std.mem.eql(u8, pk, e.user_key)) continue;
            }
            prev_user_key = e.user_key;
            if (e.op_type == .delete) continue;

            var shadowed = false;
            for (ranges.items) |rd| {
                if (rd.covers(e.user_key, e.seq, snap)) {
                    shadowed = true;
                    break;
                }
            }
            if (shadowed) continue;

            // Transfer ownership directly to `out` without extra dupe()!
            out.appendAssumeCapacity(.{
                .key = e.user_key,
                .value = e.value,
            });
            // Keep prev_user_key pointing to the live key in `out`
            prev_user_key = out.items[out.items.len - 1].key;
            e.user_key = &.{};
            e.value = &.{};
        }

        return .{
            .allocator = allocator,
            .entries = out,
            .index = 0,
            .valid = false,
            .lower = if (lower) |l| try allocator.dupe(u8, l) else null,
            .upper = if (upper) |u| try allocator.dupe(u8, u) else null,
        };
    }

    /// Opens a lazy streaming k-way merge iterator over `[lower, upper)` at `snapshot_in`.
    /// Reads SSTable blocks lazily on demand as `advance()` is called.
    pub fn newStreamingIterator(
        self: *LSMTree,
        allocator: std.mem.Allocator,
        snapshot_in: u64,
        lower: ?[]const u8,
        upper: ?[]const u8,
    ) !StreamingIterator {
        self.mu.lockSharedUncancelable(self.io);
        defer self.mu.unlockShared(self.io);

        const snap = @min(snapshot_in, self.seq_num.load(.acquire));
        var mem_entries: std.ArrayList(memtable_mod.MemEntry) = .empty;
        errdefer {
            for (mem_entries.items) |e| {
                allocator.free(e.user_key);
                allocator.free(e.value);
            }
            mem_entries.deinit(allocator);
        }
        var ranges: std.ArrayList(key_mod.RangeTombstone) = .empty;
        errdefer {
            for (ranges.items) |*r| r.deinit(allocator);
            ranges.deinit(allocator);
        }
        try self.mem.copyRanges(allocator, &ranges);
        var sorted = try self.mem.collectRange(allocator, lower, upper, snap, &mem_entries);
        if (self.imm) |im| {
            try im.copyRanges(allocator, &ranges);
            _ = try im.collectRange(allocator, lower, upper, snap, &mem_entries);
            sorted = false;
        }
        if (!sorted and mem_entries.items.len > 1) {
            std.mem.sort(memtable_mod.MemEntry, mem_entries.items, {}, struct {
                fn lessThan(_: void, a: memtable_mod.MemEntry, b: memtable_mod.MemEntry) bool {
                    return key_mod.InternalKey.compare(a.internalKey(), b.internalKey()) == .lt;
                }
            }.lessThan);
        }

        var sst_iters: std.ArrayList(sstable_mod.TableIterator) = .empty;
        errdefer {
            for (sst_iters.items) |*sit| sit.deinit();
            sst_iters.deinit(allocator);
        }
        for (0..options_mod.max_levels) |lv| {
            for (self.levels[lv].items) |fm| {
                const reader = self.readers.get(fm.number) orelse continue;
                for (reader.meta.range_deletes.items) |rd| {
                    if (rd.seq <= snap) try ranges.append(allocator, try rd.clone(allocator));
                }
                if (lower) |lo| if (std.mem.order(u8, fm.largest.user_key, lo) == .lt) continue;
                if (upper) |hi| if (std.mem.order(u8, fm.smallest.user_key, hi) != .lt) continue;
                var tit = reader.iterator(allocator, self.block_cache);
                if (lower) |lo| try tit.seekUserKey(lo) else try tit.seekToFirst();
                try sst_iters.append(allocator, tit);
            }
        }

        var sit = StreamingIterator{
            .allocator = allocator,
            .snap = snap,
            .lower = if (lower) |l| try allocator.dupe(u8, l) else null,
            .upper = if (upper) |u| try allocator.dupe(u8, u) else null,
            .reverse = false,
            .mem_entries = mem_entries,
            .mem_idx = 0,
            .sst_iters = sst_iters,
            .ranges = ranges,
            .cur_key = null,
            .cur_val = null,
            .exhausted = false,
        };
        try sit.advance();
        return sit;
    }

    const BlockOpenStatus = enum { found, block_exhausted, past_upper };

    const SstLevelRangeCursor = struct {
        lsm: *LSMTree,
        allocator: std.mem.Allocator,
        files: []const manifest_mod.FileMeta,
        file_idx: usize,
        file_end: usize,
        reader: ?*const sstable_mod.SSTableReader = null,
        blk_idx: usize = 0,
        snap: u64,
        upper: ?[]const u8,
        upper_inclusive: bool,
        reader_slot: ?usize,
        mode: enum { none, zfb, raw } = .none,
        zfb: block_mod.ZfbBlockCursor = .{},
        raw_it: ?block_mod.BlockIterator = null,
        raw_ik: key_mod.InternalKey = .{ .user_key = &.{}, .seq = 0, .op_type = .value },
        raw_val: []const u8 = &.{},
        pinned: cache_mod.PinnedBlock = .{ .data = &.{} },
        valid: bool = false,

        fn deinit(self: *SstLevelRangeCursor) void {
            if (self.raw_it) |*rit| {
                rit.deinit();
                self.raw_it = null;
            }
            self.pinned.release();
            self.valid = false;
            self.mode = .none;
        }

        inline fn userKey(self: *const SstLevelRangeCursor) []const u8 {
            return if (self.mode == .zfb) self.zfb.userKey() else self.raw_ik.user_key;
        }

        inline fn value(self: *const SstLevelRangeCursor) []const u8 {
            return if (self.mode == .zfb) self.zfb.value() else self.raw_val;
        }

        inline fn seq(self: *const SstLevelRangeCursor) u64 {
            return if (self.mode == .zfb) self.zfb.seq() else self.raw_ik.seq;
        }

        inline fn opType(self: *const SstLevelRangeCursor) key_mod.OpType {
            return if (self.mode == .zfb) self.zfb.opType() else self.raw_ik.op_type;
        }

        inline fn checkUpper(self: *const SstLevelRangeCursor, uk: []const u8) bool {
            const hi = self.upper orelse return true;
            const ord = std.mem.order(u8, uk, hi);
            return if (self.upper_inclusive) ord != .gt else ord == .lt;
        }

        fn landRawVisible(self: *SstLevelRangeCursor, skip_key: ?[]const u8) !BlockOpenStatus {
            const rit = &(self.raw_it orelse return .block_exhausted);
            while (rit.isValid()) : (try rit.next()) {
                const ik = try key_mod.InternalKey.decode(rit.key());
                if (!self.checkUpper(ik.user_key)) {
                    self.valid = false;
                    return .past_upper;
                }
                if (skip_key) |sk| {
                    if (std.mem.eql(u8, ik.user_key, sk)) continue;
                }
                if (ik.op_type == .range_delete or ik.seq > self.snap) continue;
                self.raw_ik = ik;
                self.raw_val = rit.value();
                self.valid = true;
                return .found;
            }
            self.valid = false;
            return .block_exhausted;
        }

        fn openRawBlock(
            self: *SstLevelRangeCursor,
            data: []const u8,
            lower: ?[]const u8,
            lower_inclusive: bool,
            skip_key: ?[]const u8,
        ) !BlockOpenStatus {
            var bit = try block_mod.BlockIterator.init(self.allocator, data, true);
            errdefer bit.deinit();
            if (lower) |lo| {
                const target = key_mod.InternalKey{
                    .user_key = lo,
                    .seq = if (lower_inclusive) self.snap else 0,
                    .op_type = if (lower_inclusive) .value else .delete,
                };
                const enc = try target.encodeAlloc(self.allocator);
                defer self.allocator.free(enc);
                try bit.seek(enc);
                if (!lower_inclusive) {
                    while (bit.isValid()) {
                        const ik = try key_mod.InternalKey.decode(bit.key());
                        if (std.mem.order(u8, ik.user_key, lo) != .gt) {
                            try bit.next();
                        } else break;
                    }
                }
            } else {
                try bit.seekToFirst();
            }
            self.raw_it = bit;
            self.mode = .raw;
            return self.landRawVisible(skip_key);
        }

        fn finishZfbOpen(self: *SstLevelRangeCursor, skip_key: ?[]const u8) BlockOpenStatus {
            self.mode = .zfb;
            if (skip_key) |sk| {
                while (self.zfb.valid and std.mem.eql(u8, self.zfb.userKey(), sk)) {
                    self.zfb.advance();
                }
            }
            if (!self.zfb.valid) {
                self.valid = false;
                return .block_exhausted;
            }
            if (!self.checkUpper(self.zfb.userKey())) {
                self.valid = false;
                return .past_upper;
            }
            self.valid = true;
            return .found;
        }

        fn openBlock(
            self: *SstLevelRangeCursor,
            comptime lockfree: bool,
            r: *const sstable_mod.SSTableReader,
            bi: usize,
            lower: ?[]const u8,
            lower_inclusive: bool,
            skip_key: ?[]const u8,
        ) !BlockOpenStatus {
            if (self.raw_it) |*rit| {
                rit.deinit();
                self.raw_it = null;
            }
            self.pinned.release();
            self.mode = .none;
            self.valid = false;

            if (lockfree) {
                const packed_val = r.point_index[bi].cached_slot.load(.acquire);
                switch (cache_mod.BlockCache.unpackDirectSlot(packed_val)) {
                    .zfb => |z| {
                        self.lsm.block_cache.recordDirectHits(self.reader_slot, 1);
                        self.zfb = block_mod.ZfbBlockCursor.initZfb1(z.entries_ptr, z.count, z.vlen, self.snap, lower, lower_inclusive);
                        return self.finishZfbOpen(skip_key);
                    },
                    .zfb2 => |z2| {
                        self.lsm.block_cache.recordDirectHits(self.reader_slot, 1);
                        self.zfb = block_mod.ZfbBlockCursor.initZfb2(z2.base_ptr, z2.count, self.snap, lower, lower_inclusive);
                        return self.finishZfbOpen(skip_key);
                    },
                    .zfb3 => |z3| {
                        self.lsm.block_cache.recordDirectHits(self.reader_slot, 1);
                        self.zfb = block_mod.ZfbBlockCursor.initZfb3(z3.base_ptr, z3.count, z3.dir_off, self.snap, lower, lower_inclusive);
                        return self.finishZfbOpen(skip_key);
                    },
                    .raw => |data| {
                        self.lsm.block_cache.recordDirectHits(self.reader_slot, 1);
                        return self.openRawBlock(data, lower, lower_inclusive, skip_key);
                    },
                    .empty => {
                        const cold = r.point_index_cold[bi];
                        if (self.lsm.block_cache.getLockFreeSlice(r.file_num, cold.offset, self.reader_slot)) |data| {
                            if (block_mod.ZfbBlockCursor.initFromSlice(data, self.snap, lower, lower_inclusive)) |zc| {
                                self.zfb = zc;
                                return self.finishZfbOpen(skip_key);
                            }
                            return self.openRawBlock(data, lower, lower_inclusive, skip_key);
                        }
                        // EBR cache miss: load ONLY this missing block in-place without tearing down L0/L1 DirectSlot cursors!
                        self.pinned = try r.readDataBlockPinnedAfterMissWithSlot(
                            .{ .offset = cold.offset, .size = cold.size },
                            self.lsm.block_cache,
                            &r.point_index[bi].cached_slot,
                        );
                        if (block_mod.ZfbBlockCursor.initFromSlice(self.pinned.data, self.snap, lower, lower_inclusive)) |zc| {
                            self.zfb = zc;
                            return self.finishZfbOpen(skip_key);
                        }
                        return self.openRawBlock(self.pinned.data, lower, lower_inclusive, skip_key);
                    },
                }
            } else {
                self.pinned = try r.readDataBlockPinnedWithSlot(bi, self.lsm.block_cache);
                if (block_mod.ZfbBlockCursor.initFromSlice(self.pinned.data, self.snap, lower, lower_inclusive)) |zc| {
                    self.zfb = zc;
                    return self.finishZfbOpen(skip_key);
                }
                return self.openRawBlock(self.pinned.data, lower, lower_inclusive, skip_key);
            }
        }

        fn seek(self: *SstLevelRangeCursor, comptime lockfree: bool, lower: ?[]const u8, lower_inclusive: bool) !void {
            while (self.file_idx < self.file_end) : (self.file_idx += 1) {
                const fm = &self.files[self.file_idx];
                if (!self.checkUpper(fm.smallest.user_key)) {
                    self.valid = false;
                    return;
                }
                const r = self.lsm.fileReader(fm) orelse continue;
                var bi: usize = 0;
                if (lower) |lo| {
                    if (r.uniform_20b_prefix and lo.len == 20 and std.mem.eql(u8, lo[0..12], &r.prefix12)) {
                        const k64 = std.mem.readInt(u64, lo[12..20], .big);
                        const g = r.pointIndexGuessU64(k64);
                        bi = r.pointIndexSeekU64FromGuess(k64, g);
                    } else {
                        bi = r.pointIndexSeek(lo);
                    }
                }
                var first_blk = true;
                while (bi < r.point_index.len) : (bi += 1) {
                    const use_lo = if (first_blk) lower else null;
                    first_blk = false;
                    switch (try self.openBlock(lockfree, r, bi, use_lo, lower_inclusive, null)) {
                        .found => {
                            self.reader = r;
                            self.blk_idx = bi;
                            return;
                        },
                        .past_upper => {
                            self.valid = false;
                            return;
                        },
                        .block_exhausted => {},
                    }
                }
            }
            self.valid = false;
        }

        fn advanceAcrossBlocks(self: *SstLevelRangeCursor, comptime lockfree: bool, skip_key: ?[]const u8) !void {
            if (self.reader) |r| {
                var bi = self.blk_idx + 1;
                while (bi < r.point_index.len) : (bi += 1) {
                    switch (try self.openBlock(lockfree, r, bi, null, true, skip_key)) {
                        .found => {
                            self.blk_idx = bi;
                            return;
                        },
                        .past_upper => {
                            self.valid = false;
                            return;
                        },
                        .block_exhausted => {},
                    }
                }
            }
            self.file_idx += 1;
            self.reader = null;
            while (self.file_idx < self.file_end) : (self.file_idx += 1) {
                const fm = &self.files[self.file_idx];
                if (!self.checkUpper(fm.smallest.user_key)) {
                    self.valid = false;
                    return;
                }
                const r = self.lsm.fileReader(fm) orelse continue;
                var bi: usize = 0;
                while (bi < r.point_index.len) : (bi += 1) {
                    switch (try self.openBlock(lockfree, r, bi, null, true, skip_key)) {
                        .found => {
                            self.reader = r;
                            self.blk_idx = bi;
                            return;
                        },
                        .past_upper => {
                            self.valid = false;
                            return;
                        },
                        .block_exhausted => {},
                    }
                }
            }
            self.valid = false;
        }

        fn advance(self: *SstLevelRangeCursor, comptime lockfree: bool) !void {
            if (!self.valid) return;
            if (self.mode == .zfb) {
                self.zfb.advance();
                if (self.zfb.valid) {
                    if (self.checkUpper(self.zfb.userKey())) return;
                    self.valid = false;
                    return;
                }
                return self.advanceAcrossBlocks(lockfree, null);
            }
            // Raw block path: copy current key so we skip any older duplicate versions of the same user_key
            var prev_stack: [512]u8 = undefined;
            var prev_heap: ?[]u8 = null;
            defer if (prev_heap) |ph| self.allocator.free(ph);
            const cur_k = self.raw_ik.user_key;
            const prev_key: []const u8 = if (cur_k.len <= prev_stack.len) blk: {
                @memcpy(prev_stack[0..cur_k.len], cur_k);
                break :blk prev_stack[0..cur_k.len];
            } else blk: {
                const ph = try self.allocator.dupe(u8, cur_k);
                prev_heap = ph;
                break :blk ph;
            };
            const rit = &(self.raw_it orelse {
                self.valid = false;
                return;
            });
            try rit.next();
            switch (try self.landRawVisible(prev_key)) {
                .found => return,
                .past_upper => {
                    self.valid = false;
                    return;
                },
                .block_exhausted => return self.advanceAcrossBlocks(lockfree, prev_key),
            }
        }

        const PrefixRel = enum { before, match, past };

        inline fn compareKeyToPrefix(k: []const u8, pfx: []const u8) PrefixRel {
            const n = @min(k.len, pfx.len);
            const ord = std.mem.order(u8, k[0..n], pfx[0..n]);
            if (ord == .lt) return .before;
            if (ord == .gt) return .past;
            return if (k.len >= pfx.len) .match else .before;
        }

        /// Monotonic forward seek for sorted prefix queries. Reuses already-pinned ZFB blocks
        /// and skips opening SSTables whose `smallest.user_key` is already strictly past `pfx`.
        fn seekForwardForPrefix(
            self: *SstLevelRangeCursor,
            comptime lockfree: bool,
            pfx: []const u8,
            hint_r: ?*const sstable_mod.SSTableReader,
            hint_fi: usize,
            hint_bi: usize,
        ) !void {
            if (self.valid) {
                const rel = compareKeyToPrefix(self.userKey(), pfx);
                if (rel != .before) return;
            }

            // Fast path when caller already resolved (file_idx, reader, blk_idx) via 32-way prefetch!
            if (hint_r) |hr| {
                self.file_idx = hint_fi;
                if (self.reader == hr and self.blk_idx == hint_bi and self.mode == .zfb and self.zfb.kind != .none) {
                    switch (self.zfb.kind) {
                        .zfb1 => self.zfb = block_mod.ZfbBlockCursor.initZfb1(self.zfb.base_ptr, self.zfb.count, self.zfb.vlen, self.snap, pfx, true),
                        .zfb2 => self.zfb = block_mod.ZfbBlockCursor.initZfb2(self.zfb.base_ptr, self.zfb.count, self.snap, pfx, true),
                        .zfb3 => self.zfb = block_mod.ZfbBlockCursor.initZfb3(self.zfb.base_ptr, self.zfb.count, self.zfb.dir_off, self.snap, pfx, true),
                        .none => unreachable,
                    }
                    if (self.finishZfbOpen(null) == .found) return;
                    return self.advanceAcrossBlocks(lockfree, null);
                }
                if (hint_bi < hr.point_index.len) {
                    self.reader = hr;
                    self.blk_idx = hint_bi;
                    if (try self.openBlock(lockfree, hr, hint_bi, pfx, true, null) == .found) return;
                    return self.advanceAcrossBlocks(lockfree, null);
                }
                self.valid = false;
                return;
            }

            // Stay inside current file if `pfx <= files[file_idx].largest.user_key`
            if (self.file_idx < self.file_end) {
                const cur_fm = &self.files[self.file_idx];
                if (std.mem.order(u8, cur_fm.largest.user_key, pfx) == .lt) {
                    // Advance monotonically across disjoint level files
                    self.reader = null;
                    self.valid = false;
                    const rem = self.files[self.file_idx + 1 .. self.file_end];
                    const adv = findFirstOverlappingFile(rem, pfx, true);
                    self.file_idx = self.file_idx + 1 + adv;
                }
            }

            if (self.file_idx >= self.file_end) {
                self.valid = false;
                return;
            }

            const fm = &self.files[self.file_idx];
            // If even the smallest key in this file is strictly past `pfx`, park here without opening a block!
            if (compareKeyToPrefix(fm.smallest.user_key, pfx) == .past) {
                self.valid = false;
                return;
            }

            const r = self.lsm.fileReader(fm) orelse {
                self.valid = false;
                return;
            };
            const bi = r.pointIndexSeek(pfx);
            if (bi >= r.point_index.len) {
                self.file_idx += 1;
                self.reader = null;
                self.valid = false;
                return;
            }
            // Same ZFB block reuse (0 BlockCache lookups!)
            if (self.reader == r and self.blk_idx == bi and self.mode == .zfb and self.zfb.kind != .none) {
                switch (self.zfb.kind) {
                    .zfb1 => self.zfb = block_mod.ZfbBlockCursor.initZfb1(self.zfb.base_ptr, self.zfb.count, self.zfb.vlen, self.snap, pfx, true),
                    .zfb2 => self.zfb = block_mod.ZfbBlockCursor.initZfb2(self.zfb.base_ptr, self.zfb.count, self.snap, pfx, true),
                    .zfb3 => self.zfb = block_mod.ZfbBlockCursor.initZfb3(self.zfb.base_ptr, self.zfb.count, self.zfb.dir_off, self.snap, pfx, true),
                    .none => unreachable,
                }
                if (self.finishZfbOpen(null) == .found) return;
                return self.advanceAcrossBlocks(lockfree, null);
            }

            self.reader = r;
            self.blk_idx = bi;
            if (try self.openBlock(lockfree, r, bi, pfx, true, null) == .found) return;
            return self.advanceAcrossBlocks(lockfree, null);
        }
    };

    const ResumeKeyBuf = struct {
        stack: [512]u8 = undefined,
        heap: ?[]u8 = null,
        len: usize = 0,
        has_key: bool = false,

        fn deinit(self: *ResumeKeyBuf, allocator: std.mem.Allocator) void {
            if (self.heap) |h| {
                allocator.free(h);
                self.heap = null;
            }
        }

        fn set(self: *ResumeKeyBuf, allocator: std.mem.Allocator, k: []const u8) !void {
            if (self.heap) |h| {
                allocator.free(h);
                self.heap = null;
            }
            if (k.len <= self.stack.len) {
                @memcpy(self.stack[0..k.len], k);
                self.len = k.len;
            } else {
                const h = try allocator.dupe(u8, k);
                self.heap = h;
                self.len = k.len;
            }
            self.has_key = true;
        }

        inline fn slice(self: *const ResumeKeyBuf) []const u8 {
            return if (self.heap) |h| h else self.stack[0..self.len];
        }
    };

    fn findFirstOverlappingFile(files: []const manifest_mod.FileMeta, lower: ?[]const u8, lower_inclusive: bool) usize {
        const lo = lower orelse return 0;
        var l: usize = 0;
        var r: usize = files.len;
        while (l < r) {
            const mid = l + ((r - l) >> 1);
            const ord = std.mem.order(u8, files[mid].largest.user_key, lo);
            if (ord == .lt or (!lower_inclusive and ord == .eq)) {
                l = mid + 1;
            } else {
                r = mid;
            }
        }
        return l;
    }

    fn runRangeLimitFast(
        self: *LSMTree,
        comptime lockfree: bool,
        allocator: std.mem.Allocator,
        lower: ?[]const u8,
        lower_inclusive: bool,
        upper: ?[]const u8,
        upper_inclusive: bool,
        limit: usize,
        snap: u64,
        reader_slot: ?usize,
        delivered_io: *usize,
        resume_key: *ResumeKeyBuf,
        ctx: anytype,
        comptime onFound: fn (@TypeOf(ctx), []const u8, []const u8) anyerror!void,
    ) !bool {
        // 1. Seek MemTable and immutable MemTable lazily in O(log N) with 0 allocations
        var mem_cursors: [2]memtable_mod.MemTable.RangeCursor = undefined;
        var num_mem: usize = 0;
        if (self.mem.entry_count.load(.acquire) > 0) {
            const mc = memtable_mod.MemTable.RangeCursor.seek(self.mem, lower, lower_inclusive, upper, upper_inclusive, snap);
            if (mc.valid) {
                mem_cursors[num_mem] = mc;
                num_mem += 1;
            }
        }
        if (self.imm) |im| {
            if (im.entry_count.load(.acquire) > 0) {
                const ic = memtable_mod.MemTable.RangeCursor.seek(im, lower, lower_inclusive, upper, upper_inclusive, snap);
                if (ic.valid) {
                    mem_cursors[num_mem] = ic;
                    num_mem += 1;
                }
            }
        }

        // 2. Open lazy SSTable cursors: overlapping L0 files + at most 1 starting SSTable per level L1..L6
        var sst_cursors: [70]SstLevelRangeCursor = undefined;
        var num_sst: usize = 0;
        defer {
            for (sst_cursors[0..num_sst]) |*sc| sc.deinit();
        }

        // L0 (files may overlap each other)
        const l0_files = self.levels[0].items;
        for (l0_files, 0..) |*fm, fi| {
            if (lower) |lo| {
                const ord = std.mem.order(u8, fm.largest.user_key, lo);
                if (ord == .lt or (!lower_inclusive and ord == .eq)) continue;
            }
            if (upper) |hi| {
                const ord = std.mem.order(u8, fm.smallest.user_key, hi);
                if (ord == .gt or (!upper_inclusive and ord == .eq)) continue;
            }
            if (num_sst >= 64) return false; // too many overlapping L0 files -> fallback
            sst_cursors[num_sst] = .{
                .lsm = self,
                .allocator = allocator,
                .files = l0_files,
                .file_idx = fi,
                .file_end = fi + 1,
                .snap = snap,
                .upper = upper,
                .upper_inclusive = upper_inclusive,
                .reader_slot = reader_slot,
            };
            const slot_idx = num_sst;
            num_sst += 1;
            try sst_cursors[slot_idx].seek(lockfree, lower, lower_inclusive);
            if (!sst_cursors[slot_idx].valid) {
                sst_cursors[slot_idx].deinit();
                num_sst -= 1;
            }
        }

        // L1..L6 (strictly sorted non-overlapping files: binary search 1 starting file per level!)
        for (1..options_mod.max_levels) |lv| {
            const files = self.levels[lv].items;
            if (files.len == 0) continue;
            const fi = findFirstOverlappingFile(files, lower, lower_inclusive);
            if (fi >= files.len) continue;
            if (upper) |hi| {
                const ord = std.mem.order(u8, files[fi].smallest.user_key, hi);
                if (ord == .gt or (!upper_inclusive and ord == .eq)) continue;
            }
            sst_cursors[num_sst] = .{
                .lsm = self,
                .allocator = allocator,
                .files = files,
                .file_idx = fi,
                .file_end = files.len,
                .snap = snap,
                .upper = upper,
                .upper_inclusive = upper_inclusive,
                .reader_slot = reader_slot,
            };
            const slot_idx = num_sst;
            num_sst += 1;
            try sst_cursors[slot_idx].seek(lockfree, lower, lower_inclusive);
            if (!sst_cursors[slot_idx].valid) {
                sst_cursors[slot_idx].deinit();
                num_sst -= 1;
            }
        }

        // 3. K-way merge loop with single-block ZFB burst fast path!
        while (delivered_io.* < limit) {
            var best_is_mem = false;
            var best_idx: usize = 0;
            var found_any = false;
            var best_key: []const u8 = &.{};
            var best_seq: u64 = 0;
            var has_tie = false;
            var next_other_key: ?[]const u8 = null;

            for (mem_cursors[0..num_mem], 0..) |*mc, mi| {
                if (!mc.valid) continue;
                const k = mc.userKey();
                const s = mc.seq();
                if (!found_any) {
                    found_any = true;
                    best_is_mem = true;
                    best_idx = mi;
                    best_key = k;
                    best_seq = s;
                } else {
                    const ord = std.mem.order(u8, k, best_key);
                    if (ord == .lt) {
                        next_other_key = best_key;
                        best_is_mem = true;
                        best_idx = mi;
                        best_key = k;
                        best_seq = s;
                        has_tie = false;
                    } else if (ord == .eq) {
                        has_tie = true;
                        if (s > best_seq) {
                            best_is_mem = true;
                            best_idx = mi;
                            best_key = k;
                            best_seq = s;
                        }
                    } else if (next_other_key == null or std.mem.order(u8, k, next_other_key.?) == .lt) {
                        next_other_key = k;
                    }
                }
            }

            for (sst_cursors[0..num_sst], 0..) |*sc, si| {
                if (!sc.valid) continue;
                const k = sc.userKey();
                const s = sc.seq();
                if (!found_any) {
                    found_any = true;
                    best_is_mem = false;
                    best_idx = si;
                    best_key = k;
                    best_seq = s;
                } else {
                    const ord = std.mem.order(u8, k, best_key);
                    if (ord == .lt) {
                        next_other_key = best_key;
                        best_is_mem = false;
                        best_idx = si;
                        best_key = k;
                        best_seq = s;
                        has_tie = false;
                    } else if (ord == .eq) {
                        has_tie = true;
                        if (s > best_seq) {
                            best_is_mem = false;
                            best_idx = si;
                            best_key = k;
                            best_seq = s;
                        }
                    } else if (next_other_key == null or std.mem.order(u8, k, next_other_key.?) == .lt) {
                        next_other_key = k;
                    }
                }
            }

            if (!found_any) break;

            // Single-block ZFB burst fast path: emit consecutive entries directly out of L1-hot ZFB1/ZFB2/ZFB3
            // without per-row K-way comparisons as long as we remain strictly below `next_other_key` and within `upper`!
            if (!best_is_mem and !has_tie and sst_cursors[best_idx].mode == .zfb and sst_cursors[best_idx].zfb.all_visible) {
                const sc = &sst_cursors[best_idx];
                const z = &sc.zfb;

                // Ultra-tight inner burst for ZFB1 when upper bound & next_other_key allow integer-only bounds!
                if (z.kind == .zfb1) {
                    const pfx = z.key_buf[0..12];
                    var blk_upper_safe = false;
                    var upper_u64_bound: u64 = std.math.maxInt(u64);
                    var upper_u64_incl = true;
                    if (upper) |hi| {
                        const cmp_len = @min(@as(usize, 12), hi.len);
                        const pord = std.mem.order(u8, pfx[0..cmp_len], hi[0..cmp_len]);
                        if (pord == .lt) {
                            blk_upper_safe = true; // entire ZFB1 prefix12 < upper!
                        } else if (pord == .eq and hi.len == 20) {
                            blk_upper_safe = true;
                            upper_u64_bound = std.mem.readInt(u64, hi[12..20], .big);
                            upper_u64_incl = upper_inclusive;
                        }
                    } else {
                        blk_upper_safe = true;
                    }

                    var other_safe = false;
                    var other_u64_bound: u64 = std.math.maxInt(u64);
                    var other_has_bound = false;
                    if (next_other_key) |nok| {
                        const cmp_len = @min(@as(usize, 12), nok.len);
                        const pord = std.mem.order(u8, pfx[0..cmp_len], nok[0..cmp_len]);
                        if (pord == .lt) {
                            other_safe = true; // next_other_key is strictly past this entire prefix12!
                        } else if (pord == .eq and nok.len == 20) {
                            other_safe = true;
                            other_has_bound = true;
                            other_u64_bound = std.mem.readInt(u64, nok[12..20], .big);
                        }
                    } else {
                        other_safe = true;
                    }

                    if (blk_upper_safe and other_safe) {
                        const stride: usize = 8 + @as(usize, z.vlen);
                        const vlen: usize = z.vlen;
                        const cnt: usize = z.count;
                        var idx: usize = z.idx;
                        const max_burst = @min(cnt, idx + (limit - delivered_io.*));

                        if (!other_has_bound and upper_u64_bound == std.math.maxInt(u64) and upper_u64_incl) {
                            // Unconstrained straight-line burst!
                            while (idx < max_burst) : (idx += 1) {
                                const ep = z.base_ptr + idx * stride;
                                const ku64 = std.mem.readInt(u64, ep[0..8], .little);
                                std.mem.writeInt(u64, z.key_buf[12..20], ku64, .big);
                                try onFound(ctx, z.key_buf[0..20], ep[8 .. 8 + vlen]);
                                delivered_io.* += 1;
                            }
                            if (delivered_io.* >= limit) break;
                            if (lockfree and idx > z.idx) {
                                const last_ep = z.base_ptr + (idx - 1) * stride;
                                std.mem.writeInt(u64, z.key_buf[12..20], std.mem.readInt(u64, last_ep[0..8], .little), .big);
                                try resume_key.set(allocator, z.key_buf[0..20]);
                            }
                            z.idx = @intCast(idx);
                            if (idx < cnt) {
                                z.loadZfb1FromCurrent();
                            } else {
                                z.valid = false;
                                try sc.advanceAcrossBlocks(lockfree, null);
                            }
                            continue;
                        }

                        // Integer-bounded ZFB1 burst (single u64 compare per row!)
                        var hit_upper = false;
                        while (idx < max_burst) : (idx += 1) {
                            const ep = z.base_ptr + idx * stride;
                            const ku64 = std.mem.readInt(u64, ep[0..8], .little);
                            if (if (upper_u64_incl) ku64 > upper_u64_bound else ku64 >= upper_u64_bound) {
                                hit_upper = true;
                                break;
                            }
                            if (other_has_bound and ku64 >= other_u64_bound) break;
                            std.mem.writeInt(u64, z.key_buf[12..20], ku64, .big);
                            try onFound(ctx, z.key_buf[0..20], ep[8 .. 8 + vlen]);
                            delivered_io.* += 1;
                        }
                        if (delivered_io.* >= limit) break;
                        if (hit_upper) {
                            sc.valid = false;
                            continue;
                        }
                        if (lockfree and idx > z.idx) {
                            const last_ep = z.base_ptr + (idx - 1) * stride;
                            std.mem.writeInt(u64, z.key_buf[12..20], std.mem.readInt(u64, last_ep[0..8], .little), .big);
                            try resume_key.set(allocator, z.key_buf[0..20]);
                        }
                        z.idx = @intCast(idx);
                        if (idx < cnt) {
                            z.loadZfb1FromCurrent();
                        } else {
                            z.valid = false;
                            try sc.advanceAcrossBlocks(lockfree, null);
                        }
                        continue;
                    }
                }

                // General ZFB1/ZFB2/ZFB3 inner burst (zero K-way overhead across arbitrary key/value lengths!)
                while (delivered_io.* < limit and z.valid) {
                    const uk = z.userKey();
                    if (!sc.checkUpper(uk)) {
                        sc.valid = false;
                        break;
                    }
                    if (next_other_key) |nok| {
                        if (std.mem.order(u8, uk, nok) != .lt) break;
                    }
                    try onFound(ctx, uk, z.value());
                    delivered_io.* += 1;
                    if (delivered_io.* >= limit) break;
                    if (lockfree) {
                        // Only save resume_key if stepping might cross a block boundary!
                        if (z.idx + 1 >= z.count) {
                            try resume_key.set(allocator, uk);
                        }
                    }
                    z.advance();
                }
                if (delivered_io.* >= limit) break;
                if (sc.valid and !z.valid) {
                    try sc.advanceAcrossBlocks(lockfree, null);
                }
                continue;
            }

            // General K-way step (handles MemTable winners, ties, tombstones, mixed-seq & raw blocks)
            const win_op = if (best_is_mem) mem_cursors[best_idx].opType() else sst_cursors[best_idx].opType();
            if (win_op == .value) {
                const win_val = if (best_is_mem) mem_cursors[best_idx].value() else sst_cursors[best_idx].value();
                try onFound(ctx, best_key, win_val);
                delivered_io.* += 1;
                if (delivered_io.* >= limit) break;
            }

            // Save resume key in lockfree mode before advancing any SST cursor that could hit a cache miss
            if (lockfree) {
                try resume_key.set(allocator, best_key);
            }

            // Advance all OTHER cursors tied on `best_key` first (while winner's `best_key` slice is untouched!)
            if (has_tie) {
                for (mem_cursors[0..num_mem], 0..) |*mc, mi| {
                    if (!mc.valid or (best_is_mem and mi == best_idx)) continue;
                    if (std.mem.eql(u8, mc.userKey(), best_key)) mc.advance();
                }
                for (sst_cursors[0..num_sst], 0..) |*sc, si| {
                    if (!sc.valid or (!best_is_mem and si == best_idx)) continue;
                    if (std.mem.eql(u8, sc.userKey(), best_key)) try sc.advance(lockfree);
                }
            }

            // Advance the winning cursor itself
            if (best_is_mem) {
                mem_cursors[best_idx].advance();
            } else {
                try sst_cursors[best_idx].advance(lockfree);
            }
        }
        return true;
    }

    fn visitRangeLimitFallback(
        self: *LSMTree,
        allocator: std.mem.Allocator,
        lower: ?[]const u8,
        lower_inclusive: bool,
        upper: ?[]const u8,
        upper_inclusive: bool,
        limit: usize,
        snapshot_in: u64,
        ctx: anytype,
        comptime onFound: fn (@TypeOf(ctx), []const u8, []const u8) anyerror!void,
    ) !usize {
        // StreamingIterator takes `[lower, upper)` (exclusive upper); when upper_inclusive is true,
        // pass null upper to StreamingIterator and enforce `uk <= upper` here.
        const sit_upper: ?[]const u8 = if (upper_inclusive) null else upper;
        var sit = try self.newStreamingIterator(allocator, snapshot_in, lower, sit_upper);
        defer sit.deinit();
        var delivered: usize = 0;
        while (sit.isValid() and delivered < limit) : (try sit.advance()) {
            const k = sit.key();
            if (!lower_inclusive) {
                if (lower) |lo| {
                    if (std.mem.order(u8, k, lo) != .gt) continue;
                }
            }
            if (upper_inclusive) {
                if (upper) |hi| {
                    if (std.mem.order(u8, k, hi) == .gt) break;
                }
            }
            try onFound(ctx, k, sit.value());
            delivered += 1;
        }
        return delivered;
    }

    /// Zero-copy, lock-free lazy forward range-limit visitor: visits up to `limit` live key/value
    /// pairs in ascending user-key order within `(lower | [lower) .. (upper | upper])` at `snapshot_in`.
    /// - O(log N) MemTable SkipList seek (0 heap copies)
    /// - Binary searches ONLY the single starting SSTable per non-overlapping level `L1..L6`
    /// - Direct-slot `ZFB1`/`ZFB2`/`ZFB3` zero-copy block cursors with single-block burst fast path
    /// - Cleanly falls back to pinned blocks on cache miss and to `StreamingIterator` on range tombstones
    pub fn visitRangeLimitWithSlot(
        self: *LSMTree,
        allocator: std.mem.Allocator,
        lower: ?[]const u8,
        lower_inclusive: bool,
        upper: ?[]const u8,
        upper_inclusive: bool,
        limit: usize,
        snapshot_in: u64,
        reader_slot: ?usize,
        ctx: anytype,
        comptime onFound: fn (@TypeOf(ctx), []const u8, []const u8) anyerror!void,
    ) !usize {
        if (limit == 0) return 0;

        var delivered: usize = 0;
        var need_fallback = false;
        {
            var used_slot = false;
            if (reader_slot) |sidx| {
                self.reader_slots[sidx].active.store(1, .seq_cst);
                if (self.writer_waiting.load(.seq_cst) == 0) {
                    used_slot = true;
                } else {
                    self.reader_slots[sidx].active.store(0, .release);
                    self.mu.lockSharedUncancelable(self.io);
                }
            } else {
                self.mu.lockSharedUncancelable(self.io);
            }
            defer {
                if (used_slot) {
                    self.reader_slots[reader_slot.?].active.store(0, .release);
                } else {
                    self.mu.unlockShared(self.io);
                }
            }

            if (self.has_any_range_deletes.load(.acquire) or self.mem.is_hash or (self.imm != null and self.imm.?.is_hash)) {
                need_fallback = true;
            } else {
                const snap = @min(snapshot_in, self.seq_num.load(.acquire));
                if (snap == 0) return 0;

                var resume_key = ResumeKeyBuf{};
                defer resume_key.deinit(allocator);

                var ran_lockfree_miss = false;
                if (reader_slot != null and self.block_cache.enterLockFreeRead(reader_slot)) {
                    const lf_res = blk: {
                        defer self.block_cache.exitLockFreeRead(reader_slot);
                        break :blk self.runRangeLimitFast(
                            true,
                            allocator,
                            lower,
                            lower_inclusive,
                            upper,
                            upper_inclusive,
                            limit,
                            snap,
                            reader_slot,
                            &delivered,
                            &resume_key,
                            ctx,
                            onFound,
                        );
                    };
                    if (lf_res) |ok| {
                        if (ok) return delivered;
                        need_fallback = true;
                    } else |err| {
                        if (err == error.CacheMissNeeded) {
                            ran_lockfree_miss = true;
                        } else {
                            return err;
                        }
                    }
                } else {
                    ran_lockfree_miss = true;
                }

                if (ran_lockfree_miss and !need_fallback and delivered < limit) {
                    const pin_lower: ?[]const u8 = if (resume_key.has_key) resume_key.slice() else lower;
                    const pin_lower_incl: bool = if (resume_key.has_key) false else lower_inclusive;
                    const ok = try self.runRangeLimitFast(
                        false,
                        allocator,
                        pin_lower,
                        pin_lower_incl,
                        upper,
                        upper_inclusive,
                        limit,
                        snap,
                        reader_slot,
                        &delivered,
                        &resume_key,
                        ctx,
                        onFound,
                    );
                    if (ok) return delivered;
                    need_fallback = true;
                }
            }
        }

        if (need_fallback) {
            return self.visitRangeLimitFallback(allocator, lower, lower_inclusive, upper, upper_inclusive, limit, snapshot_in, ctx, onFound);
        }
        return delivered;
    }

    fn runMultiPrefixFast(
        self: *LSMTree,
        comptime lockfree: bool,
        allocator: std.mem.Allocator,
        sorted_prefixes: []const []const u8,
        snap: u64,
        reader_slot: ?usize,
        ctx: anytype,
        comptime onFound: fn (@TypeOf(ctx), []const u8, []const u8) anyerror!void,
    ) !bool {
        const min_pfx = sorted_prefixes[0];
        const max_pfx = sorted_prefixes[sorted_prefixes.len - 1];

        // 1. Set up reusable MemTable + immutable MemTable cursors with monotonic ReadFingers
        var mem_ptrs: [2]*const memtable_mod.MemTable = undefined;
        var mem_fingers: [2]memtable_mod.MemTable.ReadFinger = undefined;
        var mem_cursors: [2]memtable_mod.MemTable.RangeCursor = undefined;
        var num_mem: usize = 0;
        if (self.mem.entry_count.load(.acquire) > 0) {
            mem_ptrs[num_mem] = self.mem;
            mem_fingers[num_mem] = memtable_mod.MemTable.ReadFinger.init(self.mem);
            mem_cursors[num_mem] = .{ .snap = snap };
            num_mem += 1;
        }
        if (self.imm) |im| {
            if (im.entry_count.load(.acquire) > 0) {
                mem_ptrs[num_mem] = im;
                mem_fingers[num_mem] = memtable_mod.MemTable.ReadFinger.init(im);
                mem_cursors[num_mem] = .{ .snap = snap };
                num_mem += 1;
            }
        }

        // 2. Set up reusable SSTable cursors for overlapping L0 files + disjoint L1..L6 levels
        var sst_cursors: [70]SstLevelRangeCursor = undefined;
        var num_sst: usize = 0;
        defer {
            for (sst_cursors[0..num_sst]) |*sc| sc.deinit();
        }

        const l0_files = self.levels[0].items;
        for (l0_files, 0..) |*fm, fi| {
            if (std.mem.order(u8, fm.largest.user_key, min_pfx) == .lt) continue;
            if (SstLevelRangeCursor.compareKeyToPrefix(fm.smallest.user_key, max_pfx) == .past) continue;
            if (num_sst >= 64) return false;
            sst_cursors[num_sst] = .{
                .lsm = self,
                .allocator = allocator,
                .files = l0_files,
                .file_idx = fi,
                .file_end = fi + 1,
                .snap = snap,
                .upper = null,
                .upper_inclusive = false,
                .reader_slot = reader_slot,
            };
            num_sst += 1;
        }

        var heaviest_sst_idx: ?usize = null;
        var heaviest_file_count: usize = 0;
        for (1..options_mod.max_levels) |lv| {
            const files = self.levels[lv].items;
            if (files.len == 0) continue;
            const fi = findFirstOverlappingFile(files, min_pfx, true);
            if (fi >= files.len) continue;
            if (SstLevelRangeCursor.compareKeyToPrefix(files[fi].smallest.user_key, max_pfx) == .past) continue;
            sst_cursors[num_sst] = .{
                .lsm = self,
                .allocator = allocator,
                .files = files,
                .file_idx = fi,
                .file_end = files.len,
                .snap = snap,
                .upper = null,
                .upper_inclusive = false,
                .reader_slot = reader_slot,
            };
            if (files.len > heaviest_file_count) {
                heaviest_file_count = files.len;
                heaviest_sst_idx = num_sst;
            }
            num_sst += 1;
        }

        // 3. Process sorted prefixes in 32-key chunks with:
        //    - 32-way prefix Bloom prefetching & filtering across MemTable + L0..L3
        //    - 2-stage ZFB3 directory + micro-bucket DRAM prefetching on the heaviest disjoint level (e.g., L5)!
        const CHUNK: usize = 32;
        var pf_h64: [CHUNK]u64 = undefined;
        var pf_has_bloom: [CHUNK]bool = undefined;
        var pf_r: [CHUNK]?*const sstable_mod.SSTableReader = undefined;
        var pf_fi: [CHUNK]usize = undefined;
        var pf_bi: [CHUNK]usize = undefined;
        var pf_z3_ptr: [CHUNK]?[*]const u8 = undefined;
        var pf_z3_cnt: [CHUNK]u16 = undefined;
        var pf_z3_dir: [CHUNK]u16 = undefined;

        var base: usize = 0;
        while (base < sorted_prefixes.len) : (base += CHUNK) {
            const n = @min(CHUNK, sorted_prefixes.len - base);

            // Stage 3a: Hash prefixes + prefetch MemTable/L0 prefix Blooms + prefetch L5 ZFB3 headers/directories!
            for (0..n) |j| {
                const pfx = sorted_prefixes[base + j];
                if (bloom_mod.extractIndexCol0Prefix(pfx)) |ep| {
                    if (ep.len == pfx.len) {
                        const h = bloom_mod.fastBloomHash64(pfx);
                        pf_h64[j] = h;
                        pf_has_bloom[j] = true;
                        for (0..num_mem) |mi| mem_ptrs[mi].prefetchBloom(h);
                        for (0..num_sst) |si| {
                            const sc = &sst_cursors[si];
                            if (sc.file_end == sc.file_idx + 1) {
                                if (self.fileReader(&sc.files[sc.file_idx])) |r| {
                                    if (r.hasPrefixFastBloom()) r.prefetchPrefixFastBloom(h);
                                }
                            }
                        }
                    } else {
                        pf_has_bloom[j] = false;
                        pf_h64[j] = 0;
                    }
                } else {
                    pf_has_bloom[j] = false;
                    pf_h64[j] = 0;
                }
                pf_r[j] = null;
                pf_bi[j] = 0;
                pf_z3_ptr[j] = null;
            }

            if (lockfree and heaviest_sst_idx != null and heaviest_file_count >= 2) {
                const hsc = &sst_cursors[heaviest_sst_idx.?];
                var scan_fi = hsc.file_idx;
                for (0..n) |j| {
                    const pfx = sorted_prefixes[base + j];
                    while (scan_fi < hsc.file_end and std.mem.order(u8, hsc.files[scan_fi].largest.user_key, pfx) == .lt) {
                        scan_fi += 1;
                    }
                    pf_fi[j] = scan_fi;
                    if (scan_fi >= hsc.file_end) continue;
                    const fm = &hsc.files[scan_fi];
                    if (SstLevelRangeCursor.compareKeyToPrefix(fm.smallest.user_key, pfx) == .past) continue;
                    const r = self.fileReader(fm) orelse continue;
                    const bi = r.pointIndexSeek(pfx);
                    if (bi >= r.point_index.len) continue;
                    pf_r[j] = r;
                    pf_bi[j] = bi;
                    const pv = r.point_index[bi].cached_slot.load(.acquire);
                    switch (cache_mod.BlockCache.unpackDirectSlot(pv)) {
                        .zfb3 => |z3| {
                            pf_z3_ptr[j] = z3.base_ptr;
                            pf_z3_cnt[j] = @intCast(z3.count);
                            pf_z3_dir[j] = @intCast(z3.dir_off);
                            @prefetch(z3.base_ptr, .{ .rw = .read, .locality = 1, .cache = .data });
                            @prefetch(z3.base_ptr + z3.dir_off, .{ .rw = .read, .locality = 1, .cache = .data });
                        },
                        .zfb2 => |z2| {
                            @prefetch(z2.base_ptr, .{ .rw = .read, .locality = 1, .cache = .data });
                        },
                        .zfb => |z1| {
                            @prefetch(z1.entries_ptr, .{ .rw = .read, .locality = 1, .cache = .data });
                        },
                        else => {},
                    }
                }

                // Stage 3b: Prefetch the exact target ZFB3 micro-bucket inside each block (hides 2nd DRAM miss!)
                for (0..n) |j| {
                    const bp = pf_z3_ptr[j] orelse continue;
                    const pfx = sorted_prefixes[base + j];
                    const pfx_len: usize = bp[7];
                    if (pfx.len < pfx_len) continue;
                    const sfx = pfx[pfx_len..];
                    var h_acc: u64 = 0;
                    const hc = @min(@as(usize, 8), sfx.len);
                    for (sfx[0..hc], 0..) |ch, ci| h_acc |= @as(u64, ch) << @intCast(56 - 8 * ci);
                    const target_h32: u32 = @truncate(h_acc >> 32);
                    const nb: usize = (@as(usize, pf_z3_cnt[j]) + 7) >> 3;
                    const dir_off: usize = pf_z3_dir[j];
                    const bheads = bp + dir_off;
                    var b: usize = 0;
                    var rem: usize = nb;
                    while (rem > 1) {
                        const half = rem >> 1;
                        const mid = b + half;
                        if (std.mem.readInt(u32, bheads[mid * 4 ..][0..4], .little) < target_h32) b = mid;
                        rem -= half;
                    }
                    if (b + 1 < nb and std.mem.readInt(u32, bheads[b * 4 ..][0..4], .little) < target_h32) b += 1;
                    const boff: usize = std.mem.readInt(u16, (bheads + nb * 4)[b * 2 ..][0..2], .little);
                    @prefetch(bp + boff, .{ .rw = .read, .locality = 1, .cache = .data });
                    @prefetch(bp + boff + 128, .{ .rw = .read, .locality = 1, .cache = .data });
                }
            }

            // Stage 3c: Filter upper levels via prefix Bloom, position surviving cursors, and emit live entries
            for (0..n) |j| {
                const pfx = sorted_prefixes[base + j];
                const has_bl = pf_has_bloom[j];
                const h64 = pf_h64[j];
                var match_count: usize = 0;
                var only_is_mem = false;
                var only_idx: usize = 0;
                var active_mem_mask: u8 = 0;
                var active_sst_idxs: [70]u8 = undefined;
                var active_sst_count: usize = 0;

                for (0..num_mem) |mi| {
                    if (has_bl and !mem_ptrs[mi].mayContainPrehashed(h64)) continue;
                    mem_cursors[mi].seekForwardWithFinger(mem_ptrs[mi], pfx, &mem_fingers[mi]);
                    if (mem_cursors[mi].valid and std.mem.startsWith(u8, mem_cursors[mi].userKey(), pfx)) {
                        match_count += 1;
                        only_is_mem = true;
                        only_idx = mi;
                        active_mem_mask |= @as(u8, 1) << @intCast(mi);
                    }
                }

                for (0..num_sst) |si| {
                    const sc = &sst_cursors[si];
                    if (lockfree and heaviest_sst_idx != null and si == heaviest_sst_idx.? and heaviest_file_count >= 2) {
                        if (pf_r[j]) |hr| {
                            if (has_bl and hr.hasPrefixFastBloom() and !hr.mayContainPrefixFastBloom(h64)) continue;
                            try sc.seekForwardForPrefix(lockfree, pfx, hr, pf_fi[j], pf_bi[j]);
                        } else {
                            continue;
                        }
                    } else {
                        if (sc.file_idx < sc.file_end) {
                            if (std.mem.order(u8, sc.files[sc.file_idx].largest.user_key, pfx) == .lt) {
                                sc.reader = null;
                                sc.valid = false;
                                const rem = sc.files[sc.file_idx + 1 .. sc.file_end];
                                sc.file_idx = sc.file_idx + 1 + findFirstOverlappingFile(rem, pfx, true);
                            }
                        }
                        if (sc.file_idx >= sc.file_end) continue;
                        const fm = &sc.files[sc.file_idx];
                        if (SstLevelRangeCursor.compareKeyToPrefix(fm.smallest.user_key, pfx) == .past) continue;
                        if (has_bl) {
                            if (self.fileReader(fm)) |r| {
                                if (r.hasPrefixFastBloom() and !r.mayContainPrefixFastBloom(h64)) continue;
                            } else continue;
                        }
                        try sc.seekForwardForPrefix(lockfree, pfx, null, 0, 0);
                    }
                    if (sc.valid and std.mem.startsWith(u8, sc.userKey(), pfx)) {
                        match_count += 1;
                        only_is_mem = false;
                        only_idx = si;
                        active_sst_idxs[active_sst_count] = @intCast(si);
                        active_sst_count += 1;
                    }
                }

                if (match_count == 0) continue;

                // Fast path (95%+ of probes!): single active source for this prefix -> direct emit with 0 merge heap!
                if (match_count == 1) {
                    if (only_is_mem) {
                        const mc = &mem_cursors[only_idx];
                        while (mc.valid and std.mem.startsWith(u8, mc.userKey(), pfx)) {
                            if (mc.opType() == .value) try onFound(ctx, mc.userKey(), mc.value());
                            mc.advance();
                        }
                    } else {
                        const sc = &sst_cursors[only_idx];
                        while (sc.valid and std.mem.startsWith(u8, sc.userKey(), pfx)) {
                            if (sc.opType() == .value) try onFound(ctx, sc.userKey(), sc.value());
                            try sc.advance(lockfree);
                        }
                    }
                    continue;
                }

                // Multi-source exact MVCC merge over ONLY the active matching sources for `pfx`!
                var key_copy_stack: [512]u8 = undefined;
                while (true) {
                    var best_is_mem = false;
                    var best_idx: usize = 0;
                    var found_any = false;
                    var best_key: []const u8 = &.{};
                    var best_seq: u64 = 0;
                    var has_tie = false;

                    for (0..num_mem) |mi| {
                        if ((active_mem_mask & (@as(u8, 1) << @intCast(mi))) == 0) continue;
                        const mc = &mem_cursors[mi];
                        if (!mc.valid) continue;
                        const k = mc.userKey();
                        if (!std.mem.startsWith(u8, k, pfx)) continue;
                        const s = mc.seq();
                        if (!found_any) {
                            found_any = true;
                            best_is_mem = true;
                            best_idx = mi;
                            best_key = k;
                            best_seq = s;
                        } else {
                            const ord = std.mem.order(u8, k, best_key);
                            if (ord == .lt) {
                                best_is_mem = true;
                                best_idx = mi;
                                best_key = k;
                                best_seq = s;
                                has_tie = false;
                            } else if (ord == .eq) {
                                has_tie = true;
                                if (s > best_seq) {
                                    best_is_mem = true;
                                    best_idx = mi;
                                    best_key = k;
                                    best_seq = s;
                                }
                            }
                        }
                    }

                    for (active_sst_idxs[0..active_sst_count]) |si_u8| {
                        const si: usize = si_u8;
                        const sc = &sst_cursors[si];
                        if (!sc.valid) continue;
                        const k = sc.userKey();
                        if (!std.mem.startsWith(u8, k, pfx)) continue;
                        const s = sc.seq();
                        if (!found_any) {
                            found_any = true;
                            best_is_mem = false;
                            best_idx = si;
                            best_key = k;
                            best_seq = s;
                        } else {
                            const ord = std.mem.order(u8, k, best_key);
                            if (ord == .lt) {
                                best_is_mem = false;
                                best_idx = si;
                                best_key = k;
                                best_seq = s;
                                has_tie = false;
                            } else if (ord == .eq) {
                                has_tie = true;
                                if (s > best_seq) {
                                    best_is_mem = false;
                                    best_idx = si;
                                    best_key = k;
                                    best_seq = s;
                                }
                            }
                        }
                    }

                    if (!found_any) break;

                    const best_op = if (best_is_mem) mem_cursors[best_idx].opType() else sst_cursors[best_idx].opType();
                    if (best_op == .value) {
                        const val = if (best_is_mem) mem_cursors[best_idx].value() else sst_cursors[best_idx].value();
                        try onFound(ctx, best_key, val);
                    }

                    if (!has_tie) {
                        if (best_is_mem) {
                            mem_cursors[best_idx].advance();
                        } else {
                            try sst_cursors[best_idx].advance(lockfree);
                        }
                    } else {
                        var heap_copy: ?[]u8 = null;
                        defer if (heap_copy) |hc| allocator.free(hc);
                        const owned_k: []const u8 = if (best_key.len <= key_copy_stack.len) blk: {
                            @memcpy(key_copy_stack[0..best_key.len], best_key);
                            break :blk key_copy_stack[0..best_key.len];
                        } else blk: {
                            const hc = try allocator.dupe(u8, best_key);
                            heap_copy = hc;
                            break :blk hc;
                        };
                        for (0..num_mem) |mi| {
                            if ((active_mem_mask & (@as(u8, 1) << @intCast(mi))) != 0 and
                                mem_cursors[mi].valid and std.mem.eql(u8, mem_cursors[mi].userKey(), owned_k))
                            {
                                mem_cursors[mi].advance();
                            }
                        }
                        for (active_sst_idxs[0..active_sst_count]) |si_u8| {
                            const si: usize = si_u8;
                            if (sst_cursors[si].valid and std.mem.eql(u8, sst_cursors[si].userKey(), owned_k)) {
                                try sst_cursors[si].advance(lockfree);
                            }
                        }
                    }
                }
            }
        }
        return true;
    }

    /// Visits all live visible entries whose `user_key` starts with any prefix in `sorted_prefixes`
    /// (MUST be strictly sorted, deduplicated, and prefix-free). Generalizes across arbitrary key types.
    pub fn multiVisitPrefixesWithSlot(
        self: *LSMTree,
        allocator: std.mem.Allocator,
        sorted_prefixes: []const []const u8,
        snapshot_in: u64,
        reader_slot: ?usize,
        ctx: anytype,
        comptime onFound: fn (@TypeOf(ctx), []const u8, []const u8) anyerror!void,
    ) !void {
        if (sorted_prefixes.len == 0) return;

        var need_fallback = false;
        {
            var used_slot = false;
            if (reader_slot) |sidx| {
                self.reader_slots[sidx].active.store(1, .seq_cst);
                if (self.writer_waiting.load(.seq_cst) == 0) {
                    used_slot = true;
                } else {
                    self.reader_slots[sidx].active.store(0, .release);
                    self.mu.lockSharedUncancelable(self.io);
                }
            } else {
                self.mu.lockSharedUncancelable(self.io);
            }
            defer {
                if (used_slot) {
                    self.reader_slots[reader_slot.?].active.store(0, .release);
                } else {
                    self.mu.unlockShared(self.io);
                }
            }

            if (self.has_any_range_deletes.load(.acquire) or self.mem.is_hash or (self.imm != null and self.imm.?.is_hash)) {
                need_fallback = true;
            } else {
                const snap = @min(snapshot_in, self.seq_num.load(.acquire));
                if (snap == 0) return;

                if (reader_slot != null and self.block_cache.enterLockFreeRead(reader_slot)) {
                    defer self.block_cache.exitLockFreeRead(reader_slot);
                    const ok = try self.runMultiPrefixFast(true, allocator, sorted_prefixes, snap, reader_slot, ctx, onFound);
                    if (ok) return;
                    need_fallback = true;
                } else {
                    const ok = try self.runMultiPrefixFast(false, allocator, sorted_prefixes, snap, reader_slot, ctx, onFound);
                    if (ok) return;
                    need_fallback = true;
                }
            }
        }

        if (need_fallback) {
            for (sorted_prefixes) |pfx| {
                var hi_buf: [512]u8 = undefined;
                var hi_heap: ?[]u8 = null;
                defer if (hi_heap) |hh| allocator.free(hh);
                const hi_slice: ?[]const u8 = blk: {
                    if (pfx.len <= hi_buf.len) {
                        @memcpy(hi_buf[0..pfx.len], pfx);
                        var k = pfx.len;
                        while (k > 0) {
                            k -= 1;
                            if (hi_buf[k] != 0xFF) {
                                hi_buf[k] += 1;
                                break :blk hi_buf[0 .. k + 1];
                            }
                        }
                        break :blk null;
                    } else {
                        const hh = try allocator.dupe(u8, pfx);
                        hi_heap = hh;
                        var k = hh.len;
                        while (k > 0) {
                            k -= 1;
                            if (hh[k] != 0xFF) {
                                hh[k] += 1;
                                break :blk hh[0 .. k + 1];
                            }
                        }
                        break :blk null;
                    }
                };
                _ = try self.visitRangeLimitFallback(allocator, pfx, true, hi_slice, false, std.math.maxInt(usize), snapshot_in, ctx, onFound);
            }
        }
    }

    pub fn newIteratorAt(self: *LSMTree, allocator: std.mem.Allocator, snap: u64) !Iterator {
        return self.newIteratorRange(allocator, snap, null, null);
    }

    pub fn countRangeAt(self: *LSMTree, allocator: std.mem.Allocator, snap: u64, lower: ?[]const u8, upper: ?[]const u8) !u64 {
        var it = try self.newIteratorRange(allocator, snap, lower, upper);
        defer it.deinit();
        return it.entries.items.len;
    }

    fn inBounds(k: []const u8, lower: ?[]const u8, upper: ?[]const u8) bool {
        if (lower) |lo| {
            if (std.mem.order(u8, k, lo) == .lt) return false;
        }
        if (upper) |hi| {
            if (std.mem.order(u8, k, hi) != .lt) return false;
        }
        return true;
    }

    pub fn flush(self: *LSMTree) !void {
        var trigger_l0 = false;
        // 1. Drain any existing immutable memtable (never nesting flush_mu with write_mu)
        {
            self.flush_mu.lockUncancelable(self.io);
            defer self.flush_mu.unlock(self.io);
            if (try self.flushImmutableFlushLocked()) trigger_l0 = true;
        }
        // 2. Freeze active memtable under write_mu
        {
            self.write_mu.lockUncancelable(self.io);
            defer self.write_mu.unlock(self.io);
            if (self.mem.count() > 0) {
                if (self.bg_thread != null) {
                    self.bg_mu.lockUncancelable(self.io);
                    while (self.bg_has_imm and !self.bg_stop) {
                        self.bg_cond.wait(self.io, &self.bg_mu) catch break;
                    }
                    self.bg_mu.unlock(self.io);
                }
                if (self.imm == null) {
                    try self.freezeMemtableLocked();
                }
            }
        }
        // 3. Flush the newly frozen immutable memtable
        {
            self.flush_mu.lockUncancelable(self.io);
            defer self.flush_mu.unlock(self.io);
            if (try self.flushImmutableFlushLocked()) trigger_l0 = true;
        }
        if (trigger_l0) {
            self.scheduleCompaction(0);
        }
    }

    /// Compacts all levels into L6, dropping obsolete MVCC versions and tombstones (used by VACUUM).
    pub fn compactRange(self: *LSMTree) !void {
        try self.flush();
        self.compaction_mu.lockUncancelable(self.io);
        defer self.compaction_mu.unlock(self.io);
        try self.compactAllToBottomCompactionLocked();
    }

    fn compactLevelCompactionLocked(self: *LSMTree, src_level: usize) !void {
        if (src_level + 1 >= options_mod.max_levels) return;
        if (self.compact_abort.load(.monotonic)) return;
        const dst_level = src_level + 1;
        try self.mergeLevelsCompactionLocked(src_level, dst_level);

        // If src_level >= 1 still exceeds target size (single-file sub-range compaction), continue incrementally
        if (src_level >= 1) {
            while (!self.compact_abort.load(.monotonic)) {
                var src_bytes: u64 = 0;
                {
                    self.mu.lockSharedUncancelable(self.io);
                    defer self.mu.unlockShared(self.io);
                    for (self.levels[src_level].items) |fm| src_bytes += fm.file_size;
                }
                if (src_bytes <= self.opts.levelTargetBytes(src_level)) break;
                try self.mergeLevelsCompactionLocked(src_level, dst_level);
            }
        }

        // Cascade if destination level exceeds target size
        if (!self.compact_abort.load(.monotonic) and dst_level + 1 < options_mod.max_levels) {
            var dst_bytes: u64 = 0;
            {
                self.mu.lockSharedUncancelable(self.io);
                defer self.mu.unlockShared(self.io);
                for (self.levels[dst_level].items) |fm| dst_bytes += fm.file_size;
            }
            if (dst_bytes > self.opts.levelTargetBytes(dst_level)) {
                try self.compactLevelCompactionLocked(dst_level);
            }
        }
    }

    fn containsFileNum(nums: []const u64, target: u64) bool {
        for (nums) |n| if (n == target) return true;
        return false;
    }

    fn sortLevelBySmallest(items: []FileMeta) void {
        if (items.len <= 1) return;
        std.mem.sort(FileMeta, items, {}, struct {
            fn lessThan(_: void, a: FileMeta, b: FileMeta) bool {
                const o = std.mem.order(u8, a.smallest.user_key, b.smallest.user_key);
                if (o != .eq) return o == .lt;
                return a.number < b.number;
            }
        }.lessThan);
    }

    fn mergeLevelsCompactionLocked(self: *LSMTree, src_level: usize, dst_level: usize) !void {
        if (self.compact_abort.load(.monotonic)) return error.CompactionAborted;
        var src_nums: std.ArrayList(u64) = .empty;
        defer src_nums.deinit(self.allocator);
        var dst_nums: std.ArrayList(u64) = .empty;
        defer dst_nums.deinit(self.allocator);
        var src_readers: std.ArrayList(*sstable_mod.SSTableReader) = .empty;
        defer src_readers.deinit(self.allocator);
        var dst_readers: std.ArrayList(*sstable_mod.SSTableReader) = .empty;
        defer dst_readers.deinit(self.allocator);
        var ranges: std.ArrayList(key_mod.RangeTombstone) = .empty;
        defer {
            for (ranges.items) |*r| r.deinit(self.allocator);
            ranges.deinit(self.allocator);
        }

        var oldest_snap: u64 = 0;
        var drop_tombstones = true;
        var can_trivial_move = false;

        // Hold self.mu.lockShared ONLY for <1us metadata selection (zero reader or flush stalls during SSTable I/O!)
        {
            self.mu.lockSharedUncancelable(self.io);
            defer self.mu.unlockShared(self.io);

            const src_items = self.levels[src_level].items;
            const dst_items = self.levels[dst_level].items;
            if (src_items.len == 0) return;

            oldest_snap = self.oldestSnapshotLocked();
            for ((dst_level + 1)..options_mod.max_levels) |lv| {
                if (self.levels[lv].items.len > 0) {
                    drop_tombstones = false;
                    break;
                }
            }

            var any_range_del = false;
            for (src_items) |fm| {
                if (fm.has_range_deletes) any_range_del = true;
            }
            for (dst_items) |fm| {
                if (fm.has_range_deletes) any_range_del = true;
            }

            var min_uk: []const u8 = src_items[0].smallest.user_key;
            var max_uk: []const u8 = src_items[0].largest.user_key;

            if (src_level == 0 or any_range_del) {
                for (src_items) |fm| {
                    try src_nums.append(self.allocator, fm.number);
                    if (self.readers.get(fm.number)) |r| try src_readers.append(self.allocator, r);
                    if (std.mem.order(u8, fm.smallest.user_key, min_uk) == .lt) min_uk = fm.smallest.user_key;
                    if (std.mem.order(u8, fm.largest.user_key, max_uk) == .gt) max_uk = fm.largest.user_key;
                }
            } else {
                // Leveled compaction (src_level >= 1): pick the single largest SSTable to keep sub-range merges small & fast!
                var pick_idx: usize = 0;
                for (src_items, 0..) |fm, idx| {
                    if (fm.file_size > src_items[pick_idx].file_size) pick_idx = idx;
                }
                const picked = src_items[pick_idx];
                try src_nums.append(self.allocator, picked.number);
                if (self.readers.get(picked.number)) |r| try src_readers.append(self.allocator, r);
                min_uk = picked.smallest.user_key;
                max_uk = picked.largest.user_key;
            }

            // Select only overlapping dst_level files (unless range tombstones require full merge)
            for (dst_items) |fm| {
                const overlaps = any_range_del or
                    (std.mem.order(u8, fm.largest.user_key, min_uk) != .lt and
                        std.mem.order(u8, fm.smallest.user_key, max_uk) != .gt);
                if (overlaps) {
                    try dst_nums.append(self.allocator, fm.number);
                    if (self.readers.get(fm.number)) |r| try dst_readers.append(self.allocator, r);
                }
            }

            // Trivial zero-copy move when dst has zero overlap and selected src files are pairwise disjoint!
            if (dst_nums.items.len == 0 and !any_range_del) {
                if (src_nums.items.len == 1) {
                    can_trivial_move = true;
                } else {
                    var disjoint = true;
                    for (src_items, 0..) |a, i| {
                        for (src_items[i + 1 ..]) |b| {
                            const overlap = std.mem.order(u8, a.largest.user_key, b.smallest.user_key) != .lt and
                                std.mem.order(u8, b.largest.user_key, a.smallest.user_key) != .lt;
                            if (overlap) {
                                disjoint = false;
                                break;
                            }
                        }
                        if (!disjoint) break;
                    }
                    can_trivial_move = disjoint;
                }
            }
        }

        if (can_trivial_move) {
            self.manifest_mu.lockUncancelable(self.io);
            defer self.manifest_mu.unlock(self.io);

            var manifest_bytes: []u8 = &.{};
            defer if (manifest_bytes.len > 0) self.allocator.free(manifest_bytes);
            const manifest_tmp = try self.allocFileNum();
            {
                self.lockStructuralExclusive();
                defer self.unlockStructuralExclusive();

                var keep_src: usize = 0;
                for (self.levels[src_level].items) |fm| {
                    if (containsFileNum(src_nums.items, fm.number)) {
                        try self.levels[dst_level].append(self.allocator, fm);
                    } else {
                        self.levels[src_level].items[keep_src] = fm;
                        keep_src += 1;
                    }
                }
                self.levels[src_level].items.len = keep_src;
                sortLevelBySmallest(self.levels[dst_level].items);
                manifest_bytes = try manifest_mod.encode(self.allocator, &self.levels);
            }
            try manifest_mod.writeEncodedAtomic(self.io, self.dir, manifest_bytes, manifest_tmp, !self.opts.disable_wal_sync);
            _ = self.completed_compactions.fetchAdd(1, .monotonic);
            return;
        }

        for (src_readers.items) |reader| {
            for (reader.meta.range_deletes.items) |rd| {
                try ranges.append(self.allocator, try rd.clone(self.allocator));
            }
        }
        for (dst_readers.items) |reader| {
            for (reader.meta.range_deletes.items) |rd| {
                try ranges.append(self.allocator, try rd.clone(self.allocator));
            }
        }

        const new_files = try self.streamMergeCompactionOutputs(
            src_readers.items,
            dst_readers.items,
            ranges.items,
            oldest_snap,
            drop_tombstones,
            dst_level,
        );
        errdefer {
            for (new_files) |*nf| {
                var nb: [64]u8 = undefined;
                if (std.fmt.bufPrint(&nb, "{d}.sst", .{nf.number})) |nm| {
                    self.dir.deleteFile(self.io, nm) catch {};
                } else |_| {}
                nf.deinit(self.allocator);
            }
            self.allocator.free(new_files);
        }

        // Open new readers BEFORE taking lockStructuralExclusive (keep exclusive pause sub-ms!)
        var new_readers = try self.allocator.alloc(*sstable_mod.SSTableReader, new_files.len);
        defer self.allocator.free(new_readers);
        var opened_count: usize = 0;
        errdefer for (new_readers[0..opened_count]) |r| r.deinit();
        for (new_files, 0..) |nf, i| {
            new_readers[i] = try sstable_mod.SSTableReader.openWithOptions(self.allocator, self.io, self.dir, nf.number, self.opts.direct_io);
            if (dst_level < 4 and new_readers[i].file_size <= 32 * 1024 * 1024) {
                new_readers[i].initFastBloom() catch {};
            }
            opened_count += 1;
        }
        defer self.allocator.free(new_files);

        // Preallocate retired reader list BEFORE taking lockStructuralExclusive (keep exclusive pause <5us!)
        var retired_readers: std.ArrayList(*sstable_mod.SSTableReader) = .empty;
        defer retired_readers.deinit(self.allocator);
        try retired_readers.ensureTotalCapacity(self.allocator, src_nums.items.len + dst_nums.items.len);

        // Atomically swap ONLY the exact compacted files in memory (<5us!), then write MANIFEST & evict/unlink outside lockStructuralExclusive!
        {
            self.manifest_mu.lockUncancelable(self.io);
            defer self.manifest_mu.unlock(self.io);

            var manifest_bytes: []u8 = &.{};
            defer if (manifest_bytes.len > 0) self.allocator.free(manifest_bytes);
            const manifest_tmp = try self.allocFileNum();
            {
                self.lockStructuralExclusive();
                defer self.unlockStructuralExclusive();

                var keep_src: usize = 0;
                for (self.levels[src_level].items) |*fm| {
                    if (containsFileNum(src_nums.items, fm.number)) {
                        fm.deinit(self.allocator);
                    } else {
                        self.levels[src_level].items[keep_src] = fm.*;
                        keep_src += 1;
                    }
                }
                self.levels[src_level].items.len = keep_src;

                var keep_dst: usize = 0;
                for (self.levels[dst_level].items) |*fm| {
                    if (containsFileNum(dst_nums.items, fm.number)) {
                        fm.deinit(self.allocator);
                    } else {
                        self.levels[dst_level].items[keep_dst] = fm.*;
                        keep_dst += 1;
                    }
                }
                self.levels[dst_level].items.len = keep_dst;

                for (new_files, 0..) |nf_val, i| {
                    var nf = nf_val;
                    nf.reader_ptr = new_readers[i];
                    try self.readers.put(nf.number, new_readers[i]);
                    try self.levels[dst_level].append(self.allocator, nf);
                }
                sortLevelBySmallest(self.levels[dst_level].items);

                for (src_nums.items) |fnum| {
                    if (self.readers.fetchRemove(fnum)) |removed| retired_readers.appendAssumeCapacity(removed.value);
                }
                for (dst_nums.items) |fnum| {
                    if (self.readers.fetchRemove(fnum)) |removed| retired_readers.appendAssumeCapacity(removed.value);
                }

                manifest_bytes = try manifest_mod.encode(self.allocator, &self.levels);
            }
            try manifest_mod.writeEncodedAtomic(self.io, self.dir, manifest_bytes, manifest_tmp, !self.opts.disable_wal_sync);
        }

        // O(B_file) shard-local cache eviction + fd close + unlink completely outside lockStructuralExclusive!
        for (retired_readers.items) |rr| {
            self.block_cache.evictRetiredReader(rr);
            rr.deinit();
        }
        for (src_nums.items) |fnum| {
            var nb: [64]u8 = undefined;
            const name = std.fmt.bufPrint(&nb, "{d}.sst", .{fnum}) catch continue;
            self.dir.deleteFile(self.io, name) catch {};
        }
        for (dst_nums.items) |fnum| {
            var nb: [64]u8 = undefined;
            const name = std.fmt.bufPrint(&nb, "{d}.sst", .{fnum}) catch continue;
            self.dir.deleteFile(self.io, name) catch {};
        }
        _ = self.completed_compactions.fetchAdd(1, .monotonic);
    }

    fn compactAllToBottomCompactionLocked(self: *LSMTree) !void {
        const bottom = options_mod.max_levels - 1;
        var input_nums: std.ArrayList(u64) = .empty;
        defer input_nums.deinit(self.allocator);
        var entries: std.ArrayList(memtable_mod.MemEntry) = .empty;
        defer {
            for (entries.items) |e| {
                self.allocator.free(e.user_key);
                self.allocator.free(e.value);
            }
            entries.deinit(self.allocator);
        }
        var ranges: std.ArrayList(key_mod.RangeTombstone) = .empty;
        defer {
            for (ranges.items) |*r| r.deinit(self.allocator);
            ranges.deinit(self.allocator);
        }

        var oldest_snap: u64 = 0;
        {
            self.mu.lockSharedUncancelable(self.io);
            defer self.mu.unlockShared(self.io);
            oldest_snap = self.oldestSnapshotLocked();
            for (0..options_mod.max_levels) |lv| {
                for (self.levels[lv].items) |fm| {
                    try input_nums.append(self.allocator, fm.number);
                    const reader = self.readers.get(fm.number) orelse continue;
                    for (reader.meta.range_deletes.items) |rd| {
                        try ranges.append(self.allocator, try rd.clone(self.allocator));
                    }
                    var tit = reader.iterator(self.allocator, null);
                    defer tit.deinit();
                    try tit.seekToFirst();
                    while (tit.isValid()) : (try tit.next()) {
                        const ik = try tit.internalKey();
                        try entries.append(self.allocator, .{
                            .user_key = try self.allocator.dupe(u8, ik.user_key),
                            .value = try self.allocator.dupe(u8, tit.value()),
                            .seq = ik.seq,
                            .op_type = ik.op_type,
                        });
                    }
                }
            }
        }
        if (input_nums.items.len == 0) return;

        const new_files = try self.writeCompactedOutputs(entries.items, ranges.items, oldest_snap, true, bottom);
        defer self.allocator.free(new_files);

        var retired_readers: std.ArrayList(*sstable_mod.SSTableReader) = .empty;
        defer retired_readers.deinit(self.allocator);
        try retired_readers.ensureTotalCapacity(self.allocator, input_nums.items.len);

        var new_readers = try self.allocator.alloc(*sstable_mod.SSTableReader, new_files.len);
        defer self.allocator.free(new_readers);
        var opened_count: usize = 0;
        errdefer for (new_readers[0..opened_count]) |r| r.deinit();
        for (new_files, 0..) |nf, i| {
            new_readers[i] = try sstable_mod.SSTableReader.openWithOptions(self.allocator, self.io, self.dir, nf.number, self.opts.direct_io);
            if (bottom < 4 and new_readers[i].file_size <= 32 * 1024 * 1024) {
                new_readers[i].initFastBloom() catch {};
            }
            opened_count += 1;
        }

        {
            self.manifest_mu.lockUncancelable(self.io);
            defer self.manifest_mu.unlock(self.io);

            var manifest_bytes: []u8 = &.{};
            defer if (manifest_bytes.len > 0) self.allocator.free(manifest_bytes);
            const manifest_tmp = try self.allocFileNum();
            {
                self.lockStructuralExclusive();
                defer self.unlockStructuralExclusive();
                for (0..options_mod.max_levels) |lv| {
                    for (self.levels[lv].items) |*fm| fm.deinit(self.allocator);
                    self.levels[lv].clearRetainingCapacity();
                }
                for (new_files, 0..) |nf_val, i| {
                    var nf = nf_val;
                    nf.reader_ptr = new_readers[i];
                    try self.readers.put(nf.number, new_readers[i]);
                    try self.levels[bottom].append(self.allocator, nf);
                }
                for (input_nums.items) |fnum| {
                    if (self.readers.fetchRemove(fnum)) |removed| retired_readers.appendAssumeCapacity(removed.value);
                }
                manifest_bytes = try manifest_mod.encode(self.allocator, &self.levels);
            }
            try manifest_mod.writeEncodedAtomic(self.io, self.dir, manifest_bytes, manifest_tmp, !self.opts.disable_wal_sync);
        }

        for (retired_readers.items) |rr| {
            self.block_cache.evictRetiredReader(rr);
            rr.deinit();
        }
        for (input_nums.items) |fnum| {
            var nb: [64]u8 = undefined;
            const name = std.fmt.bufPrint(&nb, "{d}.sst", .{fnum}) catch continue;
            self.dir.deleteFile(self.io, name) catch {};
        }
        _ = self.completed_compactions.fetchAdd(1, .monotonic);
    }

    /// Zero-sort, ~64 KiB streaming k-way merge compaction directly from already-sorted SSTable iterators
    /// (with 1 chained cursor over sorted disjoint `dst_readers` and cooperative abort on `close()`).
    fn streamMergeCompactionOutputs(
        self: *LSMTree,
        src_readers: []const *sstable_mod.SSTableReader,
        dst_readers: []const *sstable_mod.SSTableReader,
        ranges: []const key_mod.RangeTombstone,
        oldest_snap: u64,
        drop_tombstones: bool,
        dst_level: usize,
    ) ![]FileMeta {
        var src_its = try self.allocator.alloc(sstable_mod.TableIterator, src_readers.len);
        defer self.allocator.free(src_its);
        var init_src: usize = 0;
        defer for (src_its[0..init_src]) |*it| it.deinit();
        for (src_readers, 0..) |r, i| {
            src_its[i] = r.iterator(self.allocator, null);
            init_src += 1;
            try src_its[i].seekToFirst();
        }

        // dst_level >= 1 files are sorted & disjoint -> chain them through a single TableIterator!
        var dst_idx: usize = 0;
        var dst_it: ?sstable_mod.TableIterator = null;
        defer if (dst_it) |*dit| dit.deinit();
        while (dst_idx < dst_readers.len) {
            var it = dst_readers[dst_idx].iterator(self.allocator, null);
            try it.seekToFirst();
            if (it.isValid()) {
                dst_it = it;
                break;
            }
            it.deinit();
            dst_idx += 1;
        }

        const max_file_bytes = self.opts.base_level_size_mb * 1024 * 1024;
        const codec = self.opts.effectiveCompression(dst_level);

        var outputs: std.ArrayList(FileMeta) = .empty;
        errdefer {
            for (outputs.items) |*fm| {
                var nb: [64]u8 = undefined;
                if (std.fmt.bufPrint(&nb, "{d}.sst", .{fm.number})) |nm| {
                    self.dir.deleteFile(self.io, nm) catch {};
                } else |_| {}
                fm.deinit(self.allocator);
            }
            outputs.deinit(self.allocator);
        }

        var writer: ?sstable_mod.SSTableWriter = null;
        var active_writer_fnum: ?u64 = null;
        errdefer {
            if (writer) |*w| {
                w.deinit();
                writer = null;
            }
            if (active_writer_fnum) |fnum| {
                var nb: [64]u8 = undefined;
                if (std.fmt.bufPrint(&nb, "{d}.sst", .{fnum})) |nm| {
                    self.dir.deleteFile(self.io, nm) catch {};
                } else |_| {}
            }
        }
        defer if (writer) |*w| {
            w.deinit();
            writer = null;
        };

        var prev_uk_buf: std.ArrayList(u8) = .empty;
        defer prev_uk_buf.deinit(self.allocator);
        var has_prev = false;
        var prev_seq: u64 = 0;
        var prev_op: OpType = .value;
        var kept_le_oldest = false;
        var step_count: usize = 0;

        while (true) {
            if ((step_count & 4095) == 0 and self.compact_abort.load(.monotonic)) {
                return error.CompactionAborted;
            }
            step_count += 1;

            var best_src: ?usize = null;
            var best_ik: key_mod.InternalKey = undefined;
            var best_from_dst = false;

            for (src_its, 0..) |*sit, i| {
                if (!sit.isValid()) continue;
                const ik = try sit.internalKey();
                if (best_src == null or key_mod.InternalKey.compare(ik, best_ik) == .lt) {
                    best_src = i;
                    best_ik = ik;
                }
            }
            if (dst_it) |*dit| {
                if (dit.isValid()) {
                    const dik = try dit.internalKey();
                    if (best_src == null or key_mod.InternalKey.compare(dik, best_ik) == .lt) {
                        best_from_dst = true;
                        best_ik = dik;
                    }
                }
            }

            if (best_src == null and !best_from_dst) break;

            const cur_val: []const u8 = if (best_from_dst) dst_it.?.value() else src_its[best_src.?].value();

            const same_uk = has_prev and std.mem.eql(u8, prev_uk_buf.items, best_ik.user_key);
            if (!(same_uk and best_ik.seq == prev_seq and best_ik.op_type == prev_op)) {
                if (!same_uk) {
                    if (writer) |*w| {
                        if (w.offset >= max_file_bytes and w.entry_count > 0) {
                            var info = try w.finish(!self.opts.disable_wal_sync);
                            defer info.deinit(self.allocator);
                            try outputs.append(self.allocator, .{
                                .number = info.file_num,
                                .file_size = info.file_size,
                                .smallest = try key_mod.OwnedInternalKey.cloneFrom(self.allocator, info.smallest.asView()),
                                .largest = try key_mod.OwnedInternalKey.cloneFrom(self.allocator, info.largest.asView()),
                                .max_seq = info.max_seq,
                                .has_range_deletes = info.has_range_deletes,
                            });
                            w.deinit();
                            writer = null;
                            active_writer_fnum = null;
                        }
                    }
                    prev_uk_buf.clearRetainingCapacity();
                    try prev_uk_buf.appendSlice(self.allocator, best_ik.user_key);
                    has_prev = true;
                    kept_le_oldest = false;
                }
                prev_seq = best_ik.seq;
                prev_op = best_ik.op_type;

                var emit = true;
                if (best_ik.op_type == .range_delete) {
                    if (drop_tombstones and best_ik.seq <= oldest_snap) emit = false;
                } else if (best_ik.seq <= oldest_snap) {
                    if (kept_le_oldest) {
                        emit = false;
                    } else {
                        kept_le_oldest = true;
                        for (ranges) |rd| {
                            if (rd.covers(best_ik.user_key, best_ik.seq, oldest_snap)) {
                                emit = false;
                                break;
                            }
                        }
                        if (emit and drop_tombstones and best_ik.op_type == .delete) emit = false;
                    }
                }

                if (emit) {
                    if (writer == null) {
                        const fnum = try self.allocFileNum();
                        const eff_bpk = if (dst_level < 4) @max(self.opts.bloom_bits_per_key, @as(usize, 18)) else self.opts.bloom_bits_per_key;
                        writer = try sstable_mod.SSTableWriter.create(
                            self.allocator,
                            self.io,
                            self.dir,
                            fnum,
                            self.effective_page_size,
                            codec,
                            eff_bpk,
                        );
                        active_writer_fnum = fnum;
                    }
                    try writer.?.add(best_ik, cur_val);
                }
            }

            if (best_from_dst) {
                try dst_it.?.next();
                if (!dst_it.?.isValid()) {
                    dst_it.?.deinit();
                    dst_it = null;
                    dst_idx += 1;
                    while (dst_idx < dst_readers.len) {
                        var nit = dst_readers[dst_idx].iterator(self.allocator, null);
                        try nit.seekToFirst();
                        if (nit.isValid()) {
                            dst_it = nit;
                            break;
                        }
                        nit.deinit();
                        dst_idx += 1;
                    }
                }
            } else {
                try src_its[best_src.?].next();
            }
        }

        if (writer) |*w| {
            if (w.entry_count > 0) {
                var info = try w.finish(!self.opts.disable_wal_sync);
                defer info.deinit(self.allocator);
                try outputs.append(self.allocator, .{
                    .number = info.file_num,
                    .file_size = info.file_size,
                    .smallest = try key_mod.OwnedInternalKey.cloneFrom(self.allocator, info.smallest.asView()),
                    .largest = try key_mod.OwnedInternalKey.cloneFrom(self.allocator, info.largest.asView()),
                    .max_seq = info.max_seq,
                    .has_range_deletes = info.has_range_deletes,
                });
            }
            w.deinit();
            writer = null;
            active_writer_fnum = null;
        }

        return try outputs.toOwnedSlice(self.allocator);
    }

    fn writeCompactedOutputs(
        self: *LSMTree,
        entries: []memtable_mod.MemEntry,
        ranges: []const key_mod.RangeTombstone,
        oldest_snap: u64,
        drop_tombstones: bool,
        dst_level: usize,
    ) ![]FileMeta {
        std.mem.sort(memtable_mod.MemEntry, entries, {}, struct {
            fn lessThan(_: void, a: memtable_mod.MemEntry, b: memtable_mod.MemEntry) bool {
                return key_mod.InternalKey.compare(a.internalKey(), b.internalKey()) == .lt;
            }
        }.lessThan);

        const max_file_bytes = self.opts.base_level_size_mb * 1024 * 1024;
        const codec = self.opts.effectiveCompression(dst_level);

        var outputs: std.ArrayList(FileMeta) = .empty;
        errdefer {
            for (outputs.items) |*fm| fm.deinit(self.allocator);
            outputs.deinit(self.allocator);
        }

        var writer: ?sstable_mod.SSTableWriter = null;
        defer if (writer) |*w| {
            w.deinit();
            writer = null;
        };

        var prev_uk: ?[]const u8 = null;
        var prev_seq: u64 = 0;
        var prev_op: OpType = .value;
        var kept_le_oldest = false;

        for (entries) |e| {
            // Deduplicate identical (user_key, seq, op_type)
            if (prev_uk != null and std.mem.eql(u8, prev_uk.?, e.user_key) and e.seq == prev_seq and e.op_type == prev_op) {
                continue;
            }
            const new_user_key = prev_uk == null or !std.mem.eql(u8, prev_uk.?, e.user_key);

            // Split output SSTable only at user-key boundaries
            if (new_user_key) {
                if (writer) |*w| {
                    if (w.offset >= max_file_bytes and w.entry_count > 0) {
                        var info = try w.finish(!self.opts.disable_wal_sync);
                        defer info.deinit(self.allocator);
                        try outputs.append(self.allocator, .{
                            .number = info.file_num,
                            .file_size = info.file_size,
                            .smallest = try key_mod.OwnedInternalKey.cloneFrom(self.allocator, info.smallest.asView()),
                            .largest = try key_mod.OwnedInternalKey.cloneFrom(self.allocator, info.largest.asView()),
                            .max_seq = info.max_seq,
                            .has_range_deletes = info.has_range_deletes,
                        });
                        w.deinit();
                        writer = null;
                    }
                }
                prev_uk = e.user_key;
                kept_le_oldest = false;
            }
            prev_seq = e.seq;
            prev_op = e.op_type;

            if (e.op_type == .range_delete) {
                if (drop_tombstones and e.seq <= oldest_snap) continue;
            } else if (e.seq <= oldest_snap) {
                if (kept_le_oldest) continue;
                kept_le_oldest = true;
                // Check range tombstone shadowing
                var shadowed = false;
                for (ranges) |rd| {
                    if (rd.covers(e.user_key, e.seq, oldest_snap)) {
                        shadowed = true;
                        break;
                    }
                }
                if (shadowed) continue;
                if (drop_tombstones and e.op_type == .delete) continue;
            }

            if (writer == null) {
                const fnum = try self.allocFileNum();
                const eff_bpk = if (dst_level < 4) @max(self.opts.bloom_bits_per_key, @as(usize, 18)) else self.opts.bloom_bits_per_key;
                writer = try sstable_mod.SSTableWriter.create(
                    self.allocator,
                    self.io,
                    self.dir,
                    fnum,
                    self.effective_page_size,
                    codec,
                    eff_bpk,
                );
            }
            try writer.?.add(e.internalKey(), e.value);
        }

        if (writer) |*w| {
            if (w.entry_count > 0) {
                var info = try w.finish(!self.opts.disable_wal_sync);
                defer info.deinit(self.allocator);
                try outputs.append(self.allocator, .{
                    .number = info.file_num,
                    .file_size = info.file_size,
                    .smallest = try key_mod.OwnedInternalKey.cloneFrom(self.allocator, info.smallest.asView()),
                    .largest = try key_mod.OwnedInternalKey.cloneFrom(self.allocator, info.largest.asView()),
                    .max_seq = info.max_seq,
                    .has_range_deletes = info.has_range_deletes,
                });
            }
            w.deinit();
            writer = null;
        }

        return try outputs.toOwnedSlice(self.allocator);
    }

    /// Consistent online MVCC snapshot backup into a new non-existent destination directory.
    pub fn backup(self: *LSMTree, dest_path: []const u8) !void {
        // Reject existing destination
        if (Io.Dir.cwd().access(self.io, dest_path, .{})) |_| {
            return error.DestinationExists;
        } else |_| {}

        const parent = std.fs.path.dirname(dest_path) orelse ".";
        const lock_path = try std.fmt.allocPrint(self.allocator, "{s}.slopdb-backup-lock", .{dest_path});
        defer self.allocator.free(lock_path);
        var backup_lock = try filelock.FileLock.tryExclusive(lock_path);
        defer backup_lock.release();

        // Re-check destination under lock
        if (Io.Dir.cwd().access(self.io, dest_path, .{})) |_| {
            return error.DestinationExists;
        } else |_| {}

        const stage_path = try std.fmt.allocPrint(self.allocator, "{s}/.slopdb-backup-{d}", .{ parent, @abs(Io.Clock.real.now(self.io).nanoseconds) });
        defer self.allocator.free(stage_path);

        const snap = try self.snapshot();
        defer self.releaseSnapshot(snap);

        var it = try self.newIteratorAt(self.allocator, snap);
        defer it.deinit();

        {
            const stage_opts = Options{
                .disable_wal = true,
                .sync_on_close = true,
                .page_size = self.effective_page_size,
                .create_if_not_exist = true,
                .error_if_exists = true,
            };
            const dst = try LSMTree.open(self.allocator, self.io, stage_path, stage_opts);
            errdefer {
                dst.close() catch {};
                Io.Dir.cwd().deleteTree(self.io, stage_path) catch {};
            }

            var batch: std.ArrayList(Mutation) = .empty;
            defer batch.deinit(self.allocator);
            var batch_bytes: usize = 0;

            it.seekToFirst();
            while (it.isValid()) : (it.next()) {
                const k = it.key();
                if (k.len > 0 and k[0] == 0x03) continue; // skip temp keys
                const v = it.value();
                try batch.append(self.allocator, .{ .op_type = .value, .key = k, .value = v });
                batch_bytes += k.len + v.len;
                if (batch.items.len >= 1024 or batch_bytes >= 4 * 1024 * 1024) {
                    _ = try dst.writeBatchNoSync(batch.items);
                    batch.clearRetainingCapacity();
                    batch_bytes = 0;
                }
            }
            if (batch.items.len > 0) {
                _ = try dst.writeBatchNoSync(batch.items);
            }
            try dst.close();
        }

        // Remove LOCK file from stage before publish? No, LOCK is fine, rename whole directory atomically.
        try Io.Dir.cwd().rename(stage_path, Io.Dir.cwd(), dest_path, self.io);
    }

    /// Full uncached physical integrity check (OPTIONS, MANIFEST, and every live SSTable).
    pub fn checkIntegrity(self: *LSMTree, allocator: std.mem.Allocator) !IntegrityReport {
        self.mu.lockSharedUncancelable(self.io);
        defer self.mu.unlockShared(self.io);

        // 1. OPTIONS CRC check
        _ = (try options_mod.readOptionsFile(self.io, self.dir)) orelse return error.MissingOptionsFile;

        // 2. Count live files & verify MANIFEST agreement
        var live_files: usize = 0;
        for (self.levels) |lvl| live_files += lvl.items.len;
        if (live_files > 0) {
            var man = (try manifest_mod.readFile(allocator, self.io, self.dir)) orelse return error.MissingManifest;
            defer man.deinit(allocator);
            for (0..options_mod.max_levels) |lv| {
                if (man.levels[lv].items.len != self.levels[lv].items.len) return error.ManifestMismatch;
                for (man.levels[lv].items, self.levels[lv].items) |mf, lf| {
                    if (mf.number != lf.number or mf.file_size != lf.file_size) return error.ManifestMismatch;
                }
            }
        }

        // 3. Open each SSTable directly bypassing caches and verify checksums, order, bounds, bloom
        var report = IntegrityReport{};
        for (0..options_mod.max_levels) |lv| {
            for (self.levels[lv].items) |fm| {
                const reader = try sstable_mod.SSTableReader.open(allocator, self.io, self.dir, fm.number);
                defer reader.deinit();
                const cnt = try reader.verifyIntegrity(allocator);
                report.tables += 1;
                report.entries += cnt;
            }
        }
        return report;
    }

    pub fn stats(self: *LSMTree) LSMStats {
        self.mu.lockSharedUncancelable(self.io);
        defer self.mu.unlockShared(self.io);

        var s = LSMStats{
            .dir = self.dir_path,
            .page_size = self.effective_page_size,
            .seq_num = self.seq_num.load(.acquire),
            .file_num = self.file_num.load(.acquire),
            .wal_enabled = !self.opts.disable_wal,
            .wal_sync_disabled = self.opts.disable_wal_sync,
            .wal_file_number = if (self.wal) |w| w.file_num else 0,
            .mem_size = self.mem.approximateSize(),
            .mem_entries = self.mem.count(),
            .completed_flushes = self.completed_flushes.load(.monotonic),
            .completed_compactions = self.completed_compactions.load(.monotonic),
            .wal_records = self.wal_records.load(.monotonic),
            .wal_syncs = self.wal_syncs.load(.monotonic),
            .block_cache_bytes = self.block_cache.total_bytes.load(.monotonic),
            .block_cache_hits = self.block_cache.totalHits(),
            .block_cache_misses = self.block_cache.totalMisses(),
            .snapshot_pins = self.snapshots.count(),
        };
        for (0..options_mod.max_levels) |lv| {
            var total_sz: u64 = 0;
            for (self.levels[lv].items) |fm| total_sz += fm.file_size;
            s.levels[lv] = .{
                .file_count = self.levels[lv].items.len,
                .total_size = total_sz,
                .target_bytes = self.opts.levelTargetBytes(lv),
                .write_compression = self.opts.effectiveCompression(lv),
            };
        }
        return s;
    }
};

test "LSMTree full lifecycle: CRUD, MVCC snapshots, range delete, WAL recovery, compaction, backup, integrity" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const real_len = try tmp.dir.realPath(std.testing.io, &path_buf);
    const db_dir = try std.fmt.allocPrint(gpa, "{s}/testdb", .{path_buf[0..real_len]});
    defer gpa.free(db_dir);
    const backup_dir = try std.fmt.allocPrint(gpa, "{s}/backupdb", .{path_buf[0..real_len]});
    defer gpa.free(backup_dir);

    {
        const lsm = try LSMTree.open(gpa, std.testing.io, db_dir, .{
            .write_buffer_size = 2048,
            .compaction_l0_trigger = 2,
            .disable_wal_sync = true,
        });
        defer lsm.close() catch {};

        // Insert 60 keys (will trigger multiple flushes + L0->L1 compaction)
        for (0..60) |i| {
            var kb: [32]u8 = undefined;
            var vb: [64]u8 = undefined;
            const k = try std.fmt.bufPrint(&kb, "row:{d:0>4}", .{i});
            const v = try std.fmt.bufPrint(&vb, "value-payload-{d:0>4}-data", .{i});
            _ = try lsm.put(k, v);
        }

        const snap1 = try lsm.snapshot();
        defer lsm.releaseSnapshot(snap1);

        // Overwrite & range-delete after snap1
        _ = try lsm.put("row:0010", "updated-10");
        _ = try lsm.delete("row:0020");
        _ = try lsm.deleteRange("row:0030", "row:0040", false);

        // Snapshot 1 still sees old values!
        const old10 = (try lsm.getAt(gpa, "row:0010", snap1)).?;
        defer gpa.free(old10);
        try std.testing.expectEqualStrings("value-payload-0010-data", old10);

        const old35 = (try lsm.getAt(gpa, "row:0035", snap1)).?;
        defer gpa.free(old35);
        try std.testing.expectEqualStrings("value-payload-0035-data", old35);

        // Latest sees updates & deletes
        const new10 = (try lsm.get(gpa, "row:0010")).?;
        defer gpa.free(new10);
        try std.testing.expectEqualStrings("updated-10", new10);
        try std.testing.expect((try lsm.get(gpa, "row:0020")) == null);
        try std.testing.expect((try lsm.get(gpa, "row:0035")) == null);

        // Count & reverse iteration
        const cnt = try lsm.countRangeAt(gpa, lsm.currentSequence(), "row:0000", "row:9999");
        try std.testing.expectEqual(@as(u64, 49), cnt); // 60 - 1 - 10

        try lsm.flush();
        const rep = try lsm.checkIntegrity(gpa);
        try std.testing.expect(rep.tables >= 1);

        // Sub-linear range estimator (uses flat SSTable point index + bounded sampling)
        const est = try lsm.estimateRange(gpa, lsm.currentSequence(), "row:0000", "row:9999");
        try std.testing.expect(est.disk_bytes > 0);
        try std.testing.expect(est.rows >= 30 and est.rows <= 70);

        // Online backup
        try lsm.backup(backup_dir);
    }

    // Reopen original & backup and verify state + full compaction
    {
        const lsm = try LSMTree.open(gpa, std.testing.io, db_dir, .{ .disable_wal_sync = true });
        defer lsm.close() catch {};
        const v10 = (try lsm.get(gpa, "row:0010")).?;
        defer gpa.free(v10);
        try std.testing.expectEqualStrings("updated-10", v10);
        try std.testing.expect((try lsm.get(gpa, "row:0035")) == null);

        try lsm.compactRange();
        const rep = try lsm.checkIntegrity(gpa);
        try std.testing.expectEqual(@as(u64, 49), rep.entries);
    }

    {
        const bdb = try LSMTree.open(gpa, std.testing.io, backup_dir, .{ .disable_wal_sync = true });
        defer bdb.close() catch {};
        const cnt = try bdb.countRangeAt(gpa, bdb.currentSequence(), null, null);
        try std.testing.expectEqual(@as(u64, 49), cnt);
    }
}
