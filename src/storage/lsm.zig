const std = @import("std");
const Io = std.Io;
const filelock = @import("../util/filelock.zig");
const compression = @import("../util/compression.zig");
const options_mod = @import("options.zig");
const key_mod = @import("key.zig");
const wal_mod = @import("wal.zig");
const manifest_mod = @import("manifest.zig");
const sstable_mod = @import("sstable.zig");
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
                        if (w.seq < best_seq and w.next_idx.load(.monotonic) < w.items.len) {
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
    ) !void {
        var wave = IoWave{
            .items = items,
            .results = results,
            .bcache = bcache,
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
                const want_wake = items.len - 1;
                if (want_wake >= self.sleeping_workers or want_wake >= 8) {
                    self.cond.broadcast(self.io);
                } else {
                    for (0..want_wake) |_| self.cond.signal(self.io);
                }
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
    est_frac: u8,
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

        if (ucount == 1) {
            const it = unique_items[0];
            results[0] = try it.reader.readDataBlockPinnedAfterMissWithSlot(
                it.reader.point_index_cold[it.blk_idx].handle(),
                self.block_cache,
                &it.reader.point_index[it.blk_idx].cached_slot,
            );
        } else if (self.getOrInitBlockIoPool()) |pool| {
            try pool.readWave(unique_items[0..ucount], results[0..ucount], self.block_cache);
        } else {
            for (unique_items[0..ucount], 0..) |it, idx| {
                results[idx] = try it.reader.readDataBlockPinnedAfterMissWithSlot(
                    it.reader.point_index_cold[it.blk_idx].handle(),
                    self.block_cache,
                    &it.reader.point_index[it.blk_idx].cached_slot,
                );
            }
        }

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
        misses: []VarBlockTarget,
        snap: u64,
        reader_slot: ?usize,
        ctx: anytype,
        comptime onFound: fn (@TypeOf(ctx), []const u8) anyerror!void,
    ) !void {
        if (misses.len == 0) return;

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

        if (ucount == 1) {
            const it = unique_items[0];
            results[0] = try it.reader.readDataBlockPinnedAfterMissWithSlot(
                it.reader.point_index_cold[it.blk_idx].handle(),
                self.block_cache,
                &it.reader.point_index[it.blk_idx].cached_slot,
            );
        } else if (self.getOrInitBlockIoPool()) |pool| {
            try pool.readWave(unique_items[0..ucount], results[0..ucount], self.block_cache);
        } else {
            for (unique_items[0..ucount], 0..) |it, idx| {
                results[idx] = try it.reader.readDataBlockPinnedAfterMissWithSlot(
                    it.reader.point_index_cold[it.blk_idx].handle(),
                    self.block_cache,
                    &it.reader.point_index[it.blk_idx].cached_slot,
                );
            }
        }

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
                if (@import("block.zig").findPointInternalKeyWithHint(pinned.data, uk, snap, t.est_frac)) |fp| {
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
        const manifest_tmp = try self.allocFileNum();
        try manifest_mod.writeAtomic(self.allocator, self.io, self.dir, &self.levels, manifest_tmp, !self.opts.disable_wal_sync);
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
            self.opts.bloom_bits_per_key,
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

        var old_wal: ?u64 = null;
        var l0_count: usize = 0;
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
            try manifest_mod.writeAtomic(self.allocator, self.io, self.dir, &self.levels, sst_num, !self.opts.disable_wal_sync);
            if (self.imm) |imm_ptr| {
                imm_ptr.deinit();
                self.imm = null;
            }
            old_wal = self.imm_wal_num;
            self.imm_wal_num = null;
            l0_count = self.levels[0].items.len;
        }
        // Wake any foreground writer waiting to freeze its next memtable!
        self.bg_mu.lockUncancelable(self.io);
        self.bg_has_imm = false;
        self.bg_cond.broadcast(self.io);
        self.bg_mu.unlock(self.io);

        if (old_wal) |wn| {
            var name_buf: [64]u8 = undefined;
            const name = try std.fmt.bufPrint(&name_buf, "WAL-{d}.log", .{wn});
            self.dir.deleteFile(self.io, name) catch {};
        }
        _ = self.completed_flushes.fetchAdd(1, .monotonic);
        return l0_count >= self.opts.compaction_l0_trigger;
    }

    /// Zero-allocation existence check using session's lock-free reader slot, MemTable O(1) tail fast-reject,
    /// and SSTable min/max + Bloom filter + pinned binary search.
    pub fn existsWithSlot(self: *LSMTree, user_key: []const u8, snapshot_in: u64, reader_slot: ?usize) !bool {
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
                                    if (direct_hits > 0) self.block_cache.recordDirectHits(reader_slot, direct_hits);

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
        reader_slot: ?usize,
        ctx: anytype,
        comptime onFound: fn (@TypeOf(ctx), []const u8) anyerror!void,
    ) !LockFreeSstOutcome {
        const blk_idx = if (is_u20)
            r.pointIndexSeekU64FromGuess(key_u64, r.pointIndexGuessU64(key_u64))
        else
            r.pointIndexSeek(user_key);
        if (blk_idx >= r.point_index.len) return .not_in_sst;
        const est_frac = if (is_u20) r.estimateBlockFracU64(blk_idx, key_u64) else r.estimateBlockFrac(blk_idx, user_key);

        if (!self.block_cache.enterLockFreeRead(reader_slot)) return .need_fallback;
        defer self.block_cache.exitLockFreeRead(reader_slot);

        const p_direct = r.point_index[blk_idx].cached_slot.load(.acquire);
        switch (cache_mod.BlockCache.unpackDirectSlot(p_direct)) {
            .zfb => |z| {
                self.block_cache.recordDirectHits(reader_slot, 1);
                if (!is_u20) return .need_fallback;
                const est_idx = @min(z.count - 1, (@as(usize, est_frac) * z.count) >> 8);
                const val_opt = if (snap >= r.meta.max_seq)
                    @import("block.zig").lookupZfbDirect(z.entries_ptr, z.count, z.vlen, key_u64, est_idx)
                else
                    @import("block.zig").lookupZfbWithSnap(z.entries_ptr, z.count, z.vlen, key_u64, est_idx, snap);
                if (val_opt) |val| {
                    try onFound(ctx, val);
                    return .found;
                }
                return .not_in_sst;
            },
            .raw => |data| {
                self.block_cache.recordDirectHits(reader_slot, 1);
                if (@import("block.zig").findPointInternalKeyWithHint(data, user_key, snap, est_frac)) |fp| {
                    return switch (fp) {
                        .found => |f| if (f.deleted) .deleted else blk: {
                            try onFound(ctx, f.value);
                            break :blk .found;
                        },
                        .passed => .not_in_sst,
                        .not_found => .need_fallback,
                    };
                } else |_| return .need_fallback;
            },
            .empty => return .need_fallback,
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

                // Fast check: when only 1 active L1..L6 level and all its SSTables are uniform_20b with matching prefix12,
                // keep the 0-memcmp u64 fast router active EVEN when overlapping L0 SSTables exist (filtering L0 via L2-resident Bloom!).
                var single_uniform_level: ?usize = null;
                if (active_count == 1) {
                    const lv = active_levels[0];
                    var all_u20 = true;
                    for (self.levels[lv].items) |*fm| {
                        const r = self.fileReader(fm) orelse {
                            all_u20 = false;
                            break;
                        };
                        if (!r.uniform_20b_prefix or !std.mem.eql(u8, &r.prefix12, &prefix12)) {
                            all_u20 = false;
                            break;
                        }
                    }
                    if (all_u20) single_uniform_level = lv;
                }

                var l0_readers: [32]?*const sstable_mod.SSTableReader = @splat(null);
                for (l0_ov_idx[0..l0_ov_count], 0..) |l0i, idx| {
                    l0_readers[idx] = self.fileReader(&self.levels[0].items[l0i]);
                }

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
                    raw: []const u8,
                };

                var cursors: [options_mod.max_levels]usize = @splat(0);
                var mem_finger = memtable_mod.MemTable.ReadFinger.init(self.mem);
                var imm_finger = if (self.imm) |im| memtable_mod.MemTable.ReadFinger.init(im) else memtable_mod.MemTable.ReadFinger.init(self.mem);
                var allow_lockfree = (reader_slot != null);
                var deferred_misses: [max_io_wave]BlockTarget = undefined;
                var deferred_count: usize = 0;
                const wave_limit: usize = @min(max_io_wave, @max(@as(usize, 16), self.opts.block_cache_size / (64 * 1024)));
                var ki_base: usize = 0;

                while (ki_base < sorted_enc_u64s.len) {
                    const kchunk = @min(@as(usize, 32), sorted_enc_u64s.len - ki_base);
                    var guesses: [32]GuessItem = undefined;
                    var gcount: usize = 0;
                    var fallback_u64s: [32]u64 = undefined;
                    var fcount: usize = 0;

                    // Stage 1a: 32-wide SSTable routing + 1-cycle inv_span guess + SLC point_index prefetch!
                    // Uses L2-resident MemTable atomic Bloom (~2ns) + zero-copy monotonic SkipList ReadFinger +
                    // inline lock-free L0 Bloom & DirectSlot lookup!
                    if (single_uniform_level) |ulv| {
                        const files = self.levels[ulv].items;
                        var fi = cursors[ulv];
                        const need_uk_buf = check_mem or (l0_ov_count > 0);
                        var uk_mem: [20]u8 = undefined;
                        if (need_uk_buf) @memcpy(uk_mem[0..12], &prefix12);
                        for (0..kchunk) |j| {
                            const ku64 = sorted_enc_u64s[ki_base + j];
                            if (need_uk_buf) {
                                std.mem.writeInt(u64, uk_mem[12..20], ku64, .big);
                                if (check_mem) {
                                    var mem_hit = false;
                                    var mem_rd = false;
                                    if (has_mem and self.mem.mayContain(&uk_mem)) {
                                        const mr = try self.mem.getZeroCopyWithFinger(allocator, &uk_mem, snap, &mem_finger);
                                        if (mr.range_del_seq > 0) {
                                            if (mr.owned) if (mr.value) |v| allocator.free(v);
                                            mem_rd = true;
                                        } else if (mr.found) {
                                            defer if (mr.owned) if (mr.value) |v| allocator.free(v);
                                            if (!mr.deleted) if (mr.value) |v| try onFound(ctx, v);
                                            mem_hit = true;
                                        }
                                    }
                                    if (!mem_hit and !mem_rd and has_imm and self.imm.?.mayContain(&uk_mem)) {
                                        const ir = try self.imm.?.getZeroCopyWithFinger(allocator, &uk_mem, snap, &imm_finger);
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
                                if (l0_ov_count > 0) {
                                    var matched_l0: ?*const sstable_mod.SSTableReader = null;
                                    var multi_l0 = false;
                                    const kh = @import("bloom.zig").fnv1a32(&uk_mem);
                                    for (l0_ov_idx[0..l0_ov_count], 0..) |l0i, idx| {
                                        const fm0 = &self.levels[0].items[l0i];
                                        if (l0_readers[idx]) |r0| {
                                            if (r0.uniform_20b_prefix and std.mem.eql(u8, &r0.prefix12, &prefix12)) {
                                                if (ku64 < r0.min_u64 or ku64 > r0.max_u64) continue;
                                            } else {
                                                if (std.mem.order(u8, &uk_mem, fm0.smallest.user_key) == .lt) continue;
                                                if (!fm0.has_range_deletes and std.mem.order(u8, &uk_mem, fm0.largest.user_key) == .gt) continue;
                                            }
                                            if (!fm0.has_range_deletes and !@import("bloom.zig").mayContainHash(r0.filter, kh)) continue;
                                            if (fm0.has_range_deletes or matched_l0 != null) {
                                                multi_l0 = true;
                                                break;
                                            }
                                            matched_l0 = r0;
                                        } else {
                                            if (std.mem.order(u8, &uk_mem, fm0.smallest.user_key) == .lt) continue;
                                            if (!fm0.has_range_deletes and std.mem.order(u8, &uk_mem, fm0.largest.user_key) == .gt) continue;
                                            multi_l0 = true;
                                            break;
                                        }
                                    }
                                    if (multi_l0) {
                                        fallback_u64s[fcount] = ku64;
                                        fcount += 1;
                                        continue;
                                    } else if (matched_l0) |r0| {
                                        const is_u20 = r0.uniform_20b_prefix and std.mem.eql(u8, &r0.prefix12, &prefix12);
                                        switch (try self.tryVisitSingleSstLockFree(r0, &uk_mem, ku64, is_u20, snap, reader_slot, ctx, onFound)) {
                                            .found, .deleted => continue,
                                            .not_in_sst => {}, // L0 Bloom false positive -> continue straight to L1!
                                            .need_fallback => {
                                                fallback_u64s[fcount] = ku64;
                                                fcount += 1;
                                                continue;
                                            },
                                        }
                                    }
                                }
                            }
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
                            if (fi >= files.len) break;
                            const r = self.fileReader(&files[fi]).?;
                            if (ku64 < r.min_u64 or r.point_index.len == 0) continue;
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
                            if (check_mem) {
                                var mem_hit = false;
                                var mem_rd = false;
                                if (has_mem and self.mem.mayContain(uk)) {
                                    const mr = try self.mem.getZeroCopyWithFinger(allocator, uk, snap, &mem_finger);
                                    if (mr.range_del_seq > 0) {
                                        if (mr.owned) if (mr.value) |v| allocator.free(v);
                                        mem_rd = true;
                                    } else if (mr.found) {
                                        defer if (mr.owned) if (mr.value) |v| allocator.free(v);
                                        if (!mr.deleted) if (mr.value) |v| try onFound(ctx, v);
                                        mem_hit = true;
                                    }
                                }
                                if (!mem_hit and !mem_rd and has_imm and self.imm.?.mayContain(uk)) {
                                    const ir = try self.imm.?.getZeroCopyWithFinger(allocator, uk, snap, &imm_finger);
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
                            if (l0_ov_count > 0) {
                                var in_l0 = false;
                                const kh = @import("bloom.zig").fnv1a32(uk);
                                for (l0_ov_idx[0..l0_ov_count], 0..) |l0i, idx| {
                                    const fm0 = &self.levels[0].items[l0i];
                                    if (std.mem.order(u8, uk, fm0.smallest.user_key) == .lt) continue;
                                    if (!fm0.has_range_deletes and std.mem.order(u8, uk, fm0.largest.user_key) == .gt) continue;
                                    if (!fm0.has_range_deletes) {
                                        if (l0_readers[idx]) |r0| {
                                            if (!@import("bloom.zig").mayContainHash(r0.filter, kh)) continue;
                                        }
                                    }
                                    in_l0 = true;
                                    break;
                                }
                                if (in_l0) {
                                    fallback_u64s[fcount] = ku64;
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
                                fallback_u64s[fcount] = ku64;
                                fcount += 1;
                            } else if (single_reader) |r| {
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

                        if (allow_lockfree and self.block_cache.enterLockFreeRead(reader_slot)) {
                            {
                                defer self.block_cache.exitLockFreeRead(reader_slot);
                                var resolved: [32]ResolvedSlot = @splat(.none);
                                var direct_hits: u64 = 0;

                                // Sub-loop 2a: load cached_slot from L1 + fire 1-cache-line ZFB1 prefetch across 32 keys!
                                for (0..tcount) |j| {
                                    const t = targets[j];
                                    const p_direct = t.reader.point_index[t.blk_idx].cached_slot.load(.acquire);
                                    switch (cache_mod.BlockCache.unpackDirectSlot(p_direct)) {
                                        .zfb => |z| {
                                            direct_hits += 1;
                                            const est_idx = @min(z.count - 1, (@as(usize, t.est_frac) * z.count) >> 8);
                                            const stride = 8 + z.vlen;
                                            const off = est_idx * stride;
                                            const eptr = z.entries_ptr + off;
                                            @prefetch(eptr, .{ .rw = .read, .locality = 1, .cache = .data });
                                            if (((@intFromPtr(eptr) & 63) + stride) > 64) {
                                                @prefetch(eptr + 64, .{ .rw = .read, .locality = 1, .cache = .data });
                                            }
                                            resolved[j] = .{ .zfb = .{
                                                .entries_ptr = z.entries_ptr,
                                                .count = z.count,
                                                .vlen = z.vlen,
                                                .est_idx = est_idx,
                                            } };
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
                                                allow_lockfree = false;
                                            }
                                        },
                                    }
                                }
                                if (direct_hits > 0) self.block_cache.recordDirectHits(reader_slot, direct_hits);

                                // Sub-loop 2b: O(1) 1-cache-line ZFB1 value extraction!
                                var uk_buf: [20]u8 = undefined;
                                @memcpy(uk_buf[0..12], &prefix12);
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
                                        .raw => |data| {
                                            std.mem.writeInt(u64, uk_buf[12..20], t.key_u64, .big);
                                            if (@import("block.zig").findPointInternalKeyWithHint(data, &uk_buf, snap, t.est_frac)) |fp| {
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
                                        },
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
                                    try self.flushDeferredIntMisses(allocator, &prefix12, deferred_misses[0..deferred_count], snap, reader_slot, ctx, onFound);
                                    deferred_count = 0;
                                }
                            } else if (need_next_blk[j]) {
                                std.mem.writeInt(u64, uk_b2[12..20], t.key_u64, .big);
                                if (t.blk_idx + 1 < t.reader.point_index.len and std.mem.order(u8, t.reader.pointIndexKey(t.blk_idx), &uk_b2) != .gt) {
                                    try t.reader.visitBlockAt(allocator, t.blk_idx + 1, &uk_b2, snap, self.block_cache, reader_slot, ctx, onFound);
                                }
                            }
                        }
                    }

                    if (fcount > 0) {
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

                const GuessItem = struct {
                    reader: *const sstable_mod.SSTableReader,
                    guess: usize,
                    key_idx: usize,
                };
                const BlockTarget = VarBlockTarget;

                var cursors: [options_mod.max_levels]usize = @splat(0);
                var mem_finger = memtable_mod.MemTable.ReadFinger.init(self.mem);
                var imm_finger = if (self.imm) |im| memtable_mod.MemTable.ReadFinger.init(im) else memtable_mod.MemTable.ReadFinger.init(self.mem);
                var allow_lockfree = (reader_slot != null);
                var deferred_misses: [max_io_wave]BlockTarget = undefined;
                var deferred_count: usize = 0;
                const wave_limit: usize = @min(max_io_wave, @max(@as(usize, 16), self.opts.block_cache_size / (64 * 1024)));
                var ki_base: usize = 0;

                while (ki_base < sorted_keys.len) {
                    const kchunk = @min(@as(usize, 16), sorted_keys.len - ki_base);
                    var guesses: [16]GuessItem = undefined;
                    var gcount: usize = 0;
                    var fallback_keys: [16]usize = undefined;
                    var fcount: usize = 0;

                    for (0..kchunk) |j| {
                        const ki = ki_base + j;
                        const uk = sorted_keys[ki];
                        if (check_mem) {
                            var mem_hit = false;
                            var mem_rd = false;
                            if (has_mem and self.mem.mayContain(uk)) {
                                const mr = try self.mem.getZeroCopyWithFinger(allocator, uk, snap, &mem_finger);
                                if (mr.range_del_seq > 0) {
                                    if (mr.owned) if (mr.value) |v| allocator.free(v);
                                    mem_rd = true;
                                } else if (mr.found) {
                                    defer if (mr.owned) if (mr.value) |v| allocator.free(v);
                                    if (!mr.deleted) if (mr.value) |v| try onFound(ctx, v);
                                    mem_hit = true;
                                }
                            }
                            if (!mem_hit and !mem_rd and has_imm and self.imm.?.mayContain(uk)) {
                                const ir = try self.imm.?.getZeroCopyWithFinger(allocator, uk, snap, &imm_finger);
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
                                fallback_keys[fcount] = ki;
                                fcount += 1;
                                continue;
                            }
                            if (mem_hit) continue;
                        }

                        if (l0_ov_count > 0) {
                            var in_l0 = false;
                            const kh = @import("bloom.zig").fnv1a32(uk);
                            for (l0_ov_idx[0..l0_ov_count]) |l0i| {
                                const fm0 = &self.levels[0].items[l0i];
                                if (std.mem.order(u8, uk, fm0.smallest.user_key) == .lt) continue;
                                if (!fm0.has_range_deletes and std.mem.order(u8, uk, fm0.largest.user_key) == .gt) continue;
                                if (!fm0.has_range_deletes) {
                                    if (self.fileReader(fm0)) |r0| {
                                        if (!@import("bloom.zig").mayContainHash(r0.filter, kh)) continue;
                                    }
                                }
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
                        } else if (single_reader) |r| {
                            if (r.point_index.len > 0) {
                                const guess = r.pointIndexGuess(uk);
                                @prefetch(&r.point_index[guess], .{ .rw = .read, .locality = 1, .cache = .data });
                                guesses[gcount] = .{ .reader = r, .guess = guess, .key_idx = ki };
                                gcount += 1;
                            }
                        }
                    }

                    var targets: [16]BlockTarget = undefined;
                    var tcount: usize = 0;
                    for (guesses[0..gcount]) |g| {
                        const uk = sorted_keys[g.key_idx];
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
                                            const clamped = @min(est_off, d.len - 1);
                                            if (d.len > 64) @prefetch(d.ptr + d.len - 64, .{ .rw = .read, .locality = 1, .cache = .data });
                                            @prefetch(d.ptr + clamped, .{ .rw = .read, .locality = 1, .cache = .data });
                                            if (clamped + 64 < d.len) @prefetch(d.ptr + clamped + 64, .{ .rw = .read, .locality = 1, .cache = .data });
                                        }
                                    } else {
                                        need_miss[j] = true;
                                        allow_lockfree = false;
                                    }
                                }
                                if (direct_hits > 0) self.block_cache.recordDirectHits(reader_slot, direct_hits);

                                for (0..tcount) |j| {
                                    const data = slices[j] orelse continue;
                                    const t = targets[j];
                                    const uk = sorted_keys[t.key_idx];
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
                                    keys: []const []const u8,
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
                                            const uk = st.keys[t.key_idx];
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
                                    .keys = sorted_keys,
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

                        for (0..tcount) |j| {
                            const t = targets[j];
                            if (need_miss[j]) {
                                deferred_misses[deferred_count] = t;
                                deferred_count += 1;
                                if (deferred_count >= wave_limit) {
                                    try self.flushDeferredVarMisses(allocator, sorted_keys, deferred_misses[0..deferred_count], snap, reader_slot, ctx, onFound);
                                    deferred_count = 0;
                                }
                            } else if (need_next_blk[j]) {
                                const uk = sorted_keys[t.key_idx];
                                if (t.blk_idx + 1 < t.reader.point_index.len and std.mem.order(u8, t.reader.pointIndexKey(t.blk_idx), uk) != .gt) {
                                    try t.reader.visitBlockAt(allocator, t.blk_idx + 1, uk, snap, self.block_cache, reader_slot, ctx, onFound);
                                }
                            }
                        }
                    }

                    for (fallback_keys[0..fcount]) |ki| {
                        if (try self.getPinnedLocked(allocator, sorted_keys[ki], snap)) |pin_val| {
                            var pin = pin_val;
                            defer pin.release();
                            try onFound(ctx, pin.value);
                        }
                    }
                    ki_base += kchunk;
                }
                if (deferred_count > 0) {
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
                var in_l0 = false;
                if (self.levels[0].items.len > 0) {
                    const kh = @import("bloom.zig").fnv1a32(user_key);
                    for (self.levels[0].items) |*fm0| {
                        if (std.mem.order(u8, user_key, fm0.smallest.user_key) == .lt) continue;
                        if (!fm0.has_range_deletes and std.mem.order(u8, user_key, fm0.largest.user_key) == .gt) continue;
                        if (!fm0.has_range_deletes) {
                            if (self.fileReader(fm0)) |r0| {
                                if (!@import("bloom.zig").mayContainHash(r0.filter, kh)) continue;
                            }
                        }
                        in_l0 = true;
                        break;
                    }
                }
                var single_reader: ?*const sstable_mod.SSTableReader = null;
                var multi_match = in_l0;
                if (!multi_match) {
                    for (1..options_mod.max_levels) |lv| {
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
                        if (single_reader == null) {
                            single_reader = r;
                        } else {
                            multi_match = true;
                            break;
                        }
                    }
                }

                if (!multi_match) {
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
        const dst_level = src_level + 1;
        try self.mergeLevelsCompactionLocked(src_level, dst_level);

        // Cascade if destination level exceeds target size
        if (dst_level + 1 < options_mod.max_levels) {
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
        var src_nums: std.ArrayList(u64) = .empty;
        defer src_nums.deinit(self.allocator);
        var dst_nums: std.ArrayList(u64) = .empty;
        defer dst_nums.deinit(self.allocator);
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
        var drop_tombstones = true;
        var can_trivial_move = false;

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
            var min_uk: []const u8 = src_items[0].smallest.user_key;
            var max_uk: []const u8 = src_items[0].largest.user_key;
            for (src_items) |fm| {
                try src_nums.append(self.allocator, fm.number);
                if (fm.has_range_deletes) any_range_del = true;
                if (std.mem.order(u8, fm.smallest.user_key, min_uk) == .lt) min_uk = fm.smallest.user_key;
                if (std.mem.order(u8, fm.largest.user_key, max_uk) == .gt) max_uk = fm.largest.user_key;
            }
            for (dst_items) |fm| {
                if (fm.has_range_deletes) any_range_del = true;
            }

            // Select only overlapping dst_level files (unless range tombstones require full merge)
            for (dst_items) |fm| {
                const overlaps = any_range_del or
                    (std.mem.order(u8, fm.largest.user_key, min_uk) != .lt and
                        std.mem.order(u8, fm.smallest.user_key, max_uk) != .gt);
                if (overlaps) {
                    try dst_nums.append(self.allocator, fm.number);
                }
            }

            // Trivial zero-copy move when dst has zero overlap and src files are pairwise disjoint!
            if (dst_nums.items.len == 0 and !any_range_del) {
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

            if (!can_trivial_move) {
                for (src_nums.items) |fnum| {
                    const reader = self.readers.get(fnum) orelse continue;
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
                for (dst_nums.items) |fnum| {
                    const reader = self.readers.get(fnum) orelse continue;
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

        if (can_trivial_move) {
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
            const manifest_tmp = try self.allocFileNum();
            try manifest_mod.writeAtomic(self.allocator, self.io, self.dir, &self.levels, manifest_tmp, !self.opts.disable_wal_sync);
            _ = self.completed_compactions.fetchAdd(1, .monotonic);
            return;
        }

        const new_files = try self.writeCompactedOutputs(entries.items, ranges.items, oldest_snap, drop_tombstones, dst_level);
        defer self.allocator.free(new_files);

        // Open new readers BEFORE taking lockStructuralExclusive (keep exclusive pause sub-ms!)
        var new_readers = try self.allocator.alloc(*sstable_mod.SSTableReader, new_files.len);
        defer self.allocator.free(new_readers);
        var opened_count: usize = 0;
        errdefer for (new_readers[0..opened_count]) |r| r.deinit();
        for (new_files, 0..) |nf, i| {
            new_readers[i] = try sstable_mod.SSTableReader.openWithOptions(self.allocator, self.io, self.dir, nf.number, self.opts.direct_io);
            opened_count += 1;
        }

        // Atomically swap ONLY the exact compacted files (leaving newly flushed L0 & non-overlapping dst files intact!)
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

            const manifest_tmp = try self.allocFileNum();
            try manifest_mod.writeAtomic(self.allocator, self.io, self.dir, &self.levels, manifest_tmp, !self.opts.disable_wal_sync);

            // Retire old readers and unlink old SSTables
            for (src_nums.items) |fnum| {
                self.block_cache.evictFile(fnum);
                if (self.readers.fetchRemove(fnum)) |removed| removed.value.deinit();
                var nb: [64]u8 = undefined;
                const name = std.fmt.bufPrint(&nb, "{d}.sst", .{fnum}) catch continue;
                self.dir.deleteFile(self.io, name) catch {};
            }
            for (dst_nums.items) |fnum| {
                self.block_cache.evictFile(fnum);
                if (self.readers.fetchRemove(fnum)) |removed| removed.value.deinit();
                var nb: [64]u8 = undefined;
                const name = std.fmt.bufPrint(&nb, "{d}.sst", .{fnum}) catch continue;
                self.dir.deleteFile(self.io, name) catch {};
            }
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

        {
            self.lockStructuralExclusive();
            defer self.unlockStructuralExclusive();
            for (0..options_mod.max_levels) |lv| {
                for (self.levels[lv].items) |*fm| fm.deinit(self.allocator);
                self.levels[lv].clearRetainingCapacity();
            }
            for (new_files) |nf_val| {
                var nf = nf_val;
                const reader = try sstable_mod.SSTableReader.openWithOptions(self.allocator, self.io, self.dir, nf.number, self.opts.direct_io);
                nf.reader_ptr = reader;
                try self.readers.put(nf.number, reader);
                try self.levels[bottom].append(self.allocator, nf);
            }
            const manifest_tmp = try self.allocFileNum();
            try manifest_mod.writeAtomic(self.allocator, self.io, self.dir, &self.levels, manifest_tmp, !self.opts.disable_wal_sync);

            for (input_nums.items) |fnum| {
                self.block_cache.evictFile(fnum);
                if (self.readers.fetchRemove(fnum)) |removed| {
                    removed.value.deinit();
                }
                var nb: [64]u8 = undefined;
                const name = std.fmt.bufPrint(&nb, "{d}.sst", .{fnum}) catch continue;
                self.dir.deleteFile(self.io, name) catch {};
            }
        }
        _ = self.completed_compactions.fetchAdd(1, .monotonic);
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
        defer if (writer) |*w| w.deinit();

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
                writer = try sstable_mod.SSTableWriter.create(
                    self.allocator,
                    self.io,
                    self.dir,
                    fnum,
                    self.effective_page_size,
                    codec,
                    self.opts.bloom_bits_per_key,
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
