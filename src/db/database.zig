const std = @import("std");
const Io = std.Io;
const lsm_mod = @import("../storage/lsm.zig");
const ast = @import("../sql/ast.zig");
const parser = @import("../sql/parser.zig");
const value_mod = @import("../sql/value.zig");
const catalog_mod = @import("../sql/catalog.zig");
const result_mod = @import("../sql/result.zig");
const prepared_plan = @import("../sql/prepared_plan.zig");
const executor_mod = @import("../sql/executor.zig");
const expr_mod = @import("../sql/expr.zig");
const functions = @import("../sql/functions.zig");
const collation_mod = @import("../sql/collation.zig");
const locking = @import("locking.zig");
const activity_mod = @import("activity.zig");

const Value = value_mod.Value;
const Dialect = value_mod.Dialect;
const Catalog = catalog_mod.Catalog;
const ExecResult = result_mod.ExecResult;
const TxOverlay = result_mod.TxOverlay;

pub const IntegrityReport = struct {
    tables_checked: usize = 0,
    rows_checked: u64 = 0,
    index_entries_checked: u64 = 0,
    sstables_checked: usize = 0,
    physical_entries_checked: u64 = 0,
};

/// Optional replication callback installed by Raft Node so writes replicate through consensus.
pub const ReplicationHook = struct {
    ctx: *anyopaque,
    propose_wal: *const fn (ctx: *anyopaque, mutations: []const lsm_mod.Mutation, durable: bool) anyerror![]u8,
    check_read: *const fn (ctx: *anyopaque, barrier: ast.ReadBarrierMode) anyerror!void,
    wait_position: *const fn (ctx: *anyopaque, pos: []const u8, timeout_ms: i64) anyerror!void,
    current_position: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator) anyerror![]u8,
};

pub const Savepoint = struct {
    name: []u8,
    overlay_mark: usize,
    lock_mark: usize,
    catalog_dirty_before: bool = false,
};

const CatalogReaderSlot = struct {
    active: std.atomic.Value(u8) align(64),
};

pub const Database = struct {
    allocator: std.mem.Allocator,
    io: Io,
    lsm: *lsm_mod.LSMTree,
    opts: lsm_mod.Options,
    catalog_mu: Io.RwLock,
    catalog_writer_waiting: std.atomic.Value(u32),
    catalog_readers: [lsm_mod.max_reader_slots]CatalogReaderSlot,
    catalog: Catalog,
    lock_mgr: locking.LockManager,
    update_stripes: [64]Io.Mutex,
    activity: activity_mod.ActivityRegistry,
    replication: ?ReplicationHook = null,
    closed: std.atomic.Value(bool),

    pub fn open(allocator: std.mem.Allocator, io: Io, dir_path: []const u8, opts: lsm_mod.Options) !*Database {
        const lsm = try lsm_mod.LSMTree.open(allocator, io, dir_path, opts);
        errdefer lsm.close() catch {};

        // Purge any leftover temporary table keys [0x03, 0x04) on open (only if present, avoiding empty tombstones)
        {
            var tmp_it = try lsm.newStreamingIterator(allocator, lsm.currentSequence(), &[_]u8{0x03}, &[_]u8{0x04});
            defer tmp_it.deinit();
            if (tmp_it.isValid()) {
                _ = try lsm.deleteRange(&[_]u8{0x03}, &[_]u8{0x04}, true);
            }
        }

        var cat = try Catalog.init(allocator);
        errdefer cat.deinit();
        try cat.loadFromLSM(lsm, lsm.currentSequence());

        const db = try allocator.create(Database);
        db.* = .{
            .allocator = allocator,
            .io = io,
            .lsm = lsm,
            .opts = opts,
            .catalog_mu = Io.RwLock.init,
            .catalog_writer_waiting = std.atomic.Value(u32).init(0),
            .catalog_readers = @splat(.{ .active = std.atomic.Value(u8).init(0) }),
            .catalog = cat,
            .lock_mgr = locking.LockManager.init(allocator, io, opts.deadlock_detection, opts.lock_timeout_ns),
            .update_stripes = @splat(Io.Mutex.init),
            .activity = activity_mod.ActivityRegistry.init(allocator, io),
            .closed = std.atomic.Value(bool).init(false),
        };
        // Collation key version guard: if DB uses non-binary collation without v1 marker, rebuild keys once
        if (!db.catalog.collation_keys_v1 and db.catalog.collation != .binary and db.catalog.tables.count() > 0) {
            db.setCollation(db.catalog.collation.name()) catch {};
        }
        return db;
    }

    pub fn close(self: *Database) !void {
        if (self.closed.swap(true, .acq_rel)) return;
        const alloc = self.allocator;
        self.catalog.deinit();
        self.lock_mgr.deinit();
        self.activity.deinit();
        try self.lsm.close();
        alloc.destroy(self);
    }

    pub fn setReplicationHook(self: *Database, hook: ?ReplicationHook) void {
        self.replication = hook;
    }

    fn lockCatalogExclusive(self: *Database) void {
        self.catalog_mu.lockUncancelable(self.io);
        _ = self.catalog_writer_waiting.fetchAdd(1, .seq_cst);
        for (&self.catalog_readers) |*s| {
            while (s.active.load(.acquire) != 0) {
                std.atomic.spinLoopHint();
            }
        }
    }

    fn unlockCatalogExclusive(self: *Database) void {
        _ = self.catalog_writer_waiting.fetchSub(1, .seq_cst);
        self.catalog_mu.unlock(self.io);
    }

    fn enterCatalogRead(self: *Database, slot_opt: ?usize) bool {
        if (slot_opt) |sidx| {
            self.catalog_readers[sidx].active.store(1, .seq_cst);
            if (self.catalog_writer_waiting.load(.seq_cst) == 0) {
                return true;
            }
            self.catalog_readers[sidx].active.store(0, .release);
        }
        self.catalog_mu.lockSharedUncancelable(self.io);
        return false;
    }

    fn exitCatalogRead(self: *Database, slot_opt: ?usize, used_slot: bool) void {
        if (used_slot) {
            self.catalog_readers[slot_opt.?].active.store(0, .release);
        } else {
            self.catalog_mu.unlockShared(self.io);
        }
    }

    pub fn reloadCatalogFromLSM(self: *Database) !void {
        self.lockCatalogExclusive();
        defer self.unlockCatalogExclusive();
        self.catalog.deinit();
        self.catalog = try Catalog.init(self.allocator);
        try self.catalog.loadFromLSM(self.lsm, self.lsm.currentSequence());
    }

    pub fn newSession(self: *Database, dialect: Dialect) !*Session {
        const sid = self.activity.reserveBackendId();
        const act_rec = try self.activity.register(sid, "slopdb", "main");
        const rslot = self.lsm.claimReaderSlot();
        const sess = try self.allocator.create(Session);
        sess.* = .{
            .allocator = self.allocator,
            .db = self,
            .session_id = sid,
            .reader_slot = rslot,
            .activity_rec = act_rec,
            .dialect = dialect,
            .mysql_quoting = self.opts.mysql_quoting or dialect == .mysql,
            .current_schema = try self.allocator.dupe(u8, "main"),
            .database_name = try self.allocator.dupe(u8, "main"),
            .user_name = try self.allocator.dupe(u8, "slopdb"),
            .isolation = if (dialect == .mysql) .repeatable_read else .read_committed,
            .autocommit = true,
            .in_tx = false,
            .tx_aborted = false,
            .consistent_snapshot = null,
            .read_barrier = .default,
            .overlay = TxOverlay.init(self.allocator),
            .commit_muts_scratch = .empty,
            .locks = locking.OwnerLocks.init(self.allocator, sid),
            .savepoints = .empty,
            .user_vars = std.StringHashMap(Value).init(self.allocator),
            .last_insert_rowid = 0,
            .changes = 0,
            .found_rows = 0,
            .last_commit_position = null,
            .tx_catalog_dirty = false,
            .canceled = std.atomic.Value(bool).init(false),
            .plan_cache = prepared_plan.PlanCache.init(self.allocator),
        };
        return sess;
    }

    /// Convenience one-shot execution using a fresh session.
    pub fn exec(self: *Database, sql_text: []const u8, params: []const Value) !ExecResult {
        const sess = try self.newSession(.native);
        defer sess.close();
        return sess.exec(sql_text, params);
    }

    pub fn setCollation(self: *Database, mode_str: []const u8) !void {
        const sql_cmd = try std.fmt.allocPrint(self.allocator, "PRAGMA collation='{s}'", .{mode_str});
        defer self.allocator.free(sql_cmd);
        var r = try self.exec(sql_cmd, &.{});
        r.deinit();
    }

    pub fn backup(self: *Database, dest_path: []const u8) !void {
        try self.lsm.backup(dest_path);
    }

    /// Multi-phase online non-blocking CREATE INDEX:
    /// Phase 1 (brief exclusive catalog lock): register `.write_only` index + pin snapshot S1.
    /// Phase 2 (unlocked — concurrent readers/writers run freely!): backfill index entries from S1.
    /// Phase 3 (brief exclusive catalog lock): catch up rows modified since S1, flip `.ready`, persist catalog.
    pub fn createIndexOnline(self: *Database, stmt: ast.CreateIndexStmt) !void {
        const alloc = self.allocator;
        const idx_canon = try Catalog.canonicalName(alloc, stmt.schema, stmt.name, "main");
        defer alloc.free(idx_canon);
        const tbl_canon = try Catalog.canonicalName(alloc, stmt.table_schema, stmt.table_name, "main");
        defer alloc.free(tbl_canon);

        // Phase 1: Register `.write_only` index under brief exclusive lock and take snapshot S1
        var tbl_copy: catalog_mod.TableInfo = undefined;
        var idx_copy: catalog_mod.IndexInfo = undefined;
        var coll: collation_mod.Collation = .binary;
        var s1: u64 = 0;

        {
            self.lockCatalogExclusive();
            defer self.unlockCatalogExclusive();

            if (self.catalog.indexes.contains(idx_canon)) {
                if (stmt.if_not_exists) return;
                return error.IndexAlreadyExists;
            }
            const tbl = self.catalog.getTable(tbl_canon) orelse return error.TableNotFound;
            for (stmt.columns) |col| {
                if (tbl.findColumnIndex(col.name) == null) return error.ColumnNotFound;
            }

            var cols: std.ArrayList([]u8) = .empty;
            errdefer {
                for (cols.items) |c| alloc.free(c);
                cols.deinit(alloc);
            }
            var pfxs: std.ArrayList(usize) = .empty;
            errdefer pfxs.deinit(alloc);
            for (stmt.columns) |col| {
                try cols.append(alloc, try alloc.dupe(u8, col.name));
                try pfxs.append(alloc, col.prefix_len orelse 0);
            }
            var ft_cfg = if (stmt.fulltext and stmt.with_options.len > 0)
                try @import("../sql/fulltext.zig").Config.fromOptions(alloc, stmt.with_options)
            else
                @import("../sql/fulltext.zig").Config{};
            errdefer ft_cfg.deinit(alloc);

            const info = catalog_mod.IndexInfo{
                .id = if (tbl.temporary) self.catalog.allocTempId() else self.catalog.allocObjectId(),
                .name = try alloc.dupe(u8, idx_canon),
                .table_name = try alloc.dupe(u8, tbl_canon),
                .columns = cols,
                .prefix_lens = pfxs,
                .unique = stmt.unique,
                .fulltext = stmt.fulltext,
                .fulltext_cfg = ft_cfg,
                .temporary = tbl.temporary,
                .state = .write_only,
            };
            try self.catalog.indexes.put(try alloc.dupe(u8, idx_canon), info);
            self.catalog.version +%= 1;

            tbl_copy = try tbl.clone(alloc);
            idx_copy = try self.catalog.indexes.get(idx_canon).?.clone(alloc);
            coll = self.catalog.collation;
            s1 = try self.lsm.snapshot();
        }
        defer tbl_copy.deinit(alloc);
        defer idx_copy.deinit(alloc);
        defer self.lsm.releaseSnapshot(s1);

        // Cleanup helper on error (removes partial index keys and unregisters pending index)
        errdefer {
            const pfx = idx_copy.indexPrefix();
            const end_pfx = idx_copy.indexRangeEnd();
            _ = self.lsm.deleteRange(&pfx, &end_pfx, idx_copy.temporary) catch {};
            self.lockCatalogExclusive();
            if (self.catalog.indexes.fetchRemove(idx_canon)) |rem| {
                alloc.free(rem.key);
                var iv = rem.value;
                iv.deinit(alloc);
                self.catalog.version +%= 1;
            }
            self.unlockCatalogExclusive();
        }

        // Phase 2 (UNLOCKED): Snapshot backfill from S1
        var muts: std.ArrayList(lsm_mod.Mutation) = .empty;
        defer muts.deinit(alloc);
        var bufs: std.ArrayList([]u8) = .empty;
        defer {
            for (bufs.items) |b| alloc.free(b);
            bufs.deinit(alloc);
        }
        var seen_unique = std.StringHashMap(void).init(alloc);
        defer {
            var kit = seen_unique.keyIterator();
            while (kit.next()) |k| alloc.free(k.*);
            seen_unique.deinit();
        }

        {
            var it = try self.lsm.newStreamingIterator(alloc, s1, &tbl_copy.rowPrefix(), &tbl_copy.rowRangeEnd());
            defer it.deinit();
            while (it.isValid()) : (try it.advance()) {
                const row = try value_mod.decodeRow(alloc, it.value(), tbl_copy.columns.items.len);
                defer value_mod.freeRow(alloc, row);
                try encodeOnlineIndexEntry(alloc, &tbl_copy, &idx_copy, row, it.key(), coll, &muts, &bufs, &seen_unique);
            }
        }
        if (muts.items.len > 0) {
            _ = try self.lsm.writeBatch(muts.items);
        }

        // Phase 3 (brief exclusive catalog lock): Catch up rows modified since S1 & publish `.ready`!
        self.lockCatalogExclusive();
        defer self.unlockCatalogExclusive();

        const cur_seq = self.lsm.currentSequence();
        if (cur_seq > s1) {
            var catch_muts: std.ArrayList(lsm_mod.Mutation) = .empty;
            defer catch_muts.deinit(alloc);
            var catch_bufs: std.ArrayList([]u8) = .empty;
            defer {
                for (catch_bufs.items) |b| alloc.free(b);
                catch_bufs.deinit(alloc);
            }
            var it2 = try self.lsm.newStreamingIterator(alloc, cur_seq, &tbl_copy.rowPrefix(), &tbl_copy.rowRangeEnd());
            defer it2.deinit();
            while (it2.isValid()) : (try it2.advance()) {
                if (!try self.lsm.changedSince(it2.key(), s1)) continue;
                const row = try value_mod.decodeRow(alloc, it2.value(), tbl_copy.columns.items.len);
                defer value_mod.freeRow(alloc, row);
                try encodeOnlineIndexEntry(alloc, &tbl_copy, &idx_copy, row, it2.key(), coll, &catch_muts, &catch_bufs, &seen_unique);
            }
            if (catch_muts.items.len > 0) {
                _ = try self.lsm.writeBatch(catch_muts.items);
            }
        }

        if (self.catalog.indexes.getPtr(idx_canon)) |idx_ptr| {
            idx_ptr.state = .ready;
        }
        self.catalog.version +%= 1;

        var cat_muts: std.ArrayList(lsm_mod.Mutation) = .empty;
        defer cat_muts.deinit(alloc);
        var cat_bufs: std.ArrayList([]u8) = .empty;
        defer {
            for (cat_bufs.items) |b| alloc.free(b);
            cat_bufs.deinit(alloc);
        }
        try self.catalog.encodeCatalogMutations(alloc, &cat_muts, &cat_bufs, !self.opts.disable_autoincrement_persistence);
        if (cat_muts.items.len > 0) {
            _ = try self.lsm.writeBatch(cat_muts.items);
        }
    }

    fn encodeOnlineIndexEntry(
        alloc: std.mem.Allocator,
        tbl: *const catalog_mod.TableInfo,
        idx: *const catalog_mod.IndexInfo,
        row: []const Value,
        rk: []const u8,
        coll: collation_mod.Collation,
        muts: *std.ArrayList(lsm_mod.Mutation),
        bufs: *std.ArrayList([]u8),
        seen_unique: *std.StringHashMap(void),
    ) !void {
        if (idx.fulltext) {
            var field_strs: std.ArrayList([]u8) = .empty;
            defer {
                for (field_strs.items) |fs| alloc.free(fs);
                field_strs.deinit(alloc);
            }
            for (idx.columns.items) |cn| {
                const cidx = tbl.findColumnIndex(cn) orelse continue;
                if (row[cidx].isNull()) {
                    try field_strs.append(alloc, try alloc.dupe(u8, ""));
                } else {
                    try field_strs.append(alloc, try row[cidx].toStringAlloc(alloc));
                }
            }
            const slices = try alloc.alloc([]const u8, field_strs.items.len);
            defer alloc.free(slices);
            for (field_strs.items, 0..) |fs, i| slices[i] = fs;
            var toks = try @import("../sql/fulltext.zig").tokenizeFields(alloc, slices, &idx.fulltext_cfg);
            defer {
                for (toks.items) |t| alloc.free(t.term);
                toks.deinit(alloc);
            }
            const pfx = idx.indexPrefix();
            const dkey = try std.fmt.allocPrint(alloc, "{s}d:{s}", .{ pfx, rk });
            try bufs.append(alloc, dkey);
            const cnt_buf = try alloc.alloc(u8, 8);
            std.mem.writeInt(u64, cnt_buf[0..8], toks.items.len, .little);
            try bufs.append(alloc, cnt_buf);
            try muts.append(alloc, .{ .op_type = .value, .key = dkey, .value = cnt_buf, .no_wal = idx.temporary });
            for (toks.items) |t| {
                const pkey = try std.fmt.allocPrint(alloc, "{s}p:{s}:{s}", .{ pfx, t.term, rk });
                try bufs.append(alloc, pkey);
                try muts.append(alloc, .{ .op_type = .value, .key = pkey, .value = "\x01", .no_wal = idx.temporary });
            }
            return;
        }

        if (idx.unique) {
            var any_null = false;
            for (idx.columns.items) |cn| {
                const cidx = tbl.findColumnIndex(cn) orelse {
                    any_null = true;
                    break;
                };
                if (row[cidx].isNull()) {
                    any_null = true;
                    break;
                }
            }
            if (!any_null) {
                const upfx = try idx.encodeIndexKey(alloc, tbl, row, "", coll);
                if (seen_unique.contains(upfx)) {
                    alloc.free(upfx);
                    return error.UniqueConstraintViolation;
                }
                try seen_unique.put(upfx, {});
            }
        }

        const ikey = try idx.encodeIndexKey(alloc, tbl, row, rk, coll);
        try bufs.append(alloc, ikey);
        try muts.append(alloc, .{ .op_type = .value, .key = ikey, .value = "", .no_wal = idx.temporary });
    }

    pub fn checkIntegrity(self: *Database) !IntegrityReport {
        const phys = try self.lsm.checkIntegrity(self.allocator);
        const snap = try self.lsm.snapshot();
        defer self.lsm.releaseSnapshot(snap);

        self.catalog_mu.lockSharedUncancelable(self.io);
        defer self.catalog_mu.unlockShared(self.io);

        var overlay = TxOverlay.init(self.allocator);
        defer overlay.deinit();
        var sinfo = functions.SessionInfo{ .dialect = .native, .io = self.io, .collation = self.catalog.collation };
        var uvars = std.StringHashMap(Value).init(self.allocator);
        defer uvars.deinit();
        var ex = executor_mod.Executor.init(self.allocator, self.lsm, &self.catalog, &overlay, snap, &sinfo, &uvars);
        defer ex.deinit();
        const sql_rep = try ex.checkSqlIntegrity();

        return .{
            .tables_checked = sql_rep.tables_checked,
            .rows_checked = sql_rep.rows_checked,
            .index_entries_checked = sql_rep.index_entries_checked,
            .sstables_checked = phys.tables,
            .physical_entries_checked = phys.entries,
        };
    }

    pub fn stats(self: *Database) lsm_mod.LSMStats {
        return self.lsm.stats();
    }

    pub fn lockWaits(self: *Database, allocator: std.mem.Allocator) ![]locking.LockWaitInfo {
        return self.lock_mgr.lockWaits(allocator);
    }
};

pub const Session = struct {
    allocator: std.mem.Allocator,
    db: *Database,
    session_id: u64,
    reader_slot: ?usize,
    activity_rec: *activity_mod.ActivityRecord,
    dialect: Dialect,
    mysql_quoting: bool,
    current_schema: []u8,
    database_name: []u8,
    user_name: []u8,
    isolation: ast.IsolationLevel,
    autocommit: bool,
    in_tx: bool,
    tx_aborted: bool,
    consistent_snapshot: ?u64,
    read_barrier: ast.ReadBarrierMode,
    overlay: TxOverlay,
    commit_muts_scratch: std.ArrayList(lsm_mod.Mutation),
    locks: locking.OwnerLocks,
    savepoints: std.ArrayList(Savepoint),
    user_vars: std.StringHashMap(Value),
    last_insert_rowid: i64,
    changes: i64,
    found_rows: i64,
    last_commit_position: ?[]u8,
    tx_catalog_dirty: bool,
    canceled: std.atomic.Value(bool),
    plan_cache: prepared_plan.PlanCache,

    pub fn cancel(self: *Session) void {
        self.canceled.store(true, .release);
    }

    pub fn setDatabase(self: *Session, database: []const u8) !void {
        const d = try self.allocator.dupe(u8, database);
        self.allocator.free(self.database_name);
        self.database_name = d;
    }

    pub fn close(self: *Session) void {
        if (self.in_tx) self.rollback();
        if (self.reader_slot) |s| self.db.lsm.releaseReaderSlot(s);
        self.db.activity.unregister(self.session_id);
        self.overlay.deinit();
        self.commit_muts_scratch.deinit(self.allocator);
        self.locks.deinit();
        for (self.savepoints.items) |sp| self.allocator.free(sp.name);
        self.savepoints.deinit(self.allocator);
        var uvit = self.user_vars.iterator();
        while (uvit.next()) |kv| {
            self.allocator.free(kv.key_ptr.*);
            kv.value_ptr.deinit(self.allocator);
        }
        self.user_vars.deinit();
        self.allocator.free(self.current_schema);
        self.allocator.free(self.database_name);
        self.allocator.free(self.user_name);
        if (self.last_commit_position) |cp| self.allocator.free(cp);
        self.plan_cache.deinit();
        self.allocator.destroy(self);
    }

    pub fn setIdentity(self: *Session, user: []const u8, database: []const u8) !void {
        const u = try self.allocator.dupe(u8, user);
        const d = try self.allocator.dupe(u8, database);
        self.allocator.free(self.user_name);
        self.allocator.free(self.database_name);
        self.user_name = u;
        self.database_name = d;
    }

    pub fn setCurrentSchema(self: *Session, schema: []const u8) !void {
        const lower = try Catalog.lowerDup(self.allocator, schema);
        const target = if (std.mem.eql(u8, lower, "public")) blk: {
            self.allocator.free(lower);
            break :blk try self.allocator.dupe(u8, "main");
        } else lower;
        self.allocator.free(self.current_schema);
        self.current_schema = target;
    }

    pub fn begin(self: *Session, opts: ast.BeginStmt) !void {
        if (self.in_tx) return error.TransactionAlreadyActive;
        if (opts.isolation) |iso| self.isolation = iso;
        self.in_tx = true;
        self.tx_aborted = false;
        self.tx_catalog_dirty = false;
        if (opts.consistent_snapshot or (self.dialect == .postgres and self.isolation == .repeatable_read)) {
            self.consistent_snapshot = try self.db.lsm.snapshot();
        }
        self.activity_rec.setStateFast(.idle_in_transaction);
    }

    pub fn commit(self: *Session, durability: ast.CommitDurability) !void {
        if (!self.in_tx) return;
        if (self.tx_aborted) {
            self.rollback();
            return;
        }
        defer self.cleanupTxState();

        try self.overlay.buildMutationsInto(&self.commit_muts_scratch, self.allocator);
        var owned_bufs: std.ArrayList([]u8) = .empty;
        defer {
            for (owned_bufs.items) |b| self.allocator.free(b);
            owned_bufs.deinit(self.allocator);
        }

        if (self.tx_catalog_dirty) {
            self.db.catalog_mu.lockSharedUncancelable(self.db.io);
            defer self.db.catalog_mu.unlockShared(self.db.io);
            try self.db.catalog.encodeCatalogMutations(
                self.allocator,
                &self.commit_muts_scratch,
                &owned_bufs,
                !self.db.opts.disable_autoincrement_persistence,
            );
        }

        if (self.commit_muts_scratch.items.len > 0) {
            if (self.db.replication) |rep| {
                const pos = try rep.propose_wal(rep.ctx, self.commit_muts_scratch.items, durability == .durable);
                if (self.last_commit_position) |old| self.allocator.free(old);
                self.last_commit_position = pos;
            } else {
                _ = try self.db.lsm.writeBatch(self.commit_muts_scratch.items);
            }
        }
    }

    pub fn rollback(self: *Session) void {
        if (!self.in_tx) return;
        if (self.tx_catalog_dirty) {
            self.db.reloadCatalogFromLSM() catch {};
        }
        self.cleanupTxState();
    }

    fn cleanupTxState(self: *Session) void {
        self.overlay.clear();
        self.db.lock_mgr.releaseAll(&self.locks);
        for (self.savepoints.items) |sp| self.allocator.free(sp.name);
        self.savepoints.clearRetainingCapacity();
        if (self.consistent_snapshot) |cs| {
            self.db.lsm.releaseSnapshot(cs);
            self.consistent_snapshot = null;
        }
        self.in_tx = false;
        self.tx_aborted = false;
        self.tx_catalog_dirty = false;
        self.activity_rec.setStateFast(.idle);
    }

    pub fn savepoint(self: *Session, name: []const u8) !void {
        if (!self.in_tx) try self.begin(.{});
        try self.savepoints.append(self.allocator, .{
            .name = try self.allocator.dupe(u8, name),
            .overlay_mark = self.overlay.mark(),
            .lock_mark = self.locks.mark(),
            .catalog_dirty_before = self.tx_catalog_dirty,
        });
    }

    pub fn rollbackTo(self: *Session, name: []const u8) !void {
        var idx: ?usize = null;
        var i = self.savepoints.items.len;
        while (i > 0) {
            i -= 1;
            if (std.ascii.eqlIgnoreCase(self.savepoints.items[i].name, name)) {
                idx = i;
                break;
            }
        }
        const found = idx orelse return error.SavepointNotFound;
        const sp = self.savepoints.items[found];
        try self.overlay.rollbackTo(sp.overlay_mark);
        self.db.lock_mgr.restore(&self.locks, sp.lock_mark);
        if (self.tx_catalog_dirty and !sp.catalog_dirty_before) {
            try self.db.reloadCatalogFromLSM();
            self.tx_catalog_dirty = false;
        }
        // Remove nested savepoints after `found`
        for (self.savepoints.items[found + 1 ..]) |nested| self.allocator.free(nested.name);
        self.savepoints.items.len = found + 1;
        self.tx_aborted = false;
    }

    pub fn releaseSavepoint(self: *Session, name: []const u8) !void {
        var idx: ?usize = null;
        var i = self.savepoints.items.len;
        while (i > 0) {
            i -= 1;
            if (std.ascii.eqlIgnoreCase(self.savepoints.items[i].name, name)) {
                idx = i;
                break;
            }
        }
        const found = idx orelse return error.SavepointNotFound;
        for (self.savepoints.items[found..]) |sp| self.allocator.free(sp.name);
        self.savepoints.items.len = found;
    }

    pub fn exec(self: *Session, sql_text: []const u8, params: []const Value) !ExecResult {
        var parsed = try parser.parse(self.allocator, sql_text, .{
            .dialect = self.dialect,
            .mysql_quoting = self.mysql_quoting,
        });
        defer parsed.deinit();
        return self.execParsed(&parsed, params);
    }

    /// Compiles and caches a prepared statement bound to this session.
    /// Multiple threads may each open their own `Session` via `db.newSession()` and
    /// prepare/execute statements concurrently against the same `Database`.
    pub fn prepare(self: *Session, sql_text: []const u8) !*PreparedStmt {
        var parsed = try parser.parse(self.allocator, sql_text, .{
            .dialect = self.dialect,
            .mysql_quoting = self.mysql_quoting,
        });
        errdefer parsed.deinit();

        const ps = try self.allocator.create(PreparedStmt);
        ps.* = .{
            .allocator = self.allocator,
            .session = self,
            .parsed = parsed,
            .plan = .none,
            .schema_version = 0,
            .query_arena = value_mod.FlatRowArena.init(self.allocator),
        };
        return ps;
    }

    pub fn execParsed(self: *Session, parsed: *const ast.ParsedStatement, params: []const Value) !ExecResult {
        self.activity_rec.setQueryFast(self.db.io, .active, parsed.raw_sql);
        defer self.activity_rec.setStateFast(
            if (self.in_tx) (if (self.tx_aborted) .idle_in_transaction_aborted else .idle_in_transaction) else .idle,
        );

        // Online non-blocking multi-phase CREATE INDEX when outside an explicit transaction!
        if (!self.in_tx and parsed.stmt == .create_index and self.db.replication == null) {
            try self.db.createIndexOnline(parsed.stmt.create_index);
            return ExecResult.init(self.allocator);
        }

        // Handle transaction control statements directly
        switch (parsed.stmt) {
            .begin => |b| {
                try self.begin(b);
                return ExecResult.init(self.allocator);
            },
            .commit => |dur| {
                try self.commit(dur);
                var r = ExecResult.init(self.allocator);
                if (self.last_commit_position) |cp| r.commit_position = try self.allocator.dupe(u8, cp);
                return r;
            },
            .rollback => {
                self.rollback();
                return ExecResult.init(self.allocator);
            },
            .savepoint => |name| {
                try self.savepoint(name);
                return ExecResult.init(self.allocator);
            },
            .rollback_to => |name| {
                try self.rollbackTo(name);
                return ExecResult.init(self.allocator);
            },
            .release_savepoint => |name| {
                try self.releaseSavepoint(name);
                return ExecResult.init(self.allocator);
            },
            .set_isolation => |si| {
                self.isolation = si.level;
                return ExecResult.init(self.allocator);
            },
            .set_read_barrier => |rb| {
                self.read_barrier = rb;
                return ExecResult.init(self.allocator);
            },
            .wait_for_position => |wfp| {
                if (self.db.replication) |rep| {
                    var sinfo = self.makeSessionInfo();
                    const ectx = @import("../sql/expr.zig").EvalContext{
                        .allocator = self.allocator,
                        .params = params,
                        .session = &sinfo,
                    };
                    var pv = try @import("../sql/expr.zig").evalExpr(&ectx, wfp.position);
                    defer pv.deinit(self.allocator);
                    var tv = try @import("../sql/expr.zig").evalExpr(&ectx, wfp.timeout);
                    defer tv.deinit(self.allocator);
                    const pstr = try pv.toStringAlloc(self.allocator);
                    defer self.allocator.free(pstr);
                    try rep.wait_position(rep.ctx, pstr, try tv.toInt64());
                }
                return ExecResult.init(self.allocator);
            },
            .use_schema => |sc| {
                try self.setCurrentSchema(sc);
                return ExecResult.init(self.allocator);
            },
            .discard_all => {
                if (self.in_tx) return error.CannotDiscardInTransaction;
                return ExecResult.init(self.allocator);
            },
            else => {},
        }

        // PostgreSQL aborted transaction guard (25P02)
        if (self.in_tx and self.tx_aborted and self.dialect == .postgres) {
            return error.TransactionAborted;
        }

        // Replication read admission check
        if (self.db.replication) |rep| {
            try rep.check_read(rep.ctx, self.read_barrier);
        }

        const implicit_tx = !self.in_tx and self.autocommit;
        if (!self.in_tx and !self.autocommit) {
            try self.begin(.{});
        }

        const overlay_mark = self.overlay.mark();
        const lock_mark = self.locks.mark();

        // Lock-free fast snapshot selection based on isolation level (zero LSMTree.mu locks!)
        const is_plain_read = (parsed.stmt == .query and parsed.stmt.query.locking.mode == .none);
        var fast_snap_handle: ?lsm_mod.SnapshotHandle = null;
        const snap = if (self.in_tx and self.isolation == .repeatable_read and (is_plain_read or self.dialect == .postgres)) blk: {
            if (self.consistent_snapshot == null) {
                self.consistent_snapshot = try self.db.lsm.snapshot();
            }
            break :blk self.consistent_snapshot.?;
        } else blk: {
            const fh = try self.db.lsm.acquireFastSnapshot();
            fast_snap_handle = fh;
            break :blk fh.seq;
        };
        defer if (fast_snap_handle) |fh| self.db.lsm.releaseFastSnapshot(fh);

        var sinfo = self.makeSessionInfo();
        const need_activity = referencesActivityView(parsed.raw_sql);
        const act_rows: []@import("../sql/virtual_catalogs.zig").ActivityRow = if (need_activity) try self.db.activity.snapshot(self.allocator) else &.{};
        defer if (need_activity) activity_mod.ActivityRegistry.freeSnapshot(self.allocator, act_rows);

        var rep_pos: ?[]u8 = null;
        defer if (rep_pos) |rp| self.allocator.free(rp);
        if (self.db.replication) |rep| {
            rep_pos = rep.current_position(rep.ctx, self.allocator) catch null;
        }

        const is_ddl = isDdlStmt(parsed.stmt);
        var catalog_locked = true;
        var cat_used_slot = false;
        if (is_ddl) {
            self.db.lockCatalogExclusive();
        } else {
            cat_used_slot = self.db.enterCatalogRead(self.reader_slot);
        }
        defer if (catalog_locked) {
            if (is_ddl) self.db.unlockCatalogExclusive() else self.db.exitCatalogRead(self.reader_slot, cat_used_slot);
        };

        // Fast compiled prepared plan path (for repeated parameterized PK SELECT / INSERT / DELETE!)
        var fast_dml_res: ?ExecResult = null;
        if (!is_ddl and params.len > 0) {
            const cplan = self.plan_cache.getOrCompile(parsed, &self.db.catalog, self.current_schema) catch null;
            if (cplan) |cp| {
                switch (cp.*) {
                    .point_select => |*ps| {
                        return prepared_plan.execPointSelectPlan(
                            self.allocator,
                            ps,
                            &self.overlay,
                            self.db.lsm,
                            snap,
                            params,
                            self.dialect,
                            self.reader_slot,
                        );
                    },
                    .point_in_select => |*pis| {
                        return prepared_plan.execPointInSelectPlan(
                            self.allocator,
                            pis,
                            &self.overlay,
                            self.db.lsm,
                            snap,
                            params,
                            self.dialect,
                            self.reader_slot,
                        );
                    },
                    .range_limit_select => |*rls| {
                        if (self.overlay.writes.items.len == 0) {
                            return prepared_plan.execRangeLimitSelectPlan(
                                self.allocator,
                                rls,
                                self.db.lsm,
                                snap,
                                params,
                                self.dialect,
                                self.reader_slot,
                            );
                        }
                    },
                    .covering_index_range_limit => |*cirl| {
                        if (self.overlay.writes.items.len == 0) {
                            return prepared_plan.execCoveringIndexRangeLimitPlan(
                                self.allocator,
                                cirl,
                                self.db.lsm,
                                snap,
                                params,
                                self.dialect,
                                self.reader_slot,
                            );
                        }
                    },
                    .covering_index_in => |*cii| {
                        if (self.overlay.writes.items.len == 0) {
                            return prepared_plan.execCoveringIndexInPlan(
                                self.allocator,
                                cii,
                                self.db.lsm,
                                snap,
                                params,
                                self.dialect,
                                self.reader_slot,
                            );
                        }
                    },
                    .insert_plan => |*ip| {
                        if (implicit_tx and !self.db.opts.replica and self.db.replication == null and !ip.temporary and self.overlay.writes.items.len == 0) {
                            const r = try prepared_plan.execInsertPlanDirect(
                                self.allocator,
                                ip,
                                self.db.lsm,
                                snap,
                                params,
                                self.dialect,
                                self.reader_slot,
                            );
                            self.changes = r.affected_rows;
                            return r;
                        }
                        fast_dml_res = prepared_plan.execInsertPlan(
                            self.allocator,
                            ip,
                            &self.overlay,
                            self.db.lsm,
                            snap,
                            params,
                            self.dialect,
                            self.reader_slot,
                        ) catch |err| {
                            self.overlay.rollbackTo(overlay_mark) catch {};
                            if (self.in_tx and self.dialect == .postgres) self.tx_aborted = true;
                            return err;
                        };
                    },
                    .update_pk => |*up| {
                        if (implicit_tx and !self.db.opts.replica and self.db.replication == null and !up.temporary and self.overlay.writes.items.len == 0 and self.db.lock_mgr.active_locks.load(.acquire) == 0) {
                            const r = try prepared_plan.execUpdatePkDirect(
                                self.allocator,
                                up,
                                self.db.lsm,
                                snap,
                                params,
                                self.dialect,
                                self.reader_slot,
                                &self.db.update_stripes,
                                self.db.io,
                            );
                            self.changes = r.affected_rows;
                            return r;
                        }
                        if (!self.db.opts.replica) {
                            fast_dml_res = prepared_plan.execUpdatePkOverlay(
                                self.allocator,
                                up,
                                &self.overlay,
                                self.db.lsm,
                                snap,
                                params,
                                self.dialect,
                                self.reader_slot,
                                &self.db.lock_mgr,
                                &self.locks,
                            ) catch |err| {
                                self.overlay.rollbackTo(overlay_mark) catch {};
                                self.db.lock_mgr.restore(&self.locks, lock_mark);
                                if (err == error.Deadlock) {
                                    self.rollback();
                                } else if (self.in_tx and self.dialect == .postgres) {
                                    self.tx_aborted = true;
                                }
                                return err;
                            };
                        }
                    },
                    .delete_pk => |*dp| {
                        if (implicit_tx and !self.db.opts.replica and self.db.replication == null and !dp.temporary and self.overlay.writes.items.len == 0 and self.db.lock_mgr.active_locks.load(.acquire) == 0) {
                            const r = try prepared_plan.execDeletePkDirect(
                                self.allocator,
                                dp,
                                self.db.lsm,
                                snap,
                                params,
                                self.dialect,
                                self.reader_slot,
                            );
                            self.changes = r.affected_rows;
                            return r;
                        }
                        fast_dml_res = prepared_plan.execDeletePkPlan(
                            self.allocator,
                            dp,
                            &self.overlay,
                            self.db.lsm,
                            snap,
                            params,
                            self.dialect,
                            self.reader_slot,
                            if (self.in_tx) &self.db.lock_mgr else null,
                            if (self.in_tx) &self.locks else null,
                        ) catch |err| {
                            self.overlay.rollbackTo(overlay_mark) catch {};
                            self.db.lock_mgr.restore(&self.locks, lock_mark);
                            if (err == error.Deadlock) {
                                self.rollback();
                            } else if (self.in_tx and self.dialect == .postgres) {
                                self.tx_aborted = true;
                            }
                            return err;
                        };
                    },
                    .none => {},
                }
            }
        }

        var res = if (fast_dml_res) |fr| blk: {
            self.changes = fr.affected_rows;
            break :blk fr;
        } else blk: {
            var ex = executor_mod.Executor.init(
                self.allocator,
                self.db.lsm,
                &self.db.catalog,
                &self.overlay,
                snap,
                &sinfo,
                &self.user_vars,
            );
            defer ex.deinit();
            ex.params = params;
            ex.activity = act_rows;
            ex.replication_position = rep_pos orelse "";
            ex.last_commit_position = self.last_commit_position orelse "";
            ex.lock_ctx = self;
            ex.lock_hook = sessionLockHook;
            ex.max_cte_iterations = self.db.opts.max_cte_iterations;
            ex.max_cte_rows = self.db.opts.max_cte_rows;
            ex.query_memory_bytes = self.db.opts.query_memory_bytes;
            ex.query_temp_dir = self.db.opts.query_temp_dir;

            const er = ex.executeStatement(parsed.stmt) catch |err| {
                // Statement-level atomic rollback
                self.overlay.rollbackTo(overlay_mark) catch {};
                self.db.lock_mgr.restore(&self.locks, lock_mark);
                if (ex.catalog_dirty) {
                    if (is_ddl or parsed.stmt == .pragma) {
                        self.db.catalog.deinit();
                        self.db.catalog = Catalog.init(self.allocator) catch unreachable;
                        self.db.catalog.loadFromLSM(self.db.lsm, self.db.lsm.currentSequence()) catch {};
                    }
                }
                if (err == error.Deadlock) {
                    self.rollback();
                } else if (self.in_tx and self.dialect == .postgres) {
                    self.tx_aborted = true;
                }
                return err;
            };
            self.last_insert_rowid = sinfo.last_insert_rowid;
            self.changes = sinfo.changes;
            self.found_rows = sinfo.found_rows;
            if (ex.catalog_dirty) {
                self.tx_catalog_dirty = true;
                self.db.catalog.version +%= 1;
            }
            break :blk er;
        };
        errdefer res.deinit();

        // Commit immediately if autocommit statement
        if (implicit_tx) {
            var muts: std.ArrayList(lsm_mod.Mutation) = .empty;
            defer muts.deinit(self.allocator);
            var owned_bufs: std.ArrayList([]u8) = .empty;
            defer {
                for (owned_bufs.items) |b| self.allocator.free(b);
                owned_bufs.deinit(self.allocator);
            }
            const om = try self.overlay.buildMutations(self.allocator);
            defer self.allocator.free(om);
            try muts.appendSlice(self.allocator, om);
            if (self.tx_catalog_dirty) {
                try self.db.catalog.encodeCatalogMutations(
                    self.allocator,
                    &muts,
                    &owned_bufs,
                    !self.db.opts.disable_autoincrement_persistence,
                );
            }
            if (muts.items.len > 0) {
                // Release catalog_mu before proposing through Raft so state-machine
                // apply can reload catalog on this thread without self-deadlocking.
                if (catalog_locked) {
                    catalog_locked = false;
                    if (is_ddl) self.db.unlockCatalogExclusive() else self.db.exitCatalogRead(self.reader_slot, cat_used_slot);
                }
                if (self.db.replication) |rep| {
                    const pos = try rep.propose_wal(rep.ctx, muts.items, true);
                    if (self.last_commit_position) |old| self.allocator.free(old);
                    self.last_commit_position = pos;
                    res.commit_position = try self.allocator.dupe(u8, pos);
                } else {
                    _ = try self.db.lsm.writeBatch(muts.items);
                }
            }
            self.overlay.clear();
            self.db.lock_mgr.releaseAll(&self.locks);
            self.tx_catalog_dirty = false;
        }
        return res;
    }

    fn makeSessionInfo(self: *const Session) functions.SessionInfo {
        return .{
            .dialect = self.dialect,
            .database = self.database_name,
            .current_schema = self.current_schema,
            .user = self.user_name,
            .connection_id = self.session_id,
            .last_insert_rowid = self.last_insert_rowid,
            .changes = self.changes,
            .found_rows = self.found_rows,
            .collation = self.db.catalog.collation,
            .now_ns = @intCast(Io.Clock.real.now(self.db.io).nanoseconds),
            .io = self.db.io,
        };
    }

    fn sessionLockHook(ctx_ptr: *anyopaque, kind: executor_mod.LockRequestKind, key: []const u8, wait_policy: ast.LockWaitPolicy) anyerror!bool {
        const self: *Session = @ptrCast(@alignCast(ctx_ptr));
        // Lock-free fast path for implicit-tx catalog_shared reads when no exclusive DDL lock exists
        // (catalog_mu.lockShared is already held for the entire statement!).
        if (kind == .catalog_shared and !self.in_tx and self.db.lock_mgr.catalog_exclusive_count.load(.acquire) == 0) {
            return true;
        }
        const mode: locking.LockMode = switch (kind) {
            .catalog_shared, .row_shared => .shared,
            .catalog_exclusive, .row_exclusive => .exclusive,
        };
        return self.db.lock_mgr.acquire(&self.locks, key, mode, wait_policy);
    }

    /// Opens an incremental RowCursor that streams eligible single-table SELECT scans directly
    /// from an LSM StreamingIterator with O(1) memory, falling back to ExecResult for other queries.
    pub fn openCursor(self: *Session, sql_text: []const u8, params: []const Value) !RowCursor {
        // Only try streaming fast-path when no uncommitted overlay writes exist & no params
        if (self.overlay.writes.items.len == 0 and params.len == 0 and !self.tx_aborted) {
            if (try self.tryOpenStreamingCursor(sql_text)) |cur| {
                return cur;
            }
        }
        const res = try self.exec(sql_text, params);
        return .{ .buffered = .{ .res = res, .pos = 0 } };
    }

    fn tryOpenStreamingCursor(self: *Session, sql_text: []const u8) !?RowCursor {
        var parsed = parser.parse(self.allocator, sql_text, .{
            .dialect = self.dialect,
            .mysql_quoting = self.mysql_quoting,
        }) catch return null;
        errdefer parsed.deinit();

        if (parsed.stmt != .query) {
            parsed.deinit();
            return null;
        }
        const q = parsed.stmt.query;
        if (q.ctes.len > 0 or q.body != .select or q.order_by.len > 0 or q.locking.mode != .none) {
            parsed.deinit();
            return null;
        }
        const sel = q.body.select;
        if (sel.distinct or sel.calc_found_rows or sel.group_by.len > 0 or sel.having != null or sel.windows.len > 0 or sel.order_by.len > 0 or sel.locking.mode != .none) {
            parsed.deinit();
            return null;
        }
        // Only stream full-table scans (WHERE == null); let indexed/filtered queries use the optimizer in Executor!
        if (sel.where != null) {
            parsed.deinit();
            return null;
        }
        const fr = sel.from orelse {
            parsed.deinit();
            return null;
        };
        if (fr.* != .table) {
            parsed.deinit();
            return null;
        }
        const tref = fr.table;
        for (sel.columns) |it| {
            switch (it) {
                .star, .qualified_star => {},
                .expr => |ex| if (!exprIsStreamable(ex.expr)) {
                    parsed.deinit();
                    return null;
                },
            }
        }

        // Snapshot catalog table metadata under shared lock
        self.db.catalog_mu.lockSharedUncancelable(self.db.io);
        const canon = Catalog.canonicalName(self.allocator, tref.schema, tref.name, self.current_schema) catch {
            self.db.catalog_mu.unlockShared(self.db.io);
            parsed.deinit();
            return null;
        };
        defer self.allocator.free(canon);
        const tbl_ptr = self.db.catalog.getTable(canon) orelse {
            self.db.catalog_mu.unlockShared(self.db.io);
            parsed.deinit();
            return null;
        };
        if (tbl_ptr.temporary) {
            self.db.catalog_mu.unlockShared(self.db.io);
            parsed.deinit();
            return null;
        }
        var tbl_copy = tbl_ptr.clone(self.allocator) catch {
            self.db.catalog_mu.unlockShared(self.db.io);
            parsed.deinit();
            return null;
        };
        const db_coll = self.db.catalog.collation;
        self.db.catalog_mu.unlockShared(self.db.io);
        errdefer tbl_copy.deinit(self.allocator);

        // Evaluate LIMIT / OFFSET if present
        var sinfo = functions.SessionInfo{
            .dialect = self.dialect,
            .io = self.db.io,
            .current_schema = self.current_schema,
            .database = self.database_name,
            .user = self.user_name,
            .last_insert_rowid = self.last_insert_rowid,
            .changes = self.changes,
            .found_rows = self.found_rows,
            .collation = db_coll,
        };
        const ectx = expr_mod.EvalContext{
            .allocator = self.allocator,
            .session = &sinfo,
            .user_vars = &self.user_vars,
        };
        var limit_opt: ?usize = null;
        if (q.limit orelse sel.limit) |le| {
            var lv = expr_mod.evalExpr(&ectx, le) catch {
                tbl_copy.deinit(self.allocator);
                parsed.deinit();
                return null;
            };
            defer lv.deinit(self.allocator);
            const li = lv.toInt64() catch {
                tbl_copy.deinit(self.allocator);
                parsed.deinit();
                return null;
            };
            limit_opt = @intCast(@max(li, 0));
        }
        var offset_rem: usize = 0;
        if (q.offset orelse sel.offset) |oe| {
            var ov = expr_mod.evalExpr(&ectx, oe) catch {
                tbl_copy.deinit(self.allocator);
                parsed.deinit();
                return null;
            };
            defer ov.deinit(self.allocator);
            const oi = ov.toInt64() catch {
                tbl_copy.deinit(self.allocator);
                parsed.deinit();
                return null;
            };
            offset_rem = @intCast(@max(oi, 0));
        }

        // Build output ResultColumn headers
        var cols: std.ArrayList(result_mod.ResultColumn) = .empty;
        errdefer {
            for (cols.items) |*c| c.deinit(self.allocator);
            cols.deinit(self.allocator);
        }
        for (sel.columns) |it| {
            switch (it) {
                .star, .qualified_star => {
                    for (tbl_copy.columns.items) |c| {
                        try cols.append(self.allocator, .{
                            .name = try self.allocator.dupe(u8, c.name),
                            .table_name = try self.allocator.dupe(u8, tbl_copy.name),
                            .type_spec = c.type_spec,
                        });
                    }
                },
                .expr => |ex| {
                    const col_name: []const u8 = if (ex.alias) |a| a else switch (ex.expr.*) {
                        .column_ref => |col| col.column,
                        else => if (ex.raw_text.len > 0) ex.raw_text else "?column?",
                    };
                    var ts = value_mod.TypeSpec{};
                    var tname: []u8 = &.{};
                    if (ex.expr.* == .column_ref) {
                        if (tbl_copy.findColumnIndex(ex.expr.column_ref.column)) |ci| {
                            ts = tbl_copy.columns.items[ci].type_spec;
                            tname = try self.allocator.dupe(u8, tbl_copy.name);
                        }
                    }
                    try cols.append(self.allocator, .{
                        .name = try self.allocator.dupe(u8, col_name),
                        .table_name = tname,
                        .type_spec = ts,
                    });
                },
            }
        }

        const owns_snap = self.consistent_snapshot == null;
        const snap = self.consistent_snapshot orelse try self.db.lsm.snapshot();
        errdefer if (owns_snap) self.db.lsm.releaseSnapshot(snap);

        const pfx = tbl_copy.rowPrefix();
        const end = tbl_copy.rowRangeEnd();
        const sit = try self.db.lsm.newStreamingIterator(self.allocator, snap, &pfx, &end);

        return .{
            .streaming = .{
                .allocator = self.allocator,
                .session = self,
                .parsed = parsed,
                .table = tbl_copy,
                .alias = tref.alias orelse tref.name,
                .db_collation = db_coll,
                .columns = cols,
                .iter = sit,
                .snap = snap,
                .owns_snap = owns_snap,
                .limit_remaining = limit_opt,
                .offset_remaining = offset_rem,
                .rows_emitted = 0,
            },
        };
    }

    /// Atomic bulk insert of rows into `table_name` in one transaction.
    pub fn bulkInsert(self: *Session, table_name: []const u8, columns: []const []const u8, rows: []const []const Value) !i64 {
        const was_in_tx = self.in_tx;
        if (!was_in_tx) try self.begin(.{});
        errdefer if (!was_in_tx) self.rollback();

        // Build parameterized INSERT statement
        var sql_buf: std.ArrayList(u8) = .empty;
        defer sql_buf.deinit(self.allocator);
        try sql_buf.appendSlice(self.allocator, "INSERT INTO ");
        try sql_buf.appendSlice(self.allocator, table_name);
        if (columns.len > 0) {
            try sql_buf.appendSlice(self.allocator, " (");
            for (columns, 0..) |c, i| {
                if (i > 0) try sql_buf.appendSlice(self.allocator, ", ");
                try sql_buf.appendSlice(self.allocator, c);
            }
            try sql_buf.append(self.allocator, ')');
        }
        try sql_buf.appendSlice(self.allocator, " VALUES (");
        const ncols = if (columns.len > 0) columns.len else if (rows.len > 0) rows[0].len else 0;
        for (0..ncols) |i| {
            if (i > 0) try sql_buf.appendSlice(self.allocator, ", ");
            try sql_buf.append(self.allocator, '?');
        }
        try sql_buf.append(self.allocator, ')');

        var parsed = try parser.parse(self.allocator, sql_buf.items, .{
            .dialect = self.dialect,
            .mysql_quoting = self.mysql_quoting,
        });
        defer parsed.deinit();

        var total: i64 = 0;
        for (rows) |row| {
            var r = try self.execParsed(&parsed, row);
            total += r.affected_rows;
            r.deinit();
        }
        if (!was_in_tx) try self.commit(.default);
        return total;
    }
};

/// Thread-local prepared statement bound to a `Session`.
/// Avoids SQL re-parsing and plan-cache lookups on repeated executions, and supports
/// zero-header-allocation `queryRowInto` for high-throughput embedded point reads.
pub const PreparedStmt = struct {
    allocator: std.mem.Allocator,
    session: *Session,
    parsed: ast.ParsedStatement,
    plan: prepared_plan.CompiledPlan,
    schema_version: u64,
    query_arena: value_mod.FlatRowArena,

    pub fn close(self: *PreparedStmt) void {
        self.query_arena.deinit();
        self.plan.deinit(self.allocator);
        self.parsed.deinit();
        self.allocator.destroy(self);
    }

    fn ensurePlanLocked(self: *PreparedStmt) void {
        const cat = &self.session.db.catalog;
        if (self.schema_version == cat.version) return;
        self.plan.deinit(self.allocator);
        self.plan = prepared_plan.compilePlan(self.allocator, &self.parsed, cat, self.session.current_schema) catch .none;
        self.schema_version = cat.version;
    }

    pub fn exec(self: *PreparedStmt, params: []const Value) !ExecResult {
        const sess = self.session;
        if (!sess.tx_aborted and sess.db.replication == null) {
            if (self.parsed.stmt == .query and self.parsed.stmt.query.locking.mode == .none) {
                var fast_snap: ?lsm_mod.SnapshotHandle = null;
                const snap = if (sess.in_tx and sess.isolation == .repeatable_read) blk: {
                    if (sess.consistent_snapshot == null) {
                        sess.consistent_snapshot = try sess.db.lsm.snapshot();
                    }
                    break :blk sess.consistent_snapshot.?;
                } else blk: {
                    const fh = try sess.db.lsm.acquireSlotSnapshot(sess.reader_slot);
                    fast_snap = fh;
                    break :blk fh.seq;
                };
                defer if (fast_snap) |fh| sess.db.lsm.releaseFastSnapshot(fh);

                const used_slot = sess.db.enterCatalogRead(sess.reader_slot);
                self.ensurePlanLocked();
                if (self.plan == .point_select and params.len > 0) {
                    defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                    return prepared_plan.execPointSelectPlan(
                        self.allocator,
                        &self.plan.point_select,
                        &sess.overlay,
                        sess.db.lsm,
                        snap,
                        params,
                        sess.dialect,
                        sess.reader_slot,
                    );
                } else if (self.plan == .point_in_select and params.len > 0) {
                    defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                    return prepared_plan.execPointInSelectPlan(
                        self.allocator,
                        &self.plan.point_in_select,
                        &sess.overlay,
                        sess.db.lsm,
                        snap,
                        params,
                        sess.dialect,
                        sess.reader_slot,
                    );
                } else if (self.plan == .range_limit_select and sess.overlay.writes.items.len == 0) {
                    defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                    return prepared_plan.execRangeLimitSelectPlan(
                        self.allocator,
                        &self.plan.range_limit_select,
                        sess.db.lsm,
                        snap,
                        params,
                        sess.dialect,
                        sess.reader_slot,
                    );
                } else if (self.plan == .covering_index_range_limit and sess.overlay.writes.items.len == 0) {
                    defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                    return prepared_plan.execCoveringIndexRangeLimitPlan(
                        self.allocator,
                        &self.plan.covering_index_range_limit,
                        sess.db.lsm,
                        snap,
                        params,
                        sess.dialect,
                        sess.reader_slot,
                    );
                } else if (self.plan == .covering_index_in and sess.overlay.writes.items.len == 0) {
                    defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                    return prepared_plan.execCoveringIndexInPlan(
                        self.allocator,
                        &self.plan.covering_index_in,
                        sess.db.lsm,
                        snap,
                        params,
                        sess.dialect,
                        sess.reader_slot,
                    );
                }
                sess.db.exitCatalogRead(sess.reader_slot, used_slot);
            } else if (params.len > 0 and !sess.db.opts.replica and (self.parsed.stmt == .insert or self.parsed.stmt == .update or self.parsed.stmt == .delete)) {
                const implicit_tx = !sess.in_tx and sess.autocommit;
                if (implicit_tx or sess.in_tx) {
                    var fast_snap: ?lsm_mod.SnapshotHandle = null;
                    const snap = if (sess.in_tx and sess.isolation == .repeatable_read and sess.dialect == .postgres) blk: {
                        if (sess.consistent_snapshot == null) {
                            sess.consistent_snapshot = try sess.db.lsm.snapshot();
                        }
                        break :blk sess.consistent_snapshot.?;
                    } else blk: {
                        const fh = try sess.db.lsm.acquireSlotSnapshot(sess.reader_slot);
                        fast_snap = fh;
                        break :blk fh.seq;
                    };
                    defer if (fast_snap) |fh| sess.db.lsm.releaseFastSnapshot(fh);

                    const used_slot = sess.db.enterCatalogRead(sess.reader_slot);
                    self.ensurePlanLocked();
                    switch (self.plan) {
                        .insert_plan => |*ip| {
                            if (implicit_tx and !ip.temporary and sess.overlay.writes.items.len == 0) {
                                defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                                const r = try prepared_plan.execInsertPlanDirect(
                                    self.allocator,
                                    ip,
                                    sess.db.lsm,
                                    snap,
                                    params,
                                    sess.dialect,
                                    sess.reader_slot,
                                );
                                sess.changes = r.affected_rows;
                                return r;
                            }
                            if (sess.in_tx) {
                                defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                                const overlay_mark = sess.overlay.mark();
                                const r = prepared_plan.execInsertPlan(
                                    self.allocator,
                                    ip,
                                    &sess.overlay,
                                    sess.db.lsm,
                                    snap,
                                    params,
                                    sess.dialect,
                                    sess.reader_slot,
                                ) catch |err| {
                                    sess.overlay.rollbackTo(overlay_mark) catch {};
                                    if (sess.dialect == .postgres) sess.tx_aborted = true;
                                    return err;
                                };
                                sess.changes = r.affected_rows;
                                return r;
                            }
                        },
                        .update_pk => |*up| {
                            if (implicit_tx and !up.temporary and sess.overlay.writes.items.len == 0 and sess.db.lock_mgr.active_locks.load(.acquire) == 0) {
                                defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                                const r = try prepared_plan.execUpdatePkDirect(
                                    self.allocator,
                                    up,
                                    sess.db.lsm,
                                    snap,
                                    params,
                                    sess.dialect,
                                    sess.reader_slot,
                                    &sess.db.update_stripes,
                                    sess.db.io,
                                );
                                sess.changes = r.affected_rows;
                                return r;
                            }
                            if (sess.in_tx) {
                                defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                                const overlay_mark = sess.overlay.mark();
                                const lock_mark = sess.locks.mark();
                                const r = prepared_plan.execUpdatePkOverlay(
                                    self.allocator,
                                    up,
                                    &sess.overlay,
                                    sess.db.lsm,
                                    snap,
                                    params,
                                    sess.dialect,
                                    sess.reader_slot,
                                    &sess.db.lock_mgr,
                                    &sess.locks,
                                ) catch |err| {
                                    sess.overlay.rollbackTo(overlay_mark) catch {};
                                    sess.db.lock_mgr.restore(&sess.locks, lock_mark);
                                    if (err == error.Deadlock) {
                                        sess.rollback();
                                    } else if (sess.dialect == .postgres) {
                                        sess.tx_aborted = true;
                                    }
                                    return err;
                                };
                                sess.changes = r.affected_rows;
                                return r;
                            }
                        },
                        .delete_pk => |*dp| {
                            if (implicit_tx and !dp.temporary and sess.overlay.writes.items.len == 0 and sess.db.lock_mgr.active_locks.load(.acquire) == 0) {
                                defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                                const r = try prepared_plan.execDeletePkDirect(
                                    self.allocator,
                                    dp,
                                    sess.db.lsm,
                                    snap,
                                    params,
                                    sess.dialect,
                                    sess.reader_slot,
                                );
                                sess.changes = r.affected_rows;
                                return r;
                            }
                            if (sess.in_tx) {
                                defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                                const overlay_mark = sess.overlay.mark();
                                const lock_mark = sess.locks.mark();
                                const r = prepared_plan.execDeletePkPlan(
                                    self.allocator,
                                    dp,
                                    &sess.overlay,
                                    sess.db.lsm,
                                    snap,
                                    params,
                                    sess.dialect,
                                    sess.reader_slot,
                                    &sess.db.lock_mgr,
                                    &sess.locks,
                                ) catch |err| {
                                    sess.overlay.rollbackTo(overlay_mark) catch {};
                                    sess.db.lock_mgr.restore(&sess.locks, lock_mark);
                                    if (err == error.Deadlock) {
                                        sess.rollback();
                                    } else if (sess.dialect == .postgres) {
                                        sess.tx_aborted = true;
                                    }
                                    return err;
                                };
                                sess.changes = r.affected_rows;
                                return r;
                            }
                        },
                        else => {},
                    }
                    sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                }
            }
        }
        return sess.execParsed(&self.parsed, params);
    }

    /// Executes a point lookup directly into caller-owned `out_row`, avoiding `ExecResult`
    /// and column-header allocations. Returns `true` if a row was found.
    pub fn queryRowInto(self: *PreparedStmt, params: []const Value, out_row: []Value) !bool {
        const sess = self.session;
        if (!sess.tx_aborted and sess.db.replication == null and params.len > 0 and self.parsed.stmt == .query and self.parsed.stmt.query.locking.mode == .none) {
            var fast_snap: ?lsm_mod.SnapshotHandle = null;
            const snap = if (sess.in_tx and sess.isolation == .repeatable_read) blk: {
                if (sess.consistent_snapshot == null) {
                    sess.consistent_snapshot = try sess.db.lsm.snapshot();
                }
                break :blk sess.consistent_snapshot.?;
            } else blk: {
                const fh = try sess.db.lsm.acquireSlotSnapshot(sess.reader_slot);
                fast_snap = fh;
                break :blk fh.seq;
            };
            defer if (fast_snap) |fh| sess.db.lsm.releaseFastSnapshot(fh);

            const used_slot = sess.db.enterCatalogRead(sess.reader_slot);
            self.ensurePlanLocked();
            if (self.plan == .point_select) {
                defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                return prepared_plan.execPointSelectInto(
                    self.allocator,
                    &self.plan.point_select,
                    &sess.overlay,
                    sess.db.lsm,
                    snap,
                    params,
                    sess.dialect,
                    sess.reader_slot,
                    out_row,
                );
            }
            sess.db.exitCatalogRead(sess.reader_slot, used_slot);
        }

        // General fallback for non-point queries
        var res = try sess.execParsed(&self.parsed, params);
        defer res.deinit();
        if (res.rows.items.len == 0) return false;
        const row = res.rows.items[0];
        if (out_row.len < row.len) return error.BufferTooSmall;
        for (row, 0..) |*v, i| {
            out_row[i].deinit(self.allocator);
            out_row[i] = v.*;
            v.* = .null_val;
        }
        return true;
    }

    /// Same as `queryRowInto`, but variable-length `TEXT`/`BLOB` slices in `out_row` are bump-allocated
    /// from the statement's internal reusable arena (valid until the next `queryRowBorrowed` /
    /// `queryRowsBorrowed` / `close` call on this statement -> 0 malloc/free per query!).
    pub fn queryRowBorrowed(self: *PreparedStmt, params: []const Value, out_row: []Value) !bool {
        self.query_arena.reset();
        const sess = self.session;
        if (!sess.tx_aborted and sess.db.replication == null and params.len > 0 and self.parsed.stmt == .query and self.parsed.stmt.query.locking.mode == .none) {
            var fast_snap: ?lsm_mod.SnapshotHandle = null;
            const snap = if (sess.in_tx and sess.isolation == .repeatable_read) blk: {
                if (sess.consistent_snapshot == null) {
                    sess.consistent_snapshot = try sess.db.lsm.snapshot();
                }
                break :blk sess.consistent_snapshot.?;
            } else blk: {
                const fh = try sess.db.lsm.acquireSlotSnapshot(sess.reader_slot);
                fast_snap = fh;
                break :blk fh.seq;
            };
            defer if (fast_snap) |fh| sess.db.lsm.releaseFastSnapshot(fh);

            const used_slot = sess.db.enterCatalogRead(sess.reader_slot);
            self.ensurePlanLocked();
            if (self.plan == .point_select) {
                defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                return prepared_plan.execPointSelectIntoArena(
                    self.allocator,
                    &self.query_arena,
                    &self.plan.point_select,
                    &sess.overlay,
                    sess.db.lsm,
                    snap,
                    params,
                    sess.dialect,
                    sess.reader_slot,
                    out_row,
                );
            }
            sess.db.exitCatalogRead(sess.reader_slot, used_slot);
        }

        var res = try sess.execParsed(&self.parsed, params);
        defer res.deinit();
        if (res.rows.items.len == 0) return false;
        const row = res.rows.items[0];
        if (out_row.len < row.len) return error.BufferTooSmall;
        for (row, 0..) |v, i| {
            out_row[i] = switch (v) {
                .text => |s| .{ .text = try self.query_arena.dupeBytes(s) },
                .blob => |s| .{ .blob = try self.query_arena.dupeBytes(s) },
                .decimal => |s| .{ .decimal = try self.query_arena.dupeBytes(s) },
                .json => |s| .{ .json = try self.query_arena.dupeBytes(s) },
                else => v,
            };
        }
        return true;
    }

    /// Same as `queryRowsInto`, but variable-length `TEXT`/`BLOB` slices in `out_rows` are bump-allocated
    /// from the statement's internal reusable arena (valid until the next `queryRowBorrowed` /
    /// `queryRowsBorrowed` / `close` call on this statement -> 0 malloc/free per query!).
    pub fn queryRowsBorrowed(self: *PreparedStmt, params: []const Value, out_rows: [][]Value) !usize {
        self.query_arena.reset();
        const sess = self.session;
        if (!sess.tx_aborted and sess.db.replication == null and self.parsed.stmt == .query and self.parsed.stmt.query.locking.mode == .none) {
            var fast_snap: ?lsm_mod.SnapshotHandle = null;
            const snap = if (sess.in_tx and sess.isolation == .repeatable_read) blk: {
                if (sess.consistent_snapshot == null) {
                    sess.consistent_snapshot = try sess.db.lsm.snapshot();
                }
                break :blk sess.consistent_snapshot.?;
            } else blk: {
                const fh = try sess.db.lsm.acquireSlotSnapshot(sess.reader_slot);
                fast_snap = fh;
                break :blk fh.seq;
            };
            defer if (fast_snap) |fh| sess.db.lsm.releaseFastSnapshot(fh);

            const used_slot = sess.db.enterCatalogRead(sess.reader_slot);
            self.ensurePlanLocked();
            if (self.plan == .point_in_select and params.len > 0) {
                defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                return prepared_plan.execPointInSelectIntoArena(
                    self.allocator,
                    &self.query_arena,
                    &self.plan.point_in_select,
                    &sess.overlay,
                    sess.db.lsm,
                    snap,
                    params,
                    sess.dialect,
                    sess.reader_slot,
                    out_rows,
                );
            } else if (self.plan == .range_limit_select and sess.overlay.writes.items.len == 0) {
                defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                return prepared_plan.execRangeLimitSelectIntoArena(
                    self.allocator,
                    &self.query_arena,
                    &self.plan.range_limit_select,
                    sess.db.lsm,
                    snap,
                    params,
                    sess.dialect,
                    sess.reader_slot,
                    out_rows,
                );
            } else if (self.plan == .covering_index_range_limit and sess.overlay.writes.items.len == 0) {
                defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                return prepared_plan.execCoveringIndexRangeLimitIntoArena(
                    self.allocator,
                    &self.query_arena,
                    &self.plan.covering_index_range_limit,
                    sess.db.lsm,
                    snap,
                    params,
                    sess.dialect,
                    sess.reader_slot,
                    out_rows,
                );
            } else if (self.plan == .covering_index_in and sess.overlay.writes.items.len == 0) {
                defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                return prepared_plan.execCoveringIndexInIntoArena(
                    self.allocator,
                    &self.query_arena,
                    &self.plan.covering_index_in,
                    sess.db.lsm,
                    snap,
                    params,
                    sess.dialect,
                    sess.reader_slot,
                    out_rows,
                );
            }
            sess.db.exitCatalogRead(sess.reader_slot, used_slot);
        }

        var res = try sess.execParsed(&self.parsed, params);
        defer res.deinit();
        if (res.rows.items.len > out_rows.len) return error.BufferTooSmall;
        for (res.rows.items, 0..) |row, ri| {
            if (out_rows[ri].len < row.len) return error.BufferTooSmall;
            for (row, 0..) |v, ci| {
                out_rows[ri][ci] = switch (v) {
                    .text => |s| .{ .text = try self.query_arena.dupeBytes(s) },
                    .blob => |s| .{ .blob = try self.query_arena.dupeBytes(s) },
                    .decimal => |s| .{ .decimal = try self.query_arena.dupeBytes(s) },
                    .json => |s| .{ .json = try self.query_arena.dupeBytes(s) },
                    else => v,
                };
            }
        }
        return res.rows.items.len;
    }

    /// Zero-allocation multi-row execution for `WHERE pk IN (?, ?, ...)` writing directly
    /// into caller-owned `out_rows` (reusing existing BLOB/TEXT buffers in-place across queries!).
    /// Returns the number of matching rows written into `out_rows`.
    pub fn queryRowsInto(self: *PreparedStmt, params: []const Value, out_rows: [][]Value) !usize {
        const sess = self.session;
        if (!sess.tx_aborted and sess.db.replication == null and self.parsed.stmt == .query and self.parsed.stmt.query.locking.mode == .none) {
            var fast_snap: ?lsm_mod.SnapshotHandle = null;
            const snap = if (sess.in_tx and sess.isolation == .repeatable_read) blk: {
                if (sess.consistent_snapshot == null) {
                    sess.consistent_snapshot = try sess.db.lsm.snapshot();
                }
                break :blk sess.consistent_snapshot.?;
            } else blk: {
                const fh = try sess.db.lsm.acquireSlotSnapshot(sess.reader_slot);
                fast_snap = fh;
                break :blk fh.seq;
            };
            defer if (fast_snap) |fh| sess.db.lsm.releaseFastSnapshot(fh);

            const used_slot = sess.db.enterCatalogRead(sess.reader_slot);
            self.ensurePlanLocked();
            if (self.plan == .point_in_select and params.len > 0) {
                defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                return prepared_plan.execPointInSelectInto(
                    self.allocator,
                    &self.plan.point_in_select,
                    &sess.overlay,
                    sess.db.lsm,
                    snap,
                    params,
                    sess.dialect,
                    sess.reader_slot,
                    out_rows,
                );
            } else if (self.plan == .range_limit_select and sess.overlay.writes.items.len == 0) {
                defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                return prepared_plan.execRangeLimitSelectInto(
                    self.allocator,
                    &self.plan.range_limit_select,
                    sess.db.lsm,
                    snap,
                    params,
                    sess.dialect,
                    sess.reader_slot,
                    out_rows,
                );
            } else if (self.plan == .covering_index_range_limit and sess.overlay.writes.items.len == 0) {
                defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                return prepared_plan.execCoveringIndexRangeLimitInto(
                    self.allocator,
                    &self.plan.covering_index_range_limit,
                    sess.db.lsm,
                    snap,
                    params,
                    sess.dialect,
                    sess.reader_slot,
                    out_rows,
                );
            } else if (self.plan == .covering_index_in and sess.overlay.writes.items.len == 0) {
                defer sess.db.exitCatalogRead(sess.reader_slot, used_slot);
                return prepared_plan.execCoveringIndexInInto(
                    self.allocator,
                    &self.plan.covering_index_in,
                    sess.db.lsm,
                    snap,
                    params,
                    sess.dialect,
                    sess.reader_slot,
                    out_rows,
                );
            }
            sess.db.exitCatalogRead(sess.reader_slot, used_slot);
        }

        var res = try sess.execParsed(&self.parsed, params);
        defer res.deinit();
        if (res.rows.items.len > out_rows.len) return error.BufferTooSmall;
        for (res.rows.items, 0..) |row, ri| {
            if (out_rows[ri].len < row.len) return error.BufferTooSmall;
            for (row, 0..) |*v, ci| {
                out_rows[ri][ci].deinit(self.allocator);
                out_rows[ri][ci] = v.*;
                v.* = .null_val;
            }
        }
        return res.rows.items.len;
    }
};

fn exprIsStreamable(e: *const ast.Expr) bool {
    return switch (e.*) {
        .null_lit, .bool_lit, .int_lit, .uint_lit, .float_lit, .decimal_lit, .string_lit, .blob_lit, .column_ref, .param, .user_var, .sys_var => true,
        .unary => |u| exprIsStreamable(u.operand),
        .binary => |b| exprIsStreamable(b.left) and exprIsStreamable(b.right),
        .between => |b| exprIsStreamable(b.expr) and exprIsStreamable(b.low) and exprIsStreamable(b.high),
        .is_null => |n| exprIsStreamable(n.expr),
        .cast => |c| exprIsStreamable(c.expr),
        .collate => |c| exprIsStreamable(c.expr),
        .like => |l| exprIsStreamable(l.expr) and exprIsStreamable(l.pattern),
        .case_expr => |c| {
            if (c.operand) |op| if (!exprIsStreamable(op)) return false;
            for (c.whens) |w| if (!exprIsStreamable(w.cond) or !exprIsStreamable(w.result)) return false;
            if (c.else_expr) |ee| if (!exprIsStreamable(ee)) return false;
            return true;
        },
        .func_call => |fc| {
            if (fc.over != null or fc.filter != null or fc.distinct or fc.star) return false;
            if (isAggregateName(fc.name)) return false;
            for (fc.args) |a| if (!exprIsStreamable(a)) return false;
            return true;
        },
        else => false,
    };
}

fn isAggregateName(name: []const u8) bool {
    const aggs = [_][]const u8{ "COUNT", "SUM", "AVG", "MIN", "MAX", "GROUP_CONCAT", "STRING_AGG", "ARRAY_AGG", "JSON_ARRAYAGG", "JSON_OBJECTAGG", "BIT_AND", "BIT_OR", "BIT_XOR", "STD", "STDDEV", "STDDEV_POP", "STDDEV_SAMP", "VARIANCE", "VAR_POP", "VAR_SAMP", "BOOL_AND", "BOOL_OR", "EVERY" };
    for (aggs) |a| if (std.ascii.eqlIgnoreCase(name, a)) return true;
    return false;
}

pub const RowCursor = union(enum) {
    streaming: StreamingCursor,
    buffered: BufferedCursor,

    pub const BufferedCursor = struct {
        res: ExecResult,
        pos: usize = 0,
    };

    pub const StreamingCursor = struct {
        allocator: std.mem.Allocator,
        session: *Session,
        parsed: ast.ParsedStatement,
        table: catalog_mod.TableInfo,
        alias: []const u8,
        db_collation: collation_mod.Collation,
        columns: std.ArrayList(result_mod.ResultColumn),
        iter: lsm_mod.StreamingIterator,
        snap: u64,
        owns_snap: bool,
        limit_remaining: ?usize,
        offset_remaining: usize,
        rows_emitted: usize,
    };

    pub fn deinit(self: *RowCursor) void {
        switch (self.*) {
            .buffered => |*b| b.res.deinit(),
            .streaming => |*s| {
                s.iter.deinit();
                if (s.owns_snap) s.session.db.lsm.releaseSnapshot(s.snap);
                for (s.columns.items) |*c| c.deinit(s.allocator);
                s.columns.deinit(s.allocator);
                s.table.deinit(s.allocator);
                s.parsed.deinit();
            },
        }
    }

    pub fn columns(self: *const RowCursor) []const result_mod.ResultColumn {
        return switch (self.*) {
            .buffered => |*b| b.res.columns.items,
            .streaming => |*s| s.columns.items,
        };
    }

    pub fn isStreaming(self: *const RowCursor) bool {
        return self.* == .streaming;
    }

    pub fn affectedRows(self: *const RowCursor) i64 {
        return switch (self.*) {
            .buffered => |*b| b.res.affected_rows,
            .streaming => 0,
        };
    }

    pub fn lastInsertId(self: *const RowCursor) i64 {
        return switch (self.*) {
            .buffered => |*b| b.res.last_insert_id,
            .streaming => 0,
        };
    }

    pub fn commitPosition(self: *const RowCursor) ?[]const u8 {
        return switch (self.*) {
            .buffered => |*b| b.res.commit_position,
            .streaming => null,
        };
    }

    pub fn rowsEmitted(self: *const RowCursor) usize {
        return switch (self.*) {
            .buffered => |*b| b.pos,
            .streaming => |*s| s.rows_emitted,
        };
    }

    /// Returns the next row (caller owns the returned slice and must call `value_mod.freeRow`
    /// ONLY when `owned_row` is true; for buffered cursors, returns a borrowed slice to avoid cloning!).
    pub const NextRow = struct {
        values: []const Value,
        owned: bool,
    };

    pub fn next(self: *RowCursor) !?NextRow {
        switch (self.*) {
            .buffered => |*b| {
                if (b.pos >= b.res.rows.items.len) return null;
                const r = b.res.rows.items[b.pos];
                b.pos += 1;
                return .{ .values = r, .owned = false };
            },
            .streaming => |*s| {
                if (s.limit_remaining) |lim| if (lim == 0) return null;
                while (s.iter.isValid()) {
                    const raw_val = s.iter.value();
                    if (s.offset_remaining > 0) {
                        s.offset_remaining -= 1;
                        try s.iter.advance();
                        continue;
                    }
                    const decoded = try value_mod.decodeRow(s.allocator, raw_val, s.table.columns.items.len);
                    defer value_mod.freeRow(s.allocator, decoded);

                    const sel = s.parsed.stmt.query.body.select;
                    const out_row = try s.allocator.alloc(Value, s.columns.items.len);
                    @memset(out_row, .null_val);
                    errdefer value_mod.freeRow(s.allocator, out_row);

                    // Build bindings for expression evaluation
                    const binds = try s.allocator.alloc(expr_mod.ColumnBinding, s.table.columns.items.len);
                    defer s.allocator.free(binds);
                    for (s.table.columns.items, 0..) |c, ci| {
                        binds[ci] = .{
                            .table = s.alias,
                            .column = c.name,
                            .value = decoded[ci],
                            .collation = c.effectiveCollation(s.table.default_collation, s.db_collation),
                        };
                    }
                    var sinfo = functions.SessionInfo{
                        .dialect = s.session.dialect,
                        .io = s.session.db.io,
                        .current_schema = s.session.current_schema,
                        .database = s.session.database_name,
                        .user = s.session.user_name,
                        .last_insert_rowid = s.session.last_insert_rowid,
                        .changes = s.session.changes,
                        .found_rows = s.session.found_rows,
                        .collation = s.db_collation,
                    };
                    const ectx = expr_mod.EvalContext{
                        .allocator = s.allocator,
                        .bindings = binds,
                        .session = &sinfo,
                        .user_vars = &s.session.user_vars,
                    };

                    var out_i: usize = 0;
                    for (sel.columns) |it| {
                        switch (it) {
                            .star, .qualified_star => {
                                for (decoded) |v| {
                                    out_row[out_i] = try v.clone(s.allocator);
                                    out_i += 1;
                                }
                            },
                            .expr => |ex| {
                                out_row[out_i] = try expr_mod.evalExpr(&ectx, ex.expr);
                                out_i += 1;
                            },
                        }
                    }

                    try s.iter.advance();
                    if (s.limit_remaining) |*lim| lim.* -= 1;
                    s.rows_emitted += 1;
                    return .{ .values = out_row, .owned = true };
                }
                return null;
            },
        }
    }
};

fn referencesActivityView(raw_sql: []const u8) bool {
    if (raw_sql.len < 11) return false;
    var i: usize = 0;
    while (i < raw_sql.len) : (i += 1) {
        const c = raw_sql[i];
        if ((c == 'p' or c == 'P') and i + 11 <= raw_sql.len and std.ascii.eqlIgnoreCase(raw_sql[i .. i + 11], "processlist")) return true;
        if ((c == 's' or c == 'S') and i + 13 <= raw_sql.len and std.ascii.eqlIgnoreCase(raw_sql[i .. i + 13], "stat_activity")) return true;
    }
    return false;
}

fn isDdlStmt(stmt: ast.Statement) bool {
    return switch (stmt) {
        .create_table, .drop_table, .rename_table, .alter_table, .create_index, .drop_index, .alter_index, .create_view, .drop_view, .alter_view, .create_trigger, .drop_trigger, .create_database, .drop_database, .analyze, .pragma => true,
        else => false,
    };
}

test "Database sessions, transactions, savepoints, isolation, backup, integrity, persistence across reopen" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const real_len = try tmp.dir.realPath(std.testing.io, &path_buf);
    const db_dir = try std.fmt.allocPrint(gpa, "{s}/db_test", .{path_buf[0..real_len]});
    defer gpa.free(db_dir);

    {
        const db = try Database.open(gpa, std.testing.io, db_dir, .{ .disable_wal_sync = true, .deadlock_detection = true });
        defer db.close() catch {};

        const s1 = try db.newSession(.native);
        defer s1.close();
        const s2 = try db.newSession(.native);
        defer s2.close();

        var r0 = try s1.exec("CREATE TABLE accounts (id INTEGER PRIMARY KEY, balance INTEGER NOT NULL)", &.{});
        r0.deinit();
        var r1 = try s1.exec("INSERT INTO accounts VALUES (1, 100), (2, 200)", &.{});
        r1.deinit();

        // Explicit transaction + savepoint rollback
        var tb = try s1.exec("BEGIN", &.{});
        tb.deinit();
        var upd1 = try s1.exec("UPDATE accounts SET balance = 50 WHERE id = 1", &.{});
        upd1.deinit();
        var sp = try s1.exec("SAVEPOINT sp1", &.{});
        sp.deinit();
        var upd2 = try s1.exec("UPDATE accounts SET balance = 999 WHERE id = 2", &.{});
        upd2.deinit();
        var rb = try s1.exec("ROLLBACK TO SAVEPOINT sp1", &.{});
        rb.deinit();

        // s2 should still see committed 100 before s1 commits
        var q2 = try s2.exec("SELECT balance FROM accounts WHERE id = 1", &.{});
        defer q2.deinit();
        try std.testing.expectEqual(@as(i64, 100), q2.rows.items[0][0].integer);

        var cm = try s1.exec("COMMIT", &.{});
        cm.deinit();

        // Now s2 sees 50 for id=1 and 200 (rolled back savepoint) for id=2!
        var q3 = try s2.exec("SELECT id, balance FROM accounts ORDER BY id", &.{});
        defer q3.deinit();
        try std.testing.expectEqual(@as(i64, 50), q3.rows.items[0][1].integer);
        try std.testing.expectEqual(@as(i64, 200), q3.rows.items[1][1].integer);

        const rep = try db.checkIntegrity();
        try std.testing.expectEqual(@as(u64, 2), rep.rows_checked);
    }

    // Reopen and verify persistence!
    {
        const db = try Database.open(gpa, std.testing.io, db_dir, .{ .disable_wal_sync = true });
        defer db.close() catch {};
        var res = try db.exec("SELECT SUM(balance) FROM accounts", &.{});
        defer res.deinit();
        try std.testing.expectEqual(@as(i64, 250), res.rows.items[0][0].integer);
    }
}

test "Direct prepared INSERT/UPDATE/DELETE fast paths, concurrent duplicate PK linearizability, and partial column updates" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const real_len = try tmp.dir.realPath(std.testing.io, &path_buf);
    const db_dir = try std.fmt.allocPrint(gpa, "{s}/db_direct_write", .{path_buf[0..real_len]});
    defer gpa.free(db_dir);

    const db = try Database.open(gpa, std.testing.io, db_dir, .{
        .disable_wal_sync = true,
        .write_buffer_size = 4096,
        .compaction_l0_trigger = 2,
    });
    defer db.close() catch {};

    const s0 = try db.newSession(.native);
    defer s0.close();
    var rc = try s0.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, a INTEGER NOT NULL, b TEXT NOT NULL)", &.{});
    rc.deinit();

    // 1. Concurrent 8-thread duplicate PK insert race: ONLY ONE thread must win per PK!
    const RaceCtx = struct {
        db: *Database,
        wins: *std.atomic.Value(u32),
        pk_dups: *std.atomic.Value(u32),
        tid: i64,

        fn run(ctx: @This()) void {
            const sess = ctx.db.newSession(.native) catch return;
            defer sess.close();
            const ins = sess.prepare("INSERT INTO items (id, a, b) VALUES (?, ?, ?)") catch return;
            defer ins.close();
            for (1..25) |k| {
                const params = [_]Value{
                    .{ .integer = @intCast(k) },
                    .{ .integer = ctx.tid },
                    .{ .text = @constCast("payload") },
                };
                if (ins.exec(&params)) |res_val| {
                    var res = res_val;
                    res.deinit();
                    _ = ctx.wins.fetchAdd(1, .monotonic);
                } else |err| {
                    if (err == error.PrimaryKeyViolation) {
                        _ = ctx.pk_dups.fetchAdd(1, .monotonic);
                    }
                }
            }
        }
    };

    var wins = std.atomic.Value(u32).init(0);
    var pk_dups = std.atomic.Value(u32).init(0);
    var threads: [8]std.Thread = undefined;
    for (0..8) |i| {
        threads[i] = try std.Thread.spawn(.{}, RaceCtx.run, .{RaceCtx{
            .db = db,
            .wins = &wins,
            .pk_dups = &pk_dups,
            .tid = @intCast(i + 1),
        }});
    }
    for (threads) |th| th.join();
    try std.testing.expectEqual(@as(u32, 24), wins.load(.acquire));
    try std.testing.expectEqual(@as(u32, 24 * 7), pk_dups.load(.acquire));

    // 2. Full-row direct UPDATE (overwrites_all_non_pk = true) + non-existent PK + NOT NULL rejection
    const upd_all = try s0.prepare("UPDATE items SET a = ?, b = ? WHERE id = ?");
    defer upd_all.close();
    {
        var r1 = try upd_all.exec(&.{ .{ .integer = 777 }, .{ .text = @constCast("updated") }, .{ .integer = 1 } });
        try std.testing.expectEqual(@as(i64, 1), r1.affected_rows);
        r1.deinit();

        var r_miss = try upd_all.exec(&.{ .{ .integer = 1 }, .{ .text = @constCast("x") }, .{ .integer = 9999 } });
        try std.testing.expectEqual(@as(i64, 0), r_miss.affected_rows);
        r_miss.deinit();

        try std.testing.expectError(
            error.NotNullConstraintViolation,
            upd_all.exec(&.{ .null_val, .{ .text = @constCast("x") }, .{ .integer = 1 } }),
        );
    }

    // 3. Partial-column direct UPDATE (overwrites_all_non_pk = false) preserves untouched column `b`
    const upd_part = try s0.prepare("UPDATE items SET a = ? WHERE id = ?");
    defer upd_part.close();
    {
        var r2 = try upd_part.exec(&.{ .{ .integer = 888 }, .{ .integer = 1 } });
        try std.testing.expectEqual(@as(i64, 1), r2.affected_rows);
        r2.deinit();

        var q = try s0.exec("SELECT a, b FROM items WHERE id = 1", &.{});
        defer q.deinit();
        try std.testing.expectEqual(@as(i64, 888), q.rows.items[0][0].integer);
        try std.testing.expectEqualStrings("updated", q.rows.items[0][1].text);
    }

    // 4. Direct DELETE + non-existent DELETE + integrity check after flushes/compactions
    const del_pk = try s0.prepare("DELETE FROM items WHERE id = ?");
    defer del_pk.close();
    {
        var d1 = try del_pk.exec(&.{.{ .integer = 1 }});
        try std.testing.expectEqual(@as(i64, 1), d1.affected_rows);
        d1.deinit();

        var d2 = try del_pk.exec(&.{.{ .integer = 1 }});
        try std.testing.expectEqual(@as(i64, 0), d2.affected_rows);
        d2.deinit();
    }

    try db.lsm.flush();
    const rep = try db.checkIntegrity();
    try std.testing.expectEqual(@as(u64, 23), rep.rows_checked);
}

test "generalized ZFB2 var-values, VARCHAR PK IN/point reads, and live parallel writes with readers" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const path = "/tmp/zlopdb_generalized_cache_test";
    Io.Dir.cwd().deleteTree(io, path) catch {};
    defer Io.Dir.cwd().deleteTree(io, path) catch {};

    const db = try Database.open(gpa, io, path, .{ .disable_wal_sync = true });
    defer db.close() catch {};

    const s = try db.newSession(.native);
    defer s.close();

    // 1. Integer PK + variable-length TEXT values (ZFB2 + mixed seqs)
    {
        var cr1 = try s.exec("CREATE TABLE varvals (id BIGINT PRIMARY KEY, body TEXT NOT NULL)", &.{});
        cr1.deinit();
    }
    const ins_vv = try s.prepare("INSERT INTO varvals VALUES (?, ?)");
    defer ins_vv.close();
    var body_buf: [200]u8 = undefined;
    for (1..101) |i| {
        const len = 8 + (i % 120);
        @memset(body_buf[0..len], @intCast('A' + (i % 26)));
        var r = try ins_vv.exec(&.{ .{ .integer = @intCast(i) }, .{ .text = body_buf[0..len] } });
        r.deinit();
    }
    try db.lsm.flush();

    // 2. Variable-length VARCHAR PKs (multiVisitSortedVarKeysWithSlot + visitPoint20BWithSlot)
    {
        var cr2 = try s.exec("CREATE TABLE varkeys (k VARCHAR(64) PRIMARY KEY, v BIGINT NOT NULL)", &.{});
        cr2.deinit();
    }
    const ins_vk = try s.prepare("INSERT INTO varkeys VALUES (?, ?)");
    defer ins_vk.close();
    var kbuf: [32]u8 = undefined;
    for (1..101) |i| {
        const ks = try std.fmt.bufPrint(&kbuf, "user:{d:0>4}:key", .{i});
        var r = try ins_vk.exec(&.{ .{ .text = ks }, .{ .integer = @intCast(i * 10) } });
        r.deinit();
    }
    try db.lsm.flush();

    // Verify VARCHAR PK IN (...) + queryRowsInto + queryRowInto
    const q_vk_in = try s.prepare("SELECT k, v FROM varkeys WHERE k IN (?, ?, ?, ?)");
    defer q_vk_in.close();
    var out_storage: [4][2]Value = @splat(.{ .null_val, .null_val });
    defer for (&out_storage) |*row| for (row) |*v| v.deinit(gpa);
    var out_slices: [4][]Value = undefined;
    for (&out_storage, 0..) |*row, ri| out_slices[ri] = row[0..2];
    const got_vk = try q_vk_in.queryRowsInto(&.{
        .{ .text = @constCast("user:0090:key") },
        .{ .text = @constCast("user:0005:key") },
        .{ .text = @constCast("user:0005:key") }, // duplicate
        .{ .text = @constCast("user:9999:key") }, // missing
    }, &out_slices);
    try std.testing.expectEqual(@as(usize, 2), got_vk);
    try std.testing.expectEqualStrings("user:0005:key", out_slices[0][0].text);
    try std.testing.expectEqual(@as(i64, 50), out_slices[0][1].integer);
    try std.testing.expectEqualStrings("user:0090:key", out_slices[1][0].text);
    try std.testing.expectEqual(@as(i64, 900), out_slices[1][1].integer);

    // 3. Live parallel writes (MemTable updates/deletes/inserts) + concurrent readers on varvals & varkeys!
    const upd_vv = try s.prepare("UPDATE varvals SET body = ? WHERE id = ?");
    defer upd_vv.close();
    {
        var r_u = try upd_vv.exec(&.{ .{ .text = @constCast("live-memtable-override") }, .{ .integer = 42 } });
        r_u.deinit();
        var r_d = try s.exec("DELETE FROM varvals WHERE id = 43", &.{});
        r_d.deinit();
        var r_i = try ins_vv.exec(&.{ .{ .integer = 500 }, .{ .text = @constCast("brand-new-in-memtable") } });
        r_i.deinit();
    }

    // MemTable is now non-empty; IN (...) must see live MemTable override, deletion, insert, AND flushed ZFB2 rows!
    const q_vv_in = try s.prepare("SELECT id, body FROM varvals WHERE id IN (?, ?, ?, ?)");
    defer q_vv_in.close();
    var res_vv = try q_vv_in.exec(&.{
        .{ .integer = 10 }, // flushed SSTable (ZFB2)
        .{ .integer = 42 }, // updated in live MemTable
        .{ .integer = 43 }, // deleted in live MemTable
        .{ .integer = 500 }, // inserted in live MemTable
    });
    defer res_vv.deinit();
    try std.testing.expectEqual(@as(usize, 3), res_vv.rows.items.len);
    var saw10 = false;
    var saw42 = false;
    var saw500 = false;
    for (res_vv.rows.items) |row| {
        if (row[0].integer == 10) {
            try std.testing.expectEqual(@as(usize, 18), row[1].text.len);
            saw10 = true;
        } else if (row[0].integer == 42) {
            try std.testing.expectEqualStrings("live-memtable-override", row[1].text);
            saw42 = true;
        } else if (row[0].integer == 500) {
            try std.testing.expectEqualStrings("brand-new-in-memtable", row[1].text);
            saw500 = true;
        } else {
            return error.UnexpectedRow;
        }
    }
    try std.testing.expect(saw10 and saw42 and saw500);

    // Parallel reader + writer threads stress test (verifying zero races / leaks under concurrent MemTable + cache hits)
    var stop = std.atomic.Value(bool).init(false);
    const RWWorker = struct {
        db: *Database,
        stop: *std.atomic.Value(bool),
        is_writer: bool,
        err: ?anyerror = null,

        fn run(c: *@This()) void {
            const ws = c.db.newSession(.native) catch |e| {
                c.err = e;
                return;
            };
            defer ws.close();
            if (c.is_writer) {
                const up = ws.prepare("UPDATE varvals SET body = ? WHERE id = ?") catch |e| {
                    c.err = e;
                    return;
                };
                defer up.close();
                var k: usize = 0;
                while (k < 200) : (k += 1) {
                    const id: i64 = @intCast((k % 20) + 1);
                    var r = up.exec(&.{ .{ .text = @constCast("concurrent-update") }, .{ .integer = id } }) catch |e| {
                        c.err = e;
                        return;
                    };
                    r.deinit();
                }
                c.stop.store(true, .release);
            } else {
                const q = ws.prepare("SELECT id, body FROM varvals WHERE id IN (?, ?, ?, ?)") catch |e| {
                    c.err = e;
                    return;
                };
                defer q.close();
                while (!c.stop.load(.acquire)) {
                    var r = q.exec(&.{ .{ .integer = 5 }, .{ .integer = 15 }, .{ .integer = 55 }, .{ .integer = 95 } }) catch |e| {
                        c.err = e;
                        return;
                    };
                    if (r.rows.items.len != 4) {
                        r.deinit();
                        c.err = error.DataMismatch;
                        return;
                    }
                    r.deinit();
                }
            }
        }
    };
    var wctx = RWWorker{ .db = db, .stop = &stop, .is_writer = true };
    var r1 = RWWorker{ .db = db, .stop = &stop, .is_writer = false };
    var r2 = RWWorker{ .db = db, .stop = &stop, .is_writer = false };
    const th_w = try std.Thread.spawn(.{}, RWWorker.run, .{&wctx});
    const th_r1 = try std.Thread.spawn(.{}, RWWorker.run, .{&r1});
    const th_r2 = try std.Thread.spawn(.{}, RWWorker.run, .{&r2});
    th_w.join();
    th_r1.join();
    th_r2.join();
    if (wctx.err) |e| return e;
    if (r1.err) |e| return e;
    if (r2.err) |e| return e;
}

test "range-limit fast path across int64 ZFB1, ZFB2, varchar ZFB3, tombstones, and MVCC" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const path = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp_dir.sub_path});
    defer allocator.free(path);

    const db = try Database.open(allocator, io, path, .{
        .disable_wal_sync = true,
        .block_size = 512, // small blocks so LIMIT 10 crosses multiple ZFB blocks!
        .block_cache_size = 16 * 1024 * 1024,
    });
    defer db.close() catch {};

    const sess = try db.newSession(.native);
    defer sess.close();

    // 1. int64:int64 (ZFB1) across multiple flushed SSTables + live MemTable updates & tombstones
    {
        var r = try sess.exec("CREATE TABLE kv (id BIGINT PRIMARY KEY, v BIGINT NOT NULL)", &.{});
        r.deinit();
        const ins = try sess.prepare("INSERT INTO kv VALUES (?, ?)");
        defer ins.close();
        try sess.begin(.{});
        for (1..251) |i| {
            const id: i64 = @intCast(i);
            var ir = try ins.exec(&.{ .{ .integer = id }, .{ .integer = id * 10 } });
            ir.deinit();
        }
        try sess.commit(.default);
        try db.lsm.flush();

        try sess.begin(.{});
        for (251..501) |i| {
            const id: i64 = @intCast(i);
            var ir = try ins.exec(&.{ .{ .integer = id }, .{ .integer = id * 10 } });
            ir.deinit();
        }
        try sess.commit(.default);
        try db.lsm.flush();

        // Flush an overlapping L0 SSTable with an older update to 248 (creating a 3-way tie across L0_a, L0_b, and MemTable!)
        var up0 = try sess.exec("UPDATE kv SET v = 77777 WHERE id = 248", &.{});
        up0.deinit();
        try db.lsm.flush();
        var up0b = try sess.exec("UPDATE kv SET v = 88888 WHERE id = 248", &.{});
        up0b.deinit();
        try db.lsm.flush();

        // Live MemTable update + tombstone right inside a LIMIT 10 window!
        var up1 = try sess.exec("UPDATE kv SET v = 99999 WHERE id = 248", &.{});
        up1.deinit();
        var d1 = try sess.exec("DELETE FROM kv WHERE id = 250", &.{});
        d1.deinit();
        var d2 = try sess.exec("DELETE FROM kv WHERE id = 251", &.{});
        d2.deinit();

        const q = try sess.prepare("SELECT id, v FROM kv WHERE id > ? ORDER BY id LIMIT 10");
        defer q.close();

        var grid: [10][2]Value = undefined;
        var slices: [10][]Value = undefined;
        for (&grid, 0..) |*row, ri| {
            row.* = .{ .null_val, .null_val };
            slices[ri] = row[0..2];
        }

        // First call populates cache (pinned fallback), second call hits 100% lock-free ZFB1 fast path!
        for (0..2) |_| {
            const n = try q.queryRowsInto(&.{.{ .integer = 245 }}, &slices);
            try std.testing.expectEqual(@as(usize, 10), n);
            const expected_ids = [_]i64{ 246, 247, 248, 249, 252, 253, 254, 255, 256, 257 };
            for (expected_ids, 0..) |eid, i| {
                try std.testing.expectEqual(eid, slices[i][0].integer);
                const ev: i64 = if (eid == 248) 99999 else eid * 10;
                try std.testing.expectEqual(ev, slices[i][1].integer);
            }
        }

        // Test upper bound + inclusive >= + ad-hoc sess.exec
        var adhoc = try sess.exec("SELECT id, v FROM kv WHERE id >= 247 AND id <= 253 ORDER BY id LIMIT 10", &.{});
        defer adhoc.deinit();
        try std.testing.expectEqual(@as(usize, 5), adhoc.rows.items.len);
        const exp_sub = [_]i64{ 247, 248, 249, 252, 253 };
        for (exp_sub, 0..) |eid, i| {
            try std.testing.expectEqual(eid, adhoc.rows.items[i][0].integer);
        }

        // Test NULL parameter -> 0 rows
        const n_null = try q.queryRowsInto(&.{.null_val}, &slices);
        try std.testing.expectEqual(@as(usize, 0), n_null);
    }

    // 2. Variable-length VARCHAR PK + varying payload lengths (ZFB3) across blocks + MemTable
    {
        var r = try sess.exec("CREATE TABLE vkv (k VARCHAR PRIMARY KEY, v VARCHAR NOT NULL)", &.{});
        r.deinit();
        const ins = try sess.prepare("INSERT INTO vkv VALUES (?, ?)");
        defer ins.close();
        try sess.begin(.{});
        for (0..150) |i| {
            var kb: [32]u8 = undefined;
            var vb: [128]u8 = undefined;
            const ks = try std.fmt.bufPrint(&kb, "key-{d:0>5}", .{i});
            const fill_len = 4 + (i % 60);
            @memset(vb[0..fill_len], 'a' + @as(u8, @intCast(i % 26)));
            var ir = try ins.exec(&.{ .{ .text = ks }, .{ .text = vb[0..fill_len] } });
            ir.deinit();
        }
        try sess.commit(.default);
        try db.lsm.flush();

        var up2 = try sess.exec("UPDATE vkv SET v = 'mem-override' WHERE k = 'key-00055'", &.{});
        up2.deinit();
        var d3 = try sess.exec("DELETE FROM vkv WHERE k = 'key-00056'", &.{});
        d3.deinit();

        const qv = try sess.prepare("SELECT k, v FROM vkv WHERE k > ? ORDER BY k LIMIT 10");
        defer qv.close();

        var vgrid: [10][2]Value = undefined;
        var vslices: [10][]Value = undefined;
        for (&vgrid, 0..) |*row, ri| {
            row.* = .{ .null_val, .null_val };
            vslices[ri] = row[0..2];
        }

        for (0..2) |_| {
            const n = try qv.queryRowsBorrowed(&.{.{ .text = @constCast("key-00050") }}, &vslices);
            try std.testing.expectEqual(@as(usize, 10), n);
            try std.testing.expectEqualStrings("key-00051", vslices[0][0].text);
            try std.testing.expectEqualStrings("key-00055", vslices[4][0].text);
            try std.testing.expectEqualStrings("mem-override", vslices[4][1].text);
            try std.testing.expectEqualStrings("key-00057", vslices[5][0].text); // 56 deleted!
            try std.testing.expectEqualStrings("key-00061", vslices[9][0].text);
        }
    }

    // 3. Covering secondary index (b, a) range-limit under live `UPDATE SET b = ? WHERE a = ?`
    //    plus regression check for IN (...) keys above bottom-level max_u64
    {
        var r1 = try sess.exec("CREATE TABLE sec_t (a BIGINT PRIMARY KEY, b BIGINT NOT NULL)", &.{});
        r1.deinit();
        var r2 = try sess.exec("CREATE INDEX idx_ba ON sec_t (b, a)", &.{});
        r2.deinit();
        const ins = try sess.prepare("INSERT INTO sec_t VALUES (?, ?)");
        defer ins.close();
        try sess.begin(.{});
        for (1..101) |i| {
            const a: i64 = @intCast(i);
            const b: i64 = a * 10;
            var ir = try ins.exec(&.{ .{ .integer = a }, .{ .integer = b } });
            ir.deinit();
        }
        try sess.commit(.default);
        try db.lsm.flush();

        // Update b on a=5 from 50 -> 5000 (atomically deletes (50, 5) and inserts (5000, 5) in idx_ba!)
        var up = try sess.exec("UPDATE sec_t SET b = 5000 WHERE a = 5", &.{});
        up.deinit();

        const qs = try sess.prepare("SELECT b, a FROM sec_t WHERE b > ? ORDER BY b, a LIMIT 5");
        defer qs.close();
        var grid: [5][2]Value = undefined;
        var slices: [5][]Value = undefined;
        for (&grid, 0..) |*row, ri| {
            row.* = .{ .null_val, .null_val };
            slices[ri] = row[0..2];
        }
        for (0..2) |_| {
            const n = try qs.queryRowsInto(&.{.{ .integer = 30 }}, &slices);
            try std.testing.expectEqual(@as(usize, 5), n);
            // b=40 (a=4), b=60 (a=6, since a=5 moved to b=5000!), b=70, b=80, b=90
            try std.testing.expectEqual(@as(i64, 40), slices[0][0].integer);
            try std.testing.expectEqual(@as(i64, 4), slices[0][1].integer);
            try std.testing.expectEqual(@as(i64, 60), slices[1][0].integer);
            try std.testing.expectEqual(@as(i64, 6), slices[1][1].integer);
            try std.testing.expectEqual(@as(i64, 90), slices[4][0].integer);
        }

        // Regression test: IN (...) containing a missing key > L5.max_u64 followed by a live MemTable key > L5.max_u64
        var ins_hi = try sess.exec("INSERT INTO sec_t VALUES (999999, 9999990)", &.{});
        ins_hi.deinit();
        const qin = try sess.prepare("SELECT a, b FROM sec_t WHERE a IN (?, ?, ?)");
        defer qin.close();
        var in_res = try qin.exec(&.{ .{ .integer = 10 }, .{ .integer = 500000 }, .{ .integer = 999999 } });
        defer in_res.deinit();
        try std.testing.expectEqual(@as(usize, 2), in_res.rows.items.len);

        // 4. Covering secondary index IN (...) with tombstone suppression + duplicate non-unique b + dedup params
        var up2 = try sess.exec("UPDATE sec_t SET b = 60 WHERE a = 7", &.{});
        up2.deinit();
        const qsec_in = try sess.prepare("SELECT b, a FROM sec_t WHERE b IN (?, ?, ?, ?, ?)");
        defer qsec_in.close();
        var sec_grid: [8][2]Value = undefined;
        var sec_slices: [8][]Value = undefined;
        for (&sec_grid, 0..) |*row, ri| {
            row.* = .{ .null_val, .null_val };
            sec_slices[ri] = row[0..2];
        }
        // b=50 tombstoned (a=5->5000), b=60 has 2 rows (a=6 in SST, a=7 in MemTable), b=5000 in MemTable, b=77777 missing
        for (0..2) |pass| {
            if (pass == 1) try db.lsm.flush(); // pass 1 verifies L0 tombstone-ZFB3 + prefix_bloom!
            const sn = try qsec_in.queryRowsInto(&.{
                .{ .integer = 60 },
                .{ .integer = 50 },
                .{ .integer = 5000 },
                .{ .integer = 60 },
                .{ .integer = 77777 },
            }, &sec_slices);
            try std.testing.expectEqual(@as(usize, 3), sn);
            try std.testing.expectEqual(@as(i64, 60), sec_slices[0][0].integer);
            try std.testing.expectEqual(@as(i64, 6), sec_slices[0][1].integer);
            try std.testing.expectEqual(@as(i64, 60), sec_slices[1][0].integer);
            try std.testing.expectEqual(@as(i64, 7), sec_slices[1][1].integer);
            try std.testing.expectEqual(@as(i64, 5000), sec_slices[2][0].integer);
            try std.testing.expectEqual(@as(i64, 5), sec_slices[2][1].integer);
        }
    }
}
