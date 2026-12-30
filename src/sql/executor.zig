const std = @import("std");
const Io = std.Io;
const ast = @import("ast.zig");
const parser = @import("parser.zig");
const value_mod = @import("value.zig");
const catalog_mod = @import("catalog.zig");
const result_mod = @import("result.zig");
const expr_mod = @import("expr.zig");
const functions = @import("functions.zig");
const virtual_catalogs = @import("virtual_catalogs.zig");
const fulltext = @import("fulltext.zig");
const Collation = @import("collation.zig").Collation;
const lsm_mod = @import("../storage/lsm.zig");
const Decimal = @import("../util/decimal.zig").Decimal;

const Value = value_mod.Value;
const Catalog = catalog_mod.Catalog;
const TableInfo = catalog_mod.TableInfo;
const IndexInfo = catalog_mod.IndexInfo;
const ExecResult = result_mod.ExecResult;
const TxOverlay = result_mod.TxOverlay;

pub const LockRequestKind = enum { catalog_shared, catalog_exclusive, row_shared, row_exclusive };
pub const LockHook = *const fn (ctx: *anyopaque, kind: LockRequestKind, key: []const u8, wait_policy: ast.LockWaitPolicy) anyerror!bool;

pub const MaterializedRel = struct {
    columns: std.ArrayList(result_mod.ResultColumn),
    rows: std.ArrayList([]Value),

    pub fn deinit(self: *MaterializedRel, allocator: std.mem.Allocator) void {
        for (self.columns.items) |*c| c.deinit(allocator);
        self.columns.deinit(allocator);
        for (self.rows.items) |r| value_mod.freeRow(allocator, r);
        self.rows.deinit(allocator);
    }
};

pub const SqlIntegrityReport = struct {
    tables_checked: usize = 0,
    rows_checked: u64 = 0,
    index_entries_checked: u64 = 0,
};

pub const Executor = struct {
    allocator: std.mem.Allocator,
    lsm: *lsm_mod.LSMTree,
    catalog: *Catalog,
    overlay: *TxOverlay,
    snapshot: u64,
    session: *functions.SessionInfo,
    user_vars: *std.StringHashMap(Value),
    params: []const Value = &.{},
    activity: []const virtual_catalogs.ActivityRow = &.{},
    replication_position: []const u8 = "",
    last_commit_position: []const u8 = "",
    catalog_dirty: bool = false,
    trigger_depth: usize = 0,
    cte_map: std.StringHashMap(MaterializedRel),
    outer_bindings: []const expr_mod.ColumnBinding = &.{},
    lock_ctx: ?*anyopaque = null,
    lock_hook: ?LockHook = null,
    max_cte_iterations: i64 = 100_000,
    max_cte_rows: i64 = 1_000_000,
    query_memory_bytes: i64 = 64 * 1024 * 1024,
    query_temp_dir: ?[]const u8 = null,
    profile: ?*result_mod.QueryProfile = null,

    pub fn init(
        allocator: std.mem.Allocator,
        lsm: *lsm_mod.LSMTree,
        catalog: *Catalog,
        overlay: *TxOverlay,
        snapshot: u64,
        session: *functions.SessionInfo,
        user_vars: *std.StringHashMap(Value),
    ) Executor {
        return .{
            .allocator = allocator,
            .lsm = lsm,
            .catalog = catalog,
            .overlay = overlay,
            .snapshot = snapshot,
            .session = session,
            .user_vars = user_vars,
            .cte_map = std.StringHashMap(MaterializedRel).init(allocator),
        };
    }

    pub fn deinit(self: *Executor) void {
        var it = self.cte_map.iterator();
        while (it.next()) |kv| {
            self.allocator.free(kv.key_ptr.*);
            kv.value_ptr.deinit(self.allocator);
        }
        self.cte_map.deinit();
    }

    fn acquireLock(self: *Executor, kind: LockRequestKind, key: []const u8, wait_policy: ast.LockWaitPolicy) !bool {
        if (self.lock_hook) |hook| {
            return hook(self.lock_ctx.?, kind, key, wait_policy);
        }
        return true;
    }

    pub fn executeStatement(self: *Executor, stmt: ast.Statement) anyerror!ExecResult {
        return switch (stmt) {
            .query => |q| self.execQuery(&q),
            .insert => |ins| self.execInsert(&ins),
            .update => |upd| self.execUpdate(&upd),
            .delete => |del| self.execDelete(&del),
            .create_table => |ct| self.execCreateTable(&ct),
            .drop_table => |dt| self.execDropTable(&dt),
            .rename_table => |pairs| self.execRenameTable(pairs),
            .alter_table => |at| self.execAlterTable(&at),
            .create_index => |ci| self.execCreateIndex(&ci),
            .drop_index => |di| self.execDropIndex(&di),
            .alter_index => |ai| self.execAlterIndex(ai.name, ai.rename_to, ai.rebuild, ai.if_exists),
            .create_view => |cv| self.execCreateView(&cv),
            .drop_view => |dv| self.execDropView(dv.schema, dv.name, dv.if_exists),
            .alter_view => |av| self.execAlterView(av.name, av.rename_to, av.query_sql, av.if_exists),
            .create_trigger => |ct| self.execCreateTrigger(&ct),
            .drop_trigger => |dt| self.execDropTrigger(dt.schema, dt.name, dt.if_exists),
            .create_database => |cd| self.execCreateDatabase(cd.name, cd.if_not_exists),
            .drop_database => |dd| self.execDropDatabase(dd.name, dd.if_exists, dd.cascade),
            .analyze => |tbl| self.execAnalyze(tbl),
            .vacuum => blk: {
                try self.lsm.compactRange();
                break :blk ExecResult.init(self.allocator);
            },
            .pragma => |pr| self.execPragma(&pr),
            .show => |sh| self.execShow(sh),
            .describe_table => |dt| self.execDescribeTable(dt.schema, dt.table, dt.pattern),
            .explain => |ex| self.execExplain(ex.analyze, ex.inner),
            .use_schema => |sc| blk: {
                const lower = try Catalog.lowerDup(self.allocator, sc);
                defer self.allocator.free(lower);
                if (!self.catalog.namespaces.contains(lower) and !std.mem.eql(u8, lower, "main") and !std.mem.eql(u8, lower, "public")) {
                    return error.SchemaNotFound;
                }
                break :blk ExecResult.init(self.allocator);
            },
            .set_vars => |assigns| blk: {
                for (assigns) |a| {
                    if (a.scope == .user_var) {
                        var ev = try self.evalExprSimple(a.value, &.{});
                        if (self.user_vars.getPtr(a.name)) |ptr| {
                            ptr.deinit(self.user_vars.allocator);
                            ptr.* = try ev.clone(self.user_vars.allocator);
                            ev.deinit(self.allocator);
                        } else {
                            try self.user_vars.put(try self.user_vars.allocator.dupe(u8, a.name), try ev.clone(self.user_vars.allocator));
                            ev.deinit(self.allocator);
                        }
                    }
                }
                break :blk ExecResult.init(self.allocator);
            },
            else => ExecResult.init(self.allocator),
        };
    }

    fn evalExprSimple(self: *Executor, e: *const ast.Expr, bindings: []const expr_mod.ColumnBinding) anyerror!Value {
        const ctx = expr_mod.EvalContext{
            .allocator = self.allocator,
            .bindings = bindings,
            .outer_bindings = self.outer_bindings,
            .params = self.params,
            .session = self.session,
            .user_vars = self.user_vars,
            .subquery_ctx = self,
            .subquery_fn = subqueryEvalThunk,
            .catalog = self.catalog,
        };
        return expr_mod.evalExpr(&ctx, e);
    }

    fn describeViewThunk(ctx_ptr: ?*anyopaque, view_canon: []const u8, allocator: std.mem.Allocator) anyerror![]result_mod.ResultColumn {
        const self: *Executor = @ptrCast(@alignCast(ctx_ptr.?));
        const vw = self.catalog.views.getPtr(view_canon) orelse return error.TableNotFound;
        var parsed = try parser.parse(allocator, vw.query_sql, .{ .dialect = vw.definition_dialect });
        defer parsed.deinit();
        var vr = try self.executeStatement(parsed.stmt);
        defer vr.deinit();
        const out = try allocator.alloc(result_mod.ResultColumn, vr.columns.items.len);
        errdefer allocator.free(out);
        for (vr.columns.items, 0..) |c, i| {
            out[i] = try c.clone(allocator);
            if (i < vw.columns.items.len) {
                allocator.free(out[i].name);
                out[i].name = try allocator.dupe(u8, vw.columns.items[i]);
            }
        }
        return out;
    }

    fn subqueryEvalThunk(ctx_ptr: *anyopaque, query: *const ast.QueryStmt) anyerror!expr_mod.SubqueryResult {
        const self: *Executor = @ptrCast(@alignCast(ctx_ptr));
        var qr = try self.execQuery(query);
        defer {
            for (qr.columns.items) |*c| c.deinit(self.allocator);
            qr.columns.deinit(self.allocator);
            if (qr.commit_position) |cp| self.allocator.free(cp);
        }
        return .{ .rows = qr.rows, .allocator = self.allocator };
    }

    // ========================================================================
    // DDL Execution
    // ========================================================================

    fn execCreateTable(self: *Executor, stmt: *const ast.CreateTableStmt) !ExecResult {
        _ = try self.acquireLock(.catalog_exclusive, "catalog", .wait);
        const canon = try Catalog.canonicalName(self.allocator, stmt.schema, stmt.name, self.session.current_schema);
        defer self.allocator.free(canon);

        if (self.catalog.tables.contains(canon)) {
            if (stmt.if_not_exists) return ExecResult.init(self.allocator);
            return error.TableAlreadyExists;
        }

        // CREATE TABLE t LIKE src
        if (stmt.like_table) |src_name| {
            const src_canon = try Catalog.canonicalName(self.allocator, stmt.like_schema, src_name, self.session.current_schema);
            defer self.allocator.free(src_canon);
            const src = self.catalog.getTable(src_canon) orelse return error.TableNotFound;
            var copy = try src.clone(self.allocator);
            errdefer copy.deinit(self.allocator);
            // MySQL/slopdb CREATE TABLE ... LIKE does not copy foreign keys
            for (copy.foreign_keys.items) |*fk| fk.deinit(self.allocator);
            copy.foreign_keys.clearRetainingCapacity();
            self.allocator.free(copy.name);
            copy.name = try self.allocator.dupe(u8, canon);
            copy.id = if (stmt.temporary) self.catalog.allocTempId() else self.catalog.allocObjectId();
            copy.temporary = stmt.temporary;

            // Collect and clone secondary indexes from source table (unique, prefix, fulltext)
            var new_indexes: std.ArrayList(IndexInfo) = .empty;
            defer {
                for (new_indexes.items) |*ni| ni.deinit(self.allocator);
                new_indexes.deinit(self.allocator);
            }
            var iit = self.catalog.indexes.valueIterator();
            while (iit.next()) |sidx| {
                if (!std.ascii.eqlIgnoreCase(sidx.table_name, src.name)) continue;
                var ic = try sidx.clone(self.allocator);
                errdefer ic.deinit(self.allocator);
                const disp = try self.allocator.dupe(u8, sidx.sqlName());
                if (ic.display_name) |old_dn| self.allocator.free(old_dn);
                ic.display_name = disp;
                self.allocator.free(ic.name);
                ic.name = try std.fmt.allocPrint(self.allocator, "{s}__{s}", .{ canon, disp });
                self.allocator.free(ic.table_name);
                ic.table_name = try self.allocator.dupe(u8, canon);
                ic.id = if (stmt.temporary) self.catalog.allocTempId() else self.catalog.allocObjectId();
                ic.temporary = stmt.temporary;
                try new_indexes.append(self.allocator, ic);
            }

            try self.catalog.tables.put(try self.allocator.dupe(u8, canon), copy);
            for (new_indexes.items) |*ni| {
                const ik = try self.allocator.dupe(u8, ni.name);
                try self.catalog.indexes.put(ik, ni.*);
            }
            new_indexes.clearRetainingCapacity();
            self.catalog_dirty = true;
            return ExecResult.init(self.allocator);
        }

        // CREATE TABLE t AS SELECT ...
        if (stmt.as_query) |aq| {
            var qres = try self.execQuery(aq);
            defer qres.deinit();

            const tid = if (stmt.temporary) self.catalog.allocTempId() else self.catalog.allocObjectId();
            var tbl = TableInfo{
                .id = tid,
                .name = try self.allocator.dupe(u8, canon),
                .temporary = stmt.temporary,
                .columns = .empty,
                .pk_columns = .empty,
                .unique_constraints = .empty,
                .check_constraints = .empty,
                .foreign_keys = .empty,
                .definition_dialect = self.session.dialect,
            };
            errdefer tbl.deinit(self.allocator);
            for (qres.columns.items) |rc| {
                const decl = try self.allocator.dupe(u8, rc.type_spec.declared_sql);
                var ts = rc.type_spec;
                ts.declared_sql = decl;
                try tbl.columns.append(self.allocator, .{
                    .name = try self.allocator.dupe(u8, rc.name),
                    .type_spec = ts,
                    .declared_sql = decl,
                    .enum_values = .empty,
                });
            }
            // Validate column CHECK expressions and Foreign Key target uniqueness
        for (stmt.columns) |cd| {
            if (cd.check_expr) |ce| try validateCheckExprOnTable(&tbl, ce);
        }
        for (tbl.foreign_keys.items) |*fk| {
            const ref_tbl: ?*const TableInfo = if (std.ascii.eqlIgnoreCase(fk.ref_table, tbl.name))
                &tbl
            else
                self.catalog.getTable(fk.ref_table);
            if (ref_tbl) |rt| {
                if (fk.ref_columns.items.len == 0) {
                    if (rt.pk_columns.items.len != fk.columns.items.len) return error.ForeignKeyConstraintViolation;
                    for (rt.pk_columns.items) |pkc| {
                        try fk.ref_columns.append(self.allocator, try self.allocator.dupe(u8, pkc));
                    }
                } else {
                    if (!self.tableHasUniqueKeyForCols(rt, fk.ref_columns.items)) {
                        return error.ForeignKeyConstraintViolation;
                    }
                }
            }
        }

        const tkey = try self.allocator.dupe(u8, canon);
            try self.catalog.tables.put(tkey, tbl);
            self.catalog_dirty = true;

            const tbl_ptr = self.catalog.getTable(canon).?;
            var rowid: i64 = 1;
            for (qres.rows.items) |row| {
                const rk = try tbl_ptr.encodeRowKey(self.allocator, row, rowid, self.catalog.collation);
                defer self.allocator.free(rk);
                const rv = try value_mod.encodeRow(self.allocator, row);
                defer self.allocator.free(rv);
                try self.overlay.put(rk, rv, stmt.temporary);
                rowid += 1;
            }
            return ExecResult.init(self.allocator);
        }

        const tid = if (stmt.temporary) self.catalog.allocTempId() else self.catalog.allocObjectId();
        var tbl = TableInfo{
            .id = tid,
            .name = try self.allocator.dupe(u8, canon),
            .temporary = stmt.temporary,
            .columns = .empty,
            .pk_columns = .empty,
            .unique_constraints = .empty,
            .check_constraints = .empty,
            .foreign_keys = .empty,
            .default_collation = stmt.default_collation,
            .on_commit = stmt.on_commit,
            .definition_dialect = self.session.dialect,
        };
        errdefer tbl.deinit(self.allocator);

        var pk_declared = false;
        for (stmt.columns) |cd| {
            // Check duplicate column name
            if (tbl.findColumnIndex(cd.name) != null) return error.DuplicateColumn;
            const decl = try self.allocator.dupe(u8, cd.type_spec.declared_sql);
            var ts = cd.type_spec;
            ts.declared_sql = decl;
            var evs: std.ArrayList([]u8) = .empty;
            for (cd.enum_values) |ev| try evs.append(self.allocator, try self.allocator.dupe(u8, ev));

            if (cd.primary_key) {
                if (pk_declared) return error.DuplicatePrimaryKey;
                pk_declared = true;
                try tbl.pk_columns.append(self.allocator, try self.allocator.dupe(u8, cd.name));
            }
            if (cd.autoincrement) {
                if (!cd.primary_key or (cd.type_spec.col_type != .integer and cd.type_spec.col_type != .unsigned)) {
                    return error.InvalidAutoIncrement;
                }
            }
            if (cd.default_expr) |de| {
                if (exprHasColumnRef(de) or exprHasSubquery(de)) return error.InvalidDefault;
            }
            if (cd.fk) |fk_def| {
                if (stmt.temporary) return error.ForeignKeyOnTempTable;
                if ((fk_def.on_delete == .set_null or fk_def.on_update == .set_null) and (cd.not_null or cd.primary_key)) {
                    return error.ForeignKeyConstraintViolation;
                }
                try tbl.foreign_keys.append(self.allocator, try self.buildForeignKeyInfo(fk_def));
            }

            try tbl.columns.append(self.allocator, .{
                .name = try self.allocator.dupe(u8, cd.name),
                .type_spec = ts,
                .declared_sql = decl,
                .not_null = cd.not_null or cd.primary_key,
                .primary_key = cd.primary_key,
                .autoincrement = cd.autoincrement,
                .unique = cd.unique,
                .default_sql = if (cd.default_sql) |ds| try self.allocator.dupe(u8, ds) else null,
                .check_sql = if (cd.check_sql) |cs| try self.allocator.dupe(u8, cs) else null,
                .collation = cd.collation,
                .enum_values = evs,
            });
        }

        // Table-level constraints
        var pending_indexes: std.ArrayList(ast.TableConstraint) = .empty;
        defer pending_indexes.deinit(self.allocator);

        for (stmt.constraints) |con| {
            switch (con) {
                .primary_key => |pk| {
                    if (pk_declared) return error.DuplicatePrimaryKey;
                    pk_declared = true;
                    for (pk.columns) |cname| {
                        const cidx = tbl.findColumnIndex(cname) orelse return error.ColumnNotFound;
                        for (tbl.pk_columns.items) |prev_pk| {
                            if (std.ascii.eqlIgnoreCase(prev_pk, tbl.columns.items[cidx].name)) return error.DuplicatePrimaryKey;
                        }
                        tbl.columns.items[cidx].primary_key = true;
                        tbl.columns.items[cidx].not_null = true;
                        try tbl.pk_columns.append(self.allocator, try self.allocator.dupe(u8, tbl.columns.items[cidx].name));
                    }
                },
                .unique => |u| {
                    var uc = catalog_mod.UniqueConstraintInfo{
                        .name = if (u.name) |n| try self.allocator.dupe(u8, n) else null,
                        .columns = .empty,
                    };
                    for (u.columns) |ic| {
                        const cidx = tbl.findColumnIndex(ic.name) orelse return error.ColumnNotFound;
                        try uc.columns.append(self.allocator, try self.allocator.dupe(u8, tbl.columns.items[cidx].name));
                    }
                    try tbl.unique_constraints.append(self.allocator, uc);
                    try pending_indexes.append(self.allocator, con);
                },
                .check => |chk| {
                    try validateCheckExprOnTable(&tbl, chk.expr);
                    try tbl.check_constraints.append(self.allocator, .{
                        .name = if (chk.name) |n| try self.allocator.dupe(u8, n) else null,
                        .sql_text = try self.allocator.dupe(u8, chk.sql_text),
                    });
                },
                .foreign_key => |fk_def| {
                    if (stmt.temporary) return error.ForeignKeyOnTempTable;
                    var fki = try self.buildForeignKeyInfo(fk_def);
                    errdefer fki.deinit(self.allocator);
                    for (fki.columns.items) |cn| {
                        const cidx = tbl.findColumnIndex(cn) orelse return error.ColumnNotFound;
                        if ((fki.on_delete == .set_null or fki.on_update == .set_null) and tbl.columns.items[cidx].not_null) {
                            return error.ForeignKeyConstraintViolation;
                        }
                    }
                    try tbl.foreign_keys.append(self.allocator, fki);
                },
                .index => {
                    try pending_indexes.append(self.allocator, con);
                },
            }
        }

        // Validate column CHECK expressions and Foreign Key target uniqueness
        for (stmt.columns) |cd| {
            if (cd.check_expr) |ce| try validateCheckExprOnTable(&tbl, ce);
        }
        for (tbl.foreign_keys.items) |*fk| {
            const ref_tbl: ?*const TableInfo = if (std.ascii.eqlIgnoreCase(fk.ref_table, tbl.name))
                &tbl
            else
                self.catalog.getTable(fk.ref_table);
            if (ref_tbl) |rt| {
                if (fk.ref_columns.items.len == 0) {
                    if (rt.pk_columns.items.len != fk.columns.items.len) return error.ForeignKeyConstraintViolation;
                    for (rt.pk_columns.items) |pkc| {
                        try fk.ref_columns.append(self.allocator, try self.allocator.dupe(u8, pkc));
                    }
                } else {
                    if (!self.tableHasUniqueKeyForCols(rt, fk.ref_columns.items)) {
                        return error.ForeignKeyConstraintViolation;
                    }
                }
            }
        }

        const tkey = try self.allocator.dupe(u8, canon);
        try self.catalog.tables.put(tkey, tbl);
        self.catalog_dirty = true;

        // Create inline UNIQUE/INDEX/FULLTEXT indexes
        for (pending_indexes.items, 0..) |con, idx_i| {
            switch (con) {
                .unique => |u| {
                    const iname = if (u.name) |n| try self.allocator.dupe(u8, n) else try std.fmt.allocPrint(self.allocator, "{s}_uniq_{d}_idx", .{ canon, idx_i + 1 });
                    defer self.allocator.free(iname);
                    try self.registerIndex(iname, canon, u.columns, true, true, false, &.{}, stmt.temporary);
                },
                .index => |ix| {
                    const iname = if (ix.name) |n| try self.allocator.dupe(u8, n) else try std.fmt.allocPrint(self.allocator, "{s}_idx_{d}", .{ canon, idx_i + 1 });
                    defer self.allocator.free(iname);
                    try self.registerIndex(iname, canon, ix.columns, false, false, ix.fulltext, ix.with_options, stmt.temporary);
                },
                else => {},
            }
        }

        // Create auto-indexes for inline column UNIQUE constraints
        const tbl_ptr = self.catalog.getTable(canon).?;
        for (tbl_ptr.columns.items) |c| {
            if (c.unique and !c.primary_key) {
                const iname = try std.fmt.allocPrint(self.allocator, "{s}_{s}_uniq_idx", .{ canon, c.name });
                defer self.allocator.free(iname);
                const spec = [_]ast.IndexColSpec{.{ .name = c.name }};
                try self.registerIndex(iname, canon, &spec, true, true, false, &.{}, stmt.temporary);
            }
        }

        return ExecResult.init(self.allocator);
    }

    fn buildForeignKeyInfo(self: *Executor, fk: ast.ForeignKeyDef) !catalog_mod.ForeignKeyInfo {
        const ref_canon = try Catalog.canonicalName(self.allocator, fk.ref_schema, fk.ref_table, self.session.current_schema);
        errdefer self.allocator.free(ref_canon);

        var cols: std.ArrayList([]u8) = .empty;
        for (fk.columns) |c| try cols.append(self.allocator, try self.allocator.dupe(u8, c));
        var rcols: std.ArrayList([]u8) = .empty;
        for (fk.ref_columns) |c| try rcols.append(self.allocator, try self.allocator.dupe(u8, c));
        return .{
            .name = if (fk.name) |n| try self.allocator.dupe(u8, n) else null,
            .columns = cols,
            .ref_table = ref_canon,
            .ref_columns = rcols,
            .on_delete = fk.on_delete,
            .on_update = fk.on_update,
            .deferrable = fk.deferrable,
            .initially_deferred = fk.initially_deferred,
        };
    }

    fn registerIndex(
        self: *Executor,
        idx_name: []const u8,
        table_canon: []const u8,
        col_specs: []const ast.IndexColSpec,
        unique: bool,
        auto: bool,
        is_fulltext: bool,
        with_opts: []const ast.KeyValueOption,
        temporary: bool,
    ) !void {
        const tbl = self.catalog.getTable(table_canon) orelse return error.TableNotFound;
        const idx_canon = try Catalog.lowerDup(self.allocator, idx_name);
        errdefer self.allocator.free(idx_canon);

        var cols: std.ArrayList([]u8) = .empty;
        var pfxs: std.ArrayList(usize) = .empty;
        for (col_specs) |cs| {
            const cidx = tbl.findColumnIndex(cs.name) orelse return error.ColumnNotFound;
            try cols.append(self.allocator, try self.allocator.dupe(u8, tbl.columns.items[cidx].name));
            try pfxs.append(self.allocator, cs.prefix_len orelse 0);
        }

        const ft_cfg = if (is_fulltext) try fulltext.Config.fromOptions(self.allocator, with_opts) else fulltext.Config{};

        const idx_info = IndexInfo{
            .id = if (temporary) self.catalog.allocTempId() else self.catalog.allocObjectId(),
            .name = try self.allocator.dupe(u8, idx_canon),
            .table_name = try self.allocator.dupe(u8, table_canon),
            .columns = cols,
            .prefix_lens = pfxs,
            .unique = unique,
            .auto = auto,
            .fulltext = is_fulltext,
            .fulltext_cfg = ft_cfg,
            .temporary = temporary,
        };
        try self.catalog.indexes.put(idx_canon, idx_info);
        self.catalog_dirty = true;
    }

    fn execDropTable(self: *Executor, stmt: *const ast.DropTableStmt) !ExecResult {
        _ = try self.acquireLock(.catalog_exclusive, "catalog", .wait);
        const canon = try Catalog.canonicalName(self.allocator, stmt.schema, stmt.name, self.session.current_schema);
        defer self.allocator.free(canon);

        const tbl = self.catalog.getTable(canon) orelse {
            if (stmt.if_exists) return ExecResult.init(self.allocator);
            return error.TableNotFound;
        };

        // Check if another table references this table via FK
        if (!stmt.cascade) {
            var tit = self.catalog.tables.valueIterator();
            while (tit.next()) |other| {
                if (std.mem.eql(u8, other.name, canon)) continue;
                for (other.foreign_keys.items) |fk| {
                    if (std.ascii.eqlIgnoreCase(fk.ref_table, canon)) return error.ForeignKeyConstraintViolation;
                }
            }
        }

        // Delete all rows
        try self.deleteRangeInOverlay(&tbl.rowPrefix(), &tbl.rowRangeEnd(), tbl.temporary);

        // Delete associated indexes & their entries
        var idx_to_drop: std.ArrayList([]u8) = .empty;
        defer {
            for (idx_to_drop.items) |k| self.allocator.free(k);
            idx_to_drop.deinit(self.allocator);
        }
        var iit = self.catalog.indexes.iterator();
        while (iit.next()) |kv| {
            if (std.ascii.eqlIgnoreCase(kv.value_ptr.table_name, canon)) {
                try self.deleteRangeInOverlay(&kv.value_ptr.indexPrefix(), &kv.value_ptr.indexRangeEnd(), kv.value_ptr.temporary);
                try idx_to_drop.append(self.allocator, try self.allocator.dupe(u8, kv.key_ptr.*));
            }
        }
        for (idx_to_drop.items) |ik| {
            if (self.catalog.indexes.fetchRemove(ik)) |rem| {
                self.allocator.free(rem.key);
                var iv = rem.value;
                iv.deinit(self.allocator);
            }
        }

        // Remove table from catalog
        if (self.catalog.tables.fetchRemove(canon)) |rem| {
            self.allocator.free(rem.key);
            var tv = rem.value;
            tv.deinit(self.allocator);
        }
        self.catalog_dirty = true;
        return ExecResult.init(self.allocator);
    }

    fn deleteRangeInOverlay(self: *Executor, lower: []const u8, upper: []const u8, no_wal: bool) !void {
        var rows = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, lower, upper);
        defer {
            for (rows.items) |kv| {
                self.allocator.free(kv.key);
                self.allocator.free(kv.value);
            }
            rows.deinit(self.allocator);
        }
        for (rows.items) |kv| {
            try self.overlay.delete(kv.key, no_wal);
        }
    }

    fn execRenameTable(self: *Executor, pairs: []const ast.RenameTablePair) !ExecResult {
        _ = try self.acquireLock(.catalog_exclusive, "catalog", .wait);
        for (pairs) |pair| {
            const old_c = try Catalog.canonicalName(self.allocator, pair.old_schema, pair.old_name, self.session.current_schema);
            defer self.allocator.free(old_c);
            const new_c = try Catalog.canonicalName(self.allocator, pair.new_schema, pair.new_name, self.session.current_schema);
            defer self.allocator.free(new_c);
            try self.renameTableInternal(old_c, new_c);
        }
        return ExecResult.init(self.allocator);
    }

    fn renameTableInternal(self: *Executor, old_canon: []const u8, new_canon: []const u8) !void {
        if (self.catalog.tables.contains(new_canon)) return error.TableAlreadyExists;
        const removed = self.catalog.tables.fetchRemove(old_canon) orelse return error.TableNotFound;
        self.allocator.free(removed.key);
        var tbl = removed.value;
        self.allocator.free(tbl.name);
        tbl.name = try self.allocator.dupe(u8, new_canon);
        try self.catalog.tables.put(try self.allocator.dupe(u8, new_canon), tbl);

        // Update indexes & foreign keys pointing to old_canon
        var iit = self.catalog.indexes.valueIterator();
        while (iit.next()) |idx| {
            if (std.ascii.eqlIgnoreCase(idx.table_name, old_canon)) {
                self.allocator.free(idx.table_name);
                idx.table_name = try self.allocator.dupe(u8, new_canon);
            }
        }
        var tit = self.catalog.tables.valueIterator();
        while (tit.next()) |t| {
            for (t.foreign_keys.items) |*fk| {
                if (std.ascii.eqlIgnoreCase(fk.ref_table, old_canon)) {
                    self.allocator.free(fk.ref_table);
                    fk.ref_table = try self.allocator.dupe(u8, new_canon);
                }
            }
        }
        var trit = self.catalog.triggers.valueIterator();
        while (trit.next()) |tr| {
            if (std.ascii.eqlIgnoreCase(tr.table_name, old_canon)) {
                self.allocator.free(tr.table_name);
                tr.table_name = try self.allocator.dupe(u8, new_canon);
            }
        }
        self.catalog_dirty = true;
    }

    fn execAlterTable(self: *Executor, stmt: *const ast.AlterTableStmt) !ExecResult {
        _ = try self.acquireLock(.catalog_exclusive, "catalog", .wait);
        var cur_canon = try Catalog.canonicalName(self.allocator, stmt.schema, stmt.name, self.session.current_schema);
        defer self.allocator.free(cur_canon);

        if (!self.catalog.tables.contains(cur_canon)) {
            if (stmt.if_exists) return ExecResult.init(self.allocator);
            return error.TableNotFound;
        }

        for (stmt.actions) |act| {
            switch (act) {
                .noop => {},
                .rename_table => |new_name| {
                    const new_c = try Catalog.canonicalName(self.allocator, stmt.schema, new_name, self.session.current_schema);
                    defer self.allocator.free(new_c);
                    try self.renameTableInternal(cur_canon, new_c);
                    self.allocator.free(cur_canon);
                    cur_canon = try self.allocator.dupe(u8, new_c);
                },
                .rename_column => |rc| {
                    const tbl = self.catalog.getTableMut(cur_canon) orelse return error.TableNotFound;
                    const cidx = tbl.findColumnIndex(rc.old_name) orelse return error.ColumnNotFound;
                    if (tbl.findColumnIndex(rc.new_name) != null) return error.DuplicateColumn;
                    self.allocator.free(tbl.columns.items[cidx].name);
                    tbl.columns.items[cidx].name = try self.allocator.dupe(u8, rc.new_name);
                    for (tbl.pk_columns.items) |*pk| {
                        if (std.ascii.eqlIgnoreCase(pk.*, rc.old_name)) {
                            self.allocator.free(pk.*);
                            pk.* = try self.allocator.dupe(u8, rc.new_name);
                        }
                    }
                    var iit = self.catalog.indexes.valueIterator();
                    while (iit.next()) |idx| {
                        if (std.ascii.eqlIgnoreCase(idx.table_name, cur_canon)) {
                            for (idx.columns.items) |*ic| {
                                if (std.ascii.eqlIgnoreCase(ic.*, rc.old_name)) {
                                    self.allocator.free(ic.*);
                                    ic.* = try self.allocator.dupe(u8, rc.new_name);
                                }
                            }
                        }
                    }
                    // Also update foreign keys on this table and all child tables referencing cur_canon!
                    var tit = self.catalog.tables.valueIterator();
                    while (tit.next()) |ot| {
                        for (ot.foreign_keys.items) |*fk| {
                            if (std.ascii.eqlIgnoreCase(ot.name, cur_canon)) {
                                for (fk.columns.items) |*fc| {
                                    if (std.ascii.eqlIgnoreCase(fc.*, rc.old_name)) {
                                        self.allocator.free(fc.*);
                                        fc.* = try self.allocator.dupe(u8, rc.new_name);
                                    }
                                }
                            }
                            if (std.ascii.eqlIgnoreCase(fk.ref_table, cur_canon)) {
                                for (fk.ref_columns.items) |*rfc| {
                                    if (std.ascii.eqlIgnoreCase(rfc.*, rc.old_name)) {
                                        self.allocator.free(rfc.*);
                                        rfc.* = try self.allocator.dupe(u8, rc.new_name);
                                    }
                                }
                            }
                        }
                    }
                    self.catalog_dirty = true;
                },
                .rename_index => |ri| {
                    const old_k = try Catalog.lowerDup(self.allocator, ri.old_name);
                    defer self.allocator.free(old_k);
                    const new_k = try Catalog.lowerDup(self.allocator, ri.new_name);
                    defer self.allocator.free(new_k);
                    if (self.catalog.indexes.fetchRemove(old_k)) |rem| {
                        self.allocator.free(rem.key);
                        var idx = rem.value;
                        self.allocator.free(idx.name);
                        idx.name = try self.allocator.dupe(u8, new_k);
                        try self.catalog.indexes.put(try self.allocator.dupe(u8, new_k), idx);
                        self.catalog_dirty = true;
                    } else return error.IndexNotFound;
                },
                .rename_constraint => |rc| {
                    const tbl = self.catalog.getTableMut(cur_canon) orelse return error.TableNotFound;
                    var renamed = false;
                    for (tbl.check_constraints.items) |*chk| {
                        if (chk.name) |n| {
                            if (std.ascii.eqlIgnoreCase(n, rc.old_name)) {
                                self.allocator.free(n);
                                chk.name = try self.allocator.dupe(u8, rc.new_name);
                                renamed = true;
                                break;
                            }
                        }
                    }
                    if (!renamed) {
                        for (tbl.unique_constraints.items) |*uc| {
                            if (uc.name) |n| {
                                if (std.ascii.eqlIgnoreCase(n, rc.old_name)) {
                                    self.allocator.free(n);
                                    uc.name = try self.allocator.dupe(u8, rc.new_name);
                                    renamed = true;
                                    break;
                                }
                            }
                        }
                        if (renamed) {
                            const old_ik = try Catalog.lowerDup(self.allocator, rc.old_name);
                            defer self.allocator.free(old_ik);
                            if (self.catalog.indexes.fetchRemove(old_ik)) |rem| {
                                self.allocator.free(rem.key);
                                var idx = rem.value;
                                const new_ik = try Catalog.lowerDup(self.allocator, rc.new_name);
                                self.allocator.free(idx.name);
                                idx.name = try self.allocator.dupe(u8, new_ik);
                                try self.catalog.indexes.put(new_ik, idx);
                            }
                        }
                    }
                    if (!renamed) {
                        for (tbl.foreign_keys.items) |*fk| {
                            if (fk.name) |n| {
                                if (std.ascii.eqlIgnoreCase(n, rc.old_name)) {
                                    self.allocator.free(n);
                                    fk.name = try self.allocator.dupe(u8, rc.new_name);
                                    renamed = true;
                                    break;
                                }
                            }
                        }
                    }
                    if (!renamed) return error.ConstraintNotFound;
                    self.catalog_dirty = true;
                },
                .add_column => |ac| {
                    const tbl = self.catalog.getTableMut(cur_canon) orelse return error.TableNotFound;
                    if (tbl.findColumnIndex(ac.col.name) != null) {
                        if (ac.if_not_exists) continue;
                        return error.DuplicateColumn;
                    }
                    if (ac.col.default_expr) |de| {
                        if (exprHasColumnRef(de) or exprHasSubquery(de)) return error.InvalidDefault;
                    }
                    const old_ncols = tbl.columns.items.len;
                    const ins_pos: usize = if (ac.col.pos_first)
                        0
                    else if (ac.col.pos_after) |after_col| blk: {
                        const aidx = tbl.findColumnIndex(after_col) orelse return error.ColumnNotFound;
                        break :blk aidx + 1;
                    } else old_ncols;

                    const decl = try self.allocator.dupe(u8, ac.col.type_spec.declared_sql);
                    var ts = ac.col.type_spec;
                    ts.declared_sql = decl;
                    try tbl.columns.insert(self.allocator, ins_pos, .{
                        .name = try self.allocator.dupe(u8, ac.col.name),
                        .type_spec = ts,
                        .declared_sql = decl,
                        .not_null = ac.col.not_null,
                        .primary_key = ac.col.primary_key,
                        .autoincrement = ac.col.autoincrement,
                        .unique = ac.col.unique,
                        .default_sql = if (ac.col.default_sql) |ds| try self.allocator.dupe(u8, ds) else null,
                        .check_sql = if (ac.col.check_sql) |cs| try self.allocator.dupe(u8, cs) else null,
                        .collation = ac.col.collation,
                        .enum_values = .empty,
                    });
                    if (ac.col.check_expr) |ce| {
                        validateCheckExprOnTable(tbl, ce) catch |err| {
                            var bad_col = tbl.columns.orderedRemove(ins_pos);
                            bad_col.deinit(self.allocator);
                            return err;
                        };
                    }
                    var def_coerced: Value = .null_val;
                    defer def_coerced.deinit(self.allocator);
                    if (ac.col.default_expr) |de| {
                        var def_val = try self.evalExprSimple(de, &.{});
                        defer def_val.deinit(self.allocator);
                        def_coerced = try value_mod.coerceForColumn(self.allocator, def_val, ts, self.session.dialect);
                    }
                    const need_rewrite = (ins_pos < old_ncols) or (!def_coerced.isNull()) or ac.col.not_null;
                    if (need_rewrite) {
                        var existing = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, &tbl.rowPrefix(), &tbl.rowRangeEnd());
                        defer {
                            for (existing.items) |kv| {
                                self.allocator.free(kv.key);
                                self.allocator.free(kv.value);
                            }
                            existing.deinit(self.allocator);
                        }
                        if (ac.col.not_null and def_coerced.isNull() and existing.items.len > 0) {
                            return error.NotNullConstraintViolation;
                        }
                        for (existing.items) |kv| {
                            const old_row = try value_mod.decodeRow(self.allocator, kv.value, old_ncols);
                            defer value_mod.freeRow(self.allocator, old_row);
                            const new_row = try self.allocator.alloc(Value, old_ncols + 1);
                            @memset(new_row, .null_val);
                            defer value_mod.freeRow(self.allocator, new_row);
                            for (0..ins_pos) |k| new_row[k] = try old_row[k].clone(self.allocator);
                            new_row[ins_pos] = try def_coerced.clone(self.allocator);
                            for (ins_pos..old_ncols) |k| new_row[k + 1] = try old_row[k].clone(self.allocator);
                            const enc = try value_mod.encodeRow(self.allocator, new_row);
                            defer self.allocator.free(enc);
                            try self.overlay.put(kv.key, enc, tbl.temporary);
                        }
                    }
                    self.catalog_dirty = true;
                },
                .drop_column => |dc| {
                    const tbl = self.catalog.getTableMut(cur_canon) orelse return error.TableNotFound;
                    const cidx = tbl.findColumnIndex(dc.name) orelse {
                        if (dc.if_exists) continue;
                        return error.ColumnNotFound;
                    };
                    if (tbl.columns.items.len <= 1) return error.CannotDropLastColumn;
                    const dropped_name = try self.allocator.dupe(u8, tbl.columns.items[cidx].name);
                    defer self.allocator.free(dropped_name);

                    // Check & handle dependencies: child FKs, views, triggers
                    try self.checkAndCascadeDropColumnDeps(cur_canon, dropped_name, dc.cascade);

                    // Drop any indexes referencing this column
                    var idxs_to_drop: std.ArrayList([]u8) = .empty;
                    defer {
                        for (idxs_to_drop.items) |k| self.allocator.free(k);
                        idxs_to_drop.deinit(self.allocator);
                    }
                    var iit = self.catalog.indexes.iterator();
                    while (iit.next()) |kv| {
                        if (!std.ascii.eqlIgnoreCase(kv.value_ptr.table_name, cur_canon)) continue;
                        for (kv.value_ptr.columns.items) |ic| {
                            if (std.ascii.eqlIgnoreCase(ic, dropped_name)) {
                                try idxs_to_drop.append(self.allocator, try self.allocator.dupe(u8, kv.key_ptr.*));
                                break;
                            }
                        }
                    }
                    for (idxs_to_drop.items) |ik| {
                        if (self.catalog.indexes.fetchRemove(ik)) |rem| {
                            try self.deleteRangeInOverlay(&rem.value.indexPrefix(), &rem.value.indexRangeEnd(), rem.value.temporary);
                            self.allocator.free(rem.key);
                            var iv = rem.value;
                            iv.deinit(self.allocator);
                        }
                    }

                    // Remove from pk_columns if present
                    var pk_changed = false;
                    var pi: usize = 0;
                    while (pi < tbl.pk_columns.items.len) {
                        if (std.ascii.eqlIgnoreCase(tbl.pk_columns.items[pi], dropped_name)) {
                            self.allocator.free(tbl.pk_columns.orderedRemove(pi));
                            pk_changed = true;
                        } else pi += 1;
                    }
                    if (pk_changed and tbl.pk_columns.items.len == 0) {
                        for (tbl.columns.items) |*c| c.primary_key = false;
                    }

                    // Rewrite rows dropping column cidx (and re-key if PK changed!)
                    var existing = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, &tbl.rowPrefix(), &tbl.rowRangeEnd());
                    defer {
                        for (existing.items) |kv| {
                            self.allocator.free(kv.key);
                            self.allocator.free(kv.value);
                        }
                        existing.deinit(self.allocator);
                    }
                    const old_ncols = tbl.columns.items.len;
                    var rem = tbl.columns.orderedRemove(cidx);
                    rem.deinit(self.allocator);
                    for (existing.items) |kv| {
                        const old_row = try value_mod.decodeRow(self.allocator, kv.value, old_ncols);
                        defer value_mod.freeRow(self.allocator, old_row);
                        const new_row = try self.allocator.alloc(Value, old_ncols - 1);
                        defer value_mod.freeRow(self.allocator, new_row);
                        var dst: usize = 0;
                        for (old_row, 0..) |v, src| {
                            if (src == cidx) continue;
                            new_row[dst] = try v.clone(self.allocator);
                            dst += 1;
                        }
                        const enc = try value_mod.encodeRow(self.allocator, new_row);
                        defer self.allocator.free(enc);
                        if (pk_changed) {
                            try self.overlay.delete(kv.key, tbl.temporary);
                            const rowid = if (tbl.pk_columns.items.len == 0) try self.catalog.nextAutoInc(tbl.name, null) else 0;
                            const nrk = try tbl.encodeRowKey(self.allocator, new_row, rowid, self.catalog.collation);
                            defer self.allocator.free(nrk);
                            try self.overlay.put(nrk, enc, tbl.temporary);
                        } else {
                            try self.overlay.put(kv.key, enc, tbl.temporary);
                        }
                    }
                    self.catalog_dirty = true;
                },
                .set_default => |sd| {
                    const tbl = self.catalog.getTableMut(cur_canon) orelse return error.TableNotFound;
                    const cidx = tbl.findColumnIndex(sd.col_name) orelse return error.ColumnNotFound;
                    if (exprHasColumnRef(sd.expr) or exprHasSubquery(sd.expr)) return error.InvalidDefault;
                    if (tbl.columns.items[cidx].default_sql) |old| self.allocator.free(old);
                    tbl.columns.items[cidx].default_sql = try self.allocator.dupe(u8, sd.sql_text);
                    self.catalog_dirty = true;
                },
                .drop_default => |cname| {
                    const tbl = self.catalog.getTableMut(cur_canon) orelse return error.TableNotFound;
                    const cidx = tbl.findColumnIndex(cname) orelse return error.ColumnNotFound;
                    if (tbl.columns.items[cidx].default_sql) |old| self.allocator.free(old);
                    tbl.columns.items[cidx].default_sql = null;
                    self.catalog_dirty = true;
                },
                .set_not_null => |cname| {
                    const tbl = self.catalog.getTableMut(cur_canon) orelse return error.TableNotFound;
                    const cidx = tbl.findColumnIndex(cname) orelse return error.ColumnNotFound;
                    var existing = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, &tbl.rowPrefix(), &tbl.rowRangeEnd());
                    defer {
                        for (existing.items) |kv| {
                            self.allocator.free(kv.key);
                            self.allocator.free(kv.value);
                        }
                        existing.deinit(self.allocator);
                    }
                    for (existing.items) |kv| {
                        const row = try value_mod.decodeRow(self.allocator, kv.value, tbl.columns.items.len);
                        defer value_mod.freeRow(self.allocator, row);
                        if (row[cidx].isNull()) return error.NotNullConstraintViolation;
                    }
                    tbl.columns.items[cidx].not_null = true;
                    self.catalog_dirty = true;
                },
                .drop_not_null => |cname| {
                    const tbl = self.catalog.getTableMut(cur_canon) orelse return error.TableNotFound;
                    const cidx = tbl.findColumnIndex(cname) orelse return error.ColumnNotFound;
                    if (tbl.columns.items[cidx].primary_key) return error.PrimaryKeyNotNull;
                    tbl.columns.items[cidx].not_null = false;
                    self.catalog_dirty = true;
                },
                .alter_column_type => |act_t| {
                    const tbl = self.catalog.getTableMut(cur_canon) orelse return error.TableNotFound;
                    const cidx = tbl.findColumnIndex(act_t.col_name) orelse return error.ColumnNotFound;
                    if (act_t.using_expr) |ue| {
                        try self.validateExprStatic(ue, null, tbl, tbl.name, false, false, null, &.{});
                    }
                    // Block modifying a column referenced by a child table foreign key!
                    if (self.isColumnReferencedByChildFk(cur_canon, tbl.columns.items[cidx].name)) {
                        return error.ForeignKeyConstraintViolation;
                    }
                    if (act_t.collation) |coll| {
                        tbl.columns.items[cidx].collation = coll;
                    }
                    if (act_t.type_spec.col_type != .unknown) {
                        const old_spec = tbl.columns.items[cidx].type_spec;
                        const new_decl = try self.allocator.dupe(u8, act_t.type_spec.declared_sql);
                        var new_spec = act_t.type_spec;
                        new_spec.declared_sql = new_decl;

                        const same_phys = (old_spec.col_type == new_spec.col_type);
                        const growing = (act_t.using_expr == null) and same_phys and (old_spec.max_len != null and new_spec.max_len != null and new_spec.max_len.? >= old_spec.max_len.?);
                        if ((!growing and !act_t.allow_existing) or act_t.using_expr != null) {
                            var existing = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, &tbl.rowPrefix(), &tbl.rowRangeEnd());
                            defer {
                                for (existing.items) |kv| {
                                    self.allocator.free(kv.key);
                                    self.allocator.free(kv.value);
                                }
                                existing.deinit(self.allocator);
                            }
                            for (existing.items) |kv| {
                                const row = try value_mod.decodeRow(self.allocator, kv.value, tbl.columns.items.len);
                                defer value_mod.freeRow(self.allocator, row);
                                var src_val: Value = if (act_t.using_expr) |ue| blk: {
                                    const binds = try self.buildRowBindings(tbl, tbl.name, row);
                                    defer self.allocator.free(binds);
                                    break :blk try self.evalExprSimple(ue, binds);
                                } else try row[cidx].clone(self.allocator);
                                defer src_val.deinit(self.allocator);
                                const coerced = try value_mod.coerceForColumn(self.allocator, src_val, new_spec, self.session.dialect);
                                row[cidx].deinit(self.allocator);
                                row[cidx] = coerced;
                                const enc = try value_mod.encodeRow(self.allocator, row);
                                defer self.allocator.free(enc);
                                try self.overlay.put(kv.key, enc, tbl.temporary);
                            }
                        }
                        self.allocator.free(tbl.columns.items[cidx].declared_sql);
                        tbl.columns.items[cidx].declared_sql = new_decl;
                        tbl.columns.items[cidx].type_spec = new_spec;
                    }
                    self.catalog_dirty = true;
                },
                .modify_column => |mc| {
                    try self.applyModifyOrChangeColumn(cur_canon, mc.name, mc);
                },
                .change_column => |cc| {
                    try self.applyModifyOrChangeColumn(cur_canon, cc.old_name, cc.new_col);
                },
                .add_constraint => |con| {
                    switch (con) {
                        .index => |ix| {
                            const iname = ix.name orelse "idx";
                            const ci = ast.CreateIndexStmt{
                                .name = iname,
                                .table_name = cur_canon,
                                .columns = ix.columns,
                                .fulltext = ix.fulltext,
                                .with_options = ix.with_options,
                            };
                            var r = try self.execCreateIndex(&ci);
                            r.deinit();
                        },
                        .unique => |u| {
                            const tbl = self.catalog.getTableMut(cur_canon) orelse return error.TableNotFound;
                            const iname = u.name orelse "uniq_idx";
                            var ucols: std.ArrayList([]u8) = .empty;
                            errdefer {
                                for (ucols.items) |c| self.allocator.free(c);
                                ucols.deinit(self.allocator);
                            }
                            for (u.columns) |ic| {
                                const cidx = tbl.findColumnIndex(ic.name) orelse return error.ColumnNotFound;
                                try ucols.append(self.allocator, try self.allocator.dupe(u8, tbl.columns.items[cidx].name));
                            }
                            const ci = ast.CreateIndexStmt{
                                .name = iname,
                                .table_name = cur_canon,
                                .columns = u.columns,
                                .unique = true,
                            };
                            var r = try self.execCreateIndex(&ci);
                            r.deinit();
                            const tbl2 = self.catalog.getTableMut(cur_canon).?;
                            try tbl2.unique_constraints.append(self.allocator, .{
                                .name = if (u.name) |n| try self.allocator.dupe(u8, n) else null,
                                .columns = ucols,
                            });
                            self.catalog_dirty = true;
                        },
                        .check => |chk| {
                            const tbl = self.catalog.getTableMut(cur_canon) orelse return error.TableNotFound;
                            try validateCheckExprOnTable(tbl, chk.expr);
                            // Validate all existing rows satisfy the new CHECK constraint!
                            var existing = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, &tbl.rowPrefix(), &tbl.rowRangeEnd());
                            defer {
                                for (existing.items) |kv| {
                                    self.allocator.free(kv.key);
                                    self.allocator.free(kv.value);
                                }
                                existing.deinit(self.allocator);
                            }
                            for (existing.items) |kv| {
                                const row = try value_mod.decodeRow(self.allocator, kv.value, tbl.columns.items.len);
                                defer value_mod.freeRow(self.allocator, row);
                                const binds = try self.buildRowBindings(tbl, tbl.name, row);
                                defer self.allocator.free(binds);
                                var cv = try self.evalExprSimple(chk.expr, binds);
                                defer cv.deinit(self.allocator);
                                if (!cv.isNull() and !cv.isTruthy()) return error.CheckConstraintViolation;
                            }
                            try tbl.check_constraints.append(self.allocator, .{
                                .name = if (chk.name) |n| try self.allocator.dupe(u8, n) else null,
                                .sql_text = try self.allocator.dupe(u8, chk.sql_text),
                            });
                            self.catalog_dirty = true;
                        },
                        .foreign_key => |fk_def| {
                            var fki = try self.buildForeignKeyInfo(fk_def);
                            errdefer fki.deinit(self.allocator);
                            const tbl_ro = self.catalog.getTable(cur_canon) orelse return error.TableNotFound;
                            if (self.catalog.getTable(fki.ref_table)) |rt| {
                                if (fki.ref_columns.items.len == 0) {
                                    for (rt.pk_columns.items) |pkc| try fki.ref_columns.append(self.allocator, try self.allocator.dupe(u8, pkc));
                                }
                                if (!self.tableHasUniqueKeyForCols(rt, fki.ref_columns.items)) return error.ForeignKeyConstraintViolation;
                            } else return error.TableNotFound;
                            // Validate all existing rows satisfy this new FK!
                            var existing = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, &tbl_ro.rowPrefix(), &tbl_ro.rowRangeEnd());
                            defer {
                                for (existing.items) |kv| {
                                    self.allocator.free(kv.key);
                                    self.allocator.free(kv.value);
                                }
                                existing.deinit(self.allocator);
                            }
                            const parent = self.catalog.getTable(fki.ref_table).?;
                            for (existing.items) |kv| {
                                const row = try value_mod.decodeRow(self.allocator, kv.value, tbl_ro.columns.items.len);
                                defer value_mod.freeRow(self.allocator, row);
                                var child_vals = try self.allocator.alloc(Value, fki.columns.items.len);
                                defer self.allocator.free(child_vals);
                                var has_null = false;
                                for (fki.columns.items, 0..) |cn, i| {
                                    const ci = tbl_ro.findColumnIndex(cn) orelse return error.ColumnNotFound;
                                    if (row[ci].isNull()) {
                                        has_null = true;
                                        break;
                                    }
                                    child_vals[i] = row[ci];
                                }
                                if (!has_null and !try self.parentRowExists(parent, fki.ref_columns.items, child_vals)) {
                                    return error.ForeignKeyConstraintViolation;
                                }
                            }
                            const tbl = self.catalog.getTableMut(cur_canon).?;
                            try tbl.foreign_keys.append(self.allocator, fki);
                            self.catalog_dirty = true;
                        },
                        .primary_key => |pk| {
                            const tbl = self.catalog.getTableMut(cur_canon) orelse return error.TableNotFound;
                            if (tbl.pk_columns.items.len > 0) return error.DuplicatePrimaryKey;
                            for (pk.columns) |cname| {
                                const cidx = tbl.findColumnIndex(cname) orelse return error.ColumnNotFound;
                                tbl.columns.items[cidx].primary_key = true;
                                tbl.columns.items[cidx].not_null = true;
                                try tbl.pk_columns.append(self.allocator, try self.allocator.dupe(u8, tbl.columns.items[cidx].name));
                            }
                            self.catalog_dirty = true;
                        },
                    }
                },
                .drop_index => |di| {
                    const stmt_di = ast.DropIndexStmt{ .name = di.name, .if_exists = di.if_exists };
                    var r = try self.execDropIndex(&stmt_di);
                    r.deinit();
                },
                .drop_constraint => |dc| {
                    const tbl = self.catalog.getTableMut(cur_canon) orelse return error.TableNotFound;
                    var found = false;
                    for (tbl.check_constraints.items, 0..) |chk, i| {
                        if (chk.name) |n| {
                            if (std.ascii.eqlIgnoreCase(n, dc.name)) {
                                var rem = tbl.check_constraints.orderedRemove(i);
                                rem.deinit(self.allocator);
                                found = true;
                                break;
                            }
                        }
                    }
                    if (!found) {
                        for (tbl.unique_constraints.items, 0..) |uc, i| {
                            if (uc.name) |n| {
                                if (std.ascii.eqlIgnoreCase(n, dc.name)) {
                                    var rem = tbl.unique_constraints.orderedRemove(i);
                                    rem.deinit(self.allocator);
                                    // Also drop backing unique index
                                    const ik = try Catalog.lowerDup(self.allocator, dc.name);
                                    defer self.allocator.free(ik);
                                    if (self.catalog.indexes.fetchRemove(ik)) |irem| {
                                        try self.deleteRangeInOverlay(&irem.value.indexPrefix(), &irem.value.indexRangeEnd(), irem.value.temporary);
                                        self.allocator.free(irem.key);
                                        var iv = irem.value;
                                        iv.deinit(self.allocator);
                                    }
                                    found = true;
                                    break;
                                }
                            }
                        }
                    }
                    if (!found) {
                        for (tbl.foreign_keys.items, 0..) |fk, i| {
                            if (fk.name) |n| {
                                if (std.ascii.eqlIgnoreCase(n, dc.name)) {
                                    var rem = tbl.foreign_keys.orderedRemove(i);
                                    rem.deinit(self.allocator);
                                    found = true;
                                    break;
                                }
                            }
                        }
                    }
                    if (!found and !dc.if_exists) return error.ConstraintNotFound;
                    self.catalog_dirty = true;
                },
                .drop_primary_key => |cascade| {
                    const tbl = self.catalog.getTableMut(cur_canon) orelse return error.TableNotFound;
                    if (tbl.pk_columns.items.len == 0) return error.ConstraintNotFound;
                    // Check if any child FK references PK without an alternative unique key
                    var ref_by_fk = false;
                    var tit = self.catalog.tables.valueIterator();
                    while (tit.next()) |other| {
                        for (other.foreign_keys.items) |fk| {
                            if (std.ascii.eqlIgnoreCase(fk.ref_table, cur_canon) and colsMatchSetMut(fk.ref_columns.items, tbl.pk_columns.items)) {
                                ref_by_fk = true;
                                break;
                            }
                        }
                    }
                    if (ref_by_fk and !cascade) return error.ForeignKeyConstraintViolation;
                    for (tbl.pk_columns.items) |p| self.allocator.free(p);
                    tbl.pk_columns.clearRetainingCapacity();
                    for (tbl.columns.items) |*c| c.primary_key = false;
                    self.catalog_dirty = true;
                },
            }
        }
        return ExecResult.init(self.allocator);
    }

    fn applyModifyOrChangeColumn(self: *Executor, cur_canon: []const u8, old_name: []const u8, new_col: ast.ColumnDef) !void {
        const tbl = self.catalog.getTableMut(cur_canon) orelse return error.TableNotFound;
        const old_idx = tbl.findColumnIndex(old_name) orelse return error.ColumnNotFound;
        const ncols = tbl.columns.items.len;

        // Compute target column position if FIRST or AFTER specified
        var target_idx: usize = old_idx;
        if (new_col.pos_first) {
            target_idx = 0;
        } else if (new_col.pos_after) |ac| {
            const ai = tbl.findColumnIndex(ac) orelse return error.ColumnNotFound;
            target_idx = if (ai < old_idx) ai + 1 else ai;
        }

        const decl = try self.allocator.dupe(u8, new_col.type_spec.declared_sql);
        var ts = new_col.type_spec;
        ts.declared_sql = decl;

        // Rewrite rows if type changed, NOT NULL added, or column moved
        const need_rewrite = (target_idx != old_idx) or (tbl.columns.items[old_idx].type_spec.col_type != ts.col_type) or new_col.not_null;
        if (need_rewrite) {
            var existing = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, &tbl.rowPrefix(), &tbl.rowRangeEnd());
            defer {
                for (existing.items) |kv| {
                    self.allocator.free(kv.key);
                    self.allocator.free(kv.value);
                }
                existing.deinit(self.allocator);
            }
            for (existing.items) |kv| {
                const old_row = try value_mod.decodeRow(self.allocator, kv.value, ncols);
                defer value_mod.freeRow(self.allocator, old_row);
                if (new_col.not_null and old_row[old_idx].isNull()) return error.NotNullConstraintViolation;
                const coerced = try value_mod.coerceForColumn(self.allocator, old_row[old_idx], ts, self.session.dialect);
                old_row[old_idx].deinit(self.allocator);
                old_row[old_idx] = coerced;

                if (target_idx != old_idx) {
                    const moved = old_row[old_idx];
                    if (target_idx < old_idx) {
                        var k = old_idx;
                        while (k > target_idx) : (k -= 1) old_row[k] = old_row[k - 1];
                    } else {
                        var k = old_idx;
                        while (k < target_idx) : (k += 1) old_row[k] = old_row[k + 1];
                    }
                    old_row[target_idx] = moved;
                }
                const enc = try value_mod.encodeRow(self.allocator, old_row);
                defer self.allocator.free(enc);
                try self.overlay.put(kv.key, enc, tbl.temporary);
            }
        }

        // Update column metadata
        var col_info = tbl.columns.orderedRemove(old_idx);
        self.allocator.free(col_info.name);
        col_info.name = try self.allocator.dupe(u8, new_col.name);
        self.allocator.free(col_info.declared_sql);
        col_info.declared_sql = decl;
        col_info.type_spec = ts;
        col_info.not_null = new_col.not_null or col_info.primary_key;
        if (col_info.check_sql) |old_chk| self.allocator.free(old_chk);
        col_info.check_sql = if (new_col.check_sql) |cs| try self.allocator.dupe(u8, cs) else null;
        if (new_col.default_sql) |ds| {
            if (col_info.default_sql) |old_def| self.allocator.free(old_def);
            col_info.default_sql = try self.allocator.dupe(u8, ds);
        }
        col_info.unique = new_col.unique or col_info.unique;
        try tbl.columns.insert(self.allocator, target_idx, col_info);

        // If UNIQUE was requested on MODIFY/CHANGE, create & backfill unique index!
        if (new_col.unique and !col_info.primary_key) {
            const iname = try std.fmt.allocPrint(self.allocator, "{s}_{s}_uniq_idx", .{ cur_canon, new_col.name });
            defer self.allocator.free(iname);
            if (!self.catalog.indexes.contains(iname)) {
                const specs = [_]ast.IndexColSpec{.{ .name = new_col.name }};
                const ci = ast.CreateIndexStmt{
                    .name = iname,
                    .table_name = cur_canon,
                    .columns = &specs,
                    .unique = true,
                };
                var r = try self.execCreateIndex(&ci);
                r.deinit();
            }
        }
        self.catalog_dirty = true;
    }

    fn isColumnReferencedByChildFk(self: *const Executor, parent_canon: []const u8, col_name: []const u8) bool {
        var tit = self.catalog.tables.valueIterator();
        while (tit.next()) |other| {
            for (other.foreign_keys.items) |fk| {
                if (!std.ascii.eqlIgnoreCase(fk.ref_table, parent_canon)) continue;
                for (fk.ref_columns.items) |rc| {
                    if (std.ascii.eqlIgnoreCase(rc, col_name)) return true;
                }
            }
        }
        return false;
    }

    fn checkAndCascadeDropColumnDeps(self: *Executor, tbl_canon: []const u8, col_name: []const u8, cascade: bool) !void {
        const split = virtual_catalogs.splitCanonical(tbl_canon);

        // 1. Check child table FKs referencing (tbl_canon, col_name)
        var has_fk_dep = false;
        var tit = self.catalog.tables.valueIterator();
        while (tit.next()) |other| {
            for (other.foreign_keys.items) |fk| {
                if (!std.ascii.eqlIgnoreCase(fk.ref_table, tbl_canon)) continue;
                for (fk.ref_columns.items) |rc| {
                    if (std.ascii.eqlIgnoreCase(rc, col_name)) {
                        has_fk_dep = true;
                        break;
                    }
                }
            }
        }
        if (has_fk_dep and !cascade) return error.ForeignKeyConstraintViolation;

        // 2. Check views referencing (tbl_canon, col_name) + transitively dependent views!
        var dep_views: std.ArrayList([]u8) = .empty;
        defer {
            for (dep_views.items) |vn| self.allocator.free(vn);
            dep_views.deinit(self.allocator);
        }
        var vit = self.catalog.views.valueIterator();
        while (vit.next()) |vw| {
            if (sqlTextMentionsTableAndCol(vw.query_sql, split.name, col_name)) {
                try dep_views.append(self.allocator, try self.allocator.dupe(u8, vw.name));
            }
        }
        // Transitive closure over chained views
        var changed = true;
        while (changed) {
            changed = false;
            var vit2 = self.catalog.views.valueIterator();
            while (vit2.next()) |vw| {
                var already = false;
                for (dep_views.items) |dv| if (std.ascii.eqlIgnoreCase(dv, vw.name)) {
                    already = true;
                    break;
                };
                if (already) continue;
                for (dep_views.items) |dv| {
                    const dv_bare = virtual_catalogs.splitCanonical(dv).name;
                    if (sqlTextMentionsIdent(vw.query_sql, dv_bare)) {
                        try dep_views.append(self.allocator, try self.allocator.dupe(u8, vw.name));
                        changed = true;
                        break;
                    }
                }
            }
        }
        if (dep_views.items.len > 0 and !cascade) return error.DependentObjectsExist;

        // 3. Check triggers referencing (tbl_canon, col_name)
        var dep_trigs: std.ArrayList([]u8) = .empty;
        defer {
            for (dep_trigs.items) |tn| self.allocator.free(tn);
            dep_trigs.deinit(self.allocator);
        }
        var trit = self.catalog.triggers.valueIterator();
        while (trit.next()) |tr| {
            const mentions_body = sqlTextMentionsTableAndCol(tr.body_sql, split.name, col_name) or
                (std.ascii.eqlIgnoreCase(tr.table_name, tbl_canon) and sqlTextMentionsIdent(tr.body_sql, col_name)) or
                sqlTextMentionsBareInsert(tr.body_sql, split.name);
            const mentions_when = if (tr.when_sql) |ws| (std.ascii.eqlIgnoreCase(tr.table_name, tbl_canon) and sqlTextMentionsIdent(ws, col_name)) else false;
            if (mentions_body or mentions_when) {
                try dep_trigs.append(self.allocator, try self.allocator.dupe(u8, tr.name));
            }
        }
        if (dep_trigs.items.len > 0 and !cascade) return error.DependentObjectsExist;

        // Perform CASCADE drops
        if (cascade) {
            var tit2 = self.catalog.tables.valueIterator();
            while (tit2.next()) |other| {
                var fi: usize = 0;
                while (fi < other.foreign_keys.items.len) {
                    const fk = other.foreign_keys.items[fi];
                    var hit = false;
                    if (std.ascii.eqlIgnoreCase(fk.ref_table, tbl_canon)) {
                        for (fk.ref_columns.items) |rc| if (std.ascii.eqlIgnoreCase(rc, col_name)) {
                            hit = true;
                            break;
                        };
                    }
                    if (hit) {
                        var rem_fk = other.foreign_keys.orderedRemove(fi);
                        rem_fk.deinit(self.allocator);
                    } else fi += 1;
                }
            }
            for (dep_views.items) |vn| {
                if (self.catalog.views.fetchRemove(vn)) |rem| {
                    self.allocator.free(rem.key);
                    var v = rem.value;
                    v.deinit(self.allocator);
                }
            }
            for (dep_trigs.items) |tn| {
                if (self.catalog.triggers.fetchRemove(tn)) |rem| {
                    self.allocator.free(rem.key);
                    var t = rem.value;
                    t.deinit(self.allocator);
                }
            }
        }
    }

    fn execCreateIndex(self: *Executor, stmt: *const ast.CreateIndexStmt) !ExecResult {
        _ = try self.acquireLock(.catalog_exclusive, "catalog", .wait);
        const tbl_canon = try Catalog.canonicalName(self.allocator, stmt.table_schema, stmt.table_name, self.session.current_schema);
        defer self.allocator.free(tbl_canon);
        const tbl = self.catalog.getTable(tbl_canon) orelse return error.TableNotFound;

        const idx_canon = try Catalog.scopedIndexKey(self.allocator, self.session.dialect, tbl_canon, stmt.name);
        defer self.allocator.free(idx_canon);

        if (self.catalog.indexes.contains(idx_canon)) {
            if (stmt.if_not_exists) return ExecResult.init(self.allocator);
            return error.IndexAlreadyExists;
        }

        try self.registerIndex(idx_canon, tbl_canon, stmt.columns, stmt.unique, false, stmt.fulltext, stmt.with_options, tbl.temporary);
        const idx = self.catalog.indexes.getPtr(idx_canon).?;
        if (self.session.dialect == .mysql) {
            idx.display_name = try Catalog.lowerDup(self.allocator, stmt.name);
        }

        // Backfill existing rows into index & validate uniqueness
        try self.backfillIndex(tbl, idx);
        return ExecResult.init(self.allocator);
    }

    fn backfillIndex(self: *Executor, tbl: *const TableInfo, idx: *const IndexInfo) !void {
        var rows = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, &tbl.rowPrefix(), &tbl.rowRangeEnd());
        defer {
            for (rows.items) |kv| {
                self.allocator.free(kv.key);
                self.allocator.free(kv.value);
            }
            rows.deinit(self.allocator);
        }

        var seen_unique = std.StringHashMap(void).init(self.allocator);
        defer {
            var it = seen_unique.keyIterator();
            while (it.next()) |k| self.allocator.free(k.*);
            seen_unique.deinit();
        }

        for (rows.items) |kv| {
            const row = try value_mod.decodeRow(self.allocator, kv.value, tbl.columns.items.len);
            defer value_mod.freeRow(self.allocator, row);

            if (idx.unique and !hasAnyNullInIndex(tbl, idx, row)) {
                const ikey = try idx.encodeIndexKey(self.allocator, tbl, row, "", self.catalog.collation);
                defer self.allocator.free(ikey);
                if (seen_unique.contains(ikey)) return error.UniqueConstraintViolation;
                try seen_unique.put(try self.allocator.dupe(u8, ikey), {});
            }

            try self.writeIndexEntryForRow(tbl, idx, row, kv.key);
        }
    }

    fn execDropIndex(self: *Executor, stmt: *const ast.DropIndexStmt) !ExecResult {
        _ = try self.acquireLock(.catalog_exclusive, "catalog", .wait);
        const idx_canon = if (stmt.table_name) |tn| blk: {
            const t_can = try Catalog.canonicalName(self.allocator, stmt.schema, tn, self.session.current_schema);
            defer self.allocator.free(t_can);
            const scoped = try Catalog.scopedIndexKey(self.allocator, self.session.dialect, t_can, stmt.name);
            if (self.catalog.indexes.contains(scoped)) break :blk scoped;
            self.allocator.free(scoped);
            break :blk try Catalog.lowerDup(self.allocator, stmt.name);
        } else try Catalog.lowerDup(self.allocator, stmt.name);
        defer self.allocator.free(idx_canon);

        const removed = self.catalog.indexes.fetchRemove(idx_canon) orelse {
            if (stmt.if_exists) return ExecResult.init(self.allocator);
            return error.IndexNotFound;
        };
        defer {
            self.allocator.free(removed.key);
            var iv = removed.value;
            iv.deinit(self.allocator);
        }
        try self.deleteRangeInOverlay(&removed.value.indexPrefix(), &removed.value.indexRangeEnd(), removed.value.temporary);
        self.catalog_dirty = true;
        return ExecResult.init(self.allocator);
    }

    fn execAlterIndex(self: *Executor, name: []const u8, rename_to: ?[]const u8, rebuild: bool, if_exists: bool) !ExecResult {
        _ = try self.acquireLock(.catalog_exclusive, "catalog", .wait);
        const old_k = try Catalog.lowerDup(self.allocator, name);
        defer self.allocator.free(old_k);

        if (rename_to) |new_n| {
            const new_k = try Catalog.lowerDup(self.allocator, new_n);
            defer self.allocator.free(new_k);
            const rem = self.catalog.indexes.fetchRemove(old_k) orelse {
                if (if_exists) return ExecResult.init(self.allocator);
                return error.IndexNotFound;
            };
            self.allocator.free(rem.key);
            var idx = rem.value;
            self.allocator.free(idx.name);
            idx.name = try self.allocator.dupe(u8, new_k);
            try self.catalog.indexes.put(try self.allocator.dupe(u8, new_k), idx);
            self.catalog_dirty = true;
            return ExecResult.init(self.allocator);
        }
        if (rebuild) {
            const idx = self.catalog.indexes.getPtr(old_k) orelse {
                if (if_exists) return ExecResult.init(self.allocator);
                return error.IndexNotFound;
            };
            const tbl = self.catalog.getTable(idx.table_name) orelse return error.TableNotFound;
            try self.deleteRangeInOverlay(&idx.indexPrefix(), &idx.indexRangeEnd(), idx.temporary);
            try self.backfillIndex(tbl, idx);
        }
        return ExecResult.init(self.allocator);
    }

    fn execCreateView(self: *Executor, stmt: *const ast.CreateViewStmt) !ExecResult {
        _ = try self.acquireLock(.catalog_exclusive, "catalog", .wait);
        const canon = try Catalog.canonicalName(self.allocator, stmt.schema, stmt.name, self.session.current_schema);
        defer self.allocator.free(canon);

        if (self.catalog.views.contains(canon)) {
            if (stmt.if_not_exists) return ExecResult.init(self.allocator);
            if (stmt.or_replace) {
                if (self.catalog.views.fetchRemove(canon)) |rem| {
                    self.allocator.free(rem.key);
                    var v = rem.value;
                    v.deinit(self.allocator);
                }
            } else return error.ViewAlreadyExists;
        }
        var cols: std.ArrayList([]u8) = .empty;
        for (stmt.columns) |c| try cols.append(self.allocator, try self.allocator.dupe(u8, c));
        try self.catalog.views.put(try self.allocator.dupe(u8, canon), .{
            .name = try self.allocator.dupe(u8, canon),
            .columns = cols,
            .query_sql = try self.allocator.dupe(u8, stmt.query_sql),
            .definition_dialect = self.session.dialect,
        });
        self.catalog_dirty = true;
        return ExecResult.init(self.allocator);
    }

    fn execDropView(self: *Executor, schema: ?[]const u8, name: []const u8, if_exists: bool) !ExecResult {
        _ = try self.acquireLock(.catalog_exclusive, "catalog", .wait);
        const canon = try Catalog.canonicalName(self.allocator, schema, name, self.session.current_schema);
        defer self.allocator.free(canon);
        if (self.catalog.views.fetchRemove(canon)) |rem| {
            self.allocator.free(rem.key);
            var v = rem.value;
            v.deinit(self.allocator);
            self.catalog_dirty = true;
            return ExecResult.init(self.allocator);
        }
        if (if_exists) return ExecResult.init(self.allocator);
        return error.ViewNotFound;
    }

    fn execAlterView(self: *Executor, name: []const u8, rename_to: ?[]const u8, query_sql: []const u8, if_exists: bool) !ExecResult {
        _ = try self.acquireLock(.catalog_exclusive, "catalog", .wait);
        const canon = try Catalog.canonicalName(self.allocator, null, name, self.session.current_schema);
        defer self.allocator.free(canon);
        if (rename_to) |new_n| {
            const new_c = try Catalog.canonicalName(self.allocator, null, new_n, self.session.current_schema);
            defer self.allocator.free(new_c);
            const rem = self.catalog.views.fetchRemove(canon) orelse {
                if (if_exists) return ExecResult.init(self.allocator);
                return error.ViewNotFound;
            };
            self.allocator.free(rem.key);
            var v = rem.value;
            self.allocator.free(v.name);
            v.name = try self.allocator.dupe(u8, new_c);
            try self.catalog.views.put(try self.allocator.dupe(u8, new_c), v);
            self.catalog_dirty = true;
            return ExecResult.init(self.allocator);
        }
        const v = self.catalog.views.getPtr(canon) orelse {
            if (if_exists) return ExecResult.init(self.allocator);
            return error.ViewNotFound;
        };
        for (v.columns.items) |c| self.allocator.free(c);
        v.columns.clearRetainingCapacity();
        self.allocator.free(v.query_sql);
        v.query_sql = try self.allocator.dupe(u8, query_sql);
        self.catalog_dirty = true;
        return ExecResult.init(self.allocator);
    }

    fn execCreateTrigger(self: *Executor, stmt: *const ast.CreateTriggerStmt) !ExecResult {
        _ = try self.acquireLock(.catalog_exclusive, "catalog", .wait);
        const canon = try Catalog.canonicalName(self.allocator, stmt.schema, stmt.name, self.session.current_schema);
        defer self.allocator.free(canon);
        if (self.catalog.triggers.contains(canon)) {
            if (stmt.if_not_exists) return ExecResult.init(self.allocator);
            return error.TriggerAlreadyExists;
        }
        const tbl_canon = try Catalog.canonicalName(self.allocator, stmt.table_schema, stmt.table_name, self.session.current_schema);
        errdefer self.allocator.free(tbl_canon);
        try self.catalog.triggers.put(try self.allocator.dupe(u8, canon), .{
            .name = try self.allocator.dupe(u8, canon),
            .timing = stmt.timing,
            .event = stmt.event,
            .table_name = tbl_canon,
            .when_sql = if (stmt.when_sql) |w| try self.allocator.dupe(u8, w) else null,
            .body_sql = try self.allocator.dupe(u8, stmt.body_sql),
            .definition_dialect = self.session.dialect,
        });
        self.catalog_dirty = true;
        return ExecResult.init(self.allocator);
    }

    fn execDropTrigger(self: *Executor, schema: ?[]const u8, name: []const u8, if_exists: bool) !ExecResult {
        _ = try self.acquireLock(.catalog_exclusive, "catalog", .wait);
        const canon = try Catalog.canonicalName(self.allocator, schema, name, self.session.current_schema);
        defer self.allocator.free(canon);
        if (self.catalog.triggers.fetchRemove(canon)) |rem| {
            self.allocator.free(rem.key);
            var tr = rem.value;
            tr.deinit(self.allocator);
            self.catalog_dirty = true;
            return ExecResult.init(self.allocator);
        }
        if (if_exists) return ExecResult.init(self.allocator);
        return error.TriggerNotFound;
    }

    fn execCreateDatabase(self: *Executor, name: []const u8, if_not_exists: bool) !ExecResult {
        _ = try self.acquireLock(.catalog_exclusive, "catalog", .wait);
        const lower = try Catalog.lowerDup(self.allocator, name);
        errdefer self.allocator.free(lower);
        if (std.mem.eql(u8, lower, "information_schema") or std.mem.eql(u8, lower, "pg_catalog") or std.mem.eql(u8, lower, "mysql")) {
            return error.ReservedSchemaName;
        }
        if (self.catalog.namespaces.contains(lower)) {
            self.allocator.free(lower);
            if (if_not_exists) return ExecResult.init(self.allocator);
            return error.SchemaAlreadyExists;
        }
        try self.catalog.namespaces.put(lower, true);
        self.catalog_dirty = true;
        return ExecResult.init(self.allocator);
    }

    fn execDropDatabase(self: *Executor, name: []const u8, if_exists: bool, cascade: bool) !ExecResult {
        _ = try self.acquireLock(.catalog_exclusive, "catalog", .wait);
        const lower = try Catalog.lowerDup(self.allocator, name);
        defer self.allocator.free(lower);
        if (std.mem.eql(u8, lower, "main") or std.mem.eql(u8, lower, "public")) return error.CannotDropMainSchema;
        if (!self.catalog.namespaces.contains(lower)) {
            if (if_exists) return ExecResult.init(self.allocator);
            return error.SchemaNotFound;
        }
        // Collect tables in this schema
        const pfx = try std.fmt.allocPrint(self.allocator, "{s}.", .{lower});
        defer self.allocator.free(pfx);
        var to_drop: std.ArrayList([]u8) = .empty;
        defer {
            for (to_drop.items) |t| self.allocator.free(t);
            to_drop.deinit(self.allocator);
        }
        var tit = self.catalog.tables.keyIterator();
        while (tit.next()) |k| {
            if (std.mem.startsWith(u8, k.*, pfx)) try to_drop.append(self.allocator, try self.allocator.dupe(u8, k.*));
        }
        if (to_drop.items.len > 0 and !cascade) return error.SchemaNotEmpty;
        for (to_drop.items) |t| {
            const dt = ast.DropTableStmt{ .schema = lower, .name = t[pfx.len..], .if_exists = true, .cascade = true };
            var r = try self.execDropTable(&dt);
            r.deinit();
        }
        if (self.catalog.namespaces.fetchRemove(lower)) |rem| self.allocator.free(rem.key);
        self.catalog_dirty = true;
        return ExecResult.init(self.allocator);
    }

    // ========================================================================
    // DML Execution (INSERT / REPLACE / UPSERT / UPDATE / DELETE)
    // ========================================================================

    fn execInsert(self: *Executor, stmt: *const ast.InsertStmt) !ExecResult {
        _ = try self.acquireLock(.catalog_shared, "catalog", .wait);
        if (stmt.ctes.len > 0) try self.materializeCtes(stmt.ctes, stmt.recursive);

        const canon = try Catalog.canonicalName(self.allocator, stmt.schema, stmt.table, self.session.current_schema);
        defer self.allocator.free(canon);
        const tbl = self.catalog.getTable(canon) orelse return error.TableNotFound;

        // Validate ON CONFLICT target columns match PK or a UNIQUE constraint (with no duplicate columns)
        if (stmt.on_conflict) |oc| {
            if (oc.target_columns.len > 0) {
                for (oc.target_columns, 0..) |tc, ti| {
                    for (oc.target_columns[ti + 1 ..]) |tc2| {
                        if (std.ascii.eqlIgnoreCase(tc, tc2)) return error.InvalidConflictTarget;
                    }
                }
                if (!self.tableHasUniqueKeyForColsConst(tbl, oc.target_columns)) {
                    return error.InvalidConflictTarget;
                }
            }
        }

        // Build input rows (from VALUES, SELECT, or DEFAULT VALUES)
        var input_rows: std.ArrayList([]Value) = .empty;
        defer {
            for (input_rows.items) |r| value_mod.freeRow(self.allocator, r);
            input_rows.deinit(self.allocator);
        }

        if (stmt.default_values) {
            const row = try self.allocator.alloc(Value, tbl.columns.items.len);
            @memset(row, .null_val);
            try input_rows.append(self.allocator, row);
        } else if (stmt.select) |sel| {
            var qres = try self.execQuery(sel);
            defer qres.deinit();
            for (qres.rows.items) |qrow| {
                const full = try self.mapInsertRow(tbl, stmt.columns, qrow);
                try input_rows.append(self.allocator, full);
            }
        } else {
            for (stmt.values) |val_exprs| {
                var evaled = try self.allocator.alloc(Value, val_exprs.len);
                @memset(evaled, .null_val);
                defer value_mod.freeRow(self.allocator, evaled);
                for (val_exprs, 0..) |e, i| {
                    evaled[i] = try self.evalExprSimple(e, &.{});
                }
                const full = try self.mapInsertRow(tbl, stmt.columns, evaled);
                try input_rows.append(self.allocator, full);
            }
        }

        var res = ExecResult.init(self.allocator);
        errdefer res.deinit();
        if (stmt.returning.len > 0) {
            try self.populateReturningHeader(&res, tbl, stmt.returning);
        }

        for (input_rows.items) |row| {
            // Apply defaults & autoincrement
            try self.fillDefaultsAndAutoInc(tbl, row, stmt.columns);

            // Enforce column types, NOT NULL, CHECK constraints
            try self.validateRowConstraints(tbl, row);

            // Fire BEFORE INSERT triggers
            try self.fireTriggers(tbl, .before, .insert, null, row);

            const rowid = if (tbl.pk_columns.items.len == 0) try self.catalog.nextAutoInc(tbl.name, null) else 0;
            const rk = try tbl.encodeRowKey(self.allocator, row, rowid, self.catalog.collation);
            defer self.allocator.free(rk);

            _ = try self.acquireLock(.row_exclusive, rk, .wait);

            // Check PK or UNIQUE conflict (filtering by ON CONFLICT target when specified!)
            const conflict_info = try self.findUniqueConflictDetailed(tbl, row, rk, null);
            defer if (conflict_info) |ci| self.allocator.free(ci.rk);

            if (conflict_info) |ci| {
                const existing_rk = ci.rk;
                if (stmt.ignore) continue;
                if (stmt.replace) {
                    try self.deleteRowByKey(tbl, existing_rk);
                    try self.insertRowAndIndexes(tbl, row, rk);
                    res.affected_rows += 1;
                    if (stmt.returning.len > 0) try self.appendReturningRow(&res, tbl, row, stmt.returning);
                    continue;
                }
                if (stmt.on_conflict) |oc| {
                    // If ON CONFLICT(cols) specifies a target, only handle conflicts matching that target!
                    if (oc.target_columns.len > 0) {
                        const target_matches = if (ci.is_pk)
                            colsMatchSet(tbl.pk_columns.items, oc.target_columns)
                        else if (ci.index) |cidx|
                            colsMatchSet(cidx.columns.items, oc.target_columns)
                        else
                            false;
                        if (!target_matches) return error.UniqueConstraintViolation;
                    }
                    if (oc.do_nothing) continue;
                    // ON CONFLICT DO UPDATE / ON DUPLICATE KEY UPDATE
                    const old_bytes = (try self.overlay.get(self.allocator, self.lsm, self.snapshot, existing_rk)) orelse return error.RowNotFound;
                    defer self.allocator.free(old_bytes);
                    const existing_row = try value_mod.decodeRow(self.allocator, old_bytes, tbl.columns.items.len);
                    defer value_mod.freeRow(self.allocator, existing_row);

                    // Build bindings with existing row + excluded row
                    const binds = try self.buildRowBindings(tbl, tbl.name, existing_row);
                    defer self.allocator.free(binds);
                    const excl_binds = try self.buildRowBindings(tbl, "excluded", row);
                    defer self.allocator.free(excl_binds);

                    if (oc.where) |wh| {
                        const wctx = expr_mod.EvalContext{
                            .allocator = self.allocator,
                            .bindings = binds,
                            .excluded_bindings = excl_binds,
                            .params = self.params,
                            .session = self.session,
                            .user_vars = self.user_vars,
                            .subquery_ctx = self,
                            .subquery_fn = subqueryEvalThunk,
                        };
                        var wv = try expr_mod.evalExpr(&wctx, wh);
                        defer wv.deinit(self.allocator);
                        if (!wv.isTruthy()) continue;
                    }

                    const updated = try self.allocator.alloc(Value, existing_row.len);
                    defer value_mod.freeRow(self.allocator, updated);
                    for (existing_row, 0..) |v, i| updated[i] = try v.clone(self.allocator);

                    const assigned_cols = try self.allocator.alloc(bool, tbl.columns.items.len);
                    defer self.allocator.free(assigned_cols);
                    @memset(assigned_cols, false);
                    for (oc.updates) |asgn| {
                        const cidx = tbl.findColumnIndex(asgn.column) orelse return error.ColumnNotFound;
                        assigned_cols[cidx] = true;
                        const uctx = expr_mod.EvalContext{
                            .allocator = self.allocator,
                            .bindings = binds,
                            .excluded_bindings = excl_binds,
                            .params = self.params,
                            .session = self.session,
                            .user_vars = self.user_vars,
                            .subquery_ctx = self,
                            .subquery_fn = subqueryEvalThunk,
                        };
                        var nv = try expr_mod.evalExpr(&uctx, asgn.value);
                        defer nv.deinit(self.allocator);
                        const coerced = try value_mod.coerceForColumn(self.allocator, nv, tbl.columns.items[cidx].type_spec, self.session.dialect);
                        updated[cidx].deinit(self.allocator);
                        updated[cidx] = coerced;
                    }
                    try self.validateRowConstraintsEx(tbl, updated, assigned_cols);
                    try self.fireTriggers(tbl, .before, .update, existing_row, updated);
                    try self.deleteRowByKey(tbl, existing_rk);
                    const new_rk = try tbl.encodeRowKey(self.allocator, updated, rowid, self.catalog.collation);
                    defer self.allocator.free(new_rk);
                    try self.insertRowAndIndexes(tbl, updated, new_rk);
                    try self.fireTriggers(tbl, .after, .update, existing_row, updated);
                    res.affected_rows += 1;
                    if (stmt.returning.len > 0) try self.appendReturningRow(&res, tbl, updated, stmt.returning);
                    continue;
                }
                return error.UniqueConstraintViolation;
            }

            try self.insertRowAndIndexes(tbl, row, rk);
            try self.fireTriggers(tbl, .after, .insert, null, row);

            // Track last_insert_id if single int PK
            if (tbl.pk_columns.items.len == 1) {
                const pk_idx = tbl.findColumnIndex(tbl.pk_columns.items[0]).?;
                if (row[pk_idx] == .integer) {
                    res.last_insert_id = row[pk_idx].integer;
                    self.session.last_insert_rowid = res.last_insert_id;
                }
            }
            res.affected_rows += 1;
            if (stmt.returning.len > 0) try self.appendReturningRow(&res, tbl, row, stmt.returning);
        }

        // Validate foreign keys against final statement state (supports multi-row self-references!)
        for (input_rows.items) |row| {
            try self.validateForeignKeysForRow(tbl, row);
        }

        self.session.changes = res.affected_rows;
        return res;
    }

    fn mapInsertRow(self: *Executor, tbl: *const TableInfo, target_cols: []const []const u8, vals: []const Value) ![]Value {
        const row = try self.allocator.alloc(Value, tbl.columns.items.len);
        @memset(row, .null_val);
        errdefer value_mod.freeRow(self.allocator, row);

        if (target_cols.len == 0) {
            if (vals.len != tbl.columns.items.len) return error.ColumnCountMismatch;
            for (vals, 0..) |v, i| row[i] = try v.clone(self.allocator);
        } else {
            if (vals.len != target_cols.len) return error.ColumnCountMismatch;
            for (target_cols, 0..) |cn, i| {
                const cidx = tbl.findColumnIndex(cn) orelse return error.ColumnNotFound;
                row[cidx].deinit(self.allocator);
                row[cidx] = try vals[i].clone(self.allocator);
            }
        }
        return row;
    }

    fn fillDefaultsAndAutoInc(self: *Executor, tbl: *const TableInfo, row: []Value, specified_cols: []const []const u8) !void {
        for (tbl.columns.items, 0..) |c, i| {
            const is_specified = if (specified_cols.len == 0) true else blk: {
                for (specified_cols) |sc| if (std.ascii.eqlIgnoreCase(sc, c.name)) break :blk true;
                break :blk false;
            };
            if (!is_specified and row[i].isNull()) {
                if (c.autoincrement) {
                    const nv = try self.catalog.nextAutoInc(tbl.name, null);
                    row[i] = if (c.type_spec.col_type == .unsigned) .{ .unsigned = @intCast(nv) } else .{ .integer = nv };
                    self.catalog_dirty = true;
                    continue;
                }
                if (c.default_sql) |dsql| {
                    var arena = std.heap.ArenaAllocator.init(self.allocator);
                    defer arena.deinit();
                    const de = try parser.parseExprOnly(arena.allocator(), dsql, .{ .dialect = tbl.definition_dialect });
                    row[i] = try self.evalExprSimple(de, &.{});
                }
            } else if (c.autoincrement and !row[i].isNull()) {
                if (row[i].toInt64()) |iv| {
                    _ = try self.catalog.nextAutoInc(tbl.name, iv);
                    self.catalog_dirty = true;
                } else |_| {}
            } else if (c.autoincrement and row[i].isNull() and specified_cols.len == 0 and self.session.dialect == .mysql) {
                // In MySQL, inserting NULL into AUTO_INCREMENT generates next ID (unless NO_AUTO_VALUE_ON_ZERO)
                const nv = try self.catalog.nextAutoInc(tbl.name, null);
                row[i] = .{ .integer = nv };
                self.catalog_dirty = true;
            }
        }
    }

    fn validateRowConstraints(self: *Executor, tbl: *const TableInfo, row: []Value) !void {
        return self.validateRowConstraintsEx(tbl, row, null);
    }

    fn validateRowConstraintsEx(self: *Executor, tbl: *const TableInfo, row: []Value, assigned_cols: ?[]const bool) !void {
        for (tbl.columns.items, 0..) |c, i| {
            if (row[i].isNull()) {
                if (c.not_null or c.primary_key) return error.NotNullConstraintViolation;
                continue;
            }
            var spec = c.type_spec;
            if (assigned_cols) |ac| {
                if (!ac[i]) spec.max_len = null; // preserve grandfathered ALLOW EXISTING values on unchanged columns
            }
            const coerced = try value_mod.coerceForColumn(self.allocator, row[i], spec, self.session.dialect);
            row[i].deinit(self.allocator);
            row[i] = coerced;

            // Validate ENUM membership
            if (c.enum_values.items.len > 0 and row[i] == .text) {
                var ok = false;
                for (c.enum_values.items) |ev| {
                    if (std.mem.eql(u8, ev, row[i].text)) {
                        ok = true;
                        break;
                    }
                }
                if (!ok) return error.InvalidEnumValue;
            }
        }

        // Evaluate column & table CHECK constraints (NULL/UNKNOWN passes per SQL standard)
        const binds = try self.buildRowBindings(tbl, tbl.name, row);
        defer self.allocator.free(binds);

        for (tbl.columns.items) |c| {
            if (c.check_sql) |csql| {
                var arena = std.heap.ArenaAllocator.init(self.allocator);
                defer arena.deinit();
                const ce = try parser.parseExprOnly(arena.allocator(), csql, .{ .dialect = tbl.definition_dialect });
                var cv = try self.evalExprSimple(ce, binds);
                defer cv.deinit(self.allocator);
                if (!cv.isNull() and !cv.isTruthy()) return error.CheckConstraintViolation;
            }
        }
        for (tbl.check_constraints.items) |chk| {
            var arena = std.heap.ArenaAllocator.init(self.allocator);
            defer arena.deinit();
            const ce = try parser.parseExprOnly(arena.allocator(), chk.sql_text, .{ .dialect = tbl.definition_dialect });
            var cv = try self.evalExprSimple(ce, binds);
            defer cv.deinit(self.allocator);
            if (!cv.isNull() and !cv.isTruthy()) return error.CheckConstraintViolation;
        }
    }

    fn validateForeignKeysForRow(self: *Executor, tbl: *const TableInfo, row: []const Value) !void {
        for (tbl.foreign_keys.items) |fk| {
            // MATCH SIMPLE: any NULL child column exempts the row
            var child_vals = try self.allocator.alloc(Value, fk.columns.items.len);
            defer self.allocator.free(child_vals);
            var has_null = false;
            for (fk.columns.items, 0..) |cn, i| {
                const cidx = tbl.findColumnIndex(cn) orelse return error.ColumnNotFound;
                if (row[cidx].isNull()) {
                    has_null = true;
                    break;
                }
                child_vals[i] = row[cidx];
            }
            if (has_null) continue;

            const parent = self.catalog.getTable(fk.ref_table) orelse return error.ForeignKeyConstraintViolation;
            const ref_cols = if (fk.ref_columns.items.len > 0) fk.ref_columns.items else parent.pk_columns.items;
            if (ref_cols.len != child_vals.len) return error.ForeignKeyConstraintViolation;

            const found = try self.parentRowExists(parent, ref_cols, child_vals);
            if (!found) return error.ForeignKeyConstraintViolation;
        }
    }

    fn parentRowExists(self: *Executor, parent: *const TableInfo, ref_cols: []const []u8, child_vals: []const Value) !bool {
        var rows = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, &parent.rowPrefix(), &parent.rowRangeEnd());
        defer {
            for (rows.items) |kv| {
                self.allocator.free(kv.key);
                self.allocator.free(kv.value);
            }
            rows.deinit(self.allocator);
        }
        for (rows.items) |kv| {
            const prow = try value_mod.decodeRow(self.allocator, kv.value, parent.columns.items.len);
            defer value_mod.freeRow(self.allocator, prow);
            var match = true;
            for (ref_cols, 0..) |rc, i| {
                const pidx = parent.findColumnIndex(rc) orelse return false;
                if (prow[pidx].isNull()) {
                    match = false;
                    break;
                }
                const coll = parent.columns.items[pidx].effectiveCollation(parent.default_collation, self.catalog.collation);
                if ((try Value.compare(self.allocator, prow[pidx], child_vals[i], coll)) != .eq) {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
        return false;
    }

    const ConflictInfo = struct {
        rk: []u8,
        is_pk: bool,
        index: ?*const IndexInfo = null,
    };

    fn findUniqueConflict(self: *Executor, tbl: *const TableInfo, row: []const Value, rk: []const u8, ignore_rk: ?[]const u8) !?[]u8 {
        if (try self.findUniqueConflictDetailed(tbl, row, rk, ignore_rk)) |ci| return ci.rk;
        return null;
    }

    fn findUniqueConflictDetailed(self: *Executor, tbl: *const TableInfo, row: []const Value, rk: []const u8, ignore_rk: ?[]const u8) !?ConflictInfo {
        // 1. Primary Key conflict
        if (tbl.pk_columns.items.len > 0) {
            if (ignore_rk == null or !std.mem.eql(u8, rk, ignore_rk.?)) {
                if (try self.overlay.get(self.allocator, self.lsm, self.snapshot, rk)) |existing| {
                    self.allocator.free(existing);
                    return .{ .rk = try self.allocator.dupe(u8, rk), .is_pk = true };
                }
            }
        }
        // 2. UNIQUE secondary indexes
        var iit = self.catalog.indexes.valueIterator();
        while (iit.next()) |idx| {
            if (!idx.unique or !std.ascii.eqlIgnoreCase(idx.table_name, tbl.name)) continue;
            if (hasAnyNullInIndex(tbl, idx, row)) continue; // SQL: UNIQUE permits multiple NULLs
            const ikey_prefix = try idx.encodeIndexKey(self.allocator, tbl, row, "", self.catalog.collation);
            defer self.allocator.free(ikey_prefix);
            const upper = try nextPrefixKey(self.allocator, ikey_prefix);
            defer self.allocator.free(upper);

            var matches = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, ikey_prefix, upper);
            defer {
                for (matches.items) |kv| {
                    self.allocator.free(kv.key);
                    self.allocator.free(kv.value);
                }
                matches.deinit(self.allocator);
            }
            for (matches.items) |kv| {
                const matched_rk = kv.key[ikey_prefix.len..];
                if (ignore_rk != null and std.mem.eql(u8, matched_rk, ignore_rk.?)) continue;
                return .{ .rk = try self.allocator.dupe(u8, matched_rk), .is_pk = false, .index = idx };
            }
        }
        return null;
    }

    fn hasAnyNullInIndex(tbl: *const TableInfo, idx: *const IndexInfo, row: []const Value) bool {
        for (idx.columns.items) |cn| {
            const cidx = tbl.findColumnIndex(cn) orelse return true;
            if (row[cidx].isNull()) return true;
        }
        return false;
    }

    fn insertRowAndIndexes(self: *Executor, tbl: *const TableInfo, row: []const Value, rk: []const u8) !void {
        const enc = try value_mod.encodeRow(self.allocator, row);
        defer self.allocator.free(enc);
        try self.overlay.put(rk, enc, tbl.temporary);

        var iit = self.catalog.indexes.valueIterator();
        while (iit.next()) |idx| {
            if (!std.ascii.eqlIgnoreCase(idx.table_name, tbl.name)) continue;
            try self.writeIndexEntryForRow(tbl, idx, row, rk);
        }
    }

    fn writeIndexEntryForRow(self: *Executor, tbl: *const TableInfo, idx: *const IndexInfo, row: []const Value, rk: []const u8) !void {
        if (idx.fulltext) {
            // Write document marker and inverted term postings
            var field_strs: std.ArrayList([]u8) = .empty;
            defer {
                for (field_strs.items) |fs| self.allocator.free(fs);
                field_strs.deinit(self.allocator);
            }
            for (idx.columns.items) |cn| {
                const cidx = tbl.findColumnIndex(cn) orelse continue;
                if (row[cidx].isNull()) {
                    try field_strs.append(self.allocator, try self.allocator.dupe(u8, ""));
                } else {
                    try field_strs.append(self.allocator, try row[cidx].toStringAlloc(self.allocator));
                }
            }
            const slices = try self.allocator.alloc([]const u8, field_strs.items.len);
            defer self.allocator.free(slices);
            for (field_strs.items, 0..) |fs, i| slices[i] = fs;

            var toks = try fulltext.tokenizeFields(self.allocator, slices, &idx.fulltext_cfg);
            defer {
                for (toks.items) |t| self.allocator.free(t.term);
                toks.deinit(self.allocator);
            }
            const pfx = idx.indexPrefix();
            const dkey = try std.fmt.allocPrint(self.allocator, "{s}d:{s}", .{ pfx, rk });
            defer self.allocator.free(dkey);
            var cnt_buf: [8]u8 = undefined;
            std.mem.writeInt(u64, &cnt_buf, toks.items.len, .little);
            try self.overlay.put(dkey, &cnt_buf, idx.temporary);
            for (toks.items) |t| {
                const pkey = try std.fmt.allocPrint(self.allocator, "{s}p:{s}:{s}", .{ pfx, t.term, rk });
                defer self.allocator.free(pkey);
                try self.overlay.put(pkey, &[_]u8{1}, idx.temporary);
            }
            return;
        }
        const ikey = try idx.encodeIndexKey(self.allocator, tbl, row, rk, self.catalog.collation);
        defer self.allocator.free(ikey);
        try self.overlay.put(ikey, "", idx.temporary);
    }

    fn deleteRowByKey(self: *Executor, tbl: *const TableInfo, rk: []const u8) !void {
        const old_bytes = (try self.overlay.get(self.allocator, self.lsm, self.snapshot, rk)) orelse return;
        defer self.allocator.free(old_bytes);
        const old_row = try value_mod.decodeRow(self.allocator, old_bytes, tbl.columns.items.len);
        defer value_mod.freeRow(self.allocator, old_row);

        var iit = self.catalog.indexes.valueIterator();
        while (iit.next()) |idx| {
            if (!std.ascii.eqlIgnoreCase(idx.table_name, tbl.name)) continue;
            try self.deleteIndexEntryForRow(tbl, idx, old_row, rk);
        }
        try self.overlay.delete(rk, tbl.temporary);
    }

    fn deleteIndexEntryForRow(self: *Executor, tbl: *const TableInfo, idx: *const IndexInfo, old_row: []const Value, rk: []const u8) !void {
        if (idx.fulltext) {
            const pfx = idx.indexPrefix();
            const dkey = try std.fmt.allocPrint(self.allocator, "{s}d:{s}", .{ pfx, rk });
            defer self.allocator.free(dkey);
            try self.overlay.delete(dkey, idx.temporary);

            var field_strs: std.ArrayList([]u8) = .empty;
            defer {
                for (field_strs.items) |fs| self.allocator.free(fs);
                field_strs.deinit(self.allocator);
            }
            for (idx.columns.items) |cn| {
                const cidx = tbl.findColumnIndex(cn) orelse continue;
                if (old_row[cidx].isNull()) {
                    try field_strs.append(self.allocator, try self.allocator.dupe(u8, ""));
                } else {
                    try field_strs.append(self.allocator, try old_row[cidx].toStringAlloc(self.allocator));
                }
            }
            const slices = try self.allocator.alloc([]const u8, field_strs.items.len);
            defer self.allocator.free(slices);
            for (field_strs.items, 0..) |fs, i| slices[i] = fs;
            var toks = try fulltext.tokenizeFields(self.allocator, slices, &idx.fulltext_cfg);
            defer {
                for (toks.items) |t| self.allocator.free(t.term);
                toks.deinit(self.allocator);
            }
            for (toks.items) |t| {
                const pkey = try std.fmt.allocPrint(self.allocator, "{s}p:{s}:{s}", .{ pfx, t.term, rk });
                defer self.allocator.free(pkey);
                try self.overlay.delete(pkey, idx.temporary);
            }
            return;
        }
        const ikey = try idx.encodeIndexKey(self.allocator, tbl, old_row, rk, self.catalog.collation);
        defer self.allocator.free(ikey);
        try self.overlay.delete(ikey, idx.temporary);
    }

    fn indexColumnsChanged(self: *Executor, tbl: *const TableInfo, idx: *const IndexInfo, old_row: []const Value, new_row: []const Value) !bool {
        for (idx.columns.items) |cn| {
            const cidx = tbl.findColumnIndex(cn) orelse continue;
            if (old_row[cidx].isNull() != new_row[cidx].isNull()) return true;
            if (!old_row[cidx].isNull()) {
                const coll = tbl.columns.items[cidx].effectiveCollation(tbl.default_collation, self.catalog.collation);
                if ((try Value.compare(self.allocator, old_row[cidx], new_row[cidx], coll)) != .eq) return true;
            }
        }
        return false;
    }

    fn execUpdate(self: *Executor, stmt: *const ast.UpdateStmt) !ExecResult {
        _ = try self.acquireLock(.catalog_shared, "catalog", .wait);
        if (stmt.ctes.len > 0) try self.materializeCtes(stmt.ctes, stmt.recursive);

        if (stmt.from) |jref| {
            return self.execJoinedUpdate(stmt, jref);
        }

        const canon = try Catalog.canonicalName(self.allocator, stmt.schema, stmt.table, self.session.current_schema);
        defer self.allocator.free(canon);
        const tbl = self.catalog.getTable(canon) orelse return error.TableNotFound;
        const t_alias = stmt.alias orelse stmt.table;

        // Static validation even if 0 rows match
        if (stmt.where) |wh| {
            try self.validateExprStatic(wh, null, tbl, t_alias, false, false, null, &.{});
        }
        for (stmt.assignments) |asgn| {
            if (tbl.findColumnIndex(asgn.column) == null) return error.ColumnNotFound;
            try self.validateExprStatic(asgn.value, null, tbl, t_alias, false, false, null, &.{});
        }

        var rows = try self.scanTableCandidateKVs(tbl, t_alias, stmt.where);
        defer {
            for (rows.items) |kv| {
                self.allocator.free(kv.key);
                self.allocator.free(kv.value);
            }
            rows.deinit(self.allocator);
        }

        const limit_val: ?usize = if (stmt.limit) |le| blk: {
            var lv = try self.evalExprSimple(le, &.{});
            defer lv.deinit(self.allocator);
            break :blk @intCast(@max(try lv.toInt64(), 0));
        } else null;

        var res = ExecResult.init(self.allocator);
        errdefer res.deinit();
        if (stmt.returning.len > 0) try self.populateReturningHeader(&res, tbl, stmt.returning);

        // Collect matching rows before mutating (prevents iterator/mutation anomalies)
        const MatchItem = struct { rk: []u8, old_row: []Value, new_row: []Value };
        var matches: std.ArrayList(MatchItem) = .empty;
        defer {
            for (matches.items) |m| {
                self.allocator.free(m.rk);
                value_mod.freeRow(self.allocator, m.old_row);
                value_mod.freeRow(self.allocator, m.new_row);
            }
            matches.deinit(self.allocator);
        }

        for (rows.items) |kv| {
            if (limit_val) |lim| if (matches.items.len >= lim) break;
            const old_row = try value_mod.decodeRow(self.allocator, kv.value, tbl.columns.items.len);
            errdefer value_mod.freeRow(self.allocator, old_row);
            const binds = try self.buildRowBindings(tbl, t_alias, old_row);
            defer self.allocator.free(binds);

            if (stmt.where) |wh| {
                var wv = try self.evalExprSimple(wh, binds);
                defer wv.deinit(self.allocator);
                if (!wv.isTruthy()) {
                    value_mod.freeRow(self.allocator, old_row);
                    continue;
                }
            }

            const new_row = try self.allocator.alloc(Value, old_row.len);
            @memset(new_row, .null_val);
            errdefer value_mod.freeRow(self.allocator, new_row);
            for (old_row, 0..) |v, i| new_row[i] = try v.clone(self.allocator);

            for (stmt.assignments) |asgn| {
                const cidx = tbl.findColumnIndex(asgn.column) orelse return error.ColumnNotFound;
                var nv = try self.evalExprSimple(asgn.value, binds);
                defer nv.deinit(self.allocator);
                const coerced = try value_mod.coerceForColumn(self.allocator, nv, tbl.columns.items[cidx].type_spec, self.session.dialect);
                new_row[cidx].deinit(self.allocator);
                new_row[cidx] = coerced;
            }
            try matches.append(self.allocator, .{
                .rk = try self.allocator.dupe(u8, kv.key),
                .old_row = old_row,
                .new_row = new_row,
            });
        }

        const assigned_cols = try self.allocator.alloc(bool, tbl.columns.items.len);
        defer self.allocator.free(assigned_cols);
        @memset(assigned_cols, false);
        for (stmt.assignments) |asgn| {
            if (tbl.findColumnIndex(asgn.column)) |cidx| assigned_cols[cidx] = true;
        }

        for (matches.items) |m| {
            _ = try self.acquireLock(.row_exclusive, m.rk, .wait);
            try self.validateRowConstraintsEx(tbl, m.new_row, assigned_cols);
            try self.fireTriggers(tbl, .before, .update, m.old_row, m.new_row);

            // Self-referencing FK ON UPDATE CASCADE on the same row (e.g. tree(id=1, pid=1) -> id=4 updates pid=4)
            for (tbl.foreign_keys.items) |fk| {
                if (fk.on_update != .cascade or !std.ascii.eqlIgnoreCase(fk.ref_table, tbl.name)) continue;
                const ref_cols = if (fk.ref_columns.items.len > 0) fk.ref_columns.items else tbl.pk_columns.items;
                if (ref_cols.len != fk.columns.items.len) continue;
                var self_match = true;
                for (fk.columns.items, 0..) |ccol, i| {
                    const cidx = tbl.findColumnIndex(ccol) orelse {
                        self_match = false;
                        break;
                    };
                    const pidx = tbl.findColumnIndex(ref_cols[i]) orelse {
                        self_match = false;
                        break;
                    };
                    if (m.new_row[cidx].isNull() or m.old_row[pidx].isNull()) {
                        self_match = false;
                        break;
                    }
                    const coll = tbl.columns.items[pidx].effectiveCollation(tbl.default_collation, self.catalog.collation);
                    if ((try Value.compare(self.allocator, m.new_row[cidx], m.old_row[pidx], coll)) != .eq) {
                        self_match = false;
                        break;
                    }
                }
                if (self_match) {
                    for (fk.columns.items, 0..) |ccol, i| {
                        const cidx = tbl.findColumnIndex(ccol).?;
                        const pidx = tbl.findColumnIndex(ref_cols[i]).?;
                        m.new_row[cidx].deinit(self.allocator);
                        m.new_row[cidx] = try m.new_row[pidx].clone(self.allocator);
                    }
                }
            }

            const new_rk = if (tbl.pk_columns.items.len > 0)
                try tbl.encodeRowKey(self.allocator, m.new_row, 0, self.catalog.collation)
            else
                try self.allocator.dupe(u8, m.rk);
            defer self.allocator.free(new_rk);

            if (try self.findUniqueConflict(tbl, m.new_row, new_rk, m.rk)) |ck| {
                self.allocator.free(ck);
                return error.UniqueConstraintViolation;
            }

            if (std.mem.eql(u8, m.rk, new_rk)) {
                // Fast in-place update: overwrite row bytes and ONLY touch indexes whose columns changed!
                const enc = try value_mod.encodeRow(self.allocator, m.new_row);
                defer self.allocator.free(enc);
                try self.overlay.put(new_rk, enc, tbl.temporary);

                var iit = self.catalog.indexes.valueIterator();
                while (iit.next()) |idx| {
                    if (!std.ascii.eqlIgnoreCase(idx.table_name, tbl.name)) continue;
                    if (try self.indexColumnsChanged(tbl, idx, m.old_row, m.new_row)) {
                        try self.deleteIndexEntryForRow(tbl, idx, m.old_row, m.rk);
                        try self.writeIndexEntryForRow(tbl, idx, m.new_row, new_rk);
                    }
                }
            } else {
                try self.deleteRowByKey(tbl, m.rk);
                try self.insertRowAndIndexes(tbl, m.new_row, new_rk);
            }
            try self.applyForeignKeyOnUpdate(tbl, m.old_row, m.new_row);
            try self.fireTriggers(tbl, .after, .update, m.old_row, m.new_row);
            res.affected_rows += 1;
            if (stmt.returning.len > 0) try self.appendReturningRow(&res, tbl, m.new_row, stmt.returning);
        }

        for (matches.items) |m| {
            try self.validateForeignKeysForRow(tbl, m.new_row);
        }

        self.session.changes = res.affected_rows;
        return res;
    }

    fn execDelete(self: *Executor, stmt: *const ast.DeleteStmt) !ExecResult {
        _ = try self.acquireLock(.catalog_shared, "catalog", .wait);
        if (stmt.ctes.len > 0) try self.materializeCtes(stmt.ctes, stmt.recursive);

        if (stmt.from) |jref| {
            return self.execJoinedDelete(stmt, jref);
        }

        const canon = try Catalog.canonicalName(self.allocator, stmt.schema, stmt.table, self.session.current_schema);
        defer self.allocator.free(canon);
        const tbl = self.catalog.getTable(canon) orelse return error.TableNotFound;
        const t_alias = stmt.alias orelse stmt.table;

        // Static validation even if 0 rows match
        if (stmt.where) |wh| {
            try self.validateExprStatic(wh, null, tbl, t_alias, false, false, null, &.{});
        }

        var rows = try self.scanTableCandidateKVs(tbl, t_alias, stmt.where);
        defer {
            for (rows.items) |kv| {
                self.allocator.free(kv.key);
                self.allocator.free(kv.value);
            }
            rows.deinit(self.allocator);
        }

        const limit_val: ?usize = if (stmt.limit) |le| blk: {
            var lv = try self.evalExprSimple(le, &.{});
            defer lv.deinit(self.allocator);
            break :blk @intCast(@max(try lv.toInt64(), 0));
        } else null;

        var res = ExecResult.init(self.allocator);
        errdefer res.deinit();
        if (stmt.returning.len > 0) try self.populateReturningHeader(&res, tbl, stmt.returning);

        const DelItem = struct { rk: []u8, old_row: []Value };
        var to_del: std.ArrayList(DelItem) = .empty;
        defer {
            for (to_del.items) |d| {
                self.allocator.free(d.rk);
                value_mod.freeRow(self.allocator, d.old_row);
            }
            to_del.deinit(self.allocator);
        }

        for (rows.items) |kv| {
            if (limit_val) |lim| if (to_del.items.len >= lim) break;
            const old_row = try value_mod.decodeRow(self.allocator, kv.value, tbl.columns.items.len);
            errdefer value_mod.freeRow(self.allocator, old_row);
            const binds = try self.buildRowBindings(tbl, t_alias, old_row);
            defer self.allocator.free(binds);

            if (stmt.where) |wh| {
                var wv = try self.evalExprSimple(wh, binds);
                defer wv.deinit(self.allocator);
                if (!wv.isTruthy()) {
                    value_mod.freeRow(self.allocator, old_row);
                    continue;
                }
            }
            try to_del.append(self.allocator, .{
                .rk = try self.allocator.dupe(u8, kv.key),
                .old_row = old_row,
            });
        }

        for (to_del.items) |d| {
            _ = try self.acquireLock(.row_exclusive, d.rk, .wait);
            try self.fireTriggers(tbl, .before, .delete, d.old_row, null);
            try self.deleteRowByKey(tbl, d.rk);
            try self.applyForeignKeyOnDelete(tbl, d.old_row);
            try self.fireTriggers(tbl, .after, .delete, d.old_row, null);
            res.affected_rows += 1;
            if (stmt.returning.len > 0) try self.appendReturningRow(&res, tbl, d.old_row, stmt.returning);
        }

        self.session.changes = res.affected_rows;
        return res;
    }

    const JoinTableSpan = struct {
        alias: []const u8,
        table_name: []u8,
        col_offset: usize,
        col_count: usize,
    };

    fn collectJoinTableSpans(self: *Executor, ref: *const ast.TableRef, out: *std.ArrayList(JoinTableSpan), col_cursor: *usize) anyerror!void {
        switch (ref.*) {
            .table => |t| {
                const canon = try Catalog.canonicalName(self.allocator, t.schema, t.name, self.session.current_schema);
                errdefer self.allocator.free(canon);
                const tbl = self.catalog.getTable(canon) orelse return error.TableNotFound;
                try out.append(self.allocator, .{
                    .alias = t.alias orelse t.name,
                    .table_name = canon,
                    .col_offset = col_cursor.*,
                    .col_count = tbl.columns.items.len,
                });
                col_cursor.* += tbl.columns.items.len;
            },
            .join => |j| {
                try self.collectJoinTableSpans(j.left, out, col_cursor);
                try self.collectJoinTableSpans(j.right, out, col_cursor);
            },
            .subquery => return error.SubqueryNotUpdatable,
        }
    }

    fn execJoinedUpdate(self: *Executor, stmt: *const ast.UpdateStmt, jref: *const ast.TableRef) !ExecResult {
        var spans: std.ArrayList(JoinTableSpan) = .empty;
        defer {
            for (spans.items) |s| self.allocator.free(s.table_name);
            spans.deinit(self.allocator);
        }
        var col_cursor: usize = 0;
        try self.collectJoinTableSpans(jref, &spans, &col_cursor);

        var rel = try self.evalTableRef(jref, stmt.where, .{});
        defer rel.deinit();

        if (stmt.where) |wh| {
            var preds = [_]*const ast.Expr{wh};
            try self.filterJoinedRelInPlace(&rel, &preds);
        }

        var res = ExecResult.init(self.allocator);
        errdefer res.deinit();

        const binds = try rel.initBindingBuf(self.allocator);
        defer self.allocator.free(binds);

        // Deduplicate updated rows per (span_idx, rk)
        var seen = std.StringHashMap(void).init(self.allocator);
        defer {
            var kit = seen.keyIterator();
            while (kit.next()) |k| self.allocator.free(k.*);
            seen.deinit();
        }

        // Track physical rows already updated in this statement (handles self-join updates via multiple aliases)
        var updated_phys = std.StringHashMap(void).init(self.allocator);
        defer {
            var kit = updated_phys.keyIterator();
            while (kit.next()) |k| self.allocator.free(k.*);
            updated_phys.deinit();
        }

        for (rel.rows.items) |jrow| {
            rel.fillBindings(binds, jrow);
            for (spans.items, 0..) |sp, si| {
                const tbl = self.catalog.getTable(sp.table_name) orelse continue;
                // Check whether any assignment targets this span
                var touches_span = false;
                for (stmt.assignments) |asgn| {
                    if (asgn.table) |at| {
                        if (std.ascii.eqlIgnoreCase(at, sp.alias) or std.ascii.eqlIgnoreCase(at, tbl.name)) {
                            touches_span = true;
                            break;
                        }
                    } else if (stmt.table.len > 0) {
                        if (std.ascii.eqlIgnoreCase(sp.alias, stmt.alias orelse stmt.table) or std.ascii.eqlIgnoreCase(tbl.name, stmt.table)) {
                            touches_span = true;
                            break;
                        }
                    } else if (tbl.findColumnIndex(asgn.column) != null) {
                        touches_span = true;
                        break;
                    }
                }
                if (!touches_span) continue;

                const old_slice = jrow[sp.col_offset .. sp.col_offset + sp.col_count];
                // Skip NULL-extended rows from LEFT/RIGHT outer joins
                if (tbl.pk_columns.items.len > 0) {
                    const pk0 = tbl.findColumnIndex(tbl.pk_columns.items[0]).?;
                    if (old_slice[pk0].isNull()) continue;
                }

                const rk = try tbl.encodeRowKey(self.allocator, old_slice, 0, self.catalog.collation);
                defer self.allocator.free(rk);
                const dedup_k = try std.fmt.allocPrint(self.allocator, "{d}:{s}", .{ si, rk });
                if (seen.contains(dedup_k)) {
                    self.allocator.free(dedup_k);
                    continue;
                }
                try seen.put(dedup_k, {});

                // Fetch latest physical row from overlay so updates through multiple aliases merge instead of clobbering
                const cur_raw = (try self.overlay.get(self.allocator, self.lsm, self.snapshot, rk)) orelse return error.ConstraintViolation;
                defer self.allocator.free(cur_raw);
                const cur_old_row = try value_mod.decodeRow(self.allocator, cur_raw, sp.col_count);
                defer value_mod.freeRow(self.allocator, cur_old_row);

                const new_row = try self.allocator.alloc(Value, sp.col_count);
                @memset(new_row, .null_val);
                defer value_mod.freeRow(self.allocator, new_row);
                for (cur_old_row, 0..) |v, i| new_row[i] = try v.clone(self.allocator);

                const assigned_cols = try self.allocator.alloc(bool, sp.col_count);
                defer self.allocator.free(assigned_cols);
                @memset(assigned_cols, false);

                for (stmt.assignments) |asgn| {
                    const matches_t = if (asgn.table) |at|
                        (std.ascii.eqlIgnoreCase(at, sp.alias) or std.ascii.eqlIgnoreCase(at, tbl.name))
                    else if (stmt.table.len > 0)
                        (std.ascii.eqlIgnoreCase(sp.alias, stmt.alias orelse stmt.table) or std.ascii.eqlIgnoreCase(tbl.name, stmt.table))
                    else
                        (tbl.findColumnIndex(asgn.column) != null);
                    if (!matches_t) continue;

                    const cidx = tbl.findColumnIndex(asgn.column) orelse return error.ColumnNotFound;
                    assigned_cols[cidx] = true;
                    var nv = try self.evalExprSimple(asgn.value, binds);
                    defer nv.deinit(self.allocator);
                    const coerced = try value_mod.coerceForColumn(self.allocator, nv, tbl.columns.items[cidx].type_spec, self.session.dialect);
                    new_row[cidx].deinit(self.allocator);
                    new_row[cidx] = coerced;
                }

                _ = try self.acquireLock(.row_exclusive, rk, .wait);
                try self.validateRowConstraintsEx(tbl, new_row, assigned_cols);
                try self.fireTriggers(tbl, .before, .update, cur_old_row, new_row);

                const new_rk = try tbl.encodeRowKey(self.allocator, new_row, 0, self.catalog.collation);
                defer self.allocator.free(new_rk);
                if (updated_phys.contains(rk) and !std.mem.eql(u8, rk, new_rk)) {
                    return error.ConstraintViolation;
                }
                if (try self.findUniqueConflict(tbl, new_row, new_rk, rk)) |ck| {
                    self.allocator.free(ck);
                    return error.UniqueConstraintViolation;
                }
                if (std.mem.eql(u8, rk, new_rk)) {
                    const enc = try value_mod.encodeRow(self.allocator, new_row);
                    defer self.allocator.free(enc);
                    try self.overlay.put(new_rk, enc, tbl.temporary);
                    var iit = self.catalog.indexes.valueIterator();
                    while (iit.next()) |idx| {
                        if (!std.ascii.eqlIgnoreCase(idx.table_name, tbl.name)) continue;
                        if (try self.indexColumnsChanged(tbl, idx, cur_old_row, new_row)) {
                            try self.deleteIndexEntryForRow(tbl, idx, cur_old_row, rk);
                            try self.writeIndexEntryForRow(tbl, idx, new_row, new_rk);
                        }
                    }
                } else {
                    try self.deleteRowByKey(tbl, rk);
                    try self.insertRowAndIndexes(tbl, new_row, new_rk);
                }
                if (!updated_phys.contains(rk)) {
                    try updated_phys.put(try self.allocator.dupe(u8, rk), {});
                }
                try self.applyForeignKeyOnUpdate(tbl, cur_old_row, new_row);
                try self.fireTriggers(tbl, .after, .update, cur_old_row, new_row);
                try self.validateForeignKeysForRow(tbl, new_row);
                res.affected_rows += 1;
            }
        }
        self.session.changes = res.affected_rows;
        return res;
    }

    fn execJoinedDelete(self: *Executor, stmt: *const ast.DeleteStmt, jref: *const ast.TableRef) !ExecResult {
        var spans: std.ArrayList(JoinTableSpan) = .empty;
        defer {
            for (spans.items) |s| self.allocator.free(s.table_name);
            spans.deinit(self.allocator);
        }
        var col_cursor: usize = 0;
        try self.collectJoinTableSpans(jref, &spans, &col_cursor);

        var rel = try self.evalTableRef(jref, stmt.where, .{});
        defer rel.deinit();

        if (stmt.where) |wh| {
            var preds = [_]*const ast.Expr{wh};
            try self.filterJoinedRelInPlace(&rel, &preds);
        }

        var res = ExecResult.init(self.allocator);
        errdefer res.deinit();

        var seen = std.StringHashMap(void).init(self.allocator);
        defer {
            var kit = seen.keyIterator();
            while (kit.next()) |k| self.allocator.free(k.*);
            seen.deinit();
        }

        for (rel.rows.items) |jrow| {
            for (spans.items, 0..) |sp, si| {
                const tbl = self.catalog.getTable(sp.table_name) orelse continue;
                var is_target = false;
                if (stmt.targets.len > 0) {
                    for (stmt.targets) |tgt| {
                        if (std.ascii.eqlIgnoreCase(tgt, sp.alias) or std.ascii.eqlIgnoreCase(tgt, tbl.name)) {
                            is_target = true;
                            break;
                        }
                    }
                } else if (std.ascii.eqlIgnoreCase(sp.alias, stmt.alias orelse stmt.table) or std.ascii.eqlIgnoreCase(tbl.name, stmt.table)) {
                    is_target = true;
                }
                if (!is_target) continue;

                const old_slice = jrow[sp.col_offset .. sp.col_offset + sp.col_count];
                if (tbl.pk_columns.items.len > 0) {
                    const pk0 = tbl.findColumnIndex(tbl.pk_columns.items[0]).?;
                    if (old_slice[pk0].isNull()) continue;
                }
                const rk = try tbl.encodeRowKey(self.allocator, old_slice, 0, self.catalog.collation);
                defer self.allocator.free(rk);
                const dedup_k = try std.fmt.allocPrint(self.allocator, "{d}:{s}", .{ si, rk });
                if (seen.contains(dedup_k)) {
                    self.allocator.free(dedup_k);
                    continue;
                }
                try seen.put(dedup_k, {});

                _ = try self.acquireLock(.row_exclusive, rk, .wait);
                try self.fireTriggers(tbl, .before, .delete, old_slice, null);
                try self.deleteRowByKey(tbl, rk);
                try self.applyForeignKeyOnDelete(tbl, old_slice);
                try self.fireTriggers(tbl, .after, .delete, old_slice, null);
                res.affected_rows += 1;
            }
        }
        self.session.changes = res.affected_rows;
        return res;
    }

    fn applyForeignKeyOnDelete(self: *Executor, parent: *const TableInfo, deleted_row: []const Value) anyerror!void {
        var child_names: std.ArrayList([]u8) = .empty;
        defer {
            for (child_names.items) |n| self.allocator.free(n);
            child_names.deinit(self.allocator);
        }
        var tit = self.catalog.tables.valueIterator();
        while (tit.next()) |t| {
            for (t.foreign_keys.items) |fk| {
                if (std.ascii.eqlIgnoreCase(fk.ref_table, parent.name)) {
                    try child_names.append(self.allocator, try self.allocator.dupe(u8, t.name));
                    break;
                }
            }
        }

        for (child_names.items) |cname| {
            const child = self.catalog.getTable(cname) orelse continue;
            for (child.foreign_keys.items) |fk| {
                if (!std.ascii.eqlIgnoreCase(fk.ref_table, parent.name)) continue;
                const ref_cols = if (fk.ref_columns.items.len > 0) fk.ref_columns.items else parent.pk_columns.items;

                var crows = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, &child.rowPrefix(), &child.rowRangeEnd());
                defer {
                    for (crows.items) |kv| {
                        self.allocator.free(kv.key);
                        self.allocator.free(kv.value);
                    }
                    crows.deinit(self.allocator);
                }

                for (crows.items) |kv| {
                    const crow = try value_mod.decodeRow(self.allocator, kv.value, child.columns.items.len);
                    defer value_mod.freeRow(self.allocator, crow);

                    var matches = true;
                    for (fk.columns.items, 0..) |ccol, i| {
                        const cidx = child.findColumnIndex(ccol) orelse {
                            matches = false;
                            break;
                        };
                        const pidx = parent.findColumnIndex(ref_cols[i]) orelse {
                            matches = false;
                            break;
                        };
                        if (crow[cidx].isNull() or deleted_row[pidx].isNull()) {
                            matches = false;
                            break;
                        }
                        const coll = parent.columns.items[pidx].effectiveCollation(parent.default_collation, self.catalog.collation);
                        if ((try Value.compare(self.allocator, crow[cidx], deleted_row[pidx], coll)) != .eq) {
                            matches = false;
                            break;
                        }
                    }
                    if (!matches) continue;

                    switch (fk.on_delete) {
                        .no_action, .restrict => return error.ForeignKeyConstraintViolation,
                        .cascade => {
                            try self.fireTriggers(child, .before, .delete, crow, null);
                            try self.deleteRowByKey(child, kv.key);
                            try self.applyForeignKeyOnDelete(child, crow);
                            try self.fireTriggers(child, .after, .delete, crow, null);
                        },
                        .set_null => {
                            for (fk.columns.items) |ccol| {
                                const cidx = child.findColumnIndex(ccol).?;
                                if (child.columns.items[cidx].not_null) return error.NotNullConstraintViolation;
                                crow[cidx].deinit(self.allocator);
                                crow[cidx] = .null_val;
                            }
                            try self.deleteRowByKey(child, kv.key);
                            const new_rk = if (child.pk_columns.items.len > 0)
                                try child.encodeRowKey(self.allocator, crow, 0, self.catalog.collation)
                            else
                                try self.allocator.dupe(u8, kv.key);
                            defer self.allocator.free(new_rk);
                            try self.insertRowAndIndexes(child, crow, new_rk);
                        },
                        .set_default => {
                            for (fk.columns.items) |ccol| {
                                const cidx = child.findColumnIndex(ccol).?;
                                crow[cidx].deinit(self.allocator);
                                if (child.columns.items[cidx].default_sql) |dsql| {
                                    var arena = std.heap.ArenaAllocator.init(self.allocator);
                                    defer arena.deinit();
                                    const de = try parser.parseExprOnly(arena.allocator(), dsql, .{ .dialect = child.definition_dialect });
                                    crow[cidx] = try self.evalExprSimple(de, &.{});
                                } else {
                                    crow[cidx] = .null_val;
                                }
                            }
                            try self.validateRowConstraints(child, crow);
                            try self.validateForeignKeysForRow(child, crow);
                            try self.deleteRowByKey(child, kv.key);
                            const new_rk = if (child.pk_columns.items.len > 0)
                                try child.encodeRowKey(self.allocator, crow, 0, self.catalog.collation)
                            else
                                try self.allocator.dupe(u8, kv.key);
                            defer self.allocator.free(new_rk);
                            try self.insertRowAndIndexes(child, crow, new_rk);
                        },
                    }
                }
            }
        }
    }

    fn applyForeignKeyOnUpdate(self: *Executor, parent: *const TableInfo, old_row: []const Value, new_row: []const Value) anyerror!void {
        var child_names: std.ArrayList([]u8) = .empty;
        defer {
            for (child_names.items) |n| self.allocator.free(n);
            child_names.deinit(self.allocator);
        }
        var tit = self.catalog.tables.valueIterator();
        while (tit.next()) |t| {
            for (t.foreign_keys.items) |fk| {
                if (std.ascii.eqlIgnoreCase(fk.ref_table, parent.name)) {
                    try child_names.append(self.allocator, try self.allocator.dupe(u8, t.name));
                    break;
                }
            }
        }
        for (child_names.items) |cname| {
            const child = self.catalog.getTable(cname) orelse continue;
            for (child.foreign_keys.items) |fk| {
                if (!std.ascii.eqlIgnoreCase(fk.ref_table, parent.name)) continue;
                const ref_cols = if (fk.ref_columns.items.len > 0) fk.ref_columns.items else parent.pk_columns.items;

                // Check if any referenced parent key column actually changed
                var key_changed = false;
                for (ref_cols) |rc| {
                    const pidx = parent.findColumnIndex(rc) orelse continue;
                    const coll = parent.columns.items[pidx].effectiveCollation(parent.default_collation, self.catalog.collation);
                    if ((try Value.compare(self.allocator, old_row[pidx], new_row[pidx], coll)) != .eq) {
                        key_changed = true;
                        break;
                    }
                }
                if (!key_changed) continue;

                var crows = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, &child.rowPrefix(), &child.rowRangeEnd());
                defer {
                    for (crows.items) |kv| {
                        self.allocator.free(kv.key);
                        self.allocator.free(kv.value);
                    }
                    crows.deinit(self.allocator);
                }

                for (crows.items) |kv| {
                    const crow = try value_mod.decodeRow(self.allocator, kv.value, child.columns.items.len);
                    defer value_mod.freeRow(self.allocator, crow);

                    var matches = true;
                    for (fk.columns.items, 0..) |ccol, i| {
                        const cidx = child.findColumnIndex(ccol) orelse {
                            matches = false;
                            break;
                        };
                        const pidx = parent.findColumnIndex(ref_cols[i]) orelse {
                            matches = false;
                            break;
                        };
                        if (crow[cidx].isNull() or old_row[pidx].isNull()) {
                            matches = false;
                            break;
                        }
                        const coll = parent.columns.items[pidx].effectiveCollation(parent.default_collation, self.catalog.collation);
                        if ((try Value.compare(self.allocator, crow[cidx], old_row[pidx], coll)) != .eq) {
                            matches = false;
                            break;
                        }
                    }
                    if (!matches) continue;

                    switch (fk.on_update) {
                        .no_action, .restrict => return error.ForeignKeyConstraintViolation,
                        .cascade => {
                            for (fk.columns.items, 0..) |ccol, i| {
                                const cidx = child.findColumnIndex(ccol).?;
                                const pidx = parent.findColumnIndex(ref_cols[i]).?;
                                crow[cidx].deinit(self.allocator);
                                crow[cidx] = try new_row[pidx].clone(self.allocator);
                            }
                            try self.deleteRowByKey(child, kv.key);
                            const new_rk = if (child.pk_columns.items.len > 0)
                                try child.encodeRowKey(self.allocator, crow, 0, self.catalog.collation)
                            else
                                try self.allocator.dupe(u8, kv.key);
                            defer self.allocator.free(new_rk);
                            try self.insertRowAndIndexes(child, crow, new_rk);
                        },
                        .set_null => {
                            for (fk.columns.items) |ccol| {
                                const cidx = child.findColumnIndex(ccol).?;
                                if (child.columns.items[cidx].not_null) return error.NotNullConstraintViolation;
                                crow[cidx].deinit(self.allocator);
                                crow[cidx] = .null_val;
                            }
                            try self.deleteRowByKey(child, kv.key);
                            const new_rk = if (child.pk_columns.items.len > 0)
                                try child.encodeRowKey(self.allocator, crow, 0, self.catalog.collation)
                            else
                                try self.allocator.dupe(u8, kv.key);
                            defer self.allocator.free(new_rk);
                            try self.insertRowAndIndexes(child, crow, new_rk);
                        },
                        .set_default => {
                            for (fk.columns.items) |ccol| {
                                const cidx = child.findColumnIndex(ccol).?;
                                crow[cidx].deinit(self.allocator);
                                crow[cidx] = .null_val;
                            }
                            try self.deleteRowByKey(child, kv.key);
                            const new_rk = if (child.pk_columns.items.len > 0)
                                try child.encodeRowKey(self.allocator, crow, 0, self.catalog.collation)
                            else
                                try self.allocator.dupe(u8, kv.key);
                            defer self.allocator.free(new_rk);
                            try self.insertRowAndIndexes(child, crow, new_rk);
                        },
                    }
                }
            }
        }
    }

    fn fireTriggers(self: *Executor, tbl: *const TableInfo, timing: ast.TriggerTiming, event: ast.TriggerEvent, old_row: ?[]const Value, new_row: ?[]const Value) anyerror!void {
        if (self.trigger_depth >= 16) return error.TriggerRecursionLimit;
        var matching: std.ArrayList(catalog_mod.TriggerInfo) = .empty;
        defer {
            for (matching.items) |*tr| tr.deinit(self.allocator);
            matching.deinit(self.allocator);
        }
        var trit = self.catalog.triggers.valueIterator();
        while (trit.next()) |tr| {
            if (tr.timing == timing and tr.event == event and std.ascii.eqlIgnoreCase(tr.table_name, tbl.name)) {
                try matching.append(self.allocator, try tr.clone(self.allocator));
            }
        }
        if (matching.items.len == 0) return;

        // Build OLD and NEW bindings
        var trig_binds: std.ArrayList(expr_mod.ColumnBinding) = .empty;
        defer trig_binds.deinit(self.allocator);
        if (old_row) |orow| {
            for (tbl.columns.items, 0..) |c, i| {
                try trig_binds.append(self.allocator, .{ .table = "OLD", .column = c.name, .value = orow[i] });
            }
        }
        if (new_row) |nrow| {
            for (tbl.columns.items, 0..) |c, i| {
                try trig_binds.append(self.allocator, .{ .table = "NEW", .column = c.name, .value = nrow[i] });
            }
        }

        const prev_outer = self.outer_bindings;
        self.outer_bindings = trig_binds.items;
        self.trigger_depth += 1;
        defer {
            self.outer_bindings = prev_outer;
            self.trigger_depth -= 1;
        }

        for (matching.items) |tr| {
            if (tr.when_sql) |wsql| {
                var arena = std.heap.ArenaAllocator.init(self.allocator);
                defer arena.deinit();
                const we = try parser.parseExprOnly(arena.allocator(), wsql, .{ .dialect = tr.definition_dialect });
                var wv = try self.evalExprSimple(we, trig_binds.items);
                defer wv.deinit(self.allocator);
                if (!wv.isTruthy()) continue;
            }
            var body_stmts = try @import("tokenizer.zig").splitStatements(self.allocator, tr.body_sql, tr.definition_dialect == .mysql);
            defer body_stmts.deinit(self.allocator);
            for (body_stmts.items) |bsql| {
                var parsed = try parser.parse(self.allocator, bsql, .{ .dialect = tr.definition_dialect });
                defer parsed.deinit();
                var r = try self.executeStatement(parsed.stmt);
                r.deinit();
            }
        }
    }

    fn populateReturningHeader(self: *Executor, res: *ExecResult, tbl: *const TableInfo, items: []const ast.SelectItem) !void {
        for (items) |it| {
            switch (it) {
                .star, .qualified_star => {
                    for (tbl.columns.items) |c| try res.addColumn(c.name, c.type_spec);
                },
                .expr => |ex| {
                    const cname = ex.alias orelse if (ex.expr.* == .column_ref) ex.expr.column_ref.column else ex.raw_text;
                    var ts = value_mod.TypeSpec{};
                    var tname: []const u8 = "";
                    if (ex.expr.* == .column_ref) {
                        if (tbl.findColumnIndex(ex.expr.column_ref.column)) |ci| {
                            ts = tbl.columns.items[ci].type_spec;
                            tname = tbl.name;
                        }
                    } else if (ex.expr.* == .cast) {
                        ts = ex.expr.cast.target;
                    }
                    try res.columns.append(self.allocator, .{
                        .name = try self.allocator.dupe(u8, cname),
                        .table_name = if (tname.len > 0) try self.allocator.dupe(u8, tname) else &.{},
                        .type_spec = ts,
                    });
                },
            }
        }
    }

    fn appendReturningRow(self: *Executor, res: *ExecResult, tbl: *const TableInfo, row: []const Value, items: []const ast.SelectItem) !void {
        const binds = try self.buildRowBindings(tbl, tbl.name, row);
        defer self.allocator.free(binds);

        var out: std.ArrayList(Value) = .empty;
        errdefer {
            for (out.items) |*v| v.deinit(self.allocator);
            out.deinit(self.allocator);
        }
        for (items) |it| {
            switch (it) {
                .star, .qualified_star => {
                    for (row) |v| try out.append(self.allocator, try v.clone(self.allocator));
                },
                .expr => |ex| {
                    try out.append(self.allocator, try self.evalExprSimple(ex.expr, binds));
                },
            }
        }
        try res.addRow(try out.toOwnedSlice(self.allocator));
    }

    fn buildRowBindings(self: *Executor, tbl: *const TableInfo, alias: []const u8, row: []const Value) ![]expr_mod.ColumnBinding {
        const out = try self.allocator.alloc(expr_mod.ColumnBinding, tbl.columns.items.len);
        for (tbl.columns.items, 0..) |c, i| {
            out[i] = .{
                .table = alias,
                .column = c.name,
                .value = row[i],
                .collation = c.effectiveCollation(tbl.default_collation, self.catalog.collation),
            };
        }
        return out;
    }

    // ========================================================================
    // Query Execution (CTEs, SELECT, JOINs, GROUP BY, Windows, Set Ops)
    // ========================================================================

    fn materializeCtes(self: *Executor, ctes: []const ast.CteDef, recursive: bool) anyerror!void {
        for (ctes) |cte| {
            const key = try Catalog.lowerDup(self.allocator, cte.name);
            errdefer self.allocator.free(key);

            const self_refs = queryRefCount(cte.query, cte.name);
            if (!recursive and self_refs > 0) return error.RecursiveCteRequired;

            if (recursive and self_refs > 0) {
                if (cte.query.body != .compound or (cte.query.body.compound.op != .union_all and cte.query.body.compound.op != .union_distinct)) {
                    return error.InvalidRecursiveCte;
                }
                const left_q = ast.QueryStmt{ .body = cte.query.body.compound.left.* };
                const right_q = ast.QueryStmt{ .body = cte.query.body.compound.right.* };
                if (queryRefCount(&left_q, cte.name) > 0 or queryRefCount(&right_q, cte.name) > 1) {
                    return error.InvalidRecursiveCte;
                }
            }

            if (recursive and cte.query.body == .compound and
                (cte.query.body.compound.op == .union_all or cte.query.body.compound.op == .union_distinct))
            {
                const is_distinct = (cte.query.body.compound.op == .union_distinct);
                // Execute anchor branch
                const anchor_q = ast.QueryStmt{ .body = cte.query.body.compound.left.* };
                var anchor_res = try self.execQuery(&anchor_q);
                errdefer anchor_res.deinit();

                var all_rows: std.ArrayList([]Value) = .empty;
                var working: std.ArrayList([]Value) = .empty;
                errdefer {
                    for (all_rows.items) |r| value_mod.freeRow(self.allocator, r);
                    all_rows.deinit(self.allocator);
                    for (working.items) |r| value_mod.freeRow(self.allocator, r);
                    working.deinit(self.allocator);
                }

                // Rename columns if CTE specified column list
                if (cte.columns.len > 0) {
                    if (cte.columns.len != anchor_res.columns.items.len) return error.ColumnCountMismatch;
                    for (cte.columns, 0..) |cname, i| {
                        self.allocator.free(anchor_res.columns.items[i].name);
                        anchor_res.columns.items[i].name = try self.allocator.dupe(u8, cname);
                    }
                }

                for (anchor_res.rows.items) |r| {
                    try all_rows.append(self.allocator, try cloneRow(self.allocator, r));
                    try working.append(self.allocator, try cloneRow(self.allocator, r));
                }
                for (anchor_res.rows.items) |r| value_mod.freeRow(self.allocator, r);
                anchor_res.rows.deinit(self.allocator);

                var iter: i64 = 0;
                while (working.items.len > 0) {
                    iter += 1;
                    if (self.max_cte_iterations > 0 and iter > self.max_cte_iterations) return error.CteIterationLimitExceeded;

                    // Expose working table as CTE
                    var wcols: std.ArrayList(result_mod.ResultColumn) = .empty;
                    for (anchor_res.columns.items) |c| try wcols.append(self.allocator, try c.clone(self.allocator));
                    var wrows: std.ArrayList([]Value) = .empty;
                    for (working.items) |r| try wrows.append(self.allocator, try cloneRow(self.allocator, r));

                    if (self.cte_map.fetchRemove(key)) |old| {
                        self.allocator.free(old.key);
                        var ov = old.value;
                        ov.deinit(self.allocator);
                    }
                    try self.cte_map.put(try self.allocator.dupe(u8, key), .{ .columns = wcols, .rows = wrows });

                    const rec_q = ast.QueryStmt{ .body = cte.query.body.compound.right.* };
                    var next_res = try self.execQuery(&rec_q);
                    defer next_res.deinit();

                    // Replace working with next_res rows (deduping if UNION distinct)
                    for (working.items) |r| value_mod.freeRow(self.allocator, r);
                    working.clearRetainingCapacity();

                    for (next_res.rows.items) |nr| {
                        if (is_distinct and try rowExistsInList(self.allocator, all_rows.items, nr, self.catalog.collation)) {
                            continue;
                        }
                        if (self.max_cte_rows > 0 and @as(i64, @intCast(all_rows.items.len)) >= self.max_cte_rows) {
                            return error.CteRowLimitExceeded;
                        }
                        try all_rows.append(self.allocator, try cloneRow(self.allocator, nr));
                        try working.append(self.allocator, try cloneRow(self.allocator, nr));
                    }
                }
                for (working.items) |r| value_mod.freeRow(self.allocator, r);
                working.deinit(self.allocator);

                if (self.cte_map.fetchRemove(key)) |old| {
                    self.allocator.free(old.key);
                    var ov = old.value;
                    ov.deinit(self.allocator);
                }
                try self.cte_map.put(key, .{ .columns = anchor_res.columns, .rows = all_rows });
            } else {
                var qres = try self.execQuery(cte.query);
                errdefer qres.deinit();
                if (cte.columns.len > 0) {
                    if (cte.columns.len != qres.columns.items.len) return error.ColumnCountMismatch;
                    for (cte.columns, 0..) |cname, i| {
                        self.allocator.free(qres.columns.items[i].name);
                        qres.columns.items[i].name = try self.allocator.dupe(u8, cname);
                    }
                }
                if (self.cte_map.fetchRemove(key)) |old| {
                    self.allocator.free(old.key);
                    var ov = old.value;
                    ov.deinit(self.allocator);
                }
                try self.cte_map.put(key, .{ .columns = qres.columns, .rows = qres.rows });
            }
        }
    }

    pub fn execQuery(self: *Executor, query: *const ast.QueryStmt) anyerror!ExecResult {
        if (query.ctes.len > 0) {
            try self.materializeCtes(query.ctes, query.recursive);
        }
        var res = try self.execQueryBody(&query.body);
        errdefer res.deinit();

        if (query.body == .compound) {
            if (query.order_by.len > 0) {
                try self.sortResultRows(&res, query.order_by);
            }
            try self.applyLimitOffset(&res, query.limit, query.offset);
        }
        return res;
    }

    fn execQueryBody(self: *Executor, body: *const ast.QueryBody) anyerror!ExecResult {
        switch (body.*) {
            .select => |*sel| return self.execSelect(sel),
            .compound => |cmp| {
                var left = try self.execQueryBody(cmp.left);
                errdefer left.deinit();
                var right = try self.execQueryBody(cmp.right);
                defer right.deinit();
                if (left.columns.items.len != right.columns.items.len) return error.ColumnCountMismatch;

                switch (cmp.op) {
                    .union_all => {
                        for (right.rows.items) |r| try left.rows.append(self.allocator, try cloneRow(self.allocator, r));
                    },
                    .union_distinct => {
                        for (right.rows.items) |r| try left.rows.append(self.allocator, try cloneRow(self.allocator, r));
                        try self.deduplicateRows(&left.rows);
                    },
                    .intersect => {
                        var kept: std.ArrayList([]Value) = .empty;
                        for (left.rows.items) |lr| {
                            if (try rowExistsInList(self.allocator, right.rows.items, lr, self.catalog.collation) and
                                !try rowExistsInList(self.allocator, kept.items, lr, self.catalog.collation))
                            {
                                try kept.append(self.allocator, try cloneRow(self.allocator, lr));
                            }
                        }
                        for (left.rows.items) |r| value_mod.freeRow(self.allocator, r);
                        left.rows.deinit(self.allocator);
                        left.rows = kept;
                    },
                    .except => {
                        var kept: std.ArrayList([]Value) = .empty;
                        for (left.rows.items) |lr| {
                            if (!try rowExistsInList(self.allocator, right.rows.items, lr, self.catalog.collation) and
                                !try rowExistsInList(self.allocator, kept.items, lr, self.catalog.collation))
                            {
                                try kept.append(self.allocator, try cloneRow(self.allocator, lr));
                            }
                        }
                        for (left.rows.items) |r| value_mod.freeRow(self.allocator, r);
                        left.rows.deinit(self.allocator);
                        left.rows = kept;
                    },
                }
                return left;
            },
        }
    }

    const JoinedRow = struct {
        bindings: []expr_mod.ColumnBinding,
        owned_vals: []Value,
    };

    const JoinedRel = struct {
        allocator: std.mem.Allocator,
        col_tables: std.ArrayList([]u8),
        col_names: std.ArrayList([]u8),
        col_specs: std.ArrayList(value_mod.TypeSpec),
        col_colls: std.ArrayList(?Collation),
        rows: std.ArrayList([]Value),

        fn init(allocator: std.mem.Allocator) JoinedRel {
            return .{
                .allocator = allocator,
                .col_tables = .empty,
                .col_names = .empty,
                .col_specs = .empty,
                .col_colls = .empty,
                .rows = .empty,
            };
        }

        fn deinit(self: *JoinedRel) void {
            for (self.col_tables.items) |s| self.allocator.free(s);
            self.col_tables.deinit(self.allocator);
            for (self.col_names.items) |s| self.allocator.free(s);
            self.col_names.deinit(self.allocator);
            self.col_specs.deinit(self.allocator);
            self.col_colls.deinit(self.allocator);
            for (self.rows.items) |r| value_mod.freeRow(self.allocator, r);
            self.rows.deinit(self.allocator);
        }

        fn initBindingBuf(self: *const JoinedRel, allocator: std.mem.Allocator) ![]expr_mod.ColumnBinding {
            const out = try allocator.alloc(expr_mod.ColumnBinding, self.col_names.items.len);
            for (self.col_names.items, 0..) |cn, i| {
                out[i] = .{
                    .table = self.col_tables.items[i],
                    .column = cn,
                    .value = .null_val,
                    .collation = self.col_colls.items[i],
                };
            }
            return out;
        }

        fn fillBindings(_: *const JoinedRel, buf: []expr_mod.ColumnBinding, row: []const Value) void {
            for (buf, 0..) |*b, i| b.value = row[i];
        }

        fn makeBindings(self: *const JoinedRel, allocator: std.mem.Allocator, row: []const Value) ![]expr_mod.ColumnBinding {
            const out = try self.initBindingBuf(allocator);
            self.fillBindings(out, row);
            return out;
        }
    };

    fn execSelect(self: *Executor, sel: *const ast.SelectStmt) anyerror!ExecResult {
        // Fast path 1: scalar COUNT(*) on a single physical table (table count or index-only count!)
        if (try self.tryFastScalarCount(sel)) |fast_res| {
            return fast_res;
        }
        // Fast path 2: lazy streaming PK-ordered ORDER BY pk ASC LIMIT k (zero full scan, zero sort!)
        if (try self.tryStreamingPkOrderLimit(sel)) |fast_res| {
            return fast_res;
        }
        // Fast path 3: covering secondary index scan (decodes indexed + PK cols directly from index keys!)
        if (try self.tryCoveringIndexSelect(sel)) |fast_res| {
            return fast_res;
        }
        // Fast path 4: O(1)-memory streaming ordered GROUP BY when grouping on a leading PK prefix!
        if (try self.tryOrderedGroupBy(sel)) |fast_res| {
            return fast_res;
        }

        var rel = if (sel.from) |fr|
            try self.evalTableRef(fr, sel.where, sel.locking)
        else blk: {
            // Single empty row for table-less SELECT (e.g. SELECT 1 + 1)
            var r = JoinedRel.init(self.allocator);
            try r.rows.append(self.allocator, try self.allocator.alloc(Value, 0));
            break :blk r;
        };
        defer rel.deinit();

        // Static validation of all clauses even when 0 rows match!
        if (sel.where) |wh| {
            try self.validateExprStatic(wh, &rel, null, null, false, false, null, sel.windows);
        }
        for (sel.group_by) |gbe| {
            if (gbe.* == .int_lit) {
                if (gbe.int_lit <= 0 or @as(usize, @intCast(gbe.int_lit)) > sel.columns.len) {
                    return error.InvalidGroupByOrdinal;
                }
                const target_item = sel.columns[@intCast(gbe.int_lit - 1)];
                if (target_item == .expr and (exprHasAggregate(target_item.expr.expr) or exprHasWindow(target_item.expr.expr))) {
                    return error.AggregateNotAllowed;
                }
            } else {
                try self.validateExprStatic(gbe, &rel, null, null, false, false, sel.columns, sel.windows);
            }
        }
        if (sel.having) |hv| {
            try self.validateExprStatic(hv, &rel, null, null, true, false, sel.columns, sel.windows);
        }
        for (sel.columns) |item| {
            switch (item) {
                .expr => |ex| try self.validateExprStatic(ex.expr, &rel, null, null, true, true, null, sel.windows),
                .qualified_star => |qs| {
                    var found_t = false;
                    for (rel.col_tables.items) |rt| {
                        if (std.ascii.eqlIgnoreCase(rt, qs.table)) {
                            found_t = true;
                            break;
                        }
                    }
                    if (!found_t) return error.TableNotFound;
                },
                .star => {},
            }
        }
        for (sel.order_by) |ob| {
            if (ob.expr.* == .int_lit) {
                if (ob.expr.int_lit <= 0) return error.InvalidOrderByOrdinal;
            } else {
                try self.validateExprStatic(ob.expr, &rel, null, null, true, true, sel.columns, sel.windows);
            }
        }

        // Filter WHERE (reuse single bindings buffer & preserve enclosing correlated outer scopes!)
        if (sel.where) |wh| {
            const binds = try rel.initBindingBuf(self.allocator);
            defer self.allocator.free(binds);
            const prev_outer = self.outer_bindings;
            const merged_outer: []expr_mod.ColumnBinding = if (prev_outer.len > 0) blk: {
                const m = try self.allocator.alloc(expr_mod.ColumnBinding, binds.len + prev_outer.len);
                @memcpy(m[binds.len..], prev_outer);
                break :blk m;
            } else binds;
            defer if (prev_outer.len > 0) self.allocator.free(merged_outer);
            self.outer_bindings = merged_outer;
            defer self.outer_bindings = prev_outer;
            var keep_idx: usize = 0;
            for (rel.rows.items) |row| {
                rel.fillBindings(binds, row);
                if (prev_outer.len > 0) @memcpy(merged_outer[0..binds.len], binds);
                var wv = try self.evalExprSimple(wh, binds);
                defer wv.deinit(self.allocator);
                if (wv.isTruthy()) {
                    rel.rows.items[keep_idx] = row;
                    keep_idx += 1;
                } else {
                    value_mod.freeRow(self.allocator, row);
                }
            }
            rel.rows.items.len = keep_idx;
        }

        // Check if query uses GROUP BY or Aggregates and/or Window functions
        const has_agg = sel.group_by.len > 0 or sel.having != null or selectHasAggregates(sel);
        const has_win = selectHasWindows(sel);

        var res = ExecResult.init(self.allocator);
        errdefer res.deinit();

        var already_sorted = false;
        if (has_agg and has_win) {
            already_sorted = try self.execGroupedAndWindowedSelect(&res, sel, &rel);
        } else if (has_agg) {
            already_sorted = try self.execGroupedSelect(&res, sel, &rel);
        } else if (has_win) {
            already_sorted = try self.execWindowedSelect(&res, sel, &rel, null);
        } else {
            already_sorted = try self.execSimpleProjection(&res, sel, &rel);
        }

        if (sel.distinct) {
            try self.deduplicateRows(&res.rows);
        }
        if (sel.calc_found_rows) {
            self.session.found_rows = @intCast(res.rows.items.len);
        }
        if (sel.order_by.len > 0 and !already_sorted) {
            // Compute Top-K bound when LIMIT is present and SQL_CALC_FOUND_ROWS is not active
            var top_k: ?usize = null;
            if (!sel.calc_found_rows and sel.limit != null) {
                var lim_v = self.evalExprSimple(sel.limit.?, &.{}) catch null;
                defer if (lim_v) |*v| v.deinit(self.allocator);
                if (lim_v) |lv| {
                    const li = lv.toInt64() catch -1;
                    if (li >= 0) {
                        var off: usize = 0;
                        if (sel.offset) |oe| {
                            var ov = self.evalExprSimple(oe, &.{}) catch null;
                            defer if (ov) |*v| v.deinit(self.allocator);
                            if (ov) |o| {
                                const oi = o.toInt64() catch 0;
                                if (oi > 0) off = @intCast(oi);
                            }
                        }
                        top_k = @as(usize, @intCast(li)) +| off;
                    }
                }
            }
            try self.sortResultRowsTopK(&res, sel.order_by, top_k);
        }
        try self.applyLimitOffset(&res, sel.limit, sel.offset);
        return res;
    }

    fn evalTableRef(self: *Executor, ref: *const ast.TableRef, hint_where: ?*const ast.Expr, locking: ast.LockingClause) anyerror!JoinedRel {
        switch (ref.*) {
            .table => |t| {
                const alias = t.alias orelse t.name;

                // 1. Check CTEs first
                if (t.schema == null) {
                    const low = try Catalog.lowerDup(self.allocator, t.name);
                    defer self.allocator.free(low);
                    if (self.cte_map.getPtr(low)) |cte_rel| {
                        var out = JoinedRel.init(self.allocator);
                        for (cte_rel.columns.items) |c| {
                            try out.col_tables.append(self.allocator, try self.allocator.dupe(u8, alias));
                            try out.col_names.append(self.allocator, try self.allocator.dupe(u8, c.name));
                            try out.col_specs.append(self.allocator, c.type_spec);
                            try out.col_colls.append(self.allocator, null);
                        }
                        for (cte_rel.rows.items) |r| try out.rows.append(self.allocator, try cloneRow(self.allocator, r));
                        return out;
                    }
                }

                // 2. Check Virtual Catalogs (information_schema, pg_catalog, mysql, sqlite_master)
                if (virtual_catalogs.isVirtualTable(t.schema, t.name, self.session.dialect)) {
                    const vctx = virtual_catalogs.VirtualContext{
                        .catalog = self.catalog,
                        .lsm = self.lsm,
                        .session = self.session,
                        .activity = self.activity,
                        .replication_position = self.replication_position,
                        .last_commit_position = self.last_commit_position,
                        .describe_view_ctx = self,
                        .describe_view_fn = describeViewThunk,
                    };
                    var vr = try virtual_catalogs.queryVirtualTable(self.allocator, t.schema, t.name, &vctx);
                    defer vr.deinit();
                    return self.execResultToJoinedRel(&vr, alias);
                }

                const canon = try Catalog.canonicalName(self.allocator, t.schema, t.name, self.session.current_schema);
                defer self.allocator.free(canon);

                // 3. Check Views
                if (self.catalog.views.getPtr(canon)) |vw| {
                    var parsed = try parser.parse(self.allocator, vw.query_sql, .{ .dialect = vw.definition_dialect });
                    defer parsed.deinit();
                    var vr = try self.executeStatement(parsed.stmt);
                    defer vr.deinit();
                    if (vw.columns.items.len > 0 and vw.columns.items.len == vr.columns.items.len) {
                        for (vw.columns.items, 0..) |cn, i| {
                            self.allocator.free(vr.columns.items[i].name);
                            vr.columns.items[i].name = try self.allocator.dupe(u8, cn);
                        }
                    }
                    return self.execResultToJoinedRel(&vr, alias);
                }

                // 4. Physical Table (unified PK point/IN/range, secondary index, and fulltext inverted-index access paths!)
                const tbl = self.catalog.getTable(canon) orelse return error.TableNotFound;
                var out = JoinedRel.init(self.allocator);
                errdefer out.deinit();
                for (tbl.columns.items) |c| {
                    try out.col_tables.append(self.allocator, try self.allocator.dupe(u8, alias));
                    try out.col_names.append(self.allocator, try self.allocator.dupe(u8, c.name));
                    try out.col_specs.append(self.allocator, c.type_spec);
                    try out.col_colls.append(self.allocator, c.effectiveCollation(tbl.default_collation, self.catalog.collation));
                }

                var kvs = try self.scanTableCandidateKVs(tbl, alias, hint_where);
                defer {
                    for (kvs.items) |kv| {
                        self.allocator.free(kv.key);
                        self.allocator.free(kv.value);
                    }
                    kvs.deinit(self.allocator);
                }
                try out.rows.ensureTotalCapacity(self.allocator, kvs.items.len);
                for (kvs.items) |kv| {
                    if (locking.mode != .none) {
                        const lkind: LockRequestKind = if (locking.mode == .update) .row_exclusive else .row_shared;
                        const acquired = try self.acquireLock(lkind, kv.key, locking.wait_policy);
                        if (!acquired) continue; // SKIP LOCKED
                    }
                    const row = try value_mod.decodeRow(self.allocator, kv.value, tbl.columns.items.len);
                    out.rows.appendAssumeCapacity(row);
                }
                return out;
            },
            .subquery => |sq| {
                var qr = try self.execQuery(sq.query);
                defer qr.deinit();
                return self.execResultToJoinedRel(&qr, sq.alias);
            },
            .join => |j| {
                // Cost-based multi-way join reordering for 3+ INNER JOIN chains (uses ANALYZE stats + estimateRange!)
                if (j.join_type == .inner and !j.natural and j.using.len == 0) {
                    if (try self.tryEvalReorderedInnerJoin(ref, hint_where, locking)) |reordered| {
                        return reordered;
                    }
                }

                // Push single-side WHERE conjuncts down to join children (enables indexes & early filtering!)
                var left_hint: ?*const ast.Expr = null;
                var right_hint: ?*const ast.Expr = null;
                var left_filters: std.ArrayList(*const ast.Expr) = .empty;
                defer left_filters.deinit(self.allocator);
                var right_filters: std.ArrayList(*const ast.Expr) = .empty;
                defer right_filters.deinit(self.allocator);

                if (hint_where) |wh| {
                    var left_aliases: std.ArrayList([]const u8) = .empty;
                    defer left_aliases.deinit(self.allocator);
                    var right_aliases: std.ArrayList([]const u8) = .empty;
                    defer right_aliases.deinit(self.allocator);
                    try collectTableRefAliases(self.allocator, j.left, &left_aliases);
                    try collectTableRefAliases(self.allocator, j.right, &right_aliases);

                    var conjuncts: std.ArrayList(*const ast.Expr) = .empty;
                    defer conjuncts.deinit(self.allocator);
                    try collectAndConjuncts(self.allocator, wh, &conjuncts);

                    const can_push_left = (j.join_type == .inner or j.join_type == .left or j.join_type == .cross);
                    const can_push_right = (j.join_type == .inner or j.join_type == .right or j.join_type == .cross);

                    for (conjuncts.items) |c| {
                        const side = classifyExprSide(c, left_aliases.items, right_aliases.items);
                        if (side == .left_only and can_push_left) {
                            if (left_hint == null) left_hint = c;
                            try left_filters.append(self.allocator, c);
                        } else if (side == .right_only and can_push_right) {
                            if (right_hint == null) right_hint = c;
                            try right_filters.append(self.allocator, c);
                        }
                    }
                }

                var left = try self.evalTableRef(j.left, left_hint, locking);
                defer left.deinit();
                if (left_filters.items.len > 0) {
                    try self.filterJoinedRelInPlace(&left, left_filters.items);
                }

                var right = try self.evalTableRef(j.right, right_hint, locking);
                defer right.deinit();
                if (right_filters.items.len > 0) {
                    try self.filterJoinedRelInPlace(&right, right_filters.items);
                }

                return self.execJoin(&left, &right, j.join_type, j.natural, j.on, j.using);
            },
        }
    }

    fn evalJoinedRelEstimate(self: *Executor, leaf: *const ast.TableRef, filters: []const *const ast.Expr) f64 {
        if (leaf.* != .table) return 1000.0;
        const t = leaf.table;
        const alias = t.alias orelse t.name;
        const canon = Catalog.canonicalName(self.allocator, t.schema, t.name, self.session.current_schema) catch return 1000.0;
        defer self.allocator.free(canon);
        const tbl = self.catalog.getTable(canon) orelse return 1000.0;

        var base_rows: f64 = if (self.catalog.stats.get(canon)) |s| @as(f64, @floatFromInt(@max(1, s))) else blk: {
            const est = self.lsm.estimateRange(self.allocator, self.snapshot, &tbl.rowPrefix(), &tbl.rowRangeEnd()) catch break :blk 1000.0;
            break :blk @as(f64, @floatFromInt(@max(1, est.rows)));
        };

        for (filters) |f| {
            if (f.* == .binary and f.binary.op == .eq) {
                var col: ?[]const u8 = null;
                if (f.binary.left.* == .column_ref and !exprHasColumnRef(f.binary.right)) {
                    col = f.binary.left.column_ref.column;
                } else if (f.binary.right.* == .column_ref and !exprHasColumnRef(f.binary.left)) {
                    col = f.binary.right.column_ref.column;
                }
                if (col) |cn| {
                    _ = alias;
                    base_rows *= self.catalog.estimateEqualitySelectivity(canon, cn);
                }
            } else {
                base_rows *= 0.35;
            }
        }
        return @max(1.0, base_rows);
    }

    fn flattenInnerJoinChain(
        allocator: std.mem.Allocator,
        ref: *const ast.TableRef,
        leaves: *std.ArrayList(*const ast.TableRef),
        preds: *std.ArrayList(*const ast.Expr),
    ) !bool {
        switch (ref.*) {
            .table, .subquery => {
                try leaves.append(allocator, ref);
                return true;
            },
            .join => |j| {
                if (j.join_type != .inner or j.natural or j.using.len > 0) return false;
                if (!try flattenInnerJoinChain(allocator, j.left, leaves, preds)) return false;
                if (!try flattenInnerJoinChain(allocator, j.right, leaves, preds)) return false;
                if (j.on) |on_e| try collectAndConjuncts(allocator, on_e, preds);
                return true;
            },
        }
    }

    fn exprReferencedInAliases(e: *const ast.Expr, alias_set: []const []const u8) bool {
        switch (e.*) {
            .column_ref => |cr| {
                const t = cr.table orelse return false;
                for (alias_set) |a| if (std.ascii.eqlIgnoreCase(t, a)) return true;
                return false;
            },
            .binary => |b| return exprReferencedInAliases(b.left, alias_set) or exprReferencedInAliases(b.right, alias_set),
            .unary => |u| return exprReferencedInAliases(u.operand, alias_set),
            .between => |bt| return exprReferencedInAliases(bt.expr, alias_set) or exprReferencedInAliases(bt.low, alias_set) or exprReferencedInAliases(bt.high, alias_set),
            .in_list => |il| {
                if (exprReferencedInAliases(il.expr, alias_set)) return true;
                for (il.values) |v| if (exprReferencedInAliases(v, alias_set)) return true;
                return false;
            },
            .like => |lk| return exprReferencedInAliases(lk.expr, alias_set) or exprReferencedInAliases(lk.pattern, alias_set),
            .is_null => |in| return exprReferencedInAliases(in.expr, alias_set),
            .func_call => |fc| {
                for (fc.args) |a| if (exprReferencedInAliases(a, alias_set)) return true;
                return false;
            },
            else => return false,
        }
    }

    fn exprOnlyUsesAliases(e: *const ast.Expr, alias_set: []const []const u8) bool {
        switch (e.*) {
            .column_ref => |cr| {
                const t = cr.table orelse return false;
                for (alias_set) |a| if (std.ascii.eqlIgnoreCase(t, a)) return true;
                return false;
            },
            .int_lit, .float_lit, .string_lit, .bool_lit, .null_lit, .param => return true,
            .binary => |b| return exprOnlyUsesAliases(b.left, alias_set) and exprOnlyUsesAliases(b.right, alias_set),
            .unary => |u| return exprOnlyUsesAliases(u.operand, alias_set),
            .between => |bt| return exprOnlyUsesAliases(bt.expr, alias_set) and exprOnlyUsesAliases(bt.low, alias_set) and exprOnlyUsesAliases(bt.high, alias_set),
            .in_list => |il| {
                if (!exprOnlyUsesAliases(il.expr, alias_set)) return false;
                for (il.values) |v| if (!exprOnlyUsesAliases(v, alias_set)) return false;
                return true;
            },
            .like => |lk| return exprOnlyUsesAliases(lk.expr, alias_set) and exprOnlyUsesAliases(lk.pattern, alias_set),
            .is_null => |in| return exprOnlyUsesAliases(in.expr, alias_set),
            .func_call => |fc| {
                for (fc.args) |a| if (!exprOnlyUsesAliases(a, alias_set)) return false;
                return true;
            },
            else => return false,
        }
    }

    /// Cost-based greedy join ordering for 3..12 INNER JOIN relations with qualified join predicates.
    fn tryEvalReorderedInnerJoin(
        self: *Executor,
        ref: *const ast.TableRef,
        hint_where: ?*const ast.Expr,
        locking: ast.LockingClause,
    ) anyerror!?JoinedRel {
        var leaves: std.ArrayList(*const ast.TableRef) = .empty;
        defer leaves.deinit(self.allocator);
        var preds: std.ArrayList(*const ast.Expr) = .empty;
        defer preds.deinit(self.allocator);

        if (!try flattenInnerJoinChain(self.allocator, ref, &leaves, &preds)) return null;
        if (leaves.items.len < 3 or leaves.items.len > 12) return null;
        if (hint_where) |wh| try collectAndConjuncts(self.allocator, wh, &preds);

        const n = leaves.items.len;
        const leaf_aliases = try self.allocator.alloc([]const u8, n);
        defer self.allocator.free(leaf_aliases);
        for (leaves.items, 0..) |lf, i| {
            leaf_aliases[i] = switch (lf.*) {
                .table => |t| t.alias orelse t.name,
                .subquery => |sq| sq.alias,
                else => return null,
            };
        }

        // Partition predicates into single-leaf filters vs multi-leaf join predicates
        const leaf_filters = try self.allocator.alloc(std.ArrayList(*const ast.Expr), n);
        defer {
            for (leaf_filters) |*lf| lf.deinit(self.allocator);
            self.allocator.free(leaf_filters);
        }
        for (leaf_filters) |*lf| lf.* = .empty;

        var join_preds: std.ArrayList(*const ast.Expr) = .empty;
        defer join_preds.deinit(self.allocator);

        for (preds.items) |p| {
            var single_owner: ?usize = null;
            for (0..n) |i| {
                const one = [_][]const u8{leaf_aliases[i]};
                if (exprOnlyUsesAliases(p, &one) and exprReferencedInAliases(p, &one)) {
                    single_owner = i;
                    break;
                }
            }
            if (single_owner) |idx| {
                try leaf_filters[idx].append(self.allocator, p);
            } else {
                // Only participate in reordering if every predicate is table-qualified
                if (!exprOnlyUsesAliases(p, leaf_aliases)) return null;
                try join_preds.append(self.allocator, p);
            }
        }
        if (join_preds.items.len == 0) return null;

        // Estimate filtered leaf cardinalities using ANALYZE stats + sub-linear estimateRange
        const est_rows = try self.allocator.alloc(f64, n);
        defer self.allocator.free(est_rows);
        for (0..n) |i| {
            est_rows[i] = self.evalJoinedRelEstimate(leaves.items[i], leaf_filters[i].items);
        }

        // Greedy cost-based ordering: start with smallest leaf, repeatedly add connected leaf minimizing cost
        var used = try self.allocator.alloc(bool, n);
        defer self.allocator.free(used);
        @memset(used, false);
        var order: std.ArrayList(usize) = .empty;
        defer order.deinit(self.allocator);

        var start_idx: usize = 0;
        for (1..n) |i| if (est_rows[i] < est_rows[start_idx]) {
            start_idx = i;
        };
        used[start_idx] = true;
        try order.append(self.allocator, start_idx);

        var joined_aliases: std.ArrayList([]const u8) = .empty;
        defer joined_aliases.deinit(self.allocator);
        try joined_aliases.append(self.allocator, leaf_aliases[start_idx]);

        while (order.items.len < n) {
            var best_next: ?usize = null;
            var best_cost: f64 = std.math.inf(f64);
            for (0..n) |cand| {
                if (used[cand]) continue;
                try joined_aliases.append(self.allocator, leaf_aliases[cand]);
                defer _ = joined_aliases.pop();

                var has_eq_edge = false;
                var edge_count: usize = 0;
                const cand_one = [_][]const u8{leaf_aliases[cand]};
                for (join_preds.items) |jp| {
                    if (exprOnlyUsesAliases(jp, joined_aliases.items) and exprReferencedInAliases(jp, &cand_one)) {
                        edge_count += 1;
                        if (jp.* == .binary and jp.binary.op == .eq) has_eq_edge = true;
                    }
                }
                const penalty: f64 = if (has_eq_edge) 1.0 / @as(f64, @floatFromInt(edge_count + 1)) else if (edge_count > 0) 2.0 else 10000.0;
                const cost = est_rows[cand] * penalty;
                if (cost < best_cost) {
                    best_cost = cost;
                    best_next = cand;
                }
            }
            const pick = best_next orelse break;
            used[pick] = true;
            try order.append(self.allocator, pick);
            try joined_aliases.append(self.allocator, leaf_aliases[pick]);
        }

        // Execute the chosen join order, applying newly-satisfied join predicates at each step!
        const first_i = order.items[0];
        const first_hint: ?*const ast.Expr = if (leaf_filters[first_i].items.len > 0) leaf_filters[first_i].items[0] else null;
        var acc = try self.evalTableRef(leaves.items[first_i], first_hint, locking);
        errdefer acc.deinit();
        if (leaf_filters[first_i].items.len > 0) try self.filterJoinedRelInPlace(&acc, leaf_filters[first_i].items);

        var applied = try self.allocator.alloc(bool, join_preds.items.len);
        defer self.allocator.free(applied);
        @memset(applied, false);

        var cur_aliases: std.ArrayList([]const u8) = .empty;
        defer cur_aliases.deinit(self.allocator);
        try cur_aliases.append(self.allocator, leaf_aliases[first_i]);

        for (order.items[1..]) |next_i| {
            const nhint: ?*const ast.Expr = if (leaf_filters[next_i].items.len > 0) leaf_filters[next_i].items[0] else null;
            var right = try self.evalTableRef(leaves.items[next_i], nhint, locking);
            defer right.deinit();
            if (leaf_filters[next_i].items.len > 0) try self.filterJoinedRelInPlace(&right, leaf_filters[next_i].items);

            try cur_aliases.append(self.allocator, leaf_aliases[next_i]);
            var step_preds: std.ArrayList(*const ast.Expr) = .empty;
            defer step_preds.deinit(self.allocator);
            for (join_preds.items, 0..) |jp, pi| {
                if (applied[pi]) continue;
                if (exprOnlyUsesAliases(jp, cur_aliases.items)) {
                    try step_preds.append(self.allocator, jp);
                    applied[pi] = true;
                }
            }

            // Pick the primary equality predicate for hash/merge join ON, and filter any extra step predicates
            var primary_on: ?*const ast.Expr = null;
            var extra_filters: std.ArrayList(*const ast.Expr) = .empty;
            defer extra_filters.deinit(self.allocator);
            for (step_preds.items) |sp| {
                if (primary_on == null and sp.* == .binary and sp.binary.op == .eq) {
                    primary_on = sp;
                } else {
                    try extra_filters.append(self.allocator, sp);
                }
            }
            if (primary_on == null and extra_filters.items.len > 0) {
                primary_on = extra_filters.orderedRemove(0);
            }

            const joined = try self.execJoin(&acc, &right, .inner, false, primary_on, &.{});
            acc.deinit();
            acc = joined;
            if (extra_filters.items.len > 0) {
                try self.filterJoinedRelInPlace(&acc, extra_filters.items);
            }
        }
        return acc;
    }

    /// O(1)-memory streaming ordered GROUP BY when grouping on a leading PK prefix of a clustered table!
    fn tryOrderedGroupBy(self: *Executor, sel: *const ast.SelectStmt) !?ExecResult {
        if (sel.group_by.len == 0 or sel.having != null or sel.distinct or sel.locking.mode != .none) return null;
        if (selectHasWindows(sel) or self.overlay.latest.count() > 0) return null;
        const fr = sel.from orelse return null;
        if (fr.* != .table) return null;
        const t = fr.table;
        if (virtual_catalogs.isVirtualTable(t.schema, t.name, self.session.dialect)) return null;
        const canon = try Catalog.canonicalName(self.allocator, t.schema, t.name, self.session.current_schema);
        defer self.allocator.free(canon);
        if (self.catalog.views.contains(canon)) return null;
        const tbl = self.catalog.getTable(canon) orelse return null;
        if (tbl.pk_columns.items.len < sel.group_by.len) return null;
        const alias = t.alias orelse t.name;

        // Verify GROUP BY matches tbl.pk_columns[0..group_by.len] in exact order
        const grp_col_indices = try self.allocator.alloc(usize, sel.group_by.len);
        defer self.allocator.free(grp_col_indices);
        for (sel.group_by, 0..) |gbe, gi| {
            if (!matchesColRef(gbe, tbl.pk_columns.items[gi], alias, tbl.name)) return null;
            grp_col_indices[gi] = tbl.findColumnIndex(tbl.pk_columns.items[gi]) orelse return null;
        }

        // Verify every SELECT item is either a GROUP BY column or a simple streaming aggregate
        const StreamAggKind = enum { group_col, count_star, count_col, sum_col, avg_col, min_col, max_col };
        const StreamItem = struct {
            kind: StreamAggKind,
            col_idx: usize = 0,
            name: []const u8,
            spec: value_mod.TypeSpec = .{},
        };
        var items: std.ArrayList(StreamItem) = .empty;
        defer items.deinit(self.allocator);

        for (sel.columns) |col_item| {
            if (col_item != .expr) return null;
            const ex = col_item.expr;
            const cname = ex.alias orelse if (ex.expr.* == .column_ref) ex.expr.column_ref.column else ex.raw_text;
            switch (ex.expr.*) {
                .column_ref => |cr| {
                    var matched_g: ?usize = null;
                    for (grp_col_indices) |gci| {
                        if (std.ascii.eqlIgnoreCase(tbl.columns.items[gci].name, cr.column)) {
                            matched_g = gci;
                            break;
                        }
                    }
                    const ci = matched_g orelse return null;
                    try items.append(self.allocator, .{ .kind = .group_col, .col_idx = ci, .name = cname, .spec = tbl.columns.items[ci].type_spec });
                },
                .func_call => |fc| {
                    if (fc.distinct or fc.over != null or fc.filter != null) return null;
                    if (std.ascii.eqlIgnoreCase(fc.name, "COUNT") and fc.star) {
                        try items.append(self.allocator, .{ .kind = .count_star, .name = cname, .spec = .{ .col_type = .integer } });
                    } else if (fc.args.len == 1 and fc.args[0].* == .column_ref) {
                        const ci = tbl.findColumnIndex(fc.args[0].column_ref.column) orelse return null;
                        const kind: StreamAggKind = if (std.ascii.eqlIgnoreCase(fc.name, "COUNT"))
                            .count_col
                        else if (std.ascii.eqlIgnoreCase(fc.name, "SUM"))
                            .sum_col
                        else if (std.ascii.eqlIgnoreCase(fc.name, "AVG"))
                            .avg_col
                        else if (std.ascii.eqlIgnoreCase(fc.name, "MIN"))
                            .min_col
                        else if (std.ascii.eqlIgnoreCase(fc.name, "MAX"))
                            .max_col
                        else
                            return null;
                        try items.append(self.allocator, .{ .kind = kind, .col_idx = ci, .name = cname });
                    } else return null;
                },
                else => return null,
            }
        }

        // Open lazy streaming iterator over clustered table rows (O(1) memory!)
        const pfx = tbl.rowPrefix();
        const end_pfx = tbl.rowRangeEnd();
        var sit = try self.lsm.newStreamingIterator(self.allocator, self.snapshot, &pfx, &end_pfx);
        defer sit.deinit();

        const AccState = struct {
            count: i64 = 0,
            sum_int: i64 = 0,
            sum_float: f64 = 0,
            has_float: bool = false,
            has_val: bool = false,
            extreme: Value = .null_val,
        };
        const accs = try self.allocator.alloc(AccState, items.items.len);
        defer {
            for (accs) |*a| a.extreme.deinit(self.allocator);
            self.allocator.free(accs);
        }
        @memset(accs, .{});

        var cur_grp_vals: ?[]Value = null;
        defer if (cur_grp_vals) |gv| value_mod.freeRow(self.allocator, gv);

        // Optional WHERE filter bindings buffer
        var col_tables: std.ArrayList([]const u8) = .empty;
        defer col_tables.deinit(self.allocator);
        var binds = try self.allocator.alloc(expr_mod.ColumnBinding, tbl.columns.items.len);
        defer self.allocator.free(binds);
        for (tbl.columns.items, 0..) |c, i| {
            binds[i] = .{
                .table = alias,
                .column = c.name,
                .value = .null_val,
                .collation = c.effectiveCollation(tbl.default_collation, self.catalog.collation),
            };
        }

        var res = ExecResult.init(self.allocator);
        errdefer res.deinit();
        for (items.items) |it| try res.addColumn(it.name, it.spec);

        const flushGroup = struct {
            fn emit(allocator: std.mem.Allocator, out_res: *ExecResult, s_items: []const StreamItem, g_vals: []const Value, g_col_idxs: []const usize, st: []AccState) !void {
                const out_row = try allocator.alloc(Value, s_items.len);
                errdefer value_mod.freeRow(allocator, out_row);
                @memset(out_row, .null_val);
                for (s_items, 0..) |it, idx| {
                    switch (it.kind) {
                        .group_col => {
                            for (g_col_idxs, 0..) |gci, gi| {
                                if (gci == it.col_idx) {
                                    out_row[idx] = try g_vals[gi].clone(allocator);
                                    break;
                                }
                            }
                        },
                        .count_star, .count_col => out_row[idx] = .{ .integer = st[idx].count },
                        .sum_col => {
                            if (!st[idx].has_val) out_row[idx] = .null_val else if (st[idx].has_float) out_row[idx] = .{ .real = st[idx].sum_float } else out_row[idx] = .{ .integer = st[idx].sum_int };
                        },
                        .avg_col => {
                            if (st[idx].count == 0) out_row[idx] = .null_val else out_row[idx] = .{ .real = (if (st[idx].has_float) st[idx].sum_float else @as(f64, @floatFromInt(st[idx].sum_int))) / @as(f64, @floatFromInt(st[idx].count)) };
                        },
                        .min_col, .max_col => {
                            out_row[idx] = if (st[idx].has_val) try st[idx].extreme.clone(allocator) else .null_val;
                        },
                    }
                    st[idx].extreme.deinit(allocator);
                    st[idx] = .{};
                }
                try out_res.addRow(out_row);
            }
        }.emit;

        while (sit.isValid()) : (try sit.advance()) {
            const row = try value_mod.decodeRow(self.allocator, sit.value(), tbl.columns.items.len);
            defer value_mod.freeRow(self.allocator, row);

            if (sel.where) |wh| {
                for (binds, 0..) |*b, i| b.value = row[i];
                var wv = try self.evalExprSimple(wh, binds);
                defer wv.deinit(self.allocator);
                if (!wv.isTruthy()) continue;
            }

            // Detect group boundary in clustered PK order
            if (cur_grp_vals) |gv| {
                var same = true;
                for (grp_col_indices, 0..) |gci, gi| {
                    if ((try Value.compare(self.allocator, gv[gi], row[gci], self.catalog.collation)) != .eq) {
                        same = false;
                        break;
                    }
                }
                if (!same) {
                    try flushGroup(self.allocator, &res, items.items, gv, grp_col_indices, accs);
                    value_mod.freeRow(self.allocator, gv);
                    cur_grp_vals = null;
                }
            }
            if (cur_grp_vals == null) {
                const ng = try self.allocator.alloc(Value, grp_col_indices.len);
                errdefer value_mod.freeRow(self.allocator, ng);
                for (grp_col_indices, 0..) |gci, gi| ng[gi] = try row[gci].clone(self.allocator);
                cur_grp_vals = ng;
            }

            // Update streaming accumulators for current group
            for (items.items, 0..) |it, idx| {
                switch (it.kind) {
                    .group_col => {},
                    .count_star => accs[idx].count += 1,
                    .count_col => if (!row[it.col_idx].isNull()) {
                        accs[idx].count += 1;
                    },
                    .sum_col, .avg_col => {
                        const v = row[it.col_idx];
                        if (!v.isNull()) {
                            accs[idx].count += 1;
                            accs[idx].has_val = true;
                            if (v == .integer and !accs[idx].has_float) {
                                accs[idx].sum_int +|= v.integer;
                            } else {
                                if (!accs[idx].has_float) {
                                    accs[idx].sum_float = @floatFromInt(accs[idx].sum_int);
                                    accs[idx].has_float = true;
                                }
                                accs[idx].sum_float += v.toFloat64() catch 0;
                            }
                        }
                    },
                    .min_col => {
                        const v = row[it.col_idx];
                        if (!v.isNull()) {
                            if (!accs[idx].has_val or (try Value.compare(self.allocator, v, accs[idx].extreme, self.catalog.collation)) == .lt) {
                                accs[idx].extreme.deinit(self.allocator);
                                accs[idx].extreme = try v.clone(self.allocator);
                                accs[idx].has_val = true;
                            }
                        }
                    },
                    .max_col => {
                        const v = row[it.col_idx];
                        if (!v.isNull()) {
                            if (!accs[idx].has_val or (try Value.compare(self.allocator, v, accs[idx].extreme, self.catalog.collation)) == .gt) {
                                accs[idx].extreme.deinit(self.allocator);
                                accs[idx].extreme = try v.clone(self.allocator);
                                accs[idx].has_val = true;
                            }
                        }
                    },
                }
            }
        }

        if (cur_grp_vals) |gv| {
            try flushGroup(self.allocator, &res, items.items, gv, grp_col_indices, accs);
        }

        if (sel.order_by.len > 0) try self.sortResultRowsTopK(&res, sel.order_by, null);
        try self.applyLimitOffset(&res, sel.limit, sel.offset);
        return res;
    }

    // ========================================================================
    // Unified Table Access Path Planner (PK Point / IN / Range, Secondary Index,
    // Fulltext Inverted Index, and Fast Scalar COUNT(*))
    // ========================================================================

    const AccessPlanKind = enum {
        pk_point,
        pk_in,
        pk_range,
        fulltext_index,
        sec_index_eq,
        sec_index_in,
        sec_index_range,
        full_scan,
    };

    fn collectAndConjuncts(allocator: std.mem.Allocator, e: *const ast.Expr, out: *std.ArrayList(*const ast.Expr)) !void {
        if (e.* == .binary and e.binary.op == .and_op) {
            try collectAndConjuncts(allocator, e.binary.left, out);
            try collectAndConjuncts(allocator, e.binary.right, out);
        } else {
            try out.append(allocator, e);
        }
    }

    fn matchesColRef(e: *const ast.Expr, col_name: []const u8, alias: []const u8, tbl_name: []const u8) bool {
        if (e.* != .column_ref) return false;
        if (!std.ascii.eqlIgnoreCase(e.column_ref.column, col_name)) return false;
        if (e.column_ref.table) |t| {
            return std.ascii.eqlIgnoreCase(t, alias) or std.ascii.eqlIgnoreCase(t, tbl_name);
        }
        return true;
    }

    fn isRangeSafeColType(ct: value_mod.ColumnType) bool {
        return switch (ct) {
            .integer, .unsigned, .real, .text, .blob, .decimal => true,
            else => false,
        };
    }

    fn evalConstForCol(self: *Executor, e: *const ast.Expr, spec: value_mod.TypeSpec) ?Value {
        if (exprHasColumnRef(e)) return null;
        var val = self.evalExprSimple(e, &.{}) catch return null;
        defer val.deinit(self.allocator);
        if (val.isNull()) return null;
        return value_mod.coerceForColumn(self.allocator, val, spec, self.session.dialect) catch null;
    }

    /// Evaluates a single `COUNT(*)` query without fetching/decoding table rows when possible.
    fn tryFastScalarCount(self: *Executor, sel: *const ast.SelectStmt) !?ExecResult {
        if (sel.distinct or sel.group_by.len > 0 or sel.having != null or sel.locking.mode != .none) return null;
        if (sel.columns.len != 1) return null;
        const item = sel.columns[0];
        if (item != .expr) return null;
        const e = item.expr.expr;
        if (e.* != .func_call) return null;
        const fc = e.func_call;
        if (!std.ascii.eqlIgnoreCase(fc.name, "COUNT") or !fc.star or fc.filter != null or fc.over != null) return null;

        const fr = sel.from orelse return null;
        if (fr.* != .table) return null;
        const t = fr.table;
        if (t.schema == null) {
            const low = try Catalog.lowerDup(self.allocator, t.name);
            defer self.allocator.free(low);
            if (self.cte_map.contains(low)) return null;
        }
        if (virtual_catalogs.isVirtualTable(t.schema, t.name, self.session.dialect)) return null;
        const canon = try Catalog.canonicalName(self.allocator, t.schema, t.name, self.session.current_schema);
        defer self.allocator.free(canon);
        if (self.catalog.views.contains(canon)) return null;
        const tbl = self.catalog.getTable(canon) orelse return null;
        const alias = t.alias orelse t.name;

        var count_val: ?i64 = null;

        if (sel.where == null) {
            if (self.overlay.latest.count() == 0) {
                const c = try self.lsm.countRangeAt(self.allocator, self.snapshot, &tbl.rowPrefix(), &tbl.rowRangeEnd());
                count_val = @intCast(c);
            }
        } else {
            const wh = sel.where.?;
            // Case A: Single equality `col = const` on any ready index leading column
            if (wh.* == .binary and wh.binary.op == .eq) {
                var iit = self.catalog.indexes.valueIterator();
                while (iit.next()) |idx| {
                    if (idx.state != .ready or idx.fulltext or idx.columns.items.len == 0) continue;
                    if (!std.ascii.eqlIgnoreCase(idx.table_name, tbl.name)) continue;
                    if (idx.prefix_lens.items.len > 0 and idx.prefix_lens.items[0] != 0) continue;
                    const cn = idx.columns.items[0];
                    const cidx = tbl.findColumnIndex(cn) orelse continue;
                    var ve: ?*const ast.Expr = null;
                    if (matchesColRef(wh.binary.left, cn, alias, tbl.name)) ve = wh.binary.right else if (matchesColRef(wh.binary.right, cn, alias, tbl.name)) ve = wh.binary.left;
                    if (ve) |val_e| {
                        if (self.evalConstForCol(val_e, tbl.columns.items[cidx].type_spec)) |cv| {
                            var cv_mut = cv;
                            defer cv_mut.deinit(self.allocator);
                            var lower: std.ArrayList(u8) = .empty;
                            defer lower.deinit(self.allocator);
                            const pfx = idx.indexPrefix();
                            try lower.appendSlice(self.allocator, &pfx);
                            const coll = tbl.columns.items[cidx].effectiveCollation(tbl.default_collation, self.catalog.collation);
                            try value_mod.appendClusteredValue(&lower, self.allocator, cv_mut, coll);
                            if (idx.columns.items.len == 1) try lower.append(self.allocator, ':');
                            const upper = try nextPrefixKey(self.allocator, lower.items);
                            defer self.allocator.free(upper);
                            count_val = try self.countIndexRange(lower.items, upper);
                            break;
                        }
                    }
                }
            } else if (wh.* == .binary and wh.binary.op == .or_op) {
                // Case B: `col = v1 OR col = v2 ...` on a single indexed column (disjoint index equality ranges!)
                var branches: std.ArrayList(*const ast.Expr) = .empty;
                defer branches.deinit(self.allocator);
                try collectOrDisjuncts(self.allocator, wh, &branches);
                if (branches.items.len >= 2 and branches.items.len <= 32) {
                    var iit = self.catalog.indexes.valueIterator();
                    while (iit.next()) |idx| {
                        if (idx.state != .ready or idx.fulltext or idx.columns.items.len == 0) continue;
                        if (!std.ascii.eqlIgnoreCase(idx.table_name, tbl.name)) continue;
                        if (idx.prefix_lens.items.len > 0 and idx.prefix_lens.items[0] != 0) continue;
                        const cn = idx.columns.items[0];
                        const cidx = tbl.findColumnIndex(cn) orelse continue;
                        const coll = tbl.columns.items[cidx].effectiveCollation(tbl.default_collation, self.catalog.collation);
                        const pfx = idx.indexPrefix();

                        var seen_lo = std.StringHashMap(void).init(self.allocator);
                        defer {
                            var kit = seen_lo.keyIterator();
                            while (kit.next()) |k| self.allocator.free(k.*);
                            seen_lo.deinit();
                        }
                        var all_ok = true;
                        var sum: i64 = 0;
                        for (branches.items) |br| {
                            if (br.* != .binary or br.binary.op != .eq) {
                                all_ok = false;
                                break;
                            }
                            var ve: ?*const ast.Expr = null;
                            if (matchesColRef(br.binary.left, cn, alias, tbl.name)) ve = br.binary.right else if (matchesColRef(br.binary.right, cn, alias, tbl.name)) ve = br.binary.left;
                            const val_e = ve orelse {
                                all_ok = false;
                                break;
                            };
                            var cv_mut = self.evalConstForCol(val_e, tbl.columns.items[cidx].type_spec) orelse {
                                all_ok = false;
                                break;
                            };
                            defer cv_mut.deinit(self.allocator);
                            var lower: std.ArrayList(u8) = .empty;
                            defer lower.deinit(self.allocator);
                            try lower.appendSlice(self.allocator, &pfx);
                            try value_mod.appendClusteredValue(&lower, self.allocator, cv_mut, coll);
                            if (idx.columns.items.len == 1) try lower.append(self.allocator, ':');
                            if (seen_lo.contains(lower.items)) continue;
                            try seen_lo.put(try self.allocator.dupe(u8, lower.items), {});
                            const upper = try nextPrefixKey(self.allocator, lower.items);
                            defer self.allocator.free(upper);
                            sum += try self.countIndexRange(lower.items, upper);
                        }
                        if (all_ok) {
                            count_val = sum;
                            break;
                        }
                    }
                }
            } else if (wh.* == .like and !wh.like.negated and !wh.like.is_glob and !wh.like.case_insensitive and wh.like.escape == null and !exprHasColumnRef(wh.like.pattern)) {
                // Case C: Exact pure `col LIKE 'prefix%'` (no `_` or inner `%`) on binary-collated indexed TEXT column
                if (self.evalExprSimple(wh.like.pattern, &.{}) catch null) |pv_const| {
                    var pv = pv_const;
                    defer pv.deinit(self.allocator);
                    if (pv == .text and pv.text.len >= 2 and pv.text[pv.text.len - 1] == '%') {
                        const lit_pfx = pv.text[0 .. pv.text.len - 1];
                        var pure = true;
                        for (lit_pfx) |ch| {
                            if (ch == '%' or ch == '_' or ch == '\\') {
                                pure = false;
                                break;
                            }
                        }
                        if (pure) {
                            var iit = self.catalog.indexes.valueIterator();
                            while (iit.next()) |idx| {
                                if (idx.state != .ready or idx.fulltext or idx.columns.items.len == 0) continue;
                                if (!std.ascii.eqlIgnoreCase(idx.table_name, tbl.name)) continue;
                                if (idx.prefix_lens.items.len > 0 and idx.prefix_lens.items[0] != 0) continue;
                                const cn = idx.columns.items[0];
                                if (!matchesColRef(wh.like.expr, cn, alias, tbl.name)) continue;
                                const cidx = tbl.findColumnIndex(cn) orelse continue;
                                const coll = tbl.columns.items[cidx].effectiveCollation(tbl.default_collation, self.catalog.collation);
                                if (coll != .binary or tbl.columns.items[cidx].type_spec.col_type != .text) continue;
                                const pfx = idx.indexPrefix();
                                var lo_buf: std.ArrayList(u8) = .empty;
                                defer lo_buf.deinit(self.allocator);
                                try lo_buf.appendSlice(self.allocator, &pfx);
                                try lo_buf.append(self.allocator, 0x03);
                                for (lit_pfx) |b| {
                                    if (b == 0x00) try lo_buf.appendSlice(self.allocator, &[_]u8{ 0x00, 0xff }) else try lo_buf.append(self.allocator, b);
                                }
                                const hi = try nextPrefixKey(self.allocator, lo_buf.items);
                                defer self.allocator.free(hi);
                                count_val = try self.countIndexRange(lo_buf.items, hi);
                                break;
                            }
                        }
                    }
                }
            }
        }

        if (count_val) |cv| {
            var res = ExecResult.init(self.allocator);
            errdefer res.deinit();
            const cname = item.expr.alias orelse item.expr.raw_text;
            try res.addColumn(cname, .{ .col_type = .integer });
            const row = try self.allocator.alloc(Value, 1);
            row[0] = .{ .integer = cv };
            try res.addRow(row);
            try self.applyLimitOffset(&res, sel.limit, sel.offset);
            return res;
        }
        return null;
    }

    /// Lazy O(offset + limit) streaming scan for `SELECT ... FROM tbl [WHERE pk (>|>=|<|<=) const [AND ...]] ORDER BY pk [ASC] LIMIT k [OFFSET o]`
    /// using LSMTree.visitRangeLimitWithSlot without scanning the rest of the table or sorting!
    fn tryStreamingPkOrderLimit(self: *Executor, sel: *const ast.SelectStmt) !?ExecResult {
        if (sel.distinct or sel.group_by.len > 0 or sel.having != null or sel.calc_found_rows) return null;
        if (sel.locking.mode != .none or sel.limit == null or sel.order_by.len != 1) return null;
        if (sel.order_by[0].desc or selectHasAggregates(sel) or selectHasWindows(sel)) return null;
        if (self.overlay.latest.count() > 0) return null;

        const fr = sel.from orelse return null;
        if (fr.* != .table) return null;
        const t = fr.table;
        if (t.schema == null) {
            const low = try Catalog.lowerDup(self.allocator, t.name);
            defer self.allocator.free(low);
            if (self.cte_map.contains(low)) return null;
        }
        if (virtual_catalogs.isVirtualTable(t.schema, t.name, self.session.dialect)) return null;
        const canon = try Catalog.canonicalName(self.allocator, t.schema, t.name, self.session.current_schema);
        defer self.allocator.free(canon);
        if (self.catalog.views.contains(canon)) return null;
        const tbl = self.catalog.getTable(canon) orelse return null;
        if (tbl.pk_columns.items.len != 1) return null;

        const alias = t.alias orelse t.name;
        const pk_name = tbl.pk_columns.items[0];
        if (!matchesColRef(sel.order_by[0].expr, pk_name, alias, tbl.name)) return null;
        const pk_idx = tbl.findColumnIndex(pk_name) orelse return null;
        const pk_spec = tbl.columns.items[pk_idx].type_spec;
        const pk_coll = tbl.columns.items[pk_idx].effectiveCollation(tbl.default_collation, self.catalog.collation);

        const pfx = tbl.rowPrefix();
        const end_pfx = tbl.rowRangeEnd();
        var lower_owned: ?[]u8 = null;
        defer if (lower_owned) |l| self.allocator.free(l);
        var upper_owned: ?[]u8 = null;
        defer if (upper_owned) |u| self.allocator.free(u);

        if (sel.where) |wh| {
            if (!isRangeSafeColType(pk_spec.col_type) or pk_spec.logical_type == .boolean) return null;
            var conjuncts: std.ArrayList(*const ast.Expr) = .empty;
            defer conjuncts.deinit(self.allocator);
            try collectAndConjuncts(self.allocator, wh, &conjuncts);
            for (conjuncts.items) |c| {
                // Only accept simple binary pk range comparisons; any other predicate falls back to full executor
                if (c.* != .binary) return null;
                const op = c.binary.op;
                if (op != .gt and op != .gte and op != .lt and op != .lte) return null;
                const matches_l = matchesColRef(c.binary.left, pk_name, alias, tbl.name);
                const matches_r = matchesColRef(c.binary.right, pk_name, alias, tbl.name);
                if (!matches_l and !matches_r) return null;
                const val_e = if (matches_l) c.binary.right else c.binary.left;
                if (exprHasColumnRef(val_e)) return null;
                var raw_v = self.evalExprSimple(val_e, &.{}) catch return null;
                defer raw_v.deinit(self.allocator);
                if (raw_v.isNull()) return null;
                try self.extractColRangeBounds(c, pk_name, alias, tbl.name, pk_spec, pk_coll, &pfx, true, &lower_owned, &upper_owned);
            }
            if (lower_owned == null and upper_owned == null) return null;
        }

        // Evaluate LIMIT and OFFSET
        var lv = self.evalExprSimple(sel.limit.?, &.{}) catch return null;
        defer lv.deinit(self.allocator);
        const li = lv.toInt64() catch return null;
        if (li < 0) return null;
        const lim: usize = @intCast(li);
        var off: usize = 0;
        if (sel.offset) |oe| {
            var ov = self.evalExprSimple(oe, &.{}) catch return null;
            defer ov.deinit(self.allocator);
            const oi = ov.toInt64() catch return null;
            if (oi < 0) return null;
            off = @intCast(oi);
        }

        const lo: []const u8 = lower_owned orelse &pfx;
        const hi: []const u8 = upper_owned orelse &end_pfx;

        var rel = JoinedRel.init(self.allocator);
        defer rel.deinit();
        for (tbl.columns.items) |c| {
            try rel.col_tables.append(self.allocator, try self.allocator.dupe(u8, alias));
            try rel.col_names.append(self.allocator, try self.allocator.dupe(u8, c.name));
            try rel.col_specs.append(self.allocator, c.type_spec);
            try rel.col_colls.append(self.allocator, c.effectiveCollation(tbl.default_collation, self.catalog.collation));
        }

        if (lim > 0 and std.mem.order(u8, lo, hi) == .lt) {
            const total_need = std.math.add(usize, off, lim) catch return null;
            const CollectCtx = struct {
                allocator: std.mem.Allocator,
                ncols: usize,
                off: usize,
                skipped: usize = 0,
                rel: *JoinedRel,

                fn onFound(c: *@This(), _: []const u8, val_bytes: []const u8) !void {
                    if (c.skipped < c.off) {
                        c.skipped += 1;
                        return;
                    }
                    const row = try value_mod.decodeRow(c.allocator, val_bytes, c.ncols);
                    try c.rel.rows.append(c.allocator, row);
                }
            };
            var cctx = CollectCtx{
                .allocator = self.allocator,
                .ncols = tbl.columns.items.len,
                .off = off,
                .rel = &rel,
            };
            _ = try self.lsm.visitRangeLimitWithSlot(
                self.allocator,
                lo,
                true,
                hi,
                false,
                total_need,
                self.snapshot,
                null,
                &cctx,
                CollectCtx.onFound,
            );
        }

        var res = ExecResult.init(self.allocator);
        errdefer res.deinit();
        _ = try self.execSimpleProjection(&res, sel, &rel);
        return res;
    }

    fn countIndexRange(self: *Executor, lower: []const u8, upper: []const u8) !i64 {
        if (self.overlay.latest.count() == 0) {
            const c = try self.lsm.countRangeAt(self.allocator, self.snapshot, lower, upper);
            return @intCast(c);
        }
        var ikvs = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, lower, upper);
        defer {
            for (ikvs.items) |kv| {
                self.allocator.free(kv.key);
                self.allocator.free(kv.value);
            }
            ikvs.deinit(self.allocator);
        }
        return @intCast(ikvs.items.len);
    }

    fn collectSimpleColRefs(allocator: std.mem.Allocator, e: *const ast.Expr, out: *std.ArrayList([]const u8)) !bool {
        switch (e.*) {
            .column_ref => |cr| {
                try out.append(allocator, cr.column);
                return true;
            },
            .int_lit, .float_lit, .string_lit, .bool_lit, .null_lit, .param => return true,
            .func_call => |fc| {
                if (fc.over != null or fc.filter != null) return false;
                for (fc.args) |a| {
                    if (!try collectSimpleColRefs(allocator, a, out)) return false;
                }
                return true;
            },
            .binary => |b| return (try collectSimpleColRefs(allocator, b.left, out)) and (try collectSimpleColRefs(allocator, b.right, out)),
            .unary => |u| return collectSimpleColRefs(allocator, u.operand, out),
            else => return false,
        }
    }

    /// Covering secondary index scan (single- or multi-column, projection or aggregate):
    /// decodes indexed columns + PK directly from index keys without primary row fetches!
    fn tryCoveringIndexSelect(self: *Executor, sel: *const ast.SelectStmt) !?ExecResult {
        if (sel.where == null or sel.locking.mode != .none or sel.group_by.len > 0 or sel.having != null) return null;
        if (selectHasWindows(sel)) return null;
        const fr = sel.from orelse return null;
        if (fr.* != .table) return null;
        const t = fr.table;
        if (virtual_catalogs.isVirtualTable(t.schema, t.name, self.session.dialect)) return null;
        const canon = try Catalog.canonicalName(self.allocator, t.schema, t.name, self.session.current_schema);
        defer self.allocator.free(canon);
        if (self.catalog.views.contains(canon)) return null;
        const tbl = self.catalog.getTable(canon) orelse return null;
        if (tbl.pk_columns.items.len == 0) return null;
        const alias = t.alias orelse t.name;

        // Applies when WHERE is an exact equality `idx_col0 = const`
        const wh = sel.where.?;
        if (wh.* != .binary or wh.binary.op != .eq) return null;

        // Collect all column names referenced anywhere in SELECT list & ORDER BY (reject STAR)
        var needed_cols: std.ArrayList([]const u8) = .empty;
        defer needed_cols.deinit(self.allocator);
        for (sel.columns) |item| {
            switch (item) {
                .star, .qualified_star => return null,
                .expr => |ex| {
                    if (!try collectSimpleColRefs(self.allocator, ex.expr, &needed_cols)) return null;
                },
            }
        }
        for (sel.order_by) |ob| {
            if (!try collectSimpleColRefs(self.allocator, ob.expr, &needed_cols)) return null;
        }

        // Find any ready non-fulltext, non-prefix secondary index matching WHERE and covering all needed_cols
        var iit = self.catalog.indexes.valueIterator();
        while (iit.next()) |idx| {
            if (idx.state != .ready or idx.fulltext or idx.columns.items.len == 0) continue;
            if (!std.ascii.eqlIgnoreCase(idx.table_name, tbl.name)) continue;
            var has_prefix = false;
            for (idx.prefix_lens.items) |pl| if (pl != 0) {
                has_prefix = true;
                break;
            };
            if (has_prefix) continue;

            const idx_col0 = idx.columns.items[0];
            const idx_cidx0 = tbl.findColumnIndex(idx_col0) orelse continue;
            var ve: ?*const ast.Expr = null;
            if (matchesColRef(wh.binary.left, idx_col0, alias, tbl.name)) ve = wh.binary.right else if (matchesColRef(wh.binary.right, idx_col0, alias, tbl.name)) ve = wh.binary.left;
            const val_e = ve orelse continue;

            // Check that every needed column is either in idx.columns or tbl.pk_columns with exact decodable encoding
            var all_covered = true;
            var need_pk_decode = false;
            for (needed_cols.items) |nc| {
                const cidx = tbl.findColumnIndex(nc) orelse {
                    all_covered = false;
                    break;
                };
                const ct = tbl.columns.items[cidx].type_spec.col_type;
                const coll = tbl.columns.items[cidx].effectiveCollation(tbl.default_collation, self.catalog.collation);
                const exact_decodable = (ct == .integer or ct == .unsigned or ct == .real or ct == .blob or (ct == .text and coll == .binary));
                if (!exact_decodable) {
                    all_covered = false;
                    break;
                }
                var in_idx = false;
                for (idx.columns.items) |ic| {
                    if (std.ascii.eqlIgnoreCase(nc, ic)) {
                        in_idx = true;
                        break;
                    }
                }
                if (!in_idx) {
                    var in_pk = false;
                    for (tbl.pk_columns.items) |pkc| {
                        if (std.ascii.eqlIgnoreCase(nc, pkc)) {
                            in_pk = true;
                            need_pk_decode = true;
                            break;
                        }
                    }
                    if (!in_pk) {
                        all_covered = false;
                        break;
                    }
                }
            }
            if (!all_covered) continue;

            var cv = self.evalConstForCol(val_e, tbl.columns.items[idx_cidx0].type_spec) orelse continue;
            defer cv.deinit(self.allocator);

            const pfx = idx.indexPrefix();
            const coll0 = tbl.columns.items[idx_cidx0].effectiveCollation(tbl.default_collation, self.catalog.collation);
            var lo: std.ArrayList(u8) = .empty;
            defer lo.deinit(self.allocator);
            try lo.appendSlice(self.allocator, &pfx);
            try value_mod.appendClusteredValue(&lo, self.allocator, cv, coll0);
            if (idx.columns.items.len == 1) try lo.append(self.allocator, ':');
            const hi = try nextPrefixKey(self.allocator, lo.items);
            defer self.allocator.free(hi);

            var ikvs = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, lo.items, hi);
            defer {
                for (ikvs.items) |kv| {
                    self.allocator.free(kv.key);
                    self.allocator.free(kv.value);
                }
                ikvs.deinit(self.allocator);
            }

            // Precompute column indices for index columns & PK columns
            const idx_col_indices = try self.allocator.alloc(usize, idx.columns.items.len);
            defer self.allocator.free(idx_col_indices);
            for (idx.columns.items, 0..) |ic, j| {
                idx_col_indices[j] = tbl.findColumnIndex(ic) orelse return null;
            }
            const pk_col_indices = try self.allocator.alloc(usize, tbl.pk_columns.items.len);
            defer self.allocator.free(pk_col_indices);
            for (tbl.pk_columns.items, 0..) |pkc, j| {
                pk_col_indices[j] = tbl.findColumnIndex(pkc) orelse return null;
            }

            var rel = JoinedRel.init(self.allocator);
            defer rel.deinit();
            for (tbl.columns.items) |c| {
                try rel.col_tables.append(self.allocator, try self.allocator.dupe(u8, alias));
                try rel.col_names.append(self.allocator, try self.allocator.dupe(u8, c.name));
                try rel.col_specs.append(self.allocator, c.type_spec);
                try rel.col_colls.append(self.allocator, c.effectiveCollation(tbl.default_collation, self.catalog.collation));
            }
            try rel.rows.ensureTotalCapacity(self.allocator, ikvs.items.len);

            for (ikvs.items) |ikv| {
                const row = try self.allocator.alloc(Value, tbl.columns.items.len);
                @memset(row, .null_val);
                errdefer value_mod.freeRow(self.allocator, row);

                var pos: usize = 11;
                var decode_ok = true;
                for (idx_col_indices) |ci| {
                    const dec = (try value_mod.decodeClusteredValue(self.allocator, ikv.key, pos)) orelse {
                        decode_ok = false;
                        break;
                    };
                    row[ci].deinit(self.allocator);
                    row[ci] = dec.value;
                    pos = dec.next_pos;
                }
                if (decode_ok and need_pk_decode) {
                    if (pos >= ikv.key.len or ikv.key[pos] != ':') {
                        decode_ok = false;
                    } else {
                        const rk = ikv.key[pos + 1 ..];
                        var rpos: usize = 11;
                        for (pk_col_indices) |pidx| {
                            const dec = (try value_mod.decodeClusteredValue(self.allocator, rk, rpos)) orelse {
                                decode_ok = false;
                                break;
                            };
                            row[pidx].deinit(self.allocator);
                            row[pidx] = dec.value;
                            rpos = dec.next_pos;
                        }
                    }
                }
                if (!decode_ok) {
                    value_mod.freeRow(self.allocator, row);
                    return null;
                }
                rel.rows.appendAssumeCapacity(row);
            }

            if (rel.rows.items.len == 0) return null;
            var res = ExecResult.init(self.allocator);
            errdefer res.deinit();
            if (selectHasAggregates(sel)) {
                const sorted = try self.execGroupedSelect(&res, sel, &rel);
                if (sel.distinct) try self.deduplicateRows(&res.rows);
                if (sel.order_by.len > 0 and !sorted) try self.sortResultRowsTopK(&res, sel.order_by, null);
                try self.applyLimitOffset(&res, sel.limit, sel.offset);
                return res;
            } else {
                const sorted = try self.execSimpleProjection(&res, sel, &rel);
                if (sel.distinct) try self.deduplicateRows(&res.rows);
                if (sel.order_by.len > 0 and !sorted) try self.sortResultRowsTopK(&res, sel.order_by, null);
                try self.applyLimitOffset(&res, sel.limit, sel.offset);
                return res;
            }
        }
        return null;
    }

    fn scanTableCandidateKVs(
        self: *Executor,
        tbl: *const TableInfo,
        alias: []const u8,
        where_opt: ?*const ast.Expr,
    ) anyerror!std.ArrayList(result_mod.KVEntry) {
        if (where_opt) |wh| {
            // 0. Multi-interval OR disjunction (e.g. `pk = 1 OR pk = 5` or `idx = 'a' OR idx = 'b'`)
            if (wh.* == .binary and wh.binary.op == .or_op) {
                if (try self.tryScanOrDisjunction(tbl, alias, wh)) |out| {
                    return out;
                }
            }

            var conjuncts: std.ArrayList(*const ast.Expr) = .empty;
            defer conjuncts.deinit(self.allocator);
            try collectAndConjuncts(self.allocator, wh, &conjuncts);

            // 1. PK Point Lookup (single-col or full composite PK equality in AND conjuncts)
            if (tbl.pk_columns.items.len > 0) {
                if (self.tryBuildCompositePkKey(tbl, alias, conjuncts.items)) |pk_key| {
                    defer self.allocator.free(pk_key);
                    var out: std.ArrayList(result_mod.KVEntry) = .empty;
                    errdefer {
                        for (out.items) |kv| {
                            self.allocator.free(kv.key);
                            self.allocator.free(kv.value);
                        }
                        out.deinit(self.allocator);
                    }
                    if (try self.overlay.get(self.allocator, self.lsm, self.snapshot, pk_key)) |rb| {
                        if (self.profile) |prof| {
                            prof.recordOperator(self.allocator, "PointLookup", tbl.name, 1, 0, 1, pk_key.len + rb.len);
                        }
                        try out.append(self.allocator, .{
                            .key = try self.allocator.dupe(u8, pk_key),
                            .value = rb,
                        });
                    } else if (self.profile) |prof| {
                        prof.recordOperator(self.allocator, "PointLookup", tbl.name, 0, 0, 1, pk_key.len);
                    }
                    return out;
                }
            }

            // 2. Single-column PK IN (...) Multi-Point Lookup
            if (tbl.pk_columns.items.len == 1) {
                if (try self.tryScanPkInList(tbl, alias, conjuncts.items)) |out| {
                    if (self.profile) |prof| {
                        var bytes: u64 = 0;
                        for (out.items) |kv| bytes += kv.key.len + kv.value.len;
                        prof.recordOperator(self.allocator, "PointLookup", tbl.name, out.items.len, 0, out.items.len, bytes);
                    }
                    return out;
                }
            }

            // 3. Fulltext Inverted Index Lookup (MATCH ... AGAINST ...)
            if (try self.tryScanFulltextIndex(tbl, alias, conjuncts.items)) |out| {
                if (self.profile) |prof| {
                    var bytes: u64 = 0;
                    for (out.items) |kv| bytes += kv.key.len + kv.value.len;
                    prof.recordOperator(self.allocator, "FulltextScan", tbl.name, out.items.len, out.items.len, 0, bytes);
                }
                return out;
            }

            // 4. Secondary Index Equality / Prefix / IN / Range Scan
            if (try self.tryScanSecondaryIndex(tbl, alias, conjuncts.items)) |out| {
                if (self.profile) |prof| {
                    var bytes: u64 = 0;
                    for (out.items) |kv| bytes += kv.key.len + kv.value.len;
                    prof.recordOperator(self.allocator, "IndexScan", tbl.name, out.items.len, out.items.len, 0, bytes);
                }
                return out;
            }

            // 5. Primary Key Clustered Range Scan (pk >= / > / <= / < / BETWEEN)
            if (tbl.pk_columns.items.len >= 1) {
                if (try self.tryScanPkRange(tbl, alias, conjuncts.items)) |out| {
                    if (self.profile) |prof| {
                        var bytes: u64 = 0;
                        for (out.items) |kv| bytes += kv.key.len + kv.value.len;
                        prof.recordOperator(self.allocator, "RangeScan", tbl.name, out.items.len, 0, 0, bytes);
                    }
                    return out;
                }
            }
        }

        const out = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, &tbl.rowPrefix(), &tbl.rowRangeEnd());
        if (self.profile) |prof| {
            var bytes: u64 = 0;
            for (out.items) |kv| bytes += kv.key.len + kv.value.len;
            prof.recordOperator(self.allocator, "TableScan", tbl.name, out.items.len, 0, 0, bytes);
        }
        return out;
    }

    fn collectOrDisjuncts(allocator: std.mem.Allocator, e: *const ast.Expr, out: *std.ArrayList(*const ast.Expr)) !void {
        if (e.* == .binary and e.binary.op == .or_op) {
            try collectOrDisjuncts(allocator, e.binary.left, out);
            try collectOrDisjuncts(allocator, e.binary.right, out);
        } else {
            try out.append(allocator, e);
        }
    }

    fn tryScanOrDisjunction(self: *Executor, tbl: *const TableInfo, alias: []const u8, wh: *const ast.Expr) anyerror!?std.ArrayList(result_mod.KVEntry) {
        var branches: std.ArrayList(*const ast.Expr) = .empty;
        defer branches.deinit(self.allocator);
        try collectOrDisjuncts(self.allocator, wh, &branches);
        if (branches.items.len < 2 or branches.items.len > 32) return null;

        // Ensure every branch has an indexed/PK predicate so we never silently degrade to N full scans
        for (branches.items) |br| {
            if (!self.branchHasIndexablePred(tbl, alias, br)) return null;
        }

        var out: std.ArrayList(result_mod.KVEntry) = .empty;
        errdefer {
            for (out.items) |kv| {
                self.allocator.free(kv.key);
                self.allocator.free(kv.value);
            }
            out.deinit(self.allocator);
        }
        var seen = std.StringHashMap(void).init(self.allocator);
        defer {
            var kit = seen.keyIterator();
            while (kit.next()) |k| self.allocator.free(k.*);
            seen.deinit();
        }

        for (branches.items) |br| {
            var sub = try self.scanTableCandidateKVs(tbl, alias, br);
            defer sub.deinit(self.allocator);
            for (sub.items) |kv| {
                if (seen.contains(kv.key)) {
                    self.allocator.free(kv.key);
                    self.allocator.free(kv.value);
                } else {
                    try seen.put(try self.allocator.dupe(u8, kv.key), {});
                    try out.append(self.allocator, kv);
                }
            }
        }
        return out;
    }

    fn branchHasIndexablePred(self: *Executor, tbl: *const TableInfo, alias: []const u8, e: *const ast.Expr) bool {
        var conjs: std.ArrayList(*const ast.Expr) = .empty;
        defer conjs.deinit(self.allocator);
        collectAndConjuncts(self.allocator, e, &conjs) catch return false;
        for (conjs.items) |c| {
            if (c.* == .binary and (c.binary.op == .eq or c.binary.op == .gt or c.binary.op == .gte or c.binary.op == .lt or c.binary.op == .lte)) {
                if (tbl.pk_columns.items.len > 0) {
                    const pk0 = tbl.pk_columns.items[0];
                    if (matchesColRef(c.binary.left, pk0, alias, tbl.name) or matchesColRef(c.binary.right, pk0, alias, tbl.name)) return true;
                }
                var iit = self.catalog.indexes.valueIterator();
                while (iit.next()) |idx| {
                    if (idx.fulltext or idx.columns.items.len == 0) continue;
                    if (!std.ascii.eqlIgnoreCase(idx.table_name, tbl.name)) continue;
                    const c0 = idx.columns.items[0];
                    if (matchesColRef(c.binary.left, c0, alias, tbl.name) or matchesColRef(c.binary.right, c0, alias, tbl.name)) return true;
                }
            }
        }
        return false;
    }

    fn tryBuildCompositePkKey(self: *Executor, tbl: *const TableInfo, alias: []const u8, conjuncts: []const *const ast.Expr) ?[]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.allocator);
        const pfx = tbl.rowPrefix();
        out.appendSlice(self.allocator, &pfx) catch return null;

        for (tbl.pk_columns.items) |pk_name| {
            const pk_idx = tbl.findColumnIndex(pk_name) orelse return null;
            var found_val: ?Value = null;
            for (conjuncts) |c| {
                if (c.* != .binary or c.binary.op != .eq) continue;
                var ve: ?*const ast.Expr = null;
                if (matchesColRef(c.binary.left, pk_name, alias, tbl.name)) ve = c.binary.right else if (matchesColRef(c.binary.right, pk_name, alias, tbl.name)) ve = c.binary.left;
                if (ve) |val_e| {
                    if (self.evalConstForCol(val_e, tbl.columns.items[pk_idx].type_spec)) |cv| {
                        found_val = cv;
                        break;
                    }
                }
            }
            var cv = found_val orelse {
                out.deinit(self.allocator);
                return null;
            };
            defer cv.deinit(self.allocator);
            const coll = tbl.columns.items[pk_idx].effectiveCollation(tbl.default_collation, self.catalog.collation);
            value_mod.appendClusteredValue(&out, self.allocator, cv, coll) catch return null;
        }
        return out.toOwnedSlice(self.allocator) catch null;
    }

    fn tryScanPkInList(self: *Executor, tbl: *const TableInfo, alias: []const u8, conjuncts: []const *const ast.Expr) !?std.ArrayList(result_mod.KVEntry) {
        const pk_name = tbl.pk_columns.items[0];
        const pk_idx = tbl.findColumnIndex(pk_name) orelse return null;
        const coll = tbl.columns.items[pk_idx].effectiveCollation(tbl.default_collation, self.catalog.collation);
        const pfx = tbl.rowPrefix();

        for (conjuncts) |c| {
            if (c.* != .in_list or c.in_list.negated) continue;
            if (!matchesColRef(c.in_list.expr, pk_name, alias, tbl.name)) continue;

            // Ensure all list items are constant expressions
            var all_const = true;
            for (c.in_list.values) |it| {
                if (exprHasColumnRef(it)) {
                    all_const = false;
                    break;
                }
            }
            if (!all_const) continue;

            var out: std.ArrayList(result_mod.KVEntry) = .empty;
            errdefer {
                for (out.items) |kv| {
                    self.allocator.free(kv.key);
                    self.allocator.free(kv.value);
                }
                out.deinit(self.allocator);
            }
            var seen = std.StringHashMap(void).init(self.allocator);
            defer {
                var kit = seen.keyIterator();
                while (kit.next()) |k| self.allocator.free(k.*);
                seen.deinit();
            }

            for (c.in_list.values) |it| {
                var cv = self.evalConstForCol(it, tbl.columns.items[pk_idx].type_spec) orelse continue;
                defer cv.deinit(self.allocator);
                var kbuf: std.ArrayList(u8) = .empty;
                defer kbuf.deinit(self.allocator);
                try kbuf.appendSlice(self.allocator, &pfx);
                try value_mod.appendClusteredValue(&kbuf, self.allocator, cv, coll);
                if (seen.contains(kbuf.items)) continue;
                try seen.put(try self.allocator.dupe(u8, kbuf.items), {});
                if (try self.overlay.get(self.allocator, self.lsm, self.snapshot, kbuf.items)) |rb| {
                    try out.append(self.allocator, .{
                        .key = try self.allocator.dupe(u8, kbuf.items),
                        .value = rb,
                    });
                }
            }
            return out;
        }
        return null;
    }

    fn tryScanPkRange(self: *Executor, tbl: *const TableInfo, alias: []const u8, conjuncts: []const *const ast.Expr) !?std.ArrayList(result_mod.KVEntry) {
        const pk_name = tbl.pk_columns.items[0];
        const pk_idx = tbl.findColumnIndex(pk_name) orelse return null;
        const spec = tbl.columns.items[pk_idx].type_spec;
        if (!isRangeSafeColType(spec.col_type)) return null;
        const coll = tbl.columns.items[pk_idx].effectiveCollation(tbl.default_collation, self.catalog.collation);
        const pfx = tbl.rowPrefix();
        const end_pfx = tbl.rowRangeEnd();

        var lower: ?[]u8 = null;
        defer if (lower) |l| self.allocator.free(l);
        var upper: ?[]u8 = null;
        defer if (upper) |u| self.allocator.free(u);

        for (conjuncts) |c| {
            try self.extractColRangeBounds(c, pk_name, alias, tbl.name, spec, coll, &pfx, tbl.pk_columns.items.len == 1, &lower, &upper);
        }
        if (lower == null and upper == null) return null;

        const lo = lower orelse &pfx;
        const hi = upper orelse &end_pfx;
        if (std.mem.order(u8, lo, hi) != .lt) {
            return .empty;
        }
        return try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, lo, hi);
    }

    fn extractColRangeBounds(
        self: *Executor,
        c: *const ast.Expr,
        col_name: []const u8,
        alias: []const u8,
        tbl_name: []const u8,
        spec: value_mod.TypeSpec,
        coll: Collation,
        prefix: []const u8,
        is_exact_key: bool,
        lower: *?[]u8,
        upper: *?[]u8,
    ) !void {
        if (c.* == .like and !c.like.negated and !c.like.is_glob and !c.like.case_insensitive and coll == .binary and spec.col_type == .text and matchesColRef(c.like.expr, col_name, alias, tbl_name)) {
            // LIKE 'prefix%' index range optimization!
            if (!exprHasColumnRef(c.like.pattern) and c.like.escape == null) {
                if (self.evalExprSimple(c.like.pattern, &.{}) catch null) |pv_const| {
                    var pv = pv_const;
                    defer pv.deinit(self.allocator);
                    if (pv == .text) {
                        var pfx_len: usize = 0;
                        while (pfx_len < pv.text.len and pv.text[pfx_len] != '%' and pv.text[pfx_len] != '_' and pv.text[pfx_len] != '\\') : (pfx_len += 1) {}
                        if (pfx_len > 0) {
                            const lit_pfx = pv.text[0..pfx_len];
                            // Clustered text encoding is 0x03 + bytes (escaped 0x00) + 0x00 0x00
                            var lo_buf: std.ArrayList(u8) = .empty;
                            errdefer lo_buf.deinit(self.allocator);
                            try lo_buf.appendSlice(self.allocator, prefix);
                            try lo_buf.append(self.allocator, 0x03);
                            for (lit_pfx) |b| {
                                if (b == 0x00) try lo_buf.appendSlice(self.allocator, &[_]u8{ 0x00, 0xff }) else try lo_buf.append(self.allocator, b);
                            }
                            const hi = try nextPrefixKey(self.allocator, lo_buf.items);
                            const lo = try lo_buf.toOwnedSlice(self.allocator);
                            updateLowerBound(self.allocator, lower, lo);
                            updateUpperBound(self.allocator, upper, hi);
                        }
                    }
                }
            }
            return;
        }
        if (c.* == .between and !c.between.negated and matchesColRef(c.between.expr, col_name, alias, tbl_name)) {
            if (self.evalConstForCol(c.between.low, spec)) |lv| {
                var lv_m = lv;
                defer lv_m.deinit(self.allocator);
                const k = try self.encodePrefixPlusVal(prefix, lv_m, coll);
                updateLowerBound(self.allocator, lower, k);
            }
            if (self.evalConstForCol(c.between.high, spec)) |hv| {
                var hv_m = hv;
                defer hv_m.deinit(self.allocator);
                const k = try self.encodePrefixPlusVal(prefix, hv_m, coll);
                defer self.allocator.free(k);
                const hi = try nextPrefixKey(self.allocator, k);
                updateUpperBound(self.allocator, upper, hi);
            }
            return;
        }
        if (c.* != .binary) return;
        const op = c.binary.op;
        if (op != .gt and op != .gte and op != .lt and op != .lte) return;

        var eff_op = op;
        var val_e: ?*const ast.Expr = null;
        if (matchesColRef(c.binary.left, col_name, alias, tbl_name)) {
            val_e = c.binary.right;
        } else if (matchesColRef(c.binary.right, col_name, alias, tbl_name)) {
            val_e = c.binary.left;
            eff_op = switch (op) {
                .gt => .lt,
                .gte => .lte,
                .lt => .gt,
                .lte => .gte,
                else => unreachable,
            };
        }
        const ve = val_e orelse return;
        var cv = self.evalConstForCol(ve, spec) orelse return;
        defer cv.deinit(self.allocator);

        const k = try self.encodePrefixPlusVal(prefix, cv, coll);
        switch (eff_op) {
            .gte => updateLowerBound(self.allocator, lower, k),
            .gt => {
                if (is_exact_key) {
                    const nxt = try nextPrefixKey(self.allocator, k);
                    self.allocator.free(k);
                    updateLowerBound(self.allocator, lower, nxt);
                } else {
                    updateLowerBound(self.allocator, lower, k);
                }
            },
            .lte => {
                const nxt = try nextPrefixKey(self.allocator, k);
                self.allocator.free(k);
                updateUpperBound(self.allocator, upper, nxt);
            },
            .lt => updateUpperBound(self.allocator, upper, k),
            else => self.allocator.free(k),
        }
    }

    fn encodePrefixPlusVal(self: *Executor, prefix: []const u8, v: Value, coll: Collation) ![]u8 {
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(self.allocator);
        try buf.appendSlice(self.allocator, prefix);
        try value_mod.appendClusteredValue(&buf, self.allocator, v, coll);
        return buf.toOwnedSlice(self.allocator);
    }

    fn updateLowerBound(allocator: std.mem.Allocator, cur: *?[]u8, cand: []u8) void {
        if (cur.*) |existing| {
            if (std.mem.order(u8, cand, existing) == .gt) {
                allocator.free(existing);
                cur.* = cand;
            } else {
                allocator.free(cand);
            }
        } else {
            cur.* = cand;
        }
    }

    fn updateUpperBound(allocator: std.mem.Allocator, cur: *?[]u8, cand: []u8) void {
        if (cur.*) |existing| {
            if (std.mem.order(u8, cand, existing) == .lt) {
                allocator.free(existing);
                cur.* = cand;
            } else {
                allocator.free(cand);
            }
        } else {
            cur.* = cand;
        }
    }

    fn tryScanSecondaryIndex(self: *Executor, tbl: *const TableInfo, alias: []const u8, conjuncts: []const *const ast.Expr) !?std.ArrayList(result_mod.KVEntry) {
        // Choose best secondary index: highest score wins (eq prefix len * 10 > in_list 5 > range 3)
        var best_idx: ?*const IndexInfo = null;
        var best_score: usize = 0;
        var best_eq_count: usize = 0;
        var best_is_in = false;
        var best_in_expr: ?*const ast.Expr = null;

        var iit = self.catalog.indexes.valueIterator();
        while (iit.next()) |idx| {
            if (idx.state != .ready or idx.fulltext or idx.columns.items.len == 0) continue;
            if (!std.ascii.eqlIgnoreCase(idx.table_name, tbl.name)) continue;
            // Skip prefix indexes for exact range/eq scans unless safe (prefix_len == 0)
            if (idx.prefix_lens.items.len > 0 and idx.prefix_lens.items[0] != 0) continue;

            // Count contiguous leading equality columns
            var eq_cnt: usize = 0;
            for (idx.columns.items) |cn| {
                const cidx = tbl.findColumnIndex(cn) orelse break;
                var matched = false;
                for (conjuncts) |c| {
                    if (c.* != .binary or c.binary.op != .eq) continue;
                    var ve: ?*const ast.Expr = null;
                    if (matchesColRef(c.binary.left, cn, alias, tbl.name)) ve = c.binary.right else if (matchesColRef(c.binary.right, cn, alias, tbl.name)) ve = c.binary.left;
                    if (ve) |val_e| {
                        if (self.evalConstForCol(val_e, tbl.columns.items[cidx].type_spec)) |cv| {
                            var cv_m = cv;
                            cv_m.deinit(self.allocator);
                            matched = true;
                            break;
                        }
                    }
                }
                if (matched) eq_cnt += 1 else break;
            }

            if (eq_cnt > 0) {
                const score = eq_cnt * 10 + (if (idx.unique and eq_cnt == idx.columns.items.len) @as(usize, 5) else 0);
                if (score > best_score) {
                    best_score = score;
                    best_idx = idx;
                    best_eq_count = eq_cnt;
                    best_is_in = false;
                    best_in_expr = null;
                }
                continue;
            }

            // Check IN (...) on leading column
            const c0 = idx.columns.items[0];
            for (conjuncts) |c| {
                if (c.* == .in_list and !c.in_list.negated and matchesColRef(c.in_list.expr, c0, alias, tbl.name)) {
                    var all_const = true;
                    for (c.in_list.values) |it| if (exprHasColumnRef(it)) {
                        all_const = false;
                        break;
                    };
                    if (all_const and 5 > best_score) {
                        best_score = 5;
                        best_idx = idx;
                        best_eq_count = 0;
                        best_is_in = true;
                        best_in_expr = c;
                    }
                }
            }

            // Check range predicate on leading column
            const c0_idx = tbl.findColumnIndex(c0) orelse continue;
            if (isRangeSafeColType(tbl.columns.items[c0_idx].type_spec.col_type) and 3 > best_score) {
                for (conjuncts) |c| {
                    const is_rng = (c.* == .between and !c.between.negated and matchesColRef(c.between.expr, c0, alias, tbl.name)) or
                        (c.* == .like and !c.like.negated and !c.like.is_glob and !c.like.case_insensitive and matchesColRef(c.like.expr, c0, alias, tbl.name)) or
                        (c.* == .binary and (c.binary.op == .gt or c.binary.op == .gte or c.binary.op == .lt or c.binary.op == .lte) and
                        (matchesColRef(c.binary.left, c0, alias, tbl.name) or matchesColRef(c.binary.right, c0, alias, tbl.name)));
                    if (is_rng) {
                        best_score = 3;
                        best_idx = idx;
                        best_eq_count = 0;
                        best_is_in = false;
                        best_in_expr = null;
                        break;
                    }
                }
            }
        }

        const idx = best_idx orelse return null;
        const pfx = idx.indexPrefix();
        const end_pfx = idx.indexRangeEnd();

        var out: std.ArrayList(result_mod.KVEntry) = .empty;
        errdefer {
            for (out.items) |kv| {
                self.allocator.free(kv.key);
                self.allocator.free(kv.value);
            }
            out.deinit(self.allocator);
        }

        if (best_is_in) {
            const c = best_in_expr.?;
            const c0 = idx.columns.items[0];
            const c0_idx = tbl.findColumnIndex(c0) orelse return null;
            const coll = tbl.columns.items[c0_idx].effectiveCollation(tbl.default_collation, self.catalog.collation);
            var seen_rk = std.StringHashMap(void).init(self.allocator);
            defer {
                var kit = seen_rk.keyIterator();
                while (kit.next()) |k| self.allocator.free(k.*);
                seen_rk.deinit();
            }

            for (c.in_list.values) |it| {
                var cv = self.evalConstForCol(it, tbl.columns.items[c0_idx].type_spec) orelse continue;
                defer cv.deinit(self.allocator);
                var lo_buf: std.ArrayList(u8) = .empty;
                defer lo_buf.deinit(self.allocator);
                try lo_buf.appendSlice(self.allocator, &pfx);
                try value_mod.appendClusteredValue(&lo_buf, self.allocator, cv, coll);
                if (idx.columns.items.len == 1) try lo_buf.append(self.allocator, ':');
                const hi = try nextPrefixKey(self.allocator, lo_buf.items);
                defer self.allocator.free(hi);

                var ikvs = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, lo_buf.items, hi);
                defer {
                    for (ikvs.items) |kv| {
                        self.allocator.free(kv.key);
                        self.allocator.free(kv.value);
                    }
                    ikvs.deinit(self.allocator);
                }
                for (ikvs.items) |ikv| {
                    const rk = value_mod.extractRowKeyFromIndexKey(ikv.key, idx.columns.items.len) orelse continue;
                    if (seen_rk.contains(rk)) continue;
                    try seen_rk.put(try self.allocator.dupe(u8, rk), {});
                    if (try self.overlay.get(self.allocator, self.lsm, self.snapshot, rk)) |rb| {
                        try out.append(self.allocator, .{ .key = try self.allocator.dupe(u8, rk), .value = rb });
                    }
                }
            }
            return out;
        }

        // Build equality prefix + optional trailing range on next column
        var eq_pfx: std.ArrayList(u8) = .empty;
        defer eq_pfx.deinit(self.allocator);
        try eq_pfx.appendSlice(self.allocator, &pfx);

        for (0..best_eq_count) |ci| {
            const cn = idx.columns.items[ci];
            const cidx = tbl.findColumnIndex(cn) orelse return null;
            var found_v: ?Value = null;
            for (conjuncts) |c| {
                if (c.* != .binary or c.binary.op != .eq) continue;
                var ve: ?*const ast.Expr = null;
                if (matchesColRef(c.binary.left, cn, alias, tbl.name)) ve = c.binary.right else if (matchesColRef(c.binary.right, cn, alias, tbl.name)) ve = c.binary.left;
                if (ve) |val_e| {
                    if (self.evalConstForCol(val_e, tbl.columns.items[cidx].type_spec)) |cv| {
                        found_v = cv;
                        break;
                    }
                }
            }
            var cv = found_v orelse return null;
            defer cv.deinit(self.allocator);
            const coll = tbl.columns.items[cidx].effectiveCollation(tbl.default_collation, self.catalog.collation);
            try value_mod.appendClusteredValue(&eq_pfx, self.allocator, cv, coll);
        }

        var lower: ?[]u8 = null;
        defer if (lower) |l| self.allocator.free(l);
        var upper: ?[]u8 = null;
        defer if (upper) |u| self.allocator.free(u);

        if (best_eq_count == idx.columns.items.len) {
            try eq_pfx.append(self.allocator, ':');
            lower = try self.allocator.dupe(u8, eq_pfx.items);
            upper = try nextPrefixKey(self.allocator, eq_pfx.items);
        } else {
            const next_col = idx.columns.items[best_eq_count];
            const next_cidx = tbl.findColumnIndex(next_col) orelse return null;
            const nspec = tbl.columns.items[next_cidx].type_spec;
            const ncoll = tbl.columns.items[next_cidx].effectiveCollation(tbl.default_collation, self.catalog.collation);
            if (isRangeSafeColType(nspec.col_type)) {
                for (conjuncts) |c| {
                    try self.extractColRangeBounds(c, next_col, alias, tbl.name, nspec, ncoll, eq_pfx.items, false, &lower, &upper);
                }
            }
            if (best_eq_count > 0) {
                if (lower == null) lower = try self.allocator.dupe(u8, eq_pfx.items);
                if (upper == null) upper = try nextPrefixKey(self.allocator, eq_pfx.items);
            } else if (lower == null and upper == null) {
                return null;
            }
        }

        const lo = lower orelse &pfx;
        const hi = upper orelse &end_pfx;
        if (std.mem.order(u8, lo, hi) != .lt) return out;

        var ikvs = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, lo, hi);
        defer {
            for (ikvs.items) |kv| {
                self.allocator.free(kv.key);
                self.allocator.free(kv.value);
            }
            ikvs.deinit(self.allocator);
        }

        try out.ensureTotalCapacity(self.allocator, ikvs.items.len);
        if (self.overlay.latest.count() == 0 and ikvs.items.len > 4) {
            var rks: std.ArrayList([]const u8) = .empty;
            defer rks.deinit(self.allocator);
            try rks.ensureTotalCapacity(self.allocator, ikvs.items.len);
            for (ikvs.items) |ikv| {
                if (value_mod.extractRowKeyFromIndexKey(ikv.key, idx.columns.items.len)) |rk| {
                    rks.appendAssumeCapacity(rk);
                }
            }
            const vals = try self.lsm.multiGetAt(self.allocator, rks.items, self.snapshot);
            defer self.allocator.free(vals);
            for (vals, 0..) |pv, vi| {
                if (pv.found) {
                    out.appendAssumeCapacity(.{
                        .key = try self.allocator.dupe(u8, rks.items[vi]),
                        .value = pv.value.?,
                    });
                }
            }
        } else {
            for (ikvs.items) |ikv| {
                const rk = value_mod.extractRowKeyFromIndexKey(ikv.key, idx.columns.items.len) orelse continue;
                if (try self.overlay.get(self.allocator, self.lsm, self.snapshot, rk)) |rb| {
                    out.appendAssumeCapacity(.{ .key = try self.allocator.dupe(u8, rk), .value = rb });
                }
            }
        }
        return out;
    }

    fn tryScanFulltextIndex(self: *Executor, tbl: *const TableInfo, alias: []const u8, conjuncts: []const *const ast.Expr) !?std.ArrayList(result_mod.KVEntry) {
        _ = alias;
        for (conjuncts) |c| {
            // Match either bare `MATCH(...) AGAINST(...)` or `MATCH(...) AGAINST(...) > 0`
            const ma_opt: ?@FieldType(ast.Expr, "match_against") = switch (c.*) {
                .match_against => |m| m,
                .binary => |b| if ((b.op == .gt or b.op == .gte) and b.left.* == .match_against) b.left.match_against else null,
                else => null,
            };
            const ma = ma_opt orelse continue;
            if (exprHasColumnRef(ma.query)) continue;

            // Find matching FULLTEXT index on tbl covering the same column list
            var matched_idx: ?*const IndexInfo = null;
            var iit = self.catalog.indexes.valueIterator();
            while (iit.next()) |idx| {
                if (idx.state != .ready or !idx.fulltext or !std.ascii.eqlIgnoreCase(idx.table_name, tbl.name)) continue;
                if (idx.columns.items.len != ma.columns.len) continue;
                var same = true;
                for (idx.columns.items, ma.columns) |ic, mc| {
                    if (mc.* != .column_ref or !std.ascii.eqlIgnoreCase(ic, mc.column_ref.column)) {
                        same = false;
                        break;
                    }
                }
                if (same) {
                    matched_idx = idx;
                    break;
                }
            }
            const idx = matched_idx orelse continue;

            var qv = self.evalExprSimple(ma.query, &.{}) catch continue;
            defer qv.deinit(self.allocator);
            if (qv.isNull()) return .empty;
            const qstr = try qv.toStringAlloc(self.allocator);
            defer self.allocator.free(qstr);

            // In boolean mode with wildcards/negation-only, fall back if query contains '*' or no positive tokens
            if (ma.mode == .boolean and std.mem.indexOfScalar(u8, qstr, '*') != null) continue;

            // Extract candidate terms using the index's exact tokenizer!
            var must_terms: std.ArrayList([]u8) = .empty;
            defer {
                for (must_terms.items) |t| self.allocator.free(t);
                must_terms.deinit(self.allocator);
            }
            var any_terms: std.ArrayList([]u8) = .empty;
            defer {
                for (any_terms.items) |t| self.allocator.free(t);
                any_terms.deinit(self.allocator);
            }

            if (ma.mode == .boolean) {
                var it = std.mem.tokenizeAny(u8, qstr, " \t\r\n");
                while (it.next()) |raw_w| {
                    if (raw_w.len == 0) continue;
                    if (raw_w[0] == '-') continue; // excluded term — don't add to candidate set
                    const is_must = (raw_w[0] == '+');
                    const word = std.mem.trim(u8, raw_w, "+-~<>()\"");
                    var toks = try fulltext.tokenizeFields(self.allocator, &[_][]const u8{word}, &idx.fulltext_cfg);
                    defer {
                        for (toks.items) |t| self.allocator.free(t.term);
                        toks.deinit(self.allocator);
                    }
                    for (toks.items) |t| {
                        if (is_must) {
                            try must_terms.append(self.allocator, try self.allocator.dupe(u8, t.term));
                        } else {
                            try any_terms.append(self.allocator, try self.allocator.dupe(u8, t.term));
                        }
                    }
                }
                if (must_terms.items.len == 0 and any_terms.items.len == 0) continue;
            } else {
                var toks = try fulltext.tokenizeFields(self.allocator, &[_][]const u8{qstr}, &idx.fulltext_cfg);
                defer {
                    for (toks.items) |t| self.allocator.free(t.term);
                    toks.deinit(self.allocator);
                }
                if (toks.items.len == 0) return .empty;
                for (toks.items) |t| try any_terms.append(self.allocator, try self.allocator.dupe(u8, t.term));
            }

            const pfx = idx.indexPrefix();
            var cand_rks = std.StringHashMap(void).init(self.allocator);
            defer {
                var kit = cand_rks.keyIterator();
                while (kit.next()) |k| self.allocator.free(k.*);
                cand_rks.deinit();
            }

            if (must_terms.items.len > 0) {
                // Start with first +must term, intersect remaining +must terms
                for (must_terms.items, 0..) |term, ti| {
                    const tpfx = try std.fmt.allocPrint(self.allocator, "{s}p:{s}:", .{ pfx, term });
                    defer self.allocator.free(tpfx);
                    const tend = try nextPrefixKey(self.allocator, tpfx);
                    defer self.allocator.free(tend);

                    var postings = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, tpfx, tend);
                    defer {
                        for (postings.items) |kv| {
                            self.allocator.free(kv.key);
                            self.allocator.free(kv.value);
                        }
                        postings.deinit(self.allocator);
                    }

                    if (ti == 0) {
                        for (postings.items) |pkv| {
                            const rk = pkv.key[tpfx.len..];
                            if (!cand_rks.contains(rk)) try cand_rks.put(try self.allocator.dupe(u8, rk), {});
                        }
                    } else {
                        var next_set = std.StringHashMap(void).init(self.allocator);
                        for (postings.items) |pkv| {
                            const rk = pkv.key[tpfx.len..];
                            if (cand_rks.contains(rk) and !next_set.contains(rk)) {
                                try next_set.put(try self.allocator.dupe(u8, rk), {});
                            }
                        }
                        var oit = cand_rks.keyIterator();
                        while (oit.next()) |k| self.allocator.free(k.*);
                        cand_rks.deinit();
                        cand_rks = next_set;
                    }
                    if (cand_rks.count() == 0) break;
                }
            } else {
                // Union posting lists of all positive terms
                var seen_terms = std.StringHashMap(void).init(self.allocator);
                defer seen_terms.deinit();
                for (any_terms.items) |term| {
                    if (seen_terms.contains(term)) continue;
                    try seen_terms.put(term, {});
                    const tpfx = try std.fmt.allocPrint(self.allocator, "{s}p:{s}:", .{ pfx, term });
                    defer self.allocator.free(tpfx);
                    const tend = try nextPrefixKey(self.allocator, tpfx);
                    defer self.allocator.free(tend);

                    var postings = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, tpfx, tend);
                    defer {
                        for (postings.items) |kv| {
                            self.allocator.free(kv.key);
                            self.allocator.free(kv.value);
                        }
                        postings.deinit(self.allocator);
                    }
                    for (postings.items) |pkv| {
                        const rk = pkv.key[tpfx.len..];
                        if (!cand_rks.contains(rk)) try cand_rks.put(try self.allocator.dupe(u8, rk), {});
                    }
                }
            }

            var out: std.ArrayList(result_mod.KVEntry) = .empty;
            errdefer {
                for (out.items) |kv| {
                    self.allocator.free(kv.key);
                    self.allocator.free(kv.value);
                }
                out.deinit(self.allocator);
            }
            try out.ensureTotalCapacity(self.allocator, cand_rks.count());
            var kit = cand_rks.keyIterator();
            while (kit.next()) |rk_ptr| {
                if (try self.overlay.get(self.allocator, self.lsm, self.snapshot, rk_ptr.*)) |rb| {
                    out.appendAssumeCapacity(.{ .key = try self.allocator.dupe(u8, rk_ptr.*), .value = rb });
                }
            }
            return out;
        }
        return null;
    }

    fn tryExtractPkPointKey(self: *Executor, tbl: *const TableInfo, alias: []const u8, wh: *const ast.Expr) ?[]u8 {
        var conjuncts: std.ArrayList(*const ast.Expr) = .empty;
        defer conjuncts.deinit(self.allocator);
        collectAndConjuncts(self.allocator, wh, &conjuncts) catch return null;
        return self.tryBuildCompositePkKey(tbl, alias, conjuncts.items);
    }

    fn execResultToJoinedRel(self: *Executor, vr: *const ExecResult, alias: []const u8) !JoinedRel {
        var out = JoinedRel.init(self.allocator);
        errdefer out.deinit();
        for (vr.columns.items) |c| {
            try out.col_tables.append(self.allocator, try self.allocator.dupe(u8, alias));
            try out.col_names.append(self.allocator, try self.allocator.dupe(u8, c.name));
            try out.col_specs.append(self.allocator, c.type_spec);
            try out.col_colls.append(self.allocator, null);
        }
        for (vr.rows.items) |r| try out.rows.append(self.allocator, try cloneRow(self.allocator, r));
        return out;
    }

    const ExprSide = enum { none, left_only, right_only, both_or_unqualified };

    fn collectTableRefAliases(allocator: std.mem.Allocator, ref: *const ast.TableRef, out: *std.ArrayList([]const u8)) !void {
        switch (ref.*) {
            .table => |t| {
                try out.append(allocator, t.alias orelse t.name);
            },
            .subquery => |sq| try out.append(allocator, sq.alias),
            .join => |j| {
                try collectTableRefAliases(allocator, j.left, out);
                try collectTableRefAliases(allocator, j.right, out);
            },
        }
    }

    fn aliasInList(list: []const []const u8, name: []const u8) bool {
        for (list) |a| if (std.ascii.eqlIgnoreCase(a, name)) return true;
        return false;
    }

    fn classifyExprSide(e: *const ast.Expr, left_aliases: []const []const u8, right_aliases: []const []const u8) ExprSide {
        var saw_left = false;
        var saw_right = false;
        var saw_ambig = false;
        scanExprSides(e, left_aliases, right_aliases, &saw_left, &saw_right, &saw_ambig);
        if (saw_ambig or (saw_left and saw_right)) return .both_or_unqualified;
        if (saw_left) return .left_only;
        if (saw_right) return .right_only;
        return .none;
    }

    fn scanExprSides(e: *const ast.Expr, left_a: []const []const u8, right_a: []const []const u8, sl: *bool, sr: *bool, sa: *bool) void {
        switch (e.*) {
            .column_ref => |cr| {
                if (cr.table) |t| {
                    const in_l = aliasInList(left_a, t);
                    const in_r = aliasInList(right_a, t);
                    if (in_l and !in_r) sl.* = true else if (in_r and !in_l) sr.* = true else sa.* = true;
                } else {
                    sa.* = true;
                }
            },
            .unary => |u| scanExprSides(u.operand, left_a, right_a, sl, sr, sa),
            .binary => |b| {
                scanExprSides(b.left, left_a, right_a, sl, sr, sa);
                scanExprSides(b.right, left_a, right_a, sl, sr, sa);
            },
            .is_null => |n| scanExprSides(n.expr, left_a, right_a, sl, sr, sa),
            .between => |b| {
                scanExprSides(b.expr, left_a, right_a, sl, sr, sa);
                scanExprSides(b.low, left_a, right_a, sl, sr, sa);
                scanExprSides(b.high, left_a, right_a, sl, sr, sa);
            },
            .in_list => |il| {
                scanExprSides(il.expr, left_a, right_a, sl, sr, sa);
                for (il.values) |v| scanExprSides(v, left_a, right_a, sl, sr, sa);
            },
            .like => |lk| {
                scanExprSides(lk.expr, left_a, right_a, sl, sr, sa);
                scanExprSides(lk.pattern, left_a, right_a, sl, sr, sa);
            },
            .cast => |ca| scanExprSides(ca.expr, left_a, right_a, sl, sr, sa),
            .collate => |co| scanExprSides(co.expr, left_a, right_a, sl, sr, sa),
            .func_call => |fc| {
                for (fc.args) |a| scanExprSides(a, left_a, right_a, sl, sr, sa);
            },
            .case_expr => |ce| {
                if (ce.operand) |o| scanExprSides(o, left_a, right_a, sl, sr, sa);
                for (ce.whens) |w| {
                    scanExprSides(w.cond, left_a, right_a, sl, sr, sa);
                    scanExprSides(w.result, left_a, right_a, sl, sr, sa);
                }
                if (ce.else_expr) |ee| scanExprSides(ee, left_a, right_a, sl, sr, sa);
            },
            .subquery, .exists, .in_subquery => sa.* = true,
            else => {},
        }
    }

    fn filterJoinedRelInPlace(self: *Executor, rel: *JoinedRel, preds: []const *const ast.Expr) !void {
        var keep: usize = 0;
        for (rel.rows.items) |row| {
            const binds = try rel.makeBindings(self.allocator, row);
            defer self.allocator.free(binds);
            var ok = true;
            for (preds) |p| {
                var v = try self.evalExprSimple(p, binds);
                defer v.deinit(self.allocator);
                if (!v.isTruthy()) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                rel.rows.items[keep] = row;
                keep += 1;
            } else {
                value_mod.freeRow(self.allocator, row);
            }
        }
        rel.rows.items.len = keep;
    }

    fn resolveColInRel(rel: *const JoinedRel, cr: @FieldType(ast.Expr, "column_ref")) ?usize {
        var found: ?usize = null;
        for (rel.col_names.items, 0..) |cn, i| {
            if (!std.ascii.eqlIgnoreCase(cn, cr.column)) continue;
            if (cr.table) |t| {
                if (!std.ascii.eqlIgnoreCase(rel.col_tables.items[i], t)) continue;
            }
            if (found != null) return null; // ambiguous
            found = i;
        }
        return found;
    }

    fn appendJoinHashKey(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, row: []const Value, col_indices: []const usize, coll: Collation) !bool {
        buf.clearRetainingCapacity();
        for (col_indices) |ci| {
            const v = row[ci];
            if (v.isNull()) return false;
            try value_mod.appendCanonicalKey(buf, allocator, v, coll);
        }
        return true;
    }

    fn execJoin(
        self: *Executor,
        left: *const JoinedRel,
        right: *const JoinedRel,
        jtype: ast.JoinType,
        natural: bool,
        on_expr: ?*const ast.Expr,
        using_cols: []const []const u8,
    ) !JoinedRel {
        var out = JoinedRel.init(self.allocator);
        errdefer out.deinit();

        for (0..left.col_names.items.len) |i| {
            try out.col_tables.append(self.allocator, try self.allocator.dupe(u8, left.col_tables.items[i]));
            try out.col_names.append(self.allocator, try self.allocator.dupe(u8, left.col_names.items[i]));
            try out.col_specs.append(self.allocator, left.col_specs.items[i]);
            try out.col_colls.append(self.allocator, left.col_colls.items[i]);
        }
        for (0..right.col_names.items.len) |i| {
            try out.col_tables.append(self.allocator, try self.allocator.dupe(u8, right.col_tables.items[i]));
            try out.col_names.append(self.allocator, try self.allocator.dupe(u8, right.col_names.items[i]));
            try out.col_specs.append(self.allocator, right.col_specs.items[i]);
            try out.col_colls.append(self.allocator, right.col_colls.items[i]);
        }

        // Determine NATURAL / USING / ON equi-join column index pairs + residual ON conjuncts
        var eq_pairs: std.ArrayList([2]usize) = .empty;
        defer eq_pairs.deinit(self.allocator);
        var residual_on: std.ArrayList(*const ast.Expr) = .empty;
        defer residual_on.deinit(self.allocator);

        if (natural) {
            for (left.col_names.items, 0..) |ln, li| {
                for (right.col_names.items, 0..) |rn, ri| {
                    if (std.ascii.eqlIgnoreCase(ln, rn)) {
                        try eq_pairs.append(self.allocator, .{ li, ri });
                        break;
                    }
                }
            }
        } else if (using_cols.len > 0) {
            for (using_cols) |uc| {
                var li_opt: ?usize = null;
                var ri_opt: ?usize = null;
                for (left.col_names.items, 0..) |ln, li| if (std.ascii.eqlIgnoreCase(ln, uc)) {
                    li_opt = li;
                    break;
                };
                for (right.col_names.items, 0..) |rn, ri| if (std.ascii.eqlIgnoreCase(rn, uc)) {
                    ri_opt = ri;
                    break;
                };
                if (li_opt == null or ri_opt == null) return error.ColumnNotFound;
                try eq_pairs.append(self.allocator, .{ li_opt.?, ri_opt.? });
            }
        }

        if (on_expr) |oe| {
            var on_conj: std.ArrayList(*const ast.Expr) = .empty;
            defer on_conj.deinit(self.allocator);
            try collectAndConjuncts(self.allocator, oe, &on_conj);
            for (on_conj.items) |c| {
                var extracted = false;
                if (c.* == .binary and c.binary.op == .eq and c.binary.left.* == .column_ref and c.binary.right.* == .column_ref) {
                    const l1 = resolveColInRel(left, c.binary.left.column_ref);
                    const r1 = resolveColInRel(right, c.binary.right.column_ref);
                    if (l1 != null and r1 != null and resolveColInRel(right, c.binary.left.column_ref) == null and resolveColInRel(left, c.binary.right.column_ref) == null) {
                        try eq_pairs.append(self.allocator, .{ l1.?, r1.? });
                        extracted = true;
                    } else {
                        const l2 = resolveColInRel(left, c.binary.right.column_ref);
                        const r2 = resolveColInRel(right, c.binary.left.column_ref);
                        if (l2 != null and r2 != null and resolveColInRel(right, c.binary.right.column_ref) == null and resolveColInRel(left, c.binary.left.column_ref) == null) {
                            try eq_pairs.append(self.allocator, .{ l2.?, r2.? });
                            extracted = true;
                        }
                    }
                }
                if (!extracted) try residual_on.append(self.allocator, c);
            }
        }

        const lcols = left.col_names.items.len;
        const rcols = right.col_names.items.len;
        const total_cols = lcols + rcols;

        const right_matched = try self.allocator.alloc(bool, right.rows.items.len);
        defer self.allocator.free(right_matched);
        @memset(right_matched, false);

        // Adaptive O(N + M) Hash Join (and Ordered Merge Join!) when we have equi-join pairs!
        if (eq_pairs.items.len > 0 and jtype != .cross) {
            // Fast Ordered Merge Join when single integer equi-key and both sides are already ascending sorted!
            if (jtype == .inner and eq_pairs.items.len == 1 and residual_on.items.len == 0 and
                left.rows.items.len > 0 and right.rows.items.len > 0 and
                isAscendingIntCol(left.rows.items, eq_pairs.items[0][0]) and
                isAscendingIntCol(right.rows.items, eq_pairs.items[0][1]))
            {
                const lci = eq_pairs.items[0][0];
                const rci = eq_pairs.items[0][1];
                var li: usize = 0;
                var ri: usize = 0;
                while (li < left.rows.items.len and ri < right.rows.items.len) {
                    const lv = left.rows.items[li][lci].integer;
                    const rv = right.rows.items[ri][rci].integer;
                    if (lv < rv) {
                        li += 1;
                    } else if (lv > rv) {
                        ri += 1;
                    } else {
                        var le = li + 1;
                        while (le < left.rows.items.len and left.rows.items[le][lci].integer == lv) : (le += 1) {}
                        var re = ri + 1;
                        while (re < right.rows.items.len and right.rows.items[re][rci].integer == rv) : (re += 1) {}
                        for (li..le) |a| {
                            for (ri..re) |b| {
                                const new_row = try self.allocator.alloc(Value, total_cols);
                                @memset(new_row, .null_val);
                                errdefer value_mod.freeRow(self.allocator, new_row);
                                for (left.rows.items[a], 0..) |v, i| new_row[i] = try v.clone(self.allocator);
                                for (right.rows.items[b], 0..) |v, i| new_row[lcols + i] = try v.clone(self.allocator);
                                try out.rows.append(self.allocator, new_row);
                            }
                        }
                        li = le;
                        ri = re;
                    }
                }
                return out;
            }

            const left_kcols = try self.allocator.alloc(usize, eq_pairs.items.len);
            defer self.allocator.free(left_kcols);
            const right_kcols = try self.allocator.alloc(usize, eq_pairs.items.len);
            defer self.allocator.free(right_kcols);
            for (eq_pairs.items, 0..) |p, i| {
                left_kcols[i] = p[0];
                right_kcols[i] = p[1];
            }

            // Adaptive build side: for INNER joins, always build hash table on the SMALLER side!
            const build_on_left = (jtype == .inner and left.rows.items.len < right.rows.items.len);
            var ht = std.StringHashMap(std.ArrayList(usize)).init(self.allocator);
            defer {
                var it = ht.iterator();
                while (it.next()) |e| {
                    self.allocator.free(e.key_ptr.*);
                    e.value_ptr.deinit(self.allocator);
                }
                ht.deinit();
            }

            var kbuf: std.ArrayList(u8) = .empty;
            defer kbuf.deinit(self.allocator);

            const combined: []Value = if (residual_on.items.len > 0) try self.allocator.alloc(Value, total_cols) else &.{};
            defer if (residual_on.items.len > 0) self.allocator.free(combined);

            if (build_on_left) {
                for (left.rows.items, 0..) |lrow, lidx| {
                    if (!try appendJoinHashKey(&kbuf, self.allocator, lrow, left_kcols, self.catalog.collation)) continue;
                    const gop = try ht.getOrPut(kbuf.items);
                    if (!gop.found_existing) {
                        gop.key_ptr.* = try self.allocator.dupe(u8, kbuf.items);
                        gop.value_ptr.* = .empty;
                    }
                    try gop.value_ptr.append(self.allocator, lidx);
                }
                for (right.rows.items) |rrow| {
                    if (!try appendJoinHashKey(&kbuf, self.allocator, rrow, right_kcols, self.catalog.collation)) continue;
                    if (ht.get(kbuf.items)) |bucket| {
                        for (bucket.items) |lidx| {
                            const lrow = left.rows.items[lidx];
                            var ok = true;
                            for (eq_pairs.items) |pair| {
                                if ((try Value.compare(self.allocator, lrow[pair[0]], rrow[pair[1]], self.catalog.collation)) != .eq) {
                                    ok = false;
                                    break;
                                }
                            }
                            if (ok and residual_on.items.len > 0) {
                                @memcpy(combined[0..lcols], lrow);
                                @memcpy(combined[lcols..], rrow);
                                const binds = try out.makeBindings(self.allocator, combined);
                                defer self.allocator.free(binds);
                                for (residual_on.items) |re| {
                                    var ov = try self.evalExprSimple(re, binds);
                                    defer ov.deinit(self.allocator);
                                    if (!ov.isTruthy()) {
                                        ok = false;
                                        break;
                                    }
                                }
                            }
                            if (ok) {
                                const new_row = try self.allocator.alloc(Value, total_cols);
                                @memset(new_row, .null_val);
                                errdefer value_mod.freeRow(self.allocator, new_row);
                                for (lrow, 0..) |v, i| new_row[i] = try v.clone(self.allocator);
                                for (rrow, 0..) |v, i| new_row[lcols + i] = try v.clone(self.allocator);
                                try out.rows.append(self.allocator, new_row);
                            }
                        }
                    }
                }
                return out;
            }

            // Build hash table on right side
            for (right.rows.items, 0..) |rrow, ridx| {
                if (!try appendJoinHashKey(&kbuf, self.allocator, rrow, right_kcols, self.catalog.collation)) continue;
                const gop = try ht.getOrPut(kbuf.items);
                if (!gop.found_existing) {
                    gop.key_ptr.* = try self.allocator.dupe(u8, kbuf.items);
                    gop.value_ptr.* = .empty;
                }
                try gop.value_ptr.append(self.allocator, ridx);
            }

            // Probe with left side
            for (left.rows.items) |lrow| {
                var matched_any = false;
                if (try appendJoinHashKey(&kbuf, self.allocator, lrow, left_kcols, self.catalog.collation)) {
                    if (ht.get(kbuf.items)) |bucket| {
                        for (bucket.items) |ridx| {
                            const rrow = right.rows.items[ridx];
                            // Exact SQL equality verification on pair values
                            var ok = true;
                            for (eq_pairs.items) |pair| {
                                if ((try Value.compare(self.allocator, lrow[pair[0]], rrow[pair[1]], self.catalog.collation)) != .eq) {
                                    ok = false;
                                    break;
                                }
                            }
                            if (ok and residual_on.items.len > 0) {
                                @memcpy(combined[0..lcols], lrow);
                                @memcpy(combined[lcols..], rrow);
                                const binds = try out.makeBindings(self.allocator, combined);
                                defer self.allocator.free(binds);
                                for (residual_on.items) |re| {
                                    var ov = try self.evalExprSimple(re, binds);
                                    defer ov.deinit(self.allocator);
                                    if (!ov.isTruthy()) {
                                        ok = false;
                                        break;
                                    }
                                }
                            }
                            if (ok) {
                                matched_any = true;
                                right_matched[ridx] = true;
                                const new_row = try self.allocator.alloc(Value, total_cols);
                                @memset(new_row, .null_val);
                                errdefer value_mod.freeRow(self.allocator, new_row);
                                for (lrow, 0..) |v, i| new_row[i] = try v.clone(self.allocator);
                                for (rrow, 0..) |v, i| new_row[lcols + i] = try v.clone(self.allocator);
                                try out.rows.append(self.allocator, new_row);
                            }
                        }
                    }
                }
                if (!matched_any and jtype == .left) {
                    const new_row = try self.allocator.alloc(Value, total_cols);
                    @memset(new_row, .null_val);
                    errdefer value_mod.freeRow(self.allocator, new_row);
                    for (lrow, 0..) |v, i| new_row[i] = try v.clone(self.allocator);
                    try out.rows.append(self.allocator, new_row);
                }
            }
        } else {
            // Fallback Nested-Loop Join for CROSS JOIN or non-equi ON predicates
            for (left.rows.items) |lrow| {
                var matched_any = false;
                for (right.rows.items, 0..) |rrow, ridx| {
                    var ok = true;
                    if (on_expr != null) {
                        const combined = try self.allocator.alloc(Value, total_cols);
                        defer self.allocator.free(combined);
                        @memcpy(combined[0..lcols], lrow);
                        @memcpy(combined[lcols..], rrow);
                        const binds = try out.makeBindings(self.allocator, combined);
                        defer self.allocator.free(binds);
                        var ov = try self.evalExprSimple(on_expr.?, binds);
                        defer ov.deinit(self.allocator);
                        ok = ov.isTruthy();
                    }
                    if (ok) {
                        matched_any = true;
                        right_matched[ridx] = true;
                        const new_row = try self.allocator.alloc(Value, total_cols);
                        @memset(new_row, .null_val);
                        errdefer value_mod.freeRow(self.allocator, new_row);
                        for (lrow, 0..) |v, i| new_row[i] = try v.clone(self.allocator);
                        for (rrow, 0..) |v, i| new_row[lcols + i] = try v.clone(self.allocator);
                        try out.rows.append(self.allocator, new_row);
                    }
                }
                if (!matched_any and jtype == .left) {
                    const new_row = try self.allocator.alloc(Value, total_cols);
                    @memset(new_row, .null_val);
                    errdefer value_mod.freeRow(self.allocator, new_row);
                    for (lrow, 0..) |v, i| new_row[i] = try v.clone(self.allocator);
                    try out.rows.append(self.allocator, new_row);
                }
            }
        }

        if (jtype == .right) {
            for (right.rows.items, 0..) |rrow, ridx| {
                if (!right_matched[ridx]) {
                    const new_row = try self.allocator.alloc(Value, total_cols);
                    @memset(new_row, .null_val);
                    errdefer value_mod.freeRow(self.allocator, new_row);
                    for (rrow, 0..) |v, i| new_row[lcols + i] = try v.clone(self.allocator);
                    try out.rows.append(self.allocator, new_row);
                }
            }
        }
        return out;
    }

    fn isAscendingIntCol(rows: []const []Value, col_idx: usize) bool {
        if (rows.len == 0) return false;
        if (rows[0][col_idx] != .integer) return false;
        var prev = rows[0][col_idx].integer;
        for (rows[1..]) |r| {
            if (r[col_idx] != .integer) return false;
            if (r[col_idx].integer < prev) return false;
            prev = r[col_idx].integer;
        }
        return true;
    }

    fn execSimpleProjection(self: *Executor, res: *ExecResult, sel: *const ast.SelectStmt, rel: *const JoinedRel) !bool {
        // Build column headers
        for (sel.columns) |item| {
            switch (item) {
                .star => {
                    for (rel.col_names.items, 0..) |cn, i| try res.addColumn(cn, rel.col_specs.items[i]);
                },
                .qualified_star => |qs| {
                    for (rel.col_names.items, 0..) |cn, i| {
                        if (std.ascii.eqlIgnoreCase(rel.col_tables.items[i], qs.table)) {
                            try res.addColumn(cn, rel.col_specs.items[i]);
                        }
                    }
                },
                .expr => |ex| {
                    const cname = ex.alias orelse if (ex.expr.* == .column_ref) ex.expr.column_ref.column else ex.raw_text;
                    var ts = value_mod.TypeSpec{};
                    var tname: []const u8 = "";
                    if (ex.expr.* == .column_ref) {
                        const cr = ex.expr.column_ref;
                        for (rel.col_names.items, 0..) |cn, ci| {
                            if (std.ascii.eqlIgnoreCase(cn, cr.column)) {
                                if (cr.table == null or std.ascii.eqlIgnoreCase(rel.col_tables.items[ci], cr.table.?)) {
                                    ts = rel.col_specs.items[ci];
                                    tname = rel.col_tables.items[ci];
                                    break;
                                }
                            }
                        }
                    } else if (ex.expr.* == .cast) {
                        ts = ex.expr.cast.target;
                    }
                    try res.columns.append(self.allocator, .{
                        .name = try self.allocator.dupe(u8, cname),
                        .table_name = if (tname.len > 0) try self.allocator.dupe(u8, tname) else &.{},
                        .type_spec = ts,
                    });
                },
            }
        }

        const binds = try rel.initBindingBuf(self.allocator);
        defer self.allocator.free(binds);
        const prev_outer = self.outer_bindings;
        self.outer_bindings = binds;
        defer self.outer_bindings = prev_outer;

        // If ORDER BY is present and DISTINCT is not, evaluate ORDER BY keys with access to BOTH output aliases AND underlying rel columns!
        const do_inline_order = (sel.order_by.len > 0 and !sel.distinct);
        var order_keys: std.ArrayList([]Value) = .empty;
        defer {
            for (order_keys.items) |k| value_mod.freeRow(self.allocator, k);
            order_keys.deinit(self.allocator);
        }

        try res.rows.ensureTotalCapacity(self.allocator, rel.rows.items.len);
        if (do_inline_order) try order_keys.ensureTotalCapacity(self.allocator, rel.rows.items.len);

        for (rel.rows.items) |row| {
            rel.fillBindings(binds, row);

            var out: std.ArrayList(Value) = .empty;
            errdefer {
                for (out.items) |*v| v.deinit(self.allocator);
                out.deinit(self.allocator);
            }
            for (sel.columns) |item| {
                switch (item) {
                    .star => {
                        for (row) |v| try out.append(self.allocator, try v.clone(self.allocator));
                    },
                    .qualified_star => |qs| {
                        for (row, 0..) |v, i| {
                            if (std.ascii.eqlIgnoreCase(rel.col_tables.items[i], qs.table)) {
                                try out.append(self.allocator, try v.clone(self.allocator));
                            }
                        }
                    },
                    .expr => |ex| {
                        try out.append(self.allocator, try self.evalExprSimple(ex.expr, binds));
                    },
                }
            }
            if (do_inline_order) {
                var ob_binds: std.ArrayList(expr_mod.ColumnBinding) = .empty;
                defer ob_binds.deinit(self.allocator);
                for (res.columns.items, 0..) |rc, ci| {
                    if (ci < out.items.len) {
                        try ob_binds.append(self.allocator, .{ .table = "", .column = rc.name, .value = out.items[ci] });
                    }
                }
                try ob_binds.appendSlice(self.allocator, binds);
                const krow = try self.allocator.alloc(Value, sel.order_by.len);
                @memset(krow, .null_val);
                errdefer value_mod.freeRow(self.allocator, krow);
                for (sel.order_by, 0..) |ob, oi| {
                    if (ob.expr.* == .int_lit and ob.expr.int_lit >= 1 and @as(usize, @intCast(ob.expr.int_lit)) <= out.items.len) {
                        krow[oi] = try out.items[@intCast(ob.expr.int_lit - 1)].clone(self.allocator);
                    } else if (ob.expr.* == .int_lit) {
                        return error.InvalidOrderByOrdinal;
                    } else {
                        krow[oi] = try self.evalExprSimple(ob.expr, ob_binds.items);
                    }
                }
                order_keys.appendAssumeCapacity(krow);
            }
            try res.addRow(try out.toOwnedSlice(self.allocator));
        }

        if (do_inline_order) {
            try self.sortRowsByPrecomputedKeys(&res.rows, order_keys.items, sel.order_by);
            return true;
        }
        return false;
    }

    // ========================================================================
    // GROUP BY / HAVING / Aggregates
    // ========================================================================

    fn resolveGroupByExprs(self: *Executor, sel: *const ast.SelectStmt, rel: *const JoinedRel) !std.ArrayList(*const ast.Expr) {
        var eff: std.ArrayList(*const ast.Expr) = .empty;
        errdefer eff.deinit(self.allocator);
        for (sel.group_by) |gbe| {
            if (gbe.* == .int_lit) {
                if (gbe.int_lit <= 0 or @as(usize, @intCast(gbe.int_lit)) > sel.columns.len) {
                    return error.InvalidGroupByOrdinal;
                }
                const item = sel.columns[@intCast(gbe.int_lit - 1)];
                if (item != .expr) return error.InvalidGroupByOrdinal;
                if (exprHasAggregate(item.expr.expr) or exprHasWindow(item.expr.expr)) {
                    return error.AggregateNotAllowed;
                }
                try eff.append(self.allocator, item.expr.expr);
            } else if (gbe.* == .column_ref and gbe.column_ref.table == null) {
                // If column exists in FROM relation, use it directly; otherwise resolve SELECT alias!
                var in_rel = false;
                for (rel.col_names.items) |cn| {
                    if (std.ascii.eqlIgnoreCase(cn, gbe.column_ref.column)) {
                        in_rel = true;
                        break;
                    }
                }
                if (!in_rel) {
                    var found_alias: ?*const ast.Expr = null;
                    for (sel.columns) |item| {
                        if (item == .expr) {
                            if (item.expr.alias) |al| {
                                if (std.ascii.eqlIgnoreCase(al, gbe.column_ref.column)) {
                                    found_alias = item.expr.expr;
                                    break;
                                }
                            }
                        }
                    }
                    if (found_alias) |ae| {
                        if (exprHasAggregate(ae) or exprHasWindow(ae)) return error.AggregateNotAllowed;
                        try eff.append(self.allocator, ae);
                        continue;
                    }
                }
                try eff.append(self.allocator, gbe);
            } else {
                try eff.append(self.allocator, gbe);
            }
        }
        return eff;
    }

    fn isFunctionallyDependentOnGroupBy(self: *Executor, sel: *const ast.SelectStmt, eff_gb: []const *const ast.Expr, cr: @FieldType(ast.Expr, "column_ref")) bool {
        // Check if FROM is a single physical table whose entire PK is covered by eff_gb
        const fr = sel.from orelse return false;
        if (fr.* != .table) return false;
        const t = fr.table;
        const alias = t.alias orelse t.name;
        if (cr.table) |ct| {
            if (!std.ascii.eqlIgnoreCase(ct, alias) and !std.ascii.eqlIgnoreCase(ct, t.name)) return false;
        }
        const canon = Catalog.canonicalName(self.allocator, t.schema, t.name, self.session.current_schema) catch return false;
        defer self.allocator.free(canon);
        const tbl = self.catalog.getTable(canon) orelse return false;
        if (tbl.pk_columns.items.len == 0) return false;
        if (tbl.findColumnIndex(cr.column) == null) return false;
        for (tbl.pk_columns.items) |pkc| {
            var covered = false;
            for (eff_gb) |gbe| {
                if (gbe.* == .column_ref and std.ascii.eqlIgnoreCase(gbe.column_ref.column, pkc)) {
                    if (gbe.column_ref.table == null or std.ascii.eqlIgnoreCase(gbe.column_ref.table.?, alias) or std.ascii.eqlIgnoreCase(gbe.column_ref.table.?, t.name)) {
                        covered = true;
                        break;
                    }
                }
            }
            if (!covered) return false;
        }
        return true;
    }

    fn validateOnlyFullGroupByExpr(
        self: *Executor,
        e: *const ast.Expr,
        sel: *const ast.SelectStmt,
        eff_gb: []const *const ast.Expr,
        allow_select_aliases: bool,
    ) anyerror!void {
        // If this whole expression matches a GROUP BY expression, it is valid!
        for (eff_gb) |gbe| {
            if (exprsStructurallyEqual(e, gbe)) return;
        }
        switch (e.*) {
            .column_ref => |cr| {
                // Check outer correlated bindings
                for (self.outer_bindings) |ob| {
                    if (std.ascii.eqlIgnoreCase(ob.column, cr.column)) {
                        if (cr.table == null or std.ascii.eqlIgnoreCase(ob.table, cr.table.?)) return;
                    }
                }
                // Check SELECT aliases (in HAVING / ORDER BY)
                if (allow_select_aliases and cr.table == null) {
                    for (sel.columns) |item| {
                        if (item == .expr) {
                            if (item.expr.alias) |al| {
                                if (std.ascii.eqlIgnoreCase(al, cr.column)) return;
                            }
                        }
                    }
                }
                if (self.isFunctionallyDependentOnGroupBy(sel, eff_gb, cr)) return;
                return error.ColumnNotInGroupBy;
            },
            .func_call => |fc| {
                if (fc.over != null) {
                    // Window function: its args and OVER clauses must still only reference grouped/aggregated exprs
                    for (fc.args) |a| try self.validateOnlyFullGroupByExpr(a, sel, eff_gb, allow_select_aliases);
                    if (fc.filter) |flt| try self.validateOnlyFullGroupByExpr(flt, sel, eff_gb, allow_select_aliases);
                    const spec = fc.over.?;
                    for (spec.partition_by) |pe| try self.validateOnlyFullGroupByExpr(pe, sel, eff_gb, allow_select_aliases);
                    for (spec.order_by) |ob| try self.validateOnlyFullGroupByExpr(ob.expr, sel, eff_gb, allow_select_aliases);
                    return;
                }
                if (isAggregateName(fc.name) and (fc.star or fc.args.len <= 1 or isMultiArgAggregate(fc.name))) {
                    // Inside an aggregate, any column ref is valid!
                    return;
                }
                for (fc.args) |a| try self.validateOnlyFullGroupByExpr(a, sel, eff_gb, allow_select_aliases);
            },
            .unary => |u| try self.validateOnlyFullGroupByExpr(u.operand, sel, eff_gb, allow_select_aliases),
            .binary => |b| {
                try self.validateOnlyFullGroupByExpr(b.left, sel, eff_gb, allow_select_aliases);
                try self.validateOnlyFullGroupByExpr(b.right, sel, eff_gb, allow_select_aliases);
            },
            .is_null => |n| try self.validateOnlyFullGroupByExpr(n.expr, sel, eff_gb, allow_select_aliases),
            .between => |bt| {
                try self.validateOnlyFullGroupByExpr(bt.expr, sel, eff_gb, allow_select_aliases);
                try self.validateOnlyFullGroupByExpr(bt.low, sel, eff_gb, allow_select_aliases);
                try self.validateOnlyFullGroupByExpr(bt.high, sel, eff_gb, allow_select_aliases);
            },
            .in_list => |il| {
                try self.validateOnlyFullGroupByExpr(il.expr, sel, eff_gb, allow_select_aliases);
                for (il.values) |v| try self.validateOnlyFullGroupByExpr(v, sel, eff_gb, allow_select_aliases);
            },
            .like => |lk| {
                try self.validateOnlyFullGroupByExpr(lk.expr, sel, eff_gb, allow_select_aliases);
                try self.validateOnlyFullGroupByExpr(lk.pattern, sel, eff_gb, allow_select_aliases);
                if (lk.escape) |esc| try self.validateOnlyFullGroupByExpr(esc, sel, eff_gb, allow_select_aliases);
            },
            .cast => |ca| try self.validateOnlyFullGroupByExpr(ca.expr, sel, eff_gb, allow_select_aliases),
            .collate => |co| try self.validateOnlyFullGroupByExpr(co.expr, sel, eff_gb, allow_select_aliases),
            .case_expr => |ce| {
                if (ce.operand) |o| try self.validateOnlyFullGroupByExpr(o, sel, eff_gb, allow_select_aliases);
                for (ce.whens) |w| {
                    try self.validateOnlyFullGroupByExpr(w.cond, sel, eff_gb, allow_select_aliases);
                    try self.validateOnlyFullGroupByExpr(w.result, sel, eff_gb, allow_select_aliases);
                }
                if (ce.else_expr) |ee| try self.validateOnlyFullGroupByExpr(ee, sel, eff_gb, allow_select_aliases);
            },
            else => {},
        }
    }

    fn validateOnlyFullGroupBy(self: *Executor, sel: *const ast.SelectStmt, rel: *const JoinedRel, eff_gb: []const *const ast.Expr) !void {
        for (sel.columns) |item| {
            switch (item) {
                .expr => |ex| try self.validateOnlyFullGroupByExpr(ex.expr, sel, eff_gb, false),
                .star => {
                    for (rel.col_names.items, 0..) |cn, ci| {
                        const dummy = ast.Expr{ .column_ref = .{ .table = rel.col_tables.items[ci], .column = cn } };
                        try self.validateOnlyFullGroupByExpr(&dummy, sel, eff_gb, false);
                    }
                },
                .qualified_star => |qs| {
                    for (rel.col_names.items, 0..) |cn, ci| {
                        if (std.ascii.eqlIgnoreCase(rel.col_tables.items[ci], qs.table)) {
                            const dummy = ast.Expr{ .column_ref = .{ .table = rel.col_tables.items[ci], .column = cn } };
                            try self.validateOnlyFullGroupByExpr(&dummy, sel, eff_gb, false);
                        }
                    }
                },
            }
        }
        if (sel.having) |hv| {
            try self.validateOnlyFullGroupByExpr(hv, sel, eff_gb, true);
        }
        for (sel.order_by) |ob| {
            if (ob.expr.* != .int_lit) {
                try self.validateOnlyFullGroupByExpr(ob.expr, sel, eff_gb, true);
            }
        }
    }

    fn execGroupedSelect(self: *Executor, res: *ExecResult, sel: *const ast.SelectStmt, rel: *const JoinedRel) !bool {
        var eff_gb = try self.resolveGroupByExprs(sel, rel);
        defer eff_gb.deinit(self.allocator);
        try self.validateOnlyFullGroupBy(sel, rel, eff_gb.items);

        // Build headers
        for (sel.columns) |item| {
            switch (item) {
                .star => for (rel.col_names.items, 0..) |cn, i| try res.addColumn(cn, rel.col_specs.items[i]),
                .qualified_star => |qs| for (rel.col_names.items, 0..) |cn, i| {
                    if (std.ascii.eqlIgnoreCase(rel.col_tables.items[i], qs.table)) try res.addColumn(cn, rel.col_specs.items[i]);
                },
                .expr => |ex| {
                    const cname = ex.alias orelse if (ex.expr.* == .column_ref) ex.expr.column_ref.column else ex.raw_text;
                    var ts = value_mod.TypeSpec{};
                    var tname: []const u8 = "";
                    if (ex.expr.* == .column_ref) {
                        const cr = ex.expr.column_ref;
                        for (rel.col_names.items, 0..) |cn, ci| {
                            if (std.ascii.eqlIgnoreCase(cn, cr.column)) {
                                if (cr.table == null or std.ascii.eqlIgnoreCase(rel.col_tables.items[ci], cr.table.?)) {
                                    ts = rel.col_specs.items[ci];
                                    tname = rel.col_tables.items[ci];
                                    break;
                                }
                            }
                        }
                    } else if (ex.expr.* == .cast) {
                        ts = ex.expr.cast.target;
                    }
                    try res.columns.append(self.allocator, .{
                        .name = try self.allocator.dupe(u8, cname),
                        .table_name = if (tname.len > 0) try self.allocator.dupe(u8, tname) else &.{},
                        .type_spec = ts,
                    });
                },
            }
        }

        // Partition input rows into groups using canonical value keys!
        const Group = struct {
            key_str: []u8,
            row_indices: std.ArrayList(usize),
        };
        var groups: std.ArrayList(Group) = .empty;
        defer {
            for (groups.items) |*g| {
                self.allocator.free(g.key_str);
                g.row_indices.deinit(self.allocator);
            }
            groups.deinit(self.allocator);
        }
        var group_map = std.StringHashMap(usize).init(self.allocator);
        defer group_map.deinit();

        if (eff_gb.items.len == 0) {
            var idxs: std.ArrayList(usize) = .empty;
            for (0..rel.rows.items.len) |ri| try idxs.append(self.allocator, ri);
            try groups.append(self.allocator, .{ .key_str = try self.allocator.dupe(u8, ""), .row_indices = idxs });
        } else {
            const binds = try rel.initBindingBuf(self.allocator);
            defer self.allocator.free(binds);
            for (rel.rows.items, 0..) |row, ri| {
                rel.fillBindings(binds, row);
                var kbuf: std.ArrayList(u8) = .empty;
                defer kbuf.deinit(self.allocator);
                for (eff_gb.items) |gbe| {
                    var gv = try self.evalExprSimple(gbe, binds);
                    defer gv.deinit(self.allocator);
                    try value_mod.appendCanonicalKey(&kbuf, self.allocator, gv, self.catalog.collation);
                }
                if (group_map.get(kbuf.items)) |gi| {
                    try groups.items[gi].row_indices.append(self.allocator, ri);
                } else {
                    const ks = try self.allocator.dupe(u8, kbuf.items);
                    var idxs: std.ArrayList(usize) = .empty;
                    try idxs.append(self.allocator, ri);
                    const gi = groups.items.len;
                    try groups.append(self.allocator, .{ .key_str = ks, .row_indices = idxs });
                    try group_map.put(ks, gi);
                }
            }
        }

        // Collect all aggregate Expr pointers referenced in SELECT, HAVING, and ORDER BY
        var agg_exprs: std.ArrayList(*const ast.Expr) = .empty;
        defer agg_exprs.deinit(self.allocator);
        for (sel.columns) |item| {
            if (item == .expr) try collectAggExprs(self.allocator, item.expr.expr, &agg_exprs, false);
        }
        if (sel.having) |hv| try collectAggExprs(self.allocator, hv, &agg_exprs, false);
        for (sel.order_by) |ob| try collectAggExprs(self.allocator, ob.expr, &agg_exprs, false);

        var order_keys: std.ArrayList([]Value) = .empty;
        defer {
            for (order_keys.items) |k| value_mod.freeRow(self.allocator, k);
            order_keys.deinit(self.allocator);
        }

        for (groups.items) |grp| {
            var agg_vals = std.AutoHashMap(usize, Value).init(self.allocator);
            defer {
                var vit = agg_vals.valueIterator();
                while (vit.next()) |v| v.deinit(self.allocator);
                agg_vals.deinit();
            }
            for (agg_exprs.items) |ae| {
                if (agg_vals.contains(@intFromPtr(ae))) continue;
                const av = try self.computeAggregate(ae, rel, grp.row_indices.items, null);
                try agg_vals.put(@intFromPtr(ae), av);
            }

            const rep_binds = if (grp.row_indices.items.len > 0)
                try rel.makeBindings(self.allocator, rel.rows.items[grp.row_indices.items[0]])
            else
                try self.allocator.alloc(expr_mod.ColumnBinding, 0);
            defer self.allocator.free(rep_binds);

            const ctx = expr_mod.EvalContext{
                .allocator = self.allocator,
                .bindings = rep_binds,
                .outer_bindings = self.outer_bindings,
                .params = self.params,
                .session = self.session,
                .user_vars = self.user_vars,
                .subquery_ctx = self,
                .subquery_fn = subqueryEvalThunk,
                .agg_values = &agg_vals,
            };

            // Project output row first so HAVING & ORDER BY can also reference SELECT aliases!
            var out: std.ArrayList(Value) = .empty;
            errdefer {
                for (out.items) |*v| v.deinit(self.allocator);
                out.deinit(self.allocator);
            }
            for (sel.columns) |item| {
                switch (item) {
                    .star => {
                        if (grp.row_indices.items.len > 0) {
                            for (rel.rows.items[grp.row_indices.items[0]]) |v| try out.append(self.allocator, try v.clone(self.allocator));
                        } else {
                            for (0..rel.col_names.items.len) |_| try out.append(self.allocator, .null_val);
                        }
                    },
                    .qualified_star => |qs| {
                        for (rel.col_tables.items, 0..) |rt, i| {
                            if (std.ascii.eqlIgnoreCase(rt, qs.table)) {
                                if (grp.row_indices.items.len > 0) {
                                    try out.append(self.allocator, try rel.rows.items[grp.row_indices.items[0]][i].clone(self.allocator));
                                } else {
                                    try out.append(self.allocator, .null_val);
                                }
                            }
                        }
                    },
                    .expr => |ex| try out.append(self.allocator, try expr_mod.evalExpr(&ctx, ex.expr)),
                }
            }

            // Build combined bindings (rep_binds + output column aliases) for HAVING & ORDER BY
            var ext_binds: std.ArrayList(expr_mod.ColumnBinding) = .empty;
            defer ext_binds.deinit(self.allocator);
            try ext_binds.appendSlice(self.allocator, rep_binds);
            for (res.columns.items, 0..) |rc, ci| {
                if (ci < out.items.len) {
                    try ext_binds.append(self.allocator, .{ .table = "", .column = rc.name, .value = out.items[ci] });
                }
            }
            var ext_ctx = ctx;
            ext_ctx.bindings = ext_binds.items;

            if (sel.having) |hv| {
                var hres = try expr_mod.evalExpr(&ext_ctx, hv);
                defer hres.deinit(self.allocator);
                if (!hres.isTruthy()) {
                    for (out.items) |*v| v.deinit(self.allocator);
                    out.deinit(self.allocator);
                    continue;
                }
            }

            if (sel.order_by.len > 0) {
                var ob_binds: std.ArrayList(expr_mod.ColumnBinding) = .empty;
                defer ob_binds.deinit(self.allocator);
                for (res.columns.items, 0..) |rc, ci| {
                    if (ci < out.items.len) {
                        try ob_binds.append(self.allocator, .{ .table = "", .column = rc.name, .value = out.items[ci] });
                    }
                }
                try ob_binds.appendSlice(self.allocator, rep_binds);
                var ob_ctx = ctx;
                ob_ctx.bindings = ob_binds.items;

                const krow = try self.allocator.alloc(Value, sel.order_by.len);
                @memset(krow, .null_val);
                errdefer value_mod.freeRow(self.allocator, krow);
                for (sel.order_by, 0..) |ob, oi| {
                    if (ob.expr.* == .int_lit and ob.expr.int_lit >= 1 and @as(usize, @intCast(ob.expr.int_lit)) <= out.items.len) {
                        krow[oi] = try out.items[@intCast(ob.expr.int_lit - 1)].clone(self.allocator);
                    } else if (ob.expr.* == .int_lit) {
                        return error.InvalidOrderByOrdinal;
                    } else {
                        krow[oi] = try expr_mod.evalExpr(&ob_ctx, ob.expr);
                    }
                }
                try order_keys.append(self.allocator, krow);
            }

            try res.addRow(try out.toOwnedSlice(self.allocator));
        }

        if (sel.order_by.len > 0) {
            try self.sortRowsByPrecomputedKeys(&res.rows, order_keys.items, sel.order_by);
            return true;
        }
        return false;
    }

    /// Evaluates queries combining GROUP BY / aggregates WITH window functions (e.g. SUM(SUM(v)) OVER (...)).
    fn execGroupedAndWindowedSelect(self: *Executor, res: *ExecResult, sel: *const ast.SelectStmt, rel: *const JoinedRel) !bool {
        var eff_gb = try self.resolveGroupByExprs(sel, rel);
        defer eff_gb.deinit(self.allocator);
        try self.validateOnlyFullGroupBy(sel, rel, eff_gb.items);

        const Group = struct {
            key_str: []u8,
            row_indices: std.ArrayList(usize),
        };
        var groups: std.ArrayList(Group) = .empty;
        defer {
            for (groups.items) |*g| {
                self.allocator.free(g.key_str);
                g.row_indices.deinit(self.allocator);
            }
            groups.deinit(self.allocator);
        }
        var group_map = std.StringHashMap(usize).init(self.allocator);
        defer group_map.deinit();

        if (eff_gb.items.len == 0) {
            var idxs: std.ArrayList(usize) = .empty;
            for (0..rel.rows.items.len) |ri| try idxs.append(self.allocator, ri);
            try groups.append(self.allocator, .{ .key_str = try self.allocator.dupe(u8, ""), .row_indices = idxs });
        } else {
            const binds = try rel.initBindingBuf(self.allocator);
            defer self.allocator.free(binds);
            for (rel.rows.items, 0..) |row, ri| {
                rel.fillBindings(binds, row);
                var kbuf: std.ArrayList(u8) = .empty;
                defer kbuf.deinit(self.allocator);
                for (eff_gb.items) |gbe| {
                    var gv = try self.evalExprSimple(gbe, binds);
                    defer gv.deinit(self.allocator);
                    try value_mod.appendCanonicalKey(&kbuf, self.allocator, gv, self.catalog.collation);
                }
                if (group_map.get(kbuf.items)) |gi| {
                    try groups.items[gi].row_indices.append(self.allocator, ri);
                } else {
                    const ks = try self.allocator.dupe(u8, kbuf.items);
                    var idxs: std.ArrayList(usize) = .empty;
                    try idxs.append(self.allocator, ri);
                    const gi = groups.items.len;
                    try groups.append(self.allocator, .{ .key_str = ks, .row_indices = idxs });
                    try group_map.put(ks, gi);
                }
            }
        }

        // Collect ALL inner aggregates including those inside window arguments & OVER clauses!
        var agg_exprs: std.ArrayList(*const ast.Expr) = .empty;
        defer agg_exprs.deinit(self.allocator);
        for (sel.columns) |item| {
            if (item == .expr) try collectAggExprs(self.allocator, item.expr.expr, &agg_exprs, true);
        }
        if (sel.having) |hv| try collectAggExprs(self.allocator, hv, &agg_exprs, true);
        for (sel.order_by) |ob| try collectAggExprs(self.allocator, ob.expr, &agg_exprs, true);

        // Build post-GROUP BY JoinedRel (one representative row per surviving group) + per-group aggregate maps
        var grouped_rel = JoinedRel.init(self.allocator);
        defer grouped_rel.deinit();
        for (0..rel.col_names.items.len) |i| {
            try grouped_rel.col_tables.append(self.allocator, try self.allocator.dupe(u8, rel.col_tables.items[i]));
            try grouped_rel.col_names.append(self.allocator, try self.allocator.dupe(u8, rel.col_names.items[i]));
            try grouped_rel.col_specs.append(self.allocator, rel.col_specs.items[i]);
            try grouped_rel.col_colls.append(self.allocator, rel.col_colls.items[i]);
        }

        var group_aggs: std.ArrayList(std.AutoHashMap(usize, Value)) = .empty;
        defer {
            for (group_aggs.items) |*m| {
                var vit = m.valueIterator();
                while (vit.next()) |v| v.deinit(self.allocator);
                m.deinit();
            }
            group_aggs.deinit(self.allocator);
        }

        for (groups.items) |grp| {
            var agg_vals = std.AutoHashMap(usize, Value).init(self.allocator);
            errdefer {
                var vit = agg_vals.valueIterator();
                while (vit.next()) |v| v.deinit(self.allocator);
                agg_vals.deinit();
            }
            for (agg_exprs.items) |ae| {
                if (agg_vals.contains(@intFromPtr(ae))) continue;
                const av = try self.computeAggregate(ae, rel, grp.row_indices.items, null);
                try agg_vals.put(@intFromPtr(ae), av);
            }

            if (sel.having) |hv| {
                const rep_binds = if (grp.row_indices.items.len > 0)
                    try rel.makeBindings(self.allocator, rel.rows.items[grp.row_indices.items[0]])
                else
                    try self.allocator.alloc(expr_mod.ColumnBinding, 0);
                defer self.allocator.free(rep_binds);
                const hctx = expr_mod.EvalContext{
                    .allocator = self.allocator,
                    .bindings = rep_binds,
                    .outer_bindings = self.outer_bindings,
                    .params = self.params,
                    .session = self.session,
                    .user_vars = self.user_vars,
                    .subquery_ctx = self,
                    .subquery_fn = subqueryEvalThunk,
                    .agg_values = &agg_vals,
                };
                var hres = try expr_mod.evalExpr(&hctx, hv);
                defer hres.deinit(self.allocator);
                if (!hres.isTruthy()) {
                    var vit = agg_vals.valueIterator();
                    while (vit.next()) |v| v.deinit(self.allocator);
                    agg_vals.deinit();
                    continue;
                }
            }

            const rep_row = if (grp.row_indices.items.len > 0)
                try cloneRow(self.allocator, rel.rows.items[grp.row_indices.items[0]])
            else blk: {
                const nr = try self.allocator.alloc(Value, rel.col_names.items.len);
                @memset(nr, .null_val);
                break :blk nr;
            };
            try grouped_rel.rows.append(self.allocator, rep_row);
            try group_aggs.append(self.allocator, agg_vals);
        }

        return self.execWindowedSelect(res, sel, &grouped_rel, group_aggs.items);
    }

    fn sortRowsByPrecomputedKeys(self: *Executor, rows: *std.ArrayList([]Value), keys: []const []Value, order_by: []const ast.OrderByItem) !void {
        const nrows = rows.items.len;
        if (nrows <= 1) return;
        const idxs = try self.allocator.alloc(usize, nrows);
        defer self.allocator.free(idxs);
        for (idxs, 0..) |*slot, i| slot.* = i;
        std.mem.sort(usize, idxs, KeySortCtx{
            .allocator = self.allocator,
            .keys = keys,
            .order_by = order_by,
            .coll = self.catalog.collation,
        }, KeySortCtx.lessThan);
        const reordered = try self.allocator.alloc([]Value, nrows);
        for (idxs, 0..) |orig, pos| reordered[pos] = rows.items[orig];
        @memcpy(rows.items, reordered);
        self.allocator.free(reordered);
    }

    fn evalExprWithAggs(self: *Executor, e: *const ast.Expr, binds: []const expr_mod.ColumnBinding, aggs: ?*const std.AutoHashMap(usize, Value)) !Value {
        const ctx = expr_mod.EvalContext{
            .allocator = self.allocator,
            .bindings = binds,
            .outer_bindings = self.outer_bindings,
            .params = self.params,
            .session = self.session,
            .user_vars = self.user_vars,
            .subquery_ctx = self,
            .subquery_fn = subqueryEvalThunk,
            .agg_values = aggs,
            .catalog = self.catalog,
        };
        return expr_mod.evalExpr(&ctx, e);
    }

    fn computeAggregate(
        self: *Executor,
        expr: *const ast.Expr,
        rel: *const JoinedRel,
        row_indices: []const usize,
        base_aggs: ?[]const std.AutoHashMap(usize, Value),
    ) !Value {
        const fc = expr.func_call;

        // O(1) COUNT(*) when no FILTER clause
        if (std.ascii.eqlIgnoreCase(fc.name, "COUNT") and fc.star and fc.filter == null) {
            return .{ .integer = @intCast(row_indices.len) };
        }

        // Fast direct-column streaming path (no DISTINCT, no FILTER, no base_aggs, single column_ref arg)
        if (base_aggs == null and !fc.distinct and fc.filter == null and !fc.star and fc.args.len == 1 and fc.args[0].* == .column_ref) {
            if (resolveColInRel(rel, fc.args[0].column_ref)) |cidx| {
                if (std.ascii.eqlIgnoreCase(fc.name, "COUNT")) {
                    var cnt: i64 = 0;
                    for (row_indices) |ri| {
                        if (!rel.rows.items[ri][cidx].isNull()) cnt += 1;
                    }
                    return .{ .integer = cnt };
                }
                if (std.ascii.eqlIgnoreCase(fc.name, "SUM")) {
                    var any = false;
                    var all_int = true;
                    var has_dec = false;
                    var isum: i64 = 0;
                    var fsum: f64 = 0.0;
                    for (row_indices) |ri| {
                        const v = rel.rows.items[ri][cidx];
                        if (v.isNull()) continue;
                        any = true;
                        if (v == .decimal) {
                            has_dec = true;
                            all_int = false;
                        } else if (all_int and (v == .integer or v == .boolean)) {
                            const iv: i64 = if (v == .integer) v.integer else (if (v.boolean) 1 else 0);
                            isum = std.math.add(i64, isum, iv) catch return error.IntegerOverflow;
                        } else {
                            if (all_int) {
                                fsum = @floatFromInt(isum);
                                all_int = false;
                            }
                            if (!has_dec) {
                                fsum += try v.toFloat64();
                                if (!std.math.isFinite(fsum)) return error.FloatOverflow;
                            }
                        }
                    }
                    if (!any) return .null_val;
                    if (all_int) return .{ .integer = isum };
                    if (has_dec) {
                        var acc = try Decimal.zero(self.allocator);
                        defer acc.deinit();
                        for (row_indices) |ri| {
                            const v = rel.rows.items[ri][cidx];
                            if (v.isNull()) continue;
                            var dv = try v.toDecimal(self.allocator);
                            defer dv.deinit();
                            const nxt = try Decimal.add(self.allocator, &acc, &dv);
                            acc.deinit();
                            acc = nxt;
                        }
                        return .{ .decimal = try acc.toString(self.allocator) };
                    }
                    if (!std.math.isFinite(fsum)) return error.FloatOverflow;
                    return .{ .real = fsum };
                }
                if (std.ascii.eqlIgnoreCase(fc.name, "AVG")) {
                    var cnt: usize = 0;
                    var fsum: f64 = 0.0;
                    for (row_indices) |ri| {
                        const v = rel.rows.items[ri][cidx];
                        if (v.isNull()) continue;
                        fsum += try v.toFloat64();
                        if (!std.math.isFinite(fsum)) return error.FloatOverflow;
                        cnt += 1;
                    }
                    if (cnt == 0) return .null_val;
                    return .{ .real = fsum / @as(f64, @floatFromInt(cnt)) };
                }
                if (std.ascii.eqlIgnoreCase(fc.name, "TOTAL")) {
                    var fsum: f64 = 0.0;
                    for (row_indices) |ri| {
                        const v = rel.rows.items[ri][cidx];
                        if (v.isNull()) continue;
                        fsum += try v.toFloat64();
                        if (!std.math.isFinite(fsum)) return error.FloatOverflow;
                    }
                    return .{ .real = fsum };
                }
                if (std.ascii.eqlIgnoreCase(fc.name, "MIN") or std.ascii.eqlIgnoreCase(fc.name, "MAX")) {
                    const want_min = std.ascii.eqlIgnoreCase(fc.name, "MIN");
                    var best: ?Value = null;
                    for (row_indices) |ri| {
                        const v = rel.rows.items[ri][cidx];
                        if (v.isNull()) continue;
                        if (best) |bv| {
                            const ord = try Value.compare(self.allocator, v, bv, self.catalog.collation);
                            if ((want_min and ord == .lt) or (!want_min and ord == .gt)) best = v;
                        } else {
                            best = v;
                        }
                    }
                    return if (best) |bv| try bv.clone(self.allocator) else .null_val;
                }
            }
        }

        var vals: std.ArrayList(Value) = .empty;
        defer {
            for (vals.items) |*v| v.deinit(self.allocator);
            vals.deinit(self.allocator);
        }

        const binds = try rel.initBindingBuf(self.allocator);
        defer self.allocator.free(binds);

        var count_star: i64 = 0;
        for (row_indices) |ri| {
            rel.fillBindings(binds, rel.rows.items[ri]);
            const row_aggs: ?*const std.AutoHashMap(usize, Value) = if (base_aggs) |ba| &ba[ri] else null;

            if (fc.filter) |flt| {
                var fv = try self.evalExprWithAggs(flt, binds, row_aggs);
                defer fv.deinit(self.allocator);
                if (!fv.isTruthy()) continue;
            }
            if (fc.star) {
                count_star += 1;
                continue;
            }
            if (fc.args.len > 0) {
                const av = try self.evalExprWithAggs(fc.args[0], binds, row_aggs);
                if (av.isNull()) continue;
                try vals.append(self.allocator, av);
            }
        }

        if (std.ascii.eqlIgnoreCase(fc.name, "COUNT")) {
            if (fc.star) return .{ .integer = count_star };
            if (fc.distinct) {
                var uniq: usize = 0;
                for (vals.items, 0..) |v, i| {
                    var dup = false;
                    for (vals.items[0..i]) |prev| {
                        if ((try Value.compare(self.allocator, v, prev, self.catalog.collation)) == .eq) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) uniq += 1;
                }
                return .{ .integer = @intCast(uniq) };
            }
            return .{ .integer = @intCast(vals.items.len) };
        }

        // Deduplicate if DISTINCT
        if (fc.distinct and vals.items.len > 1) {
            var dedup: std.ArrayList(Value) = .empty;
            for (vals.items) |v| {
                var dup = false;
                for (dedup.items) |prev| {
                    if ((try Value.compare(self.allocator, v, prev, self.catalog.collation)) == .eq) {
                        dup = true;
                        break;
                    }
                }
                if (!dup) try dedup.append(self.allocator, try v.clone(self.allocator));
            }
            for (vals.items) |*v| v.deinit(self.allocator);
            vals.deinit(self.allocator);
            vals = dedup;
        }

        if (std.ascii.eqlIgnoreCase(fc.name, "TOTAL")) {
            var sum: f64 = 0.0;
            for (vals.items) |v| {
                sum += try v.toFloat64();
                if (!std.math.isFinite(sum)) return error.FloatOverflow;
            }
            return .{ .real = sum };
        }
        if (vals.items.len == 0) return .null_val;

        if (std.ascii.eqlIgnoreCase(fc.name, "SUM")) {
            var all_int = true;
            var has_dec = false;
            for (vals.items) |v| {
                if (v == .decimal) has_dec = true;
                if (v != .integer and v != .boolean) all_int = false;
            }
            if (all_int) {
                var s: i64 = 0;
                for (vals.items) |v| s = std.math.add(i64, s, try v.toInt64()) catch return error.IntegerOverflow;
                return .{ .integer = s };
            }
            if (has_dec) {
                var acc = try Decimal.zero(self.allocator);
                defer acc.deinit();
                for (vals.items) |v| {
                    var dv = try v.toDecimal(self.allocator);
                    defer dv.deinit();
                    const nxt = try Decimal.add(self.allocator, &acc, &dv);
                    acc.deinit();
                    acc = nxt;
                }
                return .{ .decimal = try acc.toString(self.allocator) };
            }
            var sum: f64 = 0.0;
            for (vals.items) |v| {
                sum += try v.toFloat64();
                if (!std.math.isFinite(sum)) return error.FloatOverflow;
            }
            return .{ .real = sum };
        }
        if (std.ascii.eqlIgnoreCase(fc.name, "AVG")) {
            var sum: f64 = 0.0;
            for (vals.items) |v| {
                sum += try v.toFloat64();
                if (!std.math.isFinite(sum)) return error.FloatOverflow;
            }
            return .{ .real = sum / @as(f64, @floatFromInt(vals.items.len)) };
        }
        if (std.ascii.eqlIgnoreCase(fc.name, "MIN")) {
            var best = vals.items[0];
            for (vals.items[1..]) |v| {
                if ((try Value.compare(self.allocator, v, best, self.catalog.collation)) == .lt) best = v;
            }
            return best.clone(self.allocator);
        }
        if (std.ascii.eqlIgnoreCase(fc.name, "MAX")) {
            var best = vals.items[0];
            for (vals.items[1..]) |v| {
                if ((try Value.compare(self.allocator, v, best, self.catalog.collation)) == .gt) best = v;
            }
            return best.clone(self.allocator);
        }
        if (std.ascii.eqlIgnoreCase(fc.name, "JSON_ARRAYAGG") or std.ascii.eqlIgnoreCase(fc.name, "JSON_AGG") or std.ascii.eqlIgnoreCase(fc.name, "JSONB_AGG")) {
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(self.allocator);
            try out.append(self.allocator, '[');
            for (vals.items, 0..) |v, i| {
                if (i > 0) try out.append(self.allocator, ',');
                try appendValueAsJson(&out, self.allocator, v);
            }
            try out.append(self.allocator, ']');
            return .{ .json = try out.toOwnedSlice(self.allocator) };
        }
        if (std.ascii.eqlIgnoreCase(fc.name, "JSON_OBJECTAGG") or std.ascii.eqlIgnoreCase(fc.name, "JSONB_OBJECT_AGG")) {
            if (fc.args.len < 2) return error.InvalidArguments;
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(self.allocator);
            try out.append(self.allocator, '{');
            var first = true;
            for (row_indices) |ri| {
                rel.fillBindings(binds, rel.rows.items[ri]);
                const row_aggs: ?*const std.AutoHashMap(usize, Value) = if (base_aggs) |ba| &ba[ri] else null;
                var kv = try self.evalExprWithAggs(fc.args[0], binds, row_aggs);
                defer kv.deinit(self.allocator);
                if (kv.isNull()) continue;
                var vv = try self.evalExprWithAggs(fc.args[1], binds, row_aggs);
                defer vv.deinit(self.allocator);
                if (!first) try out.append(self.allocator, ',');
                first = false;
                const ks = try kv.toStringAlloc(self.allocator);
                defer self.allocator.free(ks);
                var jks = @import("../util/json.zig").JsonValue{ .string = ks };
                const enc_k = try @import("../util/json.zig").stringify(self.allocator, &jks, false);
                defer self.allocator.free(enc_k);
                try out.appendSlice(self.allocator, enc_k);
                try out.append(self.allocator, ':');
                try appendValueAsJson(&out, self.allocator, vv);
            }
            try out.append(self.allocator, '}');
            return .{ .json = try out.toOwnedSlice(self.allocator) };
        }
        if (std.ascii.eqlIgnoreCase(fc.name, "GROUP_CONCAT") or std.ascii.eqlIgnoreCase(fc.name, "STRING_AGG")) {
            var sep: []const u8 = fc.separator orelse ",";
            var sep_owned: ?[]u8 = null;
            defer if (sep_owned) |so| self.allocator.free(so);
            if (fc.separator == null and fc.args.len >= 2 and row_indices.len > 0) {
                rel.fillBindings(binds, rel.rows.items[row_indices[0]]);
                const row_aggs: ?*const std.AutoHashMap(usize, Value) = if (base_aggs) |ba| &ba[row_indices[0]] else null;
                var sv = try self.evalExprWithAggs(fc.args[1], binds, row_aggs);
                defer sv.deinit(self.allocator);
                if (!sv.isNull()) {
                    sep_owned = try sv.toStringAlloc(self.allocator);
                    sep = sep_owned.?;
                }
            }
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(self.allocator);
            for (vals.items, 0..) |v, i| {
                if (i > 0) try out.appendSlice(self.allocator, sep);
                const s = try v.toStringAlloc(self.allocator);
                defer self.allocator.free(s);
                try out.appendSlice(self.allocator, s);
            }
            return .{ .text = try out.toOwnedSlice(self.allocator) };
        }
        return .null_val;
    }

    // ========================================================================
    // Window Functions (OVER (PARTITION BY ... ORDER BY ... ROWS/RANGE/GROUPS ...))
    // ========================================================================

    fn resolveAndValidateWindowSpec(self: *Executor, fc: @FieldType(ast.Expr, "func_call"), windows: []const ast.NamedWindow) !ast.WindowSpec {
        if (fc.distinct) return error.UnsupportedWindowDistinct;
        var spec = fc.over.?;
        if (spec.ref_name) |rn| {
            var found = false;
            for (windows) |nw| {
                if (std.ascii.eqlIgnoreCase(nw.name, rn)) {
                    if (spec.partition_by.len == 0) spec.partition_by = nw.spec.partition_by;
                    if (spec.order_by.len == 0) spec.order_by = nw.spec.order_by;
                    if (spec.frame == null) spec.frame = nw.spec.frame;
                    found = true;
                    break;
                }
            }
            if (!found) return error.UnknownWindow;
        }
        if (spec.frame) |frame| {
            const has_offset = (frame.start == .preceding or frame.start == .following or frame.end == .preceding or frame.end == .following);
            if (frame.unit == .range and has_offset and spec.order_by.len != 1) {
                return error.InvalidWindowFrame;
            }
            if (frame.unit == .groups and spec.order_by.len == 0) {
                return error.InvalidWindowFrame;
            }
            try self.validateFrameBound(frame.start);
            try self.validateFrameBound(frame.end);
        }
        return spec;
    }

    fn validateFrameBound(self: *Executor, b: ast.FrameBound) !void {
        const expr_opt: ?*const ast.Expr = switch (b) {
            .preceding => |e| e,
            .following => |e| e,
            else => null,
        };
        if (expr_opt) |e| {
            if (exprHasColumnRef(e) or exprHasSubquery(e)) return error.InvalidWindowFrame;
            var v = try self.evalExprSimple(e, &.{});
            defer v.deinit(self.allocator);
            if (v.isNull()) return error.InvalidWindowFrame;
            const f = v.toFloat64() catch return error.InvalidWindowFrame;
            if (std.math.isNan(f) or f < 0) return error.InvalidWindowFrame;
        }
    }

    fn execWindowedSelect(
        self: *Executor,
        res: *ExecResult,
        sel: *const ast.SelectStmt,
        rel: *const JoinedRel,
        base_aggs: ?[]const std.AutoHashMap(usize, Value),
    ) !bool {
        for (sel.columns) |item| {
            switch (item) {
                .star => for (rel.col_names.items, 0..) |cn, i| try res.addColumn(cn, rel.col_specs.items[i]),
                .qualified_star => |qs| for (rel.col_names.items, 0..) |cn, i| {
                    if (std.ascii.eqlIgnoreCase(rel.col_tables.items[i], qs.table)) try res.addColumn(cn, rel.col_specs.items[i]);
                },
                .expr => |ex| {
                    const cname = ex.alias orelse if (ex.expr.* == .column_ref) ex.expr.column_ref.column else ex.raw_text;
                    var ts = value_mod.TypeSpec{};
                    var tname: []const u8 = "";
                    if (ex.expr.* == .column_ref) {
                        const cr = ex.expr.column_ref;
                        for (rel.col_names.items, 0..) |cn, ci| {
                            if (std.ascii.eqlIgnoreCase(cn, cr.column)) {
                                if (cr.table == null or std.ascii.eqlIgnoreCase(rel.col_tables.items[ci], cr.table.?)) {
                                    ts = rel.col_specs.items[ci];
                                    tname = rel.col_tables.items[ci];
                                    break;
                                }
                            }
                        }
                    } else if (ex.expr.* == .cast) {
                        ts = ex.expr.cast.target;
                    }
                    try res.columns.append(self.allocator, .{
                        .name = try self.allocator.dupe(u8, cname),
                        .table_name = if (tname.len > 0) try self.allocator.dupe(u8, tname) else &.{},
                        .type_spec = ts,
                    });
                },
            }
        }

        // Collect all window function expressions from SELECT & ORDER BY
        var win_exprs: std.ArrayList(*const ast.Expr) = .empty;
        defer win_exprs.deinit(self.allocator);
        for (sel.columns) |item| {
            if (item == .expr) try collectWindowExprs(self.allocator, item.expr.expr, &win_exprs);
        }
        for (sel.order_by) |ob| try collectWindowExprs(self.allocator, ob.expr, &win_exprs);

        // Validate every window spec even when n == 0!
        for (win_exprs.items) |we| {
            _ = try self.resolveAndValidateWindowSpec(we.func_call, sel.windows);
        }

        const n = rel.rows.items.len;
        if (n == 0) return false;

        // Per-row computed map: row_idx -> AutoHashMap(expr_ptr, Value)
        const per_row = try self.allocator.alloc(std.AutoHashMap(usize, Value), n);
        for (per_row) |*m| m.* = std.AutoHashMap(usize, Value).init(self.allocator);
        defer {
            for (per_row) |*m| {
                var vit = m.valueIterator();
                while (vit.next()) |v| v.deinit(self.allocator);
                m.deinit();
            }
            self.allocator.free(per_row);
        }

        // Seed per_row with any inner group aggregates
        if (base_aggs) |ba| {
            for (0..n) |ri| {
                var it = ba[ri].iterator();
                while (it.next()) |kv| {
                    try per_row[ri].put(kv.key_ptr.*, try kv.value_ptr.clone(self.allocator));
                }
            }
        }

        for (win_exprs.items) |we| {
            const fc = we.func_call;
            const spec = try self.resolveAndValidateWindowSpec(fc, sel.windows);

            // Partition rows using canonical keys
            var part_map = std.StringHashMap(std.ArrayList(usize)).init(self.allocator);
            defer {
                var pit = part_map.iterator();
                while (pit.next()) |kv| {
                    self.allocator.free(kv.key_ptr.*);
                    kv.value_ptr.deinit(self.allocator);
                }
                part_map.deinit();
            }
            for (0..n) |ri| {
                var pkey: std.ArrayList(u8) = .empty;
                defer pkey.deinit(self.allocator);
                if (spec.partition_by.len > 0) {
                    const binds = try rel.makeBindings(self.allocator, rel.rows.items[ri]);
                    defer self.allocator.free(binds);
                    const row_aggs: ?*const std.AutoHashMap(usize, Value) = if (base_aggs) |ba| &ba[ri] else null;
                    for (spec.partition_by) |pe| {
                        var pv = try self.evalExprWithAggs(pe, binds, row_aggs);
                        defer pv.deinit(self.allocator);
                        try value_mod.appendCanonicalKey(&pkey, self.allocator, pv, self.catalog.collation);
                    }
                }
                const gop = try part_map.getOrPut(pkey.items);
                if (!gop.found_existing) {
                    gop.key_ptr.* = try self.allocator.dupe(u8, pkey.items);
                    gop.value_ptr.* = .empty;
                }
                try gop.value_ptr.append(self.allocator, ri);
            }

            // Evaluate window function within each partition
            const win_binds = try rel.initBindingBuf(self.allocator);
            defer self.allocator.free(win_binds);
            var pit = part_map.valueIterator();
            while (pit.next()) |part| {
                const plen = part.items.len;
                if (plen == 0) continue;

                var pkeys: [][]Value = &.{};
                defer if (pkeys.len > 0) {
                    for (pkeys) |k| if (k.len > 0) value_mod.freeRow(self.allocator, k);
                    self.allocator.free(pkeys);
                };
                if (spec.order_by.len > 0) {
                    pkeys = try self.sortIndicesAndReturnKeys(part.items, rel, spec.order_by, win_binds, base_aggs);
                }

                // O(P) fast path for default running SUM / COUNT / AVG with ORDER BY
                const is_default_running = (base_aggs == null and spec.frame == null and spec.order_by.len > 0 and fc.filter == null and !fc.distinct);
                if (is_default_running and (std.ascii.eqlIgnoreCase(fc.name, "SUM") or std.ascii.eqlIgnoreCase(fc.name, "COUNT") or std.ascii.eqlIgnoreCase(fc.name, "AVG"))) {
                    const is_sum = std.ascii.eqlIgnoreCase(fc.name, "SUM");
                    const is_count = std.ascii.eqlIgnoreCase(fc.name, "COUNT");
                    var run_int: i64 = 0;
                    var run_flt: f64 = 0.0;
                    var run_cnt: usize = 0;
                    var all_int = true;
                    var has_dec = false;

                    var pos: usize = 0;
                    while (pos < plen) {
                        var peer_end = pos + 1;
                        while (peer_end < plen and orderKeySlicesEqual(self.allocator, pkeys[pos], pkeys[peer_end], spec.order_by, self.catalog.collation)) : (peer_end += 1) {}

                        if (!has_dec) {
                            for (pos..peer_end) |k| {
                                const ri = part.items[k];
                                if (is_count and fc.star) {
                                    run_cnt += 1;
                                } else if (fc.args.len > 0) {
                                    rel.fillBindings(win_binds, rel.rows.items[ri]);
                                    var v = try self.evalExprSimple(fc.args[0], win_binds);
                                    defer v.deinit(self.allocator);
                                    if (v.isNull()) continue;
                                    run_cnt += 1;
                                    if (!is_count) {
                                        if (v == .decimal) {
                                            has_dec = true;
                                            break;
                                        } else if (all_int and (v == .integer or v == .boolean)) {
                                            const iv: i64 = if (v == .integer) v.integer else (if (v.boolean) 1 else 0);
                                            run_int = std.math.add(i64, run_int, iv) catch return error.IntegerOverflow;
                                        } else {
                                            if (all_int) {
                                                run_flt = @floatFromInt(run_int);
                                                all_int = false;
                                            }
                                            run_flt += try v.toFloat64();
                                            if (!std.math.isFinite(run_flt)) return error.FloatOverflow;
                                        }
                                    }
                                }
                            }
                        }

                        for (pos..peer_end) |k| {
                            const ri = part.items[k];
                            const val: Value = if (has_dec)
                                try self.computeAggregate(we, rel, part.items[0..peer_end], base_aggs)
                            else if (is_count)
                                .{ .integer = @intCast(run_cnt) }
                            else if (run_cnt == 0)
                                .null_val
                            else if (is_sum)
                                (if (all_int) .{ .integer = run_int } else .{ .real = run_flt })
                            else
                                .{ .real = (if (all_int) @as(f64, @floatFromInt(run_int)) else run_flt) / @as(f64, @floatFromInt(run_cnt)) };
                            try per_row[ri].put(@intFromPtr(we), val);
                        }
                        pos = peer_end;
                    }
                    continue;
                }

                var cur_rank: i64 = 1;
                var cur_dense: i64 = 1;
                for (part.items, 0..) |ri, pos| {
                    if (pos > 0 and spec.order_by.len > 0) {
                        const same = orderKeySlicesEqual(self.allocator, pkeys[pos - 1], pkeys[pos], spec.order_by, self.catalog.collation);
                        if (!same) {
                            cur_rank = @intCast(pos + 1);
                            cur_dense += 1;
                        }
                    }

                    const row_aggs: ?*const std.AutoHashMap(usize, Value) = if (base_aggs) |ba| &ba[ri] else null;
                    const val: Value = if (std.ascii.eqlIgnoreCase(fc.name, "ROW_NUMBER"))
                        .{ .integer = @intCast(pos + 1) }
                    else if (std.ascii.eqlIgnoreCase(fc.name, "RANK"))
                        .{ .integer = cur_rank }
                    else if (std.ascii.eqlIgnoreCase(fc.name, "DENSE_RANK"))
                        .{ .integer = cur_dense }
                    else if (std.ascii.eqlIgnoreCase(fc.name, "NTILE")) blk: {
                        if (fc.args.len != 1) return error.InvalidArguments;
                        rel.fillBindings(win_binds, rel.rows.items[ri]);
                        var bv = try self.evalExprWithAggs(fc.args[0], win_binds, row_aggs);
                        defer bv.deinit(self.allocator);
                        const nb = try bv.toInt64();
                        if (nb <= 0) return error.InvalidArguments;
                        const b: usize = @intCast(nb);
                        const base_sz = plen / b;
                        const rem = plen % b;
                        const big_total = rem * (base_sz + 1);
                        const bucket: usize = if (pos < big_total) (pos / (base_sz + 1)) + 1 else rem + ((pos - big_total) / @max(1, base_sz)) + 1;
                        break :blk .{ .integer = @intCast(bucket) };
                    } else if (std.ascii.eqlIgnoreCase(fc.name, "PERCENT_RANK")) blk: {
                        if (plen <= 1) break :blk .{ .real = 0.0 };
                        break :blk .{ .real = @as(f64, @floatFromInt(cur_rank - 1)) / @as(f64, @floatFromInt(plen - 1)) };
                    } else if (std.ascii.eqlIgnoreCase(fc.name, "CUME_DIST")) blk: {
                        var pe = pos + 1;
                        if (spec.order_by.len > 0) {
                            while (pe < plen and orderKeySlicesEqual(self.allocator, pkeys[pos], pkeys[pe], spec.order_by, self.catalog.collation)) : (pe += 1) {}
                        } else {
                            pe = plen;
                        }
                        break :blk .{ .real = @as(f64, @floatFromInt(pe)) / @as(f64, @floatFromInt(plen)) };
                    } else if (std.ascii.eqlIgnoreCase(fc.name, "LAG") or std.ascii.eqlIgnoreCase(fc.name, "LEAD")) blk: {
                        const is_lag = std.ascii.eqlIgnoreCase(fc.name, "LAG");
                        var offset: i64 = 1;
                        if (fc.args.len >= 2) {
                            rel.fillBindings(win_binds, rel.rows.items[ri]);
                            var ov = try self.evalExprWithAggs(fc.args[1], win_binds, row_aggs);
                            defer ov.deinit(self.allocator);
                            if (ov.isNull()) break :blk .null_val;
                            offset = try ov.toInt64();
                            if (offset < 0) return error.InvalidArguments;
                        }
                        const target_i: i64 = if (is_lag) @as(i64, @intCast(pos)) - offset else @as(i64, @intCast(pos)) + offset;
                        if (target_i >= 0 and target_i < @as(i64, @intCast(plen))) {
                            const tri = part.items[@intCast(target_i)];
                            const taggs: ?*const std.AutoHashMap(usize, Value) = if (base_aggs) |ba| &ba[tri] else null;
                            rel.fillBindings(win_binds, rel.rows.items[tri]);
                            break :blk try self.evalExprWithAggs(fc.args[0], win_binds, taggs);
                        } else if (fc.args.len >= 3) {
                            rel.fillBindings(win_binds, rel.rows.items[ri]);
                            break :blk try self.evalExprWithAggs(fc.args[2], win_binds, row_aggs);
                        } else {
                            break :blk .null_val;
                        }
                    } else blk: {
                        const bounds = try self.resolveFrameBounds(part.items, pos, spec, pkeys);
                        if (bounds.lo > bounds.hi or bounds.lo >= plen) {
                            if (std.ascii.eqlIgnoreCase(fc.name, "COUNT")) break :blk .{ .integer = 0 };
                            if (std.ascii.eqlIgnoreCase(fc.name, "TOTAL")) break :blk .{ .real = 0.0 };
                            break :blk .null_val;
                        }
                        const slice = part.items[bounds.lo .. bounds.hi + 1];

                        if (std.ascii.eqlIgnoreCase(fc.name, "FIRST_VALUE")) {
                            const tri = slice[0];
                            const taggs: ?*const std.AutoHashMap(usize, Value) = if (base_aggs) |ba| &ba[tri] else null;
                            rel.fillBindings(win_binds, rel.rows.items[tri]);
                            break :blk try self.evalExprWithAggs(fc.args[0], win_binds, taggs);
                        } else if (std.ascii.eqlIgnoreCase(fc.name, "LAST_VALUE")) {
                            const tri = slice[slice.len - 1];
                            const taggs: ?*const std.AutoHashMap(usize, Value) = if (base_aggs) |ba| &ba[tri] else null;
                            rel.fillBindings(win_binds, rel.rows.items[tri]);
                            break :blk try self.evalExprWithAggs(fc.args[0], win_binds, taggs);
                        } else if (std.ascii.eqlIgnoreCase(fc.name, "NTH_VALUE")) {
                            if (fc.args.len != 2) return error.InvalidArguments;
                            rel.fillBindings(win_binds, rel.rows.items[ri]);
                            var nv = try self.evalExprWithAggs(fc.args[1], win_binds, row_aggs);
                            defer nv.deinit(self.allocator);
                            if (nv.isNull()) break :blk .null_val;
                            const nth = try nv.toInt64();
                            if (nth <= 0) return error.InvalidArguments;
                            if (@as(usize, @intCast(nth)) <= slice.len) {
                                const tri = slice[@intCast(nth - 1)];
                                const taggs: ?*const std.AutoHashMap(usize, Value) = if (base_aggs) |ba| &ba[tri] else null;
                                rel.fillBindings(win_binds, rel.rows.items[tri]);
                                break :blk try self.evalExprWithAggs(fc.args[0], win_binds, taggs);
                            }
                            break :blk .null_val;
                        } else {
                            break :blk try self.computeAggregate(we, rel, slice, base_aggs);
                        }
                    };

                    try per_row[ri].put(@intFromPtr(we), val);
                }
            }
        }

        // Emit projected rows & compute ORDER BY keys with window values available!
        var order_keys: std.ArrayList([]Value) = .empty;
        defer {
            for (order_keys.items) |k| value_mod.freeRow(self.allocator, k);
            order_keys.deinit(self.allocator);
        }

        for (0..n) |ri| {
            const binds = try rel.makeBindings(self.allocator, rel.rows.items[ri]);
            defer self.allocator.free(binds);
            const ctx = expr_mod.EvalContext{
                .allocator = self.allocator,
                .bindings = binds,
                .outer_bindings = self.outer_bindings,
                .params = self.params,
                .session = self.session,
                .user_vars = self.user_vars,
                .subquery_ctx = self,
                .subquery_fn = subqueryEvalThunk,
                .agg_values = &per_row[ri],
            };
            var out: std.ArrayList(Value) = .empty;
            errdefer {
                for (out.items) |*v| v.deinit(self.allocator);
                out.deinit(self.allocator);
            }
            for (sel.columns) |item| {
                switch (item) {
                    .star => for (rel.rows.items[ri]) |v| try out.append(self.allocator, try v.clone(self.allocator)),
                    .qualified_star => |qs| for (rel.rows.items[ri], 0..) |v, i| {
                        if (std.ascii.eqlIgnoreCase(rel.col_tables.items[i], qs.table)) try out.append(self.allocator, try v.clone(self.allocator));
                    },
                    .expr => |ex| try out.append(self.allocator, try expr_mod.evalExpr(&ctx, ex.expr)),
                }
            }

            if (sel.order_by.len > 0) {
                var ext_binds: std.ArrayList(expr_mod.ColumnBinding) = .empty;
                defer ext_binds.deinit(self.allocator);
                for (res.columns.items, 0..) |rc, ci| {
                    if (ci < out.items.len) {
                        try ext_binds.append(self.allocator, .{ .table = "", .column = rc.name, .value = out.items[ci] });
                    }
                }
                try ext_binds.appendSlice(self.allocator, binds);
                var ext_ctx = ctx;
                ext_ctx.bindings = ext_binds.items;

                const krow = try self.allocator.alloc(Value, sel.order_by.len);
                @memset(krow, .null_val);
                errdefer value_mod.freeRow(self.allocator, krow);
                for (sel.order_by, 0..) |ob, oi| {
                    if (ob.expr.* == .int_lit and ob.expr.int_lit >= 1 and @as(usize, @intCast(ob.expr.int_lit)) <= out.items.len) {
                        krow[oi] = try out.items[@intCast(ob.expr.int_lit - 1)].clone(self.allocator);
                    } else if (ob.expr.* == .int_lit) {
                        return error.InvalidOrderByOrdinal;
                    } else {
                        krow[oi] = try expr_mod.evalExpr(&ext_ctx, ob.expr);
                    }
                }
                try order_keys.append(self.allocator, krow);
            }

            try res.addRow(try out.toOwnedSlice(self.allocator));
        }

        if (sel.order_by.len > 0) {
            try self.sortRowsByPrecomputedKeys(&res.rows, order_keys.items, sel.order_by);
            return true;
        }
        return false;
    }

    fn resolveFrameBounds(self: *Executor, part: []const usize, pos: usize, spec: ast.WindowSpec, pkeys: []const []Value) !struct { lo: usize, hi: usize } {
        const plen = part.len;
        const frame = spec.frame orelse {
            if (spec.order_by.len == 0) return .{ .lo = 0, .hi = plen - 1 };
            // Default with ORDER BY: RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW (includes peers)
            var hi = pos;
            while (hi + 1 < plen and orderKeySlicesEqual(self.allocator, pkeys[pos], pkeys[hi + 1], spec.order_by, self.catalog.collation)) : (hi += 1) {}
            return .{ .lo = 0, .hi = hi };
        };

        if (frame.unit == .groups) {
            // Peer-group based frame bounds!
            var group_starts: std.ArrayList(usize) = .empty;
            defer group_starts.deinit(self.allocator);
            var group_ends: std.ArrayList(usize) = .empty;
            defer group_ends.deinit(self.allocator);
            var cur_pg: usize = 0;
            var p: usize = 0;
            while (p < plen) {
                var pe = p + 1;
                while (pe < plen and orderKeySlicesEqual(self.allocator, pkeys[p], pkeys[pe], spec.order_by, self.catalog.collation)) : (pe += 1) {}
                if (pos >= p and pos < pe) cur_pg = group_starts.items.len;
                try group_starts.append(self.allocator, p);
                try group_ends.append(self.allocator, pe - 1);
                p = pe;
            }
            const ng: i64 = @intCast(group_starts.items.len);
            var lo_g: i64 = switch (frame.start) {
                .unbounded_preceding => 0,
                .unbounded_following => ng - 1,
                .current_row => @intCast(cur_pg),
                .preceding => |pe_e| blk: {
                    var pv = try self.evalExprSimple(pe_e, &.{});
                    defer pv.deinit(self.allocator);
                    break :blk @as(i64, @intCast(cur_pg)) - try pv.toInt64();
                },
                .following => |fe_e| blk: {
                    var fv = try self.evalExprSimple(fe_e, &.{});
                    defer fv.deinit(self.allocator);
                    break :blk @as(i64, @intCast(cur_pg)) + try fv.toInt64();
                },
            };
            var hi_g: i64 = switch (frame.end) {
                .unbounded_preceding => 0,
                .unbounded_following => ng - 1,
                .current_row => @intCast(cur_pg),
                .preceding => |pe_e| blk: {
                    var pv = try self.evalExprSimple(pe_e, &.{});
                    defer pv.deinit(self.allocator);
                    break :blk @as(i64, @intCast(cur_pg)) - try pv.toInt64();
                },
                .following => |fe_e| blk: {
                    var fv = try self.evalExprSimple(fe_e, &.{});
                    defer fv.deinit(self.allocator);
                    break :blk @as(i64, @intCast(cur_pg)) + try fv.toInt64();
                },
            };
            if (lo_g < 0) lo_g = 0;
            if (hi_g >= ng) hi_g = ng - 1;
            if (hi_g < lo_g or lo_g >= ng) return .{ .lo = plen, .hi = 0 };
            return .{ .lo = group_starts.items[@intCast(lo_g)], .hi = group_ends.items[@intCast(hi_g)] };
        }

        if (frame.unit == .range) {
            const has_offset = (frame.start == .preceding or frame.start == .following or frame.end == .preceding or frame.end == .following);
            if (!has_offset) {
                // Pure peer-based RANGE (UNBOUNDED / CURRENT ROW)
                var peer_lo: usize = 0;
                var peer_hi: usize = plen - 1;
                if (spec.order_by.len > 0) {
                    peer_lo = pos;
                    while (peer_lo > 0 and orderKeySlicesEqual(self.allocator, pkeys[pos], pkeys[peer_lo - 1], spec.order_by, self.catalog.collation)) : (peer_lo -= 1) {}
                    peer_hi = pos;
                    while (peer_hi + 1 < plen and orderKeySlicesEqual(self.allocator, pkeys[pos], pkeys[peer_hi + 1], spec.order_by, self.catalog.collation)) : (peer_hi += 1) {}
                }
                const lo: usize = switch (frame.start) {
                    .unbounded_preceding => 0,
                    .current_row => peer_lo,
                    .unbounded_following => plen - 1,
                    else => unreachable,
                };
                const hi: usize = switch (frame.end) {
                    .unbounded_preceding => 0,
                    .current_row => peer_hi,
                    .unbounded_following => plen - 1,
                    else => unreachable,
                };
                if (hi < lo) return .{ .lo = plen, .hi = 0 };
                return .{ .lo = lo, .hi = hi };
            }

            // Numeric offset RANGE with single ORDER BY expression
            const ob = spec.order_by[0];
            const cur_v = pkeys[pos][0];
            if (cur_v.isNull()) {
                // NULL peers match only NULLs
                var lo_n = pos;
                while (lo_n > 0 and pkeys[lo_n - 1][0].isNull()) : (lo_n -= 1) {}
                var hi_n = pos;
                while (hi_n + 1 < plen and pkeys[hi_n + 1][0].isNull()) : (hi_n += 1) {}
                const lo: usize = if (frame.start == .unbounded_preceding) 0 else lo_n;
                const hi: usize = if (frame.end == .unbounded_following) plen - 1 else hi_n;
                if (hi < lo) return .{ .lo = plen, .hi = 0 };
                return .{ .lo = lo, .hi = hi };
            }
            const cur_f = cur_v.toFloat64() catch return error.InvalidWindowFrame;

            var start_lim: ?f64 = null;
            switch (frame.start) {
                .unbounded_preceding => {},
                .current_row => start_lim = cur_f,
                .preceding => |pe_e| {
                    var pv = try self.evalExprSimple(pe_e, &.{});
                    defer pv.deinit(self.allocator);
                    const off = try pv.toFloat64();
                    start_lim = if (ob.desc) cur_f + off else cur_f - off;
                },
                .following => |fe_e| {
                    var fv = try self.evalExprSimple(fe_e, &.{});
                    defer fv.deinit(self.allocator);
                    const off = try fv.toFloat64();
                    start_lim = if (ob.desc) cur_f - off else cur_f + off;
                },
                .unbounded_following => return .{ .lo = plen, .hi = 0 },
            }
            var end_lim: ?f64 = null;
            switch (frame.end) {
                .unbounded_following => {},
                .current_row => end_lim = cur_f,
                .preceding => |pe_e| {
                    var pv = try self.evalExprSimple(pe_e, &.{});
                    defer pv.deinit(self.allocator);
                    const off = try pv.toFloat64();
                    end_lim = if (ob.desc) cur_f + off else cur_f - off;
                },
                .following => |fe_e| {
                    var fv = try self.evalExprSimple(fe_e, &.{});
                    defer fv.deinit(self.allocator);
                    const off = try fv.toFloat64();
                    end_lim = if (ob.desc) cur_f - off else cur_f + off;
                },
                .unbounded_preceding => return .{ .lo = plen, .hi = 0 },
            }

            var lo_i: ?usize = null;
            var hi_i: ?usize = null;
            for (0..plen) |i| {
                const kv = pkeys[i][0];
                if (kv.isNull()) {
                    if (frame.start == .unbounded_preceding and i < pos) {
                        if (lo_i == null) lo_i = i;
                        hi_i = i;
                    } else if (frame.end == .unbounded_following and i > pos) {
                        if (lo_i == null) lo_i = i;
                        hi_i = i;
                    }
                    continue;
                }
                const kf = kv.toFloat64() catch continue;
                var in_start = true;
                if (start_lim) |sl| {
                    in_start = if (ob.desc) (kf <= sl) else (kf >= sl);
                }
                var in_end = true;
                if (end_lim) |el| {
                    in_end = if (ob.desc) (kf >= el) else (kf <= el);
                }
                if (in_start and in_end) {
                    if (lo_i == null) lo_i = i;
                    hi_i = i;
                }
            }
            if (lo_i == null or hi_i == null) return .{ .lo = plen, .hi = 0 };
            return .{ .lo = lo_i.?, .hi = hi_i.? };
        }

        // ROWS frame bounds
        var lo: i64 = switch (frame.start) {
            .unbounded_preceding => 0,
            .unbounded_following => @intCast(plen - 1),
            .current_row => @intCast(pos),
            .preceding => |pe| blk: {
                var pv = try self.evalExprSimple(pe, &.{});
                defer pv.deinit(self.allocator);
                break :blk @as(i64, @intCast(pos)) - try pv.toInt64();
            },
            .following => |fe| blk: {
                var fv = try self.evalExprSimple(fe, &.{});
                defer fv.deinit(self.allocator);
                break :blk @as(i64, @intCast(pos)) + try fv.toInt64();
            },
        };
        var hi: i64 = switch (frame.end) {
            .unbounded_preceding => 0,
            .unbounded_following => @intCast(plen - 1),
            .current_row => @intCast(pos),
            .preceding => |pe| blk: {
                var pv = try self.evalExprSimple(pe, &.{});
                defer pv.deinit(self.allocator);
                break :blk @as(i64, @intCast(pos)) - try pv.toInt64();
            },
            .following => |fe| blk: {
                var fv = try self.evalExprSimple(fe, &.{});
                defer fv.deinit(self.allocator);
                break :blk @as(i64, @intCast(pos)) + try fv.toInt64();
            },
        };
        if (lo < 0) lo = 0;
        if (hi >= @as(i64, @intCast(plen))) hi = @intCast(plen - 1);
        if (hi < lo) return .{ .lo = plen, .hi = 0 };
        return .{ .lo = @intCast(lo), .hi = @intCast(hi) };
    }

    const KeySortCtx = struct {
        allocator: std.mem.Allocator,
        keys: []const []Value,
        order_by: []const ast.OrderByItem,
        coll: Collation,

        fn compareIdx(self: @This(), a: usize, b: usize) std.math.Order {
            for (self.order_by, 0..) |ob, oi| {
                const ord = compareOrderValues(self.allocator, self.keys[a][oi], self.keys[b][oi], ob, self.coll) catch .eq;
                if (ord != .eq) return ord;
            }
            return std.math.order(a, b); // tie-break for stability
        }

        fn lessThan(self: @This(), a: usize, b: usize) bool {
            return self.compareIdx(a, b) == .lt;
        }
    };

    fn orderKeySlicesEqual(allocator: std.mem.Allocator, k1: []const Value, k2: []const Value, order_by: []const ast.OrderByItem, coll: Collation) bool {
        for (order_by, 0..) |ob, oi| {
            const ord = compareOrderValues(allocator, k1[oi], k2[oi], ob, coll) catch .eq;
            if (ord != .eq) return false;
        }
        return true;
    }

    fn sortIndicesAndReturnKeys(
        self: *Executor,
        indices: []usize,
        rel: *const JoinedRel,
        order_by: []const ast.OrderByItem,
        binds: []expr_mod.ColumnBinding,
        base_aggs: ?[]const std.AutoHashMap(usize, Value),
    ) ![][]Value {
        const plen = indices.len;
        const keys = try self.allocator.alloc([]Value, plen);
        @memset(keys, &.{});
        errdefer {
            for (keys) |k| if (k.len > 0) value_mod.freeRow(self.allocator, k);
            self.allocator.free(keys);
        }

        for (indices, 0..) |ri, pi| {
            rel.fillBindings(binds, rel.rows.items[ri]);
            const row_aggs: ?*const std.AutoHashMap(usize, Value) = if (base_aggs) |ba| &ba[ri] else null;
            const krow = try self.allocator.alloc(Value, order_by.len);
            @memset(krow, .null_val);
            for (order_by, 0..) |ob, oi| {
                krow[oi] = try self.evalExprWithAggs(ob.expr, binds, row_aggs);
            }
            keys[pi] = krow;
        }

        const order = try self.allocator.alloc(usize, plen);
        defer self.allocator.free(order);
        for (order, 0..) |*slot, i| slot.* = i;

        std.mem.sort(usize, order, KeySortCtx{
            .allocator = self.allocator,
            .keys = keys,
            .order_by = order_by,
            .coll = self.catalog.collation,
        }, KeySortCtx.lessThan);

        const new_indices = try self.allocator.alloc(usize, plen);
        defer self.allocator.free(new_indices);
        const new_keys = try self.allocator.alloc([]Value, plen);
        for (order, 0..) |orig, pos| {
            new_indices[pos] = indices[orig];
            new_keys[pos] = keys[orig];
        }
        @memcpy(indices, new_indices);
        self.allocator.free(keys);
        return new_keys;
    }

    fn sortResultRows(self: *Executor, res: *ExecResult, order_by: []const ast.OrderByItem) !void {
        return self.sortResultRowsTopK(res, order_by, null);
    }

    /// O(N log N) pdqsort OR O(N log K) bounded max-heap Top-K sort when LIMIT is small!
    fn sortResultRowsTopK(self: *Executor, res: *ExecResult, order_by: []const ast.OrderByItem, top_k_opt: ?usize) !void {
        const nrows = res.rows.items.len;
        if (nrows <= 1) return;

        // Precompute sort keys for each row reusing a single bindings buffer
        const keys = try self.allocator.alloc([]Value, nrows);
        @memset(keys, &.{});
        defer {
            for (keys) |k| if (k.len > 0) value_mod.freeRow(self.allocator, k);
            self.allocator.free(keys);
        }

        const binds = try self.allocator.alloc(expr_mod.ColumnBinding, res.columns.items.len);
        defer self.allocator.free(binds);
        for (res.columns.items, 0..) |c, ci| {
            binds[ci] = .{ .table = c.table_name, .column = c.name, .value = .null_val };
        }

        for (res.rows.items, 0..) |row, ri| {
            for (binds, 0..) |*b, ci| b.value = row[ci];
            const krow = try self.allocator.alloc(Value, order_by.len);
            @memset(krow, .null_val);
            for (order_by, 0..) |ob, oi| {
                if (ob.expr.* == .int_lit and ob.expr.int_lit >= 1 and @as(usize, @intCast(ob.expr.int_lit)) <= row.len) {
                    krow[oi] = try row[@intCast(ob.expr.int_lit - 1)].clone(self.allocator);
                } else {
                    krow[oi] = self.evalExprSimple(ob.expr, binds) catch .null_val;
                }
            }
            keys[ri] = krow;
        }

        const ctx = KeySortCtx{
            .allocator = self.allocator,
            .keys = keys,
            .order_by = order_by,
            .coll = self.catalog.collation,
        };

        // Top-K bounded max-heap fast path when K is much smaller than N
        if (top_k_opt) |k| {
            if (k == 0) {
                for (res.rows.items) |r| value_mod.freeRow(self.allocator, r);
                res.rows.clearRetainingCapacity();
                return;
            }
            if (k * 4 < nrows) {
                const heap = try self.allocator.alloc(usize, k);
                defer self.allocator.free(heap);
                for (0..k) |i| heap[i] = i;
                // Build max-heap (largest element at heap[0])
                var s: usize = k / 2;
                while (s > 0) {
                    s -= 1;
                    siftDownMax(heap, s, ctx);
                }
                for (k..nrows) |ri| {
                    if (ctx.lessThan(ri, heap[0])) {
                        heap[0] = ri;
                        siftDownMax(heap, 0, ctx);
                    }
                }
                std.mem.sort(usize, heap, ctx, KeySortCtx.lessThan);

                // Keep only the top-K rows in sorted order and free the rest!
                const kept_flags = try self.allocator.alloc(bool, nrows);
                defer self.allocator.free(kept_flags);
                @memset(kept_flags, false);
                const top_rows = try self.allocator.alloc([]Value, k);
                for (heap, 0..) |orig, pos| {
                    kept_flags[orig] = true;
                    top_rows[pos] = res.rows.items[orig];
                }
                for (res.rows.items, 0..) |r, ri| {
                    if (!kept_flags[ri]) value_mod.freeRow(self.allocator, r);
                }
                @memcpy(res.rows.items[0..k], top_rows);
                res.rows.items.len = k;
                self.allocator.free(top_rows);
                return;
            }
        }

        // External merge-sort spill to disk when row footprint exceeds `query_memory_bytes`
        if (self.query_memory_bytes > 0 and self.session.io != null) {
            var approx_bytes: usize = 0;
            for (res.rows.items) |r| {
                approx_bytes += r.len * @sizeOf(Value);
                for (r) |v| {
                    switch (v) {
                        .text, .blob, .decimal, .json => |s| approx_bytes += s.len,
                        else => {},
                    }
                }
            }
            if (@as(i64, @intCast(approx_bytes)) > self.query_memory_bytes and nrows > 16) {
                try self.externalSpillSort(res, keys, order_by);
                return;
            }
        }

        const idxs = try self.allocator.alloc(usize, nrows);
        defer self.allocator.free(idxs);
        for (idxs, 0..) |*slot, i| slot.* = i;

        std.mem.sort(usize, idxs, ctx, KeySortCtx.lessThan);

        const reordered = try self.allocator.alloc([]Value, nrows);
        for (idxs, 0..) |orig, pos| reordered[pos] = res.rows.items[orig];
        @memcpy(res.rows.items, reordered);
        self.allocator.free(reordered);
    }

    /// External chunked merge-sort spilling sorted runs to temporary files in `query_temp_dir` (or `/tmp`).
    fn externalSpillSort(self: *Executor, res: *ExecResult, keys: []const []Value, order_by: []const ast.OrderByItem) !void {
        const io = self.session.io orelse return;
        const nrows = res.rows.items.len;
        const ncols = res.columns.items.len;
        const spill_dir = self.query_temp_dir orelse "/tmp";
        const ctx = KeySortCtx{
            .allocator = self.allocator,
            .keys = keys,
            .order_by = order_by,
            .coll = self.catalog.collation,
        };

        // Split into 2+ sorted runs, spill each run to a temp file, and k-way merge back!
        const chunk_size = @max(nrows / 4, 8);
        var run_paths: std.ArrayList([]u8) = .empty;
        defer {
            for (run_paths.items) |p| {
                Io.Dir.cwd().deleteFile(io, p) catch {};
                self.allocator.free(p);
            }
            run_paths.deinit(self.allocator);
        }

        const stamp: u64 = @intCast(Io.Clock.awake.now(io).nanoseconds);
        var start: usize = 0;
        var run_id: usize = 0;
        while (start < nrows) : (run_id += 1) {
            const end = @min(start + chunk_size, nrows);
            const run_len = end - start;
            const idxs = try self.allocator.alloc(usize, run_len);
            defer self.allocator.free(idxs);
            for (0..run_len) |i| idxs[i] = start + i;
            std.mem.sort(usize, idxs, ctx, KeySortCtx.lessThan);

            const path = try std.fmt.allocPrint(self.allocator, "{s}/zlopdb_spill_{d}_{d}.run", .{ spill_dir, stamp, run_id });
            try run_paths.append(self.allocator, path);

            var f = try Io.Dir.cwd().createFile(io, path, .{ .truncate = true });
            defer f.close(io);
            var buf: std.ArrayList(u8) = .empty;
            defer buf.deinit(self.allocator);

            for (idxs) |orig_idx| {
                const enc_row = try value_mod.encodeRow(self.allocator, res.rows.items[orig_idx]);
                defer self.allocator.free(enc_row);
                const enc_key = try value_mod.encodeRow(self.allocator, keys[orig_idx]);
                defer self.allocator.free(enc_key);

                var hdr: [8]u8 = undefined;
                std.mem.writeInt(u32, hdr[0..4], @intCast(enc_key.len), .big);
                std.mem.writeInt(u32, hdr[4..8], @intCast(enc_row.len), .big);
                try buf.appendSlice(self.allocator, &hdr);
                try buf.appendSlice(self.allocator, enc_key);
                try buf.appendSlice(self.allocator, enc_row);
            }
            try f.writeStreamingAll(io, buf.items);
            start = end;
        }

        // Release original in-memory rows before streaming k-way merge from disk runs
        for (res.rows.items) |r| value_mod.freeRow(self.allocator, r);
        res.rows.clearRetainingCapacity();

        const RunCursor = struct {
            data: []u8,
            pos: usize,
            cur_key: ?[]Value,
            cur_row: ?[]Value,

            fn advance(rc: *@This(), alloc: std.mem.Allocator, nkeys: usize, nc: usize) !void {
                if (rc.cur_key) |k| {
                    value_mod.freeRow(alloc, k);
                    rc.cur_key = null;
                }
                if (rc.cur_row) |r| {
                    value_mod.freeRow(alloc, r);
                    rc.cur_row = null;
                }
                if (rc.pos + 8 > rc.data.len) return;
                const klen = std.mem.readInt(u32, rc.data[rc.pos..][0..4], .big);
                const rlen = std.mem.readInt(u32, rc.data[rc.pos + 4 ..][0..4], .big);
                rc.pos += 8;
                if (rc.pos + klen + rlen > rc.data.len) return;
                rc.cur_key = try value_mod.decodeRow(alloc, rc.data[rc.pos .. rc.pos + klen], nkeys);
                rc.pos += klen;
                rc.cur_row = try value_mod.decodeRow(alloc, rc.data[rc.pos .. rc.pos + rlen], nc);
                rc.pos += rlen;
            }
        };

        const cursors = try self.allocator.alloc(RunCursor, run_paths.items.len);
        var opened: usize = 0;
        defer {
            for (cursors[0..opened]) |*c| {
                if (c.cur_key) |k| value_mod.freeRow(self.allocator, k);
                if (c.cur_row) |r| value_mod.freeRow(self.allocator, r);
                self.allocator.free(c.data);
            }
            self.allocator.free(cursors);
        }

        for (run_paths.items, 0..) |p, i| {
            const d = try Io.Dir.cwd().readFileAlloc(io, p, self.allocator, .limited(256 * 1024 * 1024));
            cursors[i] = .{ .data = d, .pos = 0, .cur_key = null, .cur_row = null };
            opened += 1;
            try cursors[i].advance(self.allocator, order_by.len, ncols);
        }

        while (true) {
            var best: ?usize = null;
            for (cursors, 0..) |c, i| {
                const ck = c.cur_key orelse continue;
                if (best) |bi| {
                    const bk = cursors[bi].cur_key.?;
                    var ord: std.math.Order = .eq;
                    for (order_by, 0..) |ob, oi| {
                        ord = try compareOrderValues(self.allocator, ck[oi], bk[oi], ob, self.catalog.collation);
                        if (ord != .eq) break;
                    }
                    if (ord == .lt) best = i;
                } else {
                    best = i;
                }
            }
            const win = best orelse break;
            try res.rows.append(self.allocator, cursors[win].cur_row.?);
            cursors[win].cur_row = null;
            try cursors[win].advance(self.allocator, order_by.len, ncols);
        }
    }

    fn siftDownMax(heap: []usize, start: usize, ctx: KeySortCtx) void {
        var root = start;
        while (true) {
            const left = root * 2 + 1;
            if (left >= heap.len) break;
            var largest = root;
            if (ctx.lessThan(heap[largest], heap[left])) largest = left;
            const right = left + 1;
            if (right < heap.len and ctx.lessThan(heap[largest], heap[right])) largest = right;
            if (largest == root) break;
            std.mem.swap(usize, &heap[root], &heap[largest]);
            root = largest;
        }
    }

    fn applyLimitOffset(self: *Executor, res: *ExecResult, limit: ?*const ast.Expr, offset: ?*const ast.Expr) !void {
        var off: usize = 0;
        if (offset) |oe| {
            var ov = try self.evalExprSimple(oe, &.{});
            defer ov.deinit(self.allocator);
            const oi = try ov.toInt64();
            if (oi < 0) return error.InvalidOffset;
            off = @intCast(oi);
        }
        var lim: ?usize = null;
        if (limit) |le| {
            var lv = try self.evalExprSimple(le, &.{});
            defer lv.deinit(self.allocator);
            const li = try lv.toInt64();
            if (li < 0) return error.InvalidLimit;
            lim = @intCast(li);
        }
        if (off == 0 and lim == null) return;

        const start = @min(off, res.rows.items.len);
        const end = if (lim) |l| @min(start + l, res.rows.items.len) else res.rows.items.len;

        var kept: std.ArrayList([]Value) = .empty;
        for (res.rows.items, 0..) |r, i| {
            if (i >= start and i < end) {
                try kept.append(self.allocator, r);
            } else {
                value_mod.freeRow(self.allocator, r);
            }
        }
        res.rows.deinit(self.allocator);
        res.rows = kept;
    }

    fn deduplicateRows(self: *Executor, rows: *std.ArrayList([]Value)) !void {
        var seen = std.StringHashMap(void).init(self.allocator);
        defer {
            var kit = seen.keyIterator();
            while (kit.next()) |k| self.allocator.free(k.*);
            seen.deinit();
        }
        var kbuf: std.ArrayList(u8) = .empty;
        defer kbuf.deinit(self.allocator);

        var keep: usize = 0;
        for (rows.items) |r| {
            kbuf.clearRetainingCapacity();
            for (r) |v| {
                try value_mod.appendCanonicalKey(&kbuf, self.allocator, v, self.catalog.collation);
            }
            if (!seen.contains(kbuf.items)) {
                try seen.put(try self.allocator.dupe(u8, kbuf.items), {});
                rows.items[keep] = r;
                keep += 1;
            } else {
                value_mod.freeRow(self.allocator, r);
            }
        }
        rows.items.len = keep;
    }

    // ========================================================================
    // ANALYZE, PRAGMA, SHOW, DESCRIBE, EXPLAIN
    // ========================================================================

    fn execAnalyze(self: *Executor, target_table: ?[]const u8) !ExecResult {
        _ = try self.acquireLock(.catalog_shared, "catalog", .wait);
        var names: std.ArrayList([]u8) = .empty;
        defer {
            for (names.items) |n| self.allocator.free(n);
            names.deinit(self.allocator);
        }
        if (target_table) |tt| {
            try names.append(self.allocator, try Catalog.canonicalName(self.allocator, null, tt, self.session.current_schema));
        } else {
            var tit = self.catalog.tables.keyIterator();
            while (tit.next()) |k| try names.append(self.allocator, try self.allocator.dupe(u8, k.*));
        }

        const reservoir_size: usize = 2048;
        const kmv_size: usize = 256;

        for (names.items) |tname| {
            const tbl = self.catalog.getTable(tname) orelse return error.TableNotFound;
            const ncols = tbl.columns.items.len;

            const ColAccum = struct {
                nulls: u64 = 0,
                kmv: std.AutoHashMap(u64, void),
                kmv_max: u64 = 0,
                sample: std.ArrayList([]u8) = .empty,
            };
            const accums = try self.allocator.alloc(ColAccum, ncols);
            defer {
                for (accums) |*a| {
                    a.kmv.deinit();
                    for (a.sample.items) |s| self.allocator.free(s);
                    a.sample.deinit(self.allocator);
                }
                self.allocator.free(accums);
            }
            for (accums) |*a| a.* = .{ .kmv = std.AutoHashMap(u64, void).init(self.allocator) };

            var sit = try self.lsm.newStreamingIterator(self.allocator, self.snapshot, &tbl.rowPrefix(), &tbl.rowRangeEnd());
            defer sit.deinit();

            var count: u64 = 0;
            var rng: u64 = 0x9e3779b97f4a7c15;
            while (sit.isValid()) : (try sit.advance()) {
                const row = try value_mod.decodeRow(self.allocator, sit.value(), ncols);
                defer value_mod.freeRow(self.allocator, row);
                count += 1;

                // Reservoir sampling slot (Algorithm R)
                var slot: ?usize = null;
                if (count <= reservoir_size) {
                    slot = @intCast(count - 1);
                } else {
                    rng ^= rng >> 12;
                    rng ^= rng << 25;
                    rng ^= rng >> 27;
                    const pick = (rng *% 0x2545F4914F6CDD1D) % count;
                    if (pick < reservoir_size) slot = @intCast(pick);
                }

                for (0..ncols) |ci| {
                    const v = row[ci];
                    if (v.isNull()) {
                        accums[ci].nulls += 1;
                        continue;
                    }
                    const s = try v.toStringAlloc(self.allocator);
                    const h = std.hash.Wyhash.hash(0, s);

                    // KMV distinct sketch (256 smallest hashes)
                    if (accums[ci].kmv.count() < kmv_size or h < accums[ci].kmv_max) {
                        if (!accums[ci].kmv.contains(h)) {
                            try accums[ci].kmv.put(h, {});
                            if (accums[ci].kmv.count() > kmv_size) {
                                _ = accums[ci].kmv.remove(accums[ci].kmv_max);
                                var new_max: u64 = 0;
                                var kit = accums[ci].kmv.keyIterator();
                                while (kit.next()) |kp| if (kp.* > new_max) {
                                    new_max = kp.*;
                                };
                                accums[ci].kmv_max = new_max;
                            } else if (h > accums[ci].kmv_max) {
                                accums[ci].kmv_max = h;
                            }
                        }
                    }

                    if (slot) |sl| {
                        if (sl < accums[ci].sample.items.len) {
                            self.allocator.free(accums[ci].sample.items[sl]);
                            accums[ci].sample.items[sl] = s;
                        } else {
                            try accums[ci].sample.append(self.allocator, s);
                        }
                    } else {
                        self.allocator.free(s);
                    }
                }
            }

            if (self.catalog.stats.getPtr(tname)) |ptr| {
                ptr.* = @intCast(count);
            } else {
                try self.catalog.stats.put(try self.allocator.dupe(u8, tname), @intCast(count));
            }

            // Build persistent TableColumnStats (null_fraction, KMV distinct_estimate, MCVs, 16-bucket histogram)
            var tstats = @import("catalog.zig").TableColumnStats.init(self.allocator, @intCast(count));
            errdefer tstats.deinit(self.allocator);

            for (0..ncols) |ci| {
                var cs = @import("catalog.zig").ColumnStats{};
                errdefer cs.deinit(self.allocator);
                cs.sample_rows = accums[ci].sample.items.len;
                cs.null_fraction = if (count > 0) @as(f64, @floatFromInt(accums[ci].nulls)) / @as(f64, @floatFromInt(count)) else 0.0;

                const k_cnt = accums[ci].kmv.count();
                if (k_cnt < kmv_size or accums[ci].kmv_max == 0) {
                    cs.distinct_estimate = @floatFromInt(@max(1, k_cnt));
                } else {
                    const max_u64_f: f64 = 18446744073709551616.0;
                    const est = (@as(f64, @floatFromInt(kmv_size - 1)) * max_u64_f) / @as(f64, @floatFromInt(accums[ci].kmv_max));
                    cs.distinct_estimate = @min(@as(f64, @floatFromInt(@max(1, count - accums[ci].nulls))), @max(1.0, est));
                }

                // Sort sample for equi-depth histogram (up to 16 buckets) & MCV detection
                if (accums[ci].sample.items.len > 0) {
                    std.sort.pdq([]u8, accums[ci].sample.items, {}, struct {
                        fn less(_: void, a: []u8, b: []u8) bool {
                            return std.mem.order(u8, a, b) == .lt;
                        }
                    }.less);

                    const sn = accums[ci].sample.items.len;
                    const nbuckets: usize = @min(16, sn);
                    for (0..nbuckets) |bi| {
                        const idx = (bi * (sn - 1)) / @max(1, nbuckets - 1);
                        try cs.histogram_bounds.append(self.allocator, try self.allocator.dupe(u8, accums[ci].sample.items[idx]));
                    }

                    // Top MCVs appearing in >= 5% of sample (up to 8 entries)
                    var run_start: usize = 0;
                    while (run_start < sn and cs.mcv_values.items.len < 8) {
                        var run_end = run_start + 1;
                        while (run_end < sn and std.mem.eql(u8, accums[ci].sample.items[run_end], accums[ci].sample.items[run_start])) : (run_end += 1) {}
                        const freq = @as(f64, @floatFromInt(run_end - run_start)) / @as(f64, @floatFromInt(sn));
                        if (freq >= 0.05) {
                            try cs.mcv_values.append(self.allocator, try self.allocator.dupe(u8, accums[ci].sample.items[run_start]));
                            try cs.mcv_fractions.append(self.allocator, freq);
                        }
                        run_start = run_end;
                    }
                }

                try tstats.columns.put(try self.allocator.dupe(u8, tbl.columns.items[ci].name), cs);
            }

            try self.catalog.putTableColumnStats(tname, tstats);
        }
        self.catalog_dirty = true;
        return ExecResult.init(self.allocator);
    }

    fn execPragma(self: *Executor, pr: *const ast.PragmaStmt) !ExecResult {
        var res = ExecResult.init(self.allocator);
        errdefer res.deinit();

        if (std.ascii.eqlIgnoreCase(pr.name, "table_info")) {
            const tname = pr.arg orelse return error.InvalidArguments;
            const canon = try Catalog.canonicalName(self.allocator, null, tname, self.session.current_schema);
            defer self.allocator.free(canon);
            const tbl = self.catalog.getTable(canon) orelse return error.TableNotFound;
            try res.addColumn("cid", .{ .col_type = .integer });
            try res.addColumn("name", .{});
            try res.addColumn("type", .{});
            try res.addColumn("notnull", .{ .col_type = .integer });
            try res.addColumn("dflt_value", .{});
            try res.addColumn("pk", .{ .col_type = .integer });
            for (tbl.columns.items, 0..) |c, i| {
                const row = try self.allocator.alloc(Value, 6);
                row[0] = .{ .integer = @intCast(i) };
                row[1] = .{ .text = try self.allocator.dupe(u8, c.name) };
                row[2] = .{ .text = try self.allocator.dupe(u8, c.declared_sql) };
                row[3] = .{ .integer = if (c.not_null) 1 else 0 };
                row[4] = if (c.default_sql) |ds| .{ .text = try self.allocator.dupe(u8, ds) } else .null_val;
                row[5] = .{ .integer = if (c.primary_key) 1 else 0 };
                try res.addRow(row);
            }
            return res;
        }
        if (std.ascii.eqlIgnoreCase(pr.name, "table_list")) {
            try res.addColumn("schema", .{});
            try res.addColumn("name", .{});
            try res.addColumn("type", .{});
            try res.addColumn("ncol", .{ .col_type = .integer });
            var tit = self.catalog.tables.valueIterator();
            while (tit.next()) |t| {
                const row = try self.allocator.alloc(Value, 4);
                row[0] = .{ .text = try self.allocator.dupe(u8, "main") };
                row[1] = .{ .text = try self.allocator.dupe(u8, t.name) };
                row[2] = .{ .text = try self.allocator.dupe(u8, "table") };
                row[3] = .{ .integer = @intCast(t.columns.items.len) };
                try res.addRow(row);
            }
            return res;
        }
        if (std.ascii.eqlIgnoreCase(pr.name, "user_version")) {
            if (pr.arg) |a| {
                self.catalog.user_version = std.fmt.parseInt(i64, a, 10) catch return error.InvalidArguments;
                self.catalog_dirty = true;
                return res;
            }
            try res.addColumn("user_version", .{ .col_type = .integer });
            const row = try self.allocator.alloc(Value, 1);
            row[0] = .{ .integer = self.catalog.user_version };
            try res.addRow(row);
            return res;
        }
        if (std.ascii.eqlIgnoreCase(pr.name, "page_size")) {
            try res.addColumn("page_size", .{ .col_type = .integer });
            const row = try self.allocator.alloc(Value, 1);
            row[0] = .{ .integer = @intCast(self.lsm.effective_page_size) };
            try res.addRow(row);
            return res;
        }
        if (std.ascii.eqlIgnoreCase(pr.name, "collation")) {
            if (pr.arg) |a| {
                _ = try self.acquireLock(.catalog_exclusive, "catalog", .wait);
                const new_coll = try Collation.parse(a);
                try self.setCollationAndRebuild(new_coll);
                return res;
            }
            try res.addColumn("collation", .{});
            const row = try self.allocator.alloc(Value, 1);
            row[0] = .{ .text = try self.allocator.dupe(u8, self.catalog.collation.name()) };
            try res.addRow(row);
            return res;
        }
        return res;
    }

    /// Atomically switches DB-wide collation and rebuilds clustered TEXT PKs & secondary indexes.
    pub fn setCollationAndRebuild(self: *Executor, new_coll: Collation) !void {
        if (self.catalog.collation == new_coll) return;
        const old_coll = self.catalog.collation;
        self.catalog.collation = new_coll;
        self.session.collation = new_coll;
        errdefer {
            self.catalog.collation = old_coll;
            self.session.collation = old_coll;
        }

        // Rebuild clustered TEXT PKs
        var tit = self.catalog.tables.valueIterator();
        while (tit.next()) |tbl| {
            var has_text_pk = false;
            for (tbl.pk_columns.items) |pkc| {
                const ci = tbl.findColumnIndex(pkc) orelse continue;
                if (tbl.columns.items[ci].type_spec.col_type == .text and tbl.columns.items[ci].collation == null) {
                    has_text_pk = true;
                    break;
                }
            }
            if (has_text_pk) {
                var rows = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, &tbl.rowPrefix(), &tbl.rowRangeEnd());
                defer {
                    for (rows.items) |kv| {
                        self.allocator.free(kv.key);
                        self.allocator.free(kv.value);
                    }
                    rows.deinit(self.allocator);
                }
                for (rows.items) |kv| try self.overlay.delete(kv.key, tbl.temporary);
                var seen = std.StringHashMap(void).init(self.allocator);
                defer {
                    var it = seen.keyIterator();
                    while (it.next()) |k| self.allocator.free(k.*);
                    seen.deinit();
                }
                for (rows.items) |kv| {
                    const row = try value_mod.decodeRow(self.allocator, kv.value, tbl.columns.items.len);
                    defer value_mod.freeRow(self.allocator, row);
                    const new_rk = try tbl.encodeRowKey(self.allocator, row, 0, new_coll);
                    defer self.allocator.free(new_rk);
                    if (seen.contains(new_rk)) return error.UniqueConstraintViolation;
                    try seen.put(try self.allocator.dupe(u8, new_rk), {});
                    try self.overlay.put(new_rk, kv.value, tbl.temporary);
                }
            }
        }
        // Rebuild all secondary indexes
        var iit = self.catalog.indexes.valueIterator();
        while (iit.next()) |idx| {
            const tbl = self.catalog.getTable(idx.table_name) orelse continue;
            try self.deleteRangeInOverlay(&idx.indexPrefix(), &idx.indexRangeEnd(), idx.temporary);
            try self.backfillIndex(tbl, idx);
        }
        self.catalog_dirty = true;
    }

    fn execShow(self: *Executor, sh: ast.ShowStmt) !ExecResult {
        const vctx = virtual_catalogs.VirtualContext{
            .catalog = self.catalog,
            .lsm = self.lsm,
            .session = self.session,
            .activity = self.activity,
            .replication_position = self.replication_position,
            .last_commit_position = self.last_commit_position,
        };
        return virtual_catalogs.execShow(self.allocator, sh, &vctx);
    }

    fn execDescribeTable(self: *Executor, schema: ?[]const u8, table: []const u8, pattern: ?[]const u8) !ExecResult {
        const canon = try Catalog.canonicalName(self.allocator, schema, table, self.session.current_schema);
        defer self.allocator.free(canon);
        const tbl = self.catalog.getTable(canon) orelse return error.TableNotFound;
        return virtual_catalogs.execDescribeTable(self.allocator, tbl, pattern);
    }

    fn execExplain(self: *Executor, analyze: bool, inner: *const ast.Statement) !ExecResult {
        // 1. Schema-change DDL EXPLAIN (8-column execution plan: action, object, work, scan_rows, rewrite_rows, rebuild_indexes, locking, detail)
        if (!analyze and (inner.* == .create_index or inner.* == .drop_index or inner.* == .alter_table)) {
            return self.execExplainSchemaChange(inner);
        }

        // 2. MySQL 12-column tabular EXPLAIN for SELECT queries
        if (!analyze and self.session.dialect == .mysql and inner.* == .query and inner.query.body == .select) {
            return self.execMysqlExplain(&inner.query.body.select);
        }

        var res = ExecResult.init(self.allocator);
        errdefer res.deinit();
        try res.addColumn("id", .{ .col_type = .integer });
        try res.addColumn("operator", .{});
        try res.addColumn("detail", .{});
        if (analyze) {
            try res.addColumn("actual_rows", .{ .col_type = .integer });
            try res.addColumn("elapsed_ms", .{ .col_type = .real });
        }

        var actual_rows: i64 = 0;
        var elapsed_ms: f64 = 0.0;
        var prof_storage = result_mod.QueryProfile{ .memory_limit_bytes = self.query_memory_bytes };
        errdefer prof_storage.deinit(self.allocator);
        if (analyze) {
            const prev_prof = self.profile;
            self.profile = &prof_storage;
            defer self.profile = prev_prof;
            const t0 = if (self.session.io) |io| Io.Clock.awake.now(io).nanoseconds else 0;
            var r = try self.executeStatement(inner.*);
            actual_rows = @intCast(r.rows.items.len);
            r.deinit();
            const t1 = if (self.session.io) |io| Io.Clock.awake.now(io).nanoseconds else 0;
            elapsed_ms = @as(f64, @floatFromInt(@max(t1 - t0, 0))) / 1_000_000.0;
            prof_storage.elapsed_ms = elapsed_ms;
        }

        var op: []const u8 = "Execute";
        var detail: []const u8 = "statement";
        switch (inner.*) {
            .query => |q| {
                if (q.body == .select) {
                    const sel = q.body.select;
                    if (sel.from) |fr| {
                        switch (fr.*) {
                            .table => |t| {
                                op = "Rewind";
                                detail = t.name;
                                const canon = Catalog.canonicalName(self.allocator, t.schema, t.name, self.session.current_schema) catch null;
                                defer if (canon) |c| self.allocator.free(c);
                                if (canon) |c| {
                                    if (self.catalog.getTable(c)) |tbl| {
                                        if (tbl.pk_columns.items.len == 1 and sel.where != null) {
                                            if (self.tryExtractPkPointKey(tbl, t.alias orelse t.name, sel.where.?)) |k| {
                                                self.allocator.free(k);
                                                op = "PointLookup";
                                            }
                                        }
                                    }
                                }
                            },
                            .join => |j| {
                                op = if (j.natural or j.using.len > 0 or (j.on != null and j.join_type != .cross)) "HashJoin" else "NestedLoopJoin";
                                detail = "join";
                            },
                            .subquery => {
                                op = "SubqueryScan";
                                detail = "derived";
                            },
                        }
                    } else {
                        op = "Constant";
                        detail = "single row";
                    }
                } else {
                    op = "Compound";
                    detail = "set operation";
                }
            },
            .create_index => |ci| {
                op = "OnlineIndexBuild";
                detail = ci.name;
            },
            .drop_index => |di| {
                op = "DropIndexMetadata";
                detail = di.name;
            },
            .alter_table => |at| {
                op = "AlterTable";
                detail = at.name;
            },
            else => {},
        }

        const ncols: usize = if (analyze) 5 else 3;
        const row = try self.allocator.alloc(Value, ncols);
        row[0] = .{ .integer = 1 };
        row[1] = .{ .text = try self.allocator.dupe(u8, op) };
        row[2] = .{ .text = try self.allocator.dupe(u8, detail) };
        if (analyze) {
            row[3] = .{ .integer = actual_rows };
            row[4] = .{ .real = elapsed_ms };
            res.profile = prof_storage;
        } else {
            prof_storage.deinit(self.allocator);
        }
        try res.addRow(row);
        return res;
    }

    fn execExplainSchemaChange(self: *Executor, inner: *const ast.Statement) !ExecResult {
        var res = ExecResult.init(self.allocator);
        errdefer res.deinit();
        try res.addColumn("action", .{});
        try res.addColumn("object", .{});
        try res.addColumn("work", .{});
        try res.addColumn("scan_rows", .{ .col_type = .integer });
        try res.addColumn("rewrite_rows", .{ .col_type = .integer });
        try res.addColumn("rebuild_indexes", .{ .col_type = .integer });
        try res.addColumn("locking", .{});
        try res.addColumn("detail", .{});

        const addRow = struct {
            fn f(alloc: std.mem.Allocator, r: *ExecResult, action: []const u8, obj: []const u8, work: []const u8, scan: bool, rewrite: bool, rebuild: bool, locking: []const u8, detail: []const u8) !void {
                const row = try alloc.alloc(Value, 8);
                row[0] = .{ .text = try alloc.dupe(u8, action) };
                row[1] = .{ .text = try alloc.dupe(u8, obj) };
                row[2] = .{ .text = try alloc.dupe(u8, work) };
                row[3] = .{ .integer = if (scan) 1 else 0 };
                row[4] = .{ .integer = if (rewrite) 1 else 0 };
                row[5] = .{ .integer = if (rebuild) 1 else 0 };
                row[6] = .{ .text = try alloc.dupe(u8, locking) };
                row[7] = .{ .text = try alloc.dupe(u8, detail) };
                try r.addRow(row);
            }
        }.f;

        switch (inner.*) {
            .create_index => |ci| {
                const detail = if (ci.fulltext) "online 3-phase fulltext inverted index backfill" else if (ci.unique) "online 3-phase unique index backfill + catch-up" else "online 3-phase secondary index backfill + catch-up";
                try addRow(self.allocator, &res, "CREATE INDEX", ci.name, "online_backfill", true, false, true, "brief write_only + publish locks; unlocked snapshot backfill", detail);
            },
            .drop_index => |di| {
                try addRow(self.allocator, &res, "DROP INDEX", di.name, "metadata_and_range_delete", false, false, false, "exclusive catalog lock", "removes index metadata and schedules range tombstone");
            },
            .alter_table => |at| {
                for (at.actions) |act| {
                    switch (act) {
                        .add_column => |ac| try addRow(self.allocator, &res, "ALTER TABLE ADD COLUMN", ac.col.name, "row_rewrite", true, true, false, "exclusive catalog lock", "rewrites existing rows with default column value"),
                        .drop_column => |dc| try addRow(self.allocator, &res, "ALTER TABLE DROP COLUMN", dc.name, "row_rewrite", true, true, true, "exclusive catalog lock", "rewrites rows and drops dependent index entries"),
                        .rename_table => |rt| try addRow(self.allocator, &res, "ALTER TABLE RENAME", rt, "metadata_only", false, false, false, "exclusive catalog lock", "renames table in catalog without copying rows"),
                        .rename_column => |rc| try addRow(self.allocator, &res, "ALTER TABLE RENAME COLUMN", rc.old_name, "metadata_only", false, false, false, "exclusive catalog lock", "renames column metadata"),
                        else => try addRow(self.allocator, &res, "ALTER TABLE", at.name, "validate_or_rewrite", true, false, false, "exclusive catalog lock", "validates schema change against table metadata"),
                    }
                }
            },
            else => {},
        }
        return res;
    }

    fn execMysqlExplain(self: *Executor, sel: *const ast.SelectStmt) !ExecResult {
        var res = ExecResult.init(self.allocator);
        errdefer res.deinit();
        try res.addColumn("id", .{ .col_type = .integer });
        try res.addColumn("select_type", .{});
        try res.addColumn("table", .{});
        try res.addColumn("partitions", .{});
        try res.addColumn("type", .{});
        try res.addColumn("possible_keys", .{});
        try res.addColumn("key", .{});
        try res.addColumn("key_len", .{});
        try res.addColumn("ref", .{});
        try res.addColumn("rows", .{ .col_type = .integer });
        try res.addColumn("filtered", .{ .col_type = .real });
        try res.addColumn("Extra", .{});

        var leaf_refs: std.ArrayList(*const ast.TableRef) = .empty;
        defer leaf_refs.deinit(self.allocator);
        if (sel.from) |fr| {
            var stack: std.ArrayList(*const ast.TableRef) = .empty;
            defer stack.deinit(self.allocator);
            try stack.append(self.allocator, fr);
            while (stack.items.len > 0) {
                const cur = stack.pop().?;
                switch (cur.*) {
                    .join => |j| {
                        try stack.append(self.allocator, j.right);
                        try stack.append(self.allocator, j.left);
                    },
                    else => try leaf_refs.append(self.allocator, cur),
                }
            }
        }

        if (leaf_refs.items.len == 0) {
            const row = try self.allocator.alloc(Value, 12);
            @memset(row, .null_val);
            row[0] = .{ .integer = 1 };
            row[1] = .{ .text = try self.allocator.dupe(u8, "SIMPLE") };
            row[4] = .{ .text = try self.allocator.dupe(u8, "ALL") };
            row[9] = .{ .integer = 1 };
            row[10] = .{ .real = 100.0 };
            row[11] = .{ .text = try self.allocator.dupe(u8, "No tables used") };
            try res.addRow(row);
            return res;
        }

        for (leaf_refs.items) |lf| {
            const row = try self.allocator.alloc(Value, 12);
            @memset(row, .null_val);
            row[0] = .{ .integer = 1 };
            row[1] = .{ .text = try self.allocator.dupe(u8, if (lf.* == .subquery) "DERIVED" else "SIMPLE") };
            row[9] = .{ .integer = 1 };
            row[10] = .{ .real = 100.0 };
            row[11] = .{ .text = try self.allocator.dupe(u8, "") };

            if (lf.* == .table) {
                const t = lf.table;
                const alias = t.alias orelse t.name;
                row[2] = .{ .text = try self.allocator.dupe(u8, alias) };
                const canon = Catalog.canonicalName(self.allocator, t.schema, t.name, self.session.current_schema) catch null;
                defer if (canon) |c| self.allocator.free(c);
                if (canon) |c| {
                    if (self.catalog.getTable(c)) |tbl| {
                        const est_rows: i64 = if (self.catalog.stats.get(c)) |s| @max(1, s) else blk: {
                            const est = self.lsm.estimateRange(self.allocator, self.snapshot, &tbl.rowPrefix(), &tbl.rowRangeEnd()) catch break :blk 1;
                            break :blk @intCast(@max(1, est.rows));
                        };
                        row[9] = .{ .integer = est_rows };

                        var pk_buf: std.ArrayList(u8) = .empty;
                        defer pk_buf.deinit(self.allocator);
                        if (tbl.pk_columns.items.len > 0) try pk_buf.appendSlice(self.allocator, "PRIMARY");
                        var chosen_type: []const u8 = "ALL";
                        var chosen_key: ?[]const u8 = null;
                        var extra_s: []const u8 = if (sel.where != null) "Using where" else "";

                        var iit = self.catalog.indexes.valueIterator();
                        while (iit.next()) |idx| {
                            if (idx.state != .ready or !std.ascii.eqlIgnoreCase(idx.table_name, tbl.name)) continue;
                            if (pk_buf.items.len > 0) try pk_buf.append(self.allocator, ',');
                            try pk_buf.appendSlice(self.allocator, idx.sqlName());
                        }
                        if (pk_buf.items.len > 0) row[5] = .{ .text = try self.allocator.dupe(u8, pk_buf.items) };

                        if (sel.where) |wh| {
                            if (tbl.pk_columns.items.len == 1) {
                                if (self.tryExtractPkPointKey(tbl, alias, wh)) |k| {
                                    self.allocator.free(k);
                                    chosen_type = "const";
                                    chosen_key = "PRIMARY";
                                    row[9] = .{ .integer = 1 };
                                    extra_s = "";
                                }
                            }
                            if (chosen_key == null and wh.* == .binary and wh.binary.op == .eq) {
                                var iit2 = self.catalog.indexes.valueIterator();
                                while (iit2.next()) |idx| {
                                    if (idx.state != .ready or idx.fulltext or idx.columns.items.len == 0 or !std.ascii.eqlIgnoreCase(idx.table_name, tbl.name)) continue;
                                    const c0 = idx.columns.items[0];
                                    if (matchesColRef(wh.binary.left, c0, alias, tbl.name) or matchesColRef(wh.binary.right, c0, alias, tbl.name)) {
                                        chosen_type = if (idx.unique and idx.columns.items.len == 1) "const" else "ref";
                                        chosen_key = idx.sqlName();
                                        row[10] = .{ .real = 100.0 * self.catalog.estimateEqualitySelectivity(c, c0) };
                                        break;
                                    }
                                }
                            }
                        }
                        row[4] = .{ .text = try self.allocator.dupe(u8, chosen_type) };
                        if (chosen_key) |ck| row[6] = .{ .text = try self.allocator.dupe(u8, ck) };
                        self.allocator.free(row[11].text);
                        row[11] = .{ .text = try self.allocator.dupe(u8, extra_s) };
                    }
                }
            } else {
                row[4] = .{ .text = try self.allocator.dupe(u8, "ALL") };
            }
            try res.addRow(row);
        }
        return res;
    }

    /// SQL-level logical integrity check across all permanent tables, rows, constraints, FKs, and indexes.
    pub fn checkSqlIntegrity(self: *Executor) !SqlIntegrityReport {
        var rep = SqlIntegrityReport{};
        var tit = self.catalog.tables.valueIterator();
        while (tit.next()) |tbl| {
            if (tbl.temporary) continue;
            rep.tables_checked += 1;
            var rows = try self.overlay.scanRange(self.allocator, self.lsm, self.snapshot, &tbl.rowPrefix(), &tbl.rowRangeEnd());
            defer {
                for (rows.items) |kv| {
                    self.allocator.free(kv.key);
                    self.allocator.free(kv.value);
                }
                rows.deinit(self.allocator);
            }
            for (rows.items) |kv| {
                const row = try value_mod.decodeRow(self.allocator, kv.value, tbl.columns.items.len);
                defer value_mod.freeRow(self.allocator, row);
                try self.validateRowConstraints(tbl, row);
                try self.validateForeignKeysForRow(tbl, row);
                // Verify clustered PK matches physical row key
                if (tbl.pk_columns.items.len > 0) {
                    const expected_rk = try tbl.encodeRowKey(self.allocator, row, 0, self.catalog.collation);
                    defer self.allocator.free(expected_rk);
                    if (!std.mem.eql(u8, expected_rk, kv.key)) return error.CorruptClusteredKey;
                }
                rep.rows_checked += 1;
            }
        }
        var iit = self.catalog.indexes.valueIterator();
        while (iit.next()) |idx| {
            if (idx.temporary) continue;
            const cnt = try self.lsm.countRangeAt(self.allocator, self.snapshot, &idx.indexPrefix(), &idx.indexRangeEnd());
            rep.index_entries_checked += cnt;
        }
        return rep;
    }

    fn tableHasUniqueKeyForCols(self: *const Executor, tbl: *const TableInfo, cols: []const []u8) bool {
        if (cols.len == 0) return false;
        if (colsMatchSetMut(tbl.pk_columns.items, cols)) return true;
        if (cols.len == 1) {
            if (tbl.findColumnIndex(cols[0])) |ci| {
                if (tbl.columns.items[ci].unique) return true;
            }
        }
        for (tbl.unique_constraints.items) |uc| {
            if (colsMatchSetMut(uc.columns.items, cols)) return true;
        }
        var iit = self.catalog.indexes.valueIterator();
        while (iit.next()) |idx| {
            if (!idx.unique or idx.fulltext) continue;
            if (!std.ascii.eqlIgnoreCase(idx.table_name, tbl.name)) continue;
            if (colsMatchSetMut(idx.columns.items, cols)) return true;
        }
        return false;
    }

    fn tableHasUniqueKeyForColsConst(self: *const Executor, tbl: *const TableInfo, cols: []const []const u8) bool {
        if (cols.len == 0) return false;
        if (colsMatchSet(tbl.pk_columns.items, cols)) return true;
        if (cols.len == 1) {
            if (tbl.findColumnIndex(cols[0])) |ci| {
                if (tbl.columns.items[ci].unique) return true;
            }
        }
        for (tbl.unique_constraints.items) |uc| {
            if (colsMatchSet(uc.columns.items, cols)) return true;
        }
        var iit = self.catalog.indexes.valueIterator();
        while (iit.next()) |idx| {
            if (!idx.unique or idx.fulltext) continue;
            if (!std.ascii.eqlIgnoreCase(idx.table_name, tbl.name)) continue;
            if (colsMatchSet(idx.columns.items, cols)) return true;
        }
        return false;
    }

    fn validateExprStatic(
        self: *Executor,
        e: *const ast.Expr,
        rel: ?*const JoinedRel,
        tbl: ?*const TableInfo,
        t_alias: ?[]const u8,
        allow_agg: bool,
        allow_win: bool,
        select_aliases: ?[]const ast.SelectItem,
        windows: []const ast.NamedWindow,
    ) anyerror!void {
        switch (e.*) {
            .column_ref => |cr| {
                // Check outer bindings first? No, check local relation/table, then outer_bindings, then aliases
                if (rel) |r| {
                    for (r.col_names.items, 0..) |cn, i| {
                        if (!std.ascii.eqlIgnoreCase(cn, cr.column)) continue;
                        if (cr.table) |t| {
                            if (!std.ascii.eqlIgnoreCase(r.col_tables.items[i], t)) continue;
                        }
                        return;
                    }
                } else if (tbl) |tb| {
                    if (tb.findColumnIndex(cr.column) != null) {
                        if (cr.table == null or std.ascii.eqlIgnoreCase(cr.table.?, tb.name) or (t_alias != null and std.ascii.eqlIgnoreCase(cr.table.?, t_alias.?))) {
                            return;
                        }
                    }
                }
                for (self.outer_bindings) |ob| {
                    if (!std.ascii.eqlIgnoreCase(ob.column, cr.column)) continue;
                    if (cr.table) |t| {
                        if (!std.ascii.eqlIgnoreCase(ob.table, t)) continue;
                    }
                    return;
                }
                if (select_aliases) |sitems| {
                    if (cr.table == null) {
                        for (sitems) |it| {
                            if (it == .expr) {
                                if (it.expr.alias) |al| {
                                    if (std.ascii.eqlIgnoreCase(al, cr.column)) return;
                                }
                            }
                        }
                    }
                }
                return error.ColumnNotFound;
            },
            .func_call => |fc| {
                if (fc.over != null) {
                    if (!allow_win) return error.WindowNotAllowed;
                    const spec = try self.resolveAndValidateWindowSpec(fc, windows);
                    for (fc.args) |a| try self.validateExprStatic(a, rel, tbl, t_alias, allow_agg, false, select_aliases, windows);
                    if (fc.filter) |flt| try self.validateExprStatic(flt, rel, tbl, t_alias, false, false, select_aliases, windows);
                    for (spec.partition_by) |pe| try self.validateExprStatic(pe, rel, tbl, t_alias, allow_agg, false, select_aliases, windows);
                    for (spec.order_by) |ob| try self.validateExprStatic(ob.expr, rel, tbl, t_alias, allow_agg, false, select_aliases, windows);
                    return;
                }
                if (isWindowOnlyName(fc.name)) return error.WindowRequiresOver;
                if (isAggregateName(fc.name) and (fc.star or fc.args.len <= 1 or isMultiArgAggregate(fc.name))) {
                    if (!allow_agg) return error.AggregateNotAllowed;
                    for (fc.args) |a| try self.validateExprStatic(a, rel, tbl, t_alias, false, false, select_aliases, windows);
                    if (fc.filter) |flt| try self.validateExprStatic(flt, rel, tbl, t_alias, false, false, select_aliases, windows);
                    return;
                }
                for (fc.args) |a| try self.validateExprStatic(a, rel, tbl, t_alias, allow_agg, allow_win, select_aliases, windows);
                // Validate scalar function name & 0-arg arity
                if (!isSpecialOrSideEffectFunc(fc.name)) {
                    const dummy = try self.allocator.alloc(Value, fc.args.len);
                    defer self.allocator.free(dummy);
                    @memset(dummy, .null_val);
                    if (functions.evalScalarFunction(self.allocator, fc.name, dummy, self.session)) |v_const| {
                        var v = v_const;
                        v.deinit(self.allocator);
                    } else |err| {
                        if (err == error.UnknownFunction) return error.UnknownFunction;
                        if (err == error.InvalidArguments and fc.args.len == 0) return error.InvalidArguments;
                    }
                }
            },
            .cast => |ca| {
                if (ca.target.col_type == .unknown) return error.InvalidType;
                try self.validateExprStatic(ca.expr, rel, tbl, t_alias, allow_agg, allow_win, select_aliases, windows);
            },
            .unary => |u| try self.validateExprStatic(u.operand, rel, tbl, t_alias, allow_agg, allow_win, select_aliases, windows),
            .binary => |b| {
                try self.validateExprStatic(b.left, rel, tbl, t_alias, allow_agg, allow_win, select_aliases, windows);
                try self.validateExprStatic(b.right, rel, tbl, t_alias, allow_agg, allow_win, select_aliases, windows);
            },
            .is_null => |n| try self.validateExprStatic(n.expr, rel, tbl, t_alias, allow_agg, allow_win, select_aliases, windows),
            .between => |bt| {
                try self.validateExprStatic(bt.expr, rel, tbl, t_alias, allow_agg, allow_win, select_aliases, windows);
                try self.validateExprStatic(bt.low, rel, tbl, t_alias, allow_agg, allow_win, select_aliases, windows);
                try self.validateExprStatic(bt.high, rel, tbl, t_alias, allow_agg, allow_win, select_aliases, windows);
            },
            .in_list => |il| {
                try self.validateExprStatic(il.expr, rel, tbl, t_alias, allow_agg, allow_win, select_aliases, windows);
                for (il.values) |v| try self.validateExprStatic(v, rel, tbl, t_alias, allow_agg, allow_win, select_aliases, windows);
            },
            .like => |lk| {
                try self.validateExprStatic(lk.expr, rel, tbl, t_alias, allow_agg, allow_win, select_aliases, windows);
                try self.validateExprStatic(lk.pattern, rel, tbl, t_alias, allow_agg, allow_win, select_aliases, windows);
                if (lk.escape) |esc| try self.validateExprStatic(esc, rel, tbl, t_alias, allow_agg, allow_win, select_aliases, windows);
            },
            .collate => |co| try self.validateExprStatic(co.expr, rel, tbl, t_alias, allow_agg, allow_win, select_aliases, windows),
            .case_expr => |ce| {
                if (ce.operand) |o| try self.validateExprStatic(o, rel, tbl, t_alias, allow_agg, allow_win, select_aliases, windows);
                for (ce.whens) |w| {
                    try self.validateExprStatic(w.cond, rel, tbl, t_alias, allow_agg, allow_win, select_aliases, windows);
                    try self.validateExprStatic(w.result, rel, tbl, t_alias, allow_agg, allow_win, select_aliases, windows);
                }
                if (ce.else_expr) |ee| try self.validateExprStatic(ee, rel, tbl, t_alias, allow_agg, allow_win, select_aliases, windows);
            },
            .match_against => |ma| {
                for (ma.columns) |mc| try self.validateExprStatic(mc, rel, tbl, t_alias, false, false, select_aliases, windows);
                try self.validateExprStatic(ma.query, rel, tbl, t_alias, false, false, select_aliases, windows);
            },
            .in_subquery => |isq| {
                try self.validateExprStatic(isq.expr, rel, tbl, t_alias, allow_agg, allow_win, select_aliases, windows);
            },
            else => {},
        }
    }
};

// ============================================================================
// Helpers
// ============================================================================

fn nextPrefixKey(allocator: std.mem.Allocator, prefix: []const u8) ![]u8 {
    var out = try allocator.dupe(u8, prefix);
    var i = out.len;
    while (i > 0) {
        i -= 1;
        if (out[i] < 0xff) {
            out[i] += 1;
            return out;
        }
        out[i] = 0;
    }
    return out;
}

fn cloneRow(allocator: std.mem.Allocator, row: []const Value) ![]Value {
    const out = try allocator.alloc(Value, row.len);
    @memset(out, .null_val);
    errdefer value_mod.freeRow(allocator, out);
    for (row, 0..) |v, i| out[i] = try v.clone(allocator);
    return out;
}

fn rowExistsInList(allocator: std.mem.Allocator, list: []const []Value, candidate: []const Value, coll: Collation) !bool {
    for (list) |r| {
        if (r.len != candidate.len) continue;
        var eq = true;
        for (r, candidate) |a, b| {
            if ((try Value.compare(allocator, a, b, coll)) != .eq) {
                eq = false;
                break;
            }
        }
        if (eq) return true;
    }
    return false;
}

fn compareOrderValues(allocator: std.mem.Allocator, a: Value, b: Value, ob: ast.OrderByItem, coll: Collation) !std.math.Order {
    const a_null = a.isNull();
    const b_null = b.isNull();
    if (a_null and b_null) return .eq;
    const nulls_first = ob.nulls_first orelse !ob.desc;
    if (a_null) return if (nulls_first) .lt else .gt;
    if (b_null) return if (nulls_first) .gt else .lt;
    const ord = try Value.compare(allocator, a, b, coll);
    return if (ob.desc) ord.invert() else ord;
}

fn appendValueAsJson(out: *std.ArrayList(u8), alloc: std.mem.Allocator, v: Value) !void {
    switch (v) {
        .null_val => try out.appendSlice(alloc, "null"),
        .boolean => |b| try out.appendSlice(alloc, if (b) "true" else "false"),
        .integer => |n| {
            const s = try std.fmt.allocPrint(alloc, "{d}", .{n});
            defer alloc.free(s);
            try out.appendSlice(alloc, s);
        },
        .unsigned => |u| {
            const s = try std.fmt.allocPrint(alloc, "{d}", .{u});
            defer alloc.free(s);
            try out.appendSlice(alloc, s);
        },
        .real => |f| {
            const s = try std.fmt.allocPrint(alloc, "{d}", .{f});
            defer alloc.free(s);
            try out.appendSlice(alloc, s);
        },
        .json => |j| try out.appendSlice(alloc, j),
        else => {
            const s = try v.toStringAlloc(alloc);
            defer alloc.free(s);
            var jv = @import("../util/json.zig").JsonValue{ .string = s };
            const enc = try @import("../util/json.zig").stringify(alloc, &jv, false);
            defer alloc.free(enc);
            try out.appendSlice(alloc, enc);
        },
    }
}

fn isMultiArgAggregate(name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(name, "GROUP_CONCAT") or
        std.ascii.eqlIgnoreCase(name, "STRING_AGG") or
        std.ascii.eqlIgnoreCase(name, "JSON_OBJECTAGG") or
        std.ascii.eqlIgnoreCase(name, "JSONB_OBJECT_AGG");
}

fn isWindowOnlyName(name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(name, "ROW_NUMBER") or
        std.ascii.eqlIgnoreCase(name, "RANK") or
        std.ascii.eqlIgnoreCase(name, "DENSE_RANK") or
        std.ascii.eqlIgnoreCase(name, "NTILE") or
        std.ascii.eqlIgnoreCase(name, "PERCENT_RANK") or
        std.ascii.eqlIgnoreCase(name, "CUME_DIST") or
        std.ascii.eqlIgnoreCase(name, "LAG") or
        std.ascii.eqlIgnoreCase(name, "LEAD") or
        std.ascii.eqlIgnoreCase(name, "FIRST_VALUE") or
        std.ascii.eqlIgnoreCase(name, "LAST_VALUE") or
        std.ascii.eqlIgnoreCase(name, "NTH_VALUE");
}

fn isSpecialOrSideEffectFunc(name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(name, "VALUES") or
        std.ascii.eqlIgnoreCase(name, "GET_LOCK") or
        std.ascii.eqlIgnoreCase(name, "RELEASE_LOCK") or
        std.ascii.eqlIgnoreCase(name, "RELEASE_ALL_LOCKS") or
        std.ascii.eqlIgnoreCase(name, "IS_FREE_LOCK") or
        std.ascii.eqlIgnoreCase(name, "IS_USED_LOCK") or
        std.ascii.eqlIgnoreCase(name, "SLEEP") or
        std.ascii.eqlIgnoreCase(name, "BENCHMARK") or
        std.ascii.eqlIgnoreCase(name, "RANDOM") or
        std.ascii.eqlIgnoreCase(name, "RAND") or
        std.ascii.eqlIgnoreCase(name, "UUID") or
        std.ascii.eqlIgnoreCase(name, "UUID_SHORT") or
        std.ascii.eqlIgnoreCase(name, "GEN_RANDOM_UUID") or
        std.ascii.eqlIgnoreCase(name, "LAST_INSERT_ROWID") or
        std.ascii.eqlIgnoreCase(name, "LAST_INSERT_ID") or
        std.ascii.eqlIgnoreCase(name, "CHANGES") or
        std.ascii.eqlIgnoreCase(name, "ROW_COUNT") or
        std.ascii.eqlIgnoreCase(name, "FOUND_ROWS") or
        std.ascii.eqlIgnoreCase(name, "TO_REGCLASS") or
        std.ascii.eqlIgnoreCase(name, "TO_REGNAMESPACE") or
        std.ascii.eqlIgnoreCase(name, "PG_TABLE_IS_VISIBLE") or
        std.ascii.eqlIgnoreCase(name, "PG_GET_VIEWDEF") or
        std.ascii.eqlIgnoreCase(name, "PG_GET_INDEXDEF") or
        std.ascii.eqlIgnoreCase(name, "NAME_CONST");
}

fn isAggregateName(name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(name, "COUNT") or
        std.ascii.eqlIgnoreCase(name, "SUM") or
        std.ascii.eqlIgnoreCase(name, "AVG") or
        std.ascii.eqlIgnoreCase(name, "MIN") or
        std.ascii.eqlIgnoreCase(name, "MAX") or
        std.ascii.eqlIgnoreCase(name, "TOTAL") or
        std.ascii.eqlIgnoreCase(name, "GROUP_CONCAT") or
        std.ascii.eqlIgnoreCase(name, "STRING_AGG") or
        std.ascii.eqlIgnoreCase(name, "JSON_ARRAYAGG") or
        std.ascii.eqlIgnoreCase(name, "JSON_AGG") or
        std.ascii.eqlIgnoreCase(name, "JSONB_AGG") or
        std.ascii.eqlIgnoreCase(name, "JSON_OBJECTAGG") or
        std.ascii.eqlIgnoreCase(name, "JSONB_OBJECT_AGG");
}

fn exprHasAggregate(e: *const ast.Expr) bool {
    return switch (e.*) {
        .func_call => |fc| blk: {
            if (fc.over != null) {
                for (fc.args) |a| if (exprHasAggregate(a)) break :blk true;
                for (fc.over.?.partition_by) |pe| if (exprHasAggregate(pe)) break :blk true;
                for (fc.over.?.order_by) |ob| if (exprHasAggregate(ob.expr)) break :blk true;
                break :blk false;
            }
            if (isAggregateName(fc.name) and (fc.star or fc.args.len <= 1 or isMultiArgAggregate(fc.name))) break :blk true;
            for (fc.args) |a| if (exprHasAggregate(a)) break :blk true;
            break :blk false;
        },
        .unary => |u| exprHasAggregate(u.operand),
        .binary => |b| exprHasAggregate(b.left) or exprHasAggregate(b.right),
        .is_null => |n| exprHasAggregate(n.expr),
        .between => |bt| exprHasAggregate(bt.expr) or exprHasAggregate(bt.low) or exprHasAggregate(bt.high),
        .in_list => |il| blk: {
            if (exprHasAggregate(il.expr)) break :blk true;
            for (il.values) |v| if (exprHasAggregate(v)) break :blk true;
            break :blk false;
        },
        .like => |lk| exprHasAggregate(lk.expr) or exprHasAggregate(lk.pattern),
        .collate => |co| exprHasAggregate(co.expr),
        .case_expr => |ce| blk: {
            if (ce.operand) |o| if (exprHasAggregate(o)) break :blk true;
            for (ce.whens) |w| if (exprHasAggregate(w.cond) or exprHasAggregate(w.result)) break :blk true;
            if (ce.else_expr) |ee| if (exprHasAggregate(ee)) break :blk true;
            break :blk false;
        },
        .cast => |ca| exprHasAggregate(ca.expr),
        else => false,
    };
}

fn selectHasAggregates(sel: *const ast.SelectStmt) bool {
    for (sel.columns) |item| {
        if (item == .expr and exprHasAggregate(item.expr.expr)) return true;
    }
    for (sel.order_by) |ob| {
        if (exprHasAggregate(ob.expr)) return true;
    }
    return false;
}

fn collectAggExprs(alloc: std.mem.Allocator, e: *const ast.Expr, out: *std.ArrayList(*const ast.Expr), descend_windows: bool) !void {
    switch (e.*) {
        .func_call => |fc| {
            if (fc.over != null) {
                if (descend_windows) {
                    for (fc.args) |a| try collectAggExprs(alloc, a, out, true);
                    for (fc.over.?.partition_by) |pe| try collectAggExprs(alloc, pe, out, true);
                    for (fc.over.?.order_by) |ob| try collectAggExprs(alloc, ob.expr, out, true);
                }
                return;
            }
            if (isAggregateName(fc.name) and (fc.star or fc.args.len <= 1 or isMultiArgAggregate(fc.name))) {
                try out.append(alloc, e);
                return;
            }
            for (fc.args) |a| try collectAggExprs(alloc, a, out, descend_windows);
        },
        .unary => |u| try collectAggExprs(alloc, u.operand, out, descend_windows),
        .binary => |b| {
            try collectAggExprs(alloc, b.left, out, descend_windows);
            try collectAggExprs(alloc, b.right, out, descend_windows);
        },
        .is_null => |n| try collectAggExprs(alloc, n.expr, out, descend_windows),
        .between => |bt| {
            try collectAggExprs(alloc, bt.expr, out, descend_windows);
            try collectAggExprs(alloc, bt.low, out, descend_windows);
            try collectAggExprs(alloc, bt.high, out, descend_windows);
        },
        .in_list => |il| {
            try collectAggExprs(alloc, il.expr, out, descend_windows);
            for (il.values) |v| try collectAggExprs(alloc, v, out, descend_windows);
        },
        .like => |lk| {
            try collectAggExprs(alloc, lk.expr, out, descend_windows);
            try collectAggExprs(alloc, lk.pattern, out, descend_windows);
        },
        .collate => |co| try collectAggExprs(alloc, co.expr, out, descend_windows),
        .case_expr => |ce| {
            if (ce.operand) |o| try collectAggExprs(alloc, o, out, descend_windows);
            for (ce.whens) |w| {
                try collectAggExprs(alloc, w.cond, out, descend_windows);
                try collectAggExprs(alloc, w.result, out, descend_windows);
            }
            if (ce.else_expr) |ee| try collectAggExprs(alloc, ee, out, descend_windows);
        },
        .cast => |ca| try collectAggExprs(alloc, ca.expr, out, descend_windows),
        else => {},
    }
}

fn exprHasWindow(e: *const ast.Expr) bool {
    return switch (e.*) {
        .func_call => |fc| blk: {
            if (fc.over != null) break :blk true;
            for (fc.args) |a| if (exprHasWindow(a)) break :blk true;
            break :blk false;
        },
        .unary => |u| exprHasWindow(u.operand),
        .binary => |b| exprHasWindow(b.left) or exprHasWindow(b.right),
        .is_null => |n| exprHasWindow(n.expr),
        .between => |bt| exprHasWindow(bt.expr) or exprHasWindow(bt.low) or exprHasWindow(bt.high),
        .case_expr => |ce| blk: {
            if (ce.operand) |o| if (exprHasWindow(o)) break :blk true;
            for (ce.whens) |w| if (exprHasWindow(w.cond) or exprHasWindow(w.result)) break :blk true;
            if (ce.else_expr) |ee| if (exprHasWindow(ee)) break :blk true;
            break :blk false;
        },
        .cast => |ca| exprHasWindow(ca.expr),
        .collate => |co| exprHasWindow(co.expr),
        else => false,
    };
}

fn selectHasWindows(sel: *const ast.SelectStmt) bool {
    for (sel.columns) |item| {
        if (item == .expr and exprHasWindow(item.expr.expr)) return true;
    }
    for (sel.order_by) |ob| {
        if (exprHasWindow(ob.expr)) return true;
    }
    return false;
}

fn collectWindowExprs(alloc: std.mem.Allocator, e: *const ast.Expr, out: *std.ArrayList(*const ast.Expr)) !void {
    switch (e.*) {
        .func_call => |fc| {
            if (fc.over != null) {
                try out.append(alloc, e);
                return;
            }
            for (fc.args) |a| try collectWindowExprs(alloc, a, out);
        },
        .unary => |u| try collectWindowExprs(alloc, u.operand, out),
        .binary => |b| {
            try collectWindowExprs(alloc, b.left, out);
            try collectWindowExprs(alloc, b.right, out);
        },
        .is_null => |n| try collectWindowExprs(alloc, n.expr, out),
        .between => |bt| {
            try collectWindowExprs(alloc, bt.expr, out);
            try collectWindowExprs(alloc, bt.low, out);
            try collectWindowExprs(alloc, bt.high, out);
        },
        .case_expr => |ce| {
            if (ce.operand) |o| try collectWindowExprs(alloc, o, out);
            for (ce.whens) |w| {
                try collectWindowExprs(alloc, w.cond, out);
                try collectWindowExprs(alloc, w.result, out);
            }
            if (ce.else_expr) |ee| try collectWindowExprs(alloc, ee, out);
        },
        .cast => |ca| try collectWindowExprs(alloc, ca.expr, out),
        .collate => |co| try collectWindowExprs(alloc, co.expr, out),
        else => {},
    }
}

fn exprHasColumnRef(e: *const ast.Expr) bool {
    return switch (e.*) {
        .column_ref => true,
        .unary => |u| exprHasColumnRef(u.operand),
        .binary => |b| exprHasColumnRef(b.left) or exprHasColumnRef(b.right),
        .is_null => |n| exprHasColumnRef(n.expr),
        .between => |bt| exprHasColumnRef(bt.expr) or exprHasColumnRef(bt.low) or exprHasColumnRef(bt.high),
        .in_list => |il| blk: {
            if (exprHasColumnRef(il.expr)) break :blk true;
            for (il.values) |v| if (exprHasColumnRef(v)) break :blk true;
            break :blk false;
        },
        .like => |lk| exprHasColumnRef(lk.expr) or exprHasColumnRef(lk.pattern),
        .cast => |ca| exprHasColumnRef(ca.expr),
        .collate => |co| exprHasColumnRef(co.expr),
        .case_expr => |ce| blk: {
            if (ce.operand) |o| if (exprHasColumnRef(o)) break :blk true;
            for (ce.whens) |w| if (exprHasColumnRef(w.cond) or exprHasColumnRef(w.result)) break :blk true;
            if (ce.else_expr) |ee| if (exprHasColumnRef(ee)) break :blk true;
            break :blk false;
        },
        .func_call => |fc| blk: {
            for (fc.args) |a| if (exprHasColumnRef(a)) break :blk true;
            break :blk false;
        },
        else => false,
    };
}

fn exprHasSubquery(e: *const ast.Expr) bool {
    return switch (e.*) {
        .subquery, .exists, .in_subquery => true,
        .unary => |u| exprHasSubquery(u.operand),
        .binary => |b| exprHasSubquery(b.left) or exprHasSubquery(b.right),
        .is_null => |n| exprHasSubquery(n.expr),
        .between => |bt| exprHasSubquery(bt.expr) or exprHasSubquery(bt.low) or exprHasSubquery(bt.high),
        .in_list => |il| blk: {
            if (exprHasSubquery(il.expr)) break :blk true;
            for (il.values) |v| if (exprHasSubquery(v)) break :blk true;
            break :blk false;
        },
        .like => |lk| exprHasSubquery(lk.expr) or exprHasSubquery(lk.pattern),
        .cast => |ca| exprHasSubquery(ca.expr),
        .collate => |co| exprHasSubquery(co.expr),
        .case_expr => |ce| blk: {
            if (ce.operand) |o| if (exprHasSubquery(o)) break :blk true;
            for (ce.whens) |w| if (exprHasSubquery(w.cond) or exprHasSubquery(w.result)) break :blk true;
            if (ce.else_expr) |ee| if (exprHasSubquery(ee)) break :blk true;
            break :blk false;
        },
        .func_call => |fc| blk: {
            for (fc.args) |a| if (exprHasSubquery(a)) break :blk true;
            if (fc.filter) |flt| if (exprHasSubquery(flt)) break :blk true;
            break :blk false;
        },
        else => false,
    };
}

fn validateCheckExprOnTable(tbl: *const TableInfo, e: *const ast.Expr) anyerror!void {
    if (exprHasSubquery(e)) return error.InvalidCheckConstraint;
    if (exprHasAggregate(e) or exprHasWindow(e)) return error.InvalidCheckConstraint;
    switch (e.*) {
        .column_ref => |cr| {
            if (cr.table) |t| {
                if (!std.ascii.eqlIgnoreCase(t, tbl.name)) return error.ColumnNotFound;
            }
            if (tbl.findColumnIndex(cr.column) == null) return error.ColumnNotFound;
        },
        .unary => |u| try validateCheckExprOnTable(tbl, u.operand),
        .binary => |b| {
            try validateCheckExprOnTable(tbl, b.left);
            try validateCheckExprOnTable(tbl, b.right);
        },
        .is_null => |n| try validateCheckExprOnTable(tbl, n.expr),
        .between => |bt| {
            try validateCheckExprOnTable(tbl, bt.expr);
            try validateCheckExprOnTable(tbl, bt.low);
            try validateCheckExprOnTable(tbl, bt.high);
        },
        .in_list => |il| {
            try validateCheckExprOnTable(tbl, il.expr);
            for (il.values) |v| try validateCheckExprOnTable(tbl, v);
        },
        .like => |lk| {
            try validateCheckExprOnTable(tbl, lk.expr);
            try validateCheckExprOnTable(tbl, lk.pattern);
        },
        .cast => |ca| try validateCheckExprOnTable(tbl, ca.expr),
        .collate => |co| try validateCheckExprOnTable(tbl, co.expr),
        .case_expr => |ce| {
            if (ce.operand) |o| try validateCheckExprOnTable(tbl, o);
            for (ce.whens) |w| {
                try validateCheckExprOnTable(tbl, w.cond);
                try validateCheckExprOnTable(tbl, w.result);
            }
            if (ce.else_expr) |ee| try validateCheckExprOnTable(tbl, ee);
        },
        .func_call => |fc| {
            for (fc.args) |a| try validateCheckExprOnTable(tbl, a);
        },
        else => {},
    }
}

fn colsMatchSet(a: []const []u8, b: []const []const u8) bool {
    if (a.len == 0 or a.len != b.len) return false;
    for (a) |ca| {
        var found = false;
        for (b) |cb| {
            if (std.ascii.eqlIgnoreCase(ca, cb)) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

fn colsMatchSetMut(a: []const []u8, b: []const []u8) bool {
    if (a.len == 0 or a.len != b.len) return false;
    for (a) |ca| {
        var found = false;
        for (b) |cb| {
            if (std.ascii.eqlIgnoreCase(ca, cb)) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

fn exprsStructurallyEqual(a: *const ast.Expr, b: *const ast.Expr) bool {
    if (std.meta.activeTag(a.*) != std.meta.activeTag(b.*)) return false;
    return switch (a.*) {
        .null_lit => true,
        .bool_lit => |v| v == b.bool_lit,
        .int_lit => |v| v == b.int_lit,
        .float_lit => |v| v.val == b.float_lit.val,
        .string_lit => |v| std.mem.eql(u8, v, b.string_lit),
        .column_ref => |ca| blk: {
            const cb = b.column_ref;
            if (!std.ascii.eqlIgnoreCase(ca.column, cb.column)) break :blk false;
            if (ca.table != null and cb.table != null) {
                break :blk std.ascii.eqlIgnoreCase(ca.table.?, cb.table.?);
            }
            break :blk true;
        },
        .unary => |ua| ua.op == b.unary.op and exprsStructurallyEqual(ua.operand, b.unary.operand),
        .binary => |ba| ba.op == b.binary.op and exprsStructurallyEqual(ba.left, b.binary.left) and exprsStructurallyEqual(ba.right, b.binary.right),
        .cast => |ca| ca.target.col_type == b.cast.target.col_type and exprsStructurallyEqual(ca.expr, b.cast.expr),
        .collate => |ca| ca.collation == b.collate.collation and exprsStructurallyEqual(ca.expr, b.collate.expr),
        .func_call => |fa| blk: {
            const fb = b.func_call;
            if (!std.ascii.eqlIgnoreCase(fa.name, fb.name) or fa.star != fb.star or fa.distinct != fb.distinct or fa.args.len != fb.args.len) break :blk false;
            for (fa.args, fb.args) |aa, ab| if (!exprsStructurallyEqual(aa, ab)) break :blk false;
            break :blk true;
        },
        .case_expr => |ca| blk: {
            const cb = b.case_expr;
            if ((ca.operand == null) != (cb.operand == null)) break :blk false;
            if (ca.operand) |oa| if (!exprsStructurallyEqual(oa, cb.operand.?)) break :blk false;
            if (ca.whens.len != cb.whens.len) break :blk false;
            for (ca.whens, cb.whens) |wa, wb| {
                if (!exprsStructurallyEqual(wa.cond, wb.cond) or !exprsStructurallyEqual(wa.result, wb.result)) break :blk false;
            }
            if ((ca.else_expr == null) != (cb.else_expr == null)) break :blk false;
            if (ca.else_expr) |ea| if (!exprsStructurallyEqual(ea, cb.else_expr.?)) break :blk false;
            break :blk true;
        },
        else => false,
    };
}

fn isIdentChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_';
}

fn sqlTextMentionsIdent(sql: []const u8, ident: []const u8) bool {
    if (ident.len == 0 or sql.len < ident.len) return false;
    var i: usize = 0;
    while (i + ident.len <= sql.len) : (i += 1) {
        if (sql[i] == '\'') {
            i += 1;
            while (i < sql.len and sql[i] != '\'') : (i += 1) {}
            continue;
        }
        if (std.ascii.eqlIgnoreCase(sql[i .. i + ident.len], ident)) {
            const left_ok = (i == 0 or !isIdentChar(sql[i - 1]));
            const right_ok = (i + ident.len == sql.len or !isIdentChar(sql[i + ident.len]));
            if (left_ok and right_ok) return true;
        }
    }
    return false;
}

fn sqlTextMentionsTableAndCol(sql: []const u8, tbl: []const u8, col: []const u8) bool {
    return sqlTextMentionsIdent(sql, tbl) and sqlTextMentionsIdent(sql, col);
}

fn sqlTextMentionsBareInsert(sql: []const u8, tbl: []const u8) bool {
    // Detects `INSERT INTO tbl VALUES(...)` without explicit column list
    if (!sqlTextMentionsIdent(sql, "INSERT") or !sqlTextMentionsIdent(sql, tbl)) return false;
    var i: usize = 0;
    while (i + 6 <= sql.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(sql[i .. i + 6], "VALUES")) {
            const prefix = sql[0..i];
            return std.mem.indexOfScalar(u8, prefix, '(') == null;
        }
    }
    return false;
}

fn queryRefCount(q: *const ast.QueryStmt, cte_name: []const u8) usize {
    return queryBodyRefCount(&q.body, cte_name);
}

fn queryBodyRefCount(body: *const ast.QueryBody, cte_name: []const u8) usize {
    return switch (body.*) {
        .select => |*sel| blk: {
            var cnt: usize = 0;
            if (sel.from) |fr| cnt += tableRefCount(fr, cte_name);
            if (sel.where) |wh| cnt += exprRefCount(wh, cte_name);
            for (sel.columns) |it| {
                if (it == .expr) cnt += exprRefCount(it.expr.expr, cte_name);
            }
            if (sel.having) |hv| cnt += exprRefCount(hv, cte_name);
            break :blk cnt;
        },
        .compound => |cmp| queryBodyRefCount(cmp.left, cte_name) + queryBodyRefCount(cmp.right, cte_name),
    };
}

fn tableRefCount(ref: *const ast.TableRef, cte_name: []const u8) usize {
    return switch (ref.*) {
        .table => |t| if (t.schema == null and std.ascii.eqlIgnoreCase(t.name, cte_name)) 1 else 0,
        .subquery => |sq| queryRefCount(sq.query, cte_name),
        .join => |j| tableRefCount(j.left, cte_name) + tableRefCount(j.right, cte_name) + (if (j.on) |o| exprRefCount(o, cte_name) else 0),
    };
}

fn exprRefCount(e: *const ast.Expr, cte_name: []const u8) usize {
    return switch (e.*) {
        .subquery => |q| queryRefCount(q, cte_name),
        .exists => |ex| queryRefCount(ex.query, cte_name),
        .in_subquery => |isq| exprRefCount(isq.expr, cte_name) + queryRefCount(isq.query, cte_name),
        .unary => |u| exprRefCount(u.operand, cte_name),
        .binary => |b| exprRefCount(b.left, cte_name) + exprRefCount(b.right, cte_name),
        .is_null => |n| exprRefCount(n.expr, cte_name),
        .between => |bt| exprRefCount(bt.expr, cte_name) + exprRefCount(bt.low, cte_name) + exprRefCount(bt.high, cte_name),
        .in_list => |il| blk: {
            var c = exprRefCount(il.expr, cte_name);
            for (il.values) |v| c += exprRefCount(v, cte_name);
            break :blk c;
        },
        .like => |lk| exprRefCount(lk.expr, cte_name) + exprRefCount(lk.pattern, cte_name),
        .cast => |ca| exprRefCount(ca.expr, cte_name),
        .collate => |co| exprRefCount(co.expr, cte_name),
        .case_expr => |ce| blk: {
            var c: usize = if (ce.operand) |o| exprRefCount(o, cte_name) else 0;
            for (ce.whens) |w| c += exprRefCount(w.cond, cte_name) + exprRefCount(w.result, cte_name);
            if (ce.else_expr) |ee| c += exprRefCount(ee, cte_name);
            break :blk c;
        },
        .func_call => |fc| blk: {
            var c: usize = 0;
            for (fc.args) |a| c += exprRefCount(a, cte_name);
            break :blk c;
        },
        else => 0,
    };
}

test "SQL executor end-to-end: DDL, DML, UPSERT, JOIN, GROUP BY, Window, Recursive CTE, FK Cascade, Trigger, ALTER" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const real_len = try tmp.dir.realPath(std.testing.io, &path_buf);
    const db_dir = try std.fmt.allocPrint(gpa, "{s}/sqldb", .{path_buf[0..real_len]});
    defer gpa.free(db_dir);

    const lsm = try lsm_mod.LSMTree.open(gpa, std.testing.io, db_dir, .{ .disable_wal_sync = true });
    defer lsm.close() catch {};
    var cat = try Catalog.init(gpa);
    defer cat.deinit();
    var overlay = TxOverlay.init(gpa);
    defer overlay.deinit();
    var sess = functions.SessionInfo{ .dialect = .native, .io = std.testing.io };
    var uvars = std.StringHashMap(Value).init(gpa);
    defer uvars.deinit();

    var ex = Executor.init(gpa, lsm, &cat, &overlay, 0, &sess, &uvars);
    defer ex.deinit();

    const setup = [_][]const u8{
        "CREATE TABLE depts (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE)",
        "CREATE TABLE emps (id INTEGER PRIMARY KEY AUTOINCREMENT, dept_id INTEGER REFERENCES depts(id) ON DELETE CASCADE, name TEXT NOT NULL, salary INTEGER CHECK (salary > 0))",
        "INSERT INTO depts VALUES (1, 'Eng'), (2, 'Sales')",
        "INSERT INTO emps (dept_id, name, salary) VALUES (1, 'Ada', 200), (1, 'Bob', 150), (2, 'Cara', 180)",
        "INSERT INTO depts VALUES (1, 'Engineering') ON CONFLICT (id) DO UPDATE SET name = excluded.name",
    };
    for (setup) |s| {
        var parsed = try parser.parse(gpa, s, .{});
        defer parsed.deinit();
        var r = try ex.executeStatement(parsed.stmt);
        r.deinit();
    }

    // JOIN + GROUP BY + ORDER BY
    {
        var parsed = try parser.parse(gpa, "SELECT d.name, COUNT(*), SUM(e.salary) FROM depts d JOIN emps e ON d.id = e.dept_id GROUP BY d.name ORDER BY SUM(e.salary) DESC", .{});
        defer parsed.deinit();
        var r = try ex.executeStatement(parsed.stmt);
        defer r.deinit();
        try std.testing.expectEqual(@as(usize, 2), r.rows.items.len);
        try std.testing.expectEqualStrings("Engineering", r.rows.items[0][0].text);
        try std.testing.expectEqual(@as(i64, 350), r.rows.items[0][2].integer);
    }

    // Window function
    {
        var parsed = try parser.parse(gpa, "SELECT name, ROW_NUMBER() OVER (ORDER BY salary DESC) AS rn FROM emps ORDER BY rn", .{});
        defer parsed.deinit();
        var r = try ex.executeStatement(parsed.stmt);
        defer r.deinit();
        try std.testing.expectEqual(@as(usize, 3), r.rows.items.len);
        try std.testing.expectEqualStrings("Ada", r.rows.items[0][0].text);
        try std.testing.expectEqual(@as(i64, 1), r.rows.items[0][1].integer);
    }

    // Recursive CTE
    {
        var parsed = try parser.parse(gpa, "WITH RECURSIVE cnt(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM cnt WHERE n < 5) SELECT SUM(n) FROM cnt", .{});
        defer parsed.deinit();
        var r = try ex.executeStatement(parsed.stmt);
        defer r.deinit();
        try std.testing.expectEqual(@as(i64, 15), r.rows.items[0][0].integer);
    }

    // ON DELETE CASCADE
    {
        var parsed = try parser.parse(gpa, "DELETE FROM depts WHERE id = 1", .{});
        defer parsed.deinit();
        var r = try ex.executeStatement(parsed.stmt);
        r.deinit();

        var p2 = try parser.parse(gpa, "SELECT COUNT(*) FROM emps", .{});
        defer p2.deinit();
        var r2 = try ex.executeStatement(p2.stmt);
        defer r2.deinit();
        try std.testing.expectEqual(@as(i64, 1), r2.rows.items[0][0].integer);
    }

    // Virtual catalog query
    {
        var parsed = try parser.parse(gpa, "SELECT table_name FROM information_schema.tables ORDER BY table_name", .{});
        defer parsed.deinit();
        var r = try ex.executeStatement(parsed.stmt);
        defer r.deinit();
        try std.testing.expectEqual(@as(usize, 2), r.rows.items.len);
    }
}
