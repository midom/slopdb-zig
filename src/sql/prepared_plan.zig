const std = @import("std");
const ast = @import("ast.zig");
const value_mod = @import("value.zig");
const catalog_mod = @import("catalog.zig");
const result_mod = @import("result.zig");
const lsm_mod = @import("../storage/lsm.zig");
const collation_mod = @import("collation.zig");
const locking = @import("../db/locking.zig");

const Value = value_mod.Value;
const Catalog = catalog_mod.Catalog;
const TableInfo = catalog_mod.TableInfo;
const ExecResult = result_mod.ExecResult;
const TxOverlay = result_mod.TxOverlay;

pub const PointSelectPlan = struct {
    table_name: []u8,
    row_prefix: [11]u8,
    num_table_cols: usize,
    pk_col_idx: usize,
    pk_type_spec: value_mod.TypeSpec,
    pk_collation: collation_mod.Collation,
    param_idx: usize, // 0-based parameter index for WHERE pk = ?
    proj_slots: []usize, // pre-resolved column indices for direct slot projection
    proj_names: [][]u8,
    proj_specs: []value_mod.TypeSpec,

    pub fn deinit(self: *PointSelectPlan, allocator: std.mem.Allocator) void {
        allocator.free(self.table_name);
        allocator.free(self.proj_slots);
        for (self.proj_names) |n| allocator.free(n);
        allocator.free(self.proj_names);
        allocator.free(self.proj_specs);
    }
};

pub const PointInSelectPlan = struct {
    table_name: []u8,
    row_prefix: [11]u8,
    num_table_cols: usize,
    pk_col_idx: usize,
    pk_type_spec: value_mod.TypeSpec,
    pk_collation: collation_mod.Collation,
    param_indices: []usize, // 0-based parameter indices for WHERE pk IN (?, ?, ...)
    proj_slots: []usize,
    proj_names: [][]u8,
    proj_specs: []value_mod.TypeSpec,

    pub fn deinit(self: *PointInSelectPlan, allocator: std.mem.Allocator) void {
        allocator.free(self.table_name);
        allocator.free(self.param_indices);
        allocator.free(self.proj_slots);
        for (self.proj_names) |n| allocator.free(n);
        allocator.free(self.proj_names);
        allocator.free(self.proj_specs);
    }
};

pub const TypedPredOp = enum { eq, neq, lt, lte, gt, gte };

pub const TypedColPred = struct {
    col_slot: usize,
    op: TypedPredOp,
    rhs_const: Value,

    pub fn eval(self: *const TypedColPred, allocator: std.mem.Allocator, row: []const Value, coll: collation_mod.Collation) !bool {
        const lv = row[self.col_slot];
        if (lv.isNull() or self.rhs_const.isNull()) return false;
        // Fast unboxed i64 path (zero allocations!)
        if (lv == .integer and self.rhs_const == .integer) {
            const a = lv.integer;
            const b = self.rhs_const.integer;
            return switch (self.op) {
                .eq => a == b,
                .neq => a != b,
                .lt => a < b,
                .lte => a <= b,
                .gt => a > b,
                .gte => a >= b,
            };
        }
        const ord = try Value.compare(allocator, lv, self.rhs_const, coll);
        return switch (self.op) {
            .eq => ord == .eq,
            .neq => ord != .eq,
            .lt => ord == .lt,
            .lte => ord != .gt,
            .gt => ord == .gt,
            .gte => ord != .lt,
        };
    }

    pub fn deinit(self: *TypedColPred, allocator: std.mem.Allocator) void {
        self.rhs_const.deinit(allocator);
    }
};

pub const InsertPlan = struct {
    table_name: []u8,
    row_prefix: [11]u8,
    temporary: bool,
    num_table_cols: usize,
    col_specs: []value_mod.TypeSpec,
    col_not_null: []bool,
    col_colls: []collation_mod.Collation,
    pk_col_indices: []usize,
    // Maps table column slot -> either param index (0-based) or constant value
    sources: []InsertSource,

    pub const InsertSource = union(enum) {
        param: usize,
        constant: Value,
    };

    pub fn deinit(self: *InsertPlan, allocator: std.mem.Allocator) void {
        allocator.free(self.table_name);
        allocator.free(self.col_specs);
        allocator.free(self.col_not_null);
        allocator.free(self.col_colls);
        allocator.free(self.pk_col_indices);
        for (self.sources) |*s| {
            if (s.* == .constant) s.constant.deinit(allocator);
        }
        allocator.free(self.sources);
    }
};

pub const UpdatePkPlan = struct {
    table_name: []u8,
    row_prefix: [11]u8,
    temporary: bool,
    num_table_cols: usize,
    pk_col_idx: usize,
    pk_type_spec: value_mod.TypeSpec,
    pk_collation: collation_mod.Collation,
    pk_param_idx: usize,
    overwrites_all_non_pk: bool,
    col_specs: []value_mod.TypeSpec,
    col_not_null: []bool,
    col_sources: []UpdateSource,

    pub const UpdateSource = union(enum) {
        keep,
        param: usize,
        constant: Value,
    };

    pub fn deinit(self: *UpdatePkPlan, allocator: std.mem.Allocator) void {
        allocator.free(self.table_name);
        allocator.free(self.col_specs);
        allocator.free(self.col_not_null);
        for (self.col_sources) |*s| {
            if (s.* == .constant) s.constant.deinit(allocator);
        }
        allocator.free(self.col_sources);
    }
};

pub const DeletePkPlan = struct {
    table_name: []u8,
    row_prefix: [11]u8,
    temporary: bool,
    pk_type_spec: value_mod.TypeSpec,
    pk_collation: collation_mod.Collation,
    param_idx: usize,

    pub fn deinit(self: *DeletePkPlan, allocator: std.mem.Allocator) void {
        allocator.free(self.table_name);
    }
};

pub const CompiledPlan = union(enum) {
    point_select: PointSelectPlan,
    point_in_select: PointInSelectPlan,
    insert_plan: InsertPlan,
    update_pk: UpdatePkPlan,
    delete_pk: DeletePkPlan,
    none,

    pub fn deinit(self: *CompiledPlan, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .point_select => |*ps| ps.deinit(allocator),
            .point_in_select => |*pis| pis.deinit(allocator),
            .insert_plan => |*ip| ip.deinit(allocator),
            .update_pk => |*up| up.deinit(allocator),
            .delete_pk => |*dp| dp.deinit(allocator),
            .none => {},
        }
    }
};

/// Compiles a parsed statement into a cached fast-path `CompiledPlan` when eligible.
pub fn compilePlan(
    allocator: std.mem.Allocator,
    parsed: *const ast.ParsedStatement,
    catalog: *const Catalog,
    current_schema: []const u8,
) !CompiledPlan {
    if (parsed.stmt == .insert) {
        return compileInsertPlan(allocator, &parsed.stmt.insert, catalog, current_schema);
    }
    if (parsed.stmt == .update) {
        return compileUpdatePkPlan(allocator, &parsed.stmt.update, catalog, current_schema);
    }
    if (parsed.stmt == .delete) {
        return compileDeletePkPlan(allocator, &parsed.stmt.delete, catalog, current_schema);
    }
    if (parsed.stmt != .query) return .none;
    const q = parsed.stmt.query;
    if (q.ctes.len > 0 or q.body != .select) return .none;
    const sel = q.body.select;
    if (sel.distinct or sel.group_by.len > 0 or sel.having != null or sel.order_by.len > 0 or sel.limit != null or sel.offset != null or sel.locking.mode != .none) return .none;
    const fr = sel.from orelse return .none;
    if (fr.* != .table) return .none;
    const wh = sel.where orelse return .none;
    const is_eq = (wh.* == .binary and wh.binary.op == .eq);
    const is_in = (wh.* == .in_list and !wh.in_list.negated and wh.in_list.values.len > 0);
    if (!is_eq and !is_in) return .none;

    const canon = try Catalog.canonicalName(allocator, fr.table.schema, fr.table.name, current_schema);
    defer allocator.free(canon);
    const tbl = catalog.getTable(canon) orelse return .none;
    if (tbl.pk_columns.items.len != 1) return .none;

    const pk_name = tbl.pk_columns.items[0];
    const pk_idx = tbl.findColumnIndex(pk_name) orelse return .none;

    var param_idx_opt: ?usize = null;
    var in_params: std.ArrayList(usize) = .empty;
    errdefer in_params.deinit(allocator);

    if (is_eq) {
        if (wh.binary.left.* == .column_ref and std.ascii.eqlIgnoreCase(wh.binary.left.column_ref.column, pk_name) and wh.binary.right.* == .param) {
            if (wh.binary.right.param.index > 0) param_idx_opt = wh.binary.right.param.index - 1;
        } else if (wh.binary.right.* == .column_ref and std.ascii.eqlIgnoreCase(wh.binary.right.column_ref.column, pk_name) and wh.binary.left.* == .param) {
            if (wh.binary.left.param.index > 0) param_idx_opt = wh.binary.left.param.index - 1;
        }
        if (param_idx_opt == null) return .none;
    } else {
        if (wh.in_list.expr.* != .column_ref or !std.ascii.eqlIgnoreCase(wh.in_list.expr.column_ref.column, pk_name)) return .none;
        try in_params.ensureTotalCapacity(allocator, wh.in_list.values.len);
        for (wh.in_list.values) |ve| {
            if (ve.* != .param or ve.param.index == 0) {
                in_params.deinit(allocator);
                return .none;
            }
            in_params.appendAssumeCapacity(ve.param.index - 1);
        }
    }

    // Resolve all projected items directly to column slots
    var slots: std.ArrayList(usize) = .empty;
    errdefer slots.deinit(allocator);
    var names: std.ArrayList([]u8) = .empty;
    errdefer {
        for (names.items) |n| allocator.free(n);
        names.deinit(allocator);
    }
    var specs: std.ArrayList(value_mod.TypeSpec) = .empty;
    errdefer specs.deinit(allocator);

    for (sel.columns) |item| {
        switch (item) {
            .star, .qualified_star => {
                for (tbl.columns.items, 0..) |c, ci| {
                    try slots.append(allocator, ci);
                    try names.append(allocator, try allocator.dupe(u8, c.name));
                    try specs.append(allocator, c.type_spec);
                }
            },
            .expr => |ex| {
                if (ex.expr.* != .column_ref) {
                    in_params.deinit(allocator);
                    return .none;
                }
                const ci = tbl.findColumnIndex(ex.expr.column_ref.column) orelse {
                    in_params.deinit(allocator);
                    return .none;
                };
                try slots.append(allocator, ci);
                try names.append(allocator, try allocator.dupe(u8, ex.alias orelse tbl.columns.items[ci].name));
                try specs.append(allocator, tbl.columns.items[ci].type_spec);
            },
        }
    }

    if (is_in) {
        return .{ .point_in_select = .{
            .table_name = try allocator.dupe(u8, canon),
            .row_prefix = tbl.rowPrefix(),
            .num_table_cols = tbl.columns.items.len,
            .pk_col_idx = pk_idx,
            .pk_type_spec = tbl.columns.items[pk_idx].type_spec,
            .pk_collation = tbl.columns.items[pk_idx].effectiveCollation(tbl.default_collation, catalog.collation),
            .param_indices = try in_params.toOwnedSlice(allocator),
            .proj_slots = try slots.toOwnedSlice(allocator),
            .proj_names = try names.toOwnedSlice(allocator),
            .proj_specs = try specs.toOwnedSlice(allocator),
        } };
    }

    return .{ .point_select = .{
        .table_name = try allocator.dupe(u8, canon),
        .row_prefix = tbl.rowPrefix(),
        .num_table_cols = tbl.columns.items.len,
        .pk_col_idx = pk_idx,
        .pk_type_spec = tbl.columns.items[pk_idx].type_spec,
        .pk_collation = tbl.columns.items[pk_idx].effectiveCollation(tbl.default_collation, catalog.collation),
        .param_idx = param_idx_opt.?,
        .proj_slots = try slots.toOwnedSlice(allocator),
        .proj_names = try names.toOwnedSlice(allocator),
        .proj_specs = try specs.toOwnedSlice(allocator),
    } };
}

fn tableHasTriggersOrIndexesOrFks(catalog: *const Catalog, canon: []const u8, tbl: *const TableInfo) bool {
    if (tbl.foreign_keys.items.len > 0 or tbl.check_constraints.items.len > 0 or tbl.unique_constraints.items.len > 0) return true;
    for (tbl.columns.items) |c| {
        if (c.autoincrement or c.unique or c.check_sql != null) return true;
    }
    var iit = catalog.indexes.valueIterator();
    while (iit.next()) |idx| {
        if (std.ascii.eqlIgnoreCase(idx.table_name, canon)) return true;
    }
    var trit = catalog.triggers.valueIterator();
    while (trit.next()) |tr| {
        if (std.ascii.eqlIgnoreCase(tr.table_name, canon)) return true;
    }
    var tit = catalog.tables.valueIterator();
    while (tit.next()) |ot| {
        for (ot.foreign_keys.items) |fk| {
            if (std.ascii.eqlIgnoreCase(fk.ref_table, canon)) return true;
        }
    }
    return false;
}

fn compileInsertPlan(
    allocator: std.mem.Allocator,
    ins: *const ast.InsertStmt,
    catalog: *const Catalog,
    current_schema: []const u8,
) !CompiledPlan {
    if (ins.ctes.len > 0 or ins.replace or ins.ignore or ins.select != null or ins.default_values or ins.on_conflict != null or ins.returning.len > 0) return .none;
    if (ins.values.len != 1) return .none;
    const canon = try Catalog.canonicalName(allocator, ins.schema, ins.table, current_schema);
    defer allocator.free(canon);
    const tbl = catalog.getTable(canon) orelse return .none;
    if (tbl.pk_columns.items.len == 0 or tableHasTriggersOrIndexesOrFks(catalog, canon, tbl)) return .none;

    const ncols = tbl.columns.items.len;
    const vals = ins.values[0];
    if (vals.len != ncols) return .none;
    if (ins.columns.len != 0 and ins.columns.len != ncols) return .none;

    var plan_built = false;
    const sources = try allocator.alloc(InsertPlan.InsertSource, ncols);
    @memset(sources, .{ .constant = .null_val });
    defer if (!plan_built) {
        for (sources) |*s| if (s.* == .constant) s.constant.deinit(allocator);
        allocator.free(sources);
    };

    for (tbl.columns.items, 0..) |col, ci| {
        var src_pos: ?usize = if (ins.columns.len == 0) ci else null;
        if (ins.columns.len > 0) {
            for (ins.columns, 0..) |cn, j| {
                if (std.ascii.eqlIgnoreCase(cn, col.name)) {
                    src_pos = j;
                    break;
                }
            }
        }
        const sp = src_pos orelse return .none;
        const expr = vals[sp];
        switch (expr.*) {
            .param => |p| {
                if (p.index == 0) return .none;
                sources[ci] = .{ .param = p.index - 1 };
            },
            .int_lit => |v| sources[ci] = .{ .constant = .{ .integer = v } },
            .float_lit => |v| sources[ci] = .{ .constant = .{ .real = v.val } },
            .unary => |u| {
                if (u.op == .neg and u.operand.* == .int_lit) {
                    sources[ci] = .{ .constant = .{ .integer = -u.operand.int_lit } };
                } else if (u.op == .neg and u.operand.* == .float_lit) {
                    sources[ci] = .{ .constant = .{ .real = -u.operand.float_lit.val } };
                } else return .none;
            },
            .string_lit => |v| sources[ci] = .{ .constant = .{ .text = try allocator.dupe(u8, v) } },
            .bool_lit => |v| sources[ci] = .{ .constant = .{ .boolean = v } },
            .null_lit => sources[ci] = .{ .constant = .null_val },
            else => return .none,
        }
    }

    const col_specs = try allocator.alloc(value_mod.TypeSpec, ncols);
    defer if (!plan_built) allocator.free(col_specs);
    const col_nn = try allocator.alloc(bool, ncols);
    defer if (!plan_built) allocator.free(col_nn);
    const col_colls = try allocator.alloc(collation_mod.Collation, ncols);
    defer if (!plan_built) allocator.free(col_colls);
    for (tbl.columns.items, 0..) |c, i| {
        col_specs[i] = c.type_spec;
        col_nn[i] = c.not_null or c.primary_key;
        col_colls[i] = c.effectiveCollation(tbl.default_collation, catalog.collation);
    }

    const pk_idxs = try allocator.alloc(usize, tbl.pk_columns.items.len);
    defer if (!plan_built) allocator.free(pk_idxs);
    for (tbl.pk_columns.items, 0..) |pkn, i| {
        pk_idxs[i] = tbl.findColumnIndex(pkn) orelse return .none;
    }

    const tbl_dup = try allocator.dupe(u8, canon);
    plan_built = true;
    return .{ .insert_plan = .{
        .table_name = tbl_dup,
        .row_prefix = tbl.rowPrefix(),
        .temporary = tbl.temporary,
        .num_table_cols = ncols,
        .col_specs = col_specs,
        .col_not_null = col_nn,
        .col_colls = col_colls,
        .pk_col_indices = pk_idxs,
        .sources = sources,
    } };
}

fn compileUpdatePkPlan(
    allocator: std.mem.Allocator,
    upd: *const ast.UpdateStmt,
    catalog: *const Catalog,
    current_schema: []const u8,
) !CompiledPlan {
    if (upd.ctes.len > 0 or upd.from != null or upd.returning.len > 0 or upd.order_by.len > 0 or upd.limit != null or upd.offset != null) return .none;
    if (upd.assignments.len == 0) return .none;
    const wh = upd.where orelse return .none;
    if (wh.* != .binary or wh.binary.op != .eq) return .none;

    const canon = try Catalog.canonicalName(allocator, upd.schema, upd.table, current_schema);
    defer allocator.free(canon);
    const tbl = catalog.getTable(canon) orelse return .none;
    if (tbl.pk_columns.items.len != 1 or tableHasTriggersOrIndexesOrFks(catalog, canon, tbl)) return .none;

    const pk_name = tbl.pk_columns.items[0];
    const pk_idx = tbl.findColumnIndex(pk_name) orelse return .none;

    var pk_param_opt: ?usize = null;
    if (wh.binary.left.* == .column_ref and std.ascii.eqlIgnoreCase(wh.binary.left.column_ref.column, pk_name) and wh.binary.right.* == .param) {
        if (wh.binary.right.param.index > 0) pk_param_opt = wh.binary.right.param.index - 1;
    } else if (wh.binary.right.* == .column_ref and std.ascii.eqlIgnoreCase(wh.binary.right.column_ref.column, pk_name) and wh.binary.left.* == .param) {
        if (wh.binary.left.param.index > 0) pk_param_opt = wh.binary.left.param.index - 1;
    }
    const pk_param_idx = pk_param_opt orelse return .none;

    const ncols = tbl.columns.items.len;
    var plan_built = false;
    const col_sources = try allocator.alloc(UpdatePkPlan.UpdateSource, ncols);
    @memset(col_sources, .keep);
    defer if (!plan_built) {
        for (col_sources) |*s| if (s.* == .constant) s.constant.deinit(allocator);
        allocator.free(col_sources);
    };

    for (upd.assignments) |asgn| {
        const ci = tbl.findColumnIndex(asgn.column) orelse return .none;
        if (ci == pk_idx) return .none; // PK modification needs delete+insert path in full executor
        if (col_sources[ci] == .constant) {
            col_sources[ci].constant.deinit(allocator);
            col_sources[ci] = .keep;
        }
        switch (asgn.value.*) {
            .param => |p| {
                if (p.index == 0) return .none;
                col_sources[ci] = .{ .param = p.index - 1 };
            },
            .int_lit => |v| col_sources[ci] = .{ .constant = .{ .integer = v } },
            .float_lit => |v| col_sources[ci] = .{ .constant = .{ .real = v.val } },
            .unary => |u| {
                if (u.op == .neg and u.operand.* == .int_lit) {
                    col_sources[ci] = .{ .constant = .{ .integer = -u.operand.int_lit } };
                } else if (u.op == .neg and u.operand.* == .float_lit) {
                    col_sources[ci] = .{ .constant = .{ .real = -u.operand.float_lit.val } };
                } else return .none;
            },
            .string_lit => |v| col_sources[ci] = .{ .constant = .{ .text = try allocator.dupe(u8, v) } },
            .bool_lit => |v| col_sources[ci] = .{ .constant = .{ .boolean = v } },
            .null_lit => col_sources[ci] = .{ .constant = .null_val },
            else => return .none,
        }
    }

    var overwrites_all = true;
    for (0..ncols) |ci| {
        if (ci != pk_idx and col_sources[ci] == .keep) {
            overwrites_all = false;
            break;
        }
    }

    const col_specs = try allocator.alloc(value_mod.TypeSpec, ncols);
    defer if (!plan_built) allocator.free(col_specs);
    const col_nn = try allocator.alloc(bool, ncols);
    defer if (!plan_built) allocator.free(col_nn);
    for (tbl.columns.items, 0..) |c, i| {
        col_specs[i] = c.type_spec;
        col_nn[i] = c.not_null or c.primary_key;
    }

    const tbl_dup = try allocator.dupe(u8, canon);
    plan_built = true;
    return .{ .update_pk = .{
        .table_name = tbl_dup,
        .row_prefix = tbl.rowPrefix(),
        .temporary = tbl.temporary,
        .num_table_cols = ncols,
        .pk_col_idx = pk_idx,
        .pk_type_spec = tbl.columns.items[pk_idx].type_spec,
        .pk_collation = tbl.columns.items[pk_idx].effectiveCollation(tbl.default_collation, catalog.collation),
        .pk_param_idx = pk_param_idx,
        .overwrites_all_non_pk = overwrites_all,
        .col_specs = col_specs,
        .col_not_null = col_nn,
        .col_sources = col_sources,
    } };
}

fn compileDeletePkPlan(
    allocator: std.mem.Allocator,
    del: *const ast.DeleteStmt,
    catalog: *const Catalog,
    current_schema: []const u8,
) !CompiledPlan {
    if (del.ctes.len > 0 or del.from != null or del.targets.len > 0 or del.returning.len > 0 or del.order_by.len > 0 or del.limit != null) return .none;
    const wh = del.where orelse return .none;
    if (wh.* != .binary or wh.binary.op != .eq) return .none;

    const canon = try Catalog.canonicalName(allocator, del.schema, del.table, current_schema);
    defer allocator.free(canon);
    const tbl = catalog.getTable(canon) orelse return .none;
    if (tbl.pk_columns.items.len != 1 or tableHasTriggersOrIndexesOrFks(catalog, canon, tbl)) return .none;

    const pk_name = tbl.pk_columns.items[0];
    const pk_idx = tbl.findColumnIndex(pk_name) orelse return .none;
    var param_idx_opt: ?usize = null;
    if (wh.binary.left.* == .column_ref and std.ascii.eqlIgnoreCase(wh.binary.left.column_ref.column, pk_name) and wh.binary.right.* == .param) {
        if (wh.binary.right.param.index > 0) param_idx_opt = wh.binary.right.param.index - 1;
    } else if (wh.binary.right.* == .column_ref and std.ascii.eqlIgnoreCase(wh.binary.right.column_ref.column, pk_name) and wh.binary.left.* == .param) {
        if (wh.binary.left.param.index > 0) param_idx_opt = wh.binary.left.param.index - 1;
    }
    const param_idx = param_idx_opt orelse return .none;

    return .{ .delete_pk = .{
        .table_name = try allocator.dupe(u8, canon),
        .row_prefix = tbl.rowPrefix(),
        .temporary = tbl.temporary,
        .pk_type_spec = tbl.columns.items[pk_idx].type_spec,
        .pk_collation = tbl.columns.items[pk_idx].effectiveCollation(tbl.default_collation, catalog.collation),
        .param_idx = param_idx,
    } };
}

fn encodeSinglePkKeyStack(
    allocator: std.mem.Allocator,
    row_prefix: *const [11]u8,
    pk_collation: collation_mod.Collation,
    coerced: Value,
    stack_buf: *[128]u8,
    heap_buf: *std.ArrayList(u8),
) ![]const u8 {
    if (coerced == .integer) {
        @memcpy(stack_buf[0..11], row_prefix);
        stack_buf[11] = 0x01; // integer tag (matches value.appendClusteredValue)
        const enc_u: u64 = @as(u64, @bitCast(coerced.integer)) ^ (@as(u64, 1) << 63);
        std.mem.writeInt(u64, stack_buf[12..20], enc_u, .big);
        return stack_buf[0..20];
    }
    try heap_buf.appendSlice(allocator, row_prefix);
    try value_mod.appendClusteredValue(heap_buf, allocator, coerced, pk_collation);
    return heap_buf.items;
}

fn buildInsertKeyAndRow(
    allocator: std.mem.Allocator,
    plan: *const InsertPlan,
    params: []const Value,
    dialect: value_mod.Dialect,
    stack_key: *[128]u8,
    heap_key: *std.ArrayList(u8),
    row_buf: *value_mod.StackOrHeapBuf,
) ![]const u8 {
    var stack_refs: [32]value_mod.CoercedRef = undefined;
    var heap_refs: []value_mod.CoercedRef = &.{};
    const refs: []value_mod.CoercedRef = if (plan.num_table_cols <= stack_refs.len)
        stack_refs[0..plan.num_table_cols]
    else blk: {
        heap_refs = try allocator.alloc(value_mod.CoercedRef, plan.num_table_cols);
        break :blk heap_refs;
    };
    @memset(refs, .{ .val = .null_val, .owned = false });
    defer {
        for (refs) |*r| r.deinit(allocator);
        if (heap_refs.len > 0) allocator.free(heap_refs);
    }

    for (plan.sources, 0..) |src, i| {
        const raw_v = switch (src) {
            .param => |pi| if (pi < params.len) params[pi] else return error.MissingParameter,
            .constant => |cv| cv,
        };
        if (raw_v.isNull()) {
            if (plan.col_not_null[i]) return error.NotNullConstraintViolation;
            refs[i] = .{ .val = .null_val, .owned = false };
        } else {
            refs[i] = try value_mod.coerceForColumnBorrowed(allocator, raw_v, plan.col_specs[i], dialect);
        }
        try value_mod.appendValueStack(row_buf, allocator, refs[i].val);
    }

    if (plan.pk_col_indices.len == 1) {
        const pi = plan.pk_col_indices[0];
        return encodeSinglePkKeyStack(allocator, &plan.row_prefix, plan.col_colls[pi], refs[pi].val, stack_key, heap_key);
    }
    try heap_key.appendSlice(allocator, &plan.row_prefix);
    for (plan.pk_col_indices) |pi| {
        try value_mod.appendClusteredValue(heap_key, allocator, refs[pi].val, plan.col_colls[pi]);
    }
    return heap_key.items;
}

/// Zero-overlay direct implicit-tx INSERT: encodes key + row on stack, checks existence via
/// lock-free reader_slot, and writes directly via linearizable `lsm.writeInsertUnique`!
pub fn execInsertPlanDirect(
    allocator: std.mem.Allocator,
    plan: *const InsertPlan,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
) !ExecResult {
    var stack_key: [128]u8 = undefined;
    var heap_key: std.ArrayList(u8) = .empty;
    defer heap_key.deinit(allocator);
    var row_buf = value_mod.StackOrHeapBuf{};
    defer row_buf.deinit(allocator);

    const key_slice = try buildInsertKeyAndRow(allocator, plan, params, dialect, &stack_key, &heap_key, &row_buf);

    if (try lsm.existsWithSlot(key_slice, snap, reader_slot)) {
        return error.PrimaryKeyViolation;
    }

    _ = try lsm.writeInsertUnique(key_slice, row_buf.slice(), plan.temporary, snap);

    var res = ExecResult.init(allocator);
    res.affected_rows = 1;
    return res;
}

pub fn execInsertPlan(
    allocator: std.mem.Allocator,
    plan: *const InsertPlan,
    overlay: *TxOverlay,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
) !ExecResult {
    var stack_key: [128]u8 = undefined;
    var heap_key: std.ArrayList(u8) = .empty;
    defer heap_key.deinit(allocator);
    var row_buf = value_mod.StackOrHeapBuf{};
    defer row_buf.deinit(allocator);

    const key_slice = try buildInsertKeyAndRow(allocator, plan, params, dialect, &stack_key, &heap_key, &row_buf);

    if (try overlay.existsWithSlot(lsm, snap, key_slice, reader_slot)) {
        return error.PrimaryKeyViolation;
    }

    try overlay.put(key_slice, row_buf.slice(), plan.temporary);

    var res = ExecResult.init(allocator);
    res.affected_rows = 1;
    return res;
}

fn encodePatchedUpdateRow(
    allocator: std.mem.Allocator,
    plan: *const UpdatePkPlan,
    pk_val: Value,
    old_bytes_opt: ?[]const u8,
    params: []const Value,
    dialect: value_mod.Dialect,
    row_buf: *value_mod.StackOrHeapBuf,
) !void {
    if (plan.overwrites_all_non_pk) {
        for (0..plan.num_table_cols) |col| {
            if (col == plan.pk_col_idx) {
                try value_mod.appendValueStack(row_buf, allocator, pk_val);
                continue;
            }
            const raw_v = switch (plan.col_sources[col]) {
                .param => |pi| if (pi < params.len) params[pi] else return error.MissingParameter,
                .constant => |cv| cv,
                .keep => unreachable,
            };
            if (raw_v.isNull()) {
                if (plan.col_not_null[col]) return error.NotNullConstraintViolation;
                try row_buf.appendByte(allocator, 0);
            } else {
                var coerced = try value_mod.coerceForColumnBorrowed(allocator, raw_v, plan.col_specs[col], dialect);
                defer coerced.deinit(allocator);
                try value_mod.appendValueStack(row_buf, allocator, coerced.val);
            }
        }
        return;
    }

    const old_bytes = old_bytes_opt.?;
    var pos: usize = 0;
    for (0..plan.num_table_cols) |col| {
        const clen: usize = if (pos < old_bytes.len) try value_mod.skipEncodedValue(old_bytes[pos..]) else 0;
        switch (plan.col_sources[col]) {
            .keep => {
                if (clen > 0) {
                    try row_buf.appendSlice(allocator, old_bytes[pos .. pos + clen]);
                } else {
                    try row_buf.appendByte(allocator, 0);
                }
            },
            .param, .constant => {
                const raw_v = switch (plan.col_sources[col]) {
                    .param => |pi| if (pi < params.len) params[pi] else return error.MissingParameter,
                    .constant => |cv| cv,
                    .keep => unreachable,
                };
                if (raw_v.isNull()) {
                    if (plan.col_not_null[col]) return error.NotNullConstraintViolation;
                    try row_buf.appendByte(allocator, 0);
                } else {
                    var coerced = try value_mod.coerceForColumnBorrowed(allocator, raw_v, plan.col_specs[col], dialect);
                    defer coerced.deinit(allocator);
                    try value_mod.appendValueStack(row_buf, allocator, coerced.val);
                }
            },
        }
        pos += clen;
    }
}

/// Zero-overlay direct implicit-tx PK UPDATE: skips row decoding completely when overwriting
/// all non-PK columns, or patches untouched columns in binary under a 64-way striped mutex!
pub fn execUpdatePkDirect(
    allocator: std.mem.Allocator,
    plan: *const UpdatePkPlan,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
    update_stripes: *[64]std.Io.Mutex,
    io: std.Io,
) !ExecResult {
    var res = ExecResult.init(allocator);
    if (plan.pk_param_idx >= params.len) return error.MissingParameter;
    const pv = params[plan.pk_param_idx];
    if (pv.isNull()) return res;

    var pk_coerced = value_mod.coerceForColumnBorrowed(allocator, pv, plan.pk_type_spec, dialect) catch return res;
    defer pk_coerced.deinit(allocator);

    var stack_key: [128]u8 = undefined;
    var heap_key: std.ArrayList(u8) = .empty;
    defer heap_key.deinit(allocator);
    const key_slice = try encodeSinglePkKeyStack(allocator, &plan.row_prefix, plan.pk_collation, pk_coerced.val, &stack_key, &heap_key);

    var row_buf = value_mod.StackOrHeapBuf{};
    defer row_buf.deinit(allocator);

    if (plan.overwrites_all_non_pk) {
        if (!try lsm.existsWithSlot(key_slice, snap, reader_slot)) return res;
        try encodePatchedUpdateRow(allocator, plan, pk_coerced.val, null, params, dialect, &row_buf);
        const muts = [_]lsm_mod.Mutation{.{
            .op_type = .value,
            .key = key_slice,
            .value = row_buf.slice(),
            .no_wal = plan.temporary,
        }};
        _ = try lsm.writeBatch(&muts);
        res.affected_rows = 1;
        return res;
    }

    // Partial-column update: linearize RMW per key via 64-way striped mutex (zero heap allocs!)
    const sidx = @as(usize, @truncate(std.hash.Wyhash.hash(0, key_slice))) & 63;
    update_stripes[sidx].lockUncancelable(io);
    defer update_stripes[sidx].unlock(io);

    const latest = lsm.currentSequence();
    var pinned = (try lsm.getPinnedWithSlot(allocator, key_slice, latest, reader_slot)) orelse return res;
    defer pinned.release();

    try encodePatchedUpdateRow(allocator, plan, pk_coerced.val, pinned.value, params, dialect, &row_buf);
    const muts = [_]lsm_mod.Mutation{.{
        .op_type = .value,
        .key = key_slice,
        .value = row_buf.slice(),
        .no_wal = plan.temporary,
    }};
    _ = try lsm.writeBatch(&muts);
    res.affected_rows = 1;
    return res;
}

fn acquireRowLockStack(
    allocator: std.mem.Allocator,
    lock_mgr: *locking.LockManager,
    owner_locks: *locking.OwnerLocks,
    key_slice: []const u8,
) !void {
    var stack_rk: [132]u8 = undefined;
    if (4 + key_slice.len <= stack_rk.len) {
        @memcpy(stack_rk[0..4], "row:");
        @memcpy(stack_rk[4 .. 4 + key_slice.len], key_slice);
        _ = try lock_mgr.acquire(owner_locks, stack_rk[0 .. 4 + key_slice.len], .exclusive, .wait);
        return;
    }
    const heap_rk = try allocator.alloc(u8, 4 + key_slice.len);
    defer allocator.free(heap_rk);
    @memcpy(heap_rk[0..4], "row:");
    @memcpy(heap_rk[4..], key_slice);
    _ = try lock_mgr.acquire(owner_locks, heap_rk, .exclusive, .wait);
}

/// Fast explicit-tx PK UPDATE writing directly into `TxOverlay` with stack row lock & binary row patching
/// (skips full SQL Executor, decodeRow, evalExpr, and encodeRow!).
pub fn execUpdatePkOverlay(
    allocator: std.mem.Allocator,
    plan: *const UpdatePkPlan,
    overlay: *TxOverlay,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
    lock_mgr: *locking.LockManager,
    owner_locks: *locking.OwnerLocks,
) !ExecResult {
    var res = ExecResult.init(allocator);
    if (plan.pk_param_idx >= params.len) return error.MissingParameter;
    const pv = params[plan.pk_param_idx];
    if (pv.isNull()) return res;

    var pk_coerced = value_mod.coerceForColumnBorrowed(allocator, pv, plan.pk_type_spec, dialect) catch return res;
    defer pk_coerced.deinit(allocator);

    var stack_key: [128]u8 = undefined;
    var heap_key: std.ArrayList(u8) = .empty;
    defer heap_key.deinit(allocator);
    const key_slice = try encodeSinglePkKeyStack(allocator, &plan.row_prefix, plan.pk_collation, pk_coerced.val, &stack_key, &heap_key);

    try acquireRowLockStack(allocator, lock_mgr, owner_locks, key_slice);

    var row_buf = value_mod.StackOrHeapBuf{};
    defer row_buf.deinit(allocator);

    if (plan.overwrites_all_non_pk) {
        if (!try overlay.existsWithSlot(lsm, snap, key_slice, reader_slot)) return res;
        try encodePatchedUpdateRow(allocator, plan, pk_coerced.val, null, params, dialect, &row_buf);
        try overlay.put(key_slice, row_buf.slice(), plan.temporary);
        res.affected_rows = 1;
        return res;
    }

    var pinned = (try overlay.getPinnedWithSlot(allocator, lsm, snap, key_slice, reader_slot)) orelse return res;
    defer pinned.release();

    try encodePatchedUpdateRow(allocator, plan, pk_coerced.val, pinned.value, params, dialect, &row_buf);
    try overlay.put(key_slice, row_buf.slice(), plan.temporary);
    res.affected_rows = 1;
    return res;
}

pub fn execDeletePkDirect(
    allocator: std.mem.Allocator,
    plan: *const DeletePkPlan,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
) !ExecResult {
    var res = ExecResult.init(allocator);
    if (plan.param_idx >= params.len) return error.MissingParameter;
    const pv = params[plan.param_idx];
    if (pv.isNull()) return res;

    var coerced = value_mod.coerceForColumnBorrowed(allocator, pv, plan.pk_type_spec, dialect) catch return res;
    defer coerced.deinit(allocator);

    var stack_key: [128]u8 = undefined;
    var heap_key: std.ArrayList(u8) = .empty;
    defer heap_key.deinit(allocator);
    const key_slice = try encodeSinglePkKeyStack(allocator, &plan.row_prefix, plan.pk_collation, coerced.val, &stack_key, &heap_key);

    if (try lsm.existsWithSlot(key_slice, snap, reader_slot)) {
        const muts = [_]lsm_mod.Mutation{.{
            .op_type = .delete,
            .key = key_slice,
            .no_wal = plan.temporary,
        }};
        _ = try lsm.writeBatch(&muts);
        res.affected_rows = 1;
    }
    return res;
}

pub fn execDeletePkPlan(
    allocator: std.mem.Allocator,
    plan: *const DeletePkPlan,
    overlay: *TxOverlay,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
    lock_mgr: ?*locking.LockManager,
    owner_locks: ?*locking.OwnerLocks,
) !ExecResult {
    var res = ExecResult.init(allocator);
    if (plan.param_idx >= params.len) return error.MissingParameter;
    const pv = params[plan.param_idx];
    if (pv.isNull()) return res;

    var coerced = value_mod.coerceForColumnBorrowed(allocator, pv, plan.pk_type_spec, dialect) catch return res;
    defer coerced.deinit(allocator);

    var stack_key: [128]u8 = undefined;
    var heap_key: std.ArrayList(u8) = .empty;
    defer heap_key.deinit(allocator);
    const key_slice = try encodeSinglePkKeyStack(allocator, &plan.row_prefix, plan.pk_collation, coerced.val, &stack_key, &heap_key);

    if (lock_mgr) |lm| {
        if (owner_locks) |ol| try acquireRowLockStack(allocator, lm, ol, key_slice);
    }

    if (try overlay.existsWithSlot(lsm, snap, key_slice, reader_slot)) {
        try overlay.delete(key_slice, plan.temporary);
        res.affected_rows = 1;
    }
    return res;
}

fn encodePointKeyStack(
    allocator: std.mem.Allocator,
    plan: *const PointSelectPlan,
    coerced: Value,
    stack_buf: *[128]u8,
    heap_buf: *std.ArrayList(u8),
) ![]const u8 {
    // Fast zero-alloc stack path for integer PKs (11-byte prefix + 1-byte tag 0x01 + 8-byte big-endian)
    if (coerced == .integer) {
        @memcpy(stack_buf[0..11], &plan.row_prefix);
        stack_buf[11] = 0x01; // integer tag (matches value.appendClusteredValue)
        const enc_u: u64 = @as(u64, @bitCast(coerced.integer)) ^ (@as(u64, 1) << 63);
        std.mem.writeInt(u64, stack_buf[12..20], enc_u, .big);
        return stack_buf[0..20];
    }
    try heap_buf.appendSlice(allocator, &plan.row_prefix);
    try value_mod.appendClusteredValue(heap_buf, allocator, coerced, plan.pk_collation);
    return heap_buf.items;
}

/// Adaptive 8-bit LSD radix sort for `u64` keys (skips any byte where all keys match;
/// branchless O(N) -> ~3.5us for 1,000 keys vs ~40us for `std.sort.pdq`!).
fn radixSortU64(keys: []u64, scratch: []u64) void {
    const n = keys.len;
    if (n <= 48) {
        std.sort.pdq(u64, keys, {}, std.sort.asc(u64));
        return;
    }
    var or_diff: u64 = 0;
    const base = keys[0];
    for (keys[1..]) |k| or_diff |= (k ^ base);
    if (or_diff == 0) return;

    var src = keys;
    var dst = scratch[0..n];
    var shift: u6 = 0;
    var passes: usize = 0;
    while (true) {
        const mask: u64 = @as(u64, 0xFF) << shift;
        if ((or_diff & mask) != 0) {
            var counts: [256]u32 = @splat(0);
            for (src) |k| counts[@intCast((k >> shift) & 0xFF)] += 1;
            var sum: u32 = 0;
            for (&counts) |*c| {
                const v = c.*;
                c.* = sum;
                sum += v;
            }
            for (src) |k| {
                const b: usize = @intCast((k >> shift) & 0xFF);
                dst[counts[b]] = k;
                counts[b] += 1;
            }
            const tmp = src;
            src = dst;
            dst = tmp;
            passes += 1;
        }
        if (shift == 56) break;
        shift += 8;
    }
    if ((passes & 1) == 1) {
        @memcpy(keys, src);
    }
}

/// Zero-allocation batched `WHERE pk IN (?, ?, ...)` execution writing directly into caller-owned `out_rows`.
/// Uses adaptive radix sort + 32-wide pipelined `multiVisitSortedIntKeysWithSlot` (1-cache-line `ZFB1` direct lookup,
/// 40MB SLC-resident hot index, and in-place Value reuse -> 0 malloc / 0 free per query!).
pub fn execPointInSelectInto(
    allocator: std.mem.Allocator,
    plan: *const PointInSelectPlan,
    overlay: *const TxOverlay,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
    out_rows: [][]Value,
) !usize {
    if (plan.pk_type_spec.col_type == .integer and plan.pk_type_spec.logical_type != .boolean and overlay.writes.items.len == 0) {
        const nkeys = plan.param_indices.len;
        var stack_enc_u64: [1024]u64 = undefined;
        const heap_enc_u64: ?[]u64 = if (nkeys > stack_enc_u64.len) try allocator.alloc(u64, nkeys) else null;
        defer if (heap_enc_u64) |hk| allocator.free(hk);
        const enc_u64: []u64 = heap_enc_u64 orelse stack_enc_u64[0..nkeys];

        var count: usize = 0;
        for (plan.param_indices) |pidx| {
            if (pidx >= params.len) return error.MissingParameter;
            const pv = params[pidx];
            if (pv == .integer) {
                enc_u64[count] = @as(u64, @bitCast(pv.integer)) ^ (@as(u64, 1) << 63);
                count += 1;
                continue;
            }
            if (pv.isNull()) continue;
            var coerced = value_mod.coerceForColumnBorrowed(allocator, pv, plan.pk_type_spec, dialect) catch continue;
            defer coerced.deinit(allocator);
            if (coerced.val == .integer) {
                enc_u64[count] = @as(u64, @bitCast(coerced.val.integer)) ^ (@as(u64, 1) << 63);
                count += 1;
            }
        }
        const ks = enc_u64[0..count];
        if (ks.len > 1) {
            var stack_scratch: [1024]u64 = undefined;
            const heap_scratch: ?[]u64 = if (ks.len > stack_scratch.len) try allocator.alloc(u64, ks.len) else null;
            defer if (heap_scratch) |hs| allocator.free(hs);
            radixSortU64(ks, heap_scratch orelse stack_scratch[0..ks.len]);
        }

        // In-place deduplication (0 extra buffers!)
        var ucount: usize = 0;
        if (ks.len > 0) {
            ucount = 1;
            var prev_k = ks[0];
            for (ks[1..]) |k| {
                if (k != prev_k) {
                    ks[ucount] = k;
                    ucount += 1;
                    prev_k = k;
                }
            }
        }

        var prefix12: [12]u8 = undefined;
        @memcpy(prefix12[0..11], &plan.row_prefix);
        prefix12[11] = 0x01;

        const fast_2int = (plan.num_table_cols == 2 and plan.proj_slots.len == 2 and plan.proj_slots[0] == 0 and plan.proj_slots[1] == 1);
        const DecodeCtx = struct {
            allocator: std.mem.Allocator,
            num_table_cols: usize,
            proj_slots: []const usize,
            out_rows: [][]Value,
            fast_2int: bool,
            written: usize = 0,

            fn onFound(c: *@This(), val_bytes: []const u8) !void {
                if (c.written >= c.out_rows.len) return error.BufferTooSmall;
                const dst = c.out_rows[c.written];
                if (c.fast_2int and val_bytes.len == 18 and val_bytes[0] == 1 and val_bytes[9] == 1 and
                    dst[0] != .text and dst[0] != .blob and dst[1] != .text and dst[1] != .blob)
                {
                    dst[0] = .{ .integer = std.mem.readInt(i64, val_bytes[1..9], .little) };
                    dst[1] = .{ .integer = std.mem.readInt(i64, val_bytes[10..18], .little) };
                    c.written += 1;
                    return;
                }
                try value_mod.decodeRowProjectedReuse(c.allocator, val_bytes, c.num_table_cols, c.proj_slots, dst);
                c.written += 1;
            }
        };

        var dctx = DecodeCtx{
            .allocator = allocator,
            .num_table_cols = plan.num_table_cols,
            .proj_slots = plan.proj_slots,
            .out_rows = out_rows,
            .fast_2int = fast_2int,
        };
        try lsm.multiVisitSortedIntKeysWithSlot(allocator, prefix12, ks[0..ucount], snap, reader_slot, &dctx, DecodeCtx.onFound);
        return dctx.written;
    }

    // Variable-length / non-integer PK fast path (`VARCHAR`, `TEXT`, `UUID`, etc.) when overlay is clean:
    // encode into a single contiguous arena, sort & dedup lexicographically (0 StringHashMap!), and run 16-wide pipelined visit!
    if (overlay.writes.items.len == 0) {
        var key_arena: std.ArrayList(u8) = .empty;
        defer key_arena.deinit(allocator);
        var spans: std.ArrayList(struct { off: u32, len: u32 }) = .empty;
        defer spans.deinit(allocator);
        try spans.ensureTotalCapacity(allocator, plan.param_indices.len);

        var stack_key: [128]u8 = undefined;
        var heap_key: std.ArrayList(u8) = .empty;
        defer heap_key.deinit(allocator);
        for (plan.param_indices) |pidx| {
            if (pidx >= params.len) return error.MissingParameter;
            const pv = params[pidx];
            if (pv.isNull()) continue;
            var coerced = value_mod.coerceForColumnBorrowed(allocator, pv, plan.pk_type_spec, dialect) catch continue;
            defer coerced.deinit(allocator);
            heap_key.clearRetainingCapacity();
            const ks = try encodeSinglePkKeyStack(allocator, &plan.row_prefix, plan.pk_collation, coerced.val, &stack_key, &heap_key);
            const off: u32 = @intCast(key_arena.items.len);
            try key_arena.appendSlice(allocator, ks);
            spans.appendAssumeCapacity(.{ .off = off, .len = @intCast(ks.len) });
        }

        if (spans.items.len == 0) return 0;
        const key_slices = try allocator.alloc([]const u8, spans.items.len);
        defer allocator.free(key_slices);
        for (spans.items, 0..) |sp, i| {
            key_slices[i] = key_arena.items[sp.off .. sp.off + sp.len];
        }
        if (key_slices.len > 1) {
            const Cmp = struct {
                fn lt(_: void, a: []const u8, b: []const u8) bool {
                    return std.mem.order(u8, a, b) == .lt;
                }
            };
            std.sort.pdq([]const u8, key_slices, {}, Cmp.lt);
        }
        var ucount: usize = 1;
        for (key_slices[1..]) |ks| {
            if (!std.mem.eql(u8, ks, key_slices[ucount - 1])) {
                key_slices[ucount] = ks;
                ucount += 1;
            }
        }

        const VarDecodeCtx = struct {
            allocator: std.mem.Allocator,
            num_table_cols: usize,
            proj_slots: []const usize,
            out_rows: [][]Value,
            written: usize = 0,

            fn onFound(c: *@This(), val_bytes: []const u8) !void {
                if (c.written >= c.out_rows.len) return error.BufferTooSmall;
                try value_mod.decodeRowProjectedReuse(c.allocator, val_bytes, c.num_table_cols, c.proj_slots, c.out_rows[c.written]);
                c.written += 1;
            }
        };
        var vctx = VarDecodeCtx{
            .allocator = allocator,
            .num_table_cols = plan.num_table_cols,
            .proj_slots = plan.proj_slots,
            .out_rows = out_rows,
        };
        try lsm.multiVisitSortedVarKeysWithSlot(allocator, key_slices[0..ucount], snap, reader_slot, &vctx, VarDecodeCtx.onFound);
        return vctx.written;
    }

    // Fallback: reuse execPointInSelectPlan
    var res = try execPointInSelectPlan(allocator, plan, overlay, lsm, snap, params, dialect, reader_slot);
    defer res.deinit();
    if (res.rows.items.len > out_rows.len) return error.BufferTooSmall;
    for (res.rows.items, 0..) |row, ri| {
        if (out_rows[ri].len < row.len) return error.BufferTooSmall;
        for (row, 0..) |*v, ci| {
            out_rows[ri][ci].deinit(allocator);
            out_rows[ri][ci] = v.*;
            v.* = .null_val;
        }
    }
    return res.rows.items.len;
}

/// Executes a compiled parameterized `WHERE pk IN (?, ?, ...)` multi-key lookup directly
/// with batched 2-stage pipelined `multiVisitSorted20BKeysWithSlot` (lock-free reader_slot,
/// monotonic SSTable cursor, and zero-refcount `BlockCache.visitBlock`)!
pub fn execPointInSelectPlan(
    allocator: std.mem.Allocator,
    plan: *const PointInSelectPlan,
    overlay: *const TxOverlay,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
) !ExecResult {
    var res = ExecResult.init(allocator);
    errdefer res.deinit();
    try res.columns.ensureTotalCapacity(allocator, plan.proj_names.len);
    for (plan.proj_names, 0..) |nm, i| {
        try res.addColumn(nm, plan.proj_specs[i]);
    }
    try res.rows.ensureTotalCapacity(allocator, plan.param_indices.len);

    // Fast path for integer PKs (any batch size: stack for <= 1024, heap for > 1024): sort & deduplicate + 2-stage pipelined visit!
    if (plan.pk_type_spec.col_type == .integer and plan.pk_type_spec.logical_type != .boolean) {
        const nkeys = plan.param_indices.len;
        var stack_int_keys: [1024]i64 = undefined;
        const heap_int_keys: ?[]i64 = if (nkeys > stack_int_keys.len) try allocator.alloc(i64, nkeys) else null;
        defer if (heap_int_keys) |hk| allocator.free(hk);
        const int_keys: []i64 = heap_int_keys orelse stack_int_keys[0..nkeys];

        var count: usize = 0;
        for (plan.param_indices) |pidx| {
            if (pidx >= params.len) return error.MissingParameter;
            const pv = params[pidx];
            if (pv == .integer) {
                int_keys[count] = pv.integer;
                count += 1;
                continue;
            }
            if (pv.isNull()) continue;
            var coerced = value_mod.coerceForColumnBorrowed(allocator, pv, plan.pk_type_spec, dialect) catch continue;
            defer coerced.deinit(allocator);
            if (coerced.val == .integer) {
                int_keys[count] = coerced.val.integer;
                count += 1;
            }
        }
        const ks = int_keys[0..count];
        if (overlay.writes.items.len == 0) {
            var stack_enc_u64: [1024]u64 = undefined;
            const heap_enc_u64: ?[]u64 = if (count > stack_enc_u64.len) try allocator.alloc(u64, count) else null;
            defer if (heap_enc_u64) |he| allocator.free(he);
            const enc_u64: []u64 = heap_enc_u64 orelse stack_enc_u64[0..count];
            for (ks, 0..) |k, idx| {
                enc_u64[idx] = @as(u64, @bitCast(k)) ^ (@as(u64, 1) << 63);
            }
            if (enc_u64.len > 1) {
                var stack_scratch: [1024]u64 = undefined;
                const heap_scratch: ?[]u64 = if (enc_u64.len > stack_scratch.len) try allocator.alloc(u64, enc_u64.len) else null;
                defer if (heap_scratch) |hs| allocator.free(hs);
                radixSortU64(enc_u64, heap_scratch orelse stack_scratch[0..enc_u64.len]);
            }
            var ucount: usize = 0;
            if (enc_u64.len > 0) {
                ucount = 1;
                var prev_k = enc_u64[0];
                for (enc_u64[1..]) |k| {
                    if (k != prev_k) {
                        enc_u64[ucount] = k;
                        ucount += 1;
                        prev_k = k;
                    }
                }
            }
            var prefix12: [12]u8 = undefined;
            @memcpy(prefix12[0..11], &plan.row_prefix);
            prefix12[11] = 0x01;

            const fast_2int = (plan.num_table_cols == 2 and plan.proj_slots.len == 2 and plan.proj_slots[0] == 0 and plan.proj_slots[1] == 1);
            const AppendCtx = struct {
                allocator: std.mem.Allocator,
                num_table_cols: usize,
                proj_slots: []const usize,
                res: *ExecResult,
                fast_2int: bool,

                fn onFound(c: *@This(), val_bytes: []const u8) !void {
                    const out_row = try c.allocator.alloc(Value, c.proj_slots.len);
                    if (c.fast_2int and val_bytes.len == 18 and val_bytes[0] == 1 and val_bytes[9] == 1) {
                        out_row[0] = .{ .integer = std.mem.readInt(i64, val_bytes[1..9], .little) };
                        out_row[1] = .{ .integer = std.mem.readInt(i64, val_bytes[10..18], .little) };
                        errdefer c.allocator.free(out_row);
                        try c.res.addRow(out_row);
                        return;
                    }
                    @memset(out_row, .null_val);
                    errdefer value_mod.freeRow(c.allocator, out_row);
                    try value_mod.decodeRowProjectedReuse(c.allocator, val_bytes, c.num_table_cols, c.proj_slots, out_row);
                    try c.res.addRow(out_row);
                }
            };
            var actx = AppendCtx{
                .allocator = allocator,
                .num_table_cols = plan.num_table_cols,
                .proj_slots = plan.proj_slots,
                .res = &res,
                .fast_2int = fast_2int,
            };
            try lsm.multiVisitSortedIntKeysWithSlot(allocator, prefix12, enc_u64[0..ucount], snap, reader_slot, &actx, AppendCtx.onFound);
            return res;
        }
        if (ks.len > 1) std.sort.pdq(i64, ks, {}, std.sort.asc(i64));

        var key_buf: [20]u8 = undefined;
        @memcpy(key_buf[0..11], &plan.row_prefix);
        key_buf[11] = 0x01;
        var prev_k: i64 = 0;
        for (ks, 0..) |k, idx| {
            if (idx > 0 and k == prev_k) continue;
            prev_k = k;
            const enc_u: u64 = @as(u64, @bitCast(k)) ^ (@as(u64, 1) << 63);
            std.mem.writeInt(u64, key_buf[12..20], enc_u, .big);

            if (try overlay.getPinnedWithSlot(allocator, lsm, snap, &key_buf, reader_slot)) |pinned_const| {
                var pinned = pinned_const;
                defer pinned.release();
                const out_row = try allocator.alloc(Value, plan.proj_slots.len);
                @memset(out_row, .null_val);
                errdefer value_mod.freeRow(allocator, out_row);
                try value_mod.decodeRowProjectedReuse(allocator, pinned.value, plan.num_table_cols, plan.proj_slots, out_row);
                try res.addRow(out_row);
            }
        }
        return res;
    }

    // Variable-length / non-integer PK pipelined path when overlay is clean
    if (overlay.writes.items.len == 0) {
        var key_arena: std.ArrayList(u8) = .empty;
        defer key_arena.deinit(allocator);
        var spans: std.ArrayList(struct { off: u32, len: u32 }) = .empty;
        defer spans.deinit(allocator);
        try spans.ensureTotalCapacity(allocator, plan.param_indices.len);

        var stack_key: [128]u8 = undefined;
        var heap_key: std.ArrayList(u8) = .empty;
        defer heap_key.deinit(allocator);
        for (plan.param_indices) |pidx| {
            if (pidx >= params.len) return error.MissingParameter;
            const pv = params[pidx];
            if (pv.isNull()) continue;
            var coerced = value_mod.coerceForColumnBorrowed(allocator, pv, plan.pk_type_spec, dialect) catch continue;
            defer coerced.deinit(allocator);
            heap_key.clearRetainingCapacity();
            const ks = try encodeSinglePkKeyStack(allocator, &plan.row_prefix, plan.pk_collation, coerced.val, &stack_key, &heap_key);
            const off: u32 = @intCast(key_arena.items.len);
            try key_arena.appendSlice(allocator, ks);
            spans.appendAssumeCapacity(.{ .off = off, .len = @intCast(ks.len) });
        }

        if (spans.items.len == 0) return res;
        const key_slices = try allocator.alloc([]const u8, spans.items.len);
        defer allocator.free(key_slices);
        for (spans.items, 0..) |sp, i| {
            key_slices[i] = key_arena.items[sp.off .. sp.off + sp.len];
        }
        if (key_slices.len > 1) {
            const Cmp = struct {
                fn lt(_: void, a: []const u8, b: []const u8) bool {
                    return std.mem.order(u8, a, b) == .lt;
                }
            };
            std.sort.pdq([]const u8, key_slices, {}, Cmp.lt);
        }
        var ucount: usize = 1;
        for (key_slices[1..]) |ks| {
            if (!std.mem.eql(u8, ks, key_slices[ucount - 1])) {
                key_slices[ucount] = ks;
                ucount += 1;
            }
        }

        const VarAppendCtx = struct {
            allocator: std.mem.Allocator,
            num_table_cols: usize,
            proj_slots: []const usize,
            res: *ExecResult,

            fn onFound(c: *@This(), val_bytes: []const u8) !void {
                const out_row = try c.allocator.alloc(Value, c.proj_slots.len);
                @memset(out_row, .null_val);
                errdefer value_mod.freeRow(c.allocator, out_row);
                try value_mod.decodeRowProjectedReuse(c.allocator, val_bytes, c.num_table_cols, c.proj_slots, out_row);
                try c.res.addRow(out_row);
            }
        };
        var vctx = VarAppendCtx{
            .allocator = allocator,
            .num_table_cols = plan.num_table_cols,
            .proj_slots = plan.proj_slots,
            .res = &res,
        };
        try lsm.multiVisitSortedVarKeysWithSlot(allocator, key_slices[0..ucount], snap, reader_slot, &vctx, VarAppendCtx.onFound);
        return res;
    }

    // General path when overlay has uncommitted writes
    var seen = std.StringHashMap(void).init(allocator);
    defer {
        var kit = seen.keyIterator();
        while (kit.next()) |k| allocator.free(k.*);
        seen.deinit();
    }
    var stack_key: [128]u8 = undefined;
    var heap_key: std.ArrayList(u8) = .empty;
    defer heap_key.deinit(allocator);

    for (plan.param_indices) |pidx| {
        if (pidx >= params.len) return error.MissingParameter;
        const pv = params[pidx];
        if (pv.isNull()) continue;
        var coerced = value_mod.coerceForColumnBorrowed(allocator, pv, plan.pk_type_spec, dialect) catch continue;
        defer coerced.deinit(allocator);
        heap_key.clearRetainingCapacity();
        const key_slice = try encodeSinglePkKeyStack(allocator, &plan.row_prefix, plan.pk_collation, coerced.val, &stack_key, &heap_key);
        if (seen.contains(key_slice)) continue;
        try seen.put(try allocator.dupe(u8, key_slice), {});

        if (try overlay.getPinnedWithSlot(allocator, lsm, snap, key_slice, reader_slot)) |pinned_const| {
            var pinned = pinned_const;
            defer pinned.release();
            const out_row = try allocator.alloc(Value, plan.proj_slots.len);
            @memset(out_row, .null_val);
            errdefer value_mod.freeRow(allocator, out_row);
            try value_mod.decodeRowProjectedReuse(allocator, pinned.value, plan.num_table_cols, plan.proj_slots, out_row);
            try res.addRow(out_row);
        }
    }
    return res;
}

/// Executes a compiled parameterized point-select plan directly against `TxOverlay`/`LSMTree` with zero AST interpretation!
pub fn execPointSelectPlan(
    allocator: std.mem.Allocator,
    plan: *const PointSelectPlan,
    overlay: *const TxOverlay,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
) !ExecResult {
    var res = ExecResult.init(allocator);
    errdefer res.deinit();
    try res.columns.ensureTotalCapacity(allocator, plan.proj_names.len);
    for (plan.proj_names, 0..) |nm, i| {
        try res.addColumn(nm, plan.proj_specs[i]);
    }
    if (plan.param_idx >= params.len) return error.MissingParameter;
    const pv = params[plan.param_idx];
    if (pv.isNull()) return res;

    var coerced = value_mod.coerceForColumn(allocator, pv, plan.pk_type_spec, dialect) catch return res;
    defer coerced.deinit(allocator);

    var stack_key: [128]u8 = undefined;
    var heap_key: std.ArrayList(u8) = .empty;
    defer heap_key.deinit(allocator);
    const key_slice = try encodePointKeyStack(allocator, plan, coerced, &stack_key, &heap_key);

    if (try overlay.getPinnedWithSlot(allocator, lsm, snap, key_slice, reader_slot)) |pinned_const| {
        var pinned = pinned_const;
        defer pinned.release();
        const out_row = try allocator.alloc(Value, plan.proj_slots.len);
        @memset(out_row, .null_val);
        errdefer value_mod.freeRow(allocator, out_row);
        try value_mod.decodeRowProjectedReuse(allocator, pinned.value, plan.num_table_cols, plan.proj_slots, out_row);
        try res.addRow(out_row);
    }
    return res;
}

/// Zero-allocation point-select execution writing directly into caller-owned `out_row`.
/// Uses pinned BlockCache slices and in-place Value buffer reuse (0 malloc / 0 free per query!).
pub fn execPointSelectInto(
    allocator: std.mem.Allocator,
    plan: *const PointSelectPlan,
    overlay: *const TxOverlay,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
    out_row: []Value,
) !bool {
    if (out_row.len < plan.proj_slots.len) return error.BufferTooSmall;
    if (plan.param_idx >= params.len) return error.MissingParameter;
    const pv = params[plan.param_idx];
    if (pv.isNull()) return false;

    // Zero-refcount, lock-free direct-indexed fast path for integer PKs when overlay is clean!
    if (overlay.writes.items.len == 0 and pv == .integer and plan.pk_type_spec.col_type == .integer and plan.pk_type_spec.logical_type != .boolean) {
        var key_buf: [20]u8 = undefined;
        @memcpy(key_buf[0..11], &plan.row_prefix);
        key_buf[11] = 0x01;
        const enc_u: u64 = @as(u64, @bitCast(pv.integer)) ^ (@as(u64, 1) << 63);
        std.mem.writeInt(u64, key_buf[12..20], enc_u, .big);

        const fast_2int = (plan.num_table_cols == 2 and plan.proj_slots.len == 2 and plan.proj_slots[0] == 0 and plan.proj_slots[1] == 1);
        const DecodeOneCtx = struct {
            allocator: std.mem.Allocator,
            num_table_cols: usize,
            proj_slots: []const usize,
            out_row: []Value,
            fast_2int: bool,

            fn onFound(c: *@This(), val_bytes: []const u8) !void {
                if (c.fast_2int and val_bytes.len == 18 and val_bytes[0] == 1 and val_bytes[9] == 1 and
                    c.out_row[0] != .text and c.out_row[0] != .blob and c.out_row[1] != .text and c.out_row[1] != .blob)
                {
                    c.out_row[0] = .{ .integer = std.mem.readInt(i64, val_bytes[1..9], .little) };
                    c.out_row[1] = .{ .integer = std.mem.readInt(i64, val_bytes[10..18], .little) };
                    return;
                }
                try value_mod.decodeRowProjectedReuse(c.allocator, val_bytes, c.num_table_cols, c.proj_slots, c.out_row);
            }
        };
        var dctx = DecodeOneCtx{
            .allocator = allocator,
            .num_table_cols = plan.num_table_cols,
            .proj_slots = plan.proj_slots,
            .out_row = out_row,
            .fast_2int = fast_2int,
        };
        return lsm.visitPoint20BWithSlot(allocator, &key_buf, snap, reader_slot, &dctx, DecodeOneCtx.onFound);
    }

    var coerced = value_mod.coerceForColumn(allocator, pv, plan.pk_type_spec, dialect) catch return false;
    defer coerced.deinit(allocator);

    var stack_key: [128]u8 = undefined;
    var heap_key: std.ArrayList(u8) = .empty;
    defer heap_key.deinit(allocator);
    const key_slice = try encodePointKeyStack(allocator, plan, coerced, &stack_key, &heap_key);

    if (overlay.writes.items.len == 0) {
        const DecodeVarCtx = struct {
            allocator: std.mem.Allocator,
            num_table_cols: usize,
            proj_slots: []const usize,
            out_row: []Value,

            fn onFound(c: *@This(), val_bytes: []const u8) !void {
                try value_mod.decodeRowProjectedReuse(c.allocator, val_bytes, c.num_table_cols, c.proj_slots, c.out_row);
            }
        };
        var dctx = DecodeVarCtx{
            .allocator = allocator,
            .num_table_cols = plan.num_table_cols,
            .proj_slots = plan.proj_slots,
            .out_row = out_row,
        };
        return lsm.visitPoint20BWithSlot(allocator, key_slice, snap, reader_slot, &dctx, DecodeVarCtx.onFound);
    }

    var pinned = (try overlay.getPinnedWithSlot(allocator, lsm, snap, key_slice, reader_slot)) orelse return false;
    defer pinned.release();

    try value_mod.decodeRowProjectedReuse(allocator, pinned.value, plan.num_table_cols, plan.proj_slots, out_row);
    return true;
}

/// Per-session prepared plan cache keyed by SQL text, automatically invalidated when `catalog.version` advances.
pub const PlanCache = struct {
    allocator: std.mem.Allocator,
    schema_version: u64 = 0,
    entries: std.StringHashMap(CompiledPlan),

    pub fn init(allocator: std.mem.Allocator) PlanCache {
        return .{
            .allocator = allocator,
            .entries = std.StringHashMap(CompiledPlan).init(allocator),
        };
    }

    pub fn deinit(self: *PlanCache) void {
        self.clear();
        self.entries.deinit();
    }

    pub fn clear(self: *PlanCache) void {
        var it = self.entries.iterator();
        while (it.next()) |kv| {
            self.allocator.free(kv.key_ptr.*);
            kv.value_ptr.deinit(self.allocator);
        }
        self.entries.clearRetainingCapacity();
    }

    pub fn getOrCompile(
        self: *PlanCache,
        parsed: *const ast.ParsedStatement,
        catalog: *const Catalog,
        current_schema: []const u8,
    ) !*const CompiledPlan {
        if (self.schema_version != catalog.version) {
            self.clear();
            self.schema_version = catalog.version;
        }
        const key = parsed.raw_sql;
        if (self.entries.getPtr(key)) |p| return p;
        if (self.entries.count() >= 256) self.clear();
        const plan = try compilePlan(self.allocator, parsed, catalog, current_schema);
        const owned_k = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(owned_k);
        try self.entries.put(owned_k, plan);
        return self.entries.getPtr(owned_k).?;
    }
};
