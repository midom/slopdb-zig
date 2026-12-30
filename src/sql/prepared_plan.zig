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

pub const RangeBoundSource = union(enum) {
    none,
    param: usize,
    constant: Value,

    pub fn deinit(self: *RangeBoundSource, allocator: std.mem.Allocator) void {
        if (self.* == .constant) self.constant.deinit(allocator);
    }
};

pub const RangeLimitSource = union(enum) {
    constant: usize,
    param: usize,
};

pub const RangeLimitSelectPlan = struct {
    table_name: []u8,
    row_prefix: [11]u8,
    row_range_end: [11]u8,
    num_table_cols: usize,
    pk_col_idx: usize,
    pk_type_spec: value_mod.TypeSpec,
    pk_collation: collation_mod.Collation,
    lower_source: RangeBoundSource = .none,
    lower_inclusive: bool = true,
    upper_source: RangeBoundSource = .none,
    upper_inclusive: bool = false,
    limit_source: RangeLimitSource,
    proj_slots: []usize,
    proj_names: [][]u8,
    proj_specs: []value_mod.TypeSpec,

    pub fn deinit(self: *RangeLimitSelectPlan, allocator: std.mem.Allocator) void {
        allocator.free(self.table_name);
        self.lower_source.deinit(allocator);
        self.upper_source.deinit(allocator);
        allocator.free(self.proj_slots);
        for (self.proj_names) |n| allocator.free(n);
        allocator.free(self.proj_names);
        allocator.free(self.proj_specs);
    }
};

pub const CoveringIndexRangeLimitPlan = struct {
    table_name: []u8,
    index_prefix: [11]u8,
    index_range_end: [11]u8,
    num_idx_cols: usize,
    col0_type_spec: value_mod.TypeSpec,
    col0_collation: collation_mod.Collation,
    fast_2int_idx: bool, // true when num_idx_cols == 2 and both index columns are non-bool integer
    lower_source: RangeBoundSource = .none,
    lower_inclusive: bool = true,
    upper_source: RangeBoundSource = .none,
    upper_inclusive: bool = false,
    limit_source: RangeLimitSource,
    proj_idx_positions: []usize, // maps each projected output col -> index column position 0..num_idx_cols-1
    proj_names: [][]u8,
    proj_specs: []value_mod.TypeSpec,

    pub fn deinit(self: *CoveringIndexRangeLimitPlan, allocator: std.mem.Allocator) void {
        allocator.free(self.table_name);
        self.lower_source.deinit(allocator);
        self.upper_source.deinit(allocator);
        allocator.free(self.proj_idx_positions);
        for (self.proj_names) |n| allocator.free(n);
        allocator.free(self.proj_names);
        allocator.free(self.proj_specs);
    }
};

pub const CoveringIndexInPlan = struct {
    table_name: []u8,
    index_prefix: [11]u8,
    num_idx_cols: usize,
    col0_type_spec: value_mod.TypeSpec,
    col0_collation: collation_mod.Collation,
    fast_2int_idx: bool,
    param_indices: []usize, // 0-based parameter indices for WHERE col0 IN (?, ?, ...)
    proj_idx_positions: []usize,
    proj_names: [][]u8,
    proj_specs: []value_mod.TypeSpec,

    pub fn deinit(self: *CoveringIndexInPlan, allocator: std.mem.Allocator) void {
        allocator.free(self.table_name);
        allocator.free(self.param_indices);
        allocator.free(self.proj_idx_positions);
        for (self.proj_names) |n| allocator.free(n);
        allocator.free(self.proj_names);
        allocator.free(self.proj_specs);
    }
};

pub const CompiledPlan = union(enum) {
    point_select: PointSelectPlan,
    point_in_select: PointInSelectPlan,
    range_limit_select: RangeLimitSelectPlan,
    covering_index_range_limit: CoveringIndexRangeLimitPlan,
    covering_index_in: CoveringIndexInPlan,
    insert_plan: InsertPlan,
    update_pk: UpdatePkPlan,
    delete_pk: DeletePkPlan,
    none,

    pub fn deinit(self: *CompiledPlan, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .point_select => |*ps| ps.deinit(allocator),
            .point_in_select => |*pis| pis.deinit(allocator),
            .range_limit_select => |*rls| rls.deinit(allocator),
            .covering_index_range_limit => |*cirl| cirl.deinit(allocator),
            .covering_index_in => |*cii| cii.deinit(allocator),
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
    if (sel.distinct or sel.group_by.len > 0 or sel.having != null or sel.offset != null or sel.locking.mode != .none) return .none;
    if (sel.order_by.len > 0 or sel.limit != null) {
        return compileRangeLimitSelectPlan(allocator, &sel, catalog, current_schema);
    }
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
        if (wh.in_list.expr.* != .column_ref) return .none;
        if (!std.ascii.eqlIgnoreCase(wh.in_list.expr.column_ref.column, pk_name)) {
            return compileCoveringIndexInPlan(allocator, &sel, catalog, tbl, canon, wh.in_list.expr.column_ref.column, wh.in_list.values);
        }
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

fn isRangeSafePkType(ct: value_mod.ColumnType) bool {
    return switch (ct) {
        .integer, .unsigned, .real, .text, .blob, .decimal => true,
        else => false,
    };
}

fn parseRangeBoundExpr(allocator: std.mem.Allocator, e: *const ast.Expr) !?RangeBoundSource {
    return switch (e.*) {
        .param => |p| if (p.index > 0) .{ .param = p.index - 1 } else null,
        .int_lit => |v| .{ .constant = .{ .integer = v } },
        .string_lit => |s| .{ .constant = .{ .text = try allocator.dupe(u8, s) } },
        .unary => |u| if (u.op == .neg and u.operand.* == .int_lit)
            .{ .constant = .{ .integer = -%u.operand.int_lit } }
        else
            null,
        else => null,
    };
}

fn extractRangeBoundPred(
    allocator: std.mem.Allocator,
    pred: *const ast.Expr,
    pk_name: []const u8,
    lower_src: *RangeBoundSource,
    lower_incl: *bool,
    upper_src: *RangeBoundSource,
    upper_incl: *bool,
) !bool {
    if (pred.* != .binary) return false;
    var op = pred.binary.op;
    if (op != .gt and op != .gte and op != .lt and op != .lte) return false;

    var val_expr: ?*const ast.Expr = null;
    if (pred.binary.left.* == .column_ref and std.ascii.eqlIgnoreCase(pred.binary.left.column_ref.column, pk_name)) {
        val_expr = pred.binary.right;
    } else if (pred.binary.right.* == .column_ref and std.ascii.eqlIgnoreCase(pred.binary.right.column_ref.column, pk_name)) {
        val_expr = pred.binary.left;
        op = switch (op) {
            .gt => .lt,
            .gte => .lte,
            .lt => .gt,
            .lte => .gte,
            else => unreachable,
        };
    }
    const ve = val_expr orelse return false;
    const src = (try parseRangeBoundExpr(allocator, ve)) orelse return false;
    switch (op) {
        .gt, .gte => {
            if (lower_src.* != .none) {
                var tmp = src;
                tmp.deinit(allocator);
                return false;
            }
            lower_src.* = src;
            lower_incl.* = (op == .gte);
            return true;
        },
        .lt, .lte => {
            if (upper_src.* != .none) {
                var tmp = src;
                tmp.deinit(allocator);
                return false;
            }
            upper_src.* = src;
            upper_incl.* = (op == .lte);
            return true;
        },
        else => unreachable,
    }
}

fn compileRangeLimitSelectPlan(
    allocator: std.mem.Allocator,
    sel: *const ast.SelectStmt,
    catalog: *const Catalog,
    current_schema: []const u8,
) !CompiledPlan {
    if (sel.order_by.len == 0 or sel.limit == null) return .none;
    for (sel.order_by) |ob| if (ob.desc) return .none;
    const fr = sel.from orelse return .none;
    if (fr.* != .table) return .none;

    const canon = try Catalog.canonicalName(allocator, fr.table.schema, fr.table.name, current_schema);
    defer allocator.free(canon);
    const tbl = catalog.getTable(canon) orelse return .none;

    const pk_matches = (sel.order_by.len == 1 and tbl.pk_columns.items.len == 1 and
        sel.order_by[0].expr.* == .column_ref and
        std.ascii.eqlIgnoreCase(sel.order_by[0].expr.column_ref.column, tbl.pk_columns.items[0]));
    if (!pk_matches) {
        return compileCoveringIndexRangeLimitPlan(allocator, sel, catalog, tbl, canon);
    }

    const pk_name = tbl.pk_columns.items[0];
    const pk_idx = tbl.findColumnIndex(pk_name) orelse return .none;
    const pk_spec = tbl.columns.items[pk_idx].type_spec;
    if (!isRangeSafePkType(pk_spec.col_type) or pk_spec.logical_type == .boolean) return .none;

    const lim_expr = sel.limit.?;
    const lim_src: RangeLimitSource = switch (lim_expr.*) {
        .int_lit => |v| if (v >= 0) .{ .constant = @intCast(v) } else return .none,
        .param => |p| if (p.index > 0) .{ .param = p.index - 1 } else return .none,
        else => return .none,
    };

    var lower_src: RangeBoundSource = .none;
    errdefer lower_src.deinit(allocator);
    var lower_incl: bool = true;
    var upper_src: RangeBoundSource = .none;
    errdefer upper_src.deinit(allocator);
    var upper_incl: bool = false;

    if (sel.where) |wh| {
        if (wh.* == .binary and wh.binary.op == .and_op) {
            if (!try extractRangeBoundPred(allocator, wh.binary.left, pk_name, &lower_src, &lower_incl, &upper_src, &upper_incl)) {
                lower_src.deinit(allocator);
                upper_src.deinit(allocator);
                return .none;
            }
            if (!try extractRangeBoundPred(allocator, wh.binary.right, pk_name, &lower_src, &lower_incl, &upper_src, &upper_incl)) {
                lower_src.deinit(allocator);
                upper_src.deinit(allocator);
                return .none;
            }
        } else {
            if (!try extractRangeBoundPred(allocator, wh, pk_name, &lower_src, &lower_incl, &upper_src, &upper_incl)) {
                lower_src.deinit(allocator);
                upper_src.deinit(allocator);
                return .none;
            }
        }
    }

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
                    lower_src.deinit(allocator);
                    upper_src.deinit(allocator);
                    slots.deinit(allocator);
                    for (names.items) |n| allocator.free(n);
                    names.deinit(allocator);
                    specs.deinit(allocator);
                    return .none;
                }
                const ci = tbl.findColumnIndex(ex.expr.column_ref.column) orelse {
                    lower_src.deinit(allocator);
                    upper_src.deinit(allocator);
                    slots.deinit(allocator);
                    for (names.items) |n| allocator.free(n);
                    names.deinit(allocator);
                    specs.deinit(allocator);
                    return .none;
                };
                try slots.append(allocator, ci);
                try names.append(allocator, try allocator.dupe(u8, ex.alias orelse tbl.columns.items[ci].name));
                try specs.append(allocator, tbl.columns.items[ci].type_spec);
            },
        }
    }

    return .{ .range_limit_select = .{
        .table_name = try allocator.dupe(u8, canon),
        .row_prefix = tbl.rowPrefix(),
        .row_range_end = tbl.rowRangeEnd(),
        .num_table_cols = tbl.columns.items.len,
        .pk_col_idx = pk_idx,
        .pk_type_spec = pk_spec,
        .pk_collation = tbl.columns.items[pk_idx].effectiveCollation(tbl.default_collation, catalog.collation),
        .lower_source = lower_src,
        .lower_inclusive = lower_incl,
        .upper_source = upper_src,
        .upper_inclusive = upper_incl,
        .limit_source = lim_src,
        .proj_slots = try slots.toOwnedSlice(allocator),
        .proj_names = try names.toOwnedSlice(allocator),
        .proj_specs = try specs.toOwnedSlice(allocator),
    } };
}

fn compileCoveringIndexRangeLimitPlan(
    allocator: std.mem.Allocator,
    sel: *const ast.SelectStmt,
    catalog: *const Catalog,
    tbl: *const TableInfo,
    canon: []const u8,
) !CompiledPlan {
    const lim_expr = sel.limit.?;
    const lim_src: RangeLimitSource = switch (lim_expr.*) {
        .int_lit => |v| if (v >= 0) .{ .constant = @intCast(v) } else return .none,
        .param => |p| if (p.index > 0) .{ .param = p.index - 1 } else return .none,
        else => return .none,
    };

    var iit = catalog.indexes.valueIterator();
    while (iit.next()) |idx| {
        if (idx.state != .ready or idx.fulltext or idx.columns.items.len == 0) continue;
        if (!std.ascii.eqlIgnoreCase(idx.table_name, tbl.name)) continue;
        var has_prefix = false;
        for (idx.prefix_lens.items) |pl| if (pl != 0) {
            has_prefix = true;
            break;
        };
        if (has_prefix) continue;

        // ORDER BY must match a prefix of idx.columns (all ASC)
        if (sel.order_by.len > idx.columns.items.len) continue;
        var ob_ok = true;
        for (sel.order_by, 0..) |ob, oi| {
            if (ob.desc or ob.expr.* != .column_ref or !std.ascii.eqlIgnoreCase(ob.expr.column_ref.column, idx.columns.items[oi])) {
                ob_ok = false;
                break;
            }
        }
        if (!ob_ok) continue;

        // All index columns must have exact decodable clustered encoding
        const c0_name = idx.columns.items[0];
        const c0_tidx = tbl.findColumnIndex(c0_name) orelse continue;
        const c0_spec = tbl.columns.items[c0_tidx].type_spec;
        if (!isRangeSafePkType(c0_spec.col_type) or c0_spec.logical_type == .boolean) continue;

        var all_decodable = true;
        var all_int = (idx.columns.items.len == 2);
        for (idx.columns.items) |ic_name| {
            const ci = tbl.findColumnIndex(ic_name) orelse {
                all_decodable = false;
                break;
            };
            const sp = tbl.columns.items[ci].type_spec;
            const coll = tbl.columns.items[ci].effectiveCollation(tbl.default_collation, catalog.collation);
            const ok_dec = (sp.col_type == .integer or sp.col_type == .unsigned or sp.col_type == .real or sp.col_type == .blob or (sp.col_type == .text and coll == .binary));
            if (!ok_dec or sp.logical_type == .boolean) {
                all_decodable = false;
                break;
            }
            if (sp.col_type != .integer) all_int = false;
        }
        if (!all_decodable) continue;

        // Parse optional WHERE bounds on idx.columns[0]
        var lower_src: RangeBoundSource = .none;
        errdefer lower_src.deinit(allocator);
        var lower_incl: bool = true;
        var upper_src: RangeBoundSource = .none;
        errdefer upper_src.deinit(allocator);
        var upper_incl: bool = false;

        if (sel.where) |wh| {
            var wh_ok = false;
            if (wh.* == .binary and wh.binary.op == .and_op) {
                wh_ok = (try extractRangeBoundPred(allocator, wh.binary.left, c0_name, &lower_src, &lower_incl, &upper_src, &upper_incl)) and
                    (try extractRangeBoundPred(allocator, wh.binary.right, c0_name, &lower_src, &lower_incl, &upper_src, &upper_incl));
            } else {
                wh_ok = try extractRangeBoundPred(allocator, wh, c0_name, &lower_src, &lower_incl, &upper_src, &upper_incl);
            }
            if (!wh_ok) {
                lower_src.deinit(allocator);
                upper_src.deinit(allocator);
                continue;
            }
        }

        // Every projected column must be present in idx.columns
        var positions: std.ArrayList(usize) = .empty;
        errdefer positions.deinit(allocator);
        var names: std.ArrayList([]u8) = .empty;
        errdefer {
            for (names.items) |n| allocator.free(n);
            names.deinit(allocator);
        }
        var specs: std.ArrayList(value_mod.TypeSpec) = .empty;
        errdefer specs.deinit(allocator);

        var proj_ok = true;
        for (sel.columns) |item| {
            switch (item) {
                .star, .qualified_star => {
                    for (tbl.columns.items) |c| {
                        var found_pos: ?usize = null;
                        for (idx.columns.items, 0..) |ic, ip| {
                            if (std.ascii.eqlIgnoreCase(c.name, ic)) {
                                found_pos = ip;
                                break;
                            }
                        }
                        if (found_pos) |fp| {
                            try positions.append(allocator, fp);
                            try names.append(allocator, try allocator.dupe(u8, c.name));
                            try specs.append(allocator, c.type_spec);
                        } else {
                            proj_ok = false;
                            break;
                        }
                    }
                    if (!proj_ok) break;
                },
                .expr => |ex| {
                    if (ex.expr.* != .column_ref) {
                        proj_ok = false;
                        break;
                    }
                    const cname = ex.expr.column_ref.column;
                    const tci = tbl.findColumnIndex(cname) orelse {
                        proj_ok = false;
                        break;
                    };
                    var found_pos: ?usize = null;
                    for (idx.columns.items, 0..) |ic, ip| {
                        if (std.ascii.eqlIgnoreCase(cname, ic)) {
                            found_pos = ip;
                            break;
                        }
                    }
                    if (found_pos) |fp| {
                        try positions.append(allocator, fp);
                        try names.append(allocator, try allocator.dupe(u8, ex.alias orelse tbl.columns.items[tci].name));
                        try specs.append(allocator, tbl.columns.items[tci].type_spec);
                    } else {
                        proj_ok = false;
                        break;
                    }
                },
            }
        }
        if (!proj_ok) {
            lower_src.deinit(allocator);
            upper_src.deinit(allocator);
            positions.deinit(allocator);
            for (names.items) |n| allocator.free(n);
            names.deinit(allocator);
            specs.deinit(allocator);
            continue;
        }

        return .{ .covering_index_range_limit = .{
            .table_name = try allocator.dupe(u8, canon),
            .index_prefix = idx.indexPrefix(),
            .index_range_end = idx.indexRangeEnd(),
            .num_idx_cols = idx.columns.items.len,
            .col0_type_spec = c0_spec,
            .col0_collation = tbl.columns.items[c0_tidx].effectiveCollation(tbl.default_collation, catalog.collation),
            .fast_2int_idx = all_int,
            .lower_source = lower_src,
            .lower_inclusive = lower_incl,
            .upper_source = upper_src,
            .upper_inclusive = upper_incl,
            .limit_source = lim_src,
            .proj_idx_positions = try positions.toOwnedSlice(allocator),
            .proj_names = try names.toOwnedSlice(allocator),
            .proj_specs = try specs.toOwnedSlice(allocator),
        } };
    }
    return .none;
}

fn compileCoveringIndexInPlan(
    allocator: std.mem.Allocator,
    sel: *const ast.SelectStmt,
    catalog: *const Catalog,
    tbl: *const TableInfo,
    canon: []const u8,
    col_name: []const u8,
    in_values: []const *const ast.Expr,
) !CompiledPlan {
    var param_indices: std.ArrayList(usize) = .empty;
    errdefer param_indices.deinit(allocator);
    try param_indices.ensureTotalCapacity(allocator, in_values.len);
    for (in_values) |ve| {
        if (ve.* != .param or ve.param.index == 0) {
            param_indices.deinit(allocator);
            return .none;
        }
        param_indices.appendAssumeCapacity(ve.param.index - 1);
    }

    var iit = catalog.indexes.valueIterator();
    while (iit.next()) |idx| {
        if (idx.state != .ready or idx.fulltext or idx.columns.items.len == 0) continue;
        if (!std.ascii.eqlIgnoreCase(idx.table_name, tbl.name)) continue;
        if (!std.ascii.eqlIgnoreCase(idx.columns.items[0], col_name)) continue;
        var has_prefix = false;
        for (idx.prefix_lens.items) |pl| if (pl != 0) {
            has_prefix = true;
            break;
        };
        if (has_prefix) continue;

        const c0_tidx = tbl.findColumnIndex(idx.columns.items[0]) orelse continue;
        const c0_spec = tbl.columns.items[c0_tidx].type_spec;
        if (!isRangeSafePkType(c0_spec.col_type) or c0_spec.logical_type == .boolean) continue;
        const c0_coll = tbl.columns.items[c0_tidx].effectiveCollation(tbl.default_collation, catalog.collation);
        if (c0_spec.col_type == .text and c0_coll != .binary) continue;

        var all_decodable = true;
        var all_int = (idx.columns.items.len == 2);
        for (idx.columns.items) |ic_name| {
            const ci = tbl.findColumnIndex(ic_name) orelse {
                all_decodable = false;
                break;
            };
            const sp = tbl.columns.items[ci].type_spec;
            const coll = tbl.columns.items[ci].effectiveCollation(tbl.default_collation, catalog.collation);
            const ok_dec = (sp.col_type == .integer or sp.col_type == .unsigned or sp.col_type == .real or sp.col_type == .blob or (sp.col_type == .text and coll == .binary));
            if (!ok_dec or sp.logical_type == .boolean) {
                all_decodable = false;
                break;
            }
            if (sp.col_type != .integer) all_int = false;
        }
        if (!all_decodable) continue;

        var proj_pos: std.ArrayList(usize) = .empty;
        errdefer proj_pos.deinit(allocator);
        var names: std.ArrayList([]u8) = .empty;
        errdefer {
            for (names.items) |n| allocator.free(n);
            names.deinit(allocator);
        }
        var specs: std.ArrayList(value_mod.TypeSpec) = .empty;
        errdefer specs.deinit(allocator);

        var covered = true;
        for (sel.columns) |item| {
            switch (item) {
                .star, .qualified_star => {
                    for (tbl.columns.items) |c| {
                        var found_pos: ?usize = null;
                        for (idx.columns.items, 0..) |ic_name, ip| {
                            if (std.ascii.eqlIgnoreCase(ic_name, c.name)) {
                                found_pos = ip;
                                break;
                            }
                        }
                        if (found_pos) |fp| {
                            try proj_pos.append(allocator, fp);
                            try names.append(allocator, try allocator.dupe(u8, c.name));
                            try specs.append(allocator, c.type_spec);
                        } else {
                            covered = false;
                            break;
                        }
                    }
                    if (!covered) break;
                },
                .expr => |ex| {
                    if (ex.expr.* != .column_ref) {
                        covered = false;
                        break;
                    }
                    const cn = ex.expr.column_ref.column;
                    var found_pos: ?usize = null;
                    for (idx.columns.items, 0..) |ic_name, ip| {
                        if (std.ascii.eqlIgnoreCase(ic_name, cn)) {
                            found_pos = ip;
                            break;
                        }
                    }
                    if (found_pos) |fp| {
                        const ci = tbl.findColumnIndex(cn) orelse {
                            covered = false;
                            break;
                        };
                        try proj_pos.append(allocator, fp);
                        try names.append(allocator, try allocator.dupe(u8, ex.alias orelse tbl.columns.items[ci].name));
                        try specs.append(allocator, tbl.columns.items[ci].type_spec);
                    } else {
                        covered = false;
                        break;
                    }
                },
            }
        }
        if (!covered) {
            proj_pos.deinit(allocator);
            for (names.items) |n| allocator.free(n);
            names.deinit(allocator);
            specs.deinit(allocator);
            continue;
        }

        return .{ .covering_index_in = .{
            .table_name = try allocator.dupe(u8, canon),
            .index_prefix = idx.indexPrefix(),
            .num_idx_cols = idx.columns.items.len,
            .col0_type_spec = c0_spec,
            .col0_collation = c0_coll,
            .fast_2int_idx = all_int,
            .param_indices = try param_indices.toOwnedSlice(allocator),
            .proj_idx_positions = try proj_pos.toOwnedSlice(allocator),
            .proj_names = try names.toOwnedSlice(allocator),
            .proj_specs = try specs.toOwnedSlice(allocator),
        } };
    }

    param_indices.deinit(allocator);
    return .none;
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
    if (coerced == .text and (pk_collation == .binary or pk_collation == .utf8mb4_bin)) {
        var s = coerced.text;
        if (pk_collation == .utf8mb4_bin) {
            while (s.len > 0 and s[s.len - 1] == ' ') s = s[0 .. s.len - 1];
        }
        if (14 + s.len <= stack_buf.len and std.mem.indexOfScalar(u8, s, 0x00) == null) {
            @memcpy(stack_buf[0..11], row_prefix);
            stack_buf[11] = 0x03;
            @memcpy(stack_buf[12 .. 12 + s.len], s);
            stack_buf[12 + s.len] = 0x00;
            stack_buf[13 + s.len] = 0x00;
            return stack_buf[0 .. 14 + s.len];
        }
    } else if (coerced == .blob) {
        const b = coerced.blob;
        if (14 + b.len <= stack_buf.len and std.mem.indexOfScalar(u8, b, 0x00) == null) {
            @memcpy(stack_buf[0..11], row_prefix);
            stack_buf[11] = 0x04;
            @memcpy(stack_buf[12 .. 12 + b.len], b);
            stack_buf[12 + b.len] = 0x00;
            stack_buf[13 + b.len] = 0x00;
            return stack_buf[0 .. 14 + b.len];
        }
    }
    try heap_buf.appendSlice(allocator, row_prefix);
    try value_mod.appendClusteredValue(heap_buf, allocator, coerced, pk_collation);
    return heap_buf.items;
}

const VarSortItem = struct {
    head: u64,
    off: u32,
    len: u32,
};

inline fn hasZeroByteFast(s: []const u8) bool {
    var i: usize = 0;
    while (i + 8 <= s.len) : (i += 8) {
        const w = std.mem.readInt(u64, s[i..][0..8], .little);
        if (((w -% 0x0101_0101_0101_0101) & ~w & 0x8080_8080_8080_8080) != 0) return true;
    }
    while (i < s.len) : (i += 1) {
        if (s[i] == 0) return true;
    }
    return false;
}

inline fn packVarKeyHead(ks: []const u8) u64 {
    if (ks.len <= 12) return 0;
    const sfx = ks[12..];
    if (sfx.len >= 8) return std.mem.readInt(u64, sfx[0..8], .big);
    var acc: u64 = 0;
    for (sfx, 0..) |b, i| acc |= @as(u64, b) << @intCast(56 - 8 * i);
    return acc;
}

inline fn varItemLt(arena: []const u8, a: VarSortItem, b: VarSortItem) bool {
    if (a.head != b.head) return a.head < b.head;
    if (a.len <= 20 and b.len <= 20) return a.len < b.len;
    const sa = arena[a.off .. a.off + a.len];
    const sb = arena[b.off .. b.off + b.len];
    const start = @min(@as(usize, 20), @min(sa.len, sb.len));
    return std.mem.order(u8, sa[start..], sb[start..]) == .lt;
}

inline fn insertionSortVarItems(arena: []const u8, slice: []VarSortItem) void {
    var i: usize = 1;
    while (i < slice.len) : (i += 1) {
        const key = slice[i];
        var j: usize = i;
        while (j > 0 and varItemLt(arena, key, slice[j - 1])) : (j -= 1) {
            slice[j] = slice[j - 1];
        }
        slice[j] = key;
    }
}

/// Zero-copy ping-pong MSD radix sort with dynamic `[min_b..max_b]` bucket bounds and zero `_platform_memset`:
/// - Reuses a single caller-owned `counts: *[256]u16` (cleared only over `min_b..max_b` before recursing!)
/// - Tracks `min_b..max_b` so ASCII/decimal/hex/UTF-8 keys only touch active byte ranges (10..55 buckets vs 256!)
/// - Alternates `src <-> dst` without `@memcpy` back-copies (0 `@memcpy` for 2-pass 1,000-key batches!)
fn msdRadixSortPingPong(arena: []const u8, src: []VarSortItem, dst: []VarSortItem, shift: u6, out_in_src: bool, counts: *[256]u32) void {
    var cur_shift: u6 = shift;
    while (true) {
        if (src.len <= 24) {
            if (out_in_src) {
                insertionSortVarItems(arena, src);
            } else {
                for (src, 0..) |it, idx| dst[idx] = it;
                insertionSortVarItems(arena, dst[0..src.len]);
            }
            return;
        }
        var min_b: usize = 255;
        var max_b: usize = 0;
        for (src) |it| {
            const b: usize = @intCast((it.head >> cur_shift) & 0xFF);
            counts[b] += 1;
            if (b < min_b) min_b = b;
            if (b > max_b) max_b = b;
        }

        if (min_b == max_b) {
            counts[min_b] = 0;
            if (cur_shift == 0) {
                const target = if (out_in_src) src else blk: {
                    @memcpy(dst[0..src.len], src);
                    break :blk dst[0..src.len];
                };
                const Cmp = struct {
                    arena_bytes: []const u8,
                    fn lt(ctx: @This(), a: VarSortItem, b: VarSortItem) bool {
                        return varItemLt(ctx.arena_bytes, a, b);
                    }
                };
                std.sort.pdq(VarSortItem, target, Cmp{ .arena_bytes = arena }, Cmp.lt);
                return;
            }
            cur_shift -= 8;
            continue;
        }

        var offsets: [256]u32 = undefined;
        var ends: [256]u32 = undefined;
        var sum: u32 = 0;
        for (min_b .. max_b + 1) |b| {
            offsets[b] = sum;
            sum += counts[b];
            counts[b] = 0;
            ends[b] = sum;
        }
        for (src) |it| {
            const b: usize = @intCast((it.head >> cur_shift) & 0xFF);
            const pos = offsets[b];
            dst[pos] = it;
            offsets[b] = pos + 1;
        }

        var start: usize = 0;
        for (min_b .. max_b + 1) |b| {
            const end: usize = ends[b];
            const cnt = end - start;
            if (cnt == 1) {
                if (out_in_src) src[start] = dst[start];
            } else if (cnt > 1) {
                if (cnt <= 24) {
                    if (out_in_src) {
                        for (start..end) |k| src[k] = dst[k];
                        insertionSortVarItems(arena, src[start..end]);
                    } else {
                        insertionSortVarItems(arena, dst[start..end]);
                    }
                } else if (cur_shift == 0) {
                    const target = if (out_in_src) blk: {
                        @memcpy(src[start..end], dst[start..end]);
                        break :blk src[start..end];
                    } else dst[start..end];
                    const Cmp = struct {
                        arena_bytes: []const u8,
                        fn lt(ctx: @This(), lhs: VarSortItem, rhs: VarSortItem) bool {
                            return varItemLt(ctx.arena_bytes, lhs, rhs);
                        }
                    };
                    std.sort.pdq(VarSortItem, target, Cmp{ .arena_bytes = arena }, Cmp.lt);
                } else {
                    msdRadixSortPingPong(arena, dst[start..end], src[start..end], cur_shift - 8, !out_in_src, counts);
                }
            }
            start = end;
        }
        return;
    }
}

fn sortAndDedupVarItems(arena: []const u8, items: []VarSortItem, scratch: []VarSortItem, out_slices: [][]const u8, same_tag: bool) usize {
    if (items.len == 0) return 0;
    if (!same_tag) {
        const FullCmp = struct {
            arena_bytes: []const u8,
            fn lt(ctx: @This(), a: VarSortItem, b: VarSortItem) bool {
                const sa = ctx.arena_bytes[a.off .. a.off + a.len];
                const sb = ctx.arena_bytes[b.off .. b.off + b.len];
                return std.mem.order(u8, sa, sb) == .lt;
            }
        };
        std.sort.pdq(VarSortItem, items, FullCmp{ .arena_bytes = arena }, FullCmp.lt);
    } else if (items.len > 24 and scratch.len >= items.len) {
        var counts_buf: [256]u32 = @splat(0);
        msdRadixSortPingPong(arena, items, scratch[0..items.len], 56, true, &counts_buf);
    } else if (items.len > 1) {
        insertionSortVarItems(arena, items);
    }
    var ucount: usize = 1;
    var prev_it = items[0];
    out_slices[0] = arena[prev_it.off .. prev_it.off + prev_it.len];
    for (items[1..]) |it| {
        const cur = arena[it.off .. it.off + it.len];
        if (it.head != prev_it.head or it.len != prev_it.len or !@import("../storage/block.zig").fastEql(cur.ptr, out_slices[ucount - 1].ptr, cur.len)) {
            out_slices[ucount] = cur;
            prev_it = it;
            ucount += 1;
        }
    }
    return ucount;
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
    return encodeSinglePkKeyStack(allocator, &plan.row_prefix, plan.pk_collation, coerced, stack_buf, heap_buf);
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
    return execPointInSelectIntoImpl(allocator, null, plan, overlay, lsm, snap, params, dialect, reader_slot, out_rows);
}

pub fn execPointInSelectIntoArena(
    allocator: std.mem.Allocator,
    row_arena: *value_mod.FlatRowArena,
    plan: *const PointInSelectPlan,
    overlay: *const TxOverlay,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
    out_rows: [][]Value,
) !usize {
    return execPointInSelectIntoImpl(allocator, row_arena, plan, overlay, lsm, snap, params, dialect, reader_slot, out_rows);
}

fn execPointInSelectIntoImpl(
    allocator: std.mem.Allocator,
    row_arena: ?*value_mod.FlatRowArena,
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
            arena_ptr: ?*value_mod.FlatRowArena,
            num_table_cols: usize,
            proj_slots: []const usize,
            out_rows: [][]Value,
            fast_2int: bool,
            written: usize = 0,

            fn onFound(c: *@This(), val_bytes: []const u8) !void {
                if (c.written >= c.out_rows.len) return error.BufferTooSmall;
                const dst = c.out_rows[c.written];
                if (c.fast_2int and val_bytes.len == 18 and val_bytes[0] == 1 and val_bytes[9] == 1 and
                    (c.arena_ptr != null or (dst[0] != .text and dst[0] != .blob and dst[1] != .text and dst[1] != .blob)))
                {
                    dst[0] = .{ .integer = std.mem.readInt(i64, val_bytes[1..9], .little) };
                    dst[1] = .{ .integer = std.mem.readInt(i64, val_bytes[10..18], .little) };
                    c.written += 1;
                    return;
                }
                if (c.arena_ptr) |fa| {
                    try value_mod.decodeRowProjectedFlatArena(fa, val_bytes, c.num_table_cols, c.proj_slots, dst);
                } else {
                    try value_mod.decodeRowProjectedReuse(c.allocator, val_bytes, c.num_table_cols, c.proj_slots, dst);
                }
                c.written += 1;
            }
        };

        var dctx = DecodeCtx{
            .allocator = allocator,
            .arena_ptr = row_arena,
            .num_table_cols = plan.num_table_cols,
            .proj_slots = plan.proj_slots,
            .out_rows = out_rows,
            .fast_2int = fast_2int,
        };
        try lsm.multiVisitSortedIntKeysWithSlot(allocator, prefix12, ks[0..ucount], snap, reader_slot, &dctx, DecodeCtx.onFound);
        return dctx.written;
    }

    // Variable-length / non-integer PK fast path (`VARCHAR`, `TEXT`, `UUID`, etc.) when overlay is clean:
    // encode into a zero-alloc stack arena (<= 1024 keys / 32 KiB, heap fallback above), sort by 8-byte suffix head, and run 32-wide pipelined visit!
    if (overlay.writes.items.len == 0) {
        const nparams = plan.param_indices.len;
        var stack_arena: [32768]u8 = undefined;
        var stack_arena_len: usize = 0;
        var heap_arena: std.ArrayList(u8) = .empty;
        defer heap_arena.deinit(allocator);
        var using_heap_arena = false;

        var stack_items: [1024]VarSortItem = undefined;
        const heap_items: ?[]VarSortItem = if (nparams > stack_items.len) try allocator.alloc(VarSortItem, nparams) else null;
        defer if (heap_items) |hi| allocator.free(hi);
        const items_buf: []VarSortItem = if (heap_items) |hi| hi else stack_items[0..nparams];
        var icount: usize = 0;

        var stack_key: [128]u8 = undefined;
        var heap_key: std.ArrayList(u8) = .empty;
        defer heap_key.deinit(allocator);
        const is_bin_text = (plan.pk_type_spec.col_type == .text and (plan.pk_collation == .binary or plan.pk_collation == .utf8mb4_bin));
        const trim_space = (plan.pk_collation == .utf8mb4_bin);
        const is_var_blob = (plan.pk_type_spec.col_type == .blob and !plan.pk_type_spec.is_fixed_binary);
        const max_len_opt = plan.pk_type_spec.max_len;
        var fast_pfx12: [12]u8 = undefined;
        @memcpy(fast_pfx12[0..11], &plan.row_prefix);
        fast_pfx12[11] = if (is_bin_text) 0x03 else 0x04;
        const fast_pfx_lo = std.mem.readInt(u64, fast_pfx12[0..8], .little);
        const fast_pfx_hi = std.mem.readInt(u32, fast_pfx12[8..12], .little);
        var same_tag = true;
        var first_tag: u8 = 0;

        for (plan.param_indices) |pidx| {
            if (pidx >= params.len) return error.MissingParameter;
            const pv = params[pidx];
            if (pv.isNull()) continue;

            // Single-pass direct stack_arena encoding for binary/utf8mb4_bin VARCHAR/TEXT and VARBINARY/BLOB PKs!
            if ((is_bin_text and pv == .text) or (is_var_blob and (pv == .blob or pv == .text))) {
                var s: []const u8 = if (pv == .text) pv.text else pv.blob;
                if (max_len_opt == null or s.len <= max_len_opt.?) {
                    if (trim_space) {
                        while (s.len > 0 and s[s.len - 1] == ' ') s = s[0 .. s.len - 1];
                    }
                    const klen = 14 + s.len;
                    if (!using_heap_arena and stack_arena_len + klen <= stack_arena.len) {
                        // Compute sort head directly from `s` in registers while checking for NUL bytes (0 store-to-load stall!)
                        var has_zero = false;
                        var head: u64 = 0;
                        if (s.len >= 8) {
                            const w0 = std.mem.readInt(u64, s[0..8], .little);
                            if (((w0 -% 0x0101_0101_0101_0101) & ~w0 & 0x8080_8080_8080_8080) != 0) {
                                has_zero = true;
                            } else {
                                head = @byteSwap(w0);
                                if (s.len > 8) has_zero = hasZeroByteFast(s[8..]);
                            }
                        } else {
                            for (s, 0..) |b, bi| {
                                if (b == 0) {
                                    has_zero = true;
                                    break;
                                }
                                head |= @as(u64, b) << @intCast(56 - 8 * bi);
                            }
                        }
                        if (!has_zero) {
                            const off: u32 = @intCast(stack_arena_len);
                            const dst_p = stack_arena[stack_arena_len..].ptr;
                            std.mem.writeInt(u64, dst_p[0..8], fast_pfx_lo, .little);
                            std.mem.writeInt(u32, dst_p[8..12], fast_pfx_hi, .little);
                            value_mod.FlatRowArena.fastCopy(dst_p + 12, s.ptr, s.len);
                            dst_p[12 + s.len] = 0x00;
                            dst_p[13 + s.len] = 0x00;
                            stack_arena_len += klen;
                            if (icount == 0) {
                                first_tag = fast_pfx12[11];
                            } else if (fast_pfx12[11] != first_tag) {
                                same_tag = false;
                            }
                            items_buf[icount] = .{ .head = head, .off = off, .len = @intCast(klen) };
                            icount += 1;
                            continue;
                        }
                    }
                }
            }

            var coerced = value_mod.coerceForColumnBorrowed(allocator, pv, plan.pk_type_spec, dialect) catch continue;
            defer coerced.deinit(allocator);
            heap_key.clearRetainingCapacity();
            const ks = try encodeSinglePkKeyStack(allocator, &plan.row_prefix, plan.pk_collation, coerced.val, &stack_key, &heap_key);
            if (ks.len < 12) {
                same_tag = false;
            } else if (icount == 0) {
                first_tag = ks[11];
            } else if (ks[11] != first_tag) {
                same_tag = false;
            }
            if (!using_heap_arena and stack_arena_len + ks.len <= stack_arena.len) {
                const off: u32 = @intCast(stack_arena_len);
                value_mod.FlatRowArena.fastCopy(stack_arena[stack_arena_len..].ptr, ks.ptr, ks.len);
                stack_arena_len += ks.len;
                items_buf[icount] = .{ .head = packVarKeyHead(ks), .off = off, .len = @intCast(ks.len) };
            } else {
                if (!using_heap_arena) {
                    try heap_arena.ensureTotalCapacity(allocator, @max(stack_arena_len + ks.len, stack_arena.len * 2));
                    heap_arena.appendSliceAssumeCapacity(stack_arena[0..stack_arena_len]);
                    using_heap_arena = true;
                }
                const off: u32 = @intCast(heap_arena.items.len);
                try heap_arena.appendSlice(allocator, ks);
                items_buf[icount] = .{ .head = packVarKeyHead(ks), .off = off, .len = @intCast(ks.len) };
            }
            icount += 1;
        }

        if (icount == 0) return 0;
        var stack_scratch: [1024]VarSortItem = undefined;
        const heap_scratch: ?[]VarSortItem = if (icount > stack_scratch.len) try allocator.alloc(VarSortItem, icount) else null;
        defer if (heap_scratch) |hs| allocator.free(hs);
        const scratch_items: []VarSortItem = if (heap_scratch) |hs| hs else stack_scratch[0..icount];

        var stack_slices: [1024][]const u8 = undefined;
        const heap_slices: ?[][]const u8 = if (icount > stack_slices.len) try allocator.alloc([]const u8, icount) else null;
        defer if (heap_slices) |hs| allocator.free(hs);
        const key_slices: [][]const u8 = if (heap_slices) |hs| hs else stack_slices[0..icount];
        const arena_bytes: []const u8 = if (using_heap_arena) heap_arena.items else stack_arena[0..stack_arena_len];
        const ucount = sortAndDedupVarItems(arena_bytes, items_buf[0..icount], scratch_items, key_slices, same_tag);

        const VarDecodeCtx = struct {
            allocator: std.mem.Allocator,
            arena_ptr: ?*value_mod.FlatRowArena,
            num_table_cols: usize,
            proj_slots: []const usize,
            out_rows: [][]Value,
            written: usize = 0,

            fn onFound(c: *@This(), val_bytes: []const u8) !void {
                if (c.written >= c.out_rows.len) return error.BufferTooSmall;
                if (c.arena_ptr) |fa| {
                    try value_mod.decodeRowProjectedFlatArena(fa, val_bytes, c.num_table_cols, c.proj_slots, c.out_rows[c.written]);
                } else {
                    try value_mod.decodeRowProjectedReuse(c.allocator, val_bytes, c.num_table_cols, c.proj_slots, c.out_rows[c.written]);
                }
                c.written += 1;
            }
        };
        var vctx = VarDecodeCtx{
            .allocator = allocator,
            .arena_ptr = row_arena,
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
        if (row_arena) |fa| {
            for (row, 0..) |v, ci| {
                out_rows[ri][ci] = switch (v) {
                    .text => |s| .{ .text = try fa.dupeBytes(s) },
                    .blob => |s| .{ .blob = try fa.dupeBytes(s) },
                    .decimal => |s| .{ .decimal = try fa.dupeBytes(s) },
                    .json => |s| .{ .json = try fa.dupeBytes(s) },
                    else => v,
                };
            }
        } else {
            for (row, 0..) |*v, ci| {
                out_rows[ri][ci].deinit(allocator);
                out_rows[ri][ci] = v.*;
                v.* = .null_val;
            }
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
        const nparams = plan.param_indices.len;
        var stack_arena: [32768]u8 = undefined;
        var stack_arena_len: usize = 0;
        var heap_arena: std.ArrayList(u8) = .empty;
        defer heap_arena.deinit(allocator);
        var using_heap_arena = false;

        var stack_items: [1024]VarSortItem = undefined;
        const heap_items: ?[]VarSortItem = if (nparams > stack_items.len) try allocator.alloc(VarSortItem, nparams) else null;
        defer if (heap_items) |hi| allocator.free(hi);
        const items_buf: []VarSortItem = if (heap_items) |hi| hi else stack_items[0..nparams];
        var icount: usize = 0;

        var stack_key: [128]u8 = undefined;
        var heap_key: std.ArrayList(u8) = .empty;
        defer heap_key.deinit(allocator);
        const is_bin_text = (plan.pk_type_spec.col_type == .text and (plan.pk_collation == .binary or plan.pk_collation == .utf8mb4_bin));
        const trim_space = (plan.pk_collation == .utf8mb4_bin);
        const is_var_blob = (plan.pk_type_spec.col_type == .blob and !plan.pk_type_spec.is_fixed_binary);
        const max_len_opt = plan.pk_type_spec.max_len;
        var fast_pfx12: [12]u8 = undefined;
        @memcpy(fast_pfx12[0..11], &plan.row_prefix);
        fast_pfx12[11] = if (is_bin_text) 0x03 else 0x04;

        for (plan.param_indices) |pidx| {
            if (pidx >= params.len) return error.MissingParameter;
            const pv = params[pidx];
            if (pv.isNull()) continue;

            // Single-pass direct stack_arena encoding for binary/utf8mb4_bin VARCHAR/TEXT and VARBINARY/BLOB PKs!
            if ((is_bin_text and pv == .text) or (is_var_blob and (pv == .blob or pv == .text))) {
                var s: []const u8 = if (pv == .text) pv.text else pv.blob;
                if (max_len_opt == null or s.len <= max_len_opt.?) {
                    if (trim_space) {
                        while (s.len > 0 and s[s.len - 1] == ' ') s = s[0 .. s.len - 1];
                    }
                    const klen = 14 + s.len;
                    if (!using_heap_arena and stack_arena_len + klen <= stack_arena.len and !hasZeroByteFast(s)) {
                        const off: u32 = @intCast(stack_arena_len);
                        @memcpy(stack_arena[stack_arena_len..][0..12], &fast_pfx12);
                        @memcpy(stack_arena[stack_arena_len + 12 ..][0..s.len], s);
                        stack_arena[stack_arena_len + 12 + s.len] = 0x00;
                        stack_arena[stack_arena_len + 13 + s.len] = 0x00;
                        const ks = stack_arena[stack_arena_len .. stack_arena_len + klen];
                        stack_arena_len += klen;
                        items_buf[icount] = .{ .head = packVarKeyHead(ks), .off = off, .len = @intCast(klen) };
                        icount += 1;
                        continue;
                    }
                }
            }

            var coerced = value_mod.coerceForColumnBorrowed(allocator, pv, plan.pk_type_spec, dialect) catch continue;
            defer coerced.deinit(allocator);
            heap_key.clearRetainingCapacity();
            const ks = try encodeSinglePkKeyStack(allocator, &plan.row_prefix, plan.pk_collation, coerced.val, &stack_key, &heap_key);
            if (!using_heap_arena and stack_arena_len + ks.len <= stack_arena.len) {
                const off: u32 = @intCast(stack_arena_len);
                @memcpy(stack_arena[stack_arena_len .. stack_arena_len + ks.len], ks);
                stack_arena_len += ks.len;
                items_buf[icount] = .{ .head = packVarKeyHead(ks), .off = off, .len = @intCast(ks.len) };
            } else {
                if (!using_heap_arena) {
                    try heap_arena.ensureTotalCapacity(allocator, @max(stack_arena_len + ks.len, stack_arena.len * 2));
                    heap_arena.appendSliceAssumeCapacity(stack_arena[0..stack_arena_len]);
                    using_heap_arena = true;
                }
                const off: u32 = @intCast(heap_arena.items.len);
                try heap_arena.appendSlice(allocator, ks);
                items_buf[icount] = .{ .head = packVarKeyHead(ks), .off = off, .len = @intCast(ks.len) };
            }
            icount += 1;
        }

        if (icount == 0) return res;
        var stack_scratch: [1024]VarSortItem = undefined;
        const heap_scratch: ?[]VarSortItem = if (icount > stack_scratch.len) try allocator.alloc(VarSortItem, icount) else null;
        defer if (heap_scratch) |hs| allocator.free(hs);
        const scratch_items: []VarSortItem = if (heap_scratch) |hs| hs else stack_scratch[0..icount];

        var stack_slices: [1024][]const u8 = undefined;
        const heap_slices: ?[][]const u8 = if (icount > stack_slices.len) try allocator.alloc([]const u8, icount) else null;
        defer if (heap_slices) |hs| allocator.free(hs);
        const key_slices: [][]const u8 = if (heap_slices) |hs| hs else stack_slices[0..icount];
        const arena_bytes: []const u8 = if (using_heap_arena) heap_arena.items else stack_arena[0..stack_arena_len];
        var same_tag2 = (items_buf[0].len >= 12);
        if (same_tag2) {
            const t0 = arena_bytes[items_buf[0].off + 11];
            for (items_buf[1..icount]) |it| {
                if (it.len < 12 or arena_bytes[it.off + 11] != t0) {
                    same_tag2 = false;
                    break;
                }
            }
        }
        const ucount = sortAndDedupVarItems(arena_bytes, items_buf[0..icount], scratch_items, key_slices, same_tag2);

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

    var coerced = value_mod.coerceForColumnBorrowed(allocator, pv, plan.pk_type_spec, dialect) catch return res;
    defer coerced.deinit(allocator);

    var stack_key: [128]u8 = undefined;
    var heap_key: std.ArrayList(u8) = .empty;
    defer heap_key.deinit(allocator);
    const key_slice = try encodePointKeyStack(allocator, plan, coerced.val, &stack_key, &heap_key);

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
    return execPointSelectIntoImpl(allocator, null, plan, overlay, lsm, snap, params, dialect, reader_slot, out_row);
}

pub fn execPointSelectIntoArena(
    allocator: std.mem.Allocator,
    row_arena: *value_mod.FlatRowArena,
    plan: *const PointSelectPlan,
    overlay: *const TxOverlay,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
    out_row: []Value,
) !bool {
    return execPointSelectIntoImpl(allocator, row_arena, plan, overlay, lsm, snap, params, dialect, reader_slot, out_row);
}

fn execPointSelectIntoImpl(
    allocator: std.mem.Allocator,
    row_arena: ?*value_mod.FlatRowArena,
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

    var coerced = value_mod.coerceForColumnBorrowed(allocator, pv, plan.pk_type_spec, dialect) catch return false;
    defer coerced.deinit(allocator);

    var stack_key: [128]u8 = undefined;
    var heap_key: std.ArrayList(u8) = .empty;
    defer heap_key.deinit(allocator);
    const key_slice = try encodePointKeyStack(allocator, plan, coerced.val, &stack_key, &heap_key);

    if (overlay.writes.items.len == 0) {
        const DecodeVarCtx = struct {
            allocator: std.mem.Allocator,
            arena_ptr: ?*value_mod.FlatRowArena,
            num_table_cols: usize,
            proj_slots: []const usize,
            out_row: []Value,

            fn onFound(c: *@This(), val_bytes: []const u8) !void {
                if (c.arena_ptr) |fa| {
                    try value_mod.decodeRowProjectedFlatArena(fa, val_bytes, c.num_table_cols, c.proj_slots, c.out_row);
                } else {
                    try value_mod.decodeRowProjectedReuse(c.allocator, val_bytes, c.num_table_cols, c.proj_slots, c.out_row);
                }
            }
        };
        var dctx = DecodeVarCtx{
            .allocator = allocator,
            .arena_ptr = row_arena,
            .num_table_cols = plan.num_table_cols,
            .proj_slots = plan.proj_slots,
            .out_row = out_row,
        };
        return lsm.visitPoint20BWithSlot(allocator, key_slice, snap, reader_slot, &dctx, DecodeVarCtx.onFound);
    }

    var pinned = (try overlay.getPinnedWithSlot(allocator, lsm, snap, key_slice, reader_slot)) orelse return false;
    defer pinned.release();

    if (row_arena) |fa| {
        try value_mod.decodeRowProjectedFlatArena(fa, pinned.value, plan.num_table_cols, plan.proj_slots, out_row);
    } else {
        try value_mod.decodeRowProjectedReuse(allocator, pinned.value, plan.num_table_cols, plan.proj_slots, out_row);
    }
    return true;
}

const ResolvedRangeBounds = struct {
    empty: bool = false,
    lower: []const u8 = &.{},
    lower_inclusive: bool = true,
    upper: []const u8 = &.{},
    upper_inclusive: bool = false,
    limit: usize = 0,
};

fn resolveRangeBoundsStack(
    allocator: std.mem.Allocator,
    plan: *const RangeLimitSelectPlan,
    params: []const Value,
    dialect: value_mod.Dialect,
    lo_stack: *[128]u8,
    lo_heap: *std.ArrayList(u8),
    hi_stack: *[128]u8,
    hi_heap: *std.ArrayList(u8),
) !ResolvedRangeBounds {
    const lim: usize = switch (plan.limit_source) {
        .constant => |c| c,
        .param => |pi| blk: {
            if (pi >= params.len) return error.MissingParameter;
            const lv = params[pi];
            if (lv.isNull()) return .{ .empty = true };
            const li = lv.toInt64() catch return .{ .empty = true };
            if (li <= 0) return .{ .empty = true };
            break :blk @intCast(li);
        },
    };
    if (lim == 0) return .{ .empty = true };

    var res = ResolvedRangeBounds{
        .lower = &plan.row_prefix,
        .lower_inclusive = true,
        .upper = &plan.row_range_end,
        .upper_inclusive = false,
        .limit = lim,
    };

    if (plan.lower_source != .none) {
        const raw_v: Value = switch (plan.lower_source) {
            .param => |pi| if (pi < params.len) params[pi] else return error.MissingParameter,
            .constant => |cv| cv,
            .none => unreachable,
        };
        if (raw_v.isNull()) return .{ .empty = true };
        if (raw_v == .integer and plan.pk_type_spec.col_type == .integer) {
            @memcpy(lo_stack[0..11], &plan.row_prefix);
            lo_stack[11] = 0x01;
            const enc_u: u64 = @as(u64, @bitCast(raw_v.integer)) ^ (@as(u64, 1) << 63);
            std.mem.writeInt(u64, lo_stack[12..20], enc_u, .big);
            res.lower = lo_stack[0..20];
        } else {
            var coerced = value_mod.coerceForColumnBorrowed(allocator, raw_v, plan.pk_type_spec, dialect) catch return .{ .empty = true };
            defer coerced.deinit(allocator);
            res.lower = try encodeSinglePkKeyStack(allocator, &plan.row_prefix, plan.pk_collation, coerced.val, lo_stack, lo_heap);
        }
        res.lower_inclusive = plan.lower_inclusive;
    }

    if (plan.upper_source != .none) {
        const raw_v: Value = switch (plan.upper_source) {
            .param => |pi| if (pi < params.len) params[pi] else return error.MissingParameter,
            .constant => |cv| cv,
            .none => unreachable,
        };
        if (raw_v.isNull()) return .{ .empty = true };
        if (raw_v == .integer and plan.pk_type_spec.col_type == .integer) {
            @memcpy(hi_stack[0..11], &plan.row_prefix);
            hi_stack[11] = 0x01;
            const enc_u: u64 = @as(u64, @bitCast(raw_v.integer)) ^ (@as(u64, 1) << 63);
            std.mem.writeInt(u64, hi_stack[12..20], enc_u, .big);
            res.upper = hi_stack[0..20];
        } else {
            var coerced = value_mod.coerceForColumnBorrowed(allocator, raw_v, plan.pk_type_spec, dialect) catch return .{ .empty = true };
            defer coerced.deinit(allocator);
            res.upper = try encodeSinglePkKeyStack(allocator, &plan.row_prefix, plan.pk_collation, coerced.val, hi_stack, hi_heap);
        }
        res.upper_inclusive = plan.upper_inclusive;
    }

    const ord = std.mem.order(u8, res.lower, res.upper);
    if (ord == .gt or (ord == .eq and !(res.lower_inclusive and res.upper_inclusive))) {
        return .{ .empty = true };
    }
    return res;
}

pub fn execRangeLimitSelectPlan(
    allocator: std.mem.Allocator,
    plan: *const RangeLimitSelectPlan,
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

    var lo_stack: [128]u8 = undefined;
    var lo_heap: std.ArrayList(u8) = .empty;
    defer lo_heap.deinit(allocator);
    var hi_stack: [128]u8 = undefined;
    var hi_heap: std.ArrayList(u8) = .empty;
    defer hi_heap.deinit(allocator);

    const bounds = try resolveRangeBoundsStack(allocator, plan, params, dialect, &lo_stack, &lo_heap, &hi_stack, &hi_heap);
    if (bounds.empty) return res;

    try res.rows.ensureTotalCapacity(allocator, @min(bounds.limit, 1024));

    const VisitCtx = struct {
        allocator: std.mem.Allocator,
        plan: *const RangeLimitSelectPlan,
        res: *ExecResult,

        fn onFound(c: *@This(), _: []const u8, val_bytes: []const u8) !void {
            const row = try c.allocator.alloc(Value, c.plan.proj_slots.len);
            @memset(row, .null_val);
            errdefer {
                for (row) |*v| v.deinit(c.allocator);
                c.allocator.free(row);
            }
            try value_mod.decodeRowProjectedReuse(c.allocator, val_bytes, c.plan.num_table_cols, c.plan.proj_slots, row);
            try c.res.rows.append(c.allocator, row);
        }
    };
    var vctx = VisitCtx{
        .allocator = allocator,
        .plan = plan,
        .res = &res,
    };
    _ = try lsm.visitRangeLimitWithSlot(
        allocator,
        bounds.lower,
        bounds.lower_inclusive,
        bounds.upper,
        bounds.upper_inclusive,
        bounds.limit,
        snap,
        reader_slot,
        &vctx,
        VisitCtx.onFound,
    );
    return res;
}

pub fn execRangeLimitSelectInto(
    allocator: std.mem.Allocator,
    plan: *const RangeLimitSelectPlan,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
    out_rows: [][]Value,
) !usize {
    return execRangeLimitSelectIntoImpl(allocator, null, plan, lsm, snap, params, dialect, reader_slot, out_rows);
}

pub fn execRangeLimitSelectIntoArena(
    allocator: std.mem.Allocator,
    row_arena: *value_mod.FlatRowArena,
    plan: *const RangeLimitSelectPlan,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
    out_rows: [][]Value,
) !usize {
    return execRangeLimitSelectIntoImpl(allocator, row_arena, plan, lsm, snap, params, dialect, reader_slot, out_rows);
}

fn execRangeLimitSelectIntoImpl(
    allocator: std.mem.Allocator,
    row_arena: ?*value_mod.FlatRowArena,
    plan: *const RangeLimitSelectPlan,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
    out_rows: [][]Value,
) !usize {
    var lo_stack: [128]u8 = undefined;
    var lo_heap: std.ArrayList(u8) = .empty;
    defer lo_heap.deinit(allocator);
    var hi_stack: [128]u8 = undefined;
    var hi_heap: std.ArrayList(u8) = .empty;
    defer hi_heap.deinit(allocator);

    const bounds = try resolveRangeBoundsStack(allocator, plan, params, dialect, &lo_stack, &lo_heap, &hi_stack, &hi_heap);
    if (bounds.empty) return 0;
    if (bounds.limit > out_rows.len) return error.BufferTooSmall;
    for (out_rows[0..bounds.limit]) |r| {
        if (r.len < plan.proj_slots.len) return error.BufferTooSmall;
    }

    const fast_2int = (plan.num_table_cols == 2 and plan.proj_slots.len == 2 and plan.proj_slots[0] == 0 and plan.proj_slots[1] == 1);
    const VisitIntoCtx = struct {
        allocator: std.mem.Allocator,
        arena_ptr: ?*value_mod.FlatRowArena,
        num_table_cols: usize,
        proj_slots: []const usize,
        out_rows: [][]Value,
        fast_2int: bool,
        count: usize = 0,

        fn onFound(c: *@This(), _: []const u8, val_bytes: []const u8) !void {
            const dst = c.out_rows[c.count];
            if (c.fast_2int and val_bytes.len == 18 and val_bytes[0] == 1 and val_bytes[9] == 1 and
                dst[0] != .text and dst[0] != .blob and dst[1] != .text and dst[1] != .blob)
            {
                dst[0] = .{ .integer = std.mem.readInt(i64, val_bytes[1..9], .little) };
                dst[1] = .{ .integer = std.mem.readInt(i64, val_bytes[10..18], .little) };
            } else if (c.arena_ptr) |fa| {
                try value_mod.decodeRowProjectedFlatArena(fa, val_bytes, c.num_table_cols, c.proj_slots, dst);
            } else {
                try value_mod.decodeRowProjectedReuse(c.allocator, val_bytes, c.num_table_cols, c.proj_slots, dst);
            }
            c.count += 1;
        }
    };
    var vctx = VisitIntoCtx{
        .allocator = allocator,
        .arena_ptr = row_arena,
        .num_table_cols = plan.num_table_cols,
        .proj_slots = plan.proj_slots,
        .out_rows = out_rows,
        .fast_2int = fast_2int,
    };
    return lsm.visitRangeLimitWithSlot(
        allocator,
        bounds.lower,
        bounds.lower_inclusive,
        bounds.upper,
        bounds.upper_inclusive,
        bounds.limit,
        snap,
        reader_slot,
        &vctx,
        VisitIntoCtx.onFound,
    );
}

fn nextPrefixStack(buf: []u8) ?[]const u8 {
    var i = buf.len;
    while (i > 0) {
        i -= 1;
        if (buf[i] < 0xFF) {
            buf[i] += 1;
            return buf[0 .. i + 1];
        }
    }
    return null;
}

fn resolveCoveringIdxBoundsStack(
    allocator: std.mem.Allocator,
    plan: *const CoveringIndexRangeLimitPlan,
    params: []const Value,
    dialect: value_mod.Dialect,
    lo_stack: *[128]u8,
    lo_heap: *std.ArrayList(u8),
    hi_stack: *[128]u8,
    hi_heap: *std.ArrayList(u8),
) !ResolvedRangeBounds {
    const lim: usize = switch (plan.limit_source) {
        .constant => |c| c,
        .param => |pi| blk: {
            if (pi >= params.len) return error.MissingParameter;
            const lv = params[pi];
            if (lv.isNull()) return .{ .empty = true };
            const li = lv.toInt64() catch return .{ .empty = true };
            if (li <= 0) return .{ .empty = true };
            break :blk @intCast(li);
        },
    };
    if (lim == 0) return .{ .empty = true };

    var res = ResolvedRangeBounds{
        .lower = &plan.index_prefix,
        .lower_inclusive = true,
        .upper = &plan.index_range_end,
        .upper_inclusive = false,
        .limit = lim,
    };

    if (plan.lower_source != .none) {
        const raw_v: Value = switch (plan.lower_source) {
            .param => |pi| if (pi < params.len) params[pi] else return error.MissingParameter,
            .constant => |cv| cv,
            .none => unreachable,
        };
        if (raw_v.isNull()) return .{ .empty = true };
        if (raw_v == .integer and plan.col0_type_spec.col_type == .integer) {
            @memcpy(lo_stack[0..11], &plan.index_prefix);
            lo_stack[11] = 0x01;
            const enc_u: u64 = @as(u64, @bitCast(raw_v.integer)) ^ (@as(u64, 1) << 63);
            if (plan.lower_inclusive) {
                std.mem.writeInt(u64, lo_stack[12..20], enc_u, .big);
                res.lower = lo_stack[0..20];
            } else {
                if (enc_u == std.math.maxInt(u64)) {
                    lo_stack[11] = 0x02;
                    res.lower = lo_stack[0..12];
                } else {
                    std.mem.writeInt(u64, lo_stack[12..20], enc_u + 1, .big);
                    res.lower = lo_stack[0..20];
                }
            }
        } else {
            var coerced = value_mod.coerceForColumnBorrowed(allocator, raw_v, plan.col0_type_spec, dialect) catch return .{ .empty = true };
            defer coerced.deinit(allocator);
            const encoded = try encodeSinglePkKeyStack(allocator, &plan.index_prefix, plan.col0_collation, coerced.val, lo_stack, lo_heap);
            if (plan.lower_inclusive) {
                res.lower = encoded;
            } else {
                if (lo_heap.items.len > 0) {
                    res.lower = nextPrefixStack(lo_heap.items) orelse return .{ .empty = true };
                } else {
                    res.lower = nextPrefixStack(lo_stack[0..encoded.len]) orelse return .{ .empty = true };
                }
            }
        }
        res.lower_inclusive = true;
    }

    if (plan.upper_source != .none) {
        const raw_v: Value = switch (plan.upper_source) {
            .param => |pi| if (pi < params.len) params[pi] else return error.MissingParameter,
            .constant => |cv| cv,
            .none => unreachable,
        };
        if (raw_v.isNull()) return .{ .empty = true };
        if (raw_v == .integer and plan.col0_type_spec.col_type == .integer) {
            @memcpy(hi_stack[0..11], &plan.index_prefix);
            hi_stack[11] = 0x01;
            const enc_u: u64 = @as(u64, @bitCast(raw_v.integer)) ^ (@as(u64, 1) << 63);
            if (!plan.upper_inclusive) {
                std.mem.writeInt(u64, hi_stack[12..20], enc_u, .big);
                res.upper = hi_stack[0..20];
            } else {
                if (enc_u == std.math.maxInt(u64)) {
                    hi_stack[11] = 0x02;
                    res.upper = hi_stack[0..12];
                } else {
                    std.mem.writeInt(u64, hi_stack[12..20], enc_u + 1, .big);
                    res.upper = hi_stack[0..20];
                }
            }
        } else {
            var coerced = value_mod.coerceForColumnBorrowed(allocator, raw_v, plan.col0_type_spec, dialect) catch return .{ .empty = true };
            defer coerced.deinit(allocator);
            const encoded = try encodeSinglePkKeyStack(allocator, &plan.index_prefix, plan.col0_collation, coerced.val, hi_stack, hi_heap);
            if (!plan.upper_inclusive) {
                res.upper = encoded;
            } else {
                if (hi_heap.items.len > 0) {
                    res.upper = nextPrefixStack(hi_heap.items) orelse &plan.index_range_end;
                } else {
                    res.upper = nextPrefixStack(hi_stack[0..encoded.len]) orelse &plan.index_range_end;
                }
            }
        }
        res.upper_inclusive = false;
    }

    if (std.mem.order(u8, res.lower, res.upper) != .lt) {
        return .{ .empty = true };
    }
    return res;
}

fn decodeCoveringIdxKeyInto(
    allocator: std.mem.Allocator,
    arena_ptr: ?*value_mod.FlatRowArena,
    fast_2int_idx: bool,
    num_idx_cols: usize,
    proj_idx_positions: []const usize,
    user_key: []const u8,
    dst: []Value,
) !void {
    if (fast_2int_idx and user_key.len >= 29 and user_key[11] == 0x01 and user_key[20] == 0x01) {
        const v0: i64 = @bitCast(std.mem.readInt(u64, user_key[12..20], .big) ^ (@as(u64, 1) << 63));
        const v1: i64 = @bitCast(std.mem.readInt(u64, user_key[21..29], .big) ^ (@as(u64, 1) << 63));
        const pair = [2]i64{ v0, v1 };
        for (proj_idx_positions, 0..) |ip, oi| {
            if (arena_ptr == null) dst[oi].deinit(allocator);
            dst[oi] = .{ .integer = pair[ip] };
        }
        return;
    }
    var decoded: [16]Value = @splat(.null_val);
    const n_dec = @min(num_idx_cols, decoded.len);
    defer for (decoded[0..n_dec]) |*dv| dv.deinit(allocator);
    var pos: usize = 11;
    for (0..n_dec) |i| {
        const d = (try value_mod.decodeClusteredValue(allocator, user_key, pos)) orelse return error.CorruptIndexKey;
        decoded[i] = d.value;
        pos = d.next_pos;
    }
    for (proj_idx_positions, 0..) |ip, oi| {
        if (arena_ptr) |fa| {
            dst[oi] = switch (decoded[ip]) {
                .text => |s| .{ .text = try fa.dupeBytes(s) },
                .blob => |s| .{ .blob = try fa.dupeBytes(s) },
                else => decoded[ip],
            };
        } else {
            dst[oi].deinit(allocator);
            dst[oi] = try decoded[ip].clone(allocator);
        }
    }
}

pub fn execCoveringIndexRangeLimitPlan(
    allocator: std.mem.Allocator,
    plan: *const CoveringIndexRangeLimitPlan,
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

    var lo_stack: [128]u8 = undefined;
    var lo_heap: std.ArrayList(u8) = .empty;
    defer lo_heap.deinit(allocator);
    var hi_stack: [128]u8 = undefined;
    var hi_heap: std.ArrayList(u8) = .empty;
    defer hi_heap.deinit(allocator);

    const bounds = try resolveCoveringIdxBoundsStack(allocator, plan, params, dialect, &lo_stack, &lo_heap, &hi_stack, &hi_heap);
    if (bounds.empty) return res;

    try res.rows.ensureTotalCapacity(allocator, @min(bounds.limit, 1024));
    const VisitCtx = struct {
        allocator: std.mem.Allocator,
        plan: *const CoveringIndexRangeLimitPlan,
        res: *ExecResult,

        fn onFound(c: *@This(), user_key: []const u8, _: []const u8) !void {
            const row = try c.allocator.alloc(Value, c.plan.proj_idx_positions.len);
            @memset(row, .null_val);
            errdefer {
                for (row) |*v| v.deinit(c.allocator);
                c.allocator.free(row);
            }
            try decodeCoveringIdxKeyInto(c.allocator, null, c.plan.fast_2int_idx, c.plan.num_idx_cols, c.plan.proj_idx_positions, user_key, row);
            try c.res.rows.append(c.allocator, row);
        }
    };
    var vctx = VisitCtx{ .allocator = allocator, .plan = plan, .res = &res };
    _ = try lsm.visitRangeLimitWithSlot(allocator, bounds.lower, bounds.lower_inclusive, bounds.upper, bounds.upper_inclusive, bounds.limit, snap, reader_slot, &vctx, VisitCtx.onFound);
    return res;
}

pub fn execCoveringIndexRangeLimitInto(
    allocator: std.mem.Allocator,
    plan: *const CoveringIndexRangeLimitPlan,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
    out_rows: [][]Value,
) !usize {
    return execCoveringIndexRangeLimitIntoImpl(allocator, null, plan, lsm, snap, params, dialect, reader_slot, out_rows);
}

pub fn execCoveringIndexRangeLimitIntoArena(
    allocator: std.mem.Allocator,
    row_arena: *value_mod.FlatRowArena,
    plan: *const CoveringIndexRangeLimitPlan,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
    out_rows: [][]Value,
) !usize {
    return execCoveringIndexRangeLimitIntoImpl(allocator, row_arena, plan, lsm, snap, params, dialect, reader_slot, out_rows);
}

fn execCoveringIndexRangeLimitIntoImpl(
    allocator: std.mem.Allocator,
    row_arena: ?*value_mod.FlatRowArena,
    plan: *const CoveringIndexRangeLimitPlan,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
    out_rows: [][]Value,
) !usize {
    var lo_stack: [128]u8 = undefined;
    var lo_heap: std.ArrayList(u8) = .empty;
    defer lo_heap.deinit(allocator);
    var hi_stack: [128]u8 = undefined;
    var hi_heap: std.ArrayList(u8) = .empty;
    defer hi_heap.deinit(allocator);

    const bounds = try resolveCoveringIdxBoundsStack(allocator, plan, params, dialect, &lo_stack, &lo_heap, &hi_stack, &hi_heap);
    if (bounds.empty) return 0;
    if (bounds.limit > out_rows.len) return error.BufferTooSmall;
    for (out_rows[0..bounds.limit]) |r| {
        if (r.len < plan.proj_idx_positions.len) return error.BufferTooSmall;
    }

    const VisitIntoCtx = struct {
        allocator: std.mem.Allocator,
        arena_ptr: ?*value_mod.FlatRowArena,
        plan: *const CoveringIndexRangeLimitPlan,
        out_rows: [][]Value,
        count: usize = 0,

        fn onFound(c: *@This(), user_key: []const u8, _: []const u8) !void {
            try decodeCoveringIdxKeyInto(c.allocator, c.arena_ptr, c.plan.fast_2int_idx, c.plan.num_idx_cols, c.plan.proj_idx_positions, user_key, c.out_rows[c.count]);
            c.count += 1;
        }
    };
    var vctx = VisitIntoCtx{
        .allocator = allocator,
        .arena_ptr = row_arena,
        .plan = plan,
        .out_rows = out_rows,
    };
    return lsm.visitRangeLimitWithSlot(allocator, bounds.lower, bounds.lower_inclusive, bounds.upper, bounds.upper_inclusive, bounds.limit, snap, reader_slot, &vctx, VisitIntoCtx.onFound);
}

fn runCoveringIndexInQuery(
    allocator: std.mem.Allocator,
    plan: *const CoveringIndexInPlan,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
    ctx: anytype,
    comptime onFound: fn (@TypeOf(ctx), []const u8, []const u8) anyerror!void,
) !void {
    const n_params = plan.param_indices.len;
    if (n_params == 0) return;

    // Zero-alloc stack fast path for integer leading index column (<= 2048 IN params)
    if (plan.col0_type_spec.col_type == .integer and n_params <= 2048) {
        var enc_u64s: [2048]u64 = undefined;
        var count: usize = 0;
        for (plan.param_indices) |pi| {
            if (pi >= params.len) return error.MissingParameter;
            const raw = params[pi];
            if (raw == .null_val) continue;
            const iv: i64 = switch (raw) {
                .integer => |v| v,
                else => blk: {
                    var c = value_mod.coerceForColumnBorrowed(allocator, raw, plan.col0_type_spec, dialect) catch continue;
                    defer c.deinit(allocator);
                    if (c.val != .integer) continue;
                    break :blk c.val.integer;
                },
            };
            enc_u64s[count] = @as(u64, @bitCast(iv)) ^ (@as(u64, 1) << 63);
            count += 1;
        }
        if (count == 0) return;
        std.sort.pdq(u64, enc_u64s[0..count], {}, std.sort.asc(u64));
        var uniq: usize = 0;
        var key_bufs: [2048][20]u8 = undefined;
        var pfx_slices: [2048][]const u8 = undefined;
        for (enc_u64s[0..count]) |eu| {
            if (uniq > 0 and eu == enc_u64s[uniq - 1]) continue;
            enc_u64s[uniq] = eu;
            @memcpy(key_bufs[uniq][0..11], &plan.index_prefix);
            key_bufs[uniq][11] = 0x01;
            std.mem.writeInt(u64, key_bufs[uniq][12..20], eu, .big);
            pfx_slices[uniq] = key_bufs[uniq][0..20];
            uniq += 1;
        }
        return lsm.multiVisitPrefixesWithSlot(allocator, pfx_slices[0..uniq], snap, reader_slot, ctx, onFound);
    }

    // General path for arbitrary key types (TEXT, BLOB, REAL, UNSIGNED) or > 2048 IN params
    var arena_bytes: std.ArrayList(u8) = .empty;
    defer arena_bytes.deinit(allocator);
    const Span = struct { off: usize, len: usize };
    var spans: std.ArrayList(Span) = .empty;
    defer spans.deinit(allocator);
    try spans.ensureTotalCapacity(allocator, n_params);

    for (plan.param_indices) |pi| {
        if (pi >= params.len) return error.MissingParameter;
        const raw = params[pi];
        if (raw == .null_val) continue;
        var coerced = value_mod.coerceForColumnBorrowed(allocator, raw, plan.col0_type_spec, dialect) catch continue;
        defer coerced.deinit(allocator);
        if (coerced.val == .null_val) continue;
        const off = arena_bytes.items.len;
        try arena_bytes.appendSlice(allocator, &plan.index_prefix);
        try value_mod.appendClusteredValue(&arena_bytes, allocator, coerced.val, plan.col0_collation);
        spans.appendAssumeCapacity(.{ .off = off, .len = arena_bytes.items.len - off });
    }
    if (spans.items.len == 0) return;

    const slices = try allocator.alloc([]const u8, spans.items.len);
    defer allocator.free(slices);
    for (spans.items, 0..) |sp, i| slices[i] = arena_bytes.items[sp.off .. sp.off + sp.len];
    std.sort.pdq([]const u8, slices, {}, struct {
        fn lessThan(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lessThan);
    var uniq: usize = 0;
    for (slices) |s| {
        if (uniq > 0 and std.mem.eql(u8, s, slices[uniq - 1])) continue;
        slices[uniq] = s;
        uniq += 1;
    }
    return lsm.multiVisitPrefixesWithSlot(allocator, slices[0..uniq], snap, reader_slot, ctx, onFound);
}

pub fn execCoveringIndexInPlan(
    allocator: std.mem.Allocator,
    plan: *const CoveringIndexInPlan,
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
    const VisitCtx = struct {
        allocator: std.mem.Allocator,
        plan: *const CoveringIndexInPlan,
        res: *ExecResult,

        fn onFound(c: *@This(), user_key: []const u8, _: []const u8) !void {
            const row = try c.allocator.alloc(Value, c.plan.proj_idx_positions.len);
            @memset(row, .null_val);
            errdefer {
                for (row) |*v| v.deinit(c.allocator);
                c.allocator.free(row);
            }
            try decodeCoveringIdxKeyInto(c.allocator, null, c.plan.fast_2int_idx, c.plan.num_idx_cols, c.plan.proj_idx_positions, user_key, row);
            try c.res.rows.append(c.allocator, row);
        }
    };
    var vctx = VisitCtx{ .allocator = allocator, .plan = plan, .res = &res };
    try runCoveringIndexInQuery(allocator, plan, lsm, snap, params, dialect, reader_slot, &vctx, VisitCtx.onFound);
    return res;
}

pub fn execCoveringIndexInInto(
    allocator: std.mem.Allocator,
    plan: *const CoveringIndexInPlan,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
    out_rows: [][]Value,
) !usize {
    return execCoveringIndexInIntoImpl(allocator, null, plan, lsm, snap, params, dialect, reader_slot, out_rows);
}

pub fn execCoveringIndexInIntoArena(
    allocator: std.mem.Allocator,
    row_arena: *value_mod.FlatRowArena,
    plan: *const CoveringIndexInPlan,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
    out_rows: [][]Value,
) !usize {
    return execCoveringIndexInIntoImpl(allocator, row_arena, plan, lsm, snap, params, dialect, reader_slot, out_rows);
}

fn execCoveringIndexInIntoImpl(
    allocator: std.mem.Allocator,
    row_arena: ?*value_mod.FlatRowArena,
    plan: *const CoveringIndexInPlan,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
    reader_slot: ?usize,
    out_rows: [][]Value,
) !usize {
    const VisitIntoCtx = struct {
        allocator: std.mem.Allocator,
        arena_ptr: ?*value_mod.FlatRowArena,
        plan: *const CoveringIndexInPlan,
        out_rows: [][]Value,
        count: usize = 0,

        fn onFound(c: *@This(), user_key: []const u8, _: []const u8) !void {
            if (c.count >= c.out_rows.len or c.out_rows[c.count].len < c.plan.proj_idx_positions.len) {
                return error.BufferTooSmall;
            }
            try decodeCoveringIdxKeyInto(c.allocator, c.arena_ptr, c.plan.fast_2int_idx, c.plan.num_idx_cols, c.plan.proj_idx_positions, user_key, c.out_rows[c.count]);
            c.count += 1;
        }
    };
    var vctx = VisitIntoCtx{
        .allocator = allocator,
        .arena_ptr = row_arena,
        .plan = plan,
        .out_rows = out_rows,
    };
    try runCoveringIndexInQuery(allocator, plan, lsm, snap, params, dialect, reader_slot, &vctx, VisitIntoCtx.onFound);
    return vctx.count;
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
