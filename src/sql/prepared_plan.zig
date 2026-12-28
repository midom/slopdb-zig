const std = @import("std");
const ast = @import("ast.zig");
const value_mod = @import("value.zig");
const catalog_mod = @import("catalog.zig");
const result_mod = @import("result.zig");
const lsm_mod = @import("../storage/lsm.zig");
const collation_mod = @import("collation.zig");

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
    insert_plan: InsertPlan,
    delete_pk: DeletePkPlan,
    none,

    pub fn deinit(self: *CompiledPlan, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .point_select => |*ps| ps.deinit(allocator),
            .insert_plan => |*ip| ip.deinit(allocator),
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
    if (wh.* != .binary or wh.binary.op != .eq) return .none;

    const canon = try Catalog.canonicalName(allocator, fr.table.schema, fr.table.name, current_schema);
    defer allocator.free(canon);
    const tbl = catalog.getTable(canon) orelse return .none;
    if (tbl.pk_columns.items.len != 1) return .none;

    const pk_name = tbl.pk_columns.items[0];
    const pk_idx = tbl.findColumnIndex(pk_name) orelse return .none;

    // Check `pk = ?` (parameterized point lookup; AST param.index is 1-based)
    var param_idx_opt: ?usize = null;
    if (wh.binary.left.* == .column_ref and std.ascii.eqlIgnoreCase(wh.binary.left.column_ref.column, pk_name) and wh.binary.right.* == .param) {
        if (wh.binary.right.param.index > 0) param_idx_opt = wh.binary.right.param.index - 1;
    } else if (wh.binary.right.* == .column_ref and std.ascii.eqlIgnoreCase(wh.binary.right.column_ref.column, pk_name) and wh.binary.left.* == .param) {
        if (wh.binary.left.param.index > 0) param_idx_opt = wh.binary.left.param.index - 1;
    }
    const param_idx = param_idx_opt orelse return .none;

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
                if (ex.expr.* != .column_ref) return .none;
                const ci = tbl.findColumnIndex(ex.expr.column_ref.column) orelse return .none;
                try slots.append(allocator, ci);
                try names.append(allocator, try allocator.dupe(u8, ex.alias orelse tbl.columns.items[ci].name));
                try specs.append(allocator, tbl.columns.items[ci].type_spec);
            },
        }
    }

    return .{ .point_select = .{
        .table_name = try allocator.dupe(u8, canon),
        .row_prefix = tbl.rowPrefix(),
        .num_table_cols = tbl.columns.items.len,
        .pk_col_idx = pk_idx,
        .pk_type_spec = tbl.columns.items[pk_idx].type_spec,
        .pk_collation = tbl.columns.items[pk_idx].effectiveCollation(tbl.default_collation, catalog.collation),
        .param_idx = param_idx,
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

pub fn execInsertPlan(
    allocator: std.mem.Allocator,
    plan: *const InsertPlan,
    overlay: *TxOverlay,
    lsm: *lsm_mod.LSMTree,
    snap: u64,
    params: []const Value,
    dialect: value_mod.Dialect,
) !ExecResult {
    const row = try allocator.alloc(Value, plan.num_table_cols);
    @memset(row, .null_val);
    defer value_mod.freeRow(allocator, row);

    for (plan.sources, 0..) |src, i| {
        const raw_v = switch (src) {
            .param => |pi| if (pi < params.len) params[pi] else return error.MissingParameter,
            .constant => |cv| cv,
        };
        if (raw_v.isNull()) {
            if (plan.col_not_null[i]) return error.NotNullConstraintViolation;
            row[i] = .null_val;
        } else {
            row[i] = try value_mod.coerceForColumn(allocator, raw_v, plan.col_specs[i], dialect);
        }
    }

    var kbuf: std.ArrayList(u8) = .empty;
    defer kbuf.deinit(allocator);
    try kbuf.appendSlice(allocator, &plan.row_prefix);
    for (plan.pk_col_indices) |pi| {
        try value_mod.appendClusteredValue(&kbuf, allocator, row[pi], plan.col_colls[pi]);
    }

    if (try overlay.get(allocator, lsm, snap, kbuf.items)) |existing| {
        allocator.free(existing);
        return error.PrimaryKeyViolation;
    }

    const encoded = try value_mod.encodeRow(allocator, row);
    defer allocator.free(encoded);
    try overlay.put(kbuf.items, encoded, plan.temporary);

    var res = ExecResult.init(allocator);
    res.affected_rows = 1;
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
) !ExecResult {
    var res = ExecResult.init(allocator);
    if (plan.param_idx >= params.len) return error.MissingParameter;
    const pv = params[plan.param_idx];
    if (pv.isNull()) return res;

    var coerced = value_mod.coerceForColumn(allocator, pv, plan.pk_type_spec, dialect) catch return res;
    defer coerced.deinit(allocator);

    var kbuf: std.ArrayList(u8) = .empty;
    defer kbuf.deinit(allocator);
    try kbuf.appendSlice(allocator, &plan.row_prefix);
    try value_mod.appendClusteredValue(&kbuf, allocator, coerced, plan.pk_collation);

    if (try overlay.get(allocator, lsm, snap, kbuf.items)) |existing| {
        allocator.free(existing);
        try overlay.delete(kbuf.items, plan.temporary);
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

    if (try overlay.getWithSlot(allocator, lsm, snap, key_slice, reader_slot)) |row_bytes| {
        defer allocator.free(row_bytes);
        const full_row = try value_mod.decodeRow(allocator, row_bytes, plan.num_table_cols);
        defer value_mod.freeRow(allocator, full_row);
        const out_row = try allocator.alloc(Value, plan.proj_slots.len);
        @memset(out_row, .null_val);
        errdefer value_mod.freeRow(allocator, out_row);
        // Move values directly when slot appears once (avoids copying BLOB/TEXT payloads!)
        for (plan.proj_slots, 0..) |slot, oi| {
            var duplicated = false;
            for (plan.proj_slots[oi + 1 ..]) |later| {
                if (later == slot) {
                    duplicated = true;
                    break;
                }
            }
            if (duplicated) {
                out_row[oi] = try full_row[slot].clone(allocator);
            } else {
                out_row[oi] = full_row[slot];
                full_row[slot] = .null_val;
            }
        }
        try res.addRow(out_row);
    }
    return res;
}

/// Zero-header-allocation point-select execution writing directly into caller-owned `out_row`.
/// Caller owns any allocated Values written into `out_row` (free previous values before reuse).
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

    var coerced = value_mod.coerceForColumn(allocator, pv, plan.pk_type_spec, dialect) catch return false;
    defer coerced.deinit(allocator);

    var stack_key: [128]u8 = undefined;
    var heap_key: std.ArrayList(u8) = .empty;
    defer heap_key.deinit(allocator);
    const key_slice = try encodePointKeyStack(allocator, plan, coerced, &stack_key, &heap_key);

    const row_bytes = (try overlay.getWithSlot(allocator, lsm, snap, key_slice, reader_slot)) orelse return false;
    defer allocator.free(row_bytes);

    const full_row = try value_mod.decodeRow(allocator, row_bytes, plan.num_table_cols);
    defer value_mod.freeRow(allocator, full_row);

    for (plan.proj_slots, 0..) |slot, oi| {
        var duplicated = false;
        for (plan.proj_slots[oi + 1 ..]) |later| {
            if (later == slot) {
                duplicated = true;
                break;
            }
        }
        out_row[oi].deinit(allocator);
        if (duplicated) {
            out_row[oi] = try full_row[slot].clone(allocator);
        } else {
            out_row[oi] = full_row[slot];
            full_row[slot] = .null_val;
        }
    }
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
