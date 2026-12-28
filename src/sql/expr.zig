const std = @import("std");
const ast = @import("ast.zig");
const value_mod = @import("value.zig");
const Collation = @import("collation.zig").Collation;
const coll_mod = @import("collation.zig");
const functions = @import("functions.zig");
const Decimal = @import("../util/decimal.zig").Decimal;
const json_mod = @import("../util/json.zig");
const regex_mod = @import("../util/regex.zig");
const fulltext = @import("fulltext.zig");
const catalog_mod = @import("catalog.zig");
const virtual_catalogs = @import("virtual_catalogs.zig");

const Value = value_mod.Value;
const Dialect = value_mod.Dialect;

pub const ColumnBinding = struct {
    table: []const u8, // table name or alias
    column: []const u8,
    value: Value,
    collation: ?Collation = null,
};

pub const SubqueryEvalFn = *const fn (ctx: *anyopaque, query: *const ast.QueryStmt) anyerror!SubqueryResult;

pub const SubqueryResult = struct {
    rows: std.ArrayList([]Value),
    allocator: std.mem.Allocator,

    pub fn deinit(self: *SubqueryResult) void {
        for (self.rows.items) |r| value_mod.freeRow(self.allocator, r);
        self.rows.deinit(self.allocator);
    }
};

pub const EvalContext = struct {
    allocator: std.mem.Allocator,
    bindings: []const ColumnBinding = &.{},
    outer_bindings: []const ColumnBinding = &.{},
    excluded_bindings: []const ColumnBinding = &.{},
    params: []const Value = &.{},
    session: *const functions.SessionInfo,
    user_vars: ?*std.StringHashMap(Value) = null,
    subquery_ctx: ?*anyopaque = null,
    subquery_fn: ?SubqueryEvalFn = null,
    agg_values: ?*const std.AutoHashMap(usize, Value) = null,
    catalog: ?*const catalog_mod.Catalog = null,
};

pub fn evalExpr(ctx: *const EvalContext, expr: *const ast.Expr) anyerror!Value {
    const alloc = ctx.allocator;

    // Check if precomputed aggregate/window map contains this AST node pointer
    if (ctx.agg_values) |amap| {
        if (amap.get(@intFromPtr(expr))) |v| {
            return v.clone(alloc);
        }
    }

    switch (expr.*) {
        .null_lit => return .null_val,
        .bool_lit => |b| return if (ctx.session.dialect == .postgres) .{ .boolean = b } else .{ .integer = if (b) 1 else 0 },
        .int_lit => |i| return .{ .integer = i },
        .uint_lit => |u| return .{ .unsigned = u },
        .float_lit => |f| return .{ .real = f.val },
        .decimal_lit => |s| return .{ .decimal = try alloc.dupe(u8, s) },
        .string_lit => |s| return .{ .text = try alloc.dupe(u8, s) },
        .blob_lit => |b| return .{ .blob = try alloc.dupe(u8, b) },
        .param => |p| {
            if (p.index == 0 or p.index > ctx.params.len) return error.MissingParameter;
            return ctx.params[p.index - 1].clone(alloc);
        },
        .user_var => |name| {
            if (ctx.user_vars) |uv| {
                if (uv.get(name)) |v| return v.clone(alloc);
            }
            return .null_val;
        },
        .sys_var => |name| {
            return evalSysVar(alloc, name, ctx.session);
        },
        .column_ref => |cr| {
            return resolveColumn(ctx, cr.table, cr.column);
        },
        .unary => |u| {
            var val = try evalExpr(ctx, u.operand);
            defer val.deinit(alloc);
            switch (u.op) {
                .pos => {
                    if (val.isNull()) return .null_val;
                    return switch (val) {
                        .integer, .unsigned, .real, .decimal, .boolean => val.clone(alloc),
                        else => error.TypeMismatch,
                    };
                },
                .binary_cast => return switch (val) {
                    .null_val => .null_val,
                    .blob => |b| .{ .blob = try alloc.dupe(u8, b) },
                    else => .{ .blob = try val.toStringAlloc(alloc) },
                },
                .not => {
                    if (val.isNull()) return .null_val;
                    const res = !val.isTruthy();
                    return if (ctx.session.dialect == .postgres) .{ .boolean = res } else .{ .integer = if (res) 1 else 0 };
                },
                .bit_not => {
                    if (val.isNull()) return .null_val;
                    return .{ .integer = ~(try val.toInt64()) };
                },
                .neg => {
                    if (val.isNull()) return .null_val;
                    return switch (val) {
                        .integer => |i| if (i == std.math.minInt(i64)) error.IntegerOverflow else .{ .integer = -i },
                        .real => |r| .{ .real = -r },
                        .decimal => |s| blk: {
                            var d = try Decimal.parse(alloc, s);
                            defer d.deinit();
                            if (!d.isZero()) d.coeff.negate();
                            break :blk .{ .decimal = try d.toString(alloc) };
                        },
                        else => .{ .real = -(try val.toFloat64()) },
                    };
                },
            }
        },
        .binary => |bin| {
            return evalBinary(ctx, bin.op, bin.left, bin.right);
        },
        .is_null => |isn| {
            var val = try evalExpr(ctx, isn.expr);
            defer val.deinit(alloc);
            const res = if (isn.negated) !val.isNull() else val.isNull();
            return makeBool(ctx.session.dialect, res);
        },
        .between => |bt| {
            var v = try evalExpr(ctx, bt.expr);
            defer v.deinit(alloc);
            var lo = try evalExpr(ctx, bt.low);
            defer lo.deinit(alloc);
            var hi = try evalExpr(ctx, bt.high);
            defer hi.deinit(alloc);
            if (v.isNull()) return .null_val;
            const coll = inferExprCollation(ctx, bt.expr);
            const ge_lo: ?bool = if (lo.isNull()) null else (try Value.compare(alloc, v, lo, coll)) != .lt;
            const le_hi: ?bool = if (hi.isNull()) null else (try Value.compare(alloc, v, hi, coll)) != .gt;
            const res: ?bool = if (ge_lo == false or le_hi == false)
                false
            else if (ge_lo == true and le_hi == true)
                true
            else
                null;
            if (res == null) return .null_val;
            return makeBool(ctx.session.dialect, if (bt.negated) !res.? else res.?);
        },
        .in_list => |inl| {
            var v = try evalExpr(ctx, inl.expr);
            defer v.deinit(alloc);
            if (v.isNull()) return .null_val;
            const coll = inferExprCollation(ctx, inl.expr);
            var saw_null = false;
            for (inl.values) |item_e| {
                var iv = try evalExpr(ctx, item_e);
                defer iv.deinit(alloc);
                if (iv.isNull()) {
                    saw_null = true;
                    continue;
                }
                if ((try Value.compare(alloc, v, iv, coll)) == .eq) {
                    return makeBool(ctx.session.dialect, !inl.negated);
                }
            }
            if (saw_null) return .null_val;
            return makeBool(ctx.session.dialect, inl.negated);
        },
        .in_subquery => |ins| {
            var v = try evalExpr(ctx, ins.expr);
            defer v.deinit(alloc);
            if (ctx.subquery_fn == null) return error.SubqueryNotSupported;
            var sub = try ctx.subquery_fn.?(ctx.subquery_ctx.?, ins.query);
            defer sub.deinit();
            if (sub.rows.items.len == 0) return makeBool(ctx.session.dialect, ins.negated);
            if (v.isNull()) return .null_val;
            const coll = inferExprCollation(ctx, ins.expr);
            var saw_null = false;
            for (sub.rows.items) |r| {
                if (r.len != 1) return error.SubqueryColumnsMismatch;
                if (r[0].isNull()) {
                    saw_null = true;
                    continue;
                }
                if ((try Value.compare(alloc, v, r[0], coll)) == .eq) {
                    return makeBool(ctx.session.dialect, !ins.negated);
                }
            }
            if (saw_null) return .null_val;
            return makeBool(ctx.session.dialect, ins.negated);
        },
        .like => |lk| {
            var v = try evalExpr(ctx, lk.expr);
            defer v.deinit(alloc);
            var pat = try evalExpr(ctx, lk.pattern);
            defer pat.deinit(alloc);
            if (v.isNull() or pat.isNull()) return .null_val;
            const vs = try v.toStringAlloc(alloc);
            defer alloc.free(vs);
            const ps = try pat.toStringAlloc(alloc);
            defer alloc.free(ps);

            var matched = false;
            if (lk.is_glob) {
                matched = coll_mod.globMatch(vs, ps);
            } else {
                var esc: ?u8 = if (ctx.session.dialect == .mysql) '\\' else null;
                if (lk.escape) |ee| {
                    var ev = try evalExpr(ctx, ee);
                    defer ev.deinit(alloc);
                    if (ev.isNull()) return .null_val;
                    const es = try ev.toStringAlloc(alloc);
                    defer alloc.free(es);
                    if (es.len != 1) return error.InvalidEscape;
                    esc = es[0];
                }
                const coll = inferExprCollation(ctx, lk.expr);
                const force_ci = lk.case_insensitive or (ctx.session.dialect == .native and coll == .binary);
                matched = try coll.likeMatch(alloc, vs, ps, esc, force_ci);
            }
            return makeBool(ctx.session.dialect, if (lk.negated) !matched else matched);
        },
        .case_expr => |ce| {
            var op_val: ?Value = if (ce.operand) |op| try evalExpr(ctx, op) else null;
            defer if (op_val) |*v| v.deinit(alloc);
            for (ce.whens) |w| {
                var cond_v = try evalExpr(ctx, w.cond);
                defer cond_v.deinit(alloc);
                const hit = if (op_val) |ov| blk: {
                    if (ov.isNull() or cond_v.isNull()) break :blk false;
                    break :blk (try Value.compare(alloc, ov, cond_v, ctx.session.collation)) == .eq;
                } else cond_v.isTruthy();
                if (hit) return evalExpr(ctx, w.result);
            }
            if (ce.else_expr) |ee| return evalExpr(ctx, ee);
            return .null_val;
        },
        .cast => |ca| {
            if (ca.target.col_type == .unknown) return error.InvalidCastType;
            var v = try evalExpr(ctx, ca.expr);
            defer v.deinit(alloc);
            return value_mod.coerceForColumn(alloc, v, ca.target, ctx.session.dialect);
        },
        .collate => |co| {
            return evalExpr(ctx, co.expr);
        },
        .exists => |ex| {
            if (ctx.subquery_fn == null) return error.SubqueryNotSupported;
            var sub = try ctx.subquery_fn.?(ctx.subquery_ctx.?, ex.query);
            defer sub.deinit();
            const hit = sub.rows.items.len > 0;
            return makeBool(ctx.session.dialect, if (ex.negated) !hit else hit);
        },
        .subquery => |q| {
            if (ctx.subquery_fn == null) return error.SubqueryNotSupported;
            var sub = try ctx.subquery_fn.?(ctx.subquery_ctx.?, q);
            defer sub.deinit();
            if (sub.rows.items.len == 0) return .null_val;
            if (sub.rows.items.len > 1) return error.SubqueryTooManyRows;
            if (sub.rows.items[0].len != 1) return error.SubqueryColumnsMismatch;
            return sub.rows.items[0][0].clone(alloc);
        },
        .func_call => |fc| {
            // MySQL NAME_CONST(name, literal_value)
            if (std.ascii.eqlIgnoreCase(fc.name, "NAME_CONST")) {
                if (fc.args.len != 2) return error.InvalidArguments;
                if (fc.args[0].* != .string_lit) return error.InvalidArguments;
                const val_e = fc.args[1];
                const is_const = switch (val_e.*) {
                    .null_lit, .bool_lit, .int_lit, .uint_lit, .float_lit, .string_lit, .blob_lit => true,
                    .unary => |u| (u.op == .neg or u.op == .pos) and (u.operand.* == .int_lit or u.operand.* == .uint_lit or u.operand.* == .float_lit),
                    else => false,
                };
                if (!is_const) return error.InvalidArguments;
                return evalExpr(ctx, val_e);
            }
            // PostgreSQL TO_HEX(CAST(x AS INTEGER)) uses 32-bit hex width!
            if (ctx.session.dialect == .postgres and std.ascii.eqlIgnoreCase(fc.name, "TO_HEX") and fc.args.len == 1 and fc.args[0].* == .cast and fc.args[0].cast.target.int_bits == 32) {
                var v = try evalExpr(ctx, fc.args[0]);
                defer v.deinit(alloc);
                if (v.isNull()) return .null_val;
                const u32v: u32 = @truncate(@as(u64, @bitCast(try v.toInt64())));
                return .{ .text = try std.fmt.allocPrint(alloc, "{x}", .{u32v}) };
            }
            // MySQL `ON DUPLICATE KEY UPDATE col = VALUES(col)` resolves from excluded_bindings!
            if (std.ascii.eqlIgnoreCase(fc.name, "VALUES") and fc.args.len == 1 and ctx.excluded_bindings.len > 0) {
                if (fc.args[0].* == .column_ref) {
                    const col_n = fc.args[0].column_ref.column;
                    for (ctx.excluded_bindings) |b| {
                        if (std.ascii.eqlIgnoreCase(b.column, col_n)) return b.value.clone(alloc);
                    }
                    return error.ColumnNotFound;
                }
            }
            var eval_args: std.ArrayList(Value) = .empty;
            defer {
                for (eval_args.items) |*a| a.deinit(alloc);
                eval_args.deinit(alloc);
            }
            for (fc.args) |ae| {
                try eval_args.append(alloc, try evalExpr(ctx, ae));
            }
            if (ctx.catalog) |cat| {
                if (try evalPgCatalogFunc(alloc, fc.name, eval_args.items, cat, ctx.session)) |pv| {
                    return pv;
                }
            }
            return functions.evalScalarFunction(alloc, fc.name, eval_args.items, ctx.session);
        },
        .match_against => |ma| {
            var qv = try evalExpr(ctx, ma.query);
            defer qv.deinit(alloc);
            if (qv.isNull()) return .{ .real = 0.0 };
            const qs = try qv.toStringAlloc(alloc);
            defer alloc.free(qs);

            var field_strs: std.ArrayList([]u8) = .empty;
            defer {
                for (field_strs.items) |fs| alloc.free(fs);
                field_strs.deinit(alloc);
            }
            for (ma.columns) |ce| {
                var cv = try evalExpr(ctx, ce);
                defer cv.deinit(alloc);
                if (cv.isNull()) {
                    try field_strs.append(alloc, try alloc.dupe(u8, ""));
                } else {
                    try field_strs.append(alloc, try cv.toStringAlloc(alloc));
                }
            }
            const slices = try alloc.alloc([]const u8, field_strs.items.len);
            defer alloc.free(slices);
            for (field_strs.items, 0..) |fs, i| slices[i] = fs;
            const cfg = fulltext.Config{ .min_token_length = 1, .stopword_mode = .none };
            const sc = try fulltext.scoreDocument(alloc, slices, qs, ma.mode, &cfg);
            return .{ .real = sc };
        },
        .interval_lit => |iv| {
            var v = try evalExpr(ctx, iv.value);
            defer v.deinit(alloc);
            const s = try v.toStringAlloc(alloc);
            defer alloc.free(s);
            return .{ .text = try std.fmt.allocPrint(alloc, "{s} {s}", .{ s, iv.unit }) };
        },
    }
}

fn evalPgCatalogFunc(
    alloc: std.mem.Allocator,
    name: []const u8,
    args: []const Value,
    cat: *const catalog_mod.Catalog,
    session: *const functions.SessionInfo,
) !?Value {
    if (std.ascii.eqlIgnoreCase(name, "TO_REGNAMESPACE")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(alloc);
        defer alloc.free(s);
        const low = try catalog_mod.Catalog.lowerDup(alloc, s);
        defer alloc.free(low);
        if (std.mem.eql(u8, low, "public") or std.mem.eql(u8, low, "main")) return .{ .integer = 2200 };
        if (std.mem.eql(u8, low, "pg_catalog")) return .{ .integer = 11 };
        if (std.mem.eql(u8, low, "information_schema")) return .{ .integer = 13207 };
        if (cat.namespaces.contains(low)) return .{ .integer = virtual_catalogs.pgNamespaceOID(low) };
        return .null_val;
    }
    if (std.ascii.eqlIgnoreCase(name, "TO_REGCLASS")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const s = try args[0].toStringAlloc(alloc);
        defer alloc.free(s);
        var sc: ?[]const u8 = null;
        var obj: []const u8 = s;
        if (std.mem.indexOfScalar(u8, s, '.')) |dot| {
            sc = s[0..dot];
            obj = s[dot + 1 ..];
        }
        const canon = try catalog_mod.Catalog.canonicalName(alloc, sc, obj, session.current_schema);
        defer alloc.free(canon);
        if (cat.getTable(canon)) |tbl| return .{ .integer = virtual_catalogs.pgObjectOID(tbl.id) };
        if (cat.views.contains(canon)) {
            var kbuf: [256]u8 = undefined;
            const vkey = std.fmt.bufPrint(&kbuf, "view:{s}", .{canon}) catch canon;
            return .{ .integer = virtual_catalogs.pgSyntheticOID(vkey) };
        }
        var iit = cat.indexes.valueIterator();
        while (iit.next()) |idx| {
            if (std.ascii.eqlIgnoreCase(idx.sqlName(), obj) or std.ascii.eqlIgnoreCase(idx.name, canon)) {
                return .{ .integer = virtual_catalogs.pgObjectOID(idx.id) };
            }
        }
        var tit = cat.tables.valueIterator();
        while (tit.next()) |tbl| {
            if (tbl.pk_columns.items.len == 0) continue;
            const pkn = try virtual_catalogs.pgPrimaryName(alloc, tbl);
            defer alloc.free(pkn);
            if (std.ascii.eqlIgnoreCase(pkn, obj)) {
                if (sc) |s_in| {
                    const tsp = virtual_catalogs.splitCanonical(tbl.name);
                    const t_sc = if (std.mem.eql(u8, tsp.schema, "main")) "public" else tsp.schema;
                    if (!std.ascii.eqlIgnoreCase(s_in, t_sc) and !std.ascii.eqlIgnoreCase(s_in, tsp.schema)) continue;
                }
                return .{ .integer = virtual_catalogs.pgPrimaryOID(tbl) };
            }
        }
        return .null_val;
    }
    if (std.ascii.eqlIgnoreCase(name, "PG_TABLE_IS_VISIBLE")) {
        if (args.len != 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const oid = try args[0].toInt64();
        var tit = cat.tables.valueIterator();
        while (tit.next()) |tbl| {
            if (virtual_catalogs.pgObjectOID(tbl.id) == oid) {
                return if (session.dialect == .postgres) .{ .boolean = true } else .{ .integer = 1 };
            }
        }
        return if (session.dialect == .postgres) .{ .boolean = false } else .{ .integer = 0 };
    }
    if (std.ascii.eqlIgnoreCase(name, "PG_GET_VIEWDEF")) {
        if (args.len < 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        if (args[0] == .integer) {
            const oid = args[0].integer;
            var vit = cat.views.valueIterator();
            while (vit.next()) |vw| {
                var kbuf: [256]u8 = undefined;
                const vkey = std.fmt.bufPrint(&kbuf, "view:{s}", .{vw.name}) catch vw.name;
                if (virtual_catalogs.pgSyntheticOID(vkey) == oid) return .{ .text = try alloc.dupe(u8, vw.query_sql) };
            }
            return .null_val;
        }
        const s = try args[0].toStringAlloc(alloc);
        defer alloc.free(s);
        const canon = try catalog_mod.Catalog.canonicalName(alloc, null, s, session.current_schema);
        defer alloc.free(canon);
        if (cat.views.getPtr(canon)) |vw| return .{ .text = try alloc.dupe(u8, vw.query_sql) };
        return .null_val;
    }
    if (std.ascii.eqlIgnoreCase(name, "PG_GET_INDEXDEF")) {
        if (args.len < 1) return error.InvalidArguments;
        if (args[0].isNull()) return .null_val;
        const oid = try args[0].toInt64();
        var iit = cat.indexes.valueIterator();
        while (iit.next()) |idx| {
            if (virtual_catalogs.pgObjectOID(idx.id) == oid) {
                return .{ .text = try virtual_catalogs.formatCreateIndexSql(alloc, idx) };
            }
        }
        return .null_val;
    }
    return null;
}

fn evalBinary(ctx: *const EvalContext, op: ast.BinaryOp, left_e: *const ast.Expr, right_e: *const ast.Expr) anyerror!Value {
    const alloc = ctx.allocator;

    // Assignment operator :=
    if (op == .assign) {
        var rv = try evalExpr(ctx, right_e);
        if (left_e.* == .user_var) {
            if (ctx.user_vars) |uv| {
                const k = left_e.user_var;
                if (uv.getPtr(k)) |ptr| {
                    ptr.deinit(uv.allocator);
                    ptr.* = try rv.clone(uv.allocator);
                } else {
                    try uv.put(try uv.allocator.dupe(u8, k), try rv.clone(uv.allocator));
                }
            }
        }
        return rv;
    }

    // SQL 3-valued AND / OR
    if (op == .and_op) {
        var lv = try evalExpr(ctx, left_e);
        defer lv.deinit(alloc);
        const lb = lv.toTriBool();
        if (lb == false) return makeBool(ctx.session.dialect, false);
        var rv = try evalExpr(ctx, right_e);
        defer rv.deinit(alloc);
        const rb = rv.toTriBool();
        if (rb == false) return makeBool(ctx.session.dialect, false);
        if (lb == true and rb == true) return makeBool(ctx.session.dialect, true);
        return .null_val;
    }
    if (op == .or_op) {
        var lv = try evalExpr(ctx, left_e);
        defer lv.deinit(alloc);
        const lb = lv.toTriBool();
        if (lb == true) return makeBool(ctx.session.dialect, true);
        var rv = try evalExpr(ctx, right_e);
        defer rv.deinit(alloc);
        const rb = rv.toTriBool();
        if (rb == true) return makeBool(ctx.session.dialect, true);
        if (lb == false and rb == false) return makeBool(ctx.session.dialect, false);
        return .null_val;
    }

    var lv = try evalExpr(ctx, left_e);
    defer lv.deinit(alloc);
    var rv = try evalExpr(ctx, right_e);
    defer rv.deinit(alloc);

    // IS [NOT] DISTINCT FROM handles NULLs
    if (op == .is_distinct or op == .is_not_distinct) {
        const coll = inferExprCollation(ctx, left_e);
        const equal = if (lv.isNull() and rv.isNull())
            true
        else if (lv.isNull() or rv.isNull())
            false
        else
            (try Value.compare(alloc, lv, rv, coll)) == .eq;
        return makeBool(ctx.session.dialect, if (op == .is_distinct) !equal else equal);
    }

    if (lv.isNull() or rv.isNull()) return .null_val;

    // JSON operators: ->, ->>, #>, #>>
    if (op == .json_get or op == .json_get_text or op == .json_path or op == .json_path_text) {
        var doc = try functions.parseValueAsJson(alloc, lv);
        defer doc.deinit(alloc);
        const want_text = (op == .json_get_text or op == .json_path_text);

        if (op == .json_path or op == .json_path_text) {
            const pstr = try rv.toStringAlloc(alloc);
            defer alloc.free(pstr);
            const parts = try json_mod.parsePGPath(alloc, pstr);
            defer {
                for (parts) |p| alloc.free(p);
                alloc.free(parts);
            }
            var cur: *const json_mod.JsonValue = &doc;
            for (parts) |part| {
                switch (cur.*) {
                    .object => {
                        cur = cur.objectGet(part) orelse return .null_val;
                    },
                    .array => |*arr| {
                        const idx = std.fmt.parseInt(i64, part, 10) catch return .null_val;
                        const resolved: usize = if (idx >= 0) @intCast(idx) else blk: {
                            const r = @as(i64, @intCast(arr.items.len)) + idx;
                            if (r < 0) return .null_val;
                            break :blk @intCast(r);
                        };
                        if (resolved >= arr.items.len) return .null_val;
                        cur = &arr.items[resolved];
                    },
                    else => return .null_val,
                }
            }
            return jsonResultValue(alloc, cur, want_text);
        }

        // -> / ->>: MySQL $.path, integer array index, or bare key
        if (rv == .integer) {
            if (doc != .array) return .null_val;
            const idx = rv.integer;
            const resolved: usize = if (idx >= 0) @intCast(idx) else blk: {
                const r = @as(i64, @intCast(doc.array.items.len)) + idx;
                if (r < 0) return .null_val;
                break :blk @intCast(r);
            };
            if (resolved >= doc.array.items.len) return .null_val;
            return jsonResultValue(alloc, &doc.array.items[resolved], want_text);
        }
        const key_s = try rv.toStringAlloc(alloc);
        defer alloc.free(key_s);
        if (std.mem.startsWith(u8, key_s, "$")) {
            const steps = try json_mod.parseMySQLPath(alloc, key_s);
            defer json_mod.freePath(alloc, steps);
            var matches = try json_mod.extractMatches(alloc, &doc, steps);
            defer matches.deinit(alloc);
            if (matches.items.len == 0) return .null_val;
            return jsonResultValue(alloc, matches.items[0], want_text);
        }
        const child = doc.objectGet(key_s) orelse return .null_val;
        return jsonResultValue(alloc, child, want_text);
    }

    // String concatenation ||
    if (op == .concat) {
        const ls = try lv.toStringAlloc(alloc);
        defer alloc.free(ls);
        const rs = try rv.toStringAlloc(alloc);
        defer alloc.free(rs);
        return .{ .text = try std.fmt.allocPrint(alloc, "{s}{s}", .{ ls, rs }) };
    }

    // Regex operators
    if (op == .regexp or op == .regexp_ci or op == .not_regexp or op == .not_regexp_ci) {
        const ls = try lv.toStringAlloc(alloc);
        defer alloc.free(ls);
        const rs = try rv.toStringAlloc(alloc);
        defer alloc.free(rs);
        const ci = (op == .regexp_ci or op == .not_regexp_ci);
        var re = try regex_mod.Regex.compile(alloc, rs, .{ .case_insensitive = ci });
        defer re.deinit();
        const hit = try re.isMatch(ls);
        const neg = (op == .not_regexp or op == .not_regexp_ci);
        return makeBool(ctx.session.dialect, if (neg) !hit else hit);
    }

    // Comparisons
    switch (op) {
        .eq, .neq, .lt, .lte, .gt, .gte => {
            const coll = inferExprCollation(ctx, left_e);
            const ord = try Value.compare(alloc, lv, rv, coll);
            const res = switch (op) {
                .eq => ord == .eq,
                .neq => ord != .eq,
                .lt => ord == .lt,
                .lte => ord != .gt,
                .gt => ord == .gt,
                .gte => ord != .lt,
                else => unreachable,
            };
            return makeBool(ctx.session.dialect, res);
        },
        .bit_and => return .{ .integer = (try lv.toInt64()) & (try rv.toInt64()) },
        .bit_or => return .{ .integer = (try lv.toInt64()) | (try rv.toInt64()) },
        .lshift => {
            const sh = try rv.toInt64();
            if (sh < 0 or sh >= 64) return .{ .integer = 0 };
            return .{ .integer = (try lv.toInt64()) << @intCast(sh) };
        },
        .rshift => {
            const sh = try rv.toInt64();
            if (sh < 0 or sh >= 64) return .{ .integer = 0 };
            return .{ .integer = (try lv.toInt64()) >> @intCast(sh) };
        },
        .add, .sub, .mul, .div, .mod => return evalArithmetic(alloc, op, lv, rv, ctx.session.dialect),
        else => unreachable,
    }
}

fn evalArithmetic(alloc: std.mem.Allocator, op: ast.BinaryOp, lv: Value, rv: Value, dialect: Dialect) !Value {
    // Reject non-numeric strings (SlopDB strict arithmetic)
    if (lv == .blob or rv == .blob or lv == .json or rv == .json) return error.InvalidNumber;

    // Exact decimal path if either operand is decimal
    if (lv == .decimal or rv == .decimal) {
        var dl = try lv.toDecimal(alloc);
        defer dl.deinit();
        var dr = try rv.toDecimal(alloc);
        defer dr.deinit();
        var res = switch (op) {
            .add => try Decimal.add(alloc, &dl, &dr),
            .sub => try Decimal.sub(alloc, &dl, &dr),
            .mul => try Decimal.mul(alloc, &dl, &dr),
            .div => try Decimal.div(alloc, &dl, &dr, @max(dl.scale, dr.scale) + 4),
            .mod => try Decimal.rem(alloc, &dl, &dr),
            else => unreachable,
        };
        defer res.deinit();
        return .{ .decimal = try res.toString(alloc) };
    }

    // Float path if either operand is real
    if (lv == .real or rv == .real) {
        if (op == .mod) return error.InvalidNumber; // SlopDB: integer modulo requires integer operands
        const a = try lv.toFloat64();
        const b = try rv.toFloat64();
        const res = switch (op) {
            .add => a + b,
            .sub => a - b,
            .mul => a * b,
            .div => blk: {
                if (b == 0.0) return error.DivisionByZero;
                break :blk a / b;
            },
            else => unreachable,
        };
        if (std.math.isNan(res) or std.math.isInf(res)) return error.FloatOverflow;
        return .{ .real = res };
    }

    // Unsigned integer path
    if (lv == .unsigned or rv == .unsigned) {
        const a = try lv.toUint64();
        const b = try rv.toUint64();
        return switch (op) {
            .add => .{ .unsigned = std.math.add(u64, a, b) catch return error.IntegerOverflow },
            .sub => .{ .unsigned = std.math.sub(u64, a, b) catch return error.IntegerOverflow },
            .mul => .{ .unsigned = std.math.mul(u64, a, b) catch return error.IntegerOverflow },
            .div => blk: {
                if (b == 0) return error.DivisionByZero;
                break :blk .{ .unsigned = a / b };
            },
            .mod => blk: {
                if (b == 0) return error.DivisionByZero;
                break :blk .{ .unsigned = a % b };
            },
            else => unreachable,
        };
    }

    // Signed integer path (with checked overflow & division by zero)
    const a = try lv.toInt64();
    const b = try rv.toInt64();
    if (op == .div and dialect == .mysql) {
        if (b == 0) return error.DivisionByZero;
        var da = try Decimal.fromInt(alloc, a);
        defer da.deinit();
        var db = try Decimal.fromInt(alloc, b);
        defer db.deinit();
        var q = try Decimal.div(alloc, &da, &db, 4);
        defer q.deinit();
        return .{ .decimal = try q.toString(alloc) };
    }
    return switch (op) {
        .add => .{ .integer = std.math.add(i64, a, b) catch return error.IntegerOverflow },
        .sub => .{ .integer = std.math.sub(i64, a, b) catch return error.IntegerOverflow },
        .mul => .{ .integer = std.math.mul(i64, a, b) catch return error.IntegerOverflow },
        .div => blk: {
            if (b == 0) return error.DivisionByZero;
            if (a == std.math.minInt(i64) and b == -1) return error.IntegerOverflow;
            break :blk .{ .integer = @divTrunc(a, b) };
        },
        .mod => blk: {
            if (b == 0) return error.DivisionByZero;
            if (a == std.math.minInt(i64) and b == -1) return .{ .integer = 0 };
            break :blk .{ .integer = @rem(a, b) };
        },
        else => unreachable,
    };
}

fn jsonResultValue(alloc: std.mem.Allocator, jv: *const json_mod.JsonValue, want_text: bool) !Value {
    if (want_text) {
        return switch (jv.*) {
            .null_val => .null_val,
            .string => |s| .{ .text = try alloc.dupe(u8, s) },
            else => .{ .text = try json_mod.stringify(alloc, jv, false) },
        };
    }
    return .{ .json = try json_mod.stringify(alloc, jv, false) };
}

fn makeBool(dialect: Dialect, b: bool) Value {
    return if (dialect == .postgres) .{ .boolean = b } else .{ .integer = if (b) 1 else 0 };
}

fn resolveColumn(ctx: *const EvalContext, table: ?[]const u8, column: []const u8) !Value {
    if (table) |t| {
        if (std.ascii.eqlIgnoreCase(t, "excluded")) {
            for (ctx.excluded_bindings) |b| {
                if (std.ascii.eqlIgnoreCase(b.column, column)) return b.value.clone(ctx.allocator);
            }
        }
        for (ctx.bindings) |b| {
            if (std.ascii.eqlIgnoreCase(b.table, t) and std.ascii.eqlIgnoreCase(b.column, column)) {
                return b.value.clone(ctx.allocator);
            }
        }
        for (ctx.outer_bindings) |b| {
            if (std.ascii.eqlIgnoreCase(b.table, t) and std.ascii.eqlIgnoreCase(b.column, column)) {
                return b.value.clone(ctx.allocator);
            }
        }
        return error.ColumnNotFound;
    }

    for (ctx.bindings) |b| {
        if (std.ascii.eqlIgnoreCase(b.column, column)) return b.value.clone(ctx.allocator);
    }
    for (ctx.outer_bindings) |b| {
        if (std.ascii.eqlIgnoreCase(b.column, column)) return b.value.clone(ctx.allocator);
    }
    return error.ColumnNotFound;
}

fn inferExprCollation(ctx: *const EvalContext, expr: *const ast.Expr) Collation {
    switch (expr.*) {
        .collate => |co| return co.collation,
        .unary => |u| if (u.op == .binary_cast) return .binary,
        .column_ref => |cr| {
            for (ctx.bindings) |b| {
                if (std.ascii.eqlIgnoreCase(b.column, cr.column)) {
                    if (cr.table == null or std.ascii.eqlIgnoreCase(b.table, cr.table.?)) {
                        if (b.collation) |c| return c;
                    }
                }
            }
        },
        else => {},
    }
    return ctx.session.collation;
}

fn evalSysVar(alloc: std.mem.Allocator, raw: []const u8, session: *const functions.SessionInfo) !Value {
    var name = raw;
    if (std.ascii.startsWithIgnoreCase(name, "global.")) {
        name = name[7..];
    } else if (std.ascii.startsWithIgnoreCase(name, "session.")) {
        name = name[8..];
    } else if (std.ascii.startsWithIgnoreCase(name, "local.")) {
        name = name[6..];
    }
    if (std.ascii.eqlIgnoreCase(name, "version")) return .{ .text = try alloc.dupe(u8, "5.7.44-SlopDB") };
    if (std.ascii.eqlIgnoreCase(name, "version_comment")) return .{ .text = try alloc.dupe(u8, "ZlopDB") };
    if (std.ascii.eqlIgnoreCase(name, "autocommit")) return .{ .integer = 1 };
    if (std.ascii.eqlIgnoreCase(name, "read_only") or std.ascii.eqlIgnoreCase(name, "super_read_only")) return .{ .integer = 0 };
    if (std.ascii.eqlIgnoreCase(name, "warning_count")) return .{ .integer = 0 };
    if (std.ascii.eqlIgnoreCase(name, "max_allowed_packet")) return .{ .integer = 64 * 1024 * 1024 };
    if (std.ascii.eqlIgnoreCase(name, "lower_case_table_names")) return .{ .integer = 1 };
    if (std.ascii.eqlIgnoreCase(name, "time_zone") or std.ascii.eqlIgnoreCase(name, "system_time_zone")) return .{ .text = try alloc.dupe(u8, "UTC") };
    if (std.ascii.eqlIgnoreCase(name, "transaction_isolation") or std.ascii.eqlIgnoreCase(name, "tx_isolation")) return .{ .text = try alloc.dupe(u8, "REPEATABLE-READ") };
    if (std.ascii.eqlIgnoreCase(name, "character_set_client") or std.ascii.eqlIgnoreCase(name, "character_set_connection") or std.ascii.eqlIgnoreCase(name, "character_set_results")) {
        return .{ .text = try alloc.dupe(u8, "utf8mb4") };
    }
    if (std.ascii.eqlIgnoreCase(name, "sql_mode")) return .{ .text = try alloc.dupe(u8, "STRICT_TRANS_TABLES") };
    _ = session;
    return error.UnknownSystemVariable;
}

test "expr evaluator: 3-valued logic, arithmetic, casts, JSON ops, CASE, LIKE" {
    const gpa = std.testing.allocator;
    const parser = @import("parser.zig");
    const sess = functions.SessionInfo{ .dialect = .native };
    const bindings = [_]ColumnBinding{
        .{ .table = "u", .column = "id", .value = .{ .integer = 10 } },
        .{ .table = "u", .column = "name", .value = .{ .text = @constCast("Alice") } },
        .{ .table = "u", .column = "doc", .value = .{ .json = @constCast("{\"tags\":[\"zig\",\"db\"],\"score\":99}") } },
    };
    const ctx = EvalContext{
        .allocator = gpa,
        .bindings = &bindings,
        .session = &sess,
    };

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();

    const e1 = try parser.parseExprOnly(arena.allocator(), "id * 3 + 5", .{});
    var r1 = try evalExpr(&ctx, e1);
    defer r1.deinit(gpa);
    try std.testing.expectEqual(@as(i64, 35), r1.integer);

    const e2 = try parser.parseExprOnly(arena.allocator(), "doc->>'$.tags[0]'", .{});
    var r2 = try evalExpr(&ctx, e2);
    defer r2.deinit(gpa);
    try std.testing.expectEqualStrings("zig", r2.text);

    const e3 = try parser.parseExprOnly(arena.allocator(), "NULL AND FALSE", .{});
    var r3 = try evalExpr(&ctx, e3);
    defer r3.deinit(gpa);
    try std.testing.expectEqual(@as(i64, 0), r3.integer);

    const e4 = try parser.parseExprOnly(arena.allocator(), "CASE WHEN name LIKE 'ali%' THEN 'yes' ELSE 'no' END", .{});
    var r4 = try evalExpr(&ctx, e4);
    defer r4.deinit(gpa);
    try std.testing.expectEqualStrings("yes", r4.text);

    const e5 = try parser.parseExprOnly(arena.allocator(), "1 / 0", .{});
    try std.testing.expectError(error.DivisionByZero, evalExpr(&ctx, e5));
}
