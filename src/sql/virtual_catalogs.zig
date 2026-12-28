const std = @import("std");
const ast = @import("ast.zig");
const value_mod = @import("value.zig");
const catalog_mod = @import("catalog.zig");
const result_mod = @import("result.zig");
const functions = @import("functions.zig");
const lsm_mod = @import("../storage/lsm.zig");
const coll_mod = @import("collation.zig");

const Value = value_mod.Value;
const Catalog = catalog_mod.Catalog;
const ExecResult = result_mod.ExecResult;

pub const ActivityRow = struct {
    id: u64,
    user: []const u8,
    database: []const u8,
    state: []const u8,
    query: []const u8,
    wait_kind: []const u8 = "",
    wait_resource: []const u8 = "",
};

pub const DescribeViewFn = *const fn (?*anyopaque, []const u8, std.mem.Allocator) anyerror![]result_mod.ResultColumn;

pub const VirtualContext = struct {
    catalog: *const Catalog,
    lsm: *lsm_mod.LSMTree,
    session: *const functions.SessionInfo,
    activity: []const ActivityRow = &.{},
    replication_position: []const u8 = "",
    last_commit_position: []const u8 = "",
    describe_view_ctx: ?*anyopaque = null,
    describe_view_fn: ?DescribeViewFn = null,
};

const info_schema_tables = [_][]const u8{
    "processlist",
    "schemata",
    "tables",
    "columns",
    "views",
    "statistics",
    "table_indexes",
    "table_constraints",
    "key_column_usage",
    "referential_constraints",
    "check_constraints",
    "constraint_column_usage",
    "triggers",
    "character_sets",
    "collations",
    "collation_character_set_applicability",
    "engines",
    "routines",
    "parameters",
};

const pg_catalog_tables = [_][]const u8{
    "pg_stat_activity",
    "pg_namespace",
    "pg_class",
    "pg_attribute",
    "pg_type",
    "pg_index",
    "pg_constraint",
    "pg_attrdef",
    "pg_tables",
    "pg_indexes",
    "pg_views",
    "pg_database",
    "pg_am",
};

fn inListCI(list: []const []const u8, name: []const u8) bool {
    for (list) |item| if (std.ascii.eqlIgnoreCase(item, name)) return true;
    return false;
}

pub fn isVirtualTable(schema: ?[]const u8, name: []const u8, dialect: value_mod.Dialect) bool {
    if (schema) |sc| {
        if (std.ascii.eqlIgnoreCase(sc, "information_schema")) {
            return inListCI(&info_schema_tables, name);
        }
        if (std.ascii.eqlIgnoreCase(sc, "pg_catalog")) {
            return dialect == .postgres and inListCI(&pg_catalog_tables, name);
        }
        if (std.ascii.eqlIgnoreCase(sc, "mysql")) {
            return std.ascii.eqlIgnoreCase(name, "user");
        }
        return false;
    }
    if (std.ascii.eqlIgnoreCase(name, "sqlite_master") or
        std.ascii.eqlIgnoreCase(name, "sqlite_schema") or
        std.ascii.eqlIgnoreCase(name, "sqlite_stat1")) return true;
    if (dialect == .postgres and inListCI(&pg_catalog_tables, name)) return true;
    return false;
}

// ============================================================================
// PostgreSQL OID & Type Helpers (shared with PG catalog functions)
// ============================================================================

pub const PgTypeInfo = struct {
    oid: u32,
    name: []const u8,
    display: []const u8,
    length: i32,
    category: []const u8,
};

pub const pg_types = [_]PgTypeInfo{
    .{ .oid = 19, .name = "name", .display = "name", .length = 64, .category = "S" },
    .{ .oid = 26, .name = "oid", .display = "oid", .length = 4, .category = "N" },
    .{ .oid = 2205, .name = "regclass", .display = "regclass", .length = 4, .category = "N" },
    .{ .oid = 2206, .name = "regtype", .display = "regtype", .length = 4, .category = "N" },
    .{ .oid = 4089, .name = "regnamespace", .display = "regnamespace", .length = 4, .category = "N" },
    .{ .oid = 16, .name = "bool", .display = "boolean", .length = 1, .category = "B" },
    .{ .oid = 17, .name = "bytea", .display = "bytea", .length = -1, .category = "U" },
    .{ .oid = 20, .name = "int8", .display = "bigint", .length = 8, .category = "N" },
    .{ .oid = 21, .name = "int2", .display = "smallint", .length = 2, .category = "N" },
    .{ .oid = 23, .name = "int4", .display = "integer", .length = 4, .category = "N" },
    .{ .oid = 25, .name = "text", .display = "text", .length = -1, .category = "S" },
    .{ .oid = 114, .name = "json", .display = "json", .length = -1, .category = "U" },
    .{ .oid = 700, .name = "float4", .display = "real", .length = 4, .category = "N" },
    .{ .oid = 701, .name = "float8", .display = "double precision", .length = 8, .category = "N" },
    .{ .oid = 1043, .name = "varchar", .display = "character varying", .length = -1, .category = "S" },
    .{ .oid = 1082, .name = "date", .display = "date", .length = 4, .category = "D" },
    .{ .oid = 1083, .name = "time", .display = "time without time zone", .length = 8, .category = "D" },
    .{ .oid = 1114, .name = "timestamp", .display = "timestamp without time zone", .length = 8, .category = "D" },
    .{ .oid = 1184, .name = "timestamptz", .display = "timestamp with time zone", .length = 8, .category = "D" },
    .{ .oid = 1186, .name = "interval", .display = "interval", .length = 16, .category = "T" },
    .{ .oid = 1266, .name = "timetz", .display = "time with time zone", .length = 12, .category = "D" },
    .{ .oid = 1700, .name = "numeric", .display = "numeric", .length = -1, .category = "N" },
    .{ .oid = 2950, .name = "uuid", .display = "uuid", .length = 16, .category = "U" },
    .{ .oid = 3802, .name = "jsonb", .display = "jsonb", .length = -1, .category = "U" },
};

pub fn pgSyntheticOID(key: []const u8) i64 {
    var h: u32 = 2166136261;
    for (key) |b| {
        h ^= b;
        h *%= 16777619;
    }
    return @intCast(h | 0x80000000);
}

pub fn pgObjectOID(id: u64) i64 {
    if (id == 0 or id >= 0x7fff0000) return 0;
    return @intCast(id + 16384);
}

pub fn pgNamespaceOID(ns_display: []const u8) i64 {
    if (std.ascii.eqlIgnoreCase(ns_display, "public") or std.ascii.eqlIgnoreCase(ns_display, "main")) return 2200;
    if (std.ascii.eqlIgnoreCase(ns_display, "pg_catalog")) return 11;
    if (std.ascii.eqlIgnoreCase(ns_display, "information_schema")) return 13207;
    var buf: [256]u8 = undefined;
    const key = std.fmt.bufPrint(&buf, "namespace:{s}", .{ns_display}) catch ns_display;
    return pgSyntheticOID(key);
}

pub fn pgPrimaryOID(tbl: *const catalog_mod.TableInfo) i64 {
    if (tbl.pk_columns.items.len == 0) return 0;
    var buf: [64]u8 = undefined;
    const key = std.fmt.bufPrint(&buf, "primary:{d}", .{tbl.id}) catch "primary:0";
    return pgSyntheticOID(key);
}

pub fn pgPrimaryName(allocator: std.mem.Allocator, tbl: *const catalog_mod.TableInfo) ![]u8 {
    const split = splitCanonical(tbl.name);
    return std.fmt.allocPrint(allocator, "{s}_pkey", .{split.name});
}

pub fn pgTypeOID(spec: value_mod.TypeSpec) u32 {
    return switch (spec.logical_type) {
        .boolean => 16,
        .int8, .int16 => 21,
        .int24, .int32 => 23,
        .int64 => 20,
        .uint8, .uint16, .uint24, .uint32, .uint64, .decimal => 1700,
        .float32 => 700,
        .float64 => 701,
        .varchar => 1043,
        .text, .enum_type => 25,
        .binary, .varbinary, .blob => 17,
        .json => 114,
        .jsonb => 3802,
        .uuid => 2950,
        .date => 1082,
        .time => 1083,
        .timetz => 1266,
        .timestamp => 1114,
        .timestamptz => 1184,
        .interval => 1186,
        .oid => 26,
        .name_type => 19,
        .regclass => 2205,
        .regtype => 2206,
        .regnamespace => 4089,
        .unknown => switch (spec.col_type) {
            .integer => 20,
            .unsigned, .decimal => 1700,
            .real => 701,
            .blob => 17,
            .json => 114,
            else => 25,
        },
    };
}

pub fn pgTypeFor(oid: u32) PgTypeInfo {
    for (pg_types) |t| if (t.oid == oid) return t;
    return .{ .oid = oid, .name = "unknown", .display = "unknown", .length = -1, .category = "X" };
}

pub fn pgTypeMod(spec: value_mod.TypeSpec) i64 {
    if (spec.col_type == .decimal) {
        if (spec.precision) |p| {
            const sc: u32 = spec.scale orelse 0;
            return @as(i64, @intCast((@as(u32, p) << 16) | sc)) + 4;
        }
    }
    if (spec.col_type == .text) {
        if (spec.max_len) |ml| return @as(i64, @intCast(ml)) + 4;
    }
    return -1;
}

pub fn formatPgType(allocator: std.mem.Allocator, oid: u32, typmod: i64) ![]u8 {
    const info = pgTypeFor(oid);
    if (oid == 1700 and typmod > 4) {
        const raw: u32 = @intCast(typmod - 4);
        const prec = raw >> 16;
        const sc = raw & 0xffff;
        return std.fmt.allocPrint(allocator, "numeric({d},{d})", .{ prec, sc });
    }
    if (oid == 1043 and typmod > 4) {
        return std.fmt.allocPrint(allocator, "character varying({d})", .{typmod - 4});
    }
    return allocator.dupe(u8, info.display);
}

// ============================================================================
// Main Virtual Catalog Entry Point
// ============================================================================

pub fn queryVirtualTable(allocator: std.mem.Allocator, schema: ?[]const u8, name: []const u8, vctx: *const VirtualContext) !ExecResult {
    const sc = schema orelse "";

    if (std.ascii.eqlIgnoreCase(sc, "information_schema")) {
        return queryInformationSchema(allocator, name, vctx);
    }
    if (vctx.session.dialect == .postgres and (std.ascii.eqlIgnoreCase(sc, "pg_catalog") or inListCI(&pg_catalog_tables, name))) {
        return queryPgCatalog(allocator, name, vctx);
    }
    if (std.ascii.eqlIgnoreCase(sc, "mysql") and std.ascii.eqlIgnoreCase(name, "user")) {
        var res = ExecResult.init(allocator);
        errdefer res.deinit();
        try res.addColumn("User", .{});
        try res.addColumn("Host", .{});
        const row = try allocator.alloc(Value, 2);
        row[0] = .{ .text = try allocator.dupe(u8, vctx.session.user) };
        row[1] = .{ .text = try allocator.dupe(u8, "%") };
        try res.addRow(row);
        return res;
    }
    if (std.ascii.eqlIgnoreCase(name, "sqlite_master") or std.ascii.eqlIgnoreCase(name, "sqlite_schema")) {
        var res = ExecResult.init(allocator);
        errdefer res.deinit();
        try res.addColumn("type", .{});
        try res.addColumn("name", .{});
        try res.addColumn("tbl_name", .{});
        try res.addColumn("sql", .{});
        var tit = vctx.catalog.tables.valueIterator();
        while (tit.next()) |t| {
            const row = try allocator.alloc(Value, 4);
            row[0] = .{ .text = try allocator.dupe(u8, "table") };
            row[1] = .{ .text = try allocator.dupe(u8, t.name) };
            row[2] = .{ .text = try allocator.dupe(u8, t.name) };
            row[3] = .{ .text = try formatCreateTableSql(allocator, t) };
            try res.addRow(row);
        }
        var iit = vctx.catalog.indexes.valueIterator();
        while (iit.next()) |idx| {
            const row = try allocator.alloc(Value, 4);
            row[0] = .{ .text = try allocator.dupe(u8, "index") };
            row[1] = .{ .text = try allocator.dupe(u8, idx.name) };
            row[2] = .{ .text = try allocator.dupe(u8, idx.table_name) };
            row[3] = .{ .text = try formatCreateIndexSql(allocator, idx) };
            try res.addRow(row);
        }
        var vit = vctx.catalog.views.valueIterator();
        while (vit.next()) |v| {
            const row = try allocator.alloc(Value, 4);
            row[0] = .{ .text = try allocator.dupe(u8, "view") };
            row[1] = .{ .text = try allocator.dupe(u8, v.name) };
            row[2] = .{ .text = try allocator.dupe(u8, v.name) };
            row[3] = .{ .text = try std.fmt.allocPrint(allocator, "CREATE VIEW {s} AS {s}", .{ v.name, v.query_sql }) };
            try res.addRow(row);
        }
        var trit = vctx.catalog.triggers.valueIterator();
        while (trit.next()) |tr| {
            const row = try allocator.alloc(Value, 4);
            row[0] = .{ .text = try allocator.dupe(u8, "trigger") };
            row[1] = .{ .text = try allocator.dupe(u8, tr.name) };
            row[2] = .{ .text = try allocator.dupe(u8, tr.table_name) };
            row[3] = .{ .text = try std.fmt.allocPrint(allocator, "CREATE TRIGGER {s} {s} {s} ON {s} BEGIN {s} END", .{ tr.name, @tagName(tr.timing), @tagName(tr.event), tr.table_name, tr.body_sql }) };
            try res.addRow(row);
        }
        return res;
    }
    if (std.ascii.eqlIgnoreCase(name, "sqlite_stat1")) {
        var res = ExecResult.init(allocator);
        errdefer res.deinit();
        try res.addColumn("tbl", .{});
        try res.addColumn("idx", .{});
        try res.addColumn("stat", .{});
        var sit = vctx.catalog.stats.iterator();
        while (sit.next()) |kv| {
            const row = try allocator.alloc(Value, 3);
            row[0] = .{ .text = try allocator.dupe(u8, kv.key_ptr.*) };
            row[1] = .null_val;
            row[2] = .{ .text = try std.fmt.allocPrint(allocator, "{d}", .{kv.value_ptr.*}) };
            try res.addRow(row);
        }
        return res;
    }
    return error.TableNotFound;
}

// ============================================================================
// information_schema (all 19 standard + slopdb extension views)
// ============================================================================

fn addCols(res: *ExecResult, spec: []const u8) !void {
    var it = std.mem.tokenizeScalar(u8, spec, ' ');
    while (it.next()) |tok| {
        if (std.mem.indexOfScalar(u8, tok, ':')) |colon| {
            const cname = tok[0..colon];
            const tag = tok[colon + 1 ..];
            const ts: value_mod.TypeSpec = if (std.mem.eql(u8, tag, "i"))
                .{ .col_type = .integer }
            else if (std.mem.eql(u8, tag, "u"))
                .{ .col_type = .unsigned }
            else if (std.mem.eql(u8, tag, "r"))
                .{ .col_type = .real }
            else if (std.mem.eql(u8, tag, "b"))
                .{ .col_type = .integer, .logical_type = .boolean }
            else
                .{ .col_type = .text };
            try res.addColumn(cname, ts);
        } else {
            try res.addColumn(tok, .{ .col_type = .text });
        }
    }
}

fn setRowStr(allocator: std.mem.Allocator, res: *const ExecResult, row: []Value, col: []const u8, s: []const u8) !void {
    for (res.columns.items, 0..) |c, i| {
        if (std.ascii.eqlIgnoreCase(c.name, col)) {
            row[i].deinit(allocator);
            row[i] = .{ .text = try allocator.dupe(u8, s) };
            return;
        }
    }
}

fn setRowInt(allocator: std.mem.Allocator, res: *const ExecResult, row: []Value, col: []const u8, v: i64) void {
    for (res.columns.items, 0..) |c, i| {
        if (std.ascii.eqlIgnoreCase(c.name, col)) {
            row[i].deinit(allocator);
            row[i] = .{ .integer = v };
            return;
        }
    }
}

fn setRowUint(allocator: std.mem.Allocator, res: *const ExecResult, row: []Value, col: []const u8, v: u64) void {
    for (res.columns.items, 0..) |c, i| {
        if (std.ascii.eqlIgnoreCase(c.name, col)) {
            row[i].deinit(allocator);
            row[i] = .{ .unsigned = v };
            return;
        }
    }
}

fn setRowReal(allocator: std.mem.Allocator, res: *const ExecResult, row: []Value, col: []const u8, v: f64) void {
    for (res.columns.items, 0..) |c, i| {
        if (std.ascii.eqlIgnoreCase(c.name, col)) {
            row[i].deinit(allocator);
            row[i] = .{ .real = v };
            return;
        }
    }
}

fn setRowBool(allocator: std.mem.Allocator, res: *const ExecResult, row: []Value, col: []const u8, v: bool) void {
    for (res.columns.items, 0..) |c, i| {
        if (std.ascii.eqlIgnoreCase(c.name, col)) {
            row[i].deinit(allocator);
            row[i] = .{ .boolean = v };
            return;
        }
    }
}

fn newNullRow(allocator: std.mem.Allocator, ncols: usize) ![]Value {
    const r = try allocator.alloc(Value, ncols);
    @memset(r, .null_val);
    return r;
}

fn fkActionName(act: ast.FkAction) []const u8 {
    return switch (act) {
        .no_action => "NO ACTION",
        .restrict => "RESTRICT",
        .cascade => "CASCADE",
        .set_null => "SET NULL",
        .set_default => "SET DEFAULT",
    };
}

fn pgFkActionCode(act: ast.FkAction) []const u8 {
    return switch (act) {
        .no_action => "a",
        .restrict => "r",
        .cascade => "c",
        .set_null => "n",
        .set_default => "d",
    };
}

fn catalogDatabaseName(vctx: *const VirtualContext) []const u8 {
    return switch (vctx.session.dialect) {
        .postgres => if (vctx.session.database.len > 0) vctx.session.database else "slopdb",
        .mysql => "def",
        .native => "main",
    };
}

fn queryInformationSchema(allocator: std.mem.Allocator, name: []const u8, vctx: *const VirtualContext) !ExecResult {
    var res = ExecResult.init(allocator);
    errdefer res.deinit();
    const db_cat = catalogDatabaseName(vctx);

    if (std.ascii.eqlIgnoreCase(name, "processlist")) {
        try addCols(&res, "id:u user host db command time:i state info slopdb_session_id:u slopdb_backend_id:u slopdb_protocol slopdb_application_name slopdb_wait_kind slopdb_wait_resource");
        for (vctx.activity) |a| {
            const row = try newNullRow(allocator, res.columns.items.len);
            errdefer value_mod.freeRow(allocator, row);
            setRowUint(allocator, &res, row, "id", a.id);
            try setRowStr(allocator, &res, row, "user", a.user);
            try setRowStr(allocator, &res, row, "host", "localhost");
            try setRowStr(allocator, &res, row, "db", a.database);
            try setRowStr(allocator, &res, row, "command", if (std.mem.eql(u8, a.state, "active")) "Query" else "Sleep");
            setRowInt(allocator, &res, row, "time", 0);
            try setRowStr(allocator, &res, row, "state", if (a.wait_kind.len > 0) "Waiting for lock" else a.state);
            if (a.query.len > 0) try setRowStr(allocator, &res, row, "info", a.query);
            setRowUint(allocator, &res, row, "slopdb_session_id", a.id);
            setRowUint(allocator, &res, row, "slopdb_backend_id", a.id);
            try setRowStr(allocator, &res, row, "slopdb_protocol", @tagName(vctx.session.dialect));
            if (a.wait_kind.len > 0) try setRowStr(allocator, &res, row, "slopdb_wait_kind", a.wait_kind);
            if (a.wait_resource.len > 0) try setRowStr(allocator, &res, row, "slopdb_wait_resource", a.wait_resource);
            try res.addRow(row);
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "schemata")) {
        try addCols(&res, "catalog_name schema_name default_character_set_name default_collation_name sql_path schema_owner default_character_set_catalog default_character_set_schema");
        var seen = std.StringHashMap(void).init(allocator);
        defer {
            var kit = seen.keyIterator();
            while (kit.next()) |k| allocator.free(k.*);
            seen.deinit();
        }
        const addNs = struct {
            fn f(alloc: std.mem.Allocator, out: *ExecResult, s_seen: *std.StringHashMap(void), cat_n: []const u8, ns_n: []const u8) !void {
                if (s_seen.contains(ns_n)) return;
                try s_seen.put(try alloc.dupe(u8, ns_n), {});
                const row = try newNullRow(alloc, out.columns.items.len);
                errdefer value_mod.freeRow(alloc, row);
                try setRowStr(alloc, out, row, "catalog_name", cat_n);
                try setRowStr(alloc, out, row, "schema_name", ns_n);
                try setRowStr(alloc, out, row, "default_character_set_name", "utf8mb4");
                try setRowStr(alloc, out, row, "default_collation_name", "utf8mb4_bin");
                try out.addRow(row);
            }
        }.f;

        try addNs(allocator, &res, &seen, db_cat, "information_schema");
        if (vctx.session.dialect == .postgres) try addNs(allocator, &res, &seen, db_cat, "pg_catalog");
        if (vctx.session.dialect == .mysql) try addNs(allocator, &res, &seen, db_cat, "mysql");
        var it = vctx.catalog.namespaces.keyIterator();
        while (it.next()) |ns| {
            try addNs(allocator, &res, &seen, db_cat, displaySchema(ns.*, vctx.session));
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "tables")) {
        try addCols(&res, "table_catalog table_schema table_name table_type engine version:i row_format table_rows:i avg_row_length:i data_length:i max_data_length:i index_length:i data_free:i auto_increment:i create_time update_time check_time table_collation checksum:i create_options table_comment self_referencing_column_name reference_generation user_defined_type_catalog user_defined_type_schema user_defined_type_name is_insertable_into is_typed commit_action slopdb_table_id:u slopdb_temporary slopdb_create_sql");
        var tit = vctx.catalog.tables.valueIterator();
        while (tit.next()) |t| {
            const split = splitCanonical(t.name);
            const row = try newNullRow(allocator, res.columns.items.len);
            errdefer value_mod.freeRow(allocator, row);
            try setRowStr(allocator, &res, row, "table_catalog", db_cat);
            try setRowStr(allocator, &res, row, "table_schema", displaySchema(split.schema, vctx.session));
            try setRowStr(allocator, &res, row, "table_name", split.name);
            try setRowStr(allocator, &res, row, "table_type", if (t.temporary) "LOCAL TEMPORARY" else "BASE TABLE");
            try setRowStr(allocator, &res, row, "engine", "LSM");
            try setRowStr(allocator, &res, row, "row_format", "LSM");
            if (vctx.catalog.stats.get(t.name)) |cnt| setRowInt(allocator, &res, row, "table_rows", cnt);
            try setRowStr(allocator, &res, row, "table_collation", (t.default_collation orelse vctx.catalog.collation).name());
            try setRowStr(allocator, &res, row, "create_options", "");
            try setRowStr(allocator, &res, row, "table_comment", "SlopDB transactional LSM storage");
            try setRowStr(allocator, &res, row, "is_insertable_into", "YES");
            try setRowStr(allocator, &res, row, "is_typed", "NO");
            setRowUint(allocator, &res, row, "slopdb_table_id", t.id);
            try setRowStr(allocator, &res, row, "slopdb_temporary", if (t.temporary) "YES" else "NO");
            const csql = try formatCreateTableSql(allocator, t);
            defer allocator.free(csql);
            try setRowStr(allocator, &res, row, "slopdb_create_sql", csql);
            try res.addRow(row);
        }
        var vit = vctx.catalog.views.valueIterator();
        while (vit.next()) |v| {
            const split = splitCanonical(v.name);
            const row = try newNullRow(allocator, res.columns.items.len);
            errdefer value_mod.freeRow(allocator, row);
            try setRowStr(allocator, &res, row, "table_catalog", db_cat);
            try setRowStr(allocator, &res, row, "table_schema", displaySchema(split.schema, vctx.session));
            try setRowStr(allocator, &res, row, "table_name", split.name);
            try setRowStr(allocator, &res, row, "table_type", "VIEW");
            try setRowStr(allocator, &res, row, "create_options", "");
            try setRowStr(allocator, &res, row, "is_insertable_into", "NO");
            try setRowStr(allocator, &res, row, "is_typed", "NO");
            try setRowStr(allocator, &res, row, "slopdb_temporary", "NO");
            const vsql = try std.fmt.allocPrint(allocator, "CREATE VIEW {s} AS {s}", .{ v.name, v.query_sql });
            defer allocator.free(vsql);
            try setRowStr(allocator, &res, row, "slopdb_create_sql", vsql);
            try res.addRow(row);
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "columns")) {
        try addCols(&res, "table_catalog table_schema table_name column_name ordinal_position:i column_default is_nullable data_type column_type column_key extra character_set_name collation_name character_maximum_length:i character_octet_length:i numeric_precision:i numeric_precision_radix:i numeric_scale:i datetime_precision:i interval_type interval_precision:i character_set_catalog character_set_schema collation_catalog collation_schema domain_catalog domain_schema domain_name udt_catalog udt_schema udt_name scope_catalog scope_schema scope_name maximum_cardinality:i dtd_identifier is_self_referencing is_identity identity_generation identity_start identity_increment identity_maximum identity_minimum identity_cycle is_generated generation_expression is_updatable privileges column_comment slopdb_default_expression slopdb_declared_type slopdb_column_ordinal:i");
        var tit = vctx.catalog.tables.valueIterator();
        while (tit.next()) |t| {
            const split = splitCanonical(t.name);
            const sc_disp = displaySchema(split.schema, vctx.session);
            for (t.columns.items, 0..) |c, ci| {
                const row = try newNullRow(allocator, res.columns.items.len);
                errdefer value_mod.freeRow(allocator, row);
                try setRowStr(allocator, &res, row, "table_catalog", db_cat);
                try setRowStr(allocator, &res, row, "table_schema", sc_disp);
                try setRowStr(allocator, &res, row, "table_name", split.name);
                try setRowStr(allocator, &res, row, "column_name", c.name);
                setRowInt(allocator, &res, row, "ordinal_position", @intCast(ci + 1));
                setRowInt(allocator, &res, row, "slopdb_column_ordinal", @intCast(ci + 1));
                if (c.default_sql) |ds| {
                    try setRowStr(allocator, &res, row, "column_default", ds);
                    try setRowStr(allocator, &res, row, "slopdb_default_expression", ds);
                }
                try setRowStr(allocator, &res, row, "is_nullable", if (c.not_null or c.primary_key) "NO" else "YES");
                const decl_low = try lowerAlloc(allocator, c.declared_sql);
                defer allocator.free(decl_low);
                const dt_end = std.mem.indexOfAny(u8, decl_low, "( ") orelse decl_low.len;
                if (vctx.session.dialect == .postgres) {
                    const pti = pgTypeFor(pgTypeOID(c.type_spec));
                    try setRowStr(allocator, &res, row, "data_type", pti.display);
                    try setRowStr(allocator, &res, row, "udt_catalog", db_cat);
                    try setRowStr(allocator, &res, row, "udt_schema", "pg_catalog");
                    try setRowStr(allocator, &res, row, "udt_name", pti.name);
                } else {
                    try setRowStr(allocator, &res, row, "data_type", decl_low[0..dt_end]);
                }
                try setRowStr(allocator, &res, row, "column_type", decl_low);
                try setRowStr(allocator, &res, row, "slopdb_declared_type", c.declared_sql);
                const ckey: []const u8 = if (c.primary_key) "PRI" else if (c.unique) "UNI" else "";
                try setRowStr(allocator, &res, row, "column_key", ckey);
                try setRowStr(allocator, &res, row, "extra", if (c.autoincrement) "auto_increment" else "");
                try setRowStr(allocator, &res, row, "column_comment", "");
                var dtd_buf: [16]u8 = undefined;
                try setRowStr(allocator, &res, row, "dtd_identifier", std.fmt.bufPrint(&dtd_buf, "{d}", .{ci + 1}) catch "1");
                try setRowStr(allocator, &res, row, "is_self_referencing", "NO");
                try setRowStr(allocator, &res, row, "is_identity", "NO");
                try setRowStr(allocator, &res, row, "is_generated", "NEVER");
                try setRowStr(allocator, &res, row, "is_updatable", "YES");

                if (c.type_spec.col_type == .text) {
                    try setRowStr(allocator, &res, row, "character_set_name", "utf8mb4");
                    try setRowStr(allocator, &res, row, "collation_name", c.effectiveCollation(t.default_collation, vctx.catalog.collation).name());
                }
                if (c.type_spec.max_len) |ml| {
                    setRowInt(allocator, &res, row, "character_maximum_length", @intCast(ml));
                    setRowInt(allocator, &res, row, "character_octet_length", if (c.type_spec.col_type == .text) @as(i64, @intCast(ml)) * 4 else @as(i64, @intCast(ml)));
                }
                switch (c.type_spec.col_type) {
                    .integer, .unsigned => {
                        setRowInt(allocator, &res, row, "numeric_precision", c.type_spec.int_bits orelse 64);
                        setRowInt(allocator, &res, row, "numeric_precision_radix", 2);
                        setRowInt(allocator, &res, row, "numeric_scale", 0);
                    },
                    .real => {
                        setRowInt(allocator, &res, row, "numeric_precision", if (c.type_spec.logical_type == .float32) 24 else 53);
                        setRowInt(allocator, &res, row, "numeric_precision_radix", 2);
                    },
                    .decimal => {
                        setRowInt(allocator, &res, row, "numeric_precision_radix", 10);
                        if (c.type_spec.precision) |p| setRowInt(allocator, &res, row, "numeric_precision", p);
                        if (c.type_spec.scale) |s| setRowInt(allocator, &res, row, "numeric_scale", s);
                    },
                    else => {},
                }
                try res.addRow(row);
            }
        }
        // Include VIEW columns!
        if (vctx.describe_view_fn) |desc_fn| {
            var vit = vctx.catalog.views.valueIterator();
            while (vit.next()) |v| {
                const vcols = desc_fn(vctx.describe_view_ctx, v.name, allocator) catch continue;
                defer {
                    for (vcols) |*vc| vc.deinit(allocator);
                    allocator.free(vcols);
                }
                const split = splitCanonical(v.name);
                const sc_disp = displaySchema(split.schema, vctx.session);
                for (vcols, 0..) |vc, ci| {
                    const row = try newNullRow(allocator, res.columns.items.len);
                    errdefer value_mod.freeRow(allocator, row);
                    try setRowStr(allocator, &res, row, "table_catalog", db_cat);
                    try setRowStr(allocator, &res, row, "table_schema", sc_disp);
                    try setRowStr(allocator, &res, row, "table_name", split.name);
                    try setRowStr(allocator, &res, row, "column_name", vc.name);
                    setRowInt(allocator, &res, row, "ordinal_position", @intCast(ci + 1));
                    setRowInt(allocator, &res, row, "slopdb_column_ordinal", @intCast(ci + 1));
                    try setRowStr(allocator, &res, row, "is_nullable", "YES");
                    const pti = pgTypeFor(pgTypeOID(vc.type_spec));
                    if (vctx.session.dialect == .postgres) {
                        try setRowStr(allocator, &res, row, "data_type", pti.display);
                        try setRowStr(allocator, &res, row, "udt_catalog", db_cat);
                        try setRowStr(allocator, &res, row, "udt_schema", "pg_catalog");
                        try setRowStr(allocator, &res, row, "udt_name", pti.name);
                    } else {
                        try setRowStr(allocator, &res, row, "data_type", vc.type_spec.col_type.name());
                    }
                    try setRowStr(allocator, &res, row, "column_type", vc.type_spec.col_type.name());
                    try setRowStr(allocator, &res, row, "column_key", "");
                    try setRowStr(allocator, &res, row, "extra", "");
                    try setRowStr(allocator, &res, row, "is_self_referencing", "NO");
                    try setRowStr(allocator, &res, row, "is_identity", "NO");
                    try setRowStr(allocator, &res, row, "is_generated", "NEVER");
                    try setRowStr(allocator, &res, row, "is_updatable", "NO");
                    try res.addRow(row);
                }
            }
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "views")) {
        try addCols(&res, "table_catalog table_schema table_name view_definition check_option is_updatable is_insertable_into is_trigger_updatable is_trigger_deletable is_trigger_insertable_into definer security_type character_set_client collation_connection slopdb_create_sql");
        var vit = vctx.catalog.views.valueIterator();
        while (vit.next()) |v| {
            const split = splitCanonical(v.name);
            const row = try newNullRow(allocator, res.columns.items.len);
            errdefer value_mod.freeRow(allocator, row);
            try setRowStr(allocator, &res, row, "table_catalog", db_cat);
            try setRowStr(allocator, &res, row, "table_schema", displaySchema(split.schema, vctx.session));
            try setRowStr(allocator, &res, row, "table_name", split.name);
            try setRowStr(allocator, &res, row, "view_definition", v.query_sql);
            try setRowStr(allocator, &res, row, "check_option", "NONE");
            try setRowStr(allocator, &res, row, "is_updatable", "NO");
            try setRowStr(allocator, &res, row, "is_insertable_into", "NO");
            try setRowStr(allocator, &res, row, "is_trigger_updatable", "NO");
            try setRowStr(allocator, &res, row, "is_trigger_deletable", "NO");
            try setRowStr(allocator, &res, row, "is_trigger_insertable_into", "NO");
            const vsql = try std.fmt.allocPrint(allocator, "CREATE VIEW {s} AS {s}", .{ v.name, v.query_sql });
            defer allocator.free(vsql);
            try setRowStr(allocator, &res, row, "slopdb_create_sql", vsql);
            try res.addRow(row);
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "statistics")) {
        try addCols(&res, "table_catalog table_schema table_name non_unique:i index_schema index_name seq_in_index:i column_name collation cardinality:i sub_part:i packed nullable index_type comment index_comment is_visible expression slopdb_index_id:u");
        var tit = vctx.catalog.tables.valueIterator();
        while (tit.next()) |t| {
            const split = splitCanonical(t.name);
            const sc_disp = displaySchema(split.schema, vctx.session);
            for (t.pk_columns.items, 0..) |pkc, pi| {
                const row = try newNullRow(allocator, res.columns.items.len);
                errdefer value_mod.freeRow(allocator, row);
                try setRowStr(allocator, &res, row, "table_catalog", db_cat);
                try setRowStr(allocator, &res, row, "table_schema", sc_disp);
                try setRowStr(allocator, &res, row, "table_name", split.name);
                setRowInt(allocator, &res, row, "non_unique", 0);
                try setRowStr(allocator, &res, row, "index_schema", sc_disp);
                try setRowStr(allocator, &res, row, "index_name", "PRIMARY");
                setRowInt(allocator, &res, row, "seq_in_index", @intCast(pi + 1));
                try setRowStr(allocator, &res, row, "column_name", pkc);
                try setRowStr(allocator, &res, row, "collation", "A");
                try setRowStr(allocator, &res, row, "nullable", "");
                try setRowStr(allocator, &res, row, "index_type", "LSM");
                try setRowStr(allocator, &res, row, "comment", "");
                try setRowStr(allocator, &res, row, "index_comment", "");
                try setRowStr(allocator, &res, row, "is_visible", "YES");
                try res.addRow(row);
            }
        }
        var iit = vctx.catalog.indexes.valueIterator();
        while (iit.next()) |idx| {
            const split = splitCanonical(idx.table_name);
            const sc_disp = displaySchema(split.schema, vctx.session);
            const tbl = vctx.catalog.getTable(idx.table_name);
            for (idx.columns.items, 0..) |col, ci| {
                const row = try newNullRow(allocator, res.columns.items.len);
                errdefer value_mod.freeRow(allocator, row);
                try setRowStr(allocator, &res, row, "table_catalog", db_cat);
                try setRowStr(allocator, &res, row, "table_schema", sc_disp);
                try setRowStr(allocator, &res, row, "table_name", split.name);
                setRowInt(allocator, &res, row, "non_unique", if (idx.unique) 0 else 1);
                try setRowStr(allocator, &res, row, "index_schema", sc_disp);
                try setRowStr(allocator, &res, row, "index_name", idx.sqlName());
                setRowInt(allocator, &res, row, "seq_in_index", @intCast(ci + 1));
                try setRowStr(allocator, &res, row, "column_name", col);
                try setRowStr(allocator, &res, row, "collation", "A");
                var is_nn = false;
                if (tbl) |tb| {
                    if (tb.findColumnIndex(col)) |cidx| is_nn = tb.columns.items[cidx].not_null or tb.columns.items[cidx].primary_key;
                }
                try setRowStr(allocator, &res, row, "nullable", if (is_nn) "" else "YES");
                try setRowStr(allocator, &res, row, "index_type", if (idx.fulltext) "FULLTEXT" else "LSM");
                try setRowStr(allocator, &res, row, "comment", "");
                try setRowStr(allocator, &res, row, "index_comment", "");
                try setRowStr(allocator, &res, row, "is_visible", "YES");
                if (ci < idx.prefix_lens.items.len and idx.prefix_lens.items[ci] > 0) {
                    setRowInt(allocator, &res, row, "sub_part", @intCast(idx.prefix_lens.items[ci]));
                }
                setRowUint(allocator, &res, row, "slopdb_index_id", idx.id);
                try res.addRow(row);
            }
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "table_indexes")) {
        try addCols(&res, "table_catalog table_schema table_name index_schema index_name index_type is_unique is_primary slopdb_index_id:u");
        var tit = vctx.catalog.tables.valueIterator();
        while (tit.next()) |t| {
            if (t.pk_columns.items.len == 0) continue;
            const split = splitCanonical(t.name);
            const sc_disp = displaySchema(split.schema, vctx.session);
            const row = try newNullRow(allocator, res.columns.items.len);
            errdefer value_mod.freeRow(allocator, row);
            try setRowStr(allocator, &res, row, "table_catalog", db_cat);
            try setRowStr(allocator, &res, row, "table_schema", sc_disp);
            try setRowStr(allocator, &res, row, "table_name", split.name);
            try setRowStr(allocator, &res, row, "index_schema", sc_disp);
            try setRowStr(allocator, &res, row, "index_name", "PRIMARY");
            try setRowStr(allocator, &res, row, "index_type", "LSM");
            try setRowStr(allocator, &res, row, "is_unique", "YES");
            try setRowStr(allocator, &res, row, "is_primary", "YES");
            try res.addRow(row);
        }
        var iit = vctx.catalog.indexes.valueIterator();
        while (iit.next()) |idx| {
            const split = splitCanonical(idx.table_name);
            const sc_disp = displaySchema(split.schema, vctx.session);
            const row = try newNullRow(allocator, res.columns.items.len);
            errdefer value_mod.freeRow(allocator, row);
            try setRowStr(allocator, &res, row, "table_catalog", db_cat);
            try setRowStr(allocator, &res, row, "table_schema", sc_disp);
            try setRowStr(allocator, &res, row, "table_name", split.name);
            try setRowStr(allocator, &res, row, "index_schema", sc_disp);
            try setRowStr(allocator, &res, row, "index_name", idx.sqlName());
            try setRowStr(allocator, &res, row, "index_type", if (idx.fulltext) "FULLTEXT" else "LSM");
            try setRowStr(allocator, &res, row, "is_unique", if (idx.unique) "YES" else "NO");
            try setRowStr(allocator, &res, row, "is_primary", "NO");
            setRowUint(allocator, &res, row, "slopdb_index_id", idx.id);
            try res.addRow(row);
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "table_constraints")) {
        try addCols(&res, "constraint_catalog constraint_schema constraint_name table_catalog table_schema table_name constraint_type is_deferrable initially_deferred enforced nulls_distinct");
        var tit = vctx.catalog.tables.valueIterator();
        while (tit.next()) |t| {
            const split = splitCanonical(t.name);
            const sc_disp = displaySchema(split.schema, vctx.session);
            const addCon = struct {
                fn f(alloc: std.mem.Allocator, out: *ExecResult, cat_n: []const u8, sc: []const u8, tn: []const u8, cn: []const u8, ctype: []const u8, defr: bool, init_defr: bool) !void {
                    const row = try newNullRow(alloc, out.columns.items.len);
                    errdefer value_mod.freeRow(alloc, row);
                    try setRowStr(alloc, out, row, "constraint_catalog", cat_n);
                    try setRowStr(alloc, out, row, "constraint_schema", sc);
                    try setRowStr(alloc, out, row, "constraint_name", cn);
                    try setRowStr(alloc, out, row, "table_catalog", cat_n);
                    try setRowStr(alloc, out, row, "table_schema", sc);
                    try setRowStr(alloc, out, row, "table_name", tn);
                    try setRowStr(alloc, out, row, "constraint_type", ctype);
                    try setRowStr(alloc, out, row, "is_deferrable", if (defr) "YES" else "NO");
                    try setRowStr(alloc, out, row, "initially_deferred", if (init_defr) "YES" else "NO");
                    try setRowStr(alloc, out, row, "enforced", "YES");
                    try setRowStr(alloc, out, row, "nulls_distinct", "YES");
                    try out.addRow(row);
                }
            }.f;
            if (t.pk_columns.items.len > 0) {
                const pkn = try std.fmt.allocPrint(allocator, "{s}_pkey", .{split.name});
                defer allocator.free(pkn);
                try addCon(allocator, &res, db_cat, sc_disp, split.name, pkn, "PRIMARY KEY", false, false);
            }
            for (t.unique_constraints.items, 0..) |uc, ui| {
                const un = if (uc.name) |n| try allocator.dupe(u8, n) else try std.fmt.allocPrint(allocator, "{s}_uniq_{d}", .{ split.name, ui + 1 });
                defer allocator.free(un);
                try addCon(allocator, &res, db_cat, sc_disp, split.name, un, "UNIQUE", false, false);
            }
            for (t.columns.items) |c| {
                if (c.unique and !c.primary_key) {
                    const un = try std.fmt.allocPrint(allocator, "{s}_{s}_key", .{ split.name, c.name });
                    defer allocator.free(un);
                    try addCon(allocator, &res, db_cat, sc_disp, split.name, un, "UNIQUE", false, false);
                }
                if (c.check_sql != null) {
                    const cn = try std.fmt.allocPrint(allocator, "{s}_{s}_check", .{ split.name, c.name });
                    defer allocator.free(cn);
                    try addCon(allocator, &res, db_cat, sc_disp, split.name, cn, "CHECK", false, false);
                }
            }
            for (t.foreign_keys.items, 0..) |fk, fi| {
                const fn_s = if (fk.name) |n| try allocator.dupe(u8, n) else try std.fmt.allocPrint(allocator, "{s}_fk_{d}", .{ split.name, fi + 1 });
                defer allocator.free(fn_s);
                try addCon(allocator, &res, db_cat, sc_disp, split.name, fn_s, "FOREIGN KEY", fk.deferrable, fk.initially_deferred);
            }
            for (t.check_constraints.items, 0..) |chk, ci| {
                const cn = if (chk.name) |n| try allocator.dupe(u8, n) else try std.fmt.allocPrint(allocator, "{s}_chk_{d}", .{ split.name, ci + 1 });
                defer allocator.free(cn);
                try addCon(allocator, &res, db_cat, sc_disp, split.name, cn, "CHECK", false, false);
            }
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "key_column_usage")) {
        try addCols(&res, "constraint_catalog constraint_schema constraint_name table_catalog table_schema table_name column_name ordinal_position:i position_in_unique_constraint:i referenced_table_schema referenced_table_name referenced_column_name");
        var tit = vctx.catalog.tables.valueIterator();
        while (tit.next()) |t| {
            const split = splitCanonical(t.name);
            const sc_disp = displaySchema(split.schema, vctx.session);
            if (t.pk_columns.items.len > 0) {
                const pkn = try std.fmt.allocPrint(allocator, "{s}_pkey", .{split.name});
                defer allocator.free(pkn);
                for (t.pk_columns.items, 0..) |pkc, pi| {
                    const row = try newNullRow(allocator, res.columns.items.len);
                    errdefer value_mod.freeRow(allocator, row);
                    try setRowStr(allocator, &res, row, "constraint_catalog", db_cat);
                    try setRowStr(allocator, &res, row, "constraint_schema", sc_disp);
                    try setRowStr(allocator, &res, row, "constraint_name", pkn);
                    try setRowStr(allocator, &res, row, "table_catalog", db_cat);
                    try setRowStr(allocator, &res, row, "table_schema", sc_disp);
                    try setRowStr(allocator, &res, row, "table_name", split.name);
                    try setRowStr(allocator, &res, row, "column_name", pkc);
                    setRowInt(allocator, &res, row, "ordinal_position", @intCast(pi + 1));
                    try res.addRow(row);
                }
            }
            for (t.unique_constraints.items, 0..) |uc, ui| {
                const un = if (uc.name) |n| try allocator.dupe(u8, n) else try std.fmt.allocPrint(allocator, "{s}_uniq_{d}", .{ split.name, ui + 1 });
                defer allocator.free(un);
                for (uc.columns.items, 0..) |col, ci| {
                    const row = try newNullRow(allocator, res.columns.items.len);
                    errdefer value_mod.freeRow(allocator, row);
                    try setRowStr(allocator, &res, row, "constraint_catalog", db_cat);
                    try setRowStr(allocator, &res, row, "constraint_schema", sc_disp);
                    try setRowStr(allocator, &res, row, "constraint_name", un);
                    try setRowStr(allocator, &res, row, "table_catalog", db_cat);
                    try setRowStr(allocator, &res, row, "table_schema", sc_disp);
                    try setRowStr(allocator, &res, row, "table_name", split.name);
                    try setRowStr(allocator, &res, row, "column_name", col);
                    setRowInt(allocator, &res, row, "ordinal_position", @intCast(ci + 1));
                    try res.addRow(row);
                }
            }
            for (t.columns.items) |c| {
                if (c.unique and !c.primary_key) {
                    const un = try std.fmt.allocPrint(allocator, "{s}_{s}_key", .{ split.name, c.name });
                    defer allocator.free(un);
                    const row = try newNullRow(allocator, res.columns.items.len);
                    errdefer value_mod.freeRow(allocator, row);
                    try setRowStr(allocator, &res, row, "constraint_catalog", db_cat);
                    try setRowStr(allocator, &res, row, "constraint_schema", sc_disp);
                    try setRowStr(allocator, &res, row, "constraint_name", un);
                    try setRowStr(allocator, &res, row, "table_catalog", db_cat);
                    try setRowStr(allocator, &res, row, "table_schema", sc_disp);
                    try setRowStr(allocator, &res, row, "table_name", split.name);
                    try setRowStr(allocator, &res, row, "column_name", c.name);
                    setRowInt(allocator, &res, row, "ordinal_position", 1);
                    try res.addRow(row);
                }
            }
            for (t.foreign_keys.items, 0..) |fk, fi| {
                const fn_s = if (fk.name) |n| try allocator.dupe(u8, n) else try std.fmt.allocPrint(allocator, "{s}_fk_{d}", .{ split.name, fi + 1 });
                defer allocator.free(fn_s);
                const rsplit = splitCanonical(fk.ref_table);
                const rsc_disp = displaySchema(rsplit.schema, vctx.session);
                for (fk.columns.items, 0..) |col, ci| {
                    const row = try newNullRow(allocator, res.columns.items.len);
                    errdefer value_mod.freeRow(allocator, row);
                    try setRowStr(allocator, &res, row, "constraint_catalog", db_cat);
                    try setRowStr(allocator, &res, row, "constraint_schema", sc_disp);
                    try setRowStr(allocator, &res, row, "constraint_name", fn_s);
                    try setRowStr(allocator, &res, row, "table_catalog", db_cat);
                    try setRowStr(allocator, &res, row, "table_schema", sc_disp);
                    try setRowStr(allocator, &res, row, "table_name", split.name);
                    try setRowStr(allocator, &res, row, "column_name", col);
                    setRowInt(allocator, &res, row, "ordinal_position", @intCast(ci + 1));
                    setRowInt(allocator, &res, row, "position_in_unique_constraint", @intCast(ci + 1));
                    try setRowStr(allocator, &res, row, "referenced_table_schema", rsc_disp);
                    try setRowStr(allocator, &res, row, "referenced_table_name", rsplit.name);
                    if (ci < fk.ref_columns.items.len) {
                        try setRowStr(allocator, &res, row, "referenced_column_name", fk.ref_columns.items[ci]);
                    }
                    try res.addRow(row);
                }
            }
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "referential_constraints")) {
        try addCols(&res, "constraint_catalog constraint_schema constraint_name unique_constraint_catalog unique_constraint_schema unique_constraint_name match_option update_rule delete_rule table_name referenced_table_name");
        var tit = vctx.catalog.tables.valueIterator();
        while (tit.next()) |t| {
            const split = splitCanonical(t.name);
            const sc_disp = displaySchema(split.schema, vctx.session);
            for (t.foreign_keys.items, 0..) |fk, fi| {
                const fn_s = if (fk.name) |n| try allocator.dupe(u8, n) else try std.fmt.allocPrint(allocator, "{s}_fk_{d}", .{ split.name, fi + 1 });
                defer allocator.free(fn_s);
                const rsplit = splitCanonical(fk.ref_table);
                const rsc_disp = displaySchema(rsplit.schema, vctx.session);
                const row = try newNullRow(allocator, res.columns.items.len);
                errdefer value_mod.freeRow(allocator, row);
                try setRowStr(allocator, &res, row, "constraint_catalog", db_cat);
                try setRowStr(allocator, &res, row, "constraint_schema", sc_disp);
                try setRowStr(allocator, &res, row, "constraint_name", fn_s);
                try setRowStr(allocator, &res, row, "unique_constraint_catalog", db_cat);
                try setRowStr(allocator, &res, row, "unique_constraint_schema", rsc_disp);
                const upk = try std.fmt.allocPrint(allocator, "{s}_pkey", .{rsplit.name});
                defer allocator.free(upk);
                try setRowStr(allocator, &res, row, "unique_constraint_name", upk);
                try setRowStr(allocator, &res, row, "match_option", "NONE");
                try setRowStr(allocator, &res, row, "update_rule", fkActionName(fk.on_update));
                try setRowStr(allocator, &res, row, "delete_rule", fkActionName(fk.on_delete));
                try setRowStr(allocator, &res, row, "table_name", split.name);
                try setRowStr(allocator, &res, row, "referenced_table_name", rsplit.name);
                try res.addRow(row);
            }
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "check_constraints")) {
        try addCols(&res, "constraint_catalog constraint_schema constraint_name check_clause");
        var tit = vctx.catalog.tables.valueIterator();
        while (tit.next()) |t| {
            const split = splitCanonical(t.name);
            const sc_disp = displaySchema(split.schema, vctx.session);
            for (t.columns.items) |c| {
                if (c.check_sql) |cs| {
                    const cn = try std.fmt.allocPrint(allocator, "{s}_{s}_check", .{ split.name, c.name });
                    defer allocator.free(cn);
                    const row = try newNullRow(allocator, res.columns.items.len);
                    errdefer value_mod.freeRow(allocator, row);
                    try setRowStr(allocator, &res, row, "constraint_catalog", db_cat);
                    try setRowStr(allocator, &res, row, "constraint_schema", sc_disp);
                    try setRowStr(allocator, &res, row, "constraint_name", cn);
                    try setRowStr(allocator, &res, row, "check_clause", cs);
                    try res.addRow(row);
                }
            }
            for (t.check_constraints.items, 0..) |chk, ci| {
                const cn = if (chk.name) |n| try allocator.dupe(u8, n) else try std.fmt.allocPrint(allocator, "{s}_chk_{d}", .{ split.name, ci + 1 });
                defer allocator.free(cn);
                const row = try newNullRow(allocator, res.columns.items.len);
                errdefer value_mod.freeRow(allocator, row);
                try setRowStr(allocator, &res, row, "constraint_catalog", db_cat);
                try setRowStr(allocator, &res, row, "constraint_schema", sc_disp);
                try setRowStr(allocator, &res, row, "constraint_name", cn);
                try setRowStr(allocator, &res, row, "check_clause", chk.sql_text);
                try res.addRow(row);
            }
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "constraint_column_usage")) {
        try addCols(&res, "table_catalog table_schema table_name column_name constraint_catalog constraint_schema constraint_name");
        var tit = vctx.catalog.tables.valueIterator();
        while (tit.next()) |t| {
            const split = splitCanonical(t.name);
            const sc_disp = displaySchema(split.schema, vctx.session);
            if (t.pk_columns.items.len > 0) {
                const pkn = try std.fmt.allocPrint(allocator, "{s}_pkey", .{split.name});
                defer allocator.free(pkn);
                for (t.pk_columns.items) |pkc| {
                    const row = try newNullRow(allocator, res.columns.items.len);
                    errdefer value_mod.freeRow(allocator, row);
                    try setRowStr(allocator, &res, row, "table_catalog", db_cat);
                    try setRowStr(allocator, &res, row, "table_schema", sc_disp);
                    try setRowStr(allocator, &res, row, "table_name", split.name);
                    try setRowStr(allocator, &res, row, "column_name", pkc);
                    try setRowStr(allocator, &res, row, "constraint_catalog", db_cat);
                    try setRowStr(allocator, &res, row, "constraint_schema", sc_disp);
                    try setRowStr(allocator, &res, row, "constraint_name", pkn);
                    try res.addRow(row);
                }
            }
            for (t.foreign_keys.items, 0..) |fk, fi| {
                const fn_s = if (fk.name) |n| try allocator.dupe(u8, n) else try std.fmt.allocPrint(allocator, "{s}_fk_{d}", .{ split.name, fi + 1 });
                defer allocator.free(fn_s);
                const rsplit = splitCanonical(fk.ref_table);
                const rsc_disp = displaySchema(rsplit.schema, vctx.session);
                for (fk.ref_columns.items) |rcol| {
                    const row = try newNullRow(allocator, res.columns.items.len);
                    errdefer value_mod.freeRow(allocator, row);
                    try setRowStr(allocator, &res, row, "table_catalog", db_cat);
                    try setRowStr(allocator, &res, row, "table_schema", rsc_disp);
                    try setRowStr(allocator, &res, row, "table_name", rsplit.name);
                    try setRowStr(allocator, &res, row, "column_name", rcol);
                    try setRowStr(allocator, &res, row, "constraint_catalog", db_cat);
                    try setRowStr(allocator, &res, row, "constraint_schema", sc_disp);
                    try setRowStr(allocator, &res, row, "constraint_name", fn_s);
                    try res.addRow(row);
                }
            }
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "triggers")) {
        try addCols(&res, "trigger_catalog trigger_schema trigger_name event_manipulation event_object_catalog event_object_schema event_object_table action_order:i action_condition action_statement action_orientation action_timing action_reference_old_table action_reference_new_table action_reference_old_row action_reference_new_row created sql_mode definer character_set_client collation_connection database_collation slopdb_create_sql");
        var trit = vctx.catalog.triggers.valueIterator();
        while (trit.next()) |tr| {
            const split = splitCanonical(tr.table_name);
            const sc_disp = displaySchema(split.schema, vctx.session);
            const row = try newNullRow(allocator, res.columns.items.len);
            errdefer value_mod.freeRow(allocator, row);
            try setRowStr(allocator, &res, row, "trigger_catalog", db_cat);
            try setRowStr(allocator, &res, row, "trigger_schema", sc_disp);
            try setRowStr(allocator, &res, row, "trigger_name", tr.name);
            try setRowStr(allocator, &res, row, "event_manipulation", switch (tr.event) {
                .insert => "INSERT",
                .update => "UPDATE",
                .delete => "DELETE",
            });
            try setRowStr(allocator, &res, row, "event_object_catalog", db_cat);
            try setRowStr(allocator, &res, row, "event_object_schema", sc_disp);
            try setRowStr(allocator, &res, row, "event_object_table", split.name);
            setRowInt(allocator, &res, row, "action_order", 1);
            if (tr.when_sql) |ws| try setRowStr(allocator, &res, row, "action_condition", ws);
            try setRowStr(allocator, &res, row, "action_statement", tr.body_sql);
            try setRowStr(allocator, &res, row, "action_orientation", "ROW");
            try setRowStr(allocator, &res, row, "action_timing", switch (tr.timing) {
                .before => "BEFORE",
                .after => "AFTER",
                .instead_of => "INSTEAD OF",
            });
            try res.addRow(row);
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "character_sets")) {
        try addCols(&res, "character_set_name default_collate_name description maxlen:i character_set_catalog character_set_schema character_repertoire form_of_use default_collate_catalog default_collate_schema");
        const sets = [_]struct { n: []const u8, c: []const u8, d: []const u8, m: i64 }{
            .{ .n = "binary", .c = "binary", .d = "Binary bytes", .m = 1 },
            .{ .n = "utf8", .c = "utf8_bin", .d = "Unicode UTF-8 (full Unicode)", .m = 4 },
            .{ .n = "utf8mb3", .c = "utf8mb3_bin", .d = "Unicode UTF-8 (full Unicode)", .m = 4 },
            .{ .n = "utf8mb4", .c = "utf8mb4_bin", .d = "Unicode UTF-8 (full Unicode)", .m = 4 },
        };
        for (sets) |cs| {
            const row = try newNullRow(allocator, res.columns.items.len);
            errdefer value_mod.freeRow(allocator, row);
            try setRowStr(allocator, &res, row, "character_set_name", cs.n);
            try setRowStr(allocator, &res, row, "default_collate_name", cs.c);
            try setRowStr(allocator, &res, row, "description", cs.d);
            setRowInt(allocator, &res, row, "maxlen", cs.m);
            try setRowStr(allocator, &res, row, "character_repertoire", "UCS");
            try setRowStr(allocator, &res, row, "form_of_use", "UTF8");
            try res.addRow(row);
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "collations") or std.ascii.eqlIgnoreCase(name, "collation_character_set_applicability")) {
        const is_app = std.ascii.eqlIgnoreCase(name, "collation_character_set_applicability");
        if (is_app) {
            try addCols(&res, "collation_name character_set_name collation_catalog collation_schema character_set_catalog character_set_schema");
        } else {
            try addCols(&res, "collation_name character_set_name id:i is_default is_compiled sortlen:i pad_attribute collation_catalog collation_schema pad_attribute_description");
        }
        const entries = [_]struct { cn: []const u8, cs: []const u8, def: []const u8, pad: []const u8 }{
            .{ .cn = "binary", .cs = "binary", .def = "YES", .pad = "NO PAD" },
            .{ .cn = "utf8_bin", .cs = "utf8", .def = "YES", .pad = "PAD SPACE" },
            .{ .cn = "utf8_general_ci", .cs = "utf8", .def = "", .pad = "PAD SPACE" },
            .{ .cn = "utf8_unicode_ci", .cs = "utf8", .def = "", .pad = "PAD SPACE" },
            .{ .cn = "utf8mb3_bin", .cs = "utf8mb3", .def = "YES", .pad = "PAD SPACE" },
            .{ .cn = "utf8mb3_general_ci", .cs = "utf8mb3", .def = "", .pad = "PAD SPACE" },
            .{ .cn = "utf8mb4_bin", .cs = "utf8mb4", .def = "YES", .pad = "PAD SPACE" },
            .{ .cn = "utf8mb4_general_ci", .cs = "utf8mb4", .def = "", .pad = "PAD SPACE" },
            .{ .cn = "utf8mb4_unicode_ci", .cs = "utf8mb4", .def = "", .pad = "PAD SPACE" },
            .{ .cn = "utf8mb4_unicode_520_ci", .cs = "utf8mb4", .def = "", .pad = "PAD SPACE" },
            .{ .cn = "utf8mb4_0900_ai_ci", .cs = "utf8mb4", .def = "", .pad = "NO PAD" },
        };
        for (entries, 1..) |e, idx| {
            const row = try newNullRow(allocator, res.columns.items.len);
            errdefer value_mod.freeRow(allocator, row);
            try setRowStr(allocator, &res, row, "collation_name", e.cn);
            try setRowStr(allocator, &res, row, "character_set_name", e.cs);
            if (!is_app) {
                setRowInt(allocator, &res, row, "id", @intCast(idx));
                try setRowStr(allocator, &res, row, "is_default", e.def);
                try setRowStr(allocator, &res, row, "is_compiled", "YES");
                setRowInt(allocator, &res, row, "sortlen", 1);
                try setRowStr(allocator, &res, row, "pad_attribute", e.pad);
            }
            try res.addRow(row);
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "engines")) {
        try addCols(&res, "engine support comment transactions xa savepoints");
        const row = try newNullRow(allocator, res.columns.items.len);
        errdefer value_mod.freeRow(allocator, row);
        try setRowStr(allocator, &res, row, "engine", "LSM");
        try setRowStr(allocator, &res, row, "support", "DEFAULT");
        try setRowStr(allocator, &res, row, "comment", "SlopDB transactional LSM storage");
        try setRowStr(allocator, &res, row, "transactions", "YES");
        try setRowStr(allocator, &res, row, "xa", "NO");
        try setRowStr(allocator, &res, row, "savepoints", "YES");
        try res.addRow(row);
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "routines")) {
        try addCols(&res, "specific_catalog specific_schema specific_name routine_catalog routine_schema routine_name routine_type data_type routine_definition external_language is_deterministic sql_data_access security_type");
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "parameters")) {
        try addCols(&res, "specific_catalog specific_schema specific_name ordinal_position:i parameter_mode is_result as_locator parameter_name data_type character_maximum_length:i character_octet_length:i numeric_precision:i numeric_scale:i parameter_default");
        return res;
    }

    return error.TableNotFound;
}

// ============================================================================
// pg_catalog (all 13 PostgreSQL catalog views)
// ============================================================================

fn queryPgCatalog(allocator: std.mem.Allocator, name: []const u8, vctx: *const VirtualContext) !ExecResult {
    var res = ExecResult.init(allocator);
    errdefer res.deinit();
    const db_name = if (vctx.session.database.len > 0) vctx.session.database else "slopdb";

    if (std.ascii.eqlIgnoreCase(name, "pg_type")) {
        try addCols(&res, "oid:i typname typnamespace:i typowner:i typlen:i typbyval:b typtype typcategory typispreferred:b typisdefined:b typrelid:i typelem:i typarray:i typbasetype:i typtypmod:i typnotnull:b typdefault");
        for (pg_types) |t| {
            const row = try newNullRow(allocator, res.columns.items.len);
            errdefer value_mod.freeRow(allocator, row);
            setRowInt(allocator, &res, row, "oid", t.oid);
            try setRowStr(allocator, &res, row, "typname", t.name);
            setRowInt(allocator, &res, row, "typnamespace", 11);
            setRowInt(allocator, &res, row, "typowner", 10);
            setRowInt(allocator, &res, row, "typlen", t.length);
            setRowBool(allocator, &res, row, "typbyval", t.length > 0);
            try setRowStr(allocator, &res, row, "typtype", "b");
            try setRowStr(allocator, &res, row, "typcategory", t.category);
            setRowBool(allocator, &res, row, "typispreferred", false);
            setRowBool(allocator, &res, row, "typisdefined", true);
            setRowInt(allocator, &res, row, "typrelid", 0);
            setRowInt(allocator, &res, row, "typelem", 0);
            setRowInt(allocator, &res, row, "typarray", 0);
            setRowInt(allocator, &res, row, "typbasetype", 0);
            setRowInt(allocator, &res, row, "typtypmod", -1);
            setRowBool(allocator, &res, row, "typnotnull", false);
            try res.addRow(row);
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "pg_am")) {
        try addCols(&res, "oid:i amname amtype");
        const r1 = try newNullRow(allocator, 3);
        r1[0] = .{ .integer = 8000 };
        r1[1] = .{ .text = try allocator.dupe(u8, "lsm") };
        r1[2] = .{ .text = try allocator.dupe(u8, "t") };
        try res.addRow(r1);
        const r2 = try newNullRow(allocator, 3);
        r2[0] = .{ .integer = 8001 };
        r2[1] = .{ .text = try allocator.dupe(u8, "lsm_index") };
        r2[2] = .{ .text = try allocator.dupe(u8, "i") };
        try res.addRow(r2);
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "pg_database")) {
        try addCols(&res, "oid:i datname datdba:i encoding:i datistemplate:b datallowconn:b datconnlimit:i datcollate datctype");
        const row = try newNullRow(allocator, res.columns.items.len);
        errdefer value_mod.freeRow(allocator, row);
        setRowInt(allocator, &res, row, "oid", 16384);
        try setRowStr(allocator, &res, row, "datname", db_name);
        setRowInt(allocator, &res, row, "datdba", 10);
        setRowInt(allocator, &res, row, "encoding", 6);
        setRowBool(allocator, &res, row, "datistemplate", false);
        setRowBool(allocator, &res, row, "datallowconn", true);
        setRowInt(allocator, &res, row, "datconnlimit", -1);
        try setRowStr(allocator, &res, row, "datcollate", "C");
        try setRowStr(allocator, &res, row, "datctype", "C");
        try res.addRow(row);
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "pg_namespace")) {
        try addCols(&res, "oid:i nspname nspowner:i nspacl");
        var seen = std.StringHashMap(void).init(allocator);
        defer {
            var kit = seen.keyIterator();
            while (kit.next()) |k| allocator.free(k.*);
            seen.deinit();
        }
        const addN = struct {
            fn f(alloc: std.mem.Allocator, out: *ExecResult, s: *std.StringHashMap(void), n: []const u8) !void {
                if (s.contains(n)) return;
                try s.put(try alloc.dupe(u8, n), {});
                const row = try newNullRow(alloc, out.columns.items.len);
                errdefer value_mod.freeRow(alloc, row);
                setRowInt(alloc, out, row, "oid", pgNamespaceOID(n));
                try setRowStr(alloc, out, row, "nspname", n);
                setRowInt(alloc, out, row, "nspowner", 10);
                try out.addRow(row);
            }
        }.f;
        try addN(allocator, &res, &seen, "pg_catalog");
        try addN(allocator, &res, &seen, "information_schema");
        var it = vctx.catalog.namespaces.keyIterator();
        while (it.next()) |ns| {
            const dn = if (std.mem.eql(u8, ns.*, "main")) "public" else ns.*;
            try addN(allocator, &res, &seen, dn);
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "pg_stat_activity")) {
        try addCols(&res, "datid:i datname pid:i leader_pid:i usesysid:i usename application_name client_addr client_hostname client_port:i backend_start xact_start query_start state_change wait_event_type wait_event state backend_xid backend_xmin query_id:i query backend_type slopdb_session_id:u slopdb_backend_id:u slopdb_protocol slopdb_wait_kind slopdb_wait_resource");
        for (vctx.activity) |a| {
            const row = try newNullRow(allocator, res.columns.items.len);
            errdefer value_mod.freeRow(allocator, row);
            setRowInt(allocator, &res, row, "datid", 16384);
            try setRowStr(allocator, &res, row, "datname", a.database);
            setRowInt(allocator, &res, row, "pid", @intCast(a.id));
            setRowInt(allocator, &res, row, "usesysid", 10);
            try setRowStr(allocator, &res, row, "usename", a.user);
            try setRowStr(allocator, &res, row, "state", a.state);
            try setRowStr(allocator, &res, row, "query", a.query);
            try setRowStr(allocator, &res, row, "backend_type", "client backend");
            setRowUint(allocator, &res, row, "slopdb_session_id", a.id);
            setRowUint(allocator, &res, row, "slopdb_backend_id", a.id);
            try setRowStr(allocator, &res, row, "slopdb_protocol", "postgres");
            if (a.wait_kind.len > 0) {
                try setRowStr(allocator, &res, row, "wait_event_type", "Lock");
                try setRowStr(allocator, &res, row, "wait_event", a.wait_kind);
                try setRowStr(allocator, &res, row, "slopdb_wait_kind", a.wait_kind);
                try setRowStr(allocator, &res, row, "slopdb_wait_resource", a.wait_resource);
            }
            try res.addRow(row);
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "pg_class")) {
        try addCols(&res, "oid:i relname relnamespace:i reltype:i reloftype:i relowner:i relam:i relfilenode:i reltablespace:i relpages:i reltuples:r relallvisible:i reltoastrelid:i relhasindex:b relisshared:b relpersistence relkind relnatts:i relchecks:i relhasrules:b relhastriggers:b relhassubclass:b relrowsecurity:b relforcerowsecurity:b relispopulated:b relreplident relispartition:b relrewrite:i relacl reloptions");
        const addClass = struct {
            fn f(alloc: std.mem.Allocator, out: *ExecResult, oid: i64, ns_disp: []const u8, obj: []const u8, kind: []const u8, ncols: usize, has_idx: bool, has_trig: bool, temp: bool, checks: usize, tuples: f64) !void {
                const row = try newNullRow(alloc, out.columns.items.len);
                errdefer value_mod.freeRow(alloc, row);
                setRowInt(alloc, out, row, "oid", oid);
                try setRowStr(alloc, out, row, "relname", obj);
                setRowInt(alloc, out, row, "relnamespace", pgNamespaceOID(ns_disp));
                setRowInt(alloc, out, row, "reltype", 0);
                setRowInt(alloc, out, row, "reloftype", 0);
                setRowInt(alloc, out, row, "relowner", 10);
                setRowInt(alloc, out, row, "relam", if (std.mem.eql(u8, kind, "r")) 8000 else if (std.mem.eql(u8, kind, "i")) 8001 else 0);
                setRowInt(alloc, out, row, "relfilenode", 0);
                setRowInt(alloc, out, row, "reltablespace", 0);
                setRowInt(alloc, out, row, "relpages", 0);
                setRowReal(alloc, out, row, "reltuples", tuples);
                setRowInt(alloc, out, row, "relallvisible", 0);
                setRowInt(alloc, out, row, "reltoastrelid", 0);
                setRowBool(alloc, out, row, "relhasindex", has_idx);
                setRowBool(alloc, out, row, "relisshared", false);
                try setRowStr(alloc, out, row, "relpersistence", if (temp) "t" else "p");
                try setRowStr(alloc, out, row, "relkind", kind);
                setRowInt(alloc, out, row, "relnatts", @intCast(ncols));
                setRowInt(alloc, out, row, "relchecks", @intCast(checks));
                setRowBool(alloc, out, row, "relhasrules", false);
                setRowBool(alloc, out, row, "relhastriggers", has_trig);
                setRowBool(alloc, out, row, "relhassubclass", false);
                setRowBool(alloc, out, row, "relrowsecurity", false);
                setRowBool(alloc, out, row, "relforcerowsecurity", false);
                setRowBool(alloc, out, row, "relispopulated", true);
                try setRowStr(alloc, out, row, "relreplident", "d");
                setRowBool(alloc, out, row, "relispartition", false);
                setRowInt(alloc, out, row, "relrewrite", 0);
                try out.addRow(row);
            }
        }.f;

        var tit = vctx.catalog.tables.valueIterator();
        while (tit.next()) |t| {
            const split = splitCanonical(t.name);
            const ns_disp = if (std.mem.eql(u8, split.schema, "main")) "public" else split.schema;
            const has_idx = t.pk_columns.items.len > 0 or hasAnyIndex(vctx.catalog, t.name);
            const has_trig = hasAnyTrigger(vctx.catalog, t.name);
            const tuples: f64 = if (vctx.catalog.stats.get(t.name)) |cnt| @floatFromInt(cnt) else -1.0;
            try addClass(allocator, &res, pgObjectOID(t.id), ns_disp, split.name, "r", t.columns.items.len, has_idx, has_trig, t.temporary, t.check_constraints.items.len, tuples);
            if (t.pk_columns.items.len > 0) {
                const pkn = try pgPrimaryName(allocator, t);
                defer allocator.free(pkn);
                try addClass(allocator, &res, pgPrimaryOID(t), ns_disp, pkn, "i", t.pk_columns.items.len, false, false, t.temporary, 0, -1.0);
            }
        }
        var iit = vctx.catalog.indexes.valueIterator();
        while (iit.next()) |idx| {
            const split = splitCanonical(idx.table_name);
            const ns_disp = if (std.mem.eql(u8, split.schema, "main")) "public" else split.schema;
            try addClass(allocator, &res, pgObjectOID(idx.id), ns_disp, idx.sqlName(), "i", idx.columns.items.len, false, false, idx.temporary, 0, -1.0);
        }
        var vit = vctx.catalog.views.valueIterator();
        while (vit.next()) |v| {
            const split = splitCanonical(v.name);
            const ns_disp = if (std.mem.eql(u8, split.schema, "main")) "public" else split.schema;
            var key_buf: [256]u8 = undefined;
            const vkey = std.fmt.bufPrint(&key_buf, "view:{s}", .{v.name}) catch v.name;
            var ncols: usize = v.columns.items.len;
            if (ncols == 0) {
                if (vctx.describe_view_fn) |desc_fn| {
                    if (desc_fn(vctx.describe_view_ctx, v.name, allocator)) |vcols| {
                        ncols = vcols.len;
                        for (vcols) |*vc| vc.deinit(allocator);
                        allocator.free(vcols);
                    } else |_| {}
                }
            }
            try addClass(allocator, &res, pgSyntheticOID(vkey), ns_disp, split.name, "v", ncols, false, false, false, 0, -1.0);
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "pg_attribute")) {
        try addCols(&res, "attrelid:i attname atttypid:i attstattarget:i attlen:i attnum:i attndims:i attcacheoff:i atttypmod:i attbyval:b attstorage attalign attnotnull:b atthasdef:b atthasmissing:b attidentity attgenerated attisdropped:b attislocal:b attinhcount:i attcollation:i attacl attoptions attfdwoptions attmissingval");
        var tit = vctx.catalog.tables.valueIterator();
        while (tit.next()) |t| {
            const rel_oid = pgObjectOID(t.id);
            for (t.columns.items, 0..) |c, ci| {
                const ti = pgTypeFor(pgTypeOID(c.type_spec));
                const row = try newNullRow(allocator, res.columns.items.len);
                errdefer value_mod.freeRow(allocator, row);
                setRowInt(allocator, &res, row, "attrelid", rel_oid);
                try setRowStr(allocator, &res, row, "attname", c.name);
                setRowInt(allocator, &res, row, "atttypid", ti.oid);
                setRowInt(allocator, &res, row, "attstattarget", -1);
                setRowInt(allocator, &res, row, "attlen", ti.length);
                setRowInt(allocator, &res, row, "attnum", @intCast(ci + 1));
                setRowInt(allocator, &res, row, "attndims", 0);
                setRowInt(allocator, &res, row, "attcacheoff", -1);
                setRowInt(allocator, &res, row, "atttypmod", pgTypeMod(c.type_spec));
                setRowBool(allocator, &res, row, "attbyval", ti.length > 0);
                try setRowStr(allocator, &res, row, "attstorage", "p");
                try setRowStr(allocator, &res, row, "attalign", "i");
                setRowBool(allocator, &res, row, "attnotnull", c.not_null or c.primary_key);
                setRowBool(allocator, &res, row, "atthasdef", c.default_sql != null);
                setRowBool(allocator, &res, row, "atthasmissing", false);
                try setRowStr(allocator, &res, row, "attidentity", "");
                try setRowStr(allocator, &res, row, "attgenerated", "");
                setRowBool(allocator, &res, row, "attisdropped", false);
                setRowBool(allocator, &res, row, "attislocal", true);
                setRowInt(allocator, &res, row, "attinhcount", 0);
                setRowInt(allocator, &res, row, "attcollation", 0);
                try res.addRow(row);
            }
        }
        if (vctx.describe_view_fn) |desc_fn| {
            var vit = vctx.catalog.views.valueIterator();
            while (vit.next()) |v| {
                const vcols = desc_fn(vctx.describe_view_ctx, v.name, allocator) catch continue;
                defer {
                    for (vcols) |*vc| vc.deinit(allocator);
                    allocator.free(vcols);
                }
                var key_buf: [256]u8 = undefined;
                const vkey = std.fmt.bufPrint(&key_buf, "view:{s}", .{v.name}) catch v.name;
                const rel_oid = pgSyntheticOID(vkey);
                for (vcols, 0..) |vc, ci| {
                    const ti = pgTypeFor(pgTypeOID(vc.type_spec));
                    const row = try newNullRow(allocator, res.columns.items.len);
                    errdefer value_mod.freeRow(allocator, row);
                    setRowInt(allocator, &res, row, "attrelid", rel_oid);
                    try setRowStr(allocator, &res, row, "attname", vc.name);
                    setRowInt(allocator, &res, row, "atttypid", ti.oid);
                    setRowInt(allocator, &res, row, "attstattarget", -1);
                    setRowInt(allocator, &res, row, "attlen", ti.length);
                    setRowInt(allocator, &res, row, "attnum", @intCast(ci + 1));
                    setRowInt(allocator, &res, row, "attndims", 0);
                    setRowInt(allocator, &res, row, "attcacheoff", -1);
                    setRowInt(allocator, &res, row, "atttypmod", pgTypeMod(vc.type_spec));
                    setRowBool(allocator, &res, row, "attbyval", ti.length > 0);
                    try setRowStr(allocator, &res, row, "attstorage", "p");
                    try setRowStr(allocator, &res, row, "attalign", "i");
                    setRowBool(allocator, &res, row, "attnotnull", false);
                    setRowBool(allocator, &res, row, "atthasdef", false);
                    setRowBool(allocator, &res, row, "atthasmissing", false);
                    try setRowStr(allocator, &res, row, "attidentity", "");
                    try setRowStr(allocator, &res, row, "attgenerated", "");
                    setRowBool(allocator, &res, row, "attisdropped", false);
                    setRowBool(allocator, &res, row, "attislocal", true);
                    setRowInt(allocator, &res, row, "attinhcount", 0);
                    setRowInt(allocator, &res, row, "attcollation", 0);
                    try res.addRow(row);
                }
            }
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "pg_attrdef")) {
        try addCols(&res, "oid:i adrelid:i adnum:i adbin");
        var tit = vctx.catalog.tables.valueIterator();
        while (tit.next()) |t| {
            const rel_oid = pgObjectOID(t.id);
            for (t.columns.items, 0..) |c, ci| {
                if (c.default_sql) |ds| {
                    var kbuf: [64]u8 = undefined;
                    const dk = std.fmt.bufPrint(&kbuf, "default:{d}:{d}", .{ t.id, ci }) catch "default:0:0";
                    const row = try newNullRow(allocator, 4);
                    errdefer value_mod.freeRow(allocator, row);
                    setRowInt(allocator, &res, row, "oid", pgSyntheticOID(dk));
                    setRowInt(allocator, &res, row, "adrelid", rel_oid);
                    setRowInt(allocator, &res, row, "adnum", @intCast(ci + 1));
                    try setRowStr(allocator, &res, row, "adbin", ds);
                    try res.addRow(row);
                }
            }
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "pg_index")) {
        try addCols(&res, "indexrelid:i indrelid:i indnatts:i indnkeyatts:i indisunique:b indnullsnotdistinct:b indisprimary:b indisexclusion:b indimmediate:b indisclustered:b indisvalid:b indcheckxmin:b indisready:b indislive:b indisreplident:b indkey indexprs indpred");
        const addIdx = struct {
            fn f(alloc: std.mem.Allocator, out: *ExecResult, idx_oid: i64, tbl: *const catalog_mod.TableInfo, cols: []const []u8, uniq: bool, prim: bool, clust: bool) !void {
                var key_buf: std.ArrayList(u8) = .empty;
                defer key_buf.deinit(alloc);
                for (cols, 0..) |cn, i| {
                    if (tbl.findColumnIndex(cn)) |ci| {
                        if (i > 0) try key_buf.append(alloc, ' ');
                        var nb: [16]u8 = undefined;
                        try key_buf.appendSlice(alloc, std.fmt.bufPrint(&nb, "{d}", .{ci + 1}) catch "1");
                    }
                }
                const row = try newNullRow(alloc, out.columns.items.len);
                errdefer value_mod.freeRow(alloc, row);
                setRowInt(alloc, out, row, "indexrelid", idx_oid);
                setRowInt(alloc, out, row, "indrelid", pgObjectOID(tbl.id));
                setRowInt(alloc, out, row, "indnatts", @intCast(cols.len));
                setRowInt(alloc, out, row, "indnkeyatts", @intCast(cols.len));
                setRowBool(alloc, out, row, "indisunique", uniq);
                setRowBool(alloc, out, row, "indnullsnotdistinct", false);
                setRowBool(alloc, out, row, "indisprimary", prim);
                setRowBool(alloc, out, row, "indisexclusion", false);
                setRowBool(alloc, out, row, "indimmediate", true);
                setRowBool(alloc, out, row, "indisclustered", clust);
                setRowBool(alloc, out, row, "indisvalid", true);
                setRowBool(alloc, out, row, "indcheckxmin", false);
                setRowBool(alloc, out, row, "indisready", true);
                setRowBool(alloc, out, row, "indislive", true);
                setRowBool(alloc, out, row, "indisreplident", false);
                try setRowStr(alloc, out, row, "indkey", key_buf.items);
                try out.addRow(row);
            }
        }.f;

        var tit = vctx.catalog.tables.valueIterator();
        while (tit.next()) |t| {
            if (t.pk_columns.items.len > 0) {
                try addIdx(allocator, &res, pgPrimaryOID(t), t, t.pk_columns.items, true, true, true);
            }
        }
        var iit = vctx.catalog.indexes.valueIterator();
        while (iit.next()) |idx| {
            const tbl = vctx.catalog.getTable(idx.table_name) orelse continue;
            try addIdx(allocator, &res, pgObjectOID(idx.id), tbl, idx.columns.items, idx.unique, false, false);
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "pg_tables")) {
        try addCols(&res, "schemaname tablename tableowner tablespace hasindexes:b hasrules:b hastriggers:b rowsecurity:b");
        var tit = vctx.catalog.tables.valueIterator();
        while (tit.next()) |t| {
            const split = splitCanonical(t.name);
            const ns_disp = if (std.mem.eql(u8, split.schema, "main")) "public" else split.schema;
            const row = try newNullRow(allocator, res.columns.items.len);
            errdefer value_mod.freeRow(allocator, row);
            try setRowStr(allocator, &res, row, "schemaname", ns_disp);
            try setRowStr(allocator, &res, row, "tablename", split.name);
            setRowBool(allocator, &res, row, "hasindexes", t.pk_columns.items.len > 0 or hasAnyIndex(vctx.catalog, t.name));
            setRowBool(allocator, &res, row, "hasrules", false);
            setRowBool(allocator, &res, row, "hastriggers", hasAnyTrigger(vctx.catalog, t.name));
            setRowBool(allocator, &res, row, "rowsecurity", false);
            try res.addRow(row);
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "pg_indexes")) {
        try addCols(&res, "schemaname tablename indexname tablespace indexdef");
        var tit = vctx.catalog.tables.valueIterator();
        while (tit.next()) |t| {
            if (t.pk_columns.items.len == 0) continue;
            const split = splitCanonical(t.name);
            const ns_disp = if (std.mem.eql(u8, split.schema, "main")) "public" else split.schema;
            const pkn = try pgPrimaryName(allocator, t);
            defer allocator.free(pkn);
            const row = try newNullRow(allocator, res.columns.items.len);
            errdefer value_mod.freeRow(allocator, row);
            try setRowStr(allocator, &res, row, "schemaname", ns_disp);
            try setRowStr(allocator, &res, row, "tablename", split.name);
            try setRowStr(allocator, &res, row, "indexname", pkn);
            var def_buf: std.ArrayList(u8) = .empty;
            defer def_buf.deinit(allocator);
            try def_buf.appendSlice(allocator, "CREATE UNIQUE INDEX ");
            try def_buf.appendSlice(allocator, pkn);
            try def_buf.appendSlice(allocator, " ON ");
            try def_buf.appendSlice(allocator, t.name);
            try def_buf.append(allocator, '(');
            for (t.pk_columns.items, 0..) |c, i| {
                if (i > 0) try def_buf.appendSlice(allocator, ", ");
                try def_buf.appendSlice(allocator, c);
            }
            try def_buf.append(allocator, ')');
            try setRowStr(allocator, &res, row, "indexdef", def_buf.items);
            try res.addRow(row);
        }
        var iit = vctx.catalog.indexes.valueIterator();
        while (iit.next()) |idx| {
            const split = splitCanonical(idx.table_name);
            const ns_disp = if (std.mem.eql(u8, split.schema, "main")) "public" else split.schema;
            const row = try newNullRow(allocator, res.columns.items.len);
            errdefer value_mod.freeRow(allocator, row);
            try setRowStr(allocator, &res, row, "schemaname", ns_disp);
            try setRowStr(allocator, &res, row, "tablename", split.name);
            try setRowStr(allocator, &res, row, "indexname", idx.sqlName());
            const idef = try formatCreateIndexSql(allocator, idx);
            defer allocator.free(idef);
            try setRowStr(allocator, &res, row, "indexdef", idef);
            try res.addRow(row);
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "pg_views")) {
        try addCols(&res, "schemaname viewname viewowner definition");
        var vit = vctx.catalog.views.valueIterator();
        while (vit.next()) |v| {
            const split = splitCanonical(v.name);
            const ns_disp = if (std.mem.eql(u8, split.schema, "main")) "public" else split.schema;
            const row = try newNullRow(allocator, res.columns.items.len);
            errdefer value_mod.freeRow(allocator, row);
            try setRowStr(allocator, &res, row, "schemaname", ns_disp);
            try setRowStr(allocator, &res, row, "viewname", split.name);
            try setRowStr(allocator, &res, row, "definition", v.query_sql);
            try res.addRow(row);
        }
        return res;
    }

    if (std.ascii.eqlIgnoreCase(name, "pg_constraint")) {
        try addCols(&res, "oid:i conname connamespace:i contype condeferrable:b condeferred:b convalidated:b conrelid:i contypid:i conindid:i conparentid:i confrelid:i confupdtype confdeltype confmatchtype conislocal:b coninhcount:i connoinherit:b conkey confkey conbin");
        var tit = vctx.catalog.tables.valueIterator();
        while (tit.next()) |t| {
            const split = splitCanonical(t.name);
            const ns_disp = if (std.mem.eql(u8, split.schema, "main")) "public" else split.schema;
            const ns_oid = pgNamespaceOID(ns_disp);
            const rel_oid = pgObjectOID(t.id);

            const formatKeyArr = struct {
                fn f(alloc: std.mem.Allocator, tb: ?*const catalog_mod.TableInfo, cols: []const []u8) ![]u8 {
                    var b: std.ArrayList(u8) = .empty;
                    errdefer b.deinit(alloc);
                    try b.append(alloc, '{');
                    if (tb) |table| {
                        var first = true;
                        for (cols) |cn| {
                            if (table.findColumnIndex(cn)) |ci| {
                                if (!first) try b.append(alloc, ',');
                                first = false;
                                var nb: [16]u8 = undefined;
                                try b.appendSlice(alloc, std.fmt.bufPrint(&nb, "{d}", .{ci + 1}) catch "1");
                            }
                        }
                    }
                    try b.append(alloc, '}');
                    return b.toOwnedSlice(alloc);
                }
            }.f;

            if (t.pk_columns.items.len > 0) {
                const pkn = try pgPrimaryName(allocator, t);
                defer allocator.free(pkn);
                var kbuf: [128]u8 = undefined;
                const ck = std.fmt.bufPrint(&kbuf, "constraint:{d}:{s}", .{ t.id, pkn }) catch pkn;
                const row = try newNullRow(allocator, res.columns.items.len);
                errdefer value_mod.freeRow(allocator, row);
                setRowInt(allocator, &res, row, "oid", pgSyntheticOID(ck));
                try setRowStr(allocator, &res, row, "conname", pkn);
                setRowInt(allocator, &res, row, "connamespace", ns_oid);
                try setRowStr(allocator, &res, row, "contype", "p");
                setRowBool(allocator, &res, row, "condeferrable", false);
                setRowBool(allocator, &res, row, "condeferred", false);
                setRowBool(allocator, &res, row, "convalidated", true);
                setRowInt(allocator, &res, row, "conrelid", rel_oid);
                setRowInt(allocator, &res, row, "contypid", 0);
                setRowInt(allocator, &res, row, "conindid", pgPrimaryOID(t));
                setRowInt(allocator, &res, row, "conparentid", 0);
                setRowInt(allocator, &res, row, "confrelid", 0);
                try setRowStr(allocator, &res, row, "confupdtype", "a");
                try setRowStr(allocator, &res, row, "confdeltype", "a");
                try setRowStr(allocator, &res, row, "confmatchtype", "s");
                setRowBool(allocator, &res, row, "conislocal", true);
                setRowInt(allocator, &res, row, "coninhcount", 0);
                setRowBool(allocator, &res, row, "connoinherit", true);
                const ckey = try formatKeyArr(allocator, t, t.pk_columns.items);
                defer allocator.free(ckey);
                try setRowStr(allocator, &res, row, "conkey", ckey);
                try setRowStr(allocator, &res, row, "confkey", "{}");
                try res.addRow(row);
            }
            for (t.foreign_keys.items, 0..) |fk, fi| {
                const fn_s = if (fk.name) |n| try allocator.dupe(u8, n) else try std.fmt.allocPrint(allocator, "{s}_fk_{d}", .{ split.name, fi + 1 });
                defer allocator.free(fn_s);
                var kbuf: [128]u8 = undefined;
                const ck = std.fmt.bufPrint(&kbuf, "constraint:{d}:{s}", .{ t.id, fn_s }) catch fn_s;
                const ref_t = vctx.catalog.getTable(fk.ref_table);
                const row = try newNullRow(allocator, res.columns.items.len);
                errdefer value_mod.freeRow(allocator, row);
                setRowInt(allocator, &res, row, "oid", pgSyntheticOID(ck));
                try setRowStr(allocator, &res, row, "conname", fn_s);
                setRowInt(allocator, &res, row, "connamespace", ns_oid);
                try setRowStr(allocator, &res, row, "contype", "f");
                setRowBool(allocator, &res, row, "condeferrable", fk.deferrable);
                setRowBool(allocator, &res, row, "condeferred", fk.initially_deferred);
                setRowBool(allocator, &res, row, "convalidated", true);
                setRowInt(allocator, &res, row, "conrelid", rel_oid);
                setRowInt(allocator, &res, row, "contypid", 0);
                setRowInt(allocator, &res, row, "conindid", 0);
                setRowInt(allocator, &res, row, "conparentid", 0);
                setRowInt(allocator, &res, row, "confrelid", if (ref_t) |rt| pgObjectOID(rt.id) else 0);
                try setRowStr(allocator, &res, row, "confupdtype", pgFkActionCode(fk.on_update));
                try setRowStr(allocator, &res, row, "confdeltype", pgFkActionCode(fk.on_delete));
                try setRowStr(allocator, &res, row, "confmatchtype", "s");
                setRowBool(allocator, &res, row, "conislocal", true);
                setRowInt(allocator, &res, row, "coninhcount", 0);
                setRowBool(allocator, &res, row, "connoinherit", true);
                const ckey = try formatKeyArr(allocator, t, fk.columns.items);
                defer allocator.free(ckey);
                const fkey = try formatKeyArr(allocator, ref_t, fk.ref_columns.items);
                defer allocator.free(fkey);
                try setRowStr(allocator, &res, row, "conkey", ckey);
                try setRowStr(allocator, &res, row, "confkey", fkey);
                try res.addRow(row);
            }
            for (t.check_constraints.items, 0..) |chk, ci| {
                const cn = if (chk.name) |n| try allocator.dupe(u8, n) else try std.fmt.allocPrint(allocator, "{s}_chk_{d}", .{ split.name, ci + 1 });
                defer allocator.free(cn);
                var kbuf: [128]u8 = undefined;
                const ck = std.fmt.bufPrint(&kbuf, "constraint:{d}:{s}", .{ t.id, cn }) catch cn;
                const row = try newNullRow(allocator, res.columns.items.len);
                errdefer value_mod.freeRow(allocator, row);
                setRowInt(allocator, &res, row, "oid", pgSyntheticOID(ck));
                try setRowStr(allocator, &res, row, "conname", cn);
                setRowInt(allocator, &res, row, "connamespace", ns_oid);
                try setRowStr(allocator, &res, row, "contype", "c");
                setRowBool(allocator, &res, row, "condeferrable", false);
                setRowBool(allocator, &res, row, "condeferred", false);
                setRowBool(allocator, &res, row, "convalidated", true);
                setRowInt(allocator, &res, row, "conrelid", rel_oid);
                setRowInt(allocator, &res, row, "contypid", 0);
                setRowInt(allocator, &res, row, "conindid", 0);
                setRowInt(allocator, &res, row, "conparentid", 0);
                setRowInt(allocator, &res, row, "confrelid", 0);
                try setRowStr(allocator, &res, row, "confupdtype", "a");
                try setRowStr(allocator, &res, row, "confdeltype", "a");
                try setRowStr(allocator, &res, row, "confmatchtype", "s");
                setRowBool(allocator, &res, row, "conislocal", true);
                setRowInt(allocator, &res, row, "coninhcount", 0);
                setRowBool(allocator, &res, row, "connoinherit", true);
                try setRowStr(allocator, &res, row, "conkey", "{}");
                try setRowStr(allocator, &res, row, "confkey", "{}");
                try setRowStr(allocator, &res, row, "conbin", chk.sql_text);
                try res.addRow(row);
            }
        }
        return res;
    }

    return error.TableNotFound;
}

fn hasAnyIndex(cat: *const Catalog, table_name: []const u8) bool {
    var iit = cat.indexes.valueIterator();
    while (iit.next()) |idx| {
        if (std.ascii.eqlIgnoreCase(idx.table_name, table_name)) return true;
    }
    return false;
}

fn hasAnyTrigger(cat: *const Catalog, table_name: []const u8) bool {
    var trit = cat.triggers.valueIterator();
    while (trit.next()) |tr| {
        if (std.ascii.eqlIgnoreCase(tr.table_name, table_name)) return true;
    }
    return false;
}

fn lowerAlloc(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
    const out = try allocator.alloc(u8, s.len);
    for (s, 0..) |ch, i| out[i] = std.ascii.toLower(ch);
    return out;
}

// ============================================================================
// SHOW & DESCRIBE
// ============================================================================

pub fn execShow(allocator: std.mem.Allocator, stmt: ast.ShowStmt, vctx: *const VirtualContext) !ExecResult {
    var res = ExecResult.init(allocator);
    errdefer res.deinit();

    switch (stmt.kind) {
        .databases => {
            try res.addColumn("Database", .{});
            var it = vctx.catalog.namespaces.keyIterator();
            while (it.next()) |ns| {
                const dn = displaySchema(ns.*, vctx.session);
                if (stmt.like_pattern) |pat| {
                    if (!coll_mod.likeMatchRaw(dn, pat, null)) continue;
                }
                const row = try allocator.alloc(Value, 1);
                row[0] = .{ .text = try allocator.dupe(u8, dn) };
                try res.addRow(row);
            }
            return res;
        },
        .tables => {
            try res.addColumn("Tables", .{});
            if (stmt.full) try res.addColumn("Table_type", .{});
            const want_sc = stmt.schema orelse vctx.session.current_schema;
            var tit = vctx.catalog.tables.valueIterator();
            while (tit.next()) |t| {
                const split = splitCanonical(t.name);
                if (!std.ascii.eqlIgnoreCase(split.schema, want_sc)) continue;
                if (stmt.like_pattern) |pat| {
                    if (!coll_mod.likeMatchRaw(split.name, pat, null)) continue;
                }
                const row = try allocator.alloc(Value, if (stmt.full) 2 else 1);
                row[0] = .{ .text = try allocator.dupe(u8, split.name) };
                if (stmt.full) row[1] = .{ .text = try allocator.dupe(u8, "BASE TABLE") };
                try res.addRow(row);
            }
            var vit = vctx.catalog.views.valueIterator();
            while (vit.next()) |v| {
                const split = splitCanonical(v.name);
                if (!std.ascii.eqlIgnoreCase(split.schema, want_sc)) continue;
                if (stmt.like_pattern) |pat| {
                    if (!coll_mod.likeMatchRaw(split.name, pat, null)) continue;
                }
                const row = try allocator.alloc(Value, if (stmt.full) 2 else 1);
                row[0] = .{ .text = try allocator.dupe(u8, split.name) };
                if (stmt.full) row[1] = .{ .text = try allocator.dupe(u8, "VIEW") };
                try res.addRow(row);
            }
            return res;
        },
        .columns => {
            const tname = stmt.target orelse return error.TableNotFound;
            const canon = try Catalog.canonicalName(allocator, stmt.schema, tname, vctx.session.current_schema);
            defer allocator.free(canon);
            const tbl = vctx.catalog.getTable(canon) orelse return error.TableNotFound;
            return execDescribeTable(allocator, tbl, stmt.like_pattern);
        },
        .indexes => {
            const tname = stmt.target orelse return error.TableNotFound;
            const canon = try Catalog.canonicalName(allocator, stmt.schema, tname, vctx.session.current_schema);
            defer allocator.free(canon);
            try res.addColumn("Table", .{});
            try res.addColumn("Non_unique", .{ .col_type = .integer });
            try res.addColumn("Key_name", .{});
            try res.addColumn("Seq_in_index", .{ .col_type = .integer });
            try res.addColumn("Column_name", .{});
            try res.addColumn("Index_type", .{});
            var iit = vctx.catalog.indexes.valueIterator();
            while (iit.next()) |idx| {
                if (!std.ascii.eqlIgnoreCase(idx.table_name, canon)) continue;
                for (idx.columns.items, 0..) |col, ci| {
                    const row = try allocator.alloc(Value, 6);
                    row[0] = .{ .text = try allocator.dupe(u8, tname) };
                    row[1] = .{ .integer = if (idx.unique) 0 else 1 };
                    row[2] = .{ .text = try allocator.dupe(u8, idx.sqlName()) };
                    row[3] = .{ .integer = @intCast(ci + 1) };
                    row[4] = .{ .text = try allocator.dupe(u8, col) };
                    row[5] = .{ .text = try allocator.dupe(u8, if (idx.fulltext) "FULLTEXT" else "LSM") };
                    try res.addRow(row);
                }
            }
            return res;
        },
        .table_status => {
            try res.addColumn("Name", .{});
            try res.addColumn("Engine", .{});
            try res.addColumn("Rows", .{ .col_type = .integer });
            try res.addColumn("Collation", .{});
            var tit = vctx.catalog.tables.valueIterator();
            while (tit.next()) |t| {
                const split = splitCanonical(t.name);
                const row = try allocator.alloc(Value, 4);
                row[0] = .{ .text = try allocator.dupe(u8, split.name) };
                row[1] = .{ .text = try allocator.dupe(u8, "LSM") };
                row[2] = .{ .integer = vctx.catalog.stats.get(t.name) orelse 0 };
                row[3] = .{ .text = try allocator.dupe(u8, (t.default_collation orelse vctx.catalog.collation).name()) };
                try res.addRow(row);
            }
            return res;
        },
        .triggers => {
            try res.addColumn("Trigger", .{});
            try res.addColumn("Event", .{});
            try res.addColumn("Table", .{});
            try res.addColumn("Statement", .{});
            try res.addColumn("Timing", .{});
            var trit = vctx.catalog.triggers.valueIterator();
            while (trit.next()) |tr| {
                const row = try allocator.alloc(Value, 5);
                row[0] = .{ .text = try allocator.dupe(u8, tr.name) };
                row[1] = .{ .text = try allocator.dupe(u8, @tagName(tr.event)) };
                row[2] = .{ .text = try allocator.dupe(u8, tr.table_name) };
                row[3] = .{ .text = try allocator.dupe(u8, tr.body_sql) };
                row[4] = .{ .text = try allocator.dupe(u8, @tagName(tr.timing)) };
                try res.addRow(row);
            }
            return res;
        },
        .create_table => {
            const tname = stmt.target orelse return error.TableNotFound;
            const canon = try Catalog.canonicalName(allocator, stmt.schema, tname, vctx.session.current_schema);
            defer allocator.free(canon);
            const tbl = vctx.catalog.getTable(canon) orelse return error.TableNotFound;
            try res.addColumn("Table", .{});
            try res.addColumn("Create Table", .{});
            const row = try allocator.alloc(Value, 2);
            row[0] = .{ .text = try allocator.dupe(u8, tname) };
            row[1] = .{ .text = try formatCreateTableSql(allocator, tbl) };
            try res.addRow(row);
            return res;
        },
        .create_view => {
            const vname = stmt.target orelse return error.TableNotFound;
            const canon = try Catalog.canonicalName(allocator, stmt.schema, vname, vctx.session.current_schema);
            defer allocator.free(canon);
            const vw = vctx.catalog.views.getPtr(canon) orelse return error.TableNotFound;
            try res.addColumn("View", .{});
            try res.addColumn("Create View", .{});
            const row = try allocator.alloc(Value, 2);
            row[0] = .{ .text = try allocator.dupe(u8, vname) };
            row[1] = .{ .text = try std.fmt.allocPrint(allocator, "CREATE VIEW {s} AS {s}", .{ vname, vw.query_sql }) };
            try res.addRow(row);
            return res;
        },
        .create_trigger => {
            const trname = stmt.target orelse return error.TableNotFound;
            const canon = try Catalog.canonicalName(allocator, stmt.schema, trname, vctx.session.current_schema);
            defer allocator.free(canon);
            const tr = vctx.catalog.triggers.getPtr(canon) orelse return error.TableNotFound;
            try res.addColumn("Trigger", .{});
            try res.addColumn("SQL Original Statement", .{});
            const row = try allocator.alloc(Value, 2);
            row[0] = .{ .text = try allocator.dupe(u8, trname) };
            row[1] = .{ .text = try std.fmt.allocPrint(allocator, "CREATE TRIGGER {s} {s} {s} ON {s} BEGIN {s} END", .{ tr.name, @tagName(tr.timing), @tagName(tr.event), tr.table_name, tr.body_sql }) };
            try res.addRow(row);
            return res;
        },
        .processlist => return execShowProcesslist(allocator, vctx.activity, stmt.full),
        .engines => return execShowEngines(allocator),
        .warnings => {
            try res.addColumn("Level", .{});
            try res.addColumn("Code", .{ .col_type = .integer });
            try res.addColumn("Message", .{});
            return res;
        },
        .lsm_status => {
            const st = vctx.lsm.stats();
            try res.addColumn("Metric", .{});
            try res.addColumn("Value", .{});
            try appendKVRow(&res, allocator, "dir", st.dir);
            try appendKVIntRow(&res, allocator, "page_size", @intCast(st.page_size));
            try appendKVIntRow(&res, allocator, "seq_num", @intCast(st.seq_num));
            try appendKVIntRow(&res, allocator, "mem_size_bytes", @intCast(st.mem_size));
            try appendKVIntRow(&res, allocator, "mem_entries", @intCast(st.mem_entries));
            try appendKVIntRow(&res, allocator, "completed_flushes", @intCast(st.completed_flushes));
            try appendKVIntRow(&res, allocator, "completed_compactions", @intCast(st.completed_compactions));
            try appendKVIntRow(&res, allocator, "block_cache_bytes", @intCast(st.block_cache_bytes));
            try appendKVIntRow(&res, allocator, "block_cache_hits", @intCast(st.block_cache_hits));
            try appendKVIntRow(&res, allocator, "block_cache_misses", @intCast(st.block_cache_misses));
            for (st.levels, 0..) |lvl, lv| {
                var kb: [32]u8 = undefined;
                const k = std.fmt.bufPrint(&kb, "level_{d}_files", .{lv}) catch unreachable;
                try appendKVIntRow(&res, allocator, k, @intCast(lvl.file_count));
            }
            return res;
        },
        .raft_status => {
            try res.addColumn("Metric", .{});
            try res.addColumn("Value", .{});
            try appendKVRow(&res, allocator, "enabled", if (vctx.replication_position.len > 0) "true" else "false");
            try appendKVRow(&res, allocator, "position", vctx.replication_position);
            return res;
        },
        .variables => {
            try res.addColumn("Variable_name", .{});
            try res.addColumn("Value", .{});
            const vars = [_][2][]const u8{
                .{ "autocommit", "ON" },
                .{ "character_set_client", "utf8mb4" },
                .{ "character_set_connection", "utf8mb4" },
                .{ "character_set_results", "utf8mb4" },
                .{ "character_set_server", "utf8mb4" },
                .{ "collation_server", vctx.catalog.collation.name() },
                .{ "lower_case_table_names", "1" },
                .{ "max_allowed_packet", "67108864" },
                .{ "protocol_version", "10" },
                .{ "read_only", "OFF" },
                .{ "sql_mode", "STRICT_TRANS_TABLES" },
                .{ "time_zone", "UTC" },
                .{ "transaction_isolation", "REPEATABLE-READ" },
                .{ "version", "5.7.44-SlopDB" },
                .{ "version_comment", "ZlopDB" },
            };
            for (vars) |pair| {
                if (stmt.like_pattern) |pat| {
                    if (!coll_mod.likeMatchRaw(pair[0], pat, null)) continue;
                }
                try appendKVRow(&res, allocator, pair[0], pair[1]);
            }
            return res;
        },
        .replication_position => {
            try res.addColumn("position", .{});
            const row = try allocator.alloc(Value, 1);
            row[0] = .{ .text = try allocator.dupe(u8, vctx.replication_position) };
            try res.addRow(row);
            return res;
        },
        .last_commit_position => {
            try res.addColumn("position", .{});
            const row = try allocator.alloc(Value, 1);
            row[0] = .{ .text = try allocator.dupe(u8, vctx.last_commit_position) };
            try res.addRow(row);
            return res;
        },
        .pg_setting => {
            const target = stmt.target orelse "server_version";
            try res.addColumn(target, .{});
            const row = try allocator.alloc(Value, 1);
            const val: []const u8 = if (std.ascii.eqlIgnoreCase(target, "server_version"))
                "15.0"
            else if (std.ascii.eqlIgnoreCase(target, "server_encoding") or std.ascii.eqlIgnoreCase(target, "client_encoding"))
                "UTF8"
            else if (std.ascii.eqlIgnoreCase(target, "DateStyle"))
                "ISO, MDY"
            else if (std.ascii.eqlIgnoreCase(target, "TimeZone"))
                "UTC"
            else if (std.ascii.eqlIgnoreCase(target, "standard_conforming_strings"))
                "on"
            else if (std.ascii.eqlIgnoreCase(target, "transaction_isolation"))
                "read committed"
            else if (std.ascii.eqlIgnoreCase(target, "search_path"))
                "public"
            else
                "";
            row[0] = .{ .text = try allocator.dupe(u8, val) };
            try res.addRow(row);
            return res;
        },
        .grants => {
            try res.addColumn("Grants", .{});
            const row = try allocator.alloc(Value, 1);
            row[0] = .{ .text = try std.fmt.allocPrint(allocator, "GRANT ALL PRIVILEGES ON *.* TO '{s}'@'%' WITH GRANT OPTION", .{vctx.session.user}) };
            try res.addRow(row);
            return res;
        },
        .master_status => {
            try res.addColumn("File", .{});
            try res.addColumn("Position", .{ .col_type = .integer });
            const row = try allocator.alloc(Value, 2);
            row[0] = .{ .text = try allocator.dupe(u8, "slopdb-bin.000001") };
            row[1] = .{ .integer = @intCast(vctx.lsm.change_seq) };
            try res.addRow(row);
            return res;
        },
        .binary_logs => {
            try res.addColumn("Log_name", .{});
            try res.addColumn("File_size", .{ .col_type = .integer });
            const row = try allocator.alloc(Value, 2);
            row[0] = .{ .text = try allocator.dupe(u8, "slopdb-bin.000001") };
            row[1] = .{ .integer = @intCast(vctx.lsm.change_seq) };
            try res.addRow(row);
            return res;
        },
    }
}

pub fn execDescribeTable(allocator: std.mem.Allocator, tbl: *const catalog_mod.TableInfo, pattern: ?[]const u8) !ExecResult {
    var res = ExecResult.init(allocator);
    errdefer res.deinit();
    try res.addColumn("Field", .{});
    try res.addColumn("Type", .{});
    try res.addColumn("Null", .{});
    try res.addColumn("Key", .{});
    try res.addColumn("Default", .{});
    try res.addColumn("Extra", .{});

    for (tbl.columns.items) |c| {
        if (pattern) |pat| {
            if (!coll_mod.likeMatchRaw(c.name, pat, null)) continue;
        }
        const row = try allocator.alloc(Value, 6);
        row[0] = .{ .text = try allocator.dupe(u8, c.name) };
        row[1] = .{ .text = try allocator.dupe(u8, c.declared_sql) };
        row[2] = .{ .text = try allocator.dupe(u8, if (c.not_null) "NO" else "YES") };
        row[3] = .{ .text = try allocator.dupe(u8, if (c.primary_key) "PRI" else if (c.unique) "UNI" else "") };
        row[4] = if (c.default_sql) |ds| .{ .text = try allocator.dupe(u8, ds) } else .null_val;
        row[5] = .{ .text = try allocator.dupe(u8, if (c.autoincrement) "auto_increment" else "") };
        try res.addRow(row);
    }
    return res;
}

fn execShowEngines(allocator: std.mem.Allocator) !ExecResult {
    var res = ExecResult.init(allocator);
    errdefer res.deinit();
    try res.addColumn("Engine", .{});
    try res.addColumn("Support", .{});
    try res.addColumn("Comment", .{});
    try res.addColumn("Transactions", .{});
    try res.addColumn("XA", .{});
    try res.addColumn("Savepoints", .{});
    const row = try allocator.alloc(Value, 6);
    row[0] = .{ .text = try allocator.dupe(u8, "LSM") };
    row[1] = .{ .text = try allocator.dupe(u8, "DEFAULT") };
    row[2] = .{ .text = try allocator.dupe(u8, "ZlopDB transactional MVCC LSM storage engine") };
    row[3] = .{ .text = try allocator.dupe(u8, "YES") };
    row[4] = .{ .text = try allocator.dupe(u8, "NO") };
    row[5] = .{ .text = try allocator.dupe(u8, "YES") };
    try res.addRow(row);
    return res;
}

fn execShowProcesslist(allocator: std.mem.Allocator, activity: []const ActivityRow, full: bool) !ExecResult {
    var res = ExecResult.init(allocator);
    errdefer res.deinit();
    try res.addColumn("Id", .{ .col_type = .integer });
    try res.addColumn("User", .{});
    try res.addColumn("db", .{});
    try res.addColumn("Command", .{});
    try res.addColumn("State", .{});
    try res.addColumn("Info", .{});
    for (activity) |a| {
        const row = try allocator.alloc(Value, 6);
        row[0] = .{ .integer = @intCast(a.id) };
        row[1] = .{ .text = try allocator.dupe(u8, a.user) };
        row[2] = .{ .text = try allocator.dupe(u8, a.database) };
        row[3] = .{ .text = try allocator.dupe(u8, if (std.mem.eql(u8, a.state, "active")) "Query" else "Sleep") };
        row[4] = .{ .text = try allocator.dupe(u8, if (a.wait_kind.len > 0) "Waiting for lock" else a.state) };
        const q = if (!full and a.query.len > 100) a.query[0..100] else a.query;
        row[5] = if (q.len > 0) .{ .text = try allocator.dupe(u8, q) } else .null_val;
        try res.addRow(row);
    }
    return res;
}

fn appendKVRow(res: *ExecResult, allocator: std.mem.Allocator, k: []const u8, v: []const u8) !void {
    const row = try allocator.alloc(Value, 2);
    row[0] = .{ .text = try allocator.dupe(u8, k) };
    row[1] = .{ .text = try allocator.dupe(u8, v) };
    try res.addRow(row);
}

fn appendKVIntRow(res: *ExecResult, allocator: std.mem.Allocator, k: []const u8, v: i64) !void {
    const row = try allocator.alloc(Value, 2);
    row[0] = .{ .text = try allocator.dupe(u8, k) };
    row[1] = .{ .text = try std.fmt.allocPrint(allocator, "{d}", .{v}) };
    try res.addRow(row);
}

pub fn formatCreateTableSql(allocator: std.mem.Allocator, t: *const catalog_mod.TableInfo) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, "CREATE TABLE ");
    try out.appendSlice(allocator, t.name);
    try out.appendSlice(allocator, " (");
    for (t.columns.items, 0..) |c, i| {
        if (i > 0) try out.appendSlice(allocator, ", ");
        try out.appendSlice(allocator, c.name);
        try out.append(allocator, ' ');
        try out.appendSlice(allocator, c.declared_sql);
        if (c.primary_key and t.pk_columns.items.len == 1) try out.appendSlice(allocator, " PRIMARY KEY");
        if (c.autoincrement) try out.appendSlice(allocator, " AUTOINCREMENT");
        if (c.not_null and !c.primary_key) try out.appendSlice(allocator, " NOT NULL");
        if (c.unique) try out.appendSlice(allocator, " UNIQUE");
        if (c.default_sql) |ds| {
            try out.appendSlice(allocator, " DEFAULT ");
            try out.appendSlice(allocator, ds);
        }
        if (c.check_sql) |cs| {
            try out.appendSlice(allocator, " CHECK (");
            try out.appendSlice(allocator, cs);
            try out.append(allocator, ')');
        }
    }
    if (t.pk_columns.items.len > 1) {
        try out.appendSlice(allocator, ", PRIMARY KEY (");
        for (t.pk_columns.items, 0..) |pk, i| {
            if (i > 0) try out.appendSlice(allocator, ", ");
            try out.appendSlice(allocator, pk);
        }
        try out.append(allocator, ')');
    }
    try out.append(allocator, ')');
    return try out.toOwnedSlice(allocator);
}

pub fn formatCreateIndexSql(allocator: std.mem.Allocator, idx: *const catalog_mod.IndexInfo) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, "CREATE ");
    if (idx.unique) try out.appendSlice(allocator, "UNIQUE ");
    if (idx.fulltext) try out.appendSlice(allocator, "FULLTEXT ");
    try out.appendSlice(allocator, "INDEX ");
    try out.appendSlice(allocator, idx.sqlName());
    try out.appendSlice(allocator, " ON ");
    try out.appendSlice(allocator, idx.table_name);
    try out.append(allocator, '(');
    for (idx.columns.items, 0..) |c, i| {
        if (i > 0) try out.appendSlice(allocator, ", ");
        try out.appendSlice(allocator, c);
    }
    try out.append(allocator, ')');
    return try out.toOwnedSlice(allocator);
}

pub fn splitCanonical(name: []const u8) struct { schema: []const u8, name: []const u8 } {
    if (std.mem.indexOfScalar(u8, name, '.')) |dot| {
        return .{ .schema = name[0..dot], .name = name[dot + 1 ..] };
    }
    return .{ .schema = "main", .name = name };
}

fn displaySchema(sc: []const u8, session: *const functions.SessionInfo) []const u8 {
    if (std.mem.eql(u8, sc, "main")) {
        if (session.dialect == .postgres) return "public";
        if (session.dialect == .mysql and session.database.len > 0) return session.database;
    }
    return sc;
}
