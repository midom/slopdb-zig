const std = @import("std");
const value_mod = @import("value.zig");
const ast = @import("ast.zig");
const Collation = @import("collation.zig").Collation;
const lsm_mod = @import("../storage/lsm.zig");
const json_mod = @import("../util/json.zig");
const unicode = @import("../util/unicode.zig");
const fulltext = @import("fulltext.zig");

pub const key_schema_tables = "\x00__schema__";
pub const key_schema_indexes = "\x00__schema_indexes__";
pub const key_schema_views = "\x00__schema_views__";
pub const key_schema_triggers = "\x00__schema_trig__";
pub const key_namespaces = "\x00__namespaces_v1__";
pub const key_stats = "\x00__stats__";
pub const key_column_stats = "\x00__column_stats__";
pub const key_autoinc = "\x00__autoinc__";
pub const key_unsigned_autoinc = "\x00__unsigned_autoinc__";
pub const key_user_version = "\x00__version__";
pub const key_collation = "\x00__collation__";
pub const key_collation_keys_v1 = "\x00__schema_collation_keys_v1__";
pub const key_object_ids = "\x00__object_ids__";
pub const key_mysql_server_state = "\x00mysql_server_state_v1";

pub const ColumnInfo = struct {
    name: []u8,
    type_spec: value_mod.TypeSpec,
    declared_sql: []u8,
    not_null: bool = false,
    primary_key: bool = false,
    autoincrement: bool = false,
    unique: bool = false,
    default_sql: ?[]u8 = null,
    check_sql: ?[]u8 = null,
    collation: ?Collation = null,
    enum_values: std.ArrayList([]u8),

    pub fn deinit(self: *ColumnInfo, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        allocator.free(self.declared_sql);
        if (self.default_sql) |s| allocator.free(s);
        if (self.check_sql) |s| allocator.free(s);
        for (self.enum_values.items) |ev| allocator.free(ev);
        self.enum_values.deinit(allocator);
    }

    pub fn clone(self: *const ColumnInfo, allocator: std.mem.Allocator) !ColumnInfo {
        var evs: std.ArrayList([]u8) = .empty;
        errdefer {
            for (evs.items) |ev| allocator.free(ev);
            evs.deinit(allocator);
        }
        for (self.enum_values.items) |ev| try evs.append(allocator, try allocator.dupe(u8, ev));
        const decl = try allocator.dupe(u8, self.declared_sql);
        var ts = self.type_spec;
        ts.declared_sql = decl;
        return .{
            .name = try allocator.dupe(u8, self.name),
            .type_spec = ts,
            .declared_sql = decl,
            .not_null = self.not_null,
            .primary_key = self.primary_key,
            .autoincrement = self.autoincrement,
            .unique = self.unique,
            .default_sql = if (self.default_sql) |s| try allocator.dupe(u8, s) else null,
            .check_sql = if (self.check_sql) |s| try allocator.dupe(u8, s) else null,
            .collation = self.collation,
            .enum_values = evs,
        };
    }

    pub fn effectiveCollation(self: *const ColumnInfo, table_default: ?Collation, db_default: Collation) Collation {
        return self.collation orelse table_default orelse db_default;
    }
};

pub const CheckConstraintInfo = struct {
    name: ?[]u8 = null,
    sql_text: []u8,

    pub fn deinit(self: *CheckConstraintInfo, allocator: std.mem.Allocator) void {
        if (self.name) |n| allocator.free(n);
        allocator.free(self.sql_text);
    }

    pub fn clone(self: *const CheckConstraintInfo, allocator: std.mem.Allocator) !CheckConstraintInfo {
        return .{
            .name = if (self.name) |n| try allocator.dupe(u8, n) else null,
            .sql_text = try allocator.dupe(u8, self.sql_text),
        };
    }
};

pub const UniqueConstraintInfo = struct {
    name: ?[]u8 = null,
    columns: std.ArrayList([]u8),

    pub fn deinit(self: *UniqueConstraintInfo, allocator: std.mem.Allocator) void {
        if (self.name) |n| allocator.free(n);
        for (self.columns.items) |c| allocator.free(c);
        self.columns.deinit(allocator);
    }

    pub fn clone(self: *const UniqueConstraintInfo, allocator: std.mem.Allocator) !UniqueConstraintInfo {
        var cols: std.ArrayList([]u8) = .empty;
        for (self.columns.items) |c| try cols.append(allocator, try allocator.dupe(u8, c));
        return .{
            .name = if (self.name) |n| try allocator.dupe(u8, n) else null,
            .columns = cols,
        };
    }
};

pub const ForeignKeyInfo = struct {
    name: ?[]u8 = null,
    columns: std.ArrayList([]u8),
    ref_table: []u8,
    ref_columns: std.ArrayList([]u8),
    on_delete: ast.FkAction = .no_action,
    on_update: ast.FkAction = .no_action,
    deferrable: bool = false,
    initially_deferred: bool = false,

    pub fn deinit(self: *ForeignKeyInfo, allocator: std.mem.Allocator) void {
        if (self.name) |n| allocator.free(n);
        for (self.columns.items) |c| allocator.free(c);
        self.columns.deinit(allocator);
        allocator.free(self.ref_table);
        for (self.ref_columns.items) |c| allocator.free(c);
        self.ref_columns.deinit(allocator);
    }

    pub fn clone(self: *const ForeignKeyInfo, allocator: std.mem.Allocator) !ForeignKeyInfo {
        var cols: std.ArrayList([]u8) = .empty;
        for (self.columns.items) |c| try cols.append(allocator, try allocator.dupe(u8, c));
        var rcols: std.ArrayList([]u8) = .empty;
        for (self.ref_columns.items) |c| try rcols.append(allocator, try allocator.dupe(u8, c));
        return .{
            .name = if (self.name) |n| try allocator.dupe(u8, n) else null,
            .columns = cols,
            .ref_table = try allocator.dupe(u8, self.ref_table),
            .ref_columns = rcols,
            .on_delete = self.on_delete,
            .on_update = self.on_update,
            .deferrable = self.deferrable,
            .initially_deferred = self.initially_deferred,
        };
    }
};

pub const TableInfo = struct {
    id: u64,
    name: []u8, // canonical: "tbl" in main, "schema.tbl" in other schemas
    temporary: bool = false,
    columns: std.ArrayList(ColumnInfo),
    pk_columns: std.ArrayList([]u8),
    unique_constraints: std.ArrayList(UniqueConstraintInfo),
    check_constraints: std.ArrayList(CheckConstraintInfo),
    foreign_keys: std.ArrayList(ForeignKeyInfo),
    default_collation: ?Collation = null,
    on_commit: ast.OnCommitAction = .preserve_rows,
    definition_dialect: value_mod.Dialect = .native,

    pub fn deinit(self: *TableInfo, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        for (self.columns.items) |*c| c.deinit(allocator);
        self.columns.deinit(allocator);
        for (self.pk_columns.items) |p| allocator.free(p);
        self.pk_columns.deinit(allocator);
        for (self.unique_constraints.items) |*u| u.deinit(allocator);
        self.unique_constraints.deinit(allocator);
        for (self.check_constraints.items) |*c| c.deinit(allocator);
        self.check_constraints.deinit(allocator);
        for (self.foreign_keys.items) |*f| f.deinit(allocator);
        self.foreign_keys.deinit(allocator);
    }

    pub fn clone(self: *const TableInfo, allocator: std.mem.Allocator) !TableInfo {
        var cols: std.ArrayList(ColumnInfo) = .empty;
        for (self.columns.items) |*c| try cols.append(allocator, try c.clone(allocator));
        var pks: std.ArrayList([]u8) = .empty;
        for (self.pk_columns.items) |p| try pks.append(allocator, try allocator.dupe(u8, p));
        var uniqs: std.ArrayList(UniqueConstraintInfo) = .empty;
        for (self.unique_constraints.items) |*u| try uniqs.append(allocator, try u.clone(allocator));
        var chks: std.ArrayList(CheckConstraintInfo) = .empty;
        for (self.check_constraints.items) |*c| try chks.append(allocator, try c.clone(allocator));
        var fks: std.ArrayList(ForeignKeyInfo) = .empty;
        for (self.foreign_keys.items) |*f| try fks.append(allocator, try f.clone(allocator));
        return .{
            .id = self.id,
            .name = try allocator.dupe(u8, self.name),
            .temporary = self.temporary,
            .columns = cols,
            .pk_columns = pks,
            .unique_constraints = uniqs,
            .check_constraints = chks,
            .foreign_keys = fks,
            .default_collation = self.default_collation,
            .on_commit = self.on_commit,
            .definition_dialect = self.definition_dialect,
        };
    }

    pub fn findColumnIndex(self: *const TableInfo, col_name: []const u8) ?usize {
        for (self.columns.items, 0..) |c, i| {
            if (std.ascii.eqlIgnoreCase(c.name, col_name)) return i;
        }
        return null;
    }

    pub fn rowPrefix(self: *const TableInfo) [11]u8 {
        return value_mod.makeTablePrefix(self.id, self.temporary);
    }

    pub fn rowRangeEnd(self: *const TableInfo) [11]u8 {
        var end = self.rowPrefix();
        end[10] = ';'; // ':' + 1
        return end;
    }

    /// Encodes the physical LSM row key for `row` (clustered PK if PK exists, else zero-padded 20-digit rowid).
    pub fn encodeRowKey(
        self: *const TableInfo,
        allocator: std.mem.Allocator,
        row: []const value_mod.Value,
        rowid: i64,
        db_coll: Collation,
    ) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        const pfx = self.rowPrefix();
        try out.appendSlice(allocator, &pfx);

        if (self.pk_columns.items.len > 0) {
            for (self.pk_columns.items) |pk_name| {
                const idx = self.findColumnIndex(pk_name) orelse return error.ColumnNotFound;
                const val = row[idx];
                if (val.isNull()) return error.NotNullConstraintViolation;
                const coll = self.columns.items[idx].effectiveCollation(self.default_collation, db_coll);
                try value_mod.appendClusteredValue(&out, allocator, val, coll);
            }
        } else {
            var num_buf: [24]u8 = undefined;
            const ns = std.fmt.bufPrint(&num_buf, "{d:0>20}", .{@as(u64, @intCast(@max(rowid, 0)))}) catch unreachable;
            try out.appendSlice(allocator, ns);
        }
        return try out.toOwnedSlice(allocator);
    }
};

pub const IndexState = enum {
    ready,
    write_only,
};

pub const IndexInfo = struct {
    id: u64,
    name: []u8,
    display_name: ?[]u8 = null,
    table_name: []u8,
    columns: std.ArrayList([]u8),
    prefix_lens: std.ArrayList(usize), // 0 = no prefix
    unique: bool = false,
    auto: bool = false,
    fulltext: bool = false,
    fulltext_cfg: fulltext.Config = .{},
    temporary: bool = false,
    state: IndexState = .ready,

    pub fn sqlName(self: *const IndexInfo) []const u8 {
        return self.display_name orelse self.name;
    }

    pub fn deinit(self: *IndexInfo, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        if (self.display_name) |dn| allocator.free(dn);
        allocator.free(self.table_name);
        for (self.columns.items) |c| allocator.free(c);
        self.columns.deinit(allocator);
        self.prefix_lens.deinit(allocator);
        self.fulltext_cfg.deinit(allocator);
    }

    pub fn clone(self: *const IndexInfo, allocator: std.mem.Allocator) !IndexInfo {
        var cols: std.ArrayList([]u8) = .empty;
        for (self.columns.items) |c| try cols.append(allocator, try allocator.dupe(u8, c));
        var pfxs: std.ArrayList(usize) = .empty;
        try pfxs.appendSlice(allocator, self.prefix_lens.items);
        return .{
            .id = self.id,
            .name = try allocator.dupe(u8, self.name),
            .display_name = if (self.display_name) |dn| try allocator.dupe(u8, dn) else null,
            .table_name = try allocator.dupe(u8, self.table_name),
            .columns = cols,
            .prefix_lens = pfxs,
            .unique = self.unique,
            .auto = self.auto,
            .fulltext = self.fulltext,
            .fulltext_cfg = try self.fulltext_cfg.clone(allocator),
            .temporary = self.temporary,
            .state = self.state,
        };
    }

    pub fn indexPrefix(self: *const IndexInfo) [11]u8 {
        return value_mod.makeIndexPrefix(self.id, self.temporary);
    }

    pub fn indexRangeEnd(self: *const IndexInfo) [11]u8 {
        var end = self.indexPrefix();
        end[10] = ';';
        return end;
    }

    /// Encodes a secondary index key: <prefix><encoded_cols>:<row_key>.
    pub fn encodeIndexKey(
        self: *const IndexInfo,
        allocator: std.mem.Allocator,
        tbl: *const TableInfo,
        row: []const value_mod.Value,
        row_key: []const u8,
        db_coll: Collation,
    ) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        const pfx = self.indexPrefix();
        try out.appendSlice(allocator, &pfx);

        for (self.columns.items, 0..) |col_name, ci| {
            const idx = tbl.findColumnIndex(col_name) orelse return error.ColumnNotFound;
            var val = row[idx];
            var truncated_owned: ?[]u8 = null;
            defer if (truncated_owned) |t| allocator.free(t);

            const pref_len = if (ci < self.prefix_lens.items.len) self.prefix_lens.items[ci] else 0;
            if (pref_len > 0) {
                switch (val) {
                    .text => |s| {
                        const tr = unicode.truncateRunes(s, pref_len);
                        truncated_owned = try allocator.dupe(u8, tr);
                        val = .{ .text = truncated_owned.? };
                    },
                    .blob => |b| {
                        const tr = b[0..@min(b.len, pref_len)];
                        truncated_owned = try allocator.dupe(u8, tr);
                        val = .{ .blob = truncated_owned.? };
                    },
                    else => {},
                }
            }
            const coll = tbl.columns.items[idx].effectiveCollation(tbl.default_collation, db_coll);
            try value_mod.appendClusteredValue(&out, allocator, val, coll);
        }
        try out.append(allocator, ':');
        try out.appendSlice(allocator, row_key);
        return try out.toOwnedSlice(allocator);
    }
};

pub const ViewInfo = struct {
    name: []u8,
    columns: std.ArrayList([]u8),
    query_sql: []u8,
    definition_dialect: value_mod.Dialect = .native,

    pub fn deinit(self: *ViewInfo, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        for (self.columns.items) |c| allocator.free(c);
        self.columns.deinit(allocator);
        allocator.free(self.query_sql);
    }

    pub fn clone(self: *const ViewInfo, allocator: std.mem.Allocator) !ViewInfo {
        var cols: std.ArrayList([]u8) = .empty;
        for (self.columns.items) |c| try cols.append(allocator, try allocator.dupe(u8, c));
        return .{
            .name = try allocator.dupe(u8, self.name),
            .columns = cols,
            .query_sql = try allocator.dupe(u8, self.query_sql),
            .definition_dialect = self.definition_dialect,
        };
    }
};

pub const TriggerInfo = struct {
    name: []u8,
    timing: ast.TriggerTiming,
    event: ast.TriggerEvent,
    table_name: []u8,
    when_sql: ?[]u8 = null,
    body_sql: []u8,
    definition_dialect: value_mod.Dialect = .native,

    pub fn deinit(self: *TriggerInfo, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        allocator.free(self.table_name);
        if (self.when_sql) |w| allocator.free(w);
        allocator.free(self.body_sql);
    }

    pub fn clone(self: *const TriggerInfo, allocator: std.mem.Allocator) !TriggerInfo {
        return .{
            .name = try allocator.dupe(u8, self.name),
            .timing = self.timing,
            .event = self.event,
            .table_name = try allocator.dupe(u8, self.table_name),
            .when_sql = if (self.when_sql) |w| try allocator.dupe(u8, w) else null,
            .body_sql = try allocator.dupe(u8, self.body_sql),
            .definition_dialect = self.definition_dialect,
        };
    }
};

pub const ColumnStats = struct {
    null_fraction: f64 = 0.0,
    distinct_estimate: f64 = 1.0,
    sample_rows: usize = 0,
    mcv_values: std.ArrayList([]u8) = .empty,
    mcv_fractions: std.ArrayList(f64) = .empty,
    histogram_bounds: std.ArrayList([]u8) = .empty,

    pub fn deinit(self: *ColumnStats, allocator: std.mem.Allocator) void {
        for (self.mcv_values.items) |v| allocator.free(v);
        self.mcv_values.deinit(allocator);
        self.mcv_fractions.deinit(allocator);
        for (self.histogram_bounds.items) |h| allocator.free(h);
        self.histogram_bounds.deinit(allocator);
    }
};

pub const TableColumnStats = struct {
    rows: i64 = 0,
    columns: std.StringHashMap(ColumnStats),

    pub fn init(allocator: std.mem.Allocator, rows: i64) TableColumnStats {
        return .{
            .rows = rows,
            .columns = std.StringHashMap(ColumnStats).init(allocator),
        };
    }

    pub fn deinit(self: *TableColumnStats, allocator: std.mem.Allocator) void {
        var it = self.columns.iterator();
        while (it.next()) |kv| {
            allocator.free(kv.key_ptr.*);
            kv.value_ptr.deinit(allocator);
        }
        self.columns.deinit();
    }
};

pub const Catalog = struct {
    allocator: std.mem.Allocator,
    tables: std.StringHashMap(TableInfo),
    indexes: std.StringHashMap(IndexInfo),
    views: std.StringHashMap(ViewInfo),
    triggers: std.StringHashMap(TriggerInfo),
    namespaces: std.StringHashMap(bool),
    stats: std.StringHashMap(i64),
    col_stats: std.StringHashMap(TableColumnStats),
    autoinc: std.StringHashMap(i64),
    unsigned_autoinc: std.StringHashMap(u64),
    user_version: i64 = 0,
    collation: Collation = .binary,
    collation_keys_v1: bool = false,
    next_object_id: u64 = 1,
    next_temp_id: u64 = std.math.maxInt(u64),
    version: u64 = 1,

    pub fn init(allocator: std.mem.Allocator) !Catalog {
        var c = Catalog{
            .allocator = allocator,
            .tables = std.StringHashMap(TableInfo).init(allocator),
            .indexes = std.StringHashMap(IndexInfo).init(allocator),
            .views = std.StringHashMap(ViewInfo).init(allocator),
            .triggers = std.StringHashMap(TriggerInfo).init(allocator),
            .namespaces = std.StringHashMap(bool).init(allocator),
            .stats = std.StringHashMap(i64).init(allocator),
            .col_stats = std.StringHashMap(TableColumnStats).init(allocator),
            .autoinc = std.StringHashMap(i64).init(allocator),
            .unsigned_autoinc = std.StringHashMap(u64).init(allocator),
        };
        try c.namespaces.put(try allocator.dupe(u8, "main"), true);
        return c;
    }

    pub fn deinit(self: *Catalog) void {
        var tit = self.tables.iterator();
        while (tit.next()) |kv| {
            self.allocator.free(kv.key_ptr.*);
            kv.value_ptr.deinit(self.allocator);
        }
        self.tables.deinit();

        var iit = self.indexes.iterator();
        while (iit.next()) |kv| {
            self.allocator.free(kv.key_ptr.*);
            kv.value_ptr.deinit(self.allocator);
        }
        self.indexes.deinit();

        var vit = self.views.iterator();
        while (vit.next()) |kv| {
            self.allocator.free(kv.key_ptr.*);
            kv.value_ptr.deinit(self.allocator);
        }
        self.views.deinit();

        var trit = self.triggers.iterator();
        while (trit.next()) |kv| {
            self.allocator.free(kv.key_ptr.*);
            kv.value_ptr.deinit(self.allocator);
        }
        self.triggers.deinit();

        var nit = self.namespaces.keyIterator();
        while (nit.next()) |k| self.allocator.free(k.*);
        self.namespaces.deinit();

        var sit = self.stats.keyIterator();
        while (sit.next()) |k| self.allocator.free(k.*);
        self.stats.deinit();

        var csit = self.col_stats.iterator();
        while (csit.next()) |kv| {
            self.allocator.free(kv.key_ptr.*);
            kv.value_ptr.deinit(self.allocator);
        }
        self.col_stats.deinit();

        var ait = self.autoinc.keyIterator();
        while (ait.next()) |k| self.allocator.free(k.*);
        self.autoinc.deinit();

        var uait = self.unsigned_autoinc.keyIterator();
        while (uait.next()) |k| self.allocator.free(k.*);
        self.unsigned_autoinc.deinit();
    }

    pub fn allocObjectId(self: *Catalog) u64 {
        const id = self.next_object_id;
        self.next_object_id += 1;
        return id;
    }

    pub fn allocTempId(self: *Catalog) u64 {
        const id = self.next_temp_id;
        self.next_temp_id -= 1;
        return id;
    }

    pub fn scopedIndexKey(allocator: std.mem.Allocator, dialect: value_mod.Dialect, table_canon: []const u8, index_name: []const u8) ![]u8 {
        const low = try lowerDup(allocator, index_name);
        if (dialect == .mysql) {
            defer allocator.free(low);
            return std.fmt.allocPrint(allocator, "{s}\x1f{s}", .{ table_canon, low });
        }
        return low;
    }

    pub fn canonicalName(allocator: std.mem.Allocator, schema: ?[]const u8, name: []const u8, current_schema: []const u8) ![]u8 {
        const sc = schema orelse current_schema;
        if (sc.len == 0 or std.ascii.eqlIgnoreCase(sc, "main") or std.ascii.eqlIgnoreCase(sc, "public")) {
            return lowerDup(allocator, name);
        }
        const ls = try lowerDup(allocator, sc);
        defer allocator.free(ls);
        const ln = try lowerDup(allocator, name);
        defer allocator.free(ln);
        return try std.fmt.allocPrint(allocator, "{s}.{s}", .{ ls, ln });
    }

    pub fn lowerDup(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
        const out = try allocator.alloc(u8, s.len);
        for (s, 0..) |ch, i| out[i] = std.ascii.toLower(ch);
        return out;
    }

    pub fn getTable(self: *const Catalog, canonical: []const u8) ?*const TableInfo {
        return self.tables.getPtr(canonical);
    }

    pub fn getTableMut(self: *Catalog, canonical: []const u8) ?*TableInfo {
        return self.tables.getPtr(canonical);
    }

    pub fn nextAutoInc(self: *Catalog, table_name: []const u8, provided: ?i64) !i64 {
        const cur = self.autoinc.get(table_name) orelse 0;
        const next_val = if (provided) |p| blk: {
            if (p > cur) {
                try self.putAutoInc(table_name, p);
            }
            break :blk p;
        } else blk: {
            const nv = cur + 1;
            try self.putAutoInc(table_name, nv);
            break :blk nv;
        };
        return next_val;
    }

    pub fn putAutoInc(self: *Catalog, table_name: []const u8, val: i64) !void {
        if (self.autoinc.getPtr(table_name)) |ptr| {
            ptr.* = val;
        } else {
            try self.autoinc.put(try self.allocator.dupe(u8, table_name), val);
        }
    }

    /// Loads persisted catalog state from LSMTree at `snapshot`.
    pub fn loadFromLSM(self: *Catalog, lsm: *lsm_mod.LSMTree, snap: u64) !void {
        if (try lsm.getAt(self.allocator, key_object_ids, snap)) |buf| {
            defer self.allocator.free(buf);
            if (buf.len == 8) self.next_object_id = std.mem.readInt(u64, buf[0..8], .big);
        }
        if (try lsm.getAt(self.allocator, key_user_version, snap)) |buf| {
            defer self.allocator.free(buf);
            if (buf.len == 8) self.user_version = std.mem.readInt(i64, buf[0..8], .little);
        }
        if (try lsm.getAt(self.allocator, key_collation, snap)) |buf| {
            defer self.allocator.free(buf);
            var jv = json_mod.parse(self.allocator, buf) catch null;
            if (jv) |*v| {
                defer v.deinit(self.allocator);
                if (v.* == .string) {
                    self.collation = Collation.parse(v.string) catch .binary;
                }
            }
        }
        if (try lsm.getAt(self.allocator, key_collation_keys_v1, snap)) |buf| {
            self.allocator.free(buf);
            self.collation_keys_v1 = true;
        }
        if (try lsm.getAt(self.allocator, key_namespaces, snap)) |buf| {
            defer self.allocator.free(buf);
            var jv = json_mod.parse(self.allocator, buf) catch null;
            if (jv) |*v| {
                defer v.deinit(self.allocator);
                if (v.* == .object) {
                    for (v.object.items) |e| {
                        if (!self.namespaces.contains(e.key)) {
                            try self.namespaces.put(try self.allocator.dupe(u8, e.key), true);
                        }
                    }
                }
            }
        }
        if (try lsm.getAt(self.allocator, key_autoinc, snap)) |buf| {
            defer self.allocator.free(buf);
            var jv = json_mod.parse(self.allocator, buf) catch null;
            if (jv) |*v| {
                defer v.deinit(self.allocator);
                if (v.* == .object) {
                    for (v.object.items) |e| {
                        if (e.value == .number) {
                            const iv = std.fmt.parseInt(i64, e.value.number, 10) catch 0;
                            try self.putAutoInc(e.key, iv);
                        }
                    }
                }
            }
        }
        if (try lsm.getAt(self.allocator, key_stats, snap)) |buf| {
            defer self.allocator.free(buf);
            var jv = json_mod.parse(self.allocator, buf) catch null;
            if (jv) |*v| {
                defer v.deinit(self.allocator);
                if (v.* == .object) {
                    for (v.object.items) |e| {
                        if (e.value == .number) {
                            const iv = std.fmt.parseInt(i64, e.value.number, 10) catch 0;
                            if (self.stats.getPtr(e.key)) |ptr| ptr.* = iv else try self.stats.put(try self.allocator.dupe(u8, e.key), iv);
                        }
                    }
                }
            }
        }
        if (try lsm.getAt(self.allocator, key_column_stats, snap)) |buf| {
            defer self.allocator.free(buf);
            self.deserializeColumnStats(buf) catch {};
        }
        if (try lsm.getAt(self.allocator, key_schema_tables, snap)) |buf| {
            defer self.allocator.free(buf);
            try self.deserializeTables(buf);
        }
        if (try lsm.getAt(self.allocator, key_schema_indexes, snap)) |buf| {
            defer self.allocator.free(buf);
            try self.deserializeIndexes(buf);
        }
        if (try lsm.getAt(self.allocator, key_schema_views, snap)) |buf| {
            defer self.allocator.free(buf);
            try self.deserializeViews(buf);
        }
        if (try lsm.getAt(self.allocator, key_schema_triggers, snap)) |buf| {
            defer self.allocator.free(buf);
            try self.deserializeTriggers(buf);
        }
    }

    /// Appends serialized catalog metadata mutations to `muts` (excluding temporary objects).
    pub fn encodeCatalogMutations(
        self: *const Catalog,
        allocator: std.mem.Allocator,
        muts: *std.ArrayList(lsm_mod.Mutation),
        owned_bufs: *std.ArrayList([]u8),
        persist_autoinc: bool,
    ) !void {
        const obj_id_buf = try allocator.alloc(u8, 8);
        std.mem.writeInt(u64, obj_id_buf[0..8], self.next_object_id, .big);
        try owned_bufs.append(allocator, obj_id_buf);
        try muts.append(allocator, .{ .op_type = .value, .key = key_object_ids, .value = obj_id_buf });

        const ver_buf = try allocator.alloc(u8, 8);
        std.mem.writeInt(i64, ver_buf[0..8], self.user_version, .little);
        try owned_bufs.append(allocator, ver_buf);
        try muts.append(allocator, .{ .op_type = .value, .key = key_user_version, .value = ver_buf });

        const coll_json = try std.fmt.allocPrint(allocator, "\"{s}\"", .{self.collation.name()});
        try owned_bufs.append(allocator, coll_json);
        try muts.append(allocator, .{ .op_type = .value, .key = key_collation, .value = coll_json });

        try muts.append(allocator, .{ .op_type = .value, .key = key_collation_keys_v1, .value = "1" });

        const ns_json = try self.serializeNamespaces(allocator);
        try owned_bufs.append(allocator, ns_json);
        try muts.append(allocator, .{ .op_type = .value, .key = key_namespaces, .value = ns_json });

        const tbl_json = try self.serializeTables(allocator);
        try owned_bufs.append(allocator, tbl_json);
        try muts.append(allocator, .{ .op_type = .value, .key = key_schema_tables, .value = tbl_json });

        const idx_json = try self.serializeIndexes(allocator);
        try owned_bufs.append(allocator, idx_json);
        try muts.append(allocator, .{ .op_type = .value, .key = key_schema_indexes, .value = idx_json });

        const vw_json = try self.serializeViews(allocator);
        try owned_bufs.append(allocator, vw_json);
        try muts.append(allocator, .{ .op_type = .value, .key = key_schema_views, .value = vw_json });

        const tr_json = try self.serializeTriggers(allocator);
        try owned_bufs.append(allocator, tr_json);
        try muts.append(allocator, .{ .op_type = .value, .key = key_schema_triggers, .value = tr_json });

        const st_json = try self.serializeIntMap(allocator, &self.stats);
        try owned_bufs.append(allocator, st_json);
        try muts.append(allocator, .{ .op_type = .value, .key = key_stats, .value = st_json });

        if (self.col_stats.count() > 0) {
            const cst_json = try self.serializeColumnStats(allocator);
            try owned_bufs.append(allocator, cst_json);
            try muts.append(allocator, .{ .op_type = .value, .key = key_column_stats, .value = cst_json });
        }

        if (persist_autoinc) {
            const ai_json = try self.serializeIntMap(allocator, &self.autoinc);
            try owned_bufs.append(allocator, ai_json);
            try muts.append(allocator, .{ .op_type = .value, .key = key_autoinc, .value = ai_json });
        }
    }

    pub fn estimateEqualitySelectivity(self: *const Catalog, canon_table: []const u8, col_name: []const u8) f64 {
        const ts = self.col_stats.getPtr(canon_table) orelse return 0.1;
        var it = ts.columns.iterator();
        while (it.next()) |kv| {
            if (std.ascii.eqlIgnoreCase(kv.key_ptr.*, col_name)) {
                const cs = kv.value_ptr;
                const non_null = @max(0.01, 1.0 - cs.null_fraction);
                return non_null / @max(1.0, cs.distinct_estimate);
            }
        }
        return 0.1;
    }

    pub fn putTableColumnStats(self: *Catalog, canon_table: []const u8, stats_val: TableColumnStats) !void {
        if (self.col_stats.fetchRemove(canon_table)) |old| {
            self.allocator.free(old.key);
            var old_val = old.value;
            old_val.deinit(self.allocator);
        }
        try self.col_stats.put(try self.allocator.dupe(u8, canon_table), stats_val);
    }

    fn serializeColumnStats(self: *const Catalog, allocator: std.mem.Allocator) ![]u8 {
        var root = json_mod.JsonValue{ .object = .empty };
        defer root.deinit(allocator);
        var tit = self.col_stats.iterator();
        while (tit.next()) |tkv| {
            var tobj = json_mod.JsonValue{ .object = .empty };
            errdefer tobj.deinit(allocator);
            const r_s = try std.fmt.allocPrint(allocator, "{d}", .{tkv.value_ptr.rows});
            try tobj.objectPut(allocator, "rows", .{ .number = r_s });

            var cols_obj = json_mod.JsonValue{ .object = .empty };
            errdefer cols_obj.deinit(allocator);
            var cit = tkv.value_ptr.columns.iterator();
            while (cit.next()) |ckv| {
                var cobj = json_mod.JsonValue{ .object = .empty };
                errdefer cobj.deinit(allocator);
                try cobj.objectPut(allocator, "null_fraction", .{ .number = try std.fmt.allocPrint(allocator, "{d:.6}", .{ckv.value_ptr.null_fraction}) });
                try cobj.objectPut(allocator, "distinct_estimate", .{ .number = try std.fmt.allocPrint(allocator, "{d:.2}", .{ckv.value_ptr.distinct_estimate}) });
                try cobj.objectPut(allocator, "sample_rows", .{ .number = try std.fmt.allocPrint(allocator, "{d}", .{ckv.value_ptr.sample_rows}) });
                var hist = json_mod.JsonValue{ .array = .empty };
                for (ckv.value_ptr.histogram_bounds.items) |hb| {
                    try hist.array.append(allocator, .{ .string = try allocator.dupe(u8, hb) });
                }
                try cobj.objectPut(allocator, "histogram", hist);
                var mcvs = json_mod.JsonValue{ .array = .empty };
                for (ckv.value_ptr.mcv_values.items, 0..) |mv, mi| {
                    var mobj = json_mod.JsonValue{ .object = .empty };
                    try mobj.objectPut(allocator, "v", .{ .string = try allocator.dupe(u8, mv) });
                    try mobj.objectPut(allocator, "f", .{ .number = try std.fmt.allocPrint(allocator, "{d:.6}", .{ckv.value_ptr.mcv_fractions.items[mi]}) });
                    try mcvs.array.append(allocator, mobj);
                }
                try cobj.objectPut(allocator, "mcv", mcvs);
                try cols_obj.objectPut(allocator, ckv.key_ptr.*, cobj);
            }
            try tobj.objectPut(allocator, "columns", cols_obj);
            try root.objectPut(allocator, tkv.key_ptr.*, tobj);
        }
        return json_mod.stringify(allocator, &root, false);
    }

    fn deserializeColumnStats(self: *Catalog, buf: []const u8) !void {
        var jv = try json_mod.parse(self.allocator, buf);
        defer jv.deinit(self.allocator);
        if (jv != .object) return;
        for (jv.object.items) |te| {
            if (te.value != .object) continue;
            var rows: i64 = 0;
            if (te.value.objectGet("rows")) |rv| if (rv.* == .number) {
                rows = std.fmt.parseInt(i64, rv.number, 10) catch 0;
            };
            var ts = TableColumnStats.init(self.allocator, rows);
            errdefer ts.deinit(self.allocator);
            if (te.value.objectGet("columns")) |cv| {
                if (cv.* == .object) {
                    for (cv.object.items) |ce| {
                        if (ce.value != .object) continue;
                        var cs = ColumnStats{};
                        errdefer cs.deinit(self.allocator);
                        if (ce.value.objectGet("null_fraction")) |nv| if (nv.* == .number) {
                            cs.null_fraction = std.fmt.parseFloat(f64, nv.number) catch 0;
                        };
                        if (ce.value.objectGet("distinct_estimate")) |dv| if (dv.* == .number) {
                            cs.distinct_estimate = std.fmt.parseFloat(f64, dv.number) catch 1;
                        };
                        if (ce.value.objectGet("sample_rows")) |sv| if (sv.* == .number) {
                            cs.sample_rows = std.fmt.parseInt(usize, sv.number, 10) catch 0;
                        };
                        if (ce.value.objectGet("histogram")) |hv| if (hv.* == .array) {
                            for (hv.array.items) |it| if (it == .string) {
                                try cs.histogram_bounds.append(self.allocator, try self.allocator.dupe(u8, it.string));
                            };
                        };
                        if (ce.value.objectGet("mcv")) |mv| if (mv.* == .array) {
                            for (mv.array.items) |it| if (it == .object) {
                                const vs = it.objectGet("v") orelse continue;
                                const fs = it.objectGet("f") orelse continue;
                                if (vs.* == .string and fs.* == .number) {
                                    try cs.mcv_values.append(self.allocator, try self.allocator.dupe(u8, vs.string));
                                    try cs.mcv_fractions.append(self.allocator, std.fmt.parseFloat(f64, fs.number) catch 0);
                                }
                            };
                        };
                        try ts.columns.put(try self.allocator.dupe(u8, ce.key), cs);
                    }
                }
            }
            try self.putTableColumnStats(te.key, ts);
        }
    }

    fn serializeNamespaces(self: *const Catalog, allocator: std.mem.Allocator) ![]u8 {
        var obj = json_mod.JsonValue{ .object = .empty };
        defer obj.deinit(allocator);
        var it = self.namespaces.keyIterator();
        while (it.next()) |k| {
            try obj.objectPut(allocator, k.*, .{ .bool_val = true });
        }
        return json_mod.stringify(allocator, &obj, false);
    }

    fn serializeIntMap(_: *const Catalog, allocator: std.mem.Allocator, map: *const std.StringHashMap(i64)) ![]u8 {
        var obj = json_mod.JsonValue{ .object = .empty };
        defer obj.deinit(allocator);
        var it = map.iterator();
        while (it.next()) |kv| {
            const num = try std.fmt.allocPrint(allocator, "{d}", .{kv.value_ptr.*});
            try obj.objectPut(allocator, kv.key_ptr.*, .{ .number = num });
        }
        return json_mod.stringify(allocator, &obj, false);
    }

    fn serializeTables(self: *const Catalog, allocator: std.mem.Allocator) ![]u8 {
        var root = json_mod.JsonValue{ .object = .empty };
        defer root.deinit(allocator);
        var it = self.tables.iterator();
        while (it.next()) |kv| {
            const t = kv.value_ptr;
            if (t.temporary) continue;
            var tobj = json_mod.JsonValue{ .object = .empty };
            try tobj.objectPut(allocator, "id", .{ .number = try std.fmt.allocPrint(allocator, "{d}", .{t.id}) });
            try tobj.objectPut(allocator, "name", .{ .string = try allocator.dupe(u8, t.name) });
            try tobj.objectPut(allocator, "dialect", .{ .string = try allocator.dupe(u8, t.definition_dialect.name()) });
            if (t.default_collation) |dc| {
                try tobj.objectPut(allocator, "collation", .{ .string = try allocator.dupe(u8, dc.name()) });
            }

            var cols_arr = json_mod.JsonValue{ .array = .empty };
            for (t.columns.items) |c| {
                var cobj = json_mod.JsonValue{ .object = .empty };
                try cobj.objectPut(allocator, "name", .{ .string = try allocator.dupe(u8, c.name) });
                try cobj.objectPut(allocator, "col_type", .{ .number = try std.fmt.allocPrint(allocator, "{d}", .{@intFromEnum(c.type_spec.col_type)}) });
                try cobj.objectPut(allocator, "logical_type", .{ .number = try std.fmt.allocPrint(allocator, "{d}", .{@intFromEnum(c.type_spec.logical_type)}) });
                try cobj.objectPut(allocator, "declared_sql", .{ .string = try allocator.dupe(u8, c.declared_sql) });
                try cobj.objectPut(allocator, "not_null", .{ .bool_val = c.not_null });
                try cobj.objectPut(allocator, "primary_key", .{ .bool_val = c.primary_key });
                try cobj.objectPut(allocator, "autoincrement", .{ .bool_val = c.autoincrement });
                try cobj.objectPut(allocator, "unique", .{ .bool_val = c.unique });
                if (c.type_spec.max_len) |ml| try cobj.objectPut(allocator, "max_len", .{ .number = try std.fmt.allocPrint(allocator, "{d}", .{ml}) });
                if (c.type_spec.precision) |pr| try cobj.objectPut(allocator, "precision", .{ .number = try std.fmt.allocPrint(allocator, "{d}", .{pr}) });
                if (c.type_spec.scale) |sc| try cobj.objectPut(allocator, "scale", .{ .number = try std.fmt.allocPrint(allocator, "{d}", .{sc}) });
                if (c.type_spec.int_bits) |ib| try cobj.objectPut(allocator, "int_bits", .{ .number = try std.fmt.allocPrint(allocator, "{d}", .{ib}) });
                if (c.default_sql) |ds| try cobj.objectPut(allocator, "default_sql", .{ .string = try allocator.dupe(u8, ds) });
                if (c.check_sql) |cs| try cobj.objectPut(allocator, "check_sql", .{ .string = try allocator.dupe(u8, cs) });
                if (c.collation) |cc| try cobj.objectPut(allocator, "collation", .{ .string = try allocator.dupe(u8, cc.name()) });
                try cols_arr.array.append(allocator, cobj);
            }
            try tobj.objectPut(allocator, "columns", cols_arr);

            var pks_arr = json_mod.JsonValue{ .array = .empty };
            for (t.pk_columns.items) |p| try pks_arr.array.append(allocator, .{ .string = try allocator.dupe(u8, p) });
            try tobj.objectPut(allocator, "pk_columns", pks_arr);

            var chks_arr = json_mod.JsonValue{ .array = .empty };
            for (t.check_constraints.items) |chk| {
                var co = json_mod.JsonValue{ .object = .empty };
                if (chk.name) |n| try co.objectPut(allocator, "name", .{ .string = try allocator.dupe(u8, n) });
                try co.objectPut(allocator, "sql", .{ .string = try allocator.dupe(u8, chk.sql_text) });
                try chks_arr.array.append(allocator, co);
            }
            try tobj.objectPut(allocator, "checks", chks_arr);

            var fks_arr = json_mod.JsonValue{ .array = .empty };
            for (t.foreign_keys.items) |fk| {
                var fo = json_mod.JsonValue{ .object = .empty };
                if (fk.name) |n| try fo.objectPut(allocator, "name", .{ .string = try allocator.dupe(u8, n) });
                try fo.objectPut(allocator, "ref_table", .{ .string = try allocator.dupe(u8, fk.ref_table) });
                try fo.objectPut(allocator, "on_delete", .{ .number = try std.fmt.allocPrint(allocator, "{d}", .{@intFromEnum(fk.on_delete)}) });
                try fo.objectPut(allocator, "on_update", .{ .number = try std.fmt.allocPrint(allocator, "{d}", .{@intFromEnum(fk.on_update)}) });
                try fo.objectPut(allocator, "deferrable", .{ .bool_val = fk.deferrable });
                try fo.objectPut(allocator, "initially_deferred", .{ .bool_val = fk.initially_deferred });
                var fc = json_mod.JsonValue{ .array = .empty };
                for (fk.columns.items) |c| try fc.array.append(allocator, .{ .string = try allocator.dupe(u8, c) });
                try fo.objectPut(allocator, "columns", fc);
                var rc = json_mod.JsonValue{ .array = .empty };
                for (fk.ref_columns.items) |c| try rc.array.append(allocator, .{ .string = try allocator.dupe(u8, c) });
                try fo.objectPut(allocator, "ref_columns", rc);
                try fks_arr.array.append(allocator, fo);
            }
            try tobj.objectPut(allocator, "fks", fks_arr);

            try root.objectPut(allocator, kv.key_ptr.*, tobj);
        }
        return json_mod.stringify(allocator, &root, false);
    }

    fn deserializeTables(self: *Catalog, buf: []const u8) !void {
        var root = json_mod.parse(self.allocator, buf) catch return;
        defer root.deinit(self.allocator);
        if (root != .object) return;
        for (root.object.items) |entry| {
            if (entry.value != .object) continue;
            const tobj = &entry.value;
            const id = parseJsonU64(tobj.objectGet("id")) orelse self.allocObjectId();
            if (id >= self.next_object_id) self.next_object_id = id + 1;

            var tbl = TableInfo{
                .id = id,
                .name = try self.allocator.dupe(u8, if (tobj.objectGet("name")) |n| (if (n.* == .string) n.string else entry.key) else entry.key),
                .columns = .empty,
                .pk_columns = .empty,
                .unique_constraints = .empty,
                .check_constraints = .empty,
                .foreign_keys = .empty,
                .default_collation = if (tobj.objectGet("collation")) |c| (if (c.* == .string) Collation.parse(c.string) catch null else null) else null,
                .definition_dialect = if (tobj.objectGet("dialect")) |d| (if (d.* == .string) value_mod.Dialect.parse(d.string) catch .native else .native) else .native,
            };
            errdefer tbl.deinit(self.allocator);

            if (tobj.objectGet("columns")) |cols_v| {
                if (cols_v.* == .array) {
                    for (cols_v.array.items) |*cv| {
                        if (cv.* != .object) continue;
                        const decl = try self.allocator.dupe(u8, if (cv.objectGet("declared_sql")) |s| (if (s.* == .string) s.string else "TEXT") else "TEXT");
                        const ct_num = parseJsonI64(cv.objectGet("col_type")) orelse 1;
                        const lt_num = parseJsonU64(cv.objectGet("logical_type")) orelse 0;
                        const cinfo = ColumnInfo{
                            .name = try self.allocator.dupe(u8, if (cv.objectGet("name")) |s| (if (s.* == .string) s.string else "") else ""),
                            .declared_sql = decl,
                            .type_spec = .{
                                .col_type = @enumFromInt(@as(i8, @intCast(ct_num))),
                                .logical_type = @enumFromInt(@as(u8, @intCast(lt_num))),
                                .max_len = if (parseJsonU64(cv.objectGet("max_len"))) |v| @intCast(v) else null,
                                .precision = if (parseJsonU64(cv.objectGet("precision"))) |v| @intCast(v) else null,
                                .scale = if (parseJsonU64(cv.objectGet("scale"))) |v| @intCast(v) else null,
                                .int_bits = if (parseJsonU64(cv.objectGet("int_bits"))) |v| @intCast(v) else null,
                                .declared_sql = decl,
                            },
                            .not_null = parseJsonBool(cv.objectGet("not_null")) orelse false,
                            .primary_key = parseJsonBool(cv.objectGet("primary_key")) orelse false,
                            .autoincrement = parseJsonBool(cv.objectGet("autoincrement")) orelse false,
                            .unique = parseJsonBool(cv.objectGet("unique")) orelse false,
                            .default_sql = if (cv.objectGet("default_sql")) |s| (if (s.* == .string) try self.allocator.dupe(u8, s.string) else null) else null,
                            .check_sql = if (cv.objectGet("check_sql")) |s| (if (s.* == .string) try self.allocator.dupe(u8, s.string) else null) else null,
                            .collation = if (cv.objectGet("collation")) |s| (if (s.* == .string) Collation.parse(s.string) catch null else null) else null,
                            .enum_values = .empty,
                        };
                        try tbl.columns.append(self.allocator, cinfo);
                    }
                }
            }
            if (tobj.objectGet("pk_columns")) |pks_v| {
                if (pks_v.* == .array) {
                    for (pks_v.array.items) |pv| {
                        if (pv == .string) try tbl.pk_columns.append(self.allocator, try self.allocator.dupe(u8, pv.string));
                    }
                }
            }
            if (tobj.objectGet("checks")) |chks_v| {
                if (chks_v.* == .array) {
                    for (chks_v.array.items) |*cv| {
                        if (cv.* != .object) continue;
                        const sql_s = if (cv.objectGet("sql")) |s| (if (s.* == .string) s.string else "") else "";
                        try tbl.check_constraints.append(self.allocator, .{
                            .name = if (cv.objectGet("name")) |n| (if (n.* == .string) try self.allocator.dupe(u8, n.string) else null) else null,
                            .sql_text = try self.allocator.dupe(u8, sql_s),
                        });
                    }
                }
            }
            if (tobj.objectGet("fks")) |fks_v| {
                if (fks_v.* == .array) {
                    for (fks_v.array.items) |*fv| {
                        if (fv.* != .object) continue;
                        var fk = ForeignKeyInfo{
                            .name = if (fv.objectGet("name")) |n| (if (n.* == .string) try self.allocator.dupe(u8, n.string) else null) else null,
                            .columns = .empty,
                            .ref_table = try self.allocator.dupe(u8, if (fv.objectGet("ref_table")) |s| (if (s.* == .string) s.string else "") else ""),
                            .ref_columns = .empty,
                            .on_delete = @enumFromInt(@as(u8, @intCast(parseJsonU64(fv.objectGet("on_delete")) orelse 0))),
                            .on_update = @enumFromInt(@as(u8, @intCast(parseJsonU64(fv.objectGet("on_update")) orelse 0))),
                            .deferrable = parseJsonBool(fv.objectGet("deferrable")) orelse false,
                            .initially_deferred = parseJsonBool(fv.objectGet("initially_deferred")) orelse false,
                        };
                        if (fv.objectGet("columns")) |fc| {
                            if (fc.* == .array) for (fc.array.items) |c| if (c == .string) try fk.columns.append(self.allocator, try self.allocator.dupe(u8, c.string));
                        }
                        if (fv.objectGet("ref_columns")) |rc| {
                            if (rc.* == .array) for (rc.array.items) |c| if (c == .string) try fk.ref_columns.append(self.allocator, try self.allocator.dupe(u8, c.string));
                        }
                        try tbl.foreign_keys.append(self.allocator, fk);
                    }
                }
            }
            const kdup = try self.allocator.dupe(u8, entry.key);
            try self.tables.put(kdup, tbl);
        }
    }

    fn serializeIndexes(self: *const Catalog, allocator: std.mem.Allocator) ![]u8 {
        var root = json_mod.JsonValue{ .object = .empty };
        defer root.deinit(allocator);
        var it = self.indexes.iterator();
        while (it.next()) |kv| {
            const idx = kv.value_ptr;
            if (idx.temporary) continue;
            var io = json_mod.JsonValue{ .object = .empty };
            try io.objectPut(allocator, "id", .{ .number = try std.fmt.allocPrint(allocator, "{d}", .{idx.id}) });
            try io.objectPut(allocator, "name", .{ .string = try allocator.dupe(u8, idx.name) });
            try io.objectPut(allocator, "table_name", .{ .string = try allocator.dupe(u8, idx.table_name) });
            try io.objectPut(allocator, "unique", .{ .bool_val = idx.unique });
            try io.objectPut(allocator, "auto", .{ .bool_val = idx.auto });
            try io.objectPut(allocator, "fulltext", .{ .bool_val = idx.fulltext });
            var cols = json_mod.JsonValue{ .array = .empty };
            for (idx.columns.items) |c| try cols.array.append(allocator, .{ .string = try allocator.dupe(u8, c) });
            try io.objectPut(allocator, "columns", cols);
            var pfxs = json_mod.JsonValue{ .array = .empty };
            for (idx.prefix_lens.items) |p| try pfxs.array.append(allocator, .{ .number = try std.fmt.allocPrint(allocator, "{d}", .{p}) });
            try io.objectPut(allocator, "prefix_lens", pfxs);
            try root.objectPut(allocator, kv.key_ptr.*, io);
        }
        return json_mod.stringify(allocator, &root, false);
    }

    fn deserializeIndexes(self: *Catalog, buf: []const u8) !void {
        var root = json_mod.parse(self.allocator, buf) catch return;
        defer root.deinit(self.allocator);
        if (root != .object) return;
        for (root.object.items) |entry| {
            if (entry.value != .object) continue;
            const io = &entry.value;
            const id = parseJsonU64(io.objectGet("id")) orelse self.allocObjectId();
            if (id >= self.next_object_id) self.next_object_id = id + 1;
            var idx = IndexInfo{
                .id = id,
                .name = try self.allocator.dupe(u8, if (io.objectGet("name")) |n| (if (n.* == .string) n.string else entry.key) else entry.key),
                .table_name = try self.allocator.dupe(u8, if (io.objectGet("table_name")) |n| (if (n.* == .string) n.string else "") else ""),
                .columns = .empty,
                .prefix_lens = .empty,
                .unique = parseJsonBool(io.objectGet("unique")) orelse false,
                .auto = parseJsonBool(io.objectGet("auto")) orelse false,
                .fulltext = parseJsonBool(io.objectGet("fulltext")) orelse false,
            };
            if (io.objectGet("columns")) |cv| {
                if (cv.* == .array) for (cv.array.items) |c| if (c == .string) try idx.columns.append(self.allocator, try self.allocator.dupe(u8, c.string));
            }
            if (io.objectGet("prefix_lens")) |pv| {
                if (pv.* == .array) for (pv.array.items) |p| if (p == .number) try idx.prefix_lens.append(self.allocator, std.fmt.parseInt(usize, p.number, 10) catch 0);
            }
            try self.indexes.put(try self.allocator.dupe(u8, entry.key), idx);
        }
    }

    fn serializeViews(self: *const Catalog, allocator: std.mem.Allocator) ![]u8 {
        var root = json_mod.JsonValue{ .object = .empty };
        defer root.deinit(allocator);
        var it = self.views.iterator();
        while (it.next()) |kv| {
            const v = kv.value_ptr;
            var vo = json_mod.JsonValue{ .object = .empty };
            try vo.objectPut(allocator, "name", .{ .string = try allocator.dupe(u8, v.name) });
            try vo.objectPut(allocator, "query_sql", .{ .string = try allocator.dupe(u8, v.query_sql) });
            try vo.objectPut(allocator, "dialect", .{ .string = try allocator.dupe(u8, v.definition_dialect.name()) });
            var cols = json_mod.JsonValue{ .array = .empty };
            for (v.columns.items) |c| try cols.array.append(allocator, .{ .string = try allocator.dupe(u8, c) });
            try vo.objectPut(allocator, "columns", cols);
            try root.objectPut(allocator, kv.key_ptr.*, vo);
        }
        return json_mod.stringify(allocator, &root, false);
    }

    fn deserializeViews(self: *Catalog, buf: []const u8) !void {
        var root = json_mod.parse(self.allocator, buf) catch return;
        defer root.deinit(self.allocator);
        if (root != .object) return;
        for (root.object.items) |entry| {
            if (entry.value != .object) continue;
            const vo = &entry.value;
            var v = ViewInfo{
                .name = try self.allocator.dupe(u8, if (vo.objectGet("name")) |n| (if (n.* == .string) n.string else entry.key) else entry.key),
                .columns = .empty,
                .query_sql = try self.allocator.dupe(u8, if (vo.objectGet("query_sql")) |s| (if (s.* == .string) s.string else "") else ""),
                .definition_dialect = if (vo.objectGet("dialect")) |d| (if (d.* == .string) value_mod.Dialect.parse(d.string) catch .native else .native) else .native,
            };
            if (vo.objectGet("columns")) |cv| {
                if (cv.* == .array) for (cv.array.items) |c| if (c == .string) try v.columns.append(self.allocator, try self.allocator.dupe(u8, c.string));
            }
            try self.views.put(try self.allocator.dupe(u8, entry.key), v);
        }
    }

    fn serializeTriggers(self: *const Catalog, allocator: std.mem.Allocator) ![]u8 {
        var root = json_mod.JsonValue{ .object = .empty };
        defer root.deinit(allocator);
        var it = self.triggers.iterator();
        while (it.next()) |kv| {
            const tr = kv.value_ptr;
            var to = json_mod.JsonValue{ .object = .empty };
            try to.objectPut(allocator, "name", .{ .string = try allocator.dupe(u8, tr.name) });
            try to.objectPut(allocator, "timing", .{ .number = try std.fmt.allocPrint(allocator, "{d}", .{@intFromEnum(tr.timing)}) });
            try to.objectPut(allocator, "event", .{ .number = try std.fmt.allocPrint(allocator, "{d}", .{@intFromEnum(tr.event)}) });
            try to.objectPut(allocator, "table_name", .{ .string = try allocator.dupe(u8, tr.table_name) });
            if (tr.when_sql) |w| try to.objectPut(allocator, "when_sql", .{ .string = try allocator.dupe(u8, w) });
            try to.objectPut(allocator, "body_sql", .{ .string = try allocator.dupe(u8, tr.body_sql) });
            try to.objectPut(allocator, "dialect", .{ .string = try allocator.dupe(u8, tr.definition_dialect.name()) });
            try root.objectPut(allocator, kv.key_ptr.*, to);
        }
        return json_mod.stringify(allocator, &root, false);
    }

    fn deserializeTriggers(self: *Catalog, buf: []const u8) !void {
        var root = json_mod.parse(self.allocator, buf) catch return;
        defer root.deinit(self.allocator);
        if (root != .object) return;
        for (root.object.items) |entry| {
            if (entry.value != .object) continue;
            const to = &entry.value;
            const tr = TriggerInfo{
                .name = try self.allocator.dupe(u8, if (to.objectGet("name")) |n| (if (n.* == .string) n.string else entry.key) else entry.key),
                .timing = @enumFromInt(@as(u8, @intCast(parseJsonU64(to.objectGet("timing")) orelse 0))),
                .event = @enumFromInt(@as(u8, @intCast(parseJsonU64(to.objectGet("event")) orelse 0))),
                .table_name = try self.allocator.dupe(u8, if (to.objectGet("table_name")) |s| (if (s.* == .string) s.string else "") else ""),
                .when_sql = if (to.objectGet("when_sql")) |s| (if (s.* == .string) try self.allocator.dupe(u8, s.string) else null) else null,
                .body_sql = try self.allocator.dupe(u8, if (to.objectGet("body_sql")) |s| (if (s.* == .string) s.string else "") else ""),
                .definition_dialect = if (to.objectGet("dialect")) |d| (if (d.* == .string) value_mod.Dialect.parse(d.string) catch .native else .native) else .native,
            };
            try self.triggers.put(try self.allocator.dupe(u8, entry.key), tr);
        }
    }
};

fn parseJsonU64(v: ?*const json_mod.JsonValue) ?u64 {
    const val = v orelse return null;
    if (val.* != .number) return null;
    return std.fmt.parseInt(u64, val.number, 10) catch null;
}

fn parseJsonI64(v: ?*const json_mod.JsonValue) ?i64 {
    const val = v orelse return null;
    if (val.* != .number) return null;
    return std.fmt.parseInt(i64, val.number, 10) catch null;
}

fn parseJsonBool(v: ?*const json_mod.JsonValue) ?bool {
    const val = v orelse return null;
    if (val.* != .bool_val) return null;
    return val.bool_val;
}
