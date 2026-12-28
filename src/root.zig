//! zlopdb: Full-featured embedded SQL database in Zig (Zig implementation of SlopDB).
pub const util = struct {
    pub const crc32 = @import("util/crc32.zig");
    pub const varint = @import("util/varint.zig");
    pub const filelock = @import("util/filelock.zig");
    pub const compression = @import("util/compression.zig");
    pub const tls = @import("util/tls.zig");
    pub const decimal = @import("util/decimal.zig");
    pub const json = @import("util/json.zig");
    pub const regex = @import("util/regex.zig");
    pub const unicode = @import("util/unicode.zig");
};

pub const storage = struct {
    pub const options = @import("storage/options.zig");
    pub const key = @import("storage/key.zig");
    pub const bloom = @import("storage/bloom.zig");
    pub const block = @import("storage/block.zig");
    pub const wal = @import("storage/wal.zig");
    pub const manifest = @import("storage/manifest.zig");
    pub const cache = @import("storage/cache.zig");
    pub const sstable = @import("storage/sstable.zig");
    pub const memtable = @import("storage/memtable.zig");
    pub const changelog = @import("storage/changelog.zig");
    pub const lsm = @import("storage/lsm.zig");
};

pub const sql = struct {
    pub const collation = @import("sql/collation.zig");
    pub const value = @import("sql/value.zig");
    pub const tokenizer = @import("sql/tokenizer.zig");
    pub const ast = @import("sql/ast.zig");
    pub const parser = @import("sql/parser.zig");
    pub const fulltext = @import("sql/fulltext.zig");
    pub const catalog = @import("sql/catalog.zig");
    pub const functions = @import("sql/functions.zig");
    pub const expr = @import("sql/expr.zig");
    pub const result = @import("sql/result.zig");
    pub const prepared_plan = @import("sql/prepared_plan.zig");
    pub const virtual_catalogs = @import("sql/virtual_catalogs.zig");
    pub const executor = @import("sql/executor.zig");
};

pub const db = struct {
    pub const locking = @import("db/locking.zig");
    pub const activity = @import("db/activity.zig");
    pub const database = @import("db/database.zig");
};

pub const protocol = struct {
    pub const net_conn = @import("protocol/net_conn.zig");
    pub const mysql_binlog = @import("protocol/mysql_binlog.zig");
    pub const mysql_server = @import("protocol/mysql_server.zig");
    pub const postgres_server = @import("protocol/postgres_server.zig");
};

pub const replication = struct {
    pub const raft_log = @import("replication/raft_log.zig");
    pub const transport = @import("replication/transport.zig");
    pub const raft_core = @import("replication/raft_core.zig");
    pub const control_http = @import("replication/control_http.zig");
    pub const node = @import("replication/node.zig");
};

pub const cli = struct {
    pub const formatter = @import("cli/formatter.zig");
    pub const readline = @import("cli/readline.zig");
    pub const tools = @import("cli/tools.zig");
    pub const cli = @import("cli/cli.zig");
};

pub const c_api = @import("c_api.zig");

test {
    const std = @import("std");
    std.testing.refAllDecls(@This());
    std.testing.refAllDecls(util);
    std.testing.refAllDecls(storage);
    std.testing.refAllDecls(sql);
    std.testing.refAllDecls(db);
    std.testing.refAllDecls(protocol);
    std.testing.refAllDecls(replication);
    std.testing.refAllDecls(cli);
}
