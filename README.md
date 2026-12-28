# zlopdb (`slopdb-zig`)

A high-performance, `slopdb`-compatible relational SQL database engine written in Zig.

`zlopdb` implements an embedded and networked ACID SQL database built on a custom MVCC LSM-tree storage engine, with native **MySQL 4.1** and **PostgreSQL v3** wire-protocol servers, **Raft** consensus replication, an interactive CLI with built-in benchmarks, and an exported **C ABI** (`libzlopdb`).

---

## Features

### Storage Engine (MVCC LSM-Tree)
- **Write-Ahead Log (WAL)** with 32 KiB block fragmentation, CRC validation, crash/zero-tail recovery, optional `--no-wal-fsync` / `--no-wal` modes, and **coalesced group-commit** batching across concurrent writers.
- **MemTables** supporting both SkipList (default) and Hash (`--hash-memtable`) layouts with MVCC sequence ordering and range tombstones.
- **SSTables & Compaction**: Multi-level SSTables (L0–L6), Bloom filters, range delete tombstones, background immutable-memtable flushing, size- and seek-triggered compaction, atomic `MANIFEST` persistence, and configurable block compression (`auto`, `none`, `zstd`, `lz4`, `snappy`, `gzip`).
- **Sharded Block Cache**: 32-shard decoded block cache with LRU / CLOCK eviction and optional `mmap` slab arena (`--mmap-cache`).
- **Lock-Free Fast MVCC Snapshots**: 64-slot atomic snapshot table with atomic sequence numbers so concurrent read queries acquire and release snapshots without locking the LSM tree.
- **Integrity, Backups & CDC**: Full physical + SQL integrity verification (`CheckIntegrity` / `.check`), online consistent backups (`.backup`), and atomic change-data-capture (CDC) changelog records.

### SQL Engine & Dialects
- **Dialects**: Native, **MySQL** (`--mysql-quoting`, backtick quoting, MySQL functions/types/syntax), and **PostgreSQL** (`pg_catalog`, `::` casts, `$1` placeholders, PG 16 function parity). Switchable in CLI via `.dialect <native|mysql|postgres>`.
- **ACID Transactions & Concurrency**:
  - `BEGIN` / `COMMIT` / `ROLLBACK`, nested `SAVEPOINT` / `ROLLBACK TO SAVEPOINT` / `RELEASE SAVEPOINT` (including DDL savepoint rollback).
  - `READ COMMITTED` and `REPEATABLE READ` snapshot isolation.
  - Row locking (`SELECT ... FOR UPDATE` / `FOR SHARE`, `NOWAIT`, `SKIP LOCKED`), configurable lock timeouts (`--lock-timeout`), 64-way striped `LockManager`, and wait-for-graph deadlock detection (`--deadlock-detection`).
- **Rich SQL Surface**:
  - Joins (`INNER`, `LEFT`, `RIGHT`, `CROSS`, `NATURAL`, `USING`), correlated/uncorrelated subqueries, `UNION [ALL]` / `INTERSECT` / `EXCEPT`, and recursive & non-recursive CTEs (`WITH [RECURSIVE]`).
  - Window functions (`ROWS`, `RANGE`, `GROUPS` frames; `ROW_NUMBER`, `RANK`, `DENSE_RANK`, `NTILE`, `PERCENT_RANK`, `CUME_DIST`, `LAG`, `LEAD`, `FIRST_VALUE`, `LAST_VALUE`, `NTH_VALUE`, and nested aggregate+window queries).
  - `ONLY_FULL_GROUP_BY` with primary-key functional dependency tracking and canonical numeric grouping.
  - Upserts (`INSERT ... ON CONFLICT DO UPDATE/NOTHING`, `INSERT ... ON DUPLICATE KEY UPDATE`, `REPLACE INTO`), `RETURNING`, and multi-table joined `UPDATE` / `DELETE`.
  - Foreign key constraints with `ON DELETE` / `ON UPDATE` (`CASCADE`, `SET NULL`, `RESTRICT`, `NO ACTION`), `CHECK` constraints, `UNIQUE`, `ENUM`, `VARCHAR(N)` / `VARBINARY(N)` length enforcement, and `CREATE TABLE ... LIKE`.
  - Extended `ALTER TABLE` (`ADD`/`DROP`/`MODIFY`/`CHANGE` columns with `FIRST`/`AFTER`, `ALTER COLUMN ... TYPE ... USING`, online length tightening with `ALLOW EXISTING`, `ADD`/`RENAME`/`DROP CONSTRAINT`, `CONVERT TO CHARACTER SET`, prefix indexes, and transitive view/trigger/FK dependency checks).
  - Online non-blocking `CREATE INDEX`, secondary/composite/prefix indexes, views (`CREATE`/`ALTER`/`DROP VIEW`), and `BEFORE`/`AFTER` triggers.
- **JSON, Fulltext, Collations & Regex**:
  - MySQL & PostgreSQL JSON/JSONB functions (`JSON_EXTRACT`, `->`, `->>`, `#>`, `#>>`, `JSON_SET`, `JSON_INSERT`, `JSON_REPLACE`, `JSON_REMOVE`, `JSON_ARRAY_APPEND`, `JSON_ARRAY_INSERT`, `JSON_CONTAINS`, `JSON_CONTAINS_PATH`, `JSON_SEARCH`, `JSON_KEYS`, `JSON_UNQUOTE`, etc.).
  - Inverted-index fulltext search (`FULLTEXT KEY`, `MATCH (...) AGAINST (... IN NATURAL LANGUAGE / BOOLEAN MODE)`).
  - Unicode collations (`BINARY`, `NFC_CI`, etc.) with NFKC/NFKD normalization and persisted collation key versioning.
  - UTF-8 PikeVM regular expression engine with capture groups (`REGEXP_LIKE`, `REGEXP_COUNT`, `REGEXP_SUBSTR`, `REGEXP_INSTR`, `REGEXP_REPLACE`, `SUBSTRING(str, pat)`).
- **System Catalogs**:
  - All 19 `information_schema` views (`tables`, `columns`, `views`, `statistics`, `table_indexes`, `table_constraints`, `key_column_usage`, `referential_constraints`, `check_constraints`, `constraint_column_usage`, `triggers`, `schemata`, `character_sets`, `collations`, `collation_character_set_applicability`, `engines`, `routines`, `parameters`, `processlist`).
  - All 13 `pg_catalog` views (`pg_class`, `pg_attribute`, `pg_attrdef`, `pg_index`, `pg_constraint`, `pg_namespace`, `pg_type`, `pg_am`, `pg_database`, `pg_tables`, `pg_indexes`, `pg_views`, `pg_stat_activity`) plus `format_type`, `to_regclass`, `to_regnamespace`, `pg_table_is_visible`, `pg_get_viewdef`, and `pg_get_indexdef`.
- **Execution & Introspection**:
  - Compiled prepared-statement fast paths (`PlanCache`), index/PK point/range/IN/OR-disjunction pushdown, lazy O(1)-memory `RowCursor` streaming backed by `LSMTree.StreamingIterator`, and `EXPLAIN` / `EXPLAIN ANALYZE` with `QueryProfile` telemetry.

### Wire Protocol Servers
Both servers can run simultaneously against the same database over TCP and/or Unix domain sockets, with buffered socket I/O, `TCP_NODELAY`, and optional TLS/mTLS:
- **MySQL 4.1 Server** (`--mysql-tcp`, `--mysql-socket`):
  - Compatible with standard drivers (verified with `go-sql-driver/mysql`).
  - `mysql_native_password` authentication (`--mysql-user`, `--mysql-password` / `--mysql-password-env`), text & binary prepared statements (`COM_STMT_PREPARE` / `COM_STMT_EXECUTE` / `COM_STMT_SEND_LONG_DATA`), `LOAD DATA LOCAL INFILE`, `SHOW TABLES/COLUMNS/INDEX/CREATE TABLE/WARNINGS`, `GET_LOCK`/`RELEASE_LOCK`, binlog dump (`COM_BINLOG_DUMP[_GTID]`), and MySQL error codes/SQLSTATEs.
- **PostgreSQL v3 Server** (`--postgres-tcp`, `--postgres-socket`):
  - Compatible with standard drivers (verified with `jackc/pgx/v5` and `lib/pq`).
  - Trust and `SCRAM-SHA-256` authentication (`--postgres-user`, `--postgres-password` / `--postgres-password-env`), Simple & Extended Query Protocol (`Parse`/`Bind`/`Describe`/`Execute`/`Sync`) with AST/catalog parameter & result OID inference, binary wire codecs (`BOOL`, `INT2`, `INT4`, `INT8`, `FLOAT4`, `FLOAT8`, `NUMERIC`, `INTERVAL`, `BYTEA`, `JSONB`, `UUID`), `COPY ... FROM STDIN` / `TO STDOUT`, aborted-transaction `25P02` state recovery, query cancellation, and PostgreSQL SQLSTATE error mapping.

### Raft Consensus Replication
- Multi-node Raft consensus with persistent chained SHA-256 WAL verification, mutual HMAC-SHA256 transport authentication, and optional cluster mTLS (`--raft-tls-cert`, `--raft-tls-key`, `--raft-tls-ca`).
- Dynamic cluster join & membership changes over authenticated HTTP control plane (`--raft-control`), streaming snapshot installation, non-voting (`--raft-non-voting`) and logs-only (`--raft-logs-only`) roles, signed logical commit positions, configurable read barriers, and offline disaster recovery (`--raft-recover-to`).

### CLI, Companion Tools & C ABI
- Interactive line editor with history & tab completion, script/batch mode, output formatters (`table`, `box`, `csv`, `json`, `line`, `markdown`, `tabs`), and dot commands (`.tables`, `.views`, `.indexes`, `.schema`, `.dump`, `.check`/`.integrity`, `.stats`, `.locks`, `.backup`, `.import`, `.read`, `.mode`, `.dialect`, `.explain`).
- Built-in benchmark and inspection subcommands: `zlopdb bench <select|write|tpcc|tpch>` and `zlopdb tool <snapshot|storage-sql>`.
- Exported static & dynamic C library (`libzlopdb.a` / `libzlopdb.dylib` + `include/zlopdb.h`).

---

## Building & Testing

### Requirements
- **Zig** `0.17.1+`
- **OpenSSL** (`libssl`, `libcrypto`)
- **zstd** (`libzstd`)

By default `build.zig` looks for OpenSSL and zstd under `/opt/homebrew/opt/{openssl,zstd}`. Override paths with `-Dopenssl-prefix=...` and `-Dzstd-prefix=...` on Linux or custom setups.

```bash
# Build debug binary and C libraries
zig build

# Build optimized ReleaseFast binary (zig-out/bin/zlopdb) and libraries (zig-out/lib/libzlopdb.*)
zig build -Doptimize=ReleaseFast

# Run full unit & integration test suite (storage, SQL, wire protocols, 3-node Raft, CLI)
zig build test
```

---

## Usage Examples

### Interactive / Scripted CLI
```bash
./zig-out/bin/zlopdb ./my.db
```

```bash
./zig-out/bin/zlopdb --no-wal-fsync --allow-dot-commands ./my.db <<'SQL'
CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
INSERT INTO users VALUES (1, 'alice'), (2, 'bob');
.mode json
SELECT * FROM users ORDER BY id;
.check
SQL
```

### MySQL & PostgreSQL Wire Server
```bash
export MY_PASS=secret
export PG_PASS=secret

./zig-out/bin/zlopdb \
  --no-wal-fsync \
  --deadlock-detection \
  --lock-timeout=500ms \
  --mysql-tcp=127.0.0.1:3306 \
  --mysql-user=slopdb --mysql-password-env=MY_PASS \
  --postgres-tcp=127.0.0.1:5432 \
  --postgres-user=slopdb --postgres-password-env=PG_PASS \
  ./server.db
```

### Built-in Benchmarks
```bash
./zig-out/bin/zlopdb bench select --rows 10000 --queries 5000
./zig-out/bin/zlopdb bench write --rows 100000 --batch 1 --threads 18 --no-wal-fsync
./zig-out/bin/zlopdb bench tpcc --warehouses 1 --txns 1000 --no-wal-fsync
./zig-out/bin/zlopdb bench tpch --scale 0.01
```

### Embedded C API
```c
#include <stdio.h>
#include "zlopdb.h"

int main(void) {
    zlopdb_t *db = zlopdb_open("./c_example.db", ZLOPDB_OPEN_NO_WAL_SYNC);
    zlopdb_result_free(zlopdb_exec(db, "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)"));
    zlopdb_result_free(zlopdb_exec(db, "INSERT INTO t VALUES (1, 'hello')"));
    zlopdb_result_t *res = zlopdb_exec(db, "SELECT id, v FROM t");
    printf("id=%lld v=%s\n", zlopdb_result_int64(res, 0, 0), zlopdb_result_text(res, 0, 1));
    zlopdb_result_free(res);
    zlopdb_close(db);
    return 0;
}
```

---

## Performance Snapshot (18 Threads, Apple M5 Max)

Measured over live TCP wire servers (`ReleaseFast`, 10,000 rows + secondary index, 18 concurrent client connections with prepared statements, `--no-wal-fsync`):

| Workload (18 threads) | Go `slopdb` QPS | Zig `zlopdb` QPS | Ratio | Zig p50 / p99 |
| :--- | ---: | ---: | :---: | ---: |
| **MySQL PK Point Lookup** | 94,171 | **124,955** | **1.33x** | 137 / 264 µs |
| **MySQL Secondary Index Lookup** | 84,435 | **100,425** | **1.19x** | 173 / 315 µs |
| **MySQL PK Range Scan (20 rows)** | 80,880 | **113,625** | **1.40x** | 153 / 263 µs |
| **MySQL Disjoint `UPDATE`** | 86,489 | **90,367** | **1.04x** | 177 / 335 µs |
| **MySQL Mixed 80R/20W OLTP** | 91,486 | **121,194** | **1.32x** | 140 / 253 µs |
| **Postgres `pgx/v5` PK Lookup** | 53,863 | **128,024** | **2.38x** | 137 / 219 µs |
| **Postgres `pgx/v5` Disjoint `UPDATE`** | 46,257 | **90,935** | **1.97x** | 177 / 325 µs |

---

## License

See [LICENSE](LICENSE).
