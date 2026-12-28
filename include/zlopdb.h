#ifndef ZLOPDB_H
#define ZLOPDB_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct zlopdb_handle zlopdb_t;
typedef struct zlopdb_session zlopdb_session_t;
typedef struct zlopdb_stmt zlopdb_stmt_t;
typedef struct zlopdb_result zlopdb_result_t;

/* Open flags */
#define ZLOPDB_OPEN_DEFAULT       0
#define ZLOPDB_OPEN_NO_WAL_SYNC   (1 << 0)
#define ZLOPDB_OPEN_NO_WAL        (1 << 1)
#define ZLOPDB_OPEN_MMAP_CACHE    (1 << 2)
#define ZLOPDB_OPEN_HASH_MEMTABLE (1 << 3)

const char *zlopdb_version(void);

/* Database lifecycle (safe to share one zlopdb_t* across multiple threads via zlopdb_session_open) */
zlopdb_t *zlopdb_open(const char *path, int flags);
void zlopdb_close(zlopdb_t *db);
const char *zlopdb_last_error(const zlopdb_t *db);

/* Single-session convenience API (not safe to share concurrently across threads) */
int zlopdb_begin(zlopdb_t *db);
int zlopdb_commit(zlopdb_t *db);
int zlopdb_rollback(zlopdb_t *db);
zlopdb_result_t *zlopdb_exec(zlopdb_t *db, const char *sql);

/* Multi-threaded Session API: open one zlopdb_session_t* per worker thread on the same zlopdb_t* */
zlopdb_session_t *zlopdb_session_open(zlopdb_t *db);
void zlopdb_session_close(zlopdb_session_t *sess);
const char *zlopdb_session_last_error(const zlopdb_session_t *sess);
int zlopdb_session_begin(zlopdb_session_t *sess);
int zlopdb_session_commit(zlopdb_session_t *sess);
int zlopdb_session_rollback(zlopdb_session_t *sess);
zlopdb_result_t *zlopdb_session_exec(zlopdb_session_t *sess, const char *sql);

/* Per-session Prepared Statement API (0-based parameter indices) */
zlopdb_stmt_t *zlopdb_prepare(zlopdb_session_t *sess, const char *sql);
void zlopdb_stmt_close(zlopdb_stmt_t *stmt);
int zlopdb_stmt_clear_bindings(zlopdb_stmt_t *stmt);
int zlopdb_stmt_bind_int64(zlopdb_stmt_t *stmt, size_t idx, int64_t val);
int zlopdb_stmt_bind_double(zlopdb_stmt_t *stmt, size_t idx, double val);
int zlopdb_stmt_bind_text(zlopdb_stmt_t *stmt, size_t idx, const char *s, size_t len);
int zlopdb_stmt_bind_blob(zlopdb_stmt_t *stmt, size_t idx, const void *data, size_t len);
int zlopdb_stmt_bind_null(zlopdb_stmt_t *stmt, size_t idx);
zlopdb_result_t *zlopdb_stmt_exec(zlopdb_stmt_t *stmt);

/* Result inspection */
size_t zlopdb_result_rows(const zlopdb_result_t *res);
size_t zlopdb_result_cols(const zlopdb_result_t *res);
int64_t zlopdb_result_affected(const zlopdb_result_t *res);
const char *zlopdb_result_col_name(const zlopdb_result_t *res, size_t col);
int zlopdb_result_is_null(const zlopdb_result_t *res, size_t row, size_t col);
const char *zlopdb_result_text(const zlopdb_result_t *res, size_t row, size_t col);
const void *zlopdb_result_blob(const zlopdb_result_t *res, size_t row, size_t col, size_t *out_len);
int64_t zlopdb_result_int64(const zlopdb_result_t *res, size_t row, size_t col);
double zlopdb_result_double(const zlopdb_result_t *res, size_t row, size_t col);
void zlopdb_result_free(zlopdb_result_t *res);

#ifdef __cplusplus
}
#endif

#endif /* ZLOPDB_H */
