#ifndef ZLOPDB_H
#define ZLOPDB_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct zlopdb_handle zlopdb_t;
typedef struct zlopdb_result zlopdb_result_t;

/* Open flags */
#define ZLOPDB_OPEN_DEFAULT       0
#define ZLOPDB_OPEN_NO_WAL_SYNC   (1 << 0)
#define ZLOPDB_OPEN_NO_WAL        (1 << 1)
#define ZLOPDB_OPEN_MMAP_CACHE    (1 << 2)
#define ZLOPDB_OPEN_HASH_MEMTABLE (1 << 3)

const char *zlopdb_version(void);

zlopdb_t *zlopdb_open(const char *path, int flags);
void zlopdb_close(zlopdb_t *db);
const char *zlopdb_last_error(const zlopdb_t *db);

int zlopdb_begin(zlopdb_t *db);
int zlopdb_commit(zlopdb_t *db);
int zlopdb_rollback(zlopdb_t *db);

zlopdb_result_t *zlopdb_exec(zlopdb_t *db, const char *sql);
size_t zlopdb_result_rows(const zlopdb_result_t *res);
size_t zlopdb_result_cols(const zlopdb_result_t *res);
int64_t zlopdb_result_affected(const zlopdb_result_t *res);
const char *zlopdb_result_col_name(const zlopdb_result_t *res, size_t col);
int zlopdb_result_is_null(const zlopdb_result_t *res, size_t row, size_t col);
const char *zlopdb_result_text(const zlopdb_result_t *res, size_t row, size_t col);
int64_t zlopdb_result_int64(const zlopdb_result_t *res, size_t row, size_t col);
double zlopdb_result_double(const zlopdb_result_t *res, size_t row, size_t col);
void zlopdb_result_free(zlopdb_result_t *res);

#ifdef __cplusplus
}
#endif

#endif /* ZLOPDB_H */
