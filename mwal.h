#ifndef __MWAL__
#define __MWAL__

#include <stdint.h>
#include <stdio.h>

typedef struct mwal_options_t mwal_options_t;
/* Opaque handle representing an open Write-Ahead Log instance.
 * Internal fields are hidden in the .c implementation file (encapsulation). 
 */
typedef struct mwal_t mwal_t;

#define MWAL_ERR_CALLOC_FAIL		-100
#define MWAL_ERR_META_OPEN_FAIL		-101
#define MWAL_ERR_LOG_OPEN_FAIL		-102
#define MWAL_ERR_MISMATCH_LOG_SIZE  -103
#define MWAL_ERR_INVALID_OFFSET		-104
#define MWAL_ERR_INVALID_ARG		-105
#define MWAL_ERR_CORRUPT_META		-106
#define MWAL_ERR_UNSUPPORTED_VER	-107

/* 
* Function pointer type for a custom rolling checksum callback.
* - cksm: Previous/running checksum value.
* - log:  Pointer to the log record bytes being checksummed.
* - len:  Length of the log buffer in bytes.
* Returns the updated 64-bit checksum.
*/
typedef uint64_t mwal_cksm_func(uint64_t cksm, const unsigned char* log, uint64_t len);

struct mwal_options_t
{
	int create_ifNotExist;			/* Non-zero (true) to create the WAL files/dir if missing */
	size_t max_file_size;			/* Maximum size (in bytes) of a single log segment file */
	size_t user_meta_size;			/* Size (in bytes) reserved for custom user metadata */
	size_t ring_cache_size;			/* Size (in bytes) of the in-memory ring buffer cache */
	mwal_cksm_func* cksm_func;		/* Custom checksum function (NULL likely uses a default) */
	const char* log_prefix;			/* Filename prefix for log files in the target directory */
};
/* Allocates and initializes a mwal_options_t struct with default settings. */
mwal_options_t* mwal_options_create(void);

/* Frees a mwal_options_t struct created by mwal_options_create(). */
void mwal_options_destroy(mwal_options_t* options);

/* Opens (or creates) a WAL in the given directory.
 * - dir:     Path to the directory storing the WAL files.
 * - options: Configuration options (or NULL for defaults).
 * - wal:     Output pointer that receives the initialized WAL handle.
 * Returns 0 on success, or a negative MWAL_ERR_* code on failure. */
int mwal_open(const char* dir, const mwal_options_t* options, mwal_t** wal);

/* Returns a writable pointer to the user-defined metadata buffer stored in the WAL.
 * Size matches options->user_meta_size. */
void* mwal_user_meta(mwal_t* wal);

/* Appends a raw binary record to the WAL (in memory / OS page cache).
	 * - wal:    Active WAL handle.
	 * - log:    Pointer to the data payload to write.
	 * - loglen: Size of the payload in bytes.
	 * Returns 0 on success, or a negative error code. */
int mwal_append(mwal_t* wal, const void* log, size_t loglen);

/* Flushes buffered log writes to physical disk (e.g., via fsync/FlushFileBuffers/fcntl) for durability. */
int mwal_sync(mwal_t* wal);

/* Flushes only the WAL metadata (including user_meta) to physical disk. */
int mwal_sync_meta(mwal_t* wal);

/* Callback invoked for each log entry during recovery/replay.
     * - log:    Pointer to the current replayed log record.
     * - loglen: Byte length of the record.
     * - data:   User-supplied context pointer passed into mwal_replay().
     * Returns the number of bytes consumed/processed. */
typedef size_t mwal_replay_logfunc(const void* log, size_t loglen, void* data);

/* Reads and replays log entries starting from `offset` for crash recovery or replication.
 * - wal:       Active WAL handle.
 * - offset:    Byte offset to begin reading from.
 * - limit_len: Maximum bytes to replay (negative likely means replay until the end).
 * - func:      Callback invoked on the replayed log data.
 * - data:      Opaque user context pointer forwarded to `func`.
 * Returns 0 on success, or a negative error code (e.g., MWAL_ERR_INVALID_OFFSET). */
int mwal_replay(mwal_t* wal, size_t offset, int64_t limit_len, mwal_replay_logfunc func, void* data);

/* Frees or resets internal buffers used during log replay. */
int mwal_clear_replay_cache(mwal_t* wal);

/* Resets/truncates the WAL state to a specific byte offset and checksum
 * (commonly used after a snapshot/checkpoint makes older logs obsolete). */
int mwal_reset(mwal_t* wal, size_t offset, uint64_t cksm);

/* Returns the current cumulative 64-bit checksum of the WAL. */
uint64_t mwal_cksm(mwal_t* wal);

/* Returns the earliest valid byte offset currently retained in the WAL. */
size_t mwal_start_offset(mwal_t* wal);

/* Returns the current end (tail/write) byte offset of the WAL. */
size_t mwal_end_offset(mwal_t* wal);

/* Flushes, closes open file descriptors, and frees all memory for the WAL handle. */
int mwal_close(mwal_t* wal);

/* Debugging/diagnostic helper: writes the contents of the in-memory ring cache to a file. */
int mwal_dump_ring_cache(mwal_t* wal, const char* file);

#endif // !__MWAL__
