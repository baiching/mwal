#ifndef __MWAL__
#define __MWAL__

#include <stdint.h>
#include <stdio.h>

typedef struct mwal_options_t mwal_options_t;
/* Opaque handle representing an open Write-Ahead Log instance.
 * Internal fields are hidden in the .c implementation file (encapsulation). 
 */
typedef struct mwal_t mwal_t;

#define MWAL_ERR_MALLOC_FAIL		-100
#define MWAL_ERR_META_OPEN_FAIL		-101
#define MWAL_ERR_LOG_OPEN_FAIL		-102
#define MWAL_ERR_MISMATCH_LOG_SIZE  -103
#define MWAL_ERR_INVALID_OFFSET		-104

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

/* Frees a swal_options_t struct created by mwal_options_create(). */
void mwal_options_destroy(mwal_options_t* options);

/* Opens (or creates) a WAL in the given directory.
 * - dir:     Path to the directory storing the WAL files.
 * - options: Configuration options (or NULL for defaults).
 * - wal:     Output pointer that receives the initialized WAL handle.
 * Returns 0 on success, or a negative SWAL_ERR_* code on failure. */
int mwal_open(const char* dir, const mwal_options_t* options, mwal_t** wal);


#endif // !__MWAL__
