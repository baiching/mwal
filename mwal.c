#include <stdio.h>
#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>

#if defined(_WIN32)
/* Windows headers */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN /* Excludes rarely-used Windows APIs to speed up builds */
#endif

#include <windows.h>  /* Replaces <sys/mman.h> (CreateFileMapping / MapViewOfFile) and <unistd.h> */
#include <io.h>       /* Replaces <unistd.h> for _open, _read, _write, _close, _chsize_s */
#include <direct.h>   /* Replaces <unistd.h> / <sys/stat.h> for _mkdir */

/* Common POSIX-to-MSVC compatibility macros */
#ifndef O_RDONLY
#define O_RDONLY _O_RDONLY
#define O_WRONLY _O_WRONLY
#define O_RDWR   _O_RDWR
#define O_CREAT  _O_CREAT
#define O_TRUNC  _O_TRUNC
#define O_APPEND _O_APPEND
#endif

/* Always include _O_BINARY on Windows so \n isn't translated to \r\n in WAL logs! */
#define MWAL_O_BINARY _O_BINARY

#ifndef S_ISDIR
#define S_ISDIR(m) (((m) & _S_IFMT) == _S_IFDIR)
#define S_ISREG(m) (((m) & _S_IFMT) == _S_IFREG)
#endif
#else
/* POSIX headers (Linux, macOS, BSD) */
#include <sys/mman.h> /* mmap, munmap, msync */
#include <unistd.h>   /* read, write, close, fsync, ftruncate, pread, pwrite */

#define MWAL_O_BINARY 0
#endif

#include "mwal.h"

#define MWAL_META_SIZE 1024

typedef struct mwal_meta_t
{
    size_t log_start_offset;
    size_t log_end_offset;
    size_t log_file_pos;
    uint64_t cksm;
} mwal_meta_t;

struct mwal_t
{
    char* dir;
    mwal_meta_t* meta;
    mwal_options_t options;
    int fd;
    void* mmap_buf;
    char* ring_cache;
    size_t ring_cache_start_offset;
    size_t ring_cache_idx;
    time_t last_replay_time;
};
mwal_options_t* mwal_options_create(void)
{
    mwal_options_t* options = (mwal_options_t*)malloc(sizeof(mwal_options_t));
    memset(options, 0, sizeof(mwal_options_t));
    options->create_ifNotExist = 1;
    options->max_file_size = 1 * 1024 * 1024 * 1024LL;  //default 1G
    options->user_meta_size = 0;
    options->ring_cache_size = 0;
    return options;
}
{
	printf("Hello CMake.\n");
	return 0;
}
