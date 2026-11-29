#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>

#if defined(_WIN32)
/* Windows headers */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <io.h>
#include <direct.h>

/* Flags & Permissions */
#define MWAL_O_RDONLY   (_O_RDONLY | _O_BINARY)
#define MWAL_O_WRONLY   (_O_WRONLY | _O_BINARY)
#define MWAL_O_RDWR     (_O_RDWR   | _O_BINARY)
#define MWAL_O_CREAT    (_O_CREAT  | _O_BINARY)
#define MWAL_O_TRUNC    (_O_TRUNC  | _O_BINARY)
#define MWAL_O_APPEND   (_O_APPEND | _O_BINARY)
#define MWAL_PERM_RW    (_S_IREAD  | _S_IWRITE)

/* Always include _O_BINARY on Windows so \n isn't translated to \r\n in WAL logs! */
#define MWAL_O_BINARY _O_BINARY

#ifndef S_ISDIR
#define S_ISDIR(m) (((m) & _S_IFMT) == _S_IFDIR)
#define S_ISREG(m) (((m) & _S_IFMT) == _S_IFREG)
#endif

/* Types & File Operations */
typedef struct _stat64 mwal_stat_t;

#define mwal_open       _open
#define mwal_close      _close
#define mwal_read       _read
#define mwal_write      _write
#define mwal_stat       _stat64
#define mwal_fstat      _fstat64
#define mwal_lseek      _lseeki64
#define mwal_fsync      _commit
#define mwal_mkdir(p)   _mkdir(p)

static inline int mwal_ftruncate(int fd, uint64_t size) {
    return (_chsize_s(fd, (__int64)size) == 0) ? 0 : -1;
}

/* Memory-Mapped File Helpers (replaces mmap / msync / munmap) */
static inline void* mwal_mmap_rw(int fd, size_t len) {
    HANDLE hFile = (HANDLE)_get_osfhandle(fd);
    if (hFile == INVALID_HANDLE_VALUE) return NULL;

    DWORD high = (DWORD)((uint64_t)len >> 32);
    DWORD low = (DWORD)((uint64_t)len & 0xFFFFFFFF);
    HANDLE hMap = CreateFileMappingA(hFile, NULL, PAGE_READWRITE, high, low, NULL);
    if (hMap == NULL) return NULL;

    void* ptr = MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, len);
    CloseHandle(hMap); /* Safe on Windows: the mapped view holds its own reference */
    return ptr;
}

static inline int mwal_msync(void* addr, size_t len) {
    if (!FlushViewOfFile(addr, len)) return -1;
    return 0;
}

static inline int mwal_munmap(void* addr, size_t len) {
    (void)len;
    return UnmapViewOfFile(addr) ? 0 : -1;
}

#else
/* POSIX headers (Linux, macOS, BSD) */
#include <sys/mman.h>
#include <unistd.h>

/* Flags & Permissions */
#define MWAL_O_RDONLY   O_RDONLY
#define MWAL_O_WRONLY   O_WRONLY
#define MWAL_O_RDWR     O_RDWR
#define MWAL_O_CREAT    O_CREAT
#define MWAL_O_TRUNC    O_TRUNC
#define MWAL_O_APPEND   O_APPEND
#define MWAL_PERM_RW    (S_IRUSR | S_IWUSR)

/* Types & File Operations */
typedef struct stat mwal_stat_t;

#define mwal_open       open
#define mwal_close      close
#define mwal_read       read
#define mwal_write      write
#define mwal_stat       stat
#define mwal_fstat      fstat
#define mwal_lseek      lseek
#define mwal_fsync      fsync
#define mwal_mkdir(p)   mkdir((p), 0755)
#define mwal_ftruncate  ftruncate

/* Memory-Mapped File Helpers */
static inline void* mwal_mmap_rw(int fd, size_t len) {
    void* ptr = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    return (ptr == MAP_FAILED) ? NULL : ptr;
}

static inline int mwal_msync(void* addr, size_t len) {
    return msync(addr, len, MS_SYNC);
}

static inline int mwal_munmap(void* addr, size_t len) {
    return munmap(addr, len);
}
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
    mwal_options_t* options = calloc(1, sizeof(mwal_options_t)); /* allocates and automatically zeros the block */
    options->create_ifNotExist = 1; /* Enables the flag to create the WAL file automatically if it does not already exist */
    options->max_file_size = 1 * 1024 * 1024 * 1024LL;  /* Sets the maximum WAL file size to 1 GiB (1,073,741,824 bytes); 'LL' ensures 64-bit math to prevent overflow */
    options->user_meta_size = 0;
    options->ring_cache_size = 0;

    return options;
}
void mwal_options_destroy(mwal_options_t* options)
{
    if (options != NULL)
    {
        free(options);
    }
    else
    {
        return; /* if option is NULL */
    }
}
}
}
}
{
	printf("Hello CMake.\n");
	return 0;
}
