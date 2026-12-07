#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <limits.h>
#include <time.h>
#include <assert.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <io.h>
#include <direct.h>
#include <share.h> /* Provides _SH_DENYNO */

#define MWAL_PATH_SEP  "\\"

/* Flags & Permissions */
#define MWAL_O_RDONLY   (_O_RDONLY | _O_BINARY) /* Read-only + binary mode (no CRLF translation) */
#define MWAL_O_WRONLY   (_O_WRONLY | _O_BINARY) /* Write-only + binary mode */
#define MWAL_O_RDWR     (_O_RDWR   | _O_BINARY) /* Read/write + binary mode */
#define MWAL_O_CREAT    (_O_CREAT  | _O_BINARY) /* Create if missing + binary mode */
#define MWAL_O_TRUNC    (_O_TRUNC  | _O_BINARY) /* Truncate existing file + binary mode */
#define MWAL_O_APPEND   (_O_APPEND | _O_BINARY) /* Append mode + binary mode */
#define MWAL_PERM_RW    (_S_IREAD  | _S_IWRITE) /* Owner read + write permission */

#ifndef S_ISDIR      /* If S_ISDIR isn't already provided by the CRT */
#define S_ISDIR(m) (((m) & _S_IFMT) == _S_IFDIR)    /* Detect a directory from st_mode */
#define S_ISREG(m) (((m) & _S_IFMT) == _S_IFREG)    /* Detect a regular file from st_mode */
#endif

/* Types & File Operations */
typedef struct _stat64 mwal_stat_t;

#define mwal_sys_close      _close
#define mwal_sys_read       _read
#define mwal_sys_write      _write
//#define mwal_sys_stat       _stat64
#define mwal_sys_fstat      _fstat64
#define mwal_sys_lseek      _lseeki64       /* 64-bit seek within the file */
#define mwal_sys_fsync      _commit
//#define mwal_sys_mkdir(p)   _mkdir(p)
#define mwal_sys_strdup     _strdup         /* Duplicate a string (Microsoft name) */
#define mwal_sys_fdatasync  _commit         /* Data sync: same as fsync on Windows */

static inline char* wide_to_utf8(const wchar_t* wide, int* out_len)
{
    if (wide == NULL)
        return NULL;

    int wide_len = (int)wcslen(wide);
    if (wide_len == 0) {
        char* empty = (char*)malloc(1);
        if (empty) empty[0] = '\0';
        if (out_len) *out_len = 0;
        return empty;
    }

    /* Step 1: query required buffer size (bytes, no null terminator) */
    int utf8_len = WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,                  /* flags; use WC_ERR_INVALID_CHARS for strict mode */
        wide,
        wide_len,
        NULL,
        0,
        NULL,
        NULL);

    if (utf8_len <= 0)
        return NULL;

    /* Step 2: allocate + convert. +1 for null terminator. */
    char* utf8 = (char*)malloc((size_t)utf8_len + 1);
    if (utf8 == NULL) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }

    int written = WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,
        wide,
        wide_len,
        utf8,
        utf8_len,
        NULL,
        NULL);

    if (written <= 0) {
        free(utf8);
        return NULL;
    }

    utf8[written] = '\0';
    if (out_len) *out_len = written;
    return utf8;
}

static inline wchar_t* utf8_to_wide(const char* utf8, int* out_len)
{
    if (utf8 == NULL)
        return NULL;

    int utf8_len = (int)strlen(utf8);
    if (utf8_len == 0) {
        wchar_t* empty = (wchar_t*)malloc(sizeof(wchar_t));
        if (empty) empty[0] = L'\0';
        if (out_len) *out_len = 0;
        return empty;
    }

    /* Step 1: query required buffer size (in wchar_t units) */
    int wide_len = MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,                  /* flags; use MB_ERR_INVALID_CHARS for strict mode */
        utf8,
        utf8_len,
        NULL,
        0);

    if (wide_len <= 0)
        return NULL;

    /* Step 2: allocate + convert. +1 for null terminator. */
    wchar_t* wide = (wchar_t*)malloc(((size_t)wide_len + 1) * sizeof(wchar_t));

    if (wide == NULL) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }

    int written = MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        utf8,
        utf8_len,
        wide,
        wide_len);

    if (written <= 0) {
        free(wide);
        return NULL;
    }

    wide[written] = L'\0';
    if (out_len) *out_len = written;
    return wide;
}

static inline int mwal_sys_mkdir(const char* path) {
    wchar_t* wpath = utf8_to_wide(path, NULL);
    if (wpath == NULL) return -1;
    int rc = _wmkdir(wpath);
    free(wpath);
    return rc;
}

static inline int mwal_sys_stat(const char* path, mwal_stat_t* st) {
    wchar_t* wpath = utf8_to_wide(path, NULL);
    if (wpath == NULL) return -1;
    int rc = _wstat64(wpath, st);
    free(wpath);
    return rc;
}

static inline int mwal_sys_open(const char* path, int oflag, int pmode) {
    int fd = -1;                                                    /* Will hold the opened file descriptor, -1 on failure */
    wchar_t* wpath = utf8_to_wide(path, NULL);
    if (wpath == NULL)
    {
        return -1;
    }

    errno_t err = _wsopen_s(&fd, wpath, oflag, _SH_DENYNO, pmode);    /* Share-aware open */
    free(wpath);
    return (err == 0) ? fd : -1;                                    /* Return the fd on success, else -1 */
}

static inline int mwal_ftruncate(int fd, uint64_t size) {
    return (_chsize_s(fd, (__int64)size) == 0) ? 0 : -1;        /* Resize file; 0 on success */
}

/* Memory-Mapped File Helpers (replaces mmap / msync / munmap) */
static inline void* mwal_mmap_rw(int fd, size_t len) {
    HANDLE hFile = (HANDLE)_get_osfhandle(fd);                  /* Convert C fd to Win32 HANDLE */
    if (hFile == INVALID_HANDLE_VALUE) return NULL;             /* Bail if fd is not valid */

    DWORD high = (DWORD)((uint64_t)len >> 32);                  /* Upper 32 bits of the map size */
    DWORD low = (DWORD)((uint64_t)len & 0xFFFFFFFF);            /* Lower 32 bits of the map size */
    HANDLE hMap = CreateFileMappingW(hFile, NULL, PAGE_READWRITE, high, low, NULL);     /* Create shared RW mapping */
    if (hMap == NULL) return NULL;                               /* return if mapping creation failed */

    void* ptr = MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, len);    /* Map whole file into memory */
    CloseHandle(hMap); /* Safe on Windows: the mapped view holds its own reference */

    return ptr;
}

static inline int mwal_msync(void* addr, size_t len) {
    if (!FlushViewOfFile(addr, len)) return -1;                 /* Flush mapped pages to disk */
    return 0;
}

static inline int mwal_munmap(void* addr, size_t len) {
    (void)len;                                                  /* len is unused but kept for POSIX-compatible signature */
    return UnmapViewOfFile(addr) ? 0 : -1;                      /* Unmap and report success/failure */
}

static inline void* mwal_mmap_ro(int fd, size_t len) {
    HANDLE hFile = (HANDLE)_get_osfhandle(fd);                  /* Convert fd to Win32 HANDLE */
    if (hFile == INVALID_HANDLE_VALUE) return NULL;             /* Invalid fd */

    //DWORD high = (DWORD)((uint64_t)len >> 32);                  /* High 32 bits of the size */
    //DWORD low = (DWORD)((uint64_t)len & 0xFFFFFFFF);            /* Low 32 bits of the size */
    HANDLE hMap = CreateFileMappingW(hFile, NULL, PAGE_READONLY, 0, 0, NULL);  /* Create read-only mapping */
    if (hMap == NULL) return NULL;                              /* if mapping failed */

    void* ptr = MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0);      /* get the mapped view */
    CloseHandle(hMap);                                              /* closing the file handle */
    return ptr;
}

#else
/* POSIX headers (Linux, macOS, BSD) */
#include <sys/mman.h>
#include <unistd.h>

#define MWAL_PATH_SEP  "/"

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

#define mwal_sys_open       open
#define mwal_sys_close      close
#define mwal_sys_read       read
#define mwal_sys_write      write
#define mwal_sys_stat       stat
#define mwal_sys_fstat      fstat
#define mwal_sys_lseek      lseek
#define mwal_sys_fsync      fsync
#define mwal_sys_mkdir(p)   mkdir((p), 0755)
#define mwal_ftruncate  ftruncate
#define mwal_sys_strdup     strdup
#define mwal_sys_fdatasync  fdatasync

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

static inline void* mwal_mmap_ro(int fd, size_t len) {
    void* ptr = mmap(NULL, len, PROT_READ, MAP_SHARED, fd, 0);
    return (ptr == MAP_FAILED) ? NULL : ptr;
}

#endif

#include "mwal.h"

#define MWAL_META_SIZE 1024
#define MWAL_META_MAGIC 0X4D57414C4D455441ULL /* MWALMETA */
#define MWAL_FORMAT_VER 1ULL


typedef struct mwal_meta_t
{
    uint64_t magic; 
    uint64_t version;

    uint64_t log_start_offset;
    uint64_t log_end_offset;
    uint64_t log_file_pos;
    uint64_t cksm;

    uint64_t cksm_meta;             /* for meta corruption */
} mwal_meta_t;

struct mwal_t
{
    char* dir;
    mwal_meta_t* meta;
    mwal_options_t options;
    int fd;
    void* mmap_buf;
    char* ring_cache;
    uint64_t ring_cache_start_offset;
    uint64_t ring_cache_idx;
    time_t last_replay_time;
};

static uint32_t mwal_crc32_bytes(const void* data, size_t len) {
    const uint8_t* bytes = (const uint8_t*)data;
    uint32_t crc = 0xFFFFFFFFu;

    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)bytes[i];
        for (int bit = 0; bit < 8; bit++) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }

    return ~crc;
}

static uint64_t mwal_meta_cksm(const mwal_meta_t* meta) {
    mwal_meta_t copy;
    memset(&copy, 0, sizeof(copy));
    memcpy(&copy, meta, sizeof(copy));
    copy.cksm_meta = 0ULL;

    return (uint64_t)mwal_crc32_bytes(&copy, sizeof(copy));
}

static int mwal_meta_verify(mwal_meta_t* meta) {
    if (meta == NULL) {
        return MWAL_ERR_INVALID_ARG;
    }

    if (meta->magic != MWAL_META_MAGIC) {
        return MWAL_ERR_CORRUPT_META;
    }
    if (meta->version != MWAL_FORMAT_VER) {
        return MWAL_ERR_UNSUPPORTED_VER;
    }

    uint64_t expected = mwal_meta_cksm(meta);

    if (meta->cksm_meta != expected)
    {
        return MWAL_ERR_CORRUPT_META;
    }

    return 0;
}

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

static int open_wal_logfile(mwal_t* wal)
{
    if (wal->fd > 0) /* Skip opening if a valid file descriptor is already active. */
    {
        return 0;
    }
    
    size_t len = strlen(wal->dir) + 1024; /* Calculate enough buffer space for the directory path, prefix and filename. */

    char *file_path = calloc(len, sizeof(char)); /* Allocate zero-initialized heap memory for the full file path string. */
     
    if (file_path == NULL) /* Bail out cleanly if the system ran out of memory. */
    {
        return MWAL_ERR_CALLOC_FAIL;
    }
    
    if (wal->options.log_prefix != NULL) /* Build the log file path using the custom prefix if one was configured. */
    {
        sprintf(file_path, "%s" MWAL_PATH_SEP "%s.mwal.log", wal->dir, wal->options.log_prefix);
    }
    /* Otherwise, fall back to the default "mwal.wal" filename. */
    else 
    {
        sprintf(file_path, "%s" MWAL_PATH_SEP "mwal.wal", wal->dir);
    }

    int mode = MWAL_O_CREAT | MWAL_O_RDWR, permission = MWAL_PERM_RW; /* Configure flags to create/open the file for binary read/write with owner permissions. */
    int fd = mwal_sys_open(file_path, mode, permission);     /* Open the file descriptor via the cross-platform wrapper. */
    free(file_path);     /* Release the path buffer immediately since the OS now holds the open handle. */

    /* Return an error if the file could not be opened or created on disk. */
    if (fd < 0)
    {
        return MWAL_ERR_LOG_OPEN_FAIL;
    }

    /* Zero-initialize a stat struct to inspect the opened file's metadata. */
    mwal_stat_t file_st;
    memset(&file_st, 0, sizeof(file_st));

    /* Query the current on-disk size of the log file. */
    mwal_sys_fstat(fd, &file_st);

    /* Pre-allocate the file up to max_file_size if it is smaller than expected. */
    if ((uint64_t)file_st.st_size < wal->options.max_file_size || wal->meta->log_end_offset == 0)
    {
        /* Extend the file size on disk; close and fail if disk space allocation fails. */
        if (mwal_ftruncate(fd, wal->options.max_file_size) < 0)
        {
            mwal_sys_close(fd);
            return MWAL_ERR_LOG_OPEN_FAIL;
        }
    }

    /* Seek the file cursor to the last persisted write offset stored in metadata. */
    mwal_sys_lseek(fd, wal->meta->log_file_pos, SEEK_SET);
    wal->fd = fd;     /* Store the ready-to-use file descriptor on the WAL handle. */
    return 0;
}

int mwal_open(const char* dir, const mwal_options_t* options, mwal_t** wal)
{
    if(dir == NULL || options == NULL || wal == NULL)
    {
        return MWAL_ERR_INVALID_ARG; /* Replace with your actual invalid-arg error code */
    }

    mwal_t* wal_log = calloc(1, sizeof(mwal_t));    /* Allocate and zero the WAL handle */

    if (wal_log == NULL)
    {
        return MWAL_ERR_CALLOC_FAIL;
    }

    wal_log->fd = -1;

    wal_log->dir = mwal_sys_strdup(dir); /* Duplicate the caller's directory path */

    if (wal_log->dir == NULL)
    {
        free(wal_log);                  /* Clean up on strdup failure */
        return MWAL_ERR_CALLOC_FAIL;    /* Out of memory */
    }

    /*
     * open/create meta file
     */
    size_t len = strlen(dir) + 1024; 
    char *meta_path = calloc(len, sizeof(char)); /* Zeroed path buffer */

    if (meta_path == NULL)
    {
        free(wal_log->dir);
        free(wal_log);
        return MWAL_ERR_CALLOC_FAIL;
    }

    if (options->log_prefix != NULL)
    {
        sprintf(meta_path, "%s" MWAL_PATH_SEP "%s.mwal.meta", dir, options->log_prefix);
    }
    else
    {
        sprintf(meta_path, "%s" MWAL_PATH_SEP "mwal.meta", dir);
    }

    int mode = MWAL_O_RDWR, permission = MWAL_PERM_RW;

    if (options->create_ifNotExist)
    {
        mode |= MWAL_O_CREAT;
    }

    int meta_fd = mwal_sys_open(meta_path, mode, permission);
    free(meta_path);

    if (meta_fd < 0)
    {
        free(wal_log->dir);
        free(wal_log);
        return MWAL_ERR_META_OPEN_FAIL;
    }

    mwal_stat_t meta_st;

    if (mwal_sys_fstat(meta_fd, &meta_st) != 0)
    {
        mwal_sys_close(meta_fd);
        free(wal_log->dir);
        free(wal_log);
        return MWAL_ERR_META_OPEN_FAIL;
    }

    int isNewMeta = (meta_st.st_size == 0);     /* checking if a file already exists */

    uint64_t meta_want = (uint64_t)options->user_meta_size + MWAL_META_SIZE;
    if ((uint64_t)meta_st.st_size < meta_want)
    {
        if (mwal_ftruncate(meta_fd, meta_want) < 0)
        {
            mwal_sys_close(meta_fd);
            free(wal_log->dir);
            free(wal_log);
            return MWAL_ERR_META_OPEN_FAIL;
        }
    }
     
    mwal_meta_t* _meta = (mwal_meta_t*)mwal_mmap_rw(meta_fd, options->user_meta_size + MWAL_META_SIZE);
    mwal_sys_close(meta_fd);

    if (_meta == NULL)
    {
        free(wal_log->dir);
        free(wal_log);
        return MWAL_ERR_META_OPEN_FAIL;
    }

    /* if the file fresh, we initialize fresh values */
    if (isNewMeta) { 
        memset(_meta, 0, meta_want);
        _meta->magic = MWAL_META_MAGIC;
        _meta->version = MWAL_FORMAT_VER;
        _meta->cksm_meta = mwal_meta_cksm(_meta);
    }
    else {
        /* if the file is already open we verify the meta first */
        /* if it fails meta is corrupted and function returns */
        int vrfy = mwal_meta_verify(_meta);

        if (vrfy < 0)
        {
            mwal_munmap(_meta, meta_want);
            free(wal_log->dir);
            free(wal_log);
            return vrfy;
        }
    }

    wal_log->meta = _meta;
    wal_log->options = *options;

    int err = open_wal_logfile(wal_log);
    
    if (err != 0)
    {
        mwal_munmap(wal_log->meta, options->user_meta_size + MWAL_META_SIZE);
        free(wal_log->dir);
        //free(wal_log->meta);
        free(wal_log);
        return err;
    }

    if (options->ring_cache_size > 0)
    {
        wal_log->ring_cache = calloc(options->ring_cache_size, sizeof(char));
        if (NULL == wal_log->ring_cache)
        {
            mwal_sys_close(wal_log->fd);
            mwal_munmap(wal_log->meta, options->user_meta_size + MWAL_META_SIZE);
            free(wal_log->dir);
            //free(wal_log->meta);
            free(wal_log);
            return MWAL_ERR_CALLOC_FAIL;
        }
        wal_log->ring_cache_idx = 0;
        wal_log->ring_cache_start_offset = _meta->log_end_offset;
    }

    *wal = wal_log;
    _meta->cksm_meta = mwal_meta_cksm(_meta); // added
    assert(mwal_meta_cksm(wal_log->meta) == _meta->cksm_meta);
    //free(_meta);  
    return 0;
}

void* mwal_user_meta(mwal_t* wal)
{
    if (wal ==NULL || wal->meta == NULL || wal->options.user_meta_size == 0)
    {
        return NULL;
    }
    char* meta = (char*)wal->meta;
    return meta + MWAL_META_SIZE;
}

int mwal_append(mwal_t* wal, const void* log, size_t loglen)
{
    if (wal == NULL || wal->meta == NULL || (log == NULL && loglen > 0))
    {
        return MWAL_ERR_INVALID_ARG;
    }

    if (loglen == 0)
    {
        return 0;
    }

    if (wal->options.max_file_size == 0)
    {
        return MWAL_ERR_INVALID_ARG;
    }

    /* checking meta is not corrupted before inserting */
    if (mwal_meta_verify(wal->meta) < 0) {
        printf("%d.\n", mwal_meta_verify(wal->meta));
        return MWAL_ERR_CORRUPT_META;
    }

    const char* p = (const char*)log;
    size_t write_len = loglen;

    while (write_len)
    {
        size_t thislen = wal->options.max_file_size - wal->meta->log_file_pos;

        if (thislen > write_len) {
            thislen = write_len;
        }

        unsigned int chunk = (thislen > (size_t)INT_MAX) ? (unsigned int)INT_MAX : (unsigned int)thislen; /* addition */
            
        int written = mwal_sys_write(wal->fd, p, chunk);

        if (written <= 0)
        {
            return (written < 0) ? written : -1;
        }

        /* Advance by actual bytes written to safely handle partial/short writes */
        size_t n = (size_t)written;
        wal->meta->log_file_pos += n;

        if (wal->meta->log_file_pos == wal->options.max_file_size)
        {
            wal->meta->log_file_pos = 0;
            mwal_sys_lseek(wal->fd, 0, SEEK_SET);
        }

        write_len -= n;
        p += n;
    }

    wal->meta->log_end_offset += loglen;

    if (wal->meta->log_end_offset - wal->meta->log_start_offset >= (wal->options.max_file_size))
    {
        wal->meta->log_start_offset = wal->meta->log_end_offset - wal->options.max_file_size;
    }

    if (wal->options.cksm_func != NULL)
    {
        wal->meta->cksm = wal->options.cksm_func(wal->meta->cksm, (const unsigned char*)log, loglen);
    }

    ///* checking meta is not corrupted before inserting */
    //if (mwal_meta_verify(wal->meta) < 0) {
    //    printf("%d.\n", mwal_meta_verify(wal->meta));
    //    return MWAL_ERR_CORRUPT_META;
    //}

    if (wal->ring_cache != NULL)
    {
        size_t len = loglen;
        p = (const char*)log;
       
        while (len)
        {
            size_t thislen = wal->options.ring_cache_size - wal->ring_cache_idx;
            if (thislen > len) {
                thislen = len;
            }
                
            memcpy(wal->ring_cache + wal->ring_cache_idx, p, thislen);
            wal->ring_cache_idx += thislen;

            if (wal->ring_cache_idx == wal->options.ring_cache_size)
            {
                wal->ring_cache_idx = 0;
            }
            len -= thislen;
            p += thislen;
        }


        if (wal->meta->log_end_offset - wal->ring_cache_start_offset >= (wal->options.ring_cache_size))
        {
            wal->ring_cache_start_offset = wal->meta->log_end_offset - wal->options.ring_cache_size;
        }
    }

    wal->meta->cksm_meta = mwal_meta_cksm(wal->meta);
    return 0;
}

int mwal_sync(mwal_t* wal)
{
    if (wal == NULL || wal->fd < 0)
    {
        return MWAL_ERR_INVALID_ARG;
    }

    if (mwal_sys_fdatasync(wal->fd) < 0) {
        return -1;
    }
    
    return 0;
}

int mwal_sync_meta(mwal_t* wal)
{
    if (wal == NULL || wal->meta == NULL)
    {
        return MWAL_ERR_INVALID_ARG;
    }
    
    if (mwal_msync(wal->meta, wal->options.user_meta_size + MWAL_META_SIZE) < 0) {
        return -1;
    }

    return 0;
}

int mwal_replay(mwal_t* wal, size_t offset, int64_t limit_len, mwal_replay_logfunc func, void* data)
{
    if (wal == NULL || wal->meta == NULL || func == NULL)
    {
        return MWAL_ERR_INVALID_ARG;
    }

    if (offset < wal->meta->log_start_offset || offset > wal->meta->log_end_offset)
    {
        return MWAL_ERR_INVALID_OFFSET;
    }

    /* checking meta file isn't corrupted */
    int vrfy = mwal_meta_verify(wal->meta);

    if (vrfy < 0) {
        return vrfy;
    }

    size_t total = wal->meta->log_end_offset - offset;
    wal->last_replay_time = time(NULL);

    if (limit_len > 0 && (uint64_t)limit_len < total)
    {
        total = (size_t)limit_len;
    }

    /* if nothing to reply */
    if (total == 0)
    {
        return 0;
    }

    size_t data_len = wal->meta->log_end_offset - offset;

    if (wal->ring_cache != NULL)
    {
        if (offset >= wal->ring_cache_start_offset)
        {
            //size_t cache_end_idx = wal->ring_cache_idx; /* flag */

            if (wal->ring_cache_idx >= data_len)
            {
                func(wal->ring_cache + wal->ring_cache_idx - data_len, total, data);
            }
            else
            {
                size_t start_pos = wal->options.ring_cache_size - data_len + wal->ring_cache_idx;

                if (total <= wal->options.ring_cache_size - start_pos)
                {
                    func(wal->ring_cache + start_pos, total, data);
                }
                else
                {
                    size_t tlen = wal->options.ring_cache_size - start_pos;
                    size_t hlen = start_pos + total - wal->options.ring_cache_size;
                    size_t consumed = func(wal->ring_cache + start_pos, tlen, data);

                    if (tlen == consumed)
                    {
                        func(wal->ring_cache, hlen, data);
                    }

                    /* if tlen is less then consumed, there will be underflow */
                    else if (consumed > tlen) {
                        return MWAL_ERR_INVALID_ARG;
                    }

                    else
                    {
                        size_t rem_len = tlen - consumed + hlen;
                        char* tmp = (char*)calloc(rem_len, sizeof(char));
                        //char* tmp = (char*)malloc(tlen - consumed + hlen);

                        if (tmp == NULL)
                        {
                            return MWAL_ERR_CALLOC_FAIL;
                        }

                        memcpy(tmp, wal->ring_cache + start_pos + consumed, tlen - consumed);
                        memcpy(tmp + tlen - consumed, wal->ring_cache, hlen);
                        func(tmp, rem_len, data);
                        free(tmp);
                    }
                }
            }
            return 0;
        }
    }

    if (wal->mmap_buf == NULL)
    {
        wal->mmap_buf = (char*)mwal_mmap_ro(wal->fd, wal->options.max_file_size);
        //wal->mmap_buf = (char*)mmap(NULL, wal->options.max_file_size, PROT_READ, MAP_SHARED, wal->fd, 0);

        if (wal->mmap_buf == NULL) {
            return MWAL_ERR_LOG_OPEN_FAIL;
        }
    }

    size_t start_pos = wal->meta->log_file_pos;

    if (wal->meta->log_file_pos >= data_len)
    {
        start_pos = wal->meta->log_file_pos - data_len;
    }
    else
    {
        start_pos = wal->options.max_file_size - data_len + wal->meta->log_file_pos;
    }

    if ((start_pos + total) <= wal->options.max_file_size)
    {
        func((char*)wal->mmap_buf + start_pos, total, data);
    }
    else
    {
        size_t tlen = wal->options.max_file_size - start_pos;
        size_t consumed = func((char*)wal->mmap_buf + start_pos, tlen, data);
        size_t hlen = total + start_pos - wal->options.max_file_size;

        if (consumed == tlen)
        {
            func(wal->mmap_buf, hlen, data);
        }
        else
        {
            size_t rem_len = tlen - consumed + hlen;
            char* tmp = (char*)calloc(rem_len, sizeof(char));
            //char* tmp = (char*)malloc(tlen - consumed + hlen);

            if (tmp == NULL)
            {
                return MWAL_ERR_CALLOC_FAIL;
            }

            memcpy(tmp, (char*)wal->mmap_buf + start_pos + consumed, tlen - consumed);
            memcpy(tmp + tlen - consumed, wal->mmap_buf, hlen);

            func(tmp, tlen - consumed + hlen, data);
            free(tmp);
        }
    }

    return 0;
}

int mwal_clear_replay_cache(mwal_t* wal)
{
    if (wal == NULL)
    {
        return MWAL_ERR_INVALID_ARG;
    }
    if (wal->mmap_buf != NULL)
    {
        mwal_munmap(wal->mmap_buf, wal->options.max_file_size);
        wal->mmap_buf = NULL;
        return 1;
    }

    return 0;
}

int mwal_reset(mwal_t* wal, size_t offset, uint64_t cksm)
{
    if (wal == NULL || wal->meta == NULL)
    {
        return MWAL_ERR_INVALID_ARG;
    }

    mwal_clear_replay_cache(wal);

    wal->meta->log_start_offset = offset;
    wal->meta->log_end_offset = offset;
    wal->meta->log_file_pos = 0;
    wal->meta->cksm = cksm;

    if (wal->ring_cache != NULL)
    {
        wal->ring_cache_start_offset = offset;
        wal->ring_cache_idx = 0;
    }

    if (wal->fd != -1)
    {
        mwal_sys_lseek(wal->fd, wal->meta->log_file_pos, SEEK_SET);
    }

    wal->meta->cksm_meta = mwal_meta_cksm(wal->meta);
    return 0;
}

uint64_t mwal_cksm(mwal_t* wal)
{
    return wal->meta->cksm;
}

size_t mwal_start_offset(mwal_t* wal)
{
    return wal->meta->log_start_offset;
}

size_t mwal_end_offset(mwal_t* wal)
{
    return wal->meta->log_end_offset;
}

int mwal_close(mwal_t* wal)
{
    if (wal == NULL)
    {
        return -1;
    }

    mwal_clear_replay_cache(wal);

    if (-1 != wal->fd)
    {
        mwal_sys_close(wal->fd);
        wal->fd = -1;
    }
    if (NULL != wal->ring_cache)
    {
        free(wal->ring_cache);
    }
    if (NULL != wal->meta)
    {
        mwal_munmap(wal->meta, wal->options.user_meta_size + MWAL_META_SIZE);
    }
    //mwal_clear_replay_cache(wal);
    free(wal->dir);
    //free(wal->meta);
    free(wal);
    return 0;
}

int mwal_dump_ring_cache(mwal_t* wal, const char* file)
{
    if (NULL == wal || NULL == wal->ring_cache || NULL == file)
    {
        return -1;
    }
    int mode = MWAL_O_CREAT | MWAL_O_RDWR, permission = MWAL_PERM_RW;
    int fd = mwal_sys_open(file, mode, permission);

    if (fd < 0)
    {
        return -1;
    }

    const char* p = wal->ring_cache;
    size_t remaining = wal->options.ring_cache_size;

    while (remaining > 0) {
        unsigned int chunk = (remaining > (size_t)INT_MAX) ? (unsigned int)INT_MAX : (unsigned int)remaining;
        int written = mwal_sys_write(fd, p, chunk);

        if (written <= 0)
        { 
            mwal_sys_close(fd);
            return -1;
        }

        p += (size_t)written;
        remaining -= (size_t)written;
    }
    //write(fd, wal->ring_cache, wal->options.ring_cache_size);
    mwal_sys_close(fd);
    return 0;
}
