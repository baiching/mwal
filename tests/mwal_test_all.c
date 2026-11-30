#include <stdio.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "mwal.h"

#if defined(_WIN32)
#include <direct.h>
#include <io.h>
#define make_dir(p)  _mkdir(p)
#define file_exists(p) (_access((p), 0) == 0)
#else
#include <sys/stat.h>
#include <unistd.h>
#define make_dir(p)  mkdir((p), 0755)
#define file_exists(p) (access((p), F_OK) == 0)
#endif

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("[FAIL] %s (line %d): %s\n", __func__, __LINE__, (msg)); \
        exit(1); \
    } \
} while (0)

/* Rolling FNV-1a 64-bit checksum */
static uint64_t rolling_fnv1a(uint64_t cksm, const unsigned char* log, uint64_t len)
{
    if (cksm == 0) cksm = 14695981039346656037ULL;
    for (uint64_t i = 0; i < len; ++i)
    {
        cksm ^= log[i];
        cksm *= 1099511628211ULL;
    }
    return cksm;
}

typedef struct {
    uint8_t* buf;
    size_t   len;
    size_t   cap;
} ReplayCollector;

static size_t collect_replay(const void* log, size_t loglen, void* data)
{
    ReplayCollector* ctx = (ReplayCollector*)data;
    CHECK(ctx->len + loglen <= ctx->cap, "Replay buffer overflow");
    memcpy(ctx->buf + ctx->len, log, loglen);
    ctx->len += loglen;
    return loglen;
}

static void clean_test_files(const char* dir)
{
    char path[512];                 /* FIX #1: was `char path;` */
    const char* files[] = {
        "mwal.meta", "swal.log", "mwal.log",
        "custom.mwal.meta", "custom.swal.log", "custom.mwal.log",
        "ring_dump.bin"
    };
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++)
    {
        snprintf(path, sizeof(path), "%s/%s", dir, files[i]);
        remove(path);
    }
}

/* =========================================================================
 * Test 1: Null Guards, Invalid Arguments, and Missing File Errors
 * ========================================================================= */
static void test_error_handling_and_guards(void)
{
    const char* dir = "./test_holes";
    make_dir(dir);
    clean_test_files(dir);

    mwal_t* wal = NULL;
    mwal_options_t* opts = mwal_options_create();
    CHECK(opts != NULL, "mwal_options_create failed");

    CHECK(mwal_open(NULL, opts, &wal) == MWAL_ERR_INVALID_ARG, "Expected invalid arg for NULL dir");
    CHECK(mwal_open(dir, NULL, &wal) == MWAL_ERR_INVALID_ARG, "Expected invalid arg for NULL options");
    CHECK(mwal_open(dir, opts, NULL) == MWAL_ERR_INVALID_ARG, "Expected invalid arg for NULL wal out");
    CHECK(mwal_user_meta(NULL) == NULL, "Expected NULL user_meta for NULL wal");
    CHECK(mwal_append(NULL, "abc", 3) == MWAL_ERR_INVALID_ARG, "Expected invalid arg for NULL wal append");
    CHECK(mwal_sync(NULL) < 0, "Expected error for NULL wal sync");
    CHECK(mwal_sync_meta(NULL) < 0, "Expected error for NULL wal sync_meta");
    CHECK(mwal_clear_replay_cache(NULL) == MWAL_ERR_INVALID_ARG, "Expected invalid arg for NULL clear_replay_cache");
    CHECK(mwal_reset(NULL, 0, 0) == MWAL_ERR_INVALID_ARG, "Expected invalid arg for NULL reset");
    CHECK(mwal_close(NULL) < 0, "Expected error for NULL close");
    CHECK(mwal_dump_ring_cache(NULL, "out.bin") < 0, "Expected error for NULL dump_ring_cache");

    opts->create_ifNotExist = 0;
    CHECK(mwal_open(dir, opts, &wal) == MWAL_ERR_META_OPEN_FAIL, "Expected open failure when create_ifNotExist=0");

    opts->create_ifNotExist = 1;
    opts->user_meta_size = 0;
    CHECK(mwal_open(dir, opts, &wal) == 0, "mwal_open failed");
    CHECK(mwal_user_meta(wal) == NULL, "Expected NULL user_meta when user_meta_size=0");
    CHECK(mwal_append(wal, NULL, 5) == MWAL_ERR_INVALID_ARG, "Expected invalid arg for NULL log with len > 0");
    CHECK(mwal_append(wal, NULL, 0) == 0, "Expected 0-byte append to succeed as no-op");

    /* FIX #5: dummy must be an array (or use &dummy) */
    uint8_t dummy[1];
    ReplayCollector ctx = { .buf = dummy, .len = 0, .cap = sizeof(dummy) };
    CHECK(mwal_replay(wal, 1, -1, collect_replay, &ctx) < 0, "Expected error for offset > end_offset");

    opts->ring_cache_size = 0;
    mwal_close(wal);
    clean_test_files(dir);

    CHECK(mwal_open(dir, opts, &wal) == 0, "mwal_open failed with ring_cache_size=0");
    CHECK(mwal_dump_ring_cache(wal, "./test_holes/ring_dump.bin") < 0, "Expected error dumping disabled ring cache");

    mwal_close(wal);
    mwal_options_destroy(opts);
    clean_test_files(dir);
    printf("[PASS] test_error_handling_and_guards\n");
}

/* =========================================================================
 * Test 2: User Metadata, Prefix Naming, Checksum, Reset, and Replay Cache
 * ========================================================================= */
static void test_features_and_persistence(void)
{
    const char* dir = "./test_holes";
    make_dir(dir);
    clean_test_files(dir);

    mwal_options_t* opts = mwal_options_create();
    opts->create_ifNotExist = 1;
    opts->max_file_size = 512;
    opts->user_meta_size = 128;
    opts->ring_cache_size = 1024;
    opts->cksm_func = rolling_fnv1a;
    opts->log_prefix = "custom";

    mwal_t* wal = NULL;
    CHECK(mwal_open(dir, opts, &wal) == 0, "Failed to open WAL with custom options");
    CHECK(file_exists("./test_holes/custom.mwal.meta"), "Custom meta file missing");

    char* umeta = (char*)mwal_user_meta(wal);
    CHECK(umeta != NULL, "Expected valid user_meta pointer");
    strcpy(umeta, "snapshot_id=42;term=7");
    CHECK(mwal_sync_meta(wal) == 0, "mwal_sync_meta failed");

    const char* msg1 = "hello_wal_";
    const char* msg2 = "second_entry";
    uint64_t expected_cksm = 0;

    CHECK(mwal_append(wal, msg1, strlen(msg1)) == 0, "append msg1 failed");
    expected_cksm = rolling_fnv1a(expected_cksm, (const unsigned char*)msg1, strlen(msg1));

    CHECK(mwal_append(wal, msg2, strlen(msg2)) == 0, "append msg2 failed");
    expected_cksm = rolling_fnv1a(expected_cksm, (const unsigned char*)msg2, strlen(msg2));

    CHECK(mwal_cksm(wal) == expected_cksm, "Checksum mismatch after appends");
    CHECK(mwal_start_offset(wal) == 0, "Expected start_offset == 0");
    CHECK(mwal_end_offset(wal) == strlen(msg1) + strlen(msg2), "Unexpected end_offset");

    const char* dump_path = "./test_holes/ring_dump.bin";
    CHECK(mwal_dump_ring_cache(wal, dump_path) == 0, "mwal_dump_ring_cache failed");
    CHECK(file_exists(dump_path), "Ring dump file was not created");

    CHECK(mwal_sync(wal) == 0, "mwal_sync failed");
    CHECK(mwal_close(wal) == 0, "mwal_close failed");
    wal = NULL;

    CHECK(mwal_open(dir, opts, &wal) == 0, "Reopen failed");
    CHECK(strcmp((char*)mwal_user_meta(wal), "snapshot_id=42;term=7") == 0, "User metadata did not persist");
    CHECK(mwal_cksm(wal) == expected_cksm, "Checksum did not persist across reopen");

    /* FIX #6: `out` must hold "hello" (5 bytes) */
    uint8_t out[8];
    ReplayCollector ctx = { .buf = out, .len = 0, .cap = sizeof(out) };
    CHECK(mwal_replay(wal, 0, 5, collect_replay, &ctx) == 0, "Bounded replay failed");
    CHECK(ctx.len == 5 && memcmp(out, "hello", 5) == 0, "Bounded replay content mismatch");

    CHECK(mwal_clear_replay_cache(wal) == 1, "Expected clear_replay_cache to unmap active buffer");
    CHECK(mwal_clear_replay_cache(wal) == 0, "Expected second clear_replay_cache to return 0");

    CHECK(mwal_reset(wal, 5000, 0xDEADBEEFCAFEBABEULL) == 0, "mwal_reset failed");
    CHECK(mwal_start_offset(wal) == 5000, "start_offset not updated on reset");
    CHECK(mwal_end_offset(wal) == 5000, "end_offset not updated on reset");
    CHECK(mwal_cksm(wal) == 0xDEADBEEFCAFEBABEULL, "cksm not updated on reset");

    ctx.len = 0;
    CHECK(mwal_replay(wal, 0, -1, collect_replay, &ctx) < 0, "Expected error replaying truncated offset");

    mwal_close(wal);
    mwal_options_destroy(opts);
    clean_test_files(dir);
    printf("[PASS] test_features_and_persistence\n");
}

/* =========================================================================
 * Test 3: 10,000-Step Stateful Torture Simulation (Append, Replay, Reset, Reopen)
 * ========================================================================= */
static void test_stateful_torture_simulation(void)
{
    const char* dir = "./test_holes";
    make_dir(dir);
    clean_test_files(dir);

    const size_t max_file_size = 512;
    const size_t ring_cache_size = 256;

    mwal_options_t* opts = mwal_options_create();
    opts->create_ifNotExist = 1;
    opts->max_file_size = max_file_size;
    opts->ring_cache_size = ring_cache_size;
    opts->cksm_func = rolling_fnv1a;

    mwal_t* wal = NULL;
    CHECK(mwal_open(dir, opts, &wal) == 0, "Torture open failed");

    /* FIX #7, #8, #9: these must all be arrays */
    uint8_t model[512];             /* circular buffer of size max_file_size */
    uint8_t scratch[128];           /* max append = 120 bytes */
    size_t  model_head = 0, model_len = 0, base_off = 0;
    uint64_t expected_cksm = 0;

    srand(1337);

    for (int step = 0; step < 10000; step++)
    {
        int op = rand() % 10;

        if (op <= 4) /* 50%: APPEND 1..120 random bytes */
        {
            size_t len = (size_t)(rand() % 120) + 1;
            for (size_t k = 0; k < len; k++) scratch[k] = (uint8_t)(rand() & 0xFF);

            CHECK(mwal_append(wal, scratch, len) == 0, "Append failed");
            expected_cksm = rolling_fnv1a(expected_cksm, scratch, len);

            for (size_t k = 0; k < len; k++)
            {
                if (model_len < max_file_size)
                {
                    model[(model_head + model_len++) % max_file_size] = scratch[k];
                }
                else               /* FIX #2: removed stray "Use code with caution." */
                {
                    model[model_head] = scratch[k];
                    model_head = (model_head + 1) % max_file_size;
                    base_off++;
                }
            }
            CHECK(mwal_start_offset(wal) == base_off, "start_offset drift");
            CHECK(mwal_end_offset(wal) == base_off + model_len, "end_offset drift");
            CHECK(mwal_cksm(wal) == expected_cksm, "cksm drift");
        }
        else if (op <= 7 && model_len > 0) /* 30%: REPLAY with random offset & limit_len */
        {
            size_t rel_off = (size_t)rand() % model_len;
            size_t max_avail = model_len - rel_off;
            int64_t limit = (rand() % 2 == 0) ? -1 : (int64_t)((size_t)rand() % (max_avail + 1));
            size_t want = (limit < 0) ? max_avail : (size_t)limit;
            uint8_t out[512];       /* FIX #9 */
            ReplayCollector ctx = { .buf = out, .len = 0, .cap = sizeof(out) };
            CHECK(mwal_replay(wal, base_off + rel_off, limit, collect_replay, &ctx) == 0, "Replay failed");
            CHECK(ctx.len == want, "Replay length mismatch");
            for (size_t k = 0; k < want; k++)
            {
                uint8_t exp_b = model[(model_head + rel_off + k) % max_file_size];
                CHECK(out[k] == exp_b, "Replay byte corruption");
            }
        }
        else if (op == 8) /* FIX #3: was 10%: SYNC + CLOSE + REOPEN  */
        {
            CHECK(mwal_sync(wal) == 0, "Sync failed");
            CHECK(mwal_sync_meta(wal) == 0, "Sync meta failed");
            CHECK(mwal_close(wal) == 0, "Close failed");
            CHECK(mwal_open(dir, opts, &wal) == 0, "Reopen failed");
            CHECK(mwal_cksm(wal) == expected_cksm, "Checksum lost on reopen");
        }
        else if (op == 9 && (rand() % 5 == 0)) /* FIX #4: was `/ 2%: RESET checkpoint */
        {
            size_t new_off = base_off + model_len;
            CHECK(mwal_reset(wal, new_off, expected_cksm) == 0, "Reset failed");
            model_head = 0;
            model_len = 0;
            base_off = new_off;
        }
    }
    mwal_close(wal);
    mwal_options_destroy(opts);
    clean_test_files(dir);
    printf("[PASS] test_stateful_torture_simulation (10,000 steps)\n");
}

int main(void)
{
    test_error_handling_and_guards();
    test_features_and_persistence();
    test_stateful_torture_simulation();
    printf("\nALL MWAL TESTS PASSED!\n");
    return 0;
}