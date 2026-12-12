#include <stdio.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "mwal.h"

#if defined(_WIN32)
#include <direct.h>
#define make_dir(p) _mkdir(p)
#else
#include <sys/stat.h>
#define make_dir(p) mkdir((p), 0755)
#endif

static size_t test_replay_logfunc(const void* log, size_t loglen, void* data)
{
    (void)log;
    (void)data;
    printf("### log len %zu\n", loglen);
    return loglen; /* Return bytes consumed */
}

typedef struct {
    uint8_t* buf;
    size_t   len;
    size_t   cap;
} ReplayCollector;

static size_t collect_replay(const void* log, size_t loglen, void* data)
{
    ReplayCollector* ctx = (ReplayCollector*)data;
    if (ctx->len + loglen > ctx->cap)
    {
        printf("Buffer overflow in collect_replay!\n");
        exit(1);
    }

    memcpy(ctx->buf + ctx->len, log, loglen);
    ctx->len += loglen;
    return loglen;
}

static void run_random_torture_test(void)
{
    const char* dir = "./torture_logs";
    make_dir(dir);

    /* Wipe leftover files from previous runs so offsets always start cleanly at 0 */
    remove("./torture_logs/mwal.meta");
    remove("./torture_logs/swal.log");
    remove("./torture_logs/mwal.log");

    const size_t max_file_size = 512;
    const size_t ring_cache_size = 256;

    mwal_options_t* opts = mwal_options_create();
    opts->create_ifNotExist = 1;
    opts->max_file_size = max_file_size;
    opts->ring_cache_size = ring_cache_size;

    mwal_t* wal = NULL;
    if (mwal_open(dir, opts, &wal) != 0)
    {
        printf("Torture open failed\n");
        exit(1);
    }

    uint8_t model[512];
    size_t model_head = 0, model_len = 0, base_off = 0;
    uint8_t scratch[128];

    srand(42);

    for (int step = 0; step < 5000; step++)
    {
        int op = rand() % 4;

        if (op == 0 || op == 1) /* APPEND 1..100 random bytes */
        {
            size_t len = (size_t)(rand() % 100) + 1;
            for (size_t k = 0; k < len; k++) scratch[k] = (uint8_t)(rand() & 0xFF);

            if (mwal_append(wal, scratch, len) != 0) { printf("Append failed at %d\n", step); exit(1); }

            for (size_t k = 0; k < len; k++)
            {
                if (model_len < max_file_size)
                {
                    model[(model_head + model_len++) % max_file_size] = scratch[k];
                }
                else
                {
                    model[model_head] = scratch[k];
                    model_head = (model_head + 1) % max_file_size;
                    base_off++;
                }
            }
        }
        else if (op == 2 && model_len > 0) /* REPLAY & verify byte-for-byte */
        {
            size_t rel_off = (size_t)rand() % model_len;
            size_t want = model_len - rel_off;
            uint8_t out[512];
            ReplayCollector ctx = { .buf = out, .len = 0, .cap = sizeof(out) };

            if (mwal_replay(wal, base_off + rel_off, -1, collect_replay, &ctx) != 0 || ctx.len != want)
            {
                printf("Replay mismatch at step %d (got %zu, want %zu)\n", step, ctx.len, want);
                exit(1);
            }
            for (size_t k = 0; k < want; k++)
            {
                if (out[k] != model[(model_head + rel_off + k) % max_file_size])
                {
                    printf("Data corruption at step %d byte %zu\n", step, k);
                    exit(1);
                }
            }
        }
        else if (op == 3) /* SYNC + CLOSE + REOPEN */
        {
            mwal_sync(wal);
            mwal_sync_meta(wal);
            mwal_close(wal);
            if (mwal_open(dir, opts, &wal) != 0) { printf("Reopen failed at %d\n", step); exit(1); }
        }
    }

    mwal_close(wal);
    mwal_options_destroy(opts);
    printf("5,000 random torture steps passed!\n");
}

int main(void)
{
    make_dir("./logs"); /* Ensure target directory exists before mwal_open */

    mwal_options_t* options = mwal_options_create();
    if (options == NULL)
    {
        printf("Failed to create options\n");
        
        return 1;
    }

    mwal_t* wal = NULL;
    int ret = mwal_open("./logs", options, &wal);
    if (ret != 0)
    {
        printf("mwal_open failed with error: %d\n", ret);
        mwal_options_destroy(options);
        return 1;
    }

    for (int i = 0; i < 100000; i++)
    {
        char tmp[1024];
        int len = snprintf(tmp, sizeof(tmp), "set %010d %010d", i, i);
        if (mwal_append(wal, tmp, (size_t)len) < 0)
        {
            printf("mwal_append failed at i=%d\n", i);
            break;
        }
    }

    mwal_sync(wal);
    mwal_sync_meta(wal);

    printf("--- Replay from 0 ---\n");
    mwal_replay(wal, 0, -1, test_replay_logfunc, NULL);

    printf("--- Replay from 1000 ---\n");
    mwal_replay(wal, 1000, -1, test_replay_logfunc, NULL);

    mwal_close(wal);
    mwal_options_destroy(options);

    run_random_torture_test();
    return 0;
}
