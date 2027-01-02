#!/usr/bin/env python3
"""Host ASan+UBSan and TSan concurrency, fault-injection, latency, and mutation tests for Issue #111."""

from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
DRIVER = ROOT / "tools/userland-driver"
STORE_H = DRIVER / "annibalemetal_prewarm_store.h"
POLICY_H = DRIVER / "annibalemetal_prewarm_policy.h"

HARNESS = r'''
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "annibalemetal_prewarm_store.h"

enum hook_mode {
    HOOK_NONE = 0,
    HOOK_PAUSE_MT_ENTRY_READ,
    HOOK_PAUSE_MP_ENTRY_READ,
    HOOK_PAUSE_MT_LSTAT_NTH_MATCH,
    HOOK_FAIL_READDIR_N,
    HOOK_FAIL_LSTAT_N,
    HOOK_FAIL_READ_ENTRY_N,
    HOOK_THROTTLE_ENTRY_READ,
};

static int g_hook_mode = HOOK_NONE;
static unsigned g_hook_target_n = 0;
static unsigned g_readdir_calls = 0;
static unsigned g_lstat_calls = 0;
static unsigned g_entry_read_calls = 0;
static unsigned g_throttle_us = 0;
static char g_pause_match[PATH_MAX];

static pthread_mutex_t g_gate_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_gate_cv = PTHREAD_COND_INITIALIZER;
static bool g_prune_paused = false;
static bool g_prune_can_resume = false;

static int g_mp_notify_fd = -1;
static int g_mp_wait_fd = -1;

static struct dirent *hooked_readdir(DIR *d) {
    int mode = __atomic_load_n(&g_hook_mode, __ATOMIC_ACQUIRE);
    if (mode == HOOK_FAIL_READDIR_N) {
        unsigned n = __atomic_add_fetch(&g_readdir_calls, 1u, __ATOMIC_ACQ_REL);
        if (n == g_hook_target_n) {
            errno = EIO;
            return NULL;
        }
    }
    return readdir(d);
}

static int hooked_lstat(const char *path, struct stat *st) {
    int mode = __atomic_load_n(&g_hook_mode, __ATOMIC_ACQUIRE);
    if (mode == HOOK_FAIL_LSTAT_N) {
        unsigned n = __atomic_add_fetch(&g_lstat_calls, 1u, __ATOMIC_ACQ_REL);
        if (n == g_hook_target_n) {
            errno = EIO;
            return -1;
        }
    }
    int rc = lstat(path, st);
    if (mode == HOOK_PAUSE_MT_LSTAT_NTH_MATCH && g_pause_match[0] != '\0' &&
        strcmp(path, g_pause_match) == 0) {
        unsigned n = __atomic_add_fetch(&g_lstat_calls, 1u, __ATOMIC_ACQ_REL);
        if (n == g_hook_target_n) {
            pthread_mutex_lock(&g_gate_mu);
            if (!g_prune_paused) {
                g_prune_paused = true;
                pthread_cond_broadcast(&g_gate_cv);
                while (!g_prune_can_resume) {
                    pthread_cond_wait(&g_gate_cv, &g_gate_mu);
                }
            }
            pthread_mutex_unlock(&g_gate_mu);
        }
    }
    return rc;
}

static bool hooked_read_file(const char *path, size_t max_bytes, uint8_t **out_buf, size_t *out_len) {
    int mode = __atomic_load_n(&g_hook_mode, __ATOMIC_ACQUIRE);
    if (strstr(path, "/entries/") != NULL) {
        unsigned n = __atomic_add_fetch(&g_entry_read_calls, 1u, __ATOMIC_ACQ_REL);
        if (mode == HOOK_FAIL_READ_ENTRY_N && n == g_hook_target_n) {
            errno = EIO;
            return false;
        }
        if (mode == HOOK_PAUSE_MT_ENTRY_READ && g_pause_match[0] != '\0' &&
            strcmp(path, g_pause_match) == 0) {
            pthread_mutex_lock(&g_gate_mu);
            if (!g_prune_paused) {
                g_prune_paused = true;
                pthread_cond_broadcast(&g_gate_cv);
                while (!g_prune_can_resume) {
                    pthread_cond_wait(&g_gate_cv, &g_gate_mu);
                }
            }
            pthread_mutex_unlock(&g_gate_mu);
        } else if (mode == HOOK_PAUSE_MP_ENTRY_READ && g_pause_match[0] != '\0' &&
            strcmp(path, g_pause_match) == 0) {
            char tok = 'P';
            assert(write(g_mp_notify_fd, &tok, 1) == 1);
            char ack = 0;
            assert(read(g_mp_wait_fd, &ack, 1) == 1 && ack == 'R');
        } else if (mode == HOOK_THROTTLE_ENTRY_READ) {
            if (n == g_hook_target_n) {
                pthread_mutex_lock(&g_gate_mu);
                g_prune_paused = true;
                pthread_cond_broadcast(&g_gate_cv);
                pthread_mutex_unlock(&g_gate_mu);
            }
            usleep(g_throttle_us);
        }
    }
    return rw_prewarm_read_file(path, max_bytes, out_buf, out_len);
}

#define readdir hooked_readdir
#define lstat hooked_lstat
#define rw_prewarm_read_file hooked_read_file
#include "annibalemetal_prewarm_policy.h"
#undef rw_prewarm_read_file
#undef lstat
#undef readdir

static void reset_hooks(void) {
    pthread_mutex_lock(&g_gate_mu);
    __atomic_store_n(&g_hook_mode, HOOK_NONE, __ATOMIC_RELEASE);
    g_hook_target_n = 0;
    __atomic_store_n(&g_readdir_calls, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_lstat_calls, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_entry_read_calls, 0u, __ATOMIC_RELEASE);
    g_throttle_us = 0;
    g_pause_match[0] = '\0';
    g_prune_paused = false;
    g_prune_can_resume = false;
    g_mp_notify_fd = -1;
    g_mp_wait_fd = -1;
    pthread_mutex_unlock(&g_gate_mu);
}

static bool file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

static void set_mtime(const char *path, time_t sec) {
    struct timeval tv[2] = { { sec, 0 }, { sec, 0 } };
    assert(utimes(path, tv) == 0);
}

static void make_key(const char *tag, uint8_t out[RW_PREWARM_SHA_BYTES]) {
    rw_prewarm_sha256(tag, strlen(tag), out);
}

static uint64_t monotonic_us(void) {
    struct timespec ts;
    assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

static void fill_pattern(uint8_t *buf, size_t len, uint8_t seed) {
    for (size_t i = 0; i < len; i++) {
        buf[i] = (uint8_t)(seed ^ (uint8_t)(i * 131u + 17u));
    }
}

static void blob_path_for(const char *root, const void *data, size_t len, char out[PATH_MAX]) {
    uint8_t sha[RW_PREWARM_SHA_BYTES];
    char hex[RW_PREWARM_HEX_LEN];
    rw_prewarm_sha256(data, len, sha);
    rw_prewarm_hex_encode(sha, hex);
    assert(snprintf(out, PATH_MAX, "%s/blobs/%s", root, hex) < PATH_MAX);
}

static void entry_path_for(const char *root, const char *prog, const char *tag, char out[PATH_MAX]) {
    uint8_t key[RW_PREWARM_SHA_BYTES];
    char hex[RW_PREWARM_HEX_LEN];
    make_key(tag, key);
    rw_prewarm_hex_encode(key, hex);
    assert(snprintf(out, PATH_MAX, "%s/entries/%s/%s", root, prog, hex) < PATH_MAX);
}

static void verify_entry_readable(const char *root, const char *prog, const char *tag,
                                  const uint8_t *exp_v, size_t exp_vlen,
                                  const uint8_t *exp_f, size_t exp_flen,
                                  const uint8_t *exp_node, size_t exp_nlen) {
    char ep[PATH_MAX];
    entry_path_for(root, prog, tag, ep);
    uint8_t *ebuf = NULL;
    size_t elen = 0;
    assert(rw_prewarm_read_file(ep, RW_PREWARM_MAX_ENTRY, &ebuf, &elen));
    struct rw_prewarm_entry parsed;
    assert(rw_prewarm_entry_parse_meta(ebuf, elen, sizeof(uint32_t), &parsed));
    assert(rw_prewarm_entry_load_blobs(root, &parsed));
    if (exp_vlen != 0) {
        assert(parsed.vair != NULL && parsed.vair_len == exp_vlen);
        assert(memcmp(parsed.vair, exp_v, exp_vlen) == 0);
    }
    if (exp_flen != 0) {
        assert(parsed.fair != NULL && parsed.fair_len == exp_flen);
        assert(memcmp(parsed.fair, exp_f, exp_flen) == 0);
    }
    if (exp_nlen != 0) {
        assert(parsed.num_linked == 1u && parsed.linked[0].num_nodes == 1u);
        assert(parsed.linked[0].nodes[0].bitcode != NULL);
        assert(parsed.linked[0].nodes[0].bitcode_size == exp_nlen);
        assert(memcmp(parsed.linked[0].nodes[0].bitcode, exp_node, exp_nlen) == 0);
    }
    rw_prewarm_entry_free(&parsed);
    free(ebuf);
}

static int run_child_publisher(const char *root, int wait_fd, int notify_fd) {
    char tok = 0;
    assert(read(wait_fd, &tok, 1) == 1 && tok == 'P');
    /* Cross-process flock probe must detect parent's active pruner. */
    assert(rw_prewarm_pruner_active(root));

    uint8_t blob_b[512], blob_blink[256], frag_new[320];
    fill_pattern(blob_b, sizeof(blob_b), 0x42u);
    fill_pattern(blob_blink, sizeof(blob_blink), 0x4Cu);
    fill_pattern(frag_new, sizeof(frag_new), 0x99u);
    uint32_t shape = 0x55aa1234u;
    uint8_t key_new[RW_PREWARM_SHA_BYTES];
    make_key("mp-entry-new", key_new);

    struct rw_prewarm_node_in node = {
        .function = "mp_helper",
        .bitcode = blob_blink,
        .size = sizeof(blob_blink),
    };
    struct rw_prewarm_linked_in linked = {
        .name = "mp_visible",
        .output = 1u,
        .nodes = &node,
        .num_nodes = 1u,
    };
    assert(rw_prewarm_entry_write(root, "AppProc", key_new,
        blob_b, sizeof(blob_b), "vs_reused",
        frag_new, sizeof(frag_new), "fs_new",
        &shape, sizeof(shape), &linked, 1u));

    char ack = 'R';
    assert(write(notify_fd, &ack, 1) == 1);
    return 0;
}

/* Criterion (a) part 1: Multi-process deterministic 4-step interleaving via fork+exec. */
static void test_multiprocess_4step_race(const char *self_exe, const char *root) {
    reset_hooks();
    assert(rw_prewarm_ensure_dirs(root, "SpringBoard"));

    uint8_t blob_a[384], blob_b[512], blob_blink[256], blob_c[448];
    fill_pattern(blob_a, sizeof(blob_a), 0x11u);
    fill_pattern(blob_b, sizeof(blob_b), 0x42u);
    fill_pattern(blob_blink, sizeof(blob_blink), 0x4Cu);
    fill_pattern(blob_c, sizeof(blob_c), 0x77u);
    uint32_t shape = 1u;

    uint8_t key_a[RW_PREWARM_SHA_BYTES], sha_tmp[RW_PREWARM_SHA_BYTES];
    make_key("mp-entry-A", key_a);
    assert(rw_prewarm_entry_write(root, "SpringBoard", key_a,
        blob_a, sizeof(blob_a), "vs_a", NULL, 0, NULL, &shape, sizeof(shape), NULL, 0));
    assert(rw_prewarm_blob_put(root, blob_b, sizeof(blob_b), sha_tmp));
    assert(rw_prewarm_blob_put(root, blob_blink, sizeof(blob_blink), sha_tmp));
    assert(rw_prewarm_blob_put(root, blob_c, sizeof(blob_c), sha_tmp));

    char bp_b[PATH_MAX], bp_blink[PATH_MAX], bp_c[PATH_MAX], ep_a[PATH_MAX];
    blob_path_for(root, blob_b, sizeof(blob_b), bp_b);
    blob_path_for(root, blob_blink, sizeof(blob_blink), bp_blink);
    blob_path_for(root, blob_c, sizeof(blob_c), bp_c);
    entry_path_for(root, "SpringBoard", "mp-entry-A", ep_a);

    time_t old_t = time(NULL) - 10 * 24 * 3600;
    set_mtime(bp_b, old_t);
    set_mtime(bp_blink, old_t);
    set_mtime(bp_c, old_t);

    int p_to_child[2], p_from_child[2];
    assert(pipe(p_to_child) == 0 && pipe(p_from_child) == 0);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(p_to_child[1]);
        close(p_from_child[0]);
        char rfd_s[16], wfd_s[16];
        snprintf(rfd_s, sizeof(rfd_s), "%d", p_to_child[0]);
        snprintf(wfd_s, sizeof(wfd_s), "%d", p_from_child[1]);
        execl(self_exe, self_exe, "--child-publish", root, rfd_s, wfd_s, (char *)NULL);
        _exit(127);
    }
    close(p_to_child[0]);
    close(p_from_child[1]);

    snprintf(g_pause_match, sizeof(g_pause_match), "%s", ep_a);
    g_mp_notify_fd = p_to_child[1];
    g_mp_wait_fd = p_from_child[0];
    __atomic_store_n(&g_hook_mode, HOOK_PAUSE_MP_ENTRY_READ, __ATOMIC_RELEASE);

    struct rw_prewarm_prune_stats ps = { 0 };
    assert(rw_prewarm_prune(root, NULL, &ps));
    reset_hooks();

    close(p_to_child[1]);
    close(p_from_child[0]);
    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    uint8_t frag_new[320];
    fill_pattern(frag_new, sizeof(frag_new), 0x99u);
    verify_entry_readable(root, "SpringBoard", "mp-entry-A", blob_a, sizeof(blob_a), NULL, 0, NULL, 0);
    verify_entry_readable(root, "AppProc", "mp-entry-new",
        blob_b, sizeof(blob_b), frag_new, sizeof(frag_new), blob_blink, sizeof(blob_blink));
    assert(file_exists(bp_b) && file_exists(bp_blink));
    assert(!file_exists(bp_c) && ps.stage1_orphans == 1u);
    assert(!rw_prewarm_pruner_active(root));
}

struct prune_thread_ctx {
    const char *root;
    struct rw_prewarm_limits lim;
    bool use_lim;
    struct rw_prewarm_prune_stats stats;
    bool ok;
    uint64_t elapsed_us;
};

static void *prune_thread_main(void *arg) {
    struct prune_thread_ctx *ctx = (struct prune_thread_ctx *)arg;
    uint64_t t0 = monotonic_us();
    ctx->ok = rw_prewarm_prune(ctx->root, ctx->use_lim ? &ctx->lim : NULL, &ctx->stats);
    ctx->elapsed_us = monotonic_us() - t0;
    return NULL;
}

static void wait_until_prune_paused(void) {
    pthread_mutex_lock(&g_gate_mu);
    while (!g_prune_paused) {
        pthread_cond_wait(&g_gate_cv, &g_gate_mu);
    }
    pthread_mutex_unlock(&g_gate_mu);
}

static void release_paused_prune(void) {
    pthread_mutex_lock(&g_gate_mu);
    g_prune_can_resume = true;
    pthread_cond_broadcast(&g_gate_cv);
    pthread_mutex_unlock(&g_gate_mu);
}

/* Criterion (a) part 2: Multi-thread deterministic 4-step interleaving across Stages 1, 2, and 3. */
static void test_multithread_4step_all_stages(const char *root) {
    /* 1. Stage 1 aged orphan reuse vs genuine expired orphan deletion. */
    char s1_root[PATH_MAX];
    snprintf(s1_root, sizeof(s1_root), "%s/s1", root);
    reset_hooks();
    uint8_t blob_a[384], blob_b[512], blob_c[448], frag_new[256];
    fill_pattern(blob_a, sizeof(blob_a), 0x21u);
    fill_pattern(blob_b, sizeof(blob_b), 0x22u);
    fill_pattern(blob_c, sizeof(blob_c), 0x23u);
    fill_pattern(frag_new, sizeof(frag_new), 0x24u);
    uint32_t shape = 9u;
    uint8_t ka[32], knew[32], sha_tmp[32];
    make_key("mt-s1-A", ka);
    make_key("mt-s1-new", knew);
    assert(rw_prewarm_entry_write(s1_root, "backboardd", ka,
        blob_a, sizeof(blob_a), "va", NULL, 0, NULL, &shape, sizeof(shape), NULL, 0));
    assert(rw_prewarm_blob_put(s1_root, blob_b, sizeof(blob_b), sha_tmp));
    assert(rw_prewarm_blob_put(s1_root, blob_c, sizeof(blob_c), sha_tmp));

    char bp_b[PATH_MAX], bp_c[PATH_MAX], ep_a[PATH_MAX];
    blob_path_for(s1_root, blob_b, sizeof(blob_b), bp_b);
    blob_path_for(s1_root, blob_c, sizeof(blob_c), bp_c);
    entry_path_for(s1_root, "backboardd", "mt-s1-A", ep_a);
    time_t old_t = time(NULL) - 9 * 24 * 3600;
    set_mtime(bp_b, old_t);
    set_mtime(bp_c, old_t);

    snprintf(g_pause_match, sizeof(g_pause_match), "%s", ep_a);
    __atomic_store_n(&g_hook_mode, HOOK_PAUSE_MT_ENTRY_READ, __ATOMIC_RELEASE);
    struct prune_thread_ctx pctx = { .root = s1_root, .use_lim = false };
    pthread_t th;
    assert(pthread_create(&th, NULL, prune_thread_main, &pctx) == 0);
    wait_until_prune_paused();

    assert(rw_prewarm_pruner_active(s1_root));
    assert(rw_prewarm_entry_write(s1_root, "SpringBoard", knew,
        blob_b, sizeof(blob_b), "vb", frag_new, sizeof(frag_new), "fn",
        &shape, sizeof(shape), NULL, 0));
    struct stat st_b;
    assert(stat(bp_b, &st_b) == 0 && st_b.st_mtime > old_t);

    release_paused_prune();
    assert(pthread_join(th, NULL) == 0);
    reset_hooks();
    assert(pctx.ok);
    verify_entry_readable(s1_root, "backboardd", "mt-s1-A", blob_a, sizeof(blob_a), NULL, 0, NULL, 0);
    verify_entry_readable(s1_root, "SpringBoard", "mt-s1-new",
        blob_b, sizeof(blob_b), frag_new, sizeof(frag_new), NULL, 0);
    assert(file_exists(bp_b) && !file_exists(bp_c) && pctx.stats.stage1_orphans == 1u);

    /* 2. Stage 2 same-second orphan reuse above high-water (tests sub-second bump invariant). */
    char s2_root[PATH_MAX];
    snprintf(s2_root, sizeof(s2_root), "%s/s2", root);
    uint8_t b_s2[1200], c_s2[1200];
    fill_pattern(b_s2, sizeof(b_s2), 0x31u);
    fill_pattern(c_s2, sizeof(c_s2), 0x32u);
    assert(rw_prewarm_entry_write(s2_root, "backboardd", ka,
        blob_a, sizeof(blob_a), "va", NULL, 0, NULL, &shape, sizeof(shape), NULL, 0));
    assert(rw_prewarm_blob_put(s2_root, b_s2, sizeof(b_s2), sha_tmp));
    assert(rw_prewarm_blob_put(s2_root, c_s2, sizeof(c_s2), sha_tmp));
    char bp_bs2[PATH_MAX], bp_cs2[PATH_MAX], ep_a2[PATH_MAX];
    blob_path_for(s2_root, b_s2, sizeof(b_s2), bp_bs2);
    blob_path_for(s2_root, c_s2, sizeof(c_s2), bp_cs2);
    entry_path_for(s2_root, "backboardd", "mt-s1-A", ep_a2);

    snprintf(g_pause_match, sizeof(g_pause_match), "%s", ep_a2);
    __atomic_store_n(&g_hook_mode, HOOK_PAUSE_MT_ENTRY_READ, __ATOMIC_RELEASE);
    struct prune_thread_ctx pctx2 = {
        .root = s2_root,
        .use_lim = true,
        .lim = {
            .high_water_bytes = 1800,
            .low_water_bytes = 1500,
            .orphan_old_sec = 86400,
            .recent_grace_sec = 0,
            .recent_grace_bytes = 0,
        },
    };
    assert(pthread_create(&th, NULL, prune_thread_main, &pctx2) == 0);
    wait_until_prune_paused();
    assert(rw_prewarm_entry_write(s2_root, "SpringBoard", knew,
        b_s2, sizeof(b_s2), "vb2", NULL, 0, NULL, &shape, sizeof(shape), NULL, 0));
    release_paused_prune();
    assert(pthread_join(th, NULL) == 0);
    reset_hooks();
    assert(pctx2.ok);
    verify_entry_readable(s2_root, "SpringBoard", "mt-s1-new", b_s2, sizeof(b_s2), NULL, 0, NULL, 0);
    assert(file_exists(bp_bs2) && !file_exists(bp_cs2) && pctx2.stats.stage2_orphans == 1u);

    /* 3. Stage 3 old-entry eviction where concurrent new entry reuses old entry's blob. */
    char s3_root[PATH_MAX];
    snprintf(s3_root, sizeof(s3_root), "%s/s3", root);
    uint8_t b_shared_s3[1200], b_only_old[1200], b_keep[1200];
    fill_pattern(b_shared_s3, sizeof(b_shared_s3), 0x51u);
    fill_pattern(b_only_old, sizeof(b_only_old), 0x52u);
    fill_pattern(b_keep, sizeof(b_keep), 0x53u);
    uint8_t k_old[32], k_keep[32], k_reuser[32];
    make_key("mt-s3-old", k_old);
    make_key("mt-s3-keep", k_keep);
    make_key("mt-s3-reuser", k_reuser);
    assert(rw_prewarm_entry_write(s3_root, "p1", k_old,
        b_shared_s3, sizeof(b_shared_s3), "vs", b_only_old, sizeof(b_only_old), "fo",
        &shape, sizeof(shape), NULL, 0));
    assert(rw_prewarm_entry_write(s3_root, "p1", k_keep,
        b_keep, sizeof(b_keep), "vk", NULL, 0, NULL, &shape, sizeof(shape), NULL, 0));
    char ep_old[PATH_MAX], ep_keep[PATH_MAX], bp_sh3[PATH_MAX], bp_only_old[PATH_MAX];
    entry_path_for(s3_root, "p1", "mt-s3-old", ep_old);
    entry_path_for(s3_root, "p1", "mt-s3-keep", ep_keep);
    blob_path_for(s3_root, b_shared_s3, sizeof(b_shared_s3), bp_sh3);
    blob_path_for(s3_root, b_only_old, sizeof(b_only_old), bp_only_old);
    set_mtime(ep_old, time(NULL) - 3600);

    snprintf(g_pause_match, sizeof(g_pause_match), "%s", ep_keep);
    __atomic_store_n(&g_hook_mode, HOOK_PAUSE_MT_ENTRY_READ, __ATOMIC_RELEASE);
    struct prune_thread_ctx pctx3 = {
        .root = s3_root,
        .use_lim = true,
        .lim = {
            .high_water_bytes = 2000,
            .low_water_bytes = 1800,
            .orphan_old_sec = 86400,
        },
    };
    assert(pthread_create(&th, NULL, prune_thread_main, &pctx3) == 0);
    wait_until_prune_paused();
    assert(rw_prewarm_entry_write(s3_root, "p2", k_reuser,
        b_shared_s3, sizeof(b_shared_s3), "vs", NULL, 0, NULL, &shape, sizeof(shape), NULL, 0));
    release_paused_prune();
    assert(pthread_join(th, NULL) == 0);
    reset_hooks();
    assert(pctx3.ok);
    assert(!file_exists(ep_old) && !file_exists(bp_only_old));
    assert(file_exists(bp_sh3));
    verify_entry_readable(s3_root, "p2", "mt-s3-reuser",
        b_shared_s3, sizeof(b_shared_s3), NULL, 0, NULL, 0);

    /* 4. Exact re-stat -> unlink TOCTOU window: pause right AFTER Stage 1's first
     * unlocked re-stat of candidate B returns unchanged, let foreground reuse B,
     * then verify the LOCK_EX re-stat prevents unlink(B). */
    char s4_root[PATH_MAX];
    snprintf(s4_root, sizeof(s4_root), "%s/s4", root);
    assert(rw_prewarm_ensure_dirs(s4_root, "Camera"));
    uint8_t b_toctou[512], c_toctou[512];
    fill_pattern(b_toctou, sizeof(b_toctou), 0x71u);
    fill_pattern(c_toctou, sizeof(c_toctou), 0x72u);
    assert(rw_prewarm_blob_put(s4_root, b_toctou, sizeof(b_toctou), sha_tmp));
    assert(rw_prewarm_blob_put(s4_root, c_toctou, sizeof(c_toctou), sha_tmp));
    char bp_bt[PATH_MAX], bp_ct[PATH_MAX];
    blob_path_for(s4_root, b_toctou, sizeof(b_toctou), bp_bt);
    blob_path_for(s4_root, c_toctou, sizeof(c_toctou), bp_ct);
    set_mtime(bp_bt, old_t);
    set_mtime(bp_ct, old_t);

    /* Hit #1 on bp_bt is Phase A inventory; hit #2 is Stage 1's unlocked pre-check re-stat. */
    snprintf(g_pause_match, sizeof(g_pause_match), "%s", bp_bt);
    g_hook_target_n = 2u;
    __atomic_store_n(&g_hook_mode, HOOK_PAUSE_MT_LSTAT_NTH_MATCH, __ATOMIC_RELEASE);
    struct prune_thread_ctx pctx4 = { .root = s4_root, .use_lim = false };
    assert(pthread_create(&th, NULL, prune_thread_main, &pctx4) == 0);
    wait_until_prune_paused();

    uint8_t k_toctou[32];
    make_key("mt-s4-toctou", k_toctou);
    assert(rw_prewarm_entry_write(s4_root, "Camera", k_toctou,
        b_toctou, sizeof(b_toctou), "vt", NULL, 0, NULL, &shape, sizeof(shape), NULL, 0));
    release_paused_prune();
    assert(pthread_join(th, NULL) == 0);
    reset_hooks();
    assert(pctx4.ok);
    verify_entry_readable(s4_root, "Camera", "mt-s4-toctou",
        b_toctou, sizeof(b_toctou), NULL, 0, NULL, 0);
    assert(file_exists(bp_bt) && !file_exists(bp_ct) && pctx4.stats.stage1_orphans == 1u);
}

/* Criterion (b): Partial dir enumeration, stat failure, and unreadable entry retain blobs. */
static void test_conservative_retention_on_errors(const char *root) {
    reset_hooks();
    uint8_t b_live[256], b_orph[256];
    fill_pattern(b_live, sizeof(b_live), 0x61u);
    fill_pattern(b_orph, sizeof(b_orph), 0x62u);
    uint32_t shape = 3u;
    uint8_t k1[32], k2[32], sha_tmp[32];
    make_key("err-e1", k1);
    make_key("err-e2", k2);
    assert(rw_prewarm_entry_write(root, "progA", k1,
        b_live, sizeof(b_live), "v", NULL, 0, NULL, &shape, sizeof(shape), NULL, 0));
    assert(rw_prewarm_entry_write(root, "progB", k2,
        b_live, sizeof(b_live), "v", NULL, 0, NULL, &shape, sizeof(shape), NULL, 0));
    assert(rw_prewarm_blob_put(root, b_orph, sizeof(b_orph), sha_tmp));

    char bp_orph[PATH_MAX];
    blob_path_for(root, b_orph, sizeof(b_orph), bp_orph);
    set_mtime(bp_orph, time(NULL) - 10 * 24 * 3600);

    /* 1. Exhaustively fail every readdir call across blobs/, entries/, and entries/<prog>/. */
    unsigned readdir_sites = 0;
    for (unsigned target = 1; target <= 64; target++) {
        reset_hooks();
        g_hook_target_n = target;
        __atomic_store_n(&g_hook_mode, HOOK_FAIL_READDIR_N, __ATOMIC_RELEASE);
        struct rw_prewarm_prune_stats ps_it = { 0 };
        bool ok = rw_prewarm_prune(root, NULL, &ps_it);
        unsigned seen = __atomic_load_n(&g_readdir_calls, __ATOMIC_ACQUIRE);
        reset_hooks();
        if (seen < target) {
            assert(ok && !file_exists(bp_orph));
            assert(rw_prewarm_blob_put(root, b_orph, sizeof(b_orph), sha_tmp));
            set_mtime(bp_orph, time(NULL) - 10 * 24 * 3600);
            break;
        }
        readdir_sites++;
        assert(!ok);
        assert(file_exists(bp_orph) && ps_it.stage1_orphans == 0u);
    }
    assert(readdir_sites >= 12u);

    /* 2. Exhaustively fail every lstat call across Phase A inventory and Stage 1 re-stat. */
    unsigned lstat_sites = 0;
    for (unsigned target = 1; target <= 64; target++) {
        reset_hooks();
        g_hook_target_n = target;
        __atomic_store_n(&g_hook_mode, HOOK_FAIL_LSTAT_N, __ATOMIC_RELEASE);
        struct rw_prewarm_prune_stats ps_it = { 0 };
        bool ok = rw_prewarm_prune(root, NULL, &ps_it);
        unsigned seen = __atomic_load_n(&g_lstat_calls, __ATOMIC_ACQUIRE);
        reset_hooks();
        if (seen < target) {
            assert(ok && !file_exists(bp_orph));
            assert(rw_prewarm_blob_put(root, b_orph, sizeof(b_orph), sha_tmp));
            set_mtime(bp_orph, time(NULL) - 10 * 24 * 3600);
            break;
        }
        lstat_sites++;
        if (target <= 4) {
            assert(!ok);
        }
        assert(file_exists(bp_orph) && ps_it.stage1_orphans == 0u);
    }
    assert(lstat_sites >= 6u);

    /* 3. Unreadable second entry after first entry succeeded. */
    reset_hooks();
    g_hook_target_n = 2;
    __atomic_store_n(&g_hook_mode, HOOK_FAIL_READ_ENTRY_N, __ATOMIC_RELEASE);
    struct rw_prewarm_prune_stats ps = { 0 };
    assert(!rw_prewarm_prune(root, NULL, &ps));
    reset_hooks();
    assert(file_exists(bp_orph) && ps.stage1_orphans == 0u);

    /* 4. Once faults clear, expired orphan is cleanly pruned while live entries remain readable. */
    assert(rw_prewarm_prune(root, NULL, &ps));
    assert(!file_exists(bp_orph) && ps.stage1_orphans == 1u);
    verify_entry_readable(root, "progA", "err-e1", b_live, sizeof(b_live), NULL, 0, NULL, 0);
    verify_entry_readable(root, "progB", "err-e2", b_live, sizeof(b_live), NULL, 0, NULL, 0);
}

/* Criterion (c): Foreground publish latency does not block behind I/O-throttled prune scan. */
static void test_throttled_prune_foreground_latency(const char *root) {
    reset_hooks();
    uint32_t shape = 11u;
    uint8_t shared_blob[512], expired_orphan[512];
    fill_pattern(shared_blob, sizeof(shared_blob), 0x81u);
    fill_pattern(expired_orphan, sizeof(expired_orphan), 0x82u);

    for (unsigned i = 0; i < 48u; i++) {
        char tag[32];
        uint8_t key[32], frag[256];
        snprintf(tag, sizeof(tag), "lat-seed-%u", i);
        make_key(tag, key);
        fill_pattern(frag, sizeof(frag), (uint8_t)(0x90u + i));
        assert(rw_prewarm_entry_write(root, "SpringBoard", key,
            shared_blob, sizeof(shared_blob), "vs", frag, sizeof(frag), "fs",
            &shape, sizeof(shape), NULL, 0));
    }
    uint8_t sha_tmp[32];
    assert(rw_prewarm_blob_put(root, expired_orphan, sizeof(expired_orphan), sha_tmp));
    char bp_orph[PATH_MAX];
    blob_path_for(root, expired_orphan, sizeof(expired_orphan), bp_orph);
    set_mtime(bp_orph, time(NULL) - 10 * 24 * 3600);

    g_hook_target_n = 4u;
    g_throttle_us = 12000u; /* 12 ms per entry * 48 entries >= 576 ms scan */
    __atomic_store_n(&g_hook_mode, HOOK_THROTTLE_ENTRY_READ, __ATOMIC_RELEASE);

    struct prune_thread_ctx pctx = { .root = root, .use_lim = false };
    pthread_t th;
    assert(pthread_create(&th, NULL, prune_thread_main, &pctx) == 0);
    wait_until_prune_paused();

    uint64_t fg_max_us = 0, fg_sum_us = 0;
    const unsigned FG_ITERS = 8u;
    for (unsigned i = 0; i < FG_ITERS; i++) {
        char tag[32];
        uint8_t key[32], fresh[256];
        snprintf(tag, sizeof(tag), "lat-fg-%u", i);
        make_key(tag, key);
        fill_pattern(fresh, sizeof(fresh), (uint8_t)(0xC0u + i));
        uint64_t t0 = monotonic_us();
        assert(rw_prewarm_entry_write(root, "Camera", key,
            shared_blob, sizeof(shared_blob), "vs", fresh, sizeof(fresh), "fs_fg",
            &shape, sizeof(shape), NULL, 0));
        uint64_t dt = monotonic_us() - t0;
        fg_sum_us += dt;
        if (dt > fg_max_us) {
            fg_max_us = dt;
        }
    }
    /* Pruner must still be actively scanning entries when foreground finishes all 8 publishes. */
    assert(rw_prewarm_pruner_active(root));

    assert(pthread_join(th, NULL) == 0);
    reset_hooks();
    assert(pctx.ok && !file_exists(bp_orph));
    assert(pctx.elapsed_us >= 500000ULL);
    assert(fg_max_us < 100000ULL);
    assert(fg_sum_us * 5ULL < pctx.elapsed_us);

    for (unsigned i = 0; i < FG_ITERS; i++) {
        char tag[32];
        uint8_t fresh[256];
        snprintf(tag, sizeof(tag), "lat-fg-%u", i);
        fill_pattern(fresh, sizeof(fresh), (uint8_t)(0xC0u + i));
        verify_entry_readable(root, "Camera", tag,
            shared_blob, sizeof(shared_blob), fresh, sizeof(fresh), NULL, 0);
    }
    printf("PASS latency fg_avg=%.2fms fg_max=%.2fms vs throttled_prune=%.2fms\n",
           (double)fg_sum_us / (double)FG_ITERS / 1000.0,
           (double)fg_max_us / 1000.0,
           (double)pctx.elapsed_us / 1000.0);
}

/* Stress test: concurrent writers reusing candidate blobs while pruner loops continuously. */
struct stress_ctx {
    const char *root;
    volatile int stop;
};

static void *stress_pruner_loop(void *arg) {
    struct stress_ctx *ctx = (struct stress_ctx *)arg;
    struct rw_prewarm_limits lim = {
        .high_water_bytes = 6000,
        .low_water_bytes = 3500,
        .orphan_old_sec = 0,
        .recent_grace_sec = 0,
        .recent_grace_bytes = 0,
    };
    while (!__atomic_load_n(&ctx->stop, __ATOMIC_ACQUIRE)) {
        (void)rw_prewarm_prune(ctx->root, &lim, NULL);
    }
    return NULL;
}

static void *stress_writer_loop(void *arg) {
    struct stress_ctx *ctx = (struct stress_ctx *)arg;
    uint32_t shape = 21u;
    uint8_t pool[6][512];
    for (unsigned b = 0; b < 6u; b++) {
        fill_pattern(pool[b], sizeof(pool[b]), (uint8_t)(0xD0u + b));
    }
    for (unsigned iter = 0; iter < 60u; iter++) {
        char tag[32];
        uint8_t key[32];
        snprintf(tag, sizeof(tag), "stress-%lu-%u", (unsigned long)(uintptr_t)pthread_self(), iter % 8u);
        make_key(tag, key);
        const uint8_t *vb = pool[iter % 6u];
        const uint8_t *fb = pool[(iter + 2u) % 6u];
        assert(rw_prewarm_entry_write(ctx->root, "StressApp", key,
            vb, sizeof(pool[0]), "vs", fb, sizeof(pool[0]), "fs",
            &shape, sizeof(shape), NULL, 0));
    }
    return NULL;
}

static void test_toctou_hammer(const char *root) {
    reset_hooks();
    assert(rw_prewarm_ensure_dirs(root, "StressApp"));
    struct stress_ctx ctx = { .root = root, .stop = 0 };
    pthread_t pruner, w1, w2;
    assert(pthread_create(&pruner, NULL, stress_pruner_loop, &ctx) == 0);
    assert(pthread_create(&w1, NULL, stress_writer_loop, &ctx) == 0);
    assert(pthread_create(&w2, NULL, stress_writer_loop, &ctx) == 0);
    assert(pthread_join(w1, NULL) == 0);
    assert(pthread_join(w2, NULL) == 0);
    __atomic_store_n(&ctx.stop, 1, __ATOMIC_RELEASE);
    assert(pthread_join(pruner, NULL) == 0);

    /* Publish one final entry per blob after pruner stops; every blob must load cleanly. */
    uint32_t shape = 21u;
    uint8_t pool[6][512];
    for (unsigned b = 0; b < 6u; b++) {
        fill_pattern(pool[b], sizeof(pool[b]), (uint8_t)(0xD0u + b));
        char tag[32];
        uint8_t key[32];
        snprintf(tag, sizeof(tag), "final-%u", b);
        make_key(tag, key);
        assert(rw_prewarm_entry_write(root, "FinalApp", key,
            pool[b], sizeof(pool[b]), "vs", NULL, 0, NULL, &shape, sizeof(shape), NULL, 0));
        verify_entry_readable(root, "FinalApp", tag, pool[b], sizeof(pool[b]), NULL, 0, NULL, 0);
    }
}

int main(int argc, char **argv) {
    if (argc == 5 && strcmp(argv[1], "--child-publish") == 0) {
        return run_child_publisher(argv[2], atoi(argv[3]), atoi(argv[4]));
    }
    assert(argc == 2);
    char d_mp[PATH_MAX], d_mt[PATH_MAX], d_err[PATH_MAX], d_lat[PATH_MAX], d_ham[PATH_MAX];
    snprintf(d_mp, sizeof(d_mp), "%s/mp", argv[1]);
    snprintf(d_mt, sizeof(d_mt), "%s/mt", argv[1]);
    snprintf(d_err, sizeof(d_err), "%s/err", argv[1]);
    snprintf(d_lat, sizeof(d_lat), "%s/lat", argv[1]);
    snprintf(d_ham, sizeof(d_ham), "%s/ham", argv[1]);
    assert(mkdir(d_mt, 0777) == 0);

    test_multiprocess_4step_race(argv[0], d_mp);
    test_multithread_4step_all_stages(d_mt);
    test_conservative_retention_on_errors(d_err);
    test_throttled_prune_foreground_latency(d_lat);
    test_toctou_hammer(d_ham);
    printf("PASS prewarm_prune_race (mp-4step, mt-s1/s2/s3, error-retain, latency, hammer)\n");
    return 0;
}
'''


def build_and_run(store_text: str, policy_text: str, sanitizer: str, expect_pass: bool, label: str) -> None:
    with tempfile.TemporaryDirectory(prefix=f"prewarm-race-{label}-") as tmp:
        tdir = Path(tmp)
        (tdir / "annibalemetal_prewarm_store.h").write_text(store_text)
        (tdir / "annibalemetal_prewarm_policy.h").write_text(policy_text)
        src = tdir / "test_race.c"
        exe = tdir / "test_race"
        run_root = tdir / "run"
        run_root.mkdir()
        src.write_text(HARNESS)
        subprocess.run(
            [
                "clang", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                f"-fsanitize={sanitizer}",
                "-I", str(tdir), str(src), "-o", str(exe),
            ],
            check=True,
        )
        res = subprocess.run([str(exe), str(run_root)], capture_output=True, text=True, timeout=60)
        if expect_pass:
            if res.returncode != 0:
                raise AssertionError(
                    f"{label} ({sanitizer}) failed (rc={res.returncode}):\n{res.stdout}\n{res.stderr}"
                )
            print(f"[{sanitizer}] ", end="")
            print(res.stdout, end="")
        else:
            if res.returncode == 0:
                raise AssertionError(f"mutant {label} unexpectedly succeeded")
            print(f"PASS mutant caught: {label} (rc={res.returncode})")


def main() -> int:
    store = STORE_H.read_text()
    policy = POLICY_H.read_text()

    build_and_run(store, policy, "address,undefined", True, "baseline-asan")
    build_and_run(store, policy, "thread", True, "baseline-tsan")

    mutations = [
        (
            "drop-prune-recheck-before-unlink",
            "policy",
            "\tif (!S_ISREG(st.st_mode) ||\n"
            "\t    !rw_prewarm_same_file_version(&st, dev, ino, mtime_sec, mtime_nsec)) {\n"
            "\t\treturn false;\n"
            "\t}\n"
            "\tif (rw_prewarm_flock_retry(pub_fd, LOCK_EX) != 0) {\n"
            "\t\treturn false;\n"
            "\t}\n"
            "\tbool removed = false;\n"
            "\tif (lstat(path, &st) != 0) {\n"
            "\t\tremoved = (errno == ENOENT);\n"
            "\t} else if (S_ISREG(st.st_mode) &&\n"
            "\t    rw_prewarm_same_file_version(&st, dev, ino, mtime_sec, mtime_nsec)) {",
            "\t(void)pub_fd; (void)dev; (void)ino; (void)mtime_sec; (void)mtime_nsec;\n"
            "\tbool removed = false;\n"
            "\tif (S_ISREG(st.st_mode)) {",
        ),
        (
            "drop-locked-restat-toctou-guard",
            "policy",
            "\tif (rw_prewarm_flock_retry(pub_fd, LOCK_EX) != 0) {\n"
            "\t\treturn false;\n"
            "\t}\n"
            "\tbool removed = false;\n"
            "\tif (lstat(path, &st) != 0) {\n"
            "\t\tremoved = (errno == ENOENT);\n"
            "\t} else if (S_ISREG(st.st_mode) &&\n"
            "\t    rw_prewarm_same_file_version(&st, dev, ino, mtime_sec, mtime_nsec)) {\n"
            "\t\tremoved = (unlink(path) == 0 || errno == ENOENT);\n"
            "\t}\n"
            "\t(void)rw_prewarm_flock_retry(pub_fd, LOCK_UN);",
            "\t(void)pub_fd;\n"
            "\tbool removed = (unlink(path) == 0 || errno == ENOENT);",
        ),
        (
            "drop-foreground-active-bump",
            "store",
            "if (ok && rw_prewarm_pruner_active(root)) {",
            "if (false && rw_prewarm_pruner_active(root)) {",
        ),
        (
            "drop-readdir-errno-abort",
            "policy",
            "\t\tif (errno)\n\t\t\tgoto finish;\n\t\tclosedir(pd);",
            "\t\tif (false)\n\t\t\tgoto finish;\n\t\tclosedir(pd);",
        ),
    ]
    for name, target, old, new in mutations:
        if target == "store":
            assert old in store, f"mutation anchor missing for {name}"
            build_and_run(store.replace(old, new, 1), policy, "address,undefined", False, name)
        else:
            assert old in policy, f"mutation anchor missing for {name}"
            build_and_run(store, policy.replace(old, new, 1), "address,undefined", False, name)

    print("ALL PREWARM PRUNE RACE TESTS & MUTATIONS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
