#!/usr/bin/env python3
"""Host ASan+UBSan test for annibale_adsp_sensors_seed.inc USTAR extraction and assemble.py parity."""
import io
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

KERNEL_ROOT = Path(__file__).resolve().parents[2]
TOP_RELEASE = KERNEL_ROOT.parent / "tools/release"
ADSP_DIR = KERNEL_ROOT / "xnu/files/bsd/dev/annibale"

sys.path.insert(0, str(TOP_RELEASE))
import assemble  # noqa: E402

HARNESS = r'''
#define ADSP_FASTRPC_HOST_TEST 1
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define APPS_STD_PATH_MAX   256u
#define APPS_STD_READ_MAX   0x01000000ULL
#define APPS_STD_WRITE_MAX  0x00100000u

#include "annibale_adsp_sensors_seed.inc"

struct mem_entry {
    char path[APPS_STD_PATH_MAX];
    bool is_dir;
    uint8_t data[1024];
    size_t len;
};

struct mem_fs {
    struct mem_entry items[128];
    size_t count;
};

static struct mem_entry *find_entry(struct mem_fs *fs, const char *path) {
    for (size_t i = 0; i < fs->count; i++) {
        if (strcmp(fs->items[i].path, path) == 0) {
            return &fs->items[i];
        }
    }
    return NULL;
}

static int mock_mkdir(void *ctx, const char *path) {
    struct mem_fs *fs = (struct mem_fs *)ctx;
    struct mem_entry *e = find_entry(fs, path);
    if (e != NULL) {
        return e->is_dir ? 0 : ENOTDIR;
    }
    assert(fs->count < 128u);
    e = &fs->items[fs->count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->path, sizeof(e->path), "%s", path);
    e->is_dir = true;
    return 0;
}

static bool mock_file_exists(void *ctx, const char *path) {
    struct mem_fs *fs = (struct mem_fs *)ctx;
    struct mem_entry *e = find_entry(fs, path);
    return e != NULL && !e->is_dir;
}

static int mock_write_file(void *ctx, const char *path, const uint8_t *data, size_t len) {
    struct mem_fs *fs = (struct mem_fs *)ctx;
    assert(len <= sizeof(fs->items[0].data));
    struct mem_entry *e = find_entry(fs, path);
    if (e == NULL) {
        assert(fs->count < 128u);
        e = &fs->items[fs->count++];
        memset(e, 0, sizeof(*e));
        snprintf(e->path, sizeof(e->path), "%s", path);
    }
    assert(!e->is_dir);
    if (len > 0) {
        memcpy(e->data, data, len);
    }
    e->len = len;
    return 0;
}

static const struct adsp_sensors_seed_ops kOps = {
    .mkdir_dir   = mock_mkdir,
    .file_exists = mock_file_exists,
    .write_file  = mock_write_file,
};

static uint8_t *read_whole(const char *path, size_t *len_out) {
    FILE *fp = fopen(path, "rb");
    assert(fp != NULL);
    assert(fseek(fp, 0, SEEK_END) == 0);
    long sz = ftell(fp);
    assert(sz > 0);
    rewind(fp);
    uint8_t *buf = malloc((size_t)sz);
    assert(buf != NULL);
    assert(fread(buf, 1, (size_t)sz, fp) == (size_t)sz);
    fclose(fp);
    *len_out = (size_t)sz;
    return buf;
}

int main(int argc, char **argv) {
    assert(argc == 4);
    size_t ok_len = 0, trav_len = 0, link_len = 0;
    uint8_t *ok_tar = read_whole(argv[1], &ok_len);
    uint8_t *trav_tar = read_whole(argv[2], &trav_len);
    uint8_t *link_tar = read_whole(argv[3], &link_len);

    /* 1. Extract canonical assemble.py USTAR archive into empty /private/var/annibale. */
    struct mem_fs fs;
    memset(&fs, 0, sizeof(fs));
    uint32_t seeded = 0;
    assert(adsp_sensors_tar_extract(ok_tar, ok_len, &kOps, &fs, &seeded) == 0);
    assert(seeded == 3u);
    struct mem_entry *reg = find_entry(&fs, "/private/var/annibale/vendor/etc/sensors/sns_reg_config");
    struct mem_entry *lst = find_entry(&fs, "/private/var/annibale/odm/etc/sensors/config/json.lst");
    struct mem_entry *cal = find_entry(&fs,
        "/private/var/annibale/persist/sensors/registry/registry/sm8750_lsm6dsv_0.json.fac_cal");
    assert(reg != NULL && !reg->is_dir && reg->len == 10u && memcmp(reg->data, "version=1\n", 10u) == 0);
    assert(lst != NULL && !lst->is_dir);
    assert(cal != NULL && !cal->is_dir && memcmp(cal->data, "{\"bias\":0}\n", 11u) == 0);

    /* 2. Existing calibration files in persist/ are preserved on re-seed (never overwritten). */
    memcpy(cal->data, "{\"bias\":9}\n", 11u);
    seeded = 99u;
    assert(adsp_sensors_tar_extract(ok_tar, ok_len, &kOps, &fs, &seeded) == 0);
    assert(seeded == 0u && memcmp(cal->data, "{\"bias\":9}\n", 11u) == 0);

    /* 3. Corrupted checksum, unaligned length, path traversal, and symlinks are rejected. */
    assert(adsp_sensors_tar_extract(ok_tar, ok_len - 1u, &kOps, &fs, NULL) == EINVAL);
    ok_tar[10] ^= 0x01u;
    assert(adsp_sensors_tar_extract(ok_tar, ok_len, &kOps, &fs, NULL) == EINVAL);
    assert(adsp_sensors_tar_extract(trav_tar, trav_len, &kOps, &fs, NULL) == EACCES);
    assert(adsp_sensors_tar_extract(link_tar, link_len, &kOps, &fs, NULL) == EINVAL);

    free(ok_tar);
    free(trav_tar);
    free(link_tar);
    puts("PASS: annibale_adsp_sensors_seed USTAR extraction, persist preservation, and traversal/link guards");
    return 0;
}
'''


def raw_ustar(name: str, body: bytes, typeflag: bytes = tarfile.REGTYPE) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        ti = tarfile.TarInfo(name)
        ti.type = typeflag
        if typeflag == tarfile.SYMTYPE:
            ti.linkname = "/etc/passwd"
            tf.addfile(ti)
        else:
            ti.size = len(body)
            tf.addfile(ti, io.BytesIO(body))
    return buf.getvalue()


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="adsp-sensors-seed-") as td:
        tmp = Path(td)
        raw_android = io.BytesIO()
        with tarfile.open(fileobj=raw_android, mode="w") as tf:
            for name, body in (
                ("vendor/etc/sensors/sns_reg_config", b"version=1\n"),
                ("odm/etc/sensors/config/json.lst", b"sm8750_lsm6dsv_0.json\n"),
                ("mnt/vendor/persist/sensors/registry/registry/sm8750_lsm6dsv_0.json.fac_cal", b'{"bias":0}\n'),
            ):
                ti = tarfile.TarInfo(name)
                ti.size = len(body)
                tf.addfile(ti, io.BytesIO(body))
        ok_path = tmp / "ok.tar"
        ok_path.write_bytes(assemble.sanitize_sensors_tar(raw_android.getvalue()))

        trav_path = tmp / "trav.tar"
        trav_path.write_bytes(raw_ustar("vendor/etc/sensors/../../escape", b"bad"))

        link_path = tmp / "link.tar"
        link_path.write_bytes(raw_ustar("vendor/etc/sensors/link", b"", tarfile.SYMTYPE))

        src = tmp / "test.c"
        exe = tmp / "test"
        src.write_text(HARNESS)
        subprocess.run(
            ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
             "-I", str(ADSP_DIR), str(src), "-o", str(exe)],
            check=True,
        )
        subprocess.run([str(exe), str(ok_path), str(trav_path), str(link_path)], check=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
