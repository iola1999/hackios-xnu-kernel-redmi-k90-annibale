#!/usr/bin/env python3
"""Run XNU's specfs and mount attribute queries against the actual UFS ioctl."""
from pathlib import Path
import os
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
DRIVER = ROOT / 'xnu/files/bsd/dev/annibale'
XNU = Path(os.getenv('XNU26_SRC', ROOT / 'xnu-src/xnu-12377.121.6'))


def function(text, name):
    start = text.index('\n' + name + '(') + 1
    return text[start:text.index('\n}', start) + 2]


def fixture():
    if not (XNU / 'bsd/vfs/vfs_subr.c').is_file():
        print('requires the XNU 12377 source used by xnu26/apply.sh')
        raise SystemExit(77)
    vfs = (XNU / 'bsd/vfs/vfs_subr.c').read_text()
    spec = (XNU / 'bsd/miscfs/specfs/spec_vnops.c').read_text()
    times = spec[spec.index('#define LOWPRI_TIER1_WINDOW_MSECS'):spec.index('int     throttled_count[')]
    ioctl = function((DRIVER / 'annibale_ufs_rw.inc').read_text(), 'ufs_ioctl')
    attributes = function(vfs, 'vfs_init_io_attributes')
    commands = sorted(set(re.findall(r'\bDKIOC[A-Z0-9_]+', ioctl + attributes + TEST)))
    limits = '\n'.join(line for line in (DRIVER / 'annibale_ufshc.h').read_text().splitlines()
                       if line.startswith(('#define UFSHC_PRD_MAX ', '#define UFSHC_PRDT_ENTRIES ')))
    return '\n'.join([STUBS, 'enum { ' + ', '.join(commands) + ' };', limits,
        'uint32_t', function((DRIVER / 'annibale_ufshc.c').read_text(), 'ufshc_queue_depth'),
        'static uint64_t', function((DRIVER / 'annibale_ufs.c').read_text(), 'ufs_part_bytes'),
        'static int', ioctl, 'static void', function(spec, 'spec_init_bsdunit'),
        times, 'static void', function(spec, 'throttle_init_throttle_period'),
        'static int', attributes, TEST])


STUBS = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>
#ifndef __unused
#define __unused __attribute__((unused))
#endif
#define TRUE 1
#define FALSE 0
#define THROTTLE_LEVEL_TIER1 1
#define THROTTLE_LEVEL_TIER2 2
#define THROTTLE_LEVEL_TIER3 3
#define THROTTLE_LEVEL_END 3
#define PE_get_default(key, p, size) ((void)(p), 0)
#define PE_parse_boot_argn PE_get_default
#define LOWPRI_MAX_NUM_DEV 64
#define MAX_UPL_SIZE_BYTES (16u << 20)
#define PAGE_SIZE 16384u
#define PAGE_MASK (PAGE_SIZE - 1)
#define DK_FEATURE_FORCE_UNIT_ACCESS 1
#define DK_FEATURE_UNMAP 2
#define DK_FEATURE_BARRIER 4
#define DK_CORESTORAGE_PIN_YOUR_METADATA 1
#define DK_APFS_FUSION 1
#define DK_LOCATION_INTERNAL 0
#define DK_LOCATION_EXTERNAL 1
#define MNTK_ROOTDEV 1
#define MNTK_SSD 2
#define MNTK_VIRTUALDEV 4
#define MNT_REMOVABLE 8
#define MNT_IOFLAGS_FUA_SUPPORTED 1
#define MNT_IOFLAGS_UNMAP_SUPPORTED 2
#define MNT_IOFLAGS_CSUNMAP_SUPPORTED 8
#define MNT_IOFLAGS_FUSION_DRIVE 32
#define MNT_IOFLAGS_PERIPHERAL_DRIVE 64
#define MNT_DEFAULT_IOQUEUE_DEPTH 32
#define MNT_IOSCALE(n) (((n) + 31) / 32)
#ifndef minor
#define minor(dev) ((unsigned)(dev))
#endif
#define num_trailing_0(v) __builtin_ctzll(v)
#define vfs_context_current() NULL
#define set_fsblocksize(vp) ((void)(vp))
#define vnode_lock(vp) ((void)(vp))
#define vnode_unlock(vp) ((void)(vp))
#define VNOP_IOCTL(vp, cmd, data, flags, ctx) ufs_ioctl((vp)->part, cmd, data, flags, ctx)
typedef void *vfs_context_t, *proc_t;
typedef int boolean_t, dk_apfs_flavour_t;
typedef struct { unsigned flags; } dk_corestorage_info_t;
typedef struct { struct { uint64_t offset, length; } *extents; unsigned extentsCount; } dk_unmap_t;
struct _throttle_io_info_t { int throttle_is_fusion_with_priority, *throttle_io_periods; };
struct specinfo { int si_initted, si_isssd, si_devbsdunit, si_throttleable; unsigned long long si_throttle_mask; };
struct vnode { int part; struct { struct specinfo *vu_specinfo; } v_un; };
typedef struct vnode *vnode_t;
typedef struct mount {
    uint64_t mnt_throttle_mask;
    unsigned mnt_devbsdunit, mnt_kern_flag, mnt_devblocksize, mnt_maxreadcnt, mnt_maxwritecnt;
    unsigned mnt_segreadcnt, mnt_segwritecnt, mnt_maxsegreadsize, mnt_maxsegwritesize, mnt_flag;
    unsigned mnt_alignmentmask, mnt_ioqueue_depth, mnt_ioscale, mnt_ioflags, mnt_minsaturationbytecount;
} *mount_t;
static vnode_t rootvp;
static uint32_t rootunit = UINT32_MAX;
static bool ufs_ready = true, ufs_native_on = true;
static const unsigned ufs_parts = 2, ufs_buffer_size = 4u << 20;
static uint32_t ufs_bsize[] = {4096, 4096};
static struct { struct { uint32_t block_size, blocks; } part[2]; } storage = {{{4096, 8192}, {4096, 16384}}}, *ufs_page = &storage;
static int ufs_darwin_var_part = 1;
static uint8_t ufs_lun[2] = {0, 2};
static uint64_t ufs_lun_offset[2];
static uint32_t hc_nslots = 30;
static unsigned sync_calls;
static uint8_t last_sync_lun = 0xff;
static int sync_rc;
static int ufshc_sync_cache(uint8_t lun) { sync_calls++; last_sync_lun = lun; return sync_rc; }
static int ufshc_unmap(uint8_t lun, uint64_t lba, uint32_t n) { (void)lun; (void)lba; (void)n; return 0; }
'''

TEST = r'''
int main(void) {
    struct specinfo si[2] = {0};
    struct vnode dev[] = {{0, {si}}, {1, {si + 1}}};
    rootvp = &dev[0];
    for (int part = 0; part < 2; part++) {
        struct mount mp = {0};
        struct _throttle_io_info_t info = {0};
        spec_init_bsdunit(&dev[part], NULL, "test");
        throttle_init_throttle_period(&info, si[part].si_isssd);
        assert(info.throttle_io_periods[2] == 15);
        assert(si[part].si_devbsdunit == 0 && si[part].si_throttle_mask == 1);
        assert(!vfs_init_io_attributes(&dev[part], &mp));
        assert(mp.mnt_throttle_mask == 1 && mp.mnt_devbsdunit == 0);
        assert(mp.mnt_kern_flag == (MNTK_SSD | MNTK_ROOTDEV));
        assert(mp.mnt_devblocksize == 4096 && mp.mnt_alignmentmask == 3);
        assert(mp.mnt_maxreadcnt == ufs_buffer_size && mp.mnt_maxwritecnt == ufs_buffer_size);
        assert(mp.mnt_segreadcnt == 64 && mp.mnt_segwritecnt == 64);
        assert(mp.mnt_maxsegreadsize == 262144 && mp.mnt_maxsegwritesize == 262144);
        assert(mp.mnt_ioflags == (part ? MNT_IOFLAGS_FUA_SUPPORTED | MNT_IOFLAGS_UNMAP_SUPPORTED : 0));
        uint32_t writable = 0, count = 0;
        assert(!ufs_ioctl(part, DKIOCISWRITABLE, (char *)&writable, 0, NULL) && writable == (unsigned)part);
        assert(!ufs_ioctl(part, DKIOCGETCOMMANDPOOLSIZE, (char *)&count, 0, NULL) && count == 30);
        uint32_t block = 512;
        uint64_t blocks = 0;
        assert(!ufs_ioctl(part, DKIOCSETBLOCKSIZE, (char *)&block, 0, NULL));
        assert(!ufs_ioctl(part, DKIOCGETMAXBLOCKCOUNTREAD, (char *)&blocks, 0, NULL));
        assert(blocks * block == ufs_buffer_size);
        block = 4096;
        assert(!ufs_ioctl(part, DKIOCSETBLOCKSIZE, (char *)&block, 0, NULL));
        if (part == 0) {
            assert(ufs_ioctl(part, DKIOCSYNCHRONIZECACHE, NULL, 0, NULL) == EROFS);
            assert(ufs_ioctl(part, DKIOCSYNCHRONIZE, NULL, 0, NULL) == EROFS);
            assert(sync_calls == 0);
        } else {
            assert(!ufs_ioctl(part, DKIOCSYNCHRONIZECACHE, NULL, 0, NULL));
            assert(sync_calls == 1 && last_sync_lun == 2);
            assert(!ufs_ioctl(part, DKIOCSYNCHRONIZE, NULL, 0, NULL));
            assert(sync_calls == 2 && last_sync_lun == 2);
            sync_rc = EIO;
            assert(ufs_ioctl(part, DKIOCSYNCHRONIZE, NULL, 0, NULL) == EIO);
            assert(sync_calls == 3);
            sync_rc = 0;
        }
        ufs_lun[part] = 0xff;
        assert(!ufs_ioctl(part, DKIOCGETCOMMANDPOOLSIZE, (char *)&count, 0, NULL) && count == 1);
    }
    assert(ufs_ioctl(2, DKIOCISSOLIDSTATE, NULL, 0, NULL) == ENXIO);
    puts("UFS: both volumes use SSD periods, one physical queue, and Data-only writes");
}
'''

with tempfile.TemporaryDirectory() as directory:
    exe = Path(directory) / 'ioattr'
    subprocess.run(['cc', '-std=gnu11', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function',
                    '-fsanitize=address,undefined', '-fno-sanitize-recover=all', '-x', 'c', '-', '-o', exe],
                   input=fixture(), text=True, check=True)
    subprocess.run([exe], check=True)
