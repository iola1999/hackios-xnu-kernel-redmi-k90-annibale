#!/usr/bin/env python3
"""Host ASan+UBSan unit and on-disk B-tree tests for APFS vnop_ioctl contracts."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
APFS_DIR = ROOT / "xnu/files/bsd/miscfs/apfs"
TOOLS_APFS = ROOT / "tools/apfs"


UNIT_HARNESS = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/types.h>

#ifndef __unused
#define __unused __attribute__((unused))
#endif

#define APFS_HASH_BUCKETS 16
#define APFS_DIRSTAT_MAX 4
#define APFS_ROOT_DIR_INO_NUM 2ULL
#define APFS_PRIV_DIR_INO_NUM 3ULL
#define APFS_MIN_USER_INO_NUM 16ULL
#define APFS_OBJ_ID_MASK 0x0fffffffffffffffULL
#define APFS_TYPE_INODE 3u
#define APFS_INO_EXT_TYPE_DOCUMENT_ID 3u
#define APFS_S_IFMT 0170000
#define APFS_S_IFIFO 0010000
#define APFS_S_IFDIR 0040000
#define APFS_S_IFREG 0100000
#define APFS_S_IFLNK 0120000
#define APFS_INODE_MAINTAIN_DIR_STATS 0x00000002ULL
#define APFS_INODE_IS_SYNC_ROOT 0x00200000ULL
#define APFS_VOL_ROLE_NONE 0x0000
#define APFS_VOL_ROLE_SYSTEM 0x0001
#define APFS_VOL_ROLE_DATA 0x0040
#define APFS_WA_FLAGS 0x08u
#define APFS_WA_IFLAGS 0x200u
#define UF_COMPRESSED 0x00000020u
#define UF_TRACKED 0x00000040u
#define F_FULLFSYNC 51
#define F_BARRIERFSYNC 85
#define Z_WAITOK 0
#define Z_ZERO 1
#define NULLVP NULL
#define KAUTH_VNODE_WRITE_ATTRIBUTES 1u

#define os_atomic_load(p, order) (*(p))

struct fsioc_cas_bsdflags { uint32_t expected_flags, new_flags, actual_flags; };
#define FSIOC_CAS_BSDFLAGS _IOWR('A', 20, struct fsioc_cas_bsdflags)

/* Tier-2 SF_DATALESS placeholder creation must stay rejected until VNOP materialization exists. */
#define APFS_IOC_SET_DATALESS_CMPFS_ATTRS _IOW('J', 57, uint64_t[2])

typedef struct vnode *vnode_t;
typedef struct mount *mount_t;
typedef void *vfs_context_t;
typedef int (*apfs_dir_cb)(void *ctx, const char *name, size_t name_len, uint64_t file_id, uint8_t d_type);

struct apfs_btree { int dummy; };
struct apfs_cursor { int idx; };
struct apfs_rec {
    const uint8_t *key;
    uint16_t key_len;
    const uint8_t *val;
    uint16_t val_len;
    uint64_t obj_id;
    uint8_t type;
};
struct apfs_nx { uint32_t block_size; };
struct apfs_vol { uint16_t role; struct apfs_btree tree; };
struct apfs_wtx { int dummy; };
struct apfs_wattr { uint32_t set, flags; uint64_t iflags_on, iflags_off; };
struct apfs_inode {
    uint64_t obj_id, parent_id, internal_flags, size, alloced_size;
    int32_t nchildren;
    uint32_t bsd_flags, write_gen, doc_id;
    uint16_t mode;
};
struct apfs_node;
struct apfs_mount {
    mount_t am_mp;
    struct apfs_nx am_nx;
    struct apfs_vol am_vol;
    struct apfs_node *am_hash[APFS_HASH_BUCKETS];
    uint64_t *am_dirstats;
    uint32_t am_ndirstats, am_dirstat_next;
    struct apfs_wtx *am_w;
};
struct apfs_node {
    struct apfs_node *an_next;
    struct apfs_mount *an_mount;
    uint64_t an_id, an_parent;
    struct apfs_inode an_ino;
    bool an_orphan, an_gone;
};
enum mock_vtype { MV_REG = 1, MV_DIR = 2, MV_LNK = 3, MV_FIFO = 4 };
struct mount { int id; };
struct vnode {
    enum mock_vtype vtype;
    mount_t mp;
    int refcnt;
    int auth_err;
    struct apfs_node *fsnode;
    struct apfs_node inline_node;
};
struct vnop_ioctl_args { vnode_t a_vp; u_long a_command; caddr_t a_data; int a_fflag; vfs_context_t a_context; };

#define APFS_VP(vp) ((vp)->fsnode)
#define vnode_isdir(vp) ((vp)->vtype == MV_DIR)
#define vnode_isreg(vp) ((vp)->vtype == MV_REG)
#define vnode_islnk(vp) ((vp)->vtype == MV_LNK)
#define vnode_mount(vp) ((vp)->mp)

static void *kalloc_data(size_t sz, int flags) {
    void *p = malloc(sz ? sz : 1);
    if (p && (flags & Z_ZERO)) memset(p, 0, sz);
    return p;
}
static void kfree_data(void *p, size_t sz) { (void)sz; free(p); }
static void apfs_lock_shared(struct apfs_mount *am) { (void)am; }
static void apfs_unlock_shared(struct apfs_mount *am) { (void)am; }
static void apfs_lock_exclusive(struct apfs_mount *am) { (void)am; }
static void apfs_unlock_exclusive(struct apfs_mount *am) { (void)am; }
static struct apfs_wtx *apfs_wtx_of(struct apfs_mount *am) { return am->am_w; }
static bool mock_wtx_broken = false;
static bool apfs_wtx_broken(const struct apfs_wtx *w) { return w == NULL || mock_wtx_broken; }
static int apfs_sync_pages(vnode_t vp, bool wait) { (void)vp; (void)wait; return 0; }
static int apfs_wflush(struct apfs_mount *am) { (void)am; return 0; }
static bool apfs_has_decmpfs(struct apfs_mount *am, struct apfs_node *an) { (void)am; (void)an; return false; }
static void apfs_wdirty(struct apfs_mount *am, bool here) { (void)am; (void)here; }
static void apfs_wcheck_ro(struct apfs_mount *am) { (void)am; }
static uint64_t apfs_graft_ino(const struct apfs_mount *am, uint64_t id) { (void)am; return id; }
static int apfs_graft_ioctl(vnode_t vp, u_long cmd, caddr_t data, vfs_context_t ctx) {
    (void)vp; (void)cmd; (void)data; (void)ctx; return ENOTTY;
}

static struct apfs_inode mock_inodes[32];
static int mock_has_file13 = 0;

static int apfs_inode_get(struct apfs_vol *vol, uint64_t id, struct apfs_inode *out) {
    (void)vol;
    if (id >= 32 || mock_inodes[id].obj_id != id) return ENOENT;
    *out = mock_inodes[id];
    return 0;
}

static void apfs_node_refresh(struct apfs_mount *am, struct apfs_node *an) {
    struct apfs_inode ino;
    if (an != NULL && apfs_inode_get(&am->am_vol, an->an_id, &ino) == 0) {
        an->an_ino = ino;
        an->an_parent = ino.parent_id;
    }
}

#define APFS_WCALL(am, an, other, call) ({ \
    int __e = (call); \
    if (__e == 0) { apfs_node_refresh((am), (an)); apfs_node_refresh((am), (other)); apfs_wdirty((am), true); } \
    else { apfs_wcheck_ro((am)); } \
    __e; \
})

static int apfs_w_setattr(struct apfs_wtx *w, uint64_t id, const struct apfs_wattr *a) {
    (void)w;
    if (id >= 32 || mock_inodes[id].obj_id != id) return ENOENT;
    if (a->set & APFS_WA_IFLAGS) {
        mock_inodes[id].internal_flags = (mock_inodes[id].internal_flags | a->iflags_on) & ~a->iflags_off;
    }
    if (a->set & APFS_WA_FLAGS) {
        mock_inodes[id].bsd_flags = a->flags;
    }
    mock_inodes[id].write_gen++;
    return 0;
}

static int apfs_w_transfer_docid(struct apfs_wtx *w, uint64_t src_id, uint64_t dst_id) {
    (void)w;
    if (src_id == dst_id || src_id >= 32 || dst_id >= 32) return EINVAL;
    struct apfs_inode *s = &mock_inodes[src_id], *d = &mock_inodes[dst_id];
    if (s->obj_id != src_id || d->obj_id != dst_id) return ENOENT;
    if (!(s->bsd_flags & UF_TRACKED) || s->doc_id == 0) return EINVAL;
    if ((d->bsd_flags & UF_TRACKED) || d->doc_id != 0) return EEXIST;
    d->doc_id = s->doc_id;
    d->bsd_flags |= UF_TRACKED;
    d->write_gen++;
    s->doc_id = 0;
    s->bsd_flags &= ~UF_TRACKED;
    s->write_gen++;
    return 0;
}

static int apfs_readdir(struct apfs_vol *vol, uint64_t dir_id, apfs_dir_cb cb, void *ctx) {
    (void)vol;
    if (dir_id == 10) {
        if (mock_inodes[11].obj_id == 11) cb(ctx, "f1", 2, 11, 8);
        if (mock_inodes[12].obj_id == 12) cb(ctx, "sub", 3, 12, 4);
    } else if (dir_id == 12) {
        if (mock_has_file13 && mock_inodes[13].obj_id == 13) cb(ctx, "f2", 2, 13, 8);
    }
    return 0;
}

static int apfs_seek(struct apfs_btree *tree, uint64_t obj_id, uint8_t type, struct apfs_cursor *cur) {
    (void)tree; (void)obj_id; (void)type;
    cur->idx = 0;
    return 0;
}
static int apfs_cursor_next(struct apfs_cursor *cur, struct apfs_rec *rec) {
    (void)cur; (void)rec;
    return ENOENT;
}
static int apfs_xfields_find(const uint8_t *buf, uint16_t len, uint8_t want, const uint8_t **out, uint16_t *out_len) {
    (void)buf; (void)len; (void)want; (void)out; (void)out_len;
    return ENOENT;
}

/* Mock descriptor table for vnode_getfromfd / vnode_put / vnode_authorize. */
static vnode_t mock_fds[16];
static int mock_fd_err[16];

static int vnode_getfromfd(vfs_context_t ctx, int fd, vnode_t *vpp) {
    (void)ctx;
    *vpp = NULLVP;
    if (fd < 0 || fd >= 16) return EBADF;
    if (mock_fd_err[fd] != 0) return mock_fd_err[fd];
    if (mock_fds[fd] == NULL) return EBADF;
    mock_fds[fd]->refcnt++;
    *vpp = mock_fds[fd];
    return 0;
}
static void vnode_put(vnode_t vp) {
    assert(vp != NULL && vp->refcnt > 0);
    vp->refcnt--;
}
static int vnode_authorize(vnode_t vp, vnode_t dvp, uint32_t action, vfs_context_t ctx) {
    (void)dvp; (void)action; (void)ctx;
    return vp->auth_err;
}

#include "apfs_vnops_ioctl.inc"

static void init_vp(struct vnode *vp, enum mock_vtype vt, mount_t mp, struct apfs_mount *am, uint64_t id) {
    memset(vp, 0, sizeof(*vp));
    vp->vtype = vt;
    vp->mp = mp;
    vp->inline_node.an_mount = am;
    vp->inline_node.an_id = id;
    vp->inline_node.an_parent = mock_inodes[id].parent_id;
    vp->inline_node.an_ino = mock_inodes[id];
    vp->fsnode = &vp->inline_node;
}

int main(void) {
    struct mount mp_main = { .id = 1 }, mp_other = { .id = 2 };
    struct apfs_wtx wtx = {0};
    struct apfs_mount am = { .am_mp = &mp_main, .am_nx = { .block_size = 4096 }, .am_w = &wtx };
    struct apfs_mount am_graft = { .am_mp = &mp_main, .am_nx = { .block_size = 4096 }, .am_w = NULL };

    mock_inodes[2] = (struct apfs_inode){ .obj_id = 2, .parent_id = 1, .mode = APFS_S_IFDIR | 0755, .write_gen = 1 };
    mock_inodes[10] = (struct apfs_inode){ .obj_id = 10, .parent_id = 2, .mode = APFS_S_IFDIR | 0755, .write_gen = 1 };
    mock_inodes[11] = (struct apfs_inode){ .obj_id = 11, .parent_id = 10, .mode = APFS_S_IFREG | 0644, .nchildren = 1, .size = 1234, .write_gen = 1 };
    mock_inodes[12] = (struct apfs_inode){ .obj_id = 12, .parent_id = 10, .mode = APFS_S_IFDIR | 0755, .write_gen = 1 };
    mock_inodes[13] = (struct apfs_inode){ .obj_id = 13, .parent_id = 12, .mode = APFS_S_IFREG | 0644, .nchildren = 1, .size = 5000, .alloced_size = 8192, .write_gen = 2 };
    mock_inodes[14] = (struct apfs_inode){ .obj_id = 14, .parent_id = 10, .mode = APFS_S_IFREG | 0644, .nchildren = 1, .write_gen = 1 };
    mock_inodes[15] = (struct apfs_inode){ .obj_id = 15, .parent_id = 10, .mode = APFS_S_IFIFO | 0644, .nchildren = 1, .write_gen = 1 };

    struct vnode dir_vp, sub_vp, reg_vp, dst_vp, fifo_vp, foreign_vp, graft_vp;
    init_vp(&dir_vp, MV_DIR, &mp_main, &am, 10);
    init_vp(&sub_vp, MV_DIR, &mp_main, &am, 12);
    init_vp(&reg_vp, MV_REG, &mp_main, &am, 11);
    init_vp(&dst_vp, MV_REG, &mp_main, &am, 14);
    init_vp(&fifo_vp, MV_FIFO, &mp_main, &am, 15);
    memset(&foreign_vp, 0, sizeof(foreign_vp));
    foreign_vp.vtype = MV_REG;
    foreign_vp.mp = &mp_other;
    foreign_vp.fsnode = (struct apfs_node *)(uintptr_t)0xdeadbeefULL; /* must never be dereferenced */
    init_vp(&graft_vp, MV_REG, &mp_main, &am_graft, 14);

    /* 1. Purgeable ioctls match macOS APFS contract. */
    uint64_t pflags = 0xdeadbeefULL;
    struct vnop_ioctl_args ap = { .a_vp = &dir_vp, .a_command = APFS_IOC_GET_PURGEABLE_FLAGS, .a_data = (caddr_t)&pflags };
    assert(apfs_vnop_ioctl(&ap) == 0 && pflags == 0);

    struct apfs_purgeable_info pinfo;
    memset(&pinfo, 0xaa, sizeof(pinfo));
    ap = (struct vnop_ioctl_args){ .a_vp = &reg_vp, .a_command = APFS_IOC_GET_PURGEABLE_INFO, .a_data = (caddr_t)&pinfo };
    assert(apfs_vnop_ioctl(&ap) == 0);
    for (int i = 0; i < 6; i++) assert(pinfo.words[i] == 0);

    struct apfs_update_purgency up = { .words = { 1, 2, 3 } };
    ap = (struct vnop_ioctl_args){ .a_vp = &dir_vp, .a_command = APFS_IOC_UPDATE_PURGENCY, .a_data = (caddr_t)&up };
    assert(apfs_vnop_ioctl(&ap) == 0);

    struct apfs_purgeable_ext pext = {0};
    ap = (struct vnop_ioctl_args){ .a_vp = &dir_vp, .a_command = APFS_IOC_GET_PURGEABLE_EXT, .a_data = (caddr_t)&pext };
    assert(apfs_vnop_ioctl(&ap) == ENOTSUP);

    /* 2. Dir stats contracts. */
    uint64_t arg = 0;
    ap = (struct vnop_ioctl_args){ .a_vp = &reg_vp, .a_command = APFS_IOC_MAINTAIN_DIR_STATS, .a_data = (caddr_t)&arg };
    assert(apfs_vnop_ioctl(&ap) == EINVAL);
    struct apfs_dir_stats ds = { .version = 1 };
    ap = (struct vnop_ioctl_args){ .a_vp = &reg_vp, .a_command = APFS_IOC_GET_DIR_STATS, .a_data = (caddr_t)&ds };
    assert(apfs_vnop_ioctl(&ap) == EINVAL);
    ap = (struct vnop_ioctl_args){ .a_vp = &dir_vp, .a_command = APFS_IOC_GET_DIR_STATS, .a_data = (caddr_t)&ds };
    assert(apfs_vnop_ioctl(&ap) == ENOTSUP);

    ap = (struct vnop_ioctl_args){ .a_vp = &dir_vp, .a_command = APFS_IOC_MAINTAIN_DIR_STATS, .a_data = (caddr_t)&arg };
    assert(apfs_vnop_ioctl(&ap) == 0);
    memset(&ds, 0, sizeof(ds));
    ds.version = 1;
    ap = (struct vnop_ioctl_args){ .a_vp = &dir_vp, .a_command = APFS_IOC_GET_DIR_STATS, .a_data = (caddr_t)&ds };
    assert(apfs_vnop_ioctl(&ap) == 0 && ds.num_children == 2 && ds.total_size == 4096);
    uint64_t gen1 = ds.gen_count;

    mock_has_file13 = 1;
    mock_inodes[12].write_gen++;
    assert(apfs_vnop_ioctl(&ap) == 0 && ds.num_children == 3 && ds.total_size == 4096 + 8192 && ds.gen_count > gen1);

    for (uint64_t id = 100; id < 106; id++) assert(apfs_dirstat_enable(&am, id) == 0);
    assert(am.am_ndirstats == APFS_DIRSTAT_MAX);
    dir_vp.inline_node.an_ino.internal_flags |= APFS_INODE_MAINTAIN_DIR_STATS;
    assert(apfs_vnop_ioctl(&ap) == 0 && ds.num_children == 3);

    /* 3. Volume role, SpaceAttribution DIR_STATS_OP, clone info, FS purgeable. */
    uint16_t role = 0;
    ap = (struct vnop_ioctl_args){ .a_vp = &dir_vp, .a_command = APFS_IOC_GET_VOLUME_ROLE, .a_data = (caddr_t)&role };
    assert(apfs_vnop_ioctl(&ap) == 0 && role == APFS_VOL_ROLE_DATA);
    am.am_vol.role = APFS_VOL_ROLE_SYSTEM;
    assert(apfs_vnop_ioctl(&ap) == 0 && role == APFS_VOL_ROLE_SYSTEM);
    am.am_vol.role = APFS_VOL_ROLE_NONE;

    dir_vp.inline_node.an_ino.internal_flags &= ~APFS_INODE_MAINTAIN_DIR_STATS;
    struct apfs_dir_stats_op op = { .version = 3, .op = APFS_DIR_STATS_OP_GET, .flags = 1 };
    ap = (struct vnop_ioctl_args){ .a_vp = &dir_vp, .a_command = APFS_IOC_DIR_STATS_OP, .a_data = (caddr_t)&op };
    assert(apfs_vnop_ioctl(&ap) == ENOTSUP);
    op = (struct apfs_dir_stats_op){ .version = 3, .op = APFS_DIR_STATS_OP_SET, .flags = 0x1c };
    assert(apfs_vnop_ioctl(&ap) == 0 && (op.flags & APFS_DIR_STATS_FLAG_SAF) != 0);
    op = (struct apfs_dir_stats_op){ .version = 3, .op = APFS_DIR_STATS_OP_GET, .flags = 1 };
    assert(apfs_vnop_ioctl(&ap) == 0 && op.num_children == 3 && op.purgeable_size == 0);

    struct apfs_clone_info ci = { .flags = 0xFF };
    ap = (struct vnop_ioctl_args){ .a_vp = &reg_vp, .a_command = APFS_IOC_GET_CLONE_INFO, .a_data = (caddr_t)&ci };
    assert(apfs_vnop_ioctl(&ap) == 0 && ci.flags == 0 && ci.dstream_id == 11);

    struct apfs_fs_purgeable fsp;
    memset(&fsp, 0x55, sizeof(fsp));
    ap = (struct vnop_ioctl_args){ .a_vp = &dir_vp, .a_command = APFS_IOC_GET_FS_PURGEABLE, .a_data = (caddr_t)&fsp };
    assert(apfs_vnop_ioctl(&ap) == 0 && fsp.words[0] == 0 && fsp.words[28] == 0);

    /* 4. APFS_IOC_PARENT_SYNCROOT (74) vs APFS_IOC_GET_SYNC_ROOT (115). */
    uint32_t sr_on = 1;
    ap = (struct vnop_ioctl_args){ .a_vp = &dir_vp, .a_command = APFS_IOC_SET_SYNCROOT, .a_data = (caddr_t)&sr_on };
    assert(apfs_vnop_ioctl(&ap) == 0);
    uint64_t sr_val = 999;
    /* On the syncroot directory itself: PARENT_SYNCROOT is 0, GET_SYNC_ROOT is 10. */
    ap = (struct vnop_ioctl_args){ .a_vp = &dir_vp, .a_command = APFS_IOC_PARENT_SYNCROOT, .a_data = (caddr_t)&sr_val };
    assert(apfs_vnop_ioctl(&ap) == 0 && sr_val == 0);
    ap = (struct vnop_ioctl_args){ .a_vp = &dir_vp, .a_command = APFS_IOC_GET_SYNC_ROOT, .a_data = (caddr_t)&sr_val };
    assert(apfs_vnop_ioctl(&ap) == 0 && sr_val == 10);
    /* On a child or grandchild: both return 10. */
    ap = (struct vnop_ioctl_args){ .a_vp = &sub_vp, .a_command = APFS_IOC_PARENT_SYNCROOT, .a_data = (caddr_t)&sr_val };
    assert(apfs_vnop_ioctl(&ap) == 0 && sr_val == 10);
    ap = (struct vnop_ioctl_args){ .a_vp = &sub_vp, .a_command = APFS_IOC_GET_SYNC_ROOT, .a_data = (caddr_t)&sr_val };
    assert(apfs_vnop_ioctl(&ap) == 0 && sr_val == 10);

    /* 5. APFS_IOC_DOC_ID_TO_FILE_ID via am_hash fast path and orphan exclusion. */
    mock_inodes[11].bsd_flags = UF_TRACKED;
    mock_inodes[11].doc_id = 4242;
    apfs_node_refresh(&am, &reg_vp.inline_node);
    am.am_hash[3] = &reg_vp.inline_node;

    struct apfs_doc_id_to_file_id dr = { .doc_id = 0 };
    ap = (struct vnop_ioctl_args){ .a_vp = &dir_vp, .a_command = APFS_IOC_DOC_ID_TO_FILE_ID, .a_data = (caddr_t)&dr };
    assert(apfs_vnop_ioctl(&ap) == ENOENT);

    dr = (struct apfs_doc_id_to_file_id){ .doc_id = 4242, .flags = 0x99 };
    assert(apfs_vnop_ioctl(&ap) == 0 && dr.file_id == 11 && dr.flags == 0);

    reg_vp.inline_node.an_orphan = true;
    dr = (struct apfs_doc_id_to_file_id){ .doc_id = 4242 };
    assert(apfs_vnop_ioctl(&ap) == ENOENT);
    reg_vp.inline_node.an_orphan = false;

    /* 6. HFSIOC_TRANSFER_DOCUMENT_ID VFS boundary, refcount, and authorization checks. */
    mock_fds[3] = &reg_vp;
    mock_fds[4] = &dst_vp;
    mock_fds[5] = &foreign_vp;
    mock_fds[6] = &graft_vp;
    mock_fds[7] = &fifo_vp;
    mock_fd_err[8] = ENOTSUP; /* pipe / socket fd */

    uint32_t target_fd = 0xffffffffu;
    ap = (struct vnop_ioctl_args){ .a_vp = &reg_vp, .a_command = HFSIOC_TRANSFER_DOCUMENT_ID, .a_data = (caddr_t)&target_fd };
    assert(apfs_vnop_ioctl(&ap) == EBADF);
    target_fd = 9;
    assert(apfs_vnop_ioctl(&ap) == EBADF);
    target_fd = 8;
    assert(apfs_vnop_ioctl(&ap) == EINVAL); /* pipe ENOTSUP mapped to EINVAL */

    /* Cross-mount foreign vnode (fsnode poison not dereferenced) and grafted sub-mount -> EXDEV. */
    target_fd = 5;
    assert(apfs_vnop_ioctl(&ap) == EXDEV && foreign_vp.refcnt == 0);
    target_fd = 6;
    assert(apfs_vnop_ioctl(&ap) == EXDEV && graft_vp.refcnt == 0);

    /* Self-transfer -> EINVAL without losing doc_id or leaking refcnt. */
    target_fd = 3;
    assert(apfs_vnop_ioctl(&ap) == EINVAL && reg_vp.refcnt == 0 && reg_vp.inline_node.an_ino.doc_id == 4242);

    /* Non-trackable FIFO vnode -> EINVAL. */
    target_fd = 7;
    assert(apfs_vnop_ioctl(&ap) == EINVAL && fifo_vp.refcnt == 0);

    /* Read-only / broken wtx -> EROFS. */
    mock_wtx_broken = true;
    target_fd = 4;
    assert(apfs_vnop_ioctl(&ap) == EROFS && dst_vp.refcnt == 0);
    mock_wtx_broken = false;

    /* Orphan destination -> EINVAL. */
    dst_vp.inline_node.an_orphan = true;
    assert(apfs_vnop_ioctl(&ap) == EINVAL && dst_vp.refcnt == 0);
    dst_vp.inline_node.an_orphan = false;

    /* Kauth EACCES translated to EPERM, refcnt balanced. */
    dst_vp.auth_err = EACCES;
    assert(apfs_vnop_ioctl(&ap) == EPERM && dst_vp.refcnt == 0);
    dst_vp.auth_err = 0;

    /* Valid transfer moves doc_id and UF_TRACKED to dst_vp and refreshes both cached apfs_nodes. */
    assert(apfs_vnop_ioctl(&ap) == 0 && dst_vp.refcnt == 0);
    assert(reg_vp.inline_node.an_ino.doc_id == 0 && (reg_vp.inline_node.an_ino.bsd_flags & UF_TRACKED) == 0);
    assert(dst_vp.inline_node.an_ino.doc_id == 4242 && (dst_vp.inline_node.an_ino.bsd_flags & UF_TRACKED) != 0);

    /* 7. SF_DATALESS placeholder creation remains unimplemented (ENOTTY). */
    uint64_t dl_req[2] = {0, 0};
    ap = (struct vnop_ioctl_args){ .a_vp = &reg_vp, .a_command = APFS_IOC_SET_DATALESS_CMPFS_ATTRS, .a_data = (caddr_t)dl_req };
    assert(apfs_vnop_ioctl(&ap) == ENOTTY);

    kfree_data(am.am_dirstats, APFS_DIRSTAT_MAX * sizeof(*am.am_dirstats));
    puts("PASS: Suite 1 (APFS vnop_ioctl unit & boundary tests)");
    return 0;
}
"""


BTREE_E2E_HARNESS = r"""
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <unistd.h>

#include "apfs_lib.h"
#include "apfs_write.h"

#ifndef __unused
#define __unused __attribute__((unused))
#endif

#define APFS_HASH_BUCKETS 64
#define APFS_DIRSTAT_MAX 16
#define UF_COMPRESSED 0x00000020u
#define UF_TRACKED 0x00000040u
#define F_FULLFSYNC 51
#define F_BARRIERFSYNC 85
#define Z_WAITOK 0
#define Z_ZERO 1
#define NULLVP NULL
#define KAUTH_VNODE_WRITE_ATTRIBUTES 1u

#define os_atomic_load(p, order) (*(p))

struct fsioc_cas_bsdflags { uint32_t expected_flags, new_flags, actual_flags; };
#define FSIOC_CAS_BSDFLAGS _IOWR('A', 20, struct fsioc_cas_bsdflags)

#if !defined(__APPLE__)
typedef char *caddr_t;
#endif
typedef struct vnode *vnode_t;
typedef struct mount *mount_t;
typedef void *vfs_context_t;

struct mount { int id; };
struct apfs_node;
struct apfs_mount {
    mount_t am_mp;
    struct apfs_nx am_nx;
    struct apfs_vol am_vol;
    struct apfs_node *am_hash[APFS_HASH_BUCKETS];
    uint64_t *am_dirstats;
    uint32_t am_ndirstats, am_dirstat_next;
    struct apfs_wtx *am_w;
    uint32_t lock_shared_acquires;
};
struct apfs_node {
    struct apfs_node *an_next;
    struct apfs_mount *am_mount;
    struct apfs_mount *an_mount;
    uint64_t an_id, an_parent;
    struct apfs_inode an_ino;
    bool an_orphan, an_gone;
};
struct vnode {
    uint16_t mode_type;
    mount_t mp;
    int refcnt;
    struct apfs_node node;
};
struct vnop_ioctl_args { vnode_t a_vp; u_long a_command; caddr_t a_data; int a_fflag; vfs_context_t a_context; };

#define APFS_VP(vp) (&(vp)->node)
#define vnode_isdir(vp) ((vp)->mode_type == APFS_S_IFDIR)
#define vnode_isreg(vp) ((vp)->mode_type == APFS_S_IFREG)
#define vnode_islnk(vp) ((vp)->mode_type == APFS_S_IFLNK)
#define vnode_mount(vp) ((vp)->mp)

static void *kalloc_data(size_t sz, int flags) {
    void *p = malloc(sz ? sz : 1);
    if (p && (flags & Z_ZERO)) memset(p, 0, sz);
    return p;
}
static void kfree_data(void *p, size_t sz) { (void)sz; free(p); }
static void apfs_lock_shared(struct apfs_mount *am) { am->lock_shared_acquires++; }
static void apfs_unlock_shared(struct apfs_mount *am) { (void)am; }
static void apfs_lock_exclusive(struct apfs_mount *am) { (void)am; }
static void apfs_unlock_exclusive(struct apfs_mount *am) { (void)am; }
static struct apfs_wtx *apfs_wtx_of(struct apfs_mount *am) { return am->am_w; }
static int apfs_sync_pages(vnode_t vp, bool wait) { (void)vp; (void)wait; return 0; }
static int apfs_wflush(struct apfs_mount *am) { return apfs_wtx_commit(am->am_w); }
static bool apfs_has_decmpfs(struct apfs_mount *am, struct apfs_node *an) { (void)am; (void)an; return false; }
static void apfs_wdirty(struct apfs_mount *am, bool here) { (void)am; (void)here; }
static void apfs_wcheck_ro(struct apfs_mount *am) { (void)am; }
static uint64_t apfs_graft_ino(const struct apfs_mount *am, uint64_t id) { (void)am; return id; }
static int apfs_graft_ioctl(vnode_t vp, u_long cmd, caddr_t data, vfs_context_t ctx) {
    (void)vp; (void)cmd; (void)data; (void)ctx; return ENOTTY;
}

static void apfs_node_refresh(struct apfs_mount *am, struct apfs_node *an) {
    struct apfs_inode ino;
    if (an != NULL && apfs_inode_get(&am->am_vol, an->an_id, &ino) == 0) {
        an->an_ino = ino;
        an->an_parent = ino.parent_id;
    }
}

#define APFS_WCALL(am, an, other, call) ({ \
    int __e = (call); \
    if (__e == 0) { apfs_node_refresh((am), (an)); apfs_node_refresh((am), (other)); apfs_wdirty((am), true); } \
    else { apfs_wcheck_ro((am)); } \
    __e; \
})

static vnode_t e2e_fds[32];
static int vnode_getfromfd(vfs_context_t ctx, int fd, vnode_t *vpp) {
    (void)ctx;
    *vpp = NULLVP;
    if (fd < 0 || fd >= 32 || e2e_fds[fd] == NULL) return EBADF;
    e2e_fds[fd]->refcnt++;
    *vpp = e2e_fds[fd];
    return 0;
}
static void vnode_put(vnode_t vp) {
    assert(vp != NULL && vp->refcnt > 0);
    vp->refcnt--;
}
static int vnode_authorize(vnode_t vp, vnode_t dvp, uint32_t action, vfs_context_t ctx) {
    (void)vp; (void)dvp; (void)action; (void)ctx;
    return 0;
}

#include "apfs_vnops_ioctl.inc"

static int dev_pread(void *ctx, uint64_t off, void *buf, size_t len) {
    int fd = *(int *)ctx;
    ssize_t n = pread(fd, buf, len, (off_t)off);
    return n == (ssize_t)len ? 0 : EIO;
}
static int dev_pwrite(void *ctx, uint64_t off, const void *buf, size_t len) {
    int fd = *(int *)ctx;
    ssize_t n = pwrite(fd, buf, len, (off_t)off);
    return n == (ssize_t)len ? 0 : EIO;
}
static int dev_flush(void *ctx) {
    (void)ctx;
    return 0;
}

static void bind_vp(struct vnode *vp, struct apfs_mount *am, uint64_t id, bool attach_hash) {
    memset(vp, 0, sizeof(*vp));
    vp->mp = am->am_mp;
    vp->node.an_mount = am;
    vp->node.an_id = id;
    assert(apfs_inode_get(&am->am_vol, id, &vp->node.an_ino) == 0);
    vp->node.an_parent = vp->node.an_ino.parent_id;
    vp->mode_type = (uint16_t)(vp->node.an_ino.mode & APFS_S_IFMT);
    if (attach_hash) {
        uint32_t b = (uint32_t)(id % APFS_HASH_BUCKETS);
        vp->node.an_next = am->am_hash[b];
        am->am_hash[b] = &vp->node;
    }
}

int main(int argc, char **argv) {
    assert(argc == 2);
    int fd = open(argv[1], O_RDWR);
    assert(fd >= 0);

    struct mount mp = { .id = 1 };
    struct apfs_mount am;
    memset(&am, 0, sizeof(am));
    am.am_mp = &mp;

    struct apfs_dev dev = {
        .ctx = &fd,
        .read = dev_pread,
        .read_data = dev_pread,
        .write = dev_pwrite,
        .flush = dev_flush,
    };
    assert(apfs_nx_open(&am.am_nx, &dev) == 0);
    assert(apfs_vol_open(&am.am_nx, 0, &am.am_vol) == 0);
    assert(apfs_wtx_attach(&am.am_vol, &am.am_w) == 0);

    /* Populate >300 files with extents & xattrs so cold B-tree doc_id scan crosses multiple 256-object slices. */
    uint64_t bulk_dir = 0;
    struct apfs_wnew dir_new = { .mode = APFS_S_IFDIR | 0755, .uid = 501, .gid = 501 };
    assert(apfs_w_create(am.am_w, APFS_ROOT_DIR_INO_NUM, "bulk", 4, &dir_new, &bulk_dir) == 0);
    uint8_t payload[128];
    memset(payload, 0x41, sizeof(payload));
    for (int idx = 0; idx < 310; idx++) {
        char name[32];
        int nlen = snprintf(name, sizeof(name), "item_%03d", idx);
        uint64_t fid = 0;
        struct apfs_wnew fnew = { .mode = APFS_S_IFREG | 0644, .uid = 501, .gid = 501 };
        assert(apfs_w_create(am.am_w, bulk_dir, name, (size_t)nlen, &fnew, &fid) == 0);
        if ((idx % 10) == 0) {
            assert(apfs_w_write(am.am_w, fid, 0, payload, sizeof(payload)) == 0);
            assert(apfs_w_setxattr(am.am_w, fid, "user.tag", "v", 1, 0) == 0);
        }
    }

    /* Create src, dst, other_tracked, sub_dir, sub_dir2, and symlink after the 310 bulk objects. */
    uint64_t src_id = 0, dst_id = 0, other_id = 0, d1_id = 0, d2_id = 0, lnk_id = 0;
    struct apfs_wnew reg_new = { .mode = APFS_S_IFREG | 0644, .uid = 501, .gid = 501 };
    struct apfs_wnew lnk_new = { .mode = APFS_S_IFLNK | 0755, .uid = 501, .gid = 501, .target = "src", .target_len = 3 };
    assert(apfs_w_create(am.am_w, APFS_ROOT_DIR_INO_NUM, "src", 3, &reg_new, &src_id) == 0);
    assert(apfs_w_create(am.am_w, APFS_ROOT_DIR_INO_NUM, "dst", 3, &reg_new, &dst_id) == 0);
    assert(apfs_w_create(am.am_w, APFS_ROOT_DIR_INO_NUM, "other", 5, &reg_new, &other_id) == 0);
    assert(apfs_w_create(am.am_w, APFS_ROOT_DIR_INO_NUM, "d1", 2, &dir_new, &d1_id) == 0);
    assert(apfs_w_create(am.am_w, APFS_ROOT_DIR_INO_NUM, "d2", 2, &dir_new, &d2_id) == 0);
    assert(apfs_w_create(am.am_w, d1_id, "lnk", 3, &lnk_new, &lnk_id) == 0);

    struct vnode src_vp, dst_vp, other_vp, d1_vp, d2_vp, lnk_vp;
    bind_vp(&src_vp, &am, src_id, true);
    bind_vp(&dst_vp, &am, dst_id, true);
    bind_vp(&other_vp, &am, other_id, true);
    bind_vp(&d1_vp, &am, d1_id, true);
    bind_vp(&d2_vp, &am, d2_id, true);
    bind_vp(&lnk_vp, &am, lnk_id, true);

    e2e_fds[3] = &src_vp;
    e2e_fds[4] = &dst_vp;
    e2e_fds[5] = &other_vp;
    e2e_fds[6] = &d1_vp;
    e2e_fds[7] = &d2_vp;
    e2e_fds[8] = &lnk_vp;

    /* 1. Untracked transfer fails with EINVAL without advancing wtx ops. */
    uint64_t ops_before = apfs_wtx_ops(am.am_w);
    uint32_t target_fd = 4;
    struct vnop_ioctl_args ap = { .a_vp = &src_vp, .a_command = HFSIOC_TRANSFER_DOCUMENT_ID, .a_data = (caddr_t)&target_fd };
    assert(apfs_vnop_ioctl(&ap) == EINVAL);
    assert(apfs_wtx_ops(am.am_w) == ops_before);

    /* 2. Track src_vp via FSIOC_CAS_BSDFLAGS and verify doc_id allocation. */
    struct fsioc_cas_bsdflags cas = { .expected_flags = 0, .new_flags = UF_TRACKED };
    ap = (struct vnop_ioctl_args){ .a_vp = &src_vp, .a_command = FSIOC_CAS_BSDFLAGS, .a_data = (caddr_t)&cas };
    assert(apfs_vnop_ioctl(&ap) == 0);
    uint32_t doc1 = src_vp.node.an_ino.doc_id;
    assert(doc1 >= 3 && (src_vp.node.an_ino.bsd_flags & UF_TRACKED) != 0);

    /* 3. Resolve doc1 via am_hash fast path, then clear am_hash to force multi-slice B-tree scan. */
    struct apfs_doc_id_to_file_id dr = { .doc_id = doc1 };
    ap = (struct vnop_ioctl_args){ .a_vp = &d1_vp, .a_command = APFS_IOC_DOC_ID_TO_FILE_ID, .a_data = (caddr_t)&dr };
    assert(apfs_vnop_ioctl(&ap) == 0 && dr.file_id == src_id);

    memset(am.am_hash, 0, sizeof(am.am_hash));
    am.lock_shared_acquires = 0;
    dr = (struct apfs_doc_id_to_file_id){ .doc_id = doc1, .flags = 0x77 };
    assert(apfs_vnop_ioctl(&ap) == 0 && dr.file_id == src_id && dr.flags == 0);
    /* >310 objects with slice=256 requires at least 2 lock slices (+ 1 am_hash check = >= 3). */
    assert(am.lock_shared_acquires >= 3);

    /* Non-existent doc_id returns ENOENT. */
    dr = (struct apfs_doc_id_to_file_id){ .doc_id = 999999u };
    assert(apfs_vnop_ioctl(&ap) == ENOENT);

    /* 4. Atomic transfer src_vp -> dst_vp updates both inodes, bumps write_gen, and redirects doc_id lookup. */
    uint32_t src_gen0 = src_vp.node.an_ino.write_gen;
    uint32_t dst_gen0 = dst_vp.node.an_ino.write_gen;
    target_fd = 4;
    ap = (struct vnop_ioctl_args){ .a_vp = &src_vp, .a_command = HFSIOC_TRANSFER_DOCUMENT_ID, .a_data = (caddr_t)&target_fd };
    assert(apfs_vnop_ioctl(&ap) == 0);
    assert(src_vp.node.an_ino.doc_id == 0 && (src_vp.node.an_ino.bsd_flags & UF_TRACKED) == 0);
    assert(dst_vp.node.an_ino.doc_id == doc1 && (dst_vp.node.an_ino.bsd_flags & UF_TRACKED) != 0);
    assert(src_vp.node.an_ino.write_gen > src_gen0 && dst_vp.node.an_ino.write_gen > dst_gen0);

    dr = (struct apfs_doc_id_to_file_id){ .doc_id = doc1 };
    ap = (struct vnop_ioctl_args){ .a_vp = &d1_vp, .a_command = APFS_IOC_DOC_ID_TO_FILE_ID, .a_data = (caddr_t)&dr };
    assert(apfs_vnop_ioctl(&ap) == 0 && dr.file_id == dst_id);

    /* 5. Transfer onto already-tracked destination returns EEXIST without mutating either inode. */
    cas = (struct fsioc_cas_bsdflags){ .expected_flags = 0, .new_flags = UF_TRACKED };
    ap = (struct vnop_ioctl_args){ .a_vp = &other_vp, .a_command = FSIOC_CAS_BSDFLAGS, .a_data = (caddr_t)&cas };
    assert(apfs_vnop_ioctl(&ap) == 0);
    uint32_t doc2 = other_vp.node.an_ino.doc_id;
    assert(doc2 > doc1);

    ops_before = apfs_wtx_ops(am.am_w);
    target_fd = 4; /* dst_vp already holds doc1 */
    ap = (struct vnop_ioctl_args){ .a_vp = &other_vp, .a_command = HFSIOC_TRANSFER_DOCUMENT_ID, .a_data = (caddr_t)&target_fd };
    assert(apfs_vnop_ioctl(&ap) == EEXIST);
    assert(apfs_wtx_ops(am.am_w) == ops_before);
    assert(other_vp.node.an_ino.doc_id == doc2 && dst_vp.node.an_ino.doc_id == doc1);

    /* 6. Clearing UF_TRACKED via FSIOC_CAS_BSDFLAGS deletes DOCUMENT_ID xfield and makes resolve return ENOENT. */
    cas = (struct fsioc_cas_bsdflags){ .expected_flags = UF_TRACKED, .new_flags = 0 };
    ap = (struct vnop_ioctl_args){ .a_vp = &other_vp, .a_command = FSIOC_CAS_BSDFLAGS, .a_data = (caddr_t)&cas };
    assert(apfs_vnop_ioctl(&ap) == 0);
    assert(other_vp.node.an_ino.doc_id == 0 && (other_vp.node.an_ino.bsd_flags & UF_TRACKED) == 0);
    dr = (struct apfs_doc_id_to_file_id){ .doc_id = doc2 };
    ap = (struct vnop_ioctl_args){ .a_vp = &d1_vp, .a_command = APFS_IOC_DOC_ID_TO_FILE_ID, .a_data = (caddr_t)&dr };
    assert(apfs_vnop_ioctl(&ap) == ENOENT);

    /* 7. Directory -> directory and directory -> symlink transfers work, and syncroot 115 vs 74 matches. */
    cas = (struct fsioc_cas_bsdflags){ .expected_flags = 0, .new_flags = UF_TRACKED };
    ap = (struct vnop_ioctl_args){ .a_vp = &d1_vp, .a_command = FSIOC_CAS_BSDFLAGS, .a_data = (caddr_t)&cas };
    assert(apfs_vnop_ioctl(&ap) == 0);
    uint32_t ddoc = d1_vp.node.an_ino.doc_id;
    target_fd = 7; /* d2_vp */
    ap = (struct vnop_ioctl_args){ .a_vp = &d1_vp, .a_command = HFSIOC_TRANSFER_DOCUMENT_ID, .a_data = (caddr_t)&target_fd };
    assert(apfs_vnop_ioctl(&ap) == 0 && d2_vp.node.an_ino.doc_id == ddoc);

    target_fd = 8; /* lnk_vp */
    ap = (struct vnop_ioctl_args){ .a_vp = &d2_vp, .a_command = HFSIOC_TRANSFER_DOCUMENT_ID, .a_data = (caddr_t)&target_fd };
    assert(apfs_vnop_ioctl(&ap) == 0 && lnk_vp.node.an_ino.doc_id == ddoc);

    uint32_t sr_on = 1;
    ap = (struct vnop_ioctl_args){ .a_vp = &d1_vp, .a_command = APFS_IOC_SET_SYNCROOT, .a_data = (caddr_t)&sr_on };
    assert(apfs_vnop_ioctl(&ap) == 0);
    uint64_t sr = 0;
    ap = (struct vnop_ioctl_args){ .a_vp = &d1_vp, .a_command = APFS_IOC_GET_SYNC_ROOT, .a_data = (caddr_t)&sr };
    assert(apfs_vnop_ioctl(&ap) == 0 && sr == d1_id);
    ap = (struct vnop_ioctl_args){ .a_vp = &lnk_vp, .a_command = APFS_IOC_GET_SYNC_ROOT, .a_data = (caddr_t)&sr };
    assert(apfs_vnop_ioctl(&ap) == 0 && sr == d1_id);

    /* 8. Unlinked open orphan (keep=true, nlink=0) is excluded from doc_id lookup and transfer, then reaped cleanly. */
    uint64_t removed_id = 0;
    bool gone = false;
    assert(apfs_w_remove(am.am_w, APFS_ROOT_DIR_INO_NUM, "dst", 3, false, true, &removed_id, &gone) == 0);
    assert(removed_id == dst_id && !gone);
    dr = (struct apfs_doc_id_to_file_id){ .doc_id = doc1 };
    ap = (struct vnop_ioctl_args){ .a_vp = &d1_vp, .a_command = APFS_IOC_DOC_ID_TO_FILE_ID, .a_data = (caddr_t)&dr };
    assert(apfs_vnop_ioctl(&ap) == ENOENT);
    /* Transferring out of or into the unlinked orphan inside apfs_w_transfer_docid also rejects with EINVAL. */
    assert(apfs_w_transfer_docid(am.am_w, dst_id, src_id) == EINVAL);
    assert(apfs_w_transfer_docid(am.am_w, lnk_id, dst_id) == EINVAL);
    assert(apfs_w_reap(am.am_w, dst_id) == 0);

    /* Commit all transactions so Python check-image.py validates on-disk B-tree & xfield invariants. */
    assert(apfs_wtx_commit(am.am_w) == 0);
    apfs_wtx_detach(am.am_w);
    apfs_nx_close(&am.am_nx);
    close(fd);
    puts("PASS: Suite 2 (Real on-disk APFS B-tree doc_id lookup, transfer, untrack & orphan tests)");
    return 0;
}
"""


def main():
    cc = os.environ.get("CC", "cc")
    asan_flags = ["-fsanitize=address,undefined"]
    with tempfile.TemporaryDirectory(prefix="apfs-ioctl-") as directory:
        tmp = Path(directory)

        # Suite 1: Direct unit & VFS boundary tests over apfs_vnops_ioctl.inc.
        unit_c = tmp / "unit.c"
        unit_exe = tmp / "unit"
        unit_c.write_text(UNIT_HARNESS)
        subprocess.run(
            [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wshadow",
             "-Wno-unused-function", *asan_flags, f"-I{APFS_DIR}",
             str(unit_c), "-o", str(unit_exe)],
            check=True,
        )
        subprocess.run([str(unit_exe)], check=True)

        # Suite 2: End-to-end on-disk B-tree tests over real mkapfs.py + apfs_lib.c + apfs_write.c.
        seed = tmp / "seed"
        seed.mkdir()
        img = tmp / "ioctl_e2e.apfs"
        subprocess.run(
            [sys.executable, str(TOOLS_APFS / "mkapfs.py"),
             "-o", str(img), "--blocks", "4096", f"data={seed}"],
            check=True,
        )

        deflate_o = tmp / "apfs_deflate.o"
        subprocess.run(
            [cc, "-std=c11", "-O1", "-g", *asan_flags, "-w",
             f"-I{TOOLS_APFS / 'host-shim'}",
             "-c", str(APFS_DIR / "apfs_deflate.c"), "-o", str(deflate_o)],
            check=True,
        )

        e2e_c = tmp / "e2e.c"
        e2e_exe = tmp / "e2e"
        e2e_c.write_text(BTREE_E2E_HARNESS)
        subprocess.run(
            [cc, "-std=c11", "-D_DEFAULT_SOURCE", "-O1", "-g", *asan_flags,
             "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
             f"-I{APFS_DIR}", f"-I{TOOLS_APFS / 'host-shim/commoncrypto'}",
             str(e2e_c),
             str(APFS_DIR / "apfs_lib.c"),
             str(APFS_DIR / "apfs_write.c"),
             str(APFS_DIR / "apfs_zbitmap.c"),
             str(deflate_o), "-lz", "-pthread", "-o", str(e2e_exe)],
            check=True,
        )
        subprocess.run([str(e2e_exe), str(img)], check=True)

        # Independent structural verification of the committed APFS image (apfsck -cw + apfs.py census).
        apfsck = ROOT / "xnu-deps/build/apfsprogs/apfsck/apfsck"
        if apfsck.is_file() and os.access(apfsck, os.X_OK):
            subprocess.run([str(apfsck), "-cw", str(img)], check=True)
        census = subprocess.run(
            [sys.executable, str(TOOLS_APFS / "apfs.py"), "census", str(img)],
            check=True, stdout=subprocess.PIPE, text=True,
        ).stdout
        assert "directories 3  regular 312  symlinks 1" in census and "0 bad" in census, census


if __name__ == "__main__":
    main()
