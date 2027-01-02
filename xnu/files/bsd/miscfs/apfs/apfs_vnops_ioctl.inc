/*
 * APFS and VFS fsctls on a mounted volume (included by apfs_vnops_write.inc).
 *
 * Non-dataless volume, syncroot, directory-statistics, purgeable and document-id contracts
 * used by FileProvider, GenerationalStorage, SpaceAttribution and XNU's namespace resolver.
 * Dataless placeholder creation (SF_DATALESS) stays unimplemented until VNOP materialization
 * upcalls are wired end-to-end.
 */
#pragma once

#ifdef KERNEL
#include <sys/kauth.h>
#endif

struct apfs_dir_stats {
	uint64_t version;               /* caller passes 1 */
	uint64_t flags;                 /* 0 */
	uint64_t num_children;          /* recursive descendant count */
	uint64_t total_size;            /* recursive allocated bytes of descendants */
	uint64_t gen_count;             /* >= 1, changes when descendants change */
};
struct apfs_clone_info {
	uint64_t flags;                 /* bit 1: cloned */
	uint64_t dstream_id;
};
struct apfs_fs_purgeable {
	uint64_t words[29];             /* 0xE8 bytes */
};
struct apfs_dir_stats_op {
	uint32_t version;               /* +0x00: 1 or 3 */
	uint32_t op;                    /* +0x04: 0 = GET, 1 = SET */
	uint64_t flags;                 /* +0x08: 0x04=SAF, 0x10=inconsistent, 0x02=by origin, 0x20=by key */
	uint32_t valid_fields;          /* +0x10: bitmask (0x0B required by SpaceAttribution) */
	uint32_t pad;                   /* +0x14 */
	uint64_t origin_id;             /* +0x18: directory inode id */
	uint64_t dir_stats_key;         /* +0x20: dir-stats key (equals origin_id here) */
	uint64_t parent_dir_stats_key;  /* +0x28: parent dir-stats key, or 0 */
	uint64_t gen_count;             /* +0x30 */
	uint64_t num_children;          /* +0x38: recursive descendant count */
	uint64_t total_size;            /* +0x40: recursive physical bytes */
	uint64_t clone_size;            /* +0x48: cloned bytes */
	uint64_t purgeable_size;        /* +0x50: purgeable bytes */
	uint64_t reserved[23];          /* +0x58..+0x10F */
};
struct apfs_clonegroup_iterate {
	uint64_t words[13];             /* 0x68 bytes */
};
struct apfs_update_purgency {
	uint64_t words[3];
};
struct apfs_purgeable_info {
	uint64_t words[6];
};
struct apfs_purgeable_ext {
	uint64_t words[2];
};
struct apfs_doc_id_to_file_id {
	uint32_t doc_id;
	uint32_t flags;
	uint64_t file_id;
};
_Static_assert(sizeof(struct apfs_dir_stats) == 40, "APFS_IOC_GET_DIR_STATS size");
_Static_assert(sizeof(struct apfs_clone_info) == 16, "APFS_IOC_GET_CLONE_INFO size");
_Static_assert(sizeof(struct apfs_fs_purgeable) == 0xE8, "APFS_IOC_GET_FS_PURGEABLE size");
_Static_assert(sizeof(struct apfs_dir_stats_op) == 0x110, "APFS_IOC_DIR_STATS_OP size");
_Static_assert(sizeof(struct apfs_clonegroup_iterate) == 0x68, "APFS_IOC_CLONEGROUP_ITERATE size");
_Static_assert(sizeof(struct apfs_update_purgency) == 24, "APFS_IOC_UPDATE_PURGENCY size");
_Static_assert(sizeof(struct apfs_purgeable_info) == 48, "APFS_IOC_GET_PURGEABLE_INFO size");
_Static_assert(sizeof(struct apfs_purgeable_ext) == 16, "APFS_IOC_GET_PURGEABLE_EXT size");
_Static_assert(sizeof(struct apfs_doc_id_to_file_id) == 16, "APFS_IOC_DOC_ID_TO_FILE_ID size");

#define APFS_DIR_STATS_OP_GET        0u
#define APFS_DIR_STATS_OP_SET        1u
#define APFS_DIR_STATS_FLAG_BY_INO   0x02ULL
#define APFS_DIR_STATS_FLAG_SAF      0x04ULL
#define APFS_DIR_STATS_FLAG_BY_KEY   0x20ULL
#define APFS_DIR_STATS_VALID_SAF     0x0Bu

#define APFS_IOC_MAINTAIN_DIR_STATS  _IOW('J', 2, uint64_t)
#define APFS_IOC_GET_CLONE_INFO      _IOR('J', 14, struct apfs_clone_info)
#define APFS_IOC_GET_DIR_STATS       _IOWR('J', 32, struct apfs_dir_stats)
#define APFS_IOC_MARK_PURGEABLE      _IOWR('J', 68, uint64_t)
#define APFS_IOC_GET_PURGEABLE_FLAGS _IOR('J', 71, uint64_t)
#define APFS_IOC_SET_SYNCROOT        _IOW('J', 72, uint32_t)
#define APFS_IOC_GET_SYNCROOT        _IOR('J', 72, uint32_t)
#define APFS_IOC_PARENT_SYNCROOT     _IOR('J', 74, uint64_t)
#define APFS_IOC_UPDATE_PURGENCY     _IOWR('J', 79, struct apfs_update_purgency)
#define APFS_IOC_DOC_ID_TO_FILE_ID   _IOWR('J', 93, struct apfs_doc_id_to_file_id)
#define APFS_IOC_GET_VOLUME_ROLE     _IOR('J', 108, uint16_t)
#define APFS_IOC_GET_PURGEABLE_INFO  _IOR('J', 109, struct apfs_purgeable_info)
#define APFS_IOC_GET_FS_PURGEABLE    _IOWR('J', 112, struct apfs_fs_purgeable)
#define APFS_IOC_DIR_STATS_OP        _IOWR('J', 113, struct apfs_dir_stats_op)
#define APFS_IOC_GET_SYNC_ROOT       _IOR('J', 115, uint64_t)
#define APFS_IOC_GET_PURGEABLE_EXT   _IOR('J', 123, struct apfs_purgeable_ext)
#define APFS_IOC_CLONEGROUP_ITERATE  _IOWR('J', 135, struct apfs_clonegroup_iterate)
#define HFSIOC_TRANSFER_DOCUMENT_ID  _IOW('h', 32, uint32_t)

static inline uint16_t
apfs_ioctl_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8);
}

static inline uint32_t
apfs_ioctl_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/*
 * Find the nearest sync root at or above `an` (when include_self is true, as XNU's
 * APFSIOC_GET_SYNC_ROOT expects) or strictly above `an` (APFS_IOC_PARENT_SYNCROOT), 0 if none.
 */
static uint64_t
apfs_syncroot_of(struct apfs_mount *am, struct apfs_node *an, bool include_self)
{
	uint64_t at = include_self ? an->an_id : an->an_parent, found = 0;
	struct apfs_inode ino;

	apfs_lock_shared(am);
	for (int depth = 0; depth < 512 && at >= APFS_ROOT_DIR_INO_NUM; depth++) {
		if (apfs_inode_get(&am->am_vol, at, &ino) != 0) {
			break;
		}
		if (ino.internal_flags & APFS_INODE_IS_SYNC_ROOT) {
			found = at;
			break;
		}
		if (at == APFS_ROOT_DIR_INO_NUM) {
			break;
		}
		at = ino.parent_id;
	}
	apfs_unlock_shared(am);
	return found;
}

#define APFS_DOCID_SCAN_SLICE 256

/*
 * Resolve a 32-bit volume document ID to its live inode object ID (APFS_IOC_DOC_ID_TO_FILE_ID).
 * Live vnodes in am_hash are checked first in O(1) disk reads; evicted or post-reboot inodes
 * fall back to a sliced B-tree walk that seeks directly past extent, xattr and dirent runs.
 */
static int
apfs_doc_id_lookup(struct apfs_mount *am, struct apfs_doc_id_to_file_id *req)
{
	uint32_t want = req->doc_id;
	struct apfs_inode ino;
	struct apfs_cursor cur;
	struct apfs_rec rec;
	uint64_t next_id = APFS_ROOT_DIR_INO_NUM;

	if (want == 0) {
		return ENOENT;
	}
	apfs_lock_shared(am);
	for (uint32_t b = 0; b < APFS_HASH_BUCKETS; b++) {
		for (struct apfs_node *an = am->am_hash[b]; an != NULL; an = an->an_next) {
			if (an->an_orphan || os_atomic_load(&an->an_gone, acquire) ||
			    an->an_id < APFS_ROOT_DIR_INO_NUM || an->an_id == APFS_PRIV_DIR_INO_NUM ||
			    (an->an_ino.bsd_flags & UF_TRACKED) == 0 || an->an_ino.doc_id != want) {
				continue;
			}
			if (apfs_inode_get(&am->am_vol, an->an_id, &ino) == 0 &&
			    (ino.bsd_flags & UF_TRACKED) != 0 && ino.doc_id == want &&
			    ((ino.mode & APFS_S_IFMT) == APFS_S_IFDIR || ino.nchildren > 0)) {
				uint64_t hit = an->an_id;

				apfs_unlock_shared(am);
				req->flags = 0;
				req->file_id = apfs_graft_ino(am, hit);
				return 0;
			}
		}
	}
	apfs_unlock_shared(am);

	while (next_id <= APFS_OBJ_ID_MASK) {
		uint64_t last_seek = 0;
		int error;

		apfs_lock_shared(am);
		error = apfs_seek(&am->am_vol.tree, next_id, APFS_TYPE_INODE, &cur);
		last_seek = next_id;
		for (uint32_t step = 0; error == 0 && step < APFS_DOCID_SCAN_SLICE; step++) {
			error = apfs_cursor_next(&cur, &rec);
			if (error != 0) {
				break;
			}
			if (rec.type != APFS_TYPE_INODE) {
				uint64_t jump;

				if (rec.type < APFS_TYPE_INODE && rec.obj_id > last_seek) {
					jump = rec.obj_id;
				} else if (rec.obj_id < APFS_OBJ_ID_MASK) {
					jump = rec.obj_id + 1;
				} else {
					error = ENOENT;
					break;
				}
				next_id = jump;
				last_seek = jump;
				error = apfs_seek(&am->am_vol.tree, jump, APFS_TYPE_INODE, &cur);
				continue;
			}
			if (rec.obj_id >= APFS_ROOT_DIR_INO_NUM && rec.obj_id != APFS_PRIV_DIR_INO_NUM &&
			    rec.val != NULL && rec.val_len > 92) {
				uint32_t bflags = apfs_ioctl_le32(rec.val + 68);
				uint16_t mode = apfs_ioctl_le16(rec.val + 80);
				int32_t nchildren = (int32_t)apfs_ioctl_le32(rec.val + 56);

				if ((bflags & UF_TRACKED) != 0 &&
				    ((mode & APFS_S_IFMT) == APFS_S_IFDIR || nchildren > 0)) {
					const uint8_t *xf = NULL;
					uint16_t xf_len = 0;

					if (apfs_xfields_find(rec.val + 92, (uint16_t)(rec.val_len - 92),
					    APFS_INO_EXT_TYPE_DOCUMENT_ID, &xf, &xf_len) == 0 &&
					    xf_len >= 4 && apfs_ioctl_le32(xf) == want) {
						uint64_t hit = rec.obj_id;

						apfs_unlock_shared(am);
						req->flags = 0;
						req->file_id = apfs_graft_ino(am, hit);
						return 0;
					}
				}
			}
			if (rec.obj_id >= APFS_OBJ_ID_MASK) {
				error = ENOENT;
				break;
			}
			next_id = rec.obj_id + 1;
		}
		apfs_unlock_shared(am);
		if (error != 0) {
			return error;
		}
	}
	return ENOENT;
}

/*
 * HFSIOC_TRANSFER_DOCUMENT_ID: move `vp`'s document ID and UF_TRACKED flag onto the open file
 * descriptor `*(uint32_t *)data` on the same volume in one write transaction.
 */
static int
apfs_transfer_docid_ioctl(struct apfs_mount *am, vnode_t vp, struct apfs_node *an,
    struct apfs_wtx *w, uint32_t raw_fd, vfs_context_t ctx)
{
	int dst_fd = (int)raw_fd;
	vnode_t dst_vp = NULLVP;
	struct apfs_node *dst_an;
	int error;

	if (dst_fd < 0) {
		return EBADF;
	}
	error = vnode_getfromfd(ctx, dst_fd, &dst_vp);
	if (error != 0) {
		return error == ENOTSUP ? EINVAL : error;
	}
	if (vnode_mount(dst_vp) != vnode_mount(vp)) {
		error = EXDEV;
		goto out;
	}
	dst_an = APFS_VP(dst_vp);
	if (dst_an == NULL || dst_an->an_mount != am) {
		error = EXDEV;
		goto out;
	}
	if (apfs_wtx_broken(w)) {
		error = EROFS;
		goto out;
	}
	if (dst_vp == vp || dst_an->an_id == an->an_id) {
		error = EINVAL;
		goto out;
	}
	if ((!vnode_isreg(vp) && !vnode_isdir(vp) && !vnode_islnk(vp)) ||
	    (!vnode_isreg(dst_vp) && !vnode_isdir(dst_vp) && !vnode_islnk(dst_vp))) {
		error = EINVAL;
		goto out;
	}
	if (an->an_orphan || dst_an->an_orphan ||
	    os_atomic_load(&an->an_gone, acquire) || os_atomic_load(&dst_an->an_gone, acquire)) {
		error = EINVAL;
		goto out;
	}
	error = vnode_authorize(vp, NULLVP, KAUTH_VNODE_WRITE_ATTRIBUTES, ctx);
	if (error == 0) {
		error = vnode_authorize(dst_vp, NULLVP, KAUTH_VNODE_WRITE_ATTRIBUTES, ctx);
	}
	if (error != 0) {
		if (error == EACCES) {
			error = EPERM;
		}
		goto out;
	}
	error = APFS_WCALL(am, an, dst_an, apfs_w_transfer_docid(w, an->an_id, dst_an->an_id));
out:
	vnode_put(dst_vp);
	return error;
}

#define APFS_DIRSTAT_QUEUE_MAX 2048
#define APFS_DIRSTAT_BATCH_MAX 2048
#define APFS_DIRSTAT_NODES_MAX 32768

struct apfs_dirstat_walk {
	uint64_t dirs[APFS_DIRSTAT_QUEUE_MAX];
	uint64_t child_ids[APFS_DIRSTAT_BATCH_MAX];
	uint32_t nchild;
};

static int
apfs_dirstat_collect(void *ctx, const char *name __unused, size_t name_len __unused,
    uint64_t file_id, uint8_t d_type __unused)
{
	struct apfs_dirstat_walk *wk = ctx;

	if (wk->nchild < APFS_DIRSTAT_BATCH_MAX) {
		wk->child_ids[wk->nchild++] = file_id;
	}
	return 0;
}

static bool
apfs_dirstat_id_enabled_locked(struct apfs_mount *am, uint64_t id)
{
	if (am->am_dirstats == NULL) {
		return false;
	}
	for (uint32_t i = 0; i < am->am_ndirstats; i++) {
		if (am->am_dirstats[i] == id) {
			return true;
		}
	}
	return false;
}

static bool
apfs_dirstat_enabled_locked(struct apfs_mount *am, const struct apfs_node *an)
{
	if (an->an_ino.internal_flags & APFS_INODE_MAINTAIN_DIR_STATS) {
		return true;
	}
	return apfs_dirstat_id_enabled_locked(am, an->an_id);
}

static int
apfs_dirstat_enable(struct apfs_mount *am, uint64_t id)
{
	uint64_t *fresh = NULL;

	if (am->am_dirstats == NULL) {
		fresh = kalloc_data(APFS_DIRSTAT_MAX * sizeof(*fresh), Z_WAITOK | Z_ZERO);
		if (fresh == NULL) {
			return ENOMEM;
		}
	}
	apfs_lock_exclusive(am);
	if (am->am_dirstats == NULL) {
		am->am_dirstats = fresh;
		fresh = NULL;
	}
	bool present = false;
	for (uint32_t i = 0; i < am->am_ndirstats; i++) {
		if (am->am_dirstats[i] == id) {
			present = true;
			break;
		}
	}
	if (!present) {
		if (am->am_ndirstats < APFS_DIRSTAT_MAX) {
			am->am_dirstats[am->am_ndirstats++] = id;
		} else {
			am->am_dirstats[am->am_dirstat_next % APFS_DIRSTAT_MAX] = id;
			am->am_dirstat_next++;
		}
	}
	apfs_unlock_exclusive(am);
	if (fresh != NULL) {
		kfree_data(fresh, APFS_DIRSTAT_MAX * sizeof(*fresh));
	}
	return 0;
}

/*
 * Recursive directory statistics for APFS_IOC_GET_DIR_STATS.  Computed on demand without setting
 * on-disk APFS_INODE_MAINTAIN_DIR_STATS (which requires matching APFS_TYPE_DIR_STATS B-tree records
 * for fsck_apfs); child ids are collected before apfs_inode_get so apfs_readdir's cursor stays valid.
 * The volume's lock is taken for one listing or one inode at a time: a tree of thousands of files takes
 * seconds, and everything else on the volume waits for it. One that changes meanwhile is counted as found.
 */
static int
apfs_dir_stats_compute(struct apfs_mount *am, struct apfs_node *an, struct apfs_dir_stats *out)
{
	struct apfs_dirstat_walk *wk;
	struct apfs_inode ino, cino;
	uint64_t bs, num_children = 0, total_size = 0, gen = 1;
	uint32_t qhead = 0, qtail = 0;
	int error;

	wk = kalloc_data(sizeof(*wk), Z_WAITOK);
	if (wk == NULL) {
		return ENOMEM;
	}
	apfs_lock_shared(am);
	if (!apfs_dirstat_enabled_locked(am, an)) {
		apfs_unlock_shared(am);
		kfree_data(wk, sizeof(*wk));
		return ENOTSUP;
	}
	error = apfs_inode_get(&am->am_vol, an->an_id, &ino);
	if (error != 0) {
		apfs_unlock_shared(am);
		kfree_data(wk, sizeof(*wk));
		return error;
	}
	apfs_unlock_shared(am);
	bs = am->am_nx.block_size != 0 ? am->am_nx.block_size : 4096;
	gen = 1 + (uint64_t)ino.write_gen;
	wk->dirs[qtail++] = an->an_id;
	while (qhead < qtail && num_children < APFS_DIRSTAT_NODES_MAX) {
		uint64_t dir_id = wk->dirs[qhead++];

		wk->nchild = 0;
		apfs_lock_shared(am);
		error = apfs_readdir(&am->am_vol, dir_id, apfs_dirstat_collect, wk);
		apfs_unlock_shared(am);
		if (error != 0) {
			break;
		}
		for (uint32_t i = 0; i < wk->nchild && num_children < APFS_DIRSTAT_NODES_MAX; i++) {
			num_children++;
			apfs_lock_shared(am);
			int missing = apfs_inode_get(&am->am_vol, wk->child_ids[i], &cino);
			apfs_unlock_shared(am);
			if (missing != 0) {
				continue;
			}
			gen += (uint64_t)cino.write_gen + 1;
			if ((cino.mode & APFS_S_IFMT) == APFS_S_IFDIR) {
				if (qtail < APFS_DIRSTAT_QUEUE_MAX) {
					wk->dirs[qtail++] = wk->child_ids[i];
				}
			} else if ((cino.mode & APFS_S_IFMT) == APFS_S_IFREG) {
				uint64_t sz = cino.alloced_size;
				if (sz == 0 && cino.size > 0) {
					sz = ((cino.size + bs - 1) / bs) * bs;
				}
				total_size += sz;
			}
		}
	}
	kfree_data(wk, sizeof(*wk));
	if (error != 0) {
		return error;
	}
	out->flags = 0;
	out->num_children = num_children;
	out->total_size = total_size;
	out->gen_count = gen != 0 ? gen : 1;
	return 0;
}

static int
apfs_dir_stats_op(struct apfs_mount *am, vnode_t vp, struct apfs_node *an, struct apfs_wtx *w,
    struct apfs_dir_stats_op *req)
{
	if (req->op == APFS_DIR_STATS_OP_SET) {
		int error;

		if (!vnode_isdir(vp)) {
			return EINVAL;
		}
		if (apfs_wtx_broken(w)) {
			return EROFS;
		}
		error = apfs_dirstat_enable(am, an->an_id);
		if (error != 0) {
			return error;
		}
		req->flags = APFS_DIR_STATS_FLAG_SAF;
		req->valid_fields = APFS_DIR_STATS_VALID_SAF;
		req->origin_id = an->an_id;
		req->dir_stats_key = an->an_id;
		req->parent_dir_stats_key = 0;
		return 0;
	}
	if (req->op != APFS_DIR_STATS_OP_GET) {
		return EINVAL;
	}
	if ((req->flags & (APFS_DIR_STATS_FLAG_BY_KEY | APFS_DIR_STATS_FLAG_BY_INO)) != 0) {
		uint64_t target = (req->flags & APFS_DIR_STATS_FLAG_BY_KEY) != 0 ?
		    req->dir_stats_key : req->origin_id;
		struct apfs_inode ino;
		bool enabled;
		int error;

		if (target == 0) {
			return EINVAL;
		}
		apfs_lock_shared(am);
		error = apfs_inode_get(&am->am_vol, target, &ino);
		enabled = (error == 0) &&
		    ((ino.internal_flags & APFS_INODE_MAINTAIN_DIR_STATS) != 0 ||
		    apfs_dirstat_id_enabled_locked(am, target));
		apfs_unlock_shared(am);
		if (error != 0) {
			return error;
		}
		if (!enabled) {
			return ENOTSUP;
		}
		req->flags = APFS_DIR_STATS_FLAG_SAF;
		req->valid_fields = APFS_DIR_STATS_VALID_SAF;
		req->origin_id = target;
		req->dir_stats_key = target;
		req->parent_dir_stats_key = 0;
		return 0;
	}
	if (!vnode_isdir(vp)) {
		return EINVAL;
	}
	struct apfs_dir_stats ds = { .version = 1 };
	int error = apfs_dir_stats_compute(am, an, &ds);
	if (error != 0) {
		return error;
	}
	req->flags = APFS_DIR_STATS_FLAG_SAF;
	req->valid_fields = APFS_DIR_STATS_VALID_SAF;
	req->origin_id = an->an_id;
	req->dir_stats_key = an->an_id;
	req->parent_dir_stats_key = 0;
	req->gen_count = ds.gen_count;
	req->num_children = ds.num_children;
	req->total_size = ds.total_size;
	req->clone_size = 0;
	req->purgeable_size = 0;
	return 0;
}

static int
apfs_vnop_ioctl(struct vnop_ioctl_args *ap)
{
	vnode_t vp = ap->a_vp;
	void *data = ap->a_data;
	struct apfs_node *an = APFS_VP(vp);
	struct apfs_mount *am = an->an_mount;
	struct apfs_wtx *w = apfs_wtx_of(am);
	struct apfs_wattr a = { 0 };

	switch (ap->a_command) {
	case F_FULLFSYNC:
	case F_BARRIERFSYNC: {
		if (w == NULL) {
			return 0;
		}
		int error = apfs_sync_pages(vp, true);
		if (error != 0) {
			return error;
		}
		return apfs_wflush(am);
	}
	case FSIOC_CAS_BSDFLAGS: {
		struct fsioc_cas_bsdflags *cas = data;
		/* VFS calls this without vnode_setattr; the decmpfs rule of apfs_vnop_setattr holds here too */
		bool compressible = !(cas->new_flags & UF_COMPRESSED) || apfs_has_decmpfs(am, an);
		int error = 0;

		if (apfs_wtx_broken(w)) {
			return EROFS;
		}
		apfs_lock_exclusive(am);
		apfs_node_refresh(am, an);
		cas->actual_flags = an->an_ino.bsd_flags;
		if (cas->actual_flags == cas->expected_flags) {
			a.set = APFS_WA_FLAGS;
			a.flags = cas->new_flags;
			if (!compressible && !(cas->actual_flags & UF_COMPRESSED)) {
				a.flags &= ~UF_COMPRESSED;
			}
			error = apfs_w_setattr(w, an->an_id, &a);
			if (error == 0) {
				apfs_node_refresh(am, an);
				apfs_wdirty(am, true);
			}
		}
		apfs_unlock_exclusive(am);
		return error;
	}
	case APFS_IOC_DOC_ID_TO_FILE_ID:
		return apfs_doc_id_lookup(am, data);
	case HFSIOC_TRANSFER_DOCUMENT_ID:
		return apfs_transfer_docid_ioctl(am, vp, an, w, *(uint32_t *)data, ap->a_context);
	case APFS_IOC_MAINTAIN_DIR_STATS:
		if (!vnode_isdir(vp)) {
			return EINVAL;
		}
		if (apfs_wtx_broken(w)) {
			return EROFS;
		}
		return apfs_dirstat_enable(am, an->an_id);
	case APFS_IOC_GET_CLONE_INFO: {
		struct apfs_clone_info *ci = data;
		ci->flags = 0;
		ci->dstream_id = an->an_id;
		return 0;
	}
	case APFS_IOC_GET_DIR_STATS:
		if (!vnode_isdir(vp)) {
			return EINVAL;
		}
		return apfs_dir_stats_compute(am, an, data);
	case APFS_IOC_DIR_STATS_OP:
		return apfs_dir_stats_op(am, vp, an, w, data);
	case APFS_IOC_GET_VOLUME_ROLE: {
		uint16_t role = am->am_vol.role;
		if (role == APFS_VOL_ROLE_NONE && am->am_w != NULL) {
			role = APFS_VOL_ROLE_DATA;
		}
		*(uint16_t *)data = role;
		return 0;
	}
	case APFS_IOC_MARK_PURGEABLE:
	case APFS_IOC_UPDATE_PURGENCY:
		return 0;               /* nothing is purged */
	case APFS_IOC_GET_PURGEABLE_FLAGS:
		*(uint64_t *)data = 0;
		return 0;
	case APFS_IOC_GET_PURGEABLE_INFO:
		bzero(data, sizeof(struct apfs_purgeable_info));
		return 0;
	case APFS_IOC_GET_FS_PURGEABLE:
		bzero(data, sizeof(struct apfs_fs_purgeable));
		return 0;
	case APFS_IOC_GET_PURGEABLE_EXT:
	case APFS_IOC_CLONEGROUP_ITERATE:
		return ENOTSUP;
	case APFS_IOC_SET_SYNCROOT:
		if (!vnode_isdir(vp)) {
			return ENOTDIR;
		}
		if (apfs_wtx_broken(w)) {
			return EROFS;
		}
		a.set = APFS_WA_IFLAGS;
		if (*(uint32_t *)data != 0) {
			a.iflags_on = APFS_INODE_IS_SYNC_ROOT;
		} else {
			a.iflags_off = APFS_INODE_IS_SYNC_ROOT;
		}
		return APFS_WCALL(am, an, NULL, apfs_w_setattr(w, an->an_id, &a));
	case APFS_IOC_GET_SYNCROOT:
		*(uint32_t *)data = (an->an_ino.internal_flags & APFS_INODE_IS_SYNC_ROOT) != 0;
		return 0;
	case APFS_IOC_PARENT_SYNCROOT:
		*(uint64_t *)data = apfs_syncroot_of(am, an, false);
		return 0;
	case APFS_IOC_GET_SYNC_ROOT:
		*(uint64_t *)data = apfs_syncroot_of(am, an, true);
		return 0;
	default:
		return apfs_graft_ioctl(vp, ap->a_command, ap->a_data, ap->a_context);    /* else ENOTTY */
	}
}
