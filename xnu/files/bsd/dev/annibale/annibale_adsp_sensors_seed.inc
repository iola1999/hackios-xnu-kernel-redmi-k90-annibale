#ifndef _ANNIBALE_ADSP_SENSORS_SEED_INC_
#define _ANNIBALE_ADSP_SENSORS_SEED_INC_

/*
 * One-time boot seeding of /private/var/annibale/{vendor,odm,persist} from
 * /annibale/fw/sensors.tar (packed by `assemble.py build --sensors`).
 *
 * Keeps existing files under /private/var/annibale/ untouched so runtime ADSP
 * registry updates in /private/var/annibale/persist/sensors/registry/registry/
 * survive reboots and firmware upgrades, while both fresh installs and existing
 * darwin_var volumes missing Android sensor configs are populated automatically
 * before adsp_fastrpc_sns_start() attaches the sensors PD.
 */

#define ADSP_SENSORS_TAR_PATH       "/annibale/fw/sensors.tar"
#define ADSP_SENSORS_TAR_MAX_FILES  4096u

struct adsp_sensors_seed_ops {
	int  (*mkdir_dir)(void *ctx, const char *full_path);
	bool (*file_exists)(void *ctx, const char *full_path);
	int  (*write_file)(void *ctx, const char *full_path, const uint8_t *data, size_t len);
};

static bool
adsp_sensors_rel_allowed(const char *rel)
{
	static const char *const exact_parents[] = {
		"vendor", "vendor/etc", "vendor/etc/sensors",
		"odm", "odm/etc", "odm/etc/sensors",
		"persist", "persist/sensors",
	};
	static const char *const prefixes[] = {
		"vendor/etc/sensors/",
		"odm/etc/sensors/",
		"persist/sensors/",
	};

	if (rel == NULL || rel[0] == '\0' || rel[0] == '/') {
		return false;
	}
	for (const char *p = rel; *p != '\0';) {
		const char *slash = strchr(p, '/');
		size_t seg_len = slash != NULL ? (size_t)(slash - p) : strlen(p);
		if (seg_len == 0 || (seg_len == 1u && p[0] == '.') ||
		    (seg_len == 2u && p[0] == '.' && p[1] == '.')) {
			return false;
		}
		if (slash == NULL) {
			break;
		}
		p = slash + 1;
	}
	for (size_t i = 0; i < sizeof(exact_parents) / sizeof(exact_parents[0]); i++) {
		if (strcmp(rel, exact_parents[i]) == 0) {
			return true;
		}
	}
	for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
		if (strncmp(rel, prefixes[i], strlen(prefixes[i])) == 0) {
			return true;
		}
	}
	return false;
}

static bool
adsp_sensors_tar_octal(const uint8_t *field, size_t len, uint64_t *out)
{
	uint64_t val = 0;
	size_t i = 0;

	while (i < len && (field[i] == ' ' || field[i] == '\0')) {
		i++;
	}
	if (i == len) {
		*out = 0;
		return true;
	}
	bool saw_digit = false;
	for (; i < len && field[i] != '\0' && field[i] != ' '; i++) {
		if (field[i] < '0' || field[i] > '7') {
			return false;
		}
		saw_digit = true;
		val = (val << 3) | (uint64_t)(field[i] - '0');
	}
	for (; i < len; i++) {
		if (field[i] != '\0' && field[i] != ' ') {
			return false;
		}
	}
	*out = val;
	return saw_digit;
}

static bool
adsp_sensors_tar_zero_block(const uint8_t blk[512])
{
	uint8_t acc = 0;
	for (size_t i = 0; i < 512u; i++) {
		acc |= blk[i];
	}
	return acc == 0;
}

static int
adsp_sensors_ensure_parents(const struct adsp_sensors_seed_ops *ops, void *ctx, char *full_path,
    bool include_self)
{
	static const char root_prefix[] = "/private/var/annibale";
	int err = ops->mkdir_dir(ctx, root_prefix);
	if (err != 0) {
		return err;
	}
	for (char *p = full_path + sizeof(root_prefix); *p != '\0'; p++) {
		if (*p == '/') {
			*p = '\0';
			err = ops->mkdir_dir(ctx, full_path);
			*p = '/';
			if (err != 0) {
				return err;
			}
		}
	}
	return include_self ? ops->mkdir_dir(ctx, full_path) : 0;
}

static __attribute__((noinline)) int
adsp_sensors_tar_extract(const uint8_t *tar, size_t tar_len,
    const struct adsp_sensors_seed_ops *ops, void *ctx, uint32_t *seeded_out)
{
	char rel[APPS_STD_PATH_MAX], full[APPS_STD_PATH_MAX];
	uint32_t entries = 0, seeded = 0;

	if (seeded_out != NULL) {
		*seeded_out = 0;
	}
	if (tar == NULL || ops == NULL || tar_len < 512u || tar_len > APPS_STD_READ_MAX ||
	    (tar_len & 511u) != 0) {
		return EINVAL;
	}
	for (size_t off = 0; off < tar_len;) {
		const uint8_t *hdr = tar + off;
		if (adsp_sensors_tar_zero_block(hdr)) {
			break;
		}
		if (++entries > ADSP_SENSORS_TAR_MAX_FILES) {
			return E2BIG;
		}
		uint64_t want_sum = 0, size = 0;
		if (!adsp_sensors_tar_octal(hdr + 148u, 8u, &want_sum) ||
		    !adsp_sensors_tar_octal(hdr + 124u, 12u, &size)) {
			return EINVAL;
		}
		uint64_t sum = 0;
		for (size_t i = 0; i < 512u; i++) {
			sum += (i >= 148u && i < 156u) ? (uint8_t)' ' : hdr[i];
		}
		if (sum != want_sum) {
			return EINVAL;
		}
		size_t name_len = strnlen((const char *)hdr, 100u);
		size_t pref_len = strnlen((const char *)(hdr + 345u), 155u);
		int n;
		if (pref_len > 0) {
			n = snprintf(rel, sizeof(rel), "%.*s/%.*s",
			    (int)pref_len, (const char *)(hdr + 345u),
			    (int)name_len, (const char *)hdr);
		} else {
			n = snprintf(rel, sizeof(rel), "%.*s", (int)name_len, (const char *)hdr);
		}
		if (n <= 0 || (size_t)n >= sizeof(rel)) {
			return ENAMETOOLONG;
		}
		while (n > 1 && rel[n - 1] == '/') {
			rel[--n] = '\0';
		}
		if (strncmp(rel, "mnt/vendor/persist/", 19u) == 0) {
			memmove(rel, rel + 11u, (size_t)(n - 11) + 1u);
		}
		if (!adsp_sensors_rel_allowed(rel)) {
			return EACCES;
		}
		int fn = snprintf(full, sizeof(full), "/private/var/annibale/%s", rel);
		if (fn <= 0 || (size_t)fn >= sizeof(full)) {
			return ENAMETOOLONG;
		}

		uint8_t typeflag = hdr[156u];
		off += 512u;
		if (typeflag == '5') {
			if (size != 0) {
				return EINVAL;
			}
			int err = adsp_sensors_ensure_parents(ops, ctx, full, true);
			if (err != 0) {
				return err;
			}
			continue;
		}
		if (typeflag != '0' && typeflag != '\0') {
			return EINVAL;
		}
		if (size > APPS_STD_WRITE_MAX) {
			return EFBIG;
		}
		size_t padded = ((size_t)size + 511u) & ~(size_t)511u;
		if (padded > tar_len - off) {
			return EINVAL;
		}
		int err = adsp_sensors_ensure_parents(ops, ctx, full, false);
		if (err != 0) {
			return err;
		}
		if (!ops->file_exists(ctx, full)) {
			err = ops->write_file(ctx, full, tar + off, (size_t)size);
			if (err != 0) {
				return err;
			}
			seeded++;
		}
		off += padded;
	}
	if (seeded_out != NULL) {
		*seeded_out = seeded;
	}
	return 0;
}

#ifndef ADSP_FASTRPC_HOST_TEST
static bool adsp_apps_std_seed_attempted;
static bool adsp_apps_std_missing_warned;

static bool
adsp_sensors_vfs_exists(const char *path, bool want_dir)
{
	vfs_context_t ctx = vfs_context_kernel();
	vnode_t vp = NULLVP;

	if (vnode_lookup(path, 0, &vp, ctx) != 0) {
		return false;
	}
	bool ok = want_dir ? vnode_isdir(vp) : vnode_isreg(vp);
	vnode_put(vp);
	return ok;
}

static bool
adsp_apps_std_sensors_present(void)
{
	return adsp_sensors_vfs_exists("/private/var/annibale/vendor/etc/sensors/sns_reg_config", false) &&
	    adsp_sensors_vfs_exists("/private/var/annibale/odm/etc/sensors/config/json.lst", false) &&
	    adsp_sensors_vfs_exists("/private/var/annibale/persist/sensors/registry/registry", true);
}

static __attribute__((noinline)) int
adsp_sensors_vfs_mkdir_cb(__unused void *arg, const char *full_path)
{
	vfs_context_t ctx = vfs_context_kernel();
	vnode_t dvp = NULLVP, vp = NULLVP;
	struct componentname cn;
	struct vnode_attr va;
	char parent[APPS_STD_PATH_MAX], leaf[APPS_STD_PATH_MAX];

	if (vnode_lookup(full_path, 0, &vp, ctx) == 0) {
		bool is_dir = vnode_isdir(vp);
		vnode_put(vp);
		return is_dir ? 0 : ENOTDIR;
	}
	const char *slash = strrchr(full_path, '/');
	if (slash == NULL || slash == full_path || slash[1] == '\0') {
		return EINVAL;
	}
	size_t plen = (size_t)(slash - full_path);
	size_t llen = strlen(slash + 1);
	if (plen >= sizeof(parent) || llen >= sizeof(leaf)) {
		return ENAMETOOLONG;
	}
	memcpy(parent, full_path, plen);
	parent[plen] = '\0';
	memcpy(leaf, slash + 1, llen + 1u);

	int err = vnode_lookup(parent, 0, &dvp, ctx);
	if (err != 0) {
		return err;
	}
	bzero(&cn, sizeof(cn));
	cn.cn_nameiop = CREATE;
	cn.cn_flags = ISLASTCN;
	cn.cn_context = ctx;
	cn.cn_pnbuf = leaf;
	cn.cn_pnlen = (int)(llen + 1u);
	cn.cn_nameptr = leaf;
	cn.cn_namelen = (int)llen;

	VATTR_INIT(&va);
	VATTR_SET(&va, va_type, VDIR);
	VATTR_SET(&va, va_mode, 0755);

	err = VNOP_MKDIR(dvp, &vp, &cn, &va, ctx);
	if (err == 0 && vp != NULLVP) {
		vnode_put(vp);
	}
	vnode_put(dvp);
	return err == EEXIST ? 0 : err;
}

static bool
adsp_sensors_vfs_file_exists_cb(__unused void *arg, const char *full_path)
{
	return adsp_sensors_vfs_exists(full_path, false);
}

static int
adsp_sensors_vfs_write_cb(__unused void *arg, const char *full_path, const uint8_t *data, size_t len)
{
	return adsp_apps_std_vfs_write(full_path, data, len, 0, false, true, true);
}
#endif /* !ADSP_FASTRPC_HOST_TEST */

#endif /* _ANNIBALE_ADSP_SENSORS_SEED_INC_ */
