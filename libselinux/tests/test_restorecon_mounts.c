/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <selinux/label.h>
#include <selinux/restorecon.h>

/*
 * One directory per mount point: its real name, the way the kernel prints
 * that name in /proc/mounts, and whether the mount has the seclabel option.
 */
static const struct {
	const char *name;
	const char *escaped;
	bool seclabel;
} mounts[] = {
	{ "plain", "plain", false },
	{ "with space", "with\\040space", false },
	{ "with\ttab", "with\\011tab", false },
	{ "with\nnewline", "with\\012newline", false },
	{ "with\\backslash", "with\\134backslash", false },
	{ "labeled", "labeled", true },
	{ "labeled space", "labeled\\040space", true },
	/* An escaped backslash must not start a second escape sequence. */
	{ "literal escape", "literal\\040escape", true },
	{ "literal\\040escape", "literal\\134040escape", false },
};
#define NMOUNTS (sizeof(mounts) / sizeof(mounts[0]))

static ino_t dir_ino[NMOUNTS], file_ino[NMOUNTS];
static unsigned int dir_labels[NMOUNTS], file_labels[NMOUNTS];
static const char *fake_mounts;

/* Describe the mounts to the library without requiring mount privileges. */
#define WRAP_FOPEN(name)                                          \
	FILE *__real_##name(const char *path, const char *mode);  \
	FILE *__wrap_##name(const char *path, const char *mode);  \
	FILE *__wrap_##name(const char *path, const char *mode)   \
	{                                                         \
		if (fake_mounts && !strcmp(path, "/proc/mounts")) \
			path = fake_mounts;                       \
		return __real_##name(path, mode);                 \
	}
WRAP_FOPEN(fopen)
WRAP_FOPEN(fopen64)

int __wrap_is_selinux_enabled(void);
int __wrap_getfilecon_raw(const char *path, char **context);
int __wrap_lgetfilecon_raw(const char *path, char **context);

/* /proc/mounts is only consulted when SELinux is enabled. */
int __wrap_is_selinux_enabled(void)
{
	return 1;
}

int __wrap_getfilecon_raw(const char *path, char **context)
{
	struct stat sb;
	assert(stat(path, &sb) == 0);
	for (size_t i = 0; i < NMOUNTS; i++) {
		if (sb.st_ino == dir_ino[i])
			dir_labels[i]++;
		else if (sb.st_ino == file_ino[i])
			file_labels[i]++;
	}
	*context = NULL;
	errno = ENODATA;
	return -1;
}

int __wrap_lgetfilecon_raw(const char *path, char **context)
{
	return __wrap_getfilecon_raw(path, context);
}

int main(void)
{
	char template[] = "/tmp/restorecon-mounts-XXXXXX";
	char dir[NMOUNTS][PATH_MAX], file[NMOUNTS][PATH_MAX];
	char fc[PATH_MAX], list[PATH_MAX];
	struct stat sb;
	alarm(15);
	assert(mkdtemp(template));
	char *root = realpath(template, NULL);
	assert(root);
	assert(snprintf(fc, sizeof(fc), "%s.fc", root) > 0);
	assert(snprintf(list, sizeof(list), "%s.mounts", root) > 0);
	FILE *fp = fopen(fc, "w");
	assert(fp);
	assert(fprintf(fp, "%s(/.*)? system_u:object_r:test_t:s0\n", root) > 0);
	assert(fclose(fp) == 0);
	fp = fopen(list, "w");
	assert(fp);
	assert(fprintf(fp, "rootfs / rootfs rw,seclabel 0 0\n") > 0);
	for (size_t i = 0; i < NMOUNTS; i++) {
		const char *options = mounts[i].seclabel ? ",seclabel" : "";
		assert(snprintf(dir[i], sizeof(dir[i]), "%s/%s", root,
				mounts[i].name) > 0);
		assert(snprintf(file[i], sizeof(file[i]), "%s/%s/file", root,
				mounts[i].name) > 0);
		assert(mkdir(dir[i], 0700) == 0);
		int fd = open(file[i], O_CREAT | O_EXCL | O_WRONLY, 0600);
		assert(fd >= 0 && close(fd) == 0);
		assert(stat(dir[i], &sb) == 0);
		dir_ino[i] = sb.st_ino;
		assert(stat(file[i], &sb) == 0);
		file_ino[i] = sb.st_ino;
		assert(fprintf(fp, "none %s/%s ramfs rw%s 0 0\n", root,
			       mounts[i].escaped, options) > 0);
	}
	assert(fclose(fp) == 0);
	fake_mounts = list;
	struct selinux_opt option = { SELABEL_OPT_PATH, fc };
	struct selabel_handle *handle =
		selabel_open(SELABEL_CTX_FILE, &option, 1);
	assert(handle);
	selinux_restorecon_set_sehandle(handle);
	unsigned int flags = SELINUX_RESTORECON_RECURSE |
			     SELINUX_RESTORECON_NOCHANGE |
			     SELINUX_RESTORECON_SET_SPECFILE_CTX;
	assert(selinux_restorecon(root, flags) == 0);
	for (size_t i = 0; i < NMOUNTS; i++) {
		unsigned int expected = mounts[i].seclabel ? 1 : 0;
		if (dir_labels[i] != expected || file_labels[i] != expected)
			fprintf(stderr, "Mount point %s:\n", mounts[i].escaped);
		assert(dir_labels[i] == expected);
		assert(file_labels[i] == expected);
		assert(unlink(file[i]) == 0 && rmdir(dir[i]) == 0);
	}
	assert(rmdir(root) == 0 && unlink(fc) == 0 && unlink(list) == 0);
	selinux_restorecon_set_sehandle(NULL);
	free(root);
	printf("Restorecon mount exclusions: %zu mount points passed.\n",
	       NMOUNTS);
	return 0;
}
