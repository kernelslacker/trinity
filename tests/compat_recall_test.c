/*
 * Self-check that the re-call oracles of getrlimit, times, sysinfo and
 * fstatfs stand down on a compat call (syscalls/process/getrlimit.c,
 * times.c, syscalls/sysinfo.c, syscalls/fs/stat/fstatfs.c), as getrusage's
 * does.  The compat kernel writes a struct compat_rlimit, compat_tms,
 * compat_sysinfo or compat_statfs, whose 32-bit fields a native re-check
 * reads two at a time and past the end of: each such answer, handed to a
 * native call, is reported, and handed to a compat call, is not.
 */

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <unistd.h>

#include "arch.h"		/* page_size */
#include "debug.h"		/* BUG */
#include "sanitise.h"		/* get_writable_address */
#include "shm.h"
#include "syscall.h"		/* struct syscallrecord */
#include "syscalls/syscalls.h"	/* syscall_getrlimit, ... */
#include "utils-macros.h"	/* ARRAY_SIZE */

/* Calls per case: the re-check is sampled one in a hundred. */
#define RECALL_CALLS	1500

/* The i386 numbers of the calls, which write the compat structs. */
#define NR_UGETRLIMIT_32	191
#define NR_TIMES_32		43
#define NR_SYSINFO_32		116
#define NR_FSTATFS_32		100

struct recall_oracle {
	struct syscallentry *entry;
	unsigned long *anomalies;
	/* The slot the answer buffer is in; slot 1 holds @a1 otherwise. */
	unsigned int buf_slot;
	unsigned long a1;
	unsigned long retval;
};

static struct syscallrecord rec;

/* @o's calls, each answering the @len bytes at @answer, as calls numbered
 * @nr on i386 when @nr is not 0; the anomalies the re-check reports. */
static unsigned long recall_anomalies(const struct recall_oracle *o,
				      unsigned int nr, const void *answer,
				      size_t len)
{
	unsigned long *slots[] = { &rec.a1, &rec.a2, &rec.a3, &rec.a4, &rec.a5, &rec.a6 };
	unsigned long before = *o->anomalies;
	unsigned int i, k;

	for (i = 0; i < RECALL_CALLS; i++) {
		memset(&rec, 0, sizeof(rec));
		rec.a1 = o->a1;
		*slots[o->buf_slot - 1] =
			(unsigned long) get_writable_address(page_size);
		o->entry->sanitise(&rec);
		if (o->buf_slot != 1)
			rec.a1 = o->a1;
		memcpy((void *) *slots[o->buf_slot - 1], answer, len);
		if (nr != 0) {
			rec.do32bit = true;
			rec.nr = nr;
		}
		for (k = 0; k < ARRAY_SIZE(slots); k++)
			rec.arg_shadow[k] = *slots[k];
		rec.arg_snapshot_mask = o->entry->arg_snapshot_mask;
		rec.retval = o->retval;
		o->entry->post(&rec);
	}
	return *o->anomalies - before;
}

static void check_compat_answer(const struct recall_oracle *o, unsigned int nr,
				const void *answer, size_t len)
{
	if (recall_anomalies(o, 0, answer, len) == 0) {
		fprintf(stderr, "compat recall: %s\n", o->entry->name);
		BUG("compat recall: a compat answer read as native was not reported");
	}
	if (recall_anomalies(o, nr, answer, len) != 0) {
		fprintf(stderr, "compat recall: %s\n", o->entry->name);
		BUG("compat recall: a compat call's answer was read as the native struct");
	}
}

#if defined(SYS_getrlimit) || defined(__NR_getrlimit)
/* struct compat_rlimit: rlim_cur and rlim_max as 32-bit values. */
static void getrlimit_compat(void)
{
	const struct recall_oracle o = {
		&syscall_getrlimit, &shm->stats.oracle.getrlimit_oracle_anomalies,
		2, RLIMIT_NOFILE, 0,
	};
	struct rlimit files;
	uint32_t files32[2];

	if (getrlimit(RLIMIT_NOFILE, &files) != 0)
		BUG("compat recall: no file limit to compare");
	files32[0] = (uint32_t) files.rlim_cur;
	files32[1] = (uint32_t) files.rlim_max;
	check_compat_answer(&o, NR_UGETRLIMIT_32, files32, sizeof(files32));
}
#endif

/* struct compat_tms: four 32-bit clock_ts, here those of a task that has
 * run a tick in each mode. */
static void times_compat(void)
{
	const struct recall_oracle o = {
		&syscall_times, &shm->stats.oracle.times_oracle_anomalies,
		1, 0, 0,
	};
	const int32_t tms32[4] = { 1, 1, 0, 0 };

	check_compat_answer(&o, NR_TIMES_32, tms32, sizeof(tms32));
}

/* struct compat_sysinfo: uptime, the loads and the six memory counters
 * as 32-bit values, procs and a pad, the high-memory counters and
 * mem_unit, 64 bytes in all. */
static void sysinfo_compat(void)
{
	const struct recall_oracle o = {
		&syscall_sysinfo, &shm->stats.oracle.sysinfo_oracle_anomalies,
		1, 0, 0,
	};
	uint32_t info32[16];
	struct sysinfo info;
	unsigned int i;

	if (sysinfo(&info) != 0)
		BUG("compat recall: no sysinfo to compare");
	memset(info32, 0, sizeof(info32));
	info32[0] = (uint32_t) info.uptime;
	for (i = 0; i < 3; i++)
		info32[1 + i] = (uint32_t) info.loads[i];
	info32[4] = (uint32_t) info.totalram;
	info32[5] = (uint32_t) info.freeram;
	info32[6] = (uint32_t) info.sharedram;
	info32[7] = (uint32_t) info.bufferram;
	info32[8] = (uint32_t) info.totalswap;
	info32[9] = (uint32_t) info.freeswap;
	info32[10] = (uint32_t) info.procs;
	info32[11] = (uint32_t) info.totalhigh;
	info32[12] = (uint32_t) info.freehigh;
	info32[13] = info.mem_unit;
	check_compat_answer(&o, NR_SYSINFO_32, info32, sizeof(info32));
}

/* struct compat_statfs: every field a 32-bit int, the fsid two of them,
 * 64 bytes in all. */
static void fstatfs_compat(void)
{
	struct recall_oracle o = {
		&syscall_fstatfs, &shm->stats.oracle.fstatfs_oracle_anomalies,
		2, 0, 0,
	};
	int32_t sfs32[16];
	struct statfs sfs;
	int fd;

	fd = open("/", O_RDONLY | O_DIRECTORY);
	if (fd < 0 || fstatfs(fd, &sfs) != 0)
		BUG("compat recall: no filesystem to compare");
	o.a1 = (unsigned long) fd;
	memset(sfs32, 0, sizeof(sfs32));
	sfs32[0] = (int32_t) sfs.f_type;
	sfs32[1] = (int32_t) sfs.f_bsize;
	sfs32[2] = (int32_t) sfs.f_blocks;
	sfs32[3] = (int32_t) sfs.f_bfree;
	sfs32[4] = (int32_t) sfs.f_bavail;
	sfs32[5] = (int32_t) sfs.f_files;
	sfs32[6] = (int32_t) sfs.f_ffree;
	sfs32[7] = sfs.f_fsid.__val[0];
	sfs32[8] = sfs.f_fsid.__val[1];
	sfs32[9] = (int32_t) sfs.f_namelen;
	sfs32[10] = (int32_t) sfs.f_frsize;
	sfs32[11] = (int32_t) sfs.f_flags;
	check_compat_answer(&o, NR_FSTATFS_32, sfs32, sizeof(sfs32));
	close(fd);
}

void compat_recall_self_check(void);
void compat_recall_self_check(void)
{
#if defined(SYS_getrlimit) || defined(__NR_getrlimit)
	getrlimit_compat();
#endif
	times_compat();
	sysinfo_compat();
	fstatfs_compat();
}
