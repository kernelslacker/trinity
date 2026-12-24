/*
 * Self-check for the request the sound group (ioctls/snd.c) picks for the fd
 * it is handed.  A node under /dev/snd answers the ioctls of its own class
 * and -ENOTTY to the rest, which are the great majority of a table that
 * covers the sequencer, the timer, controls, PCM, rawmidi, hwdep and
 * compress devices at once, and most of the sound fds a child holds are the
 * sequencer's.  The minor says nothing of the class once the kernel hands
 * minors out as the devices register, so the group reads it from the node's
 * name, and keeps to the requests that carry the class's ioctl magic.
 */

#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <linux/ioctl.h>
#include <sound/asequencer.h>
#include <sound/asound.h>

#include "debug.h"		/* BUG */
#include "fake_ioctls.h"
#include "ioctls.h"		/* struct ioctl_group */
#include "rnd.h"		/* rnd_state */
#include "sanitise.h"		/* writable pool */
#include "syscall.h"		/* struct syscallrecord */
#include "utils-macros.h"	/* ARRAY_SIZE */

#define ROUNDS		2000

static const struct ioctl_group *sound_group(void)
{
	const struct ioctl_group *const *grps;
	unsigned int n, g;
	size_t i;

	grps = fake_ioctl_groups(&n);
	for (g = 0; g < n; g++)
		for (i = 0; i < grps[g]->ioctls_cnt; i++)
			if (grps[g]->ioctls[i].request == SNDRV_SEQ_IOCTL_PVERSION)
				return grps[g];
	BUG("snd fd: the sound group is not linked");
}

/* What the group is handed for @fd, with @picked as the request the picker
 * made before the group looked at the fd. */
static unsigned int draw(const struct ioctl_group *grp, int fd,
			 unsigned long picked, unsigned long *arg)
{
	static struct syscallrecord rec;

	memset(&rec, 0, sizeof(rec));
	rec.a1 = fd;
	fake_ioctl_request = picked;
	grp->sanitise(grp, &rec);
	*arg = rec.a3;
	return rec.a2;
}

/* Every request the group draws for a node is of the node's class, and the
 * draw is not the same few. */
static void node_gets_its_own_class(const struct ioctl_group *grp, int fd,
				    const char *name, char magic,
				    unsigned long other)
{
	unsigned int round, kinds = 0, seen[512] = { 0 };

	for (round = 0; round < ROUNDS; round++) {
		unsigned long arg;
		unsigned int request = draw(grp, fd, other, &arg);
		unsigned int i;

		if (_IOC_TYPE(request) != (unsigned int) magic) {
			fprintf(stderr, "%s: request %#x\n", name, request);
			BUG("snd fd: a node is sent a request of another class");
		}
		/* The arg is the one for the request drawn, not the picker's. */
		if (arg == FAKE_IOCTL_JUNK_ARG) {
			fprintf(stderr, "%s: request %#x\n", name, request);
			BUG("snd fd: a request kept the arg of the one it replaced");
		}
		for (i = 0; i < kinds && seen[i] != request; i++)
			;
		if (i == kinds && kinds < ARRAY_SIZE(seen))
			seen[kinds++] = request;
	}
	if (kinds < 4) {
		fprintf(stderr, "%s: %u requests\n", name, kinds);
		BUG("snd fd: a node is sent the same few requests");
	}
}

/* An fd that is no node of a class is left with the request the picker made. */
static void other_fd_keeps_the_pick(const struct ioctl_group *grp, int fd,
				    const char *name)
{
	unsigned int round;

	for (round = 0; round < 64; round++) {
		unsigned long arg;

		if (draw(grp, fd, SNDRV_PCM_IOCTL_INFO, &arg) !=
		    SNDRV_PCM_IOCTL_INFO) {
			fprintf(stderr, "%s\n", name);
			BUG("snd fd: a request was replaced for an fd that is no sound node");
		}
	}
}

void snd_fd_self_check(void);
void snd_fd_self_check(void)
{
	static const struct {
		const char *name;
		char magic;
	} nodes[] = {
		{ "seq", 'S' },
		{ "timer", 'T' },
		{ "controlC0", 'U' },
		{ "pcmC0D0p", 'A' },
		{ "pcmC1D3c", 'A' },
		{ "midiC0D0", 'W' },
		{ "umpC0D0", 'W' },
		{ "hwC0D0", 'H' },
#ifdef USE_SNDDRV_COMPRESS_OFFLOAD
		{ "compressC0D1", 'C' },
#endif
	};
	static const char *const others[] = { "dsp", "mixer", "sequencer", "timerx" };
	const struct ioctl_group *grp = sound_group();
	char dir[] = "/tmp/snd_fd_test.XXXXXX";
	char path[128];
	uint64_t rng = rnd_state;
	size_t i;
	int fd;

	if (get_writable_struct(1) == NULL)
		writable_pool_init();
	if (mkdtemp(dir) == NULL)
		BUG("snd fd: no scratch directory");
	snprintf(path, sizeof(path), "%s/snd", dir);
	if (mkdir(path, 0700) != 0)
		BUG("snd fd: no scratch /snd directory");

	for (i = 0; i < ARRAY_SIZE(nodes); i++) {
		snprintf(path, sizeof(path), "%s/snd/%s", dir, nodes[i].name);
		fd = open(path, O_CREAT | O_RDWR, 0600);
		if (fd < 0)
			BUG("snd fd: no scratch node");
		/* A request of a class the node is not, to be replaced. */
		node_gets_its_own_class(grp, fd, nodes[i].name, nodes[i].magic,
					nodes[i].magic == 'A' ?
					SNDRV_SEQ_IOCTL_PVERSION :
					SNDRV_PCM_IOCTL_INFO);
		close(fd);
		unlink(path);
	}

	/* OSS nodes, a name that only starts like a sequencer's or a timer's,
	 * and a file whose name is right but whose directory is not /snd. */
	for (i = 0; i < ARRAY_SIZE(others); i++) {
		snprintf(path, sizeof(path), "%s/snd/%s", dir, others[i]);
		fd = open(path, O_CREAT | O_RDWR, 0600);
		if (fd < 0)
			BUG("snd fd: no scratch node");
		other_fd_keeps_the_pick(grp, fd, others[i]);
		close(fd);
		unlink(path);
	}
	snprintf(path, sizeof(path), "%s/seq", dir);
	fd = open(path, O_CREAT | O_RDWR, 0600);
	if (fd < 0)
		BUG("snd fd: no scratch file");
	other_fd_keeps_the_pick(grp, fd, "seq outside /snd");
	close(fd);
	unlink(path);
	other_fd_keeps_the_pick(grp, -1, "a closed fd");

	snprintf(path, sizeof(path), "%s/snd", dir);
	rmdir(path);
	rmdir(dir);
	rnd_state = rng;
}
