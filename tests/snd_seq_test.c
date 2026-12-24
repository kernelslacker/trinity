/*
 * Self-check for the client numbers the sequencer sanitiser
 * (ioctls/snd-seq.c) puts in its structs.  snd_seq_client_use_ptr() in
 * sound/core/seq/seq_clientmgr.c looks a client up in a table of
 * SNDRV_SEQ_MAX_CLIENTS (192) slots: 0 is the system client, 1 to 127 the
 * kernel's own (cards, the dummy and OSS clients), and a client that opened
 * /dev/snd/seq gets a slot from 128 up, which is what every child that
 * holds a sequencer fd is, so the clients another child made are named by a
 * number from 128 to 191.
 */

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <linux/ioctl.h>
#include <sound/asequencer.h>

#include "debug.h"		/* BUG */
#include "ioctls/snd-internal.h"
#include "rnd.h"		/* rnd_state */
#include "sanitise.h"		/* writable pool */
#include "syscall.h"		/* struct syscallrecord */
#include "utils-macros.h"	/* ARRAY_SIZE */

#define ROUNDS		4000
#define MAX_CLIENTS	192
#define USER_CLIENTS	128

/* Where a request's struct holds a client number, and how wide it is. */
struct client_field {
	unsigned long request;
	size_t offset;
	size_t width;
	bool minus_one;		/* -1 asks for the first or the next client */
};

#define FIELD(_req, _type, _member, _minus_one) \
	{ _req, offsetof(_type, _member), sizeof(((_type *) 0)->_member), _minus_one }

static const struct client_field fields[] = {
	FIELD(SNDRV_SEQ_IOCTL_RUNNING_MODE, struct snd_seq_running_info, client, false),
	FIELD(SNDRV_SEQ_IOCTL_GET_CLIENT_INFO, struct snd_seq_client_info, client, true),
	FIELD(SNDRV_SEQ_IOCTL_CREATE_PORT, struct snd_seq_port_info, addr.client, false),
	FIELD(SNDRV_SEQ_IOCTL_SUBSCRIBE_PORT, struct snd_seq_port_subscribe, sender.client, false),
	FIELD(SNDRV_SEQ_IOCTL_SUBSCRIBE_PORT, struct snd_seq_port_subscribe, dest.client, false),
	FIELD(SNDRV_SEQ_IOCTL_CREATE_QUEUE, struct snd_seq_queue_info, owner, false),
	FIELD(SNDRV_SEQ_IOCTL_GET_QUEUE_CLIENT, struct snd_seq_queue_client, client, false),
	FIELD(SNDRV_SEQ_IOCTL_GET_CLIENT_POOL, struct snd_seq_client_pool, client, false),
	FIELD(SNDRV_SEQ_IOCTL_QUERY_SUBS, struct snd_seq_query_subs, root.client, false),
#ifdef SNDRV_SEQ_IOCTL_GET_CLIENT_UMP_INFO
	FIELD(SNDRV_SEQ_IOCTL_GET_CLIENT_UMP_INFO, struct snd_seq_client_ump_info, client, true),
#endif
};

static long client_of(const unsigned char *arg, const struct client_field *f)
{
	int wide;

	if (f->width == 1)
		return arg[f->offset];
	memcpy(&wide, arg + f->offset, sizeof(wide));
	return wide;
}

/* A client is as likely to be one of the kernel's as one a user made. */
static void clients_are_kernel_or_user(void)
{
	static struct syscallrecord rec;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(fields); i++) {
		unsigned int round, user = 0, drawn = 0;

		for (round = 0; round < ROUNDS; round++) {
			long client;

			memset(&rec, 0, sizeof(rec));
			rec.a2 = fields[i].request;
			sanitise_snd_seq(&rec);
			if (rec.a3 == 0)
				BUG("snd seq: a request got no struct");
			client = client_of((const unsigned char *) rec.a3,
					   &fields[i]);
			if (client == -1 && fields[i].minus_one)
				continue;
			if (client < 0 || client >= MAX_CLIENTS) {
				fprintf(stderr, "request %#lx: client %ld\n",
					fields[i].request, client);
				BUG("snd seq: a client number past the table");
			}
			drawn++;
			user += client >= USER_CLIENTS;
		}
		if (user < drawn * 40 / 100 || user > drawn * 60 / 100) {
			fprintf(stderr, "request %#lx: %u of %u clients from 128 up\n",
				fields[i].request, user, drawn);
			BUG("snd seq: the clients are not half kernel and half user ones");
		}
	}
}

void snd_seq_self_check(void);
void snd_seq_self_check(void)
{
	uint64_t rng = rnd_state;

	if (get_writable_struct(1) == NULL)
		writable_pool_init();

	clients_are_kernel_or_user();

	rnd_state = rng;
}
