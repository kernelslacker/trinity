/*
 * The bookkeeping behind looks_like_corrupted_ptr() (utils/corrupt_ptr.c):
 * a pointer the shape test refuses is counted, charged to its syscall in
 * the child's attribution shard and to its call site in the child's PC
 * shard, where a new key takes the least-counted entry of a full shard, and
 * now and then logged with a label for its value; a refused deferred free
 * is charged to its cleanup hook's shard and its call site.  Every other
 * suite keeps the stand-ins it counts these through; this one calls the
 * real functions through __real_.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "child.h"
#include "debug.h"		/* BUG */
#include "deferred-free.h"	/* deferred_free_set_cleanup_argtype */
#include "fake_parent.h"	/* fake_output_log */
#include "shm.h"
#include "stats_ring.h"		/* parent_stats */
#include "syscall.h"
#include "utils-alloc.h"
#include "utils-macros.h"	/* ARRAY_SIZE */

bool __real_looks_like_corrupted_ptr_pc(struct syscallrecord *rec,
					const void *p, void *caller_pc);
void __real_post_handler_corrupt_ptr_bump_site(struct syscallrecord *rec,
					       void *caller_pc,
					       const char *site);
void __real_deferred_free_reject_bump(void *caller_pc);

extern struct childdata *fake_this_child;	/* fake_shm.c */

/* A pid off its 8-byte alignment, as a kernel write leaves one over a
 * pointer, and the call sites the test charges refusals to.  The syscall
 * numbers are past any table a suite installs, so the log names none. */
#define SCRIBBLE	((const void *) 0x378a02UL)
#define SITE(n)		((void *) (0x401000UL + (n) * 0x10UL))
#define NR		3000U

static struct childdata *child;
static struct syscallrecord rec;

static unsigned long attr_count(unsigned int nr, bool do32bit)
{
	unsigned int i;

	for (i = 0; i < CORRUPT_PTR_ATTR_SLOTS; i++) {
		const struct corrupt_ptr_attr_entry *e = &child->local_corrupt_ptr_attr[i];

		if (e->count != 0 && e->nr == nr && e->do32bit == do32bit)
			return e->count;
	}
	return 0;
}

static const struct corrupt_ptr_pc_entry *pc_entry(unsigned int nr, void *pc)
{
	unsigned int i;

	for (i = 0; i < CORRUPT_PTR_PC_SLOTS; i++) {
		const struct corrupt_ptr_pc_entry *e = &child->local_corrupt_ptr_pc[i];

		if (e->count != 0 && e->nr == nr && !e->do32bit && e->pc == pc)
			return e;
	}
	return NULL;
}

/*
 * A refusal is counted once fleet-wide and once in the child, and charged
 * to its syscall, its ABI apart, and to its call site; a pointer that
 * passes is charged nothing.  One with no record goes to the record-less
 * row, and one in the parent, with no child, to the fleet-wide count alone.
 */
static void refusal_counted_and_charged(void)
{
	unsigned long before = parent_stats.post_handler_corrupt_ptr;
	unsigned long word = 0;
	unsigned int i;

	memset(child, 0, sizeof(*child));
	rec.nr = NR;
	rec.do32bit = false;
	if (__real_looks_like_corrupted_ptr_pc(&rec, &word, SITE(0)) ||
	    parent_stats.post_handler_corrupt_ptr != before ||
	    attr_count(NR, false) != 0 || pc_entry(NR, SITE(0)) != NULL)
		BUG("corrupt-ptr: a pointer that passes the shape test was charged");

	for (i = 0; i < 3; i++) {
		if (!__real_looks_like_corrupted_ptr_pc(&rec, SCRIBBLE, SITE(0)))
			BUG("corrupt-ptr: a scribbled pointer was not refused");
	}
	rec.do32bit = true;
	__real_looks_like_corrupted_ptr_pc(&rec, SCRIBBLE, SITE(0));
	rec.do32bit = false;
	if (parent_stats.post_handler_corrupt_ptr != before + 4 ||
	    child->local_post_handler_corrupt_ptr != 4)
		BUG("corrupt-ptr: a refusal was not counted fleet-wide and in the child");
	if (attr_count(NR, false) != 3 || attr_count(NR, true) != 1)
		BUG("corrupt-ptr: refusals were not charged to their syscall and ABI");
	if (pc_entry(NR, SITE(0)) == NULL || pc_entry(NR, SITE(0))->count != 3 ||
	    strcmp(pc_entry(NR, SITE(0))->site, "shape-heuristic") != 0)
		BUG("corrupt-ptr: refusals were not charged to their call site");

	if (!__real_looks_like_corrupted_ptr_pc(NULL, SCRIBBLE, SITE(1)) ||
	    attr_count(CORRUPT_PTR_ATTR_NR_NONE, false) != 1)
		BUG("corrupt-ptr: a refusal with no record missed the record-less row");

	fake_this_child = NULL;
	rec.nr = NR + 1;
	__real_looks_like_corrupted_ptr_pc(&rec, SCRIBBLE, SITE(0));
	fake_this_child = child;
	if (parent_stats.post_handler_corrupt_ptr != before + 6 ||
	    child->local_post_handler_corrupt_ptr != 5 || attr_count(NR + 1, false) != 0)
		BUG("corrupt-ptr: a refusal in the parent was charged to a child");
}

/*
 * A full shard gives the least-counted entry's slot to a new key, which
 * takes that count with it and adds its own refusal, and leaves every
 * other entry as it was: the per-syscall shard and the per-call-site one.
 */
static void full_shard_gives_way(void)
{
	unsigned int i, n;

	memset(child, 0, sizeof(*child));
	for (i = 0; i < CORRUPT_PTR_ATTR_SLOTS; i++) {
		rec.nr = NR + i;
		for (n = 0; n < (i == 5 ? 1U : 2 + i % 3); n++)
			__real_looks_like_corrupted_ptr_pc(&rec, SCRIBBLE, SITE(0));
	}
	rec.nr = NR + 999;
	__real_looks_like_corrupted_ptr_pc(&rec, SCRIBBLE, SITE(0));
	if (attr_count(NR + 5, false) != 0 || attr_count(NR + 999, false) != 2)
		BUG("corrupt-ptr: a new syscall did not take the least-counted entry");
	for (i = 0; i < CORRUPT_PTR_ATTR_SLOTS; i++) {
		if (i != 5 && attr_count(NR + i, false) != 2 + i % 3)
			BUG("corrupt-ptr: a new syscall took an entry other than the least-counted");
	}

	memset(child, 0, sizeof(*child));
	rec.nr = NR;
	for (i = 0; i < CORRUPT_PTR_PC_SLOTS; i++) {
		for (n = 0; n < (i == 9 ? 1U : 2 + i % 3); n++)
			__real_looks_like_corrupted_ptr_pc(&rec, SCRIBBLE, SITE(i));
	}
	__real_looks_like_corrupted_ptr_pc(&rec, SCRIBBLE, SITE(999));
	if (pc_entry(NR, SITE(9)) != NULL || pc_entry(NR, SITE(999)) == NULL ||
	    pc_entry(NR, SITE(999))->count != 2)
		BUG("corrupt-ptr: a new call site did not take the least-counted entry");
	for (i = 0; i < CORRUPT_PTR_PC_SLOTS; i++) {
		if (i != 9 && (pc_entry(NR, SITE(i)) == NULL ||
			       pc_entry(NR, SITE(i))->count != 2 + i % 3))
			BUG("corrupt-ptr: a new call site took an entry other than the least-counted");
	}
}

/* A call site first charged by a caller with no site tag takes the tag of a
 * later charge, which a later tagless one leaves in place. */
static void late_site_tag_kept(void)
{
	memset(child, 0, sizeof(*child));
	rec.nr = NR;
	__real_post_handler_corrupt_ptr_bump_site(&rec, SITE(2), NULL);
	if (pc_entry(NR, SITE(2)) == NULL || pc_entry(NR, SITE(2))->site != NULL)
		BUG("corrupt-ptr: a tagless charge did not make an untagged entry");
	__real_looks_like_corrupted_ptr_pc(&rec, SCRIBBLE, SITE(2));
	__real_post_handler_corrupt_ptr_bump_site(&rec, SITE(2), NULL);
	if (pc_entry(NR, SITE(2))->count != 3 || pc_entry(NR, SITE(2))->site == NULL ||
	    strcmp(pc_entry(NR, SITE(2))->site, "shape-heuristic") != 0)
		BUG("corrupt-ptr: a call site did not keep the tag a later charge gave it");
}

/*
 * The first refusal of a run is logged, with a label for what the value
 * looks like, and the next one is not.  A run starts with the fleet-wide
 * sample count at 0.
 */
static void refusals_sampled_with_a_label(void)
{
	static const struct {
		unsigned long value;
		const char *label;
	} cases[] = {
		{ 0x3, "NULL-ish" },
		{ 0x378a02, "pid-shaped" },
		{ 0x7f0000000003UL, "heap-shaped" },
		{ 0xffff888000000001UL, "kernel-VA" },
	};
	unsigned int i;
	char want[96];

	memset(child, 0, sizeof(*child));
	rec.nr = NR;
	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		shm->stats.corrupt_ptr.sample_seq = 0;
		fake_output_log[0] = '\0';
		__real_looks_like_corrupted_ptr_pc(&rec, (const void *) cases[i].value, SITE(3));
		snprintf(want, sizeof(want), "value=0x%lx label=%s ",
			 cases[i].value, cases[i].label);
		if (strstr(fake_output_log, "corrupt-ptr reject sample") == NULL ||
		    strstr(fake_output_log, want) == NULL) {
			fprintf(stderr, "corrupt-ptr: logged: %s\n", fake_output_log);
			BUG("corrupt-ptr: a run's first refusal was not logged with its label");
		}
		fake_output_log[0] = '\0';
		__real_looks_like_corrupted_ptr_pc(&rec, (const void *) cases[i].value, SITE(3));
		if (fake_output_log[0] != '\0')
			BUG("corrupt-ptr: every refusal was logged, not a sample");
	}
}

/* A refused deferred free is counted under the cleanup hook that drove it,
 * or under the rest, and charged to its call site in the child. */
static void deferred_free_refusals_sharded(void)
{
	static const struct {
		enum argtype hook;
		unsigned long *shard;
	} cases[] = {
		{ ARG_PATHNAME, &parent_stats.deferred_free_reject_pathname },
		{ ARG_IOVEC, &parent_stats.deferred_free_reject_iovec },
		{ ARG_IOVEC_IN, &parent_stats.deferred_free_reject_iovec },
		{ ARG_SOCKADDR, &parent_stats.deferred_free_reject_sockaddr },
		{ ARG_UNDEFINED, &parent_stats.deferred_free_reject_other },
	};
	unsigned int i, j;

	memset(child, 0, sizeof(*child));
	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		unsigned long total = parent_stats.deferred_free_reject;
		unsigned long shard = *cases[i].shard;

		deferred_free_set_cleanup_argtype(cases[i].hook);
		__real_deferred_free_reject_bump(SITE(4));
		deferred_free_set_cleanup_argtype(ARG_UNDEFINED);
		if (parent_stats.deferred_free_reject != total + 1 ||
		    *cases[i].shard != shard + 1)
			BUG("corrupt-ptr: a refused deferred free missed its cleanup hook's shard");
	}
	for (j = 0; j < CORRUPT_PTR_PC_SLOTS; j++) {
		const struct deferred_free_reject_pc_entry *e =
			&child->local_deferred_free_reject_pc[j];

		if (e->pc == SITE(4) && e->count == ARRAY_SIZE(cases))
			return;
	}
	BUG("corrupt-ptr: refused deferred frees were not charged to their call site");
}

void corrupt_ptr_attr_self_check(void);
void corrupt_ptr_attr_self_check(void)
{
	child = calloc(1, sizeof(*child));
	if (child == NULL)
		BUG("corrupt-ptr: no childdata to charge");
	fake_this_child = child;

	refusal_counted_and_charged();
	full_shard_gives_way();
	late_site_tag_kept();
	refusals_sampled_with_a_label();
	deferred_free_refusals_sharded();

	fake_this_child = NULL;
	free(child);
	child = NULL;
}
