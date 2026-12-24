/*
 * Test-binary linker glue for the PURE-module dependencies that neither the
 * fake shm nor the fake RNG covers: the allocator and output stubs
 * utils/shared_str_heap.c needs, __BUG, and the struct-catalog and
 * minicorpus stubs.  A stub for a path no test reaches aborts if called, so
 * a coverage gap fails loudly instead of misbehaving silently.
 */

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <netinet/in.h>
#include <linux/if_packet.h>
#ifdef USE_BPF
#include <linux/bpf.h>
#endif
#ifdef USE_SCTP
#include <linux/sctp.h>
#endif

#include "arch.h"		/* page_size */
#include "args-internal.h"
#include "debug.h"
#include "deferred-free.h"	/* deferred_alloc_track */
#include "fd.h"			/* get_random_fd */
#include "maps.h"
#include "minicorpus.h"
#include "random.h"		/* rand32 */
#include "rnd.h"
#include "struct_catalog.h"
#include "struct_catalog-internal.h"	/* bpf_attr_variants */
#include "utils-macros.h"	/* ARRAY_SIZE */

/*
 * mainpid, outputerr, alloc_shared: minimum needed to link
 * utils/shared_str_heap.c into the test binary.  mainpid is stamped
 * with getpid() at test start-up so shared_str_heap_init()'s parent-
 * only guard is satisfied.  alloc_shared() is wrapped: utils/shared_mem.c
 * is linked for its region tracker, and the production allocator there
 * fills each mapping from the seeded RNG every later draw follows, and
 * tracks it.  Without CONFIG_GUARD_SHARED the alloc_shared_pool() macro
 * in utils-mem.h collapses to alloc_shared(), so wrapping alloc_shared
 * alone is enough to satisfy the pool call sites too.  Test-binary
 * allocs do not need MAP_SHARED (single-process harness, no fork), so a
 * plain mmap of an anonymous private region is sufficient; the returned
 * region is zeroed by the kernel.
 */
pid_t mainpid;

/* Prototypes for the fakes below.  The production headers that
 * declare these (trinity.h, utils-mem.h) drag in shm/state includes
 * we intentionally don't pull into the test binary. */
void outputerr(const char *fmt, ...);
void *__wrap_alloc_shared(size_t size);

void outputerr(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
}

/* Set by a test that wants the next allocations off a page boundary, as
 * a --guard-shared build's end-aligned buffers are. */
size_t fake_alloc_shared_offset;

void *__wrap_alloc_shared(size_t size)
{
	void *p = mmap(NULL, size + fake_alloc_shared_offset,
		       PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE,
		       -1, 0);

	if (p == MAP_FAILED) {
		fprintf(stderr, "fake alloc_shared mmap %zu failed\n", size);
		abort();
	}
	return (char *) p + fake_alloc_shared_offset;
}

/* The page-aligned allocator likewise: zeroed, rounded up to a page as
 * the production one is, and tracked nowhere. */
void *__wrap_alloc_shared_page_aligned(size_t inner_size,
				       size_t *out_rounded_len);
void *__wrap_alloc_shared_page_aligned(size_t inner_size,
				       size_t *out_rounded_len)
{
	size_t len = (inner_size + page_size - 1) / page_size * page_size;
	void *p = mmap(NULL, len, PROT_READ | PROT_WRITE,
		       MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);

	if (p == MAP_FAILED) {
		fprintf(stderr, "fake alloc_shared_page_aligned mmap %zu failed\n",
			len);
		abort();
	}
	*out_rounded_len = len;
	return p;
}

/* The same (file, func, line, msg) payload as the production __BUG, so a
 * selftest regression prints an identifiable failure and exits non-zero
 * (ASAN folds its own report on top under -fsanitize=address). */
void __BUG(const char *bugtxt, const char *filename, const char *funcname,
	   unsigned int lineno)
{
	fprintf(stderr, "BUG: %s:%u %s: %s\n",
		filename, lineno, funcname, bugtxt);
	fflush(stderr);
	abort();
}

/*
 * The catalog the schema fill reads: args/struct_validate.c walks every row of
 * it on the first fill.  It is empty but for the bpf_attr, setsockopt and SCTP
 * rows, which are the real ones, so a sanitiser that fills a bpf attr through
 * it, or a test that fills a setsockopt struct with sockaddrs embedded by name
 * or an SCTP option's payload, runs on the catalog's own tables; the real
 * struct_catalog/catalog.c would bring the tables of every family into the
 * link.
 */
const struct struct_desc struct_catalog[SC_NR_ENTRIES] = {
#include "struct_catalog/catalog-bpf.inc"
#include "struct_catalog/catalog-setsockopt.inc"
#include "struct_catalog/catalog-sctp.inc"
};

/*
 * Set by a test that runs a sanitiser which looks a struct up by name; the
 * lookup then finds the rows above.  Left clear, nothing is cataloged: no
 * other test lands on a live catalog lookup (the depth-cap test installs its
 * own override, and the address-walk test uses hand-built descs with no
 * FT_PTR_STRUCT descent), and NULL satisfies the linker for
 * struct_catalog/{address,variant}.c and args/struct_fill.c.
 */
bool fake_catalog_lookup;

const struct struct_desc *struct_catalog_lookup(const char *name)
{
	unsigned int i;

	if (!fake_catalog_lookup || name == NULL)
		return NULL;
	for (i = 0; i < SC_NR_ENTRIES; i++) {
		if (struct_catalog[i].name != NULL &&
		    strcmp(struct_catalog[i].name, name) == 0)
			return &struct_catalog[i];
	}
	return NULL;
}

/* Nor is any syscall's struct argument: sched_getattr's sanitiser, which
 * pid_recall_test.c runs, then sizes its buffer by its own fallback. */
const struct struct_desc *struct_arg_lookup(unsigned int nr,
					    unsigned int arg_idx,
					    bool do32bit,
					    struct syscallrecord *rec)
{
	(void) nr;
	(void) arg_idx;
	(void) do32bit;
	(void) rec;
	return NULL;
}

/* Nor a setsockopt option's payload: apply_sockopt_entry(), which
 * setsockopt_test.c runs, then fills it with the row's own builder. */
const struct struct_desc *struct_arg_lookup_two_key(const char *name,
						    unsigned int arg_idx,
						    unsigned long key1,
						    unsigned long key2)
{
	(void) name;
	(void) arg_idx;
	(void) key1;
	(void) key2;
	return NULL;
}

/*
 * FOR_EACH_SYSCALL_STRUCT_ARG walks this table until it hits an entry
 * with .entries == NULL.  A single NULL-sentinel row is the empty set.
 */
const struct syscall_struct_arg_group syscall_struct_arg_groups[] = {
	{ .entries = NULL },
};

/* No-op: the attrib publishes a per-tag mutation trial into the live
 * minicorpus accounting, and a test binary has no minicorpus. */
void minicorpus_struct_field_attrib(enum field_tag tag)
{
	(void) tag;
}

/*
 * The test RNG's next draw.  The loop sanitiser linked in with
 * ioctls/loop.c takes its flags and offsets from it.
 */
unsigned int rand32(void)
{
	return rnd_u32();
}

/*
 * Minimal stubs for args/struct_fill.c symbols that are not reachable
 * via the scalar FT_FLAGS path exercised by struct_field_bounds_test.
 * They satisfy the linker; if ever called they abort so a latent
 * path-coverage gap turns into an obvious failure rather than silent
 * misbehaviour.
 *
 * get_random_fd:       only reachable via FT_FD, unless a test that runs a
 *                      sanitiser drawing from the fd pool sets
 *                      fake_random_fd_empty, when the pool hands out -1,
 *                      fake_random_fd, when it hands out that fd, or
 *                      fake_random_fd_draw, when each draw is that
 *                      function's, for a pool that varies.
 * __zmalloc_tracked:  only reachable via pointer-tag passes (Pass 2/3).
 */
bool fake_random_fd_empty;
int fake_random_fd = -1;
int (*fake_random_fd_draw)(void);

int __wrap_get_random_fd(void);
int __wrap_get_random_fd(void)
{
	if (fake_random_fd_draw != NULL)
		return fake_random_fd_draw();
	if (fake_random_fd >= 0)
		return fake_random_fd;
	if (fake_random_fd_empty)
		return -1;
	fprintf(stderr, "fake get_random_fd called unexpectedly\n");
	abort();
}

/* Owned by main/trinity-warmstart.c, which counts the CPUs at start-up.
 * The io_uring_register payloads take the 0 left here for one CPU. */
unsigned int num_online_cpus;

/* Set by a test whose code under test frees through tracked_free_now(),
 * which frees only what alloc_track knows: the allocations are then
 * registered as utils/zmalloc.c registers them.  setsockopt_test.c. */
bool fake_zmalloc_tracks;

/* The largest request since a test last cleared it: valresult_test.c
 * holds what a helper allocates to its size. */
size_t fake_zmalloc_tracked_max;

void * __zmalloc_tracked(size_t size, const char *func)
{
	(void) func;
	void *p = calloc(1, size);

	if (size > fake_zmalloc_tracked_max)
		fake_zmalloc_tracked_max = size;

	if (!p) {
		fprintf(stderr, "fake __zmalloc_tracked: calloc(%zu) failed\n", size);
		abort();
	}
	if (fake_zmalloc_tracks)
		deferred_alloc_track(p, size);
	return p;
}
