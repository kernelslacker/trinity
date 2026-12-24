/*
 * The shared-region tracker (utils/shared_mem.c, shared_mem_bitmap.c and
 * range_overlap.c): range_overlaps_shared() and shared_region_size_for()
 * answer through a bitmap of 2 MiB chunks and a bitmap of size classes,
 * which every track and untrack keeps in step by refcount, and
 * range_in_tracked_shared() from the regions alone.  All three are held to
 * an exact scan of the regions the test has tracked as they come and go,
 * and the chunk bitmap to the regions it stands for, in the main array and
 * in the overflow tail past it.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "arch.h"		/* page_size, PAGE_MASK */
#include "debug.h"		/* BUG */
#include "rnd.h"
#include "shm.h"		/* shm->stats.diag */
#include "utils.h"		/* MAX_SHARED_ALLOCS, waitpid_eintr */
#include "utils-internal.h"	/* shared_region_bitmap, tracked_size_bm,
				   nr_shared_regions_overflow, SHARED_BITMAP_* */
#include "utils-macros.h"	/* ARRAY_SIZE */
#include "utils-mem.h"

/* The registration calls the rest of the binary makes go to fake_shm.c. */
void __real_track_shared_region(unsigned long addr, unsigned long size);
bool __real_untrack_shared_region(unsigned long addr, unsigned long size);

#define CHUNK		(1UL << SHARED_BITMAP_GRANULARITY_LOG2)

/* Where the regions go: WINDOW_CHUNKS chunks well inside the bitmap's span,
 * over the last 16 bits of one bitmap word, all of the next and the first
 * 16 of the one after; the last EDGE_CHUNKS chunks below the top of the
 * span, under regions that straddle it; and a stretch above the span,
 * which the bitmap does not cover. */
#define WINDOW		((1UL << 44) - 16 * CHUNK)
#define WINDOW_CHUNKS	96UL
#define WINDOW_BYTES	(WINDOW_CHUNKS * CHUNK)
#define EDGE_CHUNKS	4UL
#define EDGE		(SHARED_BITMAP_VA_SPAN - EDGE_CHUNKS * CHUNK)
#define ABOVE		(SHARED_BITMAP_VA_SPAN + (1UL << 40))

/* The chunks whose bits the test reads and whose boundaries it asks about. */
static const struct {
	unsigned long base;
	unsigned long chunks;
} watched[] = {
	{ WINDOW, WINDOW_CHUNKS },
	{ EDGE, EDGE_CHUNKS },
};

struct region {
	unsigned long addr;
	unsigned long size;
};

#define MAX_LIVE	24

/* The regions tracked, in no particular order. */
static struct region live[MAX_LIVE];
static unsigned int nr_live;

static void track(unsigned long addr, unsigned long size)
{
	if (nr_live >= MAX_LIVE)
		BUG("shared regions: the test tracked more regions than it holds");
	live[nr_live].addr = addr;
	live[nr_live].size = size;
	nr_live++;
	__real_track_shared_region(addr, size);
}

static void untrack(unsigned long addr, unsigned long size)
{
	unsigned int i;

	for (i = 0; i < nr_live; i++) {
		if (live[i].addr == addr && live[i].size == size)
			break;
	}
	if (i == nr_live)
		BUG("shared regions: the test untracked a region it never tracked");
	live[i] = live[--nr_live];
	if (!__real_untrack_shared_region(addr, size))
		BUG("shared regions: untrack_shared_region() missed a tracked region");
}

/* ---------- The exact answers, from the regions tracked ---------------- */

/* A non-empty range overlaps a region it shares a byte with, and an empty
 * one a region its address lies in; one that wraps counts as overlapping
 * whatever is tracked, and a region of no bytes overlaps nothing. */
static bool scan_overlaps(unsigned long addr, unsigned long len)
{
	unsigned int i;

	if (len != 0 && addr > ULONG_MAX - len)
		return true;

	for (i = 0; i < nr_live; i++) {
		unsigned long start = live[i].addr;
		unsigned long end = start + live[i].size;

		if (live[i].size == 0)
			continue;
		if (len == 0 ? (addr >= start && addr < end)
			     : (addr < end && start < addr + len))
			return true;
	}
	return false;
}

/* A range that one region holds whole, an empty one being held by a region
 * its address lies in; one that wraps is in none. */
static bool scan_contains(unsigned long addr, unsigned long len)
{
	unsigned int i;

	if (addr > ULONG_MAX - len)
		return false;

	for (i = 0; i < nr_live; i++) {
		unsigned long start = live[i].addr;
		unsigned long end = start + live[i].size;

		if (addr >= start && (len == 0 ? addr < end : addr + len <= end))
			return true;
	}
	return false;
}

/* shared_region_size_for() answers with the bytes from @addr to the end of
 * a region holding it, any of them where regions overlap, and 0 when none
 * does. */
static bool size_for_right(unsigned long addr, unsigned long got)
{
	bool held = false;
	unsigned int i;

	for (i = 0; i < nr_live; i++) {
		unsigned long start = live[i].addr;
		unsigned long end = start + live[i].size;

		if (addr < start || addr >= end)
			continue;
		if (got == end - addr)
			return true;
		held = true;
	}
	return !held && got == 0;
}

static void dump_live(void)
{
	unsigned int i;

	for (i = 0; i < nr_live; i++)
		fprintf(stderr, "  tracked %#lx + %#lx\n",
			live[i].addr, live[i].size);
}

static void check_query(unsigned long addr, unsigned long len)
{
	bool overlaps = range_overlaps_shared(addr, len);
	unsigned long size_for = shared_region_size_for(addr);
	bool contained;

	if (overlaps != scan_overlaps(addr, len)) {
		fprintf(stderr, "shared regions: range_overlaps_shared(%#lx, %#lx) said %d\n",
			addr, len, overlaps);
		dump_live();
		BUG("shared regions: range_overlaps_shared() disagreed with an exact scan");
	}
	if (!size_for_right(addr, size_for)) {
		fprintf(stderr, "shared regions: shared_region_size_for(%#lx) said %#lx\n",
			addr, size_for);
		dump_live();
		BUG("shared regions: shared_region_size_for() disagreed with an exact scan");
	}
	contained = range_in_tracked_shared(addr, len);
	if (contained != scan_contains(addr, len)) {
		fprintf(stderr, "shared regions: range_in_tracked_shared(%#lx, %#lx) said %d\n",
			addr, len, contained);
		dump_live();
		BUG("shared regions: range_in_tracked_shared() disagreed with an exact scan");
	}
}

static bool chunk_bit(unsigned long addr)
{
	unsigned long bit = addr >> SHARED_BITMAP_GRANULARITY_LOG2;

	return (shared_region_bitmap[bit / SHARED_BITMAP_BITS_PER_WORD] >>
		(bit % SHARED_BITMAP_BITS_PER_WORD)) & 1UL;
}

/* A chunk's bit is set exactly while a tracked region has a byte in the
 * chunk, and the size bitmap is empty exactly while no region of a byte or
 * more is tracked: a bit left set past its last region, or cleared under a
 * region still there, is a refcount that went wrong. */
static void check_bitmaps(void)
{
	bool sized = false;
	unsigned int i, w;
	unsigned long c;

	for (w = 0; w < ARRAY_SIZE(watched); w++) {
		for (c = 0; c < watched[w].chunks; c++) {
			unsigned long chunk = watched[w].base + c * CHUNK;

			if (chunk_bit(chunk) != scan_overlaps(chunk, CHUNK)) {
				fprintf(stderr, "shared regions: the bit of chunk %#lx is %d\n",
					chunk, chunk_bit(chunk));
				dump_live();
				BUG("shared regions: a chunk's bit disagreed with the regions in it");
			}
		}
	}

	for (i = 0; i < nr_live; i++)
		sized |= live[i].size != 0;
	if ((tracked_size_bm != 0) != sized) {
		dump_live();
		BUG("shared regions: the size bitmap disagreed with the regions tracked");
	}
}

/*
 * Every answer the tracker gives about the edges of what it holds: each
 * region's first and last byte and the bytes either side, ranges that end
 * at or reach into them, every chunk boundary the test watches, a draw of
 * ranges across the window, and the ranges that wrap or reach past the
 * span.
 */
static void check_all(void)
{
	static const unsigned long lens[] = { 0, 1, 4096, CHUNK, 3 * CHUNK };
	unsigned int i, w;
	unsigned long c;

	check_bitmaps();

	for (i = 0; i < nr_live; i++) {
		unsigned long start = live[i].addr, size = live[i].size;
		unsigned long end = start + size;

		check_query(start, 1);
		check_query(end - 1, 1);
		check_query(start - 1, 1);
		check_query(end, 1);
		check_query(start - 4096, 4096);
		check_query(start - 4096, 4097);
		check_query(end - 1, 4096);
		check_query(end, 4096);
		check_query(start, size);
		check_query(start - 1, size + 2);
		if (size > 2)
			check_query(start + 1, size - 2);
		check_query(start, 0);
		check_query(end - 1, 0);
		check_query(end, 0);
		check_query(start - 1, 0);
	}

	for (w = 0; w < ARRAY_SIZE(watched); w++) {
		for (c = 1; c <= watched[w].chunks; c++) {
			unsigned long b = watched[w].base + c * CHUNK;

			check_query(b - 1, 2);
			check_query(b - 1, 1);
			check_query(b, 1);
			check_query(b, 0);
			check_query(b - CHUNK, CHUNK);
		}
	}

	for (i = 0; i < 32; i++) {
		unsigned long addr = WINDOW - CHUNK +
			rnd_modulo_u32(WINDOW_BYTES + 2 * CHUNK);
		unsigned long len = i % 2 ? lens[rnd_modulo_u32(ARRAY_SIZE(lens))] :
					    rnd_modulo_u32(WINDOW_BYTES);

		check_query(addr, len);
	}

	check_query(ULONG_MAX - 7, 16);
	check_query(ULONG_MAX, 1);
	check_query(0, WINDOW + WINDOW_BYTES);
	check_query(WINDOW, WINDOW_BYTES);
	check_query(WINDOW - CHUNK, WINDOW_BYTES + 2 * CHUNK);
	check_query(SHARED_BITMAP_VA_SPAN - 1, 2);
	check_query(SHARED_BITMAP_VA_SPAN - 4096, ABOVE - SHARED_BITMAP_VA_SPAN + 8192);
	check_query(ABOVE, 4096);
}

/* ---------- Cases ------------------------------------------------------ */

/*
 * Two regions of one size share a chunk, and one of them reaches into the
 * next, whose bit is the first of the next bitmap word: untracking it
 * clears the bit of the chunk it had alone and keeps the shared chunk's,
 * and its size class's, for the region still there.
 */
static void neighbour_keeps_the_chunk(void)
{
	const struct region a = { WINDOW + 16 * CHUNK - 4096, 8192 };
	const struct region b = { WINDOW + 15 * CHUNK + 0x10000, 8192 };

	track(a.addr, a.size);
	track(b.addr, b.size);
	check_all();
	if (!chunk_bit(a.addr) || !chunk_bit(a.addr + a.size - 1))
		BUG("shared regions: a region straddling a chunk boundary did not set both bits");

	untrack(a.addr, a.size);
	check_all();
	if (!range_overlaps_shared(b.addr, b.size) || chunk_bit(a.addr + a.size - 1))
		BUG("shared regions: an untrack did not clear just the chunk its region had alone");

	untrack(b.addr, b.size);
	check_all();
}

/* A region tracked twice is held until it is untracked twice, and an
 * untrack takes out only the exact pair a track put in. */
static void untrack_pairs_with_track(void)
{
	const struct region r = { WINDOW + 5 * CHUNK + 4096, 3 * 4096 };

	track(r.addr, r.size);
	track(r.addr, r.size);
	untrack(r.addr, r.size);
	check_all();
	if (!range_in_tracked_shared(r.addr, r.size))
		BUG("shared regions: one untrack took out a region tracked twice");

	if (__real_untrack_shared_region(r.addr, r.size + 1) ||
	    __real_untrack_shared_region(r.addr + 1, r.size - 1) ||
	    __real_untrack_shared_region(r.addr, 0))
		BUG("shared regions: an untrack took out a pair that was never tracked");
	check_all();

	untrack(r.addr, r.size);
	check_all();
	if (__real_untrack_shared_region(r.addr, r.size))
		BUG("shared regions: an untrack took out a region already gone");
}

/* An empty range is in a region only where its address lies inside one:
 * at the region's first or last byte, not at the byte past its end, and
 * not at the start of a region of no bytes. */
static void empty_range_inside_only(void)
{
	const struct region r = { WINDOW + 9 * CHUNK, 4096 };
	const struct region none = { WINDOW + 11 * CHUNK, 0 };

	track(r.addr, r.size);
	track(none.addr, none.size);
	if (!range_in_tracked_shared(r.addr, 0) ||
	    !range_in_tracked_shared(r.addr + r.size - 1, 0) ||
	    range_in_tracked_shared(r.addr + r.size, 0) ||
	    range_in_tracked_shared(none.addr, 0))
		BUG("shared regions: an empty range was held in a region it is not inside");
	check_all();
	untrack(none.addr, none.size);
	untrack(r.addr, r.size);
	check_all();
}

/*
 * A region straddling the top of the bitmap's span: a query wholly below
 * the span, inside the region's lower part, finds it, as the scan finds its
 * upper part, and untracking it clears the chunks it set.  It is tracked
 * alone, so the size bitmap is all that keeps the empty-tracker short cut
 * from answering.
 */
static void straddling_region(void)
{
	const struct region r = { SHARED_BITMAP_VA_SPAN - 2 * CHUNK, 4 * CHUNK };

	track(r.addr, r.size);
	if (!range_overlaps_shared(r.addr + 4096, 4096) ||
	    shared_region_size_for(r.addr + 4096) != r.size - 4096)
		BUG("shared regions: a query below the span missed a region straddling it");
	check_all();
	untrack(r.addr, r.size);
	check_all();
}

/* A region of no bytes takes a slot and overlaps nothing; one above the
 * span is in no chunk, and still found. */
static void empty_and_high_regions(void)
{
	track(WINDOW + 7 * CHUNK, 0);
	check_all();
	track(ABOVE + 4096, 4096);
	check_all();
	if (!range_overlaps_shared(ABOVE + 8191, 1) ||
	    shared_region_size_for(ABOVE + 4096 + 10) != 4096 - 10)
		BUG("shared regions: a region above the bitmap's span was not found");
	untrack(ABOVE + 4096, 4096);
	untrack(WINDOW + 7 * CHUNK, 0);
	check_all();
}

/* A region for regions_come_and_go(): a byte to several chunks long, or of
 * no bytes, placed anywhere in the window, on a chunk boundary, straddling
 * one or ending at one, above the span, or straddling its top. */
static struct region draw_region(void)
{
	static const unsigned long sizes[] = {
		0, 1, 8, 4096, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 4096,
	};
	unsigned long boundary = WINDOW + (4 + rnd_modulo_u32(WINDOW_CHUNKS - 8)) * CHUNK;
	struct region r;

	if (rnd_modulo_u32(3) == 0)
		r.size = 1 + rnd_modulo_u32(65536);
	else
		r.size = sizes[rnd_modulo_u32(ARRAY_SIZE(sizes))];

	switch (rnd_modulo_u32(6)) {
	case 0:
		r.addr = WINDOW + rnd_modulo_u32(WINDOW_BYTES - 4 * CHUNK);
		break;
	case 1:
		r.addr = boundary;
		break;
	case 2:
		r.addr = boundary - 1 - rnd_modulo_u32(8192);
		break;
	case 3:
		r.addr = boundary - r.size;
		break;
	case 4:
		r.addr = ABOVE + rnd_modulo_u32(1U << 30);
		break;
	default:
		r.addr = SHARED_BITMAP_VA_SPAN - 1 -
			 rnd_modulo_u32((EDGE_CHUNKS - 1) * CHUNK);
		r.size = SHARED_BITMAP_VA_SPAN - r.addr + 1 +
			 rnd_modulo_u32(3 * CHUNK);
		break;
	}
	return r;
}

/* Regions tracked and untracked in a drawn order, a tracked one now and
 * then tracked again, with every answer checked after each step. */
static void regions_come_and_go(void)
{
	unsigned int step;

	for (step = 0; step < 200; step++) {
		if (nr_live < MAX_LIVE &&
		    (nr_live == 0 || rnd_modulo_u32(3) != 0)) {
			struct region r = draw_region();

			if (nr_live != 0 && rnd_modulo_u32(8) == 0)
				r = live[rnd_modulo_u32(nr_live)];
			track(r.addr, r.size);
		} else {
			struct region r = live[rnd_modulo_u32(nr_live)];

			untrack(r.addr, r.size);
		}
		check_all();
	}

	while (nr_live > 0)
		untrack(live[0].addr, live[0].size);
	check_all();
}

/* ---------- Past MAX_SHARED_ALLOCS -------------------------------------- */

/* register_shared_overflow() BUG()s on the first region past the cap under
 * ASAN, by design, so nothing ever parks in the overflow tail there. */
#ifdef __SANITIZE_ADDRESS__
#define TAIL_REACHABLE	false
#else
#define TAIL_REACHABLE	true
#endif

/* Run @check in a child, as it leaves the tracker full. */
static void in_a_child(void (*check)(void), const char *failure)
{
	int status;
	pid_t pid;

	pid = fork();
	if (pid < 0)
		BUG("shared regions: fork failed");
	if (pid == 0) {
		check();
		_exit(0);
	}
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("shared regions: cannot reap the check's child");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		BUG(failure);
}

/* Where the regions of no bytes go that fill shared_regions[], so that the
 * next registration lands past MAX_SHARED_ALLOCS: no query sees them. */
#define FILLER		0x1000UL

/* stderr on /dev/null, for the line each registration past
 * MAX_SHARED_ALLOCS logs and the BUG() that refuses one; the old stderr is
 * returned. */
static int quiet_stderr(void)
{
	int saved = dup(STDERR_FILENO);
	int null = open("/dev/null", O_WRONLY | O_CLOEXEC);

	if (saved < 0 || null < 0 || dup2(null, STDERR_FILENO) < 0)
		BUG("shared regions: cannot quiet stderr");
	close(null);
	return saved;
}

/*
 * Past MAX_SHARED_ALLOCS a region parks in the overflow tail, counted,
 * where every query and untrack finds it and its bits and size class are
 * set and cleared as in the main array; a slot the main array frees takes
 * the next region.
 */
static void tail_regions_found(void)
{
	const struct region a = { WINDOW + 20 * CHUNK, 4096 };
	const struct region b = { WINDOW + 20 * CHUNK + 0x10000, 3 * 4096 };
	const struct region c = { WINDOW + 30 * CHUNK - 4096, 8192 };
	unsigned long before = shm->stats.diag.shared_region_overflow;
	int saved;

	while (nr_shared_regions < MAX_SHARED_ALLOCS)
		__real_track_shared_region(FILLER + nr_shared_regions, 0);
	saved = quiet_stderr();
	track(a.addr, a.size);
	track(b.addr, b.size);
	if (dup2(saved, STDERR_FILENO) < 0)
		BUG("shared regions: cannot restore stderr");
	close(saved);
	if (nr_shared_regions_overflow != 2 ||
	    shm->stats.diag.shared_region_overflow != before + 2)
		BUG("shared regions: the regions past the cap were not parked and counted");
	check_all();

	untrack(a.addr, a.size);
	check_all();

	if (!__real_untrack_shared_region(FILLER, 0))
		BUG("shared regions: a region of no bytes was not there to untrack");
	track(c.addr, c.size);
	if (nr_shared_regions != MAX_SHARED_ALLOCS || nr_shared_regions_overflow != 1)
		BUG("shared regions: a slot the main array freed did not take the next region");
	check_all();

	untrack(b.addr, b.size);
	untrack(c.addr, c.size);
	check_all();
}

/*
 * A registration with no slot left stops the run rather than leave a
 * region unguarded: under ASAN the first past MAX_SHARED_ALLOCS, by
 * design, and in any build the first past the overflow tail.  The child
 * says through a pipe how far it got: 'T' once the tail is full, 'X' if
 * the registration past it returned.
 */
static void no_slot_left_is_fatal(void)
{
	char got[4] = "";
	int status, ends[2];
	ssize_t n;
	pid_t pid;

	if (pipe(ends) != 0)
		BUG("shared regions: no pipe to hear from the child");
	pid = fork();
	if (pid < 0)
		BUG("shared regions: fork failed");
	if (pid == 0) {
		close(ends[0]);
		while (nr_shared_regions < MAX_SHARED_ALLOCS)
			__real_track_shared_region(FILLER + nr_shared_regions, 0);
		quiet_stderr();
		if (TAIL_REACHABLE) {
			for (unsigned int i = 0; i < SHARED_REGIONS_OVERFLOW_TAIL; i++)
				__real_track_shared_region(FILLER + MAX_SHARED_ALLOCS + i, 0);
			if (write(ends[1], "T", 1) != 1)
				_exit(1);
		}
		__real_track_shared_region(FILLER - 1, 0);
		if (write(ends[1], "X", 1) != 1)
			_exit(1);
		_exit(0);
	}
	close(ends[1]);
	n = read(ends[0], got, sizeof(got) - 1);
	close(ends[0]);
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("shared regions: cannot reap the child");
	if (n < 0)
		BUG("shared regions: cannot hear from the child");
	got[n] = '\0';
	if (strcmp(got, TAIL_REACHABLE ? "T" : "") != 0 ||
	    !WIFSIGNALED(status) || WTERMSIG(status) != SIGABRT) {
		fprintf(stderr, "shared regions: the child said \"%s\" and ended with status %#x\n",
			got, status);
		BUG("shared regions: a registration with no slot left did not stop the run");
	}
}

/*
 * unmap_tracked_shared_regions(), the registry walk a race grandchild's
 * containment makes, over real mappings in a child of its own, with the real
 * image table and heap snapshot behind it: this binary stubs the vma and
 * image registrations, so only a plain and a holed page were ever judged.
 * Every range is proved before the first unmap, so a refusal, EINVAL with
 * nothing counted, leaves every mapping where it was; each refusal below
 * tracks a page of its own first, which must still be there.
 */
void __real_track_shared_region_vma(unsigned long addr, unsigned long size,
				    unsigned long unmap_len);
void __real_track_shared_region_image(unsigned long addr, unsigned long size);
void __real_heap_bounds_init(void);

/* A page of this binary's own data, which no region of a run may claim. */
static char image_page[1];

static unsigned long map_pages(unsigned int pages)
{
	void *p = mmap(NULL, pages * (size_t)page_size, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (p == MAP_FAILED)
		BUG("unmap tracked: no mapping to track");
	return (unsigned long)p;
}

static bool is_mapped(unsigned long addr)
{
	unsigned char vec;

	return mincore((void *)addr, page_size, &vec) == 0;
}

/* The page size of the host, which a mapping and the walk both keep to. */
static void host_page_size(void)
{
	page_size = (unsigned int)sysconf(_SC_PAGESIZE);
}

static void expect_refusal(unsigned long keep_addr, unsigned long keep_len,
			   unsigned long other, const char *what)
{
	unsigned int unmapped = 99;

	if (unmap_tracked_shared_regions(keep_addr, keep_len, &unmapped) !=
	    EINVAL) {
		fprintf(stderr, "unmap tracked: %s was not refused\n", what);
		BUG("unmap tracked: a range was not refused");
	}
	if (unmapped != 0 || (other != 0 && !is_mapped(other))) {
		fprintf(stderr, "unmap tracked: refusing %s unmapped something\n",
			what);
		BUG("unmap tracked: a refusal unmapped something");
	}
}

/* Plain pages go; a page a syscall holed, a tagged image page and a stale
 * range do not stay, and a region unmapped past its size, as a hugetlb
 * mapping is, goes whole. */
static void unmap_what_is_tracked(void)
{
	unsigned long plain, holed, gone, wide, huge;
	unsigned int unmapped = 99;

	host_page_size();
	register_loaded_image_segments();
	plain = map_pages(1);
	holed = map_pages(1);
	gone = map_pages(1);
	wide = map_pages(2);
	huge = map_pages(512);
	if (munmap((void *)gone, page_size) != 0)
		BUG("unmap tracked: cannot unmap a page to leave it stale");
	__real_track_shared_region(plain, page_size);
	__real_track_shared_region(holed, page_size);
	mark_shared_region_holed(holed, page_size);
	__real_track_shared_region(gone, page_size);
	__real_track_shared_region_vma(wide, page_size, 2 * page_size);
	__real_track_shared_region_vma(huge, page_size,
				       512 * (unsigned long)page_size);
	__real_track_shared_region_image((unsigned long)image_page & PAGE_MASK,
					 page_size);

	if (unmap_tracked_shared_regions(0, 0, &unmapped) != 0)
		BUG("unmap tracked: refused what it should unmap");
	if (unmapped != 4)
		BUG("unmap tracked: did not count the plain, stale and widened regions");
	if (is_mapped(plain) || is_mapped(wide) || is_mapped(wide + page_size) ||
	    is_mapped(huge) || is_mapped(huge + 511 * (unsigned long)page_size))
		BUG("unmap tracked: left a tracked region mapped");
	if (!is_mapped(holed))
		BUG("unmap tracked: unmapped a region a syscall had holed");
}

/* A range touching the kept page, which the report page is, is refused
 * after the regions before it were proved and before any was unmapped;
 * with nothing kept both go. */
static void unmap_refuses_the_kept_page(void)
{
	unsigned long other, kept;
	unsigned int unmapped = 99;

	host_page_size();
	other = map_pages(1);
	kept = map_pages(1);
	__real_track_shared_region(other, page_size);
	__real_track_shared_region(kept, page_size);

	expect_refusal(kept, page_size, other, "a region over the kept page");
	if (!is_mapped(kept))
		BUG("unmap tracked: a refusal unmapped the kept page");
	if (unmap_tracked_shared_regions(0, 0, &unmapped) != 0 ||
	    unmapped != 2 || is_mapped(other) || is_mapped(kept))
		BUG("unmap tracked: nothing kept, it did not unmap both");
}

/* A range on the current stack's band: the frames a customer will use, and
 * the argv and environment above them. */
static void unmap_refuses_the_stack(void)
{
	unsigned long other, here = (unsigned long)&other;

	host_page_size();
	other = map_pages(1);
	__real_track_shared_region(other, page_size);
	__real_track_shared_region(here & PAGE_MASK, page_size);

	expect_refusal(0, 0, other, "a region on the stack");
}

/* A range on the libc heap the snapshot holds. */
static void unmap_refuses_the_heap(void)
{
	unsigned long other, heap;
	void *p;

	host_page_size();
	__real_heap_bounds_init();
	p = malloc(64);
	heap = (unsigned long)p & PAGE_MASK;
	if (p == NULL || !range_overlaps_heap_snapshot(heap, page_size)) {
		printf("(no heap in the snapshot, skipping the heap's refusal) ");
		return;
	}
	other = map_pages(1);
	__real_track_shared_region(other, page_size);
	__real_track_shared_region(heap, page_size);

	expect_refusal(0, 0, other, "a region on the heap");
}

/*
 * A registry entry that cannot be right, which the table in BSS can hold
 * after a wild write: an extent under its size, 8 GiB or more past it, or
 * past it by less than a page, at an address nothing is mapped at; one that
 * wraps the address space, runs past the user VA ceiling, starts under the
 * first 64 KiB or is over 16 GiB; a range over the image though no segment
 * is tagged for it; and an image tag no segment holds, in the low pages, at
 * the top of the address space or past the ceiling.
 */
enum bad_range {
	UNMAP_LEN_UNDER_SIZE, UNMAP_LEN_8G_PAST, UNMAP_LEN_UNALIGNED,
	WRAPS_ADDRESS_SPACE, PAST_CEILING, UNDER_64K, OVER_16G,
	PLAIN_OVER_IMAGE, IMAGE_TAG_ON_ANON, IMAGE_TAG_LOW, IMAGE_TAG_WRAPS,
	IMAGE_TAG_PAST_CEILING, NR_BAD_RANGES,
};
static unsigned int bad_range;

static const char *const bad_range_name[NR_BAD_RANGES] = {
	"an unmap_len under the size", "an unmap_len 8 GiB past it",
	"an unmap_len that is not a page multiple", "a range that wraps",
	"a range past the VA ceiling", "a range under 64 KiB",
	"a range over 16 GiB", "a plain range over the image",
	"an image tag on an anonymous page", "an image tag in the low pages",
	"an image tag that wraps", "an image tag past the VA ceiling",
};

static void unmap_refuses_a_bad_range(void)
{
	unsigned long other, addr, size, scribble = 0;
	bool image = false;

	host_page_size();
	register_loaded_image_segments();
	other = map_pages(1);
	addr = map_pages(1);
	size = page_size;
	switch ((enum bad_range)bad_range) {
	case UNMAP_LEN_UNDER_SIZE:	addr = 1UL << 44; scribble = size - 1;
					break;
	case UNMAP_LEN_8G_PAST:		addr = 1UL << 44; scribble = size + (8UL << 30);
					break;
	case UNMAP_LEN_UNALIGNED:	addr = 1UL << 44; scribble = size + 1;
					break;
	case WRAPS_ADDRESS_SPACE:	addr = ~0UL & PAGE_MASK; break;
	case PAST_CEILING:		addr = user_va_ceiling; break;
	case UNDER_64K:			addr = 0x8000; break;
	case OVER_16G:			addr = 1UL << 44; size = 17UL << 30; break;
	case PLAIN_OVER_IMAGE:		addr = (unsigned long)image_page & PAGE_MASK;
					break;
	case IMAGE_TAG_ON_ANON:		image = true; break;
	case IMAGE_TAG_LOW:		image = true; addr = 0x8000; break;
	case IMAGE_TAG_WRAPS:		image = true; addr = ~0UL & PAGE_MASK;
					size = 2 * page_size; break;
	case IMAGE_TAG_PAST_CEILING:	image = true; addr = user_va_ceiling;
					break;
	case NR_BAD_RANGES:		BUG("unmap tracked: no such bad range");
	}
	__real_track_shared_region(other, page_size);
	if (image)
		__real_track_shared_region_image(addr, size);
	else
		__real_track_shared_region(addr, size);
	if (scribble != 0)
		shared_regions[nr_shared_regions - 1].unmap_len = scribble;

	expect_refusal(0, 0, other, bad_range_name[bad_range]);
}

/* No page size, no walk. */
static void unmap_needs_a_page_size(void)
{
	unsigned int unmapped = 99;

	page_size = 0;
	if (unmap_tracked_shared_regions(0, 0, &unmapped) != EINVAL ||
	    unmapped != 0)
		BUG("unmap tracked: ran with no page size");
}

static void unmap_tracked_regions(void)
{
	static const char failure[] =
		"unmap tracked: a case on the real trackers failed, see above";

	in_a_child(unmap_what_is_tracked, failure);
	in_a_child(unmap_refuses_the_kept_page, failure);
	in_a_child(unmap_refuses_the_stack, failure);
	in_a_child(unmap_refuses_the_heap, failure);
	for (bad_range = 0; bad_range < NR_BAD_RANGES; bad_range++)
		in_a_child(unmap_refuses_a_bad_range, failure);
	in_a_child(unmap_needs_a_page_size, failure);
}

void shared_region_self_check(void);
void shared_region_self_check(void)
{
	/* Later suites get the stream they would without this one. */
	uint64_t state = rnd_state;

	/* Every suite before takes out what it tracks. */
	if (nr_shared_regions != 0 || nr_shared_regions_overflow != 0 ||
	    tracked_size_bm != 0)
		BUG("shared regions: the tracker did not start empty");
	check_all();

	empty_range_inside_only();
	neighbour_keeps_the_chunk();
	untrack_pairs_with_track();
	straddling_region();
	empty_and_high_regions();
	regions_come_and_go();

	if (nr_shared_regions != 0)
		BUG("shared regions: the tracker kept a region past its untrack");

	unmap_tracked_regions();

	if (TAIL_REACHABLE)
		in_a_child(tail_regions_found,
			   "shared regions: a region in the overflow tail was misjudged");
	else
		printf("(ASAN: the first region past MAX_SHARED_ALLOCS is fatal, skipping the overflow tail's queries) ");
	no_slot_left_is_fatal();
	rnd_state = state;
}
