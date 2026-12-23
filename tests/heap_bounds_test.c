/*
 * The libc heap snapshot (utils/heap_bounds.c): heap_bounds_init() keeps
 * the [heap] line of /proc/self/maps and every private writable region an
 * allocator named "[anon:...]", and is_in_glibc_heap(),
 * range_overlaps_libc_heap() and range_inside_libc_heap() judge pointers
 * and ranges by it, the brk arena up to the live break.  The break moves
 * both ways after the snapshot, and the arena is whatever it reaches now:
 * the pages a break that dropped back left unmapped are not held to be
 * readable heap, though a range over them is still kept clear of.  Each
 * case runs in a child, as the snapshot is the process's own; the rest of
 * the binary gets fake_shm.c's stand-ins.  Where a case needs maps no
 * process can be made to have, it stages them through alg_restrict_test.c's
 * fopen() seam.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "kernel/prctl.h"	/* PR_SET_VMA, PR_SET_VMA_ANON_NAME */
#include "shm.h"		/* shm->stats.diag */
#include "stats_ring.h"		/* parent_stats */
#include "utils.h"		/* waitpid_eintr */
#include "utils-internal.h"	/* range_inside_libc_heap */

extern const char *fake_fopen_path, *fake_fopen_text;	/* alg_restrict_test.c */

bool __real_is_in_glibc_heap(const void *p);
bool __real_range_overlaps_libc_heap(unsigned long addr, unsigned long len);
void __real_heap_bounds_init(void);

/* While set, sbrk(0) fails as a read of the break can; any other call goes
 * on to the real one. */
static bool break_unreadable;

void *__real_sbrk(intptr_t increment);
void *__wrap_sbrk(intptr_t increment);
void *__wrap_sbrk(intptr_t increment)
{
	if (break_unreadable && increment == 0) {
		errno = ENOMEM;
		return (void *) -1;
	}
	return __real_sbrk(increment);
}

/* What a child that found no way to name an anonymous mapping exits with. */
#define SKIPPED		77

/* The host's page size, which a mapping's bounds and the break's VMA keep
 * to, rather than the test binary's placeholder. */
static unsigned long pagesz;

/* Run @check in a child; true if it ran to the end, false if it skipped. */
static bool in_a_child(void (*check)(void), const char *failure)
{
	int status;
	pid_t pid;

	pid = fork();
	if (pid < 0)
		BUG("heap bounds: fork failed");
	if (pid == 0) {
		check();
		_exit(0);
	}
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("heap bounds: cannot reap the check's child");
	if (WIFEXITED(status) && WEXITSTATUS(status) == SKIPPED)
		return false;
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		BUG(failure);
	return true;
}

/* Before any snapshot nothing is known: every pointer passes, so no free
 * is refused, and no range overlaps, so no write is moved. */
static void nothing_known(void)
{
	unsigned long brk = (unsigned long) sbrk(0);
	int local;

	if (!__real_is_in_glibc_heap(&local) ||
	    !__real_is_in_glibc_heap((void *) (brk - 8)))
		BUG("heap bounds: a pointer was refused with nothing known");
	if (__real_range_overlaps_libc_heap(brk - pagesz, pagesz) ||
	    __real_range_overlaps_libc_heap((unsigned long) &local, sizeof(local)))
		BUG("heap bounds: a range overlapped a heap nothing knows of");
}

/* The brk arena runs to the break, however far the break has moved since
 * the snapshot; the bytes past it, the stack, the binary's own data and an
 * unnamed mapping are not heap. */
static void brk_arena(void)
{
	static unsigned long bss_word;
	unsigned long brk, cur;
	void *plain;
	int local;

	/* A page-aligned break, so the arena ends where its VMA does. */
	brk = (unsigned long) sbrk(0);
	if (sbrk(((brk + pagesz - 1) & ~(pagesz - 1)) - brk + 2 * pagesz) == (void *) -1)
		BUG("heap bounds: cannot move the break");
	plain = mmap(NULL, pagesz, PROT_READ | PROT_WRITE,
		     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (plain == MAP_FAILED)
		BUG("heap bounds: no mapping to compare");
	__real_heap_bounds_init();
	cur = (unsigned long) sbrk(0);

	if (!__real_is_in_glibc_heap((void *) (cur - 8)) ||
	    __real_is_in_glibc_heap((void *) cur) ||
	    __real_is_in_glibc_heap(&local) || __real_is_in_glibc_heap(&bss_word) ||
	    __real_is_in_glibc_heap(plain))
		BUG("heap bounds: a pointer was judged against the wrong arena");
	if (!__real_range_overlaps_libc_heap(cur - 1, pagesz) ||
	    !__real_range_overlaps_libc_heap(cur - 1, 0) ||
	    __real_range_overlaps_libc_heap(cur, pagesz) ||
	    __real_range_overlaps_libc_heap(cur, 0) ||
	    __real_range_overlaps_libc_heap((unsigned long) plain, pagesz))
		BUG("heap bounds: a range was judged against the wrong end of the arena");
	if (!range_inside_libc_heap(cur - pagesz, pagesz) ||
	    range_inside_libc_heap(cur - pagesz, pagesz + 1))
		BUG("heap bounds: a range was held inside the arena past its end");

	if (sbrk(4 * pagesz) == (void *) -1)
		BUG("heap bounds: cannot move the break again");
	if (!__real_is_in_glibc_heap((void *) (cur + 8)) ||
	    !__real_range_overlaps_libc_heap(cur, pagesz) ||
	    !range_inside_libc_heap(cur, 4 * pagesz))
		BUG("heap bounds: the arena stopped at the snapshot's break");
}

/*
 * glibc's free() gives the top of the main arena back once its top chunk
 * passes M_TRIM_THRESHOLD, so the break can drop below the end the snapshot
 * took.  The pages between the live break and that end are unmapped: a
 * pointer into them is no heap pointer, and no range over them is readable
 * heap, where a range over them still overlaps the arena as far as keeping
 * a fuzzed write off it goes, as refusing more of it costs only a redirect.
 */
static void break_below_snapshot(void)
{
	unsigned long brk, snap, cur;

	/* A page-aligned break, so the arena ends where its VMA does. */
	brk = (unsigned long) sbrk(0);
	if (sbrk(((brk + pagesz - 1) & ~(pagesz - 1)) - brk + 6 * pagesz) == (void *) -1)
		BUG("heap bounds: cannot move the break");
	__real_heap_bounds_init();
	snap = (unsigned long) sbrk(0);

	if (sbrk(-(long) (2 * pagesz)) == (void *) -1)
		BUG("heap bounds: cannot take the break back");
	cur = (unsigned long) sbrk(0);
	if (cur != snap - 2 * pagesz)
		BUG("heap bounds: the break did not drop by the pages given back");

	if (!__real_is_in_glibc_heap((void *) (cur - 8)) ||
	    !range_inside_libc_heap(cur - pagesz, pagesz))
		BUG("heap bounds: the live arena was not held to be heap");
	if (__real_is_in_glibc_heap((void *) cur) ||
	    __real_is_in_glibc_heap((void *) (snap - 8)))
		BUG("heap bounds: a pointer into pages the break gave back was held to be heap");
	if (range_inside_libc_heap(cur, pagesz) ||
	    range_inside_libc_heap(cur - pagesz, 2 * pagesz) ||
	    range_inside_libc_heap(snap - pagesz, pagesz))
		BUG("heap bounds: a range over pages the break gave back was held inside the arena");
	if (!__real_range_overlaps_libc_heap(cur, pagesz) ||
	    !__real_range_overlaps_libc_heap(snap - 1, 1))
		BUG("heap bounds: a range over pages the break gave back stopped overlapping the arena");
	if (__real_range_overlaps_libc_heap(snap, pagesz))
		BUG("heap bounds: a range past the snapshot's end overlapped the arena");
}

/*
 * A break that cannot be read leaves the snapshot's end as the arena's:
 * what the snapshot held is judged by it, and a pointer past it is not
 * heap.  The overlap check reaches as far as the snapshot says too.
 */
static void break_unreadable_falls_back_to_snapshot(void)
{
	unsigned long brk, snap;

	brk = (unsigned long) sbrk(0);
	if (sbrk(((brk + pagesz - 1) & ~(pagesz - 1)) - brk + 4 * pagesz) == (void *) -1)
		BUG("heap bounds: cannot move the break");
	__real_heap_bounds_init();
	snap = (unsigned long) sbrk(0);

	break_unreadable = true;
	if (!__real_is_in_glibc_heap((void *) (snap - 8)) ||
	    __real_is_in_glibc_heap((void *) snap) ||
	    !range_inside_libc_heap(snap - pagesz, pagesz) ||
	    range_inside_libc_heap(snap - pagesz, pagesz + 1))
		BUG("heap bounds: an unreadable break did not leave the snapshot's end as the arena's");
	if (!__real_range_overlaps_libc_heap(snap - 1, 1) ||
	    __real_range_overlaps_libc_heap(snap, pagesz))
		BUG("heap bounds: the overlap check with an unreadable break did not keep to the snapshot's end");
	break_unreadable = false;
}

/*
 * Map @pages read-write pages at @at, which a PROT_NONE reservation holds,
 * and name them as an allocator names its arena, or exit the child as
 * skipped on a kernel that cannot.
 */
static void named_pages(char *at, unsigned int pages)
{
	if (mprotect(at, pages * pagesz, PROT_READ | PROT_WRITE) != 0)
		BUG("heap bounds: cannot open the arena's pages");
	if (prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, (unsigned long) at,
		  pages * pagesz, "trinity-test-arena") != 0)
		_exit(SKIPPED);
}

static char *reserve(unsigned int pages)
{
	char *p = mmap(NULL, pages * pagesz, PROT_NONE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (p == MAP_FAILED)
		BUG("heap bounds: no address space to reserve");
	return p;
}

/* A private writable region an allocator named is heap from its first byte
 * to its last, and the PROT_NONE pages either side are not; a named shared
 * region is not either. */
static void named_regions(void)
{
	char *arena = reserve(6) + pagesz;
	unsigned long a = (unsigned long) arena, end = a + 4 * pagesz;
	char *shared;

	named_pages(arena, 4);
	shared = mmap(NULL, pagesz, PROT_READ | PROT_WRITE,
		      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (shared == MAP_FAILED ||
	    prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, (unsigned long) shared,
		  pagesz, "trinity-test-arena") != 0)
		BUG("heap bounds: no named shared mapping to compare");
	__real_heap_bounds_init();

	if (!__real_is_in_glibc_heap(arena) ||
	    !__real_is_in_glibc_heap((void *) (end - 8)) ||
	    __real_is_in_glibc_heap((void *) (a - 8)) ||
	    __real_is_in_glibc_heap((void *) end) ||
	    __real_is_in_glibc_heap(shared))
		BUG("heap bounds: a pointer was judged against the wrong named region");
	if (!__real_range_overlaps_libc_heap(a - pagesz, pagesz + 1) ||
	    !__real_range_overlaps_libc_heap(end - 1, pagesz) ||
	    !__real_range_overlaps_libc_heap(a, 0) ||
	    __real_range_overlaps_libc_heap(a - pagesz, pagesz) ||
	    __real_range_overlaps_libc_heap(end, pagesz) ||
	    __real_range_overlaps_libc_heap((unsigned long) shared, pagesz))
		BUG("heap bounds: a range was judged against the wrong end of a named region");
	if (!range_inside_libc_heap(a, 4 * pagesz) ||
	    range_inside_libc_heap(a, 4 * pagesz + 1) ||
	    range_inside_libc_heap(a - 1, 2))
		BUG("heap bounds: a range was held inside a named region it leaves");
}

/* A region named after the snapshot, between two it holds, is found on a
 * later look: ranges that fall between the regions held but in none of
 * them make the snapshot look again. */
static void late_region_found(void)
{
	char *r = reserve(12);
	unsigned long late = (unsigned long) r + 5 * pagesz;
	unsigned int looks;

	named_pages(r + pagesz, 2);
	named_pages(r + 9 * pagesz, 2);
	__real_heap_bounds_init();
	named_pages(r + 5 * pagesz, 2);

	for (looks = 0; looks < 1000; looks++) {
		if (__real_range_overlaps_libc_heap(late, 16))
			return;
	}
	BUG("heap bounds: a region named after the snapshot was never found");
}

/* The maps a case stages, a private writable region named as an allocator
 * names its arena per line, read by the next snapshot in place of the
 * process's own. */
static char staged_maps[8192];
static size_t staged_used;

static void stage_region(unsigned long start, unsigned long end)
{
	int n = snprintf(staged_maps + staged_used,
			 sizeof(staged_maps) - staged_used,
			 "%lx-%lx rw-p 00000000 00:00 0          [anon:trinity-test-arena]\n",
			 start, end);

	if (n < 0 || (size_t) n >= sizeof(staged_maps) - staged_used)
		BUG("heap bounds: the staged maps do not fit");
	staged_used += n;
}

static void snapshot_staged_maps(void)
{
	fake_fopen_path = "/proc/self/maps";
	fake_fopen_text = staged_maps;
	__real_heap_bounds_init();
	if (fake_fopen_text != NULL)
		BUG("heap bounds: the snapshot did not read the staged maps");
}

#define STAGED_REGIONS	64
#define STAGED_REGION(i)	(0x10000000000UL + (i) * 0x2000UL)

/* A snapshot that finds more named regions than it holds keeps the lowest,
 * all of them up to its cap, and counts each one it leaves out; staged, so
 * no region the process already has takes a place. */
static void named_region_overflow(void)
{
	unsigned long before = shm->stats.diag.heap_extra_regions_overflow;
	unsigned int i, kept;

	for (i = 0; i < STAGED_REGIONS; i++)
		stage_region(STAGED_REGION(i), STAGED_REGION(i) + 0x1000);
	snapshot_staged_maps();

	for (kept = 0; kept < STAGED_REGIONS; kept++) {
		if (!__real_is_in_glibc_heap((void *) STAGED_REGION(kept)))
			break;
	}
	if (kept == 0 || kept == STAGED_REGIONS)
		BUG("heap bounds: the snapshot held no region, or never reached its cap");
	for (i = kept; i < STAGED_REGIONS; i++) {
		if (__real_is_in_glibc_heap((void *) STAGED_REGION(i)))
			BUG("heap bounds: the snapshot held a region past one it left out");
	}
	if (shm->stats.diag.heap_extra_regions_overflow !=
	    before + STAGED_REGIONS - kept)
		BUG("heap bounds: the snapshot did not count each region it left out");
}

/*
 * A snapshot taken before the break first moved has no brk arena.  Each look
 * at a range in the arena that falls between the snapshot's named regions
 * is counted, and enough of them make it take a new snapshot, which reads
 * the [heap] line: the look that takes it finds the range there.  The first
 * snapshot reads staged maps that name a region on either side of the arena
 * and hold no [heap] line.
 */
static void arena_found_on_a_later_look(void)
{
	unsigned long before = parent_stats.heap_pointer_outside_cache;
	unsigned long counted, last;
	unsigned int looks;

	if (sbrk(pagesz) == (void *) -1)
		BUG("heap bounds: cannot move the break");
	last = (unsigned long) sbrk(0) - 1;
	stage_region(0x1000, 0x2000);
	stage_region(0x7f0000000000UL, 0x7f0000001000UL);
	snapshot_staged_maps();

	for (looks = 1; looks <= 1000; looks++) {
		bool found = __real_range_overlaps_libc_heap(last, 1);

		if (looks == 1 && found)
			BUG("heap bounds: the staged snapshot held the brk arena");
		if (found)
			break;
	}
	if (looks > 1000)
		BUG("heap bounds: no later look found the brk arena");
	counted = parent_stats.heap_pointer_outside_cache - before;
	if (counted == 0)
		BUG("heap bounds: a look between the named regions was not counted");
	/* A look the new snapshot answers from its [heap] line goes uncounted,
	 * so one after the look that took the snapshot found it too late. */
	if (counted != looks)
		BUG("heap bounds: the look that took a new snapshot did not find the brk arena");
}

void heap_bounds_self_check(void);
void heap_bounds_self_check(void)
{
	pagesz = (unsigned long) sysconf(_SC_PAGESIZE);
	in_a_child(nothing_known,
		   "heap bounds: an unknown layout was not taken as permissive");
	in_a_child(brk_arena,
		   "heap bounds: the brk arena was not held to the live break");
	in_a_child(break_below_snapshot,
		   "heap bounds: the arena was not held to the live break after it dropped");
	in_a_child(break_unreadable_falls_back_to_snapshot,
		   "heap bounds: an unreadable break was not taken as the snapshot's end");
	in_a_child(named_region_overflow,
		   "heap bounds: the snapshot's cap on named regions misbehaved");
	in_a_child(arena_found_on_a_later_look,
		   "heap bounds: a later look did not find the brk arena");
	if (!in_a_child(named_regions,
			"heap bounds: a named allocator region was misjudged") ||
	    !in_a_child(late_region_found,
			"heap bounds: a late allocator region was never found"))
		printf("(no anonymous VMA names, skipping the named regions) ");
}
