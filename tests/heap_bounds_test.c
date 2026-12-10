/*
 * The libc heap snapshot (utils/heap_bounds.c): heap_bounds_init() keeps
 * the [heap] line of /proc/self/maps and every private writable region an
 * allocator named "[anon:...]", and is_in_glibc_heap(),
 * range_overlaps_libc_heap() and range_inside_libc_heap() judge pointers
 * and ranges by it, the brk arena up to the live break.  Each case runs in
 * a child, as the snapshot is the process's own; the rest of the binary
 * gets fake_shm.c's stand-ins.
 */

#include <stdbool.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "kernel/prctl.h"	/* PR_SET_VMA, PR_SET_VMA_ANON_NAME */
#include "utils.h"		/* waitpid_eintr */
#include "utils-internal.h"	/* range_inside_libc_heap */

bool __real_is_in_glibc_heap(const void *p);
bool __real_range_overlaps_libc_heap(unsigned long addr, unsigned long len);
void __real_heap_bounds_init(void);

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

void heap_bounds_self_check(void);
void heap_bounds_self_check(void)
{
	pagesz = (unsigned long) sysconf(_SC_PAGESIZE);
	in_a_child(nothing_known,
		   "heap bounds: an unknown layout was not taken as permissive");
	in_a_child(brk_arena,
		   "heap bounds: the brk arena was not held to the live break");
	if (!in_a_child(named_regions,
			"heap bounds: a named allocator region was misjudged") ||
	    !in_a_child(late_region_found,
			"heap bounds: a late allocator region was never found"))
		printf("(no anonymous VMA names, skipping the named regions) ");
}
