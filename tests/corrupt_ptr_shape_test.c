/*
 * The shape test every pointer gate shares (is_corrupt_ptr_shape() in
 * include/utils-alloc.h, which looks_like_corrupted_ptr() and the
 * deferred-free gates ask): a pointer an allocator handed out, or an
 * 8-aligned one into it, passes, and what a kernel write leaves in a
 * pointer's slot -- a count, an fd, a negative errno, a kernel address,
 * a pointer a partial overwrite knocked off its alignment -- does not.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "utils-alloc.h"	/* is_corrupt_ptr_shape */
#include "utils-macros.h"	/* ARRAY_SIZE */

static uint64_t words[4];

static void must_pass(unsigned long p)
{
	if (is_corrupt_ptr_shape((const void *) p)) {
		fprintf(stderr, "corrupt-ptr shape: %#lx\n", p);
		BUG("corrupt-ptr shape: a pointer an allocator handed out was refused");
	}
}

/* Pointers from each allocator a slot can hold, the stack and the
 * binary's own data among them, at the top and bottom of what they hand
 * out, at 8 bytes past a 16-aligned word too. */
static void allocations_pass(void)
{
	const unsigned long pagesz = (unsigned long) sysconf(_SC_PAGESIZE);
	char *small = malloc(16), *large = malloc(1UL << 20);
	char *page = mmap(NULL, pagesz, PROT_READ | PROT_WRITE,
			  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint64_t local[2];

	if (small == NULL || large == NULL || page == MAP_FAILED)
		BUG("corrupt-ptr shape: no allocations to hold to the shape");
	must_pass((unsigned long) small);
	must_pass((unsigned long) small + 8);
	must_pass((unsigned long) large);
	must_pass((unsigned long) large + (1UL << 20) - 8);
	must_pass((unsigned long) page);
	must_pass((unsigned long) page + pagesz - 8);
	must_pass((unsigned long) &local[0]);
	must_pass((unsigned long) &local[1]);
	must_pass((unsigned long) &words[0]);
	must_pass((unsigned long) &words[1]);
	must_pass((unsigned long) &words[3]);
	free(small);
	free(large);
	munmap(page, pagesz);
}

/* What a value-result syscall writes over a pointer: a length or count,
 * an fd it returned, -1 or another negative errno, a kernel address it
 * leaked; and a pointer a partial write left off its 8-byte alignment. */
static void kernel_writes_refused(void)
{
	char *p = malloc(64);
	unsigned long base = (unsigned long) p;
	int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
	const unsigned long values[] = {
		0, 1, 64, 4096, 0x8000,
		(unsigned long) fd,
		(unsigned long) -1L, (unsigned long) -EFAULT, (unsigned long) -4095L,
		0xffffffff81000000UL, 0xffff888000000000UL,
		~base,
	};
	unsigned int i;

	if (p == NULL || fd < 0)
		BUG("corrupt-ptr shape: no pointer or fd to scribble with");
	for (i = 0; i < ARRAY_SIZE(values); i++) {
		if (!is_corrupt_ptr_shape((const void *) values[i])) {
			fprintf(stderr, "corrupt-ptr shape: %#lx\n", values[i]);
			BUG("corrupt-ptr shape: a value a kernel write leaves was kept as a pointer");
		}
	}
	for (i = 1; i < 8; i++) {
		if (!is_corrupt_ptr_shape((const void *) (base + i)))
			BUG("corrupt-ptr shape: a pointer off its 8-byte alignment was kept");
	}
	close(fd);
	free(p);
}

void corrupt_ptr_shape_self_check(void);
void corrupt_ptr_shape_self_check(void)
{
	allocations_pass();
	kernel_writes_refused();
}
