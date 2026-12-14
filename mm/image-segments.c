/*
 * Walk every PT_LOAD segment of trinity's loaded image (main exe and every
 * DSO) once, before fork_children(): the writable ones go to shared_regions[],
 * so range_overlaps_shared() refuses fuzzed mm calls on trinity's own .data
 * and .bss, and every one, text and rodata too, to the image table that
 * range_overlaps_image() reads.  Every child inherits both.
 */

#include <limits.h>
#include <link.h>
#include <stdbool.h>
#include <stddef.h>

#include "arch.h"
#include "trinity.h"
#include "utils.h"

struct phdr_walk_state {
	unsigned int regions_registered;
	unsigned int objects_with_writable;
	unsigned int segments_dropped;
};

/*
 * The pages of every PT_LOAD segment.  Read-only ones stay out of
 * shared_regions[]: range_in_tracked_shared() vouches for a tracked region
 * as writable scratch, and a repair would then store into text.  An unmap
 * of text is as fatal as one of .bss, though, so a sanitiser that picks an
 * unmap target outside its pool mapping asks range_overlaps_image() too.
 * A native process loads a few dozen segments; one past the end is counted
 * and reported, and goes unprotected.
 */
#define MAX_IMAGE_SEGMENTS	128

static struct {
	unsigned long start;
	unsigned long end;
} image_segments[MAX_IMAGE_SEGMENTS];
static unsigned int nr_image_segments;
static bool image_table_dropped;

static const char *image_display_name(const char *dlpi_name)
{
	if (dlpi_name == NULL)
		return "<null>";
	if (dlpi_name[0] == '\0')
		return "<main>";
	return dlpi_name;
}

static int phdr_callback(struct dl_phdr_info *info, size_t size, void *data)
{
	struct phdr_walk_state *st = data;
	unsigned int writable_in_object = 0;
	ElfW(Half) i;

	(void)size;

	for (i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		unsigned long base, len;

		if (ph->p_type != PT_LOAD || ph->p_memsz == 0)
			continue;

		base = (unsigned long)info->dlpi_addr + ph->p_vaddr;
		/* memsz, not filesz: the BSS is the part of a writable
		 * segment beyond filesz, and the part most worth protecting. */
		len  = (unsigned long)ph->p_memsz;

		if (nr_image_segments < MAX_IMAGE_SEGMENTS) {
			image_segments[nr_image_segments].start = base & PAGE_MASK;
			image_segments[nr_image_segments].end =
				(base + len + page_size - 1) & PAGE_MASK;
			nr_image_segments++;
		} else {
			st->segments_dropped++;
			image_table_dropped = true;
		}

		/* Only the writable ones go to shared_regions[] (see
		 * image_segments[]): a fuzzed munmap of the BSS would silently
		 * zero static state, shared_regions[] included, where a fuzzed
		 * mprotect that strips R+X off text only faults on the next
		 * instruction fetch, which the fault handler catches. */
		if ((ph->p_flags & PF_W) == 0)
			continue;

		track_shared_region_image(base, len);
		st->regions_registered++;
		writable_in_object++;
	}

	if (writable_in_object > 0) {
		st->objects_with_writable++;
		output(1, "image-segments: %s base=0x%lx -> %u writable PT_LOAD region%s\n",
		       image_display_name(info->dlpi_name),
		       (unsigned long)info->dlpi_addr,
		       writable_in_object,
		       writable_in_object == 1 ? "" : "s");
	}

	return 0;
}

/*
 * Whether [addr, addr + len) touches a page of trinity's loaded image.  A
 * range that wraps does, as range_overlaps_shared() counts one, and an
 * empty one does when its start lies in a segment.
 */
bool range_overlaps_image(unsigned long addr, unsigned long len)
{
	/* Clamped: the count is BSS a wild write can reach, and a
	 * containment walk must not read past the table on it. */
	unsigned int n = nr_image_segments < MAX_IMAGE_SEGMENTS
		? nr_image_segments : MAX_IMAGE_SEGMENTS;
	unsigned int i;

	if (len != 0 && addr > ULONG_MAX - len)
		return true;

	for (i = 0; i < n; i++) {
		unsigned long start = image_segments[i].start;
		unsigned long end = image_segments[i].end;

		if (len == 0 ? (addr >= start && addr < end)
			     : (addr < end && start < addr + len))
			return true;
	}
	return false;
}

bool image_segments_complete(void)
{
	return nr_image_segments != 0 && !image_table_dropped;
}

/* Covers the objects loaded at the call; one dlopen()ed later is not tracked. */
void register_loaded_image_segments(void)
{
	struct phdr_walk_state st = { 0, 0, 0 };
	unsigned int after;

	/* Once, for the test binary: production has the one caller
	 * before fork_children(), and its suites each want the table
	 * up, where a second walk would track every writable segment
	 * again and could drop ones the first held.  The price is in
	 * the line above -- an object dlopen()ed later is not tracked,
	 * and this guard would refuse a re-registration that tried. */
	if (nr_image_segments != 0)
		return;

	dl_iterate_phdr(phdr_callback, &st);

	output(1, "image-segments: registered %u writable PT_LOAD segments across %u object%s\n",
	       st.regions_registered, st.objects_with_writable,
	       st.objects_with_writable == 1 ? "" : "s");

	if (st.segments_dropped != 0)
		outputerr("image-segments: image table full at %u segments; %u more left out of range_overlaps_image()\n",
			  MAX_IMAGE_SEGMENTS, st.segments_dropped);

	/* Sanity floor: every supported libc layout produces at least two
	 * writable PT_LOAD segments -- the main executable's data/BSS and
	 * libc's data/BSS.  Older distros where libpthread is a separate
	 * DSO add a third (libpthread data); modern glibc folds libpthread
	 * into libc and the count stays at two.  A count below two means
	 * dl_iterate_phdr() didn't enumerate what we expect (statically
	 * linked binary, exotic loader, or detection failure), and the
	 * shared_regions[] table is missing protection for trinity's own
	 * static state -- a fuzzed munmap of BSS would then go unblocked. */
	if (st.regions_registered < 2) {
		outputerr("image-segments: only %u writable PT_LOAD segment%s registered "
			  "(expected >=2: main exe data + libc data); trinity's static "
			  "state may not be protected from fuzzed mmap/munmap/mprotect\n",
			  st.regions_registered,
			  st.regions_registered == 1 ? "" : "s");
	}

	/* High-water warning: if shared_regions[] is past 90% capacity
	 * after this batch, the per-child kcov ring registration that
	 * happens during open_fds() -- and any future tracker calls --
	 * are at risk of being dropped silently.  Raise MAX_SHARED_ALLOCS
	 * if this ever fires. */
	after = nr_shared_regions;
	if (after * 10 >= (unsigned int)MAX_SHARED_ALLOCS * 9) {
		outputerr("image-segments: shared_regions at %u/%d (>=90%%) "
			  "after image-segment registration; raise MAX_SHARED_ALLOCS "
			  "or later track_shared_region() calls will be dropped\n",
			  after, MAX_SHARED_ALLOCS);
	}
}
