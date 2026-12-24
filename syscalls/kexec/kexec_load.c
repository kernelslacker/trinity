/*
 * SYSCALL_DEFINE4(kexec_load, unsigned long, entry, unsigned long, nr_segments,
	struct kexec_segment __user *, segments, unsigned long, flags)
 */

#include <linux/kexec.h>
#include <string.h>
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "kernel/compat.h"

#ifndef KEXEC_UPDATE_ELFCOREHDR
#define KEXEC_UPDATE_ELFCOREHDR 0x00000004
#endif
#ifndef KEXEC_CRASH_HOTPLUG_SUPPORT
#define KEXEC_CRASH_HOTPLUG_SUPPORT 0x00000008
#endif
#ifndef KEXEC_ARCH_RISCV
#define KEXEC_ARCH_RISCV	(243 << 16)
#endif
#ifndef KEXEC_ARCH_ARM64
#define KEXEC_ARCH_ARM64	(183 << 16)
#endif
#ifndef KEXEC_ARCH_LOONGARCH
#define KEXEC_ARCH_LOONGARCH	(258 << 16)
#endif

static unsigned long kexec_load_flags[] = {
	KEXEC_ON_CRASH, KEXEC_PRESERVE_CONTEXT,
	KEXEC_UPDATE_ELFCOREHDR, KEXEC_CRASH_HOTPLUG_SUPPORT,
};

/* Arch bits for flags[31:16] */
#if defined(__x86_64__) || defined(__i386__)
static unsigned long kexec_arches[] = {
	KEXEC_ARCH_DEFAULT, KEXEC_ARCH_386, KEXEC_ARCH_X86_64,
};
#elif defined(__aarch64__)
static unsigned long kexec_arches[] = {
	KEXEC_ARCH_DEFAULT, KEXEC_ARCH_ARM64,
};
#elif defined(__arm__)
static unsigned long kexec_arches[] = {
	KEXEC_ARCH_DEFAULT, KEXEC_ARCH_ARM,
};
#elif defined(__riscv) && __riscv_xlen == 64
static unsigned long kexec_arches[] = {
	KEXEC_ARCH_DEFAULT, KEXEC_ARCH_RISCV,
};
#elif defined(__loongarch64)
static unsigned long kexec_arches[] = {
	KEXEC_ARCH_DEFAULT, KEXEC_ARCH_LOONGARCH,
};
#else
static unsigned long kexec_arches[] = {
	KEXEC_ARCH_DEFAULT,
};
#endif

static void sanitise_kexec_load(struct syscallrecord *rec)
{
	struct kexec_segment *segs = NULL;
	struct compat_kexec_segment *csegs = NULL;
	unsigned int nr, i;
	unsigned long arch;
	size_t seg_size;
	void *array;

	/* 1-4 segments (KEXEC_SEGMENT_MAX is 16, keep it small) */
	nr = 1 + (rnd_modulo_u32(4));
	/* A compat call reads struct compat_kexec_segment, four u32s: native
	 * segments would read misaligned from the second on.  The writable
	 * draws below come from the low pool for a compat call, so its
	 * buffers fit the 32-bit fields. */
	seg_size = rec->do32bit ? sizeof(*csegs) : sizeof(*segs);
	array = get_writable_address(nr * seg_size);
	if (array == NULL)
		return;
	memset(array, 0, nr * seg_size);
	if (rec->do32bit)
		csegs = array;
	else
		segs = array;

	for (i = 0; i < nr; i++) {
		size_t sz = 4096 * (1 + (rnd_modulo_u32(4)));	/* 4K-16K */
		void *buf;

		buf = get_writable_address(sz);
		if (buf == NULL)
			return;
		memset(buf, 0, sz);

		/* mem/memsz: physical target — kernel validates these */
		if (csegs != NULL) {
			csegs[i].buf = (uint32_t) (unsigned long) buf;
			csegs[i].bufsz = sz;
			csegs[i].mem = 0x100000 + (i * 0x10000);
			csegs[i].memsz = sz;
		} else {
			segs[i].buf = buf;
			segs[i].bufsz = sz;
			segs[i].mem = (const void *)(unsigned long)(0x100000 + (i * 0x10000));
			segs[i].memsz = sz;
		}
	}

	rec->a1 = 0;	/* entry point (kernel ignores for KEXEC_ON_CRASH) */
	rec->a2 = nr;
	rec->a3 = (unsigned long) array;
	avoid_shared_buffer_inout(&rec->a3, nr * seg_size);

	/* Combine low flags with arch in upper 16 bits */
	arch = kexec_arches[rnd_modulo_u32(ARRAY_SIZE(kexec_arches))];
	rec->a4 = arch;
	if (RAND_BOOL())
		rec->a4 |= KEXEC_ON_CRASH;
	if (RAND_BOOL())
		rec->a4 |= KEXEC_PRESERVE_CONTEXT;
}

struct syscallentry syscall_kexec_load = {
	.name = "kexec_load",
	.num_args = 4,
	.argtype = { [1] = ARG_LEN, [2] = ARG_ADDRESS, [3] = ARG_LIST },
	/* nr_segments counts struct kexec_segment, or a compat call's
	 * struct compat_kexec_segment. */
	.coupled_len = { .addr_slot = 3, .len_slot = 2,
			 .elem_size = sizeof(struct kexec_segment),
			 .compat_elem_size = sizeof(struct compat_kexec_segment) },
	.argname = { [0] = "entry", [1] = "nr_segments", [2] = "segments", [3] = "flags" },
	.arg_params[3].list = ARGLIST(kexec_load_flags),
	.group = GROUP_PROCESS,
	.rettype = RET_ZERO_SUCCESS,
	.flags = NEEDS_ROOT | REEXEC_SANITISE_OK,
	.sanitise = sanitise_kexec_load,
};
