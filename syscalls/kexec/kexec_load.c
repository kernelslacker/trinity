/*
 * SYSCALL_DEFINE4(kexec_load, unsigned long, entry, unsigned long, nr_segments,
	struct kexec_segment __user *, segments, unsigned long, flags)
 */

#include <linux/kexec.h>
#include <string.h>
#include "random.h"
#include "rnd.h"
#include "sanitise.h"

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
	struct kexec_segment *segs;
	unsigned int nr, i;
	unsigned long arch;

	/* 1-4 segments (KEXEC_SEGMENT_MAX is 16, keep it small) */
	nr = 1 + (rnd_modulo_u32(4));
	segs = (struct kexec_segment *) get_writable_address(nr * sizeof(*segs));
	if (segs == NULL)
		return;
	memset(segs, 0, nr * sizeof(*segs));

	for (i = 0; i < nr; i++) {
		size_t sz = 4096 * (1 + (rnd_modulo_u32(4)));	/* 4K-16K */
		void *buf;

		buf = get_writable_address(sz);
		if (buf == NULL)
			return;
		memset(buf, 0, sz);

		segs[i].buf = buf;
		segs[i].bufsz = sz;
		/* mem/memsz: physical target — kernel validates these */
		segs[i].mem = (const void *)(unsigned long)(0x100000 + (i * 0x10000));
		segs[i].memsz = sz;
	}

	rec->a1 = 0;	/* entry point (kernel ignores for KEXEC_ON_CRASH) */
	rec->a2 = nr;
	rec->a3 = (unsigned long) segs;
	avoid_shared_buffer_inout(&rec->a3, nr * sizeof(struct kexec_segment));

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
	/* nr_segments counts struct kexec_segment, four words of a compat
	 * call's 32 bits (struct compat_kexec_segment). */
	.coupled_len = { .addr_slot = 3, .len_slot = 2,
			 .elem_size = sizeof(struct kexec_segment),
			 .compat_elem_size = 4 * sizeof(uint32_t) },
	.argname = { [0] = "entry", [1] = "nr_segments", [2] = "segments", [3] = "flags" },
	.arg_params[3].list = ARGLIST(kexec_load_flags),
	.group = GROUP_PROCESS,
	.rettype = RET_ZERO_SUCCESS,
	.flags = NEEDS_ROOT | REEXEC_SANITISE_OK,
	.sanitise = sanitise_kexec_load,
};
