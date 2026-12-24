/*
 * Struct-catalog registration composition root + (nr, arg) lookup: maps a
 * fuzzed syscall dispatch to the struct_desc describing the argument payload,
 * through the nr-indexed table built at init.  The registration rows live in
 * per-domain arrays under struct_catalog/registry/, composed here into
 * syscall_struct_arg_groups[].
 */

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#include "config.h"

#include "arch.h"
#include "struct_catalog.h"
#include "struct_catalog-internal.h"
#include "debug.h"
#include "syscall.h"
#include "tables.h"
#include "trinity.h"

/* ------------------------------------------------------------------ */
/* Syscall -> struct arg mapping -- composition root                    */
/* ------------------------------------------------------------------ */

/*
 * Every syscall_struct_arg row now lives in a per-domain array under
 * struct_catalog/registry/.  This table names them; consumers iterate
 * via FOR_EACH_SYSCALL_STRUCT_ARG(g, sa).  A row's identity is
 * (syscall_name, arg_idx) plus any discriminator keys, so re-ordering
 * groups here is safe: no two rows across groups share the same key.
 */
extern const struct syscall_struct_arg struct_catalog_registry_sched[];
extern const struct syscall_struct_arg struct_catalog_registry_net[];
extern const struct syscall_struct_arg struct_catalog_registry_fs[];
extern const struct syscall_struct_arg struct_catalog_registry_process[];

const struct syscall_struct_arg_group syscall_struct_arg_groups[] = {
	{ struct_catalog_registry_sched },
	{ struct_catalog_registry_net },
	{ struct_catalog_registry_fs },
	{ struct_catalog_registry_process },
	{ NULL },
};

/* ------------------------------------------------------------------ */
/* Fast nr -> desc lookup table                                         */
/* ------------------------------------------------------------------ */

/*
 * desc_by_nr_64[syscall_nr][arg_idx - 1] -> slot_binding* or NULL.
 * desc_by_nr_32[syscall_nr][arg_idx - 1] -> slot_binding* or NULL.
 * Populated at init time by scanning the active syscall table.
 * Split to avoid collisions when biarch builds have different syscall
 * numbers for 32-bit and 64-bit that happen to overlap.
 *
 * Each non-NULL cell points into slot_pool[] and groups every
 * registration for that (nr, arg_idx): one optional default entry plus
 * any discriminator variants.  struct_arg_lookup() walks the variants
 * (rec required) first and falls back to the default; a slot with
 * neither a default nor a matching variant returns NULL.
 */
/*
 * Per-slot discriminated variant cap.  setsockopt arg4 accretes one
 * binding per cataloged (level, optname) optval shape, and the SCTP
 * shapes alone are most of what fills it: 30 today with every optional
 * family compiled in, against a cap of 64.  Init BUG()s on overflow, so
 * the cap MUST be raised before the rows that need it -- a deferred
 * bump turns the first registration past it into a hard boot failure.
 */
#define DISCRIM_VARIANTS_PER_SLOT_MAX	64

struct slot_binding {
	const struct struct_desc	*default_desc;
	const struct syscall_struct_arg	*discrim[DISCRIM_VARIANTS_PER_SLOT_MAX];
	unsigned int			 num_discrim;
};

/*
 * Slot-binding pool.  A registered row takes at most one cell per arch
 * table, and rows for the same (nr, arg) slot share it, so twice the
 * number of distinct (syscall_name, arg_idx) pairs bounds the pool on
 * any arch: a pair resolves to at most one cell in each of the two
 * tables, and a name that resolves in neither, or an arg_idx outside
 * 1..6, takes none.  The 41 rows (every optional family compiled in)
 * cover 11 distinct slots: at most 22 cells.  The pool holds about
 * eight times that.  struct_catalog_init() BUG()s up front when twice
 * the distinct slots no longer fits, so an overgrown table fails on
 * every arch rather than on whichever resolves enough names to
 * overflow it, and BUG()s again if a registration overflows the pool
 * or the per-slot variant cap, rather than silently dropping mappings.
 */
#define SLOT_POOL_MAX			192

static struct slot_binding slot_pool[SLOT_POOL_MAX];
static unsigned int slot_pool_used;

static const struct slot_binding *desc_by_nr_64[MAX_NR_SYSCALL][6];
static const struct slot_binding *desc_by_nr_32[MAX_NR_SYSCALL][6];

/* ------------------------------------------------------------------ */
/* API                                                                  */
/* ------------------------------------------------------------------ */

const struct struct_desc *struct_arg_lookup(unsigned int nr,
					    unsigned int arg_idx,
					    bool do32bit,
					    struct syscallrecord *rec)
{
	const struct slot_binding *b;
	unsigned int i;

	if (nr >= MAX_NR_SYSCALL || arg_idx < 1 || arg_idx > 6)
		return NULL;
	b = do32bit ? desc_by_nr_32[nr][arg_idx - 1]
		    : desc_by_nr_64[nr][arg_idx - 1];
	if (b == NULL)
		return NULL;

	/*
	 * Discriminated variants are consulted only when the caller has a
	 * live syscall record to read sibling args off.  No rec, or no
	 * discriminated entries registered, falls straight through to the
	 * default desc -- the byte-identical pre-discriminator path.
	 */
	if (rec != NULL && b->num_discrim != 0) {
		for (i = 0; i < b->num_discrim; i++) {
			const struct syscall_struct_arg *sa = b->discrim[i];
			unsigned long raw;

			if (!read_rec_arg(rec, sa->discrim_arg_idx, &raw))
				continue;
			if (!discrim_key_matches(raw, sa->discrim_value,
						 sa->discrim_values,
						 sa->num_discrim_values))
				continue;
			/*
			 * Key2 only participates when the entry declares one
			 * (discrim2_arg_idx != 0); single-key rows leave
			 * key2 a no-op and stay byte-identical to the
			 * pre-extension path.  Both keys must match.
			 */
			if (!discrim_key2_matches(sa, rec))
				continue;
			return sa->desc;
		}
	}
	return b->default_desc;
}

const struct struct_desc *struct_arg_lookup_two_key(const char *name,
						    unsigned int arg_idx,
						    unsigned long k1,
						    unsigned long k2)
{
	const struct syscall_struct_arg_group *g;
	const struct syscall_struct_arg *sa;

	if (name == NULL || arg_idx < 1 || arg_idx > 6)
		return NULL;

	/*
	 * Linear scan avoids a second nr-indexed table just for explicit-key
	 * callers.  The registration table is small (~160 entries today); the
	 * scan runs once per apply_sockopt_entry call which already does
	 * O(table) work picking a random row.
	 *
	 * Skip rows with no second key registered: this entry point is for
	 * genuine two-key resolution -- a single-key row would resolve to
	 * different semantics on its own and a caller wanting that should
	 * use struct_arg_lookup() (rec-path) instead.
	 */
	FOR_EACH_SYSCALL_STRUCT_ARG(g, sa) {
		if (sa->arg_idx != arg_idx)
			continue;
		if (sa->discrim_arg_idx == 0 || sa->discrim2_arg_idx == 0)
			continue;
		if (strcmp(sa->syscall_name, name) != 0)
			continue;
		if (!discrim_key_matches(k1, sa->discrim_value,
					 sa->discrim_values,
					 sa->num_discrim_values))
			continue;
		if (!discrim_key_matches(k2, sa->discrim2_value,
					 sa->discrim2_values,
					 sa->num_discrim2_values))
			continue;
		return sa->desc;
	}
	return NULL;
}

/*
 * Allocate (or fetch) the slot_binding cell at table[nr][arg_idx-1].
 * Pool growth is bounded by SLOT_POOL_MAX; running out is a hard
 * configuration error (caller forgot to bump the cap when extending
 * the registration table), not a runtime degradation, so BUG() rather
 * than silently dropping mappings.
 */
static struct slot_binding *
slot_binding_get(const struct slot_binding *table[MAX_NR_SYSCALL][6],
		 unsigned int nr, unsigned int arg_idx)
{
	struct slot_binding *b;

	if (table[nr][arg_idx - 1] != NULL)
		return (struct slot_binding *) table[nr][arg_idx - 1];

	if (slot_pool_used >= SLOT_POOL_MAX) {
		output(0, "struct_catalog: SLOT_POOL_MAX (%u) exhausted at "
		       "(nr=%u, arg=%u) -- raise SLOT_POOL_MAX or trim "
		       "syscall_struct_args[]\n",
		       (unsigned int) SLOT_POOL_MAX, nr, arg_idx);
		BUG("struct_catalog: SLOT_POOL_MAX exhausted");
	}
	b = &slot_pool[slot_pool_used++];
	b->default_desc = NULL;
	b->num_discrim = 0;
	table[nr][arg_idx - 1] = b;
	return b;
}

/*
 * Attach one syscall_struct_args[] entry to its (nr, arg_idx) binding.
 * Default entries write through to slot_binding::default_desc;
 * discriminated entries push into the variant list in registration
 * order so the lookup walk's first-match semantic matches the source
 * declaration order.  Multiple defaults for the same slot are a
 * registration bug; BUG() so the conflict surfaces at init rather than
 * silently leaking the later-registered desc into the lookup.
 */
static void slot_binding_attach(const struct slot_binding *table[MAX_NR_SYSCALL][6],
				unsigned int nr,
				const struct syscall_struct_arg *sa)
{
	struct slot_binding *b = slot_binding_get(table, nr, sa->arg_idx);

	if (sa->discrim_arg_idx == 0) {
		if (b->default_desc != NULL) {
			output(0, "struct_catalog: duplicate default "
			       "registration for (%s, arg %u)\n",
			       sa->syscall_name, sa->arg_idx);
			BUG("struct_catalog: duplicate default registration");
		}
		b->default_desc = sa->desc;
		return;
	}
	if (b->num_discrim >= DISCRIM_VARIANTS_PER_SLOT_MAX) {
		output(0, "struct_catalog: DISCRIM_VARIANTS_PER_SLOT_MAX (%u) "
		       "exhausted for (%s, arg %u) -- raise the cap or "
		       "collapse variants\n",
		       (unsigned int) DISCRIM_VARIANTS_PER_SLOT_MAX,
		       sa->syscall_name, sa->arg_idx);
		BUG("struct_catalog: DISCRIM_VARIANTS_PER_SLOT_MAX exhausted");
	}
	b->discrim[b->num_discrim++] = sa;
}

/*
 * Distinct (syscall_name, arg_idx) pairs in the registration table.
 * Compared by name, not by resolved number, so the count is the same
 * on every arch: name resolution is what differs between them.  Rows
 * sharing a pair share one slot_binding cell per table, so this is
 * the count the SLOT_POOL_MAX pre-check bounds.  Init-only, over a
 * small table, so the quadratic rescan is immaterial.  Rows with an
 * arg_idx the attach loop skips take no cell and are not counted.
 */
static unsigned int count_distinct_slots(void)
{
	const struct syscall_struct_arg_group *g, *g2;
	const struct syscall_struct_arg *sa, *sb;
	unsigned int distinct = 0;

	FOR_EACH_SYSCALL_STRUCT_ARG(g, sa) {
		bool seen = false;

		if (sa->arg_idx < 1 || sa->arg_idx > 6)
			continue;
		FOR_EACH_SYSCALL_STRUCT_ARG(g2, sb) {
			if (sb == sa)
				break;
			if (sb->arg_idx == sa->arg_idx &&
			    strcmp(sb->syscall_name, sa->syscall_name) == 0) {
				seen = true;
				break;
			}
		}
		if (!seen)
			distinct++;
	}
	return distinct;
}

void struct_catalog_init(void)
{
	const struct syscall_struct_arg_group *g;
	const struct syscall_struct_arg *sa;
	unsigned int slots;
	unsigned int i;
	int nr;

	/*
	 * Holes are zero-init struct_desc slots with .name == NULL --
	 * a sign of a typo'd [SC_X] designator above the slot, or of an
	 * SC_X enum constant added without a matching catalog entry.
	 * Catch it on first init rather than letting the dispatch path
	 * deref a half-zeroed struct_desc.
	 */
	for (i = 0; i < SC_NR_ENTRIES; i++) {
		if (struct_catalog[i].name == NULL) {
			outputerr("struct_catalog: hole at slot %u "
				  "(missing [SC_X] designator)\n", i);
			BUG("struct_catalog: hole in catalog array");
		}
	}

	validate_syscall_struct_args();
	validate_struct_catalog();

	slots = count_distinct_slots();
	if (2 * slots > SLOT_POOL_MAX) {
		output(0, "struct_catalog: %u distinct (syscall, arg) slots "
		       "can take up to %u slot cells but SLOT_POOL_MAX is "
		       "%u -- raise SLOT_POOL_MAX or trim the registration "
		       "tables\n",
		       slots, 2 * slots, (unsigned int) SLOT_POOL_MAX);
		BUG("struct_catalog: SLOT_POOL_MAX too small for the distinct slots");
	}

	memset(desc_by_nr_64, 0, sizeof(desc_by_nr_64));
	memset(desc_by_nr_32, 0, sizeof(desc_by_nr_32));
	slot_pool_used = 0;

	FOR_EACH_SYSCALL_STRUCT_ARG(g, sa) {
		if (sa->arg_idx < 1 || sa->arg_idx > 6)
			continue;

		/* Search the active syscall table(s) for this name. */
		if (biarch) {
			nr = search_syscall_table(syscalls_64bit,
						  max_nr_64bit_syscalls,
						  sa->syscall_name);
			if (nr >= 0 && (unsigned int) nr < MAX_NR_SYSCALL)
				slot_binding_attach(desc_by_nr_64,
						    (unsigned int) nr, sa);

			nr = search_syscall_table(syscalls_32bit,
						  max_nr_32bit_syscalls,
						  sa->syscall_name);
			if (nr >= 0 && (unsigned int) nr < MAX_NR_SYSCALL)
				slot_binding_attach(desc_by_nr_32,
						    (unsigned int) nr, sa);
		} else {
			nr = search_syscall_table(syscalls,
						  max_nr_syscalls,
						  sa->syscall_name);
			if (nr >= 0 && (unsigned int) nr < MAX_NR_SYSCALL) {
				slot_binding_attach(desc_by_nr_64,
						    (unsigned int) nr, sa);
				slot_binding_attach(desc_by_nr_32,
						    (unsigned int) nr, sa);
			}
		}
	}

	for (i = 0; i < SC_NR_ENTRIES; i++)
		output(0, "struct catalog: registered %s (%u fields, %u bytes)\n",
		       struct_catalog[i].name,
		       struct_catalog[i].num_fields,
		       struct_catalog[i].struct_size);
}
