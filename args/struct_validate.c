#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "args-internal.h"
#include "debug.h"		// BUG
#include "struct_catalog.h"
#include "syscall.h"
#include "trinity.h"		// outputerr

/*
 * Per-array consistency check for FT_LEN_* fields carrying a
 * buf_fields[] sibling list.  The pre-pin pass in struct_fill_passes
 * pre-pins one shared count across every listed sibling and writes
 * the LEN slot from that same count, which is sound only when:
 *
 *  1. every resolvable sibling has the same pointer tag -- all
 *     FT_PTR_BYTES, xor all FT_PTR_ARRAY.  A mix would store one
 *     count into a byte buffer (interpreted as bytes) and the same
 *     count into an array slot (interpreted as elements), with no
 *     unit the kernel can read consistently.
 *  2. the LEN field's unit agrees with that tag: FT_LEN_BYTES pairs
 *     with FT_PTR_BYTES, FT_LEN_COUNT with FT_PTR_ARRAY.  A
 *     mismatch (e.g. FT_LEN_BYTES naming an FT_PTR_ARRAY sibling)
 *     would publish a byte count into a slot the kernel reads as
 *     an element count, silently mis-shaping the arg tuple.
 *
 * Resolution uses find_field_index_in() against the same fields[]
 * scope the runtime pre-pin pass uses, so an index that doesn't
 * resolve here is skipped, not flagged -- it cannot contribute to
 * either rule and only means "no claim either way".  A genuine
 * contradiction among the resolved siblings is BUG()'d.
 */
static void validate_len_buf_fields(const struct struct_field *fields,
				    unsigned int n)
{
	unsigned int i;

	for (i = 0; i < n; i++) {
		const struct struct_field *f = &fields[i];
		enum field_tag agreed = FT_RAW;
		bool agreed_set = false;
		unsigned int j;

		if (f->tag != FT_LEN_BYTES && f->tag != FT_LEN_COUNT)
			continue;
		if (f->u.len_of.buf_fields == NULL ||
		    f->u.len_of.n_buf_fields == 0)
			continue;

		for (j = 0; j < f->u.len_of.n_buf_fields; j++) {
			int p = find_field_index_in(fields, n,
						    f->u.len_of.buf_fields[j]);
			enum field_tag pt;

			if (p < 0 || (unsigned int) p >= n)
				continue;
			pt = fields[p].tag;
			if (pt != FT_PTR_BYTES && pt != FT_PTR_ARRAY)
				BUG("LEN buf_fields sibling is not FT_PTR_BYTES/ARRAY");
			if (!agreed_set) {
				agreed = pt;
				agreed_set = true;
				continue;
			}
			if (pt != agreed)
				BUG("LEN buf_fields siblings mix FT_PTR_BYTES and FT_PTR_ARRAY");
		}

		if (!agreed_set)
			continue;

		if (f->tag == FT_LEN_BYTES && agreed != FT_PTR_BYTES)
			BUG("FT_LEN_BYTES paired with non-FT_PTR_BYTES sibling");
		if (f->tag == FT_LEN_COUNT && agreed != FT_PTR_ARRAY)
			BUG("FT_LEN_COUNT paired with non-FT_PTR_ARRAY sibling");
	}
}

/*
 * The catalog row named @name.  Read from struct_catalog[] itself, as
 * struct_catalog_lookup() reads it, so the check holds the table to
 * account and not whichever lookup a binary links.
 */
static const struct struct_desc *catalog_row(const char *name)
{
	unsigned int i;

	for (i = 0; name != NULL && i < SC_NR_ENTRIES; i++) {
		if (struct_catalog[i].name != NULL &&
		    strcmp(struct_catalog[i].name, name) == 0)
			return &struct_catalog[i];
	}
	return NULL;
}

unsigned int struct_field_target_violations(const struct struct_field *fields,
					    unsigned int n)
{
	unsigned int i, bad = 0;

	for (i = 0; fields != NULL && i < n; i++) {
		const struct struct_field *f = &fields[i];
		const struct struct_desc *target;
		const char *name;

		switch (f->tag) {
		case FT_EMBEDDED_STRUCT:
			name = f->u.embedded_struct.elem_struct_name;
			break;
		case FT_PTR_STRUCT:
			name = f->u.ptr_struct.struct_name;
			break;
		case FT_PTR_ARRAY:
			/* An elem_size array names no struct. */
			name = f->u.ptr_array.elem_struct;
			if (name == NULL)
				continue;
			break;
		default:
			continue;
		}

		target = catalog_row(name);
		if (target == NULL || target->struct_size == 0) {
			outputerr("struct_catalog: field %s names struct %s, which %s\n",
				  f->name, name != NULL ? name : "(none)",
				  target == NULL ? "the catalog lacks" :
						   "has no size");
			bad++;
		} else if (f->tag == FT_EMBEDDED_STRUCT &&
			   target->struct_size > f->size) {
			outputerr("struct_catalog: field %s embeds struct %s, %u bytes in %u\n",
				  f->name, name, target->struct_size, f->size);
			bad++;
		}
	}
	return bad;
}

/* Both checks over one fields[] array: the LEN siblings BUG() in place,
 * and the named targets that cannot be used are counted. */
static unsigned int validate_fields(const struct struct_field *fields,
				    unsigned int n)
{
	validate_len_buf_fields(fields, n);
	return struct_field_target_violations(fields, n);
}

/*
 * Walk every fields[] array reachable in struct_catalog[]:
 * top-level desc->fields, each variant->fields, each variant->base
 * (when present), and each nested_variant->fields.  Each array is
 * an independent name-resolution scope at runtime, so each is
 * validated against itself the same way the fill paths read it.
 *
 * Catalog data is built from C99 literal initialisers at compile
 * time, so a flagged inconsistency is a structural authoring bug,
 * not runtime drift.  Loud BUG() turns what would otherwise be a
 * silent mis-generation into a startup failure: struct_catalog_init()
 * runs this before fork, and the first fill of a process that never
 * ran it does.
 */
void validate_struct_catalog(void)
{
	static bool validated;
	unsigned int i, bad = 0;

	if (validated)
		return;

	for (i = 0; i < SC_NR_ENTRIES; i++) {
		const struct struct_desc *d = &struct_catalog[i];
		unsigned int v;

		bad += validate_fields(d->fields, d->num_fields);

		for (v = 0; v < d->num_variants; v++) {
			const struct union_variant *var = &d->variants[v];
			unsigned int k;

			bad += validate_fields(var->fields, var->num_fields);
			if (var->base != NULL)
				bad += validate_fields(var->base->fields,
						       var->base->num_fields);
			for (k = 0; k < var->num_nested_variants; k++) {
				const struct union_variant *nv =
					&var->nested_variants[k];

				bad += validate_fields(nv->fields,
						       nv->num_fields);
			}
		}
	}
	if (bad != 0)
		BUG("struct_catalog: a field names a struct the fill cannot use");
	validated = true;
}

void struct_field_fill_schema_aware(unsigned char *buf, unsigned int size,
				    const struct struct_desc *desc,
				    struct syscallrecord *rec)
{
	const struct union_variant *variant;

	/*
	 * First-call gate: validate every fields[] array in struct_catalog
	 * once per process, unless init already has.  Steady-state cost is
	 * one bool test; a descriptor inconsistency BUG()s here at first
	 * generate instead of silently mis-shaping args at runtime.
	 */
	validate_struct_catalog();

	/*
	 * Arg-derived discriminator resolves up-front from rec; nested
	 * FT_PTR_STRUCT calls thread rec through so a child struct under
	 * a tagged-union parent reads the same syscall args.  Buffer-
	 * derived discriminators can't resolve here -- the buffer is empty
	 * -- so the shared desc->fields[] head pass runs first and writes
	 * the discriminator (e.g. perf_event_attr's type).  The
	 * variant fill then runs on the now-populated buffer.
	 */
	variant = struct_desc_resolve_variant(desc, rec, NULL);
	if (variant != NULL) {
		struct_fill_passes(buf, size, variant->fields,
				   variant->num_fields, rec);
		struct_variant_overlay_nested(buf, size, variant, rec);
		return;
	}

	struct_fill_passes(buf, size, desc->fields, desc->num_fields, rec);

	if (desc->buffer_discrim_size == 0)
		return;

	variant = struct_desc_resolve_variant(desc, rec, buf);
	if (variant != NULL) {
		struct_fill_passes(buf, size, variant->fields,
				   variant->num_fields, rec);
		struct_variant_overlay_nested(buf, size, variant, rec);
	}
}
