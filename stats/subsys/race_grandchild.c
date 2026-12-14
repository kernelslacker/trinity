#include <stddef.h>

#include "stats-internal.h"

static const struct stat_field race_grandchild_fields[] = {
	STAT_FIELD_SUB(race_grandchild, runs),
	STAT_FIELD_SUB(race_grandchild, cap_denied),
	STAT_FIELD_SUB(race_grandchild, debit_denied),
	STAT_FIELD_SUB(race_grandchild, seccomp_skipped),
	STAT_FIELD_SUB(race_grandchild, abandoned_skipped),
	STAT_FIELD_SUB(race_grandchild, excluded_skipped),
	STAT_FIELD_SUB(race_grandchild, image_incomplete),
	STAT_FIELD_SUB(race_grandchild, fork_failed),
	STAT_FIELD_SUB(race_grandchild, setup_failed),
	STAT_FIELD_SUB(race_grandchild, prologue_failed),
	STAT_FIELD_SUB(race_grandchild, clean),
	STAT_FIELD_SUB(race_grandchild, signalled),
	STAT_FIELD_SUB(race_grandchild, bad_exit),
	STAT_FIELD_SUB(race_grandchild, timed_out),
	STAT_FIELD_SUB(race_grandchild, unreapable),
	STAT_FIELD_SUB(race_grandchild, unreapable_debit),
	STAT_FIELD_SUB(race_grandchild, affinity_failed),
	STAT_FIELD_SUB(race_grandchild, setup_ns),
	STAT_FIELD_SUB(race_grandchild, customer_ns),
	STAT_FIELD_SUB(race_grandchild, wall_ns),
	STAT_FIELD_SUB(race_grandchild, cpu_ns),
	STAT_FIELD_SUB(race_grandchild, threads),
	STAT_FIELD_SUB(race_grandchild, rounds),
	STAT_FIELD_SUB(race_grandchild, rounds_proved),
	STAT_FIELD_SUB(race_grandchild, regions_unmapped),
	STAT_FIELD_SUB(race_grandchild, mm_runs),
	STAT_FIELD_SUB(race_grandchild, mm_faults),
	STAT_FIELD_SUB(race_grandchild, mm_copy_efault),
	STAT_FIELD_SUB(race_grandchild, mm_mutations),
	STAT_FIELD_SUB(race_grandchild, mm_touches),
	STAT_FIELD_SUB(race_grandchild, mm_copies),
	STAT_FIELD_SUB(race_grandchild, userfaultfd_runs),
	STAT_FIELD_SUB(race_grandchild, userfaultfd_faults_served),
	STAT_FIELD_SUB(race_grandchild, userfaultfd_event_remove),
	STAT_FIELD_SUB(race_grandchild, userfaultfd_event_unmap),
	STAT_FIELD_SUB(race_grandchild, userfaultfd_event_remap),
	STAT_FIELD_SUB(race_grandchild, userfaultfd_mutations),
	STAT_FIELD_SUB(race_grandchild, userfaultfd_touches),
};

const struct stat_category race_grandchild_category =
	STAT_CATEGORY("race_grandchild", race_grandchild_fields);
