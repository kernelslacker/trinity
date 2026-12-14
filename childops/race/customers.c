/* The race customers, in enum race_customer_id order. */

#include "race-internal.h"
#include "utils-macros.h"

const struct race_customer_ops *const race_customers[] = {
	&race_mm_ops,
	&race_userfaultfd_ops,
	&race_seccomp_ops,
	&race_epoll_ops,
	&race_futex_ops,
	&race_lifecycle_ops,
};

const unsigned int nr_race_customers = ARRAY_SIZE(race_customers);
_Static_assert(ARRAY_SIZE(race_customers) == NR_RACE_CUSTOMERS - 1,
	       "one customer a race customer id past RANDOM");
