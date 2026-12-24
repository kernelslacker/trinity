/*
 * Self-check for which chips and adapters the gpio and cec groups take as
 * their own: the ones a simulator made, whose lines and bus are wired to
 * nothing, and under --dangerous any.  A line request on a real chip drives
 * a free line there, and S_PHYS_ADDR, S_LOG_ADDRS and CEC_TRANSMIT on a real
 * adapter reach the HDMI bus, and neither kernel handler checks a
 * capability.  The kernel's answers come through the ioctl() stand-in.  A
 * group drawn without regard to the fd builds no request, for a real chip
 * or adapter could be the fd it lands on, and the cmds of cec that reach the
 * bus carry no arg at all then.
 */

#include <errno.h>
#include <linux/cec.h>
#include <linux/gpio.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "debug.h"		/* BUG */
#include "efault_cache.h"	/* ioctl_fd_claimed */
#include "fake_ioctls.h"	/* fake_ioctl_group, fake_ioctl_request */
#include "ioctls.h"		/* struct ioctl_group */
#include "params.h"		/* dangerous */
#include "sanitise.h"		/* get_writable_struct, writable_pool_init */
#include "syscall.h"		/* struct syscallrecord */

extern int (*fake_ioctl_hook)(int fd, unsigned long request, void *arg);	/* procfs_self_test.c */

bool gpio_chip_may_be_driven(int fd);	/* ioctls/gpio.c */
bool cec_adapter_may_be_driven(int fd);	/* ioctls/cec.c */

/* What the chip or adapter reports. */
static const char *reported;
static bool refuses;		/* the ioctl fails with ENOTTY */
static unsigned int asked;

static int answer(int fd, unsigned long request, void *arg)
{
	(void)fd;
	asked++;
	if (refuses) {
		errno = ENOTTY;
		return -1;
	}
	switch (request) {
	case GPIO_GET_CHIPINFO_IOCTL: {
		struct gpiochip_info *info = arg;

		memset(info, 0, sizeof(*info));
		memcpy(info->label, reported,
		       strnlen(reported, sizeof(info->label)));
		return 0;
	}
	case CEC_ADAP_G_CAPS: {
		struct cec_caps *caps = arg;

		memset(caps, 0, sizeof(*caps));
		memcpy(caps->driver, reported,
		       strnlen(reported, sizeof(caps->driver)));
		return 0;
	}
	}
	errno = ENOTTY;
	return -1;
}

static void expect(const char *group, const char *name, bool got, bool want)
{
	if (got == want)
		return;
	fprintf(stderr, "%s: %s: claimed %d, want %d\n", group, name, got, want);
	BUG("ioctl claim: a chip or adapter was taken or refused wrongly");
}

/* One chip or adapter per row, @name as the kernel reports it. */
struct row {
	const char *name;
	bool want;
};

static void run(const char *group, bool (*test)(int fd),
		const struct row *rows, unsigned int n)
{
	unsigned int i;

	for (i = 0; i < n; i++) {
		reported = rows[i].name;
		expect(group, rows[i].name, test(0), rows[i].want);
	}

	/* An ioctl the node refuses names nothing. */
	refuses = true;
	expect(group, "an ioctl that fails", test(0), false);
	refuses = false;

	/* Under --dangerous every one is taken, with no question asked. */
	dangerous = true;
	asked = 0;
	for (i = 0; i < n; i++) {
		reported = rows[i].name;
		expect(group, rows[i].name, test(0), true);
	}
	refuses = true;
	expect(group, "an ioctl that fails, dangerous", test(0), true);
	refuses = false;
	dangerous = false;
	if (asked != 0)
		BUG("ioctl claim: --dangerous still questioned the chip");
}

/* The cmds of cec that put something on the bus or change what the adapter
 * is: the arg generated for S_PHYS_ADDR is a well-formed address more often
 * than not, and for S_LOG_ADDRS a zero count now and then. */
static const unsigned long cec_bus_cmds[] = {
	CEC_ADAP_S_PHYS_ADDR, CEC_ADAP_S_LOG_ADDRS, CEC_TRANSMIT,
};

/*
 * Every cmd of the group builds a request when the group claimed the fd,
 * and leaves the arg pick_random_ioctl() made when it did not: the call
 * then lands on whatever device the fd is, which may be a real chip or
 * adapter the claim test above turned away.  The @nr_bare cmds in @bare
 * have no arg at all: the one generated would be taken.
 */
static void sanitiser_builds_nothing_unclaimed(const char *name,
					       const unsigned long *bare,
					       size_t nr_bare)
{
	const struct ioctl_group *grp = fake_ioctl_group(name);
	size_t i, j;

	if (grp == NULL || grp->ioctls_cnt == 0)
		BUG("ioctl claim: the group is not linked, or lists nothing");

	for (i = 0; i < grp->ioctls_cnt; i++) {
		struct syscallrecord rec;

		fake_ioctl_request = grp->ioctls[i].request;

		memset(&rec, 0, sizeof(rec));
		ioctl_fd_claimed = true;
		grp->sanitise(grp, &rec);
		if (rec.a3 == FAKE_IOCTL_JUNK_ARG) {
			fprintf(stderr, "%s: %s\n", name, grp->ioctls[i].name);
			BUG("ioctl claim: a claimed fd got no request built, so the check below proves nothing for the cmd");
		}

		memset(&rec, 0, sizeof(rec));
		ioctl_fd_claimed = false;
		grp->sanitise(grp, &rec);
		for (j = 0; j < nr_bare; j++) {
			if (bare[j] == grp->ioctls[i].request)
				break;
		}
		if (rec.a3 != (j < nr_bare ? 0 : FAKE_IOCTL_JUNK_ARG)) {
			fprintf(stderr, "%s: %s\n", name, grp->ioctls[i].name);
			BUG("ioctl claim: a request was built for an fd the group did not claim, or a cmd that reaches the bus kept its arg");
		}
	}
	ioctl_fd_claimed = true;
}

void ioctl_hw_claim_self_check(void);
void ioctl_hw_claim_self_check(void)
{
	/*
	 * gpio-sim names a chip "<platform device>:<node>", the device being
	 * gpio-sim.<id>, unless its configfs label says otherwise, and
	 * gpio-mockup "gpio-mockup-<letter>".
	 */
	static const struct row chips[] = {
		{ "gpio-sim.0:node0", true },
		{ "gpio-sim.12:bank1", true },
		{ "gpio-mockup-A", true },
		{ "pinctrl-bcm2835", false },
		{ "gpio-simple", false },
		{ "gpio-mockup", false },
		{ "", false },
	};
	/* The driver of the adapter's parent device: vivid's virtual adapter
	 * alone; any other, the bit-banged cec-gpio included, drives a real
	 * CEC line. */
	static const struct row adapters[] = {
		{ "vivid", true },
		{ "cec-gpio", false },
		{ "dw-hdmi-cec", false },
		{ "meson-ao-cec", false },
		{ "vivid2", false },
		{ "", false },
	};

	fake_ioctl_hook = answer;
	run("gpio", gpio_chip_may_be_driven, chips, sizeof(chips) / sizeof(chips[0]));
	run("cec", cec_adapter_may_be_driven, adapters,
	    sizeof(adapters) / sizeof(adapters[0]));
	fake_ioctl_hook = NULL;

	if (get_writable_struct(1) == NULL)
		writable_pool_init();
	sanitiser_builds_nothing_unclaimed("gpio", NULL, 0);
	sanitiser_builds_nothing_unclaimed("cec", cec_bus_cmds,
					   sizeof(cec_bus_cmds) /
					   sizeof(cec_bus_cmds[0]));
}
