/*
 * Self-check for which chips and adapters the gpio and cec groups take as
 * their own: the ones a simulator made, whose lines and bus are wired to
 * nothing, and under --dangerous any.  A line request on a real chip drives
 * a free line there, and S_PHYS_ADDR, S_LOG_ADDRS and CEC_TRANSMIT on a real
 * adapter reach the HDMI bus, and neither kernel handler checks a
 * capability.  The kernel's answers come through the ioctl() stand-in.
 */

#include <errno.h>
#include <linux/cec.h>
#include <linux/gpio.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "debug.h"		/* BUG */
#include "params.h"		/* dangerous */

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
}
