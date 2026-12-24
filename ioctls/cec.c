/* /dev/cec[N] HDMI CEC adapter chrdev ioctl fuzzing */

#include <linux/ioctl.h>
#include <linux/cec.h>
#include <string.h>
#include <sys/stat.h>

#include "efault_cache.h"
#include "files.h"
#include "ioctls.h"
#include "params.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "utils.h"

/*
 * Compile-time: every fixed-shape CEC_* ioctl the sanitisers below
 * fill must have sizeof(struct) matching the _IOC_SIZE encoded in
 * its request bits.  A mismatch means <linux/cec.h> moved under us
 * and the sanitiser is memset()ing / stamping into a buffer the
 * kernel copies less of than we prepared (under-encoded) or reads
 * past (over-encoded).  Each command is wrapped in its own #ifdef
 * to mirror the guards on the callsites below, so builds against
 * older libc-headers-supplied <linux/cec.h> still compile.
 * CEC_ADAP_{G,S}_PHYS_ADDR (bare __u16) and CEC_{G,S}_MODE
 * (bare __u32) are intentionally absent -- these encode a
 * scalar, not a struct, so there is no sizeof() to assert.
 */
#ifdef CEC_ADAP_G_CAPS
IOCTL_SIZE_ASSERT(CEC_ADAP_G_CAPS, struct cec_caps);
#endif
#ifdef CEC_ADAP_G_LOG_ADDRS
IOCTL_SIZE_ASSERT(CEC_ADAP_G_LOG_ADDRS, struct cec_log_addrs);
#endif
#ifdef CEC_ADAP_S_LOG_ADDRS
IOCTL_SIZE_ASSERT(CEC_ADAP_S_LOG_ADDRS, struct cec_log_addrs);
#endif
#ifdef CEC_TRANSMIT
IOCTL_SIZE_ASSERT(CEC_TRANSMIT, struct cec_msg);
#endif
#ifdef CEC_RECEIVE
IOCTL_SIZE_ASSERT(CEC_RECEIVE, struct cec_msg);
#endif
#ifdef CEC_DQEVENT
IOCTL_SIZE_ASSERT(CEC_DQEVENT, struct cec_event);
#endif
#ifdef CEC_ADAP_G_CONNECTOR_INFO
IOCTL_SIZE_ASSERT(CEC_ADAP_G_CONNECTOR_INFO, struct cec_connector_info);
#endif

/*
 * The CEC core (drivers/media/cec/core/cec-core.c) registers its own
 * char-major via alloc_chrdev_region() with the literal name "cec".
 * That string appears in /proc/devices for any host with CONFIG_CEC_CORE
 * built in and a CEC adapter present (HDMI capture cards, SoC HDMI
 * outputs, USB CEC dongles like Pulse-Eight).  Hosts with no adapter
 * never allocate the region and the group sees no fds.  cec_fd_test()
 * claims a node of that major only for a virtual adapter, or under
 * --dangerous (cec_adapter_may_be_driven() below).
 *
 * Brick risk: CEC_TRANSMIT puts an arbitrary CEC message onto the
 * physical HDMI bus.  With msg.msg[] left random, the fuzzer would
 * trivially generate Standby, Routing Change, Set Stream Path, OSD
 * String overwrite, or vendor commands aimed at any logical address on
 * the bus -- on a host with a real HDMI cable to a TV/AVR this would
 * power down displays, switch inputs, or wedge bus arbitration.  Not a
 * kernel bug, but a real-world side effect this fuzzer must not cause.
 *
 * The cec_msg sanitiser below contains TRANSMIT in three layers of
 * defence: the initiator is forced to CEC_LOG_ADDR_UNREGISTERED so the
 * kernel rejects the message during cec_validate_msg() before it ever
 * reaches the wire on a normally-configured adapter; the destination
 * is restricted to logical addresses very unlikely to be claimed by a
 * real device; and the opcode is drawn from a whitelist of read-style
 * queries (Give Physical Addr, Give Vendor ID, Get CEC Version, Abort,
 * etc.) that cannot perturb HDMI routing or display power even if the
 * first two layers fail.  CEC_RECEIVE shares struct cec_msg and uses
 * the same builder for symmetry.
 *
 * The CEC_ADAP_G_CONNECTOR_INFO ioctl (and the CEC_CAP_REPLY_VENDOR_ID
 * cap) are relatively recent additions; #ifdef-wrap them so older
 * libc-headers-supplied <linux/cec.h> still builds.
 */

static const __u8 cec_safe_opcodes[] = {
#ifdef CEC_MSG_GIVE_PHYSICAL_ADDR
	CEC_MSG_GIVE_PHYSICAL_ADDR,
#endif
#ifdef CEC_MSG_GIVE_DEVICE_VENDOR_ID
	CEC_MSG_GIVE_DEVICE_VENDOR_ID,
#endif
#ifdef CEC_MSG_GIVE_OSD_NAME
	CEC_MSG_GIVE_OSD_NAME,
#endif
#ifdef CEC_MSG_GET_CEC_VERSION
	CEC_MSG_GET_CEC_VERSION,
#endif
#ifdef CEC_MSG_GIVE_DEVICE_POWER_STATUS
	CEC_MSG_GIVE_DEVICE_POWER_STATUS,
#endif
#ifdef CEC_MSG_GIVE_FEATURES
	CEC_MSG_GIVE_FEATURES,
#endif
#ifdef CEC_MSG_ABORT
	CEC_MSG_ABORT,
#endif
};

static const __u8 cec_safe_destinations[] = {
	CEC_LOG_ADDR_TUNER_2,
	CEC_LOG_ADDR_TUNER_3,
	CEC_LOG_ADDR_TUNER_4,
	CEC_LOG_ADDR_SPECIFIC,
};

/*
 * CEC_OP_PRIM_DEVTYPE_* is a non-contiguous set (value 2 is unused
 * between RECORD=1 and TUNER=3), so a modulo draw both over- and
 * under-shoots the valid space and gets -EINVAL'd by
 * cec_adap_s_log_addrs.  Pick from the named constants only.
 */
static const __u8 cec_prim_device_types[] = {
	CEC_OP_PRIM_DEVTYPE_TV,
	CEC_OP_PRIM_DEVTYPE_RECORD,
	CEC_OP_PRIM_DEVTYPE_TUNER,
	CEC_OP_PRIM_DEVTYPE_PLAYBACK,
	CEC_OP_PRIM_DEVTYPE_AUDIOSYSTEM,
	CEC_OP_PRIM_DEVTYPE_SWITCH,
	CEC_OP_PRIM_DEVTYPE_PROCESSOR,
};

static const __u8 cec_versions[] = {
	CEC_OP_CEC_VERSION_1_4,
	CEC_OP_CEC_VERSION_2_0,
};

/*
 * Initiator/follower nibbles of the mode word.  Raw
 * (rnd_u32() & _MSK) draws reserved values inside each nibble that
 * CEC_S_MODE rejects; pick from the named constants only.
 */
static const __u32 cec_initiator_modes[] = {
	CEC_MODE_NO_INITIATOR,
	CEC_MODE_INITIATOR,
	CEC_MODE_EXCL_INITIATOR,
};

static const __u32 cec_follower_modes[] = {
	CEC_MODE_NO_FOLLOWER,
	CEC_MODE_FOLLOWER,
	CEC_MODE_EXCL_FOLLOWER,
	CEC_MODE_EXCL_FOLLOWER_PASSTHRU,
	CEC_MODE_MONITOR_PIN,
	CEC_MODE_MONITOR,
	CEC_MODE_MONITOR_ALL,
};

/*
 * S_PHYS_ADDR and S_LOG_ADDRS check only what the adapter can do
 * (cec_adap_s_phys_addr() and cec_adap_s_log_addrs() in cec-api.c), not who
 * asks, and CEC_TRANSMIT puts a message on the HDMI bus: on a real adapter
 * that sets a random physical address, unconfigures the adapter and talks
 * to whatever is on the cable.  So the group takes only the adapters whose
 * parent driver, which CEC_ADAP_G_CAPS reports, is vivid's virtual one, and
 * under --dangerous any.  cec-gpio is no exception: it bit-bangs a GPIO pin
 * wired to a real CEC line.
 */
bool cec_adapter_may_be_driven(int fd);
bool cec_adapter_may_be_driven(int fd)
{
#ifdef CEC_ADAP_G_CAPS
	struct cec_caps caps;

	if (dangerous)
		return true;

	memset(&caps, 0, sizeof(caps));
	if (ioctl(fd, CEC_ADAP_G_CAPS, &caps) != 0)
		return false;

	return strcmp(caps.driver, "vivid") == 0;
#else
	(void) fd;
	return dangerous;
#endif
}

static int cec_fd_test(int fd, const struct stat *st)
{
	const char *dev;

	if (!S_ISCHR(st->st_mode))
		return -1;
	dev = map_dev(st->st_rdev, st->st_mode);
	if (dev == NULL || strcmp(dev, "cec") != 0)
		return -1;
	return cec_adapter_may_be_driven(fd) ? 0 : -1;
}

static void sanitise_cec_msg(struct syscallrecord *rec)
{
	struct cec_msg *m;
	__u8 initiator, destination, opcode;

	m = (struct cec_msg *) get_writable_struct(sizeof(*m));
	if (!m)
		return;
	memset(m, 0, sizeof(*m));

	/*
	 * Force initiator to UNREGISTERED so cec_validate_msg() rejects
	 * the transmit on any adapter that has claimed a real logical
	 * address (i.e. all in-service adapters).  See comment above for
	 * the rest of the safety chain.
	 */
	initiator = CEC_LOG_ADDR_UNREGISTERED;
	destination = cec_safe_destinations[rnd_modulo_u32(ARRAY_SIZE(cec_safe_destinations))];
	m->msg[0] = (initiator << 4) | (destination & 0xf);

	if (ARRAY_SIZE(cec_safe_opcodes) > 0) {
		opcode = cec_safe_opcodes[rnd_modulo_u32(ARRAY_SIZE(cec_safe_opcodes))];
		m->msg[1] = opcode;
		m->len = 2;
	} else {
		m->len = 1;
	}

	/* Short timeout so a stuck wait can't park a child for long. */
	m->timeout = 100;
	m->reply = 0;
	m->flags = 0;

	rec->a3 = (unsigned long) m;
}

static void sanitise_cec_caps(struct syscallrecord *rec)
{
	struct cec_caps *c;

	c = (struct cec_caps *) get_writable_struct(sizeof(*c));
	if (!c)
		return;
	memset(c, 0, sizeof(*c));
	rec->a3 = (unsigned long) c;
}

static void sanitise_cec_phys_addr(struct syscallrecord *rec)
{
	__u16 *p;

	p = (__u16 *) get_writable_struct(sizeof(*p));
	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	*p = (__u16) rnd_u32();
	rec->a3 = (unsigned long) p;
}

static void sanitise_cec_log_addrs(struct syscallrecord *rec)
{
	struct cec_log_addrs *la;
	unsigned int i;

	la = (struct cec_log_addrs *) get_writable_struct(sizeof(*la));
	if (!la)
		return;
	memset(la, 0, sizeof(*la));

	la->cec_version = RAND_ARRAY(cec_versions);
	la->num_log_addrs = rnd_modulo_u32((CEC_MAX_LOG_ADDRS + 1));
	la->vendor_id = RAND_BOOL() ? CEC_VENDOR_ID_NONE : (rnd_u32() & 0xffffff);
	la->flags = rnd_u32() & 0x7;	/* known flag bits */

	for (i = 0; i < CEC_MAX_LOG_ADDRS; i++) {
		la->log_addr_type[i] = rnd_modulo_u32((CEC_LOG_ADDR_TYPE_UNREGISTERED + 1));
		la->primary_device_type[i] = RAND_ARRAY(cec_prim_device_types);
		la->all_device_types[i] = rnd_u32() & 0xff;
	}

	rec->a3 = (unsigned long) la;
}

static void sanitise_cec_event(struct syscallrecord *rec)
{
	struct cec_event *e;

	e = (struct cec_event *) get_writable_struct(sizeof(*e));
	if (!e)
		return;
	memset(e, 0, sizeof(*e));
	rec->a3 = (unsigned long) e;
}

static void sanitise_cec_mode(struct syscallrecord *rec)
{
	__u32 *m;

	m = (__u32 *) get_writable_struct(sizeof(*m));
	if (!m)
		return;
	memset(m, 0, sizeof(*m));
	*m = RAND_ARRAY(cec_initiator_modes) |
	     RAND_ARRAY(cec_follower_modes);
	rec->a3 = (unsigned long) m;
}

#ifdef CEC_ADAP_G_CONNECTOR_INFO
static void sanitise_cec_connector_info(struct syscallrecord *rec)
{
	struct cec_connector_info *ci;

	ci = (struct cec_connector_info *) get_writable_struct(sizeof(*ci));
	if (!ci)
		return;
	memset(ci, 0, sizeof(*ci));
	rec->a3 = (unsigned long) ci;
}
#endif

static void cec_sanitise(const struct ioctl_group *grp,
			 struct syscallrecord *rec)
{
	pick_random_ioctl(grp, rec);

	/*
	 * Drawn without regard to the fd, S_PHYS_ADDR, S_LOG_ADDRS and
	 * TRANSMIT would reach the bus of whatever adapter the call holds,
	 * and a real one is never the group's to drive: fd_test() took
	 * only virtual ones.  The arg stays as generated, but for those
	 * three, which get none: the generated one is a well-formed
	 * physical address more often than not
	 * (cec_validate_phys_addr()), and a zero num_log_addrs, one
	 * S_LOG_ADDRS in 256, unconfigures the adapter.
	 */
	if (!ioctl_fd_claimed) {
		switch (rec->a2) {
#ifdef CEC_ADAP_S_PHYS_ADDR
		case CEC_ADAP_S_PHYS_ADDR:
#endif
#ifdef CEC_ADAP_S_LOG_ADDRS
		case CEC_ADAP_S_LOG_ADDRS:
#endif
#ifdef CEC_TRANSMIT
		case CEC_TRANSMIT:
#endif
			rec->a3 = 0;
			break;
		default:
			break;
		}
		return;
	}

	switch (rec->a2) {
#ifdef CEC_ADAP_G_CAPS
	case CEC_ADAP_G_CAPS:
		sanitise_cec_caps(rec);
		break;
#endif

#ifdef CEC_ADAP_G_PHYS_ADDR
	case CEC_ADAP_G_PHYS_ADDR:
#endif
#ifdef CEC_ADAP_S_PHYS_ADDR
	case CEC_ADAP_S_PHYS_ADDR:
#endif
#if defined(CEC_ADAP_G_PHYS_ADDR) || defined(CEC_ADAP_S_PHYS_ADDR)
		sanitise_cec_phys_addr(rec);
		break;
#endif

#ifdef CEC_ADAP_G_LOG_ADDRS
	case CEC_ADAP_G_LOG_ADDRS:
#endif
#ifdef CEC_ADAP_S_LOG_ADDRS
	case CEC_ADAP_S_LOG_ADDRS:
#endif
#if defined(CEC_ADAP_G_LOG_ADDRS) || defined(CEC_ADAP_S_LOG_ADDRS)
		sanitise_cec_log_addrs(rec);
		break;
#endif

#ifdef CEC_TRANSMIT
	case CEC_TRANSMIT:
#endif
#ifdef CEC_RECEIVE
	case CEC_RECEIVE:
#endif
#if defined(CEC_TRANSMIT) || defined(CEC_RECEIVE)
		sanitise_cec_msg(rec);
		break;
#endif

#ifdef CEC_DQEVENT
	case CEC_DQEVENT:
		sanitise_cec_event(rec);
		break;
#endif

#ifdef CEC_G_MODE
	case CEC_G_MODE:
#endif
#ifdef CEC_S_MODE
	case CEC_S_MODE:
#endif
#if defined(CEC_G_MODE) || defined(CEC_S_MODE)
		sanitise_cec_mode(rec);
		break;
#endif

#ifdef CEC_ADAP_G_CONNECTOR_INFO
	case CEC_ADAP_G_CONNECTOR_INFO:
		sanitise_cec_connector_info(rec);
		break;
#endif

	default:
		break;
	}
}

static const struct ioctl cec_ioctls[] = {
#ifdef CEC_ADAP_G_CAPS
	IOCTL(CEC_ADAP_G_CAPS),
#endif
#ifdef CEC_ADAP_G_PHYS_ADDR
	IOCTL(CEC_ADAP_G_PHYS_ADDR),
#endif
#ifdef CEC_ADAP_S_PHYS_ADDR
	IOCTL(CEC_ADAP_S_PHYS_ADDR),
#endif
#ifdef CEC_ADAP_G_LOG_ADDRS
	IOCTL(CEC_ADAP_G_LOG_ADDRS),
#endif
#ifdef CEC_ADAP_S_LOG_ADDRS
	IOCTL(CEC_ADAP_S_LOG_ADDRS),
#endif
#ifdef CEC_TRANSMIT
	IOCTL(CEC_TRANSMIT),
#endif
#ifdef CEC_RECEIVE
	IOCTL(CEC_RECEIVE),
#endif
#ifdef CEC_DQEVENT
	IOCTL(CEC_DQEVENT),
#endif
#ifdef CEC_G_MODE
	IOCTL(CEC_G_MODE),
#endif
#ifdef CEC_S_MODE
	IOCTL(CEC_S_MODE),
#endif
#ifdef CEC_ADAP_G_CONNECTOR_INFO
	IOCTL(CEC_ADAP_G_CONNECTOR_INFO),
#endif
};

static const struct ioctl_group cec_grp = {
	.name = "cec",
	.devtype = DEV_CHAR,
	.fd_test = cec_fd_test,
	.sanitise = cec_sanitise,
	.cmd_held = true,
	.ioctls = cec_ioctls,
	.ioctls_cnt = ARRAY_SIZE(cec_ioctls),
};

REG_IOCTL_GROUP(cec_grp)
