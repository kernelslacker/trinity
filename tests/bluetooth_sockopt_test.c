/*
 * Self-check for the Bluetooth option builder: every option goes out
 * with a value its handler in net/bluetooth/ takes.  l2cap_sock.c wants
 * a BT_SECURITY level from LOW to FIPS, rfcomm/sock.c one from SDP to
 * HIGH; both refuse a FIPS link-mode bit, and L2CAP_OPTIONS wants a
 * BASIC, ERTM or STREAMING mode, an imtu of 0 or at least 48 and a
 * txwin_size up to 0x3fff.  BT_FLUSHABLE takes 0 or 1, BT_VOICE's
 * setting is one of three, BT_PHY's mask is BR/EDR bits alone or LE ones
 * alone (hci_conn_set_phy()) and BT_MODE runs from BASIC to EXT_FLOWCTL.
 * sco_sock_setsockopt() ignores the level, so SOL_SCO carries its
 * options, and BT_CHANNEL_POLICY, always -EOPNOTSUPP, is never drawn.
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

#include "debug.h"		/* BUG */
#include "net.h"		/* proto_bluetooth, struct sockopt */
#include "utils.h"		/* ARRAY_SIZE */

#ifdef USE_BLUETOOTH
#include <bluetooth/bluetooth.h>
#include <bluetooth/hci.h>
#include <bluetooth/l2cap.h>
#include <bluetooth/rfcomm.h>
#include "kernel/bluetooth.h"

#define BT_ROUNDS	4000
#define BT_OPTVAL_LEN	4096

/* The link-mode bits but FIPS (0x40), the same for L2CAP and RFCOMM. */
#define LM_BITS		0x3f

enum {
	F_DEFER_SETUP, F_FLUSHABLE, F_PKT_STATUS, F_PKT_SEQNUM,
	F_DATA_DIR, F_TIME_STAMP, F_NR
};

struct bt_seen {
	unsigned int flag[F_NR][2];
	unsigned int sec_min[2], sec_max[2];	/* [1]: RFCOMM's */
	unsigned int modes[3], voice[3];
	unsigned int l2cap_lm, rfcomm_lm, filter, phy_bredr, phy_le;
	unsigned int mode_max, sco_level;
};

static void check_flag(const unsigned char *optval, unsigned int optlen,
		       unsigned int *counts)
{
	uint32_t val;

	if (optlen < sizeof(val))
		BUG("bluetooth: a flag shorter than the u32 its handler reads");
	memcpy(&val, optval, sizeof(val));
	if (val > 1)
		BUG("bluetooth: a flag other than 0 or 1");
	counts[val]++;
}

static void check_link_mode(const unsigned char *optval, unsigned int optlen,
			    unsigned int *set)
{
	uint32_t val;

	if (optlen < sizeof(val))
		BUG("bluetooth: a link mode shorter than its u32");
	memcpy(&val, optval, sizeof(val));
	if (val & ~LM_BITS)
		BUG("bluetooth: a link mode with FIPS or an undefined bit");
	if (val)
		(*set)++;
}

static void check_security(const unsigned char *optval, unsigned int optlen,
			   const struct socket_triplet *t, struct bt_seen *seen)
{
	unsigned int rfcomm = t->protocol == BTPROTO_RFCOMM;
	struct bt_security sec;
	unsigned int lo, hi;

	if (optlen < sizeof(sec))
		BUG("bluetooth: BT_SECURITY shorter than struct bt_security");
	memcpy(&sec, optval, sizeof(sec));
	lo = rfcomm ? BT_SECURITY_SDP : BT_SECURITY_LOW;
	hi = rfcomm ? BT_SECURITY_HIGH : BT_SECURITY_FIPS;
	if (sec.level < lo || sec.level > hi)
		BUG("bluetooth: a BT_SECURITY level the socket's handler refuses");
	if (sec.level < seen->sec_min[rfcomm])
		seen->sec_min[rfcomm] = sec.level;
	if (sec.level > seen->sec_max[rfcomm])
		seen->sec_max[rfcomm] = sec.level;
}

/* The SOL_BLUETOOTH options, which SCO and ISO take at any level. */
static void check_bt_option(const struct sockopt *so,
			    const struct socket_triplet *t,
			    const unsigned char *optval, struct bt_seen *seen)
{
	switch (so->optname) {
	case BT_SECURITY:
		check_security(optval, so->optlen, t, seen);
		break;
	case BT_DEFER_SETUP:
		check_flag(optval, so->optlen, seen->flag[F_DEFER_SETUP]);
		break;
	case BT_FLUSHABLE:
		check_flag(optval, so->optlen, seen->flag[F_FLUSHABLE]);
		break;
	case BT_PKT_STATUS:
		check_flag(optval, so->optlen, seen->flag[F_PKT_STATUS]);
		break;
	case BT_PKT_SEQNUM:
		check_flag(optval, so->optlen, seen->flag[F_PKT_SEQNUM]);
		break;
	case BT_POWER: {
		struct bt_power pwr;

		if (so->optlen < sizeof(pwr))
			BUG("bluetooth: BT_POWER shorter than struct bt_power");
		memcpy(&pwr, optval, sizeof(pwr));
		if (pwr.force_active > 1)
			BUG("bluetooth: a force_active other than 0 or 1");
		break;
	}
	case BT_VOICE: {
		struct bt_voice voice;

		if (so->optlen < sizeof(voice))
			BUG("bluetooth: BT_VOICE shorter than struct bt_voice");
		memcpy(&voice, optval, sizeof(voice));
		if (voice.setting == BT_VOICE_TRANSPARENT)
			seen->voice[0]++;
		else if (voice.setting == BT_VOICE_CVSD_16BIT)
			seen->voice[1]++;
		else if (voice.setting == BT_VOICE_TRANSPARENT_16BIT)
			seen->voice[2]++;
		else
			BUG("bluetooth: a BT_VOICE setting outside the three");
		break;
	}
	case BT_SNDMTU:
	case BT_RCVMTU:
		if (so->optlen < sizeof(uint16_t))
			BUG("bluetooth: an MTU shorter than its u16");
		break;
	case BT_PHY: {
		uint32_t phys;

		if (so->optlen < sizeof(phys))
			BUG("bluetooth: BT_PHY shorter than its u32");
		memcpy(&phys, optval, sizeof(phys));
		if ((phys & ~BT_PHY_BREDR_MASK) == 0)
			seen->phy_bredr += phys != 0;
		else if ((phys & ~BT_PHY_LE_MASK) == 0)
			seen->phy_le++;
		else
			BUG("bluetooth: a BT_PHY mask mixing BR/EDR and LE bits");
		break;
	}
	case BT_MODE:
		if (so->optlen < sizeof(uint8_t))
			BUG("bluetooth: BT_MODE without its u8");
		if (optval[0] > BT_MODE_EXT_FLOWCTL)
			BUG("bluetooth: a BT_MODE past EXT_FLOWCTL");
		if (optval[0] > seen->mode_max)
			seen->mode_max = optval[0];
		break;
	case BT_ISO_QOS:
		if (so->optlen == 0)
			BUG("bluetooth: BT_ISO_QOS with no length");
		break;
	default:
		BUG("bluetooth: an option no Bluetooth handler takes");
	}
}

static void check_l2cap_options(const unsigned char *optval,
				unsigned int optlen, struct bt_seen *seen)
{
	struct l2cap_options opts;

	if (optlen < sizeof(opts))
		BUG("bluetooth: L2CAP_OPTIONS shorter than struct l2cap_options");
	memcpy(&opts, optval, sizeof(opts));
	if (opts.txwin_size > 0x3fff)
		BUG("bluetooth: an L2CAP_OPTIONS txwin_size past 0x3fff");
	if (opts.imtu != 0 && opts.imtu < 48)
		BUG("bluetooth: an L2CAP_OPTIONS imtu below 48");
	if (opts.mode == L2CAP_MODE_BASIC)
		seen->modes[0]++;
	else if (opts.mode == L2CAP_MODE_ERTM)
		seen->modes[1]++;
	else if (opts.mode == L2CAP_MODE_STREAMING)
		seen->modes[2]++;
	else
		BUG("bluetooth: an L2CAP_OPTIONS mode other than BASIC, ERTM or STREAMING");
}

static void check_one(const struct sockopt *so, const struct socket_triplet *t,
		      const unsigned char *optval, struct bt_seen *seen)
{
	switch (so->level) {
	case SOL_HCI:
		if (so->optname == HCI_FILTER) {
			struct hci_filter flt;

			if (so->optlen < sizeof(flt))
				BUG("bluetooth: HCI_FILTER shorter than struct hci_filter");
			memcpy(&flt, optval, sizeof(flt));
			if (flt.type_mask && flt.event_mask[0] && flt.event_mask[1])
				seen->filter++;
		} else if (so->optname == HCI_DATA_DIR) {
			check_flag(optval, so->optlen, seen->flag[F_DATA_DIR]);
		} else if (so->optname == HCI_TIME_STAMP) {
			check_flag(optval, so->optlen, seen->flag[F_TIME_STAMP]);
		} else {
			BUG("bluetooth: an SOL_HCI option hci_sock_setsockopt_old() does not take");
		}
		break;
	case SOL_L2CAP:
		if (so->optname == L2CAP_OPTIONS)
			check_l2cap_options(optval, so->optlen, seen);
		else if (so->optname == L2CAP_LM)
			check_link_mode(optval, so->optlen, &seen->l2cap_lm);
		else
			BUG("bluetooth: an SOL_L2CAP option l2cap_sock_setsockopt_old() does not take");
		break;
	case SOL_RFCOMM:
		if (so->optname != RFCOMM_LM)
			BUG("bluetooth: an SOL_RFCOMM option other than RFCOMM_LM");
		check_link_mode(optval, so->optlen, &seen->rfcomm_lm);
		break;
	case SOL_SCO:
		if (so->optname != BT_DEFER_SETUP && so->optname != BT_VOICE &&
		    so->optname != BT_PKT_STATUS)
			BUG("bluetooth: an SOL_SCO option sco_sock_setsockopt() does not take");
		seen->sco_level++;
		check_bt_option(so, t, optval, seen);
		break;
	case SOL_BLUETOOTH:
		check_bt_option(so, t, optval, seen);
		break;
	default:
		BUG("bluetooth: a level no Bluetooth socket answers");
	}
}
#endif /* USE_BLUETOOTH */

void bluetooth_sockopt_self_check(void);
void bluetooth_sockopt_self_check(void)
{
#ifdef USE_BLUETOOTH
	static const struct socket_triplet triplets[] = {
		{ .family = PF_BLUETOOTH, .type = SOCK_SEQPACKET, .protocol = BTPROTO_L2CAP },
		{ .family = PF_BLUETOOTH, .type = SOCK_STREAM, .protocol = BTPROTO_RFCOMM },
		{ .family = PF_BLUETOOTH, .type = SOCK_SEQPACKET, .protocol = BTPROTO_SCO },
		{ .family = PF_BLUETOOTH, .type = SOCK_SEQPACKET, .protocol = BTPROTO_ISO },
		{ .family = PF_BLUETOOTH, .type = SOCK_RAW, .protocol = BTPROTO_HCI },
	};
	static unsigned char optval[BT_OPTVAL_LEN];
	struct bt_seen seen;
	unsigned int i, j;

	memset(&seen, 0, sizeof(seen));
	seen.sec_min[0] = seen.sec_min[1] = ~0U;

	for (i = 0; i < ARRAY_SIZE(triplets); i++) {
		for (j = 0; j < BT_ROUNDS; j++) {
			struct sockopt so = { .optval = (unsigned long) optval };

			memset(optval, 0, sizeof(optval));
			proto_bluetooth.setsockopt(&so,
				(struct socket_triplet *) &triplets[i]);
			check_one(&so, &triplets[i], optval, &seen);
		}
	}

	if (seen.sec_min[0] != BT_SECURITY_LOW || seen.sec_max[0] != BT_SECURITY_FIPS)
		BUG("bluetooth: L2CAP's BT_SECURITY never spans LOW to FIPS");
	if (seen.sec_min[1] != BT_SECURITY_SDP || seen.sec_max[1] != BT_SECURITY_HIGH)
		BUG("bluetooth: RFCOMM's BT_SECURITY never spans SDP to HIGH");
	for (i = 0; i < F_NR; i++)
		if (seen.flag[i][0] == 0 || seen.flag[i][1] == 0)
			BUG("bluetooth: a flag never turns both on and off");
	if (seen.l2cap_lm == 0 || seen.rfcomm_lm == 0)
		BUG("bluetooth: a link mode never sets a bit");
	if (seen.filter == 0)
		BUG("bluetooth: no HCI_FILTER carries masks");
	if (seen.modes[0] == 0 || seen.modes[1] == 0 || seen.modes[2] == 0)
		BUG("bluetooth: L2CAP_OPTIONS never draws all three modes");
	if (seen.voice[0] == 0 || seen.voice[1] == 0 || seen.voice[2] == 0)
		BUG("bluetooth: BT_VOICE never draws all three settings");
	if (seen.phy_bredr == 0 || seen.phy_le == 0)
		BUG("bluetooth: BT_PHY never draws both BR/EDR and LE masks");
	if (seen.mode_max != BT_MODE_EXT_FLOWCTL)
		BUG("bluetooth: BT_MODE never reaches EXT_FLOWCTL");
	if (seen.sco_level == 0)
		BUG("bluetooth: SOL_SCO never carries an option");
#endif
}
