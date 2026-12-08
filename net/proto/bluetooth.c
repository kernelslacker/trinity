#ifdef USE_BLUETOOTH
#include <bluetooth/bluetooth.h>
#include <bluetooth/hci.h>
#include <bluetooth/l2cap.h>
#include <bluetooth/rfcomm.h>
#include <bluetooth/sco.h>
#include "kernel/bluetooth.h"
#include "net.h"
#include "random.h"
#include "rnd.h"

/*
 * The kernel's ISO socket address (include/net/bluetooth/iso.h) less its
 * broadcast tail.  bluez's bluetooth.h defines BTPROTO_ISO without it.
 */
struct sockaddr_iso {
	sa_family_t	iso_family;
	bdaddr_t	iso_bdaddr;
	uint8_t		iso_bdaddr_type;
};

static void bluetooth_gen_sockaddr(__unused__ struct socket_triplet *triplet, struct sockaddr **addr, socklen_t *addrlen)
{
	switch (rnd_modulo_u32(5)) {
	case 0: {
		/* HCI — raw access to Bluetooth controller */
		struct sockaddr_hci *hci;

		hci = zmalloc_tracked(sizeof(struct sockaddr_hci));
		hci->hci_family = PF_BLUETOOTH;
		hci->hci_dev = rnd_modulo_u32(4);
		hci->hci_channel = rnd_modulo_u32(5);	/* RAW..LOGGING */
		*addr = (struct sockaddr *) hci;
		*addrlen = sizeof(struct sockaddr_hci);
		break;
	}

	case 1: {
		/* L2CAP — logical link control */
		struct sockaddr_l2 *l2;

		l2 = zmalloc_tracked(sizeof(struct sockaddr_l2));
		l2->l2_family = PF_BLUETOOTH;
		l2->l2_psm = rnd_modulo_u32(2) ? 1 : rnd_u32();	/* 1=SDP */
		generate_rand_bytes(l2->l2_bdaddr.b, 6);
		l2->l2_cid = rnd_u32();
		l2->l2_bdaddr_type = rnd_modulo_u32(3);	/* BR/EDR, LE public, LE random */
		*addr = (struct sockaddr *) l2;
		*addrlen = sizeof(struct sockaddr_l2);
		break;
	}

	case 2: {
		/* RFCOMM — serial port emulation */
		struct sockaddr_rc *rc;

		rc = zmalloc_tracked(sizeof(struct sockaddr_rc));
		rc->rc_family = PF_BLUETOOTH;
		generate_rand_bytes(rc->rc_bdaddr.b, 6);
		rc->rc_channel = rnd_modulo_u32(31) + 1;	/* 1-30 valid */
		*addr = (struct sockaddr *) rc;
		*addrlen = sizeof(struct sockaddr_rc);
		break;
	}

	case 3: {
		/* SCO — synchronous connection oriented (voice) */
		struct sockaddr_sco *sco;

		sco = zmalloc_tracked(sizeof(struct sockaddr_sco));
		sco->sco_family = PF_BLUETOOTH;
		generate_rand_bytes(sco->sco_bdaddr.b, 6);
		*addr = (struct sockaddr *) sco;
		*addrlen = sizeof(struct sockaddr_sco);
		break;
	}

	case 4: {
		/* ISO — LE Audio (unicast, no broadcast extension) */
		struct sockaddr_iso *iso;

		iso = zmalloc_tracked(sizeof(struct sockaddr_iso));
		iso->iso_family = AF_BLUETOOTH;
		generate_rand_bytes(iso->iso_bdaddr.b, 6);
		iso->iso_bdaddr_type = rnd_modulo_u32(3);
		*addr = (struct sockaddr *) iso;
		*addrlen = sizeof(struct sockaddr_iso);
		break;
	}
	}
}

/*
 * struct bt_iso_qos lives in include/net/bluetooth/bluetooth.h
 * (kernel-internal, not exposed via libbluetooth), so size optlen
 * as a fixed UAPI byte count -- the larger (bcast) arm of the
 * union. iso_sock_setsockopt copies sizeof(struct bt_iso_qos)
 * unconditionally via copy_safe_from_sockptr() and length-rejects
 * smaller optlen with -EINVAL, so the zero-filled optval page is
 * fine; the length is the killer.
 */
#define BT_ISO_QOS_WIRE_SIZE	60

/* BT_CHANNEL_POLICY is left out: l2cap_sock_setsockopt() answers it
 * with -EOPNOTSUPP whatever it carries, and no other handler takes it. */
static const unsigned int bluetooth_opts[] = {
	BT_SECURITY, BT_DEFER_SETUP, BT_FLUSHABLE, BT_POWER,
	BT_VOICE, BT_SNDMTU, BT_RCVMTU, BT_PHY, BT_MODE,
	BT_PKT_STATUS, BT_ISO_QOS, BT_PKT_SEQNUM,
};

/* sco_sock_setsockopt() reads no level, so SOL_SCO carries its options. */
static const unsigned int bluetooth_sco_opts[] = {
	BT_DEFER_SETUP, BT_VOICE, BT_PKT_STATUS,
};

static const unsigned int bluetooth_hci_opts[] = {
	HCI_DATA_DIR, HCI_FILTER, HCI_TIME_STAMP
};

static const unsigned int bluetooth_l2cap_opts[] = {
	L2CAP_OPTIONS, L2CAP_LM
};

static const unsigned int bluetooth_rfcomm_opts[] = { RFCOMM_LM };

/*
 * A value for one of the SOL_BLUETOOTH options, which
 * sco_sock_setsockopt() and iso_sock_setsockopt() take at any level.
 * BT_FLUSHABLE refuses anything past 1, and hci_conn_set_phy() wants
 * BR/EDR bits alone on an ACL link and LE ones alone on an LE link.
 */
static void bluetooth_bt_value(struct sockopt *so,
			       const struct socket_triplet *triplet)
{
	switch (so->optname) {
	case BT_SECURITY: {
		struct bt_security *sec = (struct bt_security *) so->optval;

		/* l2cap_sock_setsockopt() takes LOW to FIPS,
		 * rfcomm_sock_setsockopt() SDP to HIGH. */
		if (triplet->protocol == BTPROTO_RFCOMM)
			sec->level = rnd_modulo_u32(BT_SECURITY_HIGH + 1);
		else
			sec->level = BT_SECURITY_LOW +
				     rnd_modulo_u32(BT_SECURITY_FIPS);
		so->optlen = sizeof(struct bt_security);
		break;
	}
	case BT_POWER: {
		struct bt_power *pwr = (struct bt_power *) so->optval;

		pwr->force_active = RAND_BOOL();
		so->optlen = sizeof(struct bt_power);
		break;
	}
	case BT_VOICE: {
		static const uint16_t settings[] = {
			BT_VOICE_TRANSPARENT, BT_VOICE_CVSD_16BIT,
			BT_VOICE_TRANSPARENT_16BIT,
		};
		struct bt_voice *voice = (struct bt_voice *) so->optval;

		voice->setting = RAND_ARRAY(settings);
		so->optlen = sizeof(struct bt_voice);
		break;
	}
	case BT_SNDMTU:
	case BT_RCVMTU:
		*(uint16_t *) so->optval = rnd_u32();
		so->optlen = sizeof(uint16_t);
		break;
	case BT_PHY:
		*(uint32_t *) so->optval = rnd_u32() &
			(RAND_BOOL() ? BT_PHY_BREDR_MASK : BT_PHY_LE_MASK);
		so->optlen = sizeof(uint32_t);
		break;
	case BT_MODE:
		*(uint8_t *) so->optval =
			rnd_modulo_u32(BT_MODE_EXT_FLOWCTL + 1);
		so->optlen = sizeof(uint8_t);
		break;
	case BT_ISO_QOS:
		so->optlen = BT_ISO_QOS_WIRE_SIZE;
		break;
	default:
		/* BT_DEFER_SETUP, BT_FLUSHABLE, BT_PKT_STATUS, BT_PKT_SEQNUM */
		*(uint32_t *) so->optval = RAND_BOOL();
		so->optlen = sizeof(uint32_t);
		break;
	}
}

static void bluetooth_setsockopt(struct sockopt *so, struct socket_triplet *triplet)
{
	unsigned int *optval32 = (unsigned int *) so->optval;

	so->level = SOL_BLUETOOTH;

	switch(rnd_modulo_u32(5)) {
	case 0: so->level = SOL_HCI; break;
	case 1: so->level = SOL_L2CAP; break;
	case 2: so->level = SOL_SCO; break;
	case 3: so->level = SOL_RFCOMM; break;
	case 4: /* leave level unchanged */
		break;
	default:
		break;
	}

	switch (so->level) {
	case SOL_HCI:
		so->optname = RAND_ARRAY(bluetooth_hci_opts);
		switch (so->optname) {
		case HCI_FILTER: {
			struct hci_filter *flt =
				(struct hci_filter *) so->optval;

			/* Any masks: without CAP_NET_RAW the kernel ANDs
			 * them with its hci_sec_filter. */
			flt->type_mask = rnd_u32();
			flt->event_mask[0] = rnd_u32();
			flt->event_mask[1] = rnd_u32();
			flt->opcode = rnd_u32();
			so->optlen = sizeof(struct hci_filter);
			break;
		}
		default:
			/* HCI_DATA_DIR and HCI_TIME_STAMP: int flags */
			*optval32 = RAND_BOOL();
			so->optlen = sizeof(unsigned int);
			break;
		}
		break;

	case SOL_L2CAP:
		so->optname = RAND_ARRAY(bluetooth_l2cap_opts);
		switch (so->optname) {
		case L2CAP_OPTIONS: {
			static const uint8_t modes[] = {
				L2CAP_MODE_BASIC, L2CAP_MODE_ERTM,
				L2CAP_MODE_STREAMING,
			};
			struct l2cap_options *opts =
				(struct l2cap_options *) so->optval;

			/* l2cap_sock_setsockopt_old() takes BR/EDR modes
			 * alone, an imtu from L2CAP_DEFAULT_MIN_MTU (48) up
			 * and a txwin_size up to L2CAP_DEFAULT_EXT_WINDOW
			 * (0x3fff). */
			opts->omtu = rnd_u32();
			opts->imtu = 48 + rnd_modulo_u32(65536 - 48);
			opts->flush_to = rnd_u32();
			opts->mode = RAND_ARRAY(modes);
			opts->fcs = RAND_BOOL();
			opts->max_tx = rnd_u32();
			opts->txwin_size = rnd_modulo_u32(0x3fff + 1);
			so->optlen = sizeof(struct l2cap_options);
			break;
		}
		default:
			/* Any link-mode bits but L2CAP_LM_FIPS (0x40). */
			*optval32 = rnd_u32() &
				(L2CAP_LM_MASTER | L2CAP_LM_AUTH |
				 L2CAP_LM_ENCRYPT | L2CAP_LM_TRUSTED |
				 L2CAP_LM_RELIABLE | L2CAP_LM_SECURE);
			so->optlen = sizeof(unsigned int);
			break;
		}
		break;

	case SOL_SCO:
		so->optname = RAND_ARRAY(bluetooth_sco_opts);
		bluetooth_bt_value(so, triplet);
		break;

	case SOL_RFCOMM:
		so->optname = RAND_ARRAY(bluetooth_rfcomm_opts);
		/* Any link-mode bits but RFCOMM_LM_FIPS (0x40). */
		*optval32 = rnd_u32() &
			(RFCOMM_LM_MASTER | RFCOMM_LM_AUTH | RFCOMM_LM_ENCRYPT |
			 RFCOMM_LM_TRUSTED | RFCOMM_LM_RELIABLE |
			 RFCOMM_LM_SECURE);
		so->optlen = sizeof(unsigned int);
		break;

	case SOL_BLUETOOTH:
		so->optname = RAND_ARRAY(bluetooth_opts);
		bluetooth_bt_value(so, triplet);
		break;

	default: break;
	}
}

static struct socket_triplet bluetooth_triplets[] = {
	{ .family = PF_BLUETOOTH, .protocol = BTPROTO_L2CAP, .type = SOCK_SEQPACKET },
	{ .family = PF_BLUETOOTH, .protocol = BTPROTO_SCO, .type = SOCK_SEQPACKET },
	{ .family = PF_BLUETOOTH, .protocol = BTPROTO_ISO, .type = SOCK_SEQPACKET },

	{ .family = PF_BLUETOOTH, .protocol = BTPROTO_L2CAP, .type = SOCK_STREAM },
	{ .family = PF_BLUETOOTH, .protocol = BTPROTO_RFCOMM, .type = SOCK_STREAM },

	{ .family = PF_BLUETOOTH, .protocol = BTPROTO_L2CAP, .type = SOCK_RAW },
	{ .family = PF_BLUETOOTH, .protocol = BTPROTO_HCI, .type = SOCK_RAW },
	{ .family = PF_BLUETOOTH, .protocol = BTPROTO_RFCOMM, .type = SOCK_RAW },
	{ .family = PF_BLUETOOTH, .protocol = BTPROTO_BNEP, .type = SOCK_RAW },
	{ .family = PF_BLUETOOTH, .protocol = BTPROTO_CMTP, .type = SOCK_RAW },
	{ .family = PF_BLUETOOTH, .protocol = BTPROTO_HIDP, .type = SOCK_RAW },
	{ .family = PF_BLUETOOTH, .protocol = BTPROTO_AVDTP, .type = SOCK_RAW },

	{ .family = PF_BLUETOOTH, .protocol = BTPROTO_L2CAP, .type = SOCK_DGRAM },
};

const struct netproto proto_bluetooth = {
	.name = "bluetooth",
	.gen_sockaddr = bluetooth_gen_sockaddr,
	.setsockopt = bluetooth_setsockopt,
	.valid_triplets = bluetooth_triplets,
	.nr_triplets = ARRAY_SIZE(bluetooth_triplets),
};
#endif /* USE_BLUETOOTH */
