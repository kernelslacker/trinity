#pragma once

/*
 * Fallbacks for the Bluetooth socket names of the kernel's
 * include/net/bluetooth/bluetooth.h that older bluez headers lack.  The
 * two PHY masks are the kernel's alone: bluez names only the bits,
 * BT_PHY_BR_1M_1SLOT to BT_PHY_EDR_3M_5SLOT and BT_PHY_LE_1M_TX to
 * BT_PHY_LE_CODED_RX.
 */
#if __has_include(<bluetooth/bluetooth.h>)
#include <bluetooth/bluetooth.h>
#endif

#ifndef BTPROTO_ISO
#define BTPROTO_ISO		8
#endif

#ifndef BT_VOICE
#define BT_VOICE		11
#endif
#ifndef BT_VOICE_TRANSPARENT_16BIT
#define BT_VOICE_TRANSPARENT_16BIT	0x0063
#endif
#ifndef BT_SNDMTU
#define BT_SNDMTU		12
#endif
#ifndef BT_RCVMTU
#define BT_RCVMTU		13
#endif
#ifndef BT_PHY
#define BT_PHY			14
#endif
#ifndef BT_PHY_BREDR_MASK
#define BT_PHY_BREDR_MASK	0x000001ff
#endif
#ifndef BT_PHY_LE_MASK
#define BT_PHY_LE_MASK		0x00007e00
#endif
#ifndef BT_MODE
#define BT_MODE			15
#endif
#ifndef BT_MODE_EXT_FLOWCTL
#define BT_MODE_EXT_FLOWCTL	0x04
#endif
#ifndef BT_PKT_STATUS
#define BT_PKT_STATUS		16
#endif
#ifndef BT_ISO_QOS
#define BT_ISO_QOS		17
#endif
#ifndef BT_PKT_SEQNUM
#define BT_PKT_SEQNUM		22
#endif
