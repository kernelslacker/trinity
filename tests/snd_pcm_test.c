/*
 * Self-check for the hw_params the PCM sanitiser (ioctls/snd-pcm.c) builds
 * for SNDRV_PCM_IOCTL_HW_REFINE and SNDRV_PCM_IOCTL_HW_PARAMS, held to a
 * model of what the kernel does with them first: constrain_mask_params()
 * answers -EINVAL to a mask that snd_mask_empty() calls empty, which reads
 * 64 bits of it, whether rmask names the mask or not, and
 * snd_interval_refine() to an interval that refines to empty, which one at
 * [0, 0] does against a constraint with any minimum.  alsa-lib's
 * snd_pcm_hw_params_any() starts from every mask all ones and every
 * interval [0, UINT_MAX]; the sanitiser narrows that, and trips the
 * refusals one call in eight.
 */

#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <linux/ioctl.h>
#include <sound/asound.h>

#include "debug.h"		/* BUG */
#include "ioctls/snd-internal.h"
#include "sanitise.h"		/* writable pool */
#include "syscall.h"		/* struct syscallrecord */
#include "utils-macros.h"	/* ARRAY_SIZE */

#define ROUNDS		4000

/* Defined by ioctls/snd.c, which is not linked. */
const unsigned int pcm_rates[] = { 8000, 44100, 48000, 96000 };
const unsigned int pcm_rates_count = ARRAY_SIZE(pcm_rates);

static unsigned int popcount64(const struct snd_mask *m)
{
	return __builtin_popcount(m->bits[0]) + __builtin_popcount(m->bits[1]);
}

#define NR_MASKS	ARRAY_SIZE(((struct snd_pcm_hw_params *) 0)->masks)
#define NR_INTERVALS	ARRAY_SIZE(((struct snd_pcm_hw_params *) 0)->intervals)

/* The two ways the kernel refuses the params before it refines anything. */
#define BAD_MASK	1U
#define BAD_INTERVAL	2U

/* What the kernel refuses in @p, noting which masks came up empty and which
 * intervals refine to empty. */
static unsigned int refusals(const struct snd_pcm_hw_params *p,
			     bool emptied[NR_MASKS], bool zeroed[NR_INTERVALS])
{
	unsigned int k, bad = 0;

	for (k = 0; k < NR_MASKS; k++) {
		if (popcount64(&p->masks[k]) == 0) {
			emptied[k] = true;
			bad |= BAD_MASK;
		}
	}
	for (k = 0; k < NR_INTERVALS; k++) {
		const struct snd_interval *i = &p->intervals[k];

		/* A driver's constraint has a minimum, and an interval whose
		 * maximum is 0 refines to empty against it. */
		if (i->min > i->max ||
		    (i->min == i->max && (i->openmin || i->openmax)) ||
		    i->max == 0) {
			zeroed[k] = true;
			bad |= BAD_INTERVAL;
		}
	}
	return bad;
}

void snd_pcm_self_check(void);
void snd_pcm_self_check(void)
{
	static struct syscallrecord rec;
	const unsigned long cmds[] = {
		SNDRV_PCM_IOCTL_HW_REFINE, SNDRV_PCM_IOCTL_HW_PARAMS,
	};
	unsigned int c;

	if (get_writable_struct(1) == NULL)
		writable_pool_init();

	for (c = 0; c < ARRAY_SIZE(cmds); c++) {
		unsigned int built = 0, bad = 0, masks_bad = 0, intervals_bad = 0;
		unsigned int access_seen = 0, i;
		bool emptied[NR_MASKS] = { false }, zeroed[NR_INTERVALS] = { false };
		unsigned long long formats = 0;

		for (i = 0; i < ROUNDS; i++) {
			const struct snd_pcm_hw_params *p;
			unsigned int rate_idx = SNDRV_PCM_HW_PARAM_RATE -
					SNDRV_PCM_HW_PARAM_FIRST_INTERVAL;
			unsigned int chan_idx = SNDRV_PCM_HW_PARAM_CHANNELS -
					SNDRV_PCM_HW_PARAM_FIRST_INTERVAL;
			unsigned int k, kinds;

			memset(&rec, 0, sizeof(rec));
			rec.a2 = cmds[c];
			sanitise_snd_pcm(&rec);
			if (rec.a3 == 0)
				continue;
			p = (const struct snd_pcm_hw_params *) rec.a3;
			built++;
			kinds = refusals(p, emptied, zeroed);
			if (kinds != 0) {
				bad++;
				masks_bad += (kinds & BAD_MASK) != 0;
				intervals_bad += (kinds & BAD_INTERVAL) != 0;
				continue;
			}

			/* A call that passes: one access type, one or two
			 * formats, subformat as it is, and the intervals
			 * alsa-lib's "any" leaves, but rate and channels. */
			if (p->rmask != ~0U)
				BUG("snd pcm: hw_params does not request every param");
			k = SNDRV_PCM_HW_PARAM_ACCESS - SNDRV_PCM_HW_PARAM_FIRST_MASK;
			if (popcount64(&p->masks[k]) != 1 || p->masks[k].bits[1] != 0 ||
			    p->masks[k].bits[0] >= (1U << (SNDRV_PCM_ACCESS_LAST + 1)))
				BUG("snd pcm: the access mask is not one access type");
			access_seen |= p->masks[k].bits[0];
			k = SNDRV_PCM_HW_PARAM_FORMAT - SNDRV_PCM_HW_PARAM_FIRST_MASK;
			if (popcount64(&p->masks[k]) < 1 || popcount64(&p->masks[k]) > 2)
				BUG("snd pcm: the format mask is not one or two formats");
			formats |= (unsigned long long) p->masks[k].bits[0] |
				   (unsigned long long) p->masks[k].bits[1] << 32;
			k = SNDRV_PCM_HW_PARAM_SUBFORMAT - SNDRV_PCM_HW_PARAM_FIRST_MASK;
			if (p->masks[k].bits[0] != ~0U || p->masks[k].bits[1] != ~0U)
				BUG("snd pcm: the subformat mask is not all ones");
			for (k = 0; k < ARRAY_SIZE(p->intervals); k++) {
				const struct snd_interval *iv = &p->intervals[k];

				if (k == rate_idx || k == chan_idx) {
					if (iv->min != iv->max || !iv->integer ||
					    iv->openmin || iv->openmax)
						BUG("snd pcm: rate or channels is not one value");
				} else if (iv->min != 0 || iv->max != UINT_MAX ||
					   iv->openmin || iv->openmax ||
					   iv->integer || iv->empty) {
					BUG("snd pcm: an interval is not [0, UINT_MAX] with no flags");
				}
			}
		}

		/* One call in eight trips a refusal, half of them an empty
		 * mask and half an interval at [0, 0], and each mask and
		 * each interval takes its turn.  The bounds sit many
		 * standard deviations out of 4000 draws. */
		if (built < ROUNDS / 2 || bad < built * 9 / 100 ||
		    bad > built * 16 / 100 || masks_bad < built * 3 / 100 ||
		    intervals_bad < built * 3 / 100) {
			fprintf(stderr, "snd pcm: cmd %#lx: %u of %u refused, %u for a mask, %u for an interval\n",
				cmds[c], bad, built, masks_bad, intervals_bad);
			BUG("snd pcm: the refusals are not one call in eight");
		}
		for (i = 0; i < NR_MASKS; i++)
			if (!emptied[i])
				BUG("snd pcm: a mask is never left empty");
		for (i = 0; i < NR_INTERVALS; i++)
			if (!zeroed[i])
				BUG("snd pcm: an interval is never left at [0, 0]");
		if (__builtin_popcount(access_seen) != 5)
			BUG("snd pcm: not every access type is drawn");
		if (__builtin_popcountll(formats) < 6)
			BUG("snd pcm: few formats are drawn");
	}
}
