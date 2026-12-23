#include <linux/hw_breakpoint.h>
#include <linux/perf_event.h>
#include <string.h>
#include <sys/stat.h>

#include "arch.h"
#include "bpf.h"
#include "fd.h"
#include "ioctls.h"
#include "objects.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "shm.h"
#include "utils.h"

/* The ids a PERF_EVENT_IOC_QUERY_BPF asks for at most. */
#define PERF_QUERY_BPF_MAX_IDS	16

static const struct ioctl perf_event_ioctls[] = {
	IOCTL(PERF_EVENT_IOC_ENABLE),
	IOCTL(PERF_EVENT_IOC_DISABLE),
	IOCTL(PERF_EVENT_IOC_REFRESH),
	IOCTL(PERF_EVENT_IOC_RESET),
	IOCTL(PERF_EVENT_IOC_PERIOD),
	IOCTL(PERF_EVENT_IOC_SET_OUTPUT),
	IOCTL(PERF_EVENT_IOC_SET_FILTER),
	IOCTL(PERF_EVENT_IOC_ID),
	IOCTL(PERF_EVENT_IOC_SET_BPF),
	IOCTL(PERF_EVENT_IOC_PAUSE_OUTPUT),
	IOCTL(PERF_EVENT_IOC_QUERY_BPF),
	IOCTL(PERF_EVENT_IOC_MODIFY_ATTRIBUTES),
};

static int perf_event_fd_test(int fd, const struct stat *st __attribute__((unused)))
{
	struct objhead *head;
	struct object *obj;
	unsigned int idx;

	head = get_objhead(OBJ_GLOBAL, OBJ_FD_PERF);
	if (head != NULL && head->array != NULL) {
		for_each_obj(head, obj, idx) {
			if (obj->perfobj.fd == fd)
				return 0;
		}
	}

	/* The child's own: see fd_class in ioctls.h. */
	if (find_local_object_by_fd(OBJ_FD_PERF, fd) != NULL)
		return 0;

	return -1;
}

/*
 * _perf_ioctl() takes the arg of PERF_EVENT_IOC_SET_OUTPUT as an fd, -1 for
 * none, and answers -EBADF to a number that is not a perf event.
 */
static void sanitise_perf_set_output(struct syscallrecord *rec)
{
	int fd = -1;

	if (!ONE_IN(8))
		fd = get_typed_fd(ARG_FD_PERF);
	rec->a3 = (unsigned long) fd;
}

/*
 * perf_event_modify_attr() takes an event of the same type as the new
 * attr, and only a breakpoint one.  perf_copy_attr() reads the size, and
 * hw_breakpoint_parse() refuses a length that is not 1, 2, 4 or 8, an
 * address not aligned to it, and an execute breakpoint of any length but
 * a long.
 */
static void sanitise_perf_modify_attributes(struct syscallrecord *rec)
{
	static const __u32 bp_types[] = {
		HW_BREAKPOINT_R, HW_BREAKPOINT_W, HW_BREAKPOINT_RW,
		HW_BREAKPOINT_X,
	};
	struct perf_event_attr *attr;
	unsigned long len, addr;

	attr = (struct perf_event_attr *) get_writable_struct(sizeof(*attr));
	addr = (unsigned long) get_writable_struct(page_size);
	if (!attr || !addr)
		return;
	memset(attr, 0, sizeof(*attr));
	attr->size = sizeof(*attr);
	attr->type = PERF_TYPE_BREAKPOINT;
	attr->bp_type = RAND_ARRAY(bp_types);
	len = 1UL << rnd_modulo_u32(4);
	if (attr->bp_type == HW_BREAKPOINT_X)
		len = sizeof(long);
	attr->bp_len = len;
	attr->bp_addr = (addr + len - 1) & ~(len - 1);
	rec->a3 = (unsigned long) attr;
}

/*
 * perf_event_set_filter() reads a string: an ftrace filter for a tracepoint
 * event, an address filter for one whose pmu has filters.  One call in eight
 * hands over a page of random bytes, to reach the parsers' refusals.
 */
static void sanitise_perf_set_filter(struct syscallrecord *rec)
{
	static const char *const filters[] = {
		"common_pid != 0",
		"common_pid == 0",
		"common_pid > 0 && common_flags == 0",
		"filter 0x401000/0x100",
		"start 0x401000",
		"stop 0x401100",
	};
	char *buf;

	buf = (char *) get_writable_address(page_size);
	if (!buf)
		return;
	if (ONE_IN(8)) {
		generate_rand_bytes((unsigned char *) buf, page_size);
	} else {
		const char *f = RAND_ARRAY(filters);

		memset(buf, 0, page_size);
		memcpy(buf, f, strlen(f));
	}
	rec->a3 = (unsigned long) buf;
}

/*
 * perf_event_query_prog_array() reads a struct perf_event_query_bpf and
 * writes up to ids_len ids after it, but answers -EPERM before the copy to
 * a caller without CAP_PERFMON in the initial user namespace, which is every
 * child.  So this gets as far as the struct only for one that has it; give
 * it room for the ids it asks for.
 */
static void sanitise_perf_query_bpf(struct syscallrecord *rec)
{
	struct perf_event_query_bpf *q;
	__u32 ids_len = rnd_modulo_u32(PERF_QUERY_BPF_MAX_IDS + 1);

	q = (struct perf_event_query_bpf *)
		get_writable_struct(sizeof(*q) + ids_len * sizeof(__u32));
	if (!q)
		return;
	memset(q, 0, sizeof(*q) + ids_len * sizeof(__u32));
	q->ids_len = ids_len;
	rec->a3 = (unsigned long) q;
}

static void perf_event_sanitise(const struct ioctl_group *grp, struct syscallrecord *rec)
{
	pick_random_ioctl(grp, rec);

	switch (rec->a2) {
#ifdef USE_BPF
	case PERF_EVENT_IOC_SET_BPF:
		rec->a3 = (unsigned long) get_rand_bpf_prog_fd();
		break;
#endif
	case PERF_EVENT_IOC_QUERY_BPF:
		sanitise_perf_query_bpf(rec);
		break;
	case PERF_EVENT_IOC_SET_OUTPUT:
		sanitise_perf_set_output(rec);
		break;
	case PERF_EVENT_IOC_PAUSE_OUTPUT:
		/* rb_toggle_paused(rb, !!arg): 0 resumes. */
		rec->a3 = RAND_BOOL();
		break;
	case PERF_EVENT_IOC_MODIFY_ATTRIBUTES:
		sanitise_perf_modify_attributes(rec);
		break;
	case PERF_EVENT_IOC_SET_FILTER:
		sanitise_perf_set_filter(rec);
		break;
	default:
		break;
	}
}

static const struct ioctl_group perf_event_grp = {
	.fd_test = perf_event_fd_test,
	.fd_class = ARG_FD_PERF,
	.sanitise = perf_event_sanitise,
	.ioctls = perf_event_ioctls,
	.ioctls_cnt = ARRAY_SIZE(perf_event_ioctls),
};

REG_IOCTL_GROUP(perf_event_grp)
