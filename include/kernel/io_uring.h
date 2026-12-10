#pragma once

/*
 * Wrapper around <linux/io_uring.h> that ships:
 *   - #ifndef-guarded fallbacks for IORING_REGISTER_* / IORING_OP_* /
 *     IORING_RSRC_* values added after our installed uapi header.
 *   - Trinity-private mirrors for the IORING_REGISTER_* opcode arg
 *     structs.  The kernel copies sizeof(its-own-struct) bytes from the
 *     user pointer, so layout is the only thing that matters at the
 *     syscall boundary; mirroring keeps the file building against any
 *     uapi header vintage trinity supports.
 *   - UAPI-interface-shaped selector values (TRINITY_IO_URING_QUERY_*,
 *     TRINITY_ZCRX_CTRL_*, TRINITY_IO_URING_BPF_CMD_*) for fields inside
 *     the mirrored structs whose system-header enums lack per-value
 *     sentinel #defines testable via #ifndef.
 *
 * Purely handler-local policy values (e.g. flex-array allocation caps)
 * stay with their handler in the .c.
 */
#include <linux/io_uring.h>

/*
 * io_uring_setup() flags.  One guard per flag: they landed across many
 * releases, so a header can carry the early bits without the later ones.
 */
#ifndef IORING_SETUP_IOPOLL
#define IORING_SETUP_IOPOLL		(1U << 0)
#endif
#ifndef IORING_SETUP_SQPOLL
#define IORING_SETUP_SQPOLL		(1U << 1)
#endif
#ifndef IORING_SETUP_SQ_AFF
#define IORING_SETUP_SQ_AFF		(1U << 2)
#endif
#ifndef IORING_SETUP_CQSIZE
#define IORING_SETUP_CQSIZE		(1U << 3)
#endif
#ifndef IORING_SETUP_CLAMP
#define IORING_SETUP_CLAMP		(1U << 4)
#endif
#ifndef IORING_SETUP_ATTACH_WQ
#define IORING_SETUP_ATTACH_WQ		(1U << 5)
#endif
#ifndef IORING_SETUP_R_DISABLED
#define IORING_SETUP_R_DISABLED		(1U << 6)
#endif
#ifndef IORING_SETUP_SUBMIT_ALL
#define IORING_SETUP_SUBMIT_ALL		(1U << 7)
#endif
#ifndef IORING_SETUP_COOP_TASKRUN
#define IORING_SETUP_COOP_TASKRUN	(1U << 8)
#endif
#ifndef IORING_SETUP_TASKRUN_FLAG
#define IORING_SETUP_TASKRUN_FLAG	(1U << 9)
#endif
#ifndef IORING_SETUP_SQE128
#define IORING_SETUP_SQE128		(1U << 10)
#endif
#ifndef IORING_SETUP_CQE32
#define IORING_SETUP_CQE32		(1U << 11)
#endif
#ifndef IORING_SETUP_SINGLE_ISSUER
#define IORING_SETUP_SINGLE_ISSUER	(1U << 12)
#endif
#ifndef IORING_SETUP_DEFER_TASKRUN
#define IORING_SETUP_DEFER_TASKRUN	(1U << 13)
#endif
#ifndef IORING_SETUP_NO_MMAP
#define IORING_SETUP_NO_MMAP		(1U << 14)
#endif
#ifndef IORING_SETUP_REGISTERED_FD_ONLY
#define IORING_SETUP_REGISTERED_FD_ONLY	(1U << 15)
#endif
#ifndef IORING_SETUP_NO_SQARRAY
#define IORING_SETUP_NO_SQARRAY		(1U << 16)
#endif
#ifndef IORING_SETUP_HYBRID_IOPOLL
#define IORING_SETUP_HYBRID_IOPOLL	(1U << 17)
#endif
#ifndef IORING_SETUP_CQE_MIXED
#define IORING_SETUP_CQE_MIXED		(1U << 18)
#endif
#ifndef IORING_SETUP_SQE_MIXED
#define IORING_SETUP_SQE_MIXED		(1U << 19)
#endif
#ifndef IORING_SETUP_SQ_REWIND
#define IORING_SETUP_SQ_REWIND		(1U << 20)
#endif

/* SQE flags, one guard each for the same reason. */
#ifndef IOSQE_FIXED_FILE
#define IOSQE_FIXED_FILE		(1U << 0)
#endif
#ifndef IOSQE_IO_DRAIN
#define IOSQE_IO_DRAIN			(1U << 1)
#endif
#ifndef IOSQE_IO_LINK
#define IOSQE_IO_LINK			(1U << 2)
#endif
#ifndef IOSQE_IO_HARDLINK
#define IOSQE_IO_HARDLINK		(1U << 3)
#endif
#ifndef IOSQE_ASYNC
#define IOSQE_ASYNC			(1U << 4)
#endif
#ifndef IOSQE_BUFFER_SELECT
#define IOSQE_BUFFER_SELECT		(1U << 5)
#endif
#ifndef IOSQE_CQE_SKIP_SUCCESS
#define IOSQE_CQE_SKIP_SUCCESS		(1U << 6)
#endif

/*
 * Opcodes added after our system headers.  They are enum members, so
 * configure probes each and the fallback sits under #ifndef HAVE_<SYMBOL>.
 */
#ifndef HAVE_IORING_REGISTER_PBUF_STATUS
#define IORING_REGISTER_PBUF_STATUS	26
#endif
#ifndef HAVE_IORING_REGISTER_NAPI
#define IORING_REGISTER_NAPI		27
#endif
#ifndef HAVE_IORING_UNREGISTER_NAPI
#define IORING_UNREGISTER_NAPI		28
#endif
#ifndef HAVE_IORING_REGISTER_CLOCK
#define IORING_REGISTER_CLOCK		29
#endif
#ifndef HAVE_IORING_REGISTER_CLONE_BUFFERS
#define IORING_REGISTER_CLONE_BUFFERS	30
#endif
#ifndef HAVE_IORING_REGISTER_SEND_MSG_RING
#define IORING_REGISTER_SEND_MSG_RING	31
#endif
#ifndef HAVE_IORING_REGISTER_ZCRX_IFQ
#define IORING_REGISTER_ZCRX_IFQ	32
#endif
#ifndef HAVE_IORING_REGISTER_RESIZE_RINGS
#define IORING_REGISTER_RESIZE_RINGS	33
#endif
#ifndef HAVE_IORING_REGISTER_MEM_REGION
#define IORING_REGISTER_MEM_REGION	34
#endif
#ifndef HAVE_IORING_REGISTER_QUERY
#define IORING_REGISTER_QUERY		35
#endif
#ifndef HAVE_IORING_REGISTER_ZCRX_CTRL
#define IORING_REGISTER_ZCRX_CTRL	36
#endif
#ifndef HAVE_IORING_REGISTER_BPF_FILTER
#define IORING_REGISTER_BPF_FILTER	37
#endif
#ifndef HAVE_IORING_REGISTER_USE_REGISTERED_RING
#define IORING_REGISTER_USE_REGISTERED_RING	(1U << 31)
#endif
#ifndef HAVE_IORING_OP_MSG_RING
#define IORING_OP_MSG_RING			40
#endif
#ifndef HAVE_IORING_OP_FSETXATTR
#define IORING_OP_FSETXATTR			41
#endif
#ifndef HAVE_IORING_OP_SETXATTR
#define IORING_OP_SETXATTR			42
#endif
#ifndef HAVE_IORING_OP_FGETXATTR
#define IORING_OP_FGETXATTR			43
#endif
#ifndef HAVE_IORING_OP_GETXATTR
#define IORING_OP_GETXATTR			44
#endif
#ifndef HAVE_IORING_OP_SOCKET
#define IORING_OP_SOCKET			45
#endif
#ifndef HAVE_IORING_OP_URING_CMD
#define IORING_OP_URING_CMD			46
#endif
#ifndef HAVE_IORING_OP_SEND_ZC
#define IORING_OP_SEND_ZC			47
#endif
#ifndef HAVE_IORING_OP_SENDMSG_ZC
#define IORING_OP_SENDMSG_ZC			48
#endif
#ifndef IORING_RSRC_REGISTER_SPARSE
#define IORING_RSRC_REGISTER_SPARSE		(1U << 0)
#endif

/*
 * IO_URING_QUERY_* selectors inside struct io_uring_query_hdr's query_op
 * field, and ZCRX_CTRL_* selectors inside struct zcrx_ctrl's op field.
 * No per-value sentinel #define exists in <linux/io_uring/query.h> or
 * <linux/io_uring/zcrx.h> (both are enums) -- mirror the values here.
 */
#define TRINITY_IO_URING_QUERY_OPCODES		0
#define TRINITY_IO_URING_QUERY_ZCRX		1
#define TRINITY_IO_URING_QUERY_SCQ		2
#ifndef TRINITY_IO_URING_QUERY_LAST
#define TRINITY_IO_URING_QUERY_LAST		4
#endif

#define TRINITY_ZCRX_CTRL_FLUSH_RQ		0
#define TRINITY_ZCRX_CTRL_EXPORT		1
#define TRINITY_ZCRX_CTRL_ARM_EVENT		2
#define TRINITY_ZCRX_CTRL_ADD_AREA		3
#ifndef TRINITY_ZCRX_CTRL_LAST
#define TRINITY_ZCRX_CTRL_LAST			4
#endif

/*
 * IO_URING_BPF_CMD_FILTER: cmd_type selector inside struct io_uring_bpf.
 * No system-header sentinel #define; mirror the value here.
 */
#define TRINITY_IO_URING_BPF_CMD_FILTER	1

/*
 * Local mirrors of the FILE_ALLOC_RANGE / CLOCK opcode argument structs.
 * <linux/io_uring.h> declares io_uring_file_index_range and
 * io_uring_clock_register as enums-or-structs depending on the kernel
 * vintage, with no stable #define companion to detect via #ifndef.
 * Use trinity-private struct names with identical layout: the kernel
 * copies sizeof(its-own-struct) bytes from the user pointer, so layout
 * is the only thing that matters at the syscall boundary.  This keeps
 * the file building against any header vintage without redefinition.
 */
struct trinity_io_uring_file_index_range {
	__u32	off;
	__u32	len;
	__u64	resv;
};

struct trinity_io_uring_clock_register {
	__u32	clockid;
	__u32	__resv[3];
};

/*
 * Trinity-private mirrors for the IORING_REGISTER_* opcode arg structs added
 * in 6.4..6.14.  Same rationale as the file_index_range / clock_register
 * mirrors above: the kernel copies sizeof(its-own-struct) bytes from the user
 * pointer, so layout is the only thing that matters at the syscall boundary,
 * and there is no per-struct sentinel #define to test via #ifndef.  Mirroring
 * keeps the file building against any uapi header vintage trinity supports.
 */
struct trinity_io_uring_buf_reg {
	__u64	ring_addr;
	__u32	ring_entries;
	__u16	bgid;
	__u16	flags;
	__u64	resv[3];
};

struct trinity_io_uring_buf_status {
	__u32	buf_group;
	__u32	head;
	__u32	resv[8];
};

struct trinity_io_uring_napi {
	__u32	busy_poll_to;
	__u8	prefer_busy_poll;
	__u8	opcode;
	__u8	pad[2];
	__u32	op_param;
	__u32	resv;
};

struct trinity_io_uring_zcrx_offsets {
	__u32	head;
	__u32	tail;
	__u32	rqes;
	__u32	__resv2;
	__u64	__resv[2];
};

struct trinity_io_uring_zcrx_ifq_reg {
	__u32	if_idx;
	__u32	if_rxq;
	__u32	rq_entries;
	__u32	flags;
	__u64	area_ptr;
	__u64	region_ptr;
	struct trinity_io_uring_zcrx_offsets offsets;
	__u32	zcrx_id;
	__u32	__resv2;
	__u64	__resv[3];
};

/*
 * Mirror of struct io_uring_zcrx_area_reg from <linux/io_uring/zcrx.h>.
 * Used as the target of zcrx_ctrl_add_area::area_ptr.
 */
struct trinity_io_uring_zcrx_area_reg {
	__u64	addr;
	__u64	len;
	__u64	rq_area_token;
	__u32	flags;		/* enum io_uring_zcrx_area_flags: IORING_ZCRX_AREA_DMABUF=1 */
	__u32	dmabuf_fd;
	__u64	__resv2[2];
};

struct trinity_io_uring_mem_region_reg {
	__u64	region_uptr;
	__u64	flags;
	__u64	__resv[2];
};

struct trinity_io_uring_clone_buffers {
	__u32	src_fd;
	__u32	flags;
	__u32	src_off;
	__u32	dst_off;
	__u32	nr;
	__u32	pad[3];
};

/*
 * IORING_REGISTER_BUFFERS_UPDATE's extended format (7.4): an update whose
 * flags, the word older headers name resv, carry
 * IORING_RSRC_UPDATE_EXTENDED reads data as an array of struct
 * io_uring_regbuf_desc instead of iovecs, each typed by enum
 * io_uring_regbuf_type.  The flag and the types are enums upstream and
 * the word's name depends on the header, so both structs are mirrored.
 */
#define TRINITY_IORING_RSRC_UPDATE_EXTENDED	(1U << 1)

#define TRINITY_IO_REGBUF_TYPE_EMPTY		0
#define TRINITY_IO_REGBUF_TYPE_UADDR		1
#define TRINITY_IO_REGBUF_TYPE_DMABUF		2
#define TRINITY_IO_REGBUF_TYPE_MAX		3

struct trinity_io_uring_rsrc_update2 {
	__u32		offset;
	__u32		flags;
	__aligned_u64	data;
	__aligned_u64	tags;
	__u32		nr;
	__u32		resv2;
};

struct trinity_io_uring_regbuf_desc {
	__u32	type;
	__u32	flags;
	__u64	size;
	__u64	uaddr;
	__s32	dmabuf_fd;
	__s32	target_fd;
	__u64	__resv[6];
};
_Static_assert(sizeof(struct trinity_io_uring_regbuf_desc) == 80,
	       "trinity_io_uring_regbuf_desc must match upstream struct io_uring_regbuf_desc");

/*
 * Trinity-private mirrors for the blind-fd register opcode arg structs:
 * io_uring_restriction / io_uring_task_restriction (RESTRICTIONS task path)
 * and io_uring_bpf / io_uring_bpf_filter (BPF_FILTER task path).  Same
 * rationale as the other private mirrors here -- no per-struct sentinel
 * #define exists to test via #ifndef, so layout-only mirrors keep the
 * file building against any uapi header vintage trinity supports.
 */
struct trinity_io_uring_restriction {
	__u16	opcode;
	__u8	op;
	__u8	resv;
	__u32	resv2[3];
};

struct trinity_io_uring_task_restriction {
	__u16	flags;
	__u16	nr_res;
	__u32	resv[3];
	struct trinity_io_uring_restriction restrictions[];
};

struct trinity_io_uring_bpf_filter {
	__u32	opcode;
	__u32	flags;
	__u32	filter_len;
	__u8	pdu_size;
	__u8	resv[3];
	__u64	filter_ptr;
	__u64	resv2[5];
};

struct trinity_io_uring_bpf {
	__u16	cmd_type;
	__u16	cmd_flags;
	__u32	resv;
	union {
		struct trinity_io_uring_bpf_filter filter;
	};
};

/*
 * __kernel_timespec embedded by value -- inline its layout to avoid pulling
 * in <linux/time_types.h> and to insulate against any future ABI churn.
 */
struct trinity_io_uring_sync_cancel_reg {
	__u64	addr;
	__s32	fd;
	__u32	flags;
	__s64	timeout_tv_sec;
	__s64	timeout_tv_nsec;
	__u8	opcode;
	__u8	pad[7];
	__u64	pad2[3];
};

/*
 * Trinity-private mirror for struct io_uring_query_hdr, defined in
 * <linux/io_uring/query.h> (shipped 6.16).  Same rationale as the other
 * mirrors here: that header isn't pulled in by <linux/io_uring.h> and no
 * per-struct sentinel #define exists to test via #ifndef.  The kernel
 * copies sizeof(its-own-struct) bytes from the user pointer, so layout
 * is the only thing that matters at the syscall boundary.
 */
struct trinity_io_uring_query_hdr {
	__u64	next_entry;
	__u64	query_data;
	__u32	query_op;
	__u32	size;
	__s32	result;
	__u32	__resv[3];
};

/*
 * Trinity-private mirror for struct zcrx_ctrl from
 * <linux/io_uring/zcrx.h>.  All four union arms are 48 bytes;
 * the kernel decodes the body off ->op.
 */
struct trinity_io_uring_zcrx_ctrl_flush {
	__u64	__resv[6];
};

struct trinity_io_uring_zcrx_ctrl_export {
	__u32	zcrx_fd;
	__u32	__resv1[11];
};

struct trinity_io_uring_zcrx_ctrl_arm_event {
	__u32	event_type;	/* enum zcrx_event_type */
	__u32	__resv[11];
};

struct trinity_io_uring_zcrx_ctrl_add_area {
	__u64	area_ptr;	/* struct io_uring_zcrx_area_reg * */
	__u64	__resv[5];
};

struct trinity_io_uring_zcrx_ctrl {
	__u32	zcrx_id;
	__u32	op;
	__u64	__resv[2];
	union {
		struct trinity_io_uring_zcrx_ctrl_flush		zc_flush;
		struct trinity_io_uring_zcrx_ctrl_export	zc_export;
		struct trinity_io_uring_zcrx_ctrl_arm_event	zc_arm_event;
		struct trinity_io_uring_zcrx_ctrl_add_area	zc_area;
	} body;
};
_Static_assert(sizeof(struct trinity_io_uring_zcrx_ctrl) == 72,
	       "trinity_io_uring_zcrx_ctrl must match upstream struct zcrx_ctrl");

#ifndef IORING_OFF_SQ_RING
#define IORING_OFF_SQ_RING	0ULL
#endif
#ifndef IORING_OFF_SQES
#define IORING_OFF_SQES		0x10000000ULL
#endif
#ifndef IORING_FEAT_SINGLE_MMAP
#define IORING_FEAT_SINGLE_MMAP	(1U << 0)
#endif

#ifndef HAVE_IORING_OP_READ_MULTISHOT
#define IORING_OP_READ_MULTISHOT	49
#endif
#ifndef HAVE_IORING_OP_WAITID
#define IORING_OP_WAITID		50
#endif
#ifndef HAVE_IORING_OP_FUTEX_WAIT
#define IORING_OP_FUTEX_WAIT		51
#endif
#ifndef HAVE_IORING_OP_FUTEX_WAKE
#define IORING_OP_FUTEX_WAKE		52
#endif
#ifndef HAVE_IORING_OP_FUTEX_WAITV
#define IORING_OP_FUTEX_WAITV		53
#endif
#ifndef HAVE_IORING_OP_FIXED_FD_INSTALL
#define IORING_OP_FIXED_FD_INSTALL	54
#endif
#ifndef HAVE_IORING_OP_FTRUNCATE
#define IORING_OP_FTRUNCATE		55
#endif
#ifndef HAVE_IORING_OP_BIND
#define IORING_OP_BIND			56
#endif
#ifndef HAVE_IORING_OP_LISTEN
#define IORING_OP_LISTEN		57
#endif
#ifndef HAVE_IORING_OP_RECV_ZC
#define IORING_OP_RECV_ZC		58
#endif
#ifndef HAVE_IORING_OP_EPOLL_WAIT
#define IORING_OP_EPOLL_WAIT		59
#endif
#ifndef HAVE_IORING_OP_READV_FIXED
#define IORING_OP_READV_FIXED		60
#endif
#ifndef HAVE_IORING_OP_WRITEV_FIXED
#define IORING_OP_WRITEV_FIXED		61
#endif
#ifndef HAVE_IORING_OP_PIPE
#define IORING_OP_PIPE			62
#endif
#ifndef IORING_RECVSEND_FIXED_BUF
#define IORING_RECVSEND_FIXED_BUF	(1U << 2)
#endif

#ifndef IORING_URING_CMD_MULTISHOT
#define IORING_URING_CMD_MULTISHOT	(1U << 1)
/* Updated mask reflecting both fixed and multishot flags. */
#undef IORING_URING_CMD_MASK
#define IORING_URING_CMD_MASK		(IORING_URING_CMD_FIXED | IORING_URING_CMD_MULTISHOT)
#endif

#ifndef HAVE_SOCKET_URING_OP_SIOCINQ
#define SOCKET_URING_OP_SIOCINQ		0
#endif
#ifndef HAVE_SOCKET_URING_OP_SIOCOUTQ
#define SOCKET_URING_OP_SIOCOUTQ	1
#endif
#ifndef HAVE_SOCKET_URING_OP_GETSOCKOPT
#define SOCKET_URING_OP_GETSOCKOPT	2
#endif
#ifndef HAVE_SOCKET_URING_OP_SETSOCKOPT
#define SOCKET_URING_OP_SETSOCKOPT	3
#endif

