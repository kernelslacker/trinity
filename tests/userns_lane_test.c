/*
 * Self-check for the userns-admin lane: a run asks for it when an active
 * entry in any of its tables wants it, and a lane child maps its uid to 0
 * in a user namespace of its own, which check_uid() has to take for what
 * it is, not for a root escalation, and brings lo up in the network
 * namespace it unshares with it, and in any it unshares later.  It also
 * opens again there the socket families the parent's pool build could not
 * for want of a capability, and no other.
 */

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/if_ether.h>

#include "arch.h"		/* biarch */
#include "debug.h"		/* BUG */
#include "exit.h"		/* EXIT_UID_CHANGED */
#include "fds/fds-internal.h"	/* note_pf_socket_failure */
#include "isolation.h"		/* setup_private_net */
#include "net.h"		/* reprobe_eperm_pf_families, struct protoptr */
#include "params.h"		/* no_domains */
#include "syscall.h"
#include "syscalls/syscalls.h"	/* syscall_unshare */
#include "tables.h"		/* userns_lane_requested */
#include "uid.h"		/* check_uid, orig_uid, nobody_uid */
#include "utils.h"		/* waitpid_eintr */

extern bool fake_lane_active;	/* lane_socket_test.c */
extern int (*fake_netlink_socket)(int type, int protocol);	/* fake_net.c */
extern int (*fake_any_socket)(int domain, int type, int protocol);	/* fake_net.c */
extern unsigned int open_fd_count(void);	/* xattr_thrash_test.c */

int __real_socket(int domain, int type, int protocol);

/* How the helper exits when it cannot map itself to uid 0, or cannot
 * unshare the namespaces. */
#define NO_USERNS	77

/* How the loopback helpers exit when the lane's netns is not as the
 * checks take it to be. */
#define LO_STARTED_UP	1
#define LO_SETUP_FAILED	2
#define LO_UNREACHABLE	3
#define LO_THROTTLED	4

/*
 * Map the caller's uid to 0 in a new user namespace, as
 * maybe_enter_userns_admin_lane() does, and run check_uid() there with the
 * lane flag at @in_lane.  Returns the helper's exit status, 0 if
 * check_uid() came back.
 */
static int check_uid_as_lane_root(bool in_lane)
{
	pid_t pid = fork();
	int status;

	if (pid < 0)
		BUG("userns lane: fork failed");
	if (pid == 0) {
		uid_t uid = geteuid();
		char map[32];
		int fd, len;

		/* Don't outlive the test binary if the check aborts. */
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		if (unshare(CLONE_NEWUSER) != 0)
			_exit(NO_USERNS);
		len = snprintf(map, sizeof(map), "0 %u 1\n", (unsigned int) uid);
		fd = open("/proc/self/uid_map", O_WRONLY);
		if (fd < 0 || write(fd, map, (size_t) len) != len)
			_exit(NO_USERNS);
		close(fd);

		orig_uid = uid;
		nobody_uid = 65534;
		fake_lane_active = in_lane;
		check_uid();
		_exit(0);
	}
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("userns lane: cannot reap the helper");
	if (!WIFEXITED(status))
		BUG("userns lane: the helper died");
	return WEXITSTATUS(status);
}

/* Whether a TCP connect reaches a listener on @family's loopback address. */
static bool loopback_connects(int family)
{
	struct sockaddr_storage ss;
	struct sockaddr *sa = (struct sockaddr *) &ss;
	socklen_t len;
	int lfd, cfd = -1, afd = -1;

	memset(&ss, 0, sizeof(ss));
	if (family == AF_INET) {
		struct sockaddr_in *sin = (struct sockaddr_in *) &ss;

		sin->sin_family = AF_INET;
		sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		len = sizeof(*sin);
	} else {
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *) &ss;

		sin6->sin6_family = AF_INET6;
		sin6->sin6_addr = in6addr_loopback;
		len = sizeof(*sin6);
	}

	lfd = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (lfd < 0)
		return false;
	if (bind(lfd, sa, len) == 0 && listen(lfd, 1) == 0 &&
	    getsockname(lfd, sa, &len) == 0) {
		cfd = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
		if (cfd >= 0 && connect(cfd, sa, len) == 0)
			afd = accept(lfd, NULL, NULL);
	}
	if (afd >= 0)
		close(afd);
	if (cfd >= 0)
		close(cfd);
	close(lfd);
	return afd >= 0;
}

/* The helper's netlink, once it is in a netns of its own. */
static int real_netlink_socket(int type, int protocol)
{
	return __real_socket(AF_NETLINK, type, protocol);
}

/*
 * Unshare a network namespace with a user namespace, as the lane does,
 * and check that its lo starts down and that setup_private_net() brings
 * it up there with the capabilities the new user namespace grants, before
 * any id map is written.  The helper's netlink goes to a real socket only
 * after the unshare, where a request changes nothing of the host's.
 * Returns the helper's exit status.
 */
static int lane_loopback_status(void)
{
	pid_t pid = fork();
	int status;

	if (pid < 0)
		BUG("userns lane: fork failed");
	if (pid == 0) {
		/* Don't outlive the test binary if the check aborts. */
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0)
			_exit(NO_USERNS);
		if (loopback_connects(AF_INET))
			_exit(LO_STARTED_UP);
		fake_netlink_socket = real_netlink_socket;
		if (setup_private_net() != 0)
			_exit(LO_SETUP_FAILED);
		if (!loopback_connects(AF_INET) || !loopback_connects(AF_INET6))
			_exit(LO_UNREACHABLE);
		_exit(0);
	}
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("userns lane: cannot reap the loopback helper");
	if (!WIFEXITED(status))
		BUG("userns lane: the loopback helper died");
	return WEXITSTATUS(status);
}

/*
 * A lane child holds CAP_SYS_ADMIN in its own user namespace, so a fuzzed
 * unshare(CLONE_NEWNET) succeeds there and moves it into another netns,
 * whose lo starts down.  The helper runs the unshare syscall's sanitiser
 * and post handler around a real call, as the dispatcher does, telling the
 * post handler the call returned @retval.  Returns the helper's exit
 * status: 0 if a connect to 127.0.0.1 reaches a listener afterwards,
 * LO_UNREACHABLE if not.
 */
static int reunshare_loopback_status(unsigned long retval)
{
	pid_t pid = fork();
	int status;

	if (pid < 0)
		BUG("userns lane: fork failed");
	if (pid == 0) {
		struct syscallrecord rec;

		/* Don't outlive the test binary if the check aborts. */
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		if (unshare(CLONE_NEWUSER) != 0)
			_exit(NO_USERNS);
		memset(&rec, 0, sizeof(rec));
		rec.a1 = CLONE_NEWNET;
		syscall_unshare.sanitise(&rec);
		if (rec.a1 != CLONE_NEWNET)
			_exit(LO_THROTTLED);
		if (unshare(rec.a1) != 0)
			_exit(NO_USERNS);
		rec.retval = retval;
		fake_netlink_socket = real_netlink_socket;
		syscall_unshare.post(&rec);
		_exit(loopback_connects(AF_INET) ? 0 : LO_UNREACHABLE);
	}
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("userns lane: cannot reap the unshare helper");
	if (!WIFEXITED(status))
		BUG("userns lane: the unshare helper died");
	return WEXITSTATUS(status);
}

/* How the re-probe helper exits when a family ended as it should not. */
#define RP_REENABLED_NOT	21	/* opens in the lane, stayed latched */
#define RP_PACKET_WRONG		22	/* latched or not against what opens */
#define RP_KEY_WRONG		23
#define RP_INITIAL_NS_OPENED	24	/* capable() in init_user_ns, yet clear */
#define RP_OTHER_FAILURE_OPENED	25	/* failed another way as well */
#define RP_NOT_RECORDED_OPENED	26	/* no failure recorded: --no_domain */
#define RP_FD_LEFT_OPEN		27	/* a probe socket not closed */
#define RP_UNLATCHED_PROBED	28	/* a family that is open was tried */

/*
 * A create that tests capable() in the initial namespace, as
 * pn_socket_create() does, answers a lane child EPERM as it does the
 * parent.  Everything else opens or not as the kernel says.
 */
static unsigned int appletalk_probes;

static int lane_socket(int domain, int type, int protocol)
{
	if (domain == PF_APPLETALK)
		appletalk_probes++;
	if (domain == PF_PHONET || domain == PF_APPLETALK) {
		errno = EPERM;
		return -1;
	}
	return __real_socket(domain, type, protocol);
}

/* Whether a socket of the triplet opens here. */
static bool opens(const struct socket_triplet *t)
{
	int fd = __real_socket((int) t->family, (int) t->type, (int) t->protocol);

	if (fd < 0)
		return false;
	close(fd);
	return true;
}

/*
 * The families the parent's pool build latched, as the lane child finds them
 * once it has its user and network namespaces: each with the triplets of
 * its own, the failures open_socket() recorded, and the child's own
 * no_domains[].  reprobe_eperm_pf_families() clears the entry of exactly the
 * ones that were refused for a capability alone and open here.  Returns the
 * helper's exit status.
 */
static int reprobe_status(void)
{
	static struct socket_triplet inet = { PF_INET, SOCK_STREAM, 0 };
	static struct socket_triplet inet6 = { PF_INET6, SOCK_STREAM, 0 };
	static struct socket_triplet unix_s = { PF_UNIX, SOCK_STREAM, 0 };
	static struct socket_triplet phonet = { PF_PHONET, SOCK_DGRAM, 0 };
	static struct socket_triplet packet = {
		PF_PACKET, SOCK_RAW, 0
	};
	static struct socket_triplet key = { PF_KEY, SOCK_RAW, 2 };
	static struct socket_triplet appletalk = { PF_APPLETALK, SOCK_DGRAM, 0 };
	static struct netproto inet_p = { .valid_triplets = &inet,
					  .nr_triplets = 1 };
	static struct netproto inet6_p = { .valid_triplets = &inet6,
					   .nr_triplets = 1 };
	static struct netproto unix_p = { .valid_triplets = &unix_s,
					  .nr_triplets = 1 };
	static struct netproto phonet_p = { .valid_triplets = &phonet,
					    .nr_triplets = 1 };
	static struct netproto packet_p = { .valid_triplets = &packet,
					    .nr_triplets = 1 };
	static struct netproto key_p = { .valid_triplets = &key,
					 .nr_triplets = 1 };
	static struct netproto appletalk_p = { .valid_triplets = &appletalk,
					       .nr_triplets = 1 };
	static struct protoptr table[TRINITY_PF_MAX];
	unsigned int fds;
	bool packet_opens, key_opens;
	pid_t pid = fork();
	int status;

	if (pid < 0)
		BUG("userns lane: fork failed");
	if (pid == 0) {
		uid_t uid = geteuid();
		char map[32];
		int fd, len;

		/* Don't outlive the test binary if the check aborts. */
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0)
			_exit(NO_USERNS);
		len = snprintf(map, sizeof(map), "0 %u 1\n", (unsigned int) uid);
		fd = open("/proc/self/uid_map", O_WRONLY);
		if (fd < 0 || write(fd, map, (size_t) len) != len)
			_exit(NO_USERNS);
		close(fd);

		table[PF_INET].proto = &inet_p;
		table[PF_INET6].proto = &inet6_p;
		table[PF_UNIX].proto = &unix_p;
		table[PF_PHONET].proto = &phonet_p;
		table[PF_PACKET].proto = &packet_p;
		table[PF_KEY].proto = &key_p;
		table[PF_APPLETALK].proto = &appletalk_p;
		packet.protocol = htons(ETH_P_ALL);
		packet_opens = opens(&packet);
		key_opens = opens(&key);

		/* Latched on EPERM alone, and opens here. */
		no_domains[PF_INET] = true;
		note_pf_socket_failure(PF_INET, EPERM);
		/* Latched on EPERM alone, and opens here only through the
		 * kernel's own answer. */
		no_domains[PF_PACKET] = true;
		note_pf_socket_failure(PF_PACKET, EPERM);
		no_domains[PF_KEY] = true;
		note_pf_socket_failure(PF_KEY, EPERM);
		/* EPERM for a capable() in the initial namespace. */
		no_domains[PF_PHONET] = true;
		note_pf_socket_failure(PF_PHONET, EPERM);
		/* EPERM for one triplet, another failure for another. */
		no_domains[PF_UNIX] = true;
		note_pf_socket_failure(PF_UNIX, EPERM);
		note_pf_socket_failure(PF_UNIX, EPROTONOSUPPORT);
		/* Excluded by the user: no socket() was tried, so no failure
		 * was recorded. */
		no_domains[PF_INET6] = true;
		/* Failed EPERM, but is not latched: nothing to open again. */
		note_pf_socket_failure(PF_APPLETALK, EPERM);

		fds = open_fd_count();
		fake_any_socket = lane_socket;
		reprobe_eperm_pf_families(table);
		fake_any_socket = NULL;
		if (open_fd_count() != fds)
			_exit(RP_FD_LEFT_OPEN);

		if (no_domains[PF_INET])
			_exit(RP_REENABLED_NOT);
		if (no_domains[PF_PACKET] == packet_opens)
			_exit(RP_PACKET_WRONG);
		if (no_domains[PF_KEY] == key_opens)
			_exit(RP_KEY_WRONG);
		if (!no_domains[PF_PHONET])
			_exit(RP_INITIAL_NS_OPENED);
		if (!no_domains[PF_UNIX])
			_exit(RP_OTHER_FAILURE_OPENED);
		if (!no_domains[PF_INET6])
			_exit(RP_NOT_RECORDED_OPENED);
		if (appletalk_probes != 0)
			_exit(RP_UNLATCHED_PROBED);
		_exit(0);
	}
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("userns lane: cannot reap the re-probe helper");
	if (!WIFEXITED(status))
		BUG("userns lane: the re-probe helper died");
	return WEXITSTATUS(status);
}

/*
 * Each table as sendmsg sits in it: the entry that asks for the lane, one
 * above an entry that does not.  Activation stamps an entry's
 * active_number, which is all the lookup reads.
 */
static struct syscall_runtime rt[2][2];
static struct syscallentry entries[2][2] = {
	{ { .name = "shutdown", .rt = &rt[0][0] },
	  { .name = "sendmsg", .userns_admin_lane = true, .rt = &rt[0][1] } },
	{ { .name = "shutdown", .rt = &rt[1][0] },
	  { .name = "sendmsg", .userns_admin_lane = true, .rt = &rt[1][1] } },
};
static const struct syscalltable tables[2][3] = {
	{ { NULL }, { &entries[0][0] }, { &entries[0][1] } },
	{ { NULL }, { &entries[1][0] }, { &entries[1][1] } },
};

/* Activates the entries @mask0 and @mask1 name in each table. */
static bool lane_requested_with(unsigned int mask0, unsigned int mask1)
{
	unsigned int i;

	for (i = 0; i < 2; i++) {
		rt[0][i].active_number = (mask0 >> i) & 1;
		rt[1][i].active_number = (mask1 >> i) & 1;
	}
	return userns_lane_requested();
}

static void lane_entry_lookup(void)
{
	biarch = true;
	syscalls_64bit = tables[0];
	syscalls_32bit = tables[1];
	max_nr_64bit_syscalls = 3;
	max_nr_32bit_syscalls = 3;
	if (!lane_requested_with(2, 0) || !lane_requested_with(0, 2) ||
	    !lane_requested_with(3, 3))
		BUG("userns lane: an active lane entry did not ask for the lane");
	if (lane_requested_with(1, 1) || lane_requested_with(0, 0))
		BUG("userns lane: a run without an active lane entry asked for it");

	biarch = false;
	syscalls = tables[0];
	max_nr_syscalls = 3;
	if (!lane_requested_with(2, 0))
		BUG("userns lane: an active lane entry did not ask for the lane");
	if (lane_requested_with(1, 2))
		BUG("userns lane: a uniarch run read the other table");

	/* Back to the empty tables fake_parent.c provides. */
	syscalls = NULL;
	syscalls_64bit = NULL;
	syscalls_32bit = NULL;
	max_nr_syscalls = 0;
	max_nr_64bit_syscalls = 0;
	max_nr_32bit_syscalls = 0;
}

void userns_lane_self_check(void);
void userns_lane_self_check(void)
{
	int status;

	lane_entry_lookup();

	status = check_uid_as_lane_root(true);

	if (status == NO_USERNS) {
		printf("(no unprivileged user namespaces, skipping check_uid) ");
		return;
	}
	if (status != 0)
		BUG("userns lane: check_uid() bailed on a lane child's uid 0");
	if (check_uid_as_lane_root(false) != EXIT_UID_CHANGED)
		BUG("userns lane: check_uid() let uid 0 pass outside the lane");

	status = lane_loopback_status();
	if (status == NO_USERNS) {
		printf("(no network namespaces, skipping the lo check) ");
		return;
	}
	if (status == LO_STARTED_UP)
		BUG("userns lane: lo was up before setup_private_net()");
	if (status == LO_SETUP_FAILED)
		BUG("userns lane: setup_private_net() failed");
	if (status != 0)
		BUG("userns lane: no loopback after setup_private_net()");

	status = reunshare_loopback_status(0);
	if (status == NO_USERNS || status == LO_THROTTLED)
		BUG("userns lane: the unshare helper could not unshare a netns");
	if (status != 0)
		BUG("userns lane: lo down after unshare(CLONE_NEWNET) succeeded");
	if (reunshare_loopback_status(-1UL) != LO_UNREACHABLE)
		BUG("userns lane: post_unshare() brought lo up after a failed call");

	status = reprobe_status();
	if (status == NO_USERNS)
		BUG("userns lane: the re-probe helper could not enter a lane");
	if (status == RP_REENABLED_NOT)
		BUG("userns lane: a family latched on EPERM alone that opens in the lane stayed latched");
	if (status == RP_PACKET_WRONG || status == RP_KEY_WRONG)
		BUG("userns lane: PF_PACKET or PF_KEY is latched where it opens, or clear where it does not");
	if (status == RP_INITIAL_NS_OPENED)
		BUG("userns lane: a family whose create tests the initial namespace was cleared");
	if (status == RP_OTHER_FAILURE_OPENED)
		BUG("userns lane: a family that failed for another reason as well was cleared");
	if (status == RP_NOT_RECORDED_OPENED)
		BUG("userns lane: a family no failure was recorded for was cleared");
	if (status == RP_FD_LEFT_OPEN)
		BUG("userns lane: the re-probe left a socket open");
	if (status == RP_UNLATCHED_PROBED)
		BUG("userns lane: the re-probe tried a family that was not latched");
	if (status != 0)
		BUG("userns lane: the re-probe helper ended in an unknown state");
}
