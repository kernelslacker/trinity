/*
 * The seccomp-notif provider (fds/seccomp_notif.c) parks a listener on one
 * syscall number trinity never issues and lets every other call through,
 * that number under a foreign arch's table included: a biarch kernel's
 * compat table puts a different call there.  The filter is caught on its
 * way to seccomp() and run over seccomp_data here.
 *
 * The filter lives on a helper process of its own for each pooled listener,
 * which the helper checks run for real: neither the parent nor any task it
 * forks may carry it, or has_duplicate_listener() answers every later
 * seccomp(NEW_LISTENER) with EBUSY, and without CAP_SYS_ADMIN the install
 * fails for want of no_new_privs, which only the helper may set.
 */

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "arch.h"		/* NATIVE_AUDIT_ARCH */
#include "debug.h"		/* BUG */
#include "fake_objects.h"	/* fake_get_objhead, fake_{alloc,add}_object */
#include "fd.h"			/* struct fd_provider */
#include "fds/fds-internal.h"	/* fd_providers, create_seccomp_notif_fd */
#include "list.h"
#include "objects.h"
#include "pids.h"		/* mainpid */
#include "utils.h"		/* ARRAY_SIZE, waitpid_eintr */

#ifdef USE_SECCOMP
#include <linux/filter.h>
#include "kernel/audit.h"
#include "kernel/seccomp.h"

extern bool (*fake_syscall)(long number, const unsigned long a[6],
			    long *ret);	/* landlock_test.c */

#define MAX_FILTER_INSNS	64
#define MAX_POOL		4

static struct sock_filter caught[MAX_FILTER_INSNS];
static unsigned int caught_len;
static struct objhead fake_head;
static struct object pool[MAX_POOL];
static struct object *published[MAX_POOL];
static unsigned int pool_used, published_n;

static bool catch_filter(long number, const unsigned long a[6], long *ret)
{
	const struct sock_fprog *prog = (const struct sock_fprog *) a[2];

	if (number != __NR_seccomp || a[0] != SECCOMP_SET_MODE_FILTER)
		return false;
	if (prog->len > MAX_FILTER_INSNS)
		BUG("seccomp notif: the filter outgrew the test's copy");
	memcpy(caught, prog->filter, prog->len * sizeof(caught[0]));
	caught_len = prog->len;
	*ret = 90001;	/* a listener number no fd table holds */
	return true;
}

static struct objhead *head_for_init(enum obj_scope scope, enum objecttype type)
{
	(void) scope;
	(void) type;
	return &fake_head;
}

static struct object *object_for_init(void)
{
	if (pool_used == MAX_POOL)
		BUG("seccomp notif: the provider made more listeners than the test holds");
	return &pool[pool_used++];
}

static bool keep_published(struct object *obj, enum obj_scope scope,
			   enum objecttype type)
{
	(void) scope;
	obj->obj_type = type;
	published[published_n++] = obj;
	return true;
}

/* Run the caught filter over @d, with the loads, jumps and returns it is
 * built from; anything else fails the test rather than guessing. */
static uint32_t run_filter(const struct seccomp_data *d)
{
	unsigned int pc = 0;
	uint32_t a = 0;

	while (pc < caught_len) {
		const struct sock_filter *insn = &caught[pc++];

		switch (insn->code) {
		case BPF_LD | BPF_W | BPF_ABS:
			if (insn->k > sizeof(*d) - sizeof(a))
				BUG("seccomp notif: the filter loads past seccomp_data");
			memcpy(&a, (const char *) d + insn->k, sizeof(a));
			break;
		case BPF_JMP | BPF_JEQ | BPF_K:
			pc += a == insn->k ? insn->jt : insn->jf;
			break;
		case BPF_RET | BPF_K:
			return insn->k;
		default:
			BUG("seccomp notif: the filter holds an instruction the test cannot run");
		}
	}
	BUG("seccomp notif: the filter runs off its end");
}

static void filter_parks_one_native_number(void)
{
	static const uint32_t arches[] = {
		AUDIT_ARCH_I386, AUDIT_ARCH_X86_64, AUDIT_ARCH_ARM,
		AUDIT_ARCH_AARCH64, AUDIT_ARCH_RISCV64, AUDIT_ARCH_LOONGARCH64,
	};
	unsigned int i, parked = 0;
	struct seccomp_data d;
	int nr, target = 0;

	fake_syscall = catch_filter;
	create_seccomp_notif_fd();
	fake_syscall = NULL;
	if (caught_len == 0)
		BUG("seccomp notif: no filter reached seccomp()");

	/* The number the listener is parked on, in the native table: the
	 * syscall numbers in use, and the top of the int range a table that
	 * never had query_module parks on. */
	memset(&d, 0, sizeof(d));
	d.arch = NATIVE_AUDIT_ARCH;
	for (nr = 0; nr <= 4096; nr++) {
		d.nr = nr < 4096 ? nr : 0x7fffffff;
		switch (run_filter(&d)) {
		case SECCOMP_RET_ALLOW:
			break;
		case SECCOMP_RET_USER_NOTIF:
			parked++;
			target = d.nr;
			break;
		default:
			BUG("seccomp notif: the filter returns neither ALLOW nor USER_NOTIF");
		}
	}
	if (parked != 1)
		BUG("seccomp notif: the filter does not park on exactly one native number");

	/* Under another arch's table that number is some other call. */
	d.nr = target;
	for (i = 0; i < ARRAY_SIZE(arches); i++) {
		if (arches[i] == NATIVE_AUDIT_ARCH)
			continue;
		d.arch = arches[i];
		if (run_filter(&d) != SECCOMP_RET_ALLOW)
			BUG("seccomp notif: a foreign arch's call under the parked number is caught");
	}
}

/*
 * What a forked child of this process gets from an install of its own: 0
 * for a listener, or the errno the kernel answered.  The child sets
 * no_new_privs itself, as the syscalls and the race op do, and an allow-all
 * filter keeps it clear of anything but the duplicate-listener check.
 */
static int child_installs_listener(void)
{
	struct sock_filter allow[] = { BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW) };
	struct sock_fprog prog = { .len = 1, .filter = allow };
	int status;
	pid_t pid;

	pid = fork();
	if (pid < 0)
		BUG("seccomp notif: fork failed");
	if (pid == 0) {
		long fd = -1;

		if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0)
			fd = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
				     SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
		_exit(fd >= 0 ? 0 : errno);
	}
	if (waitpid_eintr(pid, &status, 0) != pid || !WIFEXITED(status))
		BUG("seccomp notif: the probe child did not exit");
	return WEXITSTATUS(status);
}

/* A number from /proc/self/status, "Seccomp:" or "NoNewPrivs:". */
static int status_field(const char *key)
{
	char buf[4096];
	const char *p;
	ssize_t n;
	int fd;

	fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		BUG("seccomp notif: no /proc/self/status");
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		BUG("seccomp notif: /proc/self/status is empty");
	buf[n] = '\0';
	p = strstr(buf, key);
	if (p == NULL)
		return -1;
	return atoi(p + strlen(key));
}

/* A listener whose filter has no task left reports POLLHUP. */
static bool listener_hung_up(int fd)
{
	struct pollfd pfd = { .fd = fd, .events = POLLIN | POLLOUT };

	if (poll(&pfd, 1, 0) < 0)
		BUG("seccomp notif: poll on a listener failed");
	return (pfd.revents & POLLHUP) != 0;
}

static void helpers_carry_the_filters(int (*init)(void))
{
	int dups[MAX_POOL], inherited[2];
	int seccomp_before, nnp_before;
	pid_t saved_mainpid = mainpid;
	struct pollfd pfd;
	unsigned int i;
	bool made;

	/* Without a listener to install here at all (no seccomp, or a chain
	 * that already holds one) there is nothing to hold the helpers to. */
	if (child_installs_listener() != 0) {
		printf("(no seccomp listener to install here, helper checks skipped) ");
		return;
	}

	seccomp_before = status_field("Seccomp:");
	nnp_before = status_field("NoNewPrivs:");
	if (pipe(inherited) != 0)
		BUG("seccomp notif: pipe failed");

	mainpid = getpid();
	fake_get_objhead = head_for_init;
	fake_alloc_object = object_for_init;
	fake_add_object = keep_published;
	made = init();
	fake_add_object = NULL;
	fake_alloc_object = NULL;
	fake_get_objhead = NULL;
	mainpid = saved_mainpid;

	if (!made)
		BUG("seccomp notif: the provider made no listener");
	if (published_n != 2)
		BUG("seccomp notif: the provider does not pool two listeners");

	/* The filter is on the helpers: the parent holds none and has set no
	 * no_new_privs, and a child of it can still install a listener. */
	if (status_field("Seccomp:") != seccomp_before ||
	    status_field("NoNewPrivs:") != nnp_before)
		BUG("seccomp notif: the filter, or no_new_privs, landed on the parent");
	if (child_installs_listener() != 0)
		BUG("seccomp notif: a child of the parent cannot install a listener");

	/* A helper holds none of the fds the parent had open when it
	 * started: with the parent's write end closed, the pipe's read end is
	 * at EOF only if no helper kept a copy. */
	close(inherited[1]);
	pfd.fd = inherited[0];
	pfd.events = POLLIN;
	if (poll(&pfd, 1, 0) < 0 || !(pfd.revents & POLLHUP))
		BUG("seccomp notif: a helper holds an fd the parent had open");
	close(inherited[0]);

	/* Every listener has a task behind its filter until it is destroyed. */
	for (i = 0; i < published_n; i++) {
		dups[i] = dup(published[i]->seccomp_notifobj.fd);
		if (dups[i] < 0)
			BUG("seccomp notif: dup of a listener failed");
		if (listener_hung_up(dups[i]))
			BUG("seccomp notif: a pooled listener has no helper behind its filter");
	}
	for (i = 0; i < published_n; i++) {
		fake_head.destroy(published[i]);
		if (!listener_hung_up(dups[i]))
			BUG("seccomp notif: destroying a listener left its helper running");
		close(dups[i]);
		close(published[i]->seccomp_notifobj.fd);
	}
}
#endif

void seccomp_notif_self_check(void);
void seccomp_notif_self_check(void)
{
#ifdef USE_SECCOMP
	int (*init)(void) = NULL;
	struct list_head *node;

	list_for_each(node, &fd_providers->list) {
		struct fd_provider *prov = (struct fd_provider *) node;

		if (strcmp(prov->name, "seccomp-notif") == 0)
			init = prov->init;
	}
	if (init == NULL)
		BUG("seccomp notif: the provider is not registered");

	filter_parks_one_native_number();
	helpers_carry_the_filters(init);
#endif
}
