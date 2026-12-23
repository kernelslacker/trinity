/*
 * SYSCALL_DEFINE1(shmdt, char __user *, shmaddr)
 */
#include <sys/shm.h>
#include "sanitise.h"

/*
 * shmdt requires shmaddr to be a return value from a prior shmat call.
 * Attach a segment of the child's own pool, or failing that one of the
 * startup segments; if that works, pass the returned address to shmdt
 * so the kernel actually exercises the detach path.  A random id misses:
 * ids are seq << 15 | idx (ipc/util.h), the sequence growing as the index
 * wraps, and one that does match may be another program's segment.
 */
static void *shmdt_shmat_addr;

static void sanitise_shmdt(struct syscallrecord *rec)
{
	void *addr;
	int shmid;

	shmdt_shmat_addr = NULL;
	/* What an empty pool answers, and the id of whatever segment the
	 * host made first. */
	shmid = get_random_sysv_shm();
	if (shmid == 0)
		return;
	addr = shmat(shmid, NULL, 0);
	if (addr != (void *) -1) {
		shmdt_shmat_addr = addr;
		rec->a1 = (unsigned long) addr;
	}
}

static void post_shmdt(struct syscallrecord *rec)
{
	/* If shmdt failed and we attached a segment in sanitise, detach it. */
	if (shmdt_shmat_addr != NULL && rec->retval != 0)
		shmdt(shmdt_shmat_addr);
	shmdt_shmat_addr = NULL;
}

struct syscallentry syscall_shmdt = {
	.name = "shmdt",
	.group = GROUP_IPC,
	.num_args = 1,
	.argtype = { [0] = ARG_ADDRESS },
	.argname = { [0] = "shmaddr" },
	/* Not REEXEC_SANITISE_OK: calls shmat() in sanitise to acquire an address; leaks on re-exec. */
	.sanitise = sanitise_shmdt,
	.post = post_shmdt,
	.rettype = RET_ZERO_SUCCESS,
};
