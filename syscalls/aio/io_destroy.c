/*
 * SYSCALL_DEFINE1(io_destroy, aio_context_t, ctx)
 */
#include "objects.h"
#include "sanitise.h"

static void sanitise_io_destroy(struct syscallrecord *rec)
{
	unsigned long ctx;

	/*
	 * Precondition: ctx (a1) must be a live aio_context_t the kernel has
	 * on hand or io_destroy short-circuits with -EINVAL inside
	 * lookup_ioctx() before the kioctx teardown / free path runs.
	 * gen_arg_aio_ctx returns 0 (or 1/8 of the time a raw rand64) until
	 * a real io_setup has published into OBJ_AIO_CTX, so on the very
	 * first call in a child io_destroy never reaches the kernel's
	 * productive teardown path.
	 *
	 * io_destroy is seed-then-destroy: a successful call removes the
	 * ctx from the kernel's per-mm aio context table.  Seed ONLY when
	 * the pool is empty so we tear down a freshly minted ctx rather
	 * than draining a live ctx the gen_arg_aio_ctx rotation (and
	 * sibling io_submit / io_pgetevents / io_cancel calls) would still
	 * like to use.  When the pool is non-empty, leave rec->a1 to the
	 * generator -- it picks a real pool entry most of the time and
	 * still keeps the 1/8 raw rand64 path for -EINVAL coverage.
	 *
	 * A context the call takes down leaves the pool in
	 * post_io_destroy(), so the next AIO call seeds a live one.
	 */
	if (objects_pool_empty(OBJ_LOCAL, OBJ_AIO_CTX) == false)
		return;

	ctx = seed_aio_ctx_if_empty();
	if (ctx != 0)
		rec->a1 = ctx;
}

/*
 * A context io_destroy took down is dead for good: drop it from the pool,
 * or every later AIO call that draws it stops in lookup_ioctx().  The
 * head's destructor issues io_destroy() once more, which lookup_ioctx()
 * refuses now that the ring it reads the id from is unmapped.  The ctx is
 * the one the kernel was handed, shadowed at dispatch, so a sibling stomp
 * of the slot cannot steer the drop at a context still alive.
 */
static void post_io_destroy(struct syscallrecord *rec)
{
	struct objhead *head;
	struct object *obj;
	unsigned long ctx;
	unsigned int idx;

	if ((long) rec->retval != 0)
		return;

	ctx = get_arg_snapshot(rec, 1);
	head = get_objhead(OBJ_LOCAL, OBJ_AIO_CTX);
	for_each_obj(head, obj, idx) {
		/* A stray write can leave a slot naming no aio context. */
		if (!objpool_check(obj, OBJ_AIO_CTX))
			continue;
		if (obj->aioobj.ctx == ctx) {
			destroy_object(obj, OBJ_LOCAL, OBJ_AIO_CTX);
			break;
		}
	}
}

struct syscallentry syscall_io_destroy = {
	.name = "io_destroy",
	.num_args = 1,
	.argtype = { [0] = ARG_AIO_CTX },
	.argname = { [0] = "ctx" },
	.rettype = RET_ZERO_SUCCESS,
	.group = GROUP_VFS_IO,
	.sanitise = sanitise_io_destroy,
	.post = post_io_destroy,
	/* ctx (a1), which chain substitution can rewrite after the
	 * sanitiser, names the context the post handler drops. */
	.arg_snapshot_mask = (1u << 0),
	.flags = REEXEC_SANITISE_OK,
};
