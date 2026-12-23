#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "deferred-free.h"
#include "exit.h"
#include "fd.h"
#include "files.h"
#include "objects.h"
#include "pathnames.h"
#include "random.h"
#include "rnd.h"
#include "shm.h"
#include "syscalls/syscalls.h"
#include "utils.h"

/*
 * open(), then fdopen() for the stream, as fopen() takes no O_NOFOLLOW.
 * @flags are open()'s, the access mode among them picking the stream's.
 */
int open_with_fopen(const char *filename, int flags)
{
	FILE *file;
	int fd;
	char mode[3] = "";

	switch (flags & O_ACCMODE) {
	case O_RDONLY:  mode[0] = 'r';
			mode[1] = 0;
			break;
	case O_WRONLY:  mode[0] = 'w';
			mode[1] = 0;
			break;
	case O_RDWR:    mode[0] = 'w';
			mode[1] = '+';
			mode[2] = 0;
			break;
	}

	fd = open(filename, flags, 0666);
	if (fd < 0)
		return -1;
	file = fdopen(fd, mode);
	if (file == NULL) {
		close(fd);
		return -1;
	}
	fd = dup(fileno(file));
	fclose(file);

	return fd;
}

static int open_file(struct object *obj, const char *filename, int flags)
{
	int fd;
	int tries = 0;
	int randflags = 0;

	obj->fileobj.filename = filename;
	obj->fileobj.pagecache_backed = false;
	obj->fileobj.is_setuid = false;
	obj->fileobj.fopened = false;
	obj->fileobj.fcntl_flags = 0;

	/* OR in some random flags. */
retry_flags:

	randflags = get_o_flags();
	obj->fileobj.flags = flags | randflags;
	fd = open(filename, flags | randflags | O_NONBLOCK, 0666);

	if (fd < 0) {
		/*
		 * if we failed to open the file, retry with different flags.
		 * we should eventually succeed, but set an arbitary upper limit of
		 * 50 tries before just giving up.
		 */
		tries++;
		if (tries == 50) {
			output(2, "Couldn't open %s : %s\n", filename, strerror(errno));
			return fd;
		}
		if (__atomic_load_n(&shm->exit_reason, __ATOMIC_RELAXED) != STILL_RUNNING)
			return -1;
		goto retry_flags;
	}

	return fd;
}

static void filefd_dump(struct object *obj, enum obj_scope scope)
{
	struct fileobj *fo = &obj->fileobj;

	output(2, "file fd:%d filename:%s flags:%x fopened:%d fcntl_flags:%x scope:%d\n",
		fo->fd, fo->filename, fo->flags, fo->fopened, fo->fcntl_flags, scope);
}

/*
 * Per-pool provider: open files from a specific pathname pool.
 */
int open_pool_files(unsigned int pool_id, enum objecttype objtype)
{
	struct objhead *head;
	unsigned int i, nr_to_open, pool_count;

	head = get_objhead(OBJ_GLOBAL, objtype);
	head->destroy = &close_fd_destructor;
	head->dump = &filefd_dump;

	generate_filelist();

	pool_count = get_pool_file_count(pool_id);
	if (pool_count == 0)
		return false;

	nr_to_open = min(pool_count, NR_FILE_FDS / 3);

	if (fileindex == NULL)	/* this can happen if we ctrl-c'd */
		return false;

	for (i = 0; i < nr_to_open; i++) {
		struct stat sb;
		const char *filename;
		struct object *obj;
		unsigned int attempts = 0;
		int fd = -1;
		int flags;

		obj = alloc_object();
		if (obj == NULL)
			break;

		do {
			int ret;

			filename = get_filename_for_pool(pool_id);
			if (filename == NULL)
				break;

			ret = lstat(filename, &sb);
			if (ret == -1)
				continue;

			flags = check_stat_file(&sb);
			if (flags == -1)
				continue;

			fd = open_file(obj, filename, flags);
		} while (fd == -1 && ++attempts < 64);

		if (fd == -1) {
			tracked_free_now(obj);
			break;
		}

		obj->fileobj.fd = fd;
		add_object(obj, OBJ_GLOBAL, objtype);

		/* convert O_ open flags to mmap prot flags */
		switch (flags) {
		case O_RDONLY:
			flags = PROT_READ;
			break;
		case O_WRONLY:
			flags = PROT_WRITE;
			break;
		case O_RDWR:
			flags = PROT_READ|PROT_WRITE;
			break;
		default:
			break;
		}

		mmap_fd(fd, filename, sb.st_size, flags, OBJ_MMAP_FILE);
	}
	return true;
}

int get_rand_pool_fd(enum objecttype objtype)
{
	if (objects_empty(objtype) == true)
		return -1;

	/*
	 * Shared helper for procfs/sysfs/devfs (and any other file-pool
	 * fd_provider whose .get points at this function); covers all
	 * three providers with a single wireup.
	 */
	for (int i = 0; i < 1000; i++) {
		struct object *obj;
		int fd;

		obj = get_random_object(objtype, OBJ_GLOBAL);
		if (!objpool_check(obj, objtype))
			continue;

		fd = obj->fileobj.fd;
		if (fd < 0)
			continue;

		return fd;
	}

	return -1;
}

/* The block size of the filesystems most pool files sit on. */
#define FILE_OFFSET_ALIGN	4096ULL

/*
 * An offset for a call that moves the bytes of @fd at it or shifts the
 * extents there: seven times in eight, for a regular file with something
 * in it, a block-aligned one inside the file, as copy_file_range() copies
 * nothing from past the end of its source (generic_copy_file_checks())
 * and COLLAPSE_RANGE and INSERT_RANGE want one below i_size; else one
 * anywhere in the first GiB, which keeps the past-EOF paths drawn.
 */
loff_t rand_file_offset(int fd)
{
	struct stat st;
	uint64_t blocks;

	if (ONE_IN(8) || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
	    st.st_size <= 0)
		return (loff_t) RAND_RANGE(0ULL, 1ULL << 30);

	/* A file shorter than a block has the one aligned offset, 0. */
	blocks = (uint64_t) st.st_size / FILE_OFFSET_ALIGN;
	if (blocks == 0)
		return 0;
	return (loff_t) (rnd_modulo_u64(blocks) * FILE_OFFSET_ALIGN);
}
