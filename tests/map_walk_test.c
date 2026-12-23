/*
 * Self-check for the extent a walk of a pooled mapping may touch
 * (map_walk_size(), mm/fault-read.c): a file-backed mapping starts offset
 * bytes into its file, so after a truncate it is cut to what the file
 * still holds past that, and to nothing once the file ends at or before
 * the offset or the fd names another inode than the one mapped.  The read
 * walker, random_map_readfn(), takes no SIGBUS on a mapping whose file was
 * cut below its end.
 */

#include <fcntl.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "arch.h"		/* page_size */
#include "debug.h"		/* BUG */
#include "maps.h"
#include "shm.h"
#include "utils.h"		/* waitpid_eintr */

static char scratch[] = "/tmp/trinity-map-walk-test.XXXXXX";
static char other[] = "/tmp/trinity-map-walk-other.XXXXXX";

/* A file of four pages, mapped two pages in for two pages, the way
 * mmap_fd() records an entry. */
static void map_at_offset(struct map *m, int fd)
{
	struct stat st;

	if (ftruncate(fd, 4 * page_size) != 0 || fstat(fd, &st) != 0)
		BUG("map walk: cannot size the scratch file");
	memset(m, 0, sizeof(*m));
	m->ptr = mmap(NULL, 2 * page_size, PROT_READ, MAP_SHARED, fd,
		      2 * page_size);
	if (m->ptr == MAP_FAILED)
		BUG("map walk: cannot map the scratch file");
	m->size = 2 * page_size;
	m->tracked_size = m->size;
	m->prot = PROT_READ;
	m->fd = fd;
	m->type = MMAPED_FILE;
	m->offset = 2 * page_size;
	m->dev = st.st_dev;
	m->ino = st.st_ino;
}

static void walk_extent_follows_the_file(void)
{
	struct map m;
	int fd, ofd;

	fd = mkstemp(scratch);
	ofd = mkstemp(other);
	if (fd < 0 || ofd < 0 || ftruncate(ofd, 64 * page_size) != 0)
		BUG("map walk: cannot make the scratch files");
	map_at_offset(&m, fd);

	if (map_walk_size(&m) != 2 * page_size)
		BUG("map walk: a mapping its file backs whole was cut");
	if (ftruncate(fd, 3 * page_size) != 0)
		BUG("map walk: cannot cut the scratch file");
	if (map_walk_size(&m) != page_size)
		BUG("map walk: a cut file's mapping was not held to the bytes past its offset");
	if (ftruncate(fd, 2 * page_size) != 0)
		BUG("map walk: cannot cut the scratch file");
	if (map_walk_size(&m) != 0)
		BUG("map walk: a mapping wholly past its file's end kept an extent");
	if (ftruncate(fd, page_size) != 0)
		BUG("map walk: cannot cut the scratch file");
	if (map_walk_size(&m) != 0)
		BUG("map walk: a mapping whose offset lies past its file's end kept an extent");

	if (ftruncate(fd, 4 * page_size) != 0 || dup2(ofd, fd) != fd)
		BUG("map walk: cannot reuse the mapping's fd");
	if (map_walk_size(&m) != 0)
		BUG("map walk: a mapping whose fd names another inode kept an extent");

	m.type = CHILD_ANON;
	m.fd = -1;
	if (map_walk_size(&m) != 2 * page_size)
		BUG("map walk: an anonymous mapping was cut");

	munmap(m.ptr, 2 * page_size);
	close(fd);
	close(ofd);
	unlink(scratch);
	unlink(other);
}

/* A walk after the file was cut to one page past the mapping's offset,
 * repeated: none takes the SIGBUS of the page past the file's end. */
static void read_walk_stays_inside(void)
{
	unsigned long before = shm->stats.diag.read_walk_aborted;
	unsigned int i;
	struct map m;
	int fd;

	memcpy(scratch + sizeof(scratch) - 7, "XXXXXX", 6);
	fd = mkstemp(scratch);
	if (fd < 0)
		BUG("map walk: cannot make the scratch file");
	map_at_offset(&m, fd);
	if (ftruncate(fd, 3 * page_size) != 0)
		BUG("map walk: cannot cut the scratch file");
	for (i = 0; i < 64; i++)
		random_map_readfn(&m);
	munmap(m.ptr, 2 * page_size);
	close(fd);
	unlink(scratch);
	_exit(shm->stats.diag.read_walk_aborted != before);
}

void map_walk_self_check(void);
void map_walk_self_check(void)
{
	int status;
	pid_t pid;

	walk_extent_follows_the_file();

	/* A walk that strays takes a real SIGBUS, which its guard should
	 * catch: run it in a task of its own all the same. */
	pid = fork();
	if (pid < 0)
		BUG("map walk: cannot fork");
	if (pid == 0)
		read_walk_stays_inside();
	if (waitpid_eintr(pid, &status, 0) != pid || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0)
		BUG("map walk: a read walk ran past the end of a cut file");
}
