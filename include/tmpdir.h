#pragma once

#include <sys/types.h>

const char *trinity_tmpdir_abs(void);
void change_tmp_dir(void);
const char *make_scratch_dir(const char *path);
void cleanup_pid_scratch_dir(const char *prefix, pid_t pid);
void sweep_dead_pid_dirs(const char *prefix);
void sweep_dead_pid_scratch_dirs(const char *prefix);

/*
 * The per-pid scratch dirs the childops that fill one with files name,
 * PREFIX<pid>, for sweep_dead_pid_scratch_dirs() at the next start.
 */
#define INODE_SPEWER_DIR_PREFIX	"trinity-inodes-"
#define IOU_CHURN_DIR_PREFIX	"trinity-iouring-"
