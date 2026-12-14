#pragma once

#include <sys/types.h>

const char *trinity_tmpdir_abs(void);
void change_tmp_dir(void);
const char *make_scratch_dir(const char *path);
void cleanup_pid_scratch_dir(const char *prefix, pid_t pid);
void sweep_dead_pid_dirs(const char *prefix);
