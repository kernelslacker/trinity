# childops/fs/ — Filesystem Childops

## Files
- `procfs-writer` — proc/sys/debugfs write surfaces behind an allow/deny
  ruleset; the deny rules are suffix-matched and the allow rules are prefix-
  matched, so an allow prefix can shadow a deny suffix (the
  `procfs-writer-allow-deny-overlap` check-static gate pins those overlaps).
  Discovery's walks refuse symlinks, except the device links directly under
  `/sys/class/<class>/`, each directory entered once.  In a root run,
  whose children drop to nobody before they write, discovery admits only
  what nobody could write by its mode bits, besides the per-task files and
  the net sysctls, which a userns-lane child writes in its own netns.  A
  non-root run's children keep its uid, which owns the files systemd
  delegates in user@UID.service, so the cgroup files that set something
  for a whole subtree (cgroup.kill/freeze/type/pressure, memory.oom.group,
  memory.reclaim, the controllers' limits, protections and weights) are
  denied by full name wherever the walk finds them.
- `inode-spewer` — creates and destroys inodes fast, in
  `trinity-inodes-<pid>/` under `trinity_tmpdir_abs()` (not the system
  `/tmp` tmpfs, which would eat host memory and persist across runs), to
  stress inode and dentry allocation, directory hash growth, extent
  allocation and the unlink path, orphan inodes included.  Everything
  below the directory is made and unlinked relative to a held fd, which is
  used only while it still names the directory it opened.  The dir is
  drained by the child's exit and by the parent's reap of it; one a
  quarantined slot or a dead parent left is drained at the next start by
  `sweep_dead_pid_scratch_dirs()`, as io_uring_churn's `trinity-iouring-<pid>/`
  is.
- `xattr-thrash` — set/get/remove/list churn against the inodes of the
  `trinity-testfile` pool through private fds, so concurrent children
  contend on the same per-inode xattr lists and the xattr slab sees the
  pressure the random syscall path (mostly -ENOTSUP name/path draws) never
  applies.
