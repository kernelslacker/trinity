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
