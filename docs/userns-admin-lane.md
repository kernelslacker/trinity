# Design Note: Userns-Scoped Admin Lane

## Background

The audit in `docs/ns-capable-audit.md` classifies every admin-gated surface
into three classes based on the kernel-side capability gate:

- **Class 1** (`capable(CAP_*)`, 40 entries) — routes to
  `ns_capable(&init_user_ns, cap)` at task level.  Permanently dead under
  capset-to-empty because the child holds no capabilities in `init_user_ns`.

- **Class 2** (`ns_capable(obj->user_ns, CAP_*)` where *obj* is
  child-creatable, 186 entries) — the resolved `user_ns` is the owner of the
  object, not `init_user_ns`.  Structurally reachable when the child is the
  owner of the object's enclosing namespace.

- **Class 3** (`ns_capable(&init_user_ns, ...)` or object always host-owned,
  261 entries) — dead, equivalent to class 1 for the same reason.

The two subtypes of class-2 surfaces that are first-in-line for the unlock are:

| Gate | Representative surfaces | Required namespaces |
|---|---|---|
| `GENL_UNS_ADMIN_PERM` → `ns_capable(net->user_ns, CAP_NET_ADMIN)` | batadv (15 cmds), ovs (14 cmds), l2tp (8 cmds), tipc (12 cmds), mptcp_pm (9 cmds), ethtool (25 cmds), wireguard (2 cmds), nl80211 (96 cmds), netdev BIND_RX | CLONE_NEWUSER + CLONE_NEWNET |
| `ns_capable(sb->s_user_ns, CAP_SYS_ADMIN)` | FIFREEZE, FITHAW | CLONE_NEWUSER + CLONE_NEWNS + child-owned mount |

Class-3 surfaces (`GENL_ADMIN_PERM`) route through `netlink_capable()` which
always resolves to `&init_user_ns` — these are **not** unlockable by this lane.
See `docs/ns-capable-audit.md` for the full gate-taxonomy table.

---

## Unlock Mechanism

### Network-namespace surfaces (GENL_UNS_ADMIN_PERM)

`GENL_UNS_ADMIN_PERM` resolves via `netlink_ns_capable(skb, net->user_ns, cap)`
where `net = genl_info_net(info)` — the network namespace of the sending
socket.  The kernel looks up `net->user_ns`, not `init_user_ns`.

Unlock sequence for the child:

```
unshare(CLONE_NEWUSER | CLONE_NEWNET)
write /proc/self/uid_map: "0 <host-uid> 1"
write /proc/self/setgroups: "deny"
write /proc/self/gid_map: "0 <host-gid> 1"
```

After the write, the child's new user namespace is identity-mapped and the
child is uid 0 *inside that namespace*.  By userns semantics
(`ns_capable(ns, cap)` returns true when `task_ns_capable(task, ns, cap)` is
satisfied and the task's effective user namespace is `ns` or an ancestor), the
child holds a full capability set inside its own user namespace.  Any socket
opened in this child now has `sock_net(sk)->user_ns` pointing at the child's
user namespace — every `GENL_UNS_ADMIN_PERM` command sent on that socket
passes the gate.

The sockets a sanitiser draws from the socket pool were opened by the parent,
in its netns, before the fork, and the gate refuses every admin command sent
on them.  `lane_netlink_socketinfo()` (`fds/sockets-lane.c`) therefore sends a
lane child's netlink, seven draws in eight, on a socket of the drawn protocol
that the child opened in the lane's netns and keeps in its `OBJ_LOCAL` pool,
opening another once the pool retires it.  A dup of one of the parent's
sockets also joins that pool, under the parent's triplet, so the child knows
its own socket by the slot version it was pooled with.  The eighth draw keeps
the parent's socket, for the refused path and the parent netns's devices.
Protocols whose kernel socket exists in `init_net` alone (connector, iSCSI,
SCSI transport, SELinux) keep it always: a socket in the lane's netns has no
kernel peer to send to.

The new netns starts with lo down, so right after the unshare the lane brings
it up and gives it 127.0.0.1/8 and ::1/128 (`setup_private_net()`, the
parent's own provisioning at startup), with the capabilities the new user
namespace grants.  The sockets the child opens afterwards have a loopback to
meet over; the parent's pooled sockets, in the parent's netns, are still out
of their reach.  Those capabilities also let a fuzzed `unshare(CLONE_NEWNET)`
succeed with that flag alone, moving the child into yet another netns with lo
down; `post_unshare()` brings that one up too.

### Mount-namespace surfaces (FIFREEZE / FITHAW)

`FIFREEZE` and `FITHAW` call `ns_capable(sb->s_user_ns, CAP_SYS_ADMIN)` where
`sb` is the superblock of the frozen filesystem.  `sb->s_user_ns` is set at
mount time to the `user_ns` of the mount namespace in which the filesystem was
mounted.

Unlock sequence:

```
unshare(CLONE_NEWUSER | CLONE_NEWNS)
write uid_map / setgroups / gid_map (identity map)
mount("tmpfs", <path>, "tmpfs", 0, NULL)   /* inside the new mntns */
open(<path>); ioctl(fd, FIFREEZE)
```

The tmpfs `sb->s_user_ns` is set to the child's user namespace at mount time.
`ns_capable(sb->s_user_ns, CAP_SYS_ADMIN)` is satisfied by the child in its
own user namespace.

**FIFREEZE safety constraint**: the child must freeze only its own privately
mounted tmpfs, never a host filesystem.  If the child holds a file descriptor
to a host-mounted filesystem (e.g. opened before the mntns unshare), the ioctl
could freeze the host fs even after the unshare.  The lane must restrict the
target fd to those created inside the private mntns — either by opening the
mount point after the `mount()` call, or by verifying `sb->s_user_ns` matches
the expected userns before issuing the ioctl.  Accidental cross-mount freezes
are the principal hazard for this surface and must be audited before any
FIFREEZE childop opts in.

---

## Safety Constraints

### 1. Gate on max_user_namespaces > 0

Many hardened distro configurations set `user.max_user_namespaces=0` or
`kernel.unprivileged_userns_clone=0`.  Under those policies `unshare(CLONE_NEWUSER)`
returns `EPERM`.  The lane must read `/proc/sys/user/max_user_namespaces` once
at child setup time (or detect `EPERM` from the first `unshare` attempt) and
latch a `no_userns_lane` flag in shared memory.  All subsequent children short-
circuit without attempting the unshare.  A silently-`EPERM` lane is the exact
failure mode documented in `docs/ns-capable-audit.md` — the lane must not
introduce it at a different abstraction level.

### 2. Cap-drop is load-bearing; the lane MUST NOT grant host caps

The capset-to-empty drop in `init_child_setup_sandbox()` is the foundation of
the cap-drop oracle (`child/child-capdrop-oracle.c`).  The oracle fires periodic
probes (`bpf(BPF_PROG_LOAD, KPROBE)`, `mount()`, `setsockopt(SO_RCVBUFFORCE)`,
`capget` read-back) that are designed to fail on a correctly-sandboxed child
and alarm on success.

The userns-admin lane does **not** hand the child `CAP_SYS_ADMIN` on the host.
The mechanism, in the order `init_child_setup_sandbox()` runs it:

```
capset(empty)                         /* no caps left in init_user_ns */
capture cap-drop oracle ns anchors    /* names the pre-lane namespaces */
unshare(CLONE_NEWUSER|CLONE_NEWNET|CLONE_NEWNS)   /* new userns + new netns + new mount ns */
bring lo up                           /* setup_private_net() */
write uid_map / setgroups / gid_map   /* identity map */
```

The order is load-bearing.  `create_user_ns()` gives the task a full
capability set in the *new* user namespace whatever it held before, so
unsharing after `capset(empty)` leaves the child with zero capabilities in
`init_user_ns` while it holds a full set *in its own user namespace*:
`capable()` (which checks `init_user_ns`) still returns false and
`ns_capable(child_userns, cap)` returns true.  Unsharing before the drop
would let `capset(empty)` strip the fresh caps as well, and every
`ns_capable()` gate would answer `-EPERM`.

How the oracle probes see a lane-active child:

- The `bpf(BPF_PROG_LOAD, KPROBE)` probe is unconditional and still fails:
  the gate calls `capable(CAP_SYS_ADMIN)` → `ns_capable(&init_user_ns, ...)`
  → false (no caps in `init_user_ns`).
- The `mount()` probe is skipped once the lane has moved the child's
  mount namespace: its anchor, captured before the lane, no longer
  matches, and `may_mount()` legitimately holds inside the lane's
  mount namespace, which the child's own user namespace owns.
- The `SO_RCVBUFFORCE` probe opens its socket at probe time, inside the
  lane's netns, and still expects `EPERM`: `sock_setsockopt()` gates
  `SO_RCVBUFFORCE` on `sockopt_capable()`, which is `capable()` — the
  init user namespace — never `ns_capable()` on the socket's netns, so
  the child holds nothing the gate accepts in any namespace it can
  reach, lane or not. Success is the anomaly, as with the `bpf` probe.

`capdrop_oracle_capture_init_ns_anchors()` runs right after the drop and
before the lane, so the anchors record the namespaces the drop was applied
in, not the lane's.  The capget and mount probes compare against them
and are skipped once the child has legitimately moved out of those
namespaces.  The lane's own move skips the capget probe (the user namespace
no longer matches); the `bpf` and net_admin probes are ungated, since
their gates pin to the init user namespace.

### 3. Preventing cross-contamination between the host-cap and userns-cap lanes

The two privilege lanes must not interfere:

- Children that **do not** have `userns_admin_lane` set run the existing
  sandbox unmodified — no unshare beyond the existing mnt/net/ipc/io random
  set, no uid_map write.  The cap-drop oracle behaves identically to today.

- Children that **do** have `userns_admin_lane` set run the extended sandbox
  (unshare of user, net and mount namespaces + map write) after the
  cap-drop.  These children are structurally separated from the host-cap
  surface: after `capset(empty)` they cannot reach class-1 or class-3
  surfaces any more than an unextended child can.  The ns_capable-gated
  surfaces are reachable inside the child's private namespaces; they
  are not reachable from the host perspective.  The mount namespace
  copy is owned by the child's user namespace, which is what makes
  `may_mount()` hold inside it: `mount()` and `move_mount()` on
  sacrificial targets succeed there for the first time, and a
  privately mounted tmpfs there unlocks `FIFREEZE` / `FITHAW`.  It
  does not make `NS_MNT_GET_NEXT` / `NS_MNT_GET_PREV` steps
  returnable: `ns_ioctl()` gates both on `may_see_all_namespaces()`
  — the initial pid namespace plus `CAP_SYS_ADMIN` in `init_user_ns`
  — before the mount-namespace walk runs, so the steps stay `-EPERM`
  for a lane child as for any other.  The mount namespace stays for
  the `mount()` / `move_mount()` and `FIFREEZE` coverage, at the cost
  of a lane child stranding itself with a fuzzed `chroot()` / remount;
  the per-pid bug log survives that through the parked tmpdir fd.

- The opt-in flag on `struct syscallentry` is the sole control point.
  `sendmsg` sets it: its sanitiser is the only one that builds
  structured netlink messages, which a lane child sends on sockets of
  its own (see the unlock mechanism above), and the lane decision walks
  the run's whole active set, so the flag engages the lane for every
  child of a run with `sendmsg` active.  Keeping host-netns children
  alongside lane children (a per-child coin) was decided against: every
  child runs in the private netns, which holds only lo, brought up by the
  lane.  No childop sets the flag until it has been audited to confirm it
  does not leak userns credentials back into host-scoped objects.

---

## Surface Ordering — First Customer

**First customer: GENL_UNS_ADMIN_PERM network surfaces.**

These are the lowest-friction starting point:

- `unshare(CLONE_NEWUSER|CLONE_NEWNET|CLONE_NEWNS)` plus an identity uid/gid
  map write is the complete setup; no secondary mounts, no filesystem
  teardown.
- The gate resolves `net->user_ns` from the sending socket's netns, which is
  guaranteed to be the child's private netns after the unshare.  There is no
  ambiguity about which `user_ns` the kernel will use.
- The cap-drop oracle needs no adjustment: the `SO_RCVBUFFORCE` probe
  keeps its `EPERM` expectation under the lane (described above), the
  `bpf` probe keeps its `init_user_ns` expectation, and the `mount`
  and `capget` probes are skipped once the lane has moved their anchor
  namespaces.
- Failure modes are limited: the child either gets `EPERM` (userns disabled,
  handled by the latch) or successfully enters the lane and fuzzes genl write
  cmds.

Specifically, within the `GENL_UNS_ADMIN_PERM` group, the **batadv** and
**l2tp** genl families are the first opt-in candidates: both have small,
well-understood cmd sets (15 and 8 cmds respectively) and their handlers
operate entirely within the child's private netns without touching host
routing tables.  nl80211 (96 cmds) is the largest surface but requires
a mac80211 virtual PHY in the private netns — a pre-condition that needs its
own childop setup; it follows after the simpler families are confirmed working.

**Second customer: FIFREEZE / FITHAW.**

These are more interesting from a VFS/superblock perspective but require the
additional constraint audit (stray-mount safety) described in the safety
section above.  The childop must open the target fd strictly inside the private
mntns, restrict the frozen fs to a freshly-mounted tmpfs, and verify the
ioctl's file argument was not opened before the namespace transition.

---

## Implementation Shape (Phase 2 scaffolding)

The scaffold adds:

1. `bool userns_admin_lane` field on `struct syscallentry` (default `false`;
   set only by `sendmsg`).

2. A helper `maybe_enter_userns_admin_lane()` in `child/child-init-sandbox.c`
   that:
   - reads the `no_userns_lane` latch from shared memory; returns immediately
     if set.
   - reads `/proc/sys/user/max_user_namespaces`; if the value is `<= 0` or
     unreadable, sets the latch and returns.
   - calls `unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS)`.
   - writes uid_map, setgroups, gid_map for an identity map.
   - on `EPERM` from the unshare: sets the `no_userns_lane` latch and returns.
   - once the maps are written, calls `reprobe_eperm_pf_families()` to open
     again, in the netns the child owns, the socket families the parent's
     pool build latched into `no_domains[]` with every `socket()` failing
     `EPERM` (PF_PACKET, PF_KEY and PF_XDP for a run that is not root),
     and clears the child's own entry for each that opens.

3. The call site in `init_child_setup_sandbox()` is placed **after** the
   existing mnt/ipc/io/net random unshare block, the `capset(empty)` drop
   and `capdrop_oracle_capture_init_ns_anchors()`, so the anchors name the
   namespaces the drop was applied in rather than the lane's.

4. The caller engages the helper only when `find_userns_lane_entry()` finds
   an active syscall entry with `userns_admin_lane` set.  It walks
   `shm->active_syscalls[]` because `child->active_syscalls` is not assigned
   yet at sandbox time.  No entry sets the flag today, so the helper is a
   no-op for all current runs.
