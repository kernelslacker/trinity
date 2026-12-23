#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# setup-fault-injectors.sh — privileged pre-run helper for trinity fault injection
#
# Must be run as root (CAP_SYS_RESOURCE required for proc_fault_inject_write(),
# CAP_DAC_OVERRIDE required for chmod on /proc/lockdep_stats).
#
# Arms the six compiled-in fault injectors with correct per-context
# scoping, relaxes /proc/lockdep_stats readability, and emits a world-readable
# machine-readable state file that run-trinity.sh can consume without privilege.
#
# USAGE:
#   sudo scripts/setup-fault-injectors.sh [OPTIONS]
#
# OPTIONS:
#   --pid PID       Write make-it-fail=1 to /proc/PID/make-it-fail so all
#                   tasks forked from PID inherit it (scopes injection to the
#                   trinity process tree only).  Typically called again with
#                   the PID of the run-trinity.sh process after it starts.
#   --prob N        Fault probability 1-100 (default: ${TRINITY_FAULT_PROB:-2})
#   --netdev IFACE  Network interface for fail_skb_realloc devname filter
#                   (default: $TRINITY_NETDEV or the first dummy or veth
#                   interface; any other link kind, a bond or a bridge
#                   included, is never picked, so name one here to use it)
#   --state FILE    State file path (default: /run/trinity/fault-injectors.state)
#   --dry-run       Print what would be written; do not write anything
#   -h, --help      Show this message
#
# SCOPING:
#   failslab:                    task-filter=1 + ignore-gfp-wait=0
#   fail_page_alloc:             task-filter=1 + ignore-gfp-wait=0 + ignore-gfp-highmem=0
#   fail_usercopy, fail_futex:  task-filter=1
#   fail_sunrpc:                task-filter=1, which leaves it CLIENT-ONLY:
#                               fail_task() wants current->make_it_fail, which
#                               no kthread or workqueue worker inherits, so
#                               the server disconnect in svc_process() and the
#                               deferral in cache_defer_immediately(), both
#                               run by nfsd threads, never fire; only a client
#                               transmit (xprt_request_transmit(),
#                               xprt_end_transmit()) that runs synchronously in
#                               a make_it_fail task can
#   fail_skb_realloc:           devname=IFACE   (task-filter FATAL:
#                               softirq/NAPI has in_task()=false, applying
#                               task-filter=1 silently disarms this injector;
#                               kernel sets filtered internally via devname_write)
#
# Every filter is read back before its injector gets a probability: one that
# did not take would leave the injector firing on every task, or every netdev,
# of the host, so that injector is skipped.
#
# INHERITANCE:
#   task->make_it_fail is copied through dup_task_struct() so writing 1 to the
#   trinity parent's /proc/<pid>/make-it-fail scopes injection to its entire
#   process tree without touching any other task on the host.

set -euo pipefail

STATE_FILE="/run/trinity/fault-injectors.state"
PROB="${TRINITY_FAULT_PROB:-2}"
TARGET_PID=""
NETDEV="${TRINITY_NETDEV:-}"
DRY_RUN=

usage() {
    sed -n '/^# USAGE:/,/^[^#]/p' "$0" | grep '^#' | sed 's/^# \{0,1\}//'
    exit "${1:-0}"
}

die() { echo "setup-fault-injectors: ERROR: $*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
while [[ $# -gt 0 ]]; do
    case "$1" in
        --pid)       TARGET_PID="$2"; shift 2 ;;
        --prob)      PROB="$2";       shift 2 ;;
        --netdev)    NETDEV="$2";     shift 2 ;;
        --state)     STATE_FILE="$2"; shift 2 ;;
        --dry-run)   DRY_RUN=1;       shift   ;;
        -h|--help)   usage 0 ;;
        *)           die "Unknown argument: $1 (try --help)" ;;
    esac
done

# ---------------------------------------------------------------------------
# Validate PROB
# ---------------------------------------------------------------------------
# Accept only integers in 1..100; reject non-numeric and out-of-range values.
# Both TRINITY_FAULT_PROB (env) and --prob N go through PROB; validate once
# after argument parsing so the same check covers both sources.
if ! [[ "${PROB}" =~ ^[1-9][0-9]*$ ]] || [[ 10#${PROB} -lt 1 ]] || [[ 10#${PROB} -gt 100 ]]; then # ^[1-9][0-9]*$ rejects leading zeros (08/007); 10# forces decimal in arithmetic
    die "invalid probability '${PROB}': must be an integer in 1..100 (set via --prob or TRINITY_FAULT_PROB)" # fast-fail: no state file written on invalid input; runner will report "has not run"
fi

# ---------------------------------------------------------------------------
# Privilege check
# ---------------------------------------------------------------------------
if [[ "${EUID:-$(id -u)}" -ne 0 ]] && [[ -z "${DRY_RUN}" ]]; then
    die "must be run as root (CAP_SYS_RESOURCE required for fault-inject attrs)"
fi

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
DEBUGFS=""
for _mnt in /sys/kernel/debug /debug; do
    if [[ -d "${_mnt}" ]] && mountpoint -q "${_mnt}" 2>/dev/null; then
        DEBUGFS="${_mnt}"
        break
    fi
done
# If not a mountpoint but the directory exists and is populated, use it anyway.
if [[ -z "${DEBUGFS}" ]] && [[ -d /sys/kernel/debug/failslab ]]; then
    DEBUGFS=/sys/kernel/debug
fi
[[ -n "${DEBUGFS}" ]] || die "debugfs not found or not mounted — cannot arm fault injectors"

# Returns non-zero when nothing was written, after saying why.  The callers
# whose attribute is only a tuning knob go on regardless; a filter goes
# through write_filter().
write_attr() {
    local file="$1" value="$2"
    if [[ -n "${DRY_RUN}" ]]; then
        echo "[dry-run] echo ${value} > ${file}"
        return 0
    fi
    if [[ ! -e "${file}" ]]; then
        echo "  SKIP (absent): ${file}" >&2
        return 1
    fi
    echo "${value}" > "${file}" || { echo "  WARN: failed to write ${value} to ${file}" >&2; return 1; }
}

# Write a filter attribute and read it back for equality.  A filter that did
# not take leaves its injector unscoped, firing on every task or netdev of
# the host, so the caller must not give the injector a probability.  The
# kernel prints a bool attribute as Y or N.  Under --dry-run nothing is
# written to read back.
write_filter() {
    local file="$1" value="$2" got
    write_attr "${file}" "${value}" || return 1
    if [[ -n "${DRY_RUN}" ]]; then
        return 0
    fi
    got=$(cat "${file}" 2>/dev/null) || return 1
    case "${got}" in
        Y|y) got=1 ;;
        N|n) got=0 ;;
    esac
    [[ "${got}" == "${value}" ]]
}

# The link kind (IFLA_INFO_KIND) of an interface when it is dummy or veth,
# nothing otherwise, as iproute2 prints it after the generic link attributes
# of `ip -d -o link show`, behind the backslash that parts the lines of the
# multi-line form.  Prints nothing, too, where ip(8) is missing.
netdev_kind() {
    ip -d -o link show dev "$1" 2>/dev/null |
        awk '{ for (i = 1; i < NF; i++)
                   if ($i ~ /\\$/ && ($(i + 1) == "dummy" || $(i + 1) == "veth")) {
                       print $(i + 1); exit } }'
}

# Resolve the network interface for fail_skb_realloc devname filter.
# The filter is load-bearing: without it the injector arms against every netdev
# on the host, including the real management interface.
# Returns the first dummy or veth interface, or empty string if none found.
# No device/driver link does not make an interface a throwaway one: a bond,
# a bridge, a VLAN, a team, a macvlan and a tunnel have none either, and the
# first of them in name order is often the one carrying the host's own
# traffic.  Set TRINITY_NETDEV or --netdev to force a specific interface.
resolve_netdev() {
    if [[ -n "${NETDEV}" ]]; then
        echo "${NETDEV}"; return
    fi
    local path iface
    for path in /sys/class/net/*; do
        [[ -e "${path}" ]] || continue
        iface="${path##*/}"
        [[ "${iface}" == "lo" ]] && continue
        if [[ -n "$(netdev_kind "${iface}")" ]]; then
            echo "${iface}"; return
        fi
    done
    echo ""
}

# ---------------------------------------------------------------------------
# Arm fault injectors
# ---------------------------------------------------------------------------
# Tracking: per-injector armed flags and aggregate count.  An injector is
# considered "armed" only when its debugfs directory exists AND a non-zero
# probability was successfully written (confirmed by read-back for failslab;
# analogous check applied to the remaining injectors).  Mere directory
# presence means "compiled in", not "armed" — the two are not the same.
_arm_count=0
_failslab_armed=0
_fail_page_alloc_armed=0
_fail_usercopy_armed=0
_fail_futex_armed=0
_fail_sunrpc_armed=0
_fail_skb_realloc_armed=0

echo "setup-fault-injectors: arming fault injectors (debugfs=${DEBUGFS}, prob=${PROB})"

# Read probability back from an injector directory and confirm it is non-zero.
# In --dry-run mode no writes occur; returns 0 (success) if the directory
# exists — indicating the injector is compiled in, not that it is armed.
# Returns 0 (success/present or armed) or 1 (absent/not armed).
confirm_prob_armed() {
    local dir="$1"
    if [[ -n "${DRY_RUN}" ]]; then
        [[ -d "${dir}" ]]
        return
    fi
    local val
    val=$(cat "${dir}/probability" 2>/dev/null || echo 0)
    [[ "${val}" -gt 0 ]] 2>/dev/null
}

# Common attributes applied to every injector before injector-specific ones.
# Order matters for fail_skb_realloc: devname BEFORE probability so
# the injector is never briefly armed without a device filter.
arm_common() {
    local d="${DEBUGFS}/$1" kv
    for kv in interval=1 times=-1 space=0 verbose=2; do
        write_attr "${d}/${kv%%=*}" "${kv#*=}" || true
    done
}

# Arm a task-filtered injector: the task filter first and read back, then
# the attributes it needs beyond the common ones (name value ...), the
# probability last.  Without a confirmed filter the probability stays as
# it was, for the injector would fire in every task of the host.  Returns 0
# when the injector holds a non-zero probability.
arm_task_filtered() {
    local inj="$1" d="${DEBUGFS}/$1"
    shift
    arm_common "${inj}"
    if ! write_filter "${d}/task-filter" 1; then
        echo "  ${inj}: WARN: task-filter did not take — skipping" >&2
        return 1
    fi
    while [[ $# -ge 2 ]]; do
        write_attr "${d}/$1" "$2" || true
        shift 2
    done
    write_attr "${d}/probability" "${PROB}" || true
    confirm_prob_armed "${d}"
}

# --- failslab ---------------------------------------------------------------
# GFP context: task.  Must clear ignore-gfp-wait (defaults 1 on most kernels,
# which skips every GFP_KERNEL alloc → near-zero effective injection rate).
_inj=failslab
if [[ -d "${DEBUGFS}/${_inj}" ]]; then
    echo "  ${_inj}: task-filter=1 ignore-gfp-wait=0 prob=${PROB}"
    # Confirm write succeeded by reading probability back.
    if arm_task_filtered "${_inj}" ignore-gfp-wait 0; then
        _failslab_armed=1
        _arm_count=$(( _arm_count + 1 ))
    fi
else
    echo "  ${_inj}: not present — skipping" >&2
fi

# --- fail_page_alloc ---------------------------------------------------------
# Disarm all four should_fail_alloc_page() short-circuits
# (mm/fail_page_alloc.c:30-38):
#   min-order=0        : kernel default 1 exempts order-0 allocs (line 30)
#   ignore-gfp-wait=0  : maps to ignore_gfp_reclaim; default 1 exempts
#                        GFP_RECLAIM/GFP_WAIT callers (line 38)
#   ignore-gfp-highmem=0: default true exempts __GFP_HIGHMEM allocs
#                        (line 35), silently dropping anonymous page-faults
#                        and page-cache fills on x86_64
#   __GFP_NOFAIL       : no trinity allocation path sets NOFAIL, so
#                        that check (line 32) needs no knob adjustment
_inj=fail_page_alloc
if [[ -d "${DEBUGFS}/${_inj}" ]]; then
    echo "  ${_inj}: task-filter=1 ignore-gfp-wait=0 ignore-gfp-highmem=0 prob=${PROB}"
    if arm_task_filtered "${_inj}" min-order 0 ignore-gfp-wait 0 ignore-gfp-highmem 0; then
        _fail_page_alloc_armed=1
        _arm_count=$(( _arm_count + 1 ))
    fi
else
    echo "  ${_inj}: not present — skipping" >&2
fi

# --- fail_usercopy -----------------------------------------------------------
_inj=fail_usercopy
if [[ -d "${DEBUGFS}/${_inj}" ]]; then
    echo "  ${_inj}: task-filter=1 prob=${PROB}"
    if arm_task_filtered "${_inj}"; then
        _fail_usercopy_armed=1
        _arm_count=$(( _arm_count + 1 ))
    fi
else
    echo "  ${_inj}: not present — skipping" >&2
fi

# --- fail_futex --------------------------------------------------------------
_inj=fail_futex
if [[ -d "${DEBUGFS}/${_inj}" ]]; then
    echo "  ${_inj}: task-filter=1 prob=${PROB}"
    if arm_task_filtered "${_inj}"; then
        _fail_futex_armed=1
        _arm_count=$(( _arm_count + 1 ))
    fi
else
    echo "  ${_inj}: not present — skipping" >&2
fi

# --- fail_sunrpc -------------------------------------------------------------
# Client-only.  The server disconnect in svc_process() and the deferral in
# cache_defer_immediately() run in nfsd threads, and fail_task()
# (lib/fault-inject.c) wants current->make_it_fail, which no kthread or
# workqueue worker inherits from trinity: kthreads satisfy in_task(), but not
# that.  Only a client transmit, xprt_request_transmit() or
# xprt_end_transmit(), running synchronously in a make_it_fail task can fire,
# so this is no way to fuzz an NFS server and it counts as armed for the
# client side alone.  Dropping the filter would reach the server paths, at
# the price of disconnecting every NFS mount on the host.
_inj=fail_sunrpc
if [[ -d "${DEBUGFS}/${_inj}" ]]; then
    echo "  ${_inj}: task-filter=1 prob=${PROB}  [client transmit only; nfsd paths never fire]"
    if arm_task_filtered "${_inj}"; then
        _fail_sunrpc_armed=1
        _arm_count=$(( _arm_count + 1 ))
    fi
else
    echo "  ${_inj}: not present — skipping" >&2
fi

# --- fail_skb_realloc --------------------------------------------------------
# Runs in softirq/NAPI context: in_task()=false.  Applying task-filter=1
# would silently disarm the injector (lib/fault-inject.c short-circuits on
# task_filter when !in_task()).  Use devname scoping ONLY.
# devname MUST be written BEFORE probability or the injector
# arms briefly against every netdev on the host.
# The kernel sets filtered internally via devname_write(); there is no
# userspace-writable filtered file in debugfs.
# Returns 0 when the injector holds a non-zero probability.
arm_skb_realloc() {
    local inj=fail_skb_realloc d netdev cur_prob
    d="${DEBUGFS}/${inj}"
    netdev=$(resolve_netdev)
    if [[ -z "${netdev}" ]]; then
        echo "  ${inj}: WARN: no dummy or veth network interface found — skipping (set TRINITY_NETDEV or --netdev)" >&2
        return 1
    fi
    echo "  ${inj}: devname=${netdev} prob=${PROB}  [NO task-filter: softirq context; filtered set by kernel via devname]"
    arm_common "${inj}"
    # devname_write() calls reset_settings() which clears 'filtered'
    # before copying the new interface name; between the clear and the
    # restore, should_fail_net_realloc_skb() runs with no filter active.
    # On a fresh arm probability is 0 so the window is harmless.  On a
    # re-arm probability is already live, so the devname write itself
    # opens a window against every netdev on the host including the
    # SSH management NIC.  Zero probability before touching devname so
    # the reset_settings() race is always benign, then restore it after
    # the devname readback confirms the filter is live.
    if [[ -z "${DRY_RUN}" ]]; then
        cur_prob=$(cat "${d}/probability" 2>/dev/null || echo 0)
        if [[ "${cur_prob}" -gt 0 ]] 2>/dev/null &&
           ! write_attr "${d}/probability" 0; then
            echo "  ${inj}: WARN: could not zero the live probability — skipping" >&2
            return 1
        fi
    fi
    # Device filter BEFORE probability — order is load-bearing.  Confirm
    # devname holds the name written, not merely some name, before arming
    # probability.  Under --dry-run write_filter writes nothing and answers
    # yes (same policy as confirm_prob_armed(): the injector is compiled in).
    if ! write_filter "${d}/devname" "${netdev}"; then
        echo "  ${inj}: WARN: devname write did not take — skipping" >&2
        return 1
    fi
    write_attr "${d}/probability" "${PROB}" || true
    confirm_prob_armed "${d}"
}

_inj=fail_skb_realloc
if [[ -d "${DEBUGFS}/${_inj}" ]]; then
    if arm_skb_realloc; then
        _fail_skb_realloc_armed=1
        _arm_count=$(( _arm_count + 1 ))
    fi
else
    echo "  ${_inj}: not present — skipping" >&2
fi

# ---------------------------------------------------------------------------
# make-it-fail: scope injection to the trinity process tree
# ---------------------------------------------------------------------------
# task->make_it_fail is copied through dup_task_struct(); writing 1 here
# and then forking run-trinity.sh (or having run-trinity.sh call this with
# its own PID) scopes all task-filtered injectors to the trinity subtree only.
make_it_fail_pid=""
if [[ -n "${TARGET_PID}" ]]; then
    _mif="/proc/${TARGET_PID}/make-it-fail"
    if [[ -e "${_mif}" ]]; then
        echo "setup-fault-injectors: arming make-it-fail for PID ${TARGET_PID}"
        # Recorded only once it reads back as 1: the state file's pid is
        # what teardown clears again, and a write that failed leaves the
        # task-filtered injectors inert for the run.
        if write_filter "${_mif}" 1; then
            make_it_fail_pid="${TARGET_PID}"
        else
            echo "  WARN: make-it-fail for PID ${TARGET_PID} did not take — the task-filtered injectors are inert" >&2
        fi
    else
        echo "  WARN: /proc/${TARGET_PID}/make-it-fail not found (PID gone?)" >&2
    fi
fi

# ---------------------------------------------------------------------------
# /proc/lockdep_stats: relax readability
# ---------------------------------------------------------------------------
# /proc/lockdep_stats is created with mode 0400 (root-read-only) by
# kernel/lockdep_proc.c.  The unprivileged runner needs to read it to
# determine whether lockdep is live or self-disabled (debug_locks=0).
# chmod o+r is safe: the file is read-only even for root; there is no
# write path and no security-sensitive data beyond lock statistics.
lockdep_stats_readable=0
if [[ -e /proc/lockdep_stats ]]; then
    if [[ -n "${DRY_RUN}" ]]; then
        echo "[dry-run] chmod o+r /proc/lockdep_stats"
        lockdep_stats_readable=1
    else
        if chmod o+r /proc/lockdep_stats 2>/dev/null; then
            echo "setup-fault-injectors: /proc/lockdep_stats chmod o+r OK"
            lockdep_stats_readable=1
        else
            echo "  WARN: chmod o+r /proc/lockdep_stats failed" >&2
        fi
    fi
fi

# ---------------------------------------------------------------------------
# Write state file
# ---------------------------------------------------------------------------
STATE_DIR=$(dirname "${STATE_FILE}")
if [[ -n "${DRY_RUN}" ]]; then
    echo "[dry-run] mkdir -p ${STATE_DIR} && write ${STATE_FILE}"
else
    mkdir -p "${STATE_DIR}"
    chmod 0755 "${STATE_DIR}"
fi

emit_state() {
    if [[ -n "${DRY_RUN}" ]]; then
        cat <<EOF
# Generated by setup-fault-injectors.sh at $(date -u +%Y-%m-%dT%H:%M:%SZ)
# Consumed by run-trinity.sh; key=value, world-readable.
# fail_sunrpc is task-filtered, so only a client transmit that runs in a
# make_it_fail task can fire it: the nfsd paths run in kthreads and never do.
# DRY-RUN: no writes occurred; arm state is unknown without a privileged run.
injectors_armed=unknown
lockdep_stats_readable=${lockdep_stats_readable}
make_it_fail_pid=${make_it_fail_pid}
EOF
    else
        cat <<EOF
# Generated by setup-fault-injectors.sh at $(date -u +%Y-%m-%dT%H:%M:%SZ)
# Consumed by run-trinity.sh; key=value, world-readable.
# fail_sunrpc is task-filtered, so only a client transmit that runs in a
# make_it_fail task can fire it: the nfsd paths run in kthreads and never do.
# injectors_armed=1 only when at least one injector has a confirmed non-zero
# probability — directory existence (compiled in) is not sufficient.
injectors_armed=$(( _arm_count > 0 ? 1 : 0 ))
skb_realloc_armed=${_fail_skb_realloc_armed}
sunrpc_client_armed=${_fail_sunrpc_armed}
lockdep_stats_readable=${lockdep_stats_readable}
make_it_fail_pid=${make_it_fail_pid}
EOF
    fi
}

if [[ -n "${DRY_RUN}" ]]; then
    echo "--- state file (dry-run) ---"
    emit_state
    echo "---"
else
    emit_state > "${STATE_FILE}"
    chmod 0644 "${STATE_FILE}"
    echo "setup-fault-injectors: state written to ${STATE_FILE}"
fi

echo "setup-fault-injectors: done."
