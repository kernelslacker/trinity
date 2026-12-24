#pragma once

#include <stdbool.h>

#include "fd.h"

/*
 * Shared state between the fds/ carve-outs (registry, init, picker,
 * protected-fd, replenish, param parser).  Everything here was previously
 * a file-static in fds/fds.c and stays semantically per-process, but it
 * has to be visible across the split files.  The header is deliberately
 * fds-only — no other subsystem should include it.
 */

/*
 * Per-init failure-reason slot.  fds/fds-init.c resets these immediately
 * before calling provider->init(); on a false return it logs whichever
 * reason the provider stamped via fd_provider_init_fail().  A provider
 * that returns false without calling the helper leaves the slot at
 * FD_INIT_REASON_NONE and the dispatcher falls back to the bare
 * "Error during initialization of <name>" line.
 */
extern enum fd_init_reason last_init_reason;
extern int last_init_errno;
extern char last_init_detail[128];

/*
 * Provider registration list.  The list-head node is heap-allocated on
 * first register_fd_provider() call (which runs from REG_FD_PROV
 * constructors, before main()) and never freed.  num_fd_providers is the
 * count of entries linked into fd_providers->list.  Both are consumed by
 * every carve-out that walks the provider list — init dispatch, picker,
 * child_ops/replenish, param parser.
 */
extern struct fd_provider *fd_providers;
extern unsigned int num_fd_providers;

/*
 * Enable/disable accounting driven by the --enable-fds / --disable-fds
 * CLI parser and finalised by open_fds().  num_fd_providers_to_enable
 * counts the providers --enable-fds names, or, when it names none,
 * open_fds() counts every enabled one there; num_fd_providers_enabled and
 * num_fd_providers_initialized are written by the init dispatch and
 * consulted from the startup log line.
 */
extern unsigned int num_fd_providers_to_enable;
extern unsigned int num_fd_providers_enabled;
extern unsigned int num_fd_providers_initialized;

/*
 * Flat array of enabled+initialized providers, built once at the tail of
 * open_fds() from the registered fd_providers list, for O(1) random
 * selection by the picker.  num_active_providers is 0 before open_fds()
 * runs.  active_providers_cap is the number of entries allocated for the
 * array, which the picker's walk is held to in case a stray write has
 * grown num_active_providers past it.
 */
extern struct fd_provider **active_providers;
extern unsigned int num_active_providers;
extern unsigned int active_providers_cap;

/*
 * Dispatcher cap: the maximum number of providers touched per replenish
 * tick.  Each provider issues create-syscalls to open the new fds, so a
 * larger cap trades fuzz-budget cycles for pool depth.  Three keeps one
 * periodic-work pass to ~6 create-syscalls (3 providers * 2 budget).  The
 * walk resumes after the last provider it served, so every opted-in
 * provider still gets its turn.
 */
#define REPLENISH_MAX_PROVIDERS_PER_TICK	3

/*
 * The seccomp-notif provider's install of a listener on the calling task
 * (fds/seccomp_notif.c).  The provider runs it in a helper process; the test
 * runs it with the seccomp() call caught, to check the filter.
 */
int create_seccomp_notif_fd(void);

/*
 * The startup probe of the socket families (fds/sockets-probe.c): latches
 * into no_domains[] the ones the kernel cannot open.  Run by open_sockets()
 * ahead of the pool build.
 */
void probe_unsupported_pf_families(void);

/*
 * How a socket() of @family failed while the pool was built
 * (open_socket() tells it): a family latched into no_domains[] with every
 * failure EPERM wanted a capability the parent lacked, and
 * reprobe_eperm_pf_families() (include/net.h) tries it again in a lane
 * child.  Writes nothing but this file's own record, so @err survives it.
 */
void note_pf_socket_failure(unsigned int family, int err);
