# tests/Makefile -- test-binary build for the PURE-module test seam.
#
# Usage:
#   make -C tests             # build and run the test binary (debug)
#   make -C tests ASAN=1      # rebuild and run under -fsanitize=address
#   make -C tests NDEBUG=1    # rebuild and run with -DNDEBUG (all fixtures pass)
#   make -C tests UBSAN=1     # rebuild and run under -fsanitize=undefined
#   make -C tests clean       # remove build artefacts
#
# The test binary links a small set of PURE modules from the main
# tree against the fake shm + RNG providers in this directory.  It
# does NOT reuse the top-level Makefile's OBJS -- that would drag the
# whole trinity build in, defeating the point of a PURE-module test
# seam.  New PURE modules migrate onto the test target one at a time
# by adding them to REAL_SRCS below.  PARENT_SRCS is the exception: a
# few non-PURE TUs, linked with --gc-sections so that only the code a
# test reaches needs fakes (fake_parent.c).  A directory the code links
# whole, as a registry that names every grammar in it does, is linked by
# wildcard rather than file by file: a file added there joins the link
# beside its siblings, --gc-sections keeps only what a test reaches, and
# a file that reaches a symbol the test binary lacks fails the link
# instead of slipping in.
#
# Object files and the linked binary are keyed by build flavor:
#   normal -> build/          + test-bin
#   ASAN   -> build-asan/     + test-bin-asan
#   NDEBUG -> build-ndebug/   + test-bin-ndebug
#   UBSAN  -> build-ubsan/    + test-bin-ubsan
# All four flavors can coexist -- switching flavors never relinks stale
# objects from another flavor into a binary that lacks its runtime, so
# no clean is required between flavor switches.  This Makefile also
# never stomps the main tree's object cache.
#
# Depends on ../config.h from `./configure` in the tree root; run
# configure once before building the test binary.

TOP		:= ..
CC		?= gcc
CFLAGS		?= -g -O2 -D_FORTIFY_SOURCE=2
CONFIG_H	:= $(TOP)/config.h

CFLAGS		+= -std=gnu11 -Wall -Wextra
CFLAGS		+= -I$(dir $(CONFIG_H)) -I$(TOP) -I$(TOP)/include
CFLAGS		+= -include $(CONFIG_H)
CFLAGS		+= -D_GNU_SOURCE -D__linux__
# Match the top-level Makefile's warning knobs on the PURE modules we
# reuse so the test link surfaces the same diagnostics production does,
# and its non-PIE link, which keeps the libc heap below 4 GiB as the
# compat paths rely on.  Its run-time link flags stay out: --wrap=rand's
# tripwire is rand/rand-warn.c, which the test binary does not link (the
# fake RNG makes every draw), and -rdynamic and -z now serve the
# fuzzer's backtraces and fault handling.
CFLAGS		+= -Wformat=2 -Winit-self -Wnested-externs -Wpacked -Wshadow
CFLAGS		+= -Wundef -Wwrite-strings -Wno-format-nonliteral
CFLAGS		+= -Wstrict-prototypes -Wmissing-prototypes -fsigned-char
CFLAGS		+= -Wno-missing-field-initializers
ifeq ($(shell $(CC) -v 2>&1 | grep -c "clang"), 0)
CFLAGS		+= -Wlogical-op -Wstrict-aliasing=3
endif
CFLAGS		+= -fno-pie
LDFLAGS		+= -no-pie
# Binary-wide, as the top-level Makefile has it: the grandchild
# harness tests create the threads production does.
CFLAGS		+= -pthread
ifneq ($(SYSROOT),)
CFLAGS		+= --sysroot=$(SYSROOT)
endif

# mprotect failure injection: wrap mprotect so fixture 7 can fail
# individual seal calls without touching production code.  The wrapper
# (__wrap_mprotect in deferred_free_test.c) is transparent when
# g_mprotect_fail_countdown == 0 (the default).
LDFLAGS		+= -Wl,--wrap=mprotect

# malloc and lseek failure injection: kcov_persist_test.c wraps both so
# it can fail one scratch allocation or one seek of the warm-start
# loader.  The wrappers forward to the real calls unless armed.
LDFLAGS		+= -Wl,--wrap=malloc
LDFLAGS		+= -Wl,--wrap=lseek

# close() counter: kcov_persist_test.c counts the closes a warm-start
# load or save makes, to check that it closes the one fd it opened
# exactly once.  The wrapper always forwards to the real close().
LDFLAGS		+= -Wl,--wrap=close

# Netlink socket seam: fake_net.c wraps socket() so a test can say what
# an AF_NETLINK socket() returns; genl_ops_test.c hands the genl family
# resolver a unix socketpair that carries a canned controller reply.
# Unhooked, an AF_NETLINK request fails, so no test can open a real
# netlink socket; every other domain goes to the real call, an AF_VSOCK
# one too unless vsock_transport_churn_test.c has set its hook.
LDFLAGS		+= -Wl,--wrap=socket

# recv() seam: fake_net.c fails the next recv() calls with the errnos a test
# queues, so genl_ops_test.c can make the genl resolver's recv() time out or
# be interrupted; unqueued, the real call.
LDFLAGS		+= -Wl,--wrap=recv

# access() stand-in: procfs_writer_test.c wraps it to answer the discovery
# walk's writability probe as a root run's would, or for the per-task files
# alone, and to record each path it is asked about; unarmed, the real call.
LDFLAGS		+= -Wl,--wrap=access

# Directory-walk stand-ins: procfs_writer_test.c wraps opendir(), readdir(),
# closedir() and lstat() so the discovery walk can read a fake tree, a cgroup
# v1 host's cgroupfs, in place of the host's; unarmed, the real calls.
LDFLAGS		+= -Wl,--wrap=opendir -Wl,--wrap=readdir -Wl,--wrap=closedir \
		   -Wl,--wrap=lstat

# userns_run_in_ns() stand-in: vsock_transport_churn_test.c wraps it so a
# test can answer the call as a refused user namespace does, with no
# grandchild; unarmed, userns_bootstrap_test.c and every other caller get
# the real helper.
LDFLAGS		+= -Wl,--wrap=userns_run_in_ns

# kill probe injection: fake_parent.c wraps kill() so a test can fail a
# kill(pid, 0) probe with any errno and count the probes.  The wrapper
# forwards to the real kill() unless armed.
LDFLAGS		+= -Wl,--wrap=kill

# pread() failure injection: pidstat_probe_selftest.c wraps pread() so it
# can fail the read of a task's stat fd with any errno, or end it empty.
# The wrapper forwards to the real pread() unless armed.
LDFLAGS		+= -Wl,--wrap=pread

# kill_pid() stand-in: utils/utils.c is linked for get_num_fds() and
# crc32(), and its kill_pid() would SIGKILL the tasks the tests hold.
# fake_parent.c wraps it with one that only records the pid.
LDFLAGS		+= -Wl,--wrap=kill_pid

# dispatch_step() seam: chain_bias_test.c wraps the dispatch the chain
# executor's biased step ends in with one that only records the entry.
LDFLAGS		+= -Wl,--wrap=dispatch_step

# Seal failure injection: dispatch_extrafork_test.c wraps
# deferred_free_seal_all() so a case can fail do_syscall()'s kernel-entry
# seal.  The wrapper forwards to the real seal unless armed.
LDFLAGS		+= -Wl,--wrap=deferred_free_seal_all

# Fake CLOCK_MONOTONIC: fake_parent.c wraps clock_gettime(), sleep() and
# usleep() so a test can run out the shutdown wait's 30 s bound or the
# spawn path's backoff and stall deadline without sleeping.  The
# wrappers forward to the real calls unless a test has started the fake
# clock.
LDFLAGS		+= -Wl,--wrap=clock_gettime -Wl,--wrap=sleep -Wl,--wrap=usleep

# replace_child() stand-in: main/spawn.c is linked for fork_children()
# and replace_child(), and the reap and zombie tests keep the stand-in
# that only logs the refill.  fake_parent.c wraps replace_child() with
# it; spawn_test.c calls the real one as __real_replace_child().
LDFLAGS		+= -Wl,--wrap=replace_child

# dump_pid_stack() and dump_pid_syscall() stand-ins: main/reap-dstate.c
# is linked for dump_dstate_diagnostics(), which reap_dstate_test.c runs
# on a helper process, and the zombie reaper keeps the silent stand-ins
# in fake_parent.c for the pids it makes up.
LDFLAGS		+= -Wl,--wrap=dump_pid_stack -Wl,--wrap=dump_pid_syscall

# get_num_fds() failure injection: fake_parent.c wraps it so a test can
# make spawn_child() see any errno from the fd count.  The wrapper counts
# for real unless a test has set fake_num_fds_errno.
LDFLAGS		+= -Wl,--wrap=get_num_fds

# fill_arg() stand-in: args/argtype_table.c is linked for its table and
# defines the real fill_arg(), which would run the generators.
# sanitiser_owned_mask_test.c wraps it with one that records the slot.
LDFLAGS		+= -Wl,--wrap=fill_arg

# get_rand_testfile_fd() stand-in: fds/testfiles.c is linked for the
# testfile pool's init and defines the real picker, which reads a pool no
# sanitiser test installs.  arg_coupling_test.c wraps it with one that finds
# no testfile.
LDFLAGS		+= -Wl,--wrap=get_rand_testfile_fd

# The page-cache pickers' stand-ins: fds/pagecache.c and
# writeable-pagecache.c are linked for their pools' init and define the
# real pickers, which read pools no sanitiser test installs.
# arg_coupling_test.c wraps both with ones that find no fd.
LDFLAGS		+= -Wl,--wrap=get_rand_pagecache_fd \
		   -Wl,--wrap=get_rand_writeable_pagecache_fd

# The bpf pickers' stand-ins: fds/bpf.c is linked for bpf_pick_test.c,
# which runs the pickers through __real_, and every other caller gets
# fake_fds.c's wrappers, which read no pool.
LDFLAGS		+= -Wl,--wrap=get_rand_bpf_map -Wl,--wrap=get_rand_bpf_fd \
		   -Wl,--wrap=get_rand_bpf_prog -Wl,--wrap=get_rand_bpf_prog_fd \
		   -Wl,--wrap=get_rand_bpf_prog_fd_of_type \
		   -Wl,--wrap=get_rand_bpf_map_fd_of_types \
		   -Wl,--wrap=get_rand_bpf_link_fd -Wl,--wrap=get_rand_bpf_btf_fd \
		   -Wl,--wrap=get_rand_bpf_token_fd

# The generic fd pickers' stand-ins: fds/fds-pick.c is linked for
# fd_pick_test.c, which runs get_random_fd() through __real_, and every other
# test gets the wrappers its own file defines in its place, which read no pool.
LDFLAGS		+= -Wl,--wrap=get_random_fd -Wl,--wrap=get_typed_fd \
		   -Wl,--wrap=get_pollable_random_fd

# The socket picker's stand-in: fds/sockets-pick.c is linked for
# socket_pick_test.c, which runs the picker through __real_, and every
# other caller gets fake_fds.c's wrapper, which reads no pool.
LDFLAGS		+= -Wl,--wrap=get_rand_socket_fd_of_triplet

# set_object_fd() stand-in: objects/dispatch.c is linked for
# fd_from_object(), and no test is meant to reach its set_object_fd(),
# which fake_objects.c wraps with one that aborts.
LDFLAGS		+= -Wl,--wrap=set_object_fd

# fchown() stand-in: testfile_pool_test.c wraps it to see whom a root
# run's testfile init hands the files to, which the kernel would refuse a
# non-root test.  The wrapper forwards to the real fchown() unless armed.
LDFLAGS		+= -Wl,--wrap=fchown

# ftruncate() failure injection: testfile_pool_test.c wraps it to fail
# the size testfile init gives a file it has just created.  The wrapper
# forwards to the real call unless armed.
LDFLAGS		+= -Wl,--wrap=ftruncate

# get_testfile_path() stand-in: args/pools/pathnames.c is linked for the
# pathname pool, and the sanitiser tests name the path a testfile pin
# takes through arg_coupling_test.c's wrapper.
LDFLAGS		+= -Wl,--wrap=get_testfile_path

# get_objhead() stand-in: objects/registry.c is linked for the
# for_each_obj snapshot, and its get_objhead() would resolve pools
# through childdata no test builds.  fake_objects.c wraps it with the
# stand-in a test installs its pools through.
LDFLAGS		+= -Wl,--wrap=get_objhead

# alloc_object() and add_object() hooks: the pool clones in
# mm/maps-lifecycle.c would otherwise take their objects from, and put them
# into, the object registry.  fake_objects.c wraps both; a test sets
# fake_alloc_object or fake_add_object to take the call, and unset the
# calls go to the real alloc_object() and add_object().
LDFLAGS		+= -Wl,--wrap=alloc_object -Wl,--wrap=add_object

# generate_sockaddr() stand-in: arg_coupling_test.c counts the sockaddrs the
# send sanitisers ask for, and net/sockaddr.c is linked for sockaddr_test.c,
# which reaches the real generator as __real_generate_sockaddr().
LDFLAGS		+= -Wl,--wrap=generate_sockaddr

# The byte generators of rand/random-page.c: the netlink builders and the
# sanitisers other tests run take genl_ops_test.c's generate_rand_bytes(),
# and child_fault_test.c's generate_random_page() leaves its page alone.
# rand_bytes_test.c reaches the real generator as
# __real_generate_rand_bytes().
LDFLAGS		+= -Wl,--wrap=generate_rand_bytes -Wl,--wrap=generate_random_page

# munmap() refusal injection: arg_coupling_test.c wraps munmap so a test
# can have it refuse a range with EPERM, unmapping nothing, as the kernel
# refuses one that holds a sealed VMA, or keep the ranges it is asked for
# and unmap nothing.  The wrapper forwards to the real munmap() unless
# armed.
LDFLAGS		+= -Wl,--wrap=munmap

# getuid() and getgid() stand-ins: arg_coupling_test.c wraps both so a
# test can try ids that fit 16 bits and ids that do not.  The wrappers
# forward to the real calls unless armed.
LDFLAGS		+= -Wl,--wrap=getuid -Wl,--wrap=getgid

# geteuid() stand-in: canary_path_test.c wraps it so a canary/ dir the
# test made reads as another uid's.  The wrapper forwards to the real
# call unless armed.
LDFLAGS		+= -Wl,--wrap=geteuid

# getresuid() and getresgid() stand-ins: post_oracle_test.c wraps both so
# the set*id oracles can read back ids the test process does not hold.
# The wrappers forward to the real calls unless armed.
LDFLAGS		+= -Wl,--wrap=getresuid -Wl,--wrap=getresgid

# epoll_ctl() stand-in: epoll_volatility_test.c wraps it to count the
# masks the childop's MOD arm sends.  The wrapper always forwards to
# the real call.
LDFLAGS		+= -Wl,--wrap=epoll_ctl

# unlink() stand-in: fake_fds.c wraps it so a provider test can plant a
# symlink under a name between the provider's unlink and its create.
# The wrapper forwards to the real call unless armed.
LDFLAGS		+= -Wl,--wrap=unlink

# get_map() and get_map_with_prot() stand-ins: mm/maps-pick.c is linked
# for get_map_handle(), and its wrappers would draw from pools most tests
# never build.  post_oracle_test.c wraps both: get_map() hands out the
# mapping a test names in fake_map_drawn, get_map_with_prot() none.
LDFLAGS		+= -Wl,--wrap=get_map -Wl,--wrap=get_map_with_prot

# valresult_alloc() tracking: args/valresult.c is linked for recvfrom's
# sanitiser, whose value-result length valresult_free() hands to deferred
# free, and that takes only a chunk the alloc-track holds, which this binary's
# zmalloc_tracked() never registers.  arg_coupling_test.c wraps
# valresult_alloc() to register the length, as production's does.
LDFLAGS		+= -Wl,--wrap=valresult_alloc

# syscall() stand-in: landlock_test.c wraps it so that, while it has a model
# kernel armed, the Landlock calls trinity_raw_syscall() makes in the fd
# provider and the post handler land in that model.  A suite that models a
# call of its own, as dup_pool_test.c does bpf()'s info query, hooks it
# through fake_syscall.  The wrapper forwards every other call, and the
# Landlock ones when nothing is armed, to the real syscall().
LDFLAGS		+= -Wl,--wrap=syscall

# ioctl() stand-in: procfs_self_test.c wraps it so that the PAGEMAP_SCAN the
# procfs-self sanitiser sends to learn which categories the kernel has lands
# in a model of pagemap_scan_get_args(), whatever kernel the test runs on.
# The wrapper forwards every other request to the real ioctl().
LDFLAGS		+= -Wl,--wrap=ioctl

# pipe2() stand-in: watch_queue_test.c wraps it so that the provider's
# notification pipes are ordinary ones, a kernel built without
# CONFIG_WATCH_QUEUE refusing them.  The wrapper forwards every other call.
LDFLAGS		+= -Wl,--wrap=pipe2

# ctime-rule seams: ctime_rule_test.c wraps ctime_marks_change() and
# stat_mnt_id() so that the oracles' tests can have the rule hold or fail,
# and a kernel without unique mount ids answer as one with them, on any
# host.  Both wrappers forward to the real functions unless armed.
LDFLAGS		+= -Wl,--wrap=ctime_marks_change -Wl,--wrap=stat_mnt_id

# publish_resource() hook: syscalls/landlock/landlock_create_ruleset.c is
# linked for its post handler, which publishes the new ruleset's fd, and
# dup_pool_test.c hooks a stand-in that fills a pool of its own.
# landlock_test.c wraps the call so it can see what the ruleset holds at the
# moment it is published; unhooked, the call goes on to the real one.
LDFLAGS		+= -Wl,--wrap=publish_resource

# The bug log of the fault handler: health/signals-precrash.c is linked
# for buglog_open_test.c, and fake_parent.c and fd_protected_test.c
# stand in for its open_buglog_and_drain_stderr(), trinity_stderr_memfd()
# and trinity_buglog_dir_fd() to every caller outside it.
LDFLAGS		+= -Wl,--wrap=open_buglog_and_drain_stderr
LDFLAGS		+= -Wl,--wrap=trinity_stderr_memfd -Wl,--wrap=trinity_buglog_dir_fd

# seed_timerid_if_empty() stand-in: syscalls/timer/timer_create.c is linked,
# and the real call would make a timer for a pool the timer sanitisers
# gen_arg_time_test.c and post_oracle_test.c run never build.
# gen_arg_time_test.c wraps it to leave that pool empty.
LDFLAGS		+= -Wl,--wrap=seed_timerid_if_empty

# seed_aio_ctx_if_empty() stand-in: syscalls/aio/io_setup.c is linked, and
# the real call would make an aio context for a pool the AIO sanitisers
# arg_coupling_test.c runs never build.  arg_coupling_test.c wraps it to
# leave ctx_id alone.
LDFLAGS		+= -Wl,--wrap=seed_aio_ctx_if_empty

# pick_cmsg_kind() and cmsg_build() stand-ins: lib/cmsg_build.c is linked
# for cmsg_build_test.c, which runs the builder through __real_, and the
# send.c sanitisers get arg_coupling_test.c's wrappers, which build no
# control message.
LDFLAGS		+= -Wl,--wrap=pick_cmsg_kind -Wl,--wrap=cmsg_build

# shmat() stand-in: arg_coupling_test.c wraps it so shmdt's sanitiser
# attaches nothing of the host's; unarmed, it forwards.
LDFLAGS		+= -Wl,--wrap=shmat

# get_writable_address() refusal: listmount_test.c wraps it so a test can
# fail a sanitiser's buffer draw, which the pools never refuse once made.
# The wrapper forwards to the real call unless armed.
LDFLAGS		+= -Wl,--wrap=get_writable_address

# ebpf_gen_program() spy: bpf_gen_test.c wraps it to tell the eBPF program
# a BPF_PROG_LOAD was handed from a classic one.  The wrapper always
# forwards to the real call.
LDFLAGS		+= -Wl,--wrap=ebpf_gen_program

# accept_unblocker_fire() stand-in: the accept and socketcall sanitisers
# get dup_pool_test.c's wrapper, which fails a handler that fires it, and
# unblocker_test.c fires the real connector through __real_.
LDFLAGS		+= -Wl,--wrap=accept_unblocker_fire

# sysctl seam: alg_restrict_test.c wraps fopen() so a test can say what
# /proc/sys/crypto/af_alg_restrict reads as, or that it is missing, and so
# heap_bounds_test.c can hand one open of /proc/self/maps a text of its
# own; every other path goes to the real call.
LDFLAGS		+= -Wl,--wrap=fopen

# AF_ALG socket setup seam: alg_restrict_test.c wraps bind(),
# setsockopt(), accept4(), sendmsg() and recvmsg() so a test can see the
# address a setup binds, failing the call as a refusal would or letting
# it pass, the key it sets after, and the operation it sends the op fd;
# unarmed, every call goes to the real one.
LDFLAGS		+= -Wl,--wrap=bind -Wl,--wrap=setsockopt -Wl,--wrap=accept4 \
		   -Wl,--wrap=sendmsg -Wl,--wrap=recvmsg

# sched_getaffinity() and sched_setaffinity() stand-ins: bind_cpu_test.c wraps
# both so the mask a child inherits, and the pin it takes, are the test's to
# say whatever CPUs the host has.  The wrappers forward to the real calls
# unless armed.
LDFLAGS		+= -Wl,--wrap=sched_getaffinity -Wl,--wrap=sched_setaffinity

# ASAN target: `make -C tests ASAN=1` swaps in the ASAN knobs for the
# integration path.  -Og +
# -ggdb3 mirror the top-level `make asan` recipe so a failing
# selftest under the test binary lands the same backtrace shape a
# failing selftest inside the live trinity would.  Objects land in
# a flavor-specific BUILDDIR so an ASAN-instrumented .o never leaks
# into a subsequent non-ASAN link (and vice versa).
#
# NDEBUG target: `make -C tests NDEBUG=1` compiles with -DNDEBUG,
# disabling assert() guards in persist/deferred-free-regions.c.  The
# deferred-free fixtures pass green in NDEBUG builds too; fixture 7 uses
# the bool return value of deferred_free_seal_all() in place of
# debug_assert_sealed().
# The NDEBUG binary lands in build-ndebug/ so it never contaminates
# a subsequent debug or ASAN build.
#
# UBSAN target: `make -C tests UBSAN=1` compiles with -fsanitize=undefined
# and -fno-sanitize-recover=all, so the first undefined behaviour the
# tests reach stops the run with a report, where the default would print
# it and carry on.  It links libubsan, which the top-level test-ubsan
# target checks configure found.  _FORTIFY_SOURCE is off because with it
# the instrumented build turns pread() into __pread_chk(), which the
# --wrap=pread seams below never see.
ifeq ($(ASAN),1)
BUILDDIR	:= build-asan
TEST_BIN	:= test-bin-asan
CFLAGS		+= -U_FORTIFY_SOURCE -fsanitize=address -Og -ggdb3
LDFLAGS		+= -fsanitize=address
else ifeq ($(NDEBUG),1)
BUILDDIR	:= build-ndebug
TEST_BIN	:= test-bin-ndebug
CFLAGS		+= -DNDEBUG
else ifeq ($(UBSAN),1)
BUILDDIR	:= build-ubsan
TEST_BIN	:= test-bin-ubsan
CFLAGS		+= -U_FORTIFY_SOURCE -fsanitize=undefined -fno-sanitize-recover=all
LDFLAGS		+= -fsanitize=undefined
else
BUILDDIR	:= build
TEST_BIN	:= test-bin
endif

# PURE-module sources reused verbatim from the main tree.  Kept
# explicit (not a wildcard) so a new PURE addition is a deliberate
# one-line change, not a "someone added a file and the test binary
# silently pulled it in" surprise.
REAL_SRCS	:= \
	$(TOP)/args/struct_fill.c \
	$(TOP)/args/pools/kallsyms-symbols.c \
	$(TOP)/args/pools/exec-paths.c \
	$(TOP)/args/struct_validate.c \
	$(TOP)/args/struct_mutate.c \
	$(TOP)/args/struct_mutate_selftest.c \
	$(TOP)/struct_catalog/variant.c \
	$(TOP)/utils/shared_freelist.c \
	$(TOP)/utils/shared_str_heap.c \
	$(TOP)/utils/pidstat-probe.c \
	$(TOP)/utils/tmpdir.c \
	$(TOP)/persist/deferred-free.c \
	$(TOP)/persist/deferred-free-alloc-track.c \
	$(TOP)/persist/deferred-free-gen-arena.c \
	$(TOP)/persist/deferred-free-record.c \
	$(TOP)/persist/deferred-free-regions.c \
	$(TOP)/fds/fds-protected.c \
	$(TOP)/lib/jsonl.c \
	$(TOP)/fds/owned-fd-ring.c \
	$(TOP)/fds/fds.c \
	$(TOP)/fds/fds-registry.c \
	$(TOP)/dispatch/extrafork-reap.c \
	$(TOP)/child/child-pidns-init.c \
	$(TOP)/lib/userns-bootstrap.c \
	$(TOP)/mm/fault-read.c \
	$(TOP)/mm/fault-write.c \
	$(TOP)/main/params/state.c

# Parent TUs, linked for reset_epoch_state(), the shutdown wait, the
# reaper, the zombie reaper, fork_children() and replace_child(), the
# rotation-events sink and sanity_check_tables(), plus utils/uid.c for
# drop_privs(), utils/utils.c for get_num_fds() and crc32(), the
# child-side args/generate-args.c for generic_sanitise() and
# arg_meta_init(), and health/signals-policy.c for mask_signals_child()
# and setup_main_signals(), with the fault handlers they install
# (signals-fault-handler.c, signals-async-safe.c).
# health/signals-precrash.c brings open_buglog_and_drain_stderr(), which
# buglog_open_test.c runs in a forked child over planted bug-log names; every
# other test gets the no-op wrapper of fake_parent.c, and the registry's
# queries of the memfd and the tmp dir handle fd_protected_test.c's.
# rand/random-address.c and random_syscall/dispatch-step.c bring the
# writable pool, avoid_shared_buffer_out() and redqueen_pin_field().
# random_syscall/chain-subst.c brings apply_chain_substitution() and the
# value mask the RedQueen pin shares with it; the type-graph observer the
# substitution feeds is the real one, which records nothing while no graph
# is allocated.
# random_syscall/fd-group.c brings account_fd_and_group(), which
# owned_fd_ring_test.c runs over the real owned-fd rings; the live-fd
# ring push and the antilock knob it reads are faked there.
# ioctls/loop.c brings the loop group's sanitiser, which registers itself
# at load time; fake_ioctls.c fakes the ioctl registry it reaches.
# ioctls/pidfd.c, vfio.c, vduse.c and drm.c bring the groups with a cmd
# that returns an fd, and syscalls/ioctl.c the entry that picks among
# them; ioctl_sanitise_test.c fakes the group lookup that entry reaches.
# ioctls/socket.c, epoll.c and perf_event.c bring the other groups that
# name a typed-fd class, whose fd_test the same test runs against fake
# object pools.  ioctls/userfaultfd.c brings the userfaultfd group, whose
# fd_test the same test runs against the fake pools for the child-local
# fds the per-child provider seeds.
# ioctls/ext.c brings the ext group, whose sanitiser ioctl_args_test.c runs
# with the drm group's, for the args they build; its fd_test is not run.
# ioctls/autofs.c brings the autofs group, whose table the same test holds
# to the requests /dev/autofs answers.
# ioctls/mtd.c brings the mtd group, whose sanitiser the same test runs on
# fds that are no MTD device, and the sysfs name check it runs on a class
# directory of its own.
# ioctls/hidraw.c, input.c and joystick.c bring the groups that rewrite a
# size-0 request to a random length, whose sanitisers ioctl_args_test.c
# runs, as it does cdrom.c's for its read cmds.  ioctls/ioctl-arg.c brings the arg tiers they rebuild a3 with,
# which ioctl_args_test.c also runs on its own; the EFAULT probe they
# reach is efault_cache.c's.
# ioctls/procfs-self.c brings the procfs-self group, whose fd_test and
# sanitiser procfs_self_test.c runs: the sanitiser opens real procfs files of
# the test process, and get_map() hands out the mapping the test names, as
# post_oracle_test.c has it.  The owned-fd ring and the protected-fd registry
# it reaches are the real ones.
# ioctls/nsfs.c brings the nsfs group, whose fd_test and sanitiser nsfs_test.c
# runs over the test process's own namespace files, and fd_is_nsfs(), which
# the ioctl post handler asks.  ioctls/efault_cache.c brings the probe
# nsfs_test.c checks the group is kept out of; fake_ioctls.c registers the
# groups with it.
# syscalls/process/prctl.c (its per-option arms in prctl-arms.c),
# syscalls/sched/sched_getscheduler.c, syscalls/sched/sched_getaffinity.c,
# syscalls/cred/getgroups.c, syscalls/fs/getcwd.c and
# syscalls/socket/recv.c bring syscall_prctl,
# syscall_sched_getscheduler, syscall_sched_getaffinity,
# syscall_getgroups, syscall_getcwd and the recv family, whose post
# handlers post_oracle_test.c drives (prctl, sched_getaffinity, getgroups,
# getcwd and recvmsg through their own sanitisers) with the post_state
# table, post_snapshot_or_skip() and the corrupt-pointer bump faked;
# utils/proc-status.c is the /proc/self/status reader the
# sched_getaffinity and getgroups oracles compare against.
# sanitiser_owned_mask_test.c runs prctl's sanitiser too, for the slot it
# owns, and arg_coupling_test.c runs the recv and recvfrom sanitisers and
# their .vet_final hook over the fake pool mapping.  args/valresult.c is
# what recvfrom's sanitiser reaches.
# dispatch/syscall-post.c brings enforce_count_bound(), which runs ahead
# of those handlers.
# dispatch/syscall.c and dispatch/syscall-exec.c bring do_syscall() with the
# __do_syscall() and do_extrafork() it routes to, which
# dispatch_extrafork_test.c drives with the kcov bracket and the other calls
# the live path reaches faked.  args/arg_coupling.c brings the coupling
# validator __do_syscall() runs on the final argument slots;
# arg_coupling_test.c drives its per-syscall rules over the regions
# fake_shm.c is told to track.
# tables/tables.c brings deactivate_extrafork_syscalls(), which
# tables_extrafork_test.c drives over fake tables with the deactivation
# it makes faked.  tables/tables-biarch.c brings the 32- and 64-bit tables
# and the toggles and group setup that fill them, which
# tables_biarch_test.c drives over fake tables with the activation it
# makes faked.
# syscalls/fs/path/fchdir.c and fchroot.c, syscalls/process/setns.c and
# lib/sanitiser-fd.c bring the entries whose sanitisers open an fd and the
# helper that closes it, which the same test runs through sanitise, dispatch
# and cleanup with the post_state table faked as post_oracle_test.c has it.
# syscalls/fs/dup.c brings syscall_dup, syscall_dup2 and syscall_dup3,
# whose post handlers dup_pool_test.c drives against a fake object pool.
# syscalls/keyctl/keyctl.c, syscalls/socket/socket.c and
# syscalls/socket/socketpair.c bring syscall_keyctl, syscall_socket and
# syscall_socketpair, whose sanitisers sanitiser_owned_mask_test.c runs
# with no object pools behind the real readers and the domain tables in
# fake_net.c; args/output-poison.c is the poison stamp socketpair's
# sanitiser makes.  syscalls/concurrency/futex_wake.c,
# syscalls/quota/quotactl.c, syscalls/sched/nice.c and
# syscalls/process/personality.c bring syscall_futex_wake,
# syscall_quotactl, syscall_nice and syscall_personality, whose
# sanitisers it runs the same way.  args/argtype_table.c brings
# argtype_table[], whose replay classes the corpus predicates read and
# corpus_replay_class_test.c checks; fake_arg_gens.c stands in for the
# generators its rows name.
# They also pull in functions the tests never call (main_loop() reaches
# most of the parent, dispatch_step() most of the child), so each
# function gets its own section and --gc-sections drops the unreached
# ones.  -fdata-sections gives each function its own jump-table section
# too: in a shared .rodata, one reached switch keeps every other
# function's case targets, and their references, alive.  fake_parent.c
# covers the rest; sanitiser_owned_mask_test.c wraps fill_arg().
PARENT_SRCS	:= \
	$(TOP)/main/loop.c \
	$(TOP)/main/reap.c \
	$(TOP)/main/reap-zombie.c \
	$(TOP)/main/reap-dstate.c \
	$(TOP)/main/spawn.c \
	$(TOP)/stats/rotation_event.c \
	$(TOP)/tables/table-meta.c \
	$(TOP)/tables/tables.c \
	$(TOP)/tables/tables-biarch.c \
	$(TOP)/utils/uid.c \
	$(TOP)/utils/utils.c \
	$(TOP)/args/generate-args.c \
	$(TOP)/args/arg_coupling.c \
	$(TOP)/health/signals-policy.c \
	$(TOP)/health/signals-fault-handler.c \
	$(TOP)/health/signals-async-safe.c \
	$(TOP)/health/signals-precrash.c \
	$(TOP)/rand/random-address.c \
	$(TOP)/random_syscall/dispatch-step.c \
	$(TOP)/random_syscall/chain-subst.c \
	$(TOP)/random_syscall/fd-group.c \
	$(TOP)/ioctls/loop.c \
	$(TOP)/ioctls/pidfd.c \
	$(TOP)/ioctls/vfio.c \
	$(TOP)/ioctls/vduse.c \
	$(TOP)/ioctls/drm.c \
	$(TOP)/ioctls/socket.c \
	$(TOP)/ioctls/userfaultfd.c \
	$(TOP)/ioctls/epoll.c \
	$(TOP)/ioctls/perf_event.c \
	$(TOP)/ioctls/ext.c \
	$(TOP)/ioctls/autofs.c \
	$(TOP)/ioctls/mtd.c \
	$(TOP)/ioctls/hidraw.c \
	$(TOP)/ioctls/input.c \
	$(TOP)/ioctls/joystick.c \
	$(TOP)/ioctls/cdrom.c \
	$(TOP)/ioctls/scsi.c \
	$(TOP)/ioctls/sg.c \
	$(TOP)/ioctls/seccomp.c \
	$(TOP)/ioctls/atm.c \
	$(TOP)/ioctls/procfs-self.c \
	$(TOP)/ioctls/nsfs.c \
	$(TOP)/ioctls/efault_cache.c \
	$(TOP)/ioctls/ioctl-arg.c \
	$(TOP)/syscalls/ioctl.c \
	$(TOP)/syscalls/process/prctl.c \
	$(TOP)/syscalls/process/prctl-arms.c \
	$(TOP)/syscalls/sched/sched_getscheduler.c \
	$(TOP)/syscalls/sched/sched_getaffinity.c \
	$(TOP)/syscalls/cred/getgroups.c \
	$(TOP)/syscalls/fs/getcwd.c \
	$(TOP)/utils/proc-status.c \
	$(TOP)/syscalls/socket/recv.c \
	$(TOP)/args/valresult.c \
	$(TOP)/dispatch/syscall-post.c \
	$(TOP)/dispatch/syscall.c \
	$(TOP)/dispatch/syscall-exec.c \
	$(TOP)/syscalls/fs/path/fchdir.c \
	$(TOP)/syscalls/fs/path/fchroot.c \
	$(TOP)/syscalls/process/setns.c \
	$(TOP)/lib/sanitiser-fd.c \
	$(TOP)/syscalls/fs/dup.c \
	$(TOP)/syscalls/keyctl/keyctl.c \
	$(TOP)/syscalls/socket/socket.c \
	$(TOP)/syscalls/socket/socketpair.c \
	$(TOP)/args/output-poison.c \
	$(TOP)/syscalls/concurrency/futex_wake.c \
	$(TOP)/syscalls/quota/quotactl.c \
	$(TOP)/syscalls/sched/nice.c \
	$(TOP)/syscalls/process/personality.c \
	$(TOP)/args/argtype_table.c
LDFLAGS		+= -Wl,--gc-sections

# The CMP-hint collect path, linked for cmp_hints_collect(), the
# typed-hypothesis credit the consume stash feeds, the drains that walk
# that stash, and the observe path that fills the hypothesis store.  Same
# section-per-function treatment as the parent TUs; cmp_collect_test.c
# fakes the rest of the cmp_hints core it reaches.
CMP_SRCS	:= \
	$(TOP)/cmp_hints/collect.c \
	$(TOP)/cmp_hints/credit.c \
	$(TOP)/cmp_hints/hyp-credit.c \
	$(TOP)/cmp_hints/hyp-observe.c \
	$(TOP)/cmp_hints/hyp-pool.c

# The minicorpus save, replay and warm-start file paths, linked for
# minicorpus_save_with_reason(), minicorpus_replay(),
# minicorpus_save_file() and minicorpus_load_file(), with the fd and
# stale-tmp helpers the file path uses, and the cold-overflow probe
# that asks the ring which ABIs it holds, and the persist envelope every
# warm-start file opens with.  Same section-per-function treatment;
# minicorpus_abi_test.c fakes the blob corpus and the mutator chain.
MINICORPUS_SRCS	:= \
	$(TOP)/persist/minicorpus-core.c \
	$(TOP)/persist/minicorpus-file.c \
	$(TOP)/persist/minicorpus-save.c \
	$(TOP)/persist/minicorpus-select.c \
	$(TOP)/random_syscall/warm-reserve.c \
	$(TOP)/lib/fd.c \
	$(TOP)/utils/persist-util.c \
	$(TOP)/utils/persist-envelope.c

# The chain corpus ring and its warm-start file, linked for
# chain_corpus_save(), chain_corpus_save_file() and
# chain_corpus_load_file(), with the fd and stale-tmp helpers from
# MINICORPUS_SRCS.  Same section-per-function treatment, so the init and
# snapshot code and the rest of the chain cluster stay out of the link;
# chain_corpus_test.c takes the ring's lock through utils/locks.c, linked
# below, and uses the persist envelope from MINICORPUS_SRCS.
CHAIN_SRCS	:= \
	$(TOP)/random_syscall/chain-corpus.c \
	$(TOP)/random_syscall/chain-persist.c

# The kcov bitmap warm-start save and load paths, linked for
# kcov_bitmap_save_file() and kcov_bitmap_load_file(), with the fd and
# stale-tmp helpers they use from MINICORPUS_SRCS.  Same
# section-per-function treatment; kcov_shm comes from cmp_collect_test.c
# and the persist envelope from MINICORPUS_SRCS.
KCOV_PERSIST_SRCS := \
	$(TOP)/kcov/persist.c

# The netlink message generator and the genl family registry, linked for
# netlink_gen_msg(), append_specced_nlattr() and genl_resolve_families().
# The registries in genl/families.c and nfnl/subsystems.c name every
# grammar in their directories, so each directory is linked whole.  Same
# section-per-function treatment; genl_ops_test.c fakes the RNG helpers
# these reach and feeds the resolver a canned controller reply,
# nfnl_gen_test.c runs the nfnl grammars through the generator,
# rtnl_gen_test.c the rtnetlink message builders, rtnl_ack_oracle_test.c
# the ACK oracle's sampling and rdma_nldev_test.c the RDMA nldev requests.
NETLINK_SRCS	:= $(wildcard $(TOP)/net/netlink/*.c \
			      $(TOP)/net/netlink/genl/*.c \
			      $(TOP)/net/netlink/nfnl/*.c \
			      $(TOP)/net/netlink/tc/*.c)

FAKE_SRCS	:= \
	fake_rng.c \
	fake_shm.c \
	fake_stubs.c \
	rnd_stream_golden.c \
	shared_freelist_selftest.c \
	shared_str_heap_selftest.c \
	deferred_free_test.c \
	stats_opclock_lossless_test.c \
	struct_field_bounds_test.c \
	struct_fill_elem_test.c \
	persist_util_test.c \
	kmsg_trigger_selftest.c \
	pidstat_probe_selftest.c \
	exit_reason_test.c \
	parent_stop_test.c \
	child_fault_test.c \
	stop_file_test.c \
	fd_protected_test.c \
	owned_fd_ring_test.c \
	fake_fds.c \
	fake_objects.c \
	fake_net.c \
	fd_registry_test.c \
	obj_fd_range_test.c \
	fd_replenish_test.c \
	drop_privs_test.c \
	tmpdir_test.c \
	fake_parent.c \
	epoch_reset_test.c \
	run_limits_test.c \
	reap_stop_test.c \
	reap_zombie_test.c \
	reap_dead_kids_test.c \
	extrafork_reap_test.c \
	pidns_init_test.c \
	userns_bootstrap_test.c \
	dispatch_extrafork_test.c \
	tables_extrafork_test.c \
	tables_biarch_test.c \
	buglog_open_test.c \
	cmp_collect_test.c \
	cmp_hyp_credit_test.c \
	cmp_hyp_store_test.c \
	cmp_credit_test.c \
	sanitiser_owned_mask_test.c \
	minicorpus_abi_test.c \
	chain_corpus_test.c \
	fake_arg_gens.c \
	corpus_replay_class_test.c \
	redqueen_pin_test.c \
	arg_coupling_test.c \
	asb_relocate_test.c \
	fake_ioctls.c \
	loop_status_test.c \
	loop_ctl_test.c \
	ioctl_sanitise_test.c \
	ioctl_args_test.c \
	procfs_self_test.c \
	nsfs_test.c \
	genl_ops_test.c \
	nfnl_gen_test.c \
	rtnl_gen_test.c \
	rtnl_ack_oracle_test.c \
	rdma_nldev_test.c \
	kcov_persist_test.c \
	shutdown_wait_test.c \
	reap_fault_beacon_test.c \
	reap_dstate_test.c \
	get_num_fds_test.c \
	spawn_test.c \
	running_count_test.c \
	post_oracle_test.c \
	scrub_inputs_test.c \
	dup_pool_test.c \
	ctime_rule_test.c \
	stat_recall_test.c \
	xattr_recall_test.c \
	selector_recall_test.c \
	readlink_recall_test.c \
	name_to_handle_at_test.c \
	results_test.c \
	frontier_window_test.c \
	listmount_recall_test.c \
	sockname_recall_test.c \
	pid_recall_test.c \
	mount_pool_test.c \
	bpf_gen_test.c \
	test_main.c

# The periodic KCOV CMP dump and the core --stats-json emitters, linked for
# kcov_cmp_stats_periodic_dump() and dump_stats_json_*(), with the render
# siblings the dump fans out to and the descriptor tables the JSON walks,
# the end-of-run KCOV block's re-exec and shared-tier rows with the
# stat_row() they print through, the periodic top-syscalls block, and the
# VMA-count dump with the sampler the children publish its numbers with, and
# the corrupt_ptr attribution dumps, whose row caps it counts.
# They join PARENT_SRCS, so they get the same section-per-function
# treatment and --gc-sections; stats_render_test.c fakes the log sink and
# the few helpers the siblings reach.
PARENT_SRCS	+= $(wildcard $(TOP)/stats/kcov/cmp/*.c) \
		   $(TOP)/stats/kcov/dump-base.c \
		   $(TOP)/stats/kcov/dump-reexec.c \
		   $(TOP)/stats/periodic/top-syscalls.c \
		   $(TOP)/stats/periodic/vma.c \
		   $(TOP)/stats/common.c \
		   $(TOP)/stats/corrupt_ptr.c \
		   $(TOP)/stats/json/common.c \
		   $(TOP)/stats/json/core.c \
		   $(TOP)/stats/category.c \
		   $(wildcard $(TOP)/stats/categories/*.c) \
		   $(wildcard $(TOP)/stats/subsys/*.c)
FAKE_SRCS	+= stats_render_test.c \
		   stats_render_golden.c

# fds/canary.c brings the canary pool's provider, which registers itself at
# load time, and childops/mm/pagecache-canary-check.c the childop that
# reopens the pool's files.  canary_path_test.c runs the provider's init hook
# against the object-pool hooks in fake_objects.c, then the childop.  Same
# section-per-function treatment as the parent TUs above.
PARENT_SRCS	+= $(TOP)/fds/canary.c \
		   $(TOP)/childops/mm/pagecache-canary-check.c
FAKE_SRCS	+= canary_path_test.c

# childops/fs/xattr-thrash.c brings the xattr_thrash childop, which
# xattr_thrash_test.c runs against the testfile names of a tmp/ of its own,
# with the direct-syscall score taken by the stand-in of canary_path_test.c.
PARENT_SRCS	+= $(TOP)/childops/fs/xattr-thrash.c
FAKE_SRCS	+= xattr_thrash_test.c

# childops/mm/pagemap-wp-scan.c brings the pagemap_wp_scan childop, which
# pagemap_wp_scan_test.c runs against stand-ins for the userfaultfd syscall
# and ioctls, through landlock_test.c's syscall() hook and
# procfs_self_test.c's ioctl() ones, and for the scan.
PARENT_SRCS	+= $(TOP)/childops/mm/pagemap-wp-scan.c
FAKE_SRCS	+= pagemap_wp_scan_test.c

# fds/testfiles.c brings the testfile pool's provider, which registers itself
# at load time, and fds/files.c the fopen() opener it draws from.
# testfile_pool_test.c runs the provider's init hook against the object-pool
# hooks in fake_objects.c, with the mmap_fd() of the mm/maps-lifecycle.c
# linked below mapping each fd.  Same section-per-function treatment as the
# parent TUs above.
PARENT_SRCS	+= $(TOP)/fds/testfiles.c \
		   $(TOP)/fds/files.c
FAKE_SRCS	+= testfile_pool_test.c

# net/proto/alg.c and alg-dict.c bring the AF_ALG sockaddr generator, whose
# salg_feat and salg_mask alg_sockaddr_test.c holds to what alg_bind() takes.
PARENT_SRCS	+= $(TOP)/net/proto/alg.c \
		   $(TOP)/net/proto/alg-dict.c
FAKE_SRCS	+= alg_sockaddr_test.c

# alg_sockopt_test.c holds the key serials the AF_ALG option builder of the
# net/proto/alg.c linked above draws to ones lookup_user_key() can find.
FAKE_SRCS	+= alg_sockopt_test.c

# alg_restrict_test.c holds the names the AF_ALG dictionary of the
# net/proto/alg-dict.c linked above draws to the allowlists bind() takes
# under each af_alg_restrict setting, read through the fopen() wrapper.
FAKE_SRCS	+= alg_restrict_test.c

# net/proto/can.c brings the AF_CAN sockaddr generator, whose ifindex
# can_sockaddr_test.c holds to the one raw_bind() and bcm_connect() take
# for any CAN device.
PARENT_SRCS	+= $(TOP)/net/proto/can.c
FAKE_SRCS	+= can_sockaddr_test.c

# can_sockopt_test.c holds the ISO-TP link-layer options of the
# net/proto/can.c linked above to the ones isotp_setsockopt_locked()
# takes.
FAKE_SRCS	+= can_sockopt_test.c

# net/proto/qrtr.c brings the AF_QIPCRTR sockaddr generator, whose node
# qrtr_sockaddr_test.c holds to the one qrtr_bind() takes.
PARENT_SRCS	+= $(TOP)/net/proto/qrtr.c
FAKE_SRCS	+= qrtr_sockaddr_test.c

# net/proto/pppox.c brings the PPPoX sockaddr generator, whose PPPoL2TP
# fd and ids pppol2tp_sockaddr_test.c holds to what pppol2tp_connect()
# takes.
PARENT_SRCS	+= $(TOP)/net/proto/pppox.c
FAKE_SRCS	+= pppol2tp_sockaddr_test.c

# net/proto/ip-sctp.c brings the SCTP option builders, whose assoc_ids
# sctp_sockopt_test.c holds to the ones a one-to-many socket takes.
PARENT_SRCS	+= $(TOP)/net/proto/ip-sctp.c
FAKE_SRCS	+= sctp_sockopt_test.c

# struct_catalog/sctp.c brings the rows of the SCTP options, which
# fake_stubs.c's catalog holds and sctp_catalog_test.c fills, holding
# their assoc_ids to the ones a one-to-many socket takes.
PARENT_SRCS	+= $(TOP)/struct_catalog/sctp.c
FAKE_SRCS	+= sctp_catalog_test.c

# net/proto/packet.c brings the AF_PACKET option builders, whose
# PACKET_FANOUT word packet_sockopt_test.c holds to fanout_add()'s layout.
PARENT_SRCS	+= $(TOP)/net/proto/packet.c
FAKE_SRCS	+= packet_sockopt_test.c

# net/proto/ipv4.c and ipv6.c bring the inet option dispatch, with the
# per-protocol builders its tables name; inet_sockopt_test.c holds a
# socket of protocol 0 to its protocol's options, ipv4_sockopt_test.c the
# IP-level int options to what do_ip_setsockopt() takes, and
# ipv6_sockopt_test.c the IPv6-level ones to what do_ipv6_setsockopt()
# takes, the routing headers to the ones ipv6_set_opt_hdr() keeps and the
# ICMPV6_FILTER block counts to 1 through 8.
PARENT_SRCS	+= $(TOP)/net/proto/ipv4.c \
		   $(TOP)/net/proto/ipv6.c \
		   $(TOP)/net/proto/ip-tcp.c \
		   $(TOP)/net/proto/ip-udp.c \
		   $(TOP)/net/proto/ip-udplite.c \
		   $(TOP)/net/proto/ip-raw.c \
		   $(TOP)/net/proto/icmp6.c \
		   $(TOP)/net/proto/ip-mptcp.c
FAKE_SRCS	+= inet_sockopt_test.c \
		   ipv4_sockopt_test.c \
		   ipv6_sockopt_test.c

# tcp_sockopt_test.c holds the TCP options of the net/proto/ip-tcp.c linked
# above to the addresses and values the kernel parses before anything else.
FAKE_SRCS	+= tcp_sockopt_test.c

# udp_sockopt_test.c holds the UDP options of the net/proto/ip-udp.c and
# ip-udplite.c linked above to the ones udp_lib_setsockopt() takes.
FAKE_SRCS	+= udp_sockopt_test.c

# net/proto/netlink.c brings the AF_NETLINK option builder, whose
# memberships and flags netlink_sockopt_test.c holds to what
# netlink_setsockopt() takes; its message bodies come with the
# net/netlink objects, NETLINK_SRCS.
PARENT_SRCS	+= $(TOP)/net/proto/netlink.c
FAKE_SRCS	+= netlink_sockopt_test.c

# net/proto/rds.c brings the RDS option builder, whose flags, transports
# and latency traces rds_sockopt_test.c holds to what rds_setsockopt()
# takes.
PARENT_SRCS	+= $(TOP)/net/proto/rds.c
FAKE_SRCS	+= rds_sockopt_test.c

# net/proto/rxrpc.c brings the RxRPC option builder, whose
# RXRPC_MANAGE_RESPONSE values rxrpc_sockopt_test.c holds to what
# rxrpc_setsockopt() takes.
PARENT_SRCS	+= $(TOP)/net/proto/rxrpc.c
FAKE_SRCS	+= rxrpc_sockopt_test.c

# net/proto/nfc.c brings the NFC option builder, whose LLCP options
# nfc_sockopt_test.c holds to what nfc_llcp_setsockopt() takes.
PARENT_SRCS	+= $(TOP)/net/proto/nfc.c
FAKE_SRCS	+= nfc_sockopt_test.c

# net/proto/phonet.c brings the Phonet pipe option builder, whose
# options and values phonet_sockopt_test.c holds to what pep_setsockopt()
# takes.
PARENT_SRCS	+= $(TOP)/net/proto/phonet.c
FAKE_SRCS	+= phonet_sockopt_test.c

# net/proto/atm.c brings the ATM PVC option builder, whose options and
# QoS atm_sockopt_test.c holds to what vcc_setsockopt() takes.
PARENT_SRCS	+= $(TOP)/net/proto/atm.c
FAKE_SRCS	+= atm_sockopt_test.c

# net/proto/bluetooth.c brings the Bluetooth option builder, whose
# options and values bluetooth_sockopt_test.c holds to what the handlers
# in net/bluetooth/ take.  Both compile to nothing without USE_BLUETOOTH.
PARENT_SRCS	+= $(TOP)/net/proto/bluetooth.c
FAKE_SRCS	+= bluetooth_sockopt_test.c

# fds/pidfd.c brings the pidfd pool's provider, which registers itself at
# load time.  pidfd_pick_test.c runs its picker over a pool of one pidfd the
# test has closed, with the close reports taken through the hook of
# dup_pool_test.c.
PARENT_SRCS	+= $(TOP)/fds/pidfd.c
FAKE_SRCS	+= pidfd_pick_test.c

# fds/signalfd.c brings the signalfd pool's provider, which registers itself
# at load time.  signalfd_pool_test.c runs its init hook against the
# object-pool hooks in fake_objects.c.
PARENT_SRCS	+= $(TOP)/fds/signalfd.c
FAKE_SRCS	+= signalfd_pool_test.c

# utils/writer-watch.c brings the --writer-watch breakpoint's probe, open
# and arm.  writer_watch_test.c answers their perf_event_open() with a model
# of the kernel's checks, through the fake_syscall hook of landlock_test.c.
PARENT_SRCS	+= $(TOP)/utils/writer-watch.c
FAKE_SRCS	+= writer_watch_test.c

# childops/fs/inode-spewer.c brings inode_spewer_reap(), which
# inode_spewer_test.c runs over spew dirs and a planted symlink in a tmp/
# of its own.  Same section-per-function treatment as the parent TUs
# above.
PARENT_SRCS	+= $(TOP)/childops/fs/inode-spewer.c
FAKE_SRCS	+= inode_spewer_test.c

# fds/sparse-files.c, writeable-pagecache.c and pagecache.c bring the
# sparse-file, writeable page-cache and page-cache pools' providers, which
# register themselves at load time.  planted_name_test.c runs their init
# hooks against the object-pool hooks in fake_objects.c, with a symlink
# planted under one of their names.  Same section-per-function treatment
# as the parent TUs above.
PARENT_SRCS	+= $(TOP)/fds/sparse-files.c \
		   $(TOP)/fds/writeable-pagecache.c \
		   $(TOP)/fds/pagecache.c
FAKE_SRCS	+= planted_name_test.c

# fds/scratch_block.c brings the scratch block pool's provider, which
# registers itself at load time.  scratch_block_test.c runs its root's
# create and a slot's image over a tmp dir of its own, with a symlink and
# another uid's dir under the root's name; the loop and mount steps are
# not reached.  Same section-per-function treatment as the parent TUs
# above.
PARENT_SRCS	+= $(TOP)/fds/scratch_block.c
FAKE_SRCS	+= scratch_block_test.c

# syscalls/fs/lseek.c and llseek.c bring syscall_lseek and syscall_llseek,
# whose sanitisers seek_sanitise_test.c runs over a fake sparse-file pool
# holding one file.  Same section-per-function treatment as the parent TUs
# above.
PARENT_SRCS	+= $(TOP)/syscalls/fs/lseek.c \
		   $(TOP)/syscalls/fs/llseek.c
FAKE_SRCS	+= seek_sanitise_test.c

# child/child-sentinel.c brings the divergence sentinel's tick.
# sentinel_test.c answers its uname() and sysinfo() with a model, through
# the fake_syscall hook of landlock_test.c, and stands in for the pre-crash
# ring it records each divergence in.
PARENT_SRCS	+= $(TOP)/child/child-sentinel.c
FAKE_SRCS	+= sentinel_test.c

# syscalls/fs/close.c, close_range.c and fcntl.c and
# syscalls/pidfd/pidfd_getfd.c bring syscall_close, syscall_close_range,
# syscall_fcntl and syscall_pidfd_getfd, whose post handlers
# dup_pool_test.c drives against its fake object pool, and fds/fds-dup.c
# the pooling of a copied fd that dup.c and fcntl.c share.  Same
# section-per-function treatment as the parent TUs above.
PARENT_SRCS	+= $(TOP)/syscalls/fs/close.c \
		   $(TOP)/syscalls/fs/close_range.c \
		   $(TOP)/syscalls/fs/fcntl.c \
		   $(TOP)/syscalls/pidfd/pidfd_getfd.c \
		   $(TOP)/fds/fds-dup.c

# syscalls/socket/accept.c and socketcall.c bring the accept entries and
# syscall_socketcall, whose post handlers dup_pool_test.c drives the same
# way.
PARENT_SRCS	+= $(TOP)/syscalls/socket/accept.c \
		   $(TOP)/syscalls/socket/socketcall.c

# syscalls/fs/open.c and creat.c bring the open family, whose post handlers
# dup_pool_test.c drives against the same pool, and fds/fds-pool.c the
# capped pool they put a file or directory in; it drives the post handlers
# of syscalls/ioctl.c, linked above, syscalls/io_uring/io_uring_setup.c,
# linked below, syscalls/poll/epoll_create.c, syscalls/pidfd/pidfd_open.c,
# syscalls/signal/signalfd.c, syscalls/fs/mount/open_tree.c, fsopen.c and
# fspick.c the same way, open_tree through fds/mount.c's post_mount_fd()
# and the other two through fds/fs_ctx.c's post_fs_ctx_fd().
# syscalls/fs/ctime-rule.c brings the rule openat's O_PATH oracle judges a
# held ctime by, which ctime_rule_test.c checks.
PARENT_SRCS	+= $(TOP)/syscalls/fs/open.c \
		   $(TOP)/syscalls/fs/ctime-rule.c \
		   $(TOP)/syscalls/fs/creat.c \
		   $(TOP)/syscalls/poll/epoll_create.c \
		   $(TOP)/syscalls/pidfd/pidfd_open.c \
		   $(TOP)/syscalls/perf/perf_event_open.c \
		   $(TOP)/syscalls/signal/signalfd.c \
		   $(TOP)/syscalls/fs/mount/open_tree.c \
		   $(TOP)/syscalls/fs/mount/fsopen.c \
		   $(TOP)/syscalls/fs/mount/fspick.c \
		   $(TOP)/fds/mount.c \
		   $(TOP)/fds/fds-pool.c \
		   $(TOP)/dispatch/syscall-retfd.c

# syscalls/fs/stat/newstat.c, newlstat.c, newfstat.c and stat.c bring
# syscall_newstat, syscall_newlstat, syscall_newfstatat, syscall_newfstat
# and syscall_statx, whose sanitisers and post handlers
# stat_recall_test.c runs on a file of its own, and stat-recall.c the
# verdict their re-call oracles reach; statfs.c and fstatfs.c bring
# syscall_statfs and syscall_fstatfs, which it runs the same way, and
# file_getattr.c syscall_file_getattr, whose re-call it answers through
# landlock_test.c's syscall() seam; file_setattr.c brings
# syscall_file_setattr, whose testfile pin arg_coupling_test.c counts.  syscalls/fs/mount/statmount.c
# brings syscall_statmount, whose sanitiser and post handler it runs on
# the mount / lies on, and whose pool of mount ids mount_pool_test.c holds
# to ids a real statmount() answers for.  syscalls/fs/mount/listmount.c
# brings syscall_listmount, whose pool the same test holds to ids a real
# listmount() lists under, and whose re-call listmount_recall_test.c runs
# on a mount of the host's own.
PARENT_SRCS	+= $(TOP)/syscalls/fs/mount/statmount.c \
		   $(TOP)/syscalls/fs/mount/listmount.c \
		   $(TOP)/syscalls/fs/stat/statfs.c \
		   $(TOP)/syscalls/fs/stat/fstatfs.c \
		   $(TOP)/syscalls/fs/stat/newstat.c \
		   $(TOP)/syscalls/fs/stat/newlstat.c \
		   $(TOP)/syscalls/fs/stat/newfstat.c \
		   $(TOP)/syscalls/fs/stat/stat.c \
		   $(TOP)/syscalls/fs/stat/file_getattr.c \
		   $(TOP)/syscalls/fs/stat/file_setattr.c \
		   $(TOP)/syscalls/fs/stat/stat-recall.c

# syscalls/bpf.c and its sibling TUs bring syscall_bpf, whose sanitiser
# bpf_gen_test.c runs, and whose BPF_PROG_STREAM_OPEN post handler
# dup_pool_test.c drives against its fake object pool.  The program
# generators the other arms reach are linked as they are, and
# the struct_catalog/bpf*.c tables bring the map, program and attach type
# lists the sanitisers draw from; the pickers the arms draw their fds from
# are faked in fake_fds.c.  The schema fill the link_create sanitiser takes
# an attach type's tail from is args/struct_validate.c, in REAL_SRCS, run on
# the bpf_attr row of the catalog fake_stubs.c holds.
PARENT_SRCS	+= $(wildcard $(TOP)/syscalls/bpf*.c) \
		   $(wildcard $(TOP)/net/bpf/*.c) \
		   $(wildcard $(TOP)/struct_catalog/bpf*.c)

# syscalls/fs/read.c, syscalls/mq/mq_timedreceive.c, the getters and
# listers under syscalls/xattr/ and the value-buffer pickers they share
# bring the entries whose sanitisers arg_coupling_test.c runs under the
# count rule; post_oracle_test.c runs the xattr post handlers' bounds, and
# xattr_recall_test.c their re-calls, on files of its own.
PARENT_SRCS	+= $(TOP)/syscalls/fs/read.c \
		   $(TOP)/syscalls/mq/mq_timedreceive.c \
		   $(TOP)/syscalls/xattr/getxattr.c \
		   $(TOP)/syscalls/xattr/lgetxattr.c \
		   $(TOP)/syscalls/xattr/fgetxattr.c \
		   $(TOP)/syscalls/xattr/listxattr.c \
		   $(TOP)/syscalls/xattr/listxattrat.c \
		   $(TOP)/args/pools/xattr.c

# syscalls/clock/clock_getres.c, syscalls/process/getrlimit.c,
# getrusage.c, prlimit64.c and syscalls/fs/stat/sysfs.c bring the
# selector re-call oracles whose sanitisers and post handlers
# selector_recall_test.c runs, sysfs's answered through landlock_test.c's
# syscall() seam, and utils/rlimit-safe.c the resource picks prlimit64's
# sanitiser makes.
PARENT_SRCS	+= $(TOP)/syscalls/clock/clock_getres.c \
		   $(TOP)/syscalls/process/getrlimit.c \
		   $(TOP)/syscalls/process/getrusage.c \
		   $(TOP)/syscalls/process/prlimit64.c \
		   $(TOP)/syscalls/fs/stat/sysfs.c \
		   $(TOP)/utils/rlimit-safe.c

# syscalls/fs/readlink.c brings readlink, whose count bound
# post_oracle_test.c drives, and readlinkat, whose re-call
# readlink_recall_test.c runs on symlinks of its own.
PARENT_SRCS	+= $(TOP)/syscalls/fs/readlink.c

# syscalls/fs/path/name_to_handle_at.c brings name_to_handle_at, whose
# pathname and flags name_to_handle_at_test.c runs its sanitiser on.
PARENT_SRCS	+= $(TOP)/syscalls/fs/path/name_to_handle_at.c

# dispatch/results.c brings the fd and length scoreboards results_test.c
# has handle_success() and handle_failure() score.
PARENT_SRCS	+= $(TOP)/dispatch/results.c

# strategy/strategy-frontier-window.c brings frontier_window_advance(),
# whose rotations frontier_window_test.c runs over one syscall's ring.
PARENT_SRCS	+= $(TOP)/strategy/strategy-frontier-window.c

# syscalls/socket/getsockname.c and getpeername.c bring getsockname and
# getpeername, whose re-calls sockname_recall_test.c runs on sockets of
# its own, handed to the sanitisers through post_oracle_test.c's
# fd_from_socketinfo(); sockname-recall.c is the oracle both run.
PARENT_SRCS	+= $(TOP)/syscalls/socket/getsockname.c \
		   $(TOP)/syscalls/socket/getpeername.c \
		   $(TOP)/syscalls/socket/sockname-recall.c

# syscalls/cred/setgroups.c brings setgroups, whose getgroups() and
# /proc/self/status compares post_oracle_test.c runs.
PARENT_SRCS	+= $(TOP)/syscalls/cred/setgroups.c

# syscalls/clock/gettimeofday.c and clock_gettime.c,
# syscalls/timer/timer_gettime.c and timerfd_gettime.c and
# syscalls/itimer/getitimer.c bring the wall-clock compare and the range
# checks post_oracle_test.c runs on native and compat answers.
PARENT_SRCS	+= $(TOP)/syscalls/clock/gettimeofday.c \
		   $(TOP)/syscalls/clock/clock_gettime.c \
		   $(TOP)/syscalls/timer/timer_gettime.c \
		   $(TOP)/syscalls/timer/timerfd_gettime.c \
		   $(TOP)/syscalls/itimer/getitimer.c

# syscalls/io_uring/io_uring_register.c brings io_uring_register, whose
# per-opcode retval shapes post_oracle_test.c runs, and the payload
# builders its sanitiser calls.
PARENT_SRCS	+= $(TOP)/syscalls/io_uring/io_uring_register.c \
		   $(TOP)/syscalls/io_uring/io_uring_register-payloads.c

# syscalls/fsnotify/fanotify_init.c and syscalls/timer/timerfd_create.c
# bring fanotify_init and timerfd_create, whose published fds
# post_oracle_test.c checks the tags of.
PARENT_SRCS	+= $(TOP)/syscalls/fsnotify/fanotify_init.c \
		   $(TOP)/syscalls/timer/timerfd_create.c

# syscalls/timer/timer_create.c brings timer_create, whose timers' signal
# timer_create_test.c holds to the set health/signals-safelist.c defines,
# and whose post handlers post_oracle_test.c hands the timer id the kernel
# writes.  syscalls/mq/mq_notify.c brings mq_notify, whose sigevent the
# same test reads, as it does timer_create's, as a compat call's kernel
# reads it, and whose SIGEV_THREAD cookie and netlink socket it checks
# with fake_fds.c's socket picker.
PARENT_SRCS	+= $(TOP)/syscalls/timer/timer_create.c \
		   $(TOP)/syscalls/mq/mq_notify.c \
		   $(TOP)/health/signals-safelist.c
FAKE_SRCS	+= timer_create_test.c

# fanotify_init.c's get_fanotify_init_flags() draws the flags the fanotify
# provider makes its groups with, which fanotify_flags_test.c checks.
FAKE_SRCS	+= fanotify_flags_test.c

# syscalls/fs/fallocate.c and syscalls/fs/ftruncate.c bring fallocate,
# ftruncate and ftruncate64, whose post handlers post_oracle_test.c checks
# invalidate the pooled mappings of the file the kernel cut, through a
# fake of mm/maps-proc.c's invalidate_obj_mmap_by_fd().
PARENT_SRCS	+= $(TOP)/syscalls/fs/fallocate.c \
		   $(TOP)/syscalls/fs/ftruncate.c

# syscalls/signal/rt_sigpending.c brings rt_sigpending, whose
# untouched-buffer check and /proc/self/status compare post_oracle_test.c
# runs.
PARENT_SRCS	+= $(TOP)/syscalls/signal/rt_sigpending.c

# syscalls/aio/io_submit.c brings io_submit, whose iocb pointer array
# arg_coupling_test.c reads at the call's width, with no aio context set
# up and the post handler's pool publishes hooked.
PARENT_SRCS	+= $(TOP)/syscalls/aio/io_submit.c

# syscalls/aio/io_setup.c brings io_setup, whose untouched-buffer check
# post_oracle_test.c runs, counting the contexts its registrar pools
# through landlock_test.c's publish_resource() hook.
PARENT_SRCS	+= $(TOP)/syscalls/aio/io_setup.c

# syscalls/aio/io_destroy.c brings io_destroy, whose post handler
# arg_coupling_test.c has drop the context the call took down from a pool
# of the test's own.
PARENT_SRCS	+= $(TOP)/syscalls/aio/io_destroy.c

# syscalls/lsm/lsm_get_self_attr.c brings lsm_get_self_attr, whose re-call
# selector_recall_test.c runs against a fake of the syscall.
PARENT_SRCS	+= $(TOP)/syscalls/lsm/lsm_get_self_attr.c

# syscalls/concurrency/get_robust_list.c and syscalls/sched/sched_getattr.c,
# sched_getparam.c and sched_rr_get_interval.c bring get_robust_list,
# sched_getattr, sched_getparam and sched_rr_get_interval, whose re-calls
# on the calling task pid_recall_test.c runs.
PARENT_SRCS	+= $(TOP)/syscalls/concurrency/get_robust_list.c \
		   $(TOP)/syscalls/sched/sched_getattr.c \
		   $(TOP)/syscalls/sched/sched_getparam.c \
		   $(TOP)/syscalls/sched/sched_rr_get_interval.c

# ioctls/tun.c brings the tun group, which registers itself at load time;
# tun_ioctl_test.c holds the args its sanitiser draws to what
# __tun_chr_ioctl() takes.
PARENT_SRCS	+= $(TOP)/ioctls/tun.c
FAKE_SRCS	+= tun_ioctl_test.c

# ioctls/vt.c and its five family files bring the vt group, which
# registers itself at load time; vt_ioctl_test.c holds the termio and
# TIOCSIG args its sanitiser draws to what the tty layer reads.
PARENT_SRCS	+= $(TOP)/ioctls/vt.c \
		   $(TOP)/ioctls/vt-font.c \
		   $(TOP)/ioctls/vt-kd.c \
		   $(TOP)/ioctls/vt-tioc.c \
		   $(TOP)/ioctls/vt-unimap.c \
		   $(TOP)/ioctls/vt-vt.c
FAKE_SRCS	+= vt_ioctl_test.c

# ioctls/gpio.c brings the gpio group, which registers itself at load time;
# ioctl_sanitise_test.c holds the arg its sanitiser draws to the one the
# final call carries.
PARENT_SRCS	+= $(TOP)/ioctls/gpio.c

# ioctls/uinput.c brings the uinput group, whose requests that take a value
# as the arg ioctl_args_test.c holds to a number in the kernel's range.
PARENT_SRCS	+= $(TOP)/ioctls/uinput.c

# ioctls/rtc.c brings the rtc group, whose setters that take a value as the
# arg ioctl_args_test.c holds to one in the kernel's range.
PARENT_SRCS	+= $(TOP)/ioctls/rtc.c

# ioctls/cec.c brings the cec group, which registers itself at load time;
# ioctl_hw_claim_test.c holds the chips the gpio group above takes, and the
# adapters this one does, to the ones a simulator made, with the kernel's
# answers handed through the ioctl() stand-in.
PARENT_SRCS	+= $(TOP)/ioctls/cec.c
FAKE_SRCS	+= ioctl_hw_claim_test.c

# ioctls/ioctl-claim.c brings ioctl_group_claims(), which ioctl_claim_test.c
# runs over groups of its own and /dev/null, named by the host's
# /proc/devices through the map_dev() linked below.
PARENT_SRCS	+= $(TOP)/ioctls/ioctl-claim.c
FAKE_SRCS	+= ioctl_claim_test.c

# ioctls/iommufd.c brings the iommufd group, whose structs for the commands
# that refuse a stray flag or reserved word iommufd_args_test.c holds to a
# model of the handlers' checks.
PARENT_SRCS	+= $(TOP)/ioctls/iommufd.c
FAKE_SRCS	+= iommufd_args_test.c

# ioctls/vhost.c brings the vhost group, whose feature words and vDPA config
# requests vhost_args_test.c holds to what the drivers read.
PARENT_SRCS	+= $(TOP)/ioctls/vhost.c
FAKE_SRCS	+= vhost_args_test.c

# ioctls/vduse.c, linked above for the groups that return an fd, is the group
# whose create config and device names vduse_args_test.c holds to the driver's
# checks.
FAKE_SRCS	+= vduse_args_test.c

# ioctls/snd.c and the class files it dispatches to bring the sound group
# whole: snd_pcm_test.c holds the PCM sanitiser's hw_params to a model of the
# kernel's mask and interval checks, snd_seq_test.c the sequencer's client
# numbers to the kernel's client table, and snd_fd_test.c the request the
# group picks for an fd to the class of node the fd is.
PARENT_SRCS	+= $(TOP)/ioctls/snd.c $(TOP)/ioctls/snd-ctl.c \
		   $(TOP)/ioctls/snd-pcm.c $(TOP)/ioctls/snd-rawmidi.c \
		   $(TOP)/ioctls/snd-timer.c $(TOP)/ioctls/snd-seq.c \
		   $(TOP)/ioctls/snd-oss.c $(TOP)/ioctls/snd-compress.c
FAKE_SRCS	+= snd_pcm_test.c snd_seq_test.c snd_fd_test.c

# net/sockaddr.c brings generate_sockaddr(), whose fallback for a family with
# no generator sockaddr_test.c holds to the lengths the kernel takes.
PARENT_SRCS	+= $(TOP)/net/sockaddr.c
FAKE_SRCS	+= sockaddr_test.c

# ioctls/binder.c brings the binder group, whose BINDER_WRITE_READ struct and
# share of protocol words binder_args_test.c holds to what binder_ioctl() reads.
PARENT_SRCS	+= $(TOP)/ioctls/binder.c
FAKE_SRCS	+= binder_args_test.c

# syscalls/sched/sched_setattr.c brings syscall_sched_setattr, whose
# utilization clamps sched_setattr_test.c holds to what uclamp_validate()
# takes.
PARENT_SRCS	+= $(TOP)/syscalls/sched/sched_setattr.c
FAKE_SRCS	+= sched_setattr_test.c

# syscalls/fs/write.c and syscalls/fs/splice/vmsplice.c bring writev /
# pwritev / pwritev2 and vmsplice, whose iovec sanitisers and post
# handler arg_coupling_test.c runs over compat arrays on the last
# iovec-pool slice, and syscalls/process/process_vm_readv.c and
# process_vm_writev.c the process_vm pair, whose directional scrub
# the same case runs.  The writeable-pagecache fd pick the pwritev
# sanitisers reach is faked there, returning -1 for an empty pool.
PARENT_SRCS	+= $(TOP)/syscalls/fs/write.c \
		   $(TOP)/syscalls/fs/splice/vmsplice.c \
		   $(TOP)/syscalls/process/process_vm_readv.c \
		   $(TOP)/syscalls/process/process_vm_writev.c

# syscalls/ipc/sysv/shmat.c brings shmat, whose sanitiser
# arg_coupling_test.c runs over a fake pool mapping, which the get_map()
# of post_oracle_test.c hands out, and a SysV segment of the test's own,
# and ipc.c the ipc() multiplexer, whose sanitiser, .vet_final hook and
# .cleanup it runs with the sysv id pickers faked there.  semctl.c brings
# semctl, whose array-building sanitiser it runs too, msgctl.c msgctl,
# whose IPC_SET buffer it checks, and ipc-common.c the post-state helpers
# their post handlers reach.  shmctl.c brings shmctl, whose untouched-
# buffer check post_oracle_test.c runs with semctl's and msgctl's,
# msgsnd.c msgsnd, whose flag draw arg_coupling_test.c checks, and shmdt.c
# shmdt, whose sanitiser it runs against a stand-in for shmat().
PARENT_SRCS	+= $(TOP)/syscalls/ipc/sysv/shmdt.c \
		   $(TOP)/syscalls/ipc/sysv/shmat.c \
		   $(TOP)/syscalls/ipc/sysv/ipc.c \
		   $(TOP)/syscalls/ipc/sysv/semctl.c \
		   $(TOP)/syscalls/ipc/sysv/msgctl.c \
		   $(TOP)/syscalls/ipc/sysv/msgsnd.c \
		   $(TOP)/syscalls/ipc/sysv/shmctl.c \
		   $(TOP)/syscalls/ipc/sysv/ipc-common.c

# syscalls/mm/numa/get_mempolicy.c brings get_mempolicy, whose sanitiser
# arg_coupling_test.c runs over the fake pool mapping the mm tests use
# and whose re-call selector_recall_test.c runs against a fake, and
# syscalls/socket/send.c send and sendto, whose shared sanitiser
# arg_coupling_test.c runs the same way, with the sendmsg builders an
# ASAN build keeps linked faked there.
PARENT_SRCS	+= $(TOP)/syscalls/mm/numa/get_mempolicy.c \
		   $(TOP)/syscalls/socket/send.c

# fds/sockets-lane.c brings lane_netlink_socketinfo(), which the sendmsg
# sanitiser of the send.c linked above calls, and which lane_socket_test.c
# runs over a socket pool it installs through the get_objhead() stand-in,
# with the netlink sockets of the fake_net.c seam.  userns_lane_test.c runs
# check_uid() in a lane child, with lane_socket_test.c's lane flag, and
# utils/isolation.c's setup_private_net() in a netns unshared as the
# lane's is, and in one a lane child's later unshare makes, through the
# sanitiser and post handler of syscalls/process/unshare.c.
PARENT_SRCS	+= $(TOP)/fds/sockets-lane.c \
		   $(TOP)/utils/isolation.c \
		   $(TOP)/syscalls/process/unshare.c
FAKE_SRCS	+= lane_socket_test.c \
		   userns_lane_test.c

# fds/sockets-pick.c brings get_rand_socket_fd_of_triplet(), which
# socket_pick_test.c runs over the socket pools it installs through the
# get_objhead() stand-in.
PARENT_SRCS	+= $(TOP)/fds/sockets-pick.c
FAKE_SRCS	+= socket_pick_test.c

# fds/sockets-probe.c brings the startup probe of the socket families, which
# sockets_probe_test.c runs against a model of the kernel's families behind
# the socket() seam of fake_net.c.
PARENT_SRCS	+= $(TOP)/fds/sockets-probe.c
FAKE_SRCS	+= sockets_probe_test.c

# fds/fds-pick.c brings get_random_fd(), whose draw of a protected number
# fd_pick_test.c holds to a retry and, once the budget is spent, to -1.
PARENT_SRCS	+= $(TOP)/fds/fds-pick.c
FAKE_SRCS	+= fd_pick_test.c

# syscalls/process/seccomp.c and syscalls/concurrency/set_robust_list.c
# bring seccomp, whose GET_ACTION_AVAIL word, and set_robust_list, whose
# self-linked head, scrub_inputs_test.c follows through the blanket scrub,
# and syscalls/process/listns.c listns, whose request it checks the
# record owns once the sanitiser has moved it into the pool, and whose
# count bound post_oracle_test.c drives.
PARENT_SRCS	+= $(TOP)/syscalls/process/seccomp.c \
		   $(TOP)/syscalls/concurrency/set_robust_list.c \
		   $(TOP)/syscalls/process/listns.c

# syscalls/hardware/getrandom.c brings getrandom, whose sanitiser and
# .vet_final hook arg_coupling_test.c runs over a real mapping, as the
# sanitiser stamps the buffer it hands the kernel.
PARENT_SRCS	+= $(TOP)/syscalls/hardware/getrandom.c

# syscalls/syslog.c brings syslog, whose sanitiser and .vet_final hook
# arg_coupling_test.c runs over the fake pool mapping, which the get_map()
# of post_oracle_test.c hands out.
PARENT_SRCS	+= $(TOP)/syscalls/syslog.c

# syscalls/mm/mprotect.c, munmap.c and madvise.c bring mprotect,
# pkey_mprotect, munmap and madvise, whose sanitisers arg_coupling_test.c
# runs over a fake pool mapping, and mm/maps-arg.c the
# common_set_mmap_ptr_len() they pick their range with and the
# map_range_vet() validate_arg_coupling() holds it to.  The pkey pool,
# the heap-slip log, the /proc/self/maps oracle and the pool
# invalidation they reach are faked there.
PARENT_SRCS	+= $(TOP)/syscalls/mm/mprotect.c \
		   $(TOP)/syscalls/mm/munmap.c \
		   $(TOP)/syscalls/mm/madvise.c \
		   $(TOP)/mm/maps-arg.c

# syscalls/mm/process_madvise.c brings process_madvise, whose .vet_final
# hook arg_coupling_test.c runs over arrays in the iovec pool, and whose
# sanitiser it runs with a pidfd for the test process.
PARENT_SRCS	+= $(TOP)/syscalls/mm/process_madvise.c

# syscalls/mm/mremap.c and mincore.c bring mremap and mincore, whose
# sanitisers and post handlers arg_coupling_test.c runs over the same
# fake pool mapping, mmap.c mmap and mmap2, whose sanitiser it runs with
# an empty fd pool, flags drawn from a random subset, and the huge page
# size and post_mmap()'s dirty walk faked there, and mm/image-segments.c
# the image table the test fills from the binary's own segments, which
# mremap's fixed target is kept off.
PARENT_SRCS	+= $(TOP)/syscalls/mm/mremap.c \
		   $(TOP)/syscalls/mm/mincore.c \
		   $(TOP)/syscalls/mm/mmap.c \
		   $(TOP)/mm/image-segments.c

# syscalls/poll/epoll_wait.c and epoll_pwait.c bring the epoll_wait
# family, whose shared .vet_final hook arg_coupling_test.c runs through
# validate_arg_coupling().
PARENT_SRCS	+= $(TOP)/syscalls/poll/epoll_wait.c \
		   $(TOP)/syscalls/poll/epoll_pwait.c

# syscalls/process/wait4.c, waitpid.c and waitid.c bring the wait family,
# whose .vet_final hooks pidns_init_test.c runs through
# validate_arg_coupling().
PARENT_SRCS	+= $(TOP)/syscalls/process/wait4.c \
		   $(TOP)/syscalls/process/waitpid.c \
		   $(TOP)/syscalls/process/waitid.c

# syscalls/mm/numa/set_mempolicy_home_node.c brings set_mempolicy_home_node,
# whose sanitiser and .vet_final hook arg_coupling_test.c runs over the
# fake pool mapping the munmap tests use, and so does
# syscalls/mm/remap_file_pages.c for remap_file_pages.
# syscalls/mm/mseal.c brings mseal, whose sanitiser maps a real scratch
# mapping in the test process and whose hook and cleanup the same test
# runs.  syscalls/mm/numa/move_pages.c brings move_pages, whose sanitiser
# and hook it runs too, the arrays on the heap with every map lookup empty.
# syscalls/mm/map_shadow_stack.c brings map_shadow_stack, whose post
# handler's unmap it holds to a stand-in mapping through the munmap wrap.
PARENT_SRCS	+= $(TOP)/syscalls/mm/numa/set_mempolicy_home_node.c \
		   $(TOP)/syscalls/mm/mseal.c \
		   $(TOP)/syscalls/mm/remap_file_pages.c \
		   $(TOP)/syscalls/mm/numa/move_pages.c \
		   $(TOP)/syscalls/mm/map_shadow_stack.c

# objects/registry-pick.c and registry.c bring the pool readers:
# get_random_object(), objpool_check(), objects_empty() and
# objects_pool_empty(), and the for_each_obj snapshot.  They read the
# pools a test installs through the get_objhead() stand-in, or none:
# keyctl's sanitiser asks for a key serial pool that is not there.
# objects/objpool-arena.c brings the arena a child's local pools live
# in, which objpool_reader_test.c builds its pools from.
# mm/maps-lifecycle.c brings clone_global_mmap_pool(), whose dedup walk
# the same test runs over a local pool that already holds every global
# map, so it never reaches the alloc_object() and add_object() of a
# fresh clone.
PARENT_SRCS	+= $(TOP)/objects/registry-pick.c \
		   $(TOP)/objects/registry.c \
		   $(TOP)/objects/objpool-arena.c \
		   $(TOP)/mm/maps-lifecycle.c
FAKE_SRCS	+= objpool_reader_test.c

# objects/registry-lifecycle.c and registry-pool.c bring the real
# add_object(), its publish and prune, and lib/publish_resource.c the
# wrapper that files an object through it; add_object_test.c runs both
# over a pool of its own.  The fd hashes they reach are fakes of
# fake_objects.c.  dup_pool_test.c's destroy_object() takes the calls
# the other tests make through a wrap, and its publish_resource() the
# ones of the publish_resource() wrap above through its hook, which
# leaves the real functions to this test.
PARENT_SRCS	+= $(TOP)/objects/registry-lifecycle.c \
		   $(TOP)/objects/registry-pool.c \
		   $(TOP)/lib/publish_resource.c
FAKE_SRCS	+= add_object_test.c
LDFLAGS		+= -Wl,--wrap=destroy_object

# maps_name_test.c runs map_destructor(), map_destructor_shared(), mmap_fd()
# and the pool clones of the mm/maps-lifecycle.c linked above over fake
# pools, and the post handler of the syscalls/mm/mmap.c linked above too.
FAKE_SRCS	+= maps_name_test.c

# maps_pick_test.c runs get_map_handle() over a pool it installs through
# the get_objhead() stand-in.
PARENT_SRCS	+= $(TOP)/mm/maps-pick.c
FAKE_SRCS	+= maps_pick_test.c

# maps_initial_test.c builds the initial anon pool of mm/maps-initial.c in a
# child under an RLIMIT_AS cap, through the get_objhead() stand-in and the
# object hooks.
PARENT_SRCS	+= $(TOP)/mm/maps-initial.c
FAKE_SRCS	+= maps_initial_test.c

# utils/pc_format.c brings pc_to_string() for the code that logs a PC, and
# pc_to_source_line(), which pc_format_test.c runs against an addr2line
# that never answers.
PARENT_SRCS	+= $(TOP)/utils/pc_format.c
FAKE_SRCS	+= pc_format_test.c

# syscalls/perf/ brings the perf_event_attr body builders, linked for
# maybe_fill_perf_attr_body() with the sample, tuple and config pickers it
# draws from and the PMU table those read, which stays empty here.
# struct_catalog/perf.c brings the field rows that describe the struct.
# perf_attr_test.c fills attrs through that entry point and holds them to the
# rules perf_copy_attr() applies, and the rows to the struct.
PARENT_SRCS	+= $(TOP)/syscalls/perf/perf_event_open-attr-build.c \
		   $(TOP)/syscalls/perf/perf_event_open-config-picker.c \
		   $(TOP)/syscalls/perf/perf_event_open-pmu-discovery.c \
		   $(TOP)/syscalls/perf/perf_event_open-sample-flags.c \
		   $(TOP)/syscalls/perf/perf_event_open-tuples.c \
		   $(TOP)/struct_catalog/perf.c
FAKE_SRCS	+= perf_attr_test.c

# syscalls/landlock/landlock_add_rule.c brings syscall_landlock_add_rule,
# whose sanitiser landlock_test.c runs and holds to what the kernel answers a
# rule with, fds/landlock.c the provider, whose init hook it runs against
# the fake object-pool hooks and a model of the Landlock syscalls, and
# landlock_create_ruleset.c syscall_landlock_create_ruleset, whose sanitiser
# and post handler it runs against the same model, with args/csfu.c the
# size-bucket builder the sanitiser draws its attr from.
PARENT_SRCS	+= $(TOP)/syscalls/landlock/landlock_add_rule.c \
		   $(TOP)/syscalls/landlock/landlock_create_ruleset.c \
		   $(TOP)/fds/landlock.c \
		   $(TOP)/fds/fds-diag.c \
		   $(TOP)/args/csfu.c
FAKE_SRCS	+= landlock_test.c

# lib/numa.c brings cpulist_weight(), which numa_test.c holds to the cpu
# lists the kernel prints and to lists it cannot count.
PARENT_SRCS	+= $(TOP)/lib/numa.c
FAKE_SRCS	+= numa_test.c

# syscalls/sched/getcpu.c and syscalls/cred/capget.c bring getcpu and
# capget, whose post handlers post_oracle_test.c drives through their own
# sanitisers, capget's re-call against a model through fake_syscall.
PARENT_SRCS	+= $(TOP)/syscalls/sched/getcpu.c \
		   $(TOP)/syscalls/cred/capget.c

# syscalls/cred/setreuid.c, setresuid.c, setregid.c and setresgid.c bring
# the set*id calls whose getres[ug]id() compares post_oracle_test.c runs.
PARENT_SRCS	+= $(TOP)/syscalls/cred/setreuid.c \
		   $(TOP)/syscalls/cred/setresuid.c \
		   $(TOP)/syscalls/cred/setregid.c \
		   $(TOP)/syscalls/cred/setresgid.c

# fds/bpf.c brings the bpf object pickers bpf_pick_test.c runs against the
# pools it installs through the get_objhead() stand-in, and
# objects/dispatch.c the fd_from_object() they read an object's fd with.
PARENT_SRCS	+= $(TOP)/fds/bpf.c \
		   $(TOP)/objects/dispatch.c
FAKE_SRCS	+= bpf_pick_test.c

# args/pools/pathnames.c brings the pathname pool, which
# pathname_pool_test.c builds from -V directories of its own.
PARENT_SRCS	+= $(TOP)/args/pools/pathnames.c
FAKE_SRCS	+= pathname_pool_test.c

# io_uring_register_test.c runs io_uring_register's sanitiser, linked above
# for post_oracle_test.c, and holds it to the payloads the kernel takes.
FAKE_SRCS	+= io_uring_register_test.c

# syscalls/io_uring/io_uring_setup.c brings io_uring_setup's sanitiser,
# which io_uring_setup_test.c holds to the kernel's flag and size checks.
PARENT_SRCS	+= $(TOP)/syscalls/io_uring/io_uring_setup.c
FAKE_SRCS	+= io_uring_setup_test.c

# fds/io_uring.c brings the io_uring provider, which registers itself at
# load time and publishes the ring the children submit to, and
# syscalls/io_uring/io_uring_enter.c the sanitiser that builds SQEs on it
# and the .vet_final hook that keeps a call's count off every other ring.
# io_uring_enter_test.c runs the provider's init hook against a model of
# io_uring_setup() and the object-pool hooks in fake_objects.c, then the
# sanitiser, and the hook through validate_arg_coupling().
PARENT_SRCS	+= $(TOP)/fds/io_uring.c \
		   $(TOP)/syscalls/io_uring/io_uring_enter.c
FAKE_SRCS	+= io_uring_enter_test.c

# args/gen_arg_time.c brings the time generators, in place of
# fake_arg_gens.c's stand-ins, which gen_arg_time_test.c holds to the
# layout each call's ABI reads, syscalls/timer/timer_settime.c the
# sanitiser that rewrites ARG_ITIMERSPEC's struct, and
# syscalls/fs/timestamp/utimensat.c, futimesat.c, utimes.c,
# syscalls/timer/timerfd_settime.c, syscalls/poll/pselect6.c,
# syscalls/poll/select.c, syscalls/clock/adjtimex.c and
# syscalls/clock/clock_adjtime.c ones that build their own.
PARENT_SRCS	+= $(TOP)/args/gen_arg_time.c \
		   $(TOP)/syscalls/timer/timer_settime.c \
		   $(TOP)/syscalls/fs/timestamp/utimensat.c \
		   $(TOP)/syscalls/fs/timestamp/futimesat.c \
		   $(TOP)/syscalls/fs/timestamp/utimes.c \
		   $(TOP)/syscalls/timer/timerfd_settime.c \
		   $(TOP)/syscalls/poll/pselect6.c \
		   $(TOP)/syscalls/poll/select.c \
		   $(TOP)/syscalls/clock/adjtimex.c \
		   $(TOP)/syscalls/clock/clock_adjtime.c
FAKE_SRCS	+= gen_arg_time_test.c

# timerfd_settime_test.c holds the absolute deadlines timerfd_settime.c's
# sanitiser draws to the clock of the timerfd each call names.
FAKE_SRCS	+= timerfd_settime_test.c

# args/handle_arg.c brings the generators argtype_table.c's rows name
# from it, and publish_paired_length(): arg_list_test.c draws
# handle_arg_list() masks, with the cmp-hint and prop_ring draws stood
# in for as never firing.  rand/mutate.c brings shift_flag_bit(), which
# the list's one-in-eight probe arm ORs in.
PARENT_SRCS	+= $(TOP)/args/handle_arg.c \
		   $(TOP)/rand/mutate.c
FAKE_SRCS	+= arg_list_test.c

# rand/random-page.c brings generate_rand_bytes(), whose arms
# rand_bytes_test.c holds to writing every byte they are handed, and
# rand/random-length.c the get_len() its struct arm draws.
PARENT_SRCS	+= $(TOP)/rand/random-page.c \
		   $(TOP)/rand/random-length.c
FAKE_SRCS	+= rand_bytes_test.c

# args/pools/blob_corpus.c brings the blob corpus, whose lookup
# blob_corpus_test.c holds to saying how many bytes of a base it copied.
PARENT_SRCS	+= $(TOP)/args/pools/blob_corpus.c
FAKE_SRCS	+= blob_corpus_test.c

# syscalls/concurrency/futex.c brings futex's sanitiser, which
# futex_test.c runs with every futex word pool empty.  setpriority() is
# wrapped, so the test sees the nice values the sanitiser sets for a PI
# op and the reset at the call's end, which an unprivileged task could
# not take; the wrapper forwards unless the test arms it.
PARENT_SRCS	+= $(TOP)/syscalls/concurrency/futex.c
FAKE_SRCS	+= futex_test.c
LDFLAGS		+= -Wl,--wrap=setpriority

# keyctl_test.c runs the sanitiser of the syscalls/keyctl/keyctl.c linked
# above with no key serial or watch queue pool.  syscalls/keyctl/add_key.c
# brings add_key's post handler, which the same test drives with the
# keyctl() it makes caught by landlock_test.c's syscall() stand-in.
PARENT_SRCS	+= $(TOP)/syscalls/keyctl/add_key.c
FAKE_SRCS	+= keyctl_test.c

# prlimit_test.c runs the sanitiser and .vet_final of the
# syscalls/process/prlimit64.c linked above against a fleet of its own in
# pids[], with mainpid pointed elsewhere, and those of setrlimit, which
# syscalls/process/setrlimit.c brings.
PARENT_SRCS	+= $(TOP)/syscalls/process/setrlimit.c
FAKE_SRCS	+= prlimit_test.c

# syscalls/process/times.c and syscalls/sysinfo.c bring the times and
# sysinfo re-call oracles, which compat_recall_test.c runs on compat answers
# alongside getrlimit's and fstatfs's, linked above.
PARENT_SRCS	+= $(TOP)/syscalls/process/times.c \
		   $(TOP)/syscalls/sysinfo.c
FAKE_SRCS	+= compat_recall_test.c

# child/child-capdrop-oracle.c brings the cap-drop oracle, whose probes
# capdrop_oracle_test.c answers through landlock_test.c's syscall() seam
# and alg_restrict_test.c's setsockopt() one.
PARENT_SRCS	+= $(TOP)/child/child-capdrop-oracle.c
FAKE_SRCS	+= capdrop_oracle_test.c

# syscalls/sched/setpriority.c and ioprio_set.c bring the two priority
# setters, whose sanitisers and .vet_final user_priority_test.c runs.
PARENT_SRCS	+= $(TOP)/syscalls/sched/setpriority.c \
		   $(TOP)/syscalls/sched/ioprio_set.c
FAKE_SRCS	+= user_priority_test.c

# syscalls/signal/sigaction.c brings rt_sigaction's sanitiser, whose act
# rt_sigaction_test.c reads at the kernel's offsets for each ABI.
PARENT_SRCS	+= $(TOP)/syscalls/signal/sigaction.c
FAKE_SRCS	+= rt_sigaction_test.c

# syscalls/signal/sigaltstack.c brings sigaltstack's sanitiser and post
# oracle, which sigaltstack_test.c runs on compat calls.
PARENT_SRCS	+= $(TOP)/syscalls/signal/sigaltstack.c
FAKE_SRCS	+= sigaltstack_test.c

# random_syscall/dispatch-wrappers.c brings random_syscall_step_biased(),
# which chain_bias_test.c runs on a consumer with a sanitiser.
PARENT_SRCS	+= $(TOP)/random_syscall/dispatch-wrappers.c
FAKE_SRCS	+= chain_bias_test.c

# utils/rlimits.c brings init_rlimits(), which rlimits_test.c runs in a
# forked child.
PARENT_SRCS	+= $(TOP)/utils/rlimits.c
FAKE_SRCS	+= rlimits_test.c

# childops/misc/epoll-volatility.c brings the epoll_volatility childop,
# whose epoll_ctl() calls epoll_volatility_test.c counts on real epfds;
# rand/interesting-numbers.c is the edge values its ADD masks draw.
PARENT_SRCS	+= $(TOP)/childops/misc/epoll-volatility.c \
		   $(TOP)/rand/interesting-numbers.c
FAKE_SRCS	+= epoll_volatility_test.c

# childops/misc/io-uring-churn-policy.c and -ring.c bring
# io_uring_churn's shapes, ledgers and transport, which
# io_uring_churn_test.c runs on fabricated rings; it publishes batches
# and posts CQEs in memory, and issues no io_uring syscall.
PARENT_SRCS	+= $(TOP)/childops/misc/io-uring-churn-policy.c \
		   $(TOP)/childops/misc/io-uring-churn-ring.c
FAKE_SRCS	+= io_uring_churn_test.c

# fds/userfaultfd.c brings the userfaultfd provider, whose child-init
# hook userfaultfd_arm_test.c runs, answering the handshake itself
# through procfs_self_test.c's ioctl() stand-in.
PARENT_SRCS	+= $(TOP)/fds/userfaultfd.c
FAKE_SRCS	+= userfaultfd_arm_test.c

# lib/cmsg_build.c brings the sendmsg control builder, whose messages
# for AF_UNIX and AF_NETLINK cmsg_build_test.c holds to what
# __scm_send() takes.
PARENT_SRCS	+= $(TOP)/lib/cmsg_build.c
FAKE_SRCS	+= cmsg_build_test.c

# childops/net/rxrpc-key-install.c brings the rxrpc_key_install childop,
# whose add_key() payloads rxrpc_key_install_test.c holds to a model of
# the net/rxrpc/key.c parsers through landlock_test.c's syscall() hook.
PARENT_SRCS	+= $(TOP)/childops/net/rxrpc-key-install.c
FAKE_SRCS	+= rxrpc_key_install_test.c

# childops/net/sockmap-fin.c brings the sockmap_fin childop, whose bpf()
# calls sockmap_fin_test.c answers through landlock_test.c's syscall()
# hook over a real TCP pair, with the pooled map and program coming from
# fake_fds.c's hooks.
PARENT_SRCS	+= $(TOP)/childops/net/sockmap-fin.c
FAKE_SRCS	+= sockmap_fin_test.c

# lib/grandchild*.c bring the contained race grandchild and
# childops/race/ its customers, whose containment, kill, slots and
# prologues grandchild_test.c runs on real forks.
PARENT_SRCS	+= $(TOP)/lib/grandchild.c \
		   $(TOP)/lib/grandchild-containment.c \
		   $(TOP)/lib/grandchild-threads.c \
		   $(TOP)/childops/race/common.c \
		   $(TOP)/childops/race/customers.c \
		   $(TOP)/childops/race/mm.c \
		   $(TOP)/childops/race/userfaultfd.c \
		   $(TOP)/childops/race/seccomp.c \
		   $(TOP)/childops/race/epoll.c \
		   $(TOP)/childops/race/futex.c \
		   $(TOP)/childops/race/lifecycle.c
FAKE_SRCS	+= grandchild_test.c

# childops/fs/procfs-writer.c brings the procfs_writer childop, whose
# discovery walk procfs_writer_test.c runs through an access() stand-in.
PARENT_SRCS	+= $(TOP)/childops/fs/procfs-writer.c
FAKE_SRCS	+= procfs_writer_test.c

# childops/net/vsock-transport-churn.c brings the vsock_transport_churn
# childop, whose latches vsock_transport_churn_test.c drives through the
# AF_VSOCK socket() hook of fake_net.c and a userns_run_in_ns() stand-in.
PARENT_SRCS	+= $(TOP)/childops/net/vsock-transport-churn.c
FAKE_SRCS	+= vsock_transport_churn_test.c

# syscalls/concurrency/futex_wait.c brings futex_wait's sanitiser, whose
# futex word and timeout futex_wait_test.c checks on a compat call.
PARENT_SRCS	+= $(TOP)/syscalls/concurrency/futex_wait.c
FAKE_SRCS	+= futex_wait_test.c

# syscalls/lsm/lsm_list_modules.c brings lsm_list_modules' sanitiser,
# whose buffers lsm_list_modules_test.c checks on a compat call.
PARENT_SRCS	+= $(TOP)/syscalls/lsm/lsm_list_modules.c
FAKE_SRCS	+= lsm_list_modules_test.c

# syscalls/socket/getsockopt.c brings getsockopt's sanitiser, whose
# buffers getsockopt_test.c checks on a compat call, with stand-ins for
# the setsockopt helpers it draws the option from.  The real helpers come
# with syscalls/socket/setsockopt.c and its builders, whose sanitiser
# setsockopt_test.c runs, so the stand-ins take their place through
# --wrap.
PARENT_SRCS	+= $(TOP)/syscalls/socket/getsockopt.c \
		   $(TOP)/syscalls/socket/setsockopt.c \
		   $(TOP)/syscalls/socket/setsockopt-optval-builders.c
FAKE_SRCS	+= getsockopt_test.c \
		   setsockopt_test.c
LDFLAGS		+= -Wl,--wrap=do_setsockopt -Wl,--wrap=release_sockopt_optval
# setsockopt_test.c calls the real helpers through __real_, and wraps
# bpf_gen_filter() and free() to see the filters they build and whether
# both of a filter's buffers are freed; the wrappers forward to the real
# calls.
LDFLAGS		+= -Wl,--wrap=bpf_gen_filter -Wl,--wrap=free

# listmount_test.c runs syscall_listmount's sanitiser, linked above for
# the recall test, with its id-buffer draw refused.
FAKE_SRCS	+= listmount_test.c

# struct_fill_fd_test.c runs struct_fill_passes() on an FT_FD field fed
# by fake_stubs.c's fd pool, against the real protected-fd registry.
FAKE_SRCS	+= struct_fill_fd_test.c

# budgeted_test.c reads BUDGETED() (include/child.h) over the fake shm's
# childop multipliers.
FAKE_SRCS	+= budgeted_test.c

# net/unblocker.c brings the accept unblocker, whose connector
# unblocker_test.c fires at a unix SOCK_SEQPACKET listener.
PARENT_SRCS	+= $(TOP)/net/unblocker.c
FAKE_SRCS	+= unblocker_test.c

# syscalls/x86/modify_ldt.c brings modify_ldt's sanitiser, whose buffers
# modify_ldt_test.c checks; it compiles to nothing off x86, as the test
# does.
PARENT_SRCS	+= $(TOP)/syscalls/x86/modify_ldt.c
FAKE_SRCS	+= modify_ldt_test.c

# syscalls/x86/x86_64/arch_prctl.c brings arch_prctl's sanitiser and
# .vet_final, which arg_coupling_test.c runs; it compiles to nothing off
# x86, as does the test.
PARENT_SRCS	+= $(TOP)/syscalls/x86/x86_64/arch_prctl.c

# fds/seccomp_notif.c brings the seccomp-notif provider, whose filter
# seccomp_notif_test.c catches through landlock_test.c's syscall() seam
# and runs; it compiles to nothing without USE_SECCOMP, as the test does.
PARENT_SRCS	+= $(TOP)/fds/seccomp_notif.c
FAKE_SRCS	+= seccomp_notif_test.c

# fds/watch_queue.c brings the watch-queue provider, whose startup pool and
# replenish hook watch_queue_test.c runs against a pipe2() that makes an
# ordinary pipe and a model of the two notification-pipe ioctls.
PARENT_SRCS	+= $(TOP)/fds/watch_queue.c
FAKE_SRCS	+= watch_queue_test.c

# child/cred_throttle.c brings cred_class_for_entry(), the credential
# classification cred_class_test.c checks.
PARENT_SRCS	+= $(TOP)/child/cred_throttle.c
FAKE_SRCS	+= cred_class_test.c

# struct_catalog/sockaddr-mcast.c and sockaddr-sockopt.c bring the rows of
# the setsockopt catalog, which fake_stubs.c's catalog holds and
# mcast_catalog_test.c fills, holding the multicast ones to a group on a
# device every network namespace has.
PARENT_SRCS	+= $(TOP)/struct_catalog/sockaddr-mcast.c \
		   $(TOP)/struct_catalog/sockaddr-sockopt.c
FAKE_SRCS	+= mcast_catalog_test.c

# syscalls/concurrency/membarrier.c brings membarrier's sanitiser, which
# membarrier_test.c holds to the cmd MEMBARRIER_CMD_FLAG_CPU needs.
PARENT_SRCS	+= $(TOP)/syscalls/concurrency/membarrier.c
FAKE_SRCS	+= membarrier_test.c

# persist/minicorpus-field-mutate.c brings the field mutator, whose
# structured shadow picker field_mutate_test.c holds to the live pick's
# draw.
PARENT_SRCS	+= $(TOP)/persist/minicorpus-field-mutate.c
FAKE_SRCS	+= field_mutate_test.c

# kcov/cold-skip.c brings the picker's cold-skip verdict, which
# cold_skip_test.c holds to the ABI of the syscall it judges.
PARENT_SRCS	+= $(TOP)/kcov/cold-skip.c
FAKE_SRCS	+= cold_skip_test.c

# random_syscall/pick-common.c brings expensive_accept(), which
# expensive_accept_test.c holds to the ABI of the syscall it rates.
PARENT_SRCS	+= $(TOP)/random_syscall/pick-common.c
FAKE_SRCS	+= expensive_accept_test.c

# random_syscall/pick-frontier-weight.c brings frontier_cold_weight(),
# which frontier_cold_weight_test.c holds to the ABI of the syscall it
# weighs.
PARENT_SRCS	+= $(TOP)/random_syscall/pick-frontier-weight.c
FAKE_SRCS	+= frontier_cold_weight_test.c

# strategy/strategy-frontier-cool.c brings the SHADOW cooldown
# discriminators, whose call floors frontier_cool_test.c holds to the
# ABI of the syscall they admit.
PARENT_SRCS	+= $(TOP)/strategy/strategy-frontier-cool.c
FAKE_SRCS	+= frontier_cool_test.c

# strategy/strategy-frontier.c brings the frontier ring's producers and
# frontier_recent_count(), which frontier_ring_test.c holds to the ABI of
# the syscall that found the edge.
PARENT_SRCS	+= $(TOP)/strategy/strategy-frontier.c
FAKE_SRCS	+= frontier_ring_test.c

# strategy/strategy-frontier-spare.c and the producer-observer bitmap it
# consults bring frontier_spare_lane_decide(), whose arggen lane
# frontier_spare_test.c holds to the baselines of the syscall it judges.
PARENT_SRCS	+= $(TOP)/strategy/strategy-frontier-spare.c
PARENT_SRCS	+= $(TOP)/strategy/strategy-frontier-bitmap.c
FAKE_SRCS	+= frontier_spare_test.c

# stats/kcov/dump-topn.c and dump-remote.c bring the KCOV top-Ns and
# remote views, whose rows kcov_topn_test.c holds to the table and ABI
# of the syscall they name.
PARENT_SRCS	+= $(TOP)/stats/kcov/dump-topn.c
PARENT_SRCS	+= $(TOP)/stats/kcov/dump-remote.c
FAKE_SRCS	+= kcov_topn_test.c

# stats/json/syscalls.c brings the --stats-json syscalls array, whose rows
# json_syscalls_test.c holds to the ABI of the syscall they name.
PARENT_SRCS	+= $(TOP)/stats/json/syscalls.c
FAKE_SRCS	+= json_syscalls_test.c

# stats/json/kcov.c brings the --stats-json KCOV section, whose top-Ns and
# cold list json_kcov_test.c holds to the table and ABI of the syscall
# they name.
PARENT_SRCS	+= $(TOP)/stats/json/kcov.c
FAKE_SRCS	+= json_kcov_test.c

# objects/type-graph.c brings the type-graph observer and its text dump,
# and stats/json/type_graph.c the --stats-json section, whose handoffs
# json_type_graph_test.c holds to the ABI and number of the syscalls they
# name.
PARENT_SRCS	+= $(TOP)/objects/type-graph.c
PARENT_SRCS	+= $(TOP)/stats/json/type_graph.c
FAKE_SRCS	+= json_type_graph_test.c

# stats/dump/strategy.c and stats/periodic/strategy-topn.c bring the
# end-of-run strategy summary, whose per-syscall rows
# strategy_dump_test.c holds to the ABI of the syscall they name, and
# strategy/strategy-stats-dump.c the bandit block, whose edge race it holds
# to the slots that earn edges.
PARENT_SRCS	+= $(TOP)/stats/dump/strategy.c
PARENT_SRCS	+= $(TOP)/strategy/strategy-stats-dump.c
# stats/dump/subsystems.c brings the end-of-run fuzzer-subsystem rows, whose
# genetlink family counters genl_family_calls_test.c holds to one row each.
PARENT_SRCS	+= $(TOP)/stats/dump/subsystems.c
FAKE_SRCS	+= genl_family_calls_test.c
PARENT_SRCS	+= $(TOP)/stats/periodic/strategy-topn.c
FAKE_SRCS	+= strategy_dump_test.c

# stats/dump/syscall.c brings the end-of-run most-wedging syscalls
# top-N, whose rows wedge_topn_test.c holds to the ABI of the syscall
# they name.
PARENT_SRCS	+= $(TOP)/stats/dump/syscall.c
FAKE_SRCS	+= wedge_topn_test.c

# stats/childop/ranked.c brings the ranked childop tables, whose data-path
# cold scorecard childop_ranked_test.c holds to the invocations that found
# an edge in their own bracket.  alt_op_name() is fake_parent.c's and
# op_canary_judge() canary_window_test.c's.
PARENT_SRCS	+= $(TOP)/stats/childop/ranked.c
FAKE_SRCS	+= childop_ranked_test.c

# dispatch/syscall-return.c brings handle_syscall_ret(), whose shadow
# errno gradient errno_gradient_test.c holds to the ABI of the call.
PARENT_SRCS	+= $(TOP)/dispatch/syscall-return.c
FAKE_SRCS	+= errno_gradient_test.c

# iovec_oracle_test.c runs the same handle_syscall_ret() on iovec calls
# whose count is past UIO_MAXIOV.
FAKE_SRCS	+= iovec_oracle_test.c

# fds/fs_ctx.c, syscalls/fs/mount/fsconfig.c and fsmount.c bring the
# filesystem-context pool and the two calls that take a context, whose
# sanitisers fs_ctx_test.c runs against a pool of the child's own.
PARENT_SRCS	+= $(TOP)/fds/fs_ctx.c \
		   $(TOP)/syscalls/fs/mount/fsconfig.c \
		   $(TOP)/syscalls/fs/mount/fsmount.c
FAKE_SRCS	+= fs_ctx_test.c

# strategy/strategy-frontier-errno.c brings the errno-plateau decay
# predicate, which frontier_errno_test.c holds to the ABI of the syscall
# it judges.
PARENT_SRCS	+= $(TOP)/strategy/strategy-frontier-errno.c
FAKE_SRCS	+= frontier_errno_test.c

# random_syscall/remote-adaptive.c brings remote_adaptive_decide(), which
# remote_adaptive_test.c holds to the ABI of the syscall it decides for.
PARENT_SRCS	+= $(TOP)/random_syscall/remote-adaptive.c
FAKE_SRCS	+= remote_adaptive_test.c

# strategy/strategy-plateau.c brings plateau_snapshot_capture(), whose
# per-group split plateau_snapshot_test.c holds to both biarch tables.
PARENT_SRCS	+= $(TOP)/strategy/strategy-plateau.c

# kcov/plateau.c brings the coverage-jump breadcrumb, whose COVJUMP line
# stats_render_test.c holds to a golden.
PARENT_SRCS	+= $(TOP)/kcov/plateau.c
FAKE_SRCS	+= plateau_snapshot_test.c

# picker_ctx_test.c holds the anti-prior and wall-lever gates in
# strategy-plateau.c to the picker-context stamp's bound.
FAKE_SRCS	+= picker_ctx_test.c

# plateau_weights_test.c holds the anti-prior weights and wall-lever
# verdicts strategy-plateau.c publishes to each syscall's own ABI.
FAKE_SRCS	+= plateau_weights_test.c

# health/kmsg-monitor.c brings kmsg_follow_record(), which
# kmsg_follow_test.c holds to a WARN()'s record order; the helper process
# around it is never started.
PARENT_SRCS	+= $(TOP)/health/kmsg-monitor.c
FAKE_SRCS	+= kmsg_follow_test.c

# kill_pid_test.c holds utils/utils.c's kill_pid() to valid pids, through
# __real_kill_pid(): the rest of the binary sees fake_parent.c's.
FAKE_SRCS	+= kill_pid_test.c

# prctl_test.c holds prctl's per-option arms (syscalls/process/prctl-arms.c)
# to models of the kernel's checks, and its .vet_final hook to what they
# built.
FAKE_SRCS	+= prctl_test.c

# main/params/ brings parse_args() and the clamp_default_*() helpers,
# whose options and derived defaults params_test.c runs in forked
# children; state.c is linked above with the PURE modules.  params_test.c
# fakes the strategy, kcov and table symbols the parsers store into or
# hand a value to, and wraps exit() so a child the parser ends leaves
# through _exit(), without the atexit handlers test-bin registered.
PARENT_SRCS	+= $(filter-out $(TOP)/main/params/state.c,$(wildcard $(TOP)/main/params/*.c))
FAKE_SRCS	+= params_test.c
LDFLAGS		+= -Wl,--wrap=exit

# utils/self_cgroup_paths.c brings validate_cgroup_size_arg(), which the
# --memory-* options hand their value to, so params_test.c holds the size
# grammar to what the parsers refuse.
PARENT_SRCS	+= $(TOP)/utils/self_cgroup_paths.c

# child/child-canary-state.c brings close_window_and_decide() and the
# exits it takes, child/child-canary-stats.c the per-op counters they
# read, and the picker and policy the tick that decides when a window
# closes; canary_window_test.c closes windows on them, faking the
# alt-op table's bracket and judge answers and the slot-child kill.
PARENT_SRCS	+= $(TOP)/child/child-canary-state.c \
		   $(TOP)/child/child-canary-stats.c \
		   $(TOP)/child/child-canary-picker.c \
		   $(TOP)/child/child-canary-policy.c
FAKE_SRCS	+= canary_window_test.c

# cmp_hints/childop_consume.c brings childop_cmp_value(), the shadow
# consume resolver at childop field sites, which childop_consume_test.c
# holds to its read-only contract.
PARENT_SRCS	+= $(TOP)/cmp_hints/childop_consume.c
FAKE_SRCS	+= childop_consume_test.c

# child/child-init-freeze.c brings bind_child_to_cpu(), the CPU pin a child
# takes at start-up, which bind_cpu_test.c runs against the faked affinity
# calls.  Same section-per-function treatment as the parent TUs above.
PARENT_SRCS	+= $(TOP)/child/child-init-freeze.c
FAKE_SRCS	+= bind_cpu_test.c

# fds/fds-param.c and fds-init.c bring the --enable-fds parser and the init
# sweep it sizes, whose open_fds() fd_enable_test.c runs over fake providers
# in children of its own.  params_test.c now runs the real parser too.  Same
# section-per-function treatment as the parent TUs above.
PARENT_SRCS	+= $(TOP)/fds/fds-param.c \
		   $(TOP)/fds/fds-init.c
FAKE_SRCS	+= fd_enable_test.c

# stats/stats-ring.c brings stats_ring_drain_all() and the per-slot delta
# ceilings it applies, and lib/spsc-ring.c the ring under it;
# stats_ring_test.c drains real slots through them.  Every other caller of
# stats_ring_init() and stats_ring_enqueue() keeps the stand-ins in
# fake_parent.c and fake_shm.c, which are wrapped; the test puts its slots
# in through __real_stats_ring_enqueue().
PARENT_SRCS	+= $(TOP)/stats/stats-ring.c \
		   $(TOP)/lib/spsc-ring.c
FAKE_SRCS	+= stats_ring_test.c
LDFLAGS		+= -Wl,--wrap=stats_ring_init -Wl,--wrap=stats_ring_enqueue

# rotation_event_test.c runs the rotation-events sink that
# stats/rotation_event.c, linked above, writes, from forked writers.
FAKE_SRCS	+= rotation_event_test.c

# health/post-mortem.c brings post_mortem_create_dir(), whose name
# collisions post_mortem_test.c makes.  Its tainted_postmortem() is wrapped:
# the real one reads the kernel log and writes the host's syslog, and the
# loop under test calls fake_parent.c's stand-in.
PARENT_SRCS	+= $(TOP)/health/post-mortem.c
FAKE_SRCS	+= post_mortem_test.c
LDFLAGS		+= -Wl,--wrap=tainted_postmortem

# args/pools/devices.c brings parse_devices() and map_dev(), whose
# decoding of st_rdev devices_test.c holds to the one stat() encodes, over
# the host's /proc/devices and /proc/misc.
PARENT_SRCS	+= $(TOP)/args/pools/devices.c
FAKE_SRCS	+= devices_test.c

# mutate_test.c holds mutate_value() to the whole word it is given;
# rand/mutate.c is linked above for arg_list_test.c.
FAKE_SRCS	+= mutate_test.c

# interesting_numbers_test.c holds rand/interesting-numbers.c, linked above
# for epoll_volatility_test.c, to the 64-bit values of a 64-bit long.
FAKE_SRCS	+= interesting_numbers_test.c

# arg_cleanup_test.c runs generic_free_arg() on ARG_SOCKADDR and ARG_PATHNAME
# slots a sanitiser has replaced, against args/argtype_table.c linked above.
FAKE_SRCS	+= arg_cleanup_test.c

# fcntl_lock_test.c runs the sanitiser of syscalls/fs/fcntl.c, linked above
# for dup_pool_test.c, for the lock requests it builds.
FAKE_SRCS	+= fcntl_lock_test.c

# valresult_test.c holds valresult_alloc(), linked above for recvfrom's
# sanitiser, to the capacities its shapes name and to allocating nothing but
# the length slot.
FAKE_SRCS	+= valresult_test.c

# random_syscall/per-syscall-edges.c brings account_per_syscall_new_edges(),
# whose per-syscall rows abi_byte_test.c holds, with reap_child()'s wedge
# close-out, to the compat row a do32bit byte past 1 stands for.
PARENT_SRCS	+= $(TOP)/random_syscall/per-syscall-edges.c
FAKE_SRCS	+= abi_byte_test.c

# strategy/strategy-rescue.c brings classify_random_rescue(), which
# random_rescue_test.c runs directly and through account_pc_edge_only() in
# random_syscall/per-syscall-edges.c, linked above.
PARENT_SRCS	+= $(TOP)/strategy/strategy-rescue.c
FAKE_SRCS	+= random_rescue_test.c

# syscall_alarm_test.c runs a call through do_syscall() until its 1 s alarm
# interrupts it, with the fd_hash snapshot, the live-fd ring and the fd
# event ring the alarm path reaches faked.
FAKE_SRCS	+= syscall_alarm_test.c

# noisy_sample_test.c runs a sampled call through do_syscall() and closes
# its window the way dispatch_step() does once kcov_collect() is done.
FAKE_SRCS	+= noisy_sample_test.c

# kcov/enable.c and kcov/collect.c bring the KCOV enables, the childop
# bracket and the collect, which kcov_enable_test.c runs against scripted
# ioctl answers, faking the fd recovery and diagnostics they reach.
# dispatch_extrafork_test.c counts kcov_note_extrafork() through a wrap.
PARENT_SRCS	+= $(TOP)/kcov/enable.c $(TOP)/kcov/collect.c
FAKE_SRCS	+= kcov_enable_test.c
LDFLAGS		+= -Wl,--wrap=kcov_note_extrafork

# redqueen_arm_test.c runs the real dispatch_step() through
# __real_dispatch_step(), and with it the RedQueen re-exec tail, faking
# the CMP collect and the logging and attribution steps it reaches.
FAKE_SRCS	+= redqueen_arm_test.c
# The step ends in maybe_rotate_strategy(), whose file is in the link for
# reset_epoch_state(), so the test wraps it.
LDFLAGS		+= -Wl,--wrap=maybe_rotate_strategy

# main/reap-watchdog.c brings check_children_progressing(), whose eviction
# of a stuck call's fds watchdog_evict_test.c holds to the arguments
# __do_syscall() stamped as inherited from the pool; dup_pool_test.c's
# hooks answer for the fd_hash snapshot and remove_object_by_fd().
PARENT_SRCS	+= $(TOP)/main/reap-watchdog.c
FAKE_SRCS	+= watchdog_evict_test.c

# main/reap-fastdie.c brings the fork-die-respawn detector, whose ring
# reap_fastdie_test.c fills through __real_record_reap(); the reaper tests
# keep fake_parent.c's stand-in, which only logs the reap.
PARENT_SRCS	+= $(TOP)/main/reap-fastdie.c
FAKE_SRCS	+= reap_fastdie_test.c
LDFLAGS		+= -Wl,--wrap=record_reap

# stats/log.c brings the --stats timeseries sink, whose window records
# stats_timeseries_test.c reads back.  Its stats_log_write() is wrapped:
# stats_render_test.c captures the dump lines through a stand-in of its own.
PARENT_SRCS	+= $(TOP)/stats/log.c
FAKE_SRCS	+= stats_timeseries_test.c
LDFLAGS		+= -Wl,--wrap=stats_log_write

# utils/shared_mem.c, shared_mem_bitmap.c and range_overlap.c bring the
# shared-region tracker: track_shared_region() and untrack_shared_region(),
# the chunk bitmap and size buckets they keep, and range_overlaps_shared(),
# range_in_tracked_shared() and shared_region_size_for() over them, which
# shared_region_test.c holds to an exact scan of the regions it tracks.
# The two registration calls are wrapped: fake_shm.c's stand-ins take the
# production callers' and track nothing, so the tracker holds only what a
# test puts in, through fake_track_region() or __real_.  alloc_shared() and
# alloc_shared_page_aligned() are wrapped too, for fake_stubs.c's
# allocators, which map zeroed memory and track nothing.
PARENT_SRCS	+= $(TOP)/utils/shared_mem.c \
		   $(TOP)/utils/shared_mem_bitmap.c \
		   $(TOP)/utils/range_overlap.c
FAKE_SRCS	+= shared_region_test.c
LDFLAGS		+= -Wl,--wrap=track_shared_region -Wl,--wrap=track_shared_region_vma -Wl,--wrap=track_shared_region_image \
		   -Wl,--wrap=untrack_shared_region -Wl,--wrap=alloc_shared \
		   -Wl,--wrap=alloc_shared_page_aligned

# health/pre_crash_ring.c brings the pre-crash ring: the taint entry the
# parent reads a race grandchild's customer and seed back out of, and its
# reset and dump, which grandchild_test.c runs.  The calls the other suites
# count or ignore are wrapped, so they keep their stand-ins: the syscall
# and canary records, and the dump of every child's ring.
PARENT_SRCS	+= $(TOP)/health/pre_crash_ring.c
LDFLAGS		+= -Wl,--wrap=pre_crash_ring_record \
		   -Wl,--wrap=pre_crash_ring_record_canary \
		   -Wl,--wrap=pre_crash_ring_dump_all

# utils/locks.c brings trylock(), lock() and unlock() and the recovery of a
# lock whose holder is gone: check_all_locks()'s sweep, the spin in lock()
# and force_bust_lock(), which lock_recovery_test.c runs against holders it
# forks, reaped, left zombies, alive under a start time not theirs, and
# alive.  Every other suite takes and drops its locks through them too.
PARENT_SRCS	+= $(TOP)/utils/locks.c
FAKE_SRCS	+= lock_recovery_test.c

# health/fault-beacon.c brings the parent's side of a fault beacon:
# dump_child_fault_beacon(), classify_child_buglog() and the beacon-loss
# counters, which fault_beacon_test.c runs through __real_ in forked children
# over bug-log names it plants.  The reaper's calls are wrapped, so every
# other suite keeps fake_parent.c's stand-ins: one logs the slot classified,
# the others surface and count nothing.
PARENT_SRCS	+= $(TOP)/health/fault-beacon.c
FAKE_SRCS	+= fault_beacon_test.c
LDFLAGS		+= -Wl,--wrap=dump_child_fault_beacon \
		   -Wl,--wrap=classify_child_buglog \
		   -Wl,--wrap=beacon_loss_count_skipped_timed_out

# utils/heap_bounds.c brings the libc heap snapshot, heap_bounds_init(),
# and is_in_glibc_heap(), range_overlaps_libc_heap() and
# range_inside_libc_heap() over it, which heap_bounds_test.c runs in
# children of its own against a break it moves and mappings it names.
# The first three are wrapped: every other caller keeps fake_shm.c's
# stand-ins, through which a suite says what is heap.  So is
# log_mm_syscall_post_gate_heap_slip(), for arg_coupling_test.c's, which
# records the syscall a slip is logged for.
PARENT_SRCS	+= $(TOP)/utils/heap_bounds.c
FAKE_SRCS	+= heap_bounds_test.c
LDFLAGS		+= -Wl,--wrap=is_in_glibc_heap \
		   -Wl,--wrap=range_overlaps_libc_heap \
		   -Wl,--wrap=heap_bounds_init \
		   -Wl,--wrap=log_mm_syscall_post_gate_heap_slip

# sbrk() failure injection: heap_bounds_test.c fails the read of the break
# to see the snapshot's end stand in for it.  The wrapper forwards to the
# real call unless armed.
LDFLAGS		+= -Wl,--wrap=sbrk

# utils/corrupt_ptr.c brings the bookkeeping behind looks_like_corrupted_ptr():
# the fleet-wide count, the per-child attribution shards and the sampled
# log, and health/breadcrumb_ring.c the breadcrumb each refusal leaves.
# corrupt_ptr_attr_test.c runs them through __real_.  Every entry point
# another suite stands in for is wrapped, so fake_shm.c, post_oracle_test.c,
# errno_gradient_test.c and dispatch_extrafork_test.c keep the stand-ins
# their cases refuse nothing, or count bumps, through.
PARENT_SRCS	+= $(TOP)/utils/corrupt_ptr.c \
		   $(TOP)/health/breadcrumb_ring.c
FAKE_SRCS	+= corrupt_ptr_attr_test.c
LDFLAGS		+= -Wl,--wrap=looks_like_corrupted_ptr \
		   -Wl,--wrap=looks_like_corrupted_ptr_pc \
		   -Wl,--wrap=log_self_corrupt_culprit \
		   -Wl,--wrap=deferred_free_reject_bump \
		   -Wl,--wrap=post_handler_corrupt_ptr_bump_site \
		   -Wl,--wrap=post_handler_corrupt_ptr_bump_at \
		   -Wl,--wrap=post_handler_corrupt_ptr_bump_retfd \
		   -Wl,--wrap=arg_shadow_stomp_bump \
		   -Wl,--wrap=validator_rejected_bump

# corrupt_ptr_shape_test.c holds is_corrupt_ptr_shape(), the band test of
# include/utils-alloc.h behind looks_like_corrupted_ptr(), to real pointers
# and to the values a kernel write leaves over one.
FAKE_SRCS	+= corrupt_ptr_shape_test.c

# syscalls/hardware/pciconfig_read.c, pciconfig_write.c and
# syscalls/kexec/kexec_load.c, kexec_file_load.c bring the rest of the
# entries that declare a coupled length, which arg_coupling_test.c holds to
# a buffer in a region it tracks.
PARENT_SRCS	+= $(TOP)/syscalls/hardware/pciconfig_read.c \
		   $(TOP)/syscalls/hardware/pciconfig_write.c \
		   $(TOP)/syscalls/kexec/kexec_load.c \
		   $(TOP)/syscalls/kexec/kexec_file_load.c

# rand/name-pool.c brings the per-kind name pool, which name_pool_test.c
# runs through __real_ on a pool off a page boundary; every other caller
# gets fake_objects.c's empty pool through the wrappers.
PARENT_SRCS	+= $(TOP)/rand/name-pool.c
FAKE_SRCS	+= name_pool_test.c
LDFLAGS		+= -Wl,--wrap=name_pool_record -Wl,--wrap=name_pool_draw_mutated

# map_walk_test.c holds map_walk_size(), the extent the walkers take, and
# the read walker, both of the mm/fault-read.c linked above, to a file it
# cuts under a mapping.
FAKE_SRCS	+= map_walk_test.c

# user_va_ceiling_test.c runs utils/utils.c's probe_user_va_ceiling() on
# staged maps and holds the band the pointer gates share to the ceiling it
# leaves.
FAKE_SRCS	+= user_va_ceiling_test.c

# The descriptors of fallocate, readahead, fadvise64, fadvise64_64,
# sync_file_range, fanotify_mark, pread64, pwrite64, truncate64 and
# ftruncate64 the i386 table names, whose sanitisers ia32_split64_test.c
# holds to the kernel's split of each 64-bit argument and whose
# fanotify_mark post handler it catches the REMOVE of through
# landlock_test.c's syscall() hook.  fallocate.c, ftruncate.c, read.c and
# write.c are linked above.
PARENT_SRCS	+= $(TOP)/syscalls/fs/readahead.c \
		   $(TOP)/syscalls/fs/fadvise64.c \
		   $(TOP)/syscalls/fs/sync/sync_file_range.c \
		   $(TOP)/syscalls/fsnotify/fanotify_mark.c \
		   $(TOP)/syscalls/fs/truncate.c
FAKE_SRCS	+= ia32_split64_test.c

# syscalls/fs/splice/copy_file_range.c, sendfile.c and splice.c bring the
# sanitisers whose file offsets file_offset_test.c holds inside a file of
# its own, with fallocate's, through fds/files.c's rand_file_offset().
PARENT_SRCS	+= $(TOP)/syscalls/fs/splice/copy_file_range.c \
		   $(TOP)/syscalls/fs/splice/sendfile.c \
		   $(TOP)/syscalls/fs/splice/splice.c
FAKE_SRCS	+= file_offset_test.c

# spsc_ring_test.c checks the spsc-ring primitive rejects a zero or
# non-power-of-two slot count gracefully, with the ring and slots
# untouched, and that a valid ring round-trips.
FAKE_SRCS	+= spsc_ring_test.c

# syscalls/process/execve.c brings execve, whose sanitiser execve_test.c
# runs in a child of its own, as it points stdio at /dev/null.
PARENT_SRCS	+= $(TOP)/syscalls/process/execve.c
FAKE_SRCS	+= execve_test.c

# netlink_fallback_test.c builds requests for the netlink protocols with
# no dedicated suite and holds each to bounded output.
FAKE_SRCS	+= netlink_fallback_test.c

# sock_diag_gen_test.c holds the NETLINK_SOCK_DIAG requests to a model of
# the handlers they reach.
FAKE_SRCS	+= sock_diag_gen_test.c

# xfrm_gen_test.c holds the NETLINK_XFRM requests to a model of
# xfrm_user_rcv_msg()'s parse.
FAKE_SRCS	+= xfrm_gen_test.c

# utils/self_cgroup_delegation.c brings scope_can_delegate(), which
# self_cgroup_delegation_test.c runs over directories holding the control
# files it reads.  Same section-per-function treatment as the parent TUs
# above.
PARENT_SRCS	+= $(TOP)/utils/self_cgroup_delegation.c
FAKE_SRCS	+= self_cgroup_delegation_test.c

# random_syscall/strategy-rotate.c brings reseed_window_start(), which
# reset_epoch_state() calls, and which epoch_reset_test.c holds to every
# window-start snapshot.  Same section-per-function treatment as the parent
# TUs above, so the rotation handler in the file stays out of the link.
PARENT_SRCS	+= $(TOP)/random_syscall/strategy-rotate.c

# utils/post_state.c brings the post_state ownership table.  The suites that
# run post handlers keep post_oracle_test.c's stand-in table, which owns
# every pointer but the one a case disowns, so the five entry points are
# wrapped to it and post_state_test.c reaches the real ones as __real_.
# Same section-per-function treatment as the parent TUs above.
PARENT_SRCS	+= $(TOP)/utils/post_state.c
FAKE_SRCS	+= post_state_test.c
LDFLAGS		+= -Wl,--wrap=post_state_register \
		   -Wl,--wrap=post_state_is_owned \
		   -Wl,--wrap=post_state_release \
		   -Wl,--wrap=post_state_install_sized \
		   -Wl,--wrap=post_state_claim_owned

# Objects for REAL sources land under build/real/ (mirroring the
# source path); fake objects land under build/.  The isolated layout
# keeps this build orthogonal to the top-level Makefile's cache.
REAL_OBJS	:= $(patsubst $(TOP)/%.c,$(BUILDDIR)/real/%.o,$(REAL_SRCS))
PARENT_OBJS	:= $(patsubst $(TOP)/%.c,$(BUILDDIR)/real/%.o,$(PARENT_SRCS))
CMP_OBJS	:= $(patsubst $(TOP)/%.c,$(BUILDDIR)/real/%.o,$(CMP_SRCS))
MINICORPUS_OBJS	:= $(patsubst $(TOP)/%.c,$(BUILDDIR)/real/%.o,$(MINICORPUS_SRCS))
CHAIN_OBJS	:= $(patsubst $(TOP)/%.c,$(BUILDDIR)/real/%.o,$(CHAIN_SRCS))
KCOV_PERSIST_OBJS := $(patsubst $(TOP)/%.c,$(BUILDDIR)/real/%.o,$(KCOV_PERSIST_SRCS))
NETLINK_OBJS	:= $(patsubst $(TOP)/%.c,$(BUILDDIR)/real/%.o,$(NETLINK_SRCS))
FAKE_OBJS	:= $(patsubst %.c,$(BUILDDIR)/%.o,$(FAKE_SRCS))
TEST_OBJS	:= $(REAL_OBJS) $(PARENT_OBJS) $(CMP_OBJS) $(MINICORPUS_OBJS) $(CHAIN_OBJS) $(KCOV_PERSIST_OBJS) $(NETLINK_OBJS) $(FAKE_OBJS)

.PHONY: all test test-asan test-ndebug test-ubsan clean objs

all: $(TEST_BIN)
	./$(TEST_BIN)

test:
	$(MAKE) ASAN=0 NDEBUG=0

test-asan:
	$(MAKE) ASAN=1

test-ndebug:
	$(MAKE) NDEBUG=1

test-ubsan:
	$(MAKE) UBSAN=1

# Compile every object, link nothing and run nothing.  The top-level
# `make uapi-check` builds them this way, with its own BUILDDIR,
# CONFIG_H and SYSROOT.
objs: $(TEST_OBJS)

$(TEST_BIN): $(TEST_OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(TEST_OBJS)

$(PARENT_OBJS) $(CMP_OBJS) $(MINICORPUS_OBJS) $(CHAIN_OBJS) $(KCOV_PERSIST_OBJS) $(NETLINK_OBJS): CFLAGS += -ffunction-sections -fdata-sections

# Every compile includes $(CONFIG_H), which only ./configure makes; a
# missing one, or one older than configure, which answers an older set of
# probes, gives compile errors that do not say so.  Refuse both, as the
# top-level check-config does, for a build started here.  Order-only on
# the compiles, so the phony check makes no object out of date.
.PHONY: check-config
check-config:
	@if [ ! -f $(CONFIG_H) ]; then echo "Run ./configure first." >&2; exit 1; fi
	@if [ $(TOP)/configure -nt $(CONFIG_H) ]; then echo "configure is newer than $(CONFIG_H); rerun ./configure." >&2; exit 1; fi

# -MMD writes a .d file beside each object listing the headers it was
# built from, so editing a header rebuilds the objects that include it.
# -MP gives each header an empty rule, so a deleted or renamed one does
# not break the next build.
$(BUILDDIR)/real/%.o: $(TOP)/%.c | check-config
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -MMD -MP -c -o $@ $<

$(BUILDDIR)/%.o: %.c | check-config
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -MMD -MP -c -o $@ $<

-include $(TEST_OBJS:.o=.d)

# test-bin-* covers a binary linked under another name (make
# TEST_BIN=test-bin-<tag>) as well as the asan, ndebug and ubsan flavors'.
clean:
	@rm -rf build build-asan build-ndebug build-ubsan test-bin test-bin-*
