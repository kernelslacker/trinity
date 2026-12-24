/*
 * Test-binary driver: seeds the RNG from a fixed constant (or -s <seed>) so
 * every run is reproducible, then calls each suite's entry point.  A new
 * suite is one call in main(), not a registry.  The default seed 0xa17e57
 * is chosen for legibility, not RNG quality; rnd_seed()'s splitmix64 mix
 * folds any seed into a well-distributed 64-bit state.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "params.h"			/* deferred_free_batch */
#include "rnd.h"
#include "rnd_stream_golden.h"		/* rnd_stream_golden_check */
#include "sanitise.h"			/* alloc_iovec_init, low_pool_init */
#include "struct_catalog.h"		/* struct_field_mutate_self_check */

extern pid_t mainpid;
void shared_freelist_self_check(void);
void shared_str_heap_free_size_check(void);
void deferred_free_ownership_self_check(void);
void maps_name_self_check(void);
void maps_pick_self_check(void);
void maps_initial_self_check(void);
void pc_format_self_check(void);
void stats_opclock_lossless_self_check(void);
void struct_field_bounds_self_check(void);
void struct_fill_elem_self_check(void);
void kmsg_trigger_self_check(void);
void pidstat_probe_self_check(void);
void exit_reason_clean_self_check(void);
void parent_stop_self_check(void);
void child_fault_self_check(void);
void stop_file_self_check(void);
void fd_protected_self_check(void);
void owned_fd_ring_self_check(void);
void fd_registry_self_check(void);
void obj_fd_range_self_check(void);
void fd_replenish_self_check(void);
void epoch_reset_self_check(void);
void run_limits_self_check(void);
void drop_privs_self_check(void);
void tmpdir_self_check(void);
void inode_spewer_self_check(void);
void persist_util_self_check(void);
void reap_stop_self_check(void);
void reap_zombie_self_check(void);
void reap_dead_kids_self_check(void);
void reap_fastdie_self_check(void);
void extrafork_reap_self_check(void);
void pidns_init_self_check(void);
void userns_bootstrap_self_check(void);
void dispatch_extrafork_self_check(void);
void tables_extrafork_self_check(void);
void tables_biarch_self_check(void);
void childop_ranked_self_check(void);
void buglog_open_self_check(void);
void fault_beacon_self_check(void);
void cmp_collect_self_check(void);
void cmp_hyp_credit_self_check(void);
void cmp_hyp_store_self_check(void);
void cmp_credit_self_check(void);
void sanitiser_owned_mask_self_check(void);
void minicorpus_abi_self_check(void);
void field_mutate_self_check(void);
void chain_corpus_self_check(void);
void corpus_replay_class_self_check(void);
void redqueen_pin_self_check(void);
void arg_coupling_self_check(void);
void asb_relocate_self_check(void);
void loop_status_self_check(void);
void loop_ctl_self_check(void);
void ioctl_sanitise_self_check(void);
void ioctl_args_self_check(void);
void procfs_self_self_check(void);
void nsfs_self_check(void);
void genl_ops_self_check(void);
void nfnl_gen_self_check(void);
void rtnl_gen_self_check(void);
void rtnl_ack_oracle_self_check(void);
void rdma_nldev_self_check(void);
void kcov_persist_self_check(void);
void cold_skip_self_check(void);
void expensive_accept_self_check(void);
void frontier_cold_weight_self_check(void);
void frontier_errno_self_check(void);
void remote_adaptive_self_check(void);
void cmp_frontier_weight_self_check(void);
void frontier_cool_self_check(void);
void frontier_ring_self_check(void);
void frontier_spare_self_check(void);
void kcov_topn_self_check(void);
void json_syscalls_self_check(void);
void json_kcov_self_check(void);
void json_type_graph_self_check(void);
void strategy_dump_self_check(void);
void genl_family_calls_self_check(void);
void wedge_topn_self_check(void);
void errno_gradient_self_check(void);
void iovec_oracle_self_check(void);
void fs_ctx_self_check(void);
void plateau_snapshot_self_check(void);
void picker_ctx_self_check(void);
void plateau_weights_self_check(void);
void random_step_entry_self_check(void);
void kill_pid_self_check(void);
void kmsg_follow_self_check(void);
void stats_render_self_check(void);
void shutdown_wait_self_check(void);
void reap_fault_beacon_self_check(void);
void reap_dstate_self_check(void);
void get_num_fds_self_check(void);
void spawn_self_check(void);
void running_count_self_check(void);
void post_oracle_self_check(void);
void prctl_self_check(void);
void scrub_inputs_self_check(void);
void dup_pool_self_check(void);
void lane_socket_self_check(void);
void socket_pick_self_check(void);
void userns_lane_self_check(void);
void ctime_rule_self_check(void);
void stat_recall_self_check(void);
void xattr_recall_self_check(void);
void selector_recall_self_check(void);
void readlink_recall_self_check(void);
void name_to_handle_at_self_check(void);
void results_self_check(void);
void frontier_window_self_check(void);
void listmount_recall_self_check(void);
void sockname_recall_self_check(void);
void pid_recall_self_check(void);
void sched_setattr_self_check(void);
void tun_ioctl_self_check(void);
void vt_ioctl_self_check(void);
void mount_pool_self_check(void);
void bpf_gen_self_check(void);
void add_object_self_check(void);
void objpool_reader_self_check(void);
void sanitiser_owned_mask_pool_self_check(void);
void canary_path_self_check(void);
void xattr_thrash_self_check(void);
void pagemap_wp_scan_self_check(void);
void testfile_pool_self_check(void);
void planted_name_self_check(void);
void scratch_block_self_check(void);
void ioctl_hw_claim_self_check(void);
void ioctl_claim_self_check(void);
void fd_pick_self_check(void);
void iommufd_args_self_check(void);
void vhost_args_self_check(void);
void vduse_args_self_check(void);
void binder_args_self_check(void);
void sockaddr_self_check(void);
void snd_pcm_self_check(void);
void snd_seq_self_check(void);
void snd_fd_self_check(void);
void sockets_probe_self_check(void);
void writer_watch_self_check(void);
void sentinel_self_check(void);
void perf_attr_self_check(void);
void landlock_self_check(void);
void numa_self_check(void);
void bpf_pick_self_check(void);
void pathname_pool_self_check(void);
void io_uring_register_self_check(void);
void io_uring_setup_self_check(void);
void io_uring_enter_self_check(void);
void gen_arg_time_self_check(void);
void futex_self_check(void);
void keyctl_self_check(void);
void prlimit_self_check(void);
void user_priority_self_check(void);
void capdrop_oracle_self_check(void);
void compat_recall_self_check(void);
void rt_sigaction_self_check(void);
void sigaltstack_self_check(void);
void chain_bias_self_check(void);
void chain_replay_arm_self_check(void);
void rlimits_self_check(void);
void fanotify_flags_self_check(void);
void epoll_volatility_self_check(void);
void io_uring_churn_self_check(void);
void userfaultfd_arm_self_check(void);
void cmsg_build_self_check(void);
void rxrpc_key_install_self_check(void);
void sockmap_fin_self_check(void);
void vsock_transport_churn_self_check(void);
void procfs_writer_self_check(void);
void futex_wait_self_check(void);
void lsm_list_modules_self_check(void);
void getsockopt_self_check(void);
void listmount_self_check(void);
void struct_fill_fd_self_check(void);
void budgeted_self_check(void);
void unblocker_self_check(void);
void arg_list_self_check(void);
void rand_bytes_self_check(void);
void blob_corpus_test_self_check(void);
void modify_ldt_self_check(void);
void seccomp_notif_self_check(void);
void watch_queue_self_check(void);
void cred_class_self_check(void);
void seek_sanitise_self_check(void);
void mcast_catalog_self_check(void);
void membarrier_self_check(void);
void timer_create_self_check(void);
void timerfd_settime_self_check(void);
void pidfd_pick_self_check(void);
void signalfd_pool_self_check(void);
void alg_sockaddr_self_check(void);
void alg_sockopt_self_check(void);
void alg_restrict_self_check(void);
void can_sockaddr_self_check(void);
void can_sockopt_self_check(void);
void qrtr_sockaddr_self_check(void);
void pppol2tp_sockaddr_self_check(void);
void sctp_sockopt_self_check(void);
void sctp_catalog_self_check(void);
void packet_sockopt_self_check(void);
void inet_sockopt_self_check(void);
void ipv4_sockopt_self_check(void);
void ipv6_sockopt_self_check(void);
void tcp_sockopt_self_check(void);
void udp_sockopt_self_check(void);
void netlink_sockopt_self_check(void);
void rds_sockopt_self_check(void);
void rxrpc_sockopt_self_check(void);
void nfc_sockopt_self_check(void);
void phonet_sockopt_self_check(void);
void atm_sockopt_self_check(void);
void bluetooth_sockopt_self_check(void);
void setsockopt_self_check(void);
void params_self_check(void);
void canary_window_self_check(void);
void childop_consume_self_check(void);
void random_rescue_self_check(void);
void noisy_sample_self_check(void);
void kcov_enable_self_check(void);
void redqueen_arm_self_check(void);
void fd_enable_self_check(void);
void bind_cpu_self_check(void);
void grandchild_self_check(void);
void stats_ring_self_check(void);
void rotation_event_self_check(void);
void post_mortem_self_check(void);
void devices_self_check(void);
void mutate_self_check(void);
void interesting_numbers_self_check(void);
void arg_cleanup_self_check(void);
void fcntl_lock_self_check(void);
void valresult_self_check(void);
void abi_byte_self_check(void);
void syscall_alarm_self_check(void);
void watchdog_evict_self_check(void);
void stats_timeseries_self_check(void);
void shared_region_self_check(void);
void lock_recovery_self_check(void);
void heap_bounds_self_check(void);
void corrupt_ptr_shape_self_check(void);
void user_va_ceiling_self_check(void);
void map_walk_self_check(void);
void name_pool_self_check(void);
void ia32_split64_self_check(void);
void file_offset_self_check(void);
void corrupt_ptr_attr_self_check(void);
void spsc_ring_self_check(void);
void netlink_fallback_self_check(void);
void execve_self_check(void);
void self_cgroup_delegation_self_check(void);
void post_state_self_check(void);
void sock_diag_gen_self_check(void);
void xfrm_gen_self_check(void);

#define DEFAULT_TEST_SEED	0xa17e57ULL

static uint64_t parse_seed(int argc, char **argv)
{
	int i;

	for (i = 1; i < argc - 1; i++) {
		if (strcmp(argv[i], "-s") == 0)
			return strtoull(argv[i + 1], NULL, 0);
	}
	return DEFAULT_TEST_SEED;
}

int main(int argc, char **argv)
{
	uint64_t seed = parse_seed(argc, argv);

	rnd_seed(seed);
	rnd_blob_seed(seed);
	/* Stamp mainpid so shared_str_heap_init()'s parent-only guard
	 * (getpid() == mainpid) is satisfied when the test binary
	 * exercises alloc_shared_str().  Production trinity stamps this
	 * from main() before any fork.  It is stamped here before any
	 * suite runs, so the test process is the parent for the whole run,
	 * and the child a suite forks fails getpid() == mainpid as a
	 * production child does. */
	mainpid = getpid();

	/* The deferred-free fixtures expect every lock and unlock to be a
	 * real mprotect: batching starts off, and a fixture that turns it
	 * on turns it off again. */
	deferred_free_batch = false;

	/* alloc_iovec()'s pool, made once as init_shm makes it before any
	 * fork: the arg-coupling and post-oracle suites both draw iovec
	 * arrays from it.  The low pool too, for the compat calls those
	 * suites build. */
	alloc_iovec_init();
	alloc_compat_iovec_init();
	low_pool_init();

	printf("trinity test-bin: seed=0x%llx\n",
	       (unsigned long long) seed);

	printf("  struct_field_mutate_self_check ... ");
	fflush(stdout);
	struct_field_mutate_self_check();
	printf("OK\n");

	printf("  rnd_stream_golden_check ... ");
	fflush(stdout);
	rnd_stream_golden_check();
	printf("OK\n");

	printf("  shared_freelist_self_check ... ");
	fflush(stdout);
	shared_freelist_self_check();
	printf("OK\n");

	printf("  shared_str_heap_free_size_check ... ");
	fflush(stdout);
	shared_str_heap_free_size_check();
	printf("OK\n");

	printf("  deferred_free_ownership_self_check ... \n");
	fflush(stdout);
	deferred_free_ownership_self_check();
	printf("  deferred_free_ownership_self_check ... OK\n");

	/* Runs on the alloc_track the deferred-free suite has initialised. */
	printf("  maps_name_self_check ... ");
	fflush(stdout);
	maps_name_self_check();
	printf("OK\n");

	printf("  maps_pick_self_check ... ");
	fflush(stdout);
	maps_pick_self_check();
	printf("OK\n");

	printf("  maps_initial_self_check ... ");
	fflush(stdout);
	maps_initial_self_check();
	printf("OK\n");

	printf("  pc_format_self_check ... ");
	fflush(stdout);
	pc_format_self_check();
	printf("OK\n");

	printf("  stats_opclock_lossless_self_check ... ");
	fflush(stdout);
	stats_opclock_lossless_self_check();
	printf("OK\n");

	printf("  struct_field_bounds_self_check ... ");
	fflush(stdout);
	struct_field_bounds_self_check();
	printf("OK\n");

	printf("  struct_fill_elem_self_check ... ");
	fflush(stdout);
	struct_fill_elem_self_check();
	printf("OK\n");

	printf("  kmsg_trigger_self_check ... ");
	fflush(stdout);
	kmsg_trigger_self_check();
	printf("OK\n");

	printf("  pidstat_probe_self_check ... ");
	fflush(stdout);
	pidstat_probe_self_check();
	printf("OK\n");

	printf("  exit_reason_clean_self_check ... ");
	fflush(stdout);
	exit_reason_clean_self_check();
	printf("OK\n");

	printf("  parent_stop_self_check ... ");
	fflush(stdout);
	parent_stop_self_check();
	printf("OK\n");

	printf("  child_fault_self_check ... ");
	fflush(stdout);
	child_fault_self_check();
	printf("OK\n");

	printf("  stop_file_self_check ... ");
	fflush(stdout);
	stop_file_self_check();
	printf("OK\n");

	printf("  fd_protected_self_check ... ");
	fflush(stdout);
	fd_protected_self_check();
	printf("OK\n");

	printf("  owned_fd_ring_self_check ... ");
	fflush(stdout);
	owned_fd_ring_self_check();
	printf("OK\n");

	printf("  fd_registry_self_check ... ");
	fflush(stdout);
	fd_registry_self_check();
	printf("OK\n");

	printf("  obj_fd_range_self_check ... ");
	fflush(stdout);
	obj_fd_range_self_check();
	printf("OK\n");

	printf("  fd_replenish_self_check ... ");
	fflush(stdout);
	fd_replenish_self_check();
	printf("OK\n");

	printf("  epoch_reset_self_check ... ");
	fflush(stdout);
	epoch_reset_self_check();
	printf("OK\n");

	printf("  run_limits_self_check ... ");
	fflush(stdout);
	run_limits_self_check();
	printf("OK\n");

	printf("  drop_privs_self_check ... ");
	fflush(stdout);
	drop_privs_self_check();
	printf("OK\n");

	printf("  tmpdir_self_check ... ");
	fflush(stdout);
	tmpdir_self_check();
	printf("OK\n");

	printf("  inode_spewer_self_check ... ");
	fflush(stdout);
	inode_spewer_self_check();
	printf("OK\n");

	printf("  persist_util_self_check ... ");
	fflush(stdout);
	persist_util_self_check();
	printf("OK\n");

	printf("  reap_stop_self_check ... ");
	fflush(stdout);
	reap_stop_self_check();
	printf("OK\n");

	printf("  reap_zombie_self_check ... ");
	fflush(stdout);
	reap_zombie_self_check();
	printf("OK\n");

	printf("  reap_dead_kids_self_check ... ");
	fflush(stdout);
	reap_dead_kids_self_check();
	printf("OK\n");

	printf("  reap_fastdie_self_check ... ");
	fflush(stdout);
	reap_fastdie_self_check();
	printf("OK\n");

	printf("  extrafork_reap_self_check ... ");
	fflush(stdout);
	extrafork_reap_self_check();
	printf("OK\n");

	printf("  pidns_init_self_check ... ");
	fflush(stdout);
	pidns_init_self_check();
	printf("OK\n");

	printf("  userns_bootstrap_self_check ... ");
	fflush(stdout);
	userns_bootstrap_self_check();
	printf("OK\n");

	printf("  dispatch_extrafork_self_check ... ");
	fflush(stdout);
	dispatch_extrafork_self_check();
	printf("OK\n");

	printf("  tables_extrafork_self_check ... ");
	fflush(stdout);
	tables_extrafork_self_check();
	printf("OK\n");

	printf("  tables_biarch_self_check ... ");
	fflush(stdout);
	tables_biarch_self_check();
	printf("OK\n");

	printf("  childop_ranked_self_check ... ");
	fflush(stdout);
	childop_ranked_self_check();
	printf("OK\n");

	printf("  buglog_open_self_check ... ");
	fflush(stdout);
	buglog_open_self_check();
	printf("OK\n");

	printf("  fault_beacon_self_check ... ");
	fflush(stdout);
	fault_beacon_self_check();
	printf("OK\n");

	printf("  cmp_collect_self_check ... ");
	fflush(stdout);
	cmp_collect_self_check();
	printf("OK\n");

	printf("  cmp_hyp_credit_self_check ... ");
	fflush(stdout);
	cmp_hyp_credit_self_check();
	printf("OK\n");

	printf("  cmp_hyp_store_self_check ... ");
	fflush(stdout);
	cmp_hyp_store_self_check();
	printf("OK\n");

	printf("  cmp_credit_self_check ... ");
	fflush(stdout);
	cmp_credit_self_check();
	printf("OK\n");

	printf("  sanitiser_owned_mask_self_check ... ");
	fflush(stdout);
	sanitiser_owned_mask_self_check();
	printf("OK\n");

	printf("  minicorpus_abi_self_check ... ");
	fflush(stdout);
	minicorpus_abi_self_check();
	printf("OK\n");

	printf("  field_mutate_self_check ... ");
	fflush(stdout);
	field_mutate_self_check();
	printf("OK\n");

	printf("  chain_corpus_self_check ... ");
	fflush(stdout);
	chain_corpus_self_check();
	printf("OK\n");

	printf("  corpus_replay_class_self_check ... ");
	fflush(stdout);
	corpus_replay_class_self_check();
	printf("OK\n");

	printf("  redqueen_pin_self_check ... ");
	fflush(stdout);
	redqueen_pin_self_check();
	printf("OK\n");

	printf("  arg_coupling_self_check ... ");
	fflush(stdout);
	arg_coupling_self_check();
	printf("OK\n");

	printf("  asb_relocate_self_check ... ");
	fflush(stdout);
	asb_relocate_self_check();
	printf("OK\n");

	printf("  loop_status_self_check ... ");
	fflush(stdout);
	loop_status_self_check();
	printf("OK\n");

	printf("  loop_ctl_self_check ... ");
	fflush(stdout);
	loop_ctl_self_check();
	printf("OK\n");

	printf("  ioctl_sanitise_self_check ... ");
	fflush(stdout);
	ioctl_sanitise_self_check();
	printf("OK\n");

	printf("  ioctl_args_self_check ... ");
	fflush(stdout);
	ioctl_args_self_check();
	printf("OK\n");

	printf("  procfs_self_self_check ... ");
	fflush(stdout);
	procfs_self_self_check();
	printf("OK\n");

	printf("  nsfs_self_check ... ");
	fflush(stdout);
	nsfs_self_check();
	printf("OK\n");

	printf("  genl_ops_self_check ... ");
	fflush(stdout);
	genl_ops_self_check();
	printf("OK\n");

	printf("  nfnl_gen_self_check ... ");
	fflush(stdout);
	nfnl_gen_self_check();
	printf("OK\n");

	printf("  rtnl_gen_self_check ... ");
	fflush(stdout);
	rtnl_gen_self_check();
	printf("OK\n");

	printf("  rtnl_ack_oracle_self_check ... ");
	fflush(stdout);
	rtnl_ack_oracle_self_check();
	printf("OK\n");

	printf("  rdma_nldev_self_check ... ");
	fflush(stdout);
	rdma_nldev_self_check();
	printf("OK\n");

	printf("  kcov_persist_self_check ... ");
	fflush(stdout);
	kcov_persist_self_check();
	printf("OK\n");

	printf("  cold_skip_self_check ... ");
	fflush(stdout);
	cold_skip_self_check();
	printf("OK\n");

	printf("  expensive_accept_self_check ... ");
	fflush(stdout);
	expensive_accept_self_check();
	printf("OK\n");

	printf("  frontier_cold_weight_self_check ... ");
	fflush(stdout);
	frontier_cold_weight_self_check();
	printf("OK\n");

	printf("  cmp_frontier_weight_self_check ... ");
	fflush(stdout);
	cmp_frontier_weight_self_check();
	printf("OK\n");

	printf("  frontier_errno_self_check ... ");
	fflush(stdout);
	frontier_errno_self_check();
	printf("OK\n");

	printf("  remote_adaptive_self_check ... ");
	fflush(stdout);
	remote_adaptive_self_check();
	printf("OK\n");

	printf("  frontier_cool_self_check ... ");
	fflush(stdout);
	frontier_cool_self_check();
	printf("OK\n");

	printf("  frontier_ring_self_check ... ");
	fflush(stdout);
	frontier_ring_self_check();
	printf("OK\n");

	printf("  frontier_spare_self_check ... ");
	fflush(stdout);
	frontier_spare_self_check();
	printf("OK\n");

	printf("  kcov_topn_self_check ... ");
	fflush(stdout);
	kcov_topn_self_check();
	printf("OK\n");

	printf("  json_syscalls_self_check ... ");
	fflush(stdout);
	json_syscalls_self_check();
	printf("OK\n");

	printf("  json_kcov_self_check ... ");
	fflush(stdout);
	json_kcov_self_check();
	printf("OK\n");

	printf("  json_type_graph_self_check ... ");
	fflush(stdout);
	json_type_graph_self_check();
	printf("OK\n");

	printf("  strategy_dump_self_check ... ");
	fflush(stdout);
	strategy_dump_self_check();
	printf("OK\n");

	printf("  genl_family_calls_self_check ... ");
	fflush(stdout);
	genl_family_calls_self_check();
	printf("OK\n");

	printf("  wedge_topn_self_check ... ");
	fflush(stdout);
	wedge_topn_self_check();
	printf("OK\n");

	printf("  errno_gradient_self_check ... ");
	fflush(stdout);
	errno_gradient_self_check();
	printf("OK\n");

	printf("  iovec_oracle_self_check ... ");
	fflush(stdout);
	iovec_oracle_self_check();
	printf("OK\n");

	printf("  fs_ctx_self_check ... ");
	fflush(stdout);
	fs_ctx_self_check();
	printf("OK\n");

	printf("  plateau_snapshot_self_check ... ");
	fflush(stdout);
	plateau_snapshot_self_check();
	printf("OK\n");

	printf("  picker_ctx_self_check ... ");
	fflush(stdout);
	picker_ctx_self_check();
	printf("OK\n");

	printf("  plateau_weights_self_check ... ");
	fflush(stdout);
	plateau_weights_self_check();
	printf("OK\n");

	printf("  kill_pid_self_check ... ");
	fflush(stdout);
	kill_pid_self_check();
	printf("OK\n");

	printf("  kmsg_follow_self_check ... ");
	fflush(stdout);
	kmsg_follow_self_check();
	printf("OK\n");

	printf("  stats_render_self_check ... ");
	fflush(stdout);
	stats_render_self_check();
	printf("OK\n");

	printf("  shutdown_wait_self_check ... ");
	fflush(stdout);
	shutdown_wait_self_check();
	printf("OK\n");

	printf("  reap_fault_beacon_self_check ... ");
	fflush(stdout);
	reap_fault_beacon_self_check();
	printf("OK\n");

	printf("  reap_dstate_self_check ... ");
	fflush(stdout);
	reap_dstate_self_check();
	printf("OK\n");

	printf("  get_num_fds_self_check ... ");
	fflush(stdout);
	get_num_fds_self_check();
	printf("OK\n");

	printf("  spawn_self_check ... ");
	fflush(stdout);
	spawn_self_check();
	printf("OK\n");

	printf("  running_count_self_check ... ");
	fflush(stdout);
	running_count_self_check();
	printf("OK\n");

	printf("  post_oracle_self_check ... ");
	fflush(stdout);
	post_oracle_self_check();
	printf("OK\n");

	printf("  prctl_self_check ... ");
	fflush(stdout);
	prctl_self_check();
	printf("OK\n");

	printf("  scrub_inputs_self_check ... ");
	fflush(stdout);
	scrub_inputs_self_check();
	printf("OK\n");

	printf("  dup_pool_self_check ... ");
	fflush(stdout);
	dup_pool_self_check();
	printf("OK\n");

	printf("  lane_socket_self_check ... ");
	fflush(stdout);
	lane_socket_self_check();
	printf("OK\n");

	printf("  socket_pick_self_check ... ");
	fflush(stdout);
	socket_pick_self_check();
	printf("OK\n");

	printf("  userns_lane_self_check ... ");
	fflush(stdout);
	userns_lane_self_check();
	printf("OK\n");

	printf("  ctime_rule_self_check ... ");
	fflush(stdout);
	ctime_rule_self_check();
	printf("OK\n");

	printf("  stat_recall_self_check ... ");
	fflush(stdout);
	stat_recall_self_check();
	printf("OK\n");

	printf("  xattr_recall_self_check ... ");
	fflush(stdout);
	xattr_recall_self_check();
	printf("OK\n");

	printf("  selector_recall_self_check ... ");
	fflush(stdout);
	selector_recall_self_check();
	printf("OK\n");

	printf("  readlink_recall_self_check ... ");
	fflush(stdout);
	readlink_recall_self_check();
	printf("OK\n");

	printf("  name_to_handle_at_self_check ... ");
	fflush(stdout);
	name_to_handle_at_self_check();
	printf("OK\n");

	printf("  results_self_check ... ");
	fflush(stdout);
	results_self_check();
	printf("OK\n");

	printf("  frontier_window_self_check ... ");
	fflush(stdout);
	frontier_window_self_check();
	printf("OK\n");

	printf("  listmount_recall_self_check ... ");
	fflush(stdout);
	listmount_recall_self_check();
	printf("OK\n");

	printf("  sockname_recall_self_check ... ");
	fflush(stdout);
	sockname_recall_self_check();
	printf("OK\n");

	printf("  pid_recall_self_check ... ");
	fflush(stdout);
	pid_recall_self_check();
	printf("OK\n");

	printf("  sched_setattr_self_check ... ");
	fflush(stdout);
	sched_setattr_self_check();
	printf("OK\n");

	printf("  tun_ioctl_self_check ... ");
	fflush(stdout);
	tun_ioctl_self_check();
	printf("OK\n");

	printf("  vt_ioctl_self_check ... ");
	fflush(stdout);
	vt_ioctl_self_check();
	printf("OK\n");

	printf("  mount_pool_self_check ... ");
	fflush(stdout);
	mount_pool_self_check();
	printf("OK\n");

	printf("  bpf_gen_self_check ... ");
	fflush(stdout);
	bpf_gen_self_check();
	printf("OK\n");

	printf("  add_object_self_check ... ");
	fflush(stdout);
	add_object_self_check();
	printf("OK\n");

	printf("  objpool_reader_self_check ... ");
	fflush(stdout);
	objpool_reader_self_check();
	printf("OK\n");

	printf("  sanitiser_owned_mask_pool_self_check ... ");
	fflush(stdout);
	sanitiser_owned_mask_pool_self_check();
	printf("OK\n");

	printf("  io_uring_enter_self_check ... ");
	fflush(stdout);
	io_uring_enter_self_check();
	printf("OK\n");

	printf("  canary_path_self_check ... ");
	fflush(stdout);
	canary_path_self_check();
	printf("OK\n");

	printf("  pagemap_wp_scan_self_check ... ");
	fflush(stdout);
	pagemap_wp_scan_self_check();
	printf("OK\n");

	printf("  testfile_pool_self_check ... ");
	fflush(stdout);
	testfile_pool_self_check();
	printf("OK\n");

	printf("  xattr_thrash_self_check ... ");
	fflush(stdout);
	xattr_thrash_self_check();
	printf("OK\n");

	printf("  planted_name_self_check ... ");
	fflush(stdout);
	planted_name_self_check();
	printf("OK\n");

	printf("  scratch_block_self_check ... ");
	fflush(stdout);
	scratch_block_self_check();
	printf("OK\n");

	printf("  ioctl_hw_claim_self_check ... ");
	fflush(stdout);
	ioctl_hw_claim_self_check();
	printf("OK\n");

	printf("  ioctl_claim_self_check ... ");
	fflush(stdout);
	ioctl_claim_self_check();
	printf("OK\n");

	printf("  fd_pick_self_check ... ");
	fflush(stdout);
	fd_pick_self_check();
	printf("OK\n");

	printf("  iommufd_args_self_check ... ");
	fflush(stdout);
	iommufd_args_self_check();
	printf("OK\n");

	printf("  vhost_args_self_check ... ");
	fflush(stdout);
	vhost_args_self_check();
	printf("OK\n");

	printf("  vduse_args_self_check ... ");
	fflush(stdout);
	vduse_args_self_check();
	printf("OK\n");

	printf("  binder_args_self_check ... ");
	fflush(stdout);
	binder_args_self_check();
	printf("OK\n");

	printf("  sockaddr_self_check ... ");
	fflush(stdout);
	sockaddr_self_check();
	printf("OK\n");

	printf("  snd_pcm_self_check ... ");
	fflush(stdout);
	snd_pcm_self_check();
	printf("OK\n");

	printf("  snd_seq_self_check ... ");
	fflush(stdout);
	snd_seq_self_check();
	printf("OK\n");

	printf("  snd_fd_self_check ... ");
	fflush(stdout);
	snd_fd_self_check();
	printf("OK\n");

	printf("  sockets_probe_self_check ... ");
	fflush(stdout);
	sockets_probe_self_check();
	printf("OK\n");

	printf("  writer_watch_self_check ... ");
	fflush(stdout);
	writer_watch_self_check();
	printf("OK\n");

	printf("  sentinel_self_check ... ");
	fflush(stdout);
	sentinel_self_check();
	printf("OK\n");

	printf("  perf_attr_self_check ... ");
	fflush(stdout);
	perf_attr_self_check();
	printf("OK\n");

	printf("  landlock_self_check ... ");
	fflush(stdout);
	landlock_self_check();
	printf("OK\n");

	printf("  numa_self_check ... ");
	fflush(stdout);
	numa_self_check();
	printf("OK\n");

	printf("  bpf_pick_self_check ... ");
	fflush(stdout);
	bpf_pick_self_check();
	printf("OK\n");

	printf("  pathname_pool_self_check ... ");
	fflush(stdout);
	pathname_pool_self_check();
	printf("OK\n");

	printf("  io_uring_register_self_check ... ");
	fflush(stdout);
	io_uring_register_self_check();
	printf("OK\n");

	printf("  io_uring_setup_self_check ... ");
	fflush(stdout);
	io_uring_setup_self_check();
	printf("OK\n");

	printf("  gen_arg_time_self_check ... ");
	fflush(stdout);
	gen_arg_time_self_check();
	printf("OK\n");

	printf("  futex_self_check ... ");
	fflush(stdout);
	futex_self_check();
	printf("OK\n");

	printf("  keyctl_self_check ... ");
	fflush(stdout);
	keyctl_self_check();
	printf("OK\n");

	printf("  prlimit_self_check ... ");
	fflush(stdout);
	prlimit_self_check();
	printf("OK\n");

	printf("  user_priority_self_check ... ");
	fflush(stdout);
	user_priority_self_check();
	printf("OK\n");

	printf("  capdrop_oracle_self_check ... ");
	fflush(stdout);
	capdrop_oracle_self_check();
	printf("OK\n");

	printf("  compat_recall_self_check ... ");
	fflush(stdout);
	compat_recall_self_check();
	printf("OK\n");

	printf("  rt_sigaction_self_check ... ");
	fflush(stdout);
	rt_sigaction_self_check();
	printf("OK\n");

	printf("  sigaltstack_self_check ... ");
	fflush(stdout);
	sigaltstack_self_check();
	printf("OK\n");

	printf("  chain_bias_self_check ... ");
	fflush(stdout);
	chain_bias_self_check();
	printf("OK\n");

	printf("  chain_replay_arm_self_check ... ");
	fflush(stdout);
	chain_replay_arm_self_check();
	printf("OK\n");

	printf("  random_step_entry_self_check ... ");
	fflush(stdout);
	random_step_entry_self_check();
	printf("OK\n");

	printf("  rlimits_self_check ... ");
	fflush(stdout);
	rlimits_self_check();
	printf("OK\n");

	printf("  fanotify_flags_self_check ... ");
	fflush(stdout);
	fanotify_flags_self_check();
	printf("OK\n");

	printf("  epoll_volatility_self_check ... ");
	fflush(stdout);
	epoll_volatility_self_check();
	printf("OK\n");

	printf("  io_uring_churn_self_check ... ");
	fflush(stdout);
	io_uring_churn_self_check();
	printf("OK\n");

	printf("  userfaultfd_arm_self_check ... ");
	fflush(stdout);
	userfaultfd_arm_self_check();
	printf("OK\n");

	printf("  cmsg_build_self_check ... ");
	fflush(stdout);
	cmsg_build_self_check();
	printf("OK\n");

	printf("  rxrpc_key_install_self_check ... ");
	fflush(stdout);
	rxrpc_key_install_self_check();
	printf("OK\n");

	printf("  sockmap_fin_self_check ... ");
	fflush(stdout);
	sockmap_fin_self_check();
	printf("OK\n");

	printf("  vsock_transport_churn_self_check ... ");
	fflush(stdout);
	vsock_transport_churn_self_check();
	printf("OK\n");

	printf("  procfs_writer_self_check ... ");
	fflush(stdout);
	procfs_writer_self_check();
	printf("OK\n");

	printf("  futex_wait_self_check ... ");
	fflush(stdout);
	futex_wait_self_check();
	printf("OK\n");

	printf("  lsm_list_modules_self_check ... ");
	fflush(stdout);
	lsm_list_modules_self_check();
	printf("OK\n");

	printf("  getsockopt_self_check ... ");
	fflush(stdout);
	getsockopt_self_check();
	printf("OK\n");

	printf("  listmount_self_check ... ");
	fflush(stdout);
	listmount_self_check();
	printf("OK\n");

	printf("  struct_fill_fd_self_check ... ");
	fflush(stdout);
	struct_fill_fd_self_check();
	printf("OK\n");

	printf("  budgeted_self_check ... ");
	fflush(stdout);
	budgeted_self_check();
	printf("OK\n");

	printf("  unblocker_self_check ... ");
	fflush(stdout);
	unblocker_self_check();
	printf("OK\n");

	printf("  arg_list_self_check ... ");
	fflush(stdout);
	arg_list_self_check();
	printf("OK\n");

	printf("  rand_bytes_self_check ... ");
	fflush(stdout);
	rand_bytes_self_check();
	printf("OK\n");

	printf("  blob_corpus_test_self_check ... ");
	fflush(stdout);
	blob_corpus_test_self_check();
	printf("OK\n");

	printf("  modify_ldt_self_check ... ");
	fflush(stdout);
	modify_ldt_self_check();
	printf("OK\n");

	printf("  seccomp_notif_self_check ... ");
	fflush(stdout);
	seccomp_notif_self_check();
	printf("OK\n");

	printf("  watch_queue_self_check ... ");
	fflush(stdout);
	watch_queue_self_check();
	printf("OK\n");

	printf("  cred_class_self_check ... ");
	fflush(stdout);
	cred_class_self_check();
	printf("OK\n");

	printf("  seek_sanitise_self_check ... ");
	fflush(stdout);
	seek_sanitise_self_check();
	printf("OK\n");

	printf("  mcast_catalog_self_check ... ");
	fflush(stdout);
	mcast_catalog_self_check();
	printf("OK\n");

	printf("  membarrier_self_check ... ");
	fflush(stdout);
	membarrier_self_check();
	printf("OK\n");

	printf("  timer_create_self_check ... ");
	fflush(stdout);
	timer_create_self_check();
	printf("OK\n");

	printf("  timerfd_settime_self_check ... ");
	fflush(stdout);
	timerfd_settime_self_check();
	printf("OK\n");

	printf("  pidfd_pick_self_check ... ");
	fflush(stdout);
	pidfd_pick_self_check();
	printf("OK\n");

	printf("  signalfd_pool_self_check ... ");
	fflush(stdout);
	signalfd_pool_self_check();
	printf("OK\n");

	printf("  alg_sockaddr_self_check ... ");
	fflush(stdout);
	alg_sockaddr_self_check();
	printf("OK\n");

	printf("  alg_sockopt_self_check ... ");
	fflush(stdout);
	alg_sockopt_self_check();
	printf("OK\n");

	printf("  alg_restrict_self_check ... ");
	fflush(stdout);
	alg_restrict_self_check();
	printf("OK\n");

	printf("  can_sockaddr_self_check ... ");
	fflush(stdout);
	can_sockaddr_self_check();
	printf("OK\n");

	printf("  can_sockopt_self_check ... ");
	fflush(stdout);
	can_sockopt_self_check();
	printf("OK\n");

	printf("  qrtr_sockaddr_self_check ... ");
	fflush(stdout);
	qrtr_sockaddr_self_check();
	printf("OK\n");

	printf("  pppol2tp_sockaddr_self_check ... ");
	fflush(stdout);
	pppol2tp_sockaddr_self_check();
	printf("OK\n");

	printf("  sctp_sockopt_self_check ... ");
	fflush(stdout);
	sctp_sockopt_self_check();
	printf("OK\n");

	printf("  sctp_catalog_self_check ... ");
	fflush(stdout);
	sctp_catalog_self_check();
	printf("OK\n");

	printf("  packet_sockopt_self_check ... ");
	fflush(stdout);
	packet_sockopt_self_check();
	printf("OK\n");

	printf("  inet_sockopt_self_check ... ");
	fflush(stdout);
	inet_sockopt_self_check();
	printf("OK\n");

	printf("  ipv4_sockopt_self_check ... ");
	fflush(stdout);
	ipv4_sockopt_self_check();
	printf("OK\n");

	printf("  ipv6_sockopt_self_check ... ");
	fflush(stdout);
	ipv6_sockopt_self_check();
	printf("OK\n");

	printf("  tcp_sockopt_self_check ... ");
	fflush(stdout);
	tcp_sockopt_self_check();
	printf("OK\n");

	printf("  udp_sockopt_self_check ... ");
	fflush(stdout);
	udp_sockopt_self_check();
	printf("OK\n");

	printf("  netlink_sockopt_self_check ... ");
	fflush(stdout);
	netlink_sockopt_self_check();
	printf("OK\n");

	printf("  rds_sockopt_self_check ... ");
	fflush(stdout);
	rds_sockopt_self_check();
	printf("OK\n");

	printf("  rxrpc_sockopt_self_check ... ");
	fflush(stdout);
	rxrpc_sockopt_self_check();
	printf("OK\n");

	printf("  nfc_sockopt_self_check ... ");
	fflush(stdout);
	nfc_sockopt_self_check();
	printf("OK\n");

	printf("  phonet_sockopt_self_check ... ");
	fflush(stdout);
	phonet_sockopt_self_check();
	printf("OK\n");

	printf("  atm_sockopt_self_check ... ");
	fflush(stdout);
	atm_sockopt_self_check();
	printf("OK\n");

	printf("  bluetooth_sockopt_self_check ... ");
	fflush(stdout);
	bluetooth_sockopt_self_check();
	printf("OK\n");

	printf("  setsockopt_self_check ... ");
	fflush(stdout);
	setsockopt_self_check();
	printf("OK\n");

	printf("  params_self_check ... ");
	fflush(stdout);
	params_self_check();
	printf("OK\n");

	printf("  canary_window_self_check ... ");
	fflush(stdout);
	canary_window_self_check();
	printf("OK\n");

	printf("  childop_consume_self_check ... ");
	fflush(stdout);
	childop_consume_self_check();
	printf("OK\n");

	printf("  random_rescue_self_check ... ");
	fflush(stdout);
	random_rescue_self_check();
	printf("OK\n");

	printf("  noisy_sample_self_check ... ");
	fflush(stdout);
	noisy_sample_self_check();
	printf("OK\n");

	printf("  kcov_enable_self_check ... ");
	fflush(stdout);
	kcov_enable_self_check();
	printf("OK\n");

	printf("  redqueen_arm_self_check ... ");
	fflush(stdout);
	redqueen_arm_self_check();
	printf("OK\n");

	printf("  fd_enable_self_check ... ");
	fflush(stdout);
	fd_enable_self_check();
	printf("OK\n");

	printf("  bind_cpu_self_check ... ");
	fflush(stdout);
	bind_cpu_self_check();
	printf("OK\n");

	printf("  grandchild_self_check ... ");
	fflush(stdout);
	grandchild_self_check();
	printf("OK\n");

	printf("  stats_ring_self_check ... ");
	fflush(stdout);
	stats_ring_self_check();
	printf("OK\n");

	printf("  rotation_event_self_check ... ");
	fflush(stdout);
	rotation_event_self_check();
	printf("OK\n");

	printf("  post_mortem_self_check ... ");
	fflush(stdout);
	post_mortem_self_check();
	printf("OK\n");

	printf("  devices_self_check ... ");
	fflush(stdout);
	devices_self_check();
	printf("OK\n");

	printf("  mutate_self_check ... ");
	fflush(stdout);
	mutate_self_check();
	printf("OK\n");

	printf("  interesting_numbers_self_check ... ");
	fflush(stdout);
	interesting_numbers_self_check();
	printf("OK\n");

	printf("  arg_cleanup_self_check ... ");
	fflush(stdout);
	arg_cleanup_self_check();
	printf("OK\n");

	printf("  fcntl_lock_self_check ... ");
	fflush(stdout);
	fcntl_lock_self_check();
	printf("OK\n");

	printf("  valresult_self_check ... ");
	fflush(stdout);
	valresult_self_check();
	printf("OK\n");

	printf("  abi_byte_self_check ... ");
	fflush(stdout);
	abi_byte_self_check();
	printf("OK\n");

	printf("  syscall_alarm_self_check ... ");
	fflush(stdout);
	syscall_alarm_self_check();
	printf("OK\n");

	printf("  watchdog_evict_self_check ... ");
	fflush(stdout);
	watchdog_evict_self_check();
	printf("OK\n");

	printf("  stats_timeseries_self_check ... ");
	fflush(stdout);
	stats_timeseries_self_check();
	printf("OK\n");

	printf("  shared_region_self_check ... ");
	fflush(stdout);
	shared_region_self_check();
	printf("OK\n");

	printf("  lock_recovery_self_check ... ");
	fflush(stdout);
	lock_recovery_self_check();
	printf("OK\n");

	printf("  heap_bounds_self_check ... ");
	fflush(stdout);
	heap_bounds_self_check();
	printf("OK\n");

	printf("  corrupt_ptr_shape_self_check ... ");
	fflush(stdout);
	corrupt_ptr_shape_self_check();
	printf("OK\n");

	printf("  user_va_ceiling_self_check ... ");
	fflush(stdout);
	user_va_ceiling_self_check();
	printf("OK\n");

	printf("  map_walk_self_check ... ");
	fflush(stdout);
	map_walk_self_check();
	printf("OK\n");

	printf("  name_pool_self_check ... ");
	fflush(stdout);
	name_pool_self_check();
	printf("OK\n");

	printf("  ia32_split64_self_check ... ");
	fflush(stdout);
	ia32_split64_self_check();
	printf("OK\n");

	printf("  file_offset_self_check ... ");
	fflush(stdout);
	file_offset_self_check();
	printf("OK\n");

	printf("  corrupt_ptr_attr_self_check ... ");
	fflush(stdout);
	corrupt_ptr_attr_self_check();
	printf("OK\n");

	printf("  spsc_ring_self_check ... ");
	fflush(stdout);
	spsc_ring_self_check();
	printf("OK\n");

	printf("  netlink_fallback_self_check ... ");
	fflush(stdout);
	netlink_fallback_self_check();
	printf("OK\n");

	printf("  execve_self_check ... ");
	fflush(stdout);
	execve_self_check();
	printf("OK\n");

	printf("  xfrm_gen_self_check ... ");
	fflush(stdout);
	xfrm_gen_self_check();
	printf("OK\n");

	printf("  self_cgroup_delegation_self_check ... ");
	fflush(stdout);
	self_cgroup_delegation_self_check();
	printf("OK\n");

	printf("  post_state_self_check ... ");
	fflush(stdout);
	post_state_self_check();
	printf("OK\n");

	printf("  sock_diag_gen_self_check ... ");
	fflush(stdout);
	sock_diag_gen_self_check();
	printf("OK\n");

	return 0;
}
