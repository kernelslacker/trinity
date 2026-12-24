/*
 * The command line (main/params/): every option the getopt tables name
 * is claimed by a parser, the values the scalar options take and refuse,
 * the --epoch-timeout/--max-runtime interlock, -C against the child
 * budgets, the @32 and @64 a -c or -x name may end in, and the defaults the
 * clamp_default_*() helpers derive.  Each case runs in a forked child,
 * since the parser exits on bad input and keeps state of its own
 * (getopt's, and the epoch-timeout latch).
 */

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include "arch.h"		/* biarch */
#include "child-api.h"		/* alt_op_lookup_by_name */
#include "cmp_hints/persistence.h"	/* cmp_shared_tier_mode */
#include "debug.h"		/* BUG */
#include "domains.h"		/* parse_exclude_domains */
#include "fake_parent.h"	/* fake_output_log */
#include "grandchild.h"		/* race_customer */
#include "kcov-api.h"		/* the childop kcov and cmp modes */
#include "kcov-groups/modes.h"	/* kcov_transition_coverage_mode */
#include "main/params/internal.h"	/* longopts, paramstr */
#include "params.h"
#include "random.h"		/* seed */
#include "strategy.h"		/* picker_mode_arg, parse_picker_mode */
#include "tables.h"		/* syscalls, toggle_syscall_* */
#include "taint.h"		/* process_taint_arg */
#include "trinity.h"		/* progname, max_files_rlimit, MAX_LOGLEVEL */
#include "utils.h"		/* waitpid_eintr */
#include "utils-macros.h"	/* ARRAY_SIZE */

/* ---------- What parse_args() reaches that test-bin does not link ---- */

/* Owned by strategy/strategy.c, strategy/strategy-bandit.c, kcov/kcov.c,
 * cmp_hints/cmp_hints.c, main/trinity-warmstart.c and rand/seed.c in
 * production; the parsers only store into them. */
enum picker_mode_t picker_mode_arg;
enum cost_pool_selector_mode cost_pool_selector_mode;
enum bandit_reward_edge_count_mode bandit_reward_edge_count_mode;
enum childop_kcov_attribution_mode childop_kcov_attr_mode;
unsigned int childop_kcov_sample_n;
enum childop_cmp_harvest_mode childop_cmp_harvest_mode;
enum childop_cmp_consume_mode childop_cmp_consume_mode;
enum kcov_transition_coverage_mode kcov_transition_coverage_mode;
enum cmp_shared_tier_mode cmp_shared_tier_mode;
char *progname;
unsigned int seed;

/* The lookups and loaders some options hand their value to: no name is
 * known, and the rest keep nothing. */
bool parse_picker_mode(const char *name, enum picker_mode_t *out)
{
	(void)name;
	(void)out;
	return false;
}

enum child_op_type alt_op_lookup_by_name(const char *name)
{
	(void)name;
	return NR_CHILD_OP_TYPES;
}

void parse_exclude_domains(const char *arg)
{
	(void)arg;
}

void process_taint_arg(char *taintarg)
{
	(void)taintarg;
	kernel_taint_mask = 1;
}

/* ---------- exit() in a case's child ---------------------------------- */

/*
 * A case's child leaves through _exit() whichever way the parser ends:
 * exit() would run the atexit handlers test-bin registered, and under
 * ASAN LeakSanitizer's check, which counts a chunk that only an mmap'd
 * region points at as leaked and changes the status.  Unarmed, this is
 * the real exit().
 */
void __real_exit(int status) __attribute__((noreturn));
void __wrap_exit(int status) __attribute__((noreturn));

static bool in_case_child;

void __wrap_exit(int status)
{
	if (in_case_child)
		_exit(status);
	__real_exit(status);
}

/* ---------- Running a case -------------------------------------------- */

/* What the child saw once the call under test came back. */
struct outcome {
	bool returned;
	bool parsed_all;	/* parse_args() reached its end */
	unsigned long epoch_iterations;
	unsigned int epoch_timeout;
	unsigned int max_runtime;
	unsigned int seed;
	bool user_set_seed;
	unsigned int max_children;
	unsigned int user_specified_children;
	unsigned int alt_op_children;
	bool user_specified_alt_op_children;
	unsigned int explorer_children;
	unsigned int canary_slots;
	unsigned int nr_victim_paths;
	char victim[2][8];
	unsigned char verbosity;
	unsigned long writer_watch_addr;
	enum race_customer_id race_customer;
	char syscall_name[16];	/* what check_user_specified_arch() left */
	bool name_is_arg;
	bool only_64bit;
	bool only_32bit;
	unsigned int nr_toggled;	/* what a -c or -x list toggled */
	char toggled[4][16];
};

static struct outcome *out;	/* MAP_SHARED: the child fills it in */
static char err[4096];		/* what the child wrote to stderr */

/* What a -c or -x list reaches in a uniarch table: "+name" for a syscall
 * it enables, "-name" for one it excludes, in order. */
void toggle_syscall_n(int calln, bool state, const char *arg,
		      const char *arg_name)
{
	(void)calln;
	(void)arg;
	if (out->nr_toggled < ARRAY_SIZE(out->toggled))
		snprintf(out->toggled[out->nr_toggled],
			 sizeof(out->toggled[0]), "%c%s",
			 state ? '+' : '-', arg_name);
	out->nr_toggled++;
}

/* parse_args()'s arguments after argv[0], and the limits it runs under
 * (RLIM_INFINITY for none). */
static const char *const *case_args;
static rlim_t case_nofile = RLIM_INFINITY;
static rlim_t case_nproc = RLIM_INFINITY;

/* What a clamp case starts from. */
static struct {
	unsigned int max_children;
	unsigned int user_specified_children;
	unsigned int alt_op_children;
	bool user_specified_alt_op_children;
	unsigned int explorer_children;
	bool user_specified_explorer_children;
	unsigned int canary_slots;
	bool user_specified_canary_slots;
	enum picker_mode_t picker;
	rlim_t nofile;
} given;
static void (*clamp_under_test)(void);

static void record_outcome(void)
{
	unsigned int i;

	out->returned = true;
	out->epoch_iterations = epoch_iterations;
	out->epoch_timeout = epoch_timeout;
	out->max_runtime = max_runtime;
	out->seed = seed;
	out->user_set_seed = user_set_seed;
	out->max_children = max_children;
	out->user_specified_children = user_specified_children;
	out->alt_op_children = alt_op_children;
	out->user_specified_alt_op_children = user_specified_alt_op_children;
	out->explorer_children = explorer_children;
	out->canary_slots = canary_slots;
	out->race_customer = race_customer;
	out->nr_victim_paths = nr_victim_paths;
	for (i = 0; i < 2 && i < nr_victim_paths; i++)
		snprintf(out->victim[i], sizeof(out->victim[i]), "%s",
			 victim_paths[i]);
	out->verbosity = verbosity;
	out->writer_watch_addr = writer_watch_addr;
}

/* Run @call in a child, with stdout discarded and the start of its
 * stderr read back into err[]; the rest is read and dropped, so the
 * child never blocks on a full pipe (usage() writes more than err[]
 * holds).  Returns its exit status, or -1 if a signal ended it. */
static int run_case(void (*call)(void))
{
	char spill[512];
	size_t len = 0;
	int fds[2];
	ssize_t n;
	pid_t pid;
	int status;

	memset(out, 0, sizeof(*out));
	if (pipe(fds) != 0)
		BUG("params: pipe failed");
	fflush(stdout);
	pid = fork();
	if (pid < 0)
		BUG("params: fork failed");
	if (pid == 0) {
		int null = open("/dev/null", O_WRONLY);

		in_case_child = true;
		if (null < 0 || dup2(null, STDOUT_FILENO) < 0 ||
		    dup2(fds[1], STDERR_FILENO) < 0)
			_exit(125);
		close(null);
		close(fds[0]);
		close(fds[1]);
		call();
		record_outcome();
		_exit(0);
	}

	close(fds[1]);
	for (;;) {
		if (len < sizeof(err) - 1)
			n = read(fds[0], err + len, sizeof(err) - 1 - len);
		else
			n = read(fds[0], spill, sizeof(spill));
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break;
		if (len < sizeof(err) - 1)
			len += (size_t)n;
	}
	err[len] = '\0';
	close(fds[0]);
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("params: waitpid failed");
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/*
 * parse_args() as main() calls it, from the values main/params/state.c
 * starts them at, whatever the suites before this one left in them.  No
 * syscall table is loaded, so -c and -x name nothing.
 */
static void call_parse_args(void)
{
	char *argv[2 * MAX_VICTIM_PATHS + 4];
	int argc = 0;

	argv[argc++] = (char *)"trinity";
	while (case_args[argc - 1] != NULL) {
		argv[argc] = (char *)case_args[argc - 1];
		argc++;
	}
	argv[argc] = NULL;

	epoch_iterations = 0;
	epoch_timeout = 0;
	max_runtime = 0;
	seed = 0;
	user_set_seed = false;
	max_children = 0;
	user_specified_children = 0;
	alt_op_children = 0;
	user_specified_alt_op_children = false;
	nr_victim_paths = 0;
	verbosity = 1;
	writer_watch_addr = 0;
	race_customer = RACE_CUSTOMER_RANDOM;
	do_exclude_syscall = false;
	biarch = false;
	syscalls = NULL;
	max_nr_syscalls = 0;
	fake_output_log[0] = '\0';

	max_files_rlimit.rlim_cur = case_nofile;
	if (case_nproc != RLIM_INFINITY) {
		struct rlimit nproc;

		if (getrlimit(RLIMIT_NPROC, &nproc) != 0)
			_exit(126);
		nproc.rlim_cur = case_nproc;
		if (setrlimit(RLIMIT_NPROC, &nproc) != 0)
			_exit(126);
	}

	optind = 0;
	parse_args(argc, argv);
	out->parsed_all = strstr(fake_output_log,
				 "Done parsing arguments.") != NULL;
}

static void call_clamp(void)
{
	max_children = given.max_children;
	user_specified_children = given.user_specified_children;
	alt_op_children = given.alt_op_children;
	user_specified_alt_op_children = given.user_specified_alt_op_children;
	explorer_children = given.explorer_children;
	user_specified_explorer_children =
		given.user_specified_explorer_children;
	canary_slots = given.canary_slots;
	user_specified_canary_slots = given.user_specified_canary_slots;
	picker_mode_arg = given.picker;
	max_files_rlimit.rlim_cur = given.nofile;
	clamp_under_test();
}

#define ARGS(...)	((const char *const []){ __VA_ARGS__, NULL })

/* parse_args() runs @args to the end. */
static bool parses(const char *const *args)
{
	case_args = args;
	return run_case(call_parse_args) == 0 && out->returned &&
	       out->parsed_all;
}

/* parse_args() refuses @args with EXIT_FAILURE, saying @why. */
static bool refuses(const char *const *args, const char *why)
{
	case_args = args;
	return run_case(call_parse_args) == EXIT_FAILURE &&
	       strstr(err, why) != NULL;
}

/* @clamp returns, from what given holds. */
static bool clamps(void (*clamp)(void))
{
	clamp_under_test = clamp;
	return run_case(call_clamp) == 0 && out->returned;
}

static void params_fail(const char *what, unsigned int line)
{
	fprintf(stderr, "params: line %u: %s\n  the child said: %s\n",
		line, what, err);
	BUG("params: a command-line case failed, see above");
}

#define PARAMS_CHECK(cond) \
	do { \
		if (!(cond)) \
			params_fail(#cond, __LINE__); \
	} while (0)

/* ---------- The syscall names -c and -x take -------------------------- */

static struct syscallentry fake_read = { .name = "read" };
static struct syscallentry fake_write = { .name = "write" };
static const struct syscalltable fake_table[] = {
	{ .entry = &fake_read }, { .entry = &fake_write },
};

static const char *case_name;
static bool case_uniarch;
static int case_opt;

/* check_user_specified_arch() on case_name, as the biarch caller asks it,
 * both widths allowed to start with, or as the uniarch one, with no width
 * to narrow. */
static void call_split_name(void)
{
	char *name = NULL;
	bool only_64bit = true;
	bool only_32bit = true;

	if (case_uniarch)
		check_user_specified_arch(case_name, &name, NULL, NULL);
	else
		check_user_specified_arch(case_name, &name, &only_64bit,
					  &only_32bit);
	snprintf(out->syscall_name, sizeof(out->syscall_name), "%s", name);
	out->name_is_arg = name == case_name;
	out->only_64bit = only_64bit;
	out->only_32bit = only_32bit;
	clear_check_user_specified_arch(case_name, &name);
}

/* -c or -x, case_opt, over a uniarch table of read and write. */
static void call_select(void)
{
	biarch = false;
	syscalls = fake_table;
	max_nr_syscalls = ARRAY_SIZE(fake_table);
	if (!parse_selection_options(case_opt, NULL, (char *)case_name))
		_exit(126);
}

/* @name goes through check_user_specified_arch() and comes back. */
static bool splits(const char *name, bool uniarch)
{
	case_name = name;
	case_uniarch = uniarch;
	return run_case(call_split_name) == 0 && out->returned;
}

/* ...or is refused with EXIT_FAILURE, saying @why. */
static bool split_refused(const char *name, bool uniarch, const char *why)
{
	case_name = name;
	case_uniarch = uniarch;
	return run_case(call_split_name) == EXIT_FAILURE &&
	       strstr(err, why) != NULL;
}

/* The -c or -x list @list reaches the table. */
static bool selects(int opt, const char *list)
{
	case_opt = opt;
	case_name = list;
	return run_case(call_select) == 0 && out->returned;
}

static void check_syscall_name_widths(void)
{
	/* A bare name comes back whole, with both widths allowed. */
	PARAMS_CHECK(splits("read", false) &&
		     strcmp(out->syscall_name, "read") == 0 &&
		     out->name_is_arg && out->only_64bit && out->only_32bit);

	/* A suffix narrows to its width, and the name loses it. */
	PARAMS_CHECK(splits("read@32", false) &&
		     strcmp(out->syscall_name, "read") == 0 &&
		     !out->name_is_arg && out->only_32bit && !out->only_64bit);
	PARAMS_CHECK(splits("read@64", false) &&
		     strcmp(out->syscall_name, "read") == 0 &&
		     !out->name_is_arg && out->only_64bit && !out->only_32bit);

	/* The uniarch caller has the suffix stripped and its width ignored. */
	PARAMS_CHECK(splits("read@32", true) &&
		     strcmp(out->syscall_name, "read") == 0);
	PARAMS_CHECK(splits("read@64", true) &&
		     strcmp(out->syscall_name, "read") == 0);

	/* apply_syscall_csv() has split a list at its commas, so one never
	 * reaches here as a suffix: it is part of a name no table holds. */
	PARAMS_CHECK(splits("read,32", false) &&
		     strcmp(out->syscall_name, "read,32") == 0 &&
		     out->name_is_arg && out->only_64bit && out->only_32bit);

	/* Anything else after the @, or no name before it, is refused. */
	PARAMS_CHECK(split_refused("read@16", false, "Unknown bit width"));
	PARAMS_CHECK(split_refused("read@", false, "Unknown bit width"));
	PARAMS_CHECK(split_refused("read@32@64", false, "Unknown bit width"));
	PARAMS_CHECK(split_refused("read@16", true, "Unknown bit width"));
	PARAMS_CHECK(split_refused("@32", false, "Empty syscall name"));
	PARAMS_CHECK(split_refused("@32", true, "Empty syscall name"));

	/* A list is split at its commas and each name its own suffix. */
	PARAMS_CHECK(selects('c', "read@32,write@64,read") &&
		     out->nr_toggled == 3 &&
		     strcmp(out->toggled[0], "+read") == 0 &&
		     strcmp(out->toggled[1], "+write") == 0 &&
		     strcmp(out->toggled[2], "+read") == 0);
	PARAMS_CHECK(selects('x', "write@64") && out->nr_toggled == 1 &&
		     strcmp(out->toggled[0], "-write") == 0);
}

/* ---------- The option tables ----------------------------------------- */

/* @opt, given "1" if it takes a value, reaches a parser that claims it:
 * a long-only option nobody claims is a fatal internal error, and a
 * short one ends the parse early, dropping the rest of the line.  The
 * value may well be refused; that is the parser's to say. */
static void check_claimed(const char *opt, const char *const *args)
{
	int status;

	case_args = args;
	status = run_case(call_parse_args);
	if (strstr(err, "unhandled long option") != NULL ||
	    (status == 0 && out->returned && !out->parsed_all) ||
	    (status != 0 && status != EXIT_FAILURE)) {
		fprintf(stderr,
			"params: %s: status %d%s\n  the child said: %s\n",
			opt, status,
			out->returned && !out->parsed_all ?
				", parse cut short" : "",
			err);
		BUG("params: an option no parser claims");
	}
}

static void check_every_option_claimed(void)
{
	const struct option *o;
	const char *p;
	char opt[64];

	for (o = longopts; o->name != NULL; o++) {
		snprintf(opt, sizeof(opt),
			 o->has_arg == required_argument ? "--%s=1" : "--%s",
			 o->name);
		check_claimed(opt, ARGS(opt));
	}

	for (p = paramstr; *p != '\0'; p++) {
		if (*p == ':')
			continue;
		snprintf(opt, sizeof(opt), "-%c", *p);
		if (p[1] == ':')
			check_claimed(opt, ARGS(opt, "1"));
		else
			check_claimed(opt, ARGS(opt));
	}
}

/* ---------- Values ---------------------------------------------------- */

static void check_numbers(void)
{
	/* An unsigned long that refuses zero... */
	PARAMS_CHECK(parses(ARGS("--epoch-iterations=123")) &&
		     out->epoch_iterations == 123);
	PARAMS_CHECK(refuses(ARGS("--epoch-iterations=0"),
			     "zero is not a meaningful value"));
	PARAMS_CHECK(refuses(ARGS("--epoch-iterations=-1"),
			     "negative value '-1' not allowed"));
	PARAMS_CHECK(refuses(ARGS("--epoch-iterations=+1"),
			     "negative value '+1' not allowed"));
	/* strtoul() skips whitespace before the sign it accepts. */
	PARAMS_CHECK(refuses(ARGS("--epoch-iterations= -1"),
			     "negative value ' -1' not allowed"));
	PARAMS_CHECK(refuses(ARGS("-N", "\t-1"),
			     "negative value '\t-1' not allowed"));
	PARAMS_CHECK(refuses(ARGS("-N", " \n+1"),
			     "negative value ' \n+1' not allowed"));
	PARAMS_CHECK(refuses(ARGS("--epoch-iterations=12x"),
			     "can't parse '12x' as a number"));
	PARAMS_CHECK(refuses(ARGS("--epoch-iterations="), "missing value"));
	PARAMS_CHECK(refuses(ARGS("--epoch-iterations=99999999999999999999999"),
			     "out of range"));

	/* ...an unsigned int that takes zero... */
	PARAMS_CHECK(parses(ARGS("--alt-op-children=0")) &&
		     out->alt_op_children == 0 &&
		     out->user_specified_alt_op_children);
	PARAMS_CHECK(parses(ARGS("--alt-op-children=4294967295")) &&
		     out->alt_op_children == 4294967295U);
	PARAMS_CHECK(refuses(ARGS("--alt-op-children=4294967296"),
			     sizeof(long) > sizeof(int) ? "exceeds UINT_MAX"
							: "out of range"));

	/* ...and the seed, whose value follows as its own word. */
	PARAMS_CHECK(parses(ARGS("-s", "42")) && out->seed == 42 &&
		     out->user_set_seed);
	PARAMS_CHECK(parses(ARGS("-s", "0")) && out->seed == 0 &&
		     out->user_set_seed);
	PARAMS_CHECK(refuses(ARGS("-s", "4294967296"),
			     sizeof(long) > sizeof(int) ? "exceeds UINT_MAX"
							: "out of range"));

	/* A hex address, bare or 0x-prefixed, never signed or zero. */
	PARAMS_CHECK(parses(ARGS("--writer-watch=0x7f001000")) &&
		     out->writer_watch_addr == 0x7f001000UL);
	PARAMS_CHECK(parses(ARGS("--writer-watch=7f001000")) &&
		     out->writer_watch_addr == 0x7f001000UL);
	PARAMS_CHECK(refuses(ARGS("--writer-watch=-1"), "as hex address"));
	PARAMS_CHECK(refuses(ARGS("--writer-watch= +10"), "as hex address"));
	PARAMS_CHECK(refuses(ARGS("--writer-watch=0x-10"), "as hex address"));
	PARAMS_CHECK(refuses(ARGS("--writer-watch=0X+10"), "as hex address"));
	PARAMS_CHECK(refuses(ARGS("--writer-watch=0x -10"), "as hex address"));
	PARAMS_CHECK(refuses(ARGS("--writer-watch=0x"), "as hex address"));
	PARAMS_CHECK(refuses(ARGS("--writer-watch=10g"), "as hex address"));
	PARAMS_CHECK(refuses(ARGS("--writer-watch=0"), "disables the watch"));
}

static void check_durations(void)
{
	static const char *const bad[] = {
		"0", "", "-5", "+5", " -5", "\t+5", "5x", "5ms", "m",
		"99999999999999999999999",
	};
	char opt[64];
	unsigned int i;

	PARAMS_CHECK(parses(ARGS("--max-runtime=90")) &&
		     out->max_runtime == 90);
	PARAMS_CHECK(parses(ARGS("--max-runtime=90s")) &&
		     out->max_runtime == 90);
	PARAMS_CHECK(parses(ARGS("--max-runtime=2m")) &&
		     out->max_runtime == 120);
	PARAMS_CHECK(parses(ARGS("--max-runtime=3h")) &&
		     out->max_runtime == 10800);
	PARAMS_CHECK(parses(ARGS("--max-runtime=2d")) &&
		     out->max_runtime == 172800);

	/* The most days an unsigned int of seconds holds, and one more. */
	PARAMS_CHECK(parses(ARGS("--max-runtime=49710d")) &&
		     out->max_runtime == 49710U * 86400U);
	PARAMS_CHECK(refuses(ARGS("--max-runtime=49711d"), "as a duration"));

	for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		snprintf(opt, sizeof(opt), "--max-runtime=%s", bad[i]);
		PARAMS_CHECK(refuses(ARGS(opt), "as a duration"));
	}
}

/* The size the --memory-* options take: max, N%, or N[KMG]. */
static void check_memory_sizes(void)
{
	PARAMS_CHECK(parses(ARGS("--memory-max=max")));
	PARAMS_CHECK(parses(ARGS("--memory-high=50%")));
	PARAMS_CHECK(parses(ARGS("--memory-swap-max=2G")));
	PARAMS_CHECK(refuses(ARGS("--memory-max=0%"), "invalid memory-size"));
	PARAMS_CHECK(refuses(ARGS("--memory-max=-1"), "invalid memory-size"));
	PARAMS_CHECK(refuses(ARGS("--memory-high=+1G"), "invalid memory-size"));

	/* strtoull() skips whitespace before the sign it accepts. */
	PARAMS_CHECK(refuses(ARGS("--memory-max= -1"),
			     "invalid memory-size ' -1'"));
	PARAMS_CHECK(refuses(ARGS("--memory-high=\t-1G"),
			     "invalid memory-size '\t-1G'"));
	PARAMS_CHECK(refuses(ARGS("--memory-swap-max= +1"),
			     "invalid memory-size ' +1'"));
}

/* --max-runtime wins over --epoch-timeout, in either order. */
static void check_runtime_interlock(void)
{
	PARAMS_CHECK(parses(ARGS("--epoch-timeout=30")) &&
		     out->epoch_timeout == 30 && out->max_runtime == 0);
	PARAMS_CHECK(parses(ARGS("--epoch-timeout=30", "--max-runtime=1m")) &&
		     out->epoch_timeout == 0 && out->max_runtime == 60 &&
		     strstr(err, "overrides previously set --epoch-timeout"));
	PARAMS_CHECK(parses(ARGS("--max-runtime=1m", "--epoch-timeout=30")) &&
		     out->epoch_timeout == 0 && out->max_runtime == 60 &&
		     strstr(err, "takes precedence"));
	PARAMS_CHECK(refuses(ARGS("--epoch-timeout=4294967296"),
			     sizeof(long) > sizeof(int) ? "exceeds UINT_MAX"
							: "out of range"));
}

/* -T notes its mask as it is parsed, before the line has said whether
 * --stats-json reserves stdout for the JSON document, so the note goes to
 * stderr, whichever way round the two options come. */
static void check_taint_notice(void)
{
	static const char *const notice = "Custom kernel taint mask";

	PARAMS_CHECK(parses(ARGS("-T", "WARN")) &&
		     strstr(err, notice) != NULL);
	PARAMS_CHECK(parses(ARGS("-T", "WARN", "--stats-json")) &&
		     strstr(err, notice) != NULL);
	PARAMS_CHECK(parses(ARGS("--stats-json", "-T", "WARN")) &&
		     strstr(err, notice) != NULL);
}

/* -C against the smallest of the budgets derive_max_children_cap()
 * weighs; 64 fds and 32 tasks are held back for the parent and host. */
static void check_children_cap(void)
{
	case_nofile = 64 + 3;
	PARAMS_CHECK(parses(ARGS("-C", "3")) && out->max_children == 3 &&
		     out->user_specified_children == 3);
	PARAMS_CHECK(refuses(ARGS("-C", "4"),
			     "exceeds RLIMIT_NOFILE cap of 3"));
	case_nofile = 64;
	PARAMS_CHECK(refuses(ARGS("-C", "1"),
			     "exceeds RLIMIT_NOFILE cap of 0"));
	case_nofile = RLIM_INFINITY;

	case_nproc = 32 + 2;
	PARAMS_CHECK(parses(ARGS("-C", "2")) && out->max_children == 2);
	PARAMS_CHECK(refuses(ARGS("-C", "3"), "exceeds RLIMIT_NPROC cap of 2"));
	case_nproc = 16;
	PARAMS_CHECK(refuses(ARGS("-C", "1"), "exceeds RLIMIT_NPROC cap of 0"));
	case_nproc = RLIM_INFINITY;

	PARAMS_CHECK(refuses(ARGS("-C", "0"),
			     "zero is not a meaningful value"));
}

static void check_line_shape(void)
{
	const char *args[2 * MAX_VICTIM_PATHS + 3];
	unsigned int i;

	PARAMS_CHECK(refuses(ARGS("--stats", "stray"),
			     "unexpected argument(s): 'stray'"));
	PARAMS_CHECK(refuses(ARGS("--no-such-option"), "no-such-option"));

	/* Verbosity stops at the top level, however many -v there are. */
	PARAMS_CHECK(parses(ARGS("-v")) && out->verbosity == 2);
	PARAMS_CHECK(parses(ARGS("-vvvvv")) && out->verbosity == MAX_LOGLEVEL);

	/* -V fills victim_paths[] in order, and no further than its end. */
	PARAMS_CHECK(parses(ARGS("-V", "a", "-V", "b")) &&
		     out->nr_victim_paths == 2 &&
		     strcmp(out->victim[0], "a") == 0 &&
		     strcmp(out->victim[1], "b") == 0);
	for (i = 0; i < MAX_VICTIM_PATHS; i++) {
		args[2 * i] = "-V";
		args[2 * i + 1] = "v";
	}
	args[2 * MAX_VICTIM_PATHS] = NULL;
	PARAMS_CHECK(parses(args) && out->nr_victim_paths == MAX_VICTIM_PATHS);
	args[2 * MAX_VICTIM_PATHS] = "-V";
	args[2 * MAX_VICTIM_PATHS + 1] = "v";
	args[2 * MAX_VICTIM_PATHS + 2] = NULL;
	PARAMS_CHECK(refuses(args, "Too many victim paths"));

	/* -r draws from the whole table, so it has to come before any -x. */
	PARAMS_CHECK(parses(ARGS("-r", "5", "-x", "read")));
	PARAMS_CHECK(refuses(ARGS("-x", "read", "-r", "5"),
			     "-r needs to be before any -x options"));

	/* The race customer is forced by name, and only by a name. */
	PARAMS_CHECK(parses(ARGS("--race-customer=futex")) &&
		     out->race_customer == RACE_CUSTOMER_FUTEX);
	PARAMS_CHECK(parses(ARGS("--race-customer=lifecycle")) &&
		     out->race_customer == RACE_CUSTOMER_LIFECYCLE);
	PARAMS_CHECK(parses(ARGS("--race-customer=random")) &&
		     out->race_customer == RACE_CUSTOMER_RANDOM);
	PARAMS_CHECK(refuses(ARGS("--race-customer=io-uring"),
			     "unknown customer 'io-uring'"));

	/* Every customer by the name the stamp, the banner and the run id
	 * print for it, which race_customer_name() is the one spelling of. */
	for (i = 0; i < NR_RACE_CUSTOMERS; i++) {
		char opt[64];

		snprintf(opt, sizeof(opt), "--race-customer=%s",
			 race_customer_name((enum race_customer_id) i));
		PARAMS_CHECK(parses(ARGS(opt)) &&
			     out->race_customer == (enum race_customer_id) i);
	}

	/* It took --ra from --random: getopt_long refuses the shared
	 * abbreviation, and one more letter either way still works. */
	PARAMS_CHECK(refuses(ARGS("--ra=5"), "ambiguous"));
	PARAMS_CHECK(parses(ARGS("--ran=5")));
	PARAMS_CHECK(parses(ARGS("--rac=futex")) &&
		     out->race_customer == RACE_CUSTOMER_FUTEX);
}

/* ---------- Derived defaults ------------------------------------------ */

static void check_clamped_defaults(void)
{
	/* max(2, max_children / 8) alt-op slots, unless asked for. */
	given = (typeof(given)){ .max_children = 40 };
	PARAMS_CHECK(clamps(clamp_default_alt_op_children) &&
		     out->alt_op_children == 5);
	given = (typeof(given)){ .max_children = 15 };
	PARAMS_CHECK(clamps(clamp_default_alt_op_children) &&
		     out->alt_op_children == 2);
	given = (typeof(given)){ .max_children = 40, .alt_op_children = 0,
				 .user_specified_alt_op_children = true };
	PARAMS_CHECK(clamps(clamp_default_alt_op_children) &&
		     out->alt_op_children == 0);

	/* min(alt_op_children, 2) canary slots, unless asked for. */
	given = (typeof(given)){ .alt_op_children = 1 };
	PARAMS_CHECK(clamps(clamp_default_canary_slots) &&
		     out->canary_slots == 1);
	given = (typeof(given)){ .alt_op_children = 9 };
	PARAMS_CHECK(clamps(clamp_default_canary_slots) &&
		     out->canary_slots == 2);
	given = (typeof(given)){ .alt_op_children = 9, .canary_slots = 5,
				 .user_specified_canary_slots = true };
	PARAMS_CHECK(clamps(clamp_default_canary_slots) &&
		     out->canary_slots == 5);

	/* A quarter of the slots past the alt-op ones under the bandit and
	 * none under another picker; an explicit count stops at half. */
	given = (typeof(given)){ .max_children = 40, .alt_op_children = 8,
				 .picker = PICKER_BANDIT_UCB1 };
	PARAMS_CHECK(clamps(clamp_default_explorer_children) &&
		     out->explorer_children == 8);
	given.picker = PICKER_ROUND_ROBIN;
	PARAMS_CHECK(clamps(clamp_default_explorer_children) &&
		     out->explorer_children == 0);
	given = (typeof(given)){ .max_children = 4, .alt_op_children = 8,
				 .picker = PICKER_BANDIT_UCB1 };
	PARAMS_CHECK(clamps(clamp_default_explorer_children) &&
		     out->explorer_children == 0);
	given = (typeof(given)){ .max_children = 40, .alt_op_children = 8,
				 .explorer_children = 17,
				 .user_specified_explorer_children = true };
	PARAMS_CHECK(clamps(clamp_default_explorer_children) &&
		     out->explorer_children == 16 &&
		     strstr(err, "clamping to 16"));
	given.explorer_children = 16;
	PARAMS_CHECK(clamps(clamp_default_explorer_children) &&
		     out->explorer_children == 16 && err[0] == '\0');

	/* The default fleet shrinks to the tightest budget; -C was checked
	 * against it already, and no budget at all is fatal. */
	given = (typeof(given)){ .max_children = 10, .nofile = 64 + 3 };
	PARAMS_CHECK(clamps(clamp_default_max_children) &&
		     out->max_children == 3 &&
		     strstr(err, "exceeds RLIMIT_NOFILE cap of 3"));
	given.max_children = 3;
	PARAMS_CHECK(clamps(clamp_default_max_children) &&
		     out->max_children == 3 && err[0] == '\0');
	given = (typeof(given)){ .max_children = 10, .nofile = 64 + 3,
				 .user_specified_children = 10 };
	PARAMS_CHECK(clamps(clamp_default_max_children) &&
		     out->max_children == 10);
	given = (typeof(given)){ .max_children = 10, .nofile = 64 };
	clamp_under_test = clamp_default_max_children;
	PARAMS_CHECK(run_case(call_clamp) == EXIT_FAILURE &&
		     strstr(err,
			    "RLIMIT_NOFILE leaves no budget for children"));
}

void params_self_check(void);
void params_self_check(void)
{
	out = mmap(NULL, sizeof(*out), PROT_READ | PROT_WRITE,
		   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (out == MAP_FAILED)
		BUG("params: cannot map the outcome page");

	check_every_option_claimed();
	check_numbers();
	check_durations();
	check_memory_sizes();
	check_runtime_interlock();
	check_taint_notice();
	check_children_cap();
	check_line_shape();
	check_syscall_name_widths();
	check_clamped_defaults();

	munmap(out, sizeof(*out));
}
