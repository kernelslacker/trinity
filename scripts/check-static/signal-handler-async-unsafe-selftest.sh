#!/bin/bash
#
# signal-handler-async-unsafe-selftest: run signal-handler-async-unsafe.sh on
# a scratch tree and pin which handlers it reads.  Handlers are found from
# their sa_sigaction and sa_handler assignments anywhere in the production
# tree, not only in health/signals-policy.c, and are read wherever they are
# defined, so an unsafe call in a walker's, a childop's or a monitor's
# handler fails it as one in the policy file's does.  tests/ is not read,
# and neither is the assignment of a handler parameter, which only ever
# holds SIG_DFL or SIG_IGN.

set -u

NAME="signal-handler-async-unsafe-selftest"
GATE="$(cd "$(dirname "$0")" && pwd)/signal-handler-async-unsafe.sh"

[ -r "$GATE" ] || { echo "FAIL: $NAME: no $GATE"; exit 1; }

work="$(mktemp -d)" || { echo "FAIL: $NAME: mktemp failed"; exit 1; }
trap 'rm -rf "$work"' EXIT

# mkfile PATH BODY: a source file of the scratch tree.
mkfile() {
	mkdir -p "$work/tree/$(dirname "$1")"
	printf '%s\n' "$2" > "$work/tree/$1"
}

# The tree: the policy file's own handler, a walker whose handler is
# installed and defined in one file, after a prototype and an unsafe helper
# that a prototype must not make its body, a monitor that installs a handler
# defined in another, a test with an unsafe handler, and the containment
# helper that assigns a parameter, beside an unsafe function of that name
# that nothing installs.
reset_tree() {
	rm -rf "$work/tree"
	mkfile health/signals-policy.c '
static void policy_handler(int sig, siginfo_t *info, void *ctx)
{
	write(2, "x", 1);
}
void install_policy(void)
{
	struct sigaction sa;
	sa.sa_sigaction = policy_handler;
}'
	mkfile mm/walker.c '
static void walker_handler(int sig, siginfo_t *info, void *ctx);
static void helper(void)
{
	char buf[8];
	snprintf(buf, sizeof(buf), "x");
}
static void walker_handler(int sig, siginfo_t *info, void *ctx)
{
	_exit(1);
}
void install_walker(void)
{
	struct sigaction sa;
	sa.sa_sigaction = walker_handler;
}'
	mkfile health/monitor.c '
void install_monitor(void)
{
	struct sigaction sa = { .sa_handler = monitor_handler, };
}'
	mkfile health/monitor-handler.c '
void monitor_handler(int sig)
{
	write(2, "x", 1);
}'
	mkfile tests/fake.c '
static void test_handler(int sig)
{
	printf("not a production handler\n");
}
void install_test(void)
{
	struct sigaction sa;
	sa.sa_handler = test_handler;
}'
	mkfile lib/grandchild-containment.c '
void set_disposition(int sig, void (*handler)(int))
{
	struct sigaction sa;
	sa.sa_handler = handler;
}'
	mkfile util/other.c '
void handler(int sig)
{
	printf("a function that is installed nowhere\n");
}'
}

# run_gate: the gate on the scratch tree.  Leaves the status in $rc and
# what it printed in $work/out.
run_gate() {
	rc=0
	REPO_ROOT="$work/tree" bash "$GATE" > "$work/out" 2>&1 || rc=$?
}

pass=0
fail=0

# expect LABEL COMMAND...: count a success of COMMAND as a pass, and show
# what the gate printed when it is not one.
expect() {
	local label="$1"
	shift
	if "$@"; then
		pass=$((pass + 1))
	else
		echo "  $NAME: FAIL: $label" >&2
		sed 's/^/    gate: /' "$work/out" >&2
		fail=$((fail + 1))
	fi
}

# Case 1: every handler is clean; the prototype of one, the test's unsafe
# handler and the unsafe function the parameter's name belongs to are not
# read as handlers.
reset_tree
run_gate
expect "clean handlers: exit status 0" [ "$rc" -eq 0 ]

# Case 2: an unsafe call in the walker's handler, which the policy file does
# not install.
reset_tree
mkfile mm/walker.c '
static void walker_handler(int sig, siginfo_t *info, void *ctx)
{
	char buf[32];
	snprintf(buf, sizeof(buf), "%d", sig);
}
void install_walker(void)
{
	struct sigaction sa;
	sa.sa_sigaction = walker_handler;
}'
run_gate
expect "walker handler: the gate fails" [ "$rc" -ne 0 ]
expect "walker handler: the report names the file and the handler" \
	grep -q "mm/walker.c:.*walker_handler: snprintf" "$work/out"

# Case 3: an unsafe call in a handler that one file installs with a
# designated initializer and another defines.
reset_tree
mkfile health/monitor-handler.c '
void monitor_handler(int sig)
{
	syslog(0, "caught %d", sig);
}'
run_gate
expect "handler defined elsewhere: the gate fails" [ "$rc" -ne 0 ]
expect "handler defined elsewhere: the report names the file" \
	grep -q "health/monitor-handler.c:.*monitor_handler: syslog" "$work/out"

# Case 4: the policy file's own handler is still read.
reset_tree
mkfile health/signals-policy.c '
static void policy_handler(int sig, siginfo_t *info, void *ctx)
{
	fprintf(stderr, "x");
}
void install_policy(void)
{
	struct sigaction sa;
	sa.sa_sigaction = policy_handler;
}'
run_gate
expect "policy handler: the gate fails" [ "$rc" -ne 0 ]

total=$((pass + fail))

if [ "$fail" -gt 0 ]; then
	echo "FAIL: $NAME ($fail/$total assertions failed)"
	exit 1
fi

echo "PASS: $NAME ($pass/$total assertions)"
exit 0
