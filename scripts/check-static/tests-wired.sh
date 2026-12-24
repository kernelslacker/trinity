#!/bin/bash
#
# tests-wired: every tests/*.c is built into the test binary, and every
# suite in it is called.
#
# A new suite is a FAKE_SRCS line in tests/Makefile plus a prototype and a
# call in tests/test_main.c.  Leave out the Makefile line and the file is
# not built, leave out the call and an extern self-check compiles and links
# clean and never runs; either way nothing complains, and a suite that never
# ran is a pass nobody earned.  Two checks:
#
#   1. every tests/*.c is named on a non-comment line of tests/Makefile;
#   2. every non-static "void NAME(void)" defined in a tests/*.c other than
#      test_main.c whose NAME ends in _check -- the _self_check suites, and
#      rnd_stream_golden_check and shared_str_heap_free_size_check, which do
#      not end in _self_check -- is called from main().
#
# Self-test: scratch trees that plant each omission, and the shapes that are
# not one (a static helper, a prototype, a name only a comment gives).

set -u

# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

NAME="tests-wired"
ROOT="${REPO_ROOT:-$(pwd)}"

fail() {
	echo "FAIL: $NAME: $*"
	exit 1
}

# check_tests DIR: look at DIR, a tests directory.  Prints one line per
# omission, and succeeds only if there was none.
check_tests() {
	local dir="$1" found=0 f base re name makefile main_body

	# Comments out of the Makefile, so a file only a comment names is not
	# wired; main() from its opening on, so a call from anywhere else is not
	# a call from it.
	makefile="$(sed -E 's/#.*$//' "$dir/Makefile")"
	main_body="$(sed -n '/^int main(/,$p' "$dir/test_main.c")"

	for f in "$dir"/*.c; do
		base="${f##*/}"
		re="(^|[^A-Za-z0-9_.-])${base//./\\.}([^A-Za-z0-9_.-]|$)"
		if ! grep -qE "$re" <<< "$makefile"; then
			echo "tests/$base is not named in tests/Makefile"
			found=1
		fi
		[ "$base" = test_main.c ] && continue
		while IFS= read -r name; do
			re="(^|[^A-Za-z0-9_])${name}[[:space:]]*\\([[:space:]]*\\)[[:space:]]*;"
			if ! grep -qE "$re" <<< "$main_body"; then
				echo "tests/$base: $name() is not called from main()"
				found=1
			fi
		done < <(sed -nE 's/^void[[:space:]]+([A-Za-z0-9_]+_check)\([[:space:]]*void[[:space:]]*\)[[:space:]]*(\{.*)?$/\1/p' "$f")
	done
	return "$found"
}

work="$(mktemp -d)" || fail "mktemp failed"
trap 'rm -rf "$work"' EXIT

# plant_tree: a tests directory in which both suites are wired, in $work/t.
plant_tree() {
	rm -rf "$work/t"
	mkdir "$work/t"
	cat > "$work/t/Makefile" <<'EOF'
FAKE_SRCS	+= a_test.c \
		   b_test.c \
		   test_main.c
EOF
	cat > "$work/t/a_test.c" <<'EOF'
void a_self_check(void);
void a_self_check(void)
{
}
EOF
	cat > "$work/t/b_test.c" <<'EOF'
void b_golden_check(void);
void b_golden_check(void)
{
}
void declared_only_self_check(void);
static void b_helper_check(void)
{
}
EOF
	cat > "$work/t/test_main.c" <<'EOF'
void a_self_check(void);
void b_golden_check(void);

int main(int argc, char **argv)
{
	a_self_check();
	b_golden_check();
	return 0;
}
EOF
}

# expect_clean LABEL / expect_flagged LABEL PATTERN: run check_tests on the
# planted tree and hold it to passing, or to failing with PATTERN reported.
expect_clean() {
	plant_tree_variant
	if ! check_tests "$work/t" > "$work/out"; then
		cat "$work/out" >&2
		fail "self-test: flagged a wired tree: $1"
	fi
}
expect_flagged() {
	plant_tree_variant
	if check_tests "$work/t" > "$work/out"; then
		fail "self-test: missed: $1"
	fi
	grep -qE "$2" "$work/out" || fail "self-test: wrong report for: $1"
}

plant_tree_variant() { :; }

plant_tree
expect_clean "the planted tree"

plant_tree_variant() {
	plant_tree
	printf 'void c_self_check(void);\nvoid c_self_check(void)\n{\n}\n' > "$work/t/c_test.c"
}
expect_flagged "a test file the Makefile does not name" 'c_test.c is not named'

plant_tree_variant() {
	plant_tree
	printf 'void c_self_check(void);\nvoid c_self_check(void)\n{\n}\n' > "$work/t/c_test.c"
	printf '# c_test.c is next\n' >> "$work/t/Makefile"
	sed -i 's/^void a_self_check(void);$/void a_self_check(void);\nvoid c_self_check(void);/; s/^\ta_self_check();$/\ta_self_check();\n\tc_self_check();/' "$work/t/test_main.c"
}
expect_flagged "a test file only a Makefile comment names" 'c_test.c is not named'

plant_tree_variant() {
	plant_tree
	printf 'void c_self_check(void);\nvoid c_self_check(void)\n{\n}\n' > "$work/t/c_test.c"
	printf 'void d_self_check(void);\nvoid d_self_check(void)\n{\n}\n' > "$work/t/abc_test.c"
	sed -i 's/^\t\t   test_main.c$/\t\t   abc_test.c \\\n\t\t   test_main.c/' "$work/t/Makefile"
	sed -i 's/^void a_self_check(void);$/void a_self_check(void);\nvoid d_self_check(void);\nvoid c_self_check(void);/; s/^\ta_self_check();$/\ta_self_check();\n\td_self_check();\n\tc_self_check();/' "$work/t/test_main.c"
}
expect_flagged "a test file whose name another file's name contains" 'c_test.c is not named'

plant_tree_variant() {
	plant_tree
	sed -i '/^\ta_self_check();$/d' "$work/t/test_main.c"
}
expect_flagged "a self-check with a prototype and no call" 'a_test.c: a_self_check\(\) is not called'

plant_tree_variant() {
	plant_tree
	sed -i 's/^\ta_self_check();$/\txa_self_check();/' "$work/t/test_main.c"
}
expect_flagged "a call of another function whose name ends in the suite's" 'a_test.c: a_self_check\(\) is not called'

plant_tree_variant() {
	plant_tree
	sed -i '/^\tb_golden_check();$/d' "$work/t/test_main.c"
}
expect_flagged "a _check that is no _self_check, uncalled" 'b_test.c: b_golden_check\(\) is not called'

plant_tree_variant() {
	plant_tree
	sed -i '/^\ta_self_check();$/d' "$work/t/test_main.c"
	sed -i 's/^int main(/void other(void)\n{\n\ta_self_check();\n}\n\nint main(/' "$work/t/test_main.c"
}
expect_flagged "a call from another function than main" 'a_self_check\(\) is not called'

plant_tree_variant() {
	plant_tree
	printf 'void a_self_check(void);\nvoid c_self_check(void);\n' > "$work/t/test_main.c"
	cat >> "$work/t/test_main.c" <<'EOF'
int main(int argc, char **argv)
{
	a_self_check();
	b_golden_check();
	return 0;
}
EOF
	printf 'void c_self_check(void)\n{\n}\n' > "$work/t/c_test.c"
	sed -i 's/test_main.c$/c_test.c \\\n\t\t   test_main.c/' "$work/t/Makefile"
}
expect_flagged "a suite defined without its prototype and call" 'c_test.c: c_self_check\(\) is not called'

# The real tree.
dir="$ROOT/tests"
[ -f "$dir/Makefile" ] && [ -f "$dir/test_main.c" ] || fail "no tests/Makefile or tests/test_main.c under $ROOT"

if ! out="$(check_tests "$dir")"; then
	printf '%s\n' "$out" | sed 's/^/  /' >&2
	{
		echo "  A test file the Makefile does not name is not built, and a suite whose"
		echo "  call main() lacks never runs: add the FAKE_SRCS line, the prototype and"
		echo "  the call."
	} >&2
	fail "$(printf '%s\n' "$out" | wc -l) test file(s) or suite(s) not wired in"
fi

nfiles="$(ls "$dir"/*.c | wc -l)"
nsuites="$(cat "$dir"/*.c | grep -cE '^void[[:space:]]+[A-Za-z0-9_]+_check\([[:space:]]*void[[:space:]]*\)[[:space:]]*$')"
echo "PASS: $NAME: $nfiles test file(s) in tests/Makefile, $nsuites suite entry point(s) called from main()"
exit 0
