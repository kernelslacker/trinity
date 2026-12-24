#!/bin/bash
#
# uapi-enum-probes: every enum fallback is paired with the configure
# compile-test that decides it, and no fallback under a plain #ifndef shadows
# an enum member.
#
# An enum member is not a macro, so a fallback's #ifndef cannot tell whether
# the installed uapi header has it.  configure compile-tests the member
# (check_enum_member HEADER SYMBOL...) and emits HAVE_<SYMBOL>, and the
# fallback, in a mirror header under include/kernel/ or at its use site in a
# .c file, is defined only under
#
#	#ifndef HAVE_<SYMBOL>
#	#define <SYMBOL> <value>
#	#endif
#
# The two halves are typed by hand in two files, and a name that does not
# match fails silently.  A guard no compile-test emits is always taken, which
# puts the fallback macro over the real enum member on every host, the very
# shadowing the compile-test exists to end.  A compile-test no guard names
# probes for nothing.  This check fails on either, and on a guard whose
# #define is some other symbol's, the slip a long run of copied triples
# invites.
#
# A #define anywhere in the block of a plain "#ifndef <NAME>" (or "#if
# !defined(<NAME>)"), the first or one of a group, after a struct or an
# #include, wherever it is, shadows in the same way when a uapi header
# declares the defined name as an enum member, and this check fails it.  The
# block runs to the guard's #else or matching #endif, the conditionals inside
# it counted.  The members are read out of the
# headers as text: the kernel directories of the compiler's include path and,
# with TRINITY_LINUS_SRC set, the uapi directories of that tree.  A host's own
# headers trail the kernel's, so a fallback of a member newer than they are
# passes there and fails where the headers are current.  A member its header
# also #defines under its own name, as linux/in.h does for IPPROTO_*, is not
# shadowed, since #ifndef sees that macro.

set -u

NAME="uapi-enum-probes"
ROOT="${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"

# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

# Vacuity floors: fewer guards or enum members than this means the scan has
# collapsed.  Far below the real counts (about 990 and 20000), so adding or
# dropping a shim, or reading older headers, never trips them.
MIN_GUARDS=50
MIN_ENUMS=5000

[ $# -eq 0 ] || { echo "FAIL: $NAME: takes no argument, got: $1"; exit 1; }

work="$(mktemp -d)" || { echo "FAIL: $NAME: mktemp failed"; exit 1; }
trap 'rm -rf "$work"' EXIT

# probes TREE: one symbol per line, the arguments after the header of every
# check_enum_member call in TREE/configure, backslash continuations folded.
probes() {
	awk '
		/^[ \t]*check_enum_member[ \t]/ { call = 1; n = 0 }
		call {
			line = $0
			more = (line ~ /\\[ \t]*$/)
			sub(/\\[ \t]*$/, "", line)
			m = split(line, w, /[ \t]+/)
			for (i = 1; i <= m; i++)
				if (w[i] != "")
					word[n++] = w[i]
			if (!more) {
				# word[0] is the helper, word[1] the header
				for (i = 2; i < n; i++)
					print word[i]
				call = 0
			}
		}
	' "$1/configure"
}

# audit TREE: one line per mismatch between the probes of TREE/configure and
# the guards scan_sites left behind.
audit() {
	probes "$1" | sort -u > "$work/probes"

	awk -v pfile="$work/probes" '
		FILENAME == pfile { probe[$1]; next }
		{
			sym = $1; where = $2; def = $3
			seen[sym]
			if (def != sym)
				printf "%s: #ifndef HAVE_%s guards a #define of %s\n", where, sym, def
			if (!(sym in probe))
				printf "%s: HAVE_%s has no check_enum_member probe in configure\n", where, sym
		}
		END {
			for (s in probe)
				if (!(s in seen))
					printf "configure: check_enum_member probes %s but nothing falls back on HAVE_%s\n", s, s
		}
	' "$work/probes" "$work/guards" | sort
}

# sites TREE: the .c and .h files of TREE that can hold a fallback, the ones
# with an "#ifndef" or an "#if !defined" line: those git tracks and those it
# neither tracks nor ignores, as list_c_sources has them.
sites() {
	(cd "$1" && list_c_sources | xargs -r grep -l -E '^[[:space:]]*#[[:space:]]*(ifndef|if[[:space:]]+!defined)')
}

# scan_sites TREE: read the fallbacks of every site in TREE, one of two kinds.
# A fallback is a "#define" in the true branch of an "#ifndef NAME" (or
# "#if !defined(NAME)"), up to the guard's #else, #elif or matching #endif:
# conditionals inside it are counted, and whatever else the block holds, a
# struct, an #include, a group of defines, is stepped over.  A define belongs
# to the innermost guard still open round it.  $work/guards gets "SYMBOL
# FILE:LINE DEFINED" for each guard "#ifndef HAVE_SYMBOL" that has a define
# in its block, DEFINED being SYMBOL when the block defines it and the first
# define otherwise, and $work/shims "FILE SYMBOL LINE" for each define in the
# block of a plain guard.
scan_sites() {
	local tree="$1" f

	sites "$tree" | while IFS= read -r f; do
		strip_c_comments "$tree/$f" | awk -v file="$f" '
			function push(guard, line) {
				sp++
				name[sp] = guard
				open[sp] = 1
				at[sp] = line
				first[sp] = ""
				own[sp] = 0
			}
			function flush(i) {
				if (name[i] ~ /^HAVE_[A-Z0-9_]+$/ && first[i] != "")
					printf "G %s %s:%d %s\n", substr(name[i], 6), file, at[i],
						own[i] ? substr(name[i], 6) : first[i]
			}
			/^[ \t]*#[ \t]*(if|ifdef|ifndef)([ \t(]|$)/ {
				guard = ""
				if ($0 ~ /^[ \t]*#[ \t]*ifndef[ \t]+[A-Za-z_][A-Za-z0-9_]*/ ||
				    $0 ~ /^[ \t]*#[ \t]*if[ \t]+![ \t]*defined[ \t]*\(?[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*\)?[ \t]*$/) {
					guard = $0
					sub(/^[ \t]*#[ \t]*(ifndef|if[ \t]+![ \t]*defined)[ \t]*\(?[ \t]*/, "", guard)
					sub(/[^A-Za-z0-9_].*$/, "", guard)
				}
				push(guard, NR)
				next
			}
			/^[ \t]*#[ \t]*(else|elif)([ \t(]|$)/ {
				if (sp > 0)
					open[sp] = 0
				next
			}
			/^[ \t]*#[ \t]*endif/ {
				if (sp > 0) {
					flush(sp)
					sp--
				}
				next
			}
			/^[ \t]*#[ \t]*define[ \t]/ {
				for (k = sp; k >= 1; k--)
					if (name[k] != "" && open[k])
						break
				if (k < 1)
					next
				def = $0
				sub(/^[ \t]*#[ \t]*define[ \t]+/, "", def)
				sub(/[^A-Za-z0-9_].*$/, "", def)
				if (name[k] ~ /^HAVE_[A-Z0-9_]+$/) {
					if (first[k] == "")
						first[k] = def
					if (def == substr(name[k], 6))
						own[k] = 1
				} else {
					printf "P %s %s %d\n", file, def, NR
				}
			}
		'
	done > "$work/sites"
	sed -n 's/^G //p' "$work/sites" > "$work/guards"
	sed -n 's/^P //p' "$work/sites" > "$work/shims"
}

# enum_only DIR...: the enum members declared in the headers under DIR..., one
# per line, less those their own header also #defines (linux/in.h writes
# "#define IPPROTO_IP IPPROTO_IP" after each, which #ifndef sees).  The members
# are the identifiers that start a comma-separated item of an enum body, the
# commas inside parentheses not counted.
enum_only() {
	[ $# -gt 0 ] || return 0
	# shellcheck disable=SC2016
	find "$@" -name '*.h' -type f -print0 | xargs -0 -r perl -0777 -ne '
		s{/\*.*?\*/}{ }gs;
		s{//[^\n]*}{}g;
		s{\\\n}{ }g;
		my %macro;
		$macro{$1} = 1 while /^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)/mg;
		s/^[ \t]*#[^\n]*//mg;
		while (/\benum\b[^;{}()]*\{([^{}]*)\}/g) {
			my ($depth, $item, @items) = (0, "");
			for my $ch (split //, $1) {
				$depth++ if $ch eq "(";
				$depth-- if $ch eq ")";
				if ($ch eq "," && $depth == 0) { push @items, $item; $item = ""; next }
				$item .= $ch;
			}
			push @items, $item;
			for (@items) {
				print "$1\n" if /^\s*([A-Za-z_]\w*)\s*(?:=|$)/ && !$macro{$1};
			}
		}
	' 2>/dev/null | LC_ALL=C sort -u
}

# uapi_dirs: the directories whose headers declare the kernel's uapi enums: the
# kernel directories of the compiler's include path and, with TRINITY_LINUS_SRC
# set, that tree's uapi directories.
uapi_dirs() {
	local inc sub d

	${CC:-cc} -E -Wp,-v -x c /dev/null 2>&1 >/dev/null |
		sed -n 's/^ \(\/[^ ]*\)$/\1/p' |
		while IFS= read -r inc; do
			for sub in linux asm asm-generic drm rdma sound scsi mtd misc video xen; do
				[ -d "$inc/$sub" ] && echo "$inc/$sub"
			done
		done
	if [ -n "${TRINITY_LINUS_SRC:-}" ]; then
		for d in "$TRINITY_LINUS_SRC"/include/uapi "$TRINITY_LINUS_SRC"/arch/*/include/uapi; do
			[ -d "$d" ] && echo "$d"
		done
	fi
}

# scan DIR...: read the enum members of the headers under DIR..., leaving
# $work/enums and $work/shadows: a report line for each plain fallback that
# scan_sites found and that is of one of them.
scan() {
	enum_only "$@" > "$work/enums"
	awk 'FILENAME == ARGV[1] { member[$1]; next }
	     $2 in member { printf "%s:%d: #define %s under a plain #ifndef shadows an enum member of a uapi header\n", $1, $3, $2 }' \
		"$work/enums" "$work/shims" | LC_ALL=C sort -t: -k1,1 -k2,2n > "$work/shadows"
}

# ---------------------------------------------------------------------------
# Self-test: a planted tree with every shape the rule names.  The two
# scanners and the join are three moving parts, and a broken one reads as a
# clean tree.
# ---------------------------------------------------------------------------
mkdir -p "$work/st/include/kernel" "$work/st/src"
cat > "$work/st/configure" <<'EOF'
# check_enum_member HEADER SYMBOL...: a comment is not a call.
check_enum_member()
{
	:
}
check_enum_member linux/fake.h ST_PAIRED ST_NO_GUARD \
	ST_CONTINUED
check_enum_member linux/other.h ST_SWAPPED
check_enum_member linux/local.h ST_LOCAL_PAIRED
check_enum_member linux/fake.h ST_STRUCT_FIRST ST_GROUPED ST_NESTED ST_ELSE
EOF
cat > "$work/st/src/local.c" <<'EOF'
#ifndef HAVE_ST_LOCAL_PAIRED
#define ST_LOCAL_PAIRED	6
#endif
#ifndef HAVE_ST_LOCAL_NO_PROBE
#define ST_LOCAL_NO_PROBE	7
#endif
#ifndef HAVE_ST_NOT_A_FALLBACK
struct st_local {
	int x;
};
#define ST_LOCAL_LATER	8
#endif
EOF
cat > "$work/st/include/kernel/fake.h" <<'EOF'
/*
#ifndef HAVE_ST_IN_COMMENT
#define ST_IN_COMMENT	5
#endif
*/
#ifndef HAVE_ST_PAIRED
#define ST_PAIRED	1
#endif
#ifndef HAVE_ST_CONTINUED
#define ST_CONTINUED	2
#endif
#ifndef HAVE_ST_NO_PROBE
#define ST_NO_PROBE	3
#endif
#ifndef HAVE_ST_SWAPPED
#define ST_ELSEWHERE	4
#endif
#ifndef HAVE_ST_STRUCT_FIRST
struct st_s {
	int x;
};
#define ST_STRUCT_FIRST	9
#endif
#ifndef HAVE_ST_GROUPED
#define ST_GROUPED	10
#define ST_GROUPED_EXTRA	11
#endif
#ifndef HAVE_ST_NESTED
#ifdef ST_NESTED_COND
#define ST_NESTED_COND_DEF	12
#endif
#define ST_NESTED	13
#endif
#ifndef HAVE_ST_ELSE
#define ST_ELSE	14
#else
#define ST_ELSE_ALT	15
#endif
EOF

scan_sites "$work/st"
st_out="$(audit "$work/st")"
st_want="configure: check_enum_member probes ST_NO_GUARD but nothing falls back on HAVE_ST_NO_GUARD
include/kernel/fake.h:12: HAVE_ST_NO_PROBE has no check_enum_member probe in configure
include/kernel/fake.h:15: #ifndef HAVE_ST_SWAPPED guards a #define of ST_ELSEWHERE
src/local.c:4: HAVE_ST_LOCAL_NO_PROBE has no check_enum_member probe in configure
src/local.c:7: HAVE_ST_NOT_A_FALLBACK has no check_enum_member probe in configure
src/local.c:7: #ifndef HAVE_ST_NOT_A_FALLBACK guards a #define of ST_LOCAL_LATER"
if [ "$st_out" != "$(printf '%s\n' "$st_want" | sort)" ]; then
	{
		echo "  $NAME: self-test reported:"
		printf '%s\n' "$st_out" | sed 's/^/    /'
		echo "  expected exactly:"
		printf '%s\n' "$st_want" | sed 's/^/    /'
		echo "  (ST_PAIRED, ST_CONTINUED, ST_LOCAL_PAIRED, ST_STRUCT_FIRST, ST_GROUPED,"
		echo "  ST_NESTED and ST_ELSE are planted negatives, as is the guard inside a"
		echo "  comment and the helper's own definition and comment; the guard of"
		echo "  ST_LOCAL_LATER holds a struct first and defines another symbol)"
	} >&2
	echo "FAIL: $NAME: self-test misclassified the planted tree"
	exit 1
fi

# The shadow half: a uapi header with an enum body that has a macro of its
# own and a comma inside parentheses, against a mirror header with every
# fallback shape and a fallback at the use site in a .c file.
mkdir -p "$work/st2/include/kernel" "$work/st2/uapi/linux" "$work/st2/src"
cat > "$work/st2/uapi/linux/fake.h" <<'EOF'
/* enum { ST_IN_COMMENT_ENUM }; is a mention, not a declaration */
enum st_flags {
	ST_ENUM_NEW,
	ST_ENUM_DEFINED_FORM = 2,
	ST_PAREN = ST_FN(ST_ARG_ONE, ST_ARG_TWO, ST_ARG_THREE),
#ifdef ST_COND
	ST_ENUM_COND,
#endif
	ST_ENUM_HAVE = 5,
	ST_ENUM_LOCAL = 12,
	ST_SELF,
#define ST_SELF ST_SELF
};
#define ST_PLAIN_MACRO 7
typedef enum {
	ST_TYPEDEF_MEMBER
} st_t;
enum st_more {
	ST_ENUM_GROUPED,
	ST_ENUM_AFTER_STRUCT,
	ST_ENUM_AFTER_INCLUDE,
	ST_ENUM_NESTED,
	ST_ENUM_ELSE,
	ST_ENUM_OUTSIDE,
};
EOF
cat > "$work/st2/include/kernel/shadow.h" <<'EOF'
#ifndef ST_ENUM_NEW
#define ST_ENUM_NEW	1
#endif
#if !defined(ST_ENUM_DEFINED_FORM)
#define ST_ENUM_DEFINED_FORM	3
#endif
#ifndef ST_ENUM_COND
# define ST_ENUM_COND	4
#endif
#ifndef ST_TYPEDEF_MEMBER
#define ST_TYPEDEF_MEMBER	5
#endif
#ifndef ST_ARG_TWO
#define ST_ARG_TWO	6
#endif
#ifndef ST_SELF
#define ST_SELF	7
#endif
#ifndef ST_PLAIN_MACRO
#define ST_PLAIN_MACRO	8
#endif
#ifndef ST_IN_COMMENT_ENUM
#define ST_IN_COMMENT_ENUM	9
#endif
#ifndef HAVE_ST_ENUM_HAVE
#define ST_ENUM_HAVE	10
#endif
#ifndef ST_GUARDS_ANOTHER
#define ST_OTHER_DEFINE	11
#endif
#ifndef ST_GROUP_GUARD
#define ST_GROUP_GUARD	12
#define ST_ENUM_GROUPED	13
#endif
#ifndef ST_STRUCT_GUARD
struct st_t {
	int x;
};
#define ST_ENUM_AFTER_STRUCT	14
#endif
#ifndef ST_INCLUDE_GUARD
#include <linux/fake_other.h>
#define ST_ENUM_AFTER_INCLUDE	15
#endif
#ifndef ST_NEST_GUARD
#ifdef ST_NEST_COND
#define ST_NEST_COND_DEF	16
#endif
#define ST_ENUM_NESTED	17
#endif
#ifndef ST_ELSE_GUARD
#define ST_ELSE_GUARD	18
#else
#define ST_ENUM_ELSE	19
#endif
#define ST_ENUM_OUTSIDE	20
EOF
cat > "$work/st2/src/local.c" <<'EOF'
#ifndef ST_ENUM_LOCAL
#define ST_ENUM_LOCAL	12
#endif
EOF
scan_sites "$work/st2"
scan "$work/st2/uapi"
st_want="include/kernel/shadow.h:2: #define ST_ENUM_NEW under a plain #ifndef shadows an enum member of a uapi header
include/kernel/shadow.h:5: #define ST_ENUM_DEFINED_FORM under a plain #ifndef shadows an enum member of a uapi header
include/kernel/shadow.h:8: #define ST_ENUM_COND under a plain #ifndef shadows an enum member of a uapi header
include/kernel/shadow.h:11: #define ST_TYPEDEF_MEMBER under a plain #ifndef shadows an enum member of a uapi header
include/kernel/shadow.h:33: #define ST_ENUM_GROUPED under a plain #ifndef shadows an enum member of a uapi header
include/kernel/shadow.h:39: #define ST_ENUM_AFTER_STRUCT under a plain #ifndef shadows an enum member of a uapi header
include/kernel/shadow.h:43: #define ST_ENUM_AFTER_INCLUDE under a plain #ifndef shadows an enum member of a uapi header
include/kernel/shadow.h:49: #define ST_ENUM_NESTED under a plain #ifndef shadows an enum member of a uapi header
src/local.c:2: #define ST_ENUM_LOCAL under a plain #ifndef shadows an enum member of a uapi header"
st_out="$(cat "$work/shadows")"
if [ "$st_out" != "$st_want" ]; then
	{
		echo "  $NAME: shadow self-test reported:"
		printf '%s\n' "$st_out" | sed 's/^/    /'
		echo "  expected exactly:"
		printf '%s\n' "$st_want" | sed 's/^/    /'
		echo "  (ST_ARG_TWO, ST_SELF, ST_PLAIN_MACRO, ST_IN_COMMENT_ENUM, ST_ENUM_HAVE,"
		echo "  ST_OTHER_DEFINE, ST_ENUM_ELSE and ST_ENUM_OUTSIDE are planted negatives; the"
		echo "  grouped, struct-first, include-first and nested fallbacks are positives)"
	} >&2
	echo "FAIL: $NAME: self-test misclassified the planted shadows"
	exit 1
fi

# ---------------------------------------------------------------------------
# Real run.
# ---------------------------------------------------------------------------
[ -r "$ROOT/configure" ] || { echo "FAIL: $NAME: no configure under $ROOT"; exit 1; }
command -v perl >/dev/null 2>&1 || { echo "FAIL: $NAME: perl not found in PATH"; exit 1; }

scan_sites "$ROOT"
mapfile -t dirs < <(uapi_dirs)
scan ${dirs[@]+"${dirs[@]}"}
enums_n="$(wc -l < "$work/enums" | tr -d ' ')"
if [ "$enums_n" -lt "$MIN_ENUMS" ]; then
	echo "  $NAME: only $enums_n uapi enum member(s) found in ${#dirs[@]} header directories, expected >= $MIN_ENUMS." >&2
	echo "FAIL: $NAME: enum floor: $enums_n < $MIN_ENUMS"
	exit 1
fi

guards_n="$(wc -l < "$work/guards" | tr -d ' ')"
if [ "$guards_n" -lt "$MIN_GUARDS" ]; then
	echo "  $NAME: only $guards_n HAVE_ guard(s) found in the tree, expected >= $MIN_GUARDS." >&2
	echo "FAIL: $NAME: guard floor: $guards_n < $MIN_GUARDS"
	exit 1
fi

out="$(audit "$ROOT")"
if [ -n "$out" ]; then
	{
		echo "  $NAME: enum fallback and configure probe disagree:"
		printf '%s\n' "$out" | sed 's/^/    /'
		echo "  fix: name the symbol alike in the check_enum_member call and in the"
		echo "       #ifndef HAVE_<SYMBOL> / #define <SYMBOL> pair that falls back on it."
	} >&2
	echo "FAIL: $NAME: $(printf '%s\n' "$out" | wc -l | tr -d ' ') enum fallback/probe mismatch(es)"
	exit 1
fi

if [ -s "$work/shadows" ]; then
	{
		echo "  $NAME: plain #ifndef fallbacks of uapi enum members:"
		sed 's/^/    /' "$work/shadows"
		echo "  fix: probe the member in configure (check_enum_member HEADER SYMBOL) and put"
		echo "       the fallback under #ifndef HAVE_SYMBOL."
	} >&2
	echo "FAIL: $NAME: $(wc -l < "$work/shadows" | tr -d ' ') plain #ifndef fallback(s) shadow a uapi enum member"
	exit 1
fi

echo "PASS: $NAME: $guards_n enum fallback(s), each paired with its configure probe; none of $enums_n uapi enum members is defined under a plain #ifndef"
exit 0
