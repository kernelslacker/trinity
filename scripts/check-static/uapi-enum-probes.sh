#!/bin/bash
#
# uapi-enum-probes: every enum fallback in include/kernel/ is paired with the
# configure compile-test that decides it, and no fallback under a plain
# #ifndef shadows an enum member.
#
# An enum member is not a macro, so a mirror header's #ifndef cannot tell
# whether the installed uapi header has it.  configure compile-tests the
# member (check_enum_member HEADER SYMBOL...) and emits HAVE_<SYMBOL>, and the
# mirror header defines the fallback only under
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
# A fallback under a plain "#ifndef <SYMBOL>" (or "#if !defined(<SYMBOL>)")
# shadows in the same way when a uapi header declares <SYMBOL> as an enum
# member.  The members are read out of the headers as text: the kernel
# directories of the compiler's include path and, with TRINITY_LINUS_SRC set,
# the uapi directories of that tree, which a host's own headers trail.  A
# member its header also #defines under its own name, as linux/in.h does for
# IPPROTO_*, is not shadowed, since #ifndef sees that macro.  The offenders
# are listed in uapi-enum-probes.baseline to be fixed one by one: a new one
# fails, and so does a line whose fallback is gone.  --regen rewrites the
# baseline.

set -u

NAME="uapi-enum-probes"
ROOT="${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
BASELINE_REL="scripts/check-static/uapi-enum-probes.baseline"

# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

# Vacuity floors: fewer guards or enum members than this means the scan has
# collapsed.  Far below the real counts (about 150 and 20000), so adding or
# dropping a shim, or reading older headers, never trips them.
MIN_GUARDS=50
MIN_ENUMS=5000

MODE="check"
case "${1:-}" in
	--regen) MODE="regen" ;;
	"")      ;;
	*)       echo "FAIL: $NAME: unknown arg: $1"; exit 1 ;;
esac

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

# guards TREE: "SYMBOL FILE:LINE DEFINED" for every "#ifndef HAVE_SYMBOL" in
# TREE/include/kernel/*.h, DEFINED being the first name #defined under it.
guards() {
	local f

	for f in "$1"/include/kernel/*.h; do
		strip_c_comments "$f" | awk -v file="${f#"$1"/}" '
			/^[ \t]*#[ \t]*ifndef[ \t]+HAVE_[A-Z0-9_]+/ {
				sym = $0
				sub(/^[ \t]*#[ \t]*ifndef[ \t]+HAVE_/, "", sym)
				sub(/[^A-Z0-9_].*$/, "", sym)
				pending = sym
				at = NR
				next
			}
			pending != "" && /^[ \t]*#[ \t]*define[ \t]/ {
				def = $0
				sub(/^[ \t]*#[ \t]*define[ \t]+/, "", def)
				sub(/[^A-Za-z0-9_].*$/, "", def)
				printf "%s %s:%d %s\n", pending, file, at, def
				pending = ""
			}
		'
	done
}

# audit TREE: one line per mismatch between the probes and the guards.
audit() {
	probes "$1" | sort -u > "$work/probes"
	guards "$1" > "$work/guards"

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

# plain_shims TREE: "FILE SYMBOL LINE" for every fallback in
# TREE/include/kernel/*.h under a plain "#ifndef SYMBOL" or "#if !defined(SYMBOL)"
# whose first line is "#define SYMBOL".  A fallback under "#ifndef HAVE_SYMBOL"
# is not plain: its guard names another symbol than the one it defines.
plain_shims() {
	local f

	for f in "$1"/include/kernel/*.h; do
		strip_c_comments "$f" | awk -v file="${f#"$1"/}" '
			/^[ \t]*#[ \t]*ifndef[ \t]+[A-Za-z_][A-Za-z0-9_]*/ ||
			/^[ \t]*#[ \t]*if[ \t]+![ \t]*defined[ \t]*\(?[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*\)?[ \t]*$/ {
				pending = $0
				sub(/^[ \t]*#[ \t]*(ifndef|if[ \t]+![ \t]*defined)[ \t]*\(?[ \t]*/, "", pending)
				sub(/[^A-Za-z0-9_].*$/, "", pending)
				at = NR
				next
			}
			pending != "" {
				if ($0 ~ /^[ \t]*$/)
					next
				if ($0 ~ /^[ \t]*#[ \t]*define[ \t]/) {
					def = $0
					sub(/^[ \t]*#[ \t]*define[ \t]+/, "", def)
					sub(/[^A-Za-z0-9_].*$/, "", def)
					if (def == pending)
						printf "%s %s %d\n", file, def, at
				}
				pending = ""
			}
		'
	done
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

# scan TREE BASELINE DIR...: read the plain fallbacks of TREE, the enum members
# of the headers under DIR... and the lines of BASELINE, leaving $work/enums,
# $work/shims (every plain fallback, "FILE SYMBOL LINE"), $work/shadows (those
# of an enum member) and $work/pinned (the baseline's "FILE SYMBOL" lines).
scan() {
	local tree="$1" base="$2"

	shift 2
	enum_only "$@" > "$work/enums"
	plain_shims "$tree" > "$work/shims"
	awk 'FILENAME == ARGV[1] { member[$1]; next } $2 in member' \
		"$work/enums" "$work/shims" > "$work/shadows"
	sed -e 's/#.*$//' -e 's/[[:space:]]*$//' -e '/^$/d' "$base" 2>/dev/null |
		LC_ALL=C sort -u > "$work/pinned"
}

# drift: one line per way the scan's shadows differ from its baseline: a
# fallback nobody listed, and a line whose fallback is gone.
drift() {
	awk -v base="$BASELINE_REL" '
		FILENAME == ARGV[1] { pinned[$1 " " $2]; next }
		FILENAME == ARGV[2] { shim[$1 " " $2]; next }
		!(($1 " " $2) in pinned) {
			printf "%s:%d: plain #ifndef %s shadows an enum member of a uapi header\n", $1, $3, $2
		}
		END {
			for (k in pinned)
				if (!(k in shim))
					printf "%s: %s is no longer a plain #ifndef fallback: drop the line\n", base, k
		}
	' "$work/pinned" "$work/shims" "$work/shadows" | LC_ALL=C sort
}

# regen_baseline: the baseline for the scan's state, a header and then every
# shadow and every listed line whose fallback is still there.  A line is only
# dropped for a fallback that is gone, so reading older headers loses none.
regen_baseline() {
	cat <<'EOF'
# uapi-enum-probes.baseline
#
# Fallbacks in include/kernel/ under a plain "#ifndef SYMBOL" although SYMBOL
# is an enum member of a uapi header, not a macro.  The #ifndef is always
# taken, so the macro shadows the real member on every host.  Each wants a
# check_enum_member probe in configure and an #ifndef HAVE_SYMBOL guard, as
# the fallbacks uapi-enum-probes pairs with a probe have; uapi-shim-values
# keeps the values right meanwhile.
#
# One "<file> <SYMBOL>" per line, sorted.  This list only shrinks: a fallback
# missing here fails the check, and so does a line whose fallback has been
# fixed or removed.  Refresh it, with a current kernel tree so that the
# members newer than this host's headers are seen, by
#   TRINITY_LINUS_SRC=<kernel tree> scripts/check-static/uapi-enum-probes.sh --regen
# which adds what the headers show and drops what is gone.

EOF
	{
		awk '{ print $1, $2 }' "$work/shadows"
		awk 'FILENAME == ARGV[1] { shim[$1 " " $2]; next } ($1 " " $2) in shim' \
			"$work/shims" "$work/pinned"
	} | LC_ALL=C sort -u
}

# ---------------------------------------------------------------------------
# Self-test: a planted tree with every shape the rule names.  The two
# scanners and the join are three moving parts, and a broken one reads as a
# clean tree.
# ---------------------------------------------------------------------------
mkdir -p "$work/st/include/kernel"
cat > "$work/st/configure" <<'EOF'
# check_enum_member HEADER SYMBOL...: a comment is not a call.
check_enum_member()
{
	:
}
check_enum_member linux/fake.h ST_PAIRED ST_NO_GUARD \
	ST_CONTINUED
check_enum_member linux/other.h ST_SWAPPED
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
EOF

st_out="$(audit "$work/st")"
st_want="configure: check_enum_member probes ST_NO_GUARD but nothing falls back on HAVE_ST_NO_GUARD
include/kernel/fake.h:12: HAVE_ST_NO_PROBE has no check_enum_member probe in configure
include/kernel/fake.h:15: #ifndef HAVE_ST_SWAPPED guards a #define of ST_ELSEWHERE"
if [ "$st_out" != "$(printf '%s\n' "$st_want" | sort)" ]; then
	{
		echo "  $NAME: self-test reported:"
		printf '%s\n' "$st_out" | sed 's/^/    /'
		echo "  expected exactly:"
		printf '%s\n' "$st_want" | sed 's/^/    /'
		echo "  (ST_PAIRED and ST_CONTINUED are planted negatives, as is the guard"
		echo "  inside a comment and the helper's own definition and comment)"
	} >&2
	echo "FAIL: $NAME: self-test misclassified the planted tree"
	exit 1
fi

# The shadow half: a uapi header with an enum body that has a macro of its
# own and a comma inside parentheses, against a mirror header with every
# fallback shape, and a baseline with a line that must go and one that must
# stay.
mkdir -p "$work/st2/include/kernel" "$work/st2/uapi/linux"
cat > "$work/st2/uapi/linux/fake.h" <<'EOF'
/* enum { ST_IN_COMMENT_ENUM }; is a mention, not a declaration */
enum st_flags {
	ST_ENUM_NEW,
	ST_ENUM_KNOWN = 1,
	ST_ENUM_DEFINED_FORM = 2,
	ST_PAREN = ST_FN(ST_ARG_ONE, ST_ARG_TWO, ST_ARG_THREE),
#ifdef ST_COND
	ST_ENUM_COND,
#endif
	ST_ENUM_HAVE = 5,
	ST_SELF,
#define ST_SELF ST_SELF
};
#define ST_PLAIN_MACRO 7
typedef enum {
	ST_TYPEDEF_MEMBER
} st_t;
EOF
cat > "$work/st2/include/kernel/shadow.h" <<'EOF'
#ifndef ST_ENUM_NEW
#define ST_ENUM_NEW	1
#endif
#ifndef ST_ENUM_KNOWN
#define ST_ENUM_KNOWN	2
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
EOF
cat > "$work/st2/baseline" <<'EOF'
# a comment, then lines with and without one of their own
include/kernel/shadow.h ST_ENUM_KNOWN	# fixed some day
include/kernel/shadow.h ST_PLAIN_MACRO
include/kernel/shadow.h ST_ENUM_HAVE
include/kernel/shadow.h ST_GONE
EOF
scan "$work/st2" "$work/st2/baseline" "$work/st2/uapi"
st_out="$(drift)"
st_want="include/kernel/shadow.h:1: plain #ifndef ST_ENUM_NEW shadows an enum member of a uapi header
include/kernel/shadow.h:7: plain #ifndef ST_ENUM_DEFINED_FORM shadows an enum member of a uapi header
include/kernel/shadow.h:10: plain #ifndef ST_ENUM_COND shadows an enum member of a uapi header
include/kernel/shadow.h:13: plain #ifndef ST_TYPEDEF_MEMBER shadows an enum member of a uapi header
$BASELINE_REL: include/kernel/shadow.h ST_ENUM_HAVE is no longer a plain #ifndef fallback: drop the line
$BASELINE_REL: include/kernel/shadow.h ST_GONE is no longer a plain #ifndef fallback: drop the line"
st_regen="$(regen_baseline | sed -e '/^#/d' -e '/^$/d')"
st_regen_want="include/kernel/shadow.h ST_ENUM_COND
include/kernel/shadow.h ST_ENUM_DEFINED_FORM
include/kernel/shadow.h ST_ENUM_KNOWN
include/kernel/shadow.h ST_ENUM_NEW
include/kernel/shadow.h ST_PLAIN_MACRO
include/kernel/shadow.h ST_TYPEDEF_MEMBER"
if [ "$st_out" != "$(printf '%s\n' "$st_want" | LC_ALL=C sort)" ] ||
   [ "$st_regen" != "$st_regen_want" ]; then
	{
		echo "  $NAME: shadow self-test reported:"
		printf '%s\n' "$st_out" | sed 's/^/    /'
		echo "  and regenerated:"
		printf '%s\n' "$st_regen" | sed 's/^/    /'
		echo "  expected exactly:"
		printf '%s\n' "$st_want" | sed 's/^/    /'
		echo "  and regenerated:"
		printf '%s\n' "$st_regen_want" | sed 's/^/    /'
		echo "  (ST_ARG_TWO, ST_SELF, ST_PLAIN_MACRO, ST_IN_COMMENT_ENUM, ST_ENUM_HAVE and"
		echo "  ST_OTHER_DEFINE are planted negatives; ST_ENUM_KNOWN is listed, and the"
		echo "  regenerated baseline keeps ST_PLAIN_MACRO, a fallback these headers do not"
		echo "  show as shadowing, and drops the two lines whose fallback is gone)"
	} >&2
	echo "FAIL: $NAME: self-test misclassified the planted shadows"
	exit 1
fi

# ---------------------------------------------------------------------------
# Real run.
# ---------------------------------------------------------------------------
[ -r "$ROOT/configure" ] || { echo "FAIL: $NAME: no configure under $ROOT"; exit 1; }
command -v perl >/dev/null 2>&1 || { echo "FAIL: $NAME: perl not found in PATH"; exit 1; }

mapfile -t dirs < <(uapi_dirs)
scan "$ROOT" "$ROOT/$BASELINE_REL" ${dirs[@]+"${dirs[@]}"}
enums_n="$(wc -l < "$work/enums" | tr -d ' ')"
if [ "$enums_n" -lt "$MIN_ENUMS" ]; then
	echo "  $NAME: only $enums_n uapi enum member(s) found in ${#dirs[@]} header directories, expected >= $MIN_ENUMS." >&2
	echo "FAIL: $NAME: enum floor: $enums_n < $MIN_ENUMS"
	exit 1
fi

if [ "$MODE" = "regen" ]; then
	regen_baseline > "$work/baseline.new" || { echo "FAIL: $NAME: cannot write the baseline"; exit 1; }
	cp "$work/baseline.new" "$ROOT/$BASELINE_REL" || { echo "FAIL: $NAME: cannot write $BASELINE_REL"; exit 1; }
	echo "REGEN: $NAME: wrote $(grep -vc -e '^#' -e '^$' "$work/baseline.new") line(s) to $BASELINE_REL"
	exit 0
fi

guards_n="$(guards "$ROOT" | wc -l | tr -d ' ')"
if [ "$guards_n" -lt "$MIN_GUARDS" ]; then
	echo "  $NAME: only $guards_n HAVE_ guard(s) found in include/kernel/, expected >= $MIN_GUARDS." >&2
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

out="$(drift)"
if [ -n "$out" ]; then
	{
		echo "  $NAME: plain #ifndef fallbacks of uapi enum members differ from $BASELINE_REL:"
		printf '%s\n' "$out" | sed 's/^/    /'
		echo "  fix: probe the member in configure (check_enum_member HEADER SYMBOL) and put"
		echo "       the fallback under #ifndef HAVE_SYMBOL, then drop its baseline line."
		echo "       If only the baseline is out of date, run this check with --regen."
	} >&2
	echo "FAIL: $NAME: $(printf '%s\n' "$out" | wc -l | tr -d ' ') plain enum fallback(s) differ from the baseline"
	exit 1
fi

echo "PASS: $NAME: $guards_n enum fallback(s), each paired with its configure probe; $(wc -l < "$work/shadows" | tr -d ' ') of $enums_n uapi enum members have a plain #ifndef fallback, all in the baseline ($(wc -l < "$work/pinned" | tr -d ' ') lines)"
exit 0
