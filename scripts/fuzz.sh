#!/bin/sh
#
# Coverage-guided fuzzing of npro's fuzz targets with libFuzzer, by hand or
# under sai.  docs/fuzzing.md says what the targets check, and how to read
# and replay what this finds.
#
#   scripts/fuzz.sh                     # 60s per target, every target
#   scripts/fuzz.sh 600                 # 10 minutes per target
#   scripts/fuzz.sh 600 utf8 sha1       # only the named targets
#   BUILD=~/npro-fuzz scripts/fuzz.sh   # build somewhere else
#   CORPUS=~/corpus scripts/fuzz.sh     # keep the corpora somewhere lasting
#
# The targets are the bins of the fuzz/ workspace, built by cargo-fuzz with
# nightly, AddressSanitizer and debug assertions.  Each runs with value
# profiling and, where its format has tokens, a dictionary of them, written
# into <build>/dicts by npro-fuzz-dicts first.  FUZZ_OPTS adds libFuzzer
# flags, eg, FUZZ_OPTS=-verbosity=0 to leave out its line for every new
# unit and its periodic status, as scripts/sai.sh does for sai's logs.
#
# Each target's corpus is <corpus>/corpus-<target>, grown from its seeds in
# fuzz/seeds/<target>/ (and, for transcript, the vendored transcripts).
# <corpus> is <build>/corpus unless CORPUS says otherwise.
#
# This follows the C tree's fuzz/run.sh, in how it works with sai:
#
#  - Under a sai idle task (sai's READMEs/README-idle.md), SAI_IDLE_SECS is
#    the length of the slice, build included.  The time left after the build
#    is shared by as many targets as can each have IDLE_MIN_TARGET_SECS,
#    taking turns across slices.
#
#  - Under a configuration naming a pool (README-pool.md), SAI_POOL_DIR is
#    kept synced with every builder fuzzing npro, and the corpora live there.
#    The first time, any corpora CORPUS already held are copied in.
#
#  - With the pool come SAI_POOL_KNOWN, the reproducers of the bugs found so
#    far, and SAI_POOL_FINDINGS, where findings go to sai-server
#    (README-findings.md).  A CI run (not an idle slice) first replays each
#    target's known reproducers and fails if any still crash.  Reports go
#    only to sai-server, which shows them only to admins: they can be
#    unfixed security bugs, and CI logs are public.  An idle slice reports
#    its findings that way, but does not fail.
#
# libFuzzer keeps every input that reached anything new, and with value
# profiling that is a lot of them, so left alone the corpora only grow, and
# each target spends more and more of its time replaying its corpus before it
# fuzzes anything.  So before a target fuzzes, if its corpus has grown to more
# than twice the size it was last minimized to (or this machine has never
# minimized it, and it has at least MINIMIZE_MIN_FILES inputs), it is
# minimized with libFuzzer's -merge=1 first: only the inputs that add
# coverage are kept.  With a sai pool, the minimized corpus replaces the
# shared one through the pool (README-pool.md), so every builder gets it.
# FUZZ_MINIMIZE=off stops that, and FUZZ_MINIMIZE=only minimizes the
# targets' corpora (all of them, however big) without fuzzing, eg, by hand
# on a builder, for corpora grown too big to minimize in an idle slice:
#
#   SAI_POOL_DIR=~/pools/<pool>/corpus FUZZ_MINIMIZE=only scripts/fuzz.sh
#
# Findings (crash-*, leak-*, timeout-*, oom-*, slow-unit-*) are written into
# <build>/artifacts/ with each target's output in log-<target>.txt; those
# this run produced are listed at the end, and make it exit nonzero.

set -eu

REPO=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$REPO"

# rustup's tools, for the user the builder runs as
PATH="$HOME/.cargo/bin:$PATH"
export PATH

. scripts/require.sh
require_rust
require_toolchain nightly "rustup toolchain install nightly --profile minimal"
require_cargo fuzz "cargo install --locked cargo-fuzz"
require_cargo deny "cargo install --locked cargo-deny"
require_cmd c++ "dnf install gcc-c++ (or apt install g++): libFuzzer's runtime is C++"
require_done

BUILD="${BUILD:-${CARGO_TARGET_DIR:-$REPO/target}/fuzz}"
CORPUS="${CORPUS:-$BUILD/corpus}"
ARTIFACTS="$BUILD/artifacts"

if [ -n "${SAI_POOL_DIR:-}" ] && [ -d "$SAI_POOL_DIR" ]; then
	if [ "$CORPUS" != "$SAI_POOL_DIR" ] && [ -d "$CORPUS" ] &&
	   [ ! -e "$CORPUS/.sai-pool-copied" ]; then
		for d in "$CORPUS"/corpus-*; do
			if [ -d "$d" ]; then
				mkdir -p "$SAI_POOL_DIR/${d##*/}"
				cp -Rn "$d/." "$SAI_POOL_DIR/${d##*/}/"
			fi
		done
		touch "$CORPUS/.sai-pool-copied"
	fi
	CORPUS="$SAI_POOL_DIR"
fi

SECS="${1:-60}"
case "$SECS" in
	''|*[!0-9]*) echo "usage: $0 [seconds per target] [target...]" >&2; exit 1 ;;
esac
if [ "$#" -gt 0 ]; then
	shift
fi

START=$(date +%s)
IDLE_SECS="${SAI_IDLE_SECS:-}"
case "$IDLE_SECS" in
	''|*[!0-9]*) IDLE_SECS="" ;;
esac
# least time a target gets in an idle slice, since each run begins by
# replaying its whole corpus
IDLE_MIN_TARGET_SECS=120
# time an idle slice keeps back for runs starting and stopping, and reporting
IDLE_MARGIN_SECS=30
IDLE_PER_TARGET_OVERHEAD_SECS=5
# how long one input may run while minimizing before libFuzzer calls it a
# hang; its default of 20 minutes would just use up the slice
MINIMIZE_UNIT_TIMEOUT_SECS=60
# a target with less of its share left than this after minimizing its corpus
# does not fuzz this slice: it would only be replaying its corpus
IDLE_MIN_FUZZ_SECS=30

MINIMIZE="${FUZZ_MINIMIZE:-auto}"
case "$MINIMIZE" in
	auto|only|off) ;;
	*) echo "FUZZ_MINIMIZE must be auto, only or off" >&2; exit 1 ;;
esac
# a corpus smaller than this is not worth minimizing on a first look
MINIMIZE_MIN_FILES=1000
# a lock left by a minimize that was killed is taken as stale after this
MINIMIZE_STALE_MINS=1440

# the fuzz workspace's dependencies are let in only by name, like the main
# workspace's (docs/dependencies.md): check before building anything
echo "== cargo deny, fuzz workspace"
cargo deny --manifest-path fuzz/Cargo.toml check
# and build only what fuzz/Cargo.lock says
cargo +nightly fetch --locked --manifest-path fuzz/Cargo.toml

echo "== build"
cargo +nightly fuzz build --fuzz-dir fuzz -O --debug-assertions \
	--target-dir "$BUILD"
host=$(rustc +nightly -vV | sed -n 's/^host: //p')
BIN="$BUILD/$host/release"

# each target's dictionary of its format's tokens, made afresh from the
# tables and harnesses being fuzzed (docs/fuzzing.md)
echo "== dictionaries"
DICTS="$BUILD/dicts"
cargo run --locked -q -p npro-fuzz --bin npro-fuzz-dicts \
	--target-dir "$BUILD/dicts-build" -- "$DICTS"

ALL=$(cargo +nightly fuzz list --fuzz-dir fuzz)
if [ "$#" -gt 0 ]; then
	TARGETS="$*"
	for t in $TARGETS; do
		case " $(echo $ALL) " in
			*" $t "*) ;;
			*) echo "no fuzz target $t; there are: $(echo $ALL)" >&2; exit 1 ;;
		esac
	done
else
	TARGETS=$(echo $ALL)
fi

# the sanitizer reports need function names, for people and for sai-server's
# grouping of findings into bugs
if [ -z "${ASAN_SYMBOLIZER_PATH:-}" ]; then
	for s in llvm-symbolizer llvm-symbolizer-21 llvm-symbolizer-20 \
		 llvm-symbolizer-19 llvm-symbolizer-18; do
		if command -v "$s" >/dev/null 2>&1; then
			ASAN_SYMBOLIZER_PATH=$(command -v "$s")
			export ASAN_SYMBOLIZER_PATH
			break
		fi
	done
fi

mkdir -p "$ARTIFACTS" "$CORPUS"

if [ -n "$IDLE_SECS" ]; then
	set -- $TARGETS
	n=$#

	left=$(( IDLE_SECS - ($(date +%s) - START) - IDLE_MARGIN_SECS ))
	count=$(( left / (IDLE_MIN_TARGET_SECS + IDLE_PER_TARGET_OVERHEAD_SECS) ))
	if [ "$count" -gt "$n" ]; then
		count=$n
	fi
	if [ "$count" -lt 1 ]; then
		echo "idle slice of ${IDLE_SECS}s has no time left after the build"
		exit 0
	fi
	SECS=$(( left / count - IDLE_PER_TARGET_OVERHEAD_SECS ))

	# whose turn it is, kept with the corpora so it lasts between slices
	next=0
	if [ -r "$CORPUS/.idle-next" ]; then
		read -r next < "$CORPUS/.idle-next" || next=0
		case "$next" in
			''|*[!0-9]*) next=0 ;;
		esac
	fi
	next=$(( next % n ))
	echo $(( (next + count) % n )) > "$CORPUS/.idle-next"

	TARGETS=""
	i=0
	while [ "$i" -lt "$count" ]; do
		k=$(( (next + i) % n + 1 ))
		eval "TARGETS=\"\$TARGETS \${$k}\""
		i=$(( i + 1 ))
	done

	echo "idle slice of ${IDLE_SECS}s: ${SECS}s each for$TARGETS"
fi

# the seed directories of target $1
seeds() {
	echo "$REPO/fuzz/seeds/$1"
	if [ "$1" = transcript ]; then
		echo "$REPO/crates/npro-test/transcripts"
	fi
}

# so this run's findings can be told from earlier ones in $ARTIFACTS
STAMP="$ARTIFACTS/.run-stamp"
touch "$STAMP"

rc=0

# send a finding to sai-server through the pool: $1 target, $2 the input,
# $3 the name to give it, $4 the report.  Each is written under a hidden name
# first, so the builder never sends one half written.
sai_finding() {
	d="$SAI_POOL_FINDINGS/$1"
	mkdir -p "$d"
	tail -c 1048576 "$4" > "$d/.$3.log" && mv "$d/.$3.log" "$d/$3.log"
	cp "$2" "$d/.$3" && mv "$d/.$3" "$d/$3"
}

# replay the known reproducers of target $1, failing for any that still
# crash, and telling sai-server about those that no longer do
replay_known() {
	kdir="$SAI_POOL_KNOWN/$1"
	[ -d "$kdir" ] || return 0

	for f in "$kdir"/*; do
		h=${f##*/}
		case "$h" in
			*[!0-9a-f]*|'') continue ;;
		esac
		[ ${#h} -eq 40 ] || continue

		rlog="$ARTIFACTS/replay-$1-$h.txt"
		if "$BIN/$1" -timeout=60 "$f" > "$rlog" 2>&1; then
			mkdir -p "$SAI_POOL_FINDINGS/$1"
			: > "$SAI_POOL_FINDINGS/$1/.ok-$h" &&
				mv "$SAI_POOL_FINDINGS/$1/.ok-$h" \
				   "$SAI_POOL_FINDINGS/$1/ok-$h"
		else
			echo "$1: known bug $h still crashes (report sent to sai)"
			sai_finding "$1" "$f" "replay-$h" "$rlog"
			rc=1
		fi
	done
}

# the names of the inputs in corpus dir $1, sorted.  Corpus inputs are named
# by the sha1 of their content, by libFuzzer and by the sai pool, which only
# syncs names like that; anything else in there is left alone.
corpus_list() {
	ls "$1" | grep -E '^[0-9a-f]{40}$' | LC_ALL=C sort
}

# whether target $1's corpus should be minimized before it fuzzes
needs_minimize() {
	case "$MINIMIZE" in
		only) return 0 ;;
		off) return 1 ;;
		*) ;;
	esac

	have=$(corpus_list "$CORPUS/corpus-$1" | wc -l)
	last=0
	if [ -r "$CORPUS/.minimized-$1" ]; then
		read -r last < "$CORPUS/.minimized-$1" || last=0
		case "$last" in
			''|*[!0-9]*) last=0 ;;
		esac
	fi

	if [ "$last" -eq 0 ]; then
		[ "$have" -ge "$MINIMIZE_MIN_FILES" ]
		return
	fi

	[ "$have" -gt $(( last * 2 )) ]
}

# Minimize target $1's corpus: libFuzzer's -merge=1 copies into an empty dir
# just the inputs that add coverage, with value profiling as when fuzzing, so
# the progress it counted is not thrown away.  Then the inputs we listed
# before the merge that it did not keep are deleted.  Inputs that arrived
# during the merge, from a fuzzer sharing the corpus on this machine or a
# pool sync, are left alone: they were not judged.  With a pool, the replace
# marker tells sai to drop the same inputs everywhere: everything it had
# synced up to the cursor we read before listing, that is not in the corpus
# now.
#
# If the merge does not finish, eg, it is stopped at the end of the target's
# share of an idle slice ($MCAP), nothing is changed, but its control file is
# kept with the corpora: it says what coverage each input it got through
# had, so the next try only has to run the rest.  That only holds for the
# same binary, so it is thrown away when the binary changes.  (Hidden names
# in the pool dir are not synced.)
minimize() {
	cdir="$CORPUS/corpus-$1"
	work="$BUILD/minimize-$1"
	lock="$CORPUS/.minimizing-$1"
	control="$CORPUS/.minimize-$1.control"
	mstart=$(date +%s)

	# another task sharing the corpus on this machine may be at it
	find "$CORPUS" -maxdepth 1 -type d -name ".minimizing-$1" \
		-mmin +"$MINIMIZE_STALE_MINS" -exec rmdir {} \; 2>/dev/null || true
	if ! mkdir "$lock" 2>/dev/null; then
		echo "$1: corpus is being minimized by another task"
		return 0
	fi

	seq=""
	if [ -n "${SAI_POOL_DIR:-}" ] && [ "$CORPUS" = "$SAI_POOL_DIR" ]; then
		if [ -r "$CORPUS/.sai-pool-seq" ]; then
			read -r seq < "$CORPUS/.sai-pool-seq" || seq=""
		fi
		case "$seq" in
			''|*[!0-9]*)
				echo "$1: no pool cursor, not minimizing"
				rmdir "$lock"
				return 0
				;;
		esac
	fi

	bsum=$(cksum < "$BIN/$1")
	osum=""
	if [ -r "$control.bin" ]; then
		read -r osum < "$control.bin" || osum=""
	fi
	if [ "$bsum" != "$osum" ]; then
		rm -f "$control"
		echo "$bsum" > "$control.bin"
	fi

	rm -rf "$work"
	mkdir -p "$work/new"
	corpus_list "$cdir" > "$work/before"

	# A merge stopped after it had run every input, while it was copying
	# out the ones it keeps, leaves a control file that says it is done:
	# carrying on from that copies nothing, and says so.  Then it has to
	# start again from scratch.
	tries=2
	while [ "$tries" -gt 0 ]; do
		tries=$(( tries - 1 ))
		st=0
		# shellcheck disable=SC2086
		$MCAP "$BIN/$1" -merge=1 -use_value_profile=1 \
			-timeout="$MINIMIZE_UNIT_TIMEOUT_SECS" \
			-merge_control_file="$control" \
			"$work/new" "$cdir" > "$work/log" 2>&1 || st=$?
		if [ "$st" -ne 0 ] ||
		   ! grep -aq 'MERGE-OUTER: nothing to do' "$work/log"; then
			break
		fi
		rm -f "$control"
	done

	# only a merge that says it wrote out the inputs it keeps is believed:
	# anything else would have us delete the corpus
	if [ "$st" -eq 0 ] &&
	   ! grep -aqE 'MERGE-OUTER: [0-9]+ new files with' "$work/log"; then
		echo "$1: minimizing did not say what it kept, corpus unchanged"
		rm -rf "$work" "$control" "$control.bin"
		rmdir "$lock"
		return 0
	fi

	if [ "$st" -ne 0 ]; then
		echo "$1: minimizing stopped after $(( $(date +%s) - mstart ))s" \
		     "(exit $st), corpus unchanged, it carries on next time"
		rm -rf "$work"
		rmdir "$lock"
		return 0
	fi
	rm -f "$control" "$control.bin"

	corpus_list "$work/new" > "$work/kept"

	# the first input of a corpus always adds coverage, so nothing kept
	# from something means the merge went wrong
	if [ -s "$work/before" ] && [ ! -s "$work/kept" ]; then
		echo "$1: minimizing kept nothing, corpus unchanged"
		rm -rf "$work"
		rmdir "$lock"
		return 0
	fi

	# an input kept under a name it did not have in the corpus goes in
	# first, so nothing that adds coverage is ever missing
	LC_ALL=C comm -13 "$work/before" "$work/kept" |
		while read -r f; do
			[ -e "$cdir/$f" ] || cp "$work/new/$f" "$cdir/$f"
		done
	LC_ALL=C comm -23 "$work/before" "$work/kept" |
		(cd "$cdir" && xargs rm -f)

	if [ -n "$seq" ]; then
		echo "$seq" > "$CORPUS/.tmp-replace-$1"
		mv "$CORPUS/.tmp-replace-$1" "$CORPUS/.sai-replace-corpus-$1"
	fi

	kept=$(wc -l < "$work/kept")
	echo "$kept" > "$CORPUS/.minimized-$1"
	echo "$1: minimized $(wc -l < "$work/before") inputs to $kept" \
	     "in $(( $(date +%s) - mstart ))s"
	rm -rf "$work"
	rmdir "$lock"
}

# A target whose input is a session, a program of what happens on a
# connection or a run of frames, needs room to say a lot: several requests, a
# flow control window's worth of frames, a header block in CONTINUATIONs.
# libFuzzer starts each run with inputs no longer than the corpus' longest,
# and lets them grow only after a long time finding nothing new, which a
# slice of a few minutes never gets to.  So these may use up to
# FUZZ_SESSION_MAX_LEN at once, as C's connection targets do.
FUZZ_SESSION_MAX_LEN=16384

len_opts() {
	case "$1" in
		ss-server|h2-server|proxy|files|ws-server|ws-client|ws-pmd)
			echo "-max_len=$FUZZ_SESSION_MAX_LEN -len_control=0"
			;;
		*) ;;
	esac
}

# the first corpus dir receives new discoveries; the seed dirs are only
# read.  A target with a dictionary gets it, so the mutator can splice in
# whole header names, frame headers and the harness' paths instead of
# having to hit on them a byte at a time; value profiling makes the
# operands of comparisons count as coverage, so getting closer to a magic
# value or a length check is progress the fuzzer keeps.
run_target() {
	dict=""
	if [ -r "$DICTS/$1.dict" ]; then
		dict="-dict=$DICTS/$1.dict"
	fi

	# shellcheck disable=SC2046,SC2086
	"$BIN/$1" "$CORPUS/corpus-$1" $(seeds "$1") \
		-max_total_time="$TSECS" \
		-print_final_stats=1 \
		-artifact_prefix="$ARTIFACTS/" \
		-use_value_profile=1 \
		$dict \
		$(len_opts "$1") \
		${FUZZ_OPTS:-}
}

for t in $TARGETS; do
	mkdir -p "$CORPUS/corpus-$t"
	# this target's share, which minimizing its corpus comes out of
	TSECS=$SECS
	# in an idle slice a merge is stopped at the end of the share, and
	# carries on from its control file next time
	MCAP=""
	if [ -n "$IDLE_SECS" ] && command -v timeout >/dev/null 2>&1; then
		MCAP="timeout -s INT -k 15 $TSECS"
	fi

	if [ "$MINIMIZE" = only ]; then
		echo
		echo "=== $t: minimizing ==="
		minimize "$t"
		continue
	fi

	if needs_minimize "$t"; then
		echo
		MSTART=$(date +%s)
		minimize "$t"
		if [ -n "$IDLE_SECS" ]; then
			TSECS=$(( TSECS - ($(date +%s) - MSTART) ))
			if [ "$TSECS" -lt "$IDLE_MIN_FUZZ_SECS" ]; then
				echo "$t: no time left to fuzz this slice"
				continue
			fi
		fi
	fi

	echo
	echo "=== $t: ${TSECS}s ==="
	log="$ARTIFACTS/log-$t.txt"

	if [ -n "${SAI_POOL_KNOWN:-}" ] && [ -n "${SAI_POOL_FINDINGS:-}" ] &&
	   [ -z "$IDLE_SECS" ]; then
		replay_known "$t"
	fi

	TSTAMP="$ARTIFACTS/.target-stamp"
	touch "$TSTAMP"

	if [ -t 1 ]; then
		# interactive: live output, and a copy next to the artifacts
		{ run_target "$t"; echo $? > "$log.rc"; } 2>&1 | tee "$log"
		[ "$(cat "$log.rc")" = 0 ] || rc=1
		rm -f "$log.rc"
	else
		# not a terminal, eg, a sai log: libFuzzer writes each status line
		# in many small writes, which a log collector counting chunks
		# charges for one by one; gather the output and emit it at once
		run_target "$t" > "$log" 2>&1 || rc=1

		if [ -n "${SAI_POOL_FINDINGS:-}" ]; then
			# the reports go to sai-server; the public log only gets
			# how it went
			grep -aE '^(#[0-9]+[[:space:]]+(INITED|DONE)|Done [0-9]+ runs|stat::)' \
				"$log" || true
		else
			cat "$log"
		fi
	fi

	if [ -n "${SAI_POOL_FINDINGS:-}" ]; then
		for f in $(find "$ARTIFACTS" -maxdepth 1 -type f \
				-newer "$TSTAMP" \( -name 'crash-*' \
				-o -name 'leak-*' -o -name 'timeout-*' \
				-o -name 'oom-*' -o -name 'slow-unit-*' \)); do
			echo "$t: finding ${f##*/} (report sent to sai)"
			sai_finding "$t" "$f" "${f##*/}" "$log"
		done
	fi
done

# what this run found, by absolute path, so it can be collected from the log
# even when the run was somewhere else
FOUND=$(find "$ARTIFACTS" -maxdepth 1 -type f -newer "$STAMP" \
	\( -name 'crash-*' -o -name 'leak-*' -o -name 'timeout-*' \
	   -o -name 'oom-*' -o -name 'slow-unit-*' \) | sort)

echo
if [ -n "$FOUND" ]; then
	echo "=== FINDINGS: replay each with $BIN/<target> <file> ==="
	echo "$FOUND"
	rc=1
else
	echo "=== no findings ==="
fi

if [ -n "$IDLE_SECS" ] && [ -n "${SAI_POOL_FINDINGS:-}" ]; then
	# an idle slice has reported what it found; it carries on next slice
	rc=0
fi

exit $rc
