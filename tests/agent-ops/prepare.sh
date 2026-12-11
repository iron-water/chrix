#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Build the frozen agent-ops fixture inside a guest. Every byte is derived from
# this script alone: no clock, no locale, no host path, no package manager.
# The printed "git=<sha>" line is a whole-worktree oracle; a guest without git
# prints "git=absent" and only loses the three git measurements.
set -eu
target=${1:?usage: prepare.sh TARGET_DIR}
rm -rf "$target"
mkdir -p "$target/src" "$target/tools" "$target/notes"

a=0
while [ "$a" -lt 12 ]; do
	d=$(printf 'a%02d' "$a")
	mkdir -p "$target/src/$d"
	f=0
	while [ "$f" -lt 20 ]; do
		{
			printf '/* frozen agent-ops fixture %s/f%02d.c */\n#include <stdint.h>\n' "$d" "$f"
			printf 'static const char *const origin_%02d_%02d = "chrix-agent-ops";\n' "$a" "$f"
			n=0
			while [ "$n" -lt 120 ]; do
				printf 'static int value_%02d_%02d_%03d(void) { return %d; }\n' \
					"$a" "$f" "$n" "$(( (a * 7919 + f * 104729 + n * 1299709) % 100003 ))"
				n=$((n + 1))
			done
			if [ $(( (a * 20 + f) % 7 )) -eq 0 ]; then
				printf '/* chrix_needle %s/f%02d */\n' "$d" "$f"
			fi
		} >"$target/src/$d/$(printf 'f%02d.c' "$f")"
		f=$((f + 1))
	done
	a=$((a + 1))
done

{
	printf '# fixed key-value index for the awk workload\n'
	n=1
	while [ "$n" -le 2000 ]; do
		printf 'row_%04d %d %d\n' "$n" $(( n % 251 )) $(( (n * 37) % 1009 ))
		n=$((n + 1))
	done
} >"$target/src/index.txt"

cat >"$target/tools/tally.awk" <<'AWK'
# Sum the second field of every data row; ignore comments and blanks.
/^#/ { next }
NF < 3 { next }
{ rows += 1; total += $2; seen[$1] = 1 }
END { printf "rows=%d distinct=%d total=%d\n", rows, length(seen), total }
AWK

printf 'first\nsecond\nthird\n' >"$target/notes/todo.txt"
printf 'chrix agent-ops fixture: fixed inputs, fixed oracle\n' >"$target/README.md"

if command -v git >/dev/null 2>&1; then
	GIT_CONFIG_NOSYSTEM=1
	GIT_CONFIG_GLOBAL=/dev/null
	GIT_AUTHOR_DATE='2026-12-01T00:00:00 +0000'
	GIT_COMMITTER_DATE='2026-12-01T00:00:00 +0000'
	export GIT_CONFIG_NOSYSTEM GIT_CONFIG_GLOBAL GIT_AUTHOR_DATE GIT_COMMITTER_DATE
	cd "$target"
	git init -q -b main .
	git config user.name 'Chrix Fixture'
	git config user.email 'fixture@chrix.invalid'
	git add -A
	git commit -q -m 'fixture: initial'
	printf '/* second revision */\n' >>src/a01/f03.c
	git add -A
	git commit -q -m 'fixture: revise a01/f03.c'
	printf '/* workspace edit */\n' >>src/a02/f04.c
	printf 'untracked\n' >notes/scratch.txt
	printf 'git=%s\n' "$(git rev-parse HEAD)"
else
	printf 'git=absent\n'
fi
printf 'files=%s\n' "$(find "$target/src" -type f -name '*.c' | wc -l)"
