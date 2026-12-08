# SPDX-License-Identifier: GPL-2.0-or-later
# Runs under the original Alpine ash in the native C# amd64 interpreter.
set -eu -o pipefail
printf 'ALPINE:%s:%s\n' "$(cat /etc/alpine-release)" "$(uname -m)"
printf 'orange 5\napple 4\norange 7\n' | awk '{v[$1]+=$2} END {for(k in v)print k,v[k]}' | sort >/tmp/totals
cat /tmp/totals
printf 'apple 4\norange 12\n' >/tmp/wanted; cmp /tmp/wanted /tmp/totals
gzip -c /tmp/totals >/tmp/totals.gz; gzip -dc /tmp/totals.gz >/tmp/copy; cmp /tmp/totals /tmp/copy
/bin/sh -c 'exit 37' || rc=$?; test "$rc" -eq 37
printf 'ALPINE-MUSL-WORK-PASS\n'
exit 37
