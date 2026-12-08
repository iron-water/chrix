# SPDX-License-Identifier: GPL-2.0-or-later
set -eu -o pipefail
printf '/opt/chrix-pkgs\n' >/tmp/local.repositories
/sbin/apk --no-network --repositories-file /tmp/local.repositories add 'jq=1.8.2-r0'
test "$(jq --version)" = jq-1.8.2
printf '%s\n' '[{"name":"pear","qty":7},{"name":"tea","qty":4},{"name":"pea","qty":3}]' > /tmp/order.json
jq -cer '{names: [.[] | select(.name|test("^pea")) | .name], total: (map(.qty)|add)}' /tmp/order.json > /tmp/result
test "$(cat /tmp/result)" = '{"names":["pear","pea"],"total":14}'
cat /tmp/result
if printf '{bad json' | jq . >/tmp/invalid; then exit 80; fi
echo ALPINE-JQ-WORK-PASS
exit 37
