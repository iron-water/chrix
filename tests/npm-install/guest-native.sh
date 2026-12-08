# SPDX-License-Identifier: GPL-2.0-or-later
set -eu
export PATH=/opt/chrix-node/bin:/usr/bin:/bin npm_config_cache=/tmp/chrix-empty-npm npm_config_registry=http://127.0.0.1:18219 npm_config_replace_registry_host=always npm_config_audit=false npm_config_fund=false npm_config_update_notifier=false npm_config_progress=false
qual=/opt/chrix-qualification
test ! -e /sys/class/net/eth0
mkdir /root/chrix-workbench "$npm_config_cache"; cd /root/chrix-workbench
cp "$qual/project/package.json" "$qual/project/package-lock.json" "$qual/project/verify.mjs" .
test ! -e node_modules; test -z "$(ls -A "$npm_config_cache")"
test "$(node --version)" = v26.14.0;test "$(node "$qual/npm/bin/npm-cli.js" --version)" = 12.2.3
before=$(sha256sum package-lock.json); test "${before%% *}" = 0a03f43c7a0864fe60346fe435038dd729ba84295462531678bdbfb842354d28
python3 "$qual/server.py" >/tmp/chrix-registry.log 2>&1 & server=$!
trap 'kill "$server" 2>/dev/null || :; wait "$server" 2>/dev/null || :' EXIT
i=0;until curl --silent --fail --max-time 2 http://127.0.0.1:18219/ready >/dev/null;do i=$((i+1));[ "$i" -lt 80 ];sleep 1;done
printf 'LOCKED-NPM-BEGIN\n';node "$qual/npm/bin/npm-cli.js" install;printf 'LOCKED-NPM-END\n'
test "$(sha256sum package-lock.json)" = "$before";node "$qual/npm/bin/npm-cli.js" ls --all --json > /root/npm-tree.json;test -s /root/npm-tree.json
node "$qual/npm/bin/npm-cli.js" run smoke; echo LOCKED-NATIVE-SOFTWARE-PASS
exit 37
