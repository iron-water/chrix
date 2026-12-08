set -eu
. /etc/os-release
printf 'UBUNTU:%s:%s:%s\n' "$ID" "$VERSION_ID" "$(dpkg --print-architecture)"
getconf GNU_LIBC_VERSION
/bin/bash -o pipefail -c 'printf "pear 4\napple 3\npear 5\n" | /usr/bin/mawk "{v[\$1]+=\$2} END{for(k in v) print k,v[k]}" | /usr/bin/sort' >/tmp/chrix-totals
test "$(cat /tmp/chrix-totals)" = "$(printf 'apple 3\npear 9\n')";cat /tmp/chrix-totals
gzip -c /tmp/chrix-totals >/tmp/a.gz;gzip -dc /tmp/a.gz >/tmp/copy;cmp /tmp/chrix-totals /tmp/copy
dpkg-query -W -f='PKG:${Package}:${Architecture}\n' libc6
echo NATIVE-UBUNTU-TOOLS-PASS
if [ -x /opt/chrix-node/bin/node ];then
  mkdir -p /root/node-probe/vendor/math;cd /root/node-probe
  printf '%s\n' '{"name":"local-math","version":"1.0.0","main":"index.js"}' >vendor/math/package.json
  printf '%s\n' 'exports.answer=n=>n*7' >vendor/math/index.js
  printf '%s\n' '{"name":"native-test","version":"1.0.0","dependencies":{"local-math":"file:./vendor/math"}}' >package.json
  node -p '"ENGINE:"+process.platform+":"+process.arch+":"+process.version'
  export npm_config_cache=/tmp/native-npm-cache npm_config_update_notifier=false npm_config_progress=false
  mkdir "$npm_config_cache"; test -z "$(ls -A "$npm_config_cache")"; test ! -e node_modules; test ! -e /sys/class/net/eth0
  printf 'NPM-BEGIN\n'
  npm install --offline --ignore-scripts --no-audit --no-fund
  printf 'NPM-END\n'
  test -s package-lock.json;node -e 'const n=require("local-math").answer(6); if(n!==42||process.arch!=="x64")process.exit(81);console.log("NATIVE-NODE-NPM="+n)'
fi
exit 37
