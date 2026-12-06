#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Offline development smoke, NOT the G5 npm registry benchmark. Never edit an existing project.
set -eu
export LC_ALL=C GOTOOLCHAIN=local GOPROXY=off CARGO_NET_OFFLINE=true npm_config_audit=false npm_config_fund=false
type=${1:?node|python|go|rust|java|c-cpp}
case $type in node) tools='node npm';; python) tools=python3;; go) tools=go;; rust) tools='cargo rustc';; java) tools='java javac';; c-cpp) tools='cc c++';; *) exit 2;; esac
for tool in $tools;do command -v "$tool" >/dev/null || { echo "MISSING $tool";exit 77;};done
d=$(mktemp -d "/tmp/chrix-smoke-$type.XXXXXXXX");cd "$d";export HOME="$d";umask 077
case $type in
 node)
    node --version; npm --version;mkdir dep
    echo '{"name":"chrix-smoke","version":"1.0.0","dependencies":{"witness":"file:dep"}}' > package.json
    echo '{"name":"witness","version":"1.0.0","main":"index.js"}' >dep/package.json
    echo 'module.exports = n => n * 7' >dep/index.js
    printf '%s\n' '{"name":"chrix-smoke","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"chrix-smoke","version":"1.0.0","dependencies":{"witness":"file:dep"}},"dep":{"name":"witness","version":"1.0.0"},"node_modules/witness":{"resolved":"dep","link":true}}}' >package-lock.json
    npm install --offline --ignore-scripts;test "$(node -p "require('witness')(6)")" = 42;;
 python)
    python3 --version;python3 -m venv --without-pip venv
    pure=$(venv/bin/python -c 'import sysconfig; print(sysconfig.get_path("purelib"))');printf 'def answer(): return 6 * 7\n' >"$pure/witness.py"
    test "$(venv/bin/python -I -c 'import sys,witness; assert sys.prefix!=sys.base_prefix; print(witness.answer())')" = 42;;
 go)
    go version;printf 'module chrix.invalid/smoke\n\ngo 1.18\n' >go.mod
    printf 'package main\nimport "fmt"\nfunc answer() int{return 6*7}\nfunc main(){fmt.Println(answer())}\n' >main.go
    printf 'package main\nimport "testing"\nfunc TestAnswer(t *testing.T){if answer()!=42 {t.Fatal(answer())}}\n' >main_test.go
    go build -o smoke .;go test ./...;test "$(./smoke)" = 42;;
 rust)
    cargo --version;rustc --version;mkdir src
    printf '[package]\nname="chrix-smoke"\nversion="0.1.0"\nedition="2021"\n' >Cargo.toml
    printf 'fn answer()->u32{6*7} fn main(){println!("{}",answer())} #[test] fn verify(){assert_eq!(answer(),42)}\n' >src/main.rs
    cargo build --offline;cargo test --offline;test "$(target/debug/chrix-smoke)" = 42;;
 java)
    java -version;javac -version;echo 'class Smoke {public static void main(String[] args){System.out.println(6*7);}}' >Smoke.java
    javac Smoke.java;test "$(java -cp . Smoke)" = 42;;
 c-cpp)
    cc --version | head -1;c++ --version | head -1
    echo 'int answer(void){return 6*7;}' >smoke.c
    printf '#include <iostream>\nextern "C" int answer(void); int main(){std::cout<<answer()<<"\\n";}\n' >main.cpp
    cc -c smoke.c;c++ main.cpp smoke.o -o smoke;test "$(./smoke)" = 42;;
esac
echo "PASS $type result=42"
