# ARM64 Go 工程取证

在 Windows 的任务 worktree 运行。`$private` 指向带 `.work` 输入的**只读**原工作区。每次试跑创建新的 `CHRIX_HOME`、实例和写盘；不可复用前一轮的缓存盘。限可信、离线开发工具根。

```powershell
$bundle = Join-Path $private '.work/chrix-windows-x64'
$kit = Join-Path $private '.work/chrix-windows-devkit/assets'
python tools/chrix-long-workload.py go --bundle $bundle --assets "$kit/manifest.json" --mode interp --go-diagnostics --seconds 120
```

种子是**另一个配置**。用 WSL 中与 devkit 锁定版本相符的 Ubuntu Go 包构造模板（只在输出目录**不存在**时运行）：

```powershell
$linuxKit = (wsl --exec wslpath -u ($kit.Replace('\','/'))).Trim()
wsl --exec bash tools/chrix-go-stdlib.sh .work/product/go-seeded $linuxKit
python tools/chrix-long-workload.py go --bundle $bundle --assets .work/product/go-seeded/manifest.json --go-std-seed --go-diagnostics --mode interp --seconds 1200
```

若要复查**原工作区旧种子**的短跑，用其 `.work/product/go-seeded/manifest.json`，显式追加 `--rebind-initrd`，例如 `--seconds 240`。这只在本次结果目录生成有效清单，不修改输入。

- **为什么固定 UTC：** Go 1.26 的 `src/cmd/go/internal/modindex/read.go` 中 `dirHash` 将**本地时区**格式化的源文件 mtime 写进包索引键。WSL 时区不同会使索引未命中，这不等于标准库归档也未命中。
- **没有预编工程：** 种子从空目录执行 `go build std`；为 `go test` 的默认 vet 准备的事实只来自两个经 `go list` 验证为标准库、无任何测试源文件的包（见 `stdlib-vet.txt`）。对应 Go 代码为 `src/cmd/go/internal/test/test.go:builderTest` 的无测试文件分支。没有工程文件、测试二进制或模块下载进入种子。种子使用 `CGO_ENABLED=0`；冷缓存不覆盖客体默认值。模板生成后用 `debugfs` 核实 `/upper/root` 为 `0:0 0700`，不把 WSL 用户的 UID/GID 带进客体。
- **证据含义：** PATH 探针在冻结脚本设置 `HOME` 后记录实际 `go env`，将 `build/test` 原参数转交真 `go`，仅加 `-x -debug-trace`。`events` 为客体 uptime 和阶段退出码。`cacheImportPackages` 是实际 `importcfg` 引用，不是“命中种子”的计数器。`compiledPackages` 为启动编译的包，`archivedPackages` 只记录本次编译后成功写入缓存的包。`openSpans` 支持被超时中断的不完整 trace。Go 的 `load.PackagesAndErrors` 见 `src/cmd/go/internal/load/pkg.go`，归档缓存查询见 `src/cmd/go/internal/work/exec.go:checkCacheForBuild`。
- **判定：** `result.json` 的 `workloadExit: null` 表示没有收到工程退出码；这时 `exit: 124` 是预算结果，信号看 `unit`，不能拿正常关机的 0 代替。Go 诊断通过还须有实际工程编译、两次链接、测试源编译及测试进程、`./smoke` 的 42 比较、正常关机和两块盘零拒绝。

运行后在打印的目录查看 `result.json`、`go-trace.tgz`、`samples.log` 和 `boot.raw`。下面两条只在本机解析证据或跑小回归，不启动客体；未通过的试跑重放仍返回非零。

```powershell
python tests/go-diagnostics/replay.py .work/product/long-go-<run>
python tests/go-diagnostics/test_report.py
```
