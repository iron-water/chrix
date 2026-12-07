# ARM64 短命令、哈希与 Go 分段测量

`tools/chrix-arm64-perf.py` 是采集器，不会使用某次历史成绩替代新包成绩。Windows x64，可信的同一份 ARM64 BusyBox，单 vCPU、256 MiB、JIT、无盘无网；Chrix 仍通过原 broker、零能力 AppContainer 和 Job 启动。每次试验都是新进程，不清宿主缓存。所有输出在本 worktree 新建的 `.work/arm64-perf/` 子目录；原包及参考夹具只读。

### 一次开发对照

```powershell
# 使用你自己的已验证基线。候选 worker 的 base 必须是本地可检出的同源提交。
$base = $env:CHRIX_BASE_COMMIT
$b = (Resolve-Path $env:CHRIX_BASE_BUNDLE).Path
$inv = $env:CHRIX_BASE_INVENTORY_SHA256  # 由集成人独立提供
$ref = (Resolve-Path $env:CHRIX_REFERENCE_FIXTURES).Path
$a = @('--bundle',$b,'--bundle-id',$base,'--inventory-sha256',$inv,'--reference',$ref,'--include-ref')
python tools/chrix-arm64-perf.py @a --work commands --pairs 3

# 从精确 R1 源树，只覆盖指定的本地 CPU 文件；标准输出末行为私有 runtime 路径。
$rt = (python tests/arm64-perf/build_worker.py --base $base --bundle $b --overlay native/g2/managed/BlockJit.cs | Select-Object -Last 1)
if ($LASTEXITCODE) { throw 'worker build failed' }
$c = @('--candidate-runtime',$rt,'--candidate-id','R1 + local promotion change')
python tools/chrix-arm64-perf.py @a @c --work commands --pairs 6
python tools/chrix-arm64-perf.py @a @c --work hash --pairs 2
python tools/chrix-arm64-perf.py @a @c --work stages --pairs 1
```

- 没有旧配对目录时，可用 `--base-initrd <冻结的 G1 g1.cpio>` 代替 `--reference`，并用 `--archive <unkernel.tgz>` 指定上游输入；新生成的两个 `pair.cpio` 必须与原始散列逐字节一致。默认参照为 `v0.3.0-261202-b033dc7`，使用本地 Node，先校验 tgz 和 WASM。已有独立核验过的解包副本也可显式传 `--release-tree <package> --tree-sha256 <摘要>`；树摘要覆盖相对路径及每个文件的 SHA-256，此时报告不宣称本次重新校验了压缩包。
- `build_worker.py` 需要本地已有的 .NET 10 SDK 和与包匹配的 NuGet runtime packs，可加 `--feed <本地 nupkg 目录>`。不传 `--overlay` 即为同源重建的 A/A 对照。实际测量使用 **R1 的 CLI、shim 和内核**，候选只换 worker；摘要及覆盖文件写入 `build.json`。
- `commands` 必须通过 100 次顺序外部 `/bin/busybox true` 的退出码检查；`hash` 每次都核对相同的 1,116,408 字节文件的 SHA-256，共四次。`stages` 是另一张诊断镜像，分开测 100 次 shell 内建、100 次有指定退出码的子 shell、100 次外部命令以及四次读取到 `/dev/null`（initramfs，不是块盘性能）。阶段不相加冒充原始考题。

### 口径与失败处理

同一宿主单调时钟记录进程启动、客体 READY、完成和退出。`launchToReady` 保留整个启动路径；`startupMarkersMs` 中 entry/init 是启动后到相应日志的时间，不是两端可直接互换的 CPU 时间。`work` 只取 READY 到正确完成输出。Chrix 还须提供架构、实际 JIT 退休指令、匹配的设备配置、零拒绝及 broker 正常退出；unkernel 须正常 halt。每个后端均排除第 0 轮预热，交错顺序、原始日志、失败/超时全部保留；任何失败都不生成汇总。`--wait-free` 只用于启动**前**等待内存，不改变准入或运行期限。

汇总含 p50、最近秩 p95、中位数之比和每轮配对耗时比的中位数及其 95% bootstrap 区间（固定种子，10,001 次）。本轮事前噪声线为 5%；小样本区间用于开发筛选，不是正式等效性证据。只有实际协调到同机独占窗口才用 `--idle-window "窗口说明" --pairs 10` 或更多；保留当时的整机占用和独立窗口记录。采集器不停止其他负载、不自动判「已追平」。

### 分清 CLR 首次调用、执行引擎与交接

用 `build_worker.py --profile` 生成**另外的**诊断 worker；可与 `--overlay` 并用。向采集器传其 `--candidate-runtime`、`--candidate-id`，加 `--only-candidate --pairs 0`，不从诊断版计算竞品比值。`Profile.cs` 只编进这份源码副本。计时按客体标记开关：托管 `Run`（`cpuMs` 是单调时钟耗时，不是 OS CPU 计数器）、`resume` 返回前的原生运行、设备处理分列。原生运行**包括**内核为事件所做的工作，不能都叫「切栈时间」。IL 发射和新委托首次调用（**含首个块的执行**）、异常、通用语义及部分探测耗时是托管时间的子集，不能重复相加。`nativeByReason` 含系统调用号，而非用户命令名。

### Go 不是同一张成绩单

```powershell
python tests/arm64-perf/go_package.py --bundle $b --inventory-sha256 $inv --assets <可信ARM64开发根清单>
python tests/arm64-perf/go_package.py --replay <该次go-abi结果目录>
python tests/go-diagnostics/replay.py <原工程冷缓存或种子试跑目录>
python tests/arm64-perf/test_runner.py
```

`go_package.py` 在私有新盘、空缓存里只编 `internal/abi` 及必要依赖，上限 240 s，记录 Go action trace、真实编译器命令和进程采样；`-bench` 仅加在目标包上。Go 编译器在正常完成时才写细分时间；超时的 open span 不是完成记录，`compilerMs: null` 不是零耗时。单包诊断不认证原工程通过，更不把标准库种子通过算作冷缓存通过。
