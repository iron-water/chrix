# 慢网络 helper 的撤权/关闭门禁（只限可信夹具）

**在测量前定的期限：** 本地 broker 内授权位切断 ≤500 ms；同一在途撤权下另一实例的帧往返及 ACK 后两项拒绝各 ≤500 ms；撤权或直接 `Dispose`（含 helper 退出和两条管道排空）≤4 s。真实 CLI `revoke` ≤5 s；`stop` 至 worker/broker 正常退出 ≤120 s。测量使用单调时钟；不更改产品的 RPC 或客体关机时限。

每个 `ResourceSession` 的网络授权对应一个不可复用的 `NetworkBackend` 对象。它独占子进程、管道、邮箱和取消令牌，不存在同一代重新授权。授权切断与 TX 接纳/RX 交付使用同一短锁；锁内不访问 helper。TX 同时只占一个帧（**包含正在写的帧**），RX 队列仍最多 128 帧，帧长、源 MAC 和实例 RPC 校验保留。私有 RPC 8 正常仍返回空，新增单字节 `[1]` 表示尚未接纳，配对 worker 保留原描述符重试；测试时 CLI 和 worker 都要用本提交重建。

撤权后不再接纳新 TX 或向客体交付 RX，计入 `Denied`，对仍枚举网卡的客体表现为丢弃 TX/空 RX。取消旧代，丢弃尚未写入的帧和缓存的接收帧；已经写入 helper 或已在切断前交给 RPC 的字节不能追回。写泵拥有 stdin/EOF。沿用原有 **2 s** 的自愿退出窗口，只有仍不退出时才终止**自己的 helper**；不杀客体或 broker。并发/重复关闭共享从首次切断算起的 **3.5 s** 等待上限。只有确认 helper 已退出、泵均已结束才报成功；超时返回错误，权限不恢复，底层回收继续。broker 自身异常死亡时的清理仍由 A 负责。

**本地管道测试：** fixture 是不打开 socket 的自建进程。它读取一帧后报告 `paused`，停在下一次读取前；测试需观察到持续的背压，不只靠 sleep 猜测。先验被挡住的写，再验切断期间和 ACK 后的拒绝、过期 RX、独立实例回显、并发关闭与进程句柄；合作退出有 EOF 证据，持续不读与未先撤权的直接关闭单列。每次使用新的结果目录。

```powershell
$d = Join-Path $PWD '.work/net-revoke'
New-Item -Force -ItemType Directory "$d/offline-feed" | Out-Null
dotnet run --project tests/net-revoke/NetGrant.csproj -c Release --artifacts-path "$d/test-obj" "-p:RestoreSources=$d/offline-feed" -- --test "$d/check-$(New-Guid)"
```

**双客体验收：** 使用本机已有 SDK/runtime pack，重建当前分支的 CLI 和 worker。一个私有 ARM64 Ubuntu 仅连接会变慢的 stdio fixture；另一个用原包的真实 helper，只向 `host.chrix.internal` 对应的本机回环服务发起 DNS/TCP/UDP 检查。在撤权、关机前后核验独立实例、64 KiB 非文本文件双向字节与客体散列、原始 broker/设备正常退出。无需主机路由、代理、网卡或防火墙变更。

默认慢 helper 停在 TX 读取处，但继续在自己的 stdout 写少量 RX 帧；必须观测到父端管道关闭并自行以 0 退出，不能用强制终止冒充正常退出。可选 `--stalled` 同时停住两个方向并单独验证最后手段。脚本以持有的子进程句柄检查撤权完成，不用 PID 消失推算退出。

```powershell
$b = (Resolve-Path .work).Path
python tests/net-revoke/guest.py --bundle "$b/chrix-windows-x64" --assets "$b/chrix-windows-devkit/assets/manifest.json"
```

证据仅在本 worktree 的 `.work/net-revoke/`；真实客体结果不代替独立安全审查、候选包验证或外网/VPN 验收。
