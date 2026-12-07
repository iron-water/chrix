# 原实例停车 / 继续（可信夹具）

```powershell
python tools/chrix-park-check.py --bundle .work/chrix-windows-x64
```

默认校验旧包固定摘要。其他候选包须显式加 `--expected-inventory-sha256 $trustedPin`，其中预期摘要由集成人独立给出，不能取自待测包；完整校验顺序和回归命令见[共用的清单校验说明](../storage-refs/README.md)。

Windows 普通用户、Python 3.11+。包校验通过后只在新建的 restricted Ubuntu 中运行仓内 `guest_cycle.py`，不需要下载或编译。以 gzip 小帧传输，客体解压后须匹配本地源码 SHA-256。在一张 `MAP_PRIVATE` 匿名页上 fork，父子分别写满不同模式，然后都阻塞于匿名管道。协调进程核对两者状态后只向 `/proc/kwpark` 写一次；`requests/done` 必须从空闲基线精确增加一，记录 `result`、`blocker`、任务数和耗时。15 秒客体完成期限外另有独立的 exec 和宿主时限。

在放开管道之前再次核对父子 PID、PPID、启动 tick、睡眠状态；子进程验证整页和字节并回送 `f9`，父验证自己的整页，两次 `waitpid` 核对退出 `23/17`。前后还比较同一 broker 启动期间的客体 boot ID，最后由产品 CLI 正常关机。busy / 不支持也要完成工作负载校验，但不算停车通过。退出 `0` 通过、`77` busy/不支持、其他为失败；未完成时看私有 `.work/review-state/park-*/` 的 `report.json`、客体与启动日志。

只测当前实例的一次任务停车周期，不是热快照、异址恢复或所有设备 I/O 已排空的证据。
