# 关机盘分叉（可信夹具）

Windows 普通用户、Python 3.11+，在本工作树运行：

```powershell
python tools/chrix-storage-check.py --bundle .work/chrix-windows-x64
```

两个验收器都默认使用旧包的固定 `inventory.json` SHA-256：`3215efa12e6a90901c3e65b218eb8b2835ac103c12e74eb3621d3341e6399a54`。测试其他候选包时，`$trustedPin` 必须由集成人通过独立可信渠道提供（64 个十六进制字符），不能从待测包现算或采用包内自报的值：

```powershell
python tools/chrix-storage-check.py --bundle $candidate --expected-inventory-sha256 $trustedPin
python tools/chrix-park-check.py --bundle $candidate --expected-inventory-sha256 $trustedPin
```

运行前先验证清单原始字节，再按清单核对完整文件集合及各文件 SHA-256；成功或 busy 返回前再用同一预期摘要核验。没有跳过校验的模式。只跑校验器回归（不需要启动 Ubuntu）：`python tests/storage-refs/test_inventory.py -v`。

校验通过后，夹具在新的 `CHRIX_HOME` 启动 restricted Ubuntu：父盘写哨兵，活盘 fork 必须以租约为由拒绝；关机后用产品 `fork` 两次。三个不同的实际文件起初 SHA-256 相等；子盘重写、正常关机后只有子盘的摘要变化，已存在的目标不能被覆盖，重启子盘能读回新字节。每次运行的盘、日志和 `report.json` 只在私有 `.work/review-state/storage-*/`。不清理已有环境。

`forkBackend` 取自两次产品回复，不能用卷类型推断。已有且获准的 ReFS 目录可加 `--refs-dir <目录>`：只在其中创建新的测试盘子目录，不创建或格式化卷。普通卷通过不表示 ReFS 已测；ReFS 若退化到 copy，保留数据结果但不通过克隆门禁。退出 `0` 通过、`1` 失败。
