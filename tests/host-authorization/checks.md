# Host authorization regression

`python tests/host-authorization/run.py --bundle PATH_TO_LOCAL_BUNDLE` builds the CLI under test from this checkout. It uses a new `CHRIX_HOME`, two disposable Ubuntu disks, a fixture-only share, and a reserved loopback port. The original bundle is read-only. No external endpoint or untrusted workload is needed.

- **Lease ordering:** hold the fixture's lease and block reads of its metadata without changing any bytes. A control `desktop` read must fail; both `start` and a bound MCP `checkpoint` must report the busy lease. After a successful trusted → restricted `configure`, check the next real guest's command line, devices and mounts.
- **Instance binding:** keep one MCP process open across a clean shutdown, retirement of the fixture directory and creation of a different instance with the same name. Check cold checkpoint identity while the replacement is **stopped**, not just when its lease would reject any checkpoint. Check live requests with the replacement running and a separately authorized session as the positive control.
- **Cancellation:** wait for a harmless command to start in the guest, cancel its MCP request, then use the same session again.

These are developer regressions for two reviewed findings, not independent security sign-off for the broker or an authorization to run untrusted guests.
