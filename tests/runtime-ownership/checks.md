# Broker death: ownership and retirement (Windows x64)

This change needs a **matched rebuilt CLI and `chrix-job.dll`**, not R1's old launcher DLL. `prepare.ps1` verifies the read-only source bundle against a separately supplied inventory digest, builds the native launcher with the normal VS x64 recipe, and publishes into a new directory. It does not change the input or use an existing guest disk.

```powershell
./tests/runtime-ownership/prepare.ps1 -SourceBundle $r1 -ExpectedInventorySha256 $r1Pin -Out $newBuild
$b = Join-Path $newBuild bundle
python tests/runtime-ownership/crash.py --bundle $b --expected-inventory-sha256 $newPin --out NEW_CRASH_DIR
python tests/runtime-ownership/refusal.py --bundle $b --out NEW_REFUSAL_DIR
```

`$newPin` is the digest printed at the end of the build. Both fixtures require a new directory; keep the local logs/disks for inspection. The two real guest boots need enough available memory/commit for normal admission. An admission refusal is not a passing crash test.

**Lifetime:** before it creates a helper or worker, the broker starts its own hidden guardian (the same executable), which creates an unnamed kill-on-close Job. The broker joins it itself, sends a real synchronization/query handle to its process, then waits for the guardian's fresh session ID. Nested jobs must work, or startup fails. The guardian alone holds the lifetime Job; the worker still has its inner one-process, memory-limited Job and zero-capability AppContainer. No `Net.cs`/`Rpc.cs` change or helper EOF cooperation is required. The `[runtime-owner]` event correlates session, instance and broker/guardian PIDs; PIDs are **observations**, not termination authority.

**Retirement:** normal shutdown must leave only the broker in its Job before the guardian acknowledges cleanup. On broker death the guardian waits on the *original process object*, retires only its own Job and waits for zero active processes. It keeps a pin on the new stage directory and the profile folder; stage files are recorded from exclusive creation and held against mutation. Deletion checks file identity, single-link status and reparse attributes on the deletion handle. Unknown directory entries survive; an incomplete cleanup is reported, never treated as success. Profile deletion is limited to the unique profile the guardian successfully created. No wildcard cleanup, adoption of old profile/stage names, host policy edits, guest disk deletion or service installation.

**Tests:** check both actual worker/helper processes and the listener's owning PID before killing only the test-owned victim broker handle. Wait for their exit, exclusive port rebind, removal of the exact stage, profile registry mapping **and** profile folder. The live peer must still execute and then shut down normally; a decoy stage must survive. The smaller refusal test keeps a duplicate pipe writer open, a non-cooperative child alive and an unregistered file in the stage. Only the private job should die; the unknown file must remain and the guardian must report incomplete retirement.

Observed on the development host (2026-12-07): rebuilt bundle inventory SHA-256 `52d78d541cb7965a5a1e06321cafa5f45bac65ce39ff2c231d84362d096023ea`. Both real instances were ready; the crash assertions including port rebind completed in 0.22 s in this run. Peer output `SURVIVED`, clean exit 0. The separate refusal test observed exit 1 with only its unknown file left. This is one local measurement, not a latency guarantee.

**Review boundary:** same-user trusted host binaries and ordinary user-owned local storage. This is not recovery after a machine reset or simultaneous loss of the guardian and broker; ambiguous/legacy leftovers are deliberately not swept. No independent security sign-off for untrusted workloads.
