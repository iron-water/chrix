# Cold disk restore/import (Windows, `cold-disk` v1)

```powershell
python tests/cold-disk/run.py --bundle PATH_TO_READ_ONLY_BUNDLE
# Independent runs: append --case limits or --case boot.
```

The script builds **this checkout's CLI** with .NET 11; only the native runtime, job DLL and base assets come from the supplied bundle. It uses a fresh `CHRIX_HOME`. No archive, private log, guest disk or credential is installed or committed.

## Publication and resource policy

- An import holds one read-only archive handle and checks its physical length before opening the ZIP. Maximum: **4 GiB + 8 MiB** (including compression/framing overhead). Only a single-volume archive with two entries, `snapshot.json` and `overlay.ext4`, is accepted. The central directory is at most **64 KiB**, checked before entry materialization; standard single-disk ZIP64 end records are supported. The manifest is bounded to **16 KiB** expanded and **32 KiB** compressed. The disk may expand to at most **4 GiB**, sector-aligned; version, root, recorded length and digest must agree. Entry names never become output paths.
- Restore holds the snapshot disk open without write/delete sharing while copying or block-cloning. Restore and import both check space at the **actual staging directory**: the caller must have the entire expanded length plus **16 MiB** headroom. Import requests preallocation of the admitted length and streams with a 64 KiB buffer. This is a per-operation check, not a machine-wide space reservation; an actual allocation or I/O error still rolls back the operation.
- `CHRIX_COLD_SPACE_BUDGET_BYTES` optionally caps caller-available bytes (including the headroom) for either operation; `CHRIX_IMPORT_MAX_ARCHIVE_BYTES` optionally caps archive length. Both accept nonnegative decimal bytes and can **only lower** the corresponding measured/hard limit. No global configuration or disk pressure is needed to exercise the boundary.
- Hash and length are checked by reading back the **exclusive staged destination handle** after flushing it, not the input pathname or just the decompression stream. The existing Chrix ext4 magic/label are checked, not filesystem consistency. A fresh, restricted identity is written only after verification. The handle closes immediately before the atomic no-overwrite directory rename; ordinary failures clean only the operation's own staging files. SHA-256 is integrity evidence, not a signature or authorization to boot untrusted disks.

## What the cases distinguish

- `limits`: a 4 KiB I/O fixture (not booted), ZIP32/ZIP64 positives, boundary budgets and malformed/inconsistent inputs. A writer fault injected into the built publisher, not via a production fault switch, proves it checks target bytes and removes partial writes. A budget one byte short is refused, the exact budget succeeds, and an instrumented zero budget does not invoke a disk writer. Both existing-target paths preserve original bytes.
- `boot`: a real Ubuntu source writes a witness and shuts down. Its stopped instance is then explicitly granted a writable share, networking and a loopback forward. Both restored and imported disks must match the checkpoint before first boot, have distinct fresh IDs and no grants, boot to systemd, read the witness, have no `eth0` or share mount, and shut down normally. The original and snapshot must stay unchanged.

This is developer regression evidence, not independent security sign-off, ReFS qualification, hot restore, or process-death cleanup.
