# Offline development bundle inputs (Windows x64)

The public CLI build/help only needs the .NET 10 SDK. `assemble` also needs Python 3.11+, Go, a populated Go module cache for `native/g3/net/go.mod` and a local NuGet cache with the win-x64 self-contained publish packs for the selected runtime (default `10.0.13`). It publishes the CLI and worker from the checkout. Supply a **read-only input tree**, not an output or a private docs directory:

```text
chrix-job.dll
worker/{chrix-device-shim.dll,chrix-kernel.dll,chrix-net.exe}
x64/chrix-kernel.dll
assets/{virtio.cpio,ubuntu.squashfs,blank-overlay.ext4}
notices/upstream.txt                       # pinned unkernel THIRD-PARTY.md, unmodified
notices/{worker,x64}/{build-inputs.txt,kernel.config}
```

These are the respective native build outputs, prepared guest images, upstream attribution and per-kernel build records. A matching prepared development bundle can also supply this layout. Only the listed inputs are copied; `COPYING`, the managed AArch64 notice and `go.sum` come from this checkout. Runtime and embedded Go module notices come from the specified caches. No prior `chrix.exe`, private release-gates document or inventory is needed. The caller is responsible for the provenance of these inputs; inventory verification is **not** a signature or release approval.

Both native DLLs target Windows x64. Their `.chrix` descriptors must identify the **guest** as ARM64 (`worker`, 183) or AMD64 (`x64`, 62). Each `build-inputs.txt` comes from the same kernel build as its DLL and `kernel.config`: both commands compare the DLL/config SHA-256, the embedded linked-ELF digest and the kernel banner's build ID with that slot's record. The builder lists `adapter.o`, but the object is not shipped or independently verified.

```powershell
$nuget = ((dotnet nuget locals global-packages --list) -split ': ', 2)[1].Trim()
$goCache = go env GOMODCACHE
./tools/chrix-bundle.ps1 -Out NEW_DIRECTORY -InputDir PREPARED_INPUTS -NugetPackages $nuget -GoCache $goCache
python tools/chrix-bundle.py verify NEW_DIRECTORY
python tests/public-build/run.py --inputs PREPARED_INPUTS --nuget-packages $nuget --go-cache $goCache
```
