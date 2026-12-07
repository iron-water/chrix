# HTTPS GET — review scope

**Independent security sign-off: pending.** This is a developer regression fixture, not clearance for untrusted guests, a system-wide proxy, or enterprise proxy/VPN support.

Run `python tests/https-proxy/run.py --bundle PATH_TO_LOCAL_BUNDLE` on Windows x64 with OpenSSL 3.5+ on PATH. The fixture creates a disposable guest disk and CA. The proxy can relay only one literal CONNECT authority to one fixed loopback listener. No system trust or proxy settings are changed.

Checks for the reviewer:

- Trace a single URL from WinHTTP's route to `chrix exec`. Both the direct request and the tunnel must use guest networking, without an alternate connection attempt in the failure path.
- Compare the origin's request target and TLS SNI with the proxy's CONNECT authority. A CA supplied via `--guest-ca-file` is an absolute path **in the guest**, scoped to that request; hostname verification must still fail for a mismatched name.
- Observe the origin's **TCP accept count** before and after a refused CONNECT to the otherwise reachable target. Also check the negative PAC, certificate and redirect cases; an HTTP failure code alone does not demonstrate non-delivery.
- Confirm no automatic authentication, arbitrary redirect, WPAD enablement or global trust-store edits have been added. Do not infer anything about external destinations or enterprise configurations from these loopback tests.
