// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Text.Json;

namespace Chrix.Product;

internal static class Desktop
{
    // The descriptor is data only: it never installs settings, never starts an app and never
    // publishes a port. `ssh enable` / `mount` own those (single-use, explicitly requested) actions.
    internal static object Describe(string name)
    {
        var x = Workspace.Get(name);
        var exe = Environment.ProcessPath ?? throw new IOException("missing executable path");
        var profile = new { guid = Guid.ParseExact(x.Id, "N").ToString("B"), name = "Chrix · " + name, commandline = "\"" + exe + "\" start " + name, hidden = false };
        var mount = CloudFiles.CurrentMount(name);
        string? folder = mount?.SyncRoot ?? x.Share;
        // A stanza is advertised only for a user-declared loopback mapping of guest port 22; the CLI
        // never invents a listener, and `chrix ssh enable` is what makes sshd answer on that grant.
        string? sshConfig = SshTools.ForwardPort(x, 22) != null ? SshTools.ConfigBlock(name, x) : null;
        return new
        {
            terminalProfile = profile,
            explorer = folder,
            mounted = mount != null,
            mountRoot = mount?.SyncRoot,
            codeWorkspace = folder == null ? null : new { folders = new[] { new { path = folder } } },
            sshConfig,
            ssh = sshConfig == null ? null : new
            {
                keyPath = SshTools.PrivateKeyPath(name),
                knownHosts = SshTools.KnownHostsPath(name),
                hostKeyPinned = SshTools.KnownHostKey(name) != null,
            },
            note = "SSH needs `chrix ssh enable " + name + "` (guest sshd + authorized managed key) and Remote-SSH. "
                + "`chrix mount " + name + "` gives a driverless Explorer workspace without sshd. "
                + "A host-side editor sees host file permissions. No settings installed.",
        };
    }

    internal static int Open(string n, string app)
    {
        var x = Workspace.Get(n);
        if (app is not ("explorer" or "code")) throw new ArgumentException("choose explorer or code");
        // A live Cloud Files mount is the richest target: real files, lazy hydration, no sshd.
        if (CloudFiles.CurrentMount(n) != null) return CloudFiles.Open(n, app);
        if (x.Share == null || !Directory.Exists(x.Share))
            throw new IOException("no host share and no mount; run `chrix mount " + n + "` or add --share-ro/--share-rw");
        var si = new ProcessStartInfo(app == "explorer" ? Path.Combine(Environment.SystemDirectory, "..", "explorer.exe") : "code") { UseShellExecute = true };
        si.ArgumentList.Add(x.Share);
        Process.Start(si);
        return 0;
    }
}
