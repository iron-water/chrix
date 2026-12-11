// SPDX-License-Identifier: GPL-2.0-or-later
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Chrix.Product;

/*
 * Desktop SSH integration: `chrix ssh key|enable|config|proxy`.
 *
 * Three defects were observed on a real Windows OpenSSH client (docs/evidence/2026-12-10-explorer-vscode-probe.md):
 *   1. `ssh.exe -F` refuses a config/private key that inherits Authenticated Users ACLs ->
 *      every file this file writes is re-ACLed to the current user SID only, inheritance removed;
 *   2. `StrictHostKeyChecking ask` blocks a non-interactive first connection, and OpenSSH is
 *      first-match-wins, so an appended override never wins -> the emitted block never uses `ask`;
 *      it pins a host key when one is known and otherwise opts into `accept-new` explicitly;
 *   3. the old stanza carried no User/IdentityFile, so nothing could authenticate -> the managed key
 *      and the guest authorized_keys entry are now produced by `chrix ssh enable`.
 *
 * `chrix ssh proxy` is a ProxyCommand relay: it never publishes a host listening port and never runs a shell.
 * When a loopback forward (`127.0.0.1:<port>=<guestPort>`) is declared and reachable, `--transport auto`
 * uses it directly; otherwise (including `--offline` and `restricted` environments with zero host ports)
 * it relays stdio directly over the guest agent's controlled loopback TCP stream (`127.0.0.1:<guestPort>`).
 */
internal static class SshTools
{
    const string KeyComment = "chrix-managed";
    const int KeyBits = 3072;

    static string SshHome
    {
        get
        {
            string? custom = Environment.GetEnvironmentVariable("CHRIX_SSH_HOME");
            return string.IsNullOrWhiteSpace(custom)
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Chrix", "ssh")
                : Path.GetFullPath(custom);
        }
    }
    internal static string PrivateKeyPath(string name) => Path.Combine(SshHome, Workspace.Name(name) + "-ed25519.id_rsa");
    static string PublicKeyPath(string name) => Path.Combine(SshHome, Workspace.Name(name) + ".pub");
    internal static string KnownHostsPath(string name) => Path.Combine(SshHome, Workspace.Name(name) + "-known_hosts");

    internal static int Cli(string[] a)
    {
        if (a.Length < 3) throw new ArgumentException("ssh key|enable|config|proxy|status NAME ...");
        string action = a[1], name = a[2];
        Workspace.Name(name);
        return action switch
        {
            "key" => Emit(EnsureKey(name, a.Contains("--force"))),
            "enable" => Emit(Enable(name, a)),
            "config" => Emit(Config(name, a)),
            "proxy" => Proxy(name, a),
            "status" => Emit(Status(name)),
            _ => throw new ArgumentException("unknown ssh action: " + action),
        };
    }

    static int Emit(object value) { Console.WriteLine(JsonSerializer.Serialize(value, Workspace.Json)); return 0; }

    // ---------------------------------------------------------------------------------------
    // Managed key + strict ACLs
    // ---------------------------------------------------------------------------------------

    // Windows OpenSSH refuses keys/configs that other principals can read. This is the fix for the
    // "Bad owner or permissions on ..." rejection: owner = current user, one full-control ACE, no inheritance.
    internal static void LockDown(string path)
    {
        if (!OperatingSystem.IsWindows() || !File.Exists(path)) return;
        using var identity = WindowsIdentity.GetCurrent();
        var user = identity.User ?? throw new IOException("cannot resolve the current user SID");
        var security = new FileSecurity();
        security.SetOwner(user);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(path).SetAccessControl(security);
    }

    internal static string? KnownHostKey(string name)
    {
        try
        {
            string[] lines = File.ReadAllLines(KnownHostsPath(name));
            foreach (string line in lines)
            {
                string trimmed = line.Trim();
                if (trimmed.Length == 0 || trimmed.StartsWith('#')) continue;
                string[] parts = trimmed.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 3 && parts[0] == "chrix-" + name) return parts[1] + " " + parts[2];
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        return null;
    }

    internal static object EnsureKey(string name, bool force)
    {
        Directory.CreateDirectory(SshHome);
        string keyPath = PrivateKeyPath(name), pubPath = PublicKeyPath(name);
        if (!force && File.Exists(keyPath) && File.Exists(pubPath))
            return new { environment = name, path = keyPath, publicKey = File.ReadAllText(pubPath).Trim(), created = false };

        using var rsa = RSA.Create(KeyBits);
        string pem = rsa.ExportRSAPrivateKeyPem();
        byte[] pemBytes = new UTF8Encoding(false).GetBytes(pem);
        WritePrivate(keyPath, pemBytes);
        string publicKey = OpenSshPublicKey(rsa) + " " + KeyComment;
        File.WriteAllText(pubPath, publicKey + "\n", new UTF8Encoding(false));
        LockDown(pubPath);
        return new { environment = name, path = keyPath, publicKey, created = true };
    }

    static void WritePrivate(string path, byte[] content)
    {
        string temp = path + "." + Guid.NewGuid().ToString("N") + ".part";
        using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None)) file.Write(content);
        LockDown(temp);
        File.Move(temp, path, true);
        LockDown(path);
    }

    // authorized_keys syntax: "ssh-rsa <base64(mpint e, mpint n)>" over the SSH wire encoding.
    static string OpenSshPublicKey(RSA rsa)
    {
        var p = rsa.ExportParameters(false);
        using var buffer = new MemoryStream();
        void WriteString(ReadOnlySpan<byte> value)
        {
            Span<byte> length = stackalloc byte[4];
            System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(length, value.Length);
            buffer.Write(length);
            buffer.Write(value);
        }
        void WriteMpint(ReadOnlySpan<byte> value)
        {
            int start = 0;
            while (start < value.Length - 1 && value[start] == 0) start++;
            ReadOnlySpan<byte> trimmed = value[start..];
            bool pad = (trimmed[0] & 0x80) != 0;
            Span<byte> length = stackalloc byte[4];
            System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(length, trimmed.Length + (pad ? 1 : 0));
            buffer.Write(length);
            if (pad) buffer.WriteByte(0);
            buffer.Write(trimmed);
        }
        WriteString("ssh-rsa"u8);
        WriteMpint(p.Exponent);
        WriteMpint(p.Modulus);
        return "ssh-rsa " + Convert.ToBase64String(buffer.ToArray());
    }

    // ---------------------------------------------------------------------------------------
    // Guest side: authorized_keys + a minimal sshd
    // ---------------------------------------------------------------------------------------

    internal static object Enable(string name, string[] a)
    {
        int port = 22;
        bool startSshd = true;
        for (int i = 3; i < a.Length; i++)
            switch (a[i])
            {
                case "--port" when i + 1 < a.Length: port = int.Parse(a[++i]); break;
                case "--no-start": startSshd = false; break;
                default: throw new ArgumentException("unknown ssh enable option: " + a[i]);
            }
        if (port is < 1 or > 65535) throw new ArgumentException("ssh port 1..65535");
        var instance = Workspace.Get(name);
        var stream = new GuestStream(Workspace.Pipe(instance));
        var key = EnsureKey(name, false);
        string publicKey = (string)key.GetType().GetProperty("publicKey")!.GetValue(key)!;

        // 1. private paths + an sshd that only accepts this key (no password, no PAM, no DNS).
        Require(stream.Run("/bin/mkdir", ["-p", "/root/.ssh", "/run/sshd", "/etc/ssh"]), "prepare");
        Require(stream.Run("/bin/chmod", ["700", "/root/.ssh"]), "chmod ~/.ssh");
        string existing = "";
        try { existing = stream.ReadText("/root/.ssh/authorized_keys"); }
        catch (IOException) { }
        var authorized = new StringBuilder(existing);
        if (!existing.Contains(publicKey.Split(' ')[1][..32], StringComparison.Ordinal))
        {
            if (authorized.Length != 0 && authorized[^1] != '\n') authorized.Append('\n');
            authorized.Append(publicKey).Append('\n');
            ReplaceFile(stream, "/root/.ssh/authorized_keys", Encoding.UTF8.GetBytes(authorized.ToString()), 0x180);
        }

        var keygen = stream.Run("/usr/bin/ssh-keygen", ["-q", "-N", "", "-t", "ed25519", "-f", "/etc/ssh/ssh_host_ed25519_key"]);
        if (keygen.Exit != 0 && keygen.Exit != 1)
            throw new IOException($"guest ssh-keygen failed ({keygen.Exit}): {Encoding.UTF8.GetString(keygen.Stderr).Trim()}");
        string hostKey;
        try { hostKey = stream.ReadText("/etc/ssh/ssh_host_ed25519_key.pub").Trim(); }
        catch (IOException) { hostKey = ""; }

        // Only loopback-reachable inside the guest network, which the host reaches through the
        // declared forward. Password auth, agent forwarding and TCP forwarding stay off.
        string config = string.Join('\n', new[]
        {
            "# Generated by `chrix ssh enable`; rewritten on every run.",
            $"Port {port}",
            "ListenAddress 0.0.0.0",
            "HostKey /etc/ssh/ssh_host_ed25519_key",
            "PubkeyAuthentication yes",
            "PasswordAuthentication no",
            "KbdInteractiveAuthentication no",
            "PermitRootLogin prohibit-password",
            "AllowAgentForwarding no",
            "AllowTcpForwarding no",
            "X11Forwarding no",
            "PermitTunnel no",
            "UsePAM no",
            "UseDNS no",
            "PrintMotd no",
            "Subsystem sftp /usr/lib/openssh/sftp-server",
            "",
        });
        ReplaceFile(stream, "/etc/ssh/chrix_sshd.conf", Encoding.UTF8.GetBytes(config), 0x1A4); // 0644
        var test = stream.Run("/usr/sbin/sshd", ["-t", "-f", "/etc/ssh/chrix_sshd.conf"]);
        if (test.Exit != 0) throw new IOException($"guest sshd config rejected ({test.Exit}): {Encoding.UTF8.GetString(test.Stderr).Trim()}");

        string started = "skipped";
        if (startSshd)
        {
            var start = stream.Run("/usr/sbin/sshd", ["-f", "/etc/ssh/chrix_sshd.conf", "-E", "/run/chrix-sshd.log"]);
            started = start.Exit == 0 ? "running" : $"failed({start.Exit})";
        }

        if (hostKey.Length != 0) WriteKnownHosts(name, hostKey);
        int forward = ForwardPort(instance, port) ?? 0;
        bool forwardReachable = forward != 0 && Probe(IPAddress.Loopback, forward);
        bool proxyReachable = startSshd && GuestTcpStream.ProbeLoopback(name, port);
        bool reachable = forwardReachable || proxyReachable;
        return new
        {
            environment = name,
            sshd = started,
            port,
            hostKey = hostKey.Length == 0 ? null : hostKey,
            keyPath = PrivateKeyPath(name),
            forward,
            forwardReachable,
            proxyReachable,
            reachable,
            next = forward == 0
                ? "run `chrix ssh config " + name + " --proxy` (portless ProxyCommand works in --offline / restricted without host port forwards)"
                : "run `chrix ssh config " + name + "`",
        };
    }

    static void ReplaceFile(GuestStream stream, string guestPath, byte[] content, int mode)
    {
        int slash = guestPath.LastIndexOf('/');
        string parent = slash <= 0 ? "/" : guestPath[..slash];
        Require(stream.Run("/bin/mkdir", ["-p", parent]), "mkdir " + parent);
        string temp = (parent == "/" ? "" : parent) + "/.chrix-tmp-" + Guid.NewGuid().ToString("N");
        stream.WriteFile(temp, content);
        // No shell interpolation: the two paths are argv, and a directory/symlink target is refused.
        var moved = stream.Run("/bin/sh", ["-c", "if [ -d \"$2\" ] || [ -L \"$2\" ]; then exit 21; fi; mv -f \"$1\" \"$2\"", "sh", temp, guestPath]);
        if (moved.Exit != 0) throw new IOException($"guest replace failed ({moved.Exit}) for {guestPath}");
        if (mode != 0)
        {
            var chmod = stream.Run("/bin/chmod", [Convert.ToString(mode, 8), guestPath]);
            if (chmod.Exit != 0) throw new IOException($"guest chmod failed ({chmod.Exit}) for {guestPath}");
        }
    }

    static void Require(GuestReply reply, string what)
    {
        if (reply.Exit != 0) throw new IOException($"guest {what} failed ({reply.Exit}): {Encoding.UTF8.GetString(reply.Stderr).Trim()}");
    }

    static void WriteKnownHosts(string name, string hostKey)
    {
        Directory.CreateDirectory(SshHome);
        string path = KnownHostsPath(name);
        File.WriteAllText(path, "chrix-" + name + " " + hostKey + "\n", new UTF8Encoding(false));
        LockDown(path);
    }

    // ---------------------------------------------------------------------------------------
    // Emitted client configuration
    // ---------------------------------------------------------------------------------------

    // OpenSSH is first-match-wins, so exactly one stanza is emitted and it never says `ask`:
    // a pinned host key is verified, and the first connection opts into `accept-new` explicitly.
    internal static string ConfigBlock(string name, Instance instance, int? overridePort = null, string user = "root", bool proxy = false, bool? acceptNew = null, string? proxyTransport = null)
    {
        int port = overridePort ?? ForwardPort(instance, 22) ?? 0;
        bool pinned = KnownHostKey(name) != null;
        bool trustNew = acceptNew ?? !pinned;
        var text = new StringBuilder();
        text.Append("Host chrix-").Append(name).Append('\n');
        text.Append("  HostKeyAlias chrix-").Append(name).Append('\n');
        text.Append("  User ").Append(user).Append('\n');
        text.Append("  IdentityFile \"").Append(PrivateKeyPath(name)).Append("\"\n");
        text.Append("  IdentitiesOnly yes\n");
        text.Append("  StrictHostKeyChecking ").Append(trustNew ? "accept-new" : "yes").Append('\n');
        text.Append("  UserKnownHostsFile \"").Append(KnownHostsPath(name)).Append("\"\n");
        text.Append("  ServerAliveInterval 30\n");
        text.Append("  ServerAliveCountMax 3\n");
        if (proxy)
        {
            int guestPort = overridePort ?? 22;
            text.Append("  HostName chrix-").Append(name).Append('\n');
            text.Append("  ProxyCommand \"").Append(Environment.ProcessPath ?? "chrix").Append("\" ssh proxy ")
                .Append(name).Append(" --guest-port ").Append(guestPort);
            if (!string.IsNullOrWhiteSpace(proxyTransport) && proxyTransport != "auto")
                text.Append(" --transport ").Append(proxyTransport);
            text.Append('\n');
        }
        else
        {
            text.Append("  HostName 127.0.0.1\n");
            text.Append("  Port ").Append(port).Append('\n');
        }
        return text.ToString();
    }

    internal static object Config(string name, string[] a)
    {
        var instance = Workspace.Get(name);
        string user = "root";
        string? export = null;
        string? proxyTransport = null;
        bool proxy = false;
        bool? acceptNew = null;
        int? port = null;
        for (int i = 3; i < a.Length; i++)
            switch (a[i])
            {
                case "--user" when i + 1 < a.Length: user = a[++i]; break;
                case "--export" when i + 1 < a.Length: export = a[++i]; break;
                case "--proxy": proxy = true; break;
                case "--transport" when i + 1 < a.Length: proxyTransport = a[++i]; proxy = true; break;
                case "--port" when i + 1 < a.Length: port = int.Parse(a[++i]); break;
                case "--strict": acceptNew = false; break;
                case "--accept-new": acceptNew = true; break;
                default: throw new ArgumentException("unknown ssh config option: " + a[i]);
            }
        if (proxyTransport is not (null or "auto" or "control" or "forward"))
            throw new ArgumentException("--transport must be auto, control, or forward");
        if (port is not (null or > 0 and <= 65535)) throw new ArgumentException("ssh port 1..65535");
        // Automatically use portless ProxyCommand when no host loopback forward is declared for guest port 22.
        if (!proxy && port == null && ForwardPort(instance, 22) == null) proxy = true;
        if (!File.Exists(PrivateKeyPath(name))) EnsureKey(name, false);
        string stanza = ConfigBlock(name, instance, port, user, proxy, acceptNew, proxyTransport);
        List<string> files = [];
        if (export != null)
        {
            string dir = Path.GetFullPath(export);
            if (Directory.Exists(dir) && Directory.EnumerateFileSystemEntries(dir).Any())
                throw new IOException("choose a NEW or empty output directory");
            Directory.CreateDirectory(dir);
            string configPath = Path.Combine(dir, "ssh_config");
            File.WriteAllText(configPath, stanza, new UTF8Encoding(false));
            LockDown(configPath);
            files.Add(configPath);
            string? hostKey = KnownHostKey(name);
            string knownHosts = Path.Combine(dir, "known_hosts");
            File.WriteAllText(knownHosts, hostKey == null ? "" : "chrix-" + name + " " + hostKey + "\n", new UTF8Encoding(false));
            LockDown(knownHosts);
            files.Add(knownHosts);
        }
        return new
        {
            environment = name,
            sshConfig = stanza,
            keyPath = PrivateKeyPath(name),
            knownHosts = KnownHostsPath(name),
            hostKeyPinned = KnownHostKey(name) != null,
            proxy,
            files,
            note = proxy
                ? "portless ProxyCommand enabled; run `chrix ssh enable " + name + "` (works in --offline / restricted with zero host listening ports)"
                : "run `chrix ssh enable " + name + "` before connecting: the guest needs sshd and an authorized key",
        };
    }

    internal static object Status(string name)
    {
        var instance = Workspace.Get(name);
        int forward = ForwardPort(instance, 22) ?? 0;
        bool running = EnvironmentReady(instance);
        bool forwardReachable = forward != 0 && Probe(IPAddress.Loopback, forward);
        bool proxyReachable = running && GuestTcpStream.ProbeLoopback(name, 22);
        return new
        {
            environment = name,
            key = File.Exists(PrivateKeyPath(name)),
            hostKeyPinned = KnownHostKey(name) != null,
            forward,
            forwardReachable,
            proxyReachable,
            reachable = forwardReachable || proxyReachable,
            running,
        };
    }

    static bool EnvironmentReady(Instance instance)
    {
        try { return Control.Request(Workspace.Pipe(instance), new Operation("exec", "true", Timeout: 5), CancellationToken.None).GetAwaiter().GetResult().Exit == 0; }
        catch (Exception e) when (e is IOException or TimeoutException or UnauthorizedAccessException or OperationCanceledException) { return false; }
    }

    // The only accepted form is the already validated 127.0.0.1:HOST=GUEST grant (Workspace.Offline
    // enforces IPv4 loopback, so a non-loopback or wildcard grant cannot exist here).
    internal static int? ForwardPort(Instance instance, int guestPort)
    {
        string suffix = "=" + guestPort.ToString(System.Globalization.CultureInfo.InvariantCulture);
        foreach (string forward in instance.Forwards)
        {
            if (!forward.EndsWith(suffix, StringComparison.Ordinal)) continue;
            int eq = forward.LastIndexOf('=');
            int colon = forward.LastIndexOf(':', eq);
            if (colon <= 0 || !forward.StartsWith("127.0.0.1:", StringComparison.Ordinal)) continue;
            if (int.TryParse(forward.AsSpan(colon + 1, eq - colon - 1), out int port) && port is > 0 and <= 65535) return port;
        }
        return null;
    }

    internal static bool Probe(IPAddress address, int port)
    {
        try
        {
            using var client = new TcpClient(address.AddressFamily);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            client.ConnectAsync(address, port, cts.Token).GetAwaiter().GetResult();
            return client.Connected;
        }
        catch (Exception e) when (e is SocketException or OperationCanceledException or IOException or ObjectDisposedException) { return false; }
    }

    // ---------------------------------------------------------------------------------------
    // ProxyCommand relay
    // ---------------------------------------------------------------------------------------

    static int Proxy(string name, string[] a)
    {
        int guestPort = 22;
        string transport = "auto";
        for (int i = 3; i < a.Length; i++)
            switch (a[i])
            {
                case "--guest-port" when i + 1 < a.Length: guestPort = int.Parse(a[++i]); break;
                case "--transport" when i + 1 < a.Length: transport = a[++i]; break;
                default: throw new ArgumentException("unknown ssh proxy option: " + a[i]);
            }
        if (guestPort is < 1 or > 65535) throw new ArgumentException("guest port 1..65535");
        if (transport is not ("auto" or "control" or "forward"))
            throw new ArgumentException("--transport must be auto, control, or forward");
        var instance = Workspace.Get(name);
        int? forward = ForwardPort(instance, guestPort);
        if (transport == "control")
            return GuestTcpStream.RelayStdio(name, guestPort);
        if (transport == "forward")
        {
            int fport = forward
                ?? throw new IOException($"environment '{name}' has no 127.0.0.1:<port>={guestPort} loopback forward; "
                    + "omit `--transport forward` to use the portless control stream, or configure a forward while stopped");
            return RelayForwardTcp(fport);
        }
        // auto: prefer an active declared loopback forward if present; otherwise use the portless control stream
        // directly (works in --offline and restricted profiles with zero host listening sockets).
        if (forward is int hostPort && Probe(IPAddress.Loopback, hostPort))
            return RelayForwardTcp(hostPort);
        return GuestTcpStream.RelayStdio(name, guestPort);
    }

    static int RelayForwardTcp(int port)
    {
        using var client = new TcpClient();
        try { client.Connect(IPAddress.Loopback, port); }
        catch (SocketException e) { throw new IOException($"cannot reach the guest through 127.0.0.1:{port}: {e.Message}"); }
        client.NoDelay = true;
        using var socket = client.GetStream();
        using var stdin = Console.OpenStandardInput();
        using var stdout = Console.OpenStandardOutput();
        var upstream = Task.Run(() => Pump(stdin, socket));
        var downstream = Task.Run(() => Pump(socket, stdout));
        Task.WaitAny(upstream, downstream);
        // One side closed: finish flushing the other direction, then let OpenSSH end the session.
        try { socket.Close(); } catch (IOException) { }
        try { Task.WaitAll([upstream, downstream], TimeSpan.FromSeconds(5)); } catch (AggregateException) { }
        return 0;
    }

    static void Pump(Stream from, Stream to)
    {
        byte[] buffer = new byte[32768];
        try
        {
            int read;
            while ((read = from.Read(buffer, 0, buffer.Length)) > 0)
            {
                to.Write(buffer, 0, read);
                to.Flush();
            }
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException or InvalidOperationException) { }
    }
}
