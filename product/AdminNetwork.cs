// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Net;
using System.Text.RegularExpressions;

namespace Chrix.Product;

internal sealed record ForwardSpec(string Protocol, string HostIp, ushort HostPort, ushort GuestPort, bool IsPrivilegedPort, bool IsNonLoopback);

internal sealed class AdminNetworkScope : IDisposable
{
    readonly List<string> ruleNames = [];
    bool disposed;

    internal int ActiveRules => ruleNames.Count;
    internal IReadOnlyList<string> RuleNames => ruleNames;

    internal static ForwardSpec ParseForward(string spec)
    {
        bool isUdp = spec.StartsWith("udp:", StringComparison.Ordinal);
        string body = isUdp ? spec[4..] : spec;
        var m = Regex.Match(body, @"^([0-9.]+):([0-9]{1,5})=([0-9]{1,5})$");
        if (!m.Success || !IPAddress.TryParse(m.Groups[1].Value, out var ip)
            || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork
            || ip.ToString() != m.Groups[1].Value
            || !ushort.TryParse(m.Groups[2].Value, out ushort hp) || hp == 0
            || !ushort.TryParse(m.Groups[3].Value, out ushort gp) || gp == 0)
            throw new ArgumentException("invalid IPv4 port mapping: " + spec);
        bool isLoopback = IPAddress.IsLoopback(ip);
        return new ForwardSpec(isUdp ? "UDP" : "TCP", ip.ToString(), hp, gp, hp < 1024, !isLoopback);
    }

    internal static object Inspect(string[] forwards, bool fastMode, bool adminFirewall, bool adminOptIn)
    {
        var parsed = forwards.Select(ParseForward).ToArray();
        var caps = HostCapabilities.Probe();
        bool needsAdmin = adminFirewall || parsed.Any(f => f.IsPrivilegedPort);
        bool permitted = !needsAdmin || (caps.IsElevated && adminOptIn);
        return new
        {
            isElevated = caps.IsElevated,
            adminOptIn,
            fastMode,
            adminFirewall,
            hasSignedWinTun = caps.HasSignedWinTun,
            forwards = parsed,
            needsElevation = needsAdmin,
            permitted,
            rulePreview = parsed.Select(f => new
            {
                ruleName = $"Chrix-Temp-<session>-{f.Protocol}-{f.HostPort}",
                protocol = f.Protocol,
                localIp = f.HostIp,
                localPort = f.HostPort,
                direction = "in",
                action = "allow",
                cleanupOnExitAndRevoke = true
            }).ToArray()
        };
    }

    internal static AdminNetworkScope? Activate(Guid sessionId, string netHelperExe, string[] forwards, bool adminFirewall, bool adminOptIn)
    {
        if (forwards.Length == 0) return null;
        var parsed = forwards.Select(ParseForward).ToArray();
        var (elevated, _) = HostCapabilities.QueryElevation();

        if (parsed.Any(f => f.IsPrivilegedPort) && (!elevated || !adminOptIn))
            throw new UnauthorizedAccessException("binding privileged host ports (<1024) requires an elevated session with explicit --admin-opt-in");

        if (!adminFirewall) return null;
        if (!elevated || !adminOptIn)
            throw new UnauthorizedAccessException("--admin-firewall requires an elevated session with explicit --admin-opt-in");

        string exePath = Path.GetFullPath(netHelperExe);
        if (!File.Exists(exePath)) throw new FileNotFoundException("network helper missing", exePath);

        var scope = new AdminNetworkScope();
        try
        {
            string tag = sessionId.ToString("N")[..12];
            int idx = 0;
            foreach (var f in parsed)
            {
                string rule = $"Chrix-Temp-{tag}-{idx++}-{f.Protocol}-{f.HostPort}";
                // Strictly bound to exact executable, exact protocol, exact local IP, exact port; never wildcard.
                RunNetsh([
                    "advfirewall", "firewall", "add", "rule",
                    $"name={rule}", "dir=in", "action=allow",
                    $"protocol={f.Protocol}", $"localip={f.HostIp}", $"localport={f.HostPort}",
                    $"program={exePath}", "profile=private,domain"
                ]);
                scope.ruleNames.Add(rule);
            }
            Console.Error.WriteLine($"[admin-net] firewallRulesAdded={scope.ruleNames.Count}");
            return scope;
        }
        catch
        {
            scope.Dispose();
            throw;
        }
    }

    static void RunNetsh(string[] args)
    {
        var si = new ProcessStartInfo("netsh.exe")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (string a in args) si.ArgumentList.Add(a);
        using var p = Process.Start(si) ?? throw new IOException("failed to start netsh.exe");
        p.StandardInput.Close();
        string stdout = p.StandardOutput.ReadToEnd();
        string stderr = p.StandardError.ReadToEnd();
        if (!p.WaitForExit(15000)) { try { p.Kill(true); } catch { } throw new TimeoutException("netsh timed out"); }
        if (p.ExitCode != 0) throw new IOException($"netsh failed ({p.ExitCode}): {stderr} {stdout}".Trim());
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        int removed = 0;
        foreach (string rule in ruleNames)
        {
            try
            {
                RunNetsh(["advfirewall", "firewall", "delete", "rule", $"name={rule}"]);
                removed++;
            }
            catch (Exception ex) { Console.Error.WriteLine($"[admin-net] failed to delete firewall rule {rule}: {ex.Message}"); }
        }
        if (ruleNames.Count > 0)
            Console.Error.WriteLine($"[admin-net] firewallRulesRemoved={removed}/{ruleNames.Count}");
        ruleNames.Clear();
    }
}
