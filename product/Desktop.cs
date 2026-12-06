// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Net;
using System.Text.Json;
namespace Chrix.Product;

internal static class Desktop
{
    internal static object Describe(string name){var x=Workspace.Get(name);var exe=Environment.ProcessPath??throw new IOException("missing executable path");
        var profile=new{guid=Guid.ParseExact(x.Id,"N").ToString("B"),name="Chrix · "+name,commandline="\""+exe+"\" start "+name,hidden=false};
        // Only advertise SSH for a user-declared TCP loopback mapping, never publish a new port.
        string? ssh=x.Forwards.FirstOrDefault(f=>f.StartsWith("127.0.0.1:",StringComparison.Ordinal)&&f.EndsWith("=22",StringComparison.Ordinal));
        int port=0;if(ssh!=null)int.TryParse(ssh.AsSpan(10,ssh.Length-13),out port);
        return new{terminalProfile=profile,explorer=x.Share,codeWorkspace=x.Share==null?null:new{folders=new[]{new{path=x.Share}}},sshConfig=port is >0 and <=65535?$"Host chrix-{name}\n  HostName 127.0.0.1\n  Port {port}\n  StrictHostKeyChecking ask\n":null,
            note="SSH requires a guest sshd, user credentials and Remote-SSH. A host-side editor sees host file permissions. No settings installed."};}
    internal static int Open(string n,string app){var x=Workspace.Get(n);if(x.Share==null||!Directory.Exists(x.Share))throw new IOException("no host share; use chrix get/put instead");if(app is not ("explorer" or "code"))throw new ArgumentException("choose explorer or code");
        var si=new ProcessStartInfo(app=="explorer"?Path.Combine(Environment.SystemDirectory,"..","explorer.exe"):"code"){UseShellExecute=true};si.ArgumentList.Add(x.Share);Process.Start(si);return 0;}
}
