using System;
using System.Runtime.InteropServices;

internal static class Program
{
    [StructLayout(LayoutKind.Sequential)]
    private struct Result
    {
        public uint Switches, BadStackOrThread, ShadowStack, StrictShadowStack, ProhibitDynamicCode;
    }

    [DllImport("chrix_fiber_probe", ExactSpelling = true)]
    private static extern uint fiber_probe(uint count, out Result result);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern uint GetCurrentThreadId();

    public static int Main()
    {
        const uint count = 4096;
        var thread = GetCurrentThreadId();
        var error = fiber_probe(count, out var r);
        var sameThread = thread == GetCurrentThreadId();
        Console.WriteLine($"runtime={RuntimeInformation.FrameworkDescription} arch={RuntimeInformation.ProcessArchitecture}");
        Console.WriteLine($"win32Error={error} roundTrips={r.Switches} badStackOrThread={r.BadStackOrThread} sameThread={sameThread}");
        Console.WriteLine($"shadowStack={r.ShadowStack} strictShadowStack={r.StrictShadowStack} prohibitDynamicCode={r.ProhibitDynamicCode}");
        return error == 0 && r.Switches == count && r.BadStackOrThread == 0 && sameThread ? 0 : 1;
    }
}
