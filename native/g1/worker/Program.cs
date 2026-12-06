// SPDX-License-Identifier: GPL-2.0-or-later
using System.Runtime.InteropServices;
using System.Security.Cryptography;

internal static class Program
{
    [DllImport("chrix-g1-shim",ExactSpelling=true,CharSet=CharSet.Ansi)]
    static extern int chrix_boot([In] byte[] cpio,uint size,string cmdline,uint memoryMiB,IntPtr readOnlyDisk,IntPtr writableDisk);
    public static int Main(string[] a){
        if((a.Length!=4&&a.Length!=7) || !uint.TryParse(a[3],out uint ram) || ram<128 || ram>1536 || a[2].Length>450 || a[2].Any(c=>c<' '||c>'~')){
            Console.Error.WriteLine("usage: Chrix.G1 INITRAMFS EXPECTED_SHA256 CMDLINE RAM_MiB [ROOTFS ROOT_SHA256 OVERLAY] (trusted one-shot development worker)");return 2;}
        var f=new FileInfo(a[0]);if(!f.Exists||f.Length<110||f.Length>(long)ram*1024*1024/2)return 2;
        var data=File.ReadAllBytes(f.FullName);if(!string.Equals(Convert.ToHexString(SHA256.HashData(data)),a[1],StringComparison.OrdinalIgnoreCase)){
            Console.Error.WriteLine("initramfs hash mismatch; kernel not entered");return 3;}
        if(a.Length==4)return chrix_boot(data,(uint)data.Length,a[2],ram,IntPtr.Zero,IntPtr.Zero);
        if(Path.GetFileName(a[6])!="overlay.ext4"||File.GetAttributes(a[6]).HasFlag(FileAttributes.ReparsePoint))return 2;
        using var ro=new FileStream(a[4],FileMode.Open,FileAccess.Read,FileShare.Read);
        if(!string.Equals(Convert.ToHexString(SHA256.HashData(ro)),a[5],StringComparison.OrdinalIgnoreCase))return 3;
        using var rw=new FileStream(a[6],FileMode.Open,FileAccess.ReadWrite,FileShare.None);
        return chrix_boot(data,(uint)data.Length,a[2],ram,ro.SafeFileHandle.DangerousGetHandle(),rw.SafeFileHandle.DangerousGetHandle());
    }
}
