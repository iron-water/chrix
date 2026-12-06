// SPDX-License-Identifier: GPL-2.0-or-later
using System.Runtime.InteropServices;
namespace Chrix.Product;
internal static class Admission
{
    [StructLayout(LayoutKind.Sequential)]struct Memory {internal uint Size,Load;internal ulong Total,Available,Commit,CommitAvailable,Virtual,VirtualAvailable,Extended;}
    [DllImport("kernel32",SetLastError=true)]static extern bool GlobalMemoryStatusEx(ref Memory status);
    // Per-user machine-wide 128 MiB reservations. Non-inheritable file handles are released by
    // Windows on broker death. Slot files carry no credentials or user data; no fixed guest count.
    internal static IDisposable Take(uint ram){var m=new Memory{Size=(uint)Marshal.SizeOf<Memory>()};if(!GlobalMemoryStatusEx(ref m))throw new IOException("memory budget unavailable");ulong unit=128UL<<20,overhead=768UL<<20,requested=((ulong)ram<<20)+overhead;if(m.CommitAvailable<requested||m.Available<((ulong)ram<<20))throw new IOException("insufficient available guest memory/commit");
        string home=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Chrix","admission-v1");Directory.CreateDirectory(home);var lease=new Lease();try{ulong count=(requested+unit-1)/unit,slots=m.Total/unit*3/4;for(ulong i=0;i<slots&&(ulong)lease.Files.Count<count;i++){try{lease.Files.Add(new FileStream(Path.Combine(home,$"slot-{i}.lock"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None));}catch(IOException ex)when((ex.HResult&65535) is 32 or 33){}}
            if((ulong)lease.Files.Count<count)throw new IOException("per-user guest memory quota exhausted");return lease;}catch{lease.Dispose();throw;}}
    sealed class Lease:IDisposable{internal readonly List<FileStream> Files=[];public void Dispose(){foreach(var f in Files)f.Dispose();Files.Clear();}}
}
