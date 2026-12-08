"""Linux x86-64 bring-up ABI (not x32/i386). Apply only in the disposable G5 tree.
Never dispatch an unverified struct-bearing syscall through the arm64 table.
"""
from pathlib import Path
import subprocess,sys
k=Path(sys.argv[1])
def orig(f):return subprocess.check_output(['git','-C',str(k),'show','HEAD:'+f]).decode()
def put(f,s):
    p=k/f
    if p.read_text()!=s:p.write_text(s)
def sub(f,*pairs,prepared=False):
    s=(k/f).read_text() if prepared else orig(f)
    for a,b in pairs:
        if prepared and a not in s and b in s:continue # already-prepared frozen G5 input
        assert a in s,(f,a);s=s.replace(a,b)
    put(f,s)
sub('arch/wasm/Makefile',('UTS_MACHINE := aarch64','UTS_MACHINE := x86_64'),prepared=True)
sub('arch/wasm/include/asm/processor.h',('<< 48','<< 47'))
sub('arch/wasm/include/asm/elf.h',('EM_AARCH64','EM_X86_64'),('("aarch64")','("x86_64")'),('(kw_elf_hwcap)','(0UL)'))
sub('arch/wasm/include/asm/syscall.h',('AUDIT_ARCH_AARCH64','AUDIT_ARCH_X86_64'))
sub('arch/wasm/kernel/process.c',('regs->user.pc = pc;','regs->user.nzcv = 0x202; regs->user.fpcr = 0x1f80; regs->user.v[16][0] = 0x37f; regs->user.pc = pc;'))
sub('arch/wasm/kernel/traps.c',('do_user_trap(regs, SIGBUS, BUS_ADRALN, cpu->ev.addr);','do_user_trap(regs, SIGSEGV, SI_KERNEL, 0);'), # x64 #GP
    ('ev = kw_run(cpu, &regs->user);','regs->user._pad = 0x58465032; /* XFP2: tagged x87 #MF, #AC and #SS */\n\t\tev = kw_run(cpu, &regs->user);'),
    ('case KW_EV_ILLEGAL:\n', '''case KW_EV_ILLEGAL:
			if (cpu->ev.insn == 0x5844363444450000ULL) { do_user_trap(regs, SIGFPE, FPE_INTDIV, regs->user.pc); break; }
			if (cpu->ev.insn == 0x5844363441440011ULL) { do_user_trap(regs, SIGBUS, BUS_ADRALN, 0); break; }
			if (cpu->ev.insn == 0x584436344144000cULL) { do_user_trap(regs, SIGBUS, SI_KERNEL, 0); break; }
			if ((cpu->ev.insn & ~63ULL) == 0x584436344d460000ULL && (cpu->ev.insn & 63)) {
				/* Linux x86 fpu__exception_code order, including denormals -> underflow. */
				unsigned e = cpu->ev.insn & 63;
				int code = e & 1 ? FPE_FLTINV : e & 4 ? FPE_FLTDIV : e & 8 ? FPE_FLTOVF : e & 18 ? FPE_FLTUND : FPE_FLTRES;
				do_user_trap(regs, SIGFPE, code, regs->user.pc); break;
			}
'''))
sub('arch/wasm/Kconfig',('select CLONE_BACKWARDS','select CLONE_BACKWARDS if n')) # x86: flags,sp,ptid,ctid,tls
sub('arch/wasm/kernel/signal.c',('continue_addr - 4','continue_addr - 2'),('regs->user.x[0] = regs->orig_x0;','regs->user.x[0] = regs->syscallno;'),('regs->user.x[8] = __NR_restart_syscall','regs->user.x[0] = 219'))
f='arch/wasm/kernel/signal.c';s=(k/f).read_text();s=s[:s.index('struct rt_sigframe {')]+Path(__file__).with_name('signal.inc').read_text()+'\n'+s[s.index('static void handle_signal'):];s=s.replace('sigframe_size() +\n\t\tround_up(sizeof(struct frame_record), 16) + 16','sizeof(struct x64_frame) + sizeof(struct chrix_fx) + 128 + 64 + 16');put(f,s)
f='arch/wasm/mm/sigpage.c';s=orig(f);put(f,s[:s.index('static struct page *sigpage;')]+'''/* x86-64 requires the process-supplied SA_RESTORER; never map the A64 trampoline. */
int arch_setup_additional_pages(struct linux_binprm *bprm,int uses_interp){return 0;}
''')
# Only scalar/byte-stream arguments with known matching ABI. Unsupported calls -> ENOSYS.
calls={0:'read',1:'write',3:'close',8:'lseek',9:'mmap',10:'mprotect',11:'munmap',12:'brk',24:'sched_yield',32:'dup',39:'getpid',56:'clone',59:'execve',60:'exit',61:'wait4',62:'kill',74:'fsync',79:'getcwd',80:'chdir',102:'getuid',104:'getgid',107:'geteuid',108:'getegid',110:'getppid',158:'chrix_arch_prctl',169:'reboot',186:'gettid',219:'restart_syscall',231:'exit_group'}
calls.update({13:'rt_sigaction',14:'rt_sigprocmask',15:'rt_sigreturn',131:'sigaltstack'})
calls.update({5:'chrix_fstat',17:'pread64',20:'writev',21:'access',218:'set_tid_address',257:'chrix_openat',262:'chrix_fstatat',273:'set_robust_list'})
calls.update({22:'chrix_pipe',293:'chrix_pipe2'})
# x86-64 LP64 filesystem/process calls used by real distribution utilities. The
# pathname/fd-only entries use Linux directly; open flags and stat layouts do not.
calls.update({2:'chrix_open',4:'chrix_stat',6:'chrix_lstat',33:'dup2',63:'newuname',82:'rename',83:'mkdir',84:'rmdir',87:'unlink',89:'readlink',95:'umask',217:'getdents64',258:'mkdirat',263:'unlinkat',267:'readlinkat',292:'dup3'})
calls.update({72:'chrix_fcntl',90:'chmod',264:'renameat',268:'fchmodat',332:'statx'}) # fixed-width statx UAPI; same flags/layout on LP64
# Enable the kernel's native fork and vfork implementations only for this G5
# target. vfork must block the parent until exec/exit; it is not a synonym for fork.
sub('arch/wasm/include/asm/unistd.h',('#define __ARCH_WANT_SYS_CLONE\n','#define __ARCH_WANT_SYS_CLONE\n#define __ARCH_WANT_SYS_FORK\n#define __ARCH_WANT_SYS_VFORK\n'))
calls.update({57:'fork',58:'vfork'})
# Keep the normal Linux file lookup, LSM checks and fd table operations. Only
# admit commands whose argument/result ABI we actually translate; not struct flock.
f='fs/fcntl.c';s=orig(f);anchor='SYSCALL_DEFINE3(fcntl, unsigned int, fd, unsigned int, cmd, unsigned long, arg)';end='\n#if BITS_PER_LONG == 32'
if s.count(anchor)!=1 or end not in s[s.index(anchor):]:raise ValueError('unexpected fcntl implementation')
i=s.index(anchor);j=s.index(end,i);impl=s[i:j].replace(anchor,'static long chrix_native_fcntl(unsigned int fd, unsigned int cmd, unsigned long arg)',1)
put(f,s[:i]+impl+'\n'+anchor+'''{ return chrix_native_fcntl(fd,cmd,arg); }
SYSCALL_DEFINE3(chrix_fcntl, unsigned int, fd, unsigned int, cmd, unsigned long, arg){
 const unsigned long xmask=040000|0100000|0200000|0400000;
 switch(cmd){
 case F_GETFD:case F_SETFD:case F_DUPFD:case F_DUPFD_CLOEXEC:return chrix_native_fcntl(fd,cmd,arg);
 case F_GETFL:{long f=chrix_native_fcntl(fd,cmd,arg);if(f<0)return f;
    return (f & ~(O_DIRECT|O_LARGEFILE|O_DIRECTORY|O_NOFOLLOW)) | ((f&O_DIRECT)?040000:0) |
           ((f&O_LARGEFILE)?0100000:0) | ((f&O_DIRECTORY)?0200000:0) | ((f&O_NOFOLLOW)?0400000:0);}
 case F_SETFL:return chrix_native_fcntl(fd,cmd,(arg&~xmask)|((arg&040000)?O_DIRECT:0)|((arg&0100000)?O_LARGEFILE:0)|
            ((arg&0200000)?O_DIRECTORY:0)|((arg&0400000)?O_NOFOLLOW:0));
 default:return -EINVAL;
 }
}
'''+s[j:])
# do_pipe2 stays private to fs/pipe.c. Preserve Linux FD allocation, copy_to_user,
# rollback and packet semantics; never translate an unknown guest bit into a known flag.
f='fs/pipe.c';anchor='SYSCALL_DEFINE2(pipe2, int __user *, fildes, int, flags)';s=orig(f)
if s.count(anchor)!=1:raise ValueError('unexpected Linux pipe implementation')
put(f,s.replace(anchor,'''SYSCALL_DEFINE1(chrix_pipe, int __user *, fildes)
{
 return do_pipe2(fildes, 0);
}
SYSCALL_DEFINE2(chrix_pipe2, int __user *, fildes, int, flags)
{
 /* x86 O_DIRECT is bit 14, not the AArch64 bit 16. Notification pipe uses O_EXCL. */
 if (flags & ~(02000000 | 04000 | 040000 | 0200)) return -EINVAL;
 return do_pipe2(fildes, (flags & 02000000 ? O_CLOEXEC : 0) |
                 (flags & 04000 ? O_NONBLOCK : 0) | (flags & 040000 ? O_DIRECT : 0) |
                 (flags & 0200 ? O_NOTIFICATION_PIPE : 0));
}
'''+anchor))
f='arch/wasm/kernel/syscall_table.c';put(f,'// SPDX-License-Identifier: GPL-2.0-only\n#include <linux/syscalls.h>\n#include <asm/syscall.h>\n'+''.join('asmlinkage long __wasm_sys_'+n+'(const struct pt_regs *);\n' for n in calls.values())+'void * const sys_call_table[__NR_syscalls] = {\n [0 ... __NR_syscalls - 1] = __wasm_sys_ni_syscall,\n'+''.join(f' [{i}]=__wasm_sys_{n},\n' for i,n in calls.items())+'};\n')
f='arch/wasm/kernel/sys.c';put(f,orig(f)+'''
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/kdev_t.h>
#include <linux/stat.h>
#include <linux/user_namespace.h>
#include <linux/uio.h>
#include <linux/futex.h>
#include <asm/ptrace.h>
static_assert(sizeof(struct iovec)==16 && offsetof(struct iovec,iov_len)==8);
static_assert(sizeof(struct robust_list_head)==24 && offsetof(struct robust_list_head,futex_offset)==8 && offsetof(struct robust_list_head,list_op_pending)==16);
static_assert(sizeof(struct statx)==256 && offsetof(struct statx,stx_size)==40 && offsetof(struct statx,stx_mtime)==112);
/* arch/wasm uses AArch64 fcntl bit assignments; translate the four differing bits. */
static long chrix_do_open(int dfd, const char __user *path, int flags, umode_t mode)
{
 int f = flags & ~(040000 | 0100000 | 0200000 | 0400000); /* x86 O_DIRECT/LARGEFILE/DIRECTORY/NOFOLLOW */
 if(flags & 040000) f |= O_DIRECT;
 if(flags & 0200000) f |= O_DIRECTORY;
 if(flags & 0400000) f |= O_NOFOLLOW;
 return do_sys_open(dfd,path,f|O_LARGEFILE,mode);
}
SYSCALL_DEFINE4(chrix_openat, int, dfd, const char __user *, path, int, flags, umode_t, mode){return chrix_do_open(dfd,path,flags,mode);}
SYSCALL_DEFINE3(chrix_open, const char __user *, path, int, flags, umode_t, mode){return chrix_do_open(AT_FDCWD,path,flags,mode);}
/* Linux x86-64 LP64 stat, not asm-generic stat and not x32/i386. */
struct chrix_stat {u64 dev,ino,nlink;u32 mode,uid,gid,pad;u64 rdev;s64 size,blksize,blocks;
 s64 atime,ansec,mtime,mnsec,ctime,cnsec,unused[3];};
static_assert(sizeof(struct chrix_stat)==144 && offsetof(struct chrix_stat,mode)==24 && offsetof(struct chrix_stat,atime)==72);
static long chrix_putstat(struct chrix_stat __user *out,const struct kstat *s){
 struct chrix_stat v={.dev=new_encode_dev(s->dev),.ino=s->ino,.nlink=s->nlink,.mode=s->mode,
 .uid=from_kuid_munged(current_user_ns(),s->uid),.gid=from_kgid_munged(current_user_ns(),s->gid),
 .rdev=new_encode_dev(s->rdev),.size=s->size,.blksize=s->blksize,.blocks=s->blocks,
 .atime=s->atime.tv_sec,.ansec=s->atime.tv_nsec,.mtime=s->mtime.tv_sec,.mnsec=s->mtime.tv_nsec,
 .ctime=s->ctime.tv_sec,.cnsec=s->ctime.tv_nsec};
 return copy_to_user(out,&v,sizeof(v))?-EFAULT:0;
}
SYSCALL_DEFINE2(chrix_fstat, int, fd, struct chrix_stat __user *, out){
 struct kstat s;int err=vfs_fstat(fd,&s);return err?err:chrix_putstat(out,&s);
}
SYSCALL_DEFINE4(chrix_fstatat, int, dfd, const char __user *, path, struct chrix_stat __user *, out, int, flags){
 struct kstat s;int err=vfs_fstatat(dfd,path,&s,flags);return err?err:chrix_putstat(out,&s);
}
SYSCALL_DEFINE2(chrix_stat, const char __user *, path, struct chrix_stat __user *, out){
 struct kstat s;int err=vfs_fstatat(AT_FDCWD,path,&s,0);return err?err:chrix_putstat(out,&s);
}
SYSCALL_DEFINE2(chrix_lstat, const char __user *, path, struct chrix_stat __user *, out){
 struct kstat s;int err=vfs_fstatat(AT_FDCWD,path,&s,AT_SYMLINK_NOFOLLOW);return err?err:chrix_putstat(out,&s);
}
SYSCALL_DEFINE2(chrix_arch_prctl, int, op, unsigned long, addr)
{
 struct kw_regs *u = &current_pt_regs()->user;
 switch(op) {
 case 0x1001: case 0x1002:
  if (addr >= TASK_SIZE) return -EPERM;
  if(op==0x1002) u->tpidr_el0=addr; else u->x[27]=addr;
  return 0;
 case 0x1003: case 0x1004: return put_user(op==0x1003?u->tpidr_el0:u->x[27], (unsigned long __user *)addr);
 default: return -EINVAL;
 }
}
''')
