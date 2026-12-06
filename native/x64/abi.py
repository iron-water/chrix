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
        assert a in s,(f,a);s=s.replace(a,b)
    put(f,s)
sub('arch/wasm/Makefile',('UTS_MACHINE := aarch64','UTS_MACHINE := x86_64'),prepared=True)
sub('arch/wasm/include/asm/processor.h',('<< 48','<< 47'))
sub('arch/wasm/include/asm/elf.h',('EM_AARCH64','EM_X86_64'),('("aarch64")','("x86_64")'),('(kw_elf_hwcap)','(0UL)'))
sub('arch/wasm/include/asm/syscall.h',('AUDIT_ARCH_AARCH64','AUDIT_ARCH_X86_64'))
sub('arch/wasm/kernel/process.c',('regs->user.pc = pc;','regs->user.nzcv = 0x202; regs->user.pc = pc;'))
sub('arch/wasm/Kconfig',('select CLONE_BACKWARDS','select CLONE_BACKWARDS if n')) # x86: flags,sp,ptid,ctid,tls
sub('arch/wasm/kernel/signal.c',('continue_addr - 4','continue_addr - 2'),('regs->user.x[0] = regs->orig_x0;','regs->user.x[0] = regs->syscallno;'),('regs->user.x[8] = __NR_restart_syscall','regs->user.x[0] = 219'))
f='arch/wasm/kernel/signal.c';s=(k/f).read_text();s=s[:s.index('struct rt_sigframe {')]+Path(__file__).with_name('signal.inc').read_text()+'\n'+s[s.index('static void handle_signal'):];s=s.replace('sigframe_size() +\n\t\tround_up(sizeof(struct frame_record), 16) + 16','sizeof(struct x64_frame) + 128 + 16');put(f,s)
f='arch/wasm/mm/sigpage.c';s=orig(f);put(f,s[:s.index('static struct page *sigpage;')]+'''/* x86-64 requires the process-supplied SA_RESTORER; never map the A64 trampoline. */
int arch_setup_additional_pages(struct linux_binprm *bprm,int uses_interp){return 0;}
''')
# Only scalar/byte-stream arguments with known matching ABI. Unsupported calls -> ENOSYS.
calls={0:'read',1:'write',3:'close',8:'lseek',9:'mmap',10:'mprotect',11:'munmap',12:'brk',24:'sched_yield',32:'dup',39:'getpid',56:'clone',59:'execve',60:'exit',61:'wait4',62:'kill',74:'fsync',79:'getcwd',80:'chdir',102:'getuid',104:'getgid',107:'geteuid',108:'getegid',110:'getppid',158:'chrix_arch_prctl',169:'reboot',186:'gettid',219:'restart_syscall',231:'exit_group'}
calls.update({13:'rt_sigaction',14:'rt_sigprocmask',15:'rt_sigreturn',131:'sigaltstack'})
f='arch/wasm/kernel/syscall_table.c';put(f,'// SPDX-License-Identifier: GPL-2.0-only\n#include <linux/syscalls.h>\n#include <asm/syscall.h>\n'+''.join('asmlinkage long __wasm_sys_'+n+'(const struct pt_regs *);\n' for n in calls.values())+'void * const sys_call_table[__NR_syscalls] = {\n [0 ... __NR_syscalls - 1] = __wasm_sys_ni_syscall,\n'+''.join(f' [{i}]=__wasm_sys_{n},\n' for i,n in calls.items())+'};\n')
f='arch/wasm/kernel/sys.c';put(f,orig(f)+'''
#include <linux/uaccess.h>
#include <asm/ptrace.h>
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
