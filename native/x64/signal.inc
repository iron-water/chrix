/* SPDX-License-Identifier: GPL-2.0-only
 * Integer-only x86_64 rt_sigframe, using the LP64 layout from the pinned Linux arch/x86
 * sigcontext_64 and asm-generic/ucontext.h. No FPU state is advertised or accepted yet.
 */
struct chrix_sc {
 u64 r8,r9,r10,r11,r12,r13,r14,r15,di,si,bp,bx,dx,ax,cx,sp,ip,flags;
 u16 cs,gs,fs,ss;
 u64 err,trapno,oldmask,cr2,fpstate,reserved[8];
};
struct chrix_uc {u64 flags,link;stack_t stack;struct chrix_sc sc;sigset_t mask;};
struct x64_frame {u64 ret;struct chrix_uc uc;struct siginfo info;};
static_assert(sizeof(struct chrix_sc)==256 && offsetof(struct chrix_uc,sc)==40);
static_assert(offsetof(struct x64_frame,info)==312);
unsigned long signal_minsigstksz __ro_after_init;
#define G(n) u->x[9+(n)]
static int setup_rt_frame(struct ksignal *ksig,sigset_t *set,struct pt_regs *regs)
{
 struct kw_regs *u=&regs->user;struct chrix_sc c={}; struct x64_frame __user *sf;
 unsigned long sp=u->sp-128, top=sigsp(sp,ksig);int err;
 if(!(ksig->ka.sa.sa_flags & SA_RESTORER) || !ksig->ka.sa.sa_restorer) return -EFAULT;
 sf=(void __user *)(round_down(top-sizeof(*sf),16)-8);
 if(!access_ok(sf,sizeof(*sf)) || (on_sig_stack(u->sp) && !on_sig_stack((unsigned long)sf)))return -EFAULT;
 c.r8=G(8);c.r9=G(9);c.r10=G(10);c.r11=G(11);c.r12=G(12);c.r13=G(13);c.r14=G(14);c.r15=G(15);
 c.di=G(7);c.si=G(6);c.bp=G(5);c.bx=G(3);c.dx=G(2);c.ax=u->x[0];c.cx=G(1);c.sp=u->sp;c.ip=u->pc;c.flags=u->nzcv;c.cs=0x33;c.ss=0x2b;c.oldmask=set->sig[0];
 err=clear_user(sf,sizeof(*sf)); err|=put_user((u64)ksig->ka.sa.sa_restorer,&sf->ret);
 err|=__save_altstack(&sf->uc.stack,u->sp);err|=copy_to_user(&sf->uc.sc,&c,sizeof(c));err|=copy_to_user(&sf->uc.mask,set,sizeof(*set));
 if(ksig->ka.sa.sa_flags & SA_SIGINFO)err|=copy_siginfo_to_user(&sf->info,&ksig->info);
 if(err)return -EFAULT;
 G(7)=ksig->sig;G(6)=(u64)&sf->info;G(2)=(u64)&sf->uc;u->x[0]=0;u->sp=(u64)sf;u->pc=(u64)ksig->ka.sa.sa_handler;u->nzcv&=~0x40500U;return 0;
}
SYSCALL_DEFINE0(rt_sigreturn)
{
 struct pt_regs *regs=current_pt_regs();struct kw_regs *u=&regs->user;struct x64_frame __user *sf=(void __user *)(u->sp-8);struct chrix_sc c;sigset_t set;
 current->restart_block.fn=do_no_restart_syscall;
 if(!access_ok(sf,sizeof(*sf)) || copy_from_user(&c,&sf->uc.sc,sizeof(c)) || copy_from_user(&set,&sf->uc.mask,sizeof(set)) || c.ip>=TASK_SIZE || c.sp>=TASK_SIZE || c.cs!=0x33 || c.ss!=0x2b || c.fpstate || c.gs || c.fs || restore_altstack(&sf->uc.stack)) {force_sig(SIGSEGV);return 0;}
 set_current_blocked(&set);G(8)=c.r8;G(9)=c.r9;G(10)=c.r10;G(11)=c.r11;G(12)=c.r12;G(13)=c.r13;G(14)=c.r14;G(15)=c.r15;
 G(7)=c.di;G(6)=c.si;G(5)=c.bp;G(3)=c.bx;G(2)=c.dx;G(1)=c.cx;u->sp=c.sp;u->pc=c.ip;u->nzcv=(c.flags&0x40dd5U)|0x202;regs->cause=PT_CAUSE_NONE;return c.ax;
}
