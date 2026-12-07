"""Patch only the pinned builder checkout. psimon can park with no lock, timer or wait entry on its stack."""
from pathlib import Path
import subprocess
import sys

root=Path(sys.argv[1]).resolve()
path='kernel/sched/psi.c'
if not (root.parent/'.chrix-g1-owned').is_file() or subprocess.check_output(
        ['git','-C',root,'rev-parse','HEAD^{tree}'],text=True).strip()!='d358427bea2270855259bd68ee02fd40c11fd702':
    raise ValueError('requires a dedicated pinned Chrix builder checkout')
s=subprocess.check_output(['git','-C',root,'show','HEAD:'+path]).decode()
old='''static int psi_rtpoll_worker(void *data)
{
	struct psi_group *group = (struct psi_group *)data;

	sched_set_fifo_low(current);

	while (true) {
		wait_event_interruptible(group->rtpoll_wait,
				atomic_cmpxchg(&group->rtpoll_wakeup, 1, 0) ||
				kthread_should_stop());
		if (kthread_should_stop())
			break;

		psi_rtpoll_work(group);
	}
	return 0;
}'''
new='''static int psi_rtpoll_loop(void *data)
{
	struct psi_group *group = data;

	for (;;) {
		/* The group outlives its worker. No wait entry or lock is live here. */
		kw_park_point(psi_rtpoll_loop, group);
		wait_event_interruptible(group->rtpoll_wait,
				atomic_read(&group->rtpoll_wakeup) ||
				kthread_should_stop() || kw_park_pending());
		if (kthread_should_stop())
			break;
		if (kw_park_pending())
			continue;
		/* Do not consume a pending PSI timer on the park-only wakeup. */
		if (atomic_cmpxchg(&group->rtpoll_wakeup, 1, 0))
			psi_rtpoll_work(group);
	}
	return 0;
}

static int psi_rtpoll_worker(void *data)
{
	sched_set_fifo_low(current);
	return psi_rtpoll_loop(data);
}'''
inc='#include <linux/psi.h>'
if s.count(old)!=1 or s.count(inc)!=1:raise ValueError('unexpected upstream PSI worker; inspect before porting')
b=s.replace(inc,inc+'\n#include <linux/kw_park.h>').replace(old,new).encode()
if (root/path).read_bytes()!=b:(root/path).write_bytes(b)

# prepare.py already preserves the upstream parking path and adjusts its native RNG hook.
# At the UP idle consistent point all task stacks have yielded; the worker executes one
# synchronous block-device fence on its normal CLR stack, not on a Linux fiber.
park=root/'arch/wasm/kernel/park.c';t=park.read_text()
before='''void kw_park_idle(void)
{
	int bad = kw_park_count();

	if (kw_park_settle(bad))
		bad = kw_park_snapshot();
	kw_park_resume_all(bad);
}'''
after='''extern int chrix_park_block_barrier(void);
void kw_park_idle(void)
{
	int bad = kw_park_count();
	bool snapshot = kw_park_settle(bad);

	if (!bad) {
		bad = chrix_park_block_barrier();
		if (bad)
			strscpy(kw_park_blocker, "block-io");
	}
	if (!bad && snapshot)
		bad = kw_park_snapshot();
	kw_park_resume_all(bad);
}'''
if before in t and t.count(before)==1:park.write_text(t.replace(before,after))
elif t.count(after)!=1:raise ValueError('unexpected UP park boundary')
