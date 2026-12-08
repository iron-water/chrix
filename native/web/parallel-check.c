/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>
static atomic_uint ready,progress[4],counter,failed;static int cpuid[4]={-1,-1,-1,-1};static unsigned count;
static double seconds(clockid_t clk){struct timespec t;if(clock_gettime(clk,&t))return -1;return (double)t.tv_sec+t.tv_nsec*1e-9;}
static void *task(void *arg){uintptr_t id=(uintptr_t)arg;cpu_set_t set;CPU_ZERO(&set);CPU_SET(id,&set);
    if(sched_setaffinity(0,sizeof(set),&set)||sched_getcpu()!=(int)id){atomic_store(&failed,1);return NULL;}cpuid[id]=sched_getcpu();atomic_fetch_add(&ready,1);
    double start=seconds(CLOCK_MONOTONIC);while(atomic_load(&ready)!=count){if(atomic_load(&failed)||seconds(CLOCK_MONOTONIC)-start>12){atomic_store(&failed,1);return NULL;}sched_yield();}
    for(unsigned i=1;i<=50000;i++){atomic_fetch_add_explicit(&counter,1,memory_order_relaxed);atomic_store_explicit(&progress[id],i,memory_order_release);
        if(!(i%2000))for(unsigned j=0;j<count;j++)while(atomic_load_explicit(&progress[j],memory_order_acquire)<i){if(atomic_load(&failed)||seconds(CLOCK_MONOTONIC)-start>30){atomic_store(&failed,1);return NULL;}}}
    return NULL;
}
int main(void){long n=sysconf(_SC_NPROCESSORS_ONLN);if(n!=2&&n!=4){fputs("two or four online Linux CPUs required\n",stderr);return 75;}count=(unsigned)n;pthread_t t[4];for(uintptr_t i=0;i<count;i++)if(pthread_create(t+i,NULL,task,(void*)i))return 1;
    for(unsigned i=0;i<count;i++)if(pthread_join(t[i],NULL)||cpuid[i]!=(int)i||atomic_load(&progress[i])!=50000)return 2;if(atomic_load(&failed)||atomic_load(&counter)!=count*50000)return 3;
    printf("CHRIX-SMP-PASS cpu=%s shared-counter=%u rendezvous=25\n",count==2?"0,1":"0,1,2,3",atomic_load(&counter));return 0;}
