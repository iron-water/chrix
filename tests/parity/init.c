/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "sys.h"
/* Only placed in the disposable guest initramfs; never executed by the builder or by WSL2. */
int run(void){
    if(call3(PID,0,0,0)!=1)return 90;
    long child=call3(CLONE,17,0,0);if(child<0)return 91;
    if(!child){static const char *const argv[]={"/probe",0},*const env[]={0};call3(EXEC,argv[0],argv,env);return 92;}
    int status=-1;if(call3(WAIT,child,&status,0)!=child || status!=(37<<8) || !emit("PAIR-GUEST-EXIT=37\n"))return 93;
    sc(REBOOT,0xfee1dead,0x28121969,0x4321fedc,0,0);return 94;
}
