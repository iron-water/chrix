/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Only a guest process. All block devices, mounts, files and processes below
 * belong to the Chrix Linux kernel. Supports deterministic overlayfs SAFE MODE,
 * explicit discard, and squashfs/erofs lower detection. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/route.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
static void fail(const char *s){perror(s);sync();reboot(RB_POWER_OFF);_exit(125);}
static void dir(const char *s){if(mkdir(s,0755)&&errno!=EEXIST)fail(s);}
static void mountfs(const char *dev,const char *at,const char *type,unsigned long flags,const char *args){if(mount(dev,at,type,flags,args))fail(at);}
static void copy(const char *src,const char *dst,int mode){int in=open(src,O_RDONLY|O_CLOEXEC);if(in<0)fail(src);char temp[256];if(snprintf(temp,sizeof(temp),"%s.new",dst)>=(int)sizeof(temp))fail("path");int out=open(temp,O_WRONLY|O_NOFOLLOW|O_CLOEXEC|O_CREAT|O_TRUNC,mode);if(out<0)fail(temp);char b[8192];ssize_t n;while((n=read(in,b,sizeof(b)))>0){ssize_t off=0;while(off<n){ssize_t k=write(out,b+off,(size_t)(n-off));if(k<=0)fail("write");off+=k;}}if(n<0||fchmod(out,mode)||close(out)||rename(temp,dst))fail(dst);close(in);}
static void enable(const char *name){char unit[160],link[192],target[96];snprintf(unit,sizeof(unit),"/newroot/etc/systemd/system/%s.service",name);snprintf(link,sizeof(link),"/newroot/etc/systemd/system/multi-user.target.wants/%s.service",name);snprintf(target,sizeof(target),"../%s.service",name);char src[96];snprintf(src,sizeof(src),"/%s.service",name);copy(src,unit,0644);if(symlink(target,link)&&errno!=EEXIST)fail(link);}
/* Cloud-only units that cannot work on this machine and must not gate a boot.
 * Masking is a /dev/null symlink in the guest's own /etc/systemd/system, exactly
 * like the cloud-init generator shadow above; the guest may unmask any of them.
 *  - e2scrub*: the root is squashfs + ext4 upper with no LVM volume to scrub, and
 *    e2scrub_reap.service is a CPUSchedulingPolicy=idle oneshot wanted by
 *    multi-user.target, so one busy vCPU can starve it forever.
 *  - apport*: this kernel is built without CONFIG_COREDUMP, so apport's oneshot
 *    start cannot install its core_pattern handler; it blocks and then fails.
 *  - snapd*: seeding expects squashfs snap mounts and a working snap store; the
 *    unbounded restart storm keeps the only vCPU busy. Reported by
 *    tests/software/native-systemd.py; see docs/evidence/2026-12-10-systemd-boot-fix.md. */
static const char *const masked[]={"e2scrub_reap.service","e2scrub_all.timer","e2scrub_all.service",
    "apport.service","apport-autoreport.path","apport-autoreport.service","apport-autoreport.timer",
    "snapd.service","snapd.socket","snapd.seeded.service","snapd.apparmor.service","snapd.autoimport.service",
    "snapd.core-fixup.service","snapd.recovery-chooser-trigger.service","snapd.snap-repair.service",
    "snapd.snap-repair.timer","snapd.system-shutdown.service","snapd.failure.service"};
static void local_policy(void){dir("/newroot/etc/systemd/system");for(size_t i=0;i<sizeof(masked)/sizeof(masked[0]);i++){char link[192];snprintf(link,sizeof(link),"/newroot/etc/systemd/system/%s",masked[i]);if(symlink("/dev/null",link)&&errno!=EEXIST)fail(link);}}
static void ipv4(struct sockaddr *p,const char *s){struct sockaddr_in a={.sin_family=AF_INET};if(inet_pton(AF_INET,s,&a.sin_addr)!=1)fail("IPv4");memcpy(p,&a,sizeof(a));}
static uint32_t le32(const unsigned char *p){return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
static int read_ext4_size(const char *dev,uint64_t *blocks_out,uint32_t *bs_out){
    int fd=open(dev,O_RDONLY|O_CLOEXEC);
    if(fd<0)return 0;
    unsigned char sb[384];
    ssize_t got=pread(fd,sb,sizeof(sb),1024);
    close(fd);
    if(got!=(ssize_t)sizeof(sb)||sb[56]!=0x53||sb[57]!=0xef)return 0;
    uint32_t log_bs=le32(sb+24);
    if(log_bs>6)return 0;
    uint32_t lo=le32(sb+4);
    uint32_t incompat=le32(sb+0x60);
    uint32_t hi=(incompat&0x80u)?le32(sb+0x150):0u;
    *blocks_out=((uint64_t)hi<<32)|(uint64_t)lo;
    *bs_out=1024u<<log_bs;
    return 1;
}
static int run_in_lower(const char *const argv[]){
    pid_t pid=fork();
    if(pid<0)return 125;
    if(pid==0){
        if(chroot("/lower")||chdir("/"))_exit(120);
        setenv("PATH","/usr/sbin:/sbin:/usr/bin:/bin",1);
        setenv("LC_ALL","C",1);
        execv(argv[0],(char *const *)argv);
        _exit(127);
    }
    int st=0;
    if(waitpid(pid,&st,0)!=pid)return 125;
    return WIFEXITED(st)?WEXITSTATUS(st):128+WTERMSIG(st);
}
static const char *pick_lower_tool(const char *a,const char *b){
    char p[128];
    snprintf(p,sizeof(p),"/lower%s",a);
    if(access(p,X_OK)==0)return a;
    snprintf(p,sizeof(p),"/lower%s",b);
    if(access(p,X_OK)==0)return b;
    return a;
}
static void premount_resize_upper(int poweroff_after){
    uint64_t before_blocks=0,after_blocks=0;uint32_t before_bs=0,after_bs=0;
    if(!read_ext4_size("/dev/vdb",&before_blocks,&before_bs)){
        fprintf(stderr,"CHRIX-STORAGE-RESIZE: ok=0 device=/dev/vdb fsck=127 resize=127 blocks=0 block_size=0 bytes=0 reason=not-ext4\n");
        if(poweroff_after){fflush(stderr);sync();reboot(RB_POWER_OFF);_exit(2);}
        return;
    }
    int m_dev=(mount("/dev","/lower/dev",NULL,MS_BIND,NULL)==0);
    int m_proc=(mount("/proc","/lower/proc",NULL,MS_BIND,NULL)==0);
    int m_sys=(mount("/sys","/lower/sys",NULL,MS_BIND,NULL)==0);
    const char *fsck_bin=pick_lower_tool("/sbin/e2fsck","/usr/sbin/e2fsck");
    const char *resize_bin=pick_lower_tool("/sbin/resize2fs","/usr/sbin/resize2fs");
    const char *const fsck_argv[]={fsck_bin,"-f","-y","/dev/vdb",NULL};
    const char *const resize_argv[]={resize_bin,"/dev/vdb",NULL};
    int fsck_rc=run_in_lower(fsck_argv);
    int resize_rc=127;
    if(fsck_rc<=3){
        resize_rc=run_in_lower(resize_argv);
        if(resize_rc!=0&&(fsck_rc==1||fsck_rc==2)){
            fsck_rc=run_in_lower(fsck_argv);
            if(fsck_rc<=3)resize_rc=run_in_lower(resize_argv);
        }
    }
    if(m_sys)(void)umount("/lower/sys");
    if(m_proc)(void)umount("/lower/proc");
    if(m_dev)(void)umount("/lower/dev");
    sync();
    int have_after=read_ext4_size("/dev/vdb",&after_blocks,&after_bs);
    unsigned long long bytes=have_after?(unsigned long long)after_blocks*(unsigned long long)after_bs:0ULL;
    int ok=(fsck_rc<=3&&resize_rc==0&&have_after)?1:0;
    fprintf(stderr,"CHRIX-STORAGE-RESIZE: ok=%d device=/dev/vdb fsck=%d resize=%d blocks=%llu block_size=%u bytes=%llu\n",
            ok,fsck_rc,resize_rc,(unsigned long long)after_blocks,after_bs,bytes);
    fflush(stderr);
    if(poweroff_after){
        sync();
        reboot(RB_POWER_OFF);
        _exit(ok?0:1);
    }
}
static int probe_merged_root(void){
    pid_t pid=fork();
    if(pid<0)return 0;
    if(pid==0){
        if(chroot("/newroot")||chdir("/"))_exit(120);
        execl("/bin/sh","sh","-c","exit 0",(char*)0);
        _exit(121);
    }
    int st=0;
    if(waitpid(pid,&st,0)!=pid)return 0;
    return WIFEXITED(st)&&WEXITSTATUS(st)==0;
}
int main(void){if(getpid()!=1)return 126;dir("/dev");mountfs("devtmpfs","/dev","devtmpfs",MS_NOSUID,NULL);int con=open("/dev/hvc0",O_RDWR);if(con<0)fail("guest console");for(int i=0;i<3;i++)if(dup2(con,i)<0)fail("dup");if(con>2)close(con);
    dir("/proc");dir("/sys");dir("/lower");dir("/data");dir("/newroot");mountfs("proc","/proc","proc",MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL);mountfs("sysfs","/sys","sysfs",MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL);
    char cmd[512]={0},slot[8]={0};FILE *fp=fopen("/proc/cmdline","r");if(!fp||!fgets(cmd,sizeof(cmd),fp))fail("cmdline");fclose(fp);
    int sysinit=0,early=0,rw=0,net=0,force_safe=0,force_discard=0,storage_resize=0,job=access("/job",R_OK)==0;
    for(char *s=strtok(cmd," \n");s;s=strtok(NULL," \n")){
        if(!strcmp(s,"chrix.init=systemd"))sysinit=1;
        if(!strcmp(s,"chrix.early-agent=1"))early=1;
        if(!strcmp(s,"chrix.net=ipv4"))net=1;
        if(!strcmp(s,"chrix.safe=1"))force_safe=1;
        if(!strcmp(s,"chrix.overlay=discard"))force_discard=1;
        if(!strcmp(s,"chrix.storage=resize"))storage_resize=1;
        if(!strcmp(s,"chrix.storage=resize-poweroff"))storage_resize=2;
        if(!strncmp(s,"chrix.share=",12)){const char *m=s+12;if(strncmp(m,"ro:",3)&&strncmp(m,"rw:",3))fail("share mode");const char *v=m+3;if(slot[0]||(!(strlen(v)==1&&*v>='a'&&*v<='z')&&strcmp(v,"host")))fail("share slot");strcpy(slot,v);rw=m[1]=='w';}}
    const char *lower_type="squashfs";
    if(mount("/dev/vda","/lower","squashfs",MS_RDONLY,NULL)!=0){
        if(mount("/dev/vda","/lower","erofs",MS_RDONLY,NULL)!=0)fail("/lower");
        lower_type="erofs";
    }
    if(storage_resize)premount_resize_upper(storage_resize==2);
    mountfs("/dev/vdb","/data","ext4",0,NULL);
    if(force_discard||access("/data/.chrix-discard",F_OK)==0){
        struct stat st;
        if(lstat("/data/upper",&st)==0){
            char dst[64];
            for(int n=1;n<1000;n++){snprintf(dst,sizeof(dst),"/data/discarded-%d",n);if(lstat(dst,&st)!=0&&errno==ENOENT)break;}
            if(rename("/data/upper",dst)==0)fprintf(stderr,"CHRIX-OVERLAY-DISCARDED archived=%s\n",dst);
        }
        unlink("/data/.chrix-discard");
    }
    dir("/data/upper");dir("/data/work");
    const char *safe_reason=NULL;
    if(force_safe)safe_reason="requested by chrix.safe=1";
    else if(mount("overlay","/newroot","overlay",0,"lowerdir=/lower,upperdir=/data/upper,workdir=/data/work")!=0)safe_reason="overlayfs mount failed on persistent upper";
    else if(!probe_merged_root()){safe_reason="pre-switch chroot /bin/sh health probe failed";umount("/newroot");}
    if(safe_reason){
        dir("/tmp");dir("/tmp/safe");mountfs("tmpfs","/tmp/safe","tmpfs",0,"mode=0755,size=32m");
        dir("/tmp/safe/upper");dir("/tmp/safe/work");
        mountfs("overlay","/newroot","overlay",0,"lowerdir=/lower,upperdir=/tmp/safe/upper,workdir=/tmp/safe/work");
        fprintf(stderr,"CHRIX-SAFE-MODE: %s\n",safe_reason);
    }
    dir("/newroot/usr/local/lib");dir("/newroot/usr/local/lib/chrix");copy("/agent","/newroot/usr/local/lib/chrix/agent",0755);copy("/supervise","/newroot/usr/local/lib/chrix/init",0755);copy("/service","/newroot/usr/local/lib/chrix/service",0755);
    if(access("/chrix-host",R_OK)==0){dir("/newroot/usr/local/bin");copy("/chrix-host","/newroot/usr/local/bin/chrix-host",0755);}
    if(access("/chrix-shm",R_OK)==0){dir("/newroot/usr/local/bin");copy("/chrix-shm","/newroot/usr/local/bin/chrix-shm",0755);}
    if(job)copy("/job","/newroot/usr/local/lib/chrix/job",0600);
    if(sysinit)local_policy();
    if(sysinit&&!safe_reason){dir("/newroot/etc/systemd/system/multi-user.target.wants");enable("chrix-agent");enable("chrix-services");}
    if(sysinit&&!safe_reason){dir("/newroot/etc/cloud");int disabled=open("/newroot/etc/cloud/cloud-init.disabled",O_CREAT|O_NOFOLLOW|O_CLOEXEC|O_WRONLY,0644);if(disabled<0)fail("local cloud policy");close(disabled);
        dir("/newroot/etc/systemd/system-generators");if(symlink("/dev/null","/newroot/etc/systemd/system-generators/cloud-init-generator")&&errno!=EEXIST)fail("local cloud generator policy");
        dir("/newroot/etc/systemd/system/console-setup.service.d");copy("/serial-console.conf","/newroot/etc/systemd/system/console-setup.service.d/chrix-console.conf",0644);}
    if(!safe_reason&&access("/data/upper/etc/fstab",F_OK)&&errno==ENOENT&&access("/newroot/etc/fstab",F_OK)==0){const char fstab[]="# Chrix mounts the base and ext4 upper before PID 1.\n";int fd=open("/newroot/etc/fstab",O_WRONLY|O_TRUNC|O_NOFOLLOW|O_CLOEXEC);if(fd>=0){(void)write(fd,fstab,sizeof(fstab)-1);close(fd);}}
    {struct stat st={0};int lrc=lstat("/newroot/etc/resolv.conf",&st);int manage=(lrc!=0&&errno==ENOENT)||(lrc==0&&S_ISLNK(st.st_mode));
        if(!manage&&lrc==0&&S_ISREG(st.st_mode)){FILE *rf=fopen("/newroot/etc/resolv.conf","r");if(rf){char line[64]={0};if(fgets(line,sizeof(line),rf)&&!strcmp(line,"# Chrix resolver\n"))manage=1;fclose(rf);}}
        if(manage){unlink("/newroot/etc/resolv.conf");int rfd=open("/newroot/etc/resolv.conf",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0644);if(rfd>=0){
            const char *txt=net?"# Chrix resolver\nnameserver 192.168.127.1\n":"# Chrix resolver\n";(void)write(rfd,txt,strlen(txt));close(rfd);}}}
    if(safe_reason){
        dir("/newroot/mnt");dir("/newroot/mnt/persist");dir("/newroot/mnt/old-upper");
        mountfs("/data","/newroot/mnt/persist",NULL,MS_MOVE,NULL);
        if(mount("/newroot/mnt/persist/upper","/newroot/mnt/old-upper",NULL,MS_BIND,NULL)==0)
            (void)mount(NULL,"/newroot/mnt/old-upper",NULL,MS_REMOUNT|MS_BIND|MS_RDONLY,NULL);
    }
    mountfs("/dev","/newroot/dev",NULL,MS_MOVE,NULL);mountfs("/proc","/newroot/proc",NULL,MS_MOVE,NULL);mountfs("/sys","/newroot/sys",NULL,MS_MOVE,NULL);if(chdir("/newroot")||chroot(".")||chdir("/"))fail("switch root");dir("/dev/pts");mountfs("devpts","/dev/pts","devpts",MS_NOSUID|MS_NOEXEC,"gid=5,mode=620,ptmxmode=666");dir("/run");mountfs("tmpfs","/run","tmpfs",MS_NOSUID|MS_NODEV,"mode=755,size=32m");dir("/dev/shm");mountfs("tmpfs","/dev/shm","tmpfs",MS_NOSUID|MS_NODEV,"mode=1777,size=32m");
    if(safe_reason){
        FILE *sf=fopen("/run/chrix-safe-mode","w");
        if(sf){fprintf(sf,"mode=safe\nreason=%s\nold_upper=/mnt/old-upper\npersist=/mnt/persist\n",safe_reason);fclose(sf);}
    }
    int sock=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);struct ifreq lo={.ifr_name="lo"};if(sock<0||ioctl(sock,SIOCGIFFLAGS,&lo))fail("guest lo flags");lo.ifr_flags|=IFF_UP;if(ioctl(sock,SIOCSIFFLAGS,&lo))fail("guest lo up");
    if(net){struct ifreq eth={.ifr_name="eth0"};if(ioctl(sock,SIOCGIFFLAGS,&eth))fail("guest eth0 flags");eth.ifr_flags|=IFF_UP;if(ioctl(sock,SIOCSIFFLAGS,&eth))fail("guest eth0 up");ipv4(&eth.ifr_addr,"192.168.127.2");if(ioctl(sock,SIOCSIFADDR,&eth))fail("guest IP");ipv4(&eth.ifr_netmask,"255.255.255.0");if(ioctl(sock,SIOCSIFNETMASK,&eth))fail("guest netmask");struct rtentry route={.rt_flags=RTF_UP|RTF_GATEWAY,.rt_dev="eth0"};ipv4(&route.rt_dst,"0.0.0.0");ipv4(&route.rt_genmask,"0.0.0.0");ipv4(&route.rt_gateway,"192.168.127.1");if(ioctl(sock,SIOCADDRT,&route))fail("guest route");}
    close(sock);if(slot[0]){char at[32];snprintf(at,sizeof(at),"/mnt/%s",slot);dir("/mnt");dir(at);mountfs("host",at,"9p",MS_NOSUID|MS_NODEV|MS_NOEXEC|(rw?0:MS_RDONLY),"trans=virtio,version=9p2000.L,cache=none");}
    setenv("PATH","/run/chrix/bin:/opt/chrix-node/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",1);setenv("HOME","/root",1);setenv("LC_ALL","C",1);fprintf(stderr,"CHRIX-AMD64-ROOT %s,ro + %s; init=%s\n",lower_type,safe_reason?"tmpfs-safe":"ext4,rw",(sysinit&&!safe_reason)?"systemd":job?"job":"chrix");
    if(sysinit&&!safe_reason){if(early){pid_t helper=fork();if(helper<0)fail("early agent");if(!helper){execl("/usr/local/lib/chrix/agent","chrix-early-agent",(char*)0);_exit(126);}if(job){pid_t w=fork();if(w<0)fail("diagnostic job");if(!w){execl("/bin/sh","sh","/usr/local/lib/chrix/job",(char*)0);_exit(126);}}}execl("/usr/lib/systemd/systemd","/sbin/init",(char*)0);}
    else if(job){int st=0;pid_t c=fork();if(c==0){execl("/bin/sh","sh","/usr/local/lib/chrix/job",(char*)0);_exit(126);}if(c<0||waitpid(c,&st,0)!=c)fail("wait");fprintf(stderr,"CHRIX-AMD64-JOB-EXIT=%d\n",WIFEXITED(st)?WEXITSTATUS(st):128+WTERMSIG(st));sync();reboot(RB_POWER_OFF);}
    else execl("/usr/local/lib/chrix/init","chrix-init",(char*)0);fail("guest init");}
