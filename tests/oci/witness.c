/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Trusted, static OCI init. All mount operations are confined to the disposable Linux guest. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <unistd.h>
int main(void) {
    char process_ns[96]={0}, mount_ns[96]={0};
    if (getpid()!=1 || readlink("/proc/self/ns/pid",process_ns,sizeof(process_ns)-1)<0 ||
        readlink("/proc/self/ns/mnt",mount_ns,sizeof(mount_ns)-1)<0) return 80;
    if (mount("chrix-oci-witness","/proof","tmpfs",MS_NOSUID|MS_NODEV,"size=65536")) { perror("test tmpfs");return 81; }
    int fd=open("/proof/only-in-child",O_CREAT|O_EXCL|O_WRONLY,0600);
    if(fd<0 || write(fd,"37",2)!=2 || fsync(fd) || close(fd))return 82;
    printf("DKR1 CHILD pid=1 pidns=%s mntns=%s marker=37\n",process_ns,mount_ns);
    return 37; /* The private mount is intentionally left for namespace teardown. */
}
