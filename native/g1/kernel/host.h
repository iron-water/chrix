/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef CHRIX_G1_HOST_H
#define CHRIX_G1_HOST_H
/* Private, build-time interface between the pinned kernel and its Windows test worker. */
#ifdef _MSC_VER
#define G1_WIN
#else
#define G1_WIN __attribute__((ms_abi))
#endif
struct g1_host_ops {
    unsigned long long (G1_WIN *clock)(unsigned);
    void (G1_WIN *write)(const void *, unsigned);
    unsigned (G1_WIN *read)(void *, unsigned);
    void (G1_WIN *idle)(long long);
    void (G1_WIN *entropy)(void *, unsigned);
    void (G1_WIN *halt)(int);
    void *(G1_WIN *switch_to_task)(void *, void *, int, int, void *);
    int (G1_WIN *block)(unsigned, unsigned, unsigned long long, void *, unsigned);
    unsigned long long disk_sizes[2];
    unsigned long long image_reserved;
    unsigned long long ram_size;
    const char *cmdline;
    const void *cpio;
    unsigned long long cpio_size;
};
#endif
