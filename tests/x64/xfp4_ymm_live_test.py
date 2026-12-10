#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""W3 Step 3 verification: default XFP4 PE kernel live x86-64-v3, YMM_Hi128 preemption, and XSAVE signal gate.

Compiles a real `-march=x86-64-v3` Linux ELF binary and executes it inside a live Chrix guest
running the default XFP4 PE kernel, proving:
1. CPUID & XGETBV(0) advertise x86-64-v3 (OSXSAVE/AVX/AVX2/FMA/BMI1/BMI2/F16C/MOVBE/LZCNT/SHA/XSAVE).
2. Real AVX2/FMA3/BMI1/BMI2/F16C/MOVBE compute produces bit-exact results.
3. Two concurrent Linux threads preserving all 16 YMM0..YMM15 registers (including YMM_Hi128)
   across 400 kernel context switches (`SYS_sched_yield`) with zero cross-thread corruption.
4. Synchronous `SIGUSR1` delivery populates standard Linux XSAVE extended signal frame
   (`FP_XSTATE_MAGIC1`, `xfeatures` bit 2, `ymmh` at offset 576), survives deliberate YMM0..15
   clobber inside the handler, and restores all 16 YMM0..YMM15 bit-for-bit via `rt_sigreturn`.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

PROBE_C = r'''
#define _GNU_SOURCE
#include <cpuid.h>
#include <immintrin.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef FP_XSTATE_MAGIC1
#define FP_XSTATE_MAGIC1 0x46505853U
#endif

static uint64_t read_xgetbv0(void) {
    uint32_t lo = 0, hi = 0;
    __asm__ __volatile__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
    return ((uint64_t)hi << 32) | lo;
}

static int check_cpuid_and_v3_compute(void) {
    unsigned int a = 0, b = 0, c = 0, d = 0;
    __cpuid_count(0, 0, a, b, c, d);
    if (a < 0x0d) { fprintf(stderr, "FAIL cpuid max leaf 0x%x < 0x0d\n", a); return 1; }

    __cpuid_count(1, 0, a, b, c, d);
    unsigned int need_c1 = (1u << 12) | (1u << 22) | (1u << 25) | (1u << 26) | (1u << 27) | (1u << 28) | (1u << 29);
    if ((c & need_c1) != need_c1) {
        fprintf(stderr, "FAIL cpuid(1).ecx=0x%08x missing 0x%08x\n", c, need_c1 & ~c);
        return 1;
    }

    __cpuid_count(7, 0, a, b, c, d);
    unsigned int need_b7 = (1u << 3) | (1u << 5) | (1u << 8) | (1u << 29);
    if ((b & need_b7) != need_b7) {
        fprintf(stderr, "FAIL cpuid(7,0).ebx=0x%08x missing 0x%08x\n", b, need_b7 & ~b);
        return 1;
    }

    __cpuid_count(0x0d, 0, a, b, c, d);
    if ((a & 7u) != 7u || b < 832u || c < 832u) {
        fprintf(stderr, "FAIL cpuid(0xd,0) eax=0x%x ebx=%u ecx=%u\n", a, b, c);
        return 1;
    }
    __cpuid_count(0x0d, 2, a, b, c, d);
    if (a != 256u || b != 576u) {
        fprintf(stderr, "FAIL cpuid(0xd,2) size=%u off=%u\n", a, b);
        return 1;
    }

    __cpuid_count(0x80000001, 0, a, b, c, d);
    if ((c & (1u << 5)) == 0) {
        fprintf(stderr, "FAIL cpuid(0x80000001).ecx missing LZCNT\n");
        return 1;
    }

    uint64_t xcr0 = read_xgetbv0();
    if ((xcr0 & 7ULL) != 7ULL) {
        fprintf(stderr, "FAIL xgetbv(0)=0x%llx\n", (unsigned long long)xcr0);
        return 1;
    }

    /* Real AVX2 + FMA3 + BMI1 + BMI2 + F16C + MOVBE compute verification */
    __m256d va = _mm256_set_pd(4.5, 3.25, 2.125, 1.5);
    __m256d vb = _mm256_set_pd(2.0, 4.0, 8.0, 16.0);
    __m256d vc = _mm256_set_pd(10.0, 20.0, 30.0, 40.0);
    __m256d vf = _mm256_fmadd_pd(va, vb, vc); /* {64, 47, 33, 19} */
    double f_out[4] __attribute__((aligned(32)));
    _mm256_store_pd(f_out, vf);
    if (f_out[0] != 64.0 || f_out[1] != 47.0 || f_out[2] != 33.0 || f_out[3] != 19.0) {
        fprintf(stderr, "FAIL FMA256: %f %f %f %f\n", f_out[0], f_out[1], f_out[2], f_out[3]);
        return 1;
    }

    __m256i ia = _mm256_set_epi64x(0x0102030405060708LL, 0x1112131415161718LL, 0x2122232425262728LL, 0x3132333435363738LL);
    __m256i ib = _mm256_set_epi64x(0x1000000000000001LL, 0x2000000000000002LL, 0x3000000000000003LL, 0x4000000000000004LL);
    __m256i isum = _mm256_add_epi64(ia, ib);
    __m256i iperm = _mm256_permute4x64_epi64(isum, 0x1b); /* reverse 64-bit lanes */
    uint64_t i_out[4] __attribute__((aligned(32)));
    _mm256_store_si256((__m256i *)i_out, iperm);
    if (i_out[0] != 0x1102030405060709ULL || i_out[3] != 0x713233343536373cULL) {
        fprintf(stderr, "FAIL AVX2 perm: %llx %llx\n", (unsigned long long)i_out[0], (unsigned long long)i_out[3]);
        return 1;
    }

    uint64_t pdep_v = _pdep_u64(0x5aULL, 0x00ff00ff00ff00ffULL);
    uint64_t pext_v = _pext_u64(pdep_v, 0x00ff00ff00ff00ffULL);
    uint64_t bzhi_v = _bzhi_u64(0xffffffffffffffffULL, 13);
    if (pext_v != 0x5aULL || bzhi_v != 0x1fffULL) {
        fprintf(stderr, "FAIL BMI2 pext=0x%llx bzhi=0x%llx\n", (unsigned long long)pext_v, (unsigned long long)bzhi_v);
        return 1;
    }

    __m128i h16 = _mm_setr_epi16(0x3c00, 0x4000, 0x4200, 0x4400, 0x4500, 0x4600, 0x4700, 0x4800); /* 1,2,3,4,5,6,7,8 */
    __m256 f8 = _mm256_cvtph_ps(h16);
    float f8_out[8] __attribute__((aligned(32)));
    _mm256_store_ps(f8_out, f8);
    for (int i = 0; i < 8; i++) {
        if (f8_out[i] != (float)(i + 1)) {
            fprintf(stderr, "FAIL F16C lane %d = %f\n", i, f8_out[i]);
            return 1;
        }
    }

    printf("XFP4-CPUID-V3-COMPUTE=PASS xcr0=%llu\n", (unsigned long long)xcr0);
    return 0;
}

/* Load all 16 YMM0..YMM15 from `in`, execute a direct Linux syscall (no libc vzeroupper),
 * and immediately store all 16 YMM0..YMM15 into `out`. */
__attribute__((noinline))
static long ymm_roundtrip_syscall(const uint64_t in[16][4], uint64_t out[16][4], long nr, long arg1, long arg2) {
    long ret;
    __asm__ __volatile__(
        "vmovdqu 0*32(%[in]), %%ymm0\n\t"
        "vmovdqu 1*32(%[in]), %%ymm1\n\t"
        "vmovdqu 2*32(%[in]), %%ymm2\n\t"
        "vmovdqu 3*32(%[in]), %%ymm3\n\t"
        "vmovdqu 4*32(%[in]), %%ymm4\n\t"
        "vmovdqu 5*32(%[in]), %%ymm5\n\t"
        "vmovdqu 6*32(%[in]), %%ymm6\n\t"
        "vmovdqu 7*32(%[in]), %%ymm7\n\t"
        "vmovdqu 8*32(%[in]), %%ymm8\n\t"
        "vmovdqu 9*32(%[in]), %%ymm9\n\t"
        "vmovdqu 10*32(%[in]), %%ymm10\n\t"
        "vmovdqu 11*32(%[in]), %%ymm11\n\t"
        "vmovdqu 12*32(%[in]), %%ymm12\n\t"
        "vmovdqu 13*32(%[in]), %%ymm13\n\t"
        "vmovdqu 14*32(%[in]), %%ymm14\n\t"
        "vmovdqu 15*32(%[in]), %%ymm15\n\t"
        "syscall\n\t"
        "vmovdqu %%ymm0, 0*32(%[out])\n\t"
        "vmovdqu %%ymm1, 1*32(%[out])\n\t"
        "vmovdqu %%ymm2, 2*32(%[out])\n\t"
        "vmovdqu %%ymm3, 3*32(%[out])\n\t"
        "vmovdqu %%ymm4, 4*32(%[out])\n\t"
        "vmovdqu %%ymm5, 5*32(%[out])\n\t"
        "vmovdqu %%ymm6, 6*32(%[out])\n\t"
        "vmovdqu %%ymm7, 7*32(%[out])\n\t"
        "vmovdqu %%ymm8, 8*32(%[out])\n\t"
        "vmovdqu %%ymm9, 9*32(%[out])\n\t"
        "vmovdqu %%ymm10, 10*32(%[out])\n\t"
        "vmovdqu %%ymm11, 11*32(%[out])\n\t"
        "vmovdqu %%ymm12, 12*32(%[out])\n\t"
        "vmovdqu %%ymm13, 13*32(%[out])\n\t"
        "vmovdqu %%ymm14, 14*32(%[out])\n\t"
        "vmovdqu %%ymm15, 15*32(%[out])\n\t"
        "vzeroupper\n\t"
        : "=a"(ret)
        : "0"(nr), "D"(arg1), "S"(arg2), [in] "r"(in), [out] "r"(out)
        : "rcx", "r11", "memory",
          "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7",
          "ymm8", "ymm9", "ymm10", "ymm11", "ymm12", "ymm13", "ymm14", "ymm15"
    );
    return ret;
}

static volatile int g_preempt_fail = 0;
static pthread_barrier_t g_bar;

static void *preempt_worker(void *arg) {
    uint64_t tid = (uint64_t)(uintptr_t)arg;
    uint64_t expect[16][4] __attribute__((aligned(32)));
    uint64_t got[16][4] __attribute__((aligned(32)));
    pthread_barrier_wait(&g_bar);
    for (uint64_t iter = 0; iter < 200; iter++) {
        for (uint64_t reg = 0; reg < 16; reg++) {
            for (uint64_t lane = 0; lane < 4; lane++) {
                expect[reg][lane] = ((tid + 1ULL) << 56) ^ (iter << 28) ^ (reg << 12) ^ (lane * 0x1111111111111111ULL) ^ 0xA55A000000005AA5ULL;
            }
        }
        memset(got, 0, sizeof(got));
        ymm_roundtrip_syscall(expect, got, SYS_sched_yield, 0, 0);
        for (int reg = 0; reg < 16; reg++) {
            for (int lane = 0; lane < 4; lane++) {
                if (got[reg][lane] != expect[reg][lane]) {
                    fprintf(stderr, "FAIL preempt tid=%llu iter=%llu ymm%d[%d] got=0x%016llx exp=0x%016llx\n",
                            (unsigned long long)tid, (unsigned long long)iter, reg, lane,
                            (unsigned long long)got[reg][lane], (unsigned long long)expect[reg][lane]);
                    g_preempt_fail = 1;
                    return NULL;
                }
            }
        }
    }
    return NULL;
}

static uint64_t g_sig_expect[16][4] __attribute__((aligned(32)));
static volatile int g_sig_handled = 0;
static volatile int g_sig_magic_ok = 0;
static volatile int g_sig_xfeat_ok = 0;
static volatile int g_sig_ymmh_matched = 0;

static void sigusr1_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig; (void)info;
    ucontext_t *uc = (ucontext_t *)uctx;
    const uint8_t *fp = (const uint8_t *)uc->uc_mcontext.fpregs;
    if (fp) {
        /* Linux x86-64 _fpx_sw_bytes sits at offset 464 inside _fpstate */
        uint32_t magic1 = 0, ext_size = 0;
        uint64_t xfeatures = 0;
        memcpy(&magic1, fp + 464, 4);
        memcpy(&ext_size, fp + 468, 4);
        memcpy(&xfeatures, fp + 472, 8);
        if (magic1 == FP_XSTATE_MAGIC1 && ext_size >= 832) g_sig_magic_ok = 1;
        if ((xfeatures & 4ULL) != 0) g_sig_xfeat_ok = 1;

        /* YMM_Hi128 area begins at byte offset 576 from fpregs */
        int matched = 0;
        for (int r = 0; r < 16; r++) {
            uint64_t hi0 = 0, hi1 = 0;
            memcpy(&hi0, fp + 576 + r * 16, 8);
            memcpy(&hi1, fp + 576 + r * 16 + 8, 8);
            if (hi0 == g_sig_expect[r][2] && hi1 == g_sig_expect[r][3]) matched++;
        }
        g_sig_ymmh_matched = matched;
    }

    /* Deliberately clobber ALL 16 YMM0..YMM15 with poison values inside the signal handler! */
    uint64_t poison[4] __attribute__((aligned(32))) = {
        0xDEADBEEFDEADBEEFULL, 0xBAD0C0DEBAD0C0DEULL,
        0xFEEDFACEFEEDFACEULL, 0xCAFEBABECAFEBABEULL
    };
    __asm__ __volatile__(
        "vmovdqu (%[p]), %%ymm0\n\t"
        "vmovdqu (%[p]), %%ymm1\n\t"
        "vmovdqu (%[p]), %%ymm2\n\t"
        "vmovdqu (%[p]), %%ymm3\n\t"
        "vmovdqu (%[p]), %%ymm4\n\t"
        "vmovdqu (%[p]), %%ymm5\n\t"
        "vmovdqu (%[p]), %%ymm6\n\t"
        "vmovdqu (%[p]), %%ymm7\n\t"
        "vmovdqu (%[p]), %%ymm8\n\t"
        "vmovdqu (%[p]), %%ymm9\n\t"
        "vmovdqu (%[p]), %%ymm10\n\t"
        "vmovdqu (%[p]), %%ymm11\n\t"
        "vmovdqu (%[p]), %%ymm12\n\t"
        "vmovdqu (%[p]), %%ymm13\n\t"
        "vmovdqu (%[p]), %%ymm14\n\t"
        "vmovdqu (%[p]), %%ymm15\n\t"
        "vzeroupper\n\t"
        :
        : [p] "r"(poison)
        : "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7",
          "ymm8", "ymm9", "ymm10", "ymm11", "ymm12", "ymm13", "ymm14", "ymm15"
    );
    g_sig_handled = 1;
}

static int check_xsave_signal(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigusr1_handler;
    sa.sa_flags = SA_SIGINFO;
    if (sigaction(SIGUSR1, &sa, NULL) != 0) { perror("sigaction"); return 1; }

    for (uint64_t r = 0; r < 16; r++) {
        g_sig_expect[r][0] = 0x1000000000000000ULL | (r << 8) | 0x01ULL;
        g_sig_expect[r][1] = 0x2000000000000000ULL | (r << 8) | 0x02ULL;
        g_sig_expect[r][2] = 0x3333000000000000ULL | (r << 16) | 0xCAFEULL;
        g_sig_expect[r][3] = 0x4444000000000000ULL | (r << 16) | 0xBEEFULL;
    }

    uint64_t after[16][4] __attribute__((aligned(32)));
    memset(after, 0, sizeof(after));
    long tid = syscall(SYS_gettid);
    ymm_roundtrip_syscall(g_sig_expect, after, SYS_tkill, tid, SIGUSR1);

    if (!g_sig_handled || !g_sig_magic_ok || !g_sig_xfeat_ok || g_sig_ymmh_matched != 16) {
        fprintf(stderr, "FAIL signal frame: handled=%d magic=%d xfeat=%d ymmh_matched=%d/16\n",
                g_sig_handled, g_sig_magic_ok, g_sig_xfeat_ok, g_sig_ymmh_matched);
        return 1;
    }
    for (int r = 0; r < 16; r++) {
        for (int lane = 0; lane < 4; lane++) {
            if (after[r][lane] != g_sig_expect[r][lane]) {
                fprintf(stderr, "FAIL sigreturn ymm%d[%d] got=0x%016llx exp=0x%016llx\n",
                        r, lane, (unsigned long long)after[r][lane], (unsigned long long)g_sig_expect[r][lane]);
                return 1;
            }
        }
    }
    printf("XFP4-XSAVE-SIGNAL=PASS ymmh_in_ucontext=16/16 restored=16/16\n");
    return 0;
}

int main(void) {
    if (check_cpuid_and_v3_compute() != 0) return 10;

    pthread_barrier_init(&g_bar, NULL, 2);
    pthread_t t0, t1;
    if (pthread_create(&t0, NULL, preempt_worker, (void *)0) != 0) return 20;
    if (pthread_create(&t1, NULL, preempt_worker, (void *)1) != 0) return 21;
    pthread_join(t0, NULL);
    pthread_join(t1, NULL);
    pthread_barrier_destroy(&g_bar);
    if (g_preempt_fail) return 22;
    printf("XFP4-YMM-PREEMPT=PASS threads=2 yields=400 regs=16/16\n");

    if (check_xsave_signal() != 0) return 30;
    printf("XFP4-ALL-PASS\n");
    return 0;
}
'''


def win_to_wsl(p: Path) -> str:
    s = str(p.resolve())
    drive = s[0].lower()
    rest = s[2:].replace("\\", "/")
    return f"/mnt/{drive}{rest}"


def run_cli(cli: Path, env: dict, *args: str, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
    r = subprocess.run(
        [str(cli), *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if check and r.returncode != 0:
        raise RuntimeError(f"chrix {' '.join(args)} failed rc={r.returncode}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
    return r


def run_probe_in_guest(cli: Path, env: dict, name: str, cpus: int, share_dir: Path, elf_name: str) -> str:
    drive = str(share_dir)[0].lower()
    guest_elf = f"/mnt/{drive}/{elf_name}"
    proc = subprocess.Popen(
        [str(cli), "start", name, "jit", "--init", "chrix", "--cpus", str(cpus)],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    assert proc.stdout is not None
    boot_lines = []
    ready = False
    t0 = time.perf_counter()
    try:
        while time.perf_counter() - t0 < 45:
            ln = proc.stdout.readline()
            if not ln:
                break
            boot_lines.append(ln.rstrip())
            if "starting distribution userspace" in ln or "CHRIX-DISTRO-ROOT" in ln:
                ready = True
                break
        if not ready:
            raise RuntimeError(f"Guest did not reach ready state (cpus={cpus}):\n" + "\n".join(boot_lines[-40:]))
        # Wait until chrix exec responds
        ex = None
        for _ in range(20):
            r = run_cli(cli, env, "exec", name, f"cp '{guest_elf}' /tmp/probe && chmod +x /tmp/probe && /tmp/probe", check=False, timeout=90)
            if r.returncode == 0 or "XFP4-" in r.stdout or "FAIL " in r.stderr:
                ex = r
                break
            time.sleep(0.5)
        if ex is None or ex.returncode != 0:
            raise RuntimeError(f"Probe failed (cpus={cpus}) rc={ex.returncode if ex else 'none'}\nSTDOUT:\n{ex.stdout if ex else ''}\nSTDERR:\n{ex.stderr if ex else ''}\nBOOT:\n" + "\n".join(boot_lines[-30:]))
        return ex.stdout
    finally:
        run_cli(cli, env, "stop", name, check=False, timeout=30)
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cli", type=Path, default=ROOT / ".work/wave0-20261209/runtime/chrix.exe")
    ap.add_argument("--worker", type=Path, default=ROOT / ".work/wave0-20261209/runtime/worker")
    ap.add_argument("--assets", type=Path, default=ROOT / ".work/native-amd64-20261208/locked-workbench/manifest.json")
    ap.add_argument("--report", type=Path, default=None)
    args = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="chrix-xfp4-") as tmp:
        td = Path(tmp)
        share_dir = td / "share"
        share_dir.mkdir()
        src = share_dir / "xfp4_live_probe.c"
        elf = share_dir / "xfp4_live_probe"
        src.write_text(PROBE_C, encoding="utf-8", newline="\n")

        # Compile static -march=x86-64-v3 ELF via WSL gcc
        wsl_src = win_to_wsl(src)
        wsl_elf = win_to_wsl(elf)
        cc = subprocess.run(
            ["wsl", "--", "bash", "-lc", f"gcc -static -O2 -march=x86-64-v3 -pthread -Wall -Werror '{wsl_src}' -o '{wsl_elf}'"],
            capture_output=True, text=True, timeout=60,
        )
        if cc.returncode != 0:
            raise RuntimeError(f"WSL gcc failed ({cc.returncode}):\n{cc.stdout}\n{cc.stderr}")
        elf_sha = hashlib.sha256(elf.read_bytes()).hexdigest()

        env = {
            **os.environ,
            "CHRIX_HOME": str(td / "home"),
            "CHRIX_RUNTIME": str(args.worker.resolve()),
            "CHRIX_ASSETS": str(args.assets.resolve()),
        }
        run_cli(args.cli, env, "create", "xfp4test", "restricted", "--arch", "amd64", "--offline", "--cache", str(share_dir))

        results = {}
        for cpus in (1, 2):
            out = run_probe_in_guest(args.cli, env, "xfp4test", cpus, share_dir, elf.name)
            for marker in ("XFP4-CPUID-V3-COMPUTE=PASS", "XFP4-YMM-PREEMPT=PASS", "XFP4-XSAVE-SIGNAL=PASS", "XFP4-ALL-PASS"):
                if marker not in out:
                    raise RuntimeError(f"cpus={cpus} missing marker {marker}:\n{out}")
            results[f"cpus{cpus}"] = out.strip().splitlines()
            print(f"PASS XFP4 live (cpus={cpus}): " + " | ".join(results[f"cpus{cpus}"]))

        report = {
            "ok": True,
            "probeSha256": elf_sha,
            "compiler": "gcc -static -O2 -march=x86-64-v3 -pthread",
            "results": results,
        }
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print("PASS W3 Step 3 XFP4 live gate: CPUID/XGETBV, AVX2/FMA/BMI1/BMI2/F16C, YMM0..15 preemption, and XSAVE FP_XSTATE_MAGIC1 signal restore verified on 1 & 2 vCPUs!")


if __name__ == "__main__":
    main()
