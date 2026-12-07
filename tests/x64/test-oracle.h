/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <string.h>

/* Only execute these assembler-built Linux reference cases, never guest code. Export the
   assembler's bytes between labels 1 and 2 along with the hardware result. */
#define TEST_CASE(insn) do { \
    uint64_t ax=a, cx=b, si=~b, cell=a, flags; \
    register uint64_t ten __asm__("r10")=a; \
    const unsigned char *code; unsigned len; \
    __asm__ volatile("pushq %[in]; popfq\n1: " insn "\n2: pushfq; popq %[f]; cld\n\t" \
        "leaq 1b(%%rip),%[code]; movl $(2b-1b),%[len]" \
        : [f]"=&r"(flags), [code]"=&r"(code), [len]"=&r"(len), \
          "+a"(ax), "+c"(cx), "+S"(si), "+r"(ten), "+m"(cell) \
        : [in]"r"(initial), "d"(&cell) : "cc", "memory"); \
    if(ax!=a || cx!=b || si!=~b || ten!=a || cell!=a) { \
        fputs("native TEST changed an operand: " insn "\n",stderr); return 1; \
    } \
    for(unsigned j=0;j<len;j++) fprintf(out,"%02x",code[j]); \
    fprintf(out," %016" PRIx64 " %016" PRIx64 " %03" PRIx64 " %03" PRIx64 "\n",a,b,initial,flags&~UINT64_C(0x10)); \
} while(0)

/* Every width: reg/reg, reg/mem, immediate/accumulator, immediate/reg, immediate/mem. */
#define WIDTH(s,src,acc,imm) \
    TEST_CASE("test" s " " src "," acc); TEST_CASE("test" s " " src ",(%%rdx)"); \
    TEST_CASE("test" s " $" imm "," acc); TEST_CASE("test" s " $" imm "," src); \
    TEST_CASE("test" s " $" imm ",(%%rdx)")

static int test_rows(FILE *out){
    const uint64_t pairs[][2]={
        {0,UINT64_MAX},{UINT64_MAX,UINT64_MAX},{UINT64_C(1)<<63,UINT64_MAX},
        {UINT64_C(0xffffffff00000000),UINT64_C(0x00000000ffffffff)},
        {UINT64_C(0x0123456780008080),UINT64_C(0xfedcba9880008180)},
        {UINT64_C(0xfedcba9876540381),UINT64_C(0x0123456789ab8103)},
        {UINT64_C(0x800180018001007e),UINT64_C(0x7e007e007e00ff81)},{3,3}
    };
    for(unsigned i=0;i<sizeof pairs/sizeof *pairs;i++){
        uint64_t a=pairs[i][0], b=pairs[i][1], initial=i&1?0xed7:0x202;
        WIDTH("b","%%cl","%%al","0x81"); WIDTH("w","%%cx","%%ax","0x8180");
        WIDTH("l","%%ecx","%%eax","0x80000081"); WIDTH("q","%%rcx","%%rax","-2147483519");
        TEST_CASE("testb %%r10b,%%r10b"); /* Ubuntu loader at ELF +0x24095 */
        TEST_CASE("testb %%r10b,%%cl"); TEST_CASE("testb %%cl,%%r10b");
        TEST_CASE("testb %%ah,%%cl"); TEST_CASE("testb %%cl,%%ah");
        TEST_CASE("testb %%sil,%%al"); TEST_CASE("testb %%r10b,(%%rdx)");
        TEST_CASE(".byte 0x66; testb %%cl,%%al"); TEST_CASE(".byte 0x66; testq %%rcx,%%rax");
        TEST_CASE("testq $0x7fffffff,%%rax");
    }
    return ferror(out)!=0;
}

/* Keep the original 512-line stdout identical. The existing runner puts this executable
   next to oracle.tsv; keep its additional vectors in the same evidence directory. */
static int test_oracle(const char *exe){
    char path[strlen(exe)+sizeof ".test.tsv"]; snprintf(path,sizeof path,"%s.test.tsv",exe);
    FILE *out=fopen(path,"w"); if(!out){perror(path);return 1;}
    int rc=test_rows(out); return fclose(out)!=0 || rc;
}
