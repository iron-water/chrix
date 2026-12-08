; SPDX-License-Identifier: GPL-2.0-or-later
; Win64 original managed stack. R9 points only at a fixed owned staging array.
; CALL targets have a checked index and fixed stride in read-only .text. Guest
; registers never participate in a host address or control-flow calculation.
g5_math_vec PROC FRAME
 push rdi
 .pushreg rdi
 sub rsp,592
 .allocstack 592
 .endprolog
 xor eax,eax
 cmp ecx,count_s
 jae vec_end
 cmp r8d,128
 jne vec_end
 test rdx,rdx
 jz vec_end
 mov r9,rdx
 lea r11,tab_s
 mov ecx,ecx
 shl rcx,4
 add r11,rcx
 fxsave64 [rsp+32]
 fninit
 mov eax,[r9+84]
 and eax,0e040h
 or eax,01f80h
 mov [rsp+576],eax
 ldmxcsr [rsp+576]
 lea rdi,[rsp+544]
 movdqu xmm0,[r9+112]
 movdqa [rdi],xmm0
 movdqu xmm1,[r9]
 movdqu xmm2,[r9+16]
 movdqu xmm0,[r9+32]
 movq mm1,qword ptr [r9+64]
 movq mm2,qword ptr [r9+72]
 mov rax,[r9+88]
 mov rcx,[r9+48]
 mov rdx,[r9+56]
 call r11
 pushfq
 pop r10
 mov [r9+80],r10d
 stmxcsr [r9+84]
 mov [r9+48],rcx
 mov [r9+56],rdx
 movdqu [r9],xmm1
 movdqu [r9+16],xmm2
 movdqu [r9+32],xmm0
 movq qword ptr [r9+64],mm1
 movq qword ptr [r9+72],mm2
 sfence
 movdqa xmm0,[rdi]
 movdqu [r9+112],xmm0
 fxrstor64 [rsp+32]
 mov eax,1
vec_end:
 add rsp,592
 pop rdi
 ret
g5_math_vec ENDP

g5_math_x87 PROC FRAME
 push rdi
 .pushreg rdi
 push rsi
 .pushreg rsi
 sub rsp,1064
 .allocstack 1064
 .endprolog
 xor eax,eax
 cmp ecx,count_x
 jae x87_end
 cmp r8d,656
 jne x87_end
 test rdx,rdx
 jz x87_end
 mov r9,rdx
 lea r11,tab_x
 mov ecx,ecx
 shl rcx,4
 add r11,rcx
 fxsave64 [rsp+32]
 lea rdi,[rsp+544]
 mov rsi,r9
 mov ecx,64
 rep movsq
 ; The guest cannot install a reserved MXCSR or a host pointer. SSE is not
 ; part of this leaf; clear its inputs unconditionally before FXRSTOR.
 mov dword ptr [rsp+568],01f80h
 fxrstor64 [rsp+544]
 lea rdi,[r9+512]
 mov eax,[r9+640]
 and eax,08d5h
 or eax,0202h
 push rax
 popfq
 mov rax,[r9+648]
 call r11
 mov [r9+648],rax
 pushfq
 pop rax
 mov [r9+640],eax
 ; No waiting x87 instruction between the operation and saving/restoring its
 ; state. Guest unmasked x87 exceptions remain deferred in the guest FSW.
 fxsave64 [rsp+544]
 fxrstor64 [rsp+32]
 ; Return only guest arithmetic state. In particular do NOT copy native
 ; FIP, FDP, FOP, unused MXCSR slots, or any host XMM register to the guest.
 mov eax,[rsp+544]
 mov [r9],eax
 mov al,[rsp+548]
 mov [r9+4],al
 lea rsi,[rsp+576]
 lea rdi,[r9+32]
 mov ecx,16
 rep movsq
 mov eax,1
x87_end:
 add rsp,1064
 pop rsi
 pop rdi
 ret
g5_math_x87 ENDP
