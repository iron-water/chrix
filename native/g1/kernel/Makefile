# SPDX-License-Identifier: GPL-2.0-only
# Platform overlay for unkernel's software MMU/AArch64 userspace port. Kernel C stays LP64/SysV.
KBUILD_DEFCONFIG := kw_defconfig
UTS_MACHINE := aarch64
KCFLAGS += -mno-red-zone -mcmodel=small -fno-pie -ffreestanding -fno-builtin
core-y += arch/wasm/kernel/ arch/wasm/mm/
libs-y += arch/wasm/lib/ $(KWEMU)
