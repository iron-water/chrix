# Native vCPU state ownership (prerequisite, **not** a multi-vCPU guest)

The public `kw_cpu` prefix belongs to the kernel. The fixed upstream ABI allocates `KW_CPU_SIZE` aligned bytes per CPU and reserves the remaining bytes for the execution adapter. Chrix now stores its address-space/reservation epochs, allowed guest instruction features and last stopped guest PC in that allocation. The installed native yield callback is shared code; mutable vCPU state is not shared between CPU objects. This change does not add a new host pointer to the handoff packet.

On an x86-64 Linux builder with `cc`, pthreads and the already pinned upstream headers:

```sh
mkdir -p .work/smp-check
cc -std=gnu11 -O2 -pthread -Wall -Wextra -Wno-misleading-indentation -Werror \
  -I"$PINNED_UNKERNEL/include" native/g2/bridge/adapter.c tests/smp/adapter-state.c \
  -o .work/smp-check/adapter-state
.work/smp-check/adapter-state
```

Two native threads interleave 8,192 checked handoffs through the actual adapter with opposite feature masks and independent address-space state. Repeating a host reset on one CPU must not change the other's state. Both allocations have end guards. A kernel built with the new adapter must also boot a real single-vCPU guest; this probe cannot establish that by itself.

Still required before advertising more than one guest CPU: a per-thread Windows shim/Fiber handoff, kernel secondary bring-up/IPIs, synchronization of shared memory and code invalidation across vCPUs, device ownership and real Linux parallel workload tests. No `--cpus 2` switch is published based on a native adapter test alone.
