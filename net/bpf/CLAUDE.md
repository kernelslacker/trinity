# net/bpf/ — BPF / eBPF Program Generation

## Files

| File | Role |
|---|---|
| bpf.c | Classic BPF (`struct sock_filter`) generator for socket filters (`SO_ATTACH_FILTER`) and seccomp; builds instruction sequences, invokes the disassembler at high verbosity. |
| disasm.c | Classic BPF disassembler (`bpf_disasm_all`), used only for debug logging of what `bpf.c` generated. |
| ebpf.c | The eBPF program generator's entry point: picks one of three tiers and fills the caller's instruction buffer. |
| ebpf-tier1.c | Tier 1 (valid): programs the verifier should accept, and the helper-call and map-value-deref emitters tier 2 reuses. |
| ebpf-tier2.c | Tier 2 (boundary): structurally valid programs that push verifier limits, one random sub-strategy per program. |
| ebpf-tier3.c | Tier 3 (chaos): random corruption with no attempt at validity. |
| ebpf-helpers.c | Helper descriptor tables and the picker, shared by tiers 1 and 2. |
| ebpf-regs.c | Register liveness helpers and the stack-offset picker, shared by tiers 1 and 2. |
| ebpf-map-fd.c | Map-fd substitution and the `LD_MAP_FD` prologue emitter. |
| xdp-umem-track.c | Table of the UMEM mappings XDP sockets own, by fd: `net/proto/xdp.c` records one at setup and `xdp_umem_release()` unmaps it when the fd goes (`USE_XDP`). |

## Key invariants
- **Two generators, no shared code.** Classic BPF (bpf.c, cBPF) targets socket filters/seccomp; eBPF (the `ebpf*.c` cluster) targets `BPF_PROG_LOAD` and is tiered to separately stress the verifier's acceptance and rejection paths. Each side has its own private header: `internal.h` is included only by `bpf.c` and `disasm.c`, `ebpf-internal.h` only by the eBPF cluster and `tests/bpf_gen_test.c`.
- **eBPF tiering is deliberate** — valid-program synthesis, boundary synthesis, and pure chaos are one generator split one tier per TU; the "is this still verifier-valid" logic and the "deliberately break this" logic are siblings behind the same internal header, sharing the liveness, helper-descriptor and map-fd machinery.
- **A seccomp filter installs, and the child lives with it.** `bpf_gen_seccomp()` ends every program on the RET `bpf_check_classic()` demands, and every RET it writes allows but the one behind a syscall-number match, whose action `seccomp_match_action()` draws: ALLOW seven times in eight, KILL_THREAD, KILL_PROCESS or TRAP one time in 256, otherwise LOG, TRACE, ERRNO with a nonzero errno, or USER_NOTIF. A filter stays on the child for good and filters stack, so one that refused every call would leave the child fuzzing nothing. USER_NOTIF goes only into a program for a filter with no listener (`notify`): one installed with NEW_LISTENER would park the child on its own listener, and `seccomp()`'s `.vet_final` refuses a NEW_LISTENER the program was not built for. With no tracer or listener attached, TRACE and USER_NOTIF fail the call with ENOSYS. Once a filter has installed, its post handler (`seccomp()`'s or `prctl(PR_SET_SECCOMP)`'s) sets `seccomp_own_filter`, which keeps the child's answers out of what the fleet shares: `deactivate_enosys()` retires nothing on its ENOSYS, and it sends no ioctl EFAULT probe. `tests/bpf_gen_test.c` holds the programs and the flag to that.
- **A program draws its stack offsets from one frame.** `reg_init()` picks `reg_state.stack_size` once: 512 bytes, or one program in four on x86-64 and arm64, 2 KiB (`EBPF_STACK_SIZE_JIT`, the kernel's `MAX_BPF_STACK_JIT`). `rand_stack_offset()` and every tier-1/2 stack access draw through it, so one program never mixes the two. A kernel that does not grant the JIT budget (interpreter, JIT off) refuses a program that reaches past 512 bytes; `ebpf-internal.h` lists what grants it.

## Interactions
- Consumers, all by symbol (link-safe): `syscalls/bpf-prog.c` (`bpf_gen_filter`, `ebpf_gen_program`), `syscalls/process/seccomp.c` and `syscalls/process/prctl.c` (`bpf_gen_seccomp`), `syscalls/socket/setsockopt.c` (`bpf_gen_filter`), and the struct-mutation path through `struct_catalog/bpf-prog.c` and `args/struct_fill.c` (`ebpf_gen_program_into`), which nothing reads today: the PROG_LOAD catalog variant is kept for a schema-fill route.
- `net/proto/xdp.c` uses `xdp-umem-track.c`.
