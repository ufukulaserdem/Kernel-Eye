# Kernel-Eye engineering audit

Reviewed [`ff7ec9d`](https://github.com/ufukulaserdem/Kernel-Eye/tree/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d) on 2026-12-17 using source, locked dependencies, existing binaries and host BTF. The [build baseline](README.md#build-baseline) covers compilation. Verifier acceptance and runtime behavior remain untested.

**Priority** reflects engineering impact. P0 covers enforcement correctness, security boundaries, recovery and the checks needed to validate them. P1 covers reliability, observability and engineering quality. The [roadmap](ROADMAP.md) tracks acceptance criteria.

**Evidence** determines confidence independently of priority. Source and binary inspection establish implementation details. Runtime effects require tests on the target kernel.

## Findings

| ID | Priority | Classification | Evidence at baseline |
| --- | --- | --- | --- |
| KE-001 | P0 | Caller identity defect | The [helper](https://github.com/torvalds/linux/blob/v7.3/kernel/bpf/helpers.c#L225-L233) returns TGID in the upper 32 bits and TID in the lower 32. [Events][event-fields] swap them. [`file_open`][whitelist-lookup] uses TID as the whitelist key. [`task_kill`][signal-policy] and [`ptrace_access_check`][ptrace-policy] compare the caller's TID with the agent's TGID. |
| KE-002 | P0 | [Compatibility risk](#ke-002-lsm-return-values) | Three integer-returning hooks ignore the trailing return value. Stacking behavior needs target-specific verification. |
| KE-003 | P0 | File identity limitation | [Policy keys][policy-keys] use only the inode number. Different filesystems can reuse the same number, and path replacement can change the inode. |
| KE-004 | P0 | Task lifecycle defect | [Cleanup][task-cleanup] attempts to delete a group entry for each freed task. A worker can exit while its group still runs. [Kernel task teardown](https://github.com/torvalds/linux/blob/v7.3/kernel/fork.c#L782-L798) |
| KE-005 | P0 | [Event ABI risk](#ke-005-event-layout) | The record passed to the ring buffer contains four bytes of implicit padding. |
| KE-006 | P1 | Event loss accounting defect | [Event emission][event-output] discards the result of `EVENTS.output`, leaving delivery failures uncounted. |
| KE-007 | P1 | Serialization defect | [Log output][stdout] interpolates process-controlled `comm` directly into JSON. |
| KE-008 | P0 | Startup ordering defect | [Hook attachment][startup] precedes policy initialization and reader setup. Hooks can see partial policy. |
| KE-009 | P0 | [Confirmed kernel layout mismatch](#ke-009-kernel-bindings) | The embedded eBPF object and the inspected kernel disagree on `task_struct.tgid`. |
| KE-010 | P1 | Policy limitation | [Paths][paths] and the [agent-only whitelist][whitelist-setup] are hardcoded. |
| KE-011 | P1 | Shutdown latency risk | The [event loop][event-loop] drains without a work limit and writes synchronously to stdout. A slow consumer can block the loop before it polls Ctrl+C and the 50 ms timer. |
| KE-012 | P0 | Regression coverage gap | The baseline tree lacks automated policy and lifecycle tests. |
| KE-013 | P1 | CI gap | The baseline tree lacks a CI workflow for the Rust workspace. |
| KE-014 | P0 | [Threat model gap](#ke-014-minimum-threat-model) | The baseline lacks an explicit trust boundary and agreed failure behavior. |
| KE-015 | P1 | Coverage reporting defect | [Startup output][coverage] counts configured paths even when metadata lookup fails. |
| KE-016 | P1 | Reproducibility risk | [Cargo.lock][lockfile] records Aya revisions. The [build script][build-script] uses [Aya's floating `nightly` default](https://github.com/aya-rs/aya/blob/98960db18a01fe4fa932423e22a712b37d21b03a/aya-build/src/lib.rs#L279-L297) and relies on [`bpf-linker` from `PATH`][linker]. |
| KE-017 | P1 | Maintainability | The daemon combines loading, policy and logging. The eBPF entry point combines hooks, maps and event encoding. |
| KE-018 | P0 | [Recovery gap](#ke-018-shutdown-and-recovery) | Signal policy can impede administration. Listener registration and stdout failures can terminate the daemon. |
| KE-019 | P1 | Build diagnostics defect | [Linker discovery][linker] panics on a missing executable or a non-UTF-8 path. |

## KE-002 LSM return values

`file_open`, `task_kill` and `ptrace_access_check` read only argument zero. The [kernel example](https://docs.kernel.org/bpf/prog_lsm.html) preserves a previous nonzero return value. The `task_free` hook returns `void`.

Upstream Linux v7.3 uses `BPF_TRAMP_MODIFY_RETURN` for integer-returning BPF LSM MAC hooks. On x86, a nonzero result skips subsequent modify-return programs. Whether a prior denial can be overridden on the guest remains unverified. [Trampoline selection](https://github.com/torvalds/linux/blob/v7.3/kernel/bpf/trampoline.c#L849-L856) · [x86 control flow](https://github.com/torvalds/linux/blob/v7.3/arch/x86/net/bpf_jit_comp.c#L3379-L3395)

## KE-005 Event layout

DWARF for the x86_64 daemon and the `bpfel` object shows the same [`EventData`][event-layout] layout. Both use **304 bytes with 8-byte alignment**. Offsets are in bytes.

| `pid` | `tgid` | `uid` | `event_type` | `action` | Padding | `ino` | `comm` | `filename` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 4 | 8 | 12 | 16 | 20–23 | 24 | 32 | 48 |

The inspected bytecode passes all 304 bytes to [Aya's ring buffer output](https://github.com/aya-rs/aya/blob/98960db18a01fe4fa932423e22a712b37d21b03a/ebpf/aya-ebpf/src/maps/ring_buf.rs#L195-L206) without initializing bytes 20–23. Verifier rejection and disclosure of uninitialized bytes at runtime remain unverified.

The [reader][reader] accepts oversized records and uses `read_unaligned` independently of the [unsafe Pod implementation][pod].

## KE-009 Kernel bindings

### Baseline evidence at `ff7ec9d`

The debug and release daemons embed the same eBPF object (SHA-256 prefix `91d2a6a26c26`). The table compares `llvm-objdump -d` and DWARF with `bpftool btf dump file /sys/kernel/btf/vmlinux format raw` on Fedora `7.3.9-300.fc45.x86_64`. BTF bit offsets are divided by eight.

| Field | Object offset (bytes) | Kernel offset (bytes) | Access width (bytes) | Affected hooks |
| --- | ---: | ---: | ---: | --- |
| `file.f_inode` | 32 | 32 | 8 | `file_open` |
| `inode.i_ino` | 64 | 64 | 8 | `file_open` |
| `task_struct.tgid` | **2772** | **2940** | 4 | `task_kill`, `ptrace_access_check`, `task_free` |

Aya uses BTF to identify the hook. The ELF `.BTF.ext` header reports `core_relo_len = 0`, leaving Aya without CO-RE records to adjust the field offsets. [BTF format](https://docs.kernel.org/bpf/btf.html) · [Aya relocation loop](https://github.com/aya-rs/aya/blob/98960db18a01fe4fa932423e22a712b37d21b03a/aya-obj/src/btf/relocation.rs#L221-L228)

### Host remediation and verification at `327ba52` — P0 open

`xtask` now requests `task_struct`, `file` and `inode`. Regenerating `bindings.rs` from the Fedora host BTF reproduced the committed file byte for byte.

The locked debug and release builds embed identical eBPF bytes (SHA-256 `c73e4f5fd6876da4cd5a0a4852a016aa58fc9f2ca3c2ebf18985185649512308`). Disassembly confirms that `task_kill`, `ptrace_access_check` and `task_free` read `task_struct.tgid` at byte offset 2940 with a 4-byte load. Both `file_open` reads retain their original offsets and widths. All five reads match host BTF.

The object still has `core_relo_len = 0`. No program was loaded or attached. Guest compatibility and cross-kernel portability remain unverified.

## KE-018 Shutdown and recovery

- The [signal policy][signal-policy] checks caller identity for self-signaling. It lacks an exception for the trusted administrator in the threat model.
- The [shutdown branch][shutdown] ignores the result of `ctrl_c()`. On listener registration failure it logs Ctrl+C and returns `Ok(())`. [Tokio 1.50.0](https://github.com/tokio-rs/tokio/blob/tokio-1.50.0/tokio/src/signal/ctrl_c.rs#L57-L60)
- A stdout write error can trigger a panic in the [event logger][stdout]. Daemon exit can end enforcement when the last references to its unpinned links close. [Rust `println!`](https://doc.rust-lang.org/std/macro.println.html#panics)

## Kernel and Aya behavior

- Aya releases managed links on owner drop. Verify normal detach and crash recovery in the VM. [Aya link ownership](https://github.com/aya-rs/aya/blob/98960db18a01fe4fa932423e22a712b37d21b03a/aya/src/programs/links.rs#L99-L112) · [FD lifetime](https://github.com/aya-rs/aya/blob/98960db18a01fe4fa932423e22a712b37d21b03a/aya/src/programs/links.rs#L306-L320)
- `process_vm_readv` and `process_vm_writev` use `mm_access` with `PTRACE_MODE_ATTACH_REALCREDS`. Reaching the LSM hook depends on the access path and credentials. [Memory access](https://github.com/torvalds/linux/blob/v7.3/mm/process_vm_access.c#L203) · [Ptrace checks](https://github.com/torvalds/linux/blob/v7.3/kernel/ptrace.c#L305-L372)
- The 512 KiB ring buffer capacity comes from the map's `max_entries`. The kernel checks page alignment and a power-of-two size. [Ring buffer allocation](https://github.com/torvalds/linux/blob/v7.3/kernel/bpf/ringbuf.c#L208-L211)

## KE-014 Minimum threat model

- Trust the guest kernel, the agent and the administrator controlling BPF. Treat other local processes and their event data as untrusted.
- Evaluate opens of selected file objects, external signals and ptrace access checks targeting the agent. Use the initial PID and mount namespaces.
- Exclude privileged kernel or BPF control, existing file descriptors and mappings, persistent pathname protection across replacement, and container isolation.
- Account for skipped paths and partially populated maps. Missing policy can allow an operation. A failed event submission leaves the hook decision intact. Require console access and snapshot recovery if signal-based shutdown fails.
- Attribute a denial to Kernel-Eye only after the same operation succeeds with Kernel-Eye detached. Keep credentials, target and other security policies fixed between runs.

[event-fields]: https://github.com/ufukulaserdem/Kernel-Eye/blob/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d/kernel-eye-ebpf/src/main.rs#L41-L45
[whitelist-lookup]: https://github.com/ufukulaserdem/Kernel-Eye/blob/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d/kernel-eye-ebpf/src/main.rs#L101-L104
[signal-policy]: https://github.com/ufukulaserdem/Kernel-Eye/blob/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d/kernel-eye-ebpf/src/main.rs#L149-L160
[ptrace-policy]: https://github.com/ufukulaserdem/Kernel-Eye/blob/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d/kernel-eye-ebpf/src/main.rs#L198-L205
[policy-keys]: https://github.com/ufukulaserdem/Kernel-Eye/blob/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d/kernel-eye/src/main.rs#L166-L171
[task-cleanup]: https://github.com/ufukulaserdem/Kernel-Eye/blob/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d/kernel-eye-ebpf/src/main.rs#L222-L230
[event-output]: https://github.com/ufukulaserdem/Kernel-Eye/blob/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d/kernel-eye-ebpf/src/main.rs#L55-L58
[stdout]: https://github.com/ufukulaserdem/Kernel-Eye/blob/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d/kernel-eye/src/main.rs#L205-L215
[startup]: https://github.com/ufukulaserdem/Kernel-Eye/blob/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d/kernel-eye/src/main.rs#L74-L186
[paths]: https://github.com/ufukulaserdem/Kernel-Eye/blob/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d/kernel-eye/src/main.rs#L19-L25
[whitelist-setup]: https://github.com/ufukulaserdem/Kernel-Eye/blob/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d/kernel-eye/src/main.rs#L146-L155
[event-loop]: https://github.com/ufukulaserdem/Kernel-Eye/blob/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d/kernel-eye/src/main.rs#L194-L228
[coverage]: https://github.com/ufukulaserdem/Kernel-Eye/blob/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d/kernel-eye/src/main.rs#L166-L190
[lockfile]: https://github.com/ufukulaserdem/Kernel-Eye/blob/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d/Cargo.lock#L77-L108
[build-script]: https://github.com/ufukulaserdem/Kernel-Eye/blob/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d/kernel-eye/build.rs#L18-L26
[linker]: https://github.com/ufukulaserdem/Kernel-Eye/blob/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d/kernel-eye-ebpf/build.rs#L14-L16
[event-layout]: https://github.com/ufukulaserdem/Kernel-Eye/blob/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d/kernel-eye-common/src/lib.rs#L5-L16
[reader]: https://github.com/ufukulaserdem/Kernel-Eye/blob/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d/kernel-eye/src/main.rs#L197-L204
[pod]: https://github.com/ufukulaserdem/Kernel-Eye/blob/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d/kernel-eye-common/src/lib.rs#L32-L33
[shutdown]: https://github.com/ufukulaserdem/Kernel-Eye/blob/ff7ec9d2bff944a05f5981c8c3633d1ddc624c5d/kernel-eye/src/main.rs#L218-L231
