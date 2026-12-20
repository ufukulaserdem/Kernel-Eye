# Kernel-Eye

Kernel-Eye is an experimental Linux security agent written in Rust. It uses eBPF programs attached to Linux Security Module (LSM) hooks to control file opens and restrict access to the agent process. A userspace daemon built with Aya and Tokio reports denial events.

[Engineering audit](https://github.com/ufukulaserdem/Kernel-Eye/blob/develop/code_review.md) · [Threat model](https://github.com/ufukulaserdem/Kernel-Eye/blob/develop/code_review.md#ke-014-minimum-threat-model) · [Roadmap](https://github.com/ufukulaserdem/Kernel-Eye/blob/develop/ROADMAP.md)

> [!WARNING]
> Test only in a disposable VM with console access and a tested recovery snapshot. The checked-in bindings can differ from the running kernel’s memory layout. Verify the eBPF object against the target kernel before loading it.

## How it works

The [daemon](kernel-eye/src/main.rs) resolves a fixed list of paths, including `/etc/shadow` and `/etc/sudoers`, to inode numbers at startup. The [eBPF programs](kernel-eye-ebpf/src/main.rs) consult shared maps to make access decisions.

| LSM hook | Intended behavior |
| --- | --- |
| `file_open` | Deny opens of protected inodes unless the calling process is on the allowlist. |
| `task_kill` | Restrict signals sent to the agent by other processes. |
| `ptrace_access_check` | Restrict access to the agent when the kernel performs a ptrace access check. |
| `task_free` | Remove the task’s thread group ID from the allowlist. Exit events are disabled. |

```mermaid
flowchart LR
    D["Rust daemon"] -->|Populates| M["Policy maps"]
    H["BPF LSM hooks"] -->|Read and update| M
    H -->|Denial events| R["512 KiB ring buffer"]
    R -->|Event records| D
    D -->|Logs| S["stdout"]
```

## Known limitations

- Replacing a file can leave its new inode unprotected. Inode numbers can also collide across filesystems.
- Some checks use a thread ID where the policy expects a process ID. A worker thread can receive a different decision from its group leader.
- The daemon attaches hooks before it initializes the policy maps and event reader.
- A full ring buffer can drop events. Unescaped process names can produce invalid JSON.

## Build

Use stable Rust on Linux with [`bpf-linker` 0.13.0](https://github.com/aya-rs/bpf-linker/releases) on `PATH`. The [build script](kernel-eye/build.rs) uses nightly Rust to compile the eBPF programs.

```sh
rustup toolchain install nightly --component rust-src
cargo build --locked
cargo build --release --locked
```

Both builds use the [checked-in bindings](kernel-eye-ebpf/src/bindings.rs). Running [`cargo xtask`](xtask/src/main.rs) overwrites them using the local kernel’s BTF.

## Before loading

- Confirm that `/sys/kernel/security/lsm` lists `bpf` and that the guest exposes readable BTF at `/sys/kernel/btf/vmlinux`.
- Compare field offsets and access widths in the compiled object with the guest BTF. Repeat the [compatibility checks](https://github.com/ufukulaserdem/Kernel-Eye/blob/develop/code_review.md#ke-009-kernel-bindings) whenever the object or kernel changes. Stop if any read differs or cannot be verified.
- Check the loader’s privileges and test each program independently before attaching any hooks. Follow the [Phase 0 checks](https://github.com/ufukulaserdem/Kernel-Eye/blob/develop/ROADMAP.md#phase-0--baseline-and-safety).

## License

The daemon, [shared types](kernel-eye-common/src/lib.rs) and `xtask` use [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE).
The eBPF programs use [GPL-2.0](LICENSE-GPL2).
