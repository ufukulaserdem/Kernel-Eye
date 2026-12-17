# Kernel-Eye

Kernel-Eye is an experimental Linux runtime security agent built with Rust, Aya and BPF LSM. It evaluates file and process access in the kernel and reports denial events to a Tokio daemon.

**Research prototype · 0.1.0**

The baseline eBPF object encodes the wrong offset for `task_struct.tgid` on Fedora kernel `7.3.9-300.fc45.x86_64`. Test only in a disposable VM with verified bindings and console recovery. [Compatibility finding](code_review.md#ke-009-kernel-bindings) · [Phase 0 checks](ROADMAP.md)

## Current implementation

| LSM hook | Intended policy or action |
| --- | --- |
| `file_open` | Deny opens of protected inodes unless the caller's TGID is whitelisted. |
| `task_kill` | Restrict signals from other processes to the agent. |
| `ptrace_access_check` | Restrict access to the agent when the kernel invokes a ptrace access check. |
| `task_free` | Attempt whitelist cleanup on task destruction. Exit telemetry is disabled. |

The [daemon](kernel-eye/src/main.rs) attaches the [eBPF hooks](kernel-eye-ebpf/src/main.rs) before populating the policy maps. It whitelists itself and looks up `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/root/.ssh/authorized_keys` and `/root/.ssh/id_rsa` at startup.

```mermaid
flowchart LR
    D["Rust / Aya / Tokio"] -->|Attach| H["BPF LSM hooks"]
    D -->|Populate| M["AGENT_TGID, WHITELIST_PIDS, PROTECTED_INODES"]
    H -->|Lookup and cleanup| M
    H -->|Denial events| R["EVENTS · 512 KiB ring buffer"]
    R -->|Poll| D
    D -->|Log| S["stdout"]
```

The daemon decodes [shared event records](kernel-eye-common/src/lib.rs) and prints JSON-like lines. A full ring buffer can silently lose events, and unescaped process names can produce invalid JSON. [Engineering audit](code_review.md)

## Workspace

| Member | Responsibility |
| --- | --- |
| `kernel-eye` | Userspace daemon, BPF loading and attachment, policy setup and event consumption |
| `kernel-eye-ebpf` | `no_std` LSM hooks, maps and kernel-side policy decisions |
| `kernel-eye-common` | Shared event ABI and constants |
| `xtask` | Rust binding generation from kernel BTF |

## Build

Use stable Rust on Linux for the daemon. The [build script](kernel-eye/build.rs) uses Aya's floating `nightly` toolchain for the nested eBPF build.

Install `bpf-linker` 0.13.0 on `PATH` from [upstream releases](https://github.com/aya-rs/bpf-linker/releases) or run `cargo binstall bpf-linker --version 0.13.0` if you have `cargo-binstall`.

```sh
rustup toolchain install nightly --component rust-src
bpf-linker --version
cargo build --locked
cargo build --release --locked
```

The build uses [checked-in kernel bindings](kernel-eye-ebpf/src/bindings.rs). Regenerating them with [`cargo xtask`](xtask/src/main.rs) requires the `bpftool` and `bindgen` CLIs on `PATH`. The command overwrites the bindings using local kernel BTF and explicitly requests only `task_struct`.

### Build baseline

The developer reported successful debug and release builds of `2e73aed` on 2026-12-17. Verifier acceptance, enforcement and recovery remain untested for this baseline.

| Component | Observed version |
| --- | --- |
| Host | Fedora 45, x86_64, `7.3.9-300.fc45.x86_64` |
| Rust | Stable `1.99.0`, nightly `1.102.0-nightly` (`09a4ad6b6`) with `rust-src` |
| BPF linker | `0.13.0` |
| [Aya dependencies](Cargo.lock) | `aya 0.13.2`, `aya-ebpf 0.1.2` and `aya-build 0.1.3` at `98960db1` |
| Binding generator | `aya-tool 0.1.0` at `bddbcfbf` |

## Runtime prerequisites

- A disposable Linux VM with a snapshot and working console recovery.
- `bpf` in the guest's active LSM list at `/sys/kernel/security/lsm`.
- Readable guest kernel BTF at `/sys/kernel/btf/vmlinux`.
- Field offsets and access widths verified against guest BTF before loading. [Phase 0 checks](ROADMAP.md)
- Privileges to load and attach BPF LSM programs in the guest.

## Author

Ufuk Ulaş Erdem — [GitHub](https://github.com/ufukulaserdem) · [LinkedIn](https://www.linkedin.com/in/ufukulaserdem)

## License

The daemon, common crate and `xtask` inherit [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE).
The eBPF kernel programs are licensed under [GPL-2.0](LICENSE-GPL2).

The [eBPF manifest](kernel-eye-ebpf/Cargo.toml) omits license metadata. When the ELF object lacks a `license` section, [Aya uses `GPL` by default](https://github.com/aya-rs/aya/blob/98960db18a01fe4fa932423e22a712b37d21b03a/aya-obj/src/obj.rs#L456-L460).
