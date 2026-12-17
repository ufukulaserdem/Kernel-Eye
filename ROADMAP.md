# Kernel-Eye roadmap

Track findings in the [engineering audit](code_review.md). Prioritize policy correctness and safe recovery before expanding detection.

## Phase 0 — Baseline and safety

- [x] Record the `2e73aed` baseline, developer-reported locked builds and `develop` upstream.
- [ ] Review the updated documentation and agree on the [minimum threat model](code_review.md#ke-014-minimum-threat-model) (KE-014).
- [ ] **KE-018** — Test console access and snapshot recovery in a disposable VM. Check for `bpf` in the active LSM list, readable guest BTF and the privileges required to load and attach BPF LSM programs.
- [ ] **KE-009 (P0)** — Before loading, compare the eBPF object's offsets and access widths for `file.f_inode`, `inode.i_ino` and `task_struct.tgid` with guest BTF. Record the object hash, guest kernel, architecture and results. Stop on any mismatch. Repeat whenever the object or guest kernel changes. [Baseline comparison](code_review.md#ke-009-kernel-bindings)
- [ ] After the binding check, load each program in the VM without attaching it. Record verifier results and diagnostics per hook. A rejection blocks the affected runtime tests.
- [ ] **KE-012** — Prepare a VM test harness that can populate the protected file and TGID whitelist maps before attachment. Add and run a regression test with every fix.

**Exit** — Scope is agreed, the VM is recoverable, bindings match the guest, verifier results are recorded and the harness is ready. Run enforcement tests only in the VM.

## Phase 1 — Kernel correctness

- [ ] **KE-001** — Correct caller identity in events and verify TGID checks in `file_open`, `task_kill` and `ptrace_access_check`. Keep both threads alive and use the same file and credentials for all three open tests.

  | File open | Group leader | Worker |
  | --- | --- | --- |
  | Kernel-Eye detached | Allow | Allow |
  | Protected, TGID outside whitelist | `EPERM` | `EPERM` |
  | Protected, TGID whitelisted | Allow | Allow |

  Denial events must show distinct `pid == gettid()` values and a shared `tgid == getpid()`.

- [ ] **KE-004** — Preserve the whitelist entry on worker exit. Remove it on group exit and verify that PID reuse grants no inherited access.
- [ ] **KE-005** — Version the event ABI. Verify that every transmitted byte is initialized. Assert size, alignment and offsets on both targets. Reject malformed or incompatible records. Prioritize this fix if verifier diagnostics identify uninitialized event bytes.
- [ ] **KE-002** — Test allow/allow and allow/deny pairs in both attachment orders on each integer-returning hook. Record which programs ran and in what order. Two allows must succeed. A denial must stand even if the next program is skipped.
- [ ] **KE-003** — Verify that protection follows the file object across hard links and renames. A replacement object or a matching inode number on another filesystem must not inherit protection.

**Exit** — Kernel correctness regressions pass on the selected VM kernel and compatibility limitations are recorded.

## Phase 2 — Daemon and telemetry reliability

- [ ] **KE-008** — Initialize policy and the event reader before attachment. Report readiness only after all required hooks attach. Rollback after partial attachment must leave no hooks active.
- [ ] **KE-018** — Test authorized shutdown, detach and crash recovery. Simulate signal listener registration failure and closed stdout. Verify that the daemon reports errors without panicking or claiming a clean shutdown.
- [ ] **KE-010, KE-015** — Validate policy inputs, default to audit mode and report successful registrations and skipped paths.
- [ ] **KE-006, KE-007** — Measure delivery failures under saturation. Test JSON serialization with control characters and invalid UTF-8.
- [ ] **KE-011** — Bound event draining and verify shutdown under sustained load with blocked stdout.

**Exit** — Startup, rollback, shutdown and recovery tests pass. Event output is valid JSON and telemetry loss is measurable.

## Phase 3 — Build and engineering quality

- [ ] **KE-016, KE-019** — Pin the toolchain and linker, improve prerequisite diagnostics and review license metadata.
- [ ] **KE-017** — Separate loading, policy and telemetry incrementally under regression coverage.
- [ ] **KE-013** — Run formatting, lint, build and test jobs in CI. Specify VM runner requirements.

**Exit** — A fresh `--locked` build and automated regression checks pass with the documented toolchain. Verify resolution of all P0 findings before Phase 4.

## Phase 4 — Workload-aware security

Define workload identity and test PID and mount namespaces, cgroups and overlay filesystems.

## Phase 5 — Detection expansion

Evaluate execution telemetry, fileless execution signals, network monitoring and event correlation.

## Phase 6 — Release evidence

Publish tested kernel and architecture combinations, benchmarks for overhead and event loss, and deployment and recovery procedures before tagging a research release.
