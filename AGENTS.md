# Working in this repository

Orientation for engineers and AI coding agents. The [README](README.md) is the
user guide; [`docs/architecture.md`](docs/architecture.md) explains the internals
and the file formats. Read that before changing behaviour.

## Safety

- The tool writes CAN frames to whatever SocketCAN interface it is given. Use it
  only on a virtual bus (`vcan`, or `tvcan`, a separate project) or a test
  bench. **Never a bus connected to a real vehicle.**
- The integration tests send frames inside a throwaway virtual machine and
  **refuse to run outside one** (`systemd-detect-virt --vm`). Do not remove that
  guard, and do not run them directly on your own machine.

## Build, test, lint

```sh
cargo build --release
cargo test                                   # unit tests, no virtual machine
cargo fmt
cargo clippy --all-targets -- -D warnings
./tests/run_vm.sh <kernel version>           # integration tests on vcan, in a VM
./tests/run_vm.sh <kernel version> ../tvcan/tvcan.ko   # same tests on tvcan
```

`run_vm.sh` needs QEMU, [virtme-ng](https://github.com/arighi/virtme-ng) and
Python 3, and a readable kernel at `/boot/vmlinuz-<version>`. Before proposing a
change, make `cargo fmt --check`, `clippy` and `cargo test` all pass; run
`run_vm.sh` when you touch sending, timing or attacks.

## Source map

All source is in [`src/`](src/); each file has a module comment.

| File | Responsibility |
|---|---|
| `main.rs` | CLI parsing (`<catalog> <interface> <log> [seed=N] [profile=FILE] [attack=SPEC]`) and wiring |
| `catalog.rs` | Parse the catalogue CSV into `Message { id, period, len }` |
| `profile.rs` | Parse the optional payload profile: per ID, which bytes are fixed or random |
| `schedule.rs` | Per-message send times: random start phase + ±1 % non-accumulating jitter |
| `random.rs` | `Random`, a seeded SplitMix64 PRNG (reproducible, not for security) |
| `attack.rs` | The `Attack`/`Kind` types and `parse` for an attack spec |
| `sender.rs` | The threads: ECUs, the attacker, the signal handler; sending and the log entries |
| `log.rs` | The output CSV: `Entry`, `Log`, and the exact line format |

Tests: `tests/test_send.py` is the in-VM integration test; `tests/run_vm.sh`
boots the VM and runs it. Unit tests live next to the code under `#[cfg(test)]`.

## How to add an attack

Each of the five existing kinds was added the same way; follow one of them (for a
plain injector copy `dos`/`fuzz`, for one that targets a real ID copy `spoof`,
for one that silences an ECU copy `masq`/`susp`):

1. `src/attack.rs`: add a `Kind` variant, a `class()` arm, a branch in `parse`
   (defaults and options), and a unit test. Options a kind does not accept must
   return a clear error.
2. `src/sender.rs`: produce the frame in `attack_payload`. If the attack silences
   or injects on a catalogue ID, extend the `silence`/`masq_target` resolution in
   `send_all` and the handling in `run_attack`.
3. `tests/test_send.py`: add a VM test, and update the "unknown attack" message
   check. Verify what the attacker emits (IDs, lengths, labels, counts).
4. `README.md`: add a subsection under *Attacks*, and update the status line.
5. Confirm the tests have teeth: make a few broken copies of the change (in a
   scratch copy, never in the repo) and check each one makes a test fail.

## Conventions

- Comments and identifiers are in **English**.
- A frame is logged **only after** it reaches the kernel, so the log never
  contains a frame that failed to send. Keep this invariant.
- Every attack frame is labelled (`label` 1, a `class`); normal frames are
  `label` 0, `class` `Normal`.
- Keep the README, the unit tests and `tests/test_send.py` in step with any
  behaviour or format change.

## What must not enter git

These are deliberately excluded (`.gitignore`, `.git/info/exclude`); do not add
them or anything derived from them:

- `reference-c/` — the older C implementation, and `tests/compare_c.py` /
  `tests/compare_vm.sh`, the scripts that drive it. Kept local; publishing them
  needs the team's and the advisor's approval.
- The team's data files: `yuk_profili.csv`, `mesaj_katalogu*`. Use made-up
  examples under `examples/` instead.
- `target/`, `*.log`, build output, and the private `CLAUDE.md`.
