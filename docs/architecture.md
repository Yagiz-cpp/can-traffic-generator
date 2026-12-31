# Architecture

This explains how `can-traffic-generator` works inside, the CSV formats it reads
and writes, and how it was cross-checked against the C reference. The
[README](../README.md) is the shorter, user-facing introduction; this document
is for people and agents who need to change the code or trust its output.

## What the program is

One process that imitates a set of CAN ECUs. It reads a message catalogue, and
for every message it sends a CAN frame periodically on a SocketCAN interface
(`vcan`, `tvcan`, or a test bench). Optionally it also runs one
labelled attack alongside the normal traffic. Every frame that reaches the
kernel is written to a CSV log, so the run can be replayed and a detector can be
scored against the labels.

It only ever opens a SocketCAN interface and writes frames to it. It is meant for
a virtual or bench bus; never point it at a bus connected to a real vehicle.

## Threads

`send_all` in [`src/sender.rs`](../src/sender.rs) starts, for one run:

- **one thread per catalogue message** (`run_ecu`), each acting like a separate
  ECU with its own schedule and its own random data;
- **one attacker thread** (`run_attack`), only if an attack was requested;
- **one signal thread**, which waits for `SIGINT`/`SIGTERM`.

They share a single `Shared` struct (the socket, the log, the start instant, and
two atomic counters for sent and dropped frames) behind an `Arc`. The socket is
shared because a SocketCAN `write` of one frame is atomic, so no lock is needed
around sending; the log has its own mutex so lines never interleave.

### Clean shutdown

Before any thread starts, `block_stop_signals` blocks `SIGINT` and `SIGTERM` on
the main thread; the worker threads inherit that mask. The dedicated signal
thread then waits for one of those signals and turns it into a normal stop. This
is why Ctrl-C is a *clean* end: the frame a thread is in the middle of sending is
still logged, and the final counts are printed.

The main thread waits on one `mpsc` channel for the **first** result from any
thread — either an error, or the signal thread's "stop". It then drops all the
per-thread "stopper" channels; each worker is blocked in `sleep_until`, which
wakes the instant its stopper is dropped (`recv_timeout` returns), so every
thread returns promptly and is joined.

## Timing model

Real ECUs neither start together nor tick perfectly, so the generator does not
either. [`src/schedule.rs`](../src/schedule.rs) produces the send times of one
message:

- The **first** frame is sent at a random offset within the first period (a
  random start phase), so messages with the same period do not march in lockstep.
- Each later frame is placed on a **drift-free nominal grid** (`planned +=
  period`), and a jitter of up to ±1 % of the period is added **to the wake time
  only**, not to the grid. So a late frame does not push the next one: the
  lateness never accumulates, and over a long run the average period stays exact.

`run_ecu` waits for an absolute point in time (`sleep_until`), not for a
duration, for the same reason: being late once does not delay all later frames.

Timing on the wire is not controlled here. On plain `vcan` every frame is
delivered immediately; the realistic per-frame duration and arbitration come from
the `tvcan` module (a separate project), if you run against it.

## Randomness and reproducibility

[`src/random.rs`](../src/random.rs) is SplitMix64, a small seeded PRNG (not for
security). The whole run is reproducible from one `seed=N`: `send_all` makes one
root `Random` from the seed and draws a distinct sub-seed for every ECU's
schedule, every ECU's data stream, and the attacker. The same seed therefore
reproduces the same start phases, the same jitter, and the same random payloads.

This is also why the cross-check with the C reference is *structural*, not byte
for byte: the C version uses glibc `rand_r`, a different PRNG, so the exact bytes
and fuzz IDs differ even though the shape of the traffic matches (see below).

By default every data byte is random. An optional **payload profile** can fix
some bytes per ID instead (see [File formats](#payload-profile-optional)):
`create_ecus` gives each ECU a template of 8 `Byte`s (`Fixed(v)` or `Random`),
and `fill_data` builds each frame from it, drawing a random byte only where the
template says `Random`. An all-random template draws exactly like the old
`random_data`, so a run without a profile is unchanged. The attacker does not use
a profile.

## Sending and backpressure

`send_frame` writes one frame and treats a full transmit queue (`ENOBUFS`) as
normal backpressure, not an error: it retries up to 5 times, 100 µs apart, then
gives up, counts the frame as dropped, and does **not** log it. A frame is logged
only after it reaches the kernel. This keeps the log lossless against a recorder:
every logged frame really went out, so the log and a `candump` capture can be
compared one to one.

## Attack model

An attack runs *alongside* the normal traffic, in the window `[start, start +
dur]`, then stops while the ECUs keep going until Ctrl-C. Each kind is a variant
of `Kind` in [`src/attack.rs`](../src/attack.rs); `attack::parse` reads a spec
like `dos:rate=2000,start=1,dur=2`. Attack frames are logged with `label` 1, the
attack's `class`, and `attacker` as the source.

Two kinds need to act on a real ECU, not just add frames:

- **Masquerade** and **suspension** *silence* the ECU that owns the target ID.
  `send_all` looks the ID up in the catalogue (an error if it is missing), and
  passes a silence window to that one ECU. `run_ecu` checks the window and simply
  does not transmit while it is open. Masquerade additionally injects the ID at
  the ECU's own period, so the frequency is unchanged; suspension injects
  nothing, so the attack is the *absence* of the ID and `run_attack` returns at
  once.

The five kinds and their defaults:

| Spec | Required | Options (with defaults) | Sends |
|---|---|---|---|
| `dos` | – | `rate=5000`, `start=1`, `dur=2` | ID `0x000`, DLC 0 |
| `fuzz` | – | `rate=2000`, `dlc=`random, `start=1`, `dur=2` | random ID ≤ `0x7FF`, random length and data |
| `spoof` | `id` | `data=`random, `len=8`, `rate=1000`, `start=1`, `dur=2` | the real `id`, fake data; the real ECU keeps sending |
| `masq` | `id` (in catalogue) | `data=`random, `rate=`ECU period, `start=1`, `dur=2` | the real `id` at its period; the real ECU is silenced |
| `susp` | `id` (in catalogue) | `start=1`, `dur=2` | nothing; the real ECU is silenced |

`id` is hex (`0x100` or `100`) or decimal. `data` is 1–8 hex bytes (`deadbeef`)
and fixes the length; `len` sets a random payload's length (spoof only). `rate`
is frames per second. `start`/`dur` are seconds.

## File formats

### Catalogue (input)

A CSV read by [`src/catalog.rs`](../src/catalog.rs). The first line is a header
and is skipped. Columns, comma-separated:

| # | Name | Used | Meaning |
|---|---|---|---|
| 0 | `id_hex` | yes | CAN ID, hex (`0x` optional), ≤ `0x7FF` |
| 1 | `period_us` | yes | nominal period in µs; `0` means irregular |
| 2 | `p10_us` | no | kept for the thesis catalogue format |
| 3 | `p50_us` | yes if period is 0 | median period, the fallback for irregular IDs |
| 4 | `p90_us` | no | kept for the thesis catalogue format |
| 5 | `count` | no | kept for the thesis catalogue format |
| 6 | `dlc` | yes | data length, 0–8 |

See [`examples/catalog.csv`](../examples/catalog.csv) for a made-up example.

### Payload profile (optional)

A CSV read by [`src/profile.rs`](../src/profile.rs), passed with `profile=FILE`.
The first line is a header. Each later line is an `id_hex` and up to 8 byte
cells; each cell is a hex value (fixed on every frame), `R`/`r` (random), or
empty (random). Cells past the message's length are ignored, and an ID that is
not listed is all-random. See [`examples/profile.csv`](../examples/profile.csv).

### Log (output)

A CSV written by [`src/log.rs`](../src/log.rs), one line per frame that was sent.
The program refuses to overwrite an existing log file.

| Column | Meaning |
|---|---|
| `t_sent_us` | µs since start, just **after** the kernel accepted the frame |
| `t_ready_us` | µs since start, just **before** the frame was handed to the kernel |
| `id` | CAN ID, `0x` + 3 hex digits |
| `len` | data length, 0–8 |
| `d0`–`d7` | the 8 data bytes, 2 hex digits each (bytes past `len` are `00`) |
| `source` | the ID again for normal frames, or `attacker` for an attack frame |
| `label` | `0` for normal traffic, `1` for an attack frame |
| `class` | `Normal`, `DoS`, `Fuzzing`, `Spoofing`, `Masquerade` or `Suspension` |

`t_ready_us` and `t_sent_us` bracket the moment the frame was handed to the
kernel; they do **not** say when it was on the wire.

## Cross-check against the C reference

An older C implementation of the same idea lives under `reference-c/` (kept out
of git). The scripts `tests/compare_c.py` and `tests/compare_vm.sh` (also out of
git) run both generators on the same catalogue in a throwaway virtual machine and
compare the *shape* of the two logs: the same set of IDs, per-ID frame counts
near the catalogue's periods, matching DLCs, jitter present, and each attack with
the same character (DoS floods `0x000`; fuzz spans many IDs and lengths 0–8;
spoof keeps the real ECU alive; masquerade and suspension silence it). It is not
a byte-for-byte check, because the two use different PRNGs. All five attacks and
the normal traffic match.
