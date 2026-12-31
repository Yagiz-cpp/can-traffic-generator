# can-traffic-generator

**Use this tool only on a virtual CAN bus or on your own test bench. Never
connect it to a vehicle on the road.**

A CAN traffic and attack generator for people who work on intrusion detection.
The goal is to produce realistic periodic traffic from a message catalogue and
to inject labelled attacks (DoS, fuzzing, spoofing, suspension, masquerade).

## Status

**Early development.** The program sends all messages of a catalogue
periodically, with random data, and can add a denial-of-service, fuzzing,
spoofing, masquerade or suspension attack. More attacks are planned.

```sh
cargo run -- examples/catalog.csv vcan0 run1.log seed=1234   # the seed is optional
```

The messages start at random times and are up to 1 % of their period early or
late, because real ECUs are not perfectly regular either. The same seed (a number)
gives the same planned times and the same data again.

Every frame is written to the log file, a CSV table. `t_ready_us` and `t_sent_us`
are the times just before and after the frame was given to the kernel, in
microseconds since the start. They do not say when the frame was on the wire.
Normal frames have `label` 0 and `class` `Normal`; an attack adds frames with
`label` 1 and its own `class` (see below). Ctrl-C stops the program cleanly:
every frame that was sent is in the log.

If the queue of the interface is full because the bus is too busy, the program
tries again for a moment. Then it drops the frame, does not log it, and counts it
in the summary at the end.

It is written in Rust. Its traffic and attacks have been checked against an older
C implementation on a virtual bus: not byte for byte, because the two use
different random-number generators, but the same IDs, rates, lengths and attack
behaviour. The IDs and periods in `examples/` are made up.

The tests send frames in a temporary virtual machine, never on this computer.
They need QEMU, [virtme-ng](https://github.com/arighi/virtme-ng) and Python 3:

```sh
cargo test
./tests/run_vm.sh <kernel version>
```

## Payload profile

By default every data byte of every message is random. A payload profile lets
you fix some bytes instead, so the normal traffic looks less uniform. Pass it
with `profile=FILE`:

```sh
cargo run -- examples/catalog.csv vcan0 run1.log profile=examples/profile.csv
```

The file is a CSV: an `id_hex` column and up to 8 byte columns. Each byte cell is
a hex value (fixed on every frame), `R` (random), or empty (also random). Bytes
past a message's length are ignored, and any ID not listed stays fully random.
See [`examples/profile.csv`](examples/profile.csv). The attacker does not follow
the profile.

## Attacks

An attack runs alongside the normal traffic, from `start` to `start + dur`
seconds, then stops while the normal traffic continues until Ctrl-C. Every attack
frame is logged with `label` 1, its `class`, and `attacker` as the source, so a
detector can be checked against them. Common keys: `rate` (frames per second),
`start` and `dur` (seconds).

**Denial of service** (`attack=dos`) floods the bus with the highest-priority ID
(`000`), which wins every arbitration. On a `tvcan` bus this delays the normal
messages; on plain `vcan`, which has no bus speed, it only adds frames.

```sh
cargo run -- examples/catalog.csv vcan0 run1.log attack=dos:rate=2000,start=1,dur=2
```

**Fuzzing** (`attack=fuzz`) sends frames with a random ID, a random length and
random data, to see how a detector reacts to malformed or unexpected traffic.
`dlc=N` fixes the length instead. Its frames are logged with `class` `Fuzzing`.

```sh
cargo run -- examples/catalog.csv vcan0 run1.log attack=fuzz:rate=1000,start=1,dur=2
```

**Spoofing** (`attack=spoof:id=...`) sends frames with a real ID, as if from the
ECU that owns it, but with the attacker's content, usually faster than that ECU
so its own frames are overruled. `id` is required (hex or decimal). `data=00ff..`
fixes the payload; without it the data is random, and `len=N` sets its length.
In the log the same ID then appears from two sources: the ECU (`label` 0) and the
attacker (`label` 1, `class` `Spoofing`).

```sh
cargo run -- examples/catalog.csv vcan0 run1.log attack=spoof:id=0x100,data=deadbeef
```

**Masquerade** (`attack=masq:id=...`) is spoofing done quietly: while it runs, the
real ECU that owns the ID is silenced, and the attacker sends that ID in its
place at the ECU's own period. The frequency of the ID does not change, so a
detector that only counts frames per ID sees nothing; only the content and the
sender differ. `id` must be in the catalogue. `data=00ff..` fixes the payload;
without it the data is random, as long as the ECU's own frames. `rate=N` overrides
the period. Its frames are logged with `class` `Masquerade`.

```sh
cargo run -- examples/catalog.csv vcan0 run1.log attack=masq:id=0x100,data=deadbeef
```

**Suspension** (`attack=susp:id=...`) silences the ECU that owns the ID while the
attack runs and sends nothing itself: the attack is the *absence* of that ID, not
an extra frame. It is a masquerade with no injection, and it tests whether a
detector notices a message that simply stops. `id` must be in the catalogue. The
log gains no attack rows; the sign is the gap in that ID during the window.

```sh
cargo run -- examples/catalog.csv vcan0 run1.log attack=susp:id=0x100,start=1,dur=2
```

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
