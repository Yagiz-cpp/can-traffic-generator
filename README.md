# can-traffic-generator

**Use this tool only on a virtual CAN bus or on your own test bench. Never
connect it to a vehicle on the road.**

A CAN traffic and attack generator for people who work on intrusion detection.
The goal is to produce realistic periodic traffic from a message catalogue and
to inject labelled attacks (DoS, fuzzing, spoofing, suspension, masquerade).

## Status

**Early development.** So far, the program sends all messages of a catalogue
periodically, with random data. There are no attacks yet.

```sh
cargo run -- examples/catalog.csv vcan0 run1.log 1234   # the seed is optional
```

The messages start at random times and are up to 1 % of their period early or
late, because real ECUs are not perfectly regular either. The same seed (a number)
gives the same planned times and the same data again.

Every frame is written to the log file, a CSV table. `t_ready_us` and `t_sent_us`
are the times just before and after the frame was given to the kernel, in
microseconds since the start. They do not say when the frame was on the wire.
`label` is 0 and `class` is `Normal` for all frames, until there are attacks. Ctrl-C
stops the program cleanly: every frame that was sent is in the log.

If the queue of the interface is full because the bus is too busy, the program
tries again for a moment. Then it drops the frame, does not log it, and counts it
in the summary at the end.

It is written in Rust and will be checked against an older C implementation. The
IDs and periods in `examples/` are made up.

The tests send frames in a temporary virtual machine, never on this computer.
They need QEMU, [virtme-ng](https://github.com/arighi/virtme-ng) and Python 3:

```sh
cargo test
./tests/run_vm.sh <kernel version>
```

## License

Not decided yet.
