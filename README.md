# can-traffic-generator

**Use this tool only on a virtual CAN bus or on your own test bench. Never
connect it to a vehicle on the road.**

A CAN traffic and attack generator for people who work on intrusion detection.
The goal is to produce realistic periodic traffic from a message catalogue and
to inject labelled attacks (DoS, fuzzing, spoofing, suspension, masquerade).

## Status

**Early development.** So far, the program sends all messages of a catalogue
periodically, with data bytes that are all 0. There are no attacks yet.
The messages start at random times and are up to 1 % of their period early or
late, because real ECUs are not perfectly regular either. The same seed (a number)
gives the same planned times again.

```sh
cargo run -- examples/catalog.csv vcan0 1234   # the seed is optional
```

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
