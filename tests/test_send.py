#!/usr/bin/env python3
"""Runs in the virtual machine: are the frames right, and on time?"""
import csv
import os
import signal
import socket
import struct
import subprocess
import sys
import time

PROGRAM = "target/release/can-traffic-generator"
CATALOG = "examples/catalog.csv"
SECONDS = 10
MESSAGES = {  # the example catalogue: ID: (period in us, data bytes)
    0x100: (10000, 8), 0x200: (20000, 8), 0x400: (50000, 4), 0x500: (100000, 2),
}
SO_RCVBUFFORCE = 33
SO_TIMESTAMPNS = 35
failures = 0

if subprocess.run(["systemd-detect-virt", "--vm"],
                  stdout=subprocess.DEVNULL).returncode:
    sys.exit("Refusing to run outside a virtual machine")


def must(*cmd):
    subprocess.run(cmd, check=True)


def check(name, got, want):
    global failures
    failures += got != want
    print(f"{'ok  ' if got == want else 'FAIL'} {name}" +
          ("" if got == want else f": got {got!r}, want {want!r}"))


def error_of(*args):
    result = subprocess.run([PROGRAM, *args], capture_output=True, text=True,
                            timeout=5)
    return result.returncode, result.stderr.strip()


def open_listener(interface):
    s = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
    s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
    s.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 16 << 20)
    s.bind((interface,))
    return s


def busy_ns():
    """How long tvcan's bus has been busy since the module was loaded, in ns."""
    with open("/sys/module/tvcan/parameters/busy_ns") as f:
        return int(f.read())


def ctrl_c(process):
    process.send_signal(signal.SIGINT)


def record(interface, listener, seconds, seed=1, stop=ctrl_c, catalog=CATALOG,
           rest=0.2, attack=None, profile=None):
    """Run the program until stop(process), then listen for `rest` seconds.
    Returns its exit code, the frames as (time in us, ID, data), the lines of
    its log and its last output line."""
    log = f"/tmp/{time.monotonic_ns()}.csv"
    cmd = [PROGRAM, catalog, interface, log, f"seed={seed}"]
    if profile:
        cmd.append(f"profile={profile}")
    if attack:
        cmd.append(f"attack={attack}")
    process = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
    frames = []
    end = time.monotonic() + seconds
    listener.settimeout(2)
    while True:
        if end and time.monotonic() > end:
            stop(process)
            process.wait(timeout=5)
            listener.settimeout(rest)  # only fetch what was already sent
            end = None
        try:
            frame, control, _, _ = listener.recvmsg(16, 64)
        except (TimeoutError, OSError):
            if end:
                raise
            break
        sec, nsec = struct.unpack("=qq", control[0][2])
        can_id, length, data = struct.unpack("=IB3x8s", frame)
        frames.append(((sec * 10**9 + nsec) / 1000, can_id, data[:length]))
    with open(log) as f:
        rows = list(csv.DictReader(f))
    os.remove(log)
    return process.returncode, frames, rows, process.stdout.read().splitlines()[-1]


def by_id(items, get_id):
    result = {}
    for item in items:
        result.setdefault(get_id(item), []).append(item)
    return result


def check_log(kind, frames, rows):
    """The log must contain what was received, at the right times."""
    received = by_id(frames, lambda f: f[1])
    logged = by_id(rows, lambda r: int(r["id"], 16))
    wrong = missing = 0
    after_ready, after_sent = [], []
    for can_id, sent in received.items():
        lines = logged.get(can_id, [])
        missing += len(sent) != len(lines)
        for (stamp, _, data), row in zip(sent, lines):
            columns = [row[f"d{i}"] for i in range(8)]
            wrong += (int(row["len"]) != len(data) or
                      bytes.fromhex("".join(columns)) != data.ljust(8, b"\0") or
                      (row["label"], row["class"]) != ("0", "Normal"))
            after_ready.append(stamp - int(row["t_ready_us"]))
            after_sent.append(stamp - int(row["t_sent_us"]))
    check(f"{kind}: log has all {len(frames)} frames with their data",
          (missing, wrong, set(logged)), (0, 0, set(received)))
    print(f"     {len(rows)} lines in the log")
    if kind == "vcan":
        # vcan delivers during the write: there must be one start time for
        # which every frame arrived between t_ready and t_sent.
        check("vcan: all frames arrived between t_ready and t_sent",
              max(after_sent) <= min(after_ready) + 2, True)


def test_sending(kind):
    # two interfaces: on tvcan, frames also have to reach the other node
    names = [f"{kind}0", f"{kind}1"] if kind == "tvcan" else ["vcan0"]
    for name in names:
        must("ip", "link", "add", name, "type", kind)
        must("ip", "link", "set", name, "up")
    listener = open_listener(names[-1])

    code, frames, rows, summary = record(names[0], listener, SECONDS)
    check(f"{kind}: Ctrl-C is a normal end, with a summary", (code, summary),
          (0, f"Stopped: {len(frames)} frames sent, 0 dropped because the "
              "queue was full"))
    received = by_id(frames, lambda f: f[1])
    check(f"{kind}: only the IDs of the catalogue, with their lengths",
          {i: {len(f[2]) for f in fs} for i, fs in received.items()},
          {i: {length} for i, (_, length) in MESSAGES.items()})
    for can_id, (period, _) in MESSAGES.items():
        stamps = [f[0] for f in received[can_id]]
        # A missing frame would shift all later ones by a whole period. The
        # first and the last frame are each up to 2 % late on purpose.
        off = stamps[-1] - stamps[0] - (len(stamps) - 1) * period
        enough = len(stamps) >= SECONDS * 10**6 / period - 2
        check(f"{kind}: ID {can_id:03x}, none missing and no drift",
              (enough, abs(off) < 3000 + period / 50), (True, True))
        gaps = [b - a for a, b in zip(stamps, stamps[1:])]
        check(f"{kind}: ID {can_id:03x} is not perfectly regular",
              max(gaps) - min(gaps) > period / 50, True)
        print(f"     {len(stamps)} frames, last one {off:+.0f} us off, "
              f"gaps {min(gaps):.0f} to {max(gaps):.0f} us")
    check_log(kind, frames, rows)

    runs = []
    for seed in (5, 5, 6):
        ids = by_id(record(names[0], listener, 0.5, seed)[1],
                    lambda f: f[1])
        first = min(fs[0][0] for fs in ids.values())
        runs.append(([ids[i][0][0] - first for i in MESSAGES],
                     [[f[2] for f in ids[i][:3]] for i in MESSAGES]))
    (first, first_data), (again, again_data), (other, other_data) = runs
    check(f"{kind}: same seed, same start times",
          max(abs(a - b) for a, b in zip(first, again)) < 3000, True)
    check(f"{kind}: other seed, other start times",
          max(abs(a - b) for a, b in zip(first, other)) > 10000, True)
    check(f"{kind}: the seed also decides the data",
          (first_data == again_data, first_data == other_data), (True, False))

    test_stopping(kind, names[0], listener)

    code, frames, rows, _ = record(
        names[0], listener, 0.5, 1,
        lambda _: must("ip", "link", "set", names[0], "down"))
    check(f"{kind}: stops with an error if the interface goes down", code, 1)
    if kind == "vcan":  # tvcan throws away frames that wait or are on the wire
        extra = len(rows) - len(frames)
        check("vcan: frames that failed are not in the log", extra <= 0, True)


def write_catalog(path, messages):
    with open(path, "w") as f:
        f.write("id,period_us,p10_us,p50_us,p90_us,count,dlc\n")
        for can_id, period, length in messages:
            f.write(f"{can_id:#x},{period},0,0,0,0,{length}\n")
    return path


def test_stopping(kind, interface, listener):
    """Stop many times while frames are being sent: none may be missing."""
    # so many frames that some thread is always between sending and logging
    busy = write_catalog("/tmp/busy.csv",
                         [(0x100 + i, 1000, 1) for i in range(40)])
    wrong = total = 0
    for n in range(40):
        stop = (ctrl_c, subprocess.Popen.terminate)[n % 2]
        code, frames, rows, _ = record(interface, listener, 0.05 + n / 10000,
                                       n, stop, busy, 0.05)
        wrong += (code, len(frames)) != (0, len(rows)) or not rows
        total += len(frames)
    check(f"{kind}: stopped 40 times, log always complete", wrong, 0)
    print(f"     {total} frames in these runs")

    slow = write_catalog("/tmp/slow.csv", [(0x100, 5000, 1), (0x200, 10**8, 1)])
    before = time.monotonic()
    record(interface, listener, 0.2, catalog=slow, rest=0.05)
    check(f"{kind}: does not wait for a message with a period of 100 s",
          time.monotonic() - before < 1, True)


def fresh_interfaces(kind, names, bitrate=None):
    """Start over with empty interfaces (and, for tvcan, a fresh module)."""
    if kind == "tvcan":
        subprocess.run(["rmmod", "tvcan"])
        must("insmod", sys.argv[1], *([f"bitrate={bitrate}"] if bitrate else []))
    for name in names:
        subprocess.run(["ip", "link", "del", name])
        must("ip", "link", "add", name, "type", kind)
        must("ip", "link", "set", name, "up")


def test_dos(kind):
    """A denial-of-service flood of ID 000, labelled in the log."""
    names = ["tvcan0", "tvcan1"] if kind == "tvcan" else ["vcan0"]
    fresh_interfaces(kind, names, 500000 if kind == "tvcan" else None)
    listener = open_listener(names[-1])

    _, frames, rows, summary = record(names[0], listener, 3,
                                      attack="dos:rate=2000,start=1,dur=1")
    attack_frames = [f for f in frames if f[1] == 0x000]
    attack_rows = [r for r in rows if r["label"] == "1"]
    check(f"{kind}: attack frames are 000, class DoS, from the attacker",
          (all(r["id"] == "0x000" and r["class"] == "DoS" and
               r["source"] == "attacker" for r in attack_rows),
           len(attack_rows) == len(attack_frames), attack_frames != []),
          (True, True, True))
    check(f"{kind}: normal frames keep label 0 and class Normal",
          all((r["label"], r["class"]) == ("0", "Normal")
              for r in rows if r["id"] != "0x000"), True)
    print(f"     {len(attack_frames)} attack frames, {summary.split(': ', 1)[1]}")

    if kind == "tvcan":
        # tvcan counts how long the bus is busy: the flood must fill it. The
        # attacker shares the interface with the ECUs, so normal frames still
        # slip through the gaps -- the flood delays them, it does not block them.
        def run(attack=None):
            fresh_interfaces(kind, names, 500000)
            listener = open_listener(names[-1])
            t1, b1 = time.monotonic_ns(), busy_ns()
            frames = record(names[0], listener, 2, attack=attack)[1]
            t2, b2 = time.monotonic_ns(), busy_ns()
            load = 100 * (b2 - b1) / (t2 - t1)
            return load, len([f for f in frames if f[1] != 0x000])

        idle, idle_n = run()
        flood, flood_n = run("dos:rate=100000,start=0,dur=2")
        check("tvcan: the DoS flood dominates the bus",
              (flood > 75, flood > idle + 50), (True, True))
        print(f"     bus load {idle:.0f}% idle vs {flood:.0f}% under the flood; "
              f"normal frames through: {idle_n} vs {flood_n}")


def test_fuzz(kind):
    """Fuzzing: random IDs, lengths and data, labelled Fuzzing in the log."""
    names = ["tvcan0", "tvcan1"] if kind == "tvcan" else ["vcan0"]
    fresh_interfaces(kind, names, 500000 if kind == "tvcan" else None)
    listener = open_listener(names[-1])
    _, _, rows, _ = record(names[0], listener, 3, seed=2,
                           attack="fuzz:rate=1000,start=1,dur=1")
    fuzz = [r for r in rows if r["label"] == "1"]
    ids = {r["id"] for r in fuzz}
    lengths = {int(r["len"]) for r in fuzz}
    check(f"{kind}: fuzz frames are labelled Fuzzing from the attacker",
          (all(r["class"] == "Fuzzing" and r["source"] == "attacker"
               for r in fuzz), len(fuzz) > 500), (True, True))
    check(f"{kind}: fuzz uses many IDs and several lengths",
          (len(ids) > 300, len(lengths) >= 7), (True, True))
    check(f"{kind}: normal frames stay Normal",
          all(r["class"] == "Normal" for r in rows if r["label"] == "0"), True)
    print(f"     {len(fuzz)} fuzz frames, {len(ids)} different IDs, "
          f"lengths {min(lengths)}..{max(lengths)}")

    if kind == "vcan":  # a lossless bus, so the same seed repeats exactly
        def payloads(seed):
            _, _, rows, _ = record("vcan0", open_listener("vcan0"), 2, seed=seed,
                                   attack="fuzz:rate=1000,start=0,dur=1")
            return [(r["id"], r["len"], tuple(r[f"d{i}"] for i in range(8)))
                    for r in rows if r["label"] == "1"][:200]
        same, again, other = payloads(3), payloads(3), payloads(4)
        check("vcan: same seed, same fuzz frames",
              (same == again, same != []), (True, True))
        check("vcan: other seed, other fuzz frames", same != other, True)


def test_spoof(kind):
    """Spoofing: a real ID from the attacker, labelled Spoofing in the log."""
    names = ["tvcan0", "tvcan1"] if kind == "tvcan" else ["vcan0"]
    fresh_interfaces(kind, names, 500000 if kind == "tvcan" else None)
    listener = open_listener(names[-1])
    _, _, rows, _ = record(names[0], listener, 3, seed=2,
                           attack="spoof:id=0x100,data=deadbeef,"
                                  "rate=1000,start=1,dur=1")
    spoof = [r for r in rows if r["label"] == "1"]
    payload = ["DE", "AD", "BE", "EF", "00", "00", "00", "00"]
    check(f"{kind}: spoof frames are 100, Spoofing, with the fixed payload",
          (all(r["id"] == "0x100" and r["class"] == "Spoofing" and
               r["source"] == "attacker" and int(r["len"]) == 4 and
               [r[f"d{i}"] for i in range(8)] == payload for r in spoof),
           len(spoof) > 500), (True, True))
    # the same ID 100 is also sent by its real ECU, with label 0
    real = [r for r in rows if r["id"] == "0x100" and r["label"] == "0"]
    check(f"{kind}: ID 100 also comes from its ECU, labelled Normal",
          (len(real) > 0, all(r["class"] == "Normal" for r in real)),
          (True, True))
    print(f"     {len(spoof)} spoof frames of 100, {len(real)} real 100 frames")


def test_masq(kind):
    """Masquerade: silence the real ECU and take its ID at its own period."""
    names = ["tvcan0", "tvcan1"] if kind == "tvcan" else ["vcan0"]
    fresh_interfaces(kind, names, 500000 if kind == "tvcan" else None)
    listener = open_listener(names[-1])
    # the target ID must be in the catalogue
    code, err = error_of(CATALOG, names[0], f"/tmp/{time.monotonic_ns()}.csv",
                         "attack=masq:id=0x7ff")
    check(f"{kind}: masquerade needs an ID from the catalogue", (code, err),
          (1, "Error: masquerade id 0x7ff is not in the catalogue"))

    start_us, end_us = 1_000_000, 2_000_000  # start=1, dur=1
    _, _, rows, _ = record(names[0], listener, 3, seed=2,
                           attack="masq:id=0x100,data=deadbeef,start=1,dur=1")
    masq = [r for r in rows if r["label"] == "1"]
    payload = ["DE", "AD", "BE", "EF", "00", "00", "00", "00"]
    check(f"{kind}: masquerade frames are 100, Masquerade, fixed payload",
          (all(r["id"] == "0x100" and r["class"] == "Masquerade" and
               r["source"] == "attacker" and int(r["len"]) == 4 and
               [r[f"d{i}"] for i in range(8)] == payload for r in masq),
           len(masq) > 50), (True, True))
    ecu100 = [int(r["t_sent_us"]) for r in rows
              if r["id"] == "0x100" and r["label"] == "0"]
    # the real ECU 100 runs before and after, but is silent during the window
    # (a 5 ms margin absorbs the jitter at the two edges)
    check(f"{kind}: the real ECU 100 is silent during the attack",
          (any(t < start_us for t in ecu100), any(t >= end_us for t in ecu100),
           any(start_us + 5000 <= t < end_us - 5000 for t in ecu100)),
          (True, True, False))
    # the attacker keeps the ECU's ~10 ms period: no rate was given
    times = sorted(int(r["t_sent_us"]) for r in masq)
    gaps = [b - a for a, b in zip(times, times[1:])]
    check(f"{kind}: masquerade keeps the ECU's ~10 ms period",
          9000 < sum(gaps) / len(gaps) < 11000, True)
    print(f"     {len(masq)} masquerade frames, mean gap "
          f"{sum(gaps) / len(gaps):.0f} us, {len(ecu100)} real 100 frames")


def test_susp(kind):
    """Suspension: silence the real ECU and send nothing (no attack rows)."""
    names = ["tvcan0", "tvcan1"] if kind == "tvcan" else ["vcan0"]
    fresh_interfaces(kind, names, 500000 if kind == "tvcan" else None)
    listener = open_listener(names[-1])
    code, err = error_of(CATALOG, names[0], f"/tmp/{time.monotonic_ns()}.csv",
                         "attack=susp:id=0x7ff")
    check(f"{kind}: suspension needs an ID from the catalogue", (code, err),
          (1, "Error: suspension id 0x7ff is not in the catalogue"))

    start_us, end_us = 1_000_000, 2_000_000  # start=1, dur=1
    _, _, rows, _ = record(names[0], listener, 3, seed=2,
                           attack="susp:id=0x100,start=1,dur=1")
    check(f"{kind}: suspension sends no attack frames",
          [r for r in rows if r["label"] == "1"], [])
    ecu100 = [int(r["t_sent_us"]) for r in rows
              if r["id"] == "0x100" and r["label"] == "0"]
    # runs before and after the window, silent in its core (5 ms edge margin)
    check(f"{kind}: ECU 100 runs before and after but is silent in between",
          (any(t < start_us for t in ecu100), any(t >= end_us for t in ecu100),
           any(start_us + 5000 <= t < end_us - 5000 for t in ecu100)),
          (True, True, False))
    check(f"{kind}: the other ECUs keep sending normally",
          all(r["class"] == "Normal" for r in rows if r["id"] != "0x100"), True)
    print(f"     {len(ecu100)} ECU-100 frames, none in the 1..2 s window, "
          "no attack rows")


def test_profile(kind):
    """A payload profile fixes some data bytes and leaves the rest random."""
    names = ["tvcan0", "tvcan1"] if kind == "tvcan" else ["vcan0"]
    fresh_interfaces(kind, names, 500000 if kind == "tvcan" else None)
    listener = open_listener(names[-1])
    _, _, rows, _ = record(names[0], listener, 3, seed=2,
                           profile="examples/profile.csv")

    def bytes_of(can_id):
        return [tuple(r[f"d{i}"] for i in range(8)) for r in rows
                if r["id"] == can_id and r["label"] == "0"]
    b100, b200, b400 = bytes_of("0x100"), bytes_of("0x200"), bytes_of("0x400")
    # 0x100: d0 fixed 00, d7 fixed 01, the middle bytes vary
    check(f"{kind}: profile fixes 0x100's first and last byte",
          (all(b[0] == "00" and b[7] == "01" for b in b100),
           len({b[1] for b in b100}) > 1), (True, True))
    # 0x200: every byte fixed, so all frames are identical
    check(f"{kind}: profile fixes every byte of 0x200",
          len(set(b200)) == 1 and b200[0] ==
          ("AA", "BB", "CC", "DD", "EE", "FF", "00", "11"), True)
    # 0x400 is not in the profile, so its data stays random
    check(f"{kind}: an ID without a profile stays random",
          len({b[0] for b in b400}) > 1, True)
    print(f"     0x100 {len(b100)} frames, 0x200 {len(b200)} (all equal: "
          f"{len(set(b200)) == 1}), 0x400 {len(b400)}")


def test_full_queue():
    """A bus that is far too slow: drop frames, count them, and go on."""
    must("rmmod", "tvcan")
    must("insmod", sys.argv[1], "bitrate=10000")
    for name in ("tvcan0", "tvcan1"):
        must("ip", "link", "add", name, "type", "tvcan")
        must("ip", "link", "set", name, "up")
    # about 180 frames/s, but a frame needs around 10 ms; at the end, the
    # queue (over 40 frames) needs most of a second to become empty
    code, frames, rows, summary = record("tvcan0", open_listener("tvcan1"), 4)
    sent, dropped = (int(word) for word in summary.split() if word.isdigit())
    print(f"     {summary}")
    check("full queue: goes on until Ctrl-C and drops frames",
          (code, dropped > 100), (0, True))
    check("full queue: the log has exactly the frames that arrived",
          (sorted((f[1], f[2].ljust(8, b"\0")) for f in frames), len(rows)),
          (sorted((int(r["id"], 16), bytes.fromhex(
              "".join(r[f"d{i}"] for i in range(8)))) for r in rows), sent))
    planned = sum(4 * 10**6 / period for period, _ in MESSAGES.values())
    check("full queue: sent + dropped is what was planned",
          abs(sent + dropped - planned) < 15, True)


def main():
    must("modprobe", "-a", "can-raw", "can-dev", "vcan")
    check("missing interface", error_of(CATALOG, "nocan0", "/tmp/a.csv"),
          (1, "Error: nocan0: No such device (os error 19)"))
    check("missing catalogue", error_of("nofile", "vcan0", "/tmp/a.csv"),
          (1, "Error: nofile: No such file or directory (os error 2)"))
    check("bad seed", error_of(CATALOG, "vcan0", "/tmp/a.csv", "seed=abc"),
          (1, "Error: bad seed 'abc', use a whole number"))
    check("unknown attack",
          error_of(CATALOG, "vcan0", "/tmp/a.csv", "attack=replay"),
          (1, "Error: unknown attack 'replay', only 'dos', 'fuzz', 'spoof', "
              "'masq' and 'susp' so far"))
    check("dlc only for fuzz",
          error_of(CATALOG, "vcan0", "/tmp/a.csv", "attack=dos:dlc=2"),
          (1, "Error: dlc is only for the fuzz attack"))
    check("spoof needs an id",
          error_of(CATALOG, "vcan0", "/tmp/a.csv", "attack=spoof"),
          (1, "Error: spoof needs a target id, e.g. spoof:id=0x100"))
    check("unknown option", error_of(CATALOG, "vcan0", "/tmp/a.csv", "huh=1"),
          (1, "Error: unknown option 'huh=1', use seed=N, profile=FILE or "
              "attack=SPEC"))
    must("ip", "link", "add", "vcan9", "type", "vcan")
    check("an existing file is not overwritten",
          (error_of(CATALOG, "vcan9", CATALOG)[0], open(CATALOG).read(2)),
          (1, "id"))
    if len(sys.argv) > 1:
        must("insmod", sys.argv[1])
        test_sending("tvcan")
        test_dos("tvcan")
        test_fuzz("tvcan")
        test_spoof("tvcan")
        test_masq("tvcan")
        test_susp("tvcan")
        test_profile("tvcan")
        test_full_queue()
    else:
        test_sending("vcan")
        test_dos("vcan")
        test_fuzz("vcan")
        test_spoof("vcan")
        test_masq("vcan")
        test_susp("vcan")
        test_profile("vcan")
    print("all passed" if not failures else f"{failures} FAILED")
    sys.exit(bool(failures))


main()
