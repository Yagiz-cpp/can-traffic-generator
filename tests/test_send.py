#!/usr/bin/env python3
"""Runs in the virtual machine: are the frames right, and on time?"""
import csv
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
    s.bind((interface,))
    return s


def record(interface, listener, seconds, seed, stop):
    """Run the program until stop(process). Returns its exit code, the frames
    as (time in us, ID, data) and the lines of its log."""
    log = f"/tmp/{time.monotonic_ns()}.csv"
    process = subprocess.Popen([PROGRAM, CATALOG, interface, log, str(seed)],
                               stdout=subprocess.DEVNULL)
    frames = []
    end = time.monotonic() + seconds
    listener.settimeout(2)
    while True:
        if end and time.monotonic() > end:
            stop(process)
            process.wait(timeout=5)
            listener.settimeout(0.2)  # only fetch what was already sent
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
        return process.returncode, frames, list(csv.DictReader(f))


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
        # killed between sending and logging: at most the last frame of an ECU
        missing += len(sent) - len(lines) not in (0, 1)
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
    kill = subprocess.Popen.kill

    _, frames, rows = record(names[0], listener, SECONDS, 1, kill)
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
        ids = by_id(record(names[0], listener, 0.5, seed, kill)[1],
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

    code, frames, rows = record(
        names[0], listener, 0.5, 1,
        lambda _: must("ip", "link", "set", names[0], "down"))
    check(f"{kind}: stops with an error if the interface goes down", code, 1)
    if kind == "vcan":  # tvcan throws away frames that wait or are on the wire
        extra = len(rows) - len(frames)
        check("vcan: frames that failed are not in the log", extra <= 0, True)


def main():
    must("modprobe", "-a", "can-raw", "can-dev", "vcan")
    check("missing interface", error_of(CATALOG, "nocan0", "/tmp/a.csv"),
          (1, "Error: nocan0: No such device (os error 19)"))
    check("missing catalogue", error_of("nofile", "vcan0", "/tmp/a.csv"),
          (1, "Error: nofile: No such file or directory (os error 2)"))
    check("bad seed", error_of(CATALOG, "vcan0", "/tmp/a.csv", "abc"),
          (1, "Error: bad seed 'abc', use a whole number"))
    must("ip", "link", "add", "vcan9", "type", "vcan")
    check("an existing file is not overwritten",
          (error_of(CATALOG, "vcan9", CATALOG)[0], open(CATALOG).read(2)),
          (1, "id"))
    if len(sys.argv) > 1:
        must("insmod", sys.argv[1])
        test_sending("tvcan")
    else:
        test_sending("vcan")
    print("all passed" if not failures else f"{failures} FAILED")
    sys.exit(bool(failures))


main()
