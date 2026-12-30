#!/usr/bin/env python3
"""Runs in the virtual machine: are the frames right, and on time?"""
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
    s.settimeout(2)
    s.bind((interface,))
    return s


def record(interface, listener, seconds, seed=1):
    """Start the program. Returns it, the times of each ID and wrong frames."""
    process = subprocess.Popen([PROGRAM, CATALOG, interface, str(seed)],
                               stdout=subprocess.DEVNULL)
    times, wrong = {can_id: [] for can_id in MESSAGES}, []
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        frame, control, _, _ = listener.recvmsg(16, 64)
        sec, nsec = struct.unpack("=qq", control[0][2])
        can_id = struct.unpack_from("=I", frame)[0]
        length = MESSAGES.get(can_id, (0, 0))[1]
        if frame != struct.pack("=IB3x8s", can_id, length, bytes(8)):
            wrong.append(frame)
        times.setdefault(can_id, []).append((sec * 10**9 + nsec) / 1000)
    return process, times, wrong


def first_frames(interface, listener, seed):
    """When does each ID start, in us after the first frame of any ID?"""
    process, times, _ = record(interface, listener, 0.5, seed)
    process.kill()
    process.wait()
    listener.setblocking(False)
    try:
        while True:
            listener.recv(16)  # left over from this run
    except BlockingIOError:
        listener.settimeout(2)
    return [stamps[0] - min(t[0] for t in times.values())
            for stamps in times.values()]


def test_sending(kind):
    # two interfaces: on tvcan, frames also have to reach the other node
    names = [f"{kind}0", f"{kind}1"] if kind == "tvcan" else ["vcan0"]
    for name in names:
        must("ip", "link", "add", name, "type", kind)
        must("ip", "link", "set", name, "up")
    listener = open_listener(names[-1])

    process, times, wrong = record(names[0], listener, SECONDS)
    check(f"{kind}: only the IDs of the catalogue", set(times), set(MESSAGES))
    check(f"{kind}: right length and data", wrong, [])
    for can_id, (period, _) in MESSAGES.items():
        stamps = times[can_id]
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

    process.kill()
    process.wait()
    time.sleep(0.1)
    listener.close()
    listener = open_listener(names[-1])
    first, again, other = (first_frames(names[0], listener, seed)
                           for seed in (5, 5, 6))
    check(f"{kind}: same seed, same start times",
          max(abs(a - b) for a, b in zip(first, again)) < 3000, True)
    check(f"{kind}: other seed, other start times",
          max(abs(a - b) for a, b in zip(first, other)) > 10000, True)
    print("     start times in ms, seed 5, 5 and 6: " + " | ".join(
        " ".join(f"{t / 1000:.1f}" for t in run) for run in (first, again, other)))

    process, _, _ = record(names[0], listener, 0.5)
    must("ip", "link", "set", names[0], "down")
    check(f"{kind}: stops with an error if the interface goes down",
          process.wait(timeout=5), 1)


def main():
    must("modprobe", "-a", "can-raw", "can-dev", "vcan")
    check("missing interface", error_of(CATALOG, "nocan0"),
          (1, "Error: nocan0: No such device (os error 19)"))
    check("missing catalogue", error_of("nofile", "vcan0"),
          (1, "Error: nofile: No such file or directory (os error 2)"))
    check("bad seed", error_of(CATALOG, "vcan0", "abc"),
          (1, "Error: bad seed 'abc', use a whole number"))
    if len(sys.argv) > 1:
        must("insmod", sys.argv[1])
        test_sending("tvcan")
    else:
        test_sending("vcan")
    print("all passed" if not failures else f"{failures} FAILED")
    sys.exit(bool(failures))


main()
