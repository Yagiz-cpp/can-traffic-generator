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


def test_sending(kind):
    # two interfaces: on tvcan, frames also have to reach the other node
    names = [f"{kind}0", f"{kind}1"] if kind == "tvcan" else ["vcan0"]
    for name in names:
        must("ip", "link", "add", name, "type", kind)
        must("ip", "link", "set", name, "up")
    listener = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
    listener.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
    listener.settimeout(2)
    listener.bind((names[-1],))

    process = subprocess.Popen([PROGRAM, CATALOG, names[0]],
                               stdout=subprocess.DEVNULL)
    times, wrong = {can_id: [] for can_id in MESSAGES}, []
    end = time.monotonic() + SECONDS
    while time.monotonic() < end:
        frame, control, _, _ = listener.recvmsg(16, 64)
        sec, nsec = struct.unpack("=qq", control[0][2])
        can_id = struct.unpack_from("=I", frame)[0]
        length = MESSAGES.get(can_id, (0, 0))[1]
        if frame != struct.pack("=IB3x8s", can_id, length, bytes(8)):
            wrong.append(frame)
        times.setdefault(can_id, []).append((sec * 10**9 + nsec) / 1000)

    check(f"{kind}: only the IDs of the catalogue", set(times), set(MESSAGES))
    check(f"{kind}: right length and data", wrong, [])
    for can_id, (period, _) in MESSAGES.items():
        stamps = times[can_id]
        # a missing frame would shift all later ones by a whole period
        off = stamps[-1] - stamps[0] - (len(stamps) - 1) * period
        enough = len(stamps) >= SECONDS * 10**6 / period - 2
        check(f"{kind}: ID {can_id:03x}, none missing and no drift",
              (enough, abs(off) < 3000), (True, True))
        gaps = [b - a for a, b in zip(stamps, stamps[1:])]
        print(f"     {len(stamps)} frames, last one {off:+.0f} us off, "
              f"gaps {min(gaps):.0f} to {max(gaps):.0f} us")

    must("ip", "link", "set", names[0], "down")
    check(f"{kind}: stops with an error if the interface goes down",
          process.wait(timeout=5), 1)


def main():
    must("modprobe", "-a", "can-raw", "can-dev", "vcan")
    check("missing interface", error_of(CATALOG, "nocan0"),
          (1, "Error: nocan0: No such device (os error 19)"))
    check("missing catalogue", error_of("nofile", "vcan0"),
          (1, "Error: nofile: No such file or directory (os error 2)"))
    if len(sys.argv) > 1:
        must("insmod", sys.argv[1])
        test_sending("tvcan")
    else:
        test_sending("vcan")
    print("all passed" if not failures else f"{failures} FAILED")
    sys.exit(bool(failures))


main()
