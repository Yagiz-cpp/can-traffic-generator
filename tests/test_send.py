#!/usr/bin/env python3
"""Runs in the virtual machine: are the frames right, and on time?"""
import socket
import struct
import subprocess
import sys
import time

PROGRAM = "target/release/can-traffic-generator"
CATALOG = "examples/catalog.csv"
COUNT = 1000
PERIOD_US = 10000  # of the first message in the example catalogue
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
    frames, times = set(), []
    for _ in range(COUNT):
        data, control, _, _ = listener.recvmsg(16, 64)
        sec, nsec = struct.unpack("=qq", control[0][2])
        frames.add(data)
        times.append((sec * 10**9 + nsec) / 1000)

    check(f"{kind}: always ID 100 with 8 zero bytes", frames,
          {struct.pack("=IB3x8s", 0x100, 8, bytes(8))})
    # Where should frame n be, counted from the first one?
    late = [t - times[0] - n * PERIOD_US for n, t in enumerate(times)]
    gaps = [b - a for a, b in zip(times, times[1:])]
    check(f"{kind}: no drift after {COUNT} frames", abs(late[-1]) < 3000, True)
    print(f"     last frame {late[-1]:+.0f} us off, average period "
          f"{sum(gaps) / len(gaps):.2f} us, gaps {min(gaps):.0f} to "
          f"{max(gaps):.0f} us")

    must("ip", "link", "set", names[0], "down")
    check(f"{kind}: stops with an error if the interface goes down",
          process.wait(timeout=5), 1)


def main():
    must("modprobe", "-a", "can-raw", "can-dev", "vcan")
    check("missing interface", error_of(CATALOG, "nocan0"),
          (1, "Error: nocan0: No such device (os error 19)"))
    check("missing catalogue", error_of("nofile", "vcan0"),
          (1, "Error: nofile: No such file or directory (os error 2)"))
    test_sending("vcan")
    if len(sys.argv) > 1:
        must("insmod", sys.argv[1])
        test_sending("tvcan")
    print("all passed" if not failures else f"{failures} FAILED")
    sys.exit(bool(failures))


main()
