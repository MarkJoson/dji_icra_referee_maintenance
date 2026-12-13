#!/usr/bin/env python3
"""Tiny client for the dumper command channel (TCP 60011).

Commands: put LOCAL REMOTE | get REMOTE LOCAL | sh CMD | uninstall | reboot | quit
Usage: python3 -I rmd_shell.py HOST [--port 60011] [--token T]
       python3 -I rmd_shell.py HOST -c 'sh md5sum /usr/bin/wifiapp'
"""
import argparse
import shlex
import socket
import sys

DEFAULT_TOKEN = "rmdump-shell"


def connect(host, port, token):
    s = socket.create_connection((host, port), timeout=15)
    f = s.makefile("rb")
    banner = f.readline().decode(errors="replace").strip()
    if banner != "AUTH":
        raise SystemExit(f"unexpected banner {banner!r}")
    s.sendall(f"TOKEN {token}\n".encode())
    reply = f.readline().decode(errors="replace").strip()
    if reply != "OK":
        raise SystemExit(reply)
    s.settimeout(None)
    return s, f


def cmd_put(s, f, local, remote):
    data = open(local, "rb").read()
    s.sendall(f"put {remote} {len(data)}\n".encode())
    s.sendall(data)
    print(f.readline().decode(errors="replace").strip())


def cmd_get(s, f, remote, local):
    s.sendall(f"get {remote}\n".encode())
    head = f.readline().decode(errors="replace").strip()
    if not head.startswith("OK "):
        print(head)
        return
    size = int(head.split()[1])
    data = f.read(size)
    open(local, "wb").write(data)
    if len(data) != size:
        print(f"short get {remote}: {len(data)} of {size} bytes -> {local}")
    else:
        print(f"got {remote} -> {local} ({size} bytes)")


def cmd_sh(s, f, command):
    s.sendall(f"sh {command}\n".encode())
    while True:
        line = f.readline()
        if not line:
            return
        text = line.decode(errors="replace")
        if text.startswith("DONE "):
            print(f"[rc {text.split()[1].strip()}]")
            return
        sys.stdout.write(text)


def one(s, f, line):
    parts = shlex.split(line)
    if not parts:
        return
    c = parts[0]
    if c == "put" and len(parts) == 3:
        cmd_put(s, f, parts[1], parts[2])
    elif c == "get" and len(parts) == 3:
        cmd_get(s, f, parts[1], parts[2])
    elif c == "sh" and len(parts) >= 2:
        cmd_sh(s, f, line.split(" ", 1)[1])
    elif c in ("uninstall", "reboot", "quit", "help"):
        s.sendall((c + "\n").encode())
        print(f.readline().decode(errors="replace").strip())
    else:
        print("usage: put LOCAL REMOTE | get REMOTE LOCAL | sh CMD | uninstall | reboot | quit")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("host")
    ap.add_argument("--port", type=int, default=60011)
    ap.add_argument("--token", default=DEFAULT_TOKEN)
    ap.add_argument("-c", action="append", default=[], help="run command(s) then quit")
    a = ap.parse_args()
    s, f = connect(a.host, a.port, a.token)
    if a.c:
        try:
            for line in a.c:
                one(s, f, line)
            s.sendall(b"quit\n")
            print(f.readline().decode(errors="replace").strip())
        finally:
            s.close()
        return
    print("commands: put/get/sh/uninstall/reboot/quit")
    try:
        for line in sys.stdin:
            line = line.rstrip("\n")
            if line == "quit":
                s.sendall(b"quit\n")
                print(f.readline().decode(errors="replace").strip())
                break
            one(s, f, line)
    finally:
        s.close()


if __name__ == "__main__":
    main()
