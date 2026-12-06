#!/usr/bin/env python3
"""Drive the real daemon with fragmented framed loopback bytes."""

import argparse
import socket
import struct


def digest64(data: bytes) -> int:
    value = 0xCBF29CE484222325
    for byte in data:
        value ^= byte
        value = (value * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return value


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("address", help="HOST:PORT printed by handlemuxd; IPv6 uses [::1]:PORT")
    parser.add_argument("--payload", default="HandleMux\0byte-proof")
    args = parser.parse_args()
    host, port = args.address.rsplit(":", 1)
    # SocketAddr Display renders IPv6 hosts in brackets; getaddrinfo does not
    # want them, so strip the brackets for both families.
    host = host.strip("[]")
    payload = args.payload.encode("utf-8")
    frame = struct.pack(">IQQ", len(payload), 1, digest64(payload)) + payload
    with socket.create_connection((host, int(port)), timeout=5) as stream:
        for offset in range(0, len(frame), 3):
            stream.sendall(frame[offset : offset + 3])
        stream.shutdown(socket.SHUT_WR)
        echoed = b""
        while len(echoed) < len(frame):
            chunk = stream.recv(len(frame) - len(echoed))
            if not chunk:
                break
            echoed += chunk
    if echoed != frame:
        raise SystemExit(f"echo mismatch: sent {len(frame)} bytes, got {len(echoed)}")
    print(f"echo_bytes={len(payload)} digest={digest64(payload):016x}")


if __name__ == "__main__":
    main()
