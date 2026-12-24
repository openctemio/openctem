#!/usr/bin/env python3
"""A TCP forward on a throwaway host of the first-day test, standing in for an
SSH tunnel: forward.py <listen address> <port> <to address> <port>."""

import socket
import sys
import threading


def pump(src: socket.socket, dst: socket.socket) -> None:
    try:
        while data := src.recv(65536):
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def main() -> None:
    addr, port, to_addr, to_port = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
    server = socket.create_server((addr, port))
    while True:
        client, _ = server.accept()
        try:
            target = socket.create_connection((to_addr, to_port), 10)
            target.settimeout(None)
        except OSError:
            client.close()
            continue
        for a, b in ((client, target), (target, client)):
            threading.Thread(target=pump, args=(a, b), daemon=True).start()


if __name__ == "__main__":
    main()
