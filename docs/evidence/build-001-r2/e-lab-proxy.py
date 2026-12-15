"""Temporary Debian lab VM relay for Android emulator (no host network changes).

Emulator 10.0.2.2:33333/33334 -> QEMU localhost forwards -> this lab VM ->
192.168.77.12:2222/2223. The SPA datagram is passed byte-for-byte; the
Gatekeeper still verifies it and opens the TCP port only for this VM's IP.
"""
import socket
import threading

SERVER = "192.168.77.12"


def copy(source, destination):
    try:
        while chunk := source.recv(65536):
            destination.sendall(chunk)
    except OSError:
        pass
    finally:
        try:
            destination.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def tcp_session(client):
    try:
        server = socket.create_connection((SERVER, 2222), timeout=10)
        with client, server:
            a = threading.Thread(target=copy, args=(client, server))
            a.start()
            copy(server, client)
            a.join()
    except OSError:
        client.close()


def udp():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", 33334))
        while True:
            packet, _ = sock.recvfrom(4096)
            sock.sendto(packet, (SERVER, 2223))


threading.Thread(target=udp, daemon=True).start()
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", 33333))
    listener.listen(16)
    while True:
        threading.Thread(target=tcp_session, args=(listener.accept()[0],), daemon=True).start()
