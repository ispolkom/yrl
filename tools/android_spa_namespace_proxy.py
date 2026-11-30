#!/usr/bin/env python3
"""Expose a disposable user/net namespace to one Android AVD on host loopback.

Both TCP and SPA UDP are forwarded to the same namespace loopback address.
The real YRL nftables input hook still decides whether inner TCP may enter.
No payload, address or credential is logged.
"""
import asyncio
import os
import signal
import sys


async def main(pid: int, work: int, spa: int) -> None:
    prefix = ["nsenter", "--target", str(pid), "--user", "--net", "--preserve-credentials"]
    delay_ms = max(0, min(int(os.environ.get("YRL_LAB_TCP_DELAY_MS", "0")), 100))
    active = set()

    def cut() -> None:
        for writer in list(active):
            writer.close()
        print("isolated TCP stream cut", flush=True)

    async def tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        active.add(writer)
        child = await asyncio.create_subprocess_exec(
            *prefix, "socat", "STDIO", f"TCP:127.0.0.1:{work}",
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )

        async def into_child() -> None:
            try:
                while data := await reader.read(32768):
                    child.stdin.write(data)
                    await child.stdin.drain()
                    if delay_ms:
                        await asyncio.sleep(delay_ms / 1000)
            except (ConnectionError, OSError):
                pass
            finally:
                child.stdin.close()

        async def from_child() -> None:
            try:
                while data := await child.stdout.read(32768):
                    writer.write(data)
                    await writer.drain()
            except (ConnectionError, OSError):
                pass
            finally:
                writer.close()

        await asyncio.gather(into_child(), from_child())
        await child.wait()
        active.discard(writer)

    class Udp(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, _addr) -> None:
            async def forward() -> None:
                child = await asyncio.create_subprocess_exec(
                    *prefix, "python3", "-c",
                    "import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(sys.stdin.buffer.read(),('127.0.0.1',int(sys.argv[1])))",
                    str(spa), stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                child.stdin.write(data)
                await child.stdin.drain()
                child.stdin.close()
                await child.wait()
            asyncio.create_task(forward())

    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGUSR1, cut)
    transport, _ = await loop.create_datagram_endpoint(Udp, local_addr=("127.0.0.1", spa))
    server = await asyncio.start_server(tcp, "127.0.0.1", work)
    print("isolated SPA namespace proxy ready", flush=True)
    try:
        async with server:
            await server.serve_forever()
    finally:
        transport.close()


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: android_spa_namespace_proxy.py NAMESPACE_PID WORK_PORT SPA_PORT")
    asyncio.run(main(*map(int, sys.argv[1:])))
