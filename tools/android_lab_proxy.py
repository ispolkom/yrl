#!/usr/bin/env python3
"""Disposable localhost byte-stream fault proxy for the Android AVD lab.

SIGUSR1 closes current streams; new connections are accepted for YRL RESUME.
No bytes, addresses, identities or credentials are logged.
"""
import asyncio
import signal
import sys


async def main(listen: int, target: int) -> None:
    active = set()
    cuts = 0

    def cut() -> None:
        nonlocal cuts
        cuts += 1
        for writer in list(active):
            writer.close()
        print(f"cut {cuts}", flush=True)

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            upstream_reader, upstream_writer = await asyncio.open_connection("127.0.0.1", target)
        except OSError:
            writer.close()
            return
        active.update((writer, upstream_writer))

        async def pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            try:
                while data := await src.read(32768):
                    dst.write(data)
                    await dst.drain()
            except (OSError, ConnectionError):
                pass
            finally:
                dst.close()

        await asyncio.gather(pump(reader, upstream_writer), pump(upstream_reader, writer))
        active.discard(writer)
        active.discard(upstream_writer)

    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGUSR1, cut)
    server = await asyncio.start_server(handle, "127.0.0.1", listen)
    print("fault proxy ready", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: android_lab_proxy.py LISTEN_PORT TARGET_PORT")
    asyncio.run(main(int(sys.argv[1]), int(sys.argv[2])))
