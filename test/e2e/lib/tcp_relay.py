#!/usr/bin/env python3
"""Plain TCP relay for the e2e suites: listen on --listen, forward each connection to
--to (host:port), bytes untouched (TLS passes through).

Core's /xmlrpc.php refuses a request whose source is the firewall's own address, so
the lab firewall cannot be its own HA peer directly. Sent through this relay on the
host, the request arrives from the host's address and core's real XML-RPC handler
takes it."""
import argparse
import asyncio

ap = argparse.ArgumentParser()
ap.add_argument("--listen", type=int, required=True)
ap.add_argument("--to", required=True)
args = ap.parse_args()
host, port = args.to.rsplit(":", 1)


async def pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()


async def handle(client_r, client_w):
    try:
        up_r, up_w = await asyncio.open_connection(host, int(port))
    except OSError:
        client_w.close()
        return
    await asyncio.gather(pipe(client_r, up_w), pipe(up_r, client_w), return_exceptions=True)


async def main():
    server = await asyncio.start_server(handle, "0.0.0.0", args.listen, reuse_address=True)
    async with server:
        await server.serve_forever()


asyncio.run(main())
