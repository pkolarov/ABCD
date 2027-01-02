#!/usr/bin/env python3
"""Stands in for an HTTPS tunnel in app-test.sh. It ends TLS with the
certificate it is given and passes the bytes on to a plain WebSocket listener
on this computer. It writes down the name asked for in TLS (SNI) and the Host
header of each connection. Listens on 127.0.0.1 only. Needs only python3.

  tls-proxy.py LISTEN-PORT NODE-PORT CERTIFICATE.pem KEY.pem
"""

import asyncio
import ssl
import sys


def say(text):
    print(text, flush=True)


async def pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (OSError, ssl.SSLError):
        pass
    finally:
        writer.close()


async def main(listen, node, certificate, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    context.sni_callback = lambda connection, name, _: setattr(connection, "dds_sni", name)

    async def serve(reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n")
            host = next((line.split(":", 1)[1].strip() for line in lines[1:] if line.lower().startswith("host:")), "-")
            name = getattr(writer.get_extra_info("ssl_object"), "dds_sni", None)
            say("request sni=%s host=%s line=%r" % (name, host, lines[0]))
            from_node, to_node = await asyncio.open_connection("127.0.0.1", node)
        except (OSError, ssl.SSLError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as error:
            say("not passed on: %r" % error)
            writer.close()
            return
        to_node.write(head)
        await asyncio.gather(pipe(reader, to_node), pipe(from_node, writer))
        say("closed")

    server = await asyncio.start_server(serve, "127.0.0.1", listen, ssl=context)
    say("listening")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main(int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]))
