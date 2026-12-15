"""An aioquic peer for MicroProxy's RESET_STREAM_AT interoperability tests
(draft-ietf-quic-reliable-stream-reset-11: frame 0x24, transport parameter 0x1d).

Raw QUIC streams with the ALPN "microproxy-test". Stream data is the pattern byte i = (7 * i + 3)
mod 251, which both sides can produce and check. aioquic advertises reset_stream_at unless
--no-reset-stream-at is given. Frames are counted from aioquic's in-memory qlog.

As a server ("server" command) it prints "LISTENING <port>" once bound, then:

* on a client bidirectional stream carrying exactly b"send <size> <reliable> <code>": writes
  <size> pattern bytes and resets the stream with RESET_STREAM_AT at <reliable>, before sending any
  of them, so no more than <reliable> bytes leave;
* on a client bidirectional stream carrying exactly b"stats": answers with
  b"peer=<0|1> sent=<n> received=<n>": whether the client advertised reset_stream_at, and the
  RESET_STREAM_AT frames this connection sent and received so far;
* on any other client bidirectional stream: reads it, and when the client resets it prints
  "RESET <stream id> <error code> <bytes received> <1 if they are the pattern, else 0>" and
  answers on the stream with the same fields;
* it runs until stdin closes.

As a client ("client" command) it connects and, with --send <size> <reliable> <code>, writes
<size> pattern bytes on a new bidirectional stream and resets it the same way, then waits for the
server's answer on that stream; with --receive <size> <reliable> <code>, it sends
b"send <size> <reliable> <code>" on a new bidirectional stream and reads until the server resets
it. It prints one "RESULT <json>" line and exits with status 0 if every step completed.
"""

import argparse
import asyncio
import contextlib
import json
import socket
import ssl
import sys

from aioquic.asyncio import serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import StreamDataReceived, StreamReset
from aioquic.quic.logger import QuicLogger

ALPN = "microproxy-test"


def emit(line):
    print(line, flush=True)


def pattern(size):
    return bytes((7 * i + 3) % 251 for i in range(size))


def frames(quic):
    """RESET_STREAM_AT frames this connection sent and received, from its qlog."""
    counts = {"quic:packet_sent": 0, "quic:packet_received": 0}
    for event in quic._quic_logger._events if quic._quic_logger else []:
        if event["name"] in counts:
            counts[event["name"]] += sum(
                1 for f in event["data"].get("frames", []) if f.get("frame_type") == "reset_stream_at"
            )
    return counts["quic:packet_sent"], counts["quic:packet_received"]


def configuration(args, is_client):
    c = QuicConfiguration(
        alpn_protocols=[ALPN],
        is_client=is_client,
        max_data=64 * 1024 * 1024,
        max_stream_data=16 * 1024 * 1024,
        idle_timeout=30.0,
        reliable_stream_reset=not args.no_reset_stream_at,
    )
    c.quic_logger = QuicLogger()
    return c


def send_reset_at(protocol, sid, size, reliable, code):
    """Writes the pattern and resets at once, so only the reliable prefix is ever sent."""
    quic = protocol._quic
    quic.send_stream_data(sid, pattern(size), end_stream=False)
    quic.reset_stream_at(sid, code, reliable)
    protocol.transmit()


class Received:
    """A stream's data, up to the peer's reset."""

    def __init__(self):
        self.data = bytearray()
        self.done = asyncio.get_running_loop().create_future()

    def fields(self, code):
        ok = 1 if bytes(self.data) == pattern(len(self.data)) else 0
        return code, len(self.data), ok


class ServerProtocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._buffers = {}

    def quic_event_received(self, event):
        quic = self._quic
        if isinstance(event, StreamDataReceived) and not event.stream_id & 2:
            sid = event.stream_id
            buffered = self._buffers.setdefault(sid, Received())
            buffered.data += event.data
            if not event.end_stream:
                return
            del self._buffers[sid]
            command = bytes(buffered.data)
            if command.startswith(b"send "):
                size, reliable, code = (int(x) for x in command.split()[1:])
                send_reset_at(self, sid, size, reliable, code)
                emit("SENT %d" % sid)
            elif command == b"stats":
                sent, received = frames(quic)
                peer = 1 if quic._remote_reset_stream_at else 0
                quic.send_stream_data(sid, b"peer=%d sent=%d received=%d" % (peer, sent, received), end_stream=True)
                self.transmit()
            else:
                quic.send_stream_data(sid, b"fin %d" % len(command), end_stream=True)
                self.transmit()
        elif isinstance(event, StreamReset):
            buffered = self._buffers.pop(event.stream_id, Received())
            code, size, ok = buffered.fields(event.error_code)
            emit("RESET %d %d %d %d" % (event.stream_id, code, size, ok))
            # The stream's send side is still open: answer there
            quic.send_stream_data(event.stream_id, b"%d %d %d" % (code, size, ok), end_stream=True)
            self.transmit()


class ClientProtocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.streams = {}

    def stream(self, sid):
        return self.streams.setdefault(sid, Received())

    def quic_event_received(self, event):
        if isinstance(event, StreamDataReceived):
            r = self.stream(event.stream_id)
            r.data += event.data
            if event.end_stream and not r.done.done():
                r.done.set_result(("fin", None))
        elif isinstance(event, StreamReset):
            r = self.stream(event.stream_id)
            if not r.done.done():
                r.done.set_result(("reset", event.error_code))


@contextlib.asynccontextmanager
async def connect(host, port, config):
    """aioquic's connect() on an IPv4 socket: its own binds a dual-stack IPv6 one, which not every
    test machine has."""
    loop = asyncio.get_running_loop()
    connection = QuicConnection(configuration=config)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 0))
    transport, protocol = await loop.create_datagram_endpoint(lambda: ClientProtocol(connection), sock=sock)
    try:
        protocol.connect((host, port))
        await protocol.wait_connected()
        yield protocol
    finally:
        protocol.close()
        await protocol.wait_closed()
        transport.close()


async def client(args):
    config = configuration(args, True)
    config.server_name = args.server_name
    config.load_verify_locations(cafile=args.ca)
    config.verify_mode = ssl.CERT_REQUIRED
    result = {"ok": False}
    async with connect(args.host, args.port, config) as protocol:
        quic = protocol._quic
        result["peer_reset_stream_at"] = bool(quic._remote_reset_stream_at)
        if args.send:
            size, reliable, code = args.send
            sid = quic.get_next_available_stream_id()
            send_reset_at(protocol, sid, size, reliable, code)
            kind, _ = await asyncio.wait_for(protocol.stream(sid).done, 20)
            if kind != "fin":
                raise AssertionError("the server reset the answer stream")
            answer = bytes(protocol.stream(sid).data).split()
            result["server_saw"] = {"code": int(answer[0]), "bytes": int(answer[1]), "pattern": answer[2] == b"1"}
        if args.receive:
            size, reliable, code = args.receive
            sid = quic.get_next_available_stream_id()
            quic.send_stream_data(sid, b"send %d %d %d" % (size, reliable, code), end_stream=True)
            protocol.transmit()
            kind, error = await asyncio.wait_for(protocol.stream(sid).done, 20)
            if kind != "reset":
                raise AssertionError("the server finished the stream instead of resetting it")
            got = bytes(protocol.stream(sid).data)
            result["received"] = {"code": error, "bytes": len(got), "pattern": got == pattern(len(got))}
        sent, received = frames(quic)
        result.update(ok=True, reset_stream_at_sent=sent, reset_stream_at_received=received)
    print("RESULT " + json.dumps(result), flush=True)
    return 0


async def server(args):
    config = configuration(args, False)
    config.load_cert_chain(args.certificate, args.private_key)
    srv = await serve(args.host, args.port, configuration=config, create_protocol=ServerProtocol)
    emit("LISTENING %d" % srv._transport.get_extra_info("sockname")[1])
    await asyncio.get_running_loop().run_in_executor(None, sys.stdin.read)
    srv.close()
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="aioquic RESET_STREAM_AT peer for interop tests")
    parser.add_argument("--no-reset-stream-at", action="store_true", help="do not advertise reset_stream_at")
    sub = parser.add_subparsers(dest="role", required=True)
    s = sub.add_parser("server")
    s.add_argument("--certificate", required=True)
    s.add_argument("--private-key", required=True)
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=0)
    c = sub.add_parser("client")
    c.add_argument("host")
    c.add_argument("port", type=int)
    c.add_argument("--ca", required=True)
    c.add_argument("--server-name", default="localhost")
    c.add_argument("--send", type=int, nargs=3, metavar=("SIZE", "RELIABLE", "CODE"))
    c.add_argument("--receive", type=int, nargs=3, metavar=("SIZE", "RELIABLE", "CODE"))
    args = parser.parse_args()
    if args.role == "server":
        sys.exit(asyncio.run(server(args)))
    try:
        sys.exit(asyncio.run(client(args)))
    except Exception as e:  # report every failure the same way
        print("RESULT " + json.dumps({"ok": False, "error": "%s: %s" % (type(e).__name__, e)}), flush=True)
        sys.exit(1)
