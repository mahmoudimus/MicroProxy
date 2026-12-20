"""A gRPC server on grpcio, for MicroProxy's gRPC interop tests.

The service interop.Interop, with generic handlers on raw bytes, so no generated code:

* Echo (unary): the request back; the initial metadata carries the request's "via" and
  "x-client-bin" back, the trailing metadata "x-length";
* Split (server streaming): the request is "count,size"; count messages of size bytes, the i-th
  filled with i mod 256;
* Collect (client streaming): "<messages> <bytes> <sha256>" of everything received;
* Chat (bidirectional): each message back, uppercased, as soon as it arrives;
* Fail (unary): INVALID_ARGUMENT with a message, a google.rpc.Status in grpc-status-details-bin
  (hand-encoded, carrying a google.rpc.ErrorInfo), and "x-failure: yes";
* Wait (unary): blocks until the call ends, as its deadline does;
* Hold (server streaming): sends "started", then blocks until the call ends, as the client's
  cancellation does.

Also grpc.health.v1.Health/Check (unary), hand-encoded too: SERVING for the whole server ("") and
interop.Interop, NOT_SERVING for interop.Down, and NOT_FOUND for any other service, as grpcio's
health servicer answers; it prints "CALL Health <service>".

Also envoy.service.auth.v3.Authorization/Check (unary), hand-encoded too: a request whose "authorization"
is "Bearer good" is allowed, with the header x-user set and authorization removed; with another, denied
with 401; without one, the call fails with UNAVAILABLE.

Stdout gets "LISTENING <port>" once bound, then one line per event: "CALL <method> ...",
"WAIT remaining=<seconds|none>", "WAIT_ENDED active=<bool>", "HOLD remaining=<seconds|none>" and
"HOLD_ENDED active=<bool>". It runs until stdin closes.

It serves TLS with --certificate and --private-key, or, with --insecure, HTTP/2 with prior
knowledge (h2c) over plain TCP.
"""

import argparse
import hashlib
import sys
import threading
from concurrent import futures

import grpc

MAX_MESSAGE = 64 * 1024 * 1024
ENDED_WAIT = 60

_out = threading.Lock()


def emit(line):
    with _out:
        print(line, flush=True)


def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def field(number, value):
    """A protobuf field: an int as a varint, bytes or str length-delimited."""
    if isinstance(value, int):
        return varint(number << 3) + varint(value)
    if isinstance(value, str):
        value = value.encode()
    return varint(number << 3 | 2) + varint(len(value)) + value


def status_details(code, message):
    """google.rpc.Status{code, message, details: [Any(google.rpc.ErrorInfo)]}."""
    error_info = field(1, "BAD_INPUT") + field(2, "interop.test")
    any_ = field(1, "type.googleapis.com/google.rpc.ErrorInfo") + field(2, error_info)
    return field(1, code) + field(2, message) + field(3, any_)


class _Status(grpc.Status):
    def __init__(self, code, details, trailing_metadata):
        self.code = code
        self.details = details
        self.trailing_metadata = trailing_metadata


def remaining(context):
    """The seconds left before the call's deadline, or "none" (grpcio says None or "forever")."""
    r = context.time_remaining()
    return "none" if r is None or r > 1e9 else "%.3f" % r


def await_end(context):
    """Blocks until the call ends (deadline or cancellation), at most ENDED_WAIT seconds."""
    ended = threading.Event()
    if not context.add_callback(ended.set):
        ended.set()
    ended.wait(ENDED_WAIT)
    return context.is_active()


def echo(request, context):
    metadata = dict(context.invocation_metadata())
    initial = [("x-echo-via", metadata.get("via", "none"))]
    if "x-client-bin" in metadata:
        initial.append(("x-client-bin", metadata["x-client-bin"]))
    context.send_initial_metadata(initial)
    context.set_trailing_metadata([("x-length", str(len(request)))])
    emit("CALL Echo %d" % len(request))
    return request


def split(request, context):
    count, size = (int(x) for x in request.decode().split(","))
    emit("CALL Split %d %d" % (count, size))
    for i in range(count):
        yield bytes([i % 256]) * size


def collect(request_iterator, context):
    n, total, digest = 0, 0, hashlib.sha256()
    for m in request_iterator:
        n += 1
        total += len(m)
        digest.update(m)
    emit("CALL Collect %d %d" % (n, total))
    return ("%d %d %s" % (n, total, digest.hexdigest())).encode()


def chat(request_iterator, context):
    n = 0
    for m in request_iterator:
        n += 1
        yield m.upper()
    emit("CALL Chat %d" % n)


def fail(request, context):
    message = "invalid: " + request.decode()
    code = grpc.StatusCode.INVALID_ARGUMENT
    emit("CALL Fail")
    context.abort_with_status(_Status(code, message, (
        ("grpc-status-details-bin", status_details(code.value[0], message)),
        ("x-failure", "yes"))))


def wait(request, context):
    emit("WAIT remaining=" + remaining(context))
    emit("WAIT_ENDED active=%s" % await_end(context))
    return b""


def hold(request, context):
    """Sends "started", then holds the call open until it ends; "HOLD_ENDED" says how it ended.

    The end line comes from the call's termination callback, added before the first message, not
    from code after the yield: once a message is sent, grpcio resumes a streaming handler only if
    the call is still active, so when the client's cancellation arrives before the send of
    "started" has completed on the server, the handler is never resumed. The handler never ends
    the call itself (no status before the wait gives up), so "active=False" is the client's
    cancellation having reached the server; "active=True" is the wait giving up first.
    """
    emit("HOLD remaining=" + remaining(context))
    ended = threading.Event()
    reported = threading.Lock()

    def report(active):
        if reported.acquire(blocking=False):
            emit("HOLD_ENDED active=%s" % active)

    def on_end():
        report(context.is_active())
        ended.set()

    if not context.add_callback(on_end):
        on_end()
    yield b"started"
    if not ended.wait(ENDED_WAIT):
        report(True)


def read_varint(message, i):
    value, shift = 0, 0
    while True:
        b = message[i]
        i += 1
        value |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return value, i


def health(request, context):
    """grpc.health.v1.HealthCheckRequest{service = 1} in, HealthCheckResponse{status = 1} out."""
    service, i = "", 0
    while i < len(request):
        tag, i = read_varint(request, i)
        if tag & 7 == 2:
            n, i = read_varint(request, i)
            if tag >> 3 == 1:
                service = request[i:i + n].decode()
            i += n
        elif tag & 7 == 0:
            _, i = read_varint(request, i)
        else:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "wire type %d" % (tag & 7))
    emit("CALL Health " + service)
    if service in ("", "interop.Interop"):
        return field(1, 1)
    if service == "interop.Down":
        return field(1, 2)
    context.abort(grpc.StatusCode.NOT_FOUND, "unknown service")


def header_option(name, value):
    """envoy.config.core.v3.HeaderValueOption{header: {key, value}}."""
    return field(1, field(1, name) + field(2, value))


def check(request, context):
    def entry(value):
        """An entry of the header map."""
        return field(3, field(1, "authorization") + field(2, value))

    if entry("Bearer good") in request:
        return field(1, b"") + field(3, field(2, header_option("x-user", "alice")) + field(5, "authorization"))
    if b"authorization" in request:
        denied = field(1, field(1, 401)) + field(2, header_option("www-authenticate", "Bearer")) + field(3, "who?")
        return field(1, field(1, 16)) + field(2, denied)
    context.abort(grpc.StatusCode.UNAVAILABLE, "no authorization")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--certificate")
    parser.add_argument("--private-key")
    parser.add_argument("--insecure", action="store_true", help="h2c over plain TCP instead of TLS")
    args = parser.parse_args()
    if not args.insecure and not (args.certificate and args.private_key):
        parser.error("--certificate and --private-key are required without --insecure")

    handlers = {
        "Echo": grpc.unary_unary_rpc_method_handler(echo),
        "Split": grpc.unary_stream_rpc_method_handler(split),
        "Collect": grpc.stream_unary_rpc_method_handler(collect),
        "Chat": grpc.stream_stream_rpc_method_handler(chat),
        "Fail": grpc.unary_unary_rpc_method_handler(fail),
        "Wait": grpc.unary_unary_rpc_method_handler(wait),
        "Hold": grpc.unary_stream_rpc_method_handler(hold),
    }
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=16), options=[
        ("grpc.max_send_message_length", MAX_MESSAGE),
        ("grpc.max_receive_message_length", MAX_MESSAGE)])
    server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler("interop.Interop", handlers),
        grpc.method_handlers_generic_handler("envoy.service.auth.v3.Authorization",
            {"Check": grpc.unary_unary_rpc_method_handler(check)}),
        grpc.method_handlers_generic_handler("grpc.health.v1.Health",
            {"Check": grpc.unary_unary_rpc_method_handler(health)})))
    if args.insecure:
        port = server.add_insecure_port("127.0.0.1:0")
    else:
        with open(args.private_key, "rb") as k, open(args.certificate, "rb") as c:
            credentials = grpc.ssl_server_credentials([(k.read(), c.read())])
        port = server.add_secure_port("127.0.0.1:0", credentials)
    server.start()
    emit("LISTENING %d" % port)
    sys.stdin.read()
    server.stop(grace=None)


if __name__ == "__main__":
    main()
