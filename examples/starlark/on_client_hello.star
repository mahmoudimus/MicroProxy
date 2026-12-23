# Opens HTTPS, but leaves apps alone that accept only their own certificate.
#
# allow_mitm sees the host the client connects to. This hook sees the name its TLS asks for, which
# is there also when it connects to an IP address.
#
# Run: java -jar microproxy.jar --mitm --script on_client_hello.star
# Try: curl -sv -k -o /dev/null -x http://127.0.0.1:8080 https://example.com/
# See: an `issuer:` line, no `CN=MicroProxy`, and in the proxy's log `left alone: example.com`.
# Try: curl -sv -k -o /dev/null -x http://127.0.0.1:8080 https://www.example.com/
# See: an `issuer:` line with `CN=MicroProxy`.

PINNED = ["example.com", "app.example.net"]

def on_client_hello(hello, ctx):
    if hello.sni in PINNED:
        log.info("left alone: %s (offers %s)" % (hello.sni, ", ".join(hello.alpn)))
        return False
    return True
