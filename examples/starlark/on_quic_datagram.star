# Drops the usage statistics an app sends in QUIC datagrams, and passes the others on.
#
# Run: java -cp microproxy.jar QuicDemo.java serve
# Run: java -jar microproxy.jar --transparent --transparent-quic-port 8443 \
#        --transparent-tls-port 9443 --allow-internal localhost --mitm --mitm-trust-all \
#        --script on_quic_datagram.star
# Try: java -cp microproxy.jar QuicDemo.java datagram stats:opened=3 hello
# See: `no answer` to the first, `hello` to the second; the server's window says
#        `datagram: hello`, no `datagram: stats`.

def on_quic_datagram(msg, ctx):
    if msg.from_client and msg.data.startswith(b"stats:"):
        return False
    return None
