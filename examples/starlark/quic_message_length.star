# Tells the proxy where the messages of your own QUIC protocol end, and drops one kind of them.
#
# In this protocol ("tiny") a message is a byte with its length, then that many bytes.
#
# Run: java -cp microproxy.jar QuicDemo.java serve
# Run: java -jar microproxy.jar --transparent --transparent-quic-port 8443 \
#        --transparent-tls-port 9443 --allow-internal localhost --mitm --mitm-trust-all \
#        --quic-framing tiny=script --script quic_message_length.star
# Try: java -cp microproxy.jar QuicDemo.java tiny hello shutdown bye
# See: `hello bye`

def quic_message_length(data):
    # The bytes so far. None would say: too few to tell.
    return 1 + data[0]

def on_quic_message(msg, ctx):
    # One whole message, its length byte included.
    if msg.from_client and msg.data[1:] == b"shutdown":
        return False
    return None
