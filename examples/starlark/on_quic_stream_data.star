# Logs every QUIC connection that is not HTTP/3: who, where to, which protocol, how many bytes.
#
# Run: java -cp microproxy.jar QuicDemo.java serve
# Run: java -jar microproxy.jar --transparent --transparent-quic-port 8443 \
#        --transparent-tls-port 9443 --allow-internal localhost --mitm --mitm-trust-all \
#        --script on_quic_stream_data.star
# Try: java -cp microproxy.jar QuicDemo.java stream hello
# See: `hello`; the proxy's log says `echo to localhost` and `5 bytes sent, 5 received`.

def on_quic_start(ctx):
    ctx.vars.update({"sent": 0, "received": 0})
    log.info("%s opens %s to %s" % (ctx.client_ip, ctx.alpn, ctx.sni))

def on_quic_stream_data(msg, ctx):
    # The bytes of one read, not a message: a stream has no borders.
    ctx.vars["sent" if msg.from_client else "received"] += len(msg.data)
    return None  # pass them on

def on_quic_end(ctx):
    log.info("%s is done with %s: %d bytes sent, %d received" % (
        ctx.client_ip, ctx.sni, ctx.vars["sent"], ctx.vars["received"]))
