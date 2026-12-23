# Blocks ad hosts in DNS over QUIC: the proxy answers that there is no such name.
#
# Run: java -cp microproxy.jar QuicDemo.java serve
# Run: java -jar microproxy.jar --transparent --transparent-quic-port 8443 \
#        --transparent-tls-port 9443 --allow-internal localhost --mitm --mitm-trust-all \
#        --script on_quic_message.star
# Try: java -cp microproxy.jar QuicDemo.java doq ads.example
# See: `ads.example: NXDOMAIN`
# Try: java -cp microproxy.jar QuicDemo.java doq www.example
# See: `www.example: 192.0.2.10`, the server's answer.

BLOCKED = ["ads.example", "tracker.example"]

def on_quic_message(msg, ctx):
    if ctx.alpn != "doq" or not msg.from_client:
        return None
    query = dns.decode(msg.data)
    if query["questions"][0]["name"].lower() not in BLOCKED:
        return None
    query["response"] = True
    query["rcode"] = 3  # NXDOMAIN
    # Turned round, the message goes back to the client instead of on to the server.
    return msg.with_data(dns.encode(query)).with_from_client(False)
