# Refuses DNS queries for ad hosts that clients send through the proxy as UDP (CONNECT-UDP).
#
# No common tool speaks CONNECT-UDP, so "Try" writes it by hand. It sends the request, then a DNS
# query for ads.example: a zero, its length, a zero, then the query.
#
# Run: java -jar microproxy.jar --masque --connect-udp-port 53 --allow-internal 127.0.0.1 \
#        --script on_udp_message.star
# Try: (printf 'GET /.well-known/masque/udp/127.0.0.1/53/ HTTP/1.1\r\nHost: 127.0.0.1\r\n'; \
#        printf 'Connection: Upgrade\r\nUpgrade: connect-udp\r\n'; \
#        printf 'Capsule-Protocol: ?1\r\n\r\n'; sleep 1; \
#        printf '\0\036\0\0\001\001\0\0\001\0\0\0\0\0\0\003ads\007example\0\0\001\0\001'; \
#        sleep 1) | curl -sN -m 4 telnet://127.0.0.1:8080 | strings
# See: `HTTP/1.1 101 Switching Protocols`; the proxy's log says `refused ads.example` and
#        `queries refused: 1`.

BLOCKED = ["ads.example", "tracker.example"]

def on_udp_start(ctx):
    ctx.vars["refused"] = 0

def on_udp_message(msg, ctx):
    if not msg.from_client or ctx.port != 53:
        return None
    query = dns.decode(msg.data)
    name = query["questions"][0]["name"].lower()
    if name not in BLOCKED:
        return None
    log.info("refused %s to %s" % (name, ctx.client_ip))
    ctx.vars["refused"] += 1
    query["response"] = True
    query["rcode"] = 5  # REFUSED
    ctx.send(False, dns.encode(query))
    return False

def on_udp_end(ctx):
    log.info("DNS flow to %s over, queries refused: %d" % (ctx.server, ctx.vars["refused"]))
