# Stops chat clients from sending commands: their text frames that start with "/" are dropped.
#
# Run: java LocalServer.java
# Run: java -jar microproxy.jar --reverse http://127.0.0.1:9000 \
#        --script on_websocket_frame.star
# Try: printf '/kick bob\nhello\n' | websocat ws://127.0.0.1:8080/chat
# See: `hello` comes back, no `/kick bob`; the proxy's log says
#        `dropped a command from 127.0.0.1`.

def on_websocket_frame(req, frame, ctx):
    if frame.from_client and frame.type == "text" and (frame.text or "").startswith("/"):
        log.warn("dropped a command from %s on %s" % (ctx.client_ip, req.path))
        return False
    return None  # pass it on
