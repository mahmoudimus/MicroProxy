# Logs the settings each HTTP/2 client opens with, and removes a header meant for tests.
#
# Browsers, libraries and bots open with different settings, so they help to tell them apart.
#
# Run: java LocalServer.java
# Run: java -jar microproxy.jar --reverse http://127.0.0.1:9000 --http2-cleartext \
#        --script on_frame.star
# Try: curl --http2-prior-knowledge -H 'x-debug: 1' http://127.0.0.1:8080/
# See: `GET / HTTP/1.1`, no `x-debug`; the proxy's log says `127.0.0.1 opens h2 with {`.

def on_frame(frame, ctx):
    if frame.direction != "from_client":
        return None
    if frame.type == "SETTINGS" and not frame.ack:
        log.info("%s opens %s with %s" % (ctx.client_ip, ctx.protocol, frame.settings))
    elif frame.type == "HEADERS":
        frame.headers.remove("x-debug")
    return None  # pass the frame on, with the change
