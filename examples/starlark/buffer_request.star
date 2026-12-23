# Refuses uploads that hold a private key. The body is there to read only when it is buffered.
#
# Run: java LocalServer.java
# Run: java -jar microproxy.jar --allow-internal 127.0.0.1 --script buffer_request.star
# Try: curl -x http://127.0.0.1:8080 -d '-----BEGIN PRIVATE KEY-----' \
#        http://127.0.0.1:9000/paste
# See: `refused: this upload holds a private key`
# Try: curl -x http://127.0.0.1:8080 -d 'good morning' http://127.0.0.1:9000/paste
# See: the server got the request: `POST /paste HTTP/1.1` and `good morning`

def buffer_request(req, ctx):
    return True  # hold every body until it is whole; one over 10 MiB is refused with 413

def on_request(req, ctx):
    # None: no body, or one that was not buffered.
    if req.body != None and b"PRIVATE KEY-----" in req.body:
        log.warn("%s tried to upload a private key to %s" % (ctx.client_ip, req.host))
        return response(403, "refused: this upload holds a private key\n")
    return None
