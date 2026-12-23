# Adds security headers to every response, and hides which software the server runs.
#
# Run: java LocalServer.java
# Run: java -jar microproxy.jar --allow-internal 127.0.0.1 --script on_response.star
# Try: curl -i -x http://127.0.0.1:8080 http://127.0.0.1:9000/
# See: the header `X-Content-Type-Options: nosniff`, and no `Server: LocalServer`.

ADD = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}
REMOVE = ["Server", "X-Powered-By"]

def on_response(req, res, ctx):
    for name in REMOVE:
        res.headers.remove(name)
    for name, value in ADD.items():
        if name not in res.headers:  # the server's own choice wins
            res.headers[name] = value
