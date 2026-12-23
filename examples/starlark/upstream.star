# Sends one domain through the office's proxy, and everything else straight to its server.
#
# LocalServer plays the office's proxy: it shows the request it was given.
#
# Run: java LocalServer.java
# Run: java -jar microproxy.jar --allow-internal 127.0.0.1 --script upstream.star
# Try: curl -x http://127.0.0.1:8080 http://wiki.office.example/
# See: `GET http://wiki.office.example/ HTTP/1.1`: the full address, as only a proxy gets it.

OFFICE_PROXY = "http://127.0.0.1:9000"

def upstream(req, ctx):
    if req.host.rstrip(".").endswith(".office.example"):  # with or without a final dot
        return OFFICE_PROXY  # or [OFFICE_PROXY, "DIRECT"], to go direct when it is down
    return None  # the default route
