# Answers requests for ad and tracker hosts itself, so nothing is fetched from them.
#
# Run: java -jar microproxy.jar --script on_request.star
# Try: curl -x http://127.0.0.1:8080 http://ads.example.com/banner.js
# See: `blocked: ads.example.com`; every other host works as before.

BLOCKED = ["ads.example.com", "tracker.example.net"]

def on_request(req, ctx):
    host = req.host.rstrip(".")  # "ads.example.com." is the same host
    for name in BLOCKED:
        if host == name or host.endswith("." + name):  # the host, and every name under it
            return response(403, "blocked: %s\n" % host)
    return None  # go on to the server
