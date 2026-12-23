# Tells people in plain words why a page did not load, instead of "Bad Gateway".
#
# Run: java -jar microproxy.jar --script on_failure.star
# Try: curl -i -x http://127.0.0.1:8080 http://no-such-host.invalid/
# See: `502`, `Retry-After: 30` and `There is no server called no-such-host.invalid.`

REASONS = {
    "unresolved_host": "There is no server called %s.",
    "connect_failed": "%s is not answering.",
    "server_timeout": "%s took too long to answer.",
}

def on_failure(req, failure, ctx):
    if failure.kind not in REASONS:
        return None  # the proxy's own answer
    return response(failure.status, REASONS[failure.kind] % failure.host + "\n",
                    headers={"Retry-After": "30"})
