# Limits sign-in attempts to two a minute for each client; other pages keep the usual rate.
#
# The script can only change a filter that the proxy runs, here --local-rate-limit.
#
# Run: java LocalServer.java
# Run: java -jar microproxy.jar --allow-internal 127.0.0.1 --local-rate-limit 1000/1s \
#        --script filter_config.star
# Try: curl -s -x http://127.0.0.1:8080 -o /dev/null -w '%{http_code}\n' \
#        'http://127.0.0.1:9000/login?[1-3]'
# See: `200`, `200`, `429`: the third attempt is refused.

def filter_config(req, ctx):
    # (None: servers may read the path in more than one way, /login among them.)
    if req.normalized_path in ("/login", None):
        return {"local_rate_limit": {"name": "login", "rate": "2/1m"}}
    return None  # the filters' own settings
