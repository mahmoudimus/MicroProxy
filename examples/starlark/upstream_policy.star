# Retries API calls that fail with a 5xx, up to twice, and gives each call five seconds in all.
#
# Run: java LocalServer.java
# Run: java -jar microproxy.jar --allow-internal 127.0.0.1 --script upstream_policy.star
# Try: curl -x http://127.0.0.1:8080 http://127.0.0.1:9000/api/flaky
# See: `third time lucky`. Without the script the first answer comes through, a 503.

def upstream_policy(req, ctx):
    if (req.normalized_path or "").startswith("/api/"):
        return {"retry_on": "5xx,reset", "num_retries": 2, "max_stream_duration_ms": 5000}
    return None  # the proxy's settings
