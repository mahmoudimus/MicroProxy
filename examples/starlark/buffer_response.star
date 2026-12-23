# Masks card numbers in JSON answers. Everything else is passed on as it arrives, not held.
#
# Run: java LocalServer.java
# Run: java -jar microproxy.jar --allow-internal 127.0.0.1 --script buffer_response.star
# Try: curl -x http://127.0.0.1:8080 http://127.0.0.1:9000/card.json
# See: `"card": "[card]"`

def buffer_response(req, res, ctx):
    return "json" in res.headers.get("Content-Type", "")

def on_response(req, res, ctx):
    # None: not JSON, or more than 10 MiB, which is passed on as it is.
    if res.text != None:
        res.text = re.sub(r"\b[0-9]{13,16}\b", "[card]", res.text)
