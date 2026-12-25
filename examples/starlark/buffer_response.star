# Masks card numbers in JSON answers. Everything else is passed on as it arrives, not held.
#
# Run: java LocalServer.java
# Run: java -jar microproxy.jar --allow-internal 127.0.0.1 --script buffer_response.star
# Try: curl -x http://127.0.0.1:8080 http://127.0.0.1:9000/card.json
# See: `"card": "[card]"`
# Try: curl -i -x http://127.0.0.1:8080 http://127.0.0.1:9000/large.json
# See: `502 Bad Gateway`: these 12 MiB are more than a script may hold, so none are passed on.

def on_request(req, ctx):
    req.headers.remove("Range")  # whole answers only: a part could begin within a number

def buffer_response(req, res, ctx):
    # One over 10 MiB is refused with 502. To let it pass unmasked, return "if_fits" for True.
    return "json" in res.headers.get("Content-Type", "")

def on_response(req, res, ctx):
    # The same question: the body is here if it was asked for. One that is no text fails the hook: 500, not unmasked.
    if buffer_response(req, res, ctx):
        res.text = re.sub(r"\b[0-9]{13,16}\b", "[card]", res.text)
