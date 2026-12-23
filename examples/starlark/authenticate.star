# Lets only people with a token use the proxy. The proxy gets the token's SHA-256 only.
#
# The digest below is that of "s3cret". Make your own: printf %s "$TOKEN" | openssl sha256
#
# Run: java LocalServer.java
# Run: java -jar microproxy.jar --allow-internal 127.0.0.1 --script authenticate.star \
#        --script-var ALICE=1ec1c26b50d5d3c58d9583181af8076655fe00756bf7285940ba3670f99fcba0
# Try: curl -x http://127.0.0.1:8080 -U alice:s3cret http://127.0.0.1:9000/
# See: `GET / HTTP/1.1`: the request reached the server.
# Try: curl -i -x http://127.0.0.1:8080 -U alice:guess http://127.0.0.1:9000/
# See: `407`

USERS = {"alice": ALICE}

def authenticate(req, ctx):
    value = req.headers.get("Proxy-Authorization", "")
    if not value.startswith("Basic "):
        return None  # 407, which asks for a name and a password
    user, _, token = base64.decode(value[len("Basic "):]).decode("utf-8").partition(":")
    # digest.equal takes as long for a near miss as for a far one.
    if user in USERS and digest.equal(USERS[user], digest.sha256(token)):
        return user
    return None
