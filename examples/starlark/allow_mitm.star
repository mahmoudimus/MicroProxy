# Opens HTTPS, but never for the hosts listed here, such as banks.
#
# Run: java -jar microproxy.jar --mitm --script allow_mitm.star
# Try: curl -sv -k -o /dev/null -x http://127.0.0.1:8080 https://example.com/
# See: an `issuer:` line that names the site's own authority, no `CN=MicroProxy`.
# Try: curl -sv -k -o /dev/null -x http://127.0.0.1:8080 https://www.example.com/
# See: an `issuer:` line with `CN=MicroProxy`: this one is opened.

PRIVATE = ["example.com", "mybank.example"]

def allow_mitm(req, ctx):
    return req.host.rstrip(".") not in PRIVATE  # "example.com." is the same host
