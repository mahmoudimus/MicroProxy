# Starlark examples

A small script for every Starlark hook, ready to copy, with a command that triggers it and what you see when it
worked. The project's tests run every one of them.

## Before you start

1. Put the [all-in-one jar](../getting-started/install.md#the-self-contained-all-jar) in an empty folder as
   `microproxy.jar`.
2. Save the script you want next to it, and the two programs below. All are in
   [`examples/starlark`](https://github.com/mahmoudimus/MicroProxy/tree/main/examples/starlark).
3. Run the commands from that folder. Each line under "Run" needs a terminal of its own.

Two small programs stand in for real servers, on this machine only:

| Program | What it does |
|---|---|
| [`LocalServer.java`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/LocalServer.java) | a web, WebSocket and mail server that shows what reached it |
| [`QuicDemo.java`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/QuicDemo.java) | a QUIC server and client, as few public tools speak QUIC without HTTP/3 |

Some options are only for these servers. `--allow-internal` lets the proxy connect to this machine.
`--mitm-trust-all` turns off the check of the servers' certificates: **never use it with real servers**.

`--mitm` writes the proxy's certificate authority to `microproxy-ca.p12` in the folder. Keep that file private.

The [Starlark API](starlark-api.md) says what each hook gets and returns.

## Find an example

| Hook | The example |
|---|---|
| [`on_request`](#on_request) | Answer requests for ad hosts yourself |
| [`on_response`](#on_response) | Add security headers, hide the server's software |
| [`buffer_request`](#buffer_request) | Refuse uploads that hold a private key |
| [`buffer_response`](#buffer_response) | Mask card numbers in JSON answers |
| [`on_failure`](#on_failure) | Say in plain words why a page did not load |
| [`upstream`](#upstream) | Send one domain through another proxy |
| [`upstream_policy`](#upstream_policy) | Retry API calls that fail |
| [`filter_config`](#filter_config) | Limit sign-in attempts to two a minute |
| [`authenticate`](#authenticate) | Let only people with a token in |
| [`allow_mitm`](#allow_mitm) | Never open HTTPS to your bank |
| [`on_client_hello`](#on_client_hello) | Leave apps with a pinned certificate alone |
| [`on_websocket_frame`](#on_websocket_frame) | Stop chat clients from sending commands |
| [`on_websocket_message`](#on_websocket_message) | Mask card numbers in chat messages |
| [`on_frame`](#on_frame) | Log the settings each HTTP/2 client opens with |
| [`on_tcp_start`](#on_tcp_start) | Count from zero for each mail session |
| [`on_tcp_message`](#on_tcp_message) | Keep mail programs from deleting mail |
| [`on_tcp_end`](#on_tcp_end) | Log how many deletes a mail session tried |
| [`on_udp_start`](#on_udp_start) | Count from zero for each DNS flow |
| [`on_udp_message`](#on_udp_message) | Refuse DNS queries for ad hosts (CONNECT-UDP) |
| [`on_udp_end`](#on_udp_end) | Log how many DNS queries were refused |
| [`on_quic_start`](#on_quic_start) | Log who opens a QUIC connection, and where to |
| [`on_quic_stream_data`](#on_quic_stream_data) | Count the bytes of each QUIC connection |
| [`on_quic_message`](#on_quic_message) | Block ad hosts in DNS over QUIC |
| [`on_quic_datagram`](#on_quic_datagram) | Drop an app's usage statistics |
| [`on_quic_end`](#on_quic_end) | Log the bytes of a QUIC connection |
| [`quic_message_length`](#quic_message_length) | Cut your own QUIC protocol into messages |

## HTTP requests and responses

### on_request

Answers requests for ad and tracker hosts itself, so nothing is fetched from them.

Run:

```bash
java -jar microproxy.jar --script on_request.star
```

Try:

```bash
curl -x http://127.0.0.1:8080 http://ads.example.com/banner.js
```

You see `blocked: ads.example.com`; every other host works as before.

[`on_request.star`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/on_request.star):

```python
# Answers requests for ad and tracker hosts itself, so nothing is fetched from them.
#
# Run: java -jar microproxy.jar --script on_request.star
# Try: curl -x http://127.0.0.1:8080 http://ads.example.com/banner.js
# See: `blocked: ads.example.com`; every other host works as before.

BLOCKED = ["ads.example.com", "tracker.example.net"]

def on_request(req, ctx):
    for name in BLOCKED:
        if req.host == name or req.host.endswith("." + name):  # the host, and every name under it
            return response(403, "blocked: %s\n" % req.host)
    return None  # go on to the server
```

### on_response

Adds security headers to every response, and hides which software the server runs.

Run:

```bash
java LocalServer.java
java -jar microproxy.jar --allow-internal 127.0.0.1 --script on_response.star
```

Try:

```bash
curl -i -x http://127.0.0.1:8080 http://127.0.0.1:9000/
```

You see the header `X-Content-Type-Options: nosniff`, and no `Server: LocalServer`.

[`on_response.star`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/on_response.star):

```python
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
```

### buffer_request

Refuses uploads that hold a private key. The body is there to read only when it is buffered.

Run:

```bash
java LocalServer.java
java -jar microproxy.jar --allow-internal 127.0.0.1 --script buffer_request.star
```

Try:

```bash
curl -x http://127.0.0.1:8080 -d '-----BEGIN PRIVATE KEY-----' \
    http://127.0.0.1:9000/paste
```

You see `refused: this upload holds a private key`.

Try:

```bash
curl -x http://127.0.0.1:8080 -d 'good morning' http://127.0.0.1:9000/paste
```

You see the server got the request: `POST /paste HTTP/1.1` and `good morning`.

A script that buffers holds each body in memory, up to 10 MiB. A larger one gets a `413`.

[`buffer_request.star`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/buffer_request.star):

```python
# Refuses uploads that hold a private key. The body is there to read only when it is buffered.
#
# Run: java LocalServer.java
# Run: java -jar microproxy.jar --allow-internal 127.0.0.1 --script buffer_request.star
# Try: curl -x http://127.0.0.1:8080 -d '-----BEGIN PRIVATE KEY-----' \
#        http://127.0.0.1:9000/paste
# See: `refused: this upload holds a private key`
# Try: curl -x http://127.0.0.1:8080 -d 'good morning' http://127.0.0.1:9000/paste
# See: the server got the request: `POST /paste HTTP/1.1` and `good morning`

def buffer_request(req, ctx):
    return True  # hold every body until it is whole; one over 10 MiB is refused with 413

def on_request(req, ctx):
    if req.has_body and b"PRIVATE KEY-----" in req.body:
        log.warn("%s tried to upload a private key to %s" % (ctx.client_ip, req.host))
        return response(403, "refused: this upload holds a private key\n")
    return None
```

### buffer_response

Masks card numbers in JSON answers. Everything else is passed on as it arrives, not held.

Run:

```bash
java LocalServer.java
java -jar microproxy.jar --allow-internal 127.0.0.1 --script buffer_response.star
```

Try:

```bash
curl -x http://127.0.0.1:8080 http://127.0.0.1:9000/card.json
```

You see `"card": "[card]"`.

Try:

```bash
curl -i -x http://127.0.0.1:8080 http://127.0.0.1:9000/large.json
```

You see `502 Bad Gateway`: these 12 MiB are more than a script may hold, so none are passed on.

!!! warning

    With `"if_fits"`, or without `buffer_response`, an answer over 10 MiB is passed on as it is, with its card numbers.

[`buffer_response.star`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/buffer_response.star):

```python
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
```

### on_failure

Tells people in plain words why a page did not load, instead of "Bad Gateway".

Run:

```bash
java -jar microproxy.jar --script on_failure.star
```

Try:

```bash
curl -i -x http://127.0.0.1:8080 http://no-such-host.invalid/
```

You see `502`, `Retry-After: 30` and `There is no server called no-such-host.invalid.`.

[`on_failure.star`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/on_failure.star):

```python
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
```

## Routes, retries and limits

### upstream

Sends one domain through the office's proxy, and everything else straight to its server.

LocalServer plays the office's proxy: it shows the request it was given.

Run:

```bash
java LocalServer.java
java -jar microproxy.jar --allow-internal 127.0.0.1 --script upstream.star
```

Try:

```bash
curl -x http://127.0.0.1:8080 http://wiki.office.example/
```

You see `GET http://wiki.office.example/ HTTP/1.1`: the full address, as only a proxy gets it.

[`upstream.star`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/upstream.star):

```python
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
    if req.host.endswith(".office.example"):
        return OFFICE_PROXY  # or [OFFICE_PROXY, "DIRECT"], to go direct when it is down
    return None  # the default route
```

### upstream_policy

Retries API calls that fail with a 5xx, up to twice, and gives each call five seconds in all.

Run:

```bash
java LocalServer.java
java -jar microproxy.jar --allow-internal 127.0.0.1 --script upstream_policy.star
```

Try:

```bash
curl -x http://127.0.0.1:8080 http://127.0.0.1:9000/api/flaky
```

You see `third time lucky`. Without the script the first answer comes through, a 503.

[`upstream_policy.star`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/upstream_policy.star):

```python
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
```

### filter_config

Limits sign-in attempts to two a minute for each client; other pages keep the usual rate.

The script can only change a filter that the proxy runs, here `--local-rate-limit`.

Run:

```bash
java LocalServer.java
java -jar microproxy.jar --allow-internal 127.0.0.1 --local-rate-limit 1000/1s \
    --script filter_config.star
```

Try:

```bash
curl -s -x http://127.0.0.1:8080 -o /dev/null -w '%{http_code}\n' \
    'http://127.0.0.1:9000/login?[1-3]'
```

You see `200`, `200`, `429`: the third attempt is refused.

[`filter_config.star`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/filter_config.star):

```python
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
```

## Who may use it, and what is opened

### authenticate

Lets only people with a token use the proxy. The proxy gets the token's SHA-256 only.

The digest below is that of "s3cret". Make your own: printf %s "$TOKEN" | openssl sha256

Run:

```bash
java LocalServer.java
java -jar microproxy.jar --allow-internal 127.0.0.1 --script authenticate.star \
    --script-var ALICE=1ec1c26b50d5d3c58d9583181af8076655fe00756bf7285940ba3670f99fcba0
```

Try:

```bash
curl -x http://127.0.0.1:8080 -U alice:s3cret http://127.0.0.1:9000/
```

You see `GET / HTTP/1.1`: the request reached the server.

Try:

```bash
curl -i -x http://127.0.0.1:8080 -U alice:guess http://127.0.0.1:9000/
```

You see `407`.

[`authenticate.star`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/authenticate.star):

```python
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
```

### allow_mitm

Opens HTTPS, but never for the hosts listed here, such as banks.

Run:

```bash
java -jar microproxy.jar --mitm --script allow_mitm.star
```

Try:

```bash
curl -sv -k -o /dev/null -x http://127.0.0.1:8080 https://example.com/
```

You see an `issuer:` line that names the site's own authority, no `CN=MicroProxy`.

Try:

```bash
curl -sv -k -o /dev/null -x http://127.0.0.1:8080 https://www.example.com/
```

You see an `issuer:` line with `CN=MicroProxy`: this one is opened.

`-k` is there because curl does not know the proxy's certificate authority. The commands need the internet, for example.com.

[`allow_mitm.star`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/allow_mitm.star):

```python
# Opens HTTPS, but never for the hosts listed here, such as banks.
#
# Run: java -jar microproxy.jar --mitm --script allow_mitm.star
# Try: curl -sv -k -o /dev/null -x http://127.0.0.1:8080 https://example.com/
# See: an `issuer:` line that names the site's own authority, no `CN=MicroProxy`.
# Try: curl -sv -k -o /dev/null -x http://127.0.0.1:8080 https://www.example.com/
# See: an `issuer:` line with `CN=MicroProxy`: this one is opened.

PRIVATE = ["example.com", "mybank.example"]

def allow_mitm(req, ctx):
    return req.host not in PRIVATE
```

### on_client_hello

Opens HTTPS, but leaves apps alone that accept only their own certificate.

`allow_mitm` sees the host the client connects to. This hook sees the name its TLS asks for, which is there also when it connects to an IP address.

Run:

```bash
java -jar microproxy.jar --mitm --script on_client_hello.star
```

Try:

```bash
curl -sv -k -o /dev/null -x http://127.0.0.1:8080 https://example.com/
```

You see an `issuer:` line, no `CN=MicroProxy`, and in the proxy's log `left alone: example.com`.

Try:

```bash
curl -sv -k -o /dev/null -x http://127.0.0.1:8080 https://www.example.com/
```

You see an `issuer:` line with `CN=MicroProxy`.

`-k` is there because curl does not know the proxy's certificate authority. The commands need the internet, for example.com.

[`on_client_hello.star`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/on_client_hello.star):

```python
# Opens HTTPS, but leaves apps alone that accept only their own certificate.
#
# allow_mitm sees the host the client connects to. This hook sees the name its TLS asks for, which
# is there also when it connects to an IP address.
#
# Run: java -jar microproxy.jar --mitm --script on_client_hello.star
# Try: curl -sv -k -o /dev/null -x http://127.0.0.1:8080 https://example.com/
# See: an `issuer:` line, no `CN=MicroProxy`, and in the proxy's log `left alone: example.com`.
# Try: curl -sv -k -o /dev/null -x http://127.0.0.1:8080 https://www.example.com/
# See: an `issuer:` line with `CN=MicroProxy`.

PINNED = ["example.com", "app.example.net"]

def on_client_hello(hello, ctx):
    if hello.sni in PINNED:
        log.info("left alone: %s (offers %s)" % (hello.sni, ", ".join(hello.alpn)))
        return False
    return True
```

## WebSockets

### on_websocket_frame

Stops chat clients from sending commands: their text frames that start with "/" are dropped.

Run:

```bash
java LocalServer.java
java -jar microproxy.jar --reverse http://127.0.0.1:9000 \
    --script on_websocket_frame.star
```

Try:

```bash
printf '/kick bob\nhello\n' | websocat ws://127.0.0.1:8080/chat
```

You see `hello` comes back, no `/kick bob`; the proxy's log says `dropped a command from 127.0.0.1`.

You need [websocat](https://github.com/vi/websocat), or any WebSocket client.

[`on_websocket_frame.star`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/on_websocket_frame.star):

```python
# Stops chat clients from sending commands: their text frames that start with "/" are dropped.
#
# Run: java LocalServer.java
# Run: java -jar microproxy.jar --reverse http://127.0.0.1:9000 \
#        --script on_websocket_frame.star
# Try: printf '/kick bob\nhello\n' | websocat ws://127.0.0.1:8080/chat
# See: `hello` comes back, no `/kick bob`; the proxy's log says
#        `dropped a command from 127.0.0.1`.

def on_websocket_frame(req, frame, ctx):
    if frame.from_client and frame.type == "text" and frame.payload[:1] == b"/":
        log.warn("dropped a command from %s on %s" % (ctx.client_ip, req.path))
        return False
    return None  # pass it on
```

### on_websocket_message

Masks card numbers in chat messages, both ways, also in pieces or compressed.

Run:

```bash
java LocalServer.java
java -jar microproxy.jar --reverse http://127.0.0.1:9000 \
    --script on_websocket_message.star
```

Try:

```bash
echo 'my card is 4111111111111111' | websocat ws://127.0.0.1:8080/chat
```

You see `my card is [card]`.

You need [websocat](https://github.com/vi/websocat), or any WebSocket client.

[`on_websocket_message.star`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/on_websocket_message.star):

```python
# Masks card numbers in chat messages, both ways, also in pieces or compressed.
#
# Run: java LocalServer.java
# Run: java -jar microproxy.jar --reverse http://127.0.0.1:9000 \
#        --script on_websocket_message.star
# Try: echo 'my card is 4111111111111111' | websocat ws://127.0.0.1:8080/chat
# See: `my card is [card]`

def on_websocket_message(msg, ctx):
    if msg.type == "text":  # one that is not UTF-8 fails the hook, which closes the connection
        msg.text = re.sub(r"\b[0-9]{13,16}\b", "[card]", msg.text)
```

## HTTP/2 and HTTP/3 frames

### on_frame

Logs the settings each HTTP/2 client opens with, and removes a header meant for tests.

Browsers, libraries and bots open with different settings, so they help to tell them apart.

Run:

```bash
java LocalServer.java
java -jar microproxy.jar --reverse http://127.0.0.1:9000 --http2-cleartext \
    --script on_frame.star
```

Try:

```bash
curl --http2-prior-knowledge -H 'x-debug: 1' http://127.0.0.1:8080/
```

You see `GET / HTTP/1.1`, no `x-debug`; the proxy's log says `127.0.0.1 opens h2 with {`.

[`on_frame.star`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/on_frame.star):

```python
# Logs the settings each HTTP/2 client opens with, and removes a header meant for tests.
#
# Browsers, libraries and bots open with different settings, so they help to tell them apart.
#
# Run: java LocalServer.java
# Run: java -jar microproxy.jar --reverse http://127.0.0.1:9000 --http2-cleartext \
#        --script on_frame.star
# Try: curl --http2-prior-knowledge -H 'x-debug: 1' http://127.0.0.1:8080/
# See: `GET / HTTP/1.1`, no `x-debug`; the proxy's log says `127.0.0.1 opens h2 with {`.

def on_frame(frame, ctx):
    if frame.direction != "from_client":
        return None
    if frame.type == "SETTINGS" and not frame.ack:
        log.info("%s opens %s with %s" % (ctx.client_ip, ctx.protocol, frame.settings))
    elif frame.type == "HEADERS":
        frame.headers.remove("x-debug")
    return None  # pass the frame on, with the change
```

## TCP and UDP

### on_tcp_start

When a tunnel opens. The example sets its counter to zero and logs the client. It is part of [on_tcp_message](#on_tcp_message).

### on_tcp_message

Keeps mail programs from deleting mail over POP3: the proxy answers DELE itself.

Run:

```bash
java LocalServer.java
java -jar microproxy.jar --mode reverse:tcp://127.0.0.1:9001 \
    --script on_tcp_message.star
```

Try:

```bash
curl -sv -l -X 'DELE 1' pop3://ada:pw@127.0.0.1:8080/
```

You see `-ERR deleting is disabled here`; the proxy's log says `deletes refused: 1`.

[`on_tcp_message.star`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/on_tcp_message.star):

```python
# Keeps mail programs from deleting mail over POP3: the proxy answers DELE itself.
#
# Run: java LocalServer.java
# Run: java -jar microproxy.jar --mode reverse:tcp://127.0.0.1:9001 \
#        --script on_tcp_message.star
# Try: curl -sv -l -X 'DELE 1' pop3://ada:pw@127.0.0.1:8080/
# See: `-ERR deleting is disabled here`; the proxy's log says `deletes refused: 1`.

def on_tcp_start(ctx):
    ctx.vars["refused"] = 0
    log.info("mail session of %s with %s" % (ctx.client_ip, ctx.server))

def on_tcp_message(msg, ctx):
    if not msg.from_client:
        return None
    # A read may end inside a line: hold that part back until the rest has come.
    lines = (ctx.vars.get("rest", b"") + msg.data).split(b"\n")
    ctx.vars["rest"] = lines[-1][:1000]
    keep = b""
    for line in lines[:-1]:
        if line.upper().startswith(b"DELE"):
            ctx.vars["refused"] += 1
            ctx.send(False, "-ERR deleting is disabled here\r\n")
        else:
            keep += line + b"\n"
    return keep  # empty: nothing is sent

def on_tcp_end(ctx):
    log.info("mail session over, deletes refused: %d" % ctx.vars["refused"])
```

### on_tcp_end

When a tunnel ends. The example logs what it refused. It is part of [on_tcp_message](#on_tcp_message).

### on_udp_start

When a flow opens. The example sets its counter to zero. It is part of [on_udp_message](#on_udp_message).

### on_udp_message

Refuses DNS queries for ad hosts that clients send through the proxy as UDP (CONNECT-UDP).

No common tool speaks CONNECT-UDP, so the command below writes it by hand. It sends the request, then a DNS query for ads.example: a zero, its length, a zero, then the query.

Run:

```bash
java -jar microproxy.jar --masque --connect-udp-port 53 --allow-internal 127.0.0.1 \
    --script on_udp_message.star
```

Try:

```bash
(printf 'GET /.well-known/masque/udp/127.0.0.1/53/ HTTP/1.1\r\nHost: 127.0.0.1\r\n'; \
    printf 'Connection: Upgrade\r\nUpgrade: connect-udp\r\n'; \
    printf 'Capsule-Protocol: ?1\r\n\r\n'; sleep 1; \
    printf '\0\036\0\0\001\001\0\0\001\0\0\0\0\0\0\003ads\007example\0\0\001\0\001'; \
    sleep 1) | curl -sN -m 4 telnet://127.0.0.1:8080 | strings
```

You see `HTTP/1.1 101 Switching Protocols`; the proxy's log says `refused ads.example` and `queries refused: 1`.

curl waits four seconds, then prints what came.

[`on_udp_message.star`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/on_udp_message.star):

```python
# Refuses DNS queries for ad hosts that clients send through the proxy as UDP (CONNECT-UDP).
#
# No common tool speaks CONNECT-UDP, so "Try" writes it by hand. It sends the request, then a DNS
# query for ads.example: a zero, its length, a zero, then the query.
#
# Run: java -jar microproxy.jar --masque --connect-udp-port 53 --allow-internal 127.0.0.1 \
#        --script on_udp_message.star
# Try: (printf 'GET /.well-known/masque/udp/127.0.0.1/53/ HTTP/1.1\r\nHost: 127.0.0.1\r\n'; \
#        printf 'Connection: Upgrade\r\nUpgrade: connect-udp\r\n'; \
#        printf 'Capsule-Protocol: ?1\r\n\r\n'; sleep 1; \
#        printf '\0\036\0\0\001\001\0\0\001\0\0\0\0\0\0\003ads\007example\0\0\001\0\001'; \
#        sleep 1) | curl -sN -m 4 telnet://127.0.0.1:8080 | strings
# See: `HTTP/1.1 101 Switching Protocols`; the proxy's log says `refused ads.example` and
#        `queries refused: 1`.

BLOCKED = ["ads.example", "tracker.example"]

def on_udp_start(ctx):
    ctx.vars["refused"] = 0

def on_udp_message(msg, ctx):
    if not msg.from_client or ctx.port != 53:
        return None
    query = dns.decode(msg.data)
    name = query["questions"][0]["name"].lower()
    if name not in BLOCKED:
        return None
    log.info("refused %s to %s" % (name, ctx.client_ip))
    ctx.vars["refused"] += 1
    query["response"] = True
    query["rcode"] = 5  # REFUSED
    ctx.send(False, dns.encode(query))
    return False

def on_udp_end(ctx):
    log.info("DNS flow to %s over, queries refused: %d" % (ctx.server, ctx.vars["refused"]))
```

### on_udp_end

When a flow ends. The example logs what it refused. It is part of [on_udp_message](#on_udp_message).

## QUIC that is not HTTP/3

### on_quic_start

When a connection is opened. The example logs the client, the protocol and the server. It is part of [on_quic_stream_data](#on_quic_stream_data).

### on_quic_stream_data

Logs every QUIC connection that is not HTTP/3: who, where to, which protocol, how many bytes.

Run:

```bash
java -cp microproxy.jar QuicDemo.java serve
java -jar microproxy.jar --transparent --transparent-quic-port 8443 \
    --transparent-tls-port 9443 --allow-internal localhost --mitm --mitm-trust-all \
    --script on_quic_stream_data.star
```

Try:

```bash
java -cp microproxy.jar QuicDemo.java stream hello
```

You see `hello`; the proxy's log says `echo to localhost` and `5 bytes sent, 5 received`.

[`on_quic_stream_data.star`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/on_quic_stream_data.star):

```python
# Logs every QUIC connection that is not HTTP/3: who, where to, which protocol, how many bytes.
#
# Run: java -cp microproxy.jar QuicDemo.java serve
# Run: java -jar microproxy.jar --transparent --transparent-quic-port 8443 \
#        --transparent-tls-port 9443 --allow-internal localhost --mitm --mitm-trust-all \
#        --script on_quic_stream_data.star
# Try: java -cp microproxy.jar QuicDemo.java stream hello
# See: `hello`; the proxy's log says `echo to localhost` and `5 bytes sent, 5 received`.

def on_quic_start(ctx):
    ctx.vars.update({"sent": 0, "received": 0})
    log.info("%s opens %s to %s" % (ctx.client_ip, ctx.alpn, ctx.sni))

def on_quic_stream_data(msg, ctx):
    # The bytes of one read, not a message: a stream has no borders.
    ctx.vars["sent" if msg.from_client else "received"] += len(msg.data)
    return None  # pass them on

def on_quic_end(ctx):
    log.info("%s is done with %s: %d bytes sent, %d received" % (
        ctx.client_ip, ctx.sni, ctx.vars["sent"], ctx.vars["received"]))
```

### on_quic_message

Blocks ad hosts in DNS over QUIC: the proxy answers that there is no such name.

Run:

```bash
java -cp microproxy.jar QuicDemo.java serve
java -jar microproxy.jar --transparent --transparent-quic-port 8443 \
    --transparent-tls-port 9443 --allow-internal localhost --mitm --mitm-trust-all \
    --script on_quic_message.star
```

Try:

```bash
java -cp microproxy.jar QuicDemo.java doq ads.example
```

You see `ads.example: NXDOMAIN`.

Try:

```bash
java -cp microproxy.jar QuicDemo.java doq www.example
```

You see `www.example: 192.0.2.10`, the server's answer.

[`on_quic_message.star`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/on_quic_message.star):

```python
# Blocks ad hosts in DNS over QUIC: the proxy answers that there is no such name.
#
# Run: java -cp microproxy.jar QuicDemo.java serve
# Run: java -jar microproxy.jar --transparent --transparent-quic-port 8443 \
#        --transparent-tls-port 9443 --allow-internal localhost --mitm --mitm-trust-all \
#        --script on_quic_message.star
# Try: java -cp microproxy.jar QuicDemo.java doq ads.example
# See: `ads.example: NXDOMAIN`
# Try: java -cp microproxy.jar QuicDemo.java doq www.example
# See: `www.example: 192.0.2.10`, the server's answer.

BLOCKED = ["ads.example", "tracker.example"]

def on_quic_message(msg, ctx):
    if ctx.alpn != "doq" or not msg.from_client:
        return None
    query = dns.decode(msg.data)
    if query["questions"][0]["name"].lower() not in BLOCKED:
        return None
    query["response"] = True
    query["rcode"] = 3  # NXDOMAIN
    # Turned round, the message goes back to the client instead of on to the server.
    return msg.with_data(dns.encode(query)).with_from_client(False)
```

### on_quic_datagram

Drops the usage statistics an app sends in QUIC datagrams, and passes the others on.

Run:

```bash
java -cp microproxy.jar QuicDemo.java serve
java -jar microproxy.jar --transparent --transparent-quic-port 8443 \
    --transparent-tls-port 9443 --allow-internal localhost --mitm --mitm-trust-all \
    --script on_quic_datagram.star
```

Try:

```bash
java -cp microproxy.jar QuicDemo.java datagram stats:opened=3 hello
```

You see `no answer` to the first, `hello` to the second; the server's window says `datagram: hello`, no `datagram: stats`.

[`on_quic_datagram.star`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/on_quic_datagram.star):

```python
# Drops the usage statistics an app sends in QUIC datagrams, and passes the others on.
#
# Run: java -cp microproxy.jar QuicDemo.java serve
# Run: java -jar microproxy.jar --transparent --transparent-quic-port 8443 \
#        --transparent-tls-port 9443 --allow-internal localhost --mitm --mitm-trust-all \
#        --script on_quic_datagram.star
# Try: java -cp microproxy.jar QuicDemo.java datagram stats:opened=3 hello
# See: `no answer` to the first, `hello` to the second; the server's window says
#        `datagram: hello`, no `datagram: stats`.

def on_quic_datagram(msg, ctx):
    if msg.from_client and msg.data.startswith(b"stats:"):
        return False
    return None
```

### on_quic_end

When a connection ends. The example logs the bytes sent and received. It is part of [on_quic_stream_data](#on_quic_stream_data).

### quic_message_length

Tells the proxy where the messages of your own QUIC protocol end, and drops one kind of them.

In this protocol ("tiny") a message is a byte with its length, then that many bytes.

Run:

```bash
java -cp microproxy.jar QuicDemo.java serve
java -jar microproxy.jar --transparent --transparent-quic-port 8443 \
    --transparent-tls-port 9443 --allow-internal localhost --mitm --mitm-trust-all \
    --quic-framing tiny=script --script quic_message_length.star
```

Try:

```bash
java -cp microproxy.jar QuicDemo.java tiny hello shutdown bye
```

You see `hello bye`.

[`quic_message_length.star`](https://github.com/mahmoudimus/MicroProxy/blob/main/examples/starlark/quic_message_length.star):

```python
# Tells the proxy where the messages of your own QUIC protocol end, and drops one kind of them.
#
# In this protocol ("tiny") a message is a byte with its length, then that many bytes.
#
# Run: java -cp microproxy.jar QuicDemo.java serve
# Run: java -jar microproxy.jar --transparent --transparent-quic-port 8443 \
#        --transparent-tls-port 9443 --allow-internal localhost --mitm --mitm-trust-all \
#        --quic-framing tiny=script --script quic_message_length.star
# Try: java -cp microproxy.jar QuicDemo.java tiny hello shutdown bye
# See: `hello bye`

def quic_message_length(data):
    # The bytes so far. None would say: too few to tell.
    return 1 + data[0]

def on_quic_message(msg, ctx):
    # One whole message, its length byte included.
    if msg.from_client and msg.data[1:] == b"shutdown":
        return False
    return None
```
