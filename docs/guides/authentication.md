# Proxy authentication

Let only clients with a password, a token or a check of your own use the proxy. Do this before other machines can reach it.

## Passwords in a file

One `user:password` a line:

```text
alice:s3cret
bob:hunter2
```

```bash
java -jar microproxy.jar --server --proxy-auth-file users.txt
curl -x http://alice:s3cret@127.0.0.1:8080 http://example.com/
```

- The property is `proxy_auth_file`. In Java, use `withProxyAuthenticator(BasicCredentials.load(path))`.
- A client without the right password gets `407`.
- A line can also say [where it works from and what it may reach](../security.md#credential-binding).

> **Basic passwords are not encrypted.** Clients send them in clear text to a plain listener. On a network you do not
> trust, use a [TLS listener](forward-proxy.md#tls-listener).

> **The file holds passwords as you wrote them.** Let only the proxy's user read it.

[SOCKS5 clients](socks.md#authentication) log in the same way. To ask an HTTP service about each request, see
[External authorization](external-authorization.md).

## Your own check

<div class="mp-tabs" markdown>

**Passwords**

```java
MicroProxy.bootstrap()
        .withProxyAuthenticator((user, password) -> passwords.verify(user, password))
        .start();
```

**Tokens**

```java
MicroProxy.bootstrap()
        .withProxyAuthenticator(new ProxyAuthenticator() {
            @Override
            public AuthResult authenticate(HttpRequest request, FlowContext flow) {
                String value = request.headers().get(HttpHeaderNames.PROXY_AUTHORIZATION);
                if (value != null && value.startsWith("Bearer ")) {
                    String user = tokens.userFor(value.substring(7));   // your check
                    if (user != null) return AuthResult.accept(user);
                }
                FullHttpResponse challenge = new DefaultFullHttpResponse(
                        HttpVersion.HTTP_1_1,
                        HttpResponseStatus.PROXY_AUTHENTICATION_REQUIRED,
                        "{\"error\":\"invalid_token\"}");
                challenge.headers().set(
                        HttpHeaderNames.PROXY_AUTHENTICATE, "Bearer realm=\"proxy\"");
                return AuthResult.reject(challenge);
            }

            @Override
            public boolean authenticate(String userName, String password) {
                return false;   // no Basic credentials
            }

            @Override
            public boolean authenticateEveryRequest() {
                return true;    // tokens expire
            }
        })
        .start();
```

</div>

| Return | The client |
|---|---|
| `AuthResult.accept(user)` | goes on. Filters, logs and scripts (`ctx.user`) see the name, which may be `null`. |
| `AuthResult.reject()` | gets the default `407` for Basic |
| `AuthResult.reject(response)` | gets your response, such as a `407` with your own challenge, or a `403` |

To accept Basic as well as tokens, end with `ProxyAuthenticator.super.authenticate(request, flow)`. A
[Starlark script](scripting.md#authenticating-clients) can also decide.

> **Compare secrets in constant time.** For stored passwords, use the verify method of your password hash or identity
> provider. For a configured secret, use `MessageDigest.isEqual(expectedBytes, presentedBytes)`, never `String.equals`. In
> scripts, use `digest.equal(expected, presented)` or `hmac.compare_digest`.

> **Do not reveal which users exist.** Check the password even when the user is unknown, and give the same answer. Avoid
> `userMatches && passwordMatches`. A constant-time comparison hides neither lengths nor the time an account lookup takes.
> The [timing review](../security-timing-audit.md) has the scope of our own checks.

## Changing the check while the proxy runs

A new `proxy_auth_file`, or in Java another authenticator, can be [taken without a restart](reloading.md). What is open of a
login that is gone ends at once: requests, downloads and tunnels.

## When a request is checked

**On HTTP/1, the first accepted request speaks for its connection.** Later requests without credentials are served as the
same user. They are checked when:

- they carry another `Proxy-Authorization`
- `authenticateEveryRequest()` returns `true`, as it should when tokens expire
- any credential is [bound](../security.md#credential-binding) to addresses, servers or ports
- they come from one of the [`--trusted-proxies`](../security.md#who-the-client-is), which mix clients on a connection

Each HTTP/2 and HTTP/3 stream is always checked. Requests inside an opened HTTPS session are covered by their `CONNECT`,
even with `authenticateEveryRequest()`.

`Proxy-Authorization` is removed from every request before filters see it, and never forwarded, not even by a transparent
proxy.

<details markdown>
<summary>Realm, user changes and counters for your own authenticator</summary>

- `getRealm()` sets the realm of the default `Proxy-Authenticate: Basic realm="..."`.
- The accepted name is `ClientDetails.getUserName()`, also for trackers, the `ChainedProxyManager` and decisions to open
  HTTPS.
- When the user of a connection changes, the server connections made for the previous one are given up.
- Override `credentials()` to name the credentials you are configured with, and their bindings. The proxy then enforces the
  bindings and counts each in `credential.<name>.*`. All others count in `credential.other`.
- Your check runs on the connection's own thread and may block.

</details>
