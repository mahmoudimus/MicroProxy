# SOCKS

Serve clients that speak SOCKS5, SOCKS4 or SOCKS4a, such as curl, browsers and SSH. Their traffic goes through the same
filters, routing and HTTPS interception as everyone else's. To send traffic *to* a SOCKS proxy, see
[Chained proxies](chained-proxies.md).

## SOCKS5 mode

```bash
java -jar microproxy.jar --port 1080 --mode socks5 --mitm --connect-port 80

curl --proxy socks5h://127.0.0.1:1080 http://example.com/
curl --proxy socks5h://127.0.0.1:1080 --cacert microproxy-ca.pem https://example.com/
```

To serve SOCKS and HTTP clients on one port, use `--socks` instead:

```bash
java -jar microproxy.jar --port 8080 --socks --mitm --connect-port 80

curl --proxy socks5h://127.0.0.1:8080 --cacert microproxy-ca.pem https://example.com/
curl --proxy http://127.0.0.1:8080 --cacert microproxy-ca.pem https://example.com/
```

| Flag | Property | Java | The port serves |
|---|---|---|---|
| `--mode socks5` | `mode=socks5` | `withSocksServer(true)` | SOCKS clients only |
| `--socks` | `socks=true` | `withSocksDetection(true)` | SOCKS and HTTP clients |

### Open the ports and addresses you need

As for any `CONNECT`, only port 443 is open at first, and destinations must be names. Anything else is refused:

| To allow | Add |
|---|---|
| plain HTTP, or another port | `--connect-port 80` |
| clients that look up names themselves and send an address | `--connect-ip-literals` |

In Java, pass `DestinationPolicy.builder().connectPort(80).connectIpLiterals(true).build()` to `withDestinationPolicy`. See
[Which servers clients can reach](../security.md#which-servers-clients-can-reach-ssrf).

The client decides who looks up a name:

| curl | Version | Who looks up the name |
|---|---|---|
| `--proxy socks5h://...` or `--socks5-hostname` | SOCKS5 | the proxy |
| `--proxy socks5://...` or `--socks5` | SOCKS5 | curl |
| `--socks4a` | SOCKS4a | the proxy |
| `--socks4` | SOCKS4 | curl |

**Only TCP connections go through.** UDP does not (`UDP ASSOCIATE`), so DNS queries and QUIC cannot use the SOCKS proxy.

## Authentication

With a [proxy authenticator](authentication.md), SOCKS5 clients must give a username and password:

```java
import static java.nio.charset.StandardCharsets.UTF_8;
import java.security.MessageDigest;

byte[] expectedUser = "alice".getBytes(UTF_8);
byte[] expectedPassword = System.getenv("PROXY_PASSWORD").getBytes(UTF_8);
MicroProxy.bootstrap()
        .withPort(1080)
        .withSocksServer(true)
        .withProxyAuthenticator((user, password) -> {
            boolean userMatches = MessageDigest.isEqual(expectedUser,
                    user == null ? new byte[0] : user.getBytes(UTF_8));
            boolean passwordMatches = MessageDigest.isEqual(expectedPassword,
                    password == null ? new byte[0] : password.getBytes(UTF_8));
            return userMatches & passwordMatches;
        })
        .start();
```

```bash
curl --proxy socks5h://127.0.0.1:1080 --proxy-user "alice:${PROXY_PASSWORD}" \
    https://example.com/
```

- Set `PROXY_PASSWORD` before you start this example.
- For stored passwords, use a password-hash verifier with a timing-safe check: see
  [Proxy authentication](authentication.md).
- **SOCKS4 has no passwords.** Its user id does not count as one. Such clients are refused, unless your authenticator accepts
  requests without a password.

<details markdown>
<summary>What the authenticator sees</summary>

- The username and password arrive as `Proxy-Authorization: Basic` on a `CONNECT` to `0.0.0.0:0`, as the destination is not
  known yet. Request-aware authenticators and a script's `authenticate` work.
- With `authenticateEveryRequest()`, it is asked again with the real destination.
- The accepted user is `ClientDetails.getUserName()`.
- A SOCKS5 client without a password gets "no acceptable methods" (`0xFF`), and a SOCKS4 client a rejection.
- Without an authenticator, SOCKS5 clients must offer "no authentication". GSSAPI is not supported.

</details>

## What filters and logs see

<a id="one-request-one-connect"></a>

A SOCKS connection looks like a `CONNECT` to its destination. Filters, scripts, access logs, activity trackers and
[chained proxies](chained-proxies.md) treat it as one. What follows depends on what the client sends:

| The client sends | What happens |
|---|---|
| TLS | It is intercepted with `--mitm`, [if your rules allow](mitm.md#deciding-what-to-intercept-the-clienthello). Otherwise it is passed on. |
| plain HTTP | Each request goes through the filters, also without `--mitm`. |
| anything else | It is passed on, through the [TCP hooks](tcp-hooks.md#raw-tcp-streams). |

`FlowContext.socksVersion()` (`ctx.socks_version` in scripts) is 5 or 4, and empty for HTTP clients.

## When a connection fails

<a id="connected-then-answered"></a>

The proxy connects first and answers then, so the client learns why it failed:

| What happened | SOCKS5 reply |
|---|---|
| the name was not found, or there is no route to the host | `0x04` host unreachable |
| the server refused | `0x05` connection refused |
| there is no route to the network | `0x03` network unreachable |
| the connect timeout or [`max_stream_duration`](protocol-policies.md#max_stream_duration) passed | `0x06` TTL expired |
| the authenticator, a filter or the `ChainedProxyManager` said no, or the address is [off limits](../security.md#which-servers-clients-can-reach-ssrf) | `0x02` not allowed by ruleset |
| anything else, such as a failed chained proxy | `0x01` general failure |
| the client asked for `BIND` or `UDP ASSOCIATE` | command not supported |

SOCKS4 knows only "granted" (90) and "rejected" (91).

## Hardening

- The client must finish its SOCKS handshake within `--tls-handshake-timeout` (`tls_handshake_timeout`,
  `withTlsHandshakeTimeout`), 10 seconds by default. With `0`, each read has the idle timeout.
- Host names may hold only letters, digits, `.`, `-` and `_`. SOCKS4 names and user ids are limited to 255 bytes.
- SOCKS does not work on a TLS listener or together with a [reverse proxy](reverse-proxy.md).
