# JSON Web Tokens

Let a [reverse proxy](reverse-proxy.md) check the tokens (JWT) that your identity provider gives to users and
services. Requests without a good one never reach your servers.

## Ask for a token

Name the issuer as a **provider**, and say on each route whose tokens it takes:

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar \
    --jwt-provider 'corp=issuer:https://id.example.com audiences:api
        remote_jwks:https://id.example.com/jwks.json claim_to_headers:X-User=sub' \
    --reverse-cluster 'api=http://10.0.0.1:8080' \
    --reverse-route 'path:/status -> api jwt:none' \
    --reverse-route 'any -> api jwt:corp'
```

**Java**

```java
JwtProvider corp = JwtProvider.builder("corp")
        .issuer("https://id.example.com").audiences("api")
        .remoteJwks(URI.create("https://id.example.com/jwks.json"))
        .claimToHeader("X-User", "sub")
        .build();

MicroProxy.bootstrap()
        .withJwtProviders(corp)
        .withReverseRoutes(ReverseRoutes.of(
                ReverseRoutes.route().path("/status").to(api).jwt(ReverseRoutes.JwtRule.NONE),
                ReverseRoutes.route().to(api).jwt("corp")))
        .start();
```

**Properties file**

```properties
jwt_provider.corp = issuer:https://id.example.com audiences:api \
    remote_jwks:https://id.example.com/jwks.json claim_to_headers:X-User=sub
reverse_cluster.api = http://10.0.0.1:8080
reverse_route.1 = path:/status -> api jwt:none
reverse_route.2 = any -> api jwt:corp
```

</div>

```console
$ curl -i http://127.0.0.1:8080/orders
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer realm="MicroProxy"

Jwt is missing
$ curl http://127.0.0.1:8080/orders -H "Authorization: Bearer $TOKEN"
```

| On a route | A request needs |
|---|---|
| `jwt:corp` | a token of `corp` |
| `jwt:corp,partners` | a token of either |
| `jwt:corp,allow_missing` | a token of `corp`, or none. A bad one is refused |
| `jwt:none` | nothing, and no token is looked at |

- **Every route to a cluster must say one of these** once there is a provider, or the proxy does not start. Redirects
  and fixed responses need no token, unless they say `jwt:`.
- **A token is good only where its provider is named.** One of `partners` opens nothing on a route with `jwt:corp`.
- **The server gets no unchecked token from the places where the route's providers look.** Only the one that let the request
  in goes on, with `forward:true`. The proxy leaves other places alone: a token there, or any on a route with `jwt:none`,
  reaches your server as the client sent it. Your server must not take it for checked.
- **The check comes before all filters**, the cache, scripts and [external authorization](external-authorization.md).
  If a filter moves the request to a route with another rule, that rule is checked too.

**A client must not be able to choose.** Take these two routes. Whoever sends `X-Internal: 1` needs no token:

```text
header:X-Internal=1 -> api jwt:none
any -> api jwt:corp
```

The proxy does not start with them. The same goes for two rules told apart by the scheme, or by a `Host` that the server
does not get. If a filter sets the header and removes the client's own, say so on the first route:
`jwt_client_chooses:true`. A warning is then logged at start.

**Nor may a rewrite.** Here `/public/admin` would reach the server as `/admin`, without a token:

```text
prefix:/admin -> api jwt:corp
prefix:/public -> api prefix_rewrite:/ jwt:none
```

Such a request gets `403`, and the log names both routes by their numbers. A filter or script that changes the path later is held to this
too. If every request of a route would end up there, the proxy does not start. Do you mean it, for a page that is open
under another name? Then say `jwt_client_chooses:true` on the route that rewrites.

Two routes reach the same server if they name one cluster, or clusters with the same host and port. One server under two
names, such as a DNS name and its address, is not noticed: give such routes the same `jwt:`.

| Answer | Why |
|---|---|
| `401` | no token, or one that is forged, expired, not valid yet, of another issuer, or for a key that is not there |
| `403` | a genuine token for another audience, or a rewrite into the paths of a route with another rule |
| `400` | more than one token, or a path that could be read as one with another rule |
| `429` | the token waited a second for its check: [forged tokens](#forged-tokens-cost-time) are coming in |

## Options of a provider

| Option | Java | What it sets | Default |
|---|---|---|---|
| `issuer:<iss>` | `issuer` | what tokens have as `iss`, exactly | required |
| `audiences:<aud>,<aud>` | `audiences` | one of these must be in `aud`, exactly; `*` for any | required |
| `remote_jwks:<url>` | `remoteJwks` | the `https` URL of the issuer's keys | this or a file |
| `local_jwks:<file>` | `localJwks` | a file with the keys, read at start | this or a URL |
| `remote_jwks_ca_file:<file>` | `remoteJwksCaFile` | the certificate authorities that URL is trusted by | the JDK's |
| `cache_duration_ms:<ms>` | `cacheDuration` | how often keys are fetched again | 600000 |
| `max_stale_ms:<ms>` | `maxStale` | how much longer keys are used if that fails | 86400000, a day |
| `algorithms:RS256,ES256` | `algorithms` | what tokens may be signed with | `RS`, `PS` and `ES` with 256, 384, 512, and `EdDSA` |
| `from_headers:<name>=<prefix>` | `fromHeader` | another header with the token, and what stands before it | `Authorization` with `Bearer ` |
| `from_cookies:<name>` | `fromCookie` | a cookie with the token | none |
| `from_params:<name>` | `fromParameter` | a query parameter with the token | none |
| `forward:true` | `forward` | the server gets the token too | `false`: it is removed |
| `claim_to_headers:<header>=<claim>` | `claimToHeader` | the server gets a claim in a header | none |
| `forward_payload_header:<header>` | `forwardPayloadHeader` | the server gets all claims, as base64url | none |
| `clock_skew_seconds:<s>` | `clockSkew` | how far clocks may differ | 60 |
| `require_expiration:false` | `requireExpiration` | tokens without `exp` count too | `true` |

`from_` options and `claim_to_headers` may be repeated. With any `from_` option, name every place you want:
`from_headers:"Authorization=Bearer "` too. The quotes keep the space.

**Tokens in URLs** end up in histories and logs of others. If you must take them (`from_params`), the proxy takes the
parameter out of every URL as the request arrives. Its logs, traces, filters and servers never see it.

## Who sent it

A verified token gives the request an identity. Only the check can set it, and each request has its own.

| Where | Write |
|---|---|
| Your server | the header named by `claim_to_headers`. A client's own is always removed |
| [Rate limits](rate-limiting.md) | `--local-rate-limit 100/1s,key=jwt:corp.sub` |
| [Access logs](../reference/access-log-format.md) | `%MP_IDENTITY%` for `corp/ann`, `%MP_JWT(corp.sub)%` for one claim |
| [Scripts](scripting.md) | `ctx.identity["claims"]["sub"]` |
| Java filters | `flow.verifiedIdentity()` |

**No header means nobody.** A token without the claim gets through, and your server gets no header for it. The same goes
for requests without a token, on routes that let them through. Your server must take that as "not known", never as some
default user.

**The [cache](caching.md)** gives an answer to a request with a token to others only if your server marks it `public` or
`s-maxage`. If the server gets a claim in a header that begins with `X-`, the request goes past the cache. A cache for a
single user is refused at start.

**Two issuers can use one `sub` for two people.** Use the identity, `corp/ann`, or name the provider, never `sub`
alone.

<details markdown>
<summary>Names of claims, and their text</summary>

- `realm.roles` is the member `roles` of `realm`. A name with dots or slashes in it is written as a JSON Pointer:
  `/https:~1~1example.com~1roles` is `https://example.com/roles`.
- A string is sent and logged as it is, a number as the token has it, and a boolean as `true` or `false`.
- A list or an object is JSON in logs. In a header it is base64 of that JSON: `["a","b"]` is `WyJhIiwiYiJd`.
- As the key of a limit, the string `"1"` and the number `1` are two values.
- A token is refused if a claim for a header is empty, or has control characters or spaces at its ends.
- `sub` must be a string without control characters. A line break in it could pass for two users.
- Other claims may have line breaks. Access logs write them as `\n`. Scripts and Java filters get them as they are.

</details>

## Browsers

Browsers send no token with a CORS preflight. If your servers answer those themselves, let them through with
`--jwt-bypass-cors-preflight` (`jwt_bypass_cors_preflight`, `withJwtBypassCorsPreflight(true)`). That is an `OPTIONS`
request with `Origin` and `Access-Control-Request-Method`, without a body and without headers such as `X-HTTP-Method-Override`. The proxy logs a warning at start.

## What the check does not do

- **It looks at requests, not connections.** A WebSocket or a long download goes on after its token has expired. Limit
  it with [`max_stream_duration_ms`](reverse-proxy.md#settings-of-one-route).
- **It knows no revoked tokens.** Use tokens that live for minutes.
- **It learns late of a withdrawn key.** The key counts until the next successful fetch, at most `cache_duration_ms` later.
  While the issuer's server cannot be reached, it counts for `cache_duration_ms` and `max_stale_ms` together.
- **It knows no methods.** If your server or a script lets more people `GET` than `DELETE`, have the server ignore
  `X-HTTP-Method-Override` and the like: with them a client names another method than the one that is looked at.
- **It does not log users in,** and does not read encrypted tokens.

## Forged tokens cost time

Checking a signature takes time, and the check comes before your rate limits. These bounds are always on:

- **A client address** can send 100 forged tokens at once and 10 more a second. After that its tokens are checked one at
  a time. Tokens the proxy already knows need no turn. An IPv6 `/64` network counts as one address.
- **Half the processors** check signatures at most. A token that finds no turn within a second gets `429`.
- **Known tokens** are not checked again: 1000 for each provider, until they expire or their key is gone.
- **Fetching keys** for an unknown key happens at most every 10 seconds.

**A token that counts is a login** for the [limits on client connections](../security.md#a-clients-share), a refused one is not: a
client that only sends bad tokens makes room for others first. One good token is enough for its whole address.

Clients behind one address share its turns. If one of them sends forged tokens all the time, new tokens of the others
wait, and some get `429`. An office behind a NAT is one address. So is a load balancer or CDN in front of the proxy: name it
with [`--trusted-proxies`](../security.md#who-the-client-is), or all its clients share one address, and one of them can
earn the others their `429`.

How much that is, on one efficiency core of a laptop (Intel i7-12800H, Java 21):

| Signed with | Forged tokens refused a second | Known tokens accepted a second |
|---|---|---|
| `RS256` | 16691 | 1357722 |
| `ES256` | 635 | 1134652 |
| `ES384` | 181 | 1012594 |

If you can choose, `RS256` tokens cost the proxy least. Name only what your issuer uses in `algorithms:`.

<details markdown>
<summary>Exactly what is checked</summary>

**The token**

- It has three parts of base64url without padding, and at most 16384 characters.
- Header and claims are JSON objects. Two members of one name, more than 16 levels, or text that is not UTF-8 is
  refused.
- `alg` is one of the provider's. `none` and `HS256` do not exist here. A `crit` header is refused.
- Keys or URLs in the token (`jwk`, `jku`, `x5u`, `x5c`) are never used.
- `exp` and `nbf` must hold, within `clock_skew_seconds`. `iat` is not looked at.

**The keys**

- A token's `kid` picks the key. Without one, every key that fits `alg` is tried, up to 8. If more fit, it is refused.
- A key counts if it is RSA of 2048 to 8192 bits, on P-256, P-384 or P-521, or Ed25519. Its `use`, `key_ops` and `alg`
  must allow it. Others are left out. Secret keys (`oct`) and private ones are never used.
- A set has at most 64 keys and 256 KiB.

**Fetching**

- Keys are fetched at start, for at most 5 seconds. Without keys the proxy starts and refuses that provider's tokens.
- Keys stay in use while a fetch fails. It is tried again after a second, then two, up to a minute.
- That ends `max_stale_ms` after they were due. Then nobody with a token of this provider gets in: the issuer may have
  withdrawn a key. Watch the stat `jwks_age_seconds`.
- Only `200` counts. No redirect is followed.
- The URL's certificate is checked by the JDK's trust store, or `remote_jwks_ca_file`. `--mitm-trust-all` and the like
  do not count here: whoever sends the proxy keys can be anyone.
- The URL's host may be internal, as a cluster's may. [Chained proxies](chained-proxies.md) apply. HTTP/1.1 is used.

**Paths.** A reverse proxy [reads a path one way](../security.md#paths-that-hide-from-your-rules) before the check: `//admin` is
`/admin`, and `/x%2F..%2Fadmin` gets `400`. With rules that differ, `/admin;x` and the like get `400` too, if a server could
read them as a path with another rule. That holds with `--no-merge-slashes` and the like as well. Your server may also ignore case: `/ADMIN` is another path here.

</details>

<details markdown>
<summary>Differences from Envoy</summary>

- A route without a rule stops the start. In Envoy it is open.
- So do rules that a client can choose between, by a header, the scheme or the `Host`.
- `issuer` and `audiences` are required, and `require_expiration` is on.
- Audiences are compared exactly. Envoy ignores `https://` and a final slash.
- The signature is checked before the audience, so that only a genuine token gets `403`.
- More than one token is refused.
- Forged tokens are held back, by address.
- Old keys end after `max_stale_ms`.
- Tokens are not looked for in `access_token` unless you say so. Those in cookies and URLs are removed too.
- `realm` is the proxy's name, not the URL.
- Keys are always fetched in the background.
- Missing: `requires_all`, `allow_missing_or_failed`, `subjects`, `max_lifetime` and metadata.

</details>
