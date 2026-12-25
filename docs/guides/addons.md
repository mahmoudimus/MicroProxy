# Addons, HAR and replay

Change, block, record and replay traffic with ready-made filters, without writing code. The addons take the same rules as
mitmproxy's, on the command line or in Java.

## Change and block traffic

<a id="mitmproxy-style-addons"></a>

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --mitm --anticache \
    --block-list '|~d ads\.example\.com|404' \
    --map-remote '|https://api\.example\.com/|https://staging.example.com/' \
    --map-local '|example.com/static/|/srv/static'
```

**Java**

```java
bootstrap.withFiltersSource(HttpFiltersChain.of(
        BlockList.of("|~d ads\\.example\\.com|404"),
        AntiCache.create(),
        MapRemote.of("|https://api\\.example\\.com/|https://staging.example.com/"),
        MapLocal.of("|example.com/static/|/srv/static"),
        ModifyBody.of("|~s & ~t html|Example Domain|Local Domain"),
        ModifyHeaders.of("|~q|User-Agent|MicroProxy",
                "|~s|Server|"),                      // no value: remove
        StickyCookie.of("~d example.com")));
```

</div>

A rule starts with its separator, here `|`. Then come a [filter](#filter-expressions), which you can leave out, what to look
for, and what to put there.

| To | Flag | Class |
|---|---|---|
| answer from local files | `--map-local [\|filter]\|url-regex\|file-or-dir` | `MapLocal` |
| send requests to another address | `--map-remote [\|filter]\|url-regex\|replacement` | `MapRemote` |
| replace text in bodies | `--modify-body [\|filter]\|regex\|[@]replacement` | `ModifyBody` |
| set or remove headers | `--modify-headers [\|filter]\|name\|[@]value` | `ModifyHeaders` |
| block requests | `--block-list \|filter\|status` | `BlockList` |
| get whole responses, not `304` | `--anticache` | `AntiCache` |
| keep cookies for clients that do not | `--stickycookie filter` | `StickyCookie` |

**To send requests to your own machine or network**, allow the address too:
`--map-remote '|https://api\.example\.com/|http://localhost:8000/' --allow-internal localhost`. Otherwise the client gets
`403` ([why](../security.md#which-servers-clients-can-reach-ssrf)).

**`--stickycookie` keeps the cookies of each user apart.** Cookies are logins. So a user is who logged in to the proxy, and
the cookies go with that user's requests only, from whichever client.

- Without a login, the programs on the proxy's own machine share one jar. A client from another address has none.
- A proxy that others can reach does not start with `--stickycookie` and no login. Add
  [`--proxy-auth-file`](authentication.md).
- Neither does an [agent](reverse-tunnels.md) of a relay, which cannot tell the relay's users apart.
  [External authorization](external-authorization.md) is no such login: it does not tell the proxy who a user is.
- `--stickycookie-shared` has one jar for all clients, and logs [a warning](../security.md#settings-that-weaken-a-protection). **Each client then acts with the logins of every
  other.** Use it only if all clients are yours.

These are flags and Java classes only; a properties file does not take them.

<details markdown>
<summary>What each addon does exactly</summary>

- **`MapLocal`**: in a directory, the rest of the URL names the file, or the regex's first group does. A directory's
  `index.html` is used. Nothing outside the directory is served, links included. A missing file is a `404`.
- **`MapRemote`**: `\1` or `$1` is a group of the regex. `Host` is changed to match.
- **`ModifyBody`**: works on decoded requests and responses; `~q` or `~s` picks one side. The replacement is taken as it is.
  `@file` reads it from a file.
- **`ModifyHeaders`**: removes the header, then adds the value if there is one.
- **`BlockList`**: the answer is empty. `444` closes the connection without an answer, or resets an HTTP/2 stream.
- **`AntiCache`**: removes `If-None-Match` and `If-Modified-Since`.
- **`StickyCookie`**: follows `Domain`, `Path`, `Max-Age`, `Expires` and `Secure`. A cookie the client sends itself is kept. A jar holds
  1000 cookies, 50 for a domain, each of up to 4096 characters, and 256 KiB. All jars together hold 32 MiB, and there are
  1000. Expired cookies go first, then the oldest, and the jars of the users not seen for longest.

</details>

### Filter expressions

| Expression | Matches |
|---|---|
| `~u regex`, or only `regex` | the whole URL |
| `~d regex`, `~m regex` | the host, the method |
| `~h regex`, `~hq regex`, `~hs regex` | a `Name: value` header line: of either side, the request, the response |
| `~t regex`, `~tq regex`, `~ts regex` | the `Content-Type`, in the same three forms |
| `~b regex`, `~bq regex`, `~bs regex` | the decoded body, in the same three forms |
| `~c code` | the response's status |
| `~q`, `~s` | no response yet, a response |
| `~a`, `~all` | CSS, JavaScript, images and fonts; everything |
| `!x`, `x & y`, `x \| y`, `(x)` | not, and, or, grouping |

Regexes match anywhere and in any case. Put one with spaces or `()~'"` in quotes.

**`~d` is read more strictly in a rule that sends something to a server.** A search for `bank.test` also finds
`bank.test.evil.example` and `evilbank.test`, names that anybody can register. That is the safe side for a rule that blocks. It is
not for one that puts a token into a request:

| In | `~d bank.test` means |
|---|---|
| `--block-list` and all other rules that block, limit, log or only match | any host with that text in it; `.` is any character |
| `--modify-headers`, `--modify-body` with something to put in, for requests; `--map-remote`; `--stickycookie` | the host `bank.test` and its subdomains |

- A plain name has only letters, digits, `.`, `-` and `_`. The dots may be escaped. An address is that address only.
- Any other regex is searched for in both kinds of rules. Write the host whole: `~d ^(www|api)\.bank\.test$`, `~u ^https://bank\.test/`. If
  others could name a server so that the rule finds it, the proxy says so at start.
- Behind a `!`, a name is searched for: finding more sends less.
- A rule by domain covers every port of the host. To name the port, use `~u ^https://bank\.test:8443/`.

**Rules for URLs see one spelling of each URL**, so a block cannot be passed by writing the URL another way. Write rules in
that spelling:

| Write | Not |
|---|---|
| `https://example.com/` | `https://user@example.com./`, `https://example.com:443/` |
| `/ads/` | `/%61ds/` |
| `/admin` | `/x/../admin` |
| `/caf%C3%A9/` | `/café/` |
| in a query: `next=/home` | `next=%2Fhome` |

The proxy logs a warning when it reads a rule that may never match for this reason. `%2F`, `%5C`, `;` and `//` in a path stay
as they are, because servers read them differently. Cover both forms if you need to.

<details markdown>
<summary>Blocking by query: decoding, and pitfalls of allow rules</summary>

`--block-list` also tries each rule on the URL with its query decoded, as a server would read it.
`|~u [?&]file=/files/x|403` blocks `?file=%2Ffiles%2Fx` too. Decoding only ever blocks more, so an allow rule (`!~u ...`) must
hold for every form:

| The query may hold | Write |
|---|---|
| a `+`, which can also be a space (`?q=a+b`) | `[+ ]` |
| escaped slashes (`next=%2Fhome`) | `next=(/\|%2F)home` |
| line breaks, as in form fields | `(?s)`, or `[\s\S]` for `.` |
| `;` between parameters, on some servers | `[?&;]` |

- `|!~u ^https://example\.com/dl\?file=/ok$|403` still blocks `/dl?file=%2Fok`.
- Text after `#` is decoded too. Control characters stay as the server sees them: `|~u cmd=rm\s+-rf|403` blocks
  `?cmd=rm%09-rf`.
- A form with a line break is tried with `.` crossing it and not. `|~u "^(?!.*[?&]safe=1)"|403` blocks `?a=%0A&safe=1`.
- A form that keeps `%26 %3D %23 %3B` escaped is tried as well. `[?&]file=/files/[^&]*\.exe` blocks
  `?file=%2Ffiles%2Fa%26b.exe`.
- Queries are read as UTF-8, so `é` works in a query rule. Servers that read ISO-8859-1 are not covered.

</details>

<details markdown>
<summary>How URLs are normalized, and which operator binds first</summary>

- Scheme and host are in lower case, without user info and without a dot at the end. `~d` drops that dot too.
- An IPv6 address is in its shortest form, `[::1]`, and `[::ffff:192.0.2.1]` is `192.0.2.1`. A zone is written `%25eth0` in
  the URL and `%eth0` in `~d`. A rule with the address as the client wrote it matches too.
- The port is read as a number: `:080`, `:+80` and an empty `:` are 80. The scheme's usual port is dropped.
- Escaped letters, digits and `-._~` are decoded. Other escapes stay, with capital hex digits.
- `.` and `..` are removed, escaped or not: `/x/%2E%2E/admin` is `/admin`.
- Raw control characters and non-ASCII bytes are escaped, so the URL is one line. `^` and `$` match only at its ends.

`!` binds tightest, then `&`, then `|`. Expressions side by side mean "and", and bind loosest: `a b | c` is `a & (b | c)`.
A backslash in quotes escapes only the quote and itself, so `"\d+"` works. `org.microproxy.extras.FlowFilter` parses all this.

</details>

### Order

The first addon that answers wins. On the command line the order is fixed:

1. `--save-har`, `--warc-dir`, `--log-http`
2. `--block-list`, `--anticache`
3. `--script`
4. `--server-replay`, `--map-remote`, `--map-local`, `--modify-body`, `--modify-headers`, `--stickycookie`
5. the [cache](caching.md)

So a blocked request is never replayed, and a script sees requests before they are mapped elsewhere. In Java, the order in
`HttpFiltersChain.of(...)` counts, and a `ScriptedProxy` can stand anywhere in it.

When a filter or script gives a request another server's URL, those after it see that server's `Host`, so that a rule on
`Host` judges where the request goes. If it also sets a `Host`, they see that one, but the server gets the URL's. (Setting
the `Host` it had already counts as setting none.)

### Cost

Bodies stream through untouched unless a rule needs one. `~m GET & ~bq x` never reads the body of a `POST`. A request body
over 10 MiB (`maxBodySize`) that a rule must read gets `413`; a larger response body goes through unchanged. Event streams are
never held.

### Leaving an intercepted session

A request inside an opened HTTPS session goes to that session's server. `MapRemote`, or a script that assigns a whole URL to
`req.uri`, sends it elsewhere. Changing only the path or `Host` does not.

<details markdown>
<summary>What the other server gets</summary>

An `https://` URL goes over TLS, checked with the MITM manager's trust. `Host` is the new server's, and the connection is
pooled under the new server. The session's [ALPN mirroring](mitm.md#alpn-mirroring) still applies. The same works in a plain HTTP
session after `CONNECT` and on a [reverse proxy](reverse-proxy.md#reverse-proxy-mode).

</details>

### Rules for a server, and clients that connect to an address

A client that opens a session with an IP address (`CONNECT 192.0.2.7:80`, `socks5://`, or a client that looks names up itself) can
name any server in the requests inside it. Its requests go to that address all the same. So what you have for one server is
sent only if the request also goes there:

| Addon | In a session with an address, for a request that names a server |
|---|---|
| `--modify-headers`, `--modify-body` | Of a rule for that server (`~d`, `~u`, `~hq`), only the removal applies to requests. Nothing is put in. |
| `--map-remote` | A rule for that server does not apply. |
| `--stickycookie` | No cookie is added, and none is remembered. |
| `--mirror` | The request is not copied. |
| `--block-list` | A rule blocks if it matches either server. |
| `--local-rate-limit` with `key=host`, `ConcurrencyLimiter.byTargetHost()` | The key is the address, whatever server is named. |
| `--map-local`, `--server-replay` | They answer by the server that is named. The answer goes only to that client. |

Rules that match the address too, or name no server (`~all`, `~m POST`), apply as ever. Rules for responses do, too. The log says at most
every ten minutes that something was kept back.

Rules by host go by the name that the session was opened with. Anybody can give a name of their own to an address that you block. To block an address, use
[`--deny-destination`](../security.md), which judges what is connected to.

A server name in the client's TLS (SNI) changes nothing: the client writes that as well. Let the proxy look the names up: use `socks5h://`, or
`CONNECT` with the name. In such a session, a request that names another server gets `421`. Clients of `--transparent` are not affected.

A filter of your own asks `FlowContext.isServerVerified(request)` before it sends something for a server, and
`getServerAuthority(request)` for the server that the request goes to.

## HAR files

Record traffic as a HAR file, for browser developer tools or for [replay](#replaying-traffic):

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --mitm --save-har flows.har    # written when you stop the proxy
```

**Java**

```java
HarRecorder har = HarRecorder.builder(Path.of("flows.har"))
        .filter(FlowFilter.parse("!~a"))      // no images, styles and scripts
        .build();
MicroProxy.bootstrap().withFiltersSource(HttpFiltersChain.of(har, otherFilters)).start();
// har.close() writes the file; har.save(path) writes a copy at any time
```

</div>

**A HAR file holds cookies, passwords and tokens** as they were sent. Keep it as safe as those.

| Flag | |
|---|---|
| `--save-har-filter '~d example.com'` | record only what a [filter](#filter-expressions) matches |
| `--save-har-stream` | write each entry at once and keep nothing in memory |
| `--save-har-max-body <bytes>` | how much of each body to keep: 1 MiB by default, `0` for none |

Without `--save-har-stream`, everything stays in memory until the proxy stops. Plan for twice the body limit for each request:
[`--max-held-body-bytes`](../security.md#bodies-held-whole) does not count what a HAR file records.

<details markdown>
<summary>What an entry holds, timings, and cut bodies</summary>

- The request as the client sent it, and the response as the client got it. Answers from filters, the cache and replays are
  recorded too, tunnels are not.
- Bodies are decoded: text as text, others as base64. Forms are in `params`.
- `_server`, the `host:port` the request went to, and `_serverVerified`, whether that is the server it named: `url` has the client's `Host`.
- `serverIPAddress`, the client's `connection`, and `_source`: `server`, `filter`, `cache`, `replay` or `proxy`.
- An exchange without a response has status `0` and an `_error`.
- A body over the limit is cut and marked `_truncated`. It is not replayed.
- Timings are `dns`, `connect` (with `ssl`), `send`, `wait` and `receive`, from
  [`FlowTimings`](../observability/activity-tracking.md#observability). `-1` means the phase did not happen.
- Base64 takes a third more memory. A file name that ends in `.zhar` is compressed with zlib.
- With `--save-har-stream` the file is valid JSON once it is closed.
- In Java: `stream(true)`, `maxBodySize(n)`, and `content(false)` for heads only. Only heads-only recording keeps the fastest
  path for bodies.

</details>

## Replaying traffic

### Server replay

Answer from a recording, without the servers:

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --mitm --server-replay flows.har --server-replay-extra 404
```

**Java**

```java
ServerReplay replay = ServerReplay.builder()
        .load(Path.of("flows.har"))
        .reuse(true)
        .build();
MicroProxy.bootstrap().withFiltersSource(replay).start();
```

</div>

It reads HAR files (`.har`, `.zhar`), [WARC files](warc.md) and directories of them. All recordings are held in memory.

| Flag | |
|---|---|
| `--server-replay-extra 404` or `kill` | answer requests without a recording with an empty `404`, or close the connection. Otherwise they go to the server |
| `--server-replay-reuse` | use each recording again and again. Otherwise each answers once, in the order recorded |
| `--server-replay-no-refresh` | keep recorded dates. Otherwise `Date`, `Expires`, `Last-Modified` and cookies move up to now |

A request matches a recording when method, URL and body are the same. To be less strict:

| Flag | |
|---|---|
| `--server-replay-ignore-params _,cb` | ignore these query parameters |
| `--server-replay-ignore-payload-params a,b` | ignore these form fields |
| `--server-replay-ignore-content` | ignore the body |
| `--server-replay-ignore-host`, `--server-replay-ignore-port` | ignore the host, the port |
| `--server-replay-use-headers a,b` | compare these headers too |

<details markdown>
<summary>Bodies, and where a replay shows</summary>

- In Java the options are `ignoreHost(true)`, `ignoreParams("_")` and so on.
- The order of query parameters counts. Request bodies are read to compare them, 16 MiB at most.
- HAR bodies are served without a `Content-Encoding`, WARC bodies in the one they came with. The proxy sets `Content-Length`.
- The source of a replayed answer is `ResponseSource.REPLAY`: `REPLAY` in access logs, `source=replay` in `HttpLogger`,
  `_source` in a HAR.

</details>

### Client replay

Send recorded requests again:

```bash
java -jar microproxy.jar --client-replay flows.har --save-har replayed.har
```

They go through the proxy like any client's, filters and scripts included. The proxy stops when they are done, unless you add
`--keepserving`. `--client-replay-concurrency n` sends several at once (default 1).

<details markdown>
<summary>What is not sent, and passwords</summary>

Recorded framing and hop-by-hop headers are left out. If the proxy asks for a password, the replayed requests get `407`. `https://`
URLs go to the server over TLS. In Java, the class is `ClientReplay`.

</details>
