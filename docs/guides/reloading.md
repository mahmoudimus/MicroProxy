# Changing settings while the proxy runs

Change the `--config` file, then have the proxy read it again. It takes all that changed, or nothing.

```bash
java -jar microproxy.jar --config proxy.properties
kill -HUP <pid>
```

There are three ways to ask for it, all of which need `--config`:

| Way | Notes |
|---|---|
| `kill -HUP <pid>` | not on Windows, nor under `nohup`, where Java leaves the signal ignored. **Without `--config` it ends the proxy**, as it ends any Java program |
| `POST /reload_config` on the [admin listener](../observability/admin.md) | answers what became of it |
| `--config-watch` | off by default: the file, the one with the logins, and those of [groups](groups.md), are read again once one has changed, and has stayed the same for a second. It takes [less than the other two](#what-only-you-can-ask-for) |

In Java, use `reload`:

```java
HttpProxyServer.Reloaded done = proxy.reload(b -> b.withProxyAuthenticator(BasicCredentials.load(path)));
```

## The answer

```json
{ "result": "applied", "version": 3, "changed": ["connect_timeout", "proxy_auth_file (its content)"],
  "without_effect": [], "weaker": [], "ended": 2, "ended_unjudged": 0, "not_ended": [], "unhealthy": [] }
```

- `result` is `applied`, `unchanged` or `refused`. A refused reload has a `reason`, changes nothing, and answers `409`.
  The reason names the key, not its value. A start with the same file says more.
- `without_effect` names keys that changed in the file and change nothing, as a flag, a script or another key wins.
- `weaker` names settings that take a protection away and did not before. The log says what each allows, as at the start.
- `unhealthy` names new clusters that are in use though none of their servers passed its first check. Is the port right?

The answer never has a value of the file, only keys. `/config_dump` shows the last reload, and the
[stats](../reference/stats.md) count them (`config_reload.*`).

## Flags

The flags the proxy was started with win over the file, as they did at the start. To change one, restart. Better, keep in
the file what you want to change.

## What can change

- **Who may log in:** `proxy_auth_file`. Its content counts, also if the key stays the same.
- **Which tokens are good:** `jwt_provider.*` and the `jwt:` of the routes ([JSON Web Tokens](jwt.md)). The files with the keys
  count by their content. Keys at a URL are fetched before anything changes, for at most five seconds, while requests go on as
  before. Without them the reload is refused, and names the provider: leave its key as it was to take the rest. A provider
  that did not change keeps the keys it has, and is not asked.
- **Where clients may go:** `allow_internal`, `deny_destination`, `connect_port` and the others of their kind.
- **Groups:** what their files say ([Groups](groups.md#change-it-while-the-proxy-runs)). Which file it is, and the direction, need a
  restart.
- **Servers:** routes, clusters, circuit breakers, retries and the upstream proxies.
- **Limits and timeouts of requests:** `policy.*`, the header limits, `idle_connection_timeout`, `connect_timeout`, the
  throttle.
- **Paths and headers:** `normalize_path`, `merge_slashes`, `protected_headers`, `strip_request_headers`, `trusted_proxies`,
  `forwarded_headers`, `forwarded_host`.

Anything else needs a restart. A reload that changes such a key is refused, and says which: listeners and certificates
(which [are read again by themselves](forward-proxy.md#renewed-certificates)), connection limits and pools, filters, logs,
the admin listener, tunnels.

A key that is gone from the file has its default again.

## Replace the file, do not write into it

Write the new file next to the old one, and move it into place, as configuration management does:

```bash
cp proxy.properties next.properties   # then change next.properties
mv next.properties proxy.properties
```

A file that is written in place is half there for a moment, and half a file can be valid: the rule in its last line is
only missing. A file that changes while it is read is read again, and given up after three times. So is the whole
reload if another one, by `server.reload(...)` in Java, is taken meanwhile. What was read before that is dropped, and what
has changed in the file as it is read then is applied on top: if both set the same thing, the file's is in use.

### What only you can ask for

With `--config-watch` nobody has said that the file is ready. So the watcher refuses a change that

- leaves out a key that was there, in this file or the operator's file of groups
- takes a protection away (`weaker`)
- ends without a newline, or with a `\` that goes on in the next line. **Some editors leave out the last newline**: the log
  then says `the last line of proxy.properties has no end`

If that is meant, use `kill -HUP` or `POST /reload_config`. They take the file as it is.

The watcher compares the files with what the last reload read, whoever asked for that one. It leaves a refused file alone until
you change it, or a file that it needs, also one that was missing. Correcting who may read or change such a file, or who may
change its folder, counts too.

A reload that failed for another reason than what the files say is tried again by itself: files that went on changing or could
not be read for another reason than their permissions, names of servers that were not found, keys that could not be fetched. The first time is after one or two seconds, then
after longer pauses, up to about a minute. Once you change a file, it starts from the beginning.

**A refused file changes nothing, so a login you took out is still let in.** Watch `config_reload.pending` in the
[stats](../reference/stats.md): it is 1 until a reload is taken. With `--config-watch` the log says it again every ten minutes.

**A reload that is taken can leave something undone**, such as a tunnel that did not close in time. `config_reload.incomplete`
counts it until a reload does all, and `/config_dump` names it. `kill -HUP` or `POST /reload_config` tries again, also if
nothing in the file has changed.

## What ends

A reload never waits for a request, and none is lost. But what is not allowed any more ends at once: requests, downloads
and tunnels of a login that is gone or has another password, those of a token that its route does not take any more, and
those to a server that is denied now. The access log has
[`settings_changed`](../reference/response-flags.md) for each.

- A server that left its cluster finishes the requests it has, and those that chose it before the reload and are not there yet.
  So take a server out, reload, and stop it once these are done: then no request is lost.
- A request that finds such a server gone, or waits for a retry, goes to another one of the cluster if the reload has changed
  nothing but servers. Else it gets `503`, or the answer that it was to be sent again for: what was done to it was by the old
  settings. Asked again, it goes by the new ones.
- A page in the [cache](caching.md) stays until it is stale, also one from an address that is denied now. One from a name
  that is denied is not served.
- A reload that changes a JWT provider, or the rule of a route, looks at the tokens of what is open as if it came now. A
  download whose token has expired since ends with it.
- What is open on a route that is removed goes on. To cut somebody off, take the login away, deny the server
  (`deny_destination`), or [stop the proxy](../observability/admin.md) after a drain.
- A proxy that `trusted_proxies` names has many clients behind it, and one it names no more is a client like others. Its open
  connections count for it at once, with their tunnels and their connections to servers. If that is more than [one client's
  share](../security.md#a-clients-share), the idle ones are told to go away; what is open on them goes on. A connection to a
  server that several clients share counts by its next request. An agent's connections to a relay keep what they had.
- The credentials of a relay's agents belong to its tunnel settings: a reload takes none away. That needs a restart.
- A new server is looked up and checked before it is used. Until then, for up to ten seconds, the old settings serve.
- The cookies, places in limits and cached authorizations of a removed user go too. For ten minutes the user's address may
  keep the [share of connections](../security.md#a-clients-share), to the proxy and to servers, that a login gives; it lets nobody in.

### How long a removed user can go on

**Once the reload is answered, nothing of theirs is open**, but for what `not_ended` names. A new request is refused from the
moment the settings are in use, which is earlier.

| What the reload waits for | At most |
|---|---|
| Before the settings are in use: keys of changed JWT providers, addresses and first checks of new clusters | 5 seconds each |
| Then: your own login service, asked about everybody who has something open | `reload_login_timeout`, 10 seconds |
| Then: connections to close | 5 seconds |

With `proxy_auth_file` nobody is asked, and what a removed user has open ends at once. `POST /reload_config` answers `202` if
the reload takes more than a minute. Then `/config_dump` says when it is over.

## Many logins, or a slow login service

With your own [authenticator](authentication.md#your-own-check), a reload that changes it asks the new one about everybody
who has something open. It asks 64 at a time, for up to 10 seconds. A service that answers in 100 ms confirms
64 / 0.1 s * 10 s = 6,400 logins in that time. What is open of a login not confirmed by then ends, and the log says so.

For more, raise `reload_max_login_checks` if the service can take it, else `reload_login_timeout`.

> **Two kinds of check end everything they let in:** one that accepts a token only once, and one that looks at more than
> `Proxy-Authorization`, as the question has only that header.

## Who may change the file

Whoever writes the file, or the one with the logins, decides who may use the proxy. If every user of the machine may write
one of them, or its folder, the reload is refused. If the file's group may write it, the log warns.
