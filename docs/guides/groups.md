# Groups that must not see each other

Let one MicroProxy serve several groups of servers or clients that must not reach each other, nor learn that the others exist.

What groups are for is confidentiality: one group does not reach another's servers, read its traffic or learn its names. They
are not for fair shares: a group can use up connections, memory and processor time that the others then lack, and who
measures how slow the proxy is learns that somebody is busy. If that matters, run a proxy for each.

## Set it up

You need Java 25 or later (everything else runs on Java 21) and a [TLS listener](forward-proxy.md#tls-listener).

```properties title="groups.properties"
directory = groups

group.red.server_names = red.example.com, *.red.example.com
group.red.servers      = red-app.internal:8080 10.1.0.0/16
group.red.login_file   = red.logins

group.blue.server_names = blue.example.com
group.blue.servers      = blue-app.internal:8080 10.2.0.0/16
```

```properties title="groups/red/group.properties"
reverse_cluster.app = http://red-app.internal:8080
reverse_route.1     = any -> app
destinations        = api.example.net, *.cdn.example.net
```

```properties title="proxy.properties"
listener_cert    = fullchain.pem
listener_key     = privkey.pem
groups           = groups.properties
groups_direction = inbound
```

```bash
java -jar microproxy.jar --config proxy.properties
```

One process serves one direction. For both, run two with the same files:

| `groups_direction` | From, to | Whose a connection is |
|---|---|---|
| `inbound` | from outside to the groups' own servers | the TLS server name says |
| `outbound` | from the groups' clients to servers outside | the login says |

There is no default group: a name or a login that is nobody's is refused.

With `inbound`, read [whose a connection is](#whose-a-connection-is). With `outbound`, read [clients that log in](#clients-that-log-in).
The other sections are about both.

## Whose a connection is

With `inbound`, the server name in the client's ClientHello says whose a connection is, over HTTP/1.1, HTTP/2 and HTTP/3. That
holds until the connection ends.

- **Nobody's.** A client without a server name, with one that is nobody's, or with that of a sealed group gets the same answer
  and sees no certificate: the TLS alert `unrecognized_name`, or over QUIC a close with one code and text. A connection without TLS is
  closed. With [groups of your own](#in-java), how long the answer takes can tell a group's name from one that is nobody's.
- **Found once.** The group that the handshake found is the connection's. If the name is another group's by the time the handshake
  ends, the client is refused: over QUIC then, over TCP with its first request.
- **Each request asks for that name.** Its `Host`, `:authority` or absolute target has to be the server name, without regard to case and
  one final dot. Another host gets `421`. None, two, one that is not valid (`[ab]`, `red.example.com%41`), or a target and a
  `Host` that differ get `400`, and so does `CONNECT`. Over HTTP/2 and HTTP/3, an `:authority` and a `Host` that differ are a
  malformed request: its stream is reset, and the others go on. A port may be there and is not compared, as TLS has none. No other header says whose a request is.
- **A session is for one name.** A client that offers it under another one gets a full handshake. Over HTTP/3 no
  session is resumed, and there is no 0-RTT: QUIC would resume without asking whose the name is now. Within a connection the name
  does not change: MicroProxy ends one whose client renegotiates (TLS 1.2).
- **A certificate for each name.** Have one for every `server_names` in the listener's certificates. For a name without one,
  MicroProxy shows the first certificate, and who asks reads the names in it. One certificate for the names of two
  groups tells each about the other.

Connections to servers are a group's own, also where two groups have the same server. Before each connect, and right before each request
is written to a connection, MicroProxy looks again whether the group is active and whose the server's address is. If it is another
group's by then, nothing is sent there, and the connection is closed.

### Seal a group

Set `group.<name>.state = sealed` and [reload](#change-it-while-the-proxy-runs). New connections and requests are refused, and all that is
open ends at once, without draining: requests in progress, WebSockets, HTTP/2 and HTTP/3. So does a connection to a server that is
being made, also one whose client has left and that others of the group could have shared. The same holds for a connection whose
server name is taken away from the group, and for a request to a server, or to an address of one, that is. A reload that gives it back does so for
connections that come later: those of before end all the same. Until the first reload has returned, one of them may still have a
request served by the later one. So whoever seals a group and opens it again waits for the first reload to return.

### Limits for clients without a group

Until its group is known, a client can hold a connection. What it can hold is limited by:

- the time from its first moment to the end of the TLS handshake: `tls_handshake_timeout`, 10 seconds;
- the [connections of one client](../security.md#a-clients-share);
- its ClientHello: 64 KiB in 32 records, and a second one only if the server asked for it.

The time, the connections of one client and `global_downstream_max_connections` cannot be switched off with groups: `0` is refused.

A group has no limit of its own. One can use up connections, memory and processor time that the others then lack.

### See who was refused

Each refusal is [a line in the log](../security.md#what-is-logged), with the group where there is one:

```text
policy decision=denied kind=group reason=unknown_server_name client=203.0.113.9:51234 host=nobody.example.com
policy decision=denied kind=group reason=sealed client=203.0.113.9:51240 host=red.example.com group=red
policy decision=denied kind=host reason=group client=203.0.113.9:51244 group=red host=blue.example.com reaches=red.example.com action=421
policy decision=denied kind=destination reason=another_group client=203.0.113.9:51250 group=red host=red-app.internal upstream=10.2.0.5:8080
```

| `kind=group` `reason` | |
|---|---|
| `no_server_name` | there was none, or none that is a host name |
| `unknown_server_name` | it is nobody's |
| `sealed` | the group is sealed |
| `another_server_name` | a second ClientHello in one handshake had another name, or none |
| `no_answer` | your own [`Groups`](#in-java) failed |

`kind=destination` has the reason `no_answer` if your own `Groups` did not say whose a server's address is.

Every line about a group's connection, cluster or server names the group. An answer to a client never does. Over HTTP/3, a
`kind=group` line has `protocol=http3` and no `client`.

## Clients that log in

With `outbound`, MicroProxy is a [forward proxy](forward-proxy.md) whose users have a login each, in the `login_file` of their group:

```properties title="red.logins"
ann:a-long-random-password
ada:another-long-random-one source=203.0.113.0/24
```

```bash
curl --proxy https://proxy.example.com:8443 --proxy-user ann:a-long-random-password https://api.example.net/
```

- **The first accepted login binds the connection** to that user's group until it ends, over HTTP/1.1, HTTP/2 and HTTP/3. Other users of
  the group may use the connection too. Each has connections to servers of their own.
- **Every request needs its login**, also the second one on a connection. Some clients send it once: they get `407` and have to ask again.
- **One answer for everything that is wrong:** the same `407`, for no login, a wrong one, a user nobody knows, one of a sealed group, and
  another group's login on a bound connection. The [log](../security.md#what-is-logged) says what it was (`kind=auth`, and
  `reason=another_login`, for one), and not whose login it was. The request with another group's login is refused, and the others go on.
- **A `407` closes an HTTP/1.1 connection.** Over HTTP/2 and HTTP/3 a connection ends after 16 refused logins.
- **No answer about a login** from your own [`Groups`](#in-java) is a `407` too. Only for the login that was accepted last on the
  connection it is `503`, so that a browser does not forget the password.
- No filter, tracker or server sees a request before its login is accepted, and none sees the login itself.

`source=` in a login says from which addresses it may be used. `upstream=` and `ports=` are refused here: what a group's users may
reach is the same for all of them.

### What a group's users reach

Only what the [group's own file](#a-groups-own-file) lists in `destinations`, on the `destination_ports`. A group without a list reaches nothing. The list
only narrows: MicroProxy's [rules for destinations](../security.md#which-servers-clients-can-reach-ssrf) hold as well, so internal
addresses stay refused, also those of the group's own `servers`. Those are for `inbound`.

What the operator assigned to another group in `servers` is refused, whatever a list has: the name with its port, and every address
written there. MicroProxy looks at the address right before each connect, and again right before each request is sent.

**Write the addresses too.** MicroProxy does not look up whose an address is. If blue's entry is only `app.example.com:443`, red
reaches that server by its public address, or by another name for it, if red's list allows that.

**In a tunnel only the address stands between the groups.** MicroProxy does not see which host a client asks for inside a `CONNECT`.
Where one address serves many names, as a CDN's does, a client can open a tunnel to a listed name and ask for another one there.
So a server must not trust a request because it comes from the proxy's address. It has to authenticate who asks.

| Refused because | The client gets |
|---|---|
| the group does not list the name, the port or the address the client wrote; a listed address is another group's; a [rule for `CONNECT`](../security.md#which-servers-clients-can-reach-ssrf); a name in `deny_destination` | `403` |
| a listed name is another group's server; a name has an address that is another group's, that the rules refuse, or that is not in the blocks the group lists | `502`, as for a name that does not resolve |
| your own `Groups` did not say whose it is | `503` |

### What a group can still find out

- **That a listed name is another group's.** If red lists `*.example.com`, and knows from its own DNS that a name there has a public address, a
  `502` means one of two things: another group has that server, or `deny_destination` has its address. So list narrowly for a group that
  must not find out: names it needs, and no wildcard over names that others have.
- **By the time.** Another group's name is refused without a lookup, which is faster than a name that DNS does not know. An address
  that is refused takes a lookup but no connect.
- **That a listed address is another group's or denied:** `403` where others answer.
- **That a login of a sealed group is right.** Its `407` came 8 to 12 microseconds later than any other, measured over loopback. Who knows
  the password learns that the group is sealed.
- **That somebody was there.** DNS answers and TLS sessions with a server that two groups reach are shared: the second is faster.

### Long, random passwords

Nothing limits how fast one address may guess, but its [share of the connections](../security.md#a-clients-share). One machine with 32
clients got 26,214 guesses a second over HTTP/2, measured over loopback. So generate the passwords, with 128 random bits each (`openssl rand -base64 24`). A
lower `max_connections_per_client` slows guessing down. Users behind one address share that limit.

A client that has not logged in can hold what [every client without a group](#limits-for-clients-without-a-group) can, and has `tls_handshake_timeout` once
more for its login after the handshake. At most half the processors look at such logins at a time.

## The operator's file

It says what belongs to whom. A mistake in it stops the proxy.

| Key | Value |
|---|---|
| `directory` | the folder with the groups' own files |
| `group.<name>.server_names` | host names, comma-separated. `*.example.com` is every name under `example.com`, however deep, but not `example.com` itself |
| `group.<name>.servers` | the group's own servers, each `<host>:<port>`, comma-separated. An IPv6 address goes in brackets. After a name come the [internal addresses](#internal-servers) it may have |
| `group.<name>.login_file` | the logins of the group's users, for `outbound`: [`user:password` lines](authentication.md), with `source=` if you like |
| `group.<name>.state` | `active` (the default), or `sealed`: all it asks for is refused, and what it has stays its own |

- A group's name has 1 to 64 lower-case letters, digits, `-` and `_`, and starts with a letter or a digit.
- Paths start from the folder of this file.
- No server name, server or user belongs to two groups. `*.example.com` in one group and `api.example.com` in another is a
  mistake too. Names are compared without case and final dot, and as A-labels (`xn--...`). Write the A-label of a name with
  `ß`, `ς`, a joiner or a character newer than Unicode 3.2: not everybody turns these into the same one.
- Two groups have no internal address on the same port in common, unless both entries say [`shared`](#shared-addresses).

### Internal servers

Whoever answers for a server's name in DNS could point it at any server inside your network. So an internal address has to be
the operator's word. Write the address itself, or the blocks of addresses after the name, with a space before each:

```properties
group.red.servers = red-app.internal:8080 10.1.0.0/16 fd12:3456::/32, 10.1.0.5:9000, www.example.com:443
```

A block has internal addresses only: it is within `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `127.0.0.0/8`,
`fc00::/7` or `::1/128`, and no bit is set after its prefix (`10.1.0.0/16`, not `10.1.0.1/16`).
`localhost` needs its block as any other name does.

Keep a block as small as the servers in it allow. MicroProxy knows only what is written here: whoever answers for the name in DNS
can lead it to every server in the block on that port, also to one that belongs to another group and is not in this file.

A name without blocks may have public addresses only, and any of them: another group's public server too. So a public server must
not trust a request because it comes from the proxy's address. It has to authenticate who asks. Addresses of [instance metadata services](../security.md) stay
refused, also those within a block, and `0.0.0.0` and `::` are no servers. `--allow-internal` does not go with groups, as it
would open its addresses to all of them.

### Shared addresses

Blocks or addresses of two groups that overlap on the same port are a mistake, and the proxy does not start: whoever answers for
one group's name in DNS could lead it to the other's server. Other ports, or blocks that are apart, are fine.

If both groups are meant to have servers there, as they are behind one ingress, both entries end with `shared`:

```properties
group.red.servers  = red-app.internal:8080 10.9.0.0/24 shared
group.blue.servers = blue-app.internal:8080 10.9.0.0/24 shared
```

**This gives up a protection.** Whoever controls the DNS of a shared name can lead it to any server of the other groups that is in
the shared range on that port. Share only if what listens there tells the groups apart itself, and keep the range small.

## A group's own file

`<directory>/<name>/group.properties`. The group can say what is in it: MicroProxy does not trust what it reads there. The file
chooses only among what the operator assigned to the group, and does not change another group. It can cost time: the more a
file has, up to the limits below, the longer a start takes, and its routes run for each of the group's requests.

**Never let a group write there itself.** Have your own tooling take what the group sends and write the file. Who can write
in this folder can put a link there, or a file that stops the proxy from reading the others.

| Key | Value |
|---|---|
| `reverse_cluster.<name>` | [a cluster](reverse-proxy.md) of the group's own servers, over HTTP or HTTPS, balanced by `round_robin`, `least_request` or `random` |
| `reverse_route.<n>` | [a route](reverse-proxy.md) to these clusters. A `host:` must be one of the group's names. No retries, time limits, hash policies or token checks |
| `destinations` | what its clients may reach outside: names, `*.` names, addresses and CIDR blocks, comma-separated; nothing if left out. The proxy's own [rules for destinations](../security.md) hold as well |
| `destination_ports` | the ports for these (default `443`; `80` is for `http://`) |

A route with a regular expression (`regex:`, `regex_rewrite:`) has at most 1000 characters, as a long one takes long to compile.

Any other key is a mistake. At the start, a mistake in a group's file seals that group and no other; for later, see
[below](#change-it-while-the-proxy-runs). The log says which key it is, and has no login, password or other secret. It does say a server name or a server that is assigned to
two groups, as you would not find the mistake otherwise.

It has at most 256 KiB, 8192 characters in a value, 500 routes, 100 clusters, 1000 destinations and 100 ports.

## Files

MicroProxy checks who can write, as `ssh` does. This holds for the file that `groups` is set in, the operator's file, the logins
and the groups' own files alike:

- The file, and every folder on its real path up to `/`, belongs to the user the proxy runs as, or to root.
- Nobody else may write any of them (`chmod go-w`). That rules out a place under `/tmp`.
- Links are followed. What counts is the file and the folders that they lead to.
- It is a regular file, on a file system that has owners and permissions. Elsewhere, groups can only be set [in
  Java](#in-java).

A mistake here counts as a mistake in that file. Access control lists are not looked at.

A Kubernetes ConfigMap can be mounted as a group's folder. Kubernetes lets everybody write that folder by its mode, and mounts it
read-only. MicroProxy goes by the second. It cannot see whether the same folder can be written elsewhere: if you mount a folder
read-only into a container, whoever can write it outside is trusted.

Logins need more care: a login file that everybody on the machine can read is taken, with a warning in the log. `chmod 600` it.

## Change it while the proxy runs

[A reload](reloading.md) reads all these files again. `--config-watch` watches them too. Which file `groups` names, and the
direction, need a restart.

- **All files are of one moment.** If one changes while they are read, all are read again, and the reload is refused after
  three times. The reason says what is in use then.
- **The operator's file and the logins apply first and at once:** a group that is sealed, a name, server or login that is taken
  away. They wait neither for the groups' files nor for the `--config` file, and apply if a reload refuses these. A mistake in
  them refuses the whole reload, and all stays as it was: a group that the same file seals is not sealed. This is logged as
  an error.
- **Change a server in both files at once.** Until the group's file is read, requests to what was taken away get `503`, and the
  others go on. If its file does not follow, or has a mistake, the group is sealed.
- **A mistake in a group's file leaves that group as it was**, with what its file said before. The others get their change. If
  what it had no longer goes with the operator's file, the group is sealed. The log says which it is, and the key.
- At the start there is no before, so a mistake seals the group.
- `--config-watch` takes no file whose last line has no end, as it may be cut off, and no operator's file that lost a key. It
  takes them once you ask for a reload.

## Which settings go with groups

Only those that are known to keep groups apart. With any other the proxy does not start, and names it. That holds for the
`--config` file, Java and a reload. Put all settings into the file: on the command line there can be `--config`, `--config-watch`, `--port`,
`--address`, `--server`, `--name` and `--help`. Any other argument that starts with `-` is refused, also if it is the value of one of
these.

| Go with groups | |
|---|---|
| Listener | address, port, certificates, TLS versions, HTTP/2 and HTTP/3 to clients |
| Limits | timeouts, sizes, numbers of connections, [`fit_memory_limit`](../getting-started/docker.md#how-much-memory), [overload](overload-manager.md), draining |
| Destinations | `deny_destination`, `connect_port`, `connect_any_port`, `connect_ip_literals` |
| Requests | path normalization, `keep_host_header` (`inbound` only), headers to remove, `proxy_alias` |

`fit_memory_limit` leaves far fewer connections, for all groups together. So one group uses them up sooner.

Everything else is refused. So is a key in `--config` that MicroProxy does not know. An environment variable that turns on
telemetry (`OTEL_EXPORTER_OTLP_ENDPOINT`) has no effect.

Not yet:

- access logs, metrics, the admin listener, health checks, recorders, mirrors
- PROXY protocol, client certificates, JSON Web Tokens
- filters and scripts
- DNSSEC, `discovery:strict_dns`, balancing by hash
- time limits and retries of a route, circuit breakers, outlier detection, rate limits
- the cache, `--shared-pool`, HTTP/3 to servers, other proxies behind this one
- interception, SOCKS, transparent mode, reverse tunnels, MASQUE

## In Java

```java
Groups groups = Groups.fromFiles(Path.of("groups.properties"));
MicroProxy.bootstrap()
        .withSslContextSource(certificates)
        .withGroups(groups, GroupDirection.INBOUND);
```

Implement `Groups` to keep them in a database. `byServerName` and `byLogin` say which group it is. `current` says what the group
has now and whether it is sealed. `ownerOf` says whose a server
is by its name, `ownersOf` for whom the operator wrote an address, and whether each shares it; do not look names up for either. MicroProxy takes an answer only if it is for the user or group it asked for. The rest is up to
you: no name, server or login in two groups. `GroupSettings.builder` checks a group as the files are checked. These classes are new, and may
still change in a later release.

`current` is asked three times for each request (as it starts, as its server is chosen, and right before it is sent),
before each connection to a server, and every 2 seconds for each group that has connections. `ownersOf` is asked before each
connection to a server, right before each request is sent, and every 2 seconds for each address that a request in progress is at.
With `outbound`, `byLogin` is asked for each request too, and `ownerOf` in the same question as `ownersOf`. Neither is asked about a server that
the group does not list.

- **Answer from memory.** A request waits for each answer. Return the same object while nothing has changed: another one is taken as a
  change, and what is open is judged again. If it takes long, a client can tell your groups' names from others by the time: a name
  that is nobody's needs one answer, a group's needs two, and the second one waits if 8 questions about that group hang.
- **A seal needs no reload.** It applies to new requests at once, and ends what is open within about 2 seconds. So does an address that
  becomes another group's: requests in progress at it end.
- **No answer is a refusal.** An answer counts if it comes within 1 second, or a quarter of `tls_handshake_timeout` if that is less, as a
  handshake has up to three questions. If there is none, or something is thrown, a new client is refused as one without a group, and a
  request gets `503`. The last answers before a connect and before the request is sent decide: if an earlier question about the same
  request had none and these allow it, it is served, as it is allowed then. A reload judges what is open by itself, and ends requests in
  progress without an answer. A later answer is thrown away. What you return is read within the same time.
- **A changed password** counts from the next request. What is open is judged again, and ended if its login is no longer right, once `current` returns another object, or at a reload. Each
  login is then asked about once by the reload, and once by the look of every 2 seconds that sees the change, however many requests it has open.
- **Logins that hang** keep others out. Logins of clients without a group have half the processors as places. While so many of them hang, no new client of any
  group can log in, and each gets the `407`. Clients that are logged in go on: they have their group's places.
- **Silence ends connections.** If one of the questions of every 2 seconds has had no answer for 10 seconds, the group's connections
  end, so a seal takes about 12 seconds at the most. Answers to requests do not count for that. A log that blocks can delay this.
- **Questions that hang** are interrupted, and each holds a thread until it returns. At most 8 are open about one group, 64
  about names and logins, and 1024 in all, also after a reload; who asks while there are so many waits within the same second. Eight are enough for
  answers from memory. They keep one group that hangs from taking the places of the others: it would take more than a hundred
  such groups. But `byServerName` is asked before there is a group: if it hangs, no new client is served.

What `Groups.of` and `Groups.fromFiles` return is in memory, and has none of these limits.

`withGroups` refuses a bootstrap that was made from a file without `groups`: nobody has checked that file's keys. Put `groups` and
`groups_direction` into the file, or make all settings in Java.
