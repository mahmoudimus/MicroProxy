# Groups that must not see each other

Let one MicroProxy serve several groups of servers or clients that must not reach each other, nor learn that the others exist.

**Status:** not available yet. MicroProxy reads and checks the files and settings on this page, and then does not start.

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

## The operator's file

It says what belongs to whom. A mistake in it stops the proxy.

| Key | Value |
|---|---|
| `directory` | the folder with the groups' own files |
| `group.<name>.server_names` | host names, comma-separated. `*.example.com` is every name under `example.com`, however deep, but not `example.com` itself |
| `group.<name>.servers` | the group's own servers, each `<host>:<port>`, comma-separated. An IPv6 address goes in brackets. After a name come the [internal addresses](#internal-servers) it may have |
| `group.<name>.login_file` | the group's logins, [`user:password` lines](authentication.md) |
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
| `destination_ports` | the ports for these (default `443`) |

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
| Requests | path normalization, `keep_host_header`, headers to remove, `proxy_alias` |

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
- interception, SOCKS, transparent mode, tunnels, MASQUE

## In Java

```java
Groups groups = Groups.fromFiles(Path.of("groups.properties"));
MicroProxy.bootstrap()
        .withSslContextSource(certificates)
        .withGroups(groups, GroupDirection.INBOUND);
```

Implement `Groups` to keep them in a database. `byServerName` and `byLogin` say which group it is. `current` says what the group
has now and whether it is sealed, and is asked for each request. `ownerOf` says whose a server
is by its name, `ownersOf` for whom the operator wrote an address, and whether each shares it; do not look names up for either. MicroProxy takes an answer only if it is for the user or group it asked for. The rest is up to
you: no name, server or login in two groups. `GroupSettings.builder` checks a group as the files are checked. These classes may
change until groups are served.

`withGroups` refuses a bootstrap that was made from a file without `groups`: nobody has checked that file's keys. Put `groups` and
`groups_direction` into the file, or make all settings in Java.
