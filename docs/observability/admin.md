# Admin, readiness and draining

Run the proxy behind a load balancer or on Kubernetes: check that it is ready, read its stats and configuration, change log
levels, and take it out of service without cutting requests. The paths are those of Envoy's admin API.

<a id="admin-interface"></a>

```sh
java -jar microproxy.jar --port 8080 --admin-port 9901      # on 127.0.0.1 only
```

| To | Run |
|---|---|
| ask whether it is ready | `curl -s localhost:9901/ready` prints `LIVE` |
| read the stats | `curl -s 'localhost:9901/stats?filter=downstream_rq&usedonly'` |
| feed Prometheus | `curl -s localhost:9901/stats/prometheus` |
| see the configuration in effect | `curl -s localhost:9901/config_dump` |
| log more | `curl -s -X POST 'localhost:9901/logging?org.microproxy.impl.Tls=debug'` |
| take it out of service | `curl -s -X POST 'localhost:9901/drain_listeners?graceful'` |
| stop it | `curl -s -X POST localhost:9901/quitquitquit` |

The [admin reference](../reference/admin-api.md) lists every path and flag. The listener turns [metrics](metrics.md) on.

## Security

The admin API can drain and stop the proxy, so it listens on `127.0.0.1` unless you say otherwise.

- **Another address needs a token.** Without one the proxy refuses to start. `--admin-insecure` allows it all the same, and
  logs [a warning](../security.md#settings-that-weaken-a-protection).
- **Give the token** with `--admin-token-file`, which keeps it out of the process list, or `--admin-token`. Every path but
  `/ready` then asks for `Authorization: Bearer <token>`.
- **It speaks plain HTTP.** To reach it from elsewhere, bind it to a private address with a token. Or tunnel to it, with
  `kubectl port-forward` or SSH.
- **For Prometheus and probes,** use the read-only [stats listener](../reference/admin-api.md#stats-listener)
  (`--stats-address 0.0.0.0:9902`). It cannot change the proxy.
- **Secrets are redacted** in `/config_dump` and `/server_info`.

<details markdown>
<summary>What is redacted, and how web pages are kept out</summary>

- Redacted: key store passwords, the admin token, proxy credentials, those in chained proxy URLs, the interception CA's
  private key and password, and `--script-var` values. So is any option named for a password, token, secret or credential.
- On a loopback address it answers only requests whose `Host` is `localhost` or a loopback address, which stops DNS
  rebinding. It refuses every `POST` with an `Origin`, as a browser would send.
- An address counts as loopback only if it is one. A wildcard such as `0.0.0.0`, or a name that resolves elsewhere, does not.
- The token also works as the password of basic authentication, with any user name. A token with a colon is the whole
  `user:password`. It is compared in constant time.

</details>

## Lifecycle, draining and shutdown

Take the proxy out of service in two steps:

1. **Drain.** `/ready` fails at once, so the load balancer stops sending. Clients that still come are served and told to
   reconnect elsewhere. After the drain time, what is still open is closed.
2. **Stop.** `SIGTERM`, Ctrl-C or `/quitquitquit`. Nothing new is accepted, and requests in progress get up to
   `--drain-time`, 10 seconds by default, to finish.

| To | Admin API | Java |
|---|---|---|
| drain | `POST /drain_listeners?graceful` | `drain(time)` |
| stop | `POST /quitquitquit` | `stop()` |
| close everything at once | | `abort()` |
| stop accepting, and leave open connections alone | `POST /drain_listeners` | `stopListeners()` |
| fail the health check, and undo it | `POST /healthcheck/fail`, `/healthcheck/ok` | `setHealthCheckFailed` |

`/ready` answers `200 LIVE`, or `503` and why:

| State | When |
|---|---|
| `INITIALIZING` | it is starting |
| `DRAINING` | it is draining or stopping |
| `HEALTH_CHECK_FAILED` | after `/healthcheck/fail` |
| `NOT_ACCEPTING` | a port for clients or agents cannot accept connections, as when no file descriptor is left. It tries on, and the log says why. It is ready again 5 seconds after accepting works. |
| `OVERLOADED` | the [overload manager](../guides/overload-manager.md#readiness) refuses requests, with `--overload-fail-readiness` |

**Leave the [limit on connections](../security.md#client-connection-limits) on with this.** It has a default. With
`--global-downstream-max-connections 0`, a client that holds many connections can make one proxy after another not ready, until a load
balancer has none left.

**When memory runs out**, a proxy started from the command line may lose a thread it cannot do without. It then ends with exit
status 3 and a line that says so, for your supervisor to start it again. `/ready` may still say `LIVE` just before. Nothing is written at that end: a HAR file is lost
unless you use `--save-har-stream`, and logs and WARC files may lack their last lines. The limit on
connections keeps clients from bringing it there.

**A health check on the proxy's own port:** `--health-check-path /healthz` answers `200` there, or `503` while it drains or
the health check fails. It needs no login. With `--health-check-pass-through` a healthy check goes on to the server.

<details markdown>
<summary>From Java</summary>

```java
var loopback = InetAddress.getLoopbackAddress();
HttpProxyServer proxy = MicroProxy.bootstrap()
        .withAdmin(new InetSocketAddress(loopback, 9901))
        .withAdminToken(System.getenv("MICROPROXY_ADMIN_TOKEN"))   // optional
        .withDrainTime(Duration.ofSeconds(20))
        .start();
proxy.state();                          // LIVE
proxy.drain(Duration.ofSeconds(20));    // returns when the drain is over
proxy.stop();                           // STOPPED
```

`withAdminInsecure(true)` is `--admin-insecure`, and `withHealthCheckPath("/healthz", passThrough)` the health check.

</details>

<details markdown>
<summary>How clients are told to leave, and what is counted</summary>

- An HTTP/1 response gets `Connection: close`. An HTTP/2 or HTTP/3 connection gets GOAWAY, and its last request is served.
- `--drain-strategy gradual`, the default, tells more and more clients as the drain goes on. `immediate` tells every
  connection at once, and closes idle ones.
- With `gradual` it is a matter of chance for each request. An HTTP/1 client that sends few may stay until the end.
- After a drain the proxy stays `DRAINING`, with the admin listener up, until it is stopped. The admin listener closes last,
  after what was added with `closeOnStop`.
- A failed health check also makes every new request drain its connection.
- The health-check answer comes before authentication and filters. A `503` carries
  `x-envoy-immediate-health-check-fail: true`.
- Stopping the listeners closes the TCP one. The UDP ones (HTTP/3, transparent QUIC) refuse new connections.
- Counted: `http.<name>.downstream_cx_drain_close`, `listener_manager.listener_stopped`,
  `listener_manager.total_listeners_active` and `total_listeners_draining`.
- `server.live` is 1 only while `LIVE`. `server.state` is 0 live, 1 draining, 2 pre-initializing, 3 initializing, and 4
  stopped, which Envoy does not have.

</details>

### Kubernetes

A `preStop` hook drains while the load balancers forget the pod. The kubelet's `SIGTERM` then stops the proxy.

```yaml
spec:
  terminationGracePeriodSeconds: 45          # > preStop sleep + drain time
  containers:
    - name: microproxy
      image: example/microproxy
      args: ["--port", "8080", "--server", "--proxy-auth-file", "/etc/microproxy/users",
             "--admin-address", "0.0.0.0:9901",
             "--admin-token-file", "/etc/microproxy/admin-token", "--drain-time", "15"]
      ports: [{containerPort: 8080}, {containerPort: 9901}]
      readinessProbe:
        httpGet: {path: /ready, port: 9901}  # /ready needs no token
        periodSeconds: 2
      lifecycle:
        preStop:
          exec:
            command:
              - sh
              - -c
              - |
                TOKEN="$(cat /etc/microproxy/admin-token)"
                curl -sf -X POST -H "Authorization: Bearer $TOKEN" \
                  'http://127.0.0.1:9901/drain_listeners?graceful&inboundonly'
                sleep 15
      volumeMounts: [{name: secrets, mountPath: /etc/microproxy, readOnly: true}]
  volumes:
    - name: secrets                          # the keys admin-token and users
      secret: {secretName: microproxy}
```

This hook needs an image with a shell and curl. The [project's image](../getting-started/docker.md#kubernetes) has neither: its
manifest waits a few seconds before the stop instead.

The kubelet probes the pod's address, which is why the admin listener is on every interface here, with a token. It speaks plain
HTTP, and the proxy logs [a warning](../security.md#settings-that-weaken-a-protection) for that. So it does for the passwords in this
example, unless you add `--listener-cert` and `--listener-key`. Let nothing but the kubelet and your own tools reach port 9901.

<details markdown>
<summary>Keeping the admin listener on loopback, and images without curl</summary>

To keep it on loopback, probe something else:

- the stats listener on the pod's address (`--stats-address 0.0.0.0:9902`), with `/ready`, `/live` and `/stats/prometheus`;
- `exec` with `curl -sf localhost:9901/ready`, or without curl `java -jar microproxy.jar --check-ready localhost:9901`;
- `--health-check-path /healthz` and `httpGet: {path: /healthz, port: 8080}`, which also fails while draining.

Without a `preStop` hook, `SIGTERM` alone stops accepting at once and lets requests finish for up to `--drain-time`. A
`preStop` of `sleep 5` covers most of the time endpoints take to update.

</details>

## Logging levels

`GET /logging` lists the proxy's loggers, and a `POST` changes them until the next start. Levels are `trace`, `debug`,
`info`, `warning`, `error`, `critical` and `off`. `POST /logging?level=debug` sets them all.

<details markdown>
<summary>With SLF4J or Log4j, and what is changed</summary>

- This works with the JDK's own `java.util.logging`, whose level names (`FINE`, `ALL`) are taken too.
- The proxy logs through `System.Logger`. With another backend on the class path (`slf4j-jdk-platform-logging`,
  `log4j-jpl`), set levels there: `/logging` only says which one it is.
- The loggers are those under `org.microproxy` and `io.github.mahmoudimus`. A root handler that would drop the records is
  lowered too.

</details>

## Limitations

- `/clusters` lists a chained proxy once it has been used. Every cluster reads `healthy`, as there are no active health
  checks.
- A filter with characters such as `^`, `\` or `|` must be URL-encoded:
  `curl -sG localhost:9901/stats --data-urlencode 'filter=^cluster\.'`.

<details markdown>
<summary>Differences from Envoy, the JDK module and threads</summary>

- `?usedonly` keeps what is not zero. Envoy keeps what was ever written.
- `?inboundonly` changes nothing, as every listener is inbound. The admin listener is never drained.
- Scripts do not see the server's state.
- It runs on the JDK's HTTP server. A `jlink`ed runtime needs `--add-modules jdk.httpserver`.
- It has four platform threads of its own. On JDK 21 a slow client of that server would otherwise hold threads the proxy
  shares. For the same reason it has no TLS. JDK 24 lifts that limit.

</details>
