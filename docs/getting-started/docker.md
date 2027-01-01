# Run it in a container

Run MicroProxy as a service with Docker, Compose or Kubernetes. The image has the proxy with all its features and its own
Java, for `linux/amd64` and `linux/arm64`. It has no shell, does not run as root, and works with a read-only file system.

**Status:** the image is not published yet. Until it is, [build it yourself](#build-the-image).

## Start a proxy

A forward proxy that other machines can reach needs a login, so write one first. Then start the proxy, for your own machine
only:

```bash
mkdir -m 700 microproxy && cd microproxy     # no other user of this machine can look inside
echo "me:$(openssl rand -hex 16)" > users.txt && chmod 644 users.txt

docker run --detach --name microproxy --publish 127.0.0.1:8080:8080 \
    --volume "$PWD/users.txt:/run/secrets/users:ro" --volume microproxy-data:/data \
    ghcr.io/mahmoudimus/microproxy --proxy-auth-file /run/secrets/users
```

```console
$ curl -x http://127.0.0.1:8080 -U "$(cat users.txt)" -I http://example.com/
HTTP/1.1 200 OK
```

The log has a warning (`setting=proxy_auth_file`): passwords cross this listener in clear text. The proxy cannot see that only
your own machine reaches the port. If others are to, give it [a certificate](../guides/forward-proxy.md#tls-listener) first.

What follows the image's name are [the proxy's flags](../reference/cli.md), the same as without a container.

> **`--publish 8080:8080` opens the port to every network your machine is on**, past most host firewalls. Write
> `127.0.0.1:8080:8080` unless other machines are to connect.

Without a login the proxy does not start, as anyone who can reach the port could use it. `--allow-open-proxy`
[says that this is meant](../security.md#exposure-who-can-use-the-proxy). A [reverse proxy](../guides/reverse-proxy.md)
needs neither.

## Where things are

| In the container | What it is |
|---|---|
| `/data` | what the proxy writes: the interception CA, a disk cache, recordings. Relative paths in flags start here. |
| `/etc/microproxy/microproxy.properties` | [the settings](../reference/properties.md). Mount your own over it. Flags win. |
| `/run/secrets` | a good place for passwords and keys, each mounted as a file |
| port `8080` | the listener, TCP, and UDP with `--http3` |
| port `9902` | `/ready`, `/live` and the stats, inside the container only |

**The proxy runs as user 65532.** It must be able to read the files you mount, so give them mode `644`, and protect them with
the folder they are in: `mkdir -m 700`. Docker can still mount them. To open HTTPS with a CA in a folder of
yours, run it as yourself: `--user "$(id -u):$(id -g)" --volume "$PWD/ca:/data"` (with rootless Docker `--user 0:0`, which
is you).

**Your own settings file replaces the image's**, so start from these lines:

```properties
# Accept connections from outside the container
allow_local_only = false
# What the image's health check asks
stats_address = 127.0.0.1:9902
# Docker kills a container 10 seconds after it asks it to stop
drain_time = 8
```

## Reach other containers

The proxy refuses to connect to private addresses, and other containers have private addresses. Name the ones that clients
may reach:

```bash
... ghcr.io/mahmoudimus/microproxy --proxy-auth-file /run/secrets/users --allow-internal web
```

The servers a reverse proxy is configured with are allowed as they are.
[More about internal addresses](../security.md#which-servers-clients-can-reach-ssrf).

## Compose

A forward proxy that opens HTTPS. Save it as `compose.yaml` next to the `users.txt` from [above](#start-a-proxy), and run `docker compose up --detach`:

```yaml
services:
  proxy:
    image: ghcr.io/mahmoudimus/microproxy
    command: [--proxy-auth-file, /run/secrets/users, --mitm, --access-log, "-", --fit-memory-limit]
    ports: ["127.0.0.1:8080:8080"]
    secrets: [users]
    volumes: ["data:/data"]
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 512m                            # goes with --fit-memory-limit: see How much memory
    restart: unless-stopped

secrets:
  users:
    file: users.txt

volumes:
  data:
```

Clients must trust the proxy's certificate, which you copy out of the container:

```bash
docker compose cp proxy:/data/microproxy-ca.pem .
curl -x http://127.0.0.1:8080 -U "$(cat users.txt)" --cacert microproxy-ca.pem https://example.com/
```

The key stays in the `data` volume. Whoever can read that volume can pose as any site to these clients.

## Kubernetes

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: microproxy
spec:
  replicas: 2
  selector:
    matchLabels: {app: microproxy}
  template:
    metadata:
      labels: {app: microproxy}
    spec:
      automountServiceAccountToken: false
      terminationGracePeriodSeconds: 30        # more than the sleep and drain_time (8) together
      securityContext:
        runAsNonRoot: true
        fsGroup: 65532                         # lets the proxy read the secret
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: microproxy
          image: ghcr.io/mahmoudimus/microproxy
          args: [--proxy-auth-file, /run/secrets/microproxy/users, --stats-address, "0.0.0.0:9902", --fit-memory-limit]
          ports:
            - {name: proxy, containerPort: 8080}
            - {name: stats, containerPort: 9902}   # --fit-memory-limit does not count its connections
          readinessProbe:
            httpGet: {path: /ready, port: stats}
            periodSeconds: 2
          livenessProbe:
            httpGet: {path: /live, port: stats}
          lifecycle:
            preStop:
              sleep: {seconds: 5}              # until no more connections are sent here
          resources:
            requests: {cpu: 250m, memory: 512Mi}
            limits: {memory: 512Mi}
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: [ALL]}
          volumeMounts:
            - {name: secrets, mountPath: /run/secrets/microproxy, readOnly: true}
            - {name: data, mountPath: /data}
      volumes:
        - name: secrets
          secret: {secretName: microproxy, defaultMode: 0440}
        - name: data
          emptyDir: {}
---
apiVersion: v1
kind: Service
metadata:
  name: microproxy
spec:
  selector: {app: microproxy}
  ports: [{port: 8080, targetPort: proxy}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: microproxy
spec:
  podSelector:
    matchLabels: {app: microproxy}
  policyTypes: [Ingress]
  ingress:
    - ports: [{port: 8080}]                    # and not the stats port
```

Save it as `microproxy.yaml`, then:

```bash
kubectl create secret generic microproxy --from-file=users=users.txt
kubectl apply -f microproxy.yaml
```

The kubelet asks from outside the pod, so the stats port listens on every address here. It is read-only and has no login, and
its connections are not in [the memory limit's reckoning](#how-much-memory). The NetworkPolicy keeps other pods away from it.
The kubelet's own probes are few and do no harm.
Check that your cluster's network enforces those: else any pod can use up the proxy's memory there. To let Prometheus in, add
a rule with port 9902 and its pods.

The log has a warning for this (`setting=stats_address`), and one for the passwords, which cross the cluster's network in clear
text (`setting=proxy_auth_file`): the second goes with `--listener-cert` and `--listener-key`.

With `--mitm`, all replicas need the same CA. Make one with the image, put `microproxy-ca.p12` and `microproxy-ca.pem` into
the secret, and add `--mitm-ca /run/secrets/microproxy/microproxy-ca.p12`. Without that, each pod makes a CA of its own in
`/data`, which is gone when the pod is. It also warns that every user can write there, as Kubernetes makes an `emptyDir` so.

## How much memory

**Start a proxy that strangers can reach with `--fit-memory-limit`, and give it 512 MB at least:**

```bash
docker run --memory 512m --restart unless-stopped ... ghcr.io/mahmoudimus/microproxy --fit-memory-limit ...
```

**Without it clients that read or send slowly can get the proxy killed.** The memory limit of a container also counts the
buffers of its sockets, which the kernel sizes: up to 6 MB to receive and 4 MB to send, for each socket. The proxy's
[limits](../security.md#client-connection-limits) hold for its own memory and do not count those. When the two together pass
the limit, the kernel ends the proxy, and all its connections with it. The proxy warns at its start when that can happen.

With the option (`fit_memory_limit=true`) each buffer has 256 KB, and there are only as many connections as fit then:

| `--memory` | Client connections, idle ones too | of one address, at most |
|---|---|---|
| `512m` | 66 | 16 |
| `1g` | 293 | 73 |
| `2g` | 690 | 172 |
| `4g` | 1,540 | 385 |

- **These are far fewer connections than without it.** A browser opens many, so 66 are enough for a few people only.
- **One address may have a quarter of them**, and less without a login as they run out. So one client cannot keep the others
  out. But people behind one address, of an office say, share its part. Name such an address in
  [`--shared-client-addresses`](../security.md#client-connection-limits). Clients that come in over a port Docker publishes
  may all seem to have the address of Docker's gateway: name that one too, or log users in.
- **Connections to clients far away are slower.** With 100 ms there and back, one gets 18 Mbit/s down and 15 up, instead of
  some 200. With 20 ms it is 89 and 72. HTTP/3 to clients is not affected.
- **What you set yourself stands**, each by itself: `--socket-client-send-buffer` and the like,
  `--global-downstream-max-connections`, `--max-connections-per-client`. Larger buffers are faster, and leave room for fewer
  connections.
- **The proxy says at its start what it chose**, or that the memory is too little. It is worked out from the memory it has
  then, so a change needs a restart.
- **Not counted** are connections to the [admin and stats listeners](../observability/admin.md), so let nobody else reach
  those. Nor are the proxy's own few: health checks of servers, DNS over TCP, a mirror, external authorization.
- **An agent** of a [reverse tunnel](../guides/reverse-tunnels.md) does not take the option: nothing limits its connections.
  Use the kernel's settings below for it. A relay takes it, with about a ninth fewer places, as its
  agents need some, and without a limit on client connections of your own.
- **The restart policy** brings the proxy back if it is killed all the same.

**A jar in a container of your own,** and a service with a memory limit (`MemoryMax=` of systemd), need the option just as
much. The heap leaves room for more connections there, as the JVM takes a quarter of the memory for it and the image half.

<details markdown>
<summary>The same with the kernel's settings</summary>

Without the option, three settings of the container do it. The kernel's own sizes then stay as large as you let them:

```bash
docker run --memory 512m --ulimit nofile=180 --restart unless-stopped \
    --sysctl net.ipv4.tcp_rmem="4096 131072 262144" --sysctl net.ipv4.tcp_wmem="4096 16384 262144" \
    ... ghcr.io/mahmoudimus/microproxy ...
```

| `--memory` | `--ulimit nofile` | Client connections at once, each with one to a server |
|---|---|---|
| `512m` | `180` | 67 |
| `1g` | `830` | 311 |
| `2g` | `1900` | 712 |

- **The sysctls** bound each socket's buffers. That costs speed where clients are far away. With 100 ms there and back, one
  connection gets 18 Mbit/s down and 15 up, instead of some 200. With 20 ms it is 82 and 74. HTTP/3 is not affected.
- **For faster connections** double the last number of both sysctls: that doubles the speed, and halves how many connections
  there is room for. Or give the container more memory. The proxy then says at its start how many open files fit.
- **The limit on open files** bounds how many sockets there are. The proxy works out from it how many connections it takes.

The sysctls are the container's own, so they do not go with `--network host`. There, use the proxy's
[own options for buffers](../project/performance.md#bounding-the-kernels-share-of-a-slow-readers-memory).

**On Kubernetes** the sysctls go into the pod's `securityContext.sysctls`. Both are among the
[safe ones](https://kubernetes.io/docs/tasks/administer-cluster/sysctl-cluster/), which need no permission, since version 1.32.
A pod cannot limit its open files. Limit the connections to clients and to the server instead, for 512 MB with one server:

```yaml
args: [--global-downstream-max-connections, "70", --circuit-breakers, "max_connections=70,max_requests=1000", ...]
```

The limit to servers counts for each of them, so with several give each a part of it. The proxy cannot add them up then, and
goes on to warn.

For a service the limit on open files is `LimitNOFILE=`, and the sysctls hold for the whole machine.

</details>

## HTTPS and HTTP/3

A reverse proxy in front of a container named `web`. HTTP/3 runs over UDP, so publish the port for both. Use the same number
inside and outside: the proxy tells browsers to come back over HTTP/3 on the port it listens on itself.

```bash
docker run --detach --name site --network my-network \
    --read-only --cap-drop ALL --security-opt no-new-privileges \
    --publish 443:443/tcp --publish 443:443/udp \
    --volume "$PWD/site.p12:/run/secrets/site.p12:ro" \
    --volume "$PWD/site-password:/run/secrets/site-password:ro" \
    ghcr.io/mahmoudimus/microproxy --port 443 --reverse http://web:80 --http3 \
    --listener-keystore /run/secrets/site.p12 \
    --listener-keystore-password-file /run/secrets/site-password
```

Give passwords as files, never as flags or environment variables: those show in `docker inspect`.

## Watch it and stop it

- **Logs** go to the container's output: `docker logs microproxy`. Add `--access-log -` for a line per request. With
  `--mitm` these lines have the addresses of the HTTPS requests too, without the values in their queries, so mind who can read
  the log.
- **Health:** `docker ps` shows `healthy` once `/ready` answers. The check is in the image and needs no shell or curl.
- **Stop:** `docker stop` lets requests in progress finish, for 8 of the 10 seconds Docker waits. For more time give both:
  `--drain-time 60`, and `--stop-timeout 70` before the image's name.
- **Exit codes:** 143 after a stop, 2 when the settings are refused, 3 when the heap ran out, 137 when the kernel killed it,
  mostly for [memory](#how-much-memory).
- **Memory:** the heap may take half of the container's limit, so [set one](#how-much-memory).

<details markdown>
<summary>Java options, IPv6, and what to do when it does not work</summary>

- `--env JDK_JAVA_OPTIONS='-XX:MaxRAMPercentage=40'` changes Java's options. The health check gets them too. With some, such
  as `-XX:+UseZGC` or `--add-modules jdk.incubator.vector` ([SIMD](../guides/performance.md#simd-optional)), the JVM logs that
  it cannot use the image's class cache. It then starts without it, a little later.
- The listener takes IPv4 and IPv6. Clients that come in over a port Docker publishes may all seem to have the address of
  Docker's gateway. That matters for limits per client, and for the address that a reverse proxy
  [tells your server](../security.md#what-your-servers-are-told). `--network host` keeps the clients' own.
- **Connection reset, or an empty reply:** your settings file lacks `allow_local_only = false`, so the proxy listens inside
  the container only.
- **`unhealthy`, but it works:** your settings file lacks `stats_address = 127.0.0.1:9902`. If you use another port, name it
  with `--env MICROPROXY_READY=127.0.0.1:<port>`.
- **`502`, and `reason=private_network` in the log:** see [Reach other containers](#reach-other-containers).
- **`AccessDeniedException`:** user 65532 cannot read the mounted file, or cannot write to the folder mounted at `/data`.
- **`--config was given twice`:** the image names its settings file already. Mount yours over
  `/etc/microproxy/microproxy.properties`.

</details>

## Check what you run

The image's tags are the version (`0.13.0`), the minor version (`0.13`) and `latest`. A tag can move to a new image, as when
the base gets a security fix. In production name the digest, which cannot:
`ghcr.io/mahmoudimus/microproxy@sha256:...`.

(`candidate` is an image that waits for its signature. Do not use it.)

Each image has a signed statement of which workflow and commit built it, and a list of what is in it:

```bash
gh attestation verify oci://ghcr.io/mahmoudimus/microproxy:latest --repo mahmoudimus/MicroProxy \
    --signer-workflow mahmoudimus/MicroProxy/.github/workflows/image-publish.yml
docker buildx imagetools inspect ghcr.io/mahmoudimus/microproxy:latest --format '{{json .SBOM}}'
```

## Build the image

From a checkout, with Java 21 and Maven:

```bash
mvn -DskipTests package
docker build --file docker/Dockerfile --build-context jar=microproxy-starlark/target \
    --tag ghcr.io/mahmoudimus/microproxy .
```
