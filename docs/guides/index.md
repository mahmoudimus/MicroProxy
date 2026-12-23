# Guides

Each guide does one job, from setting it up to the fine print. Looking for a flag, a property or a stat? See the
[reference](../reference/cli.md).

<div class="mp-map" markdown>

## Ways to run it

- [Forward proxy](forward-proxy.md): clients name the proxy in their settings
- [Reverse proxy](reverse-proxy.md): it stands in front of your servers
- [Transparent mode](transparent-mode.md): a firewall sends it the traffic
- [SOCKS](socks.md): for clients that speak SOCKS
- [Chained proxies](chained-proxies.md): it goes out through another proxy
- [Reverse tunnels](reverse-tunnels.md): reach a machine that accepts no connections

## HTTPS

- [Open HTTPS](mitm.md): certificates, trust, and what to leave closed
- [Browser fingerprints](browser-fingerprints.md): look like a browser to servers

## Change traffic

- [Filters](filters.md): hooks in Java
- [Scripts](scripting.md): hooks in Starlark
- [Ready-made rules](addons.md): redirect, block, edit, record and replay
- [Edit bodies](rewriting-bodies.md): compressed ones too
- [Read bodies](content-views.md): protobuf, gRPC and more, made readable
- [Compress responses](compression.md)
- [Decompress requests](request-decompression.md)
- [Mirror requests](mirroring.md): copy some to a second server
- [Cache](caching.md)
- [WARC archives](warc.md)

## Protocols

- [HTTP/2](http2.md)
- [HTTP/3 and QUIC](http3.md)
- [WebSockets](websockets.md)
- [UDP through the proxy](masque.md): CONNECT-UDP, or MASQUE
- [Protocol policies](protocol-policies.md): behavior and limits per protocol

## Below HTTP

- [HTTP/2 and HTTP/3 frames](frame-interception.md)
- [QUIC streams](quic-hooks.md)
- [TCP and TLS bytes](tcp-hooks.md)

</div>
