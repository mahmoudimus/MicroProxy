# Your first filter

Write a Java filter that answers some requests itself and lets the rest through. You need
[`microproxy.jar`](install.md#download-the-jar), and no build.

## Write it

Save this as `BlockingProxy.java`:

```java
import org.microproxy.HttpFilters;
import org.microproxy.HttpProxyServer;
import org.microproxy.MicroProxy;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;

public class BlockingProxy {
    static HttpResponse blocked() {
        return new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
                HttpResponseStatus.FORBIDDEN, "blocked by proxy\n");
    }

    public static void main(String[] args) {
        HttpProxyServer proxy = MicroProxy.bootstrap()
                .withPort(8080)
                .withFiltersSource(HttpFilters.builder()
                        .onRequest(req ->
                                HttpUtil.normalizedPath(req).map(p -> p.startsWith("/blocked")).orElse(true) ? blocked() : null)
                        .build())
                .start();
        System.out.println("listening on " + proxy.getListenAddress());
    }
}
```

**Decide by `HttpUtil.normalizedPath`, not by `uri()`.** `uri()` is what the client wrote, and `/x/../blocked` or `/%62locked` is
the same page to the server. The result is empty if servers disagree on what the path is, so `orElse(true)` blocks those.

`onRequest` runs for every request. Return a response, and the client gets it without the server being asked. Return `null`,
and the request goes on.

## Run it

```bash
java -cp microproxy.jar BlockingProxy.java
```

```console
$ curl -i -x http://127.0.0.1:8080 http://example.com/blocked
HTTP/1.1 403 Forbidden
...

blocked by proxy
```

Any other URL comes from the server as usual.

## The same as a class

Lambdas suit small filters. For more, such as state kept for one request, implement `HttpFilters`. Its source makes a new
one for each request:

```java
MicroProxy.bootstrap()
        .withPort(8080)
        .withFiltersSource((request, ctx) -> new HttpFilters() {
            @Override
            public HttpResponse clientToProxyRequest(HttpObject part) {
                if (part instanceof HttpRequest r
                        && HttpUtil.normalizedPath(r).map(p -> p.startsWith("/blocked")).orElse(true)) {
                    return blocked();
                }
                return null;   // go on
            }
        })
        .start();
```

`HttpObject` and `HttpRequest` are in `org.microproxy.http` too. The `instanceof` is there because a hook also gets the pieces
of the body.

Filters written for LittleProxy extend `HttpFiltersSourceAdapter` and `HttpFiltersAdapter`. Those still work: see
[Migrating from LittleProxy](../migrating-from-littleproxy.md).

## Next

- [Filters](../guides/filters.md): every hook, failure pages and time limits.
- [Rewriting bodies](../guides/rewriting-bodies.md): change what is in a response.
- [Addons](../guides/addons.md): ready-made filters, such as `MapRemote` and `BlockList`.
- [Open HTTPS](../guides/mitm.md): filter inside HTTPS.
