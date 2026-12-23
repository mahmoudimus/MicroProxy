# Your first Starlark script

Change traffic with a script instead of Java: answer a request, add headers, and edit the script while the proxy runs.
Scripts are written in [Starlark](https://github.com/bazelbuild/starlark), a small dialect of Python.

## Write it

Save this as `hello.star`:

```python
def on_request(req, ctx):
    if req.path == "/hello":
        return response(200, "hello from Starlark\n")   # the server is not asked
    req.headers["X-Client"] = ctx.client_ip             # the server gets this header

def on_response(req, res, ctx):
    res.headers["X-Scripted"] = "yes"                   # the client gets this one
```

The proxy calls `on_request` for every request and `on_response` for every response. You can leave either out.

## Run it

With [`microproxy.jar`](install.md#download-the-jar):

```bash
java -jar microproxy.jar --script hello.star
```

```console
$ curl -x http://127.0.0.1:8080 http://example.com/hello
hello from Starlark
$ curl -s -I -x http://127.0.0.1:8080 http://example.com/ | grep X-Scripted
X-Scripted: yes
```

Add `--mitm` to run the script on requests inside HTTPS too
([how to trust the certificate](quick-start.md#look-inside-https)).

## Edit it while it runs

Change the text in `hello.star`, save, and send the request again. The proxy reads the script again when it changes, checking
at most once a second.

- If the new version does not compile, the error is logged and the old one stays in use.
- `--script-no-reload` turns reloading off.

Scripts cannot reach files, the network or other programs. Each call has a
[limit on time, steps and memory](../reference/starlark-api.md#script-budgets).

## Next

- [Scripting with Starlark](../guides/scripting.md): choose where requests go, check passwords, change WebSocket messages, and
  start a script from Java.
- [Starlark API](../reference/starlark-api.md): every hook, object and function.
