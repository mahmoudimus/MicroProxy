# Keeps mail programs from deleting mail over POP3: the proxy answers DELE itself.
#
# Run: java LocalServer.java
# Run: java -jar microproxy.jar --mode reverse:tcp://127.0.0.1:9001 \
#        --script on_tcp_message.star
# Try: curl -sv -l -X 'DELE 1' pop3://ada:pw@127.0.0.1:8080/
# See: `-ERR deleting is disabled here`; the proxy's log says `deletes refused: 1`.

def on_tcp_start(ctx):
    ctx.vars["refused"] = 0
    log.info("mail session of %s with %s" % (ctx.client_ip, ctx.server))

def on_tcp_message(msg, ctx):
    if not msg.from_client:
        return None
    # A read may end inside a line: hold that part back until the rest has come.
    lines = (ctx.vars.get("rest", b"") + msg.data).split(b"\n")
    ctx.vars["rest"] = lines[-1][:1000]
    keep = b""
    for line in lines[:-1]:
        if line.upper().startswith(b"DELE"):
            ctx.vars["refused"] += 1
            ctx.send(False, "-ERR deleting is disabled here\r\n")
        else:
            keep += line + b"\n"
    return keep  # empty: nothing is sent

def on_tcp_end(ctx):
    log.info("mail session over, deletes refused: %d" % ctx.vars["refused"])
