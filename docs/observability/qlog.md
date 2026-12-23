# qlog

Record what each QUIC connection does, packet by packet, to find out why HTTP/3 is slow or fails. It writes for every packet,
so use it for debugging and not in production.

<a id="qlog-files"></a>

```sh
java -jar microproxy.jar --port 8443 --http3 --listener-keystore proxy.p12 \
    --qlog-dir /tmp/qlog
```

Each connection, to a client or to a server, gets a file in `/tmp/qlog`. Open it in
[qvis](https://qvis.quictools.info), or read it with `jq`:

```sh
jq --seq -c 'select(.name == "recovery:packet_lost")' /tmp/qlog/*_server.sqlog
```

| Flag | Property | Does |
|---|---|---|
| `--qlog-dir <dir>` | `qlog_dir` | writes the files there |
| `--qlog-max-files <n>` | `qlog_max_files` | keeps at most `n`, and deletes the oldest it wrote (default 1000) |

HTTP/3 needs the [all jar](../getting-started/install.md#the-self-contained-all-jar). Metrics need not be on.

<details markdown>
<summary>File names, what is in a file, and its size limit</summary>

- `<ODCID>_server.sqlog` is a connection from a client, `<ODCID>_client.sqlog` one to a server. The ODCID is the
  connection's original Destination Connection ID.
- A file is JSON-SEQ: each record starts with the byte 0x1E and ends with a newline.
- The first record is the header: `"qlog_version":"0.3"`, `"qlog_format":"JSON-SEQ"`, the vantage point, and `ODCID`,
  `group_id`, `"time_format":"relative"` and the `reference_time` in `common_fields`.
- Then there is one record per event: `{"time":<ms since the first event>,"name":"transport:packet_sent","data":{...}}`.
- Events are packets sent, received and lost, key updates, state changes and the connection's close.
- A file stops at 64 MiB (`qlogMaxFileBytes`). In Java the directory is `Http3Options.Builder.qlogDirectory`.

</details>
