# WARC recording

Record the traffic with servers as WARC files, the format web archives use, and replay it later. For browser tools, a
[HAR file](addons.md#har-files) is the better choice.

## Record

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --mitm --warc-dir warcs
```

**Java**

```java
WarcRecorder recorder = WarcRecorder.builder(Path.of("warcs"))
        .maxFileSize(1L << 30)
        .build();
MicroProxy.bootstrap().withFiltersSource(recorder).start();
// recorder.close() finishes the current file
```

</div>

Browse through the proxy, then stop it. In Java, put the recorder first among the filters, to record messages before others
change them.

**The files hold cookies, passwords and tokens** as they were sent, also headers that `--strip-request-headers` keeps from
servers. Keep them as safe as those.

## Read and replay

```bash
java -jar microproxy.jar --mitm --server-replay warcs     # answer from the recording
warcio index warcs/*.warc.gz                              # list what is in it
```

- [Replaying traffic](addons.md#replaying-traffic) has the options.
- [warcio](https://github.com/webrecorder/warcio) and [pywb](https://github.com/webrecorder/pywb) read the files too.
- In Java, `WarcReader.open(path)` reads one record by record, plain or gzip.

## What is recorded

Each exchange is a `response` and a `request` record, with digests, the URL and the server's address. Not recorded: answers from the
cache or from filters, and tunnels the proxy does not open.

Files are named `microproxy-<timestamp>-<serial>.warc.gz`. A new one starts at 1 GiB. The one being written ends in `.open`.

<details markdown>
<summary>Large bodies, encodings and record details</summary>

- Bodies are recorded as they pass, up to 512 MiB each. Longer ones are cut and marked `WARC-Truncated: length`. Large ones wait in
  a temporary file.
- Chunked framing is removed and `Content-Length` is the recorded length. Compression stays as received.
- The files are WARC 1.1 (ISO 28500). Each starts with a `warcinfo` record, and each record is a gzip member of its own, so readers
  can jump to one.
- `MicroProxy-Server` is the `host:port` that the request went to, and `MicroProxy-Server-Verified` says whether that is the server it named:
  `WARC-Target-URI` has the client's `Host`.
- `WARC-Concurrent-To` links the two records. Digests are `sha1:` in base32. The tests check the files with `warcio check`.

</details>
