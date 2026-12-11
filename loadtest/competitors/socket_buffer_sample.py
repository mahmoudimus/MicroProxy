#!/usr/bin/env python3
"""Slow-reader socket-buffer measurement for issue #84 on a host without a writable cgroup.

Runs the loadtest harness's slowread workload (200 readers, 16 MB each, 8 KB/s, like the GCP memory
campaign) once per configuration, and while it runs samples `ss -tmnp` every 500 ms, summing the kernel
socket memory (skmem r + t + f + w) of the TCP sockets owned by the MicroProxy process. Writes raw samples
and a summary JSON. Peaks are of this sampler, not of a cgroup's memory.stat sock counter.

Usage: socket_buffer_sample.py LOADTEST_JAR OUTPUT_DIR CONFIGS_JSON [REPEATS]
  CONFIGS_JSON maps a label to MicroProxy launcher flags, e.g.
  '{"unset": "", "64k": "--socket-upstream-receive-buffer 65536 --socket-client-send-buffer 65536"}'
"""
import json
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

JAR = sys.argv[1]
OUT = Path(sys.argv[2])
CONFIGS = json.loads(sys.argv[3])  # {"label": "mp-args string", ...}
REPEATS = int(sys.argv[4]) if len(sys.argv) > 4 else 1
OUT.mkdir(parents=True, exist_ok=False)

SKMEM = re.compile(r'skmem:\(r(\d+),rb(\d+),t(\d+),tb(\d+),f(\d+),w(\d+),o(\d+)')


def proxy_pids():
    out = subprocess.run(['pgrep', '-f', 'org.microproxy.Launcher'], capture_output=True, text=True).stdout
    return {int(p) for p in out.split()}


def sample(pids):
    text = subprocess.run(['ss', '-tmnpH'], capture_output=True, text=True).stdout
    total, sockets, rcvbufs, sndbufs = 0, 0, [], []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if not any('pid=%d,' % p in line for p in pids):
            continue
        m = SKMEM.search(line) or (SKMEM.search(lines[i + 1]) if i + 1 < len(lines) else None)
        if not m:
            continue
        r, rb, t, tb, f, w, _ = map(int, m.groups())
        total += r + t + f + w
        sockets += 1
        rcvbufs.append(rb)
        sndbufs.append(tb)
    return total, sockets, rcvbufs, sndbufs


def run(label, mp_args, rep):
    stop = threading.Event()
    rows = []

    def sampler():
        while not stop.is_set():
            pids = proxy_pids()
            if pids:
                total, n, rb, tb = sample(pids)
                rows.append({'t': time.time(), 'bytes': total, 'sockets': n,
                             'rb_max': max(rb, default=0), 'tb_max': max(tb, default=0)})
            time.sleep(0.5)

    th = threading.Thread(target=sampler, daemon=True)
    th.start()
    argv = ['java', '-jar', JAR, 'run', '--proxies', 'microproxy', '--scenarios', 'memory', '--attacks', 'slowread',
            '--attack-seconds', '40', '--slowread-connections', '200', '--slowread-bytes', '16m',
            '--slowread-rate', '8192', '--gate', 'none']
    if mp_args:
        argv += ['--mp-args', mp_args]
    start = time.time()
    proc = subprocess.run(argv, capture_output=True, text=True)
    stop.set()
    th.join()
    name = '%s-%d' % (label, rep)
    (OUT / (name + '.log')).write_text(proc.stdout + proc.stderr)
    (OUT / (name + '.samples.json')).write_text(json.dumps(rows))
    peak = max(rows, key=lambda r: r['bytes'], default={'bytes': 0, 'sockets': 0, 'rb_max': 0, 'tb_max': 0})
    results = re.findall(r'(loadtest/results/\S+)', proc.stdout + proc.stderr)
    return {'label': label, 'rep': rep, 'mp_args': mp_args, 'exit': proc.returncode, 'wall_s': round(time.time() - start, 1),
            'samples': len(rows), 'peak_socket_bytes': peak['bytes'], 'sockets_at_peak': peak['sockets'],
            'rb_max_at_peak': peak['rb_max'], 'tb_max_at_peak': peak['tb_max'], 'results_dir': results[-1] if results else None}


summary = []
for rep in range(REPEATS):
    for label, mp_args in CONFIGS.items():
        row = run(label, mp_args, rep)
        summary.append(row)
        print(json.dumps(row), flush=True)
(OUT / 'summary.json').write_text(json.dumps(summary, indent=1))
