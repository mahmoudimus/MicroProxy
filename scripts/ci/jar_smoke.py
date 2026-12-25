"""Smoke test of the jar that people run: `java -jar` with the quick start's reverse proxy over HTTP/3.

    python3 scripts/ci/jar_smoke.py microproxy-starlark/target

It takes the -all jar in that folder and the Java of JAVA_HOME, else of the PATH, and needs openssl. The proxy calls the
system's socket functions for HTTP/3, and Java warns of that unless the jar's manifest allows it (Enable-Native-Access,
which Java reads from version 22 on). A later Java is to refuse such calls without it.
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

WARNING = 'restricted method'
READS_THE_MANIFEST = 22
STARTUP_SECONDS = 60


class Failure(Exception):
    pass


def java_command():
    home = os.environ.get('JAVA_HOME')
    return str(Path(home) / 'bin/java') if home else 'java'


def java_version(java):
    text = subprocess.run([java, '-version'], capture_output=True, text=True, check=True).stderr
    return int(re.search(r'version "(\d+)', text).group(1))


def started(command, folder):
    """What the proxy prints until it listens. It is stopped then."""
    log = folder / 'log'
    with log.open('w') as out:
        proxy = subprocess.Popen(command, stdout=out, stderr=subprocess.STDOUT, cwd=folder)
        try:
            deadline = time.monotonic() + STARTUP_SECONDS
            while 'MicroProxy listening on' not in log.read_text():
                if proxy.poll() is not None:
                    raise Failure('exit %d:\n%s' % (proxy.returncode, log.read_text()))
                if time.monotonic() > deadline:
                    raise Failure('it does not listen:\n' + log.read_text())
                time.sleep(0.1)
        finally:
            proxy.terminate()
            proxy.wait(30)
    return log.read_text()


def check(jar, folder):
    java = java_command()
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
                    '-days', '2', '-subj', '/CN=localhost', '-keyout', folder / 'privkey.pem', '-out', folder / 'fullchain.pem'],
                   check=True, capture_output=True)
    (folder / 'privkey.pem').chmod(0o600)
    flags = ['--port', '0', '--mode', 'reverse:https://example.com', '--listener-cert', 'fullchain.pem',
             '--listener-key', 'privkey.pem', '--http3', '--http3-upstream']
    # Without the manifest Java has to warn: else HTTP/3 made no such call, and the next check would show nothing.
    if WARNING not in started([java, '-cp', str(jar), 'org.microproxy.Launcher', *flags], folder):
        raise Failure('Java warns of no native call though nothing allows it: this test no longer tests anything')
    log = started([java, '-jar', str(jar), *flags], folder)
    version = java_version(java)
    if version >= READS_THE_MANIFEST and WARNING in log:
        raise Failure('Java %d warns of native calls: does the manifest have Enable-Native-Access?\n%s' % (version, log))
    return version


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('folder', type=Path, help='where the -all jar is')
    options = parser.parse_args()
    jars = sorted(options.folder.glob('microproxy-starlark-*-all.jar'))
    if len(jars) != 1:
        sys.exit('expected one -all jar in %s: %s' % (options.folder, jars))
    with tempfile.TemporaryDirectory() as folder:
        try:
            version = check(jars[0].resolve(), Path(folder))
        except Failure as e:
            sys.exit(str(e))
    print('%s starts on Java %d%s' % (jars[0].name, version, '' if version >= READS_THE_MANIFEST
                                      else ', which does not read Enable-Native-Access and warns'))


if __name__ == '__main__':
    main()
