"""Smoke test of the proxy's container image: starts it as docs/getting-started/docker.md says and asks it for pages.

    python3 scripts/ci/docker_smoke.py microproxy:dev

It needs docker, openssl and curl, and nothing from the network: the servers behind the proxy are the image itself,
answering from a script. Every container runs with a read-only root file system and without capabilities. HTTP/3 is
checked when curl has it (--require-http3 makes a curl without it a failure). Containers, volumes and the network are
removed at the end, also after a failure, which prints the containers' logs.
"""

import argparse
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

HARDENED = ['--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges']
# How long a container may take to be healthy, on an emulated CPU (--emulated) too
STARTUP_SECONDS = 180
ORIGIN = '''def on_request(req, ctx):
    return response(200, "origin saw " + req.method + " " + req.path + "\\n")
'''
SCRIPT = '''def on_response(req, res, ctx):
    res.headers["X-Scripted"] = "yes"
'''


class Failure(Exception):
    pass


def run(*command, check=True, timeout=300):
    done = subprocess.run([str(c) for c in command], capture_output=True, text=True, timeout=timeout)
    if check and done.returncode != 0:
        raise Failure('%s: exit %d\n%s%s' % (' '.join(map(str, command)), done.returncode, done.stdout, done.stderr))
    return done


def expect(condition, message):
    if not condition:
        raise Failure(message)


class Smoke:
    def __init__(self, image, folder, require_http3, emulated):
        self.image = image
        self.folder = folder
        self.require_http3 = require_http3
        self.patience = ['--health-timeout', '100s', '--stop-timeout', '60'] if emulated else []
        self.prefix = 'microproxy-smoke-%d' % os.getpid()
        self.containers = []

    # --- containers ---

    def start(self, name, *arguments, docker=()):
        """Starts the image with these proxy flags, and returns the container's name once it is healthy."""
        container = self.prefix + '-' + name
        self.containers.append(container)
        command = ['docker', 'run', '--detach', '--name', container, '--network', self.prefix, '--network-alias', name,
                   *HARDENED, *self.patience, *docker, self.image, *arguments]
        # Another program of the machine may take the port Docker chose before Docker has it
        for _ in range(5):
            if 'address already in use' not in run(*command, check=False).stderr:
                break
            run('docker', 'rm', '--force', '--volumes', container)
        deadline = time.monotonic() + STARTUP_SECONDS
        while True:
            state = json.loads(run('docker', 'inspect', '--format', '{{json .State}}', container).stdout)
            if state['Status'] == 'exited':
                raise Failure('%s exited with %d' % (container, state['ExitCode']))
            if state['Health']['Status'] == 'healthy':
                return container
            expect(time.monotonic() < deadline, container + ' is not healthy: ' + json.dumps(state['Health']))
            time.sleep(0.2)

    def port(self, container, inside='8080/tcp'):
        return run('docker', 'port', container, inside).stdout.splitlines()[0].rpartition(':')[2]

    def logged(self, container, text, stream='stdout'):
        """Whether the container's log gets `text`: it may be written just after the client has its answer."""
        deadline = time.monotonic() + 30
        while text not in getattr(run('docker', 'logs', container), stream):
            if time.monotonic() > deadline:
                return False
            time.sleep(0.2)
        return True

    def mount(self, name, text, target):
        path = self.folder / name
        if text is not None:
            path.write_text(text)
        path.chmod(0o644)
        return ['--volume', '%s:%s:ro' % (path, target)]

    def curl(self, *arguments, check=True):
        return run('curl', '--silent', '--show-error', '--max-time', '30', *arguments, check=check).stdout

    def remove(self):
        for container in self.containers:
            run('docker', 'rm', '--force', '--volumes', container, check=False)
        run('docker', 'network', 'rm', self.prefix, check=False)

    # --- checks ---

    def servers(self):
        run('docker', 'network', 'create', self.prefix)
        run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2',
            '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,DNS:origin,IP:127.0.0.1',
            '-keyout', self.folder / 'site.key', '-out', self.folder / 'site.pem')
        run('openssl', 'pkcs12', '-export', '-inkey', self.folder / 'site.key', '-in', self.folder / 'site.pem',
            '-passout', 'pass:smoke test', '-out', self.folder / 'site.p12')
        script = self.mount('origin.star', ORIGIN, '/etc/microproxy/origin.star')
        self.tls = (self.mount('site.p12', None, '/etc/microproxy/site.p12')
                    + self.mount('password', 'smoke test\n', '/run/secrets/site-password'))
        answers = ['--reverse', 'http://127.0.0.1:1', '--script', '/etc/microproxy/origin.star']
        self.tls_flags = ['--listener-keystore', '/etc/microproxy/site.p12',
                          '--listener-keystore-password-file', '/run/secrets/site-password']
        self.start('origin', *answers, docker=script)
        self.start('secure', '--port', '443', *self.tls_flags, *answers, docker=script + self.tls)
        self.start('slow', '--fault-delay', '100:3000', *answers, docker=script)

    def image_itself(self):
        config = json.loads(run('docker', 'image', 'inspect', self.image).stdout)[0]['Config']
        expect(config['User'] == '65532:65532', 'the image runs as %r' % config['User'])
        for label in ('source', 'revision', 'version', 'licenses'):
            expect(config['Labels'].get('org.opencontainers.image.' + label), 'no label ' + label)
        shell = run('docker', 'run', '--rm', '--entrypoint', '/bin/sh', self.image, '-c', 'true', check=False)
        expect(shell.returncode == 127, 'the image has a shell')
        refused = run('docker', 'run', '--rm', self.image, '--no-such-flag', check=False)
        expect(refused.returncode == 2 and '--no-such-flag' in refused.stderr,
               'an unknown flag: exit %d, %s' % (refused.returncode, refused.stderr))

    def class_cache(self):
        """The JVM starts without a cache that does not fit, and only logs it. Told that it needs the cache, it does not start:
        the proxy does here if it gets as far as its flags, with either collector, and the health check if it asks."""
        needed = ['--env', 'JDK_JAVA_OPTIONS=-XX:AOTMode=on']
        for memory in ('512m', '2g'):
            proxy = run('docker', 'run', '--rm', '--memory', memory, *needed, self.image, '--no-such-flag', check=False)
            expect(proxy.returncode == 2 and 'unknown option' in proxy.stderr + proxy.stdout,
                   'with %s the proxy does not use its class cache: %s%s' % (memory, proxy.stdout, proxy.stderr))
        test = json.loads(run('docker', 'image', 'inspect', '--format', '{{json .Config.Healthcheck.Test}}', self.image).stdout)
        check = run('docker', 'run', '--rm', *needed, '--entrypoint', test[1], self.image, *test[2:], check=False)
        expect('no answer from' in check.stderr + check.stdout,
               'the health check does not use the class cache: %s%s' % (check.stdout, check.stderr))

    def no_open_proxy(self):
        refused = run('docker', 'run', '--rm', self.image, check=False)
        expect(refused.returncode == 2 and '--proxy-auth-file' in refused.stderr,
               'a forward proxy without a login must not start: exit %d, %s' % (refused.returncode, refused.stderr))

    def forward(self):
        docker = ['--publish', '127.0.0.1::8080', *self.mount('users', 'me:a secret\n', '/run/secrets/users')]
        login = ['--proxy-auth-file', '/run/secrets/users']
        status = ['--output', '/dev/null', '--write-out', '%{http_code}']
        proxy = self.start('forward', *login, docker=docker)
        url = 'http://127.0.0.1:' + self.port(proxy)
        code = self.curl('--proxy', url, *status, 'http://origin:8080/a')
        expect(code == '407', 'a client without a login got ' + code)
        user = ['--proxy-user', 'me:a secret']
        code = self.curl('--proxy', url, *user, *status, 'http://origin:8080/a')
        expect(code == '502' and self.logged(proxy, 'reason=private_network', 'stderr'),
               'a name that leads to a private address must be refused by default, not ' + code)
        proxy = self.start('allowed', *login, '--allow-internal', 'origin', '--access-log', '-', docker=docker)
        url = 'http://127.0.0.1:' + self.port(proxy)
        answer = self.curl('--proxy', url, *user, 'http://origin:8080/a')
        expect(answer == 'origin saw GET /a\n', 'no answer through the proxy: ' + answer)
        expect(self.logged(proxy, 'GET /a'), 'no access log on standard output')
        logs = run('docker', 'logs', proxy)
        expect('a secret' not in logs.stdout + logs.stderr, 'the password is in the log')

    def intercept(self):
        proxy = self.start('mitm', '--allow-open-proxy', '--mitm', '--mitm-trust-all', '--allow-internal', 'secure', '--script',
                           '/etc/microproxy/edit.star', docker=['--publish', '127.0.0.1::8080',
                                                                *self.mount('edit.star', SCRIPT, '/etc/microproxy/edit.star')])
        run('docker', 'cp', proxy + ':/data/microproxy-ca.pem', self.folder / 'ca.pem')
        answer = self.curl('--include', '--cacert', self.folder / 'ca.pem', '--proxy',
                           'http://127.0.0.1:' + self.port(proxy), 'https://secure/b')
        expect(answer.endswith('origin saw GET /b\n'), 'no answer through --mitm: ' + answer)
        expect('x-scripted: yes' in answer.lower(), 'the script did not run: ' + answer)
        archive = self.folder / 'key.tar'
        with archive.open('wb') as out:
            subprocess.run(['docker', 'cp', proxy + ':/data/microproxy-ca.p12', '-'], stdout=out, check=True, timeout=60)
        with tarfile.open(archive) as key:
            member = key.next()
        expect((member.mode & 0o777, member.uid) == (0o600, 65532), 'the CA key has mode %o and owner %d'
               % (member.mode, member.uid))

    def reverse(self):
        ports = ['--publish', '127.0.0.1::8443/tcp', '--publish', '127.0.0.1::8443/udp']
        proxy = self.start('reverse', '--port', '8443', '--reverse', 'http://origin:8080', '--http3', *self.tls_flags,
                           docker=ports + self.tls)
        versions = {'1.1': '--http1.1', '2': '--http2'}
        if 'HTTP3' in run('curl', '--version').stdout:
            versions['3'] = '--http3-only'
        elif self.require_http3:
            raise Failure('this curl has no HTTP/3')
        else:
            print('  HTTP/3 not checked: this curl has none')
        for version, flag in versions.items():
            port = self.port(proxy, '8443/udp' if version == '3' else '8443/tcp')
            answer = self.curl(flag, '--cacert', self.folder / 'site.pem', '--write-out', '%{http_version}',
                               'https://localhost:%s/c' % port)
            expect(answer == 'origin saw GET /c\n' + version, 'HTTP/%s: %r' % (version, answer))

    def health(self):
        proxy = self.containers[0]
        command = json.loads(run('docker', 'image', 'inspect', self.image).stdout)[0]['Config']['Healthcheck']['Test'][1:]
        good = run('docker', 'exec', proxy, *command, check=False)
        expect((good.returncode, good.stdout) == (0, 'LIVE (127.0.0.1:9902)\n'), 'the health check: %d %s' % (good.returncode, good.stdout))
        bad = run('docker', 'exec', '--env', 'MICROPROXY_READY=127.0.0.1:9', proxy, *command, check=False)
        expect(bad.returncode == 1, 'the health check of nothing: %d %s' % (bad.returncode, bad.stdout))

    def stop(self):
        proxy = self.start('stopping', '--reverse', 'http://slow:8080', '--stats-address', '0.0.0.0:9902',
                           docker=['--publish', '127.0.0.1::8080', '--publish', '127.0.0.1::9902'])
        with subprocess.Popen(['curl', '--silent', '--max-time', '30', 'http://127.0.0.1:%s/d' % self.port(proxy)],
                              stdout=subprocess.PIPE, text=True) as request:
            stats = 'http://127.0.0.1:%s/stats?filter=downstream_rq_active' % self.port(proxy, '9902/tcp')
            while not any(line.endswith(': 1') for line in self.curl(stats).splitlines()):
                expect(request.poll() is None, 'the slow request ended early')
                time.sleep(0.05)
            run('docker', 'stop', proxy)
            answer, _ = request.communicate(timeout=60)
        expect(answer == 'origin saw GET /d\n', 'the request in progress was cut: %r' % answer)
        state = json.loads(run('docker', 'inspect', '--format', '{{json .State}}', proxy).stdout)
        expect(state['ExitCode'] == 143, 'docker stop: exit %d (137 is a kill)' % state['ExitCode'])

    def all(self):
        for name in ('image_itself', 'class_cache', 'no_open_proxy', 'servers', 'forward', 'intercept', 'reverse', 'health', 'stop'):
            print(name.replace('_', ' '), flush=True)
            getattr(self, name)()


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('image')
    parser.add_argument('--require-http3', action='store_true')
    parser.add_argument('--emulated', action='store_true', help='the image is for another CPU, and slow here')
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        Path(folder).chmod(0o755)
        smoke = Smoke(options.image, Path(folder), options.require_http3, options.emulated)
        try:
            smoke.all()
        except (Failure, subprocess.TimeoutExpired) as failure:
            print('FAILED: %s' % failure, file=sys.stderr)
            for container in smoke.containers:
                logs = run('docker', 'logs', '--tail', '40', container, check=False)
                print('--- %s\n%s%s' % (container, logs.stdout, logs.stderr), file=sys.stderr)
            return 1
        finally:
            smoke.remove()
    print('ok')
    return 0


if __name__ == '__main__':
    sys.exit(main())
