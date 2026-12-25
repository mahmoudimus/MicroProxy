"""What a native image of the launcher needs, checked and built with a pinned GraalVM.

    python3 scripts/ci/native_image.py metadata [--write]
    python3 scripts/ci/native_image.py build --output FILE

A native image is not supported yet: no GraalVM so far wakes every thread it should (ParkPermit.java). `build` tries that
first and refuses such a GraalVM, so that a new version pinned below shows whether the time has come.

`metadata` finds out what a native image has to be told, and whether META-INF/native-image tells it. It runs
NativeBinaryTest with the -all jar on GraalVM's JVM, under GraalVM's tracing agent, which records every class, resource and
C function that the code reaches by name. What is the project's own, or a call into the C library, must be in the modules'
metadata; --write adds what is missing, and drops what is gone. (The JDK's own classes are native-image's business.) So a
change that reaches something new by reflection is found without a native build, as far as that test goes: the options of
the launcher that no case of it gives are listed.

Needs Maven, and the -all jar built. GraalVM is $GRAALVM_HOME or --graalvm, else it is downloaded.
"""

import argparse
import json
import os
import platform
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import workflow  # noqa: E402 (python -I leaves the script's directory out)

ROOT = Path(__file__).resolve().parents[2]
# GraalVM Community Edition 25.6.5.1, JDK 25.0.5.1
GRAALVM = 'https://github.com/graalvm/graalvm-ce-builds/releases/download/graal-25.6.5.1/graalvm-community-jdk-25i6-25.0.5.1_%s_bin.tar.gz'
GRAALVM_SHA256 = {
    'linux-x64': 'd792848db26f1602f0a5cf2cd9279d9a652d32ab450d891ce616c9ca67e359d0',
    'linux-aarch64': 'd8e6edf0009bb5d70c6a670eb030d36aa804795427306434c0f7f63c01435307',
    'macos-aarch64': '19ef5175f18fe2a957a5ec4cc3dd263a164e88ae621cf80ee1c715ede72469f0',
}
METADATA = 'src/main/resources/META-INF/native-image/io.github.mahmoudimus/%s/reachability-metadata.json'
# The core's has what the trace finds; the interpreter's is made from its classes, by NativeImageMetadataTest
CORE, SCRIPTS = (ROOT / module / (METADATA % module) for module in ('microproxy', 'microproxy-starlark'))
OURS = ('org.microproxy.', 'io.github.mahmoudimus.', 'java.lang.foreign.')
# Options that NativeBinaryTest does not give, and why their code is reached all the same or needs no metadata
LEFT_OUT = {
    'they are the default, or turn off or bound what other cases turn on': {
        '--address', '--cache-size', '--circuit-breakers-for-cluster', '--connect-port', '--connect-udp-port',
        '--decompress-requests-ignore-no-transform', '--ext-authz-failure-mode-allow', '--http2', '--http2-upstream',
        '--keepserving', '--no-originate-tls', '--no-tls-retry-without-sni', '--originate-tls', '--otel-when-stripped',
        '--proxy-protocol-mode', '--quic-without-proxy-protocol', '--admin-insecure'},
    'they change how --server-replay compares, in plain code': {
        '--server-replay-ignore-content', '--server-replay-ignore-host', '--server-replay-ignore-params',
        '--server-replay-ignore-payload-params', '--server-replay-ignore-port', '--server-replay-kill-extra',
        '--server-replay-no-refresh', '--server-replay-nopop', '--server-replay-reuse', '--server-replay-use-headers'},
    'they give in another way what a case gives': {
        '--admin-token-file', '--mitm-ca-password', '--tunnel-client-key-password', '--tunnel-client-key-password-file',
        '--tunnel-token', '--tunnel-token-env'},
    'they are for tests, or start no proxy': {'--tunnel-allow-plaintext', '--help', '--check-ready'},
}
MODULES = 'zstd-decoder,zstd-encoder,http2-codec,http3-codec,quic,microproxy,microproxy-otel,microproxy-starlark'


def graalvm(folder):
    """The pinned GraalVM for this machine, from the download store or the network, unpacked in `folder`."""
    system = {'Linux': 'linux', 'Darwin': 'macos'}.get(platform.system(), platform.system())
    name = system + '-' + {'x86_64': 'x64', 'arm64': 'aarch64'}.get(platform.machine(), platform.machine())
    if name not in GRAALVM_SHA256:
        raise SystemExit('no GraalVM is pinned for ' + name)
    archive = Path(folder) / 'graalvm.tar.gz'
    workflow.download(GRAALVM % name, GRAALVM_SHA256[name], archive)
    with tarfile.open(archive) as files:
        files.extractall(Path(folder) / 'graalvm', filter='tar')
    archive.unlink()
    home, = (Path(folder) / 'graalvm').iterdir()
    return home / 'Contents/Home' if system == 'macos' else home


def names(entry):
    """The classes a reflection entry names: its own, or a dynamic proxy's interfaces."""
    return [entry['type']] if isinstance(entry['type'], str) else entry['type'].get('proxy', [])


def ours(kind, entry):
    if kind == 'reflection':
        return any(name.startswith(OURS) for name in names(entry))
    if kind == 'resources':
        return 'module' not in entry and entry.get('glob', '').startswith(('org/microproxy/', 'io/github/mahmoudimus/'))
    return kind == 'foreign'


def elements(document):
    """The metadata as a set of single facts, so that two files compare whatever their order."""
    facts = set()
    for entry in document.get('reflection', []):
        kind = json.dumps(entry['type'], sort_keys=True)
        facts.add(('type', kind))
        facts |= {('method', kind, m['name'], tuple(m.get('parameterTypes', []))) for m in entry.get('methods', [])}
        facts |= {('field', kind, f['name']) for f in entry.get('fields', [])}
        facts |= {('all', kind, key) for key, value in entry.items() if key.startswith('all') and value}
    facts |= {('resource', entry['glob']) for entry in document.get('resources', []) if 'glob' in entry}
    facts |= {('downcall', json.dumps(entry, sort_keys=True)) for entry in document.get('foreign', {}).get('downcalls', [])}
    return facts


def missing(traced, *known):
    have = set().union(*map(elements, known))
    globs = [fact[1][:-2] for fact in have if fact[0] == 'resource' and fact[1].endswith('/**')]

    def told(fact):
        if fact in have or fact[0] == 'method' and ('all', fact[1], 'allDeclaredMethods') in have:
            return True
        return fact[0] == 'resource' and any(fact[1].startswith(glob) for glob in globs)
    return sorted(fact for fact in elements(traced) if not told(fact))


def only_ours(document):
    result = {kind: [entry for entry in document.get(kind, []) if ours(kind, entry)] for kind in ('reflection', 'resources')}
    return {**result, 'foreign': {'downcalls': document.get('foreign', {}).get('downcalls', [])}}


def merged(documents):
    """One document with every fact of these."""
    types, resources, downcalls = {}, {}, {}
    for document in documents:
        for entry in document.get('reflection', []):
            known = types.setdefault(json.dumps(entry['type'], sort_keys=True), {'type': entry['type']})
            for key, value in entry.items():
                if isinstance(value, list):
                    known[key] = sorted({json.dumps(v, sort_keys=True): v for v in known.get(key, []) + value}.items())
                    known[key] = [v for _, v in known[key]]
                else:
                    known[key] = value
        resources.update({json.dumps(e, sort_keys=True): e for e in document.get('resources', [])})
        downcalls.update({json.dumps(e, sort_keys=True): e for e in document.get('foreign', {}).get('downcalls', [])})
    return {'reflection': [types[k] for k in sorted(types)], 'resources': [resources[k] for k in sorted(resources)],
            'foreign': {'downcalls': [downcalls[k] for k in sorted(downcalls)]}}


def text(document):
    def rows(entries):
        return ',\n'.join('    ' + json.dumps(entry) for entry in entries)
    return '{\n  "reflection": [\n%s\n  ],\n  "resources": [\n%s\n  ],\n  "foreign": {"downcalls": [\n%s\n  ]}\n}\n' % (
        rows(document['reflection']), rows(document['resources']), rows(document['foreign']['downcalls']))


def trace(java, jar, maven):
    """The metadata of every process that NativeBinaryTest starts."""
    with tempfile.TemporaryDirectory() as folder:
        program = Path(folder) / 'microproxy'
        # The jar as if it were a program: options of the JVM come first, as with the native image. The files are also
        # written every second, for a process that is killed.
        program.write_text('''#!/bin/bash
printf '%%s\\n' "$@" >> "%s/arguments"
options=()
while [[ $1 == -D* || $1 == -X* ]]; do options+=("$1"); shift; done
exec "%s" -Xmx256m "${options[@]}" \\
    "-agentlib:native-image-agent=config-output-dir=%s/traces/{pid}-{datetime},config-write-period-secs=1" -jar "%s" "$@"
''' % (folder, java, folder, jar))
        program.chmod(0o755)
        # (Refusing security properties is the native image's alone.)
        subprocess.run([*maven, '-pl', MODULES, 'test-compile', 'surefire:test', '-Dtest=NativeBinaryTest,!NativeBinaryTest#aSecurity*',
                        '-Dsurefire.failIfNoSpecifiedTests=false', '-Dmicroproxy.native.binary=%s' % program], cwd=ROOT, check=True)
        files = sorted(Path(folder).glob('traces/*/reachability-metadata.json'))
        if len(files) < 10:
            raise SystemExit('only %d processes were traced' % len(files))
        print('%d processes traced' % len(files))
        for title, names in gaps(set((Path(folder) / 'arguments').read_text().split())):
            print('%s: %s' % (title, ' '.join(sorted(names)) or 'none'))
        return only_ours(merged(json.loads(file.read_text()) for file in files))


def gaps(given):
    """The launcher's options that no case gives: those left out on purpose, with why, and those nobody has thought of."""
    absent = launcher_options() - given
    for reason, names in LEFT_OUT.items():
        yield 'not given, as ' + reason, absent & names
    yield 'NOT GIVEN by any case, so that this check knows nothing of them', absent - set().union(*LEFT_OUT.values())


def launcher_options():
    """Every flag of the launcher, from the reference page, which DocsDriftTest keeps complete."""
    page = (ROOT / 'docs/reference/cli.md').read_text()
    return set(re.findall(r'^\| `(--[a-z0-9-]+)', page, re.MULTILINE))


def stale(jar, *documents):
    """The project's types, interfaces of proxies among them, that metadata names and the jar does not have."""
    with zipfile.ZipFile(jar) as files:
        classes = {name[:-6].replace('/', '.') for name in files.namelist() if name.endswith('.class')}
    return sorted({name for document in documents for entry in document['reflection'] for name in names(entry)
                   if name.startswith(OURS[:2]) and name not in classes})


def metadata(options):
    jar = the_jar(options)
    core, scripts = (json.loads(path.read_text()) for path in (CORE, SCRIPTS))
    gone = stale(jar, core, scripts)
    with tempfile.TemporaryDirectory() as folder:
        home = options.graalvm or graalvm(folder)
        traced = trace(home.resolve() / 'bin/java', jar, options.maven.split())
    absent = missing(traced, core, scripts)
    for fact in absent:
        print('missing: ' + ' '.join(map(str, fact)))
    for name in gone:
        print('no longer there: ' + name)
    if options.write and (absent or gone):
        # Of the interpreter's classes, what is missing is for its own test to add
        traced['reflection'] = [e for e in traced['reflection'] if missing({'reflection': [e]}, scripts)]
        core['reflection'] = [e for e in core['reflection'] if not set(names(e)) & set(gone)]
        CORE.write_text(text(merged([core, traced])))
        print('written: %s' % CORE.relative_to(ROOT))
        return 0
    if absent or gone:
        print('scripts/ci/native_image.py metadata --write corrects this')
        return 1
    print('the metadata has everything that was traced')
    return 0


def build(options):
    """The launcher as a native image, for this machine."""
    jar = the_jar(options)
    with tempfile.TemporaryDirectory() as folder:
        home = (options.graalvm or graalvm(folder)).resolve()
        native = [home / 'bin/native-image', *options.argument]
        subprocess.run([home / 'bin/javac', '-d', folder, Path(__file__).with_name('ParkPermit.java')], check=True)
        subprocess.run([*native, '-cp', folder, 'ParkPermit', '-o', Path(folder) / 'parkpermit'], check=True)
        if subprocess.run([Path(folder) / 'parkpermit']).returncode != 0:
            raise SystemExit('this GraalVM loses wake-ups (https://github.com/oracle/graal/issues/15051): connections'
                             ' would stall in a native image of the launcher, so none is built')
        subprocess.run([*native, '-jar', jar, '-o', options.output.resolve()], check=True)
    return 0


def the_jar(options):
    jar, = [options.jar] if options.jar else (ROOT / 'microproxy-starlark/target').glob('microproxy-starlark-*-all.jar')
    return jar.resolve()


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(required=True)
    home = os.environ.get('GRAALVM_HOME')
    for function in metadata, build:
        command = commands.add_parser(function.__name__)
        command.set_defaults(function=function)
        command.add_argument('--graalvm', type=Path, default=Path(home) if home else None)
        command.add_argument('--jar', type=Path)
        if function is metadata:
            command.add_argument('--maven', default='mvn --batch-mode --quiet', help='how to run Maven, options included')
            command.add_argument('--write', action='store_true')
        else:
            command.add_argument('--output', type=Path, required=True)
            command.add_argument('--argument', action='append', default=[], help='for native-image, such as -J-Xmx5g')
    options = parser.parse_args()
    return options.function(options)


if __name__ == '__main__':
    sys.exit(main())
