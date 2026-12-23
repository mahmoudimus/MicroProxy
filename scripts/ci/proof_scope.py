"""Decide whether a pull request can change the result of ten long proof jobs of formal-security.yml.

Writes `proofs=skip` or `proofs=run` to $GITHUB_OUTPUT. It is `skip` only for a pull request into the default
branch that changes nothing but paths on the list below, which none of those jobs reads. Everything else is
`run`: any other event, a path that is not on the list (a new directory, too), a pull request whose changes
cannot be determined, and any error here. The jobs also run when this script did not get to write anything.

Usage: proof_scope.py  (in a checkout of the pull request's merge commit and its parents)
"""

import json
import os
import subprocess
import sys
from pathlib import Path

# What those jobs do not read. They read formal/, assurance/, scripts/, .github/ and quic/, and
# `mvn -pl quic -am` builds http3-codec and reads every module's pom.xml. A directory ends with a slash.
UNREAD = {
    'docs/': 'documentation; dafny-hkdf-source-traces and dafny-callee-map read pages of it, and always run',
    'examples/': 'documentation, run by the tests of microproxy-starlark',
    'README.md': 'documentation',
    'CHANGELOG.md': 'documentation, generated',
    'mkdocs.yml': 'the documentation site',
    'microproxy/': 'the proxy uses quic, which does not use it; formal-security reads its DNS code, and always runs',
    'microproxy-otel/': 'uses only the proxy',
    'microproxy-starlark/': 'uses only the proxy; the delivery check packages the one of a fixed older commit',
    'http2-codec/': 'quic does not use it',
    'zstd-decoder/': 'quic does not use it',
    'zstd-encoder/': 'quic does not use it',
    'benchmarks/': 'built only with -Pbench',
    'loadtest/': 'built only with -Pbench',
}
# But every test JVM of the build loads this one: the argLine in pom.xml.
READ = {'microproxy/src/test/resources/logging.properties'}


def unread(path):
    """Whether none of those jobs reads path. Maven and Git read some files wherever they are."""
    parts = path.split('/')
    if path in READ or parts[-1] == 'pom.xml' or any(part.startswith('.') for part in parts):
        return False
    return any(path.startswith(entry) if entry.endswith('/') else path == entry for entry in UNREAD)


def git(*args):
    return subprocess.run(['git', *args], check=True, capture_output=True, timeout=120).stdout.decode(
        errors='surrogateescape')


def changed(head):
    """The paths that differ between the merge commit of head and the base it merges into: of a rename, both."""
    parents = git('rev-parse', 'HEAD^@').split()
    if len(parents) != 2 or parents[1] != head:
        raise ValueError('the checkout is not a merge of the pull request: parents %s, head %s' % (parents, head))
    return [path for path in git('diff', '--name-only', '--no-renames', '-z', parents[0], 'HEAD').split('\0') if path]


def decide(event_name, event_path):
    """Whether the proofs must run, and why."""
    if event_name != 'pull_request':
        return True, 'the event is %s, not pull_request' % event_name
    event = json.loads(Path(event_path).read_text())
    base, default = event['pull_request']['base']['ref'], event['repository']['default_branch']
    if base != default:
        return True, 'the base is %s, not %s, where every proof runs' % (base, default)
    paths = changed(event['pull_request']['head']['sha'])
    if not paths:
        return True, 'no changed path was found'
    read = [path for path in paths if not unread(path)]
    if read:
        return True, '%d of %d changed paths may be read by a proof, the first is %r' % (len(read), len(paths), read[0])
    return False, 'no proof reads any of the %d changed paths' % len(paths)


def main():
    try:
        run, reason = decide(os.environ['GITHUB_EVENT_NAME'], os.environ.get('GITHUB_EVENT_PATH'))
    except Exception as error:  # whatever went wrong, the proofs run
        run, reason = True, 'the changes could not be determined: %s: %s' % (type(error).__name__, error)
        print('::warning::' + reason.replace('\n', ' '))
    text = 'Long proofs: %s, as %s.' % ('run' if run else 'skip', reason)
    print(text)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as summary:
            summary.write(text + '\n')
    with open(os.environ['GITHUB_OUTPUT'], 'a') as output:
        output.write('proofs=%s\n' % ('run' if run else 'skip'))


if __name__ == '__main__':
    sys.exit(main())
