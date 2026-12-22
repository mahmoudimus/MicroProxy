"""Build google/inverting-proxy's agent, at a pinned commit, for InvertingProxyInteropTest.

    python3 -I -B scripts/ci/inverting_proxy.py <directory>

Puts the agent at <directory>/inverting-proxy-agent and prints its path. The source is the commit
itself, fetched with git, which checks what it gets against the commit's hash; it stays in the
download store (~/.cache/microproxy-downloads), where git checks it again. The agent's Go modules are
those of its own go.sum, which the build may not change. Needs git, and Go on the PATH.
"""

import argparse
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

COMMIT = '6264998ae706281fd068e8f3eeb3cbd42046c5b6'
URL = 'https://github.com/google/inverting-proxy'
STORE = Path.home() / '.cache/microproxy-downloads/inverting-proxy.git'


def git(*args, **options):
    return subprocess.run(['git', '--git-dir', str(STORE), *args], stdout=subprocess.PIPE, check=True, **options).stdout


def stored():
    """Whether the store has the commit, whole."""
    if not STORE.exists():
        return False
    try:
        git('fsck', '--no-dangling', COMMIT, stderr=subprocess.DEVNULL)
        return git('rev-parse', COMMIT + '^{commit}').decode().strip() == COMMIT
    except subprocess.CalledProcessError:
        print('The stored source is not whole, fetching it again', file=sys.stderr)
        shutil.rmtree(STORE)
        return False


def source(target):
    if not stored():
        STORE.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(['git', 'init', '--quiet', '--bare', str(STORE)], check=True, stdout=sys.stderr)
        for attempt in range(3):
            try:
                git('fetch', '--quiet', '--depth=1', URL, COMMIT)
                break
            except subprocess.CalledProcessError:
                if attempt == 2:
                    raise
        if not stored():
            raise SystemExit('git fetched something else than ' + COMMIT)
    with tarfile.open(fileobj=io.BytesIO(git('archive', '--format=tar', COMMIT))) as tar:
        tar.extractall(target, filter='data')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(target):
    target.mkdir(parents=True, exist_ok=True)
    agent = target.resolve() / 'inverting-proxy-agent'
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        tree = work / 'source'
        source(tree)
        sums = digest(tree / 'go.sum')
        # Its go.mod lacks the line that current Go asks for, so the build may complete it, but not its sums.
        env = dict(os.environ, CGO_ENABLED='0', GOTOOLCHAIN='local', GOFLAGS='-mod=mod')
        subprocess.run(['go', 'build', '-trimpath', '-buildvcs=false', '-o', str(work / 'agent'), './agent'], cwd=tree,
                       env=env, check=True, stdout=sys.stderr)
        if digest(tree / 'go.sum') != sums:
            raise SystemExit('the build changed go.sum: its modules are not the pinned ones')
        shutil.move(work / 'agent', agent)
    return agent


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('directory', type=Path)
    print(build(parser.parse_args().directory))


if __name__ == '__main__':
    main()
