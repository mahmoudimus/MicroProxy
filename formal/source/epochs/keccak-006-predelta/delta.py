"""Materialize the keccak-006 release view of a checkout that carries a declared pre-release delta.

keccak-006 seals the released 0.10.0 tree. A change to sealed or pinned inputs fails its gate until the
next release gets its own epoch. This helper lets one reviewed, byte-pinned delta through without
touching keccak-006: it creates a detached worktree of HEAD, checks every declared path against its
pinned current and release digests, restores the release bytes (or removes paths the release does not
have), and leaves everything else as committed. The unchanged keccak-006 gate then runs on that view, so
any undeclared drift still fails. The delta's own bytes are proved by the jobs named in the delta file.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path, PurePosixPath

SCHEMA = 'microproxy.keccak006-predelta/1'
GIT = '/usr/bin/git'


def require(test, message):
    if not test:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git(repository, *args, binary=False):
    proc = subprocess.run([GIT, '--no-replace-objects', '-C', str(repository), *args],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300,
                          env={'PATH': '/usr/bin:/bin', 'GIT_CONFIG_NOSYSTEM': '1', 'HOME': os.devnull,
                               'GIT_TERMINAL_PROMPT': '0'})
    require(proc.returncode == 0, 'git ' + ' '.join(args[:2]) + ' failed: ' + proc.stderr.decode(errors='replace').strip())
    return proc.stdout if binary else proc.stdout.decode().strip()


def blob(repository, commit, path):
    """Release bytes of path, or None when the release tree has no such path."""
    listing = git(repository, 'ls-tree', '-z', commit, '--', path, binary=True)
    if not listing:
        return None
    meta, name = listing.rstrip(b'\0').split(b'\t', 1)
    mode, kind, _ = meta.split(b' ')
    require(kind == b'blob' and mode == b'100644' and name.decode() == path, 'release path is not a regular file: ' + path)
    return git(repository, 'cat-file', 'blob', commit + ':' + path, binary=True)


def safe(path):
    pure = PurePosixPath(path)
    require(type(path) is str and path and not pure.is_absolute() and '..' not in pure.parts
            and str(pure) == path and '\\' not in path and not path.startswith('.git'), 'unsafe delta path: ' + repr(path))
    return path


def digest_or_none(value, field):
    require(value is None or (type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value)),
            'malformed ' + field + ' digest')
    return value


def load_delta(path, expected):
    raw = Path(path).read_bytes()
    require(sha(raw) == expected, 'unselected delta file')
    delta = json.loads(raw)
    require(type(delta) is dict and set(delta) == {'schema', 'epoch', 'policy', 'policy_sha256', 'release',
                                                   'reason', 'verified_by', 'paths'}, 'unsupported delta keys')
    require(delta['schema'] == SCHEMA and delta['epoch'] == 'keccak-006', 'unsupported delta schema or epoch')
    release = delta['release']
    require(type(release) is dict and set(release) == {'version', 'commit', 'tree'}, 'unsupported release binding')
    require(type(delta['verified_by']) is list and delta['verified_by']
            and all(type(j) is str and j for j in delta['verified_by']), 'delta names no proving jobs')
    paths = delta['paths']
    require(type(paths) is dict and paths, 'empty delta')
    for name, pins in paths.items():
        safe(name)
        require(type(pins) is dict and set(pins) == {'release', 'current'}, 'unsupported path pins: ' + name)
        digest_or_none(pins['release'], name + ' release')
        digest_or_none(pins['current'], name + ' current')
        require(pins['current'] is not None, 'deleting a release path is not a supported delta: ' + name)
        require(pins['release'] != pins['current'], 'declared path does not change: ' + name)
    return raw, delta


def materialize(args):
    require(sys.flags.isolated and sys.flags.dont_write_bytecode, 'predelta helper requires Python -I -B')
    repository = Path(args.repository).resolve()
    output = Path(args.output).resolve()
    require(not output.exists(), 'output already exists')
    require(repository not in output.parents and output != repository, 'view must be outside the repository')
    raw, delta = load_delta(args.delta, args.expected_delta_sha256)

    policy_raw = (repository / delta['policy']).read_bytes()
    require(sha(policy_raw) == delta['policy_sha256'], 'delta is not bound to the selected keccak-006 policy')
    base = json.loads(policy_raw)['delivery_base']
    release = delta['release']
    require(base['commit'] == release['commit'] and base['tree'] == release['tree']
            and base['release'] == release['version'], 'delta release differs from the keccak-006 delivery base')
    require(git(repository, 'rev-parse', release['commit'] + '^{tree}') == release['tree'], 'release tree mismatch')

    head = git(repository, 'rev-parse', 'HEAD')
    status = git(repository, 'status', '--porcelain', '--untracked-files=no')
    require(status == '', 'repository has uncommitted tracked changes')
    git(repository, 'worktree', 'add', '--detach', str(output), head)

    results = {}
    for name, pins in sorted(delta['paths'].items()):
        target = output / name
        require(target.is_file() and not target.is_symlink(), 'declared current path missing: ' + name)
        require(sha(target.read_bytes()) == pins['current'], 'current bytes differ from the delta: ' + name)
        old = blob(repository, release['commit'], name)
        require((None if old is None else sha(old)) == pins['release'], 'release bytes differ from the delta: ' + name)
        if old is None:
            target.unlink()
        else:
            target.write_bytes(old)
        results[name] = {'restored': 'absent' if old is None else pins['release'], 'replaced': pins['current']}

    for name, pins in delta['paths'].items():
        target = output / name
        actual = sha(target.read_bytes()) if target.exists() else None
        require(actual == pins['release'], 'view does not hold release bytes: ' + name)

    receipt = {'schema': SCHEMA + '-receipt', 'qualification': False, 'head': head, 'view': str(output),
               'delta_sha256': sha(raw), 'policy_sha256': delta['policy_sha256'], 'release': release,
               'verified_by': delta['verified_by'], 'paths': results}
    print(json.dumps(receipt, sort_keys=True))
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    mode = modes.add_parser('materialize')
    mode.add_argument('--repository', required=True)
    mode.add_argument('--delta', required=True)
    mode.add_argument('--expected-delta-sha256', required=True)
    mode.add_argument('--output', required=True)
    args = parser.parse_args()
    materialize(args)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, KeyError, OSError, json.JSONDecodeError) as error:
        print('PREDELTA REJECTED: ' + str(error), file=sys.stderr)
        raise SystemExit(1)
