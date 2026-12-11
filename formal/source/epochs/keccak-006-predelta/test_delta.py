"""Negative and positive controls for the keccak-006 pre-release delta view."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE / 'delta.py'
GIT = '/usr/bin/git'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git(repo, *args):
    env = {'PATH': '/usr/bin:/bin', 'HOME': os.devnull, 'GIT_CONFIG_NOSYSTEM': '1',
           'GIT_AUTHOR_NAME': 't', 'GIT_AUTHOR_EMAIL': 't@t', 'GIT_COMMITTER_NAME': 't', 'GIT_COMMITTER_EMAIL': 't@t'}
    return subprocess.run([GIT, '-C', str(repo), *args], env=env, check=True, capture_output=True,
                          text=True).stdout.strip()


class PredeltaTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.repo = root / 'repo'
        self.repo.mkdir()
        git(self.repo, 'init', '-q', '-b', 'main')
        self.write('a/Changed.java', b'release-a\n')
        self.write('b/Pinned.dfy', b'release-b\n')
        self.write('c/Untouched.java', b'same\n')
        git(self.repo, 'add', '-A')
        git(self.repo, 'commit', '-q', '-m', 'release')
        self.release = git(self.repo, 'rev-parse', 'HEAD')
        self.tree = git(self.repo, 'rev-parse', 'HEAD^{tree}')
        self.write('a/Changed.java', b'current-a\n')
        self.write('b/Pinned.dfy', b'current-b\n')
        self.write('t/NewTest.java', b'new-test\n')
        self.policy = {'delivery_base': {'commit': self.release, 'tree': self.tree, 'release': '0.10.0'}}
        self.write('policy.json', json.dumps(self.policy).encode())
        git(self.repo, 'add', '-A')
        git(self.repo, 'commit', '-q', '-m', 'delta')
        self.delta = {
            'schema': 'microproxy.keccak006-predelta/1', 'epoch': 'keccak-006', 'policy': 'policy.json',
            'policy_sha256': sha((self.repo / 'policy.json').read_bytes()),
            'release': {'version': '0.10.0', 'commit': self.release, 'tree': self.tree},
            'reason': 'test', 'verified_by': ['job'],
            'paths': {
                'a/Changed.java': {'release': sha(b'release-a\n'), 'current': sha(b'current-a\n')},
                'b/Pinned.dfy': {'release': sha(b'release-b\n'), 'current': sha(b'current-b\n')},
                't/NewTest.java': {'release': None, 'current': sha(b'new-test\n')},
            }}
        self.out = root / 'view'

    def tearDown(self):
        subprocess.run([GIT, '-C', str(self.repo), 'worktree', 'prune'], capture_output=True)
        self.tmp.cleanup()

    def write(self, name, raw):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)

    def run_tool(self, delta=None, expected=None, output=None):
        raw = json.dumps(self.delta if delta is None else delta, sort_keys=True).encode()
        file = Path(self.tmp.name) / 'delta.json'
        file.write_bytes(raw)
        return subprocess.run([sys.executable, '-I', '-B', str(TOOL), 'materialize', '--repository', str(self.repo),
                               '--delta', str(file), '--expected-delta-sha256', expected or sha(raw),
                               '--output', str(output or self.out)], capture_output=True, text=True)

    def rejected(self, proc, text):
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn('PREDELTA REJECTED', proc.stderr)
        self.assertIn(text, proc.stderr)

    def test_view_holds_release_bytes_and_keeps_everything_else(self):
        proc = self.run_tool()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual((self.out / 'a/Changed.java').read_bytes(), b'release-a\n')
        self.assertEqual((self.out / 'b/Pinned.dfy').read_bytes(), b'release-b\n')
        self.assertFalse((self.out / 't/NewTest.java').exists())
        self.assertEqual((self.out / 'c/Untouched.java').read_bytes(), b'same\n')
        self.assertEqual((self.out / 'policy.json').read_bytes(), (self.repo / 'policy.json').read_bytes())
        receipt = json.loads(proc.stdout)
        self.assertIs(receipt['qualification'], False)
        self.assertEqual(receipt['paths']['t/NewTest.java']['restored'], 'absent')
        self.assertEqual(git(self.out, 'rev-parse', 'HEAD'), git(self.repo, 'rev-parse', 'HEAD'))

    def test_undeclared_drift_survives_into_the_view(self):
        # The view does not hide undeclared changes: the unchanged keccak-006 gate sees them.
        self.write('c/Untouched.java', b'drift\n')
        git(self.repo, 'commit', '-q', '-am', 'drift')
        proc = self.run_tool()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual((self.out / 'c/Untouched.java').read_bytes(), b'drift\n')

    def test_unselected_delta_file(self):
        self.rejected(self.run_tool(expected='0' * 64), 'unselected delta file')

    def test_current_bytes_mismatch(self):
        delta = json.loads(json.dumps(self.delta))
        delta['paths']['a/Changed.java']['current'] = sha(b'other\n')
        self.rejected(self.run_tool(delta), 'current bytes differ from the delta: a/Changed.java')

    def test_release_bytes_mismatch(self):
        delta = json.loads(json.dumps(self.delta))
        delta['paths']['b/Pinned.dfy']['release'] = sha(b'other\n')
        self.rejected(self.run_tool(delta), 'release bytes differ from the delta: b/Pinned.dfy')

    def test_added_path_claimed_present_at_release(self):
        delta = json.loads(json.dumps(self.delta))
        delta['paths']['t/NewTest.java']['release'] = sha(b'new-test\n'[::-1])
        self.rejected(self.run_tool(delta), 'release bytes differ from the delta: t/NewTest.java')

    def test_declared_path_must_change(self):
        delta = json.loads(json.dumps(self.delta))
        delta['paths']['c/Untouched.java'] = {'release': sha(b'same\n'), 'current': sha(b'same\n')}
        self.rejected(self.run_tool(delta), 'declared path does not change')

    def test_deletion_is_not_a_supported_delta(self):
        delta = json.loads(json.dumps(self.delta))
        delta['paths']['c/Untouched.java'] = {'release': sha(b'same\n'), 'current': None}
        self.rejected(self.run_tool(delta), 'deleting a release path')

    def test_unsafe_paths(self):
        for bad in ['../escape', '/abs/path', 'a/../b', '.git/config', 'a//b', 'a\\b']:
            delta = json.loads(json.dumps(self.delta))
            delta['paths'][bad] = {'release': None, 'current': sha(b'x')}
            self.rejected(self.run_tool(delta, output=Path(self.tmp.name) / ('v' + sha(bad.encode())[:8])),
                          'unsafe delta path')

    def test_policy_binding(self):
        delta = json.loads(json.dumps(self.delta))
        delta['policy_sha256'] = '1' * 64
        self.rejected(self.run_tool(delta), 'not bound to the selected keccak-006 policy')

    def test_release_must_equal_delivery_base(self):
        delta = json.loads(json.dumps(self.delta))
        delta['release']['commit'] = git(self.repo, 'rev-parse', 'HEAD')
        self.rejected(self.run_tool(delta), 'delta release differs from the keccak-006 delivery base')

    def test_unknown_keys_rejected(self):
        delta = json.loads(json.dumps(self.delta))
        delta['extra'] = 1
        self.rejected(self.run_tool(delta), 'unsupported delta keys')

    def test_dirty_tracked_tree_rejected(self):
        self.write('c/Untouched.java', b'uncommitted\n')
        self.rejected(self.run_tool(), 'uncommitted tracked changes')

    def test_existing_output_rejected(self):
        self.out.mkdir()
        self.rejected(self.run_tool(), 'output already exists')

    def test_requires_isolated_unbuffered_python(self):
        raw = json.dumps(self.delta).encode()
        file = Path(self.tmp.name) / 'delta.json'
        file.write_bytes(raw)
        proc = subprocess.run([sys.executable, str(TOOL), 'materialize', '--repository', str(self.repo), '--delta',
                               str(file), '--expected-delta-sha256', sha(raw), '--output', str(self.out)],
                              capture_output=True, text=True)
        self.rejected(proc, 'requires Python -I -B')


if __name__ == '__main__':
    unittest.main()
