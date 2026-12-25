import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ElementTree
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))

import proof_scope  # noqa: E402

WORKFLOW = '.github/workflows/formal-security.yml'
CONDITION = "${{ !cancelled() && needs.proof-scope.outputs.proofs != 'skip' }}"
# The jobs that run for every pull request: the checks that a changed source is declared, those that take only a few
# minutes, and dafny-hkdf-source-traces, whose tests read documentation that the obligation checker names as evidence.
# A matrix job must be one of these: skipped, it reports one check instead of one for each entry.
ALWAYS = {
    'proof-scope', 'dafny-hkdf-source-traces', 'formal-security', 'crypto-obligation-ledger', 'keccak-current-epoch',
    'dafny-callee-map', 'dafny-source-ownership', 'dafny-shake-api-state', 'dafny-nonce-functional',
    'dafny-kem-composition', 'dafny-polynomial', 'dafny-shake-api', 'dafny-codec-sampling', 'dafny-primitives',
    'packet-traces', 'dafny-hkdf',
}


class ScopeTest(unittest.TestCase):
    """Runs the script as the workflow does, in a repository with a merge commit checked out."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.repository = self.tmp / 'repository'
        self.repository.mkdir()
        self.git('init', '-q', '-b', 'main')
        for path in ('docs/a.md', 'microproxy/src/A.java', 'microproxy/pom.xml', 'quic/src/Q.java', WORKFLOW,
                     'scripts/ci/proof_scope.py'):
            self.write(path, path + '\n' * 20)
        self.commit()

    def git(self, *args):
        return subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false',
                               *args], cwd=self.repository, check=True, capture_output=True, text=True).stdout.strip()

    def write(self, path, text='changed\n'):
        path = self.repository / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def commit(self):
        self.git('add', '-A')
        self.git('commit', '-q', '--allow-empty', '-m', 'c')

    def pull_request(self, *paths, change=None):
        """Changes paths on a branch, merges it into a main that moved on in formal/, and runs the script."""
        self.git('checkout', '-q', '-b', 'change')
        for path in paths:
            self.write(path)
        if change:
            change()
        self.commit()
        self.head = self.git('rev-parse', 'HEAD')
        self.git('checkout', '-q', 'main')
        self.write('formal/other.dfy')
        self.commit()
        self.git('merge', '-q', '--no-ff', '-m', 'm', 'change')
        return self.scope()

    def scope(self, event='pull_request', base='main', head=None, environment=(), code=0):
        output, payload = self.tmp / 'output', self.tmp / 'event.json'
        output.write_text('')
        payload.write_text(json.dumps({'repository': {'default_branch': 'main'}, 'pull_request': {
            'base': {'ref': base}, 'head': {'sha': head or getattr(self, 'head', '0' * 40)}}}))
        environment = {**os.environ, 'GITHUB_EVENT_NAME': event, 'GITHUB_EVENT_PATH': str(payload),
                       'GITHUB_OUTPUT': str(output), 'GITHUB_STEP_SUMMARY': str(self.tmp / 'summary'), **dict(environment)}
        result = subprocess.run([sys.executable, '-I', '-B', str(HERE / 'proof_scope.py')], cwd=self.repository,
                                env=environment, capture_output=True, text=True)
        self.assertEqual(code, result.returncode, result.stderr)
        self.printed = result.stdout
        return output.read_text()

    def test_unread_paths_skip(self):
        self.assertEqual('proofs=skip\n', self.pull_request('docs/a.md', 'docs/new/b.md', 'README.md',
                                                            'microproxy/src/A.java', 'microproxy-otel/B.java'))

    def test_a_read_path_runs(self):
        for path in ('quic/src/Q.java', 'formal/a.dfy', 'http3-codec/A.java', 'pom.xml', 'microproxy/pom.xml', WORKFLOW,
                     'scripts/ci/proof_scope.py', 'new-directory/a', 'NEW.md', 'docs', 'docsx/a', 'microproxy/.gitattributes',
                     'microproxy/src/test/resources/logging.properties', 'assurance/a.py', 'scripts/security/a.py',
                     'quic-interop/A.java', 'LICENSE', 'NOTICE',
                     'docs/README.md\nquic/a', 'Docs/a.md', '/docs/a.md', ''):
            with self.subTest(path=path):
                self.assertEqual(path.startswith('docs/'), proof_scope.unread(path))

    def test_one_quic_file_runs(self):
        self.assertEqual('proofs=run\n', self.pull_request('quic/src/Q.java'))
        self.assertIn("'quic/src/Q.java'", self.printed)

    def test_a_mix_runs(self):
        self.assertEqual('proofs=run\n', self.pull_request('docs/a.md', 'microproxy/src/A.java', 'quic/src/Q.java'))
        self.assertIn('1 of 3', self.printed)

    def test_an_unknown_path_runs(self):
        self.assertEqual('proofs=run\n', self.pull_request('docs/a.md', 'new-module/A.java'))

    def test_the_workflow_and_the_script_run(self):
        self.assertEqual('proofs=run\n', self.pull_request(WORKFLOW))
        self.git('checkout', '-q', '-B', 'main', 'main~1')
        self.git('branch', '-D', 'change')
        self.assertEqual('proofs=run\n', self.pull_request('scripts/ci/proof_scope.py'))

    def test_a_rename_out_of_quic_runs(self):
        self.assertEqual('proofs=run\n', self.pull_request(change=lambda: self.git(
            'mv', 'quic/src/Q.java', 'microproxy/src/Q.java')))

    def test_a_rename_into_quic_runs(self):
        self.assertEqual('proofs=run\n', self.pull_request(change=lambda: self.git(
            'mv', 'microproxy/src/A.java', 'quic/src/A.java')))

    def test_a_deletion_runs_or_skips_by_its_path(self):
        self.assertEqual('proofs=run\n', self.pull_request(change=lambda: self.git('rm', '-q', 'quic/src/Q.java')))
        self.git('checkout', '-q', '-B', 'main', 'main~1')
        self.git('branch', '-D', 'change')
        self.assertEqual('proofs=skip\n', self.pull_request(change=lambda: self.git('rm', '-q', 'docs/a.md')))

    def test_a_name_with_a_newline_and_quotes_is_read_as_it_is(self):
        self.assertEqual('proofs=skip\n', self.pull_request('docs/"a\nquic/src/b'))

    def test_no_change_runs(self):
        self.assertEqual('proofs=run\n', self.pull_request())
        self.assertIn('no changed path', self.printed)

    def test_other_events_run(self):
        self.pull_request('docs/a.md')
        for event in ('push', 'schedule', 'workflow_dispatch', 'pull_request_target', 'merge_group', ''):
            with self.subTest(event=event):
                self.assertEqual('proofs=run\n', self.scope(event=event))

    def test_another_base_branch_runs(self):
        self.pull_request('docs/a.md')
        self.assertEqual('proofs=run\n', self.scope(base='release'))

    def test_another_commit_than_the_pull_requests_merge_runs(self):
        self.pull_request('docs/a.md')
        self.assertEqual('proofs=run\n', self.scope(head='1' * 40))
        self.git('checkout', '-q', '--detach', self.head)  # the head itself, with one parent
        self.assertEqual('proofs=run\n', self.scope())
        self.assertIn('::warning::', self.printed)

    def test_a_missing_base_commit_runs(self):
        """As in a checkout of depth 1."""
        self.pull_request('docs/a.md')
        shallow = self.tmp / 'shallow'
        subprocess.run(['git', 'clone', '-q', '--depth', '1', self.repository.as_uri(), str(shallow)], check=True)
        self.repository = shallow
        self.assertEqual('proofs=run\n', self.scope())
        subprocess.run(['git', 'fetch', '-q', '--depth', '2', 'origin'], cwd=shallow, check=True)  # as the job does
        self.assertEqual('proofs=skip\n', self.scope())

    def test_a_failing_git_runs(self):
        self.pull_request('docs/a.md')
        for text in ('#!/bin/sh\nexit 3\n', '#!/bin/sh\ncase "$1" in diff) exit 3;; esac\nexec "$GIT" "$@"\n'):
            fake = self.tmp / 'bin/git'
            fake.parent.mkdir(exist_ok=True)
            fake.write_text(text)
            fake.chmod(0o755)
            real = subprocess.run(['sh', '-c', 'command -v git'], check=True, capture_output=True, text=True).stdout.strip()
            path = {'PATH': str(fake.parent) + os.pathsep + os.environ['PATH'], 'GIT': real}
            self.assertEqual('proofs=run\n', self.scope(environment=path))
            self.assertIn('::warning::', self.printed)

    def test_an_unreadable_event_runs(self):
        self.pull_request('docs/a.md')
        self.assertEqual('proofs=run\n', self.scope(environment={'GITHUB_EVENT_PATH': str(self.tmp / 'missing')}))

    def test_without_an_output_file_it_fails(self):
        """The job is red then, and its missing output does not skip the proofs."""
        self.pull_request('docs/a.md')
        self.assertEqual('', self.scope(environment={'GITHUB_OUTPUT': str(self.tmp)}, code=1))


class WorkflowTest(unittest.TestCase):
    def setUp(self):
        self.jobs = yaml.safe_load((ROOT / WORKFLOW).read_text())['jobs']

    def test_every_job_has_the_condition_or_always_runs(self):
        self.assertEqual(set(), ALWAYS - set(self.jobs))
        for name, job in self.jobs.items():
            with self.subTest(job=name):
                if name in ALWAYS:
                    self.assertEqual((None, None), (job.get('needs'), job.get('if')))
                else:
                    self.assertEqual(('proof-scope', CONDITION), (job.get('needs'), job.get('if')),
                                     'a long proof needs proof-scope and its condition; a short one belongs in ALWAYS')
                    self.assertNotIn('strategy', job)

    def test_the_scope_job_runs_the_script_on_the_merge_commit_and_its_parents(self):
        job = self.jobs['proof-scope']
        self.assertEqual({'proofs': '${{ steps.scope.outputs.proofs }}'}, job['outputs'])
        self.assertNotIn('continue-on-error', job)
        checkout, scope = job['steps']
        self.assertEqual({'fetch-depth': 2}, checkout['with'])
        self.assertEqual({'name', 'id', 'run'}, set(scope))
        self.assertEqual(('scope', 'python3 -I -B scripts/ci/proof_scope.py'), (scope['id'], scope['run']))

    def test_the_list_of_unread_paths(self):
        """A new entry needs evidence of what the jobs with the condition open: data files name some of it."""
        self.assertEqual({'docs/', 'examples/', 'README.md', 'CHANGELOG.md', 'mkdocs.yml', 'microproxy/',
                          'microproxy-otel/', 'microproxy-starlark/', 'http2-codec/', 'zstd-decoder/', 'zstd-encoder/',
                          'benchmarks/', 'loadtest/'}, set(proof_scope.UNREAD))

    def test_what_a_pom_names_outside_its_module_is_read(self):
        named = {name for pom in [ROOT / 'pom.xml', *ROOT.glob('*/pom.xml')] for name in re.findall(
            r'\$\{maven\.multiModuleProjectDirectory\}/([^\s<"]+)', pom.read_text())
            if not name.startswith('target/')}  # what the build makes
        self.assertEqual(proof_scope.READ, named)
        for name in named:
            self.assertTrue((ROOT / name).is_file(), name)
            self.assertFalse(proof_scope.unread(name), name)

    def test_the_unread_paths_exist_and_quic_is_not_built_from_them(self):
        for entry in proof_scope.UNREAD:
            self.assertTrue((ROOT / entry).is_dir() if entry.endswith('/') else (ROOT / entry).is_file(), entry)
        built, todo = set(), ['quic']
        while todo:
            module = todo.pop()
            if module in built or not (ROOT / module / 'pom.xml').is_file():
                continue
            built.add(module)
            pom = ElementTree.parse(ROOT / module / 'pom.xml')
            todo += [element.text.strip() for element in pom.iter('{http://maven.apache.org/POM/4.0.0}artifactId')]
        self.assertEqual({'quic', 'http3-codec'}, built)
        for module in built:
            self.assertFalse(proof_scope.unread(module + '/src/main/java/A.java'), module)


if __name__ == '__main__':
    unittest.main()
