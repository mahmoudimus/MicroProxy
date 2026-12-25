import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

sys.path.insert(0, str(Path(__file__).parent))
import docker_image

WORKFLOWS = docker_image.ROOT / '.github' / 'workflows'


class Tags(unittest.TestCase):
    released = [(0, 12, 0), (0, 13, 0), (0, 13, 1), (0, 14, 0), (0, 9, 0)]

    def test_only_the_newest_release_moves_latest_and_its_minor(self):
        for wanted, expected in {(0, 14, 0): ['0.14.0', '0.14', 'latest'],
                                 (0, 13, 1): ['0.13.1', '0.13'],
                                 (0, 13, 0): ['0.13.0'],
                                 (0, 14, 1): ['0.14.1', '0.14', 'latest'],
                                 (0, 9, 0): ['0.9.0', '0.9'],
                                 (0, 100, 0): ['0.100.0', '0.100', 'latest']}.items():
            self.assertEqual(expected, docker_image.tags(wanted, self.released, lambda name: None))

    def test_a_tag_never_goes_back_whatever_releases_are_left(self):
        images = {'0.13': (0, 13, 1), 'latest': (0, 14, 0)}
        # Somebody deleted the tags of the newer releases
        self.assertEqual(['0.13.0'], docker_image.tags((0, 13, 0), [(0, 13, 0)], images.get))
        self.assertEqual(['0.13.1', '0.13'], docker_image.tags((0, 13, 1), [(0, 13, 1)], images.get))
        self.assertEqual(['0.14.0', '0.14', 'latest'], docker_image.tags((0, 14, 0), [], images.get))

    def test_what_a_tag_is_must_be_known(self):
        def answer(returncode, stdout='', stderr=''):
            return mock.patch.object(subprocess, 'run', lambda *a, **k: subprocess.CompletedProcess(a, returncode, stdout, stderr))
        label = '{"config": {"Labels": {"org.opencontainers.image.version": "%s"}}}'
        with answer(0, '{"linux/amd64": %s, "linux/arm64": %s}' % (label % '0.13.1', label % '0.13.1')):
            self.assertEqual((0, 13, 1), docker_image.image_version('x:latest'))
        with answer(1, stderr='ERROR: ghcr.io/x:latest: not found\n'):
            self.assertIsNone(docker_image.image_version('x:latest'))
        for wrong in (answer(1, stderr='ERROR: 503 Service Unavailable'), answer(0, '{"config": {}}'), answer(0, label % 'dev'),
                      answer(0, '{"a": %s, "b": %s}' % (label % '0.13.1', label % '0.13.0'))):
            with wrong, self.assertRaises(SystemExit):
                docker_image.image_version('x:latest')

    def test_only_a_release_is_one(self):
        self.assertEqual((0, 13, 0), docker_image.release('v0.13.0'))
        for value in ('0.13.0', 'v0.13', 'v0.13.0-rc1', 'v0.13.0\n', 'main', 'v1.2.3 --privileged', ''):
            with self.assertRaises(SystemExit, msg=value):
                docker_image.release(value)


class Jar(unittest.TestCase):
    def test_the_sum_must_be_the_files(self):
        with tempfile.TemporaryDirectory() as folder:
            jar = Path(folder) / 'microproxy-starlark-0.13.0-all.jar'
            jar.write_bytes(b'jar')
            good = hashlib.sha256(b'jar').hexdigest()
            docker_image.check_sum(jar, '0' * 64 + '  ./other.jar\n' + good + '  ./' + jar.name + '\n')
            for sums in ('', good + '  ./other.jar\n', '0' * 64 + '  ./' + jar.name + '\n',
                         good + '  ./' + jar.name + '\n' + '0' * 64 + '  ./' + jar.name + '\n'):
                with self.assertRaises(SystemExit, msg=sums):
                    docker_image.check_sum(jar, sums)


class Publishing(unittest.TestCase):
    def workflow(self, name):
        document = yaml.safe_load((WORKFLOWS / name).read_text())
        return document, document[True]  # YAML reads the key `on` as true

    def test_every_base_is_pinned(self):
        lines = [line for line in docker_image.DOCKERFILE.read_text().splitlines() if line.startswith('FROM ')]
        self.assertEqual(2, len(lines))
        self.assertEqual(lines, [m[0] + (' AS build' if m['name'].startswith('eclipse') else '')
                                 for m in docker_image.BASE.finditer(docker_image.DOCKERFILE.read_text())])

    def test_a_pull_request_cannot_publish(self):
        for path in WORKFLOWS.glob('*.yml'):
            document, events = self.workflow(path.name)
            grants = [document.get('permissions')] + [job.get('permissions') for job in document['jobs'].values()]
            publishes = any(grant == 'write-all' or isinstance(grant, dict) and grant.get('packages') == 'write'
                            for grant in grants)
            if publishes:
                self.assertFalse({'pull_request', 'pull_request_target', 'workflow_run', 'issue_comment'} & set(events), path)
        document, events = self.workflow('image-publish.yml')
        self.assertEqual({'workflow_call', 'workflow_dispatch'}, set(events))
        self.assertEqual({'contents': 'read'}, document['permissions'])

    def test_the_actions_of_what_is_signed_are_pinned_and_use_no_cache(self):
        for name, count in {'image-publish.yml': 5, 'release-jars.yml': 5}.items():
            lines = [line for line in (WORKFLOWS / name).read_text().splitlines() if ' uses: ' in line]
            self.assertEqual(count, len(lines), name)
            for line in lines:
                self.assertRegex(line, r'uses: actions/[a-z-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$')
                self.assertNotIn('cache', line)

    def test_no_job_that_builds_a_release_can_sign_or_write(self):
        document, events = self.workflow('release-jars.yml')
        self.assertEqual({'workflow_call', 'workflow_dispatch'}, set(events))
        self.assertEqual({'contents': 'read'}, document['permissions'])
        self.assertNotIn('permissions', document['jobs']['build'])
        steps = document['jobs']['publish']['steps']
        self.assertFalse([step for step in steps if 'checkout' in step.get('uses', '')])
        self.assertEqual(['cd dist && sha256sum --check --strict SHA256SUMS',
                          'gh release upload "$TAG" dist/* --clobber --repo "$GITHUB_REPOSITORY"'],
                         [step['run'] for step in steps if 'run' in step])
        for job in self.workflow('release.yml')[0]['jobs'].values():
            if (job.get('permissions') or {}).get('id-token') == 'write':
                self.assertNotIn('steps', job)

    def test_every_job_that_pushes_or_signs_waits_for_the_owners_environment(self):
        for name in ('image-publish.yml', 'release-jars.yml'):
            for job in self.workflow(name)[0]['jobs'].values():
                if {'packages', 'id-token'} & {right for right, grant in (job.get('permissions') or {}).items() if grant == 'write'}:
                    self.assertEqual('publish', job['environment'])

    def test_no_tag_of_a_release_moves_before_the_signature_holds(self):
        document, _ = self.workflow('image-publish.yml')
        steps = document['jobs']['index']['steps']
        self.assertIn(' promote ', steps[-1]['run'])
        self.assertIn('attest-build-provenance', steps[-2]['uses'])
        self.assertIn(' index ', steps[-3]['run'])
        digest = 'sha256:' + '1' * 64
        for signed, version, moved in ((True, (0, 13, 0), True), (False, (0, 13, 0), False), (True, (0, 12, 0), False)):
            calls = []

            def run(*command):
                calls.append(command)
                if command[0] == 'gh' and not signed:
                    raise subprocess.CalledProcessError(1, command)
            with mock.patch.object(docker_image, 'run', run), \
                    mock.patch.object(docker_image, 'image_version', lambda name: version if '@' in name else None), \
                    mock.patch.object(docker_image, 'releases', lambda: {'v0.12.0': 'a', 'v0.13.0': 'b'}):
                try:
                    docker_image.main(['promote', '--release', 'v0.13.0', '--digest', digest])
                except (SystemExit, subprocess.CalledProcessError):
                    self.assertFalse(moved)
            self.assertEqual(('gh', 'attestation', 'verify'), calls[0][:3])
            self.assertIn('mahmoudimus/MicroProxy/.github/workflows/image-publish.yml', calls[0])
            self.assertEqual(2 if moved else 1, len(calls), calls)
            if moved:
                self.assertEqual(['0.13.0', '0.13', 'latest'], [t.rpartition(':')[2] for t in calls[1] if ':' in t and '@' not in t])
        calls = []
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(docker_image, 'run', lambda *c: calls.append(c)), \
                mock.patch.object(docker_image, 'output', lambda *c: digest):
            for name in ('1' * 64, '2' * 64):
                (Path(folder) / name).touch()
            docker_image.main(['index', '--release', 'v0.13.0', '--digests', folder])
        self.assertEqual([docker_image.IMAGE + ':candidate'], [part for part in calls[0] if ':' in part and '@' not in part])

    def test_a_jar_without_the_releases_signature_is_refused(self):
        def run(*command):
            calls.append(command)
            if command[:3] == ('gh', 'release', 'download'):
                folder = Path(command[command.index('--dir') + 1])
                (folder / 'x-all.jar').write_bytes(b'jar')
                (folder / 'SHA256SUMS').write_text(hashlib.sha256(b'jar').hexdigest() + '  ./x-all.jar\n')
            else:
                raise subprocess.CalledProcessError(1, command)
        for unsigned in ([], ['--unsigned']):
            calls = []
            with tempfile.TemporaryDirectory() as folder, mock.patch.object(docker_image, 'run', run), \
                    mock.patch.object(docker_image, 'releases', lambda: {'v0.13.0': 'c0ffee'}):
                arguments = ['fetch-jar', '--release', 'v0.13.0', '--output', folder + '/jar', *unsigned]
                if unsigned:
                    docker_image.main(arguments)
                else:
                    with self.assertRaises(subprocess.CalledProcessError):
                        docker_image.main(arguments)
                    self.assertIn('mahmoudimus/MicroProxy/.github/workflows/release-jars.yml', calls[1])
                    self.assertEqual('c0ffee', calls[1][calls[1].index('--source-digest') + 1])
        for path in WORKFLOWS.glob('*.yml'):
            self.assertNotIn('--unsigned', path.read_text(), path)

    def test_publishing_waits_for_the_switch_and_the_test_and_uses_no_cache(self):
        document, _ = self.workflow('image-publish.yml')
        self.assertEqual("vars.PUBLISH_IMAGE == 'true' && github.ref == 'refs/heads/main'", document['jobs']['platform']['if'])
        self.assertEqual('platform', document['jobs']['index']['needs'])
        steps = document['jobs']['platform']['steps']
        runs = [step.get('run', '') for step in steps]
        order = [next(i for i, run in enumerate(runs) if name in run) for name in ('fetch-jar', 'smoke.py', 'login', ' push ')]
        self.assertEqual(sorted(order), order)
        for job in document['jobs'].values():
            for step in job['steps']:
                uses = step.get('uses', 'actions/')
                self.assertTrue(uses.startswith('actions/') and 'cache' not in uses, uses)
                self.assertNotIn('--cache', step.get('run', ''))


if __name__ == '__main__':
    unittest.main()
