"""Tests for the QUIC release gate (check_quic_release.py).

Each test checks a manifest from fixtures/quic-release/ against a throwaway Git repository
built from repo.json and coverage.json. The repository is committed with a fixed author,
committer and date, so its commit id and source digest are constants the manifests can name.
The result files are copied in untracked, outside the source paths, the way results are
recorded after the tested commit. Each negative manifest differs from manifest-valid.json in
one place and must fail with exactly one specific message.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_quic_release as release  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / 'fixtures' / 'quic-release'
COMMITTED_RESULTS = ROOT / 'quic-interop' / 'results' / '2026-10-28.json'
# Fixture result file -> where the manifests expect it in the throwaway repository.
RESULT_FILES = {
    'results-valid.json': 'quic-interop/results/valid.json',
    'results-stale.json': 'quic-interop/results/stale.json',
    'results-failed-unsupported.json': 'quic-interop/results/failed-unsupported.json',
}
FIXED_DATE = '2026-01-01T00:00:00+0000'
GIT_ENV = {
    'GIT_AUTHOR_NAME': 'Fixture', 'GIT_AUTHOR_EMAIL': 'fixture@example.invalid', 'GIT_AUTHOR_DATE': FIXED_DATE,
    'GIT_COMMITTER_NAME': 'Fixture', 'GIT_COMMITTER_EMAIL': 'fixture@example.invalid',
    'GIT_COMMITTER_DATE': FIXED_DATE, 'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_CONFIG_NOSYSTEM': '1',
}


def fixture(name: str):
    return release.loads((FIXTURES / name).read_bytes())


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FixtureRepo:
    """A throwaway repository holding the fixture sources at a reproducible commit."""

    def __init__(self):
        self._directory = tempfile.TemporaryDirectory(prefix='quic-release-')
        self.root = Path(self._directory.name)
        for path, text in fixture('repo.json')['files'].items():
            self.write(path, text)
        self.write('quic-interop/coverage.json', (FIXTURES / 'coverage.json').read_text(encoding='utf-8'))
        self.git('init', '-q', '-b', 'main')
        self.git('add', '-A')
        self.git('-c', 'commit.gpgsign=false', '-c', 'core.autocrlf=false', 'commit', '-q', '-m', 'fixture')
        self.commit = self.git('rev-parse', 'HEAD').strip()
        for name, path in RESULT_FILES.items():
            self.write(path, (FIXTURES / name).read_text(encoding='utf-8'))

    def git(self, *args: str) -> str:
        env = dict(os.environ, **GIT_ENV)
        return subprocess.run(['git', '-C', str(self.root), *args], env=env, check=True,
                              stdout=subprocess.PIPE).stdout.decode('utf-8')

    def write(self, path: str, text: str) -> Path:
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode('utf-8'))
        return target

    def close(self):
        self._directory.cleanup()


class RepoTestCase(unittest.TestCase):
    repo: FixtureRepo

    @classmethod
    def setUpClass(cls):
        cls.repo = FixtureRepo()
        cls.valid = fixture('manifest-valid.json')

    @classmethod
    def tearDownClass(cls):
        cls.repo.close()

    def check(self, manifest, require_resolved=False):
        return release.check(manifest, self.repo.root, require_resolved)

    def changed(self, change, require_resolved=False):
        manifest = copy.deepcopy(self.valid)
        change(manifest)
        return self.check(manifest, require_resolved)

    def entry(self, manifest, case, role, peer):
        return next(e for e in manifest['matrix'] if (e['case'], e['role'], e['peer']) == (case, role, peer))

    def bind(self, manifest, name, document, index=0):
        """Write a result document into the repository and bind manifest results[index] to it."""
        data = (json.dumps(document, indent=2) + '\n').encode('utf-8')
        path = 'quic-interop/results/scratch-%s.json' % name
        (self.repo.root / path).write_bytes(data)
        entry = {'path': path, 'sha256': sha256(data)}
        if index < len(manifest['results']):
            manifest['results'][index] = entry
        else:
            manifest['results'].append(entry)


class ReleaseFixtureTest(RepoTestCase):
    def assertSingleProblem(self, name, expected):
        self.assertEqual([expected], self.check(fixture(name)), name)

    def test_fixture_repository_is_reproducible(self):
        # If this fails, git built a different commit than the manifests name; the other tests
        # would then fail for that reason alone.
        self.assertEqual(self.valid['source_commit'], self.repo.commit)

    def test_valid_manifest_passes(self):
        self.assertEqual([], self.check(self.valid))

    def test_missing_result_fails(self):
        self.assertSingleProblem('manifest-missing-result.json',
                                 'missing result: transfer as server against quic-go (expected succeeded) is in no'
                                 ' bound result file')

    def test_stale_result_fails(self):
        self.assertSingleProblem('manifest-stale-result.json',
                                 'quic-interop/results/stale.json: stale result: source_commit'
                                 ' 0123456789abcdef0123456789abcdef01234567 is not the manifest source_commit %s'
                                 % self.repo.commit)

    def test_failed_case_labeled_unsupported_fails(self):
        self.assertSingleProblem('manifest-failed-labeled-unsupported.json',
                                 "quic-interop/results/failed-unsupported.json run 'aioquic_client': v2 as client"
                                 ' against aioquic failed, but the matrix expects unsupported (exit 127); a failure'
                                 ' is not unsupported')

    def test_drifted_source_hash_fails(self):
        drifted = fixture('manifest-drifted-source.json')['source_sha256']
        self.assertSingleProblem('manifest-drifted-source.json',
                                 'source_sha256 %s is not the digest of source_paths at source_commit %s (%s)'
                                 % (drifted, self.repo.commit, self.valid['source_sha256']))

    def test_wrong_image_digest_fails(self):
        self.assertSingleProblem('manifest-wrong-image-digest.json',
                                 'quic-interop/results/valid.json: image_digest sha256:%s is not the manifest image'
                                 ' digest sha256:%s' % ('d4' * 32, 'f6' * 32))

    def test_negative_manifests_differ_from_the_valid_one_in_one_key(self):
        for name in sorted(FIXTURES.glob('manifest-*.json')):
            if name.name == 'manifest-valid.json':
                continue
            with self.subTest(fixture=name.name):
                other = fixture(name.name)
                changed = [key for key in set(other) | set(self.valid) if other.get(key) != self.valid.get(key)]
                self.assertEqual(1, len(changed), changed)

    def test_every_fixture_is_exercised(self):
        named = {'repo.json', 'coverage.json', *RESULT_FILES, 'manifest-valid.json', 'manifest-missing-result.json',
                 'manifest-stale-result.json', 'manifest-failed-labeled-unsupported.json',
                 'manifest-drifted-source.json', 'manifest-wrong-image-digest.json'}
        self.assertEqual(named, {path.name for path in FIXTURES.glob('*.json')})


class ManifestRuleTest(RepoTestCase):
    """Rules beyond the fixture set, each on a copy of the valid manifest changed in one place."""

    def test_wrong_schema_and_unknown_key(self):
        problems = self.changed(lambda m: m.update(schema='microproxy.quic-release/2', extra=1))
        self.assertEqual(["schema must be 'microproxy.quic-release/1', not 'microproxy.quic-release/2'",
                          "unknown key 'extra'"], problems)

    def test_each_missing_top_key_is_named(self):
        for key in release.TOP_KEYS:
            if key in release.OPTIONAL_TOP_KEYS:
                continue
            with self.subTest(key=key):
                self.assertIn('missing %r' % key, self.changed(lambda m: m.pop(key)))

    def test_not_an_object(self):
        self.assertEqual(['the manifest must be a JSON object'], self.check([]))

    def test_wrong_standard_revision(self):
        def older_draft(m):
            m['standards'][m['standards'].index('draft-ietf-quic-reliable-stream-reset-11')] = \
                'draft-ietf-quic-reliable-stream-reset-10'
        baseline = ', '.join(release.BASELINE)
        self.assertEqual(["standards: 'draft-ietf-quic-reliable-stream-reset-10' is not a baseline revision (%s)"
                          % baseline, "standards: missing 'draft-ietf-quic-reliable-stream-reset-11'"],
                         self.changed(older_draft))

    def test_missing_standard(self):
        self.assertEqual(["standards: missing 'RFC9002'"],
                         self.changed(lambda m: m['standards'].remove('RFC9002')))

    def test_missing_tool(self):
        for tool in release.TOOL_KEYS:
            with self.subTest(tool=tool):
                self.assertEqual(['tools: missing %r' % tool], self.changed(lambda m: m['tools'].pop(tool)))

    def test_unpinned_simulator_and_malformed_runner(self):
        problems = self.changed(lambda m: m['tools'].update(simulator='martenseemann/quic-network-simulator:latest',
                                                            runner_commit='main'))
        self.assertIn("tools: runner_commit 'main' is not a 40-hex commit", problems)
        self.assertIn("tools: simulator 'martenseemann/quic-network-simulator:latest' is not pinned by digest"
                      ' (name@sha256:...)', problems)

    def test_runner_and_simulator_must_match_the_results(self):
        other = 'martenseemann/quic-network-simulator@sha256:' + '0' * 64
        self.assertEqual(['quic-interop/results/valid.json: runner_commit %s is not the manifest runner_commit %s'
                          % ('e5' * 20, '1' * 40),
                          'quic-interop/results/valid.json: simulator image %s is not the manifest %s'
                          % (self.valid['tools']['simulator'], other)],
                         self.changed(lambda m: m['tools'].update(runner_commit='1' * 40, simulator=other)))

    def test_missing_peer(self):
        problems = self.changed(lambda m: m['peers'].pop('quic-go'))
        self.assertEqual(["matrix[6]: peer 'quic-go' has no pinned image in peers",
                          "matrix[7]: peer 'quic-go' has no pinned image in peers"],
                         [p for p in problems if p.startswith('matrix')])
        self.assertIn("quic-interop/results/valid.json: peer 'quic-go' has no pinned image in the manifest peers",
                      problems)

    def test_unpinned_peer(self):
        problems = self.changed(lambda m: m['peers'].update({'quic-go': 'martenseemann/quic-go-interop:latest'}))
        self.assertIn("peers: 'quic-go' image 'martenseemann/quic-go-interop:latest' is not pinned by digest"
                      ' (name@sha256:...)', problems)

    def test_peer_image_must_match_the_results(self):
        other = 'aiortc/aioquic-qns@sha256:' + '9' * 64
        self.assertEqual(["quic-interop/results/valid.json: peer 'aioquic' image %s is not the manifest %s"
                          % (self.valid['peers']['aioquic'], other)],
                         self.changed(lambda m: m['peers'].update(aioquic=other)))

    def test_peer_named_as_implementation_or_simulator(self):
        for name in ('microproxy', 'simulator', 'Upper'):
            with self.subTest(name=name):
                problems = self.changed(lambda m: m['peers'].update({name: 'x/y@sha256:' + '1' * 64}))
                self.assertEqual(['peers: %r is not a peer implementation name' % name], problems)

    def test_malformed_image(self):
        problems = self.changed(lambda m: m['image'].update(digest='sha256:abc', tag='x'))
        self.assertIn("image: unknown key 'tag'", problems)
        self.assertIn("image: digest 'sha256:abc' is not sha256:<64 hex>", problems)

    def test_source_commit_absent_from_the_repository(self):
        self.assertEqual(['source_commit %s is not a commit in %s (fetch it; a shallow clone lacks it)'
                          % ('7' * 40, self.repo.root)],
                         [p for p in self.changed(lambda m: m.update(source_commit='7' * 40))
                          if p.startswith('source_commit')])

    def test_source_paths_must_cover_the_image_inputs(self):
        problems = self.changed(lambda m: m['source_paths'].remove('quic-interop/Dockerfile'))
        self.assertIn('source_paths does not cover quic-interop/Dockerfile, an input of the interop image', problems)

    def test_a_parent_directory_covers_the_image_inputs(self):
        def widen(m):
            m['source_paths'] = ['http3-codec', 'quic', 'quic-interop/Dockerfile', 'quic-interop/run_endpoint.sh',
                                 'quic-interop/src']
        problems = self.changed(widen)
        # The digest now also covers quic/src/test, so it no longer matches; nothing else fails.
        self.assertEqual(1, len(problems), problems)
        self.assertTrue(problems[0].startswith('source_sha256 '), problems)

    def test_source_path_matching_nothing(self):
        self.assertEqual(["source_paths: 'quic/src/main/absent' matches no file at source_commit %s"
                          % self.repo.commit],
                         self.changed(lambda m: m['source_paths'].append('quic/src/main/absent')))

    def test_unnormalized_source_path(self):
        for bad in ('/quic/src/main', '../quic', 'quic//src', 'quic\\src', ''):
            with self.subTest(path=bad):
                self.assertIn('source_paths: %r is not a normalized repository-relative path' % bad,
                              self.changed(lambda m: m['source_paths'].append(bad)))

    def test_result_file_sha256_mismatch(self):
        recorded = '0' * 64

        def tamper(m):
            m['results'][0]['sha256'] = recorded
        problems = self.changed(tamper)
        actual = sha256((self.repo.root / 'quic-interop/results/valid.json').read_bytes())
        self.assertEqual(['results[0]: quic-interop/results/valid.json has sha256 %s, not the recorded %s'
                          % (actual, recorded)], problems)

    def test_result_file_missing(self):
        problems = self.changed(lambda m: m['results'][0].update(path='quic-interop/results/absent.json'))
        self.assertEqual(1, len([p for p in problems if p.startswith('results[0]: cannot read')]), problems)
        self.assertIn('missing result: handshake as client against aioquic (expected succeeded) is in no bound'
                      ' result file', problems)

    def test_no_results(self):
        self.assertIn('results must be a non-empty list of {"path", "sha256"} result files',
                      self.changed(lambda m: m.update(results=[])))

    def test_coverage_sha256_mismatch(self):
        problems = self.changed(lambda m: m['coverage'].update(sha256='1' * 64))
        self.assertEqual(1, len(problems), problems)
        self.assertRegex(problems[0], r'^coverage: quic-interop/coverage.json has sha256 [0-9a-f]{64}, not the'
                                      r' recorded 1{64}$')

    def test_coverage_ledger_problems_fail_the_release(self):
        ledger = fixture('coverage.json')
        ledger['rows'][1]['tests'] = []
        data = (json.dumps(ledger, indent=2) + '\n').encode('utf-8')
        (self.repo.root / 'quic-interop/scratch-coverage.json').write_bytes(data)
        problems = self.changed(lambda m: m.update(coverage={'path': 'quic-interop/scratch-coverage.json',
                                                             'sha256': sha256(data)}))
        self.assertEqual(["coverage: quic-interop/scratch-coverage.json: row 'fixture.rfc9000.handshake': a"
                          ' supported row needs at least one test'], problems)

    def test_unresolved_issues_must_match_the_coverage_ledger(self):
        self.assertEqual(['unresolved_issues lists #999, but no non-supported coverage row names it'],
                         self.changed(lambda m: m['unresolved_issues'].append(999)))
        problems = self.changed(lambda m: m['unresolved_issues'].remove(116))
        self.assertEqual(["unresolved_issues omits #116, which owns non-supported coverage row(s)"
                          ' fixture.reset.reset-stream-at'], problems)

    def test_expected_unsupported_issue_must_be_unresolved(self):
        def other_issue(m):
            m['unresolved_issues'].append(118)
            self.entry(m, 'v2', 'client', 'aioquic')['issue'] = 118
        problems = self.changed(other_issue)
        self.assertEqual(['unresolved_issues lists #118, but no non-supported coverage row names it'], problems)
        problems = self.changed(lambda m: self.entry(m, 'v2', 'client', 'aioquic').update(issue=4242))
        self.assertEqual(['matrix[2]: issue #4242 is not in unresolved_issues'], problems)

    def test_expected_unsupported_must_record_exit_127(self):
        for code in (126, 1, '127', True, None):
            with self.subTest(code=code):
                problems = self.changed(lambda m: self.entry(m, 'v2', 'client', 'aioquic').update(exit_code=code))
                self.assertEqual(['matrix[2]: exit_code %r: an expected-unsupported case exits 127' % (code,)],
                                 problems)

    def test_expected_unsupported_must_be_explicit(self):
        for key in release.UNSUPPORTED_KEYS:
            with self.subTest(key=key):
                problems = self.changed(lambda m: self.entry(m, 'v2', 'client', 'aioquic').pop(key))
                self.assertEqual(['matrix[2]: missing %r' % key], problems)
        problems = self.changed(lambda m: self.entry(m, 'v2', 'client', 'aioquic').update(reason=' '))
        self.assertEqual(['matrix[2]: reason must be a non-empty string'], problems)

    def test_a_required_success_carries_no_exit_code(self):
        problems = self.changed(lambda m: self.entry(m, 'handshake', 'client', 'aioquic').update(exit_code=127))
        self.assertEqual(["matrix[0]: unknown key 'exit_code'"], problems)

    def test_unsupported_where_success_is_required(self):
        def require_v2(m):
            entry = self.entry(m, 'v2', 'client', 'aioquic')
            for key in release.UNSUPPORTED_KEYS:
                entry.pop(key)
            entry['expect'] = 'succeeded'
        self.assertEqual(["quic-interop/results/valid.json run 'aioquic_client': v2 as client against aioquic was"
                          ' unsupported (exit 127), but the matrix requires it to succeed'],
                         self.changed(require_v2))

    def test_unsupported_result_outside_the_matrix(self):
        self.assertEqual(["quic-interop/results/valid.json run 'aioquic_server': v2 as server against aioquic was"
                          ' unsupported (exit 127) without an expected-unsupported matrix entry'],
                         self.changed(lambda m: m['matrix'].remove(self.entry(m, 'v2', 'server', 'aioquic'))))

    def test_extra_successes_outside_the_matrix_are_allowed(self):
        self.assertEqual([], self.changed(lambda m: m['matrix'].remove(self.entry(m, 'transfer', 'client',
                                                                                  'aioquic'))))

    def test_failure_outside_the_matrix(self):
        def add_failure(m):
            document = fixture('results-valid.json')
            document['runs'][0]['results'].append({'abbr': 'M', 'name': 'multiplexing', 'result': 'failed'})
            self.bind(m, 'extra-failure', document)
        self.assertEqual(["quic-interop/results/scratch-extra-failure.json run 'aioquic_client': multiplexing as"
                          ' client against aioquic failed and is not in the matrix'], self.changed(add_failure))

    def test_required_success_failed(self):
        def fail_handshake(m):
            document = fixture('results-valid.json')
            document['runs'][3]['results'][0]['result'] = 'failed'
            document['passed_test_role_pairs'] = 5
            self.bind(m, 'handshake-failed', document)
        self.assertEqual(["quic-interop/results/scratch-handshake-failed.json run 'quic_go_server': handshake as"
                          ' server against quic-go failed'], self.changed(fail_handshake))

    def test_unexpected_success_of_an_expected_unsupported_case(self):
        def pass_v2(m):
            document = fixture('results-valid.json')
            document['runs'][1]['results'][2]['result'] = 'succeeded'
            document['passed_test_role_pairs'] = 7
            self.bind(m, 'v2-passed', document)
        self.assertEqual(["quic-interop/results/scratch-v2-passed.json run 'aioquic_server': v2 as server against"
                          ' aioquic succeeded, but the matrix expects unsupported; update the matrix and the'
                          ' coverage ledger'], self.changed(pass_v2))

    def test_a_failed_repeat_is_not_hidden_by_a_passing_one(self):
        def repeat(m):
            document = fixture('results-valid.json')
            document['runs'][0]['results'][1]['result'] = 'failed'
            document['passed_test_role_pairs'] = 5
            self.bind(m, 'repeat-failed', document, index=1)
        self.assertEqual(["quic-interop/results/scratch-repeat-failed.json run 'aioquic_client': transfer as client"
                          ' against aioquic failed'], self.changed(repeat))

    def test_result_file_listed_twice(self):
        self.assertEqual(['results[1]: quic-interop/results/valid.json is listed twice'],
                         self.changed(lambda m: m['results'].append(dict(m['results'][0]))))

    def test_duplicate_matrix_entry(self):
        self.assertEqual(['matrix: handshake as client against aioquic is listed twice'],
                         self.changed(lambda m: m['matrix'].append(dict(m['matrix'][0]))))

    def test_malformed_matrix_entries(self):
        cases = {
            'role': ('proxy', "matrix[0]: role 'proxy' is not one of client, server"),
            'expect': ('passed', "matrix[0]: expect 'passed' is not one of succeeded, unsupported"),
            'case': ('Hand Shake', "matrix[0]: case 'Hand Shake' is not a runner test case name"),
        }
        for key, (value, expected) in cases.items():
            with self.subTest(key=key):
                problems = self.changed(lambda m: m['matrix'][0].update({key: value}))
                self.assertEqual(expected, problems[0], problems)

    def test_require_resolved_lists_open_mandatory_and_promised_rows(self):
        self.assertEqual(["unresolved: coverage row 'fixture.reset.reset-stream-at' (promised-optional) is"
                          ' unsupported (issue #116)',
                          "unresolved: coverage row 'fixture.rfc9368.version-following' (MUST) is partial"
                          ' (issue #117)'],
                         self.check(self.valid, require_resolved=True))


class ResultFileTest(unittest.TestCase):
    """The schema-1 result reader, on the committed result file and on broken copies."""

    def setUp(self):
        self.document = fixture('results-valid.json')

    def problems(self, change):
        document = copy.deepcopy(self.document)
        change(document)
        return release.parse_results(document, 'r.json')[1]

    def test_committed_result_file_parses(self):
        parsed, problems = release.parse_results(release.loads(COMMITTED_RESULTS.read_bytes()), 'committed')
        self.assertEqual([], problems)
        self.assertEqual(22, len(parsed.outcomes))
        self.assertEqual({'succeeded'}, {outcome.result for outcome in parsed.outcomes})
        self.assertEqual({'aioquic', 'quic-go'}, {outcome.peer for outcome in parsed.outcomes})
        self.assertEqual(11, sum(1 for outcome in parsed.outcomes if outcome.role == 'client'))
        self.assertEqual(11, sum(1 for outcome in parsed.outcomes if outcome.role == 'server'))
        self.assertEqual('f18f94f04ead7b4f1692e64b6333d1eca160b4b0', parsed.source_commit)
        self.assertIn(release.Outcome('zerortt', 'server', 'aioquic', 'succeeded', "committed run 'aioquic_server'"),
                      parsed.outcomes)

    def test_valid_fixture_parses(self):
        parsed, problems = release.parse_results(self.document, 'r.json')
        self.assertEqual([], problems)
        self.assertEqual(8, len(parsed.outcomes))

    def test_schema_must_be_the_integer_one(self):
        for bad in ('1', 2, True, None):
            with self.subTest(schema=bad):
                self.assertEqual(['r.json: schema must be 1, not %r' % (bad,)],
                                 self.problems(lambda d: d.update(schema=bad)))

    def test_required_identities(self):
        self.assertEqual(["r.json: image_digest 'sha256:12' is not sha256:[0-9a-f]{64}"],
                         self.problems(lambda d: d.update(image_digest='sha256:12')))
        self.assertEqual(['r.json: source_commit None is not [0-9a-f]{40}'],
                         self.problems(lambda d: d.pop('source_commit')))

    def test_simulator_and_peer_images_are_required(self):
        self.assertEqual(["r.json: peer_images has no 'simulator' image"],
                         self.problems(lambda d: d['peer_images'].pop('simulator')))
        self.assertEqual(["r.json run 'quic_go_client': peer 'quic-go' has no image in peer_images",
                          "r.json run 'quic_go_server': peer 'quic-go' has no image in peer_images"],
                         self.problems(lambda d: d['peer_images'].pop('quic-go')))
        self.assertEqual(["r.json: peer_images 'quic-go': 'q:latest' is not pinned by digest (name@sha256:...)"],
                         self.problems(lambda d: d['peer_images'].update({'quic-go': 'q:latest'})))

    def test_runs_name_one_endpoint_per_side(self):
        self.assertEqual(["r.json run 'aioquic_client': exactly one of server 'aioquic' and client 'aioquic' must be"
                          " 'microproxy'"], self.problems(lambda d: d['runs'][0].update(clients=['aioquic'])))
        self.assertEqual(["r.json run 'aioquic_client': servers and clients must each list one implementation"],
                         self.problems(lambda d: d['runs'][0].update(servers=['aioquic', 'quic-go'])))

    def test_result_values(self):
        self.assertEqual(["r.json run 'aioquic_client': handshake result 'passed' is not one of succeeded, failed,"
                          ' unsupported'],
                         self.problems(lambda d: d['runs'][0]['results'][0].update(result='passed')))
        self.assertEqual(["r.json run 'aioquic_client': handshake is recorded twice"],
                         self.problems(lambda d: d['runs'][0]['results'].append(dict(d['runs'][0]['results'][0]))))

    def test_passed_count_must_match(self):
        self.assertEqual(['r.json: passed_test_role_pairs 7 is not the 6 succeeded result(s) in runs'],
                         self.problems(lambda d: d.update(passed_test_role_pairs=7)))
        self.assertEqual([], self.problems(lambda d: d.pop('passed_test_role_pairs')))

    def test_not_an_object(self):
        self.assertEqual(['r.json: a result file must be a JSON object'], release.parse_results([], 'r.json')[1])


class CheckoutDriftTest(unittest.TestCase):
    """The checkout must hold the tested sources; each test gets its own repository."""

    def setUp(self):
        self.repo = FixtureRepo()
        self.addCleanup(self.repo.close)
        self.manifest = fixture('manifest-valid.json')

    def drift(self):
        problems = release.check(self.manifest, self.repo.root)
        self.assertEqual(1, len(problems), problems)
        self.assertTrue(problems[0].startswith('source drift: the checkout differs from source_commit %s in'
                                               % self.repo.commit), problems)
        return problems[0]

    def test_edited_source_is_drift(self):
        path = 'quic/src/main/java/fixture/quic/Endpoint.java'
        text = (self.repo.root / path).read_text(encoding='utf-8')
        (self.repo.root / path).write_text(text.replace('return 1;', 'return 0;'), encoding='utf-8')
        self.assertIn('in 1 file(s) under source_paths (%s)' % path, self.drift())

    def test_untracked_source_is_drift(self):
        self.repo.write('quic-interop/src/main/java/fixture/interop/Extra.java', 'class Extra {}\n')
        self.assertIn('(quic-interop/src/main/java/fixture/interop/Extra.java)', self.drift())

    def test_deleted_source_is_drift(self):
        (self.repo.root / 'quic-interop/Dockerfile').unlink()
        self.assertIn('(quic-interop/Dockerfile)', self.drift())

    def test_ignored_and_unrelated_files_are_not_drift(self):
        self.repo.write('.gitignore', 'target/\n')
        self.repo.write('quic/src/main/target/Generated.class', 'x')
        self.repo.write('docs/notes.md', 'outside the source paths\n')
        self.repo.write('quic/src/test/java/fixture/quic/MoreTest.java', 'class MoreTest {}\n')
        self.assertEqual([], release.check(self.manifest, self.repo.root))

    def test_digest_is_content_and_path_only(self):
        files = release.commit_files(self.repo.root, self.repo.commit, self.manifest['source_paths'])
        self.assertEqual(self.manifest['source_sha256'], release.source_digest(files))
        self.assertEqual(files, release.checkout_files(self.repo.root, self.manifest['source_paths']))
        self.assertEqual(sha256(b"# Stands in for the interop image's Dockerfile.\nFROM scratch\n"),
                         files['quic-interop/Dockerfile'])


class CommandTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.repo = FixtureRepo()

    @classmethod
    def tearDownClass(cls):
        cls.repo.close()

    def run_main(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = release.main(['--root', str(self.repo.root), *argv])
        return rc, out.getvalue()

    def test_valid_manifest_exits_zero(self):
        rc, out = self.run_main('--manifest', str(FIXTURES / 'manifest-valid.json'))
        self.assertEqual(0, rc, out)
        self.assertEqual('quic release: 8 required result(s) (6 succeeded, 2 expected unsupported), 8 recorded'
                         ' result(s), 0 problem(s)\n', out)

    def test_every_negative_manifest_exits_one(self):
        for path in sorted(FIXTURES.glob('manifest-*.json')):
            if path.name == 'manifest-valid.json':
                continue
            with self.subTest(fixture=path.name):
                rc, out = self.run_main('--manifest', str(path))
                self.assertEqual(1, rc, out)
                self.assertIn(', 1 problem(s)\n', out)
                self.assertTrue(out.startswith('%s: ' % path), out)

    def test_require_resolved_exits_one(self):
        rc, out = self.run_main('--manifest', str(FIXTURES / 'manifest-valid.json'), '--require-resolved')
        self.assertEqual(1, rc, out)
        self.assertIn(', 2 problem(s)\n', out)

    def test_unreadable_manifest_exits_one(self):
        with tempfile.TemporaryDirectory() as directory:
            broken = Path(directory) / 'manifest.json'
            broken.write_text('{"schema": "microproxy.quic-release/1", "schema": "x"}')
            rc, out = self.run_main('--manifest', str(broken))
            self.assertEqual(1, rc)
            self.assertIn("duplicate key 'schema'", out)
            rc, out = self.run_main('--manifest', str(Path(directory) / 'absent.json'))
            self.assertEqual(1, rc)
            self.assertIn('quic release: unreadable manifest', out)

    def test_root_outside_git_reports_one_problem(self):
        with tempfile.TemporaryDirectory() as directory:
            for name in ('quic-interop/coverage.json', *RESULT_FILES.values()):
                target = Path(directory) / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(self.repo.root / name, target)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = release.main(['--root', directory, '--manifest', str(FIXTURES / 'manifest-valid.json')])
            self.assertEqual(1, rc)
            self.assertIn('is not a commit in', out.getvalue())


if __name__ == '__main__':
    unittest.main()
