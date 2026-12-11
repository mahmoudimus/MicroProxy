"""Tests for the QUIC coverage ledger validator (check_quic_coverage.py).

The fixtures in fixtures/quic-coverage/ are a valid ledger and one copy of it per rule, each
broken in exactly one place; every negative fixture must fail with that rule's message and no
other. Their references name the validator and these tests, so they do not move with the QUIC
sources. The committed ledger, quic-interop/coverage.json, is checked as well.
"""
from __future__ import annotations

import contextlib
import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_quic_coverage as coverage  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / 'fixtures' / 'quic-coverage'
CHECKER = 'scripts/security/check_quic_coverage.py'
TESTS = 'scripts/security/test_quic_coverage.py'


def sources() -> coverage.Sources:
    return coverage.Sources(ROOT, coverage.tracked_files(ROOT))


def fixture(name: str):
    return coverage.load(FIXTURES / name)


class CoverageFixtureTest(unittest.TestCase):
    sources: coverage.Sources

    @classmethod
    def setUpClass(cls):
        cls.sources = sources()

    def problems(self, document):
        return coverage.validate(document, self.sources)

    def assertSingleProblem(self, name, expected):
        problems = self.problems(fixture(name))
        self.assertEqual([expected], problems, name)

    def test_valid_fixture_passes(self):
        self.assertEqual([], self.problems(fixture('valid.json')))

    def test_missing_status_fails(self):
        self.assertSingleProblem('missing-status.json', "row 'fixture.rfc9000.supported': missing 'status'")

    def test_supported_without_test_fails(self):
        self.assertSingleProblem('supported-without-test.json',
                                 "row 'fixture.rfc9000.supported': a supported row needs at least one test")

    def test_unsupported_must_without_issue_fails(self):
        self.assertSingleProblem('unsupported-must-without-issue.json',
                                 "row 'fixture.rfc9000.may-absent': status unsupported at requirement_level MUST"
                                 " needs an issue that owns the gap")

    def test_dangling_file_fails(self):
        self.assertSingleProblem(
            'dangling-file.json',
            "row 'fixture.rfc9000.supported': tests reference"
            " 'scripts/security/test_quic_coverage_missing.py#test_valid_fixture_passes':"
            " scripts/security/test_quic_coverage_missing.py is not a file tracked by git")

    def test_dangling_symbol_fails(self):
        self.assertSingleProblem(
            'dangling-symbol.json',
            "row 'fixture.rfc9368.partial': implementation reference"
            " 'scripts/security/check_quic_coverage.py#followVersionNowhere': 'followVersionNowhere'"
            " does not occur in scripts/security/check_quic_coverage.py")

    def test_duplicate_id_fails(self):
        self.assertSingleProblem('duplicate-id.json', "row 'fixture.rfc9000.supported': duplicate id (also rows[3])")

    def test_unknown_enum_value_fails(self):
        self.assertSingleProblem('unknown-enum.json',
                                 "row 'fixture.rfc9369.unverified': status 'done' is not one of"
                                 " supported, partial, unsupported, unverified")

    def test_unsorted_rows_fail(self):
        self.assertSingleProblem('unsorted.json',
                                 "row 'fixture.out-of-baseline.absent': rows are not sorted by id"
                                 " ('fixture.rfc9000.may-absent' comes before it)")

    def test_every_fixture_is_exercised(self):
        named = {'valid.json', 'missing-status.json', 'supported-without-test.json',
                 'unsupported-must-without-issue.json', 'dangling-file.json', 'dangling-symbol.json',
                 'duplicate-id.json', 'unknown-enum.json', 'unsorted.json'}
        self.assertEqual(named, {path.name for path in FIXTURES.glob('*.json')})


class CoverageRuleTest(unittest.TestCase):
    """Rules beyond the fixture set, each on a copy of the valid fixture changed in one place."""

    sources: coverage.Sources

    @classmethod
    def setUpClass(cls):
        cls.sources = sources()
        cls.valid = fixture('valid.json')

    def changed(self, change):
        document = copy.deepcopy(self.valid)
        change(document)
        return coverage.validate(document, self.sources)

    def row(self, document, rid):
        return next(row for row in document['rows'] if row['id'] == rid)

    def test_wrong_schema(self):
        problems = self.changed(lambda d: d.update(schema='microproxy.quic-coverage/2'))
        self.assertEqual(["schema must be 'microproxy.quic-coverage/1', not 'microproxy.quic-coverage/2'"], problems)

    def test_not_an_object(self):
        self.assertEqual(['the ledger must be a JSON object'], coverage.validate([], self.sources))

    def test_empty_rows(self):
        self.assertEqual(['rows must be a non-empty list'], self.changed(lambda d: d.update(rows=[])))

    def test_unknown_keys(self):
        problems = self.changed(lambda d: (d.update(extra=1), self.row(d, 'fixture.rfc9000.supported')
                                           .update(owner='x')))
        self.assertEqual(["unknown top-level key 'extra'", "row 'fixture.rfc9000.supported': unknown key 'owner'"],
                         problems)

    def test_each_missing_key_is_named(self):
        for key in coverage.ROW_KEYS:
            if key == 'id':
                continue
            with self.subTest(key=key):
                problems = self.changed(lambda d: self.row(d, 'fixture.rfc9368.partial').pop(key))
                self.assertIn("row 'fixture.rfc9368.partial': missing %r" % key, problems)

    def test_missing_id_uses_the_position(self):
        problems = self.changed(lambda d: d['rows'][0].pop('id'))
        self.assertEqual(["rows[0]: missing 'id'"], problems)

    def test_undotted_or_uppercase_id(self):
        for bad in ('rfc9000', 'RFC9000.retry', 'rfc9000..retry', 'rfc9000.retry.', 'rfc 9000.retry'):
            with self.subTest(id=bad):
                problems = self.changed(lambda d: d['rows'][0].update(id=bad))
                self.assertTrue(any('is not dotted lowercase words' in p for p in problems), problems)

    def test_unknown_standard_role_and_level(self):
        for field, value in (('standard', 'RFC9114'), ('role', 'proxy'), ('requirement_level', 'MUST NOT'),
                             ('standard', None)):
            with self.subTest(field=field, value=value):
                problems = self.changed(lambda d: self.row(d, 'fixture.rfc9369.unverified').update({field: value}))
                self.assertEqual(["row 'fixture.rfc9369.unverified': %s %r is not one of %s"
                                  % (field, value, ', '.join({'standard': coverage.STANDARDS, 'role': coverage.ROLES,
                                                              'requirement_level': coverage.REQUIREMENT_LEVELS}[field]))],
                                 problems)

    def test_out_of_baseline_standard_needs_out_of_baseline_level(self):
        problems = self.changed(lambda d: self.row(d, 'fixture.out-of-baseline.absent').update(requirement_level='MAY'))
        self.assertEqual(["row 'fixture.out-of-baseline.absent': an out-of-baseline standard has requirement_level"
                          " out-of-baseline, not 'MAY'"], problems)

    def test_partial_promised_optional_without_issue(self):
        problems = self.changed(lambda d: self.row(d, 'fixture.draft.promised-gap').update(issue=None))
        self.assertEqual(["row 'fixture.draft.promised-gap': status unsupported at requirement_level"
                          " promised-optional needs an issue that owns the gap"], problems)

    def test_unverified_and_partial_must_need_issue(self):
        for status in ('partial', 'unverified', 'unsupported'):
            with self.subTest(status=status):
                problems = self.changed(lambda d: self.row(d, 'fixture.rfc9368.partial').update(status=status,
                                                                                                 issue=None))
                self.assertEqual(["row 'fixture.rfc9368.partial': status %s at requirement_level MUST needs an issue"
                                  " that owns the gap"
                                  % status], problems)

    def test_supported_must_needs_no_issue_but_bad_issue_values_fail(self):
        self.assertEqual([], self.changed(lambda d: self.row(d, 'fixture.rfc9000.supported').update(issue=12)))
        for bad in (0, -3, '116', True, 1.5):
            with self.subTest(issue=bad):
                problems = self.changed(lambda d: self.row(d, 'fixture.rfc9369.unverified').update(issue=bad))
                self.assertEqual(["row 'fixture.rfc9369.unverified': issue %r must be a positive issue number or null"
                                  % (bad,)], problems)

    def test_supported_needs_an_implementation(self):
        problems = self.changed(lambda d: self.row(d, 'fixture.rfc9000.supported').update(implementation=[]))
        self.assertEqual(["row 'fixture.rfc9000.supported': a supported row needs at least one implementation"
                          " reference"], problems)

    def test_malformed_references(self):
        cases = {
            'not-a-list': 'tests must be a list of "path#Name" strings',
            ('no-hash.py',): "tests reference 'no-hash.py' is not \"path#Name\"",
            ('a#b#c',): "tests reference 'a#b#c' is not \"path#Name\"",
            ('/etc/passwd#root',): "tests reference '/etc/passwd#root': path is not a normalized"
                                   " repository-relative path",
            ('scripts/../README.md#x',): "tests reference 'scripts/../README.md#x': path is not a normalized"
                                         " repository-relative path",
            ('./README.md#x',): "tests reference './README.md#x': path is not a normalized"
                                " repository-relative path",
            (TESTS + '#test-name',): "tests reference '%s#test-name': 'test-name' is not a symbol or method name"
                                     % TESTS,
            (TESTS + '#',): "tests reference '%s#': '' is not a symbol or method name" % TESTS,
            (TESTS + '#test_valid_fixture_passes', TESTS + '#test_valid_fixture_passes'):
                "tests reference '%s#test_valid_fixture_passes' is listed twice" % TESTS,
        }
        for value, message in cases.items():
            with self.subTest(value=value):
                problems = self.changed(lambda d: self.row(d, 'fixture.rfc9000.supported')
                                        .update(tests=list(value) if isinstance(value, tuple) else value))
                self.assertIn("row 'fixture.rfc9000.supported': " + message, problems)

    def test_untracked_file_on_disk_is_dangling(self):
        with tempfile.NamedTemporaryFile('w', suffix='.py', dir=ROOT / 'scripts' / 'security') as scratch:
            scratch.write('def test_valid_fixture_passes(): pass\n')
            scratch.flush()
            relative = Path(scratch.name).relative_to(ROOT).as_posix()
            problems = self.changed(lambda d: self.row(d, 'fixture.rfc9000.supported')
                                    .update(tests=[relative + '#test_valid_fixture_passes']))
        self.assertEqual(["row 'fixture.rfc9000.supported': tests reference '%s#test_valid_fixture_passes': %s is not"
                          " a file tracked by git" % (relative, relative)], problems)

    def test_names_match_whole_words_only(self):
        # "validat" is a prefix of "validate" and must not count as an occurrence
        problems = self.changed(lambda d: self.row(d, 'fixture.rfc9000.supported')
                                .update(implementation=[CHECKER + '#validat']))
        self.assertEqual(["row 'fixture.rfc9000.supported': implementation reference '%s#validat': 'validat' does"
                          " not occur in %s" % (CHECKER, CHECKER)], problems)

    def test_section_and_notes_types(self):
        problems = self.changed(lambda d: self.row(d, 'fixture.rfc9000.supported')
                                .update(standard_section=' ', notes=None))
        self.assertEqual(["row 'fixture.rfc9000.supported': standard_section must be a non-empty string",
                          "row 'fixture.rfc9000.supported': notes must be a string"], problems)

    def test_row_not_an_object(self):
        problems = self.changed(lambda d: d['rows'].append('fixture.z'))
        self.assertEqual(['rows[6]: a row must be an object'], problems)

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate key 'status'"):
            json.loads('{"status": "supported", "status": "partial"}', object_pairs_hook=coverage._unique_keys)


class CoverageCommandTest(unittest.TestCase):
    def run_main(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = coverage.main(['--root', str(ROOT), *argv])
        return rc, out.getvalue()

    def test_committed_ledger_passes(self):
        rc, out = self.run_main()
        self.assertEqual(0, rc, out)
        self.assertRegex(out, r'quic coverage: \d+ row\(s\) .*, 0 problem\(s\)\n$')

    def test_valid_fixture_exits_zero(self):
        rc, out = self.run_main('--coverage', str(FIXTURES / 'valid.json'))
        self.assertEqual(0, rc, out)
        self.assertIn('quic coverage: 6 row(s) (1 supported, 1 partial, 3 unsupported, 1 unverified), 0 problem(s)',
                      out)

    def test_every_negative_fixture_exits_one(self):
        for path in sorted(FIXTURES.glob('*.json')):
            if path.name == 'valid.json':
                continue
            with self.subTest(fixture=path.name):
                rc, out = self.run_main('--coverage', str(path))
                self.assertEqual(1, rc, out)
                self.assertIn(', 1 problem(s)', out)

    def test_unreadable_ledger_exits_one(self):
        with tempfile.TemporaryDirectory() as directory:
            broken = Path(directory) / 'coverage.json'
            broken.write_text('{"schema": "microproxy.quic-coverage/1", "schema": "x", "rows": []}')
            rc, out = self.run_main('--coverage', str(broken))
            self.assertEqual(1, rc)
            self.assertIn("duplicate key 'schema'", out)
            rc, out = self.run_main('--coverage', str(Path(directory) / 'absent.json'))
            self.assertEqual(1, rc)
            self.assertIn('quic coverage: unreadable ledger', out)


if __name__ == '__main__':
    unittest.main()
