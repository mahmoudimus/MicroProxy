#!/usr/bin/env python3
"""Validate the QUIC coverage ledger (quic-interop/coverage.json).

The ledger lists QUIC requirements from the named baseline standards with the
role they apply to, their requirement level, the code that implements them, the
tests that exercise them, a status and, for gaps, the issue that owns the work.
This gate checks that the evidence each row cites exists; it does not run the
tests or judge whether they prove the requirement.

Rules (each violation is one problem line; any problem exits 1):

- the document is an object with ``schema`` equal to ``microproxy.quic-coverage/1``,
  an optional ``description`` string and a ``rows`` list, with no other keys and
  no duplicate keys anywhere;
- every row has exactly the keys ``id``, ``standard``, ``standard_section``,
  ``role``, ``requirement_level``, ``implementation``, ``tests``, ``status``,
  ``issue`` and ``notes``;
- ``id`` is dotted lowercase (``rfc9000.retry.integrity``), unique, and rows are
  sorted by it;
- ``standard``, ``role``, ``requirement_level`` and ``status`` take only the
  values in the sets below; a row whose standard is ``out-of-baseline`` has the
  requirement level ``out-of-baseline``;
- ``implementation`` and ``tests`` are lists of ``path#Name`` references: the
  path is a repository-relative file tracked by Git and ``Name`` (a symbol or
  test method) occurs in it as a whole word;
- a ``supported`` row cites at least one implementation and one test;
- a row that is not ``supported`` and is ``MUST`` or ``promised-optional`` names
  an issue (a positive integer); ``issue`` is otherwise an integer or null;
- ``standard_section`` and ``notes`` are strings, the section non-empty.

Usage: check_quic_coverage.py [--coverage PATH] [--root DIR]
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_COVERAGE = 'quic-interop/coverage.json'
SCHEMA = 'microproxy.quic-coverage/1'

STANDARDS = (
    'RFC9000', 'RFC9001', 'RFC9002', 'RFC9368', 'RFC9369', 'RFC9221',
    'draft-ietf-quic-reliable-stream-reset-11', 'out-of-baseline',
)
ROLES = ('client', 'server', 'both')
REQUIREMENT_LEVELS = ('MUST', 'SHOULD', 'MAY', 'promised-optional', 'out-of-baseline')
STATUSES = ('supported', 'partial', 'unsupported', 'unverified')
# Levels whose gaps must be owned by an issue: every mandatory requirement and every
# optional feature the project has promised.
OWNED_LEVELS = ('MUST', 'promised-optional')

TOP_KEYS = ('schema', 'description', 'rows')
ROW_KEYS = ('id', 'standard', 'standard_section', 'role', 'requirement_level',
            'implementation', 'tests', 'status', 'issue', 'notes')

ROW_ID = re.compile(r'[a-z0-9][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)+')
NAME = re.compile(r'[A-Za-z_$][A-Za-z0-9_$]*')


class DuplicateKey(ValueError):
    pass


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKey('duplicate key %r' % key)
        result[key] = value
    return result


def load(path: Path) -> Any:
    """Parse a ledger file, rejecting duplicate keys (json would keep the last silently)."""
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=_unique_keys)


def tracked_files(root: Path) -> set[str]:
    """The paths Git tracks under ``root``, relative to it, with forward slashes."""
    out = subprocess.run(['git', '-C', str(root), 'ls-files', '-z'], check=True,
                         stdout=subprocess.PIPE).stdout
    return {name for name in out.decode('utf-8').split('\0') if name}


class Sources:
    """Reads the text of tracked files once each, for the name-occurrence checks."""

    def __init__(self, root: Path, tracked: set[str]):
        self.root = root
        self.tracked = tracked
        self._text: dict[str, str] = {}

    def text(self, path: str) -> str:
        if path not in self._text:
            self._text[path] = (self.root / path).read_text(encoding='utf-8', errors='replace')
        return self._text[path]


def _enum(problems: list[str], where: str, field: str, value: Any, allowed: tuple[str, ...]) -> bool:
    if not isinstance(value, str) or value not in allowed:
        problems.append('%s: %s %r is not one of %s' % (where, field, value, ', '.join(allowed)))
        return False
    return True


def _references(problems: list[str], where: str, field: str, value: Any, sources: Sources) -> int:
    """Check a list of ``path#Name`` references; returns how many there are."""
    if not isinstance(value, list):
        problems.append('%s: %s must be a list of "path#Name" strings' % (where, field))
        return 0
    seen = set()
    for ref in value:
        if not isinstance(ref, str) or ref.count('#') != 1:
            problems.append('%s: %s reference %r is not "path#Name"' % (where, field, ref))
            continue
        if ref in seen:
            problems.append('%s: %s reference %r is listed twice' % (where, field, ref))
            continue
        seen.add(ref)
        path, name = ref.split('#')
        pure = PurePosixPath(path)
        if not path or pure.is_absolute() or '..' in pure.parts or '\\' in path or str(pure) != path:
            problems.append('%s: %s reference %r: path is not a normalized repository-relative path'
                            % (where, field, ref))
            continue
        if not NAME.fullmatch(name):
            problems.append('%s: %s reference %r: %r is not a symbol or method name' % (where, field, ref, name))
            continue
        if path not in sources.tracked:
            problems.append('%s: %s reference %r: %s is not a file tracked by git' % (where, field, ref, path))
            continue
        if not re.search(r'(?<![A-Za-z0-9_$])' + re.escape(name) + r'(?![A-Za-z0-9_$])', sources.text(path)):
            problems.append('%s: %s reference %r: %r does not occur in %s' % (where, field, ref, name, path))
    return len(seen)


def check_row(index: int, row: Any, sources: Sources) -> list[str]:
    """The problems of one row (``index`` is its position, for rows without a usable id)."""
    if not isinstance(row, dict):
        return ['rows[%d]: a row must be an object' % index]
    rid = row.get('id')
    where = 'row %r' % rid if isinstance(rid, str) else 'rows[%d]' % index
    problems = []
    for key in ROW_KEYS:
        if key not in row:
            problems.append('%s: missing %r' % (where, key))
    for key in sorted(set(row) - set(ROW_KEYS)):
        problems.append('%s: unknown key %r' % (where, key))

    if 'id' in row and (not isinstance(rid, str) or not ROW_ID.fullmatch(rid)):
        problems.append('%s: id %r is not dotted lowercase words (for example rfc9000.retry.integrity)'
                        % (where, rid))
    standard_ok = 'standard' in row and _enum(problems, where, 'standard', row['standard'], STANDARDS)
    if 'role' in row:
        _enum(problems, where, 'role', row['role'], ROLES)
    level_ok = ('requirement_level' in row
                and _enum(problems, where, 'requirement_level', row['requirement_level'], REQUIREMENT_LEVELS))
    status_ok = 'status' in row and _enum(problems, where, 'status', row['status'], STATUSES)
    if 'standard_section' in row and (not isinstance(row['standard_section'], str)
                                      or not row['standard_section'].strip()):
        problems.append('%s: standard_section must be a non-empty string' % where)
    if 'notes' in row and not isinstance(row['notes'], str):
        problems.append('%s: notes must be a string' % where)
    if standard_ok and level_ok and row['standard'] == 'out-of-baseline' \
            and row['requirement_level'] != 'out-of-baseline':
        problems.append('%s: an out-of-baseline standard has requirement_level out-of-baseline, not %r'
                        % (where, row['requirement_level']))

    implementations = tests = 0
    if 'implementation' in row:
        implementations = _references(problems, where, 'implementation', row['implementation'], sources)
    if 'tests' in row:
        tests = _references(problems, where, 'tests', row['tests'], sources)

    issue = row.get('issue')
    issue_ok = issue is None or (isinstance(issue, int) and not isinstance(issue, bool) and issue > 0)
    if 'issue' in row and not issue_ok:
        problems.append('%s: issue %r must be a positive issue number or null' % (where, issue))
    if status_ok and row['status'] == 'supported':
        if 'implementation' in row and isinstance(row['implementation'], list) and implementations == 0:
            problems.append('%s: a supported row needs at least one implementation reference' % where)
        if 'tests' in row and isinstance(row['tests'], list) and tests == 0:
            problems.append('%s: a supported row needs at least one test' % where)
    if status_ok and level_ok and row['status'] != 'supported' \
            and row['requirement_level'] in OWNED_LEVELS and 'issue' in row and issue is None:
        problems.append('%s: status %s at requirement_level %s needs an issue that owns the gap'
                        % (where, row['status'], row['requirement_level']))
    return problems


def validate(document: Any, sources: Sources) -> list[str]:
    """Every problem with a parsed ledger, in row order; empty when it is valid."""
    if not isinstance(document, dict):
        return ['the ledger must be a JSON object']
    problems = []
    if document.get('schema') != SCHEMA:
        problems.append('schema must be %r, not %r' % (SCHEMA, document.get('schema')))
    for key in sorted(set(document) - set(TOP_KEYS)):
        problems.append('unknown top-level key %r' % key)
    if 'description' in document and not isinstance(document['description'], str):
        problems.append('description must be a string')
    rows = document.get('rows')
    if not isinstance(rows, list) or not rows:
        problems.append('rows must be a non-empty list')
        return problems
    ids: list[str] = []
    first: dict[str, int] = {}
    for index, row in enumerate(rows):
        problems.extend(check_row(index, row, sources))
        rid = row.get('id') if isinstance(row, dict) else None
        if not isinstance(rid, str):
            continue
        if rid in first:
            problems.append('row %r: duplicate id (also rows[%d])' % (rid, first[rid]))
        else:
            first[rid] = index
        if ids and rid < ids[-1]:
            problems.append('row %r: rows are not sorted by id (%r comes before it)' % (rid, ids[-1]))
        ids.append(rid)
    return problems


def summary(document: Any) -> str:
    rows = document.get('rows') if isinstance(document, dict) else None
    rows = [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []
    counts = {status: sum(1 for row in rows if row.get('status') == status) for status in STATUSES}
    return ', '.join('%d %s' % (counts[status], status) for status in STATUSES)


def main(argv: list[str] | None = None, tracked: Callable[[Path], set[str]] = tracked_files) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--root', type=Path, default=ROOT, help='repository root (default: this checkout)')
    parser.add_argument('--coverage', type=Path, help='ledger to check (default: <root>/%s)' % DEFAULT_COVERAGE)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    path = args.coverage or root / DEFAULT_COVERAGE
    try:
        document = load(path)
    except (OSError, ValueError) as error:
        print('%s: %s' % (path, error))
        print('quic coverage: unreadable ledger')
        return 1
    problems = validate(document, Sources(root, tracked(root)))
    for problem in problems:
        print('%s: %s' % (path, problem))
    rows = document.get('rows') if isinstance(document, dict) else None
    print('quic coverage: %d row(s) (%s), %d problem(s)'
          % (len(rows) if isinstance(rows, list) else 0, summary(document), len(problems)))
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
