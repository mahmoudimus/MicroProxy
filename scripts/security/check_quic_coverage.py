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
  path is a repository-relative Java or Python source file tracked by Git and
  readable in the working tree, and ``Name`` is declared in it (see
  ``java_declarations`` and ``python_declarations``); a name that only occurs in
  a comment, a string literal, a call or a local variable does not count;
- a ``tests`` reference is a test source: a Java file under ``src/test/`` or a
  Python file named ``test_*.py`` or ``*_test.py``;
- a ``supported`` row cites at least one implementation and one test;
- a row that is not ``supported`` and is ``MUST`` or ``promised-optional`` names
  an issue (a positive integer); ``issue`` is otherwise an integer or null;
- ``standard_section`` and ``notes`` are strings, the section non-empty.

Usage: check_quic_coverage.py [--coverage PATH] [--root DIR]
"""
from __future__ import annotations

import argparse
import ast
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


class TrackedFilesError(Exception):
    """Git could not list the tracked files (no Git, or the root is not a checkout)."""


def tracked_files(root: Path) -> set[str]:
    """The paths Git tracks under ``root``, relative to it, with forward slashes."""
    try:
        result = subprocess.run(['git', '-C', str(root), 'ls-files', '-z'],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as error:
        raise TrackedFilesError('cannot run git: %s' % error) from error
    if result.returncode != 0:
        lines = result.stderr.decode('utf-8', 'replace').split('\n')
        detail = ' '.join(line.strip() for line in lines if line.strip()) or 'exit status %d' % result.returncode
        raise TrackedFilesError('git ls-files failed: %s' % detail)
    return {name for name in result.stdout.decode('utf-8').split('\0') if name}


# Java: comments and literals are blanked before scanning, so a name that only appears in a
# javadoc, a comment or a string is not a declaration.
_JAVA_LITERAL = re.compile(r'''
      //[^\n]*                      # line comment
    | /\*.*?\*/                     # block or javadoc comment
    | """.*?(?<!\\)"""              # text block
    | "(?:\\.|[^"\\\n])*"           # string
    | '(?:\\.|[^'\\\n])+'           # char
''', re.S | re.X)
_JAVA_TOKEN = re.compile(r'->|::|[A-Za-z_$][A-Za-z0-9_$]*|[0-9][A-Za-z0-9_.]*|\S')
# Words that can stand before "name(" or "name;" without that being a declaration.
_JAVA_NOT_A_TYPE = frozenset((
    'new', 'return', 'throw', 'throws', 'case', 'default', 'instanceof', 'yield', 'else', 'assert',
    'do', 'extends', 'implements', 'permits', 'import', 'package',
))
_JAVA_TYPE_KEYWORDS = ('class', 'interface', 'enum', 'record')


def _blank(match: re.Match[str]) -> str:
    """A literal or comment with everything but its newlines turned to spaces (lines keep their numbers)."""
    return re.sub(r'[^\n]', ' ', match.group(0))


def _is_name(token: str) -> bool:
    return bool(NAME.fullmatch(token))


def _type_name_at(tokens: list[str], i: int) -> str | None:
    """The name a type declaration at ``tokens[i]`` declares (``class Foo``, ``record Bar(``), or None."""
    word = tokens[i]
    if word not in _JAVA_TYPE_KEYWORDS or (i > 0 and tokens[i - 1] in ('.', '::')):
        return None
    name = tokens[i + 1] if i + 1 < len(tokens) else ''
    if not _is_name(name):
        return None
    # "record" is only a keyword in "record Name(" or "record Name<"; elsewhere it can be a variable.
    if word == 'record' and (i + 2 >= len(tokens) or tokens[i + 2] not in ('(', '<')):
        return None
    return name


def _anonymous_body(tokens: list[str], i: int) -> bool:
    """Whether the ``{`` at ``tokens[i]`` opens an anonymous class: ``new a.B<C>(args) {``."""
    if i < 1 or tokens[i - 1] != ')':
        return False
    depth, j = 0, i - 1
    while j >= 0:
        depth += {')': 1, '(': -1}.get(tokens[j], 0)
        if depth == 0:
            break
        j -= 1
    j -= 1
    if j >= 0 and tokens[j] == '>':              # type arguments, possibly the diamond "<>"
        depth = 0
        while j >= 0:
            depth += {'>': 1, '<': -1}.get(tokens[j], 0)
            if depth == 0:
                break
            j -= 1
        j -= 1
    if j < 0 or not _is_name(tokens[j]):
        return False
    while j >= 2 and tokens[j - 1] == '.' and _is_name(tokens[j - 2]):
        j -= 2
    return j >= 1 and tokens[j - 1] == 'new'


def _type_arguments_before(tokens: list[str], i: int) -> bool:
    """Whether ``tokens[i]``, a ``>``, closes type arguments that are not those of a call
    (``List<String> name``, not ``Foo.<T>name(`` or ``a < b && c > name``)."""
    depth = 0
    for j in range(i, -1, -1):
        token = tokens[j]
        if token == '>':
            depth += 1
        elif token == '<':
            depth -= 1
            if depth == 0:
                return j > 0 and _is_name(tokens[j - 1])
        elif not (_is_name(token) or token in (',', '.', '?', '[', ']', '@')):
            return False
    return False


def _declares_member(tokens: list[str], i: int) -> bool:
    """Whether the name at ``tokens[i]``, directly in a type body, is the name of a method or field
    (``Type name(``, ``Type name =``, ``Type name;``). Constructors share their type's name."""
    after = tokens[i + 1] if i + 1 < len(tokens) else ''
    if after not in ('(', '=', ';', ','):
        return False
    before = tokens[i - 1] if i > 0 else ''
    if _is_name(before):
        return before not in _JAVA_NOT_A_TYPE
    if before == '>':
        return _type_arguments_before(tokens, i - 1)
    return before == ']'


def java_declarations(text: str) -> set[str]:
    """The names a Java source declares: types (at any depth), and the methods, constructors,
    fields and enum constants declared directly in a type body (anonymous classes included).
    Locals, parameters, lambda bodies and calls are not collected; neither is anything in a
    comment or literal. A second field of one declaration (``int a, b;``) is not collected."""
    tokens = _JAVA_TOKEN.findall(_JAVA_LITERAL.sub(_blank, text))
    names: set[str] = set()
    # One entry per open brace: its kind ('type', 'enum' while its constants run, or 'block')
    # and the parenthesis depth it was opened at.
    braces: list[tuple[str, int]] = []
    parens = 0
    header = 0                                   # first token since the last ';', '{' or '}'
    for i, token in enumerate(tokens):
        member = bool(braces) and braces[-1][0] in ('type', 'enum') and braces[-1][1] == parens
        if token == '(':
            parens += 1
        elif token == ')':
            parens = max(0, parens - 1)
        elif token == '{':
            kind = 'type' if _anonymous_body(tokens, i) else 'block'
            if member and braces[-1][0] == 'enum' and _is_name(tokens[header] if header < i else ''):
                kind = 'type'                    # body of an enum constant: "A { ... }"
            for j in range(header, i):
                if _type_name_at(tokens, j):
                    kind = 'enum' if tokens[j] == 'enum' else 'type'
                    break
            braces.append((kind, parens))
            header = i + 1
        elif token == '}':
            if braces:
                braces.pop()
            header = i + 1
        elif token == ';':
            if member and braces[-1][0] == 'enum':
                braces[-1] = ('type', braces[-1][1])  # the enum's constants end at its first ';'
            header = i + 1
        elif token == ',' and member and braces[-1][0] == 'enum':
            header = i + 1                       # each enum constant starts its own header
        name = _type_name_at(tokens, i)
        if name:
            names.add(name)
        elif member and _is_name(token):
            before = tokens[i - 1] if i > 0 else ''
            if braces[-1][0] == 'enum' and before in ('{', ','):
                names.add(token)                 # enum constant
            elif _declares_member(tokens, i):
                names.add(token)
    return names


def python_declarations(text: str) -> set[str]:
    """The names a Python source declares: functions and classes at any depth, and names
    assigned at module or class level. Raises SyntaxError for a file that does not parse."""
    names: set[str] = set()

    def assigned(body: list[ast.stmt]) -> None:
        for statement in body:
            if isinstance(statement, ast.Assign):
                targets = statement.targets
            elif isinstance(statement, ast.AnnAssign):
                targets = [statement.target]
            else:
                continue
            for target in targets:
                for node in ast.walk(target):
                    if isinstance(node, ast.Name):
                        names.add(node.id)

    tree = ast.parse(text)
    assigned(tree.body)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        if isinstance(node, ast.ClassDef):
            assigned(node.body)
    return names


DECLARATIONS: dict[str, Callable[[str], set[str]]] = {'.java': java_declarations, '.py': python_declarations}


def is_test_source(path: str) -> bool:
    """A Java file under a ``src/test/`` tree, or a Python ``test_*.py`` / ``*_test.py`` file."""
    pure = PurePosixPath(path)
    if pure.suffix == '.java':
        return any(pure.parts[k:k + 2] == ('src', 'test') for k in range(len(pure.parts) - 1))
    return pure.suffix == '.py' and (pure.name.startswith('test_') or pure.stem.endswith('_test'))


class Sources:
    """Reads tracked source files once each and lists the names they declare."""

    def __init__(self, root: Path, tracked: set[str]):
        self.root = root
        self.tracked = tracked
        self._declared: dict[str, set[str] | str] = {}

    def declared(self, path: str) -> set[str] | str:
        """The names ``path`` declares, or a message saying why it could not be read or parsed."""
        if path not in self._declared:
            try:
                text = (self.root / path).read_text(encoding='utf-8', errors='replace')
                self._declared[path] = DECLARATIONS[PurePosixPath(path).suffix](text)
            except OSError as error:
                self._declared[path] = 'is tracked by git but cannot be read (%s)' % (error.strerror or error)
            except SyntaxError as error:
                self._declared[path] = 'does not parse (%s, line %s)' % (error.msg, error.lineno)
        return self._declared[path]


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
        if PurePosixPath(path).suffix not in DECLARATIONS:
            problems.append('%s: %s reference %r: %s is not a Java or Python source file' % (where, field, ref, path))
            continue
        if field == 'tests' and not is_test_source(path):
            problems.append('%s: %s reference %r: %s is not a test source (src/test/ for Java, test_*.py for'
                            ' Python)' % (where, field, ref, path))
            continue
        declared = sources.declared(path)
        if isinstance(declared, str):
            problems.append('%s: %s reference %r: %s %s' % (where, field, ref, path, declared))
        elif name not in declared:
            problems.append('%s: %s reference %r: %r is not declared in %s' % (where, field, ref, name, path))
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
    try:
        files = tracked(root)
    except TrackedFilesError as error:
        print('%s: %s' % (root, error))
        print('quic coverage: cannot list the files git tracks')
        return 1
    problems = validate(document, Sources(root, files))
    for problem in problems:
        print('%s: %s' % (path, problem))
    rows = document.get('rows') if isinstance(document, dict) else None
    print('quic coverage: %d row(s) (%s), %d problem(s)'
          % (len(rows) if isinstance(rows, list) else 0, summary(document), len(problems)))
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
