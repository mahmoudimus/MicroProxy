#!/usr/bin/env python3
"""Release gate for the QUIC interop endpoint (schema ``microproxy.quic-release/1``).

A release manifest binds one tested source revision to the image built from it, the baseline
standard revisions, the pinned runner and peers, the recorded runner results and the coverage
ledger. This gate checks those bindings against the checkout; it does not run the runner, pull
images or ask a registry what a tag points at.

Manifest keys (all required except ``description``; no other keys, no duplicate keys):

- ``schema``: ``microproxy.quic-release/1``;
- ``source_commit``: the 40-hex commit the image was built from and the results were run on;
- ``source_paths``: repository-relative paths (files or directories) whose content makes up
  the image; together they must cover every path in ``IMAGE_INPUTS``;
- ``source_sha256``: ``source_digest`` of those paths at ``source_commit``;
- ``image``: ``{"reference": ..., "digest": "sha256:<64 hex>"}``;
- ``standards``: exactly the baseline revisions (``BASELINE``);
- ``tools``: ``runner_commit`` (``RUNNER_COMMIT``, the runner ``FUNCTIONAL_CASES`` is taken
  from) and ``simulator`` (an image pinned by digest);
- ``peers``: peer name to image pinned by digest, for every peer the matrix names;
- ``coverage``: ``{"path": ..., "sha256": ...}`` of the coverage ledger, whose path must be
  ``quic-interop/coverage.json``;
- ``results``: a non-empty list of ``{"path": ..., "sha256": ...}`` runner result files in the
  schema-1 format of ``quic-interop/results/`` (see ``parse_results``);
- ``matrix``: the required ``{"case", "role", "peer", "expect"}`` results: every case of
  ``FUNCTIONAL_CASES`` in both roles against every peer of ``peers``, and nothing else. ``role``
  is the endpoint's role (``client`` or ``server``) and ``expect`` is ``succeeded`` or
  ``unsupported``. An ``unsupported`` entry also records ``exit_code`` 127 (the runner
  contract's "test case not supported" exit), the ``issue`` that owns the gap and a ``reason``;
- ``unresolved_issues``: exactly the issues that own a non-``supported`` row of the coverage ledger.

The gate fails (exit 1, one line per problem) when:

- the sources drifted: ``source_sha256`` is not the digest of ``source_paths`` at
  ``source_commit``, or the checkout's copy of those paths (tracked, untracked and ignored
  files alike, since Docker copies ignored files too) differs from ``source_commit``;
- a result file's bytes differ from its recorded sha256, or the file was recorded for another
  source commit (stale), another image digest, another runner or simulator, or another peer image;
- the matrix lacks a functional case in either role against a pinned peer, or names a case
  that is not one, or the manifest pins another runner than the one those cases come from;
- a matrix entry has no recorded result, or any recorded result for it differs from ``expect``:
  a failure is never accepted as unsupported, and a run that exits 127 is never accepted where
  success is required;
- a recorded result outside the matrix failed or was unsupported;
- a peer or tool is missing or not pinned by digest, or a standard revision is missing or wrong;
- the coverage ledger is not ``quic-interop/coverage.json``, fails ``check_quic_coverage.py``,
  differs from its recorded sha256, or its unresolved issues differ from ``unresolved_issues``;
- with ``--require-resolved``: any MUST or promised-optional coverage row is not ``supported``.

Usage: check_quic_release.py --manifest PATH [--root DIR] [--require-resolved]
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_quic_coverage as coverage  # noqa: E402

ROOT = coverage.ROOT
SCHEMA = 'microproxy.quic-release/1'
RESULTS_SCHEMA = 1
IMPLEMENTATION = 'microproxy'
SIMULATOR = 'simulator'
BASELINE = tuple(standard for standard in coverage.STANDARDS if standard != 'out-of-baseline')
ROLES = ('client', 'server')
OUTCOMES = ('succeeded', 'failed', 'unsupported')
# A result file's label for an attempt that did not measure the endpoint pair (another runner on the
# host interfered, say). It carries the runner's own label in ``runner_result`` and its ``cause``, and
# counts as no result at all.
INVALID = 'invalid'
EXPECTATIONS = ('succeeded', 'unsupported')
UNSUPPORTED_EXIT = 127
# What the interop image is built from: quic-interop/Dockerfile, its build-context allowlist
# quic-interop/Dockerfile.dockerignore and every path the Dockerfile copies from that context (the
# Maven project files the build reads and the sources of the modules the endpoint jar contains).
IMAGE_INPUTS = ('pom.xml', 'http2-codec/pom.xml', 'http3-codec/pom.xml', 'http3-codec/src/main',
                'microproxy/pom.xml', 'microproxy-otel/pom.xml', 'microproxy-starlark/pom.xml',
                'quic/pom.xml', 'quic/src/main', 'quic-interop/Dockerfile',
                'quic-interop/Dockerfile.dockerignore', 'quic-interop/pom.xml',
                'quic-interop/run_endpoint.sh', 'quic-interop/src/main', 'zstd-decoder/pom.xml',
                'zstd-encoder/pom.xml')
# The quic-interop-runner commit whose functional test cases (TESTCASES_QUIC in testcases_quic.py;
# not the goodput and crosstraffic measurements) a release matrix must cover. Pinning another
# runner needs this list checked against it, so the gate rejects any other runner_commit.
RUNNER_COMMIT = '1458e18e271c55dae8acc972ee54714296b60c8f'
FUNCTIONAL_CASES = ('handshake', 'transfer', 'longrtt', 'chacha20', 'multiplexing', 'retry', 'resumption',
                    'zerortt', 'http3', 'blackhole', 'keyupdate', 'ecn', 'amplificationlimit', 'handshakeloss',
                    'transferloss', 'handshakecorruption', 'transfercorruption', 'ipv6', 'v2', 'rebind-port',
                    'rebind-addr', 'connectionmigration')

TOP_KEYS = ('schema', 'description', 'source_commit', 'source_paths', 'source_sha256', 'image',
            'standards', 'tools', 'peers', 'coverage', 'results', 'matrix', 'unresolved_issues')
OPTIONAL_TOP_KEYS = ('description',)
IMAGE_KEYS = ('reference', 'digest')
TOOL_KEYS = ('runner_commit', SIMULATOR)
FILE_KEYS = ('path', 'sha256')
ENTRY_KEYS = ('case', 'role', 'peer', 'expect')
UNSUPPORTED_KEYS = ('exit_code', 'issue', 'reason')

COMMIT = re.compile(r'[0-9a-f]{40}')
SHA256 = re.compile(r'[0-9a-f]{64}')
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
PINNED = re.compile(r'[^\s@]+@sha256:[0-9a-f]{64}')
CASE = re.compile(r'[a-z0-9][a-z0-9-]*')
PEER = re.compile(r'[a-z0-9][a-z0-9._-]*')
# An unsupported_endpoint_cases entry: a case name, optionally limited to one endpoint role with
# " as client" or " as server", optionally followed by its reason in parentheses.
DECLARED = re.compile(r'(?P<case>[a-z0-9][a-z0-9-]*)(?: as (?P<role>client|server))?(?: \(.*\S.*\))?')
DECLARED_FORM = '"<case>[ as <role>][ (<reason>)]"'
MAX_LISTED = 10


class GitError(Exception):
    """A git command could not run or failed."""


def _git(root: Path, *args: str, stdin: bytes | None = None) -> bytes:
    try:
        result = subprocess.run(['git', '-C', str(root), *args], input=stdin,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as error:
        raise GitError('cannot run git: %s' % error) from error
    if result.returncode != 0:
        lines = result.stderr.decode('utf-8', 'replace').split('\n')
        detail = ' '.join(line.strip() for line in lines if line.strip()) or 'exit status %d' % result.returncode
        raise GitError('git %s failed: %s' % (args[0], detail))
    return result.stdout


def loads(data: bytes) -> Any:
    """Parse JSON bytes, rejecting duplicate keys (json would keep the last silently)."""
    return json.loads(data.decode('utf-8'), object_pairs_hook=coverage._unique_keys)


def _covered(path: str, prefixes: list[str]) -> bool:
    return any(path == prefix or path.startswith(prefix + '/') for prefix in prefixes)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def commit_exists(root: Path, commit: str) -> bool:
    try:
        _git(root, 'cat-file', '-e', commit + '^{commit}')
    except GitError:
        return False
    return True


def commit_files(root: Path, commit: str, prefixes: list[str]) -> dict[str, str]:
    """The sha256 of the content of every file under ``prefixes`` at ``commit``, by path.
    A symbolic link's content is its target, as Git stores it."""
    listing = _git(root, 'ls-tree', '-r', '-z', '--full-tree', commit)
    blobs: list[tuple[str, str]] = []
    for entry in listing.split(b'\0'):
        if not entry:
            continue
        meta, _, name = entry.partition(b'\t')
        path = name.decode('utf-8', 'surrogateescape')
        if not _covered(path, prefixes):
            continue
        _mode, kind, oid = meta.decode('ascii').split(' ')
        if kind != 'blob':
            raise GitError('%s at %s is a %s, not a file' % (path, commit, kind))
        blobs.append((path, oid))
    if not blobs:
        return {}
    output = _git(root, 'cat-file', '--batch', stdin=''.join(oid + '\n' for _, oid in blobs).encode('ascii'))
    files: dict[str, str] = {}
    offset = 0
    for path, oid in blobs:
        end = output.index(b'\n', offset)
        header = output[offset:end].decode('ascii').split(' ')
        if header[0] != oid or len(header) != 3:
            raise GitError('git cat-file returned %r for %s' % (' '.join(header), path))
        size = int(header[2])
        files[path] = _sha256(output[end + 1:end + 1 + size])
        offset = end + 1 + size + 1
    return files


def checkout_files(root: Path, prefixes: list[str]) -> dict[str, str]:
    """Like ``commit_files``, for the working tree: tracked files that exist and every untracked
    file, ignored or not. Docker reads the directory, not the index, so a file ``.gitignore``
    matches (a keystore, build output) still goes into the image."""
    pathspecs = [':(literal)' + prefix for prefix in prefixes]
    listing = _git(root, 'ls-files', '-z', '--cached', '--others', '--', *pathspecs)
    files: dict[str, str] = {}
    for name in listing.split(b'\0'):
        path = name.decode('utf-8', 'surrogateescape')
        if not path or not _covered(path, prefixes) or path in files:
            continue
        full = root / path
        if full.is_symlink():
            files[path] = _sha256(os.fsencode(os.readlink(full)))
        elif full.is_file():
            files[path] = _sha256(full.read_bytes())
    return files


def source_digest(files: dict[str, str]) -> str:
    """sha256 over ``path NUL sha256(content) LF`` for every file, sorted by path. File modes are
    not part of the digest."""
    digest = hashlib.sha256()
    for path in sorted(files):
        digest.update(path.encode('utf-8', 'surrogateescape') + b'\0' + files[path].encode('ascii') + b'\n')
    return digest.hexdigest()


@dataclass(frozen=True)
class Outcome:
    """One recorded runner result for the endpoint."""
    case: str
    role: str
    peer: str
    result: str
    where: str


@dataclass
class Results:
    """A parsed schema-1 result file."""
    source_commit: Any
    image_digest: Any
    runner_commit: Any
    peer_images: dict[str, Any]
    outcomes: list[Outcome]


def label(case: str, role: str, peer: str) -> str:
    return '%s as %s against %s' % (case, role, peer)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def parse_results(document: Any, name: str) -> tuple[Results, list[str]]:
    """Read a runner result file in the schema-1 format of quic-interop/results/: ``schema`` 1,
    ``source_commit``, ``image_digest``, ``runner_commit``, ``peer_images`` (peer and
    ``simulator`` images pinned by digest) and ``runs``, each with one server, one client (one of
    them ``microproxy``) and ``results`` of ``{"name", "result"}``. A result is ``succeeded``,
    ``failed``, ``unsupported`` or ``invalid``: an attempt that did not measure the pair, with its
    ``cause`` and the runner's own label in ``runner_result``; an invalid attempt is no result. An
    optional ``unsupported_endpoint_cases`` lists the cases the endpoint does not expose (it exits 127
    for them before any peer is involved), each ``"<case>"``, ``"<case> as <role>"`` for one role
    only, either followed by `` (<reason>)``. Each counts as an ``unsupported`` result in its roles
    (every role unless one is named) against every peer of the file's runs, except where a run
    records the case: ``unsupported`` agrees, a recorded ``failed`` stands (the runner did not report
    it unsupported, so it is never taken as such), and ``succeeded`` contradicts the declaration.
    Other keys are allowed. Returns the parsed file and its problems, each prefixed with ``name``."""
    problems: list[str] = []
    parsed = Results(None, None, None, {}, [])
    if not isinstance(document, dict):
        return parsed, ['%s: a result file must be a JSON object' % name]
    if document.get('schema') != RESULTS_SCHEMA or not _is_int(document.get('schema')):
        problems.append('%s: schema must be %d, not %r' % (name, RESULTS_SCHEMA, document.get('schema')))
    for key, pattern in (('source_commit', COMMIT), ('image_digest', DIGEST), ('runner_commit', COMMIT)):
        value = document.get(key)
        if not isinstance(value, str) or not pattern.fullmatch(value):
            problems.append('%s: %s %r is not %s' % (name, key, value, pattern.pattern))
    parsed.source_commit = document.get('source_commit')
    parsed.image_digest = document.get('image_digest')
    parsed.runner_commit = document.get('runner_commit')
    images = document.get('peer_images')
    if not isinstance(images, dict):
        problems.append('%s: peer_images must be an object of images pinned by digest' % name)
        images = {}
    for peer, image in images.items():
        if not isinstance(image, str) or not PINNED.fullmatch(image):
            problems.append('%s: peer_images %r: %r is not pinned by digest (name@sha256:...)' % (name, peer, image))
    parsed.peer_images = images
    if SIMULATOR not in images:
        problems.append('%s: peer_images has no %r image' % (name, SIMULATOR))
    runs = document.get('runs')
    if not isinstance(runs, list) or not runs:
        problems.append('%s: runs must be a non-empty list' % name)
        runs = []
    run_problems: list[str] = []
    for index, run in enumerate(runs):
        run_problems.extend(_parse_run(name, index, run, images, parsed.outcomes))
    problems.extend(run_problems)
    if 'unsupported_endpoint_cases' in document:
        problems.extend(_declared_unsupported(name, document['unsupported_endpoint_cases'], parsed.outcomes))
    passed = document.get('passed_test_role_pairs')
    succeeded = sum(1 for outcome in parsed.outcomes if outcome.result == 'succeeded')
    # The count is only compared when every run could be read; otherwise it would repeat their problem.
    if 'passed_test_role_pairs' in document and not run_problems and (not _is_int(passed) or passed != succeeded):
        problems.append('%s: passed_test_role_pairs %r is not the %d succeeded result(s) in runs'
                        % (name, passed, succeeded))
    return parsed, problems


def _parse_run(name: str, index: int, run: Any, images: dict[str, Any], outcomes: list[Outcome]) -> list[str]:
    if not isinstance(run, dict):
        return ['%s: runs[%d] must be an object' % (name, index)]
    run_name = run.get('name')
    where = '%s run %r' % (name, run_name) if isinstance(run_name, str) else '%s runs[%d]' % (name, index)
    servers, clients = run.get('servers'), run.get('clients')
    if not (isinstance(servers, list) and isinstance(clients, list) and len(servers) == 1 and len(clients) == 1
            and all(isinstance(item, str) for item in servers + clients)):
        return ['%s: servers and clients must each list one implementation' % where]
    server, client = servers[0], clients[0]
    if (server == IMPLEMENTATION) == (client == IMPLEMENTATION):
        return ['%s: exactly one of server %r and client %r must be %r' % (where, server, client, IMPLEMENTATION)]
    role, peer = ('server', client) if server == IMPLEMENTATION else ('client', server)
    problems = []
    if peer not in images:
        problems.append('%s: peer %r has no image in peer_images' % (where, peer))
    results = run.get('results')
    if not isinstance(results, list) or not results:
        return problems + ['%s: results must be a non-empty list' % where]
    seen = set()
    for position, result in enumerate(results):
        case = result.get('name') if isinstance(result, dict) else None
        value = result.get('result') if isinstance(result, dict) else None
        if not isinstance(case, str) or not CASE.fullmatch(case):
            problems.append('%s: results[%d] has no test case name' % (where, position))
            continue
        if value not in OUTCOMES and value != INVALID:
            problems.append('%s: %s result %r is not one of %s' % (where, case, value,
                                                                   ', '.join(OUTCOMES + (INVALID,))))
            continue
        if case in seen:
            problems.append('%s: %s is recorded twice' % (where, case))
            continue
        seen.add(case)
        if value == INVALID:
            cause = result.get('cause')
            if not isinstance(cause, str) or not cause.strip():
                problems.append('%s: invalid %s attempt has no cause' % (where, case))
            if result.get('runner_result') not in OUTCOMES:
                problems.append('%s: invalid %s attempt has runner_result %r, not one of %s'
                                % (where, case, result.get('runner_result'), ', '.join(OUTCOMES)))
            continue
        outcomes.append(Outcome(case, role, peer, value, where))
    return problems


def _declared_unsupported(name: str, declared: Any, outcomes: list[Outcome]) -> list[str]:
    """Add an ``unsupported`` outcome for every ``unsupported_endpoint_cases`` entry in its roles and
    against each peer the runs recorded, where no run recorded that case. A recorded ``failed`` stays
    the only result for its pair; a recorded ``succeeded`` contradicts the declaration (a problem)."""
    where = '%s unsupported_endpoint_cases' % name
    if not isinstance(declared, list):
        return ['%s must be a list of %s strings' % (where, DECLARED_FORM)]
    pairs = sorted({(outcome.role, outcome.peer) for outcome in outcomes})
    recorded = {(outcome.case, outcome.role, outcome.peer): outcome for outcome in outcomes}
    problems: list[str] = []
    seen: set[tuple[str, str]] = set()
    for index, text in enumerate(declared):
        match = DECLARED.fullmatch(text) if isinstance(text, str) else None
        if match is None:
            problems.append('%s[%d]: %r is not %s' % (where, index, text, DECLARED_FORM))
            continue
        case = match.group('case')
        roles = (match.group('role'),) if match.group('role') else ROLES
        if any((case, role) in seen for role in roles):
            problems.append('%s: %s is listed twice' % (where, case if len(roles) > 1 else
                                                        '%s as %s' % (case, roles[0])))
            continue
        seen.update((case, role) for role in roles)
        for role, peer in pairs:
            if role not in roles:
                continue
            run = recorded.get((case, role, peer))
            if run is None:
                outcomes.append(Outcome(case, role, peer, 'unsupported', where))
            elif run.result == 'succeeded':
                problems.append('%s: %s is declared unsupported, but %s records it as %s'
                                % (where, label(case, role, peer), run.where, run.result))
    return problems


def unresolved_coverage(ledger: Any) -> dict[int, list[str]]:
    """Issue number to the ids of the coverage rows it owns that are not supported."""
    owned: dict[int, list[str]] = {}
    rows = ledger.get('rows') if isinstance(ledger, dict) else None
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict) and row.get('status') != 'supported' and _is_int(row.get('issue')):
            owned.setdefault(row['issue'], []).append(str(row.get('id')))
    return owned


class Gate:
    """Checks one manifest against a checkout; ``problems`` collects every failure."""

    def __init__(self, manifest: Any, root: Path, require_resolved: bool = False):
        self.manifest = manifest
        self.root = root
        self.require_resolved = require_resolved
        self.problems: list[str] = []
        self.peers: dict[str, Any] = {}
        self.outcomes: list[Outcome] = []
        self.required = {'succeeded': 0, 'unsupported': 0}

    def problem(self, text: str) -> None:
        self.problems.append(text)

    def run(self) -> list[str]:
        m = self.manifest
        if not isinstance(m, dict):
            self.problem('the manifest must be a JSON object')
            return self.problems
        if m.get('schema') != SCHEMA:
            self.problem('schema must be %r, not %r' % (SCHEMA, m.get('schema')))
        for key in TOP_KEYS:
            if key not in m and key not in OPTIONAL_TOP_KEYS:
                self.problem('missing %r' % key)
        for key in sorted(set(m) - set(TOP_KEYS)):
            self.problem('unknown key %r' % key)
        if 'description' in m and not isinstance(m['description'], str):
            self.problem('description must be a string')
        self.check_standards(m.get('standards'))
        self.check_image(m.get('image'))
        self.check_tools(m.get('tools'))
        self.check_peers(m.get('peers'))
        self.check_sources(m.get('source_commit'), m.get('source_paths'), m.get('source_sha256'))
        unresolved = self.check_coverage(m.get('coverage'), m.get('unresolved_issues'))
        self.check_results(m.get('results'))
        self.check_matrix(m.get('matrix'), unresolved)
        return self.problems

    # standards, image, tools, peers

    def check_standards(self, standards: Any) -> None:
        if not isinstance(standards, list) or not all(isinstance(item, str) for item in standards):
            self.problem('standards must be a list of the baseline revisions (%s)' % ', '.join(BASELINE))
            return
        for standard in standards:
            if standard not in BASELINE:
                self.problem('standards: %r is not a baseline revision (%s)' % (standard, ', '.join(BASELINE)))
        for standard in BASELINE:
            if standard not in standards:
                self.problem('standards: missing %r' % standard)
        if len(set(standards)) != len(standards):
            self.problem('standards: a revision is listed twice')

    def check_image(self, image: Any) -> None:
        if not isinstance(image, dict):
            self.problem('image must be an object with reference and digest')
            return
        self._keys('image', image, IMAGE_KEYS)
        if 'reference' in image and (not isinstance(image['reference'], str) or not image['reference'].strip()):
            self.problem('image: reference must be a non-empty string')
        if 'digest' in image and (not isinstance(image['digest'], str) or not DIGEST.fullmatch(image['digest'])):
            self.problem('image: digest %r is not sha256:<64 hex>' % (image['digest'],))

    def check_tools(self, tools: Any) -> None:
        if not isinstance(tools, dict):
            self.problem('tools must be an object with %s' % ' and '.join(TOOL_KEYS))
            return
        self._keys('tools', tools, TOOL_KEYS)
        commit = tools.get('runner_commit')
        if 'runner_commit' in tools and (not isinstance(commit, str) or not COMMIT.fullmatch(commit)):
            self.problem('tools: runner_commit %r is not a 40-hex commit' % (commit,))
        elif 'runner_commit' in tools and commit != RUNNER_COMMIT:
            self.problem('tools: runner_commit %s is not %s, the runner whose functional cases the gate requires;'
                         ' check FUNCTIONAL_CASES against the new runner before pinning it' % (commit, RUNNER_COMMIT))
        simulator = tools.get(SIMULATOR)
        if SIMULATOR in tools and (not isinstance(simulator, str) or not PINNED.fullmatch(simulator)):
            self.problem('tools: %s %r is not pinned by digest (name@sha256:...)' % (SIMULATOR, simulator))

    def check_peers(self, peers: Any) -> None:
        if not isinstance(peers, dict) or not peers:
            self.problem('peers must be a non-empty object of peer images pinned by digest')
            return
        for peer, image in peers.items():
            if not PEER.fullmatch(peer) or peer in (IMPLEMENTATION, SIMULATOR):
                self.problem('peers: %r is not a peer implementation name' % peer)
            elif not isinstance(image, str) or not PINNED.fullmatch(image):
                self.problem('peers: %r image %r is not pinned by digest (name@sha256:...)' % (peer, image))
            else:
                self.peers[peer] = image

    def _keys(self, where: str, value: dict[str, Any], keys: tuple[str, ...]) -> None:
        for key in keys:
            if key not in value:
                self.problem('%s: missing %r' % (where, key))
        for key in sorted(set(value) - set(keys)):
            self.problem('%s: unknown key %r' % (where, key))

    # sources

    def check_sources(self, commit: Any, paths: Any, recorded: Any) -> None:
        if not isinstance(commit, str) or not COMMIT.fullmatch(commit):
            self.problem('source_commit %r is not a 40-hex commit' % (commit,))
            return
        if not isinstance(recorded, str) or not SHA256.fullmatch(recorded):
            self.problem('source_sha256 %r is not 64 hex' % (recorded,))
            return
        if not isinstance(paths, list) or not paths or not all(isinstance(path, str) for path in paths):
            self.problem('source_paths must be a non-empty list of repository-relative paths')
            return
        bad = [path for path in paths if not _normalized(path)]
        for path in bad:
            self.problem('source_paths: %r is not a normalized repository-relative path' % path)
        if len(set(paths)) != len(paths):
            self.problem('source_paths: a path is listed twice')
        for needed in IMAGE_INPUTS:
            if not _covered(needed, paths):
                self.problem('source_paths does not cover %s, an input of the interop image' % needed)
        if bad:
            return
        if not commit_exists(self.root, commit):
            self.problem('source_commit %s is not a commit in %s (fetch it; a shallow clone lacks it)'
                         % (commit, self.root))
            return
        try:
            at_commit = commit_files(self.root, commit, paths)
            in_checkout = checkout_files(self.root, paths)
        except (GitError, OSError) as error:
            self.problem('source_paths: %s' % error)
            return
        for path in paths:
            if not any(_covered(name, [path]) for name in at_commit):
                self.problem('source_paths: %r matches no file at source_commit %s' % (path, commit))
        digest = source_digest(at_commit)
        if digest != recorded:
            self.problem('source_sha256 %s is not the digest of source_paths at source_commit %s (%s)'
                         % (recorded, commit, digest))
        checkout = source_digest(in_checkout)
        if checkout != digest:
            changed = sorted(path for path in set(at_commit) | set(in_checkout)
                             if at_commit.get(path) != in_checkout.get(path))
            shown = ', '.join(changed[:MAX_LISTED]) + (', ...' if len(changed) > MAX_LISTED else '')
            self.problem('source drift: the checkout differs from source_commit %s in %d file(s) under'
                         ' source_paths (%s); checkout digest %s' % (commit, len(changed), shown, checkout))

    # files bound by sha256

    def read_bound(self, where: str, entry: Any) -> bytes | None:
        """The bytes of a ``{"path", "sha256"}`` entry, or None after reporting why not."""
        if not isinstance(entry, dict):
            self.problem('%s must be an object with path and sha256' % where)
            return None
        before = len(self.problems)
        self._keys(where, entry, FILE_KEYS)
        path, recorded = entry.get('path'), entry.get('sha256')
        if 'path' in entry and (not isinstance(path, str) or not _normalized(path)):
            self.problem('%s: path %r is not a normalized repository-relative path' % (where, path))
        if 'sha256' in entry and (not isinstance(recorded, str) or not SHA256.fullmatch(recorded)):
            self.problem('%s: sha256 %r is not 64 hex' % (where, recorded))
        if len(self.problems) != before:
            return None
        try:
            data = (self.root / path).read_bytes()
        except OSError as error:
            self.problem('%s: cannot read %s (%s)' % (where, path, error.strerror or error))
            return None
        actual = _sha256(data)
        if actual != recorded:
            self.problem('%s: %s has sha256 %s, not the recorded %s' % (where, path, actual, recorded))
        return data

    # coverage

    def check_coverage(self, entry: Any, issues: Any) -> set[int]:
        listed: set[int] = set()
        if not isinstance(issues, list) or not all(_is_int(i) and i > 0 for i in issues):
            self.problem('unresolved_issues must be a list of positive issue numbers')
        else:
            listed = set(issues)
            if len(listed) != len(issues):
                self.problem('unresolved_issues: an issue is listed twice')
        if isinstance(entry, dict) and isinstance(entry.get('path'), str) \
                and entry['path'] != coverage.DEFAULT_COVERAGE:
            self.problem('coverage: path %r is not %s, the ledger a release is held to'
                         % (entry['path'], coverage.DEFAULT_COVERAGE))
            return listed
        data = self.read_bound('coverage', entry)
        if data is None:
            return listed
        path = entry['path']
        try:
            ledger = loads(data)
        except ValueError as error:
            self.problem('coverage: %s: %s' % (path, error))
            return listed
        try:
            sources = coverage.Sources(self.root, coverage.tracked_files(self.root))
        except coverage.TrackedFilesError as error:
            self.problem('coverage: %s' % error)
            return listed
        for text in coverage.validate(ledger, sources):
            self.problem('coverage: %s: %s' % (path, text))
        owned = unresolved_coverage(ledger)
        if isinstance(issues, list):
            for issue in sorted(set(owned) - listed):
                self.problem('unresolved_issues omits #%d, which owns non-supported coverage row(s) %s'
                             % (issue, ', '.join(owned[issue])))
            for issue in sorted(listed - set(owned)):
                self.problem('unresolved_issues lists #%d, but no non-supported coverage row names it' % issue)
        if self.require_resolved:
            rows = ledger.get('rows') if isinstance(ledger, dict) else None
            for row in rows if isinstance(rows, list) else []:
                if isinstance(row, dict) and row.get('status') != 'supported' \
                        and row.get('requirement_level') in coverage.OWNED_LEVELS:
                    self.problem('unresolved: coverage row %r (%s) is %s (issue #%s)'
                                 % (row.get('id'), row.get('requirement_level'), row.get('status'), row.get('issue')))
        return listed

    # results

    def check_results(self, entries: Any) -> None:
        if not isinstance(entries, list) or not entries:
            self.problem('results must be a non-empty list of {"path", "sha256"} result files')
            return
        m = self.manifest
        commit = m.get('source_commit')
        digest = m['image'].get('digest') if isinstance(m.get('image'), dict) else None
        tools = m['tools'] if isinstance(m.get('tools'), dict) else {}
        seen = set()
        for index, entry in enumerate(entries):
            where = 'results[%d]' % index
            data = self.read_bound(where, entry)
            if data is None:
                continue
            path = entry['path']
            if path in seen:
                self.problem('%s: %s is listed twice' % (where, path))
                continue
            seen.add(path)
            try:
                document = loads(data)
            except ValueError as error:
                self.problem('%s: %s' % (path, error))
                continue
            parsed, problems = parse_results(document, path)
            for text in problems:
                self.problem(text)
            self.outcomes.extend(parsed.outcomes)
            if isinstance(commit, str) and parsed.source_commit != commit:
                self.problem('%s: stale result: source_commit %s is not the manifest source_commit %s'
                             % (path, parsed.source_commit, commit))
            if isinstance(digest, str) and parsed.image_digest != digest:
                self.problem('%s: image_digest %s is not the manifest image digest %s'
                             % (path, parsed.image_digest, digest))
            if 'runner_commit' in tools and parsed.runner_commit != tools['runner_commit']:
                self.problem('%s: runner_commit %s is not the manifest runner_commit %s'
                             % (path, parsed.runner_commit, tools['runner_commit']))
            if SIMULATOR in tools and SIMULATOR in parsed.peer_images \
                    and parsed.peer_images[SIMULATOR] != tools[SIMULATOR]:
                self.problem('%s: %s image %s is not the manifest %s'
                             % (path, SIMULATOR, parsed.peer_images[SIMULATOR], tools[SIMULATOR]))
            for peer in sorted({outcome.peer for outcome in parsed.outcomes}):
                if peer not in self.peers:
                    self.problem('%s: peer %r has no pinned image in the manifest peers' % (path, peer))
                elif peer in parsed.peer_images and parsed.peer_images[peer] != self.peers[peer]:
                    self.problem('%s: peer %r image %s is not the manifest %s'
                                 % (path, peer, parsed.peer_images[peer], self.peers[peer]))

    # matrix

    def check_matrix(self, matrix: Any, unresolved: set[int]) -> None:
        if not isinstance(matrix, list) or not matrix:
            self.problem('matrix must be a non-empty list of required results')
            return
        recorded: dict[tuple[str, str, str], list[Outcome]] = {}
        for outcome in self.outcomes:
            recorded.setdefault((outcome.case, outcome.role, outcome.peer), []).append(outcome)
        required: dict[tuple[str, str, str], str] = {}
        for index, entry in enumerate(matrix):
            key = self.matrix_entry(index, entry, unresolved)
            if key is None:
                continue
            if key in required:
                self.problem('matrix: %s is listed twice' % label(*key))
                continue
            required[key] = entry['expect']
            self.required[entry['expect']] += 1
            self.judge(key, entry['expect'], recorded.get(key, []))
        for peer in sorted(self.peers):
            for role in ROLES:
                absent = [case for case in FUNCTIONAL_CASES if (case, role, peer) not in required]
                if absent:
                    self.problem('matrix omits %d of the %d functional case(s) as %s against %s: %s'
                                 % (len(absent), len(FUNCTIONAL_CASES), role, peer, ', '.join(absent)))
        for key, outcomes in recorded.items():
            if key in required:
                continue
            for outcome in outcomes:
                if outcome.result == 'failed':
                    self.problem('%s: %s failed and is not in the matrix' % (outcome.where, label(*key)))
                elif outcome.result == 'unsupported':
                    self.problem('%s: %s was unsupported (exit 127) without an expected-unsupported matrix entry'
                                 % (outcome.where, label(*key)))

    def matrix_entry(self, index: int, entry: Any, unresolved: set[int]) -> tuple[str, str, str] | None:
        """Check one matrix entry; returns its (case, role, peer) when those and ``expect`` are usable,
        so a problem with only ``exit_code``, ``issue`` or ``reason`` still has its results judged."""
        where = 'matrix[%d]' % index
        if not isinstance(entry, dict):
            self.problem('%s must be an object' % where)
            return None
        expect = entry.get('expect')
        keys = ENTRY_KEYS + (UNSUPPORTED_KEYS if expect == 'unsupported' else ())
        self._keys(where, entry, keys)
        case, role, peer = entry.get('case'), entry.get('role'), entry.get('peer')
        usable = True
        if not isinstance(case, str) or not CASE.fullmatch(case):
            usable = False
            if 'case' in entry:
                self.problem('%s: case %r is not a runner test case name' % (where, case))
        elif case not in FUNCTIONAL_CASES:
            usable = False
            self.problem('%s: case %r is not a functional test case of runner %s' % (where, case, RUNNER_COMMIT))
        if role not in ROLES:
            usable = False
            if 'role' in entry:
                self.problem('%s: role %r is not one of %s' % (where, role, ', '.join(ROLES)))
        if expect not in EXPECTATIONS:
            usable = False
            if 'expect' in entry:
                self.problem('%s: expect %r is not one of %s' % (where, expect, ', '.join(EXPECTATIONS)))
        if peer not in self.peers:
            usable = False
            if 'peer' in entry:
                self.problem('%s: peer %r has no pinned image in peers' % (where, peer))
        if expect == 'unsupported':
            code, issue = entry.get('exit_code'), entry.get('issue')
            if 'exit_code' in entry and (code != UNSUPPORTED_EXIT or not _is_int(code)):
                self.problem('%s: exit_code %r: an expected-unsupported case exits %d'
                             % (where, code, UNSUPPORTED_EXIT))
            if 'issue' in entry and not (_is_int(issue) and issue > 0):
                self.problem('%s: issue %r must be a positive issue number' % (where, issue))
            elif 'issue' in entry and issue not in unresolved:
                self.problem('%s: issue #%d is not in unresolved_issues' % (where, issue))
            reason = entry.get('reason')
            if 'reason' in entry and (not isinstance(reason, str) or not reason.strip()):
                self.problem('%s: reason must be a non-empty string' % where)
        return (case, role, peer) if usable else None

    def judge(self, key: tuple[str, str, str], expect: str, outcomes: list[Outcome]) -> None:
        name = label(*key)
        if not outcomes:
            self.problem('missing result: %s (expected %s) is in no bound result file' % (name, expect))
            return
        for outcome in outcomes:
            if outcome.result == expect:
                continue
            if outcome.result == 'failed' and expect == 'unsupported':
                self.problem('%s: %s failed, but the matrix expects unsupported (exit 127); a failure is not'
                             ' unsupported' % (outcome.where, name))
            elif outcome.result == 'unsupported':
                self.problem('%s: %s was unsupported (exit 127), but the matrix requires it to succeed'
                             % (outcome.where, name))
            elif outcome.result == 'failed':
                self.problem('%s: %s failed' % (outcome.where, name))
            else:
                self.problem('%s: %s succeeded, but the matrix expects unsupported; update the matrix and the'
                             ' coverage ledger' % (outcome.where, name))

    def summary(self) -> str:
        return ('quic release: %d required result(s) (%d succeeded, %d expected unsupported), %d recorded'
                ' result(s), %d problem(s)'
                % (sum(self.required.values()), self.required['succeeded'], self.required['unsupported'],
                   len(self.outcomes), len(self.problems)))


def _normalized(path: str) -> bool:
    pure = PurePosixPath(path)
    return bool(path) and not pure.is_absolute() and '..' not in pure.parts and '\\' not in path \
        and str(pure) == path


def check(manifest: Any, root: Path, require_resolved: bool = False) -> list[str]:
    """Every problem with a parsed manifest checked against ``root``; empty when it passes."""
    return Gate(manifest, root, require_resolved).run()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--manifest', type=Path, required=True, help='release manifest to check')
    parser.add_argument('--root', type=Path, default=ROOT, help='repository root (default: this checkout)')
    parser.add_argument('--require-resolved', action='store_true',
                        help='also fail while any MUST or promised-optional coverage row is not supported')
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        manifest = coverage.load(args.manifest)
    except (OSError, ValueError) as error:
        print('%s: %s' % (args.manifest, error))
        print('quic release: unreadable manifest')
        return 1
    gate = Gate(manifest, root, args.require_resolved)
    for problem in gate.run():
        print('%s: %s' % (args.manifest, problem))
    print(gate.summary())
    return 1 if gate.problems else 0


if __name__ == '__main__':
    sys.exit(main())
