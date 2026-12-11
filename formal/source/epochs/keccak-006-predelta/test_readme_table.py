"""The README's delta table must agree with pre-release.json, row by row and path by path."""

import json
import re
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROW = re.compile(r'^\| `([^`]+)` \| (absent|`([0-9a-f]{8})…`) \| `([0-9a-f]{8})…` \| (.+) \|$')


def table(readme):
    """Return the delta table rows as (path pattern, release prefix or None, current prefix)."""
    rows = []
    for line in readme.splitlines():
        if line.startswith('| `'):
            match = ROW.match(line)
            if match is None:
                raise ValueError('malformed delta table row: ' + line)
            rows.append((match.group(1), match.group(3), match.group(4)))
    return rows


def matches(pattern, path):
    if '/.../' not in pattern:
        return pattern == path
    head, tail = pattern.split('/.../', 1)
    return path.startswith(head + '/') and path.endswith('/' + tail) and len(path) > len(head) + len(tail) + 1


def problems(readme, delta):
    """List every disagreement between the README table and the delta file's paths."""
    found = []
    covered = set()
    for pattern, release, current in table(readme):
        candidates = [path for path in delta['paths'] if matches(pattern, path)]
        if not candidates:
            found.append(f'{pattern}: no delta path matches')
            continue
        agreeing = [path for path in candidates
                    if delta['paths'][path]['current'].startswith(current)
                    and (delta['paths'][path]['release'] is None if release is None
                         else (delta['paths'][path]['release'] or '').startswith(release))]
        if len(agreeing) != 1:
            found.append(f'{pattern}: release {release or "absent"} current {current} agrees with '
                         f'{len(agreeing)} of {len(candidates)} matching delta paths')
            continue
        covered.add(agreeing[0])
    found.extend(f'{path}: no README row' for path in sorted(set(delta['paths']) - covered))
    return found


class ReadmeTableTest(unittest.TestCase):
    def setUp(self):
        self.readme = (HERE / 'README.md').read_text(encoding='utf-8')
        self.delta = json.loads((HERE / 'pre-release.json').read_text(encoding='utf-8'))

    def test_committed_readme_agrees_with_the_delta(self):
        self.assertTrue(table(self.readme))
        self.assertEqual(problems(self.readme, self.delta), [])

    def test_wrong_current_hash_is_reported(self):
        pattern = 'quic/.../quic/connection/Connection.java'
        row = next(line for line in self.readme.splitlines() if line.startswith(f'| `{pattern}` |'))
        current = ROW.match(row).group(4)
        self.assertNotEqual(current, 'b3969e7c')
        bad = self.readme.replace(row, row.replace(f'`{current}…`', '`b3969e7c…`'), 1)
        self.assertEqual(problems(bad, self.delta),
                         [f'{pattern}: release 4e25d6b8 current b3969e7c agrees with 0 of 1 matching delta paths'])

    def test_wrong_release_hash_and_absent_are_reported(self):
        delta = json.loads(json.dumps(self.delta))
        path = 'quic/src/main/java/io/github/mahmoudimus/quic/connection/Connection.java'
        delta['paths'][path]['release'] = None
        self.assertTrue(any(p.startswith('quic/.../quic/connection/Connection.java: release 4e25d6b8')
                            for p in problems(self.readme, delta)))

    def test_undocumented_delta_path_is_reported(self):
        delta = json.loads(json.dumps(self.delta))
        delta['paths']['quic/src/main/java/Extra.java'] = {'release': None, 'current': '0' * 64}
        self.assertEqual(problems(self.readme, delta), ['quic/src/main/java/Extra.java: no README row'])

    def test_row_for_an_undeclared_path_is_reported(self):
        bad = self.readme.replace('\n\nThe NativeShake traces',
                                  '\n| `quic/.../Nowhere.java` | absent | `00000000…` | x |\n\nThe NativeShake traces', 1)
        self.assertEqual(problems(bad, self.delta), ['quic/.../Nowhere.java: no delta path matches'])

    def test_malformed_row_is_rejected(self):
        with self.assertRaises(ValueError):
            table('| `a/b.java` | absent | 0fa9b463 | x |\n')


if __name__ == '__main__':
    unittest.main()
