"""Reject inline programs and duplicate keys in GitHub workflow and action files.

A `run:` block may call programs; it may not contain one. Logic belongs in a script in the repository
(see scripts/ci/workflow.py), where it is reviewed, tested and linted like other code. Rejected:

- an interpreter reading its program from a heredoc or stdin (`python - <<'PY'`, `bash -s <<EOF`);
- an interpreter given its program inline (`python -c`, `node -e`, `perl -e`, `ruby -e`);
- a step whose shell is an interpreter (`shell: python`), which makes the whole block a program;
- a duplicate mapping key anywhere in the file, which YAML loaders resolve silently.

Usage: lint_workflows.py [PATH ...]  (default: every .yml/.yaml under .github)
"""

import re
import sys
from pathlib import Path

import yaml

INTERPRETERS = r'(?:python3?(?:\.\d+)?|node|ruby|perl|php|pwsh|bash|sh|zsh)'
HEREDOC = re.compile(r'(?:^|[\s;&|(`$])' + INTERPRETERS + r'\b[^\n#]*?<<-?\s*[\'"]?\w+')
STDIN = re.compile(r'(?:^|[\s;&|(`$])' + INTERPRETERS + r'(?:\s+-[A-Za-z]+)*\s+-s?(?:\s|$)')
INLINE = re.compile(r'(?:^|[\s;&|(`$])(?:python3?(?:\.\d+)?(?:\s+-[A-Za-z]+)*\s+-[A-Za-z]*c|'
                    r'(?:node|ruby|perl|php)(?:\s+-[A-Za-z]+)*\s+-[A-Za-z]*e)\b')
PROGRAM_SHELLS = re.compile(r'^\s*(?:python3?|node|ruby|perl|pwsh)\b')


class UniqueKeyLoader(yaml.SafeLoader):
    pass


def construct_mapping(loader, node, deep=False):
    seen = {}
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, 'duplicate key %r (first at line %d)' % (key, seen[key] + 1), key_node.start_mark)
        seen[key] = key_node.start_mark.line
    return loader.construct_mapping(node, deep)


UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, construct_mapping)


def steps(document):
    for job in (document.get('jobs') or {}).values():
        yield from (job or {}).get('steps') or []
    runs = document.get('runs') or {}
    if isinstance(runs, dict):
        yield from runs.get('steps') or []


def check_run(text):
    problems = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.split('#', 1)[0] if not line.lstrip().startswith('#') else ''
        if HEREDOC.search(stripped):
            problems.append((number, 'interpreter program in a heredoc'))
        elif STDIN.search(stripped):
            problems.append((number, 'interpreter reading its program from stdin'))
        elif INLINE.search(stripped):
            problems.append((number, 'inline interpreter program (-c/-e)'))
    return problems


def lint(path):
    text = Path(path).read_text()
    try:
        document = yaml.load(text, Loader=UniqueKeyLoader) or {}
    except yaml.YAMLError as error:
        return ['%s: %s' % (path, error)]
    problems = []
    for step in steps(document):
        if not isinstance(step, dict) or 'run' not in step:
            continue
        name = step.get('name') or step['run'].strip().splitlines()[0][:60]
        if PROGRAM_SHELLS.match(str(step.get('shell', ''))):
            problems.append('%s: step %r: shell %r makes the block a program' % (path, name, step['shell']))
        for number, message in check_run(str(step['run'])):
            problems.append('%s: step %r, run line %d: %s' % (path, name, number, message))
    return problems


def main(argv):
    paths = argv or sorted(str(p) for p in Path('.github').rglob('*') if p.suffix in ('.yml', '.yaml'))
    problems = [problem for path in paths for problem in lint(path)]
    for problem in problems:
        print(problem)
    print('workflow lint: %d file(s), %d problem(s)' % (len(paths), len(problems)))
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
