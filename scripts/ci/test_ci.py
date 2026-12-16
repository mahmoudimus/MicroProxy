import hashlib
import io
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import lint_workflows  # noqa: E402
import workflow  # noqa: E402


def write(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


class LintTest(unittest.TestCase):
    def problems(self, run, shell=None):
        step = {'name': 's', 'run': run}
        if shell:
            step['shell'] = shell
        with tempfile.TemporaryDirectory() as tmp:
            import yaml
            path = write(Path(tmp) / 'w.yml', yaml.safe_dump({'jobs': {'j': {'steps': [step]}}}))
            return lint_workflows.lint(path)

    def test_rejects_inline_programs(self):
        for run in ["python -I -B - <<'PY'\nprint(1)\nPY\n",
                    "python3 - <<PY\nx\nPY\n",
                    'python - "$ARG" <<\'PY\'\nx\nPY\n',
                    "X=$(python -c 'import sys; print(1)')\n",
                    "X=$(python -I -B -c 'print(1)')\n",
                    "node -e 'console.log(1)'\n",
                    "perl -e 'print 1'\n",
                    "bash -s <<EOF\necho\nEOF\n",
                    "cat x | python -\n"]:
            with self.subTest(run=run):
                self.assertTrue(self.problems(run), run)

    def test_accepts_calls(self):
        for run in ['python -I -B "$GITHUB_WORKSPACE/scripts/ci/workflow.py" sha256 x\n',
                    "python -m unittest discover -s formal -p 'test_*.py' -v\n",
                    'X=$(python -I -B scripts/ci/workflow.py json-get f.json a.b)\n',
                    'mvn -q -pl quic -am -DskipTests package\n',
                    "cat > settings.xml <<'EOF'\n<x/>\nEOF\n",
                    'bash scripts/security/install_select_jdks.sh\n',
                    '# python - <<PY is only mentioned in a comment\n']:
            with self.subTest(run=run):
                self.assertEqual(self.problems(run), [], run)

    def test_rejects_program_shell(self):
        self.assertTrue(self.problems('print(1)\n', shell='python {0}'))

    def test_rejects_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write(Path(tmp) / 'w.yml', 'jobs:\n  j:\n    steps:\n      - uses: a\n        with:\n'
                                              '          name: one\n          name: two\n')
            problems = lint_workflows.lint(path)
            self.assertEqual(len(problems), 1)
            self.assertIn("duplicate key 'name'", problems[0])

    def test_composite_action_steps(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write(Path(tmp) / 'action.yml', "runs:\n  using: composite\n  steps:\n"
                                                   "    - shell: bash\n      run: |\n        python - <<'PY'\n        x\n        PY\n")
            self.assertTrue(lint_workflows.lint(path))

    def test_repository_is_clean(self):
        root = HERE.parent.parent
        paths = sorted(str(p) for p in (root / '.github').rglob('*') if p.suffix in ('.yml', '.yaml'))
        self.assertTrue(paths)
        problems = [p for path in paths for p in lint_workflows.lint(path)]
        self.assertEqual(problems, [])


class WorkflowTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.env = {name: str(write(self.root / name, '')) for name in ('GITHUB_OUTPUT', 'GITHUB_ENV', 'GITHUB_STEP_SUMMARY')}
        self.saved = {name: os.environ.get(name) for name in self.env}
        os.environ.update(self.env)

    def tearDown(self):
        for name, value in self.saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        self.tmp.cleanup()

    def out(self, argv):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            workflow.main(argv)
        return buffer.getvalue().strip()

    def test_receipt_outputs(self):
        prepared = self.root / 'prepared'
        raw = json.dumps({'views': '/v', 'capsule': '/c', 'historical_root': '/h'})
        write(prepared / 'receipt.json', raw)
        workflow.main(['receipt-outputs', '--prepared', str(prepared), '--output', 'views=views',
                       '--output', 'capsule=capsule', '--env', 'CRYPTO_HISTORICAL_ROOT=historical_root',
                       '--summary', 'note'])
        self.assertEqual(Path(self.env['GITHUB_OUTPUT']).read_text(),
                         'prepared=%s\nprepared-sha256=%s\nviews=/v\ncapsule=/c\n'
                         % (prepared.resolve(), hashlib.sha256(raw.encode()).hexdigest()))
        self.assertEqual(Path(self.env['GITHUB_ENV']).read_text(), 'CRYPTO_HISTORICAL_ROOT=/h\n')
        self.assertEqual(Path(self.env['GITHUB_STEP_SUMMARY']).read_text(), 'note\n')

    def test_receipt_outputs_rejects_multiline_values(self):
        prepared = self.root / 'prepared'
        write(prepared / 'receipt.json', json.dumps({'views': '/v\nINJECTED=1'}))
        with self.assertRaises(SystemExit):
            workflow.main(['receipt-outputs', '--prepared', str(prepared), '--output', 'views=views'])

    def test_sha256_and_json_get(self):
        f = write(self.root / 'd.json', json.dumps({'runtime': {'sha256': 'abc'}, 'list': [1]}))
        self.assertEqual(self.out(['sha256', str(f)]), hashlib.sha256(f.read_bytes()).hexdigest())
        self.assertEqual(self.out(['json-get', str(f), 'runtime.sha256']), 'abc')
        with self.assertRaises(SystemExit):
            workflow.main(['json-get', str(f), 'list'])

    def test_copy_tree_makes_writable(self):
        source = self.root / 'src'
        f = write(source / 'a/b.txt', 'x')
        f.chmod(0o400)
        (source / 'a').chmod(0o500)
        try:
            workflow.main(['copy-tree', str(source), str(self.root / 'dst')])
        finally:
            (source / 'a').chmod(0o755)
        self.assertEqual((self.root / 'dst/a').stat().st_mode & 0o777, 0o755)
        self.assertEqual((self.root / 'dst/a/b.txt').stat().st_mode & 0o777, 0o644)

    def test_install_dafny_uses_pinned_toolchain(self):
        toolchain = write(self.root / 'toolchain.py',
                          'from pathlib import Path\ndef install(cache):\n    return (Path(cache) / "dafny", None)\n')
        write(self.root / 'tools.json', json.dumps({'version': '1.2', 'assets': {}}))
        pin = hashlib.sha256(toolchain.read_bytes()).hexdigest()
        printed = self.out(['install-dafny', '--cache', str(self.root / 'c'), '--toolchain', str(toolchain),
                            '--toolchain-sha256', pin, '--github-env', 'X_DAFNY'])
        self.assertEqual(printed, str(self.root / 'c/dafny'))
        self.assertEqual(Path(self.env['GITHUB_ENV']).read_text(), 'X_DAFNY=%s\n' % (self.root / 'c/dafny'))
        with self.assertRaises(SystemExit):
            workflow.main(['install-dafny', '--cache', 'c', '--toolchain', str(toolchain), '--toolchain-sha256', '0' * 64])

    def test_fetch_dafny_tries_again_and_leaves_stdout_to_the_caller(self):
        """The sealed toolchain helper downloads once: the archive is put in its cache first, with retries."""
        archive = b'synthetic archive'
        key = platform.system() + '-' + platform.machine()
        tools = {'version': '1.2', 'assets': {key: {'archive': 'd.zip', 'sha256': hashlib.sha256(archive).hexdigest()}}}
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, HOME=tmp):
            toolchain = Path(tmp) / 'formal/dafny/toolchain.py'
            write(toolchain.parent / 'tools.json', json.dumps(tools))
            cache = Path(tmp) / 'cache'
            urls = []

            def flaky(request, timeout):
                urls.append(request.full_url)
                if len(urls) < 3:
                    raise TimeoutError('The read operation timed out')
                return io.BytesIO(archive)

            out = io.StringIO()
            with patch('urllib.request.urlopen', side_effect=flaky), patch('time.sleep'), redirect_stdout(out), \
                    redirect_stderr(io.StringIO()):
                workflow.main(['fetch-dafny', '--cache', str(cache), '--toolchain', str(toolchain)])
                workflow.main(['fetch-dafny', '--cache', str(cache), '--toolchain', str(toolchain)])
            self.assertEqual(['https://github.com/dafny-lang/dafny/releases/download/v1.2/d.zip'] * 3, urls)
            self.assertEqual(archive, (cache / 'd.zip').read_bytes())
            self.assertEqual('', out.getvalue())

    def test_download_uses_the_store_and_replaces_a_wrong_file_in_it(self):
        pinned = b'pinned bytes'
        pin = hashlib.sha256(pinned).hexdigest()
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, HOME=tmp), \
                patch('urllib.request.urlopen', side_effect=lambda *a, **k: io.BytesIO(pinned)) as network, \
                redirect_stderr(io.StringIO()):
            stored = Path(tmp) / '.cache/microproxy-downloads' / pin
            for number in (1, 2):
                target = Path(tmp) / str(number)
                workflow.main(['download', '--sha256', pin, 'https://example.com/f', str(target)])
                self.assertEqual(pinned, target.read_bytes())
            self.assertEqual(1, network.call_count)
            stored.write_bytes(b'changed')
            workflow.main(['download', '--sha256', pin, 'https://example.com/f', str(Path(tmp) / '3')])
            self.assertEqual((2, pinned), (network.call_count, stored.read_bytes()))
            (Path(tmp) / '3').write_bytes(b'changed')
            with self.assertRaises(RuntimeError):
                workflow.main(['download', '--sha256', pin, 'https://example.com/f', str(Path(tmp) / '3')])

    def test_every_job_that_installs_dafny_restores_its_download(self):
        """The sealed installer downloads Dafny in one attempt when its cache has none."""
        text = (HERE.parents[1] / '.github/workflows/formal-security.yml').read_text()
        jobs = re.split(r'(?m)^(?=  [a-z0-9-]+:$)', text.split('\njobs:\n', 1)[1])
        jobs = {job.split(':', 1)[0].strip(): job for job in jobs if job.strip()}
        uses = {name for name, job in jobs.items() if name.startswith('dafny-') or 'libicu74' in job}
        self.assertIn('packet-traces', uses)
        self.assertEqual(set(), {name for name in uses if './.github/actions/download-cache' not in jobs[name]})

    def test_run_pinned(self):
        script = write(self.root / 'tool.py', 'import sys\nsys.exit(int(sys.argv[1]))\n')
        pin = hashlib.sha256(script.read_bytes()).hexdigest()
        for code in (0, 3):
            with self.assertRaises(SystemExit) as raised:
                workflow.main(['run-pinned', '--sha256', pin, str(script), str(code)])
            self.assertEqual(raised.exception.code, code)
        with self.assertRaises(SystemExit) as raised:
            workflow.main(['run-pinned', '--sha256', '0' * 64, str(script), '0'])
        self.assertIn('unselected tool', str(raised.exception.code))

    def test_dafny_audit(self):
        fake = write(self.root / 'dafny', '#!/bin/sh\necho "$FAKE_AUDIT"\n')
        fake.chmod(0o755)
        for text, ok in (('Dafny auditor completed with 0 findings', True),
                         ('Dafny auditor completed with 1 findings', False),
                         ('x.dfy(1,1): Warning: y\nDafny auditor completed with 0 findings', False)):
            os.environ['FAKE_AUDIT'] = text
            with self.subTest(text=text), redirect_stdout(io.StringIO()):
                if ok:
                    workflow.main(['dafny-audit', '--dafny', str(fake), '--findings', '0', 'f.dfy'])
                else:
                    with self.assertRaises(SystemExit):
                        workflow.main(['dafny-audit', '--dafny', str(fake), '--findings', '0', 'f.dfy'])

    def test_delivery_and_bundle_jar_use_working_directory(self):
        write(self.root / 'formal/crypto/delivery.py',
              'from pathlib import Path\nROOT = Path(__file__).resolve().parent.parent.parent\n'
              'def maven_jar(root):\n    return Path(root) / "quic/target/quic-1.2.3.jar"\n')
        cwd = os.getcwd()
        os.chdir(self.root)
        try:
            self.assertEqual(self.out(['delivery-jar']), str(self.root.resolve() / 'quic/target/quic-1.2.3.jar'))
            self.assertEqual(self.out(['bundle-jar']),
                             str(self.root.resolve() / 'microproxy-starlark/target/microproxy-starlark-1.2.3-all.jar'))
        finally:
            os.chdir(cwd)

    def test_apt_install(self):
        from unittest import mock
        calls = []

        def fake(argv, **kwargs):
            calls.append(argv)
            if argv[0] == 'dpkg-query':
                status = 'install ok installed' if argv[-1] == 'have' else ''
                return subprocess.CompletedProcess(argv, 0 if status else 1, stdout=status, stderr='')
            if argv[:3] == ['sudo', 'apt-get', 'update']:
                return subprocess.CompletedProcess(argv, 100)
            if kwargs.get('check') and argv[-1] == 'broken':
                raise subprocess.CalledProcessError(100, argv)
            return subprocess.CompletedProcess(argv, 0)

        with mock.patch.object(workflow.subprocess, 'run', side_effect=fake):
            workflow.main(['apt-install', 'have'])
            self.assertEqual([c[0] for c in calls], ['dpkg-query'])
            calls.clear()
            workflow.main(['apt-install', 'have', 'need'])
            self.assertEqual(calls[2:], [['sudo', 'apt-get', 'update'], ['sudo', 'apt-get', 'install', '--yes', 'need']])
            with self.assertRaises(subprocess.CalledProcessError):
                workflow.main(['apt-install', 'broken'])

    def test_cli_runs_isolated(self):
        f = write(self.root / 'x', 'y')
        result = subprocess.run([sys.executable, '-I', '-B', str(HERE / 'workflow.py'), 'sha256', str(f)],
                                capture_output=True, text=True, check=True)
        self.assertEqual(result.stdout.strip(), hashlib.sha256(b'y').hexdigest())


if __name__ == '__main__':
    unittest.main()
