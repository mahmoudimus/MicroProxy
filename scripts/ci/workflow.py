"""Workflow helper: the logic GitHub Actions steps need, so that workflow `run:` blocks only call it.

Every subcommand is stdlib-only and safe under `python -I -B`. Historical jobs run with their working
directory set to the authenticated historical tree, so the helpers that load project modules
(`install-dafny`, `delivery-jar`, `bundle-jar`) load them from the working directory, not from this
checkout. Call this file by absolute path: `python -I -B "$GITHUB_WORKSPACE/scripts/ci/workflow.py" ...`.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import platform
import shutil
import subprocess
import sys
from contextlib import redirect_stdout
from pathlib import Path


def sha256_bytes(raw):
    return hashlib.sha256(raw).hexdigest()


def sha256_file(path):
    return sha256_bytes(Path(path).read_bytes())


def append(variable, lines):
    """Append NAME=value lines to the file a GitHub variable ($GITHUB_OUTPUT, $GITHUB_ENV) names."""
    target = os.environ.get(variable)
    if not target:
        raise SystemExit(variable + ' is not set')
    with open(target, 'a') as out:
        for key, value in lines:
            value = str(value)
            if '\n' in value or '\n' in key or '=' in key:
                raise SystemExit('refusing a multi-line or malformed ' + variable + ' entry: ' + key)
            out.write(key + '=' + value + '\n')


def pairs(items, label):
    result = []
    for item in items or []:
        name, sep, value = item.partition('=')
        if not sep or not name or not value:
            raise SystemExit(label + ' must be NAME=FIELD: ' + item)
        result.append((name, value))
    return result


def load_pinned(path, expected, name):
    """Execute exactly the bytes that were hashed, so the module cannot change between check and use."""
    path = Path(path).resolve()
    raw = path.read_bytes()
    if expected is not None and sha256_bytes(raw) != expected:
        raise SystemExit('unselected ' + name + ': ' + str(path))
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def receipt_outputs(args):
    """Expose a prepared epoch directory, its receipt's byte identity and selected receipt fields."""
    prepared = Path(args.prepared).resolve()
    raw = (prepared / 'receipt.json').read_bytes()
    receipt = json.loads(raw)
    outputs = [('prepared', prepared), ('prepared-sha256', sha256_bytes(raw))]
    outputs += [(name, receipt[field]) for name, field in pairs(args.output, '--output')]
    append('GITHUB_OUTPUT', outputs)
    env = [(name, receipt[field]) for name, field in pairs(args.env, '--env')]
    if env:
        append('GITHUB_ENV', env)
    if args.summary:
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as out:
            out.write(args.summary + '\n')


def sha256(args):
    print(sha256_file(args.file))


def json_get(args):
    value = json.loads(Path(args.file).read_text())
    for key in args.key.split('.'):
        value = value[key]
    if isinstance(value, (dict, list)):
        raise SystemExit('not a scalar: ' + args.key)
    print(value)


def copy_tree(args):
    """Copy a tree that may be read-only into a fresh, writable one (directories 0755, files 0644)."""
    destination = Path(args.destination)
    shutil.copytree(args.source, destination)
    for path in destination.rglob('*'):
        path.chmod(0o755 if path.is_dir() else 0o644)


def download(url, sha256, target):
    """Put a pinned file at target, from the download store or else the network, trying again when that fails.

    The store (~/.cache/microproxy-downloads, which the download-cache action keeps between runs) names each
    file by its SHA-256. A stored file that no longer matches is downloaded again. Messages go to stderr: steps
    capture this helper's stdout.
    """
    installer = load_pinned(Path(__file__).resolve().parents[1] / 'security/install_formal_tools.py', None,
                            'ci_formal_tools')
    target = Path(target)
    with redirect_stdout(sys.stderr):
        if not target.exists():
            store = Path.home() / '.cache/microproxy-downloads'
            store.mkdir(parents=True, exist_ok=True)
            stored = store / sha256
            if stored.exists() and sha256_file(stored) != sha256:
                print('Stored download does not match its SHA-256, downloading it again: ' + url)
                stored.unlink()
            installer.checked_download(url, sha256, stored)
            shutil.copyfile(stored, target)
        installer.checked_download(url, sha256, target)  # checks the file that is there


def download_command(args):
    """Download a file pinned by its SHA-256, or take it from the download store."""
    download(args.url, args.sha256, args.target)


def fetch_dafny(cache, toolchain):
    """Put the Dafny archive the toolchain helper wants in its cache.

    The helper's bytes are sealed by the proof evidence and it downloads in one attempt. It uses an
    archive that is already in the cache, after checking it again.
    """
    cache = Path(cache).expanduser().resolve()
    cache.mkdir(parents=True, exist_ok=True)
    manifest = json.loads((Path(toolchain).resolve().parent / 'tools.json').read_text())
    asset = manifest['assets'].get(platform.system() + '-' + platform.machine())
    if asset is None:
        return  # the helper reports it
    download('https://github.com/dafny-lang/dafny/releases/download/v%s/%s' % (manifest['version'], asset['archive']),
             asset['sha256'], cache / asset['archive'])


def fetch_dafny_command(args):
    """Download the pinned Dafny archive into a cache, for a tool that installs it from there."""
    fetch_dafny(args.cache, args.toolchain)


def install_dafny(args):
    """Install the pinned Dafny with the working directory's toolchain helper and print its launcher."""
    toolchain = load_pinned(args.toolchain, args.toolchain_sha256, 'ci_toolchain')
    fetch_dafny(args.cache, args.toolchain)
    dafny = toolchain.install(Path(args.cache).expanduser())[0]
    if args.github_env:
        append('GITHUB_ENV', [(args.github_env, dafny)])
    print(dafny)


def apt_installed(package):
    result = subprocess.run(['dpkg-query', '-W', '-f=${Status}', package], text=True, capture_output=True)
    return result.returncode == 0 and result.stdout.strip() == 'install ok installed'


def apt_install(args):
    """Install Debian packages that are not installed yet. A failing index does not stop the install.

    `apt-get update` exits non-zero when any configured repository fails, including third-party ones the
    runner image adds (packages.microsoft.com has answered 403). The packages come from Ubuntu's archive, so
    the install runs on the indexes that did update and fails only if a package cannot be installed.
    """
    missing = [p for p in args.packages if not apt_installed(p)]
    if not missing:
        print('already installed: ' + ' '.join(args.packages))
        return
    update = subprocess.run(['sudo', 'apt-get', 'update'])
    if update.returncode:
        print(f'::warning::apt-get update exited {update.returncode}; installing from the indexes that updated')
    subprocess.run(['sudo', 'apt-get', 'install', '--yes', *missing], check=True)


def delivery_module():
    return load_pinned(Path.cwd() / 'formal/crypto/delivery.py', None, 'ci_delivery_module')


def delivery_jar(args):
    delivery = delivery_module()
    print(delivery.maven_jar(delivery.ROOT))


def bundle_jar(args):
    """The microproxy-starlark shaded jar that sits beside the quic library jar of the same version."""
    delivery = delivery_module()
    library = delivery.maven_jar(delivery.ROOT)
    name = library.name.replace('quic-', 'microproxy-starlark-', 1).removesuffix('.jar') + '-all.jar'
    print(delivery.ROOT / 'microproxy-starlark/target' / name)


def dafny_audit(args):
    """Run `dafny audit` and require exactly the expected number of findings and no warnings."""
    result = subprocess.run([args.dafny, 'audit', args.file], text=True, capture_output=True)
    output = result.stdout + result.stderr
    print(output)
    expected = 'Dafny auditor completed with %d findings' % args.findings
    if result.returncode or 'Warning:' in output or expected not in output:
        raise SystemExit('assumption audit failed: ' + args.file)


def run_pinned(args):
    """Run a Python tool only if its bytes match the pin the workflow states."""
    if sha256_file(args.script) != args.sha256:
        raise SystemExit('unselected tool: ' + args.script)
    command = [sys.executable, '-I', '-B', args.script, *args.arguments]
    sys.exit(subprocess.run(command).returncode)


def hkdf_bootstrap(args):
    """Authenticate the HKDF input manifest and its pinned inputs, install Dafny from the captured
    toolchain bytes, and download the offline net6 targeting packs against their pinned identities."""
    repo = Path(args.repository).resolve()
    raw = (repo / args.manifest).read_bytes()
    if sha256_bytes(raw) != args.manifest_sha256:
        raise SystemExit('unselected HKDF manifest')
    inputs = json.loads(raw)['inputs']
    for name, pin in inputs.items():
        if sha256_file(repo / name) != pin:
            raise SystemExit('changed HKDF input: ' + name)
    toolchain = load_pinned(repo / 'formal/dafny/toolchain.py', inputs['formal/dafny/toolchain.py'], 'hkdf_ci_toolchain')
    fetch_dafny(args.dafny_cache, repo / 'formal/dafny/toolchain.py')
    dafny = toolchain.install(Path(args.dafny_cache))[0]
    packs = Path(args.packs)
    packs.mkdir()
    authority = json.loads((repo / 'formal/source/keccak/encoder/net6-targeting-packs.json').read_text())
    for row in authority['packages']:
        pack = packs / row['filename']
        download(row['url'], row['sha256'], pack)
        if pack.stat().st_size != row['size']:
            raise SystemExit('unselected offline targeting-pack archive: ' + row['filename'])
    append('GITHUB_ENV', [('HKDF_DAFNY', dafny), ('HKDF_NET6_PACKS', packs)])


def hkdf_compare_receipt(args):
    """Require a fresh HKDF source receipt to match the committed one on every source, policy and
    semantic identity the pinned obligation validator names. Tool maps and raw logs are not compared."""
    repo = Path(args.repository).resolve()
    gate = load_pinned(repo / 'scripts/security/check_crypto_obligations.py', args.validator_sha256, 'hkdf_current_ci_policy')
    committed = json.loads((repo / gate.HKDF_SOURCE_RECEIPT).read_text())
    fresh = json.loads(Path(args.fresh).read_text())
    for field in ('inputs', 'manifest_sha256', *gate.HKDF_SOURCE_EXACT):
        if gate.dot_get(fresh, field, 'fresh HKDF') != gate.dot_get(committed, field, 'committed HKDF'):
            raise SystemExit('fresh/committed HKDF source-policy mismatch: ' + field)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)

    c = commands.add_parser('receipt-outputs', help=receipt_outputs.__doc__)
    c.add_argument('--prepared', required=True)
    c.add_argument('--output', action='append', help='step output NAME=receipt field')
    c.add_argument('--env', action='append', help='environment NAME=receipt field')
    c.add_argument('--summary')
    c.set_defaults(run=receipt_outputs)

    c = commands.add_parser('sha256', help='print a file\'s SHA-256')
    c.add_argument('file')
    c.set_defaults(run=sha256)

    c = commands.add_parser('json-get', help='print a scalar at a dotted key')
    c.add_argument('file')
    c.add_argument('key')
    c.set_defaults(run=json_get)

    c = commands.add_parser('copy-tree', help=copy_tree.__doc__)
    c.add_argument('source')
    c.add_argument('destination')
    c.set_defaults(run=copy_tree)

    c = commands.add_parser('install-dafny', help=install_dafny.__doc__)
    c.add_argument('--cache', required=True)
    c.add_argument('--toolchain', default='formal/dafny/toolchain.py')
    c.add_argument('--toolchain-sha256')
    c.add_argument('--github-env', help='also export the launcher path as this variable')
    c.set_defaults(run=install_dafny)

    c = commands.add_parser('download', help=download_command.__doc__)
    c.add_argument('--sha256', required=True)
    c.add_argument('url')
    c.add_argument('target')
    c.set_defaults(run=download_command)

    c = commands.add_parser('fetch-dafny', help=fetch_dafny_command.__doc__)
    c.add_argument('--cache', required=True)
    c.add_argument('--toolchain', default='formal/dafny/toolchain.py')
    c.set_defaults(run=fetch_dafny_command)

    c = commands.add_parser('apt-install', help=apt_install.__doc__.split('\n')[0])
    c.add_argument('packages', nargs='+')
    c.set_defaults(run=apt_install)

    c = commands.add_parser('delivery-jar', help='print the quic library jar path')
    c.set_defaults(run=delivery_jar)
    c = commands.add_parser('bundle-jar', help=bundle_jar.__doc__)
    c.set_defaults(run=bundle_jar)

    c = commands.add_parser('dafny-audit', help=dafny_audit.__doc__)
    c.add_argument('--dafny', required=True)
    c.add_argument('--findings', type=int, required=True)
    c.add_argument('file')
    c.set_defaults(run=dafny_audit)

    c = commands.add_parser('run-pinned', help=run_pinned.__doc__)
    c.add_argument('--sha256', required=True)
    c.add_argument('script')
    c.add_argument('arguments', nargs=argparse.REMAINDER)
    c.set_defaults(run=run_pinned)

    c = commands.add_parser('hkdf-bootstrap', help=hkdf_bootstrap.__doc__)
    c.add_argument('--repository', default='.')
    c.add_argument('--manifest', default='formal/source/hkdf/inputs-v2.json')
    c.add_argument('--manifest-sha256', required=True)
    c.add_argument('--dafny-cache', required=True)
    c.add_argument('--packs', required=True)
    c.set_defaults(run=hkdf_bootstrap)

    c = commands.add_parser('hkdf-compare-receipt', help=hkdf_compare_receipt.__doc__)
    c.add_argument('--repository', default='.')
    c.add_argument('--validator-sha256', required=True)
    c.add_argument('--fresh', required=True)
    c.set_defaults(run=hkdf_compare_receipt)

    args = parser.parse_args(argv)
    args.run(args)


if __name__ == '__main__':
    main()
