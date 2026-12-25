"""Builds, publishes and updates the proxy's container image (docker/Dockerfile).

    docker_image.py build --jar DIR --tag NAME [--cache DIR]        build for this machine's platform
    docker_image.py fetch-jar --release v1.2.3 --output DIR [--unsigned]
                                                                    the released -all jar, its signature checked
    docker_image.py push --release v1.2.3 --jar DIR --tested NAME --digests DIR
                                                                    push what `build` made, by digest, without a tag
    docker_image.py index --release v1.2.3 --digests DIR            join the platforms under the tag `candidate`
    docker_image.py promote --release v1.2.3 --digest sha256:...    check its signature, then set the release's tags
    docker_image.py check-commit --release v1.2.3 --commit SHA      is this the release's own commit?
    docker_image.py bases [--write]                                 are the pinned base images the newest?

Stdlib only; it calls docker (with buildx), git and gh. See docs/PUBLISHING.md.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = ROOT / 'docker' / 'Dockerfile'
REPOSITORY = 'mahmoudimus/MicroProxy'
IMAGE = 'ghcr.io/mahmoudimus/microproxy'
RELEASE = re.compile(r'v(\d+)\.(\d+)\.(\d+)')
BASE = re.compile(r'^FROM (?P<name>[^\s@]+)@(?P<digest>sha256:[0-9a-f]{64})', re.MULTILINE)
# Where an image waits for its signature: a manifest list cannot be pushed without a tag
CANDIDATE = 'candidate'
# BuildKit in a container of its own: the runner's built-in one can neither attest nor push by digest
BUILDER = 'microproxy-image'
BUILDKIT = 'moby/buildkit:v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c'
SBOM = 'docker/buildkit-syft-scanner:1@sha256:a190379321cf51fba8c284a1834555b55e7bf58d577d574db23370461defc430'


def output(*command):
    return subprocess.run([str(c) for c in command], check=True, stdout=subprocess.PIPE, text=True).stdout


def run(*command):
    print('+ ' + ' '.join(map(str, command)), flush=True)
    subprocess.run([str(c) for c in command], check=True)


def release(value):
    match = RELEASE.fullmatch(value)
    if not match:
        raise SystemExit('not a release (vX.Y.Z): ' + value)
    return tuple(map(int, match.groups()))


def tags(wanted, released, image_version):
    """The tags to set for a release: its version, and minor and `latest` if nothing newer has them. So an image built again
    for an older release does not take them away from a newer one. What is newer is asked twice, of the repository's
    releases and of the image a tag names now (`image_version`), as somebody may have deleted a release's tag."""
    names = ['%d.%d.%d' % wanted]
    for name, line in (('%d.%d' % wanted[:2], wanted[:2]), ('latest', ())):
        newest = max((r for r in released if r[:len(line)] == line), default=wanted)
        if newest <= wanted and (image_version(name) or wanted) <= wanted:
            names.append(name)
    return names


def image_version(reference):
    """The version the image of a tag says it has, or None if there is no such tag. Anything else is an error."""
    done = subprocess.run(['docker', 'buildx', 'imagetools', 'inspect', reference, '--format', '{{json .Image}}'],
                          capture_output=True, text=True)
    if done.returncode != 0:
        if done.stderr.strip().endswith(': not found'):
            return None
        raise SystemExit('cannot tell what %s is: %s' % (reference, done.stderr.strip()))
    images = json.loads(done.stdout)
    images = [images] if 'config' in images else list(images.values())
    versions = {image['config'].get('Labels', {}).get('org.opencontainers.image.version', '') for image in images}
    if len(versions) != 1:
        raise SystemExit('%s has several versions: %s' % (reference, sorted(versions)))
    return release('v' + versions.pop())


def releases():
    refs = output('git', 'ls-remote', '--tags', 'https://github.com/%s.git' % REPOSITORY)
    commits = {}
    for line in refs.splitlines():
        commit, ref = line.split('\t')
        name = ref.removeprefix('refs/tags/').removesuffix('^{}')
        if RELEASE.fullmatch(name):
            commits[name] = commit  # an annotated tag's ^{} line, its commit, comes second
    return commits


def fetch_jar(options):
    release(options.release)
    options.output.mkdir(parents=True)
    run('gh', 'release', 'download', options.release, '--repo', REPOSITORY, '--dir', options.output,
        '--pattern', '*-all.jar', '--pattern', 'SHA256SUMS')
    jar, = options.output.glob('*-all.jar')
    check_sum(jar, (options.output / 'SHA256SUMS').read_text())
    # The sums come from where the jar does, so they only show a damaged download. What shows its origin is the signature,
    # for the release's own commit: an older jar is signed too.
    if options.unsigned:
        print('%s: signature NOT checked (--unsigned)' % jar.name)
    else:
        verify(jar, 'release-jars.yml', '--source-digest', releases()[options.release])


def verify(subject, workflow, *more):
    """Fails unless this repository's workflow, run on GitHub's own machines, signed the provenance of `subject`."""
    run('gh', 'attestation', 'verify', subject, '--repo', REPOSITORY, '--signer-workflow',
        '%s/.github/workflows/%s' % (REPOSITORY, workflow), '--deny-self-hosted-runners', *more)


def check_sum(jar, sums):
    expected = [line.split()[0] for line in sums.splitlines() if line.split()[1:] in (['./' + jar.name], [jar.name])]
    if expected != [hashlib.sha256(jar.read_bytes()).hexdigest()]:
        raise SystemExit('%s is not the file SHA256SUMS names' % jar.name)


def buildx(options, version, revision, *more):
    if subprocess.run(['docker', 'buildx', 'inspect', BUILDER], capture_output=True).returncode != 0:
        run('docker', 'buildx', 'create', '--name', BUILDER, '--driver', 'docker-container', '--driver-opt',
            'image=' + BUILDKIT)
    run('docker', 'buildx', 'build', '--builder', BUILDER, '--file', DOCKERFILE, '--build-context', 'jar=%s' % options.jar,
        '--build-arg', 'VERSION=' + version, '--build-arg', 'REVISION=' + revision, *more, ROOT)


def identity(options):
    if options.release:
        release(options.release)
        return options.release[1:], releases()[options.release]
    return 'dev', output('git', '-C', ROOT, 'rev-parse', 'HEAD').strip()


def build(options):
    more = ['--load', '--tag', options.tag]
    if options.cache:
        more += ['--cache-to', 'type=local,mode=max,dest=%s' % options.cache]
        if options.cache.is_dir():
            more += ['--cache-from', 'type=local,src=%s' % options.cache]
    buildx(options, *identity(options), *more)


def push(options):
    """Pushes the build that was tested: the same builder has every step of it, and the layers are compared."""
    metadata = options.digests / 'metadata.json'
    options.digests.mkdir(parents=True, exist_ok=True)
    buildx(options, *identity(options), '--provenance', 'mode=max', '--sbom', 'generator=' + SBOM,
           '--output', 'type=image,push=true,push-by-digest=true,name-canonical=true,name=' + options.image,
           '--metadata-file', metadata)
    digest = json.loads(metadata.read_text())['containerimage.digest']
    metadata.unlink()
    pushed = json.loads(output('docker', 'buildx', 'imagetools', 'inspect', options.image + '@' + digest, '--format',
                               '{{json .Image}}'))
    tested = json.loads(output('docker', 'image', 'inspect', options.tested))[0]
    if pushed['rootfs']['diff_ids'] != tested['RootFS']['Layers']:
        raise SystemExit('the pushed layers are not the tested ones')
    (options.digests / digest.removeprefix('sha256:')).touch()
    print('pushed %s@%s for %s' % (options.image, digest, pushed['architecture']))


def index(options):
    release(options.release)
    digests = sorted(path.name for path in options.digests.iterdir())
    if len(digests) != 2 or not all(re.fullmatch('[0-9a-f]{64}', d) for d in digests):
        raise SystemExit('expected the digests of two platforms: %s' % digests)
    name = options.image + ':' + CANDIDATE
    run('docker', 'buildx', 'imagetools', 'create', '--tag', name, *(options.image + '@sha256:' + d for d in digests))
    digest = output('docker', 'buildx', 'imagetools', 'inspect', name, '--format', '{{.Manifest.Digest}}').strip()
    print('%s, %s, is %s' % (name, options.release, digest))
    if 'GITHUB_OUTPUT' in os.environ:
        with open(os.environ['GITHUB_OUTPUT'], 'a') as out:
            out.write('digest=%s\n' % digest)


def promote(options):
    wanted = release(options.release)
    if not re.fullmatch('sha256:[0-9a-f]{64}', options.digest):
        raise SystemExit('not a digest: ' + options.digest)
    image = options.image + '@' + options.digest
    verify('oci://' + image, 'image-publish.yml', '--source-ref', 'refs/heads/main')
    if image_version(image) != wanted:
        raise SystemExit('%s is not the image of %s' % (image, options.release))
    names = tags(wanted, [release(name) for name in releases()], lambda name: image_version(options.image + ':' + name))
    run('docker', 'buildx', 'imagetools', 'create', *(part for name in names for part in ('--tag', options.image + ':' + name)),
        image)


def check_commit(options):
    release(options.release)
    commit = releases().get(options.release)
    if commit != options.commit or output('git', '-C', ROOT, 'rev-parse', 'HEAD').strip() != commit:
        raise SystemExit('%s is the commit %s, and this run is of %s: run the workflow on the tag' % (options.release, commit,
                                                                                                     options.commit))


def bases(options):
    text = DOCKERFILE.read_text()
    old = 0
    for match in BASE.finditer(text):
        newest = output('docker', 'buildx', 'imagetools', 'inspect', match['name'], '--format', '{{.Manifest.Digest}}').strip()
        if not re.fullmatch('sha256:[0-9a-f]{64}', newest):
            raise SystemExit('no digest for %s: %s' % (match['name'], newest))
        print('%s: %s' % (match['name'], 'newest' if newest == match['digest'] else match['digest'] + ' -> ' + newest))
        if newest != match['digest']:
            old += 1
            text = text.replace(match['digest'], newest)
    if options.write:
        DOCKERFILE.write_text(text)
        return 0
    return 1 if old else 0


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(required=True)

    def command(function, name, **flags):
        sub = commands.add_parser(name)
        sub.set_defaults(function=function)
        for flag, settings in flags.items():
            sub.add_argument('--' + flag, **settings)

    needed, folder = {'required': True}, {'required': True, 'type': Path}
    image = {'default': IMAGE, 'help': 'another repository, for a trial'}
    command(fetch_jar, 'fetch-jar', release=needed, output=folder,
            unsigned={'action': 'store_true', 'help': 'for releases before 0.13.0, whose jars have no signature'})
    command(build, 'build', jar=folder, tag=needed, release={}, cache={'type': Path})
    command(push, 'push', jar=folder, release=needed, tested=needed, digests=folder, image=image)
    command(index, 'index', release=needed, digests=folder, image=image)
    command(promote, 'promote', release=needed, digest=needed, image=image)
    command(check_commit, 'check-commit', release=needed, commit=needed)
    command(bases, 'bases', write={'action': 'store_true'})
    options = parser.parse_args(arguments)
    return options.function(options) or 0


if __name__ == '__main__':
    sys.exit(main())
