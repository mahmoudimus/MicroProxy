#!/usr/bin/env python3
"""Exact check that the shipped quic JAR is the pinned relocation of its verified inputs.

quic bundles the Dafny runtime it needs. maven-shade-plugin copies the pinned Maven runtime
(`runtime` in delivery.json) into the quic JAR and renames its packages (`relocation` in
delivery.json, mirrored by the `bundle-dafny-runtime` execution in quic/pom.xml); it also rewrites
the references to those packages in quic's own classes. The proof-to-class chain stops at the
unrelocated classes: delivery.py check compares quic/target/classes and the pre-shade JAR that
shade keeps beside the shipped one (original-quic-<version>.jar) with canonical generation. This
check continues the chain to the JAR that is published:

1. The pre-shade JAR holds exactly the bytes of the classes directory, plus the JAR plugin's
   manifest and Maven metadata.
2. The runtime JAR is the pinned Maven runtime (file SHA-256 and class map), never Dafny's own
   bundled copy, whose DafnySequence differs.
3. quic/pom.xml and the root pluginManagement configure exactly the relocation that delivery.json pins.
   Every other reactor module that uses quic declares the runtime once, test scope, at quic's
   version: before package (mvn test, an IDE) quic is its unrelocated classes directory, and test
   scope keeps the unrelocated runtime out of every JAR those modules build.
4. The same relocation runs again, offline, in a fresh Maven project whose only inputs are the
   pre-shade JAR itself, unchanged, and a frozen copy of the pinned runtime. The shipped JAR file
   must equal that output byte for byte: every entry, the entry set, and every byte of ZIP
   structure (order, timestamps, attributes, extra fields, comment, offsets). Shade derives all of
   these from its inputs, so the output is a function of the pre-shade JAR and the runtime.
5. Independently of Maven: no shipped entry is in a runtime package; every runtime class appears
   once at its relocated name; no shipped constant pool names a runtime package; and each
   library class without a runtime reference is byte-identical to its pre-shade bytes.

Any changed byte anywhere in the shipped JAR file fails step 4. This checks artifact identity, not a new theorem:
maven-shade-plugin and ASM correctness are trusted (delivery.json `trust`).
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import struct
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from zipfile import BadZipFile, ZipFile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import delivery  # noqa: E402

SCHEMA = 'microproxy.crypto-relocated-jar/v1'
NS = {'m': 'http://maven.apache.org/POM/4.0.0'}
EXECUTION = 'bundle-dafny-runtime'
MANIFEST = 'META-INF/MANIFEST.MF'
MAVEN_METADATA = 'META-INF/maven/'
COMPARISON = 'exact bytes of the whole JAR file, of every entry and of the entry set'


def contract(manifest):
    """The pinned relocation: one artifact, its runtime-JAR excludes and the package renames."""
    pinned = manifest.get('relocation')
    keys = {'plugin', 'jar_plugin', 'execution', 'artifact', 'excludes', 'rules', 'target'}
    if not isinstance(pinned, dict) or set(pinned) != keys:
        raise RuntimeError('delivery.json lacks the reviewed relocation contract')
    if pinned['execution'] != EXECUTION or pinned['artifact'] != manifest['runtime']['coordinate'].rsplit(':', 1)[0]:
        raise RuntimeError('Relocation contract names another execution or artifact')
    target = pinned['target']
    rules = pinned['rules']
    if (not isinstance(rules, list) or not rules
            or any(not isinstance(r, dict) or set(r) != {'pattern', 'shaded'} for r in rules)
            or not all(re.fullmatch(r'[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*', r[k]) for r in rules for k in r)
            or not all(r['shaded'] == target or r['shaded'].startswith(target + '.') for r in rules)
            or len({r['pattern'] for r in rules}) != len(rules)):
        raise RuntimeError('Malformed relocation rules')
    return pinned


def relocated_name(name, rules):
    """Shade's path rule: the first rule whose pattern is a package prefix renames it."""
    for rule in rules:
        prefix = rule['pattern'].replace('.', '/') + '/'
        if name.startswith(prefix):
            return rule['shaded'].replace('.', '/') + '/' + name[len(prefix):]
    return None


def pom_contract(root, artifact):
    """Read the shade execution, the runtime dependency and the plugin versions the build uses."""
    pom = ET.parse(Path(root) / 'quic/pom.xml').getroot()
    group, name = artifact.split(':')
    dependencies = [d for d in pom.findall('m:dependencies/m:dependency', NS)
                    if d.findtext('m:groupId', namespaces=NS) == group
                    and d.findtext('m:artifactId', namespaces=NS) == name]
    if len(dependencies) != 1 or dependencies[0].findtext('m:optional', namespaces=NS) != 'true':
        raise RuntimeError('quic/pom.xml must declare the runtime once, optional, so no module sees it twice')
    plugins = [p for p in pom.findall('m:build/m:plugins/m:plugin', NS)
               if p.findtext('m:artifactId', namespaces=NS) == 'maven-shade-plugin']
    if len(plugins) != 1 or plugins[0].find('m:configuration', NS) is not None:
        raise RuntimeError('quic/pom.xml must configure exactly one shade plugin, per execution')
    executions = plugins[0].findall('m:executions/m:execution', NS)
    if [e.findtext('m:id', namespaces=NS) for e in executions] != [EXECUTION]:
        raise RuntimeError('quic/pom.xml shade executions changed')
    execution = executions[0]
    config = execution.find('m:configuration', NS)
    if (execution.findtext('m:phase', namespaces=NS) != 'package'
            or [g.text for g in execution.findall('m:goals/m:goal', NS)] != ['shade'] or config is None):
        raise RuntimeError('quic/pom.xml shade execution must run shade at package')
    allowed = {'createDependencyReducedPom', 'dependencyReducedPomLocation', 'artifactSet', 'filters', 'relocations'}
    tags = [child.tag.split('}')[1] for child in config]
    if set(tags) != allowed or len(tags) != len(allowed):
        raise RuntimeError('quic/pom.xml shade configuration has unreviewed settings: ' + ', '.join(sorted(set(tags) ^ allowed)))
    filters = config.findall('m:filters/m:filter', NS)
    found = {
        'createDependencyReducedPom': config.findtext('m:createDependencyReducedPom', namespaces=NS),
        'includes': [e.text for e in config.findall('m:artifactSet/m:includes/m:include', NS)],
        'artifactSet': [child.tag.split('}')[1] for child in config.find('m:artifactSet', NS)],
        'filters': [(f.findtext('m:artifact', namespaces=NS), [e.text for e in f.findall('m:excludes/m:exclude', NS)],
                     sorted(c.tag.split('}')[1] for c in f)) for f in filters],
        'rules': [{'pattern': r.findtext('m:pattern', namespaces=NS), 'shaded': r.findtext('m:shadedPattern', namespaces=NS),
                   'tags': sorted(c.tag.split('}')[1] for c in r)} for r in config.findall('m:relocations/m:relocation', NS)],
    }
    parent = ET.parse(Path(root) / 'pom.xml').getroot()
    versions = {p.findtext('m:artifactId', namespaces=NS): p.findtext('m:version', namespaces=NS)
                for p in parent.findall('m:build/m:pluginManagement/m:plugins/m:plugin', NS)
                if p.findtext('m:groupId', namespaces=NS) == 'org.apache.maven.plugins'}
    found['version'] = dependencies[0].findtext('m:version', namespaces=NS)
    found['plugin'] = 'org.apache.maven.plugins:maven-shade-plugin:' + str(versions.get('maven-shade-plugin'))
    found['jar_plugin'] = 'org.apache.maven.plugins:maven-jar-plugin:' + str(versions.get('maven-jar-plugin'))
    return found


def reactor_modules(root):
    """Every module the root pom names, in any profile."""
    parent = ET.parse(Path(root) / 'pom.xml').getroot()
    return sorted({(m.text or '').strip() for m in parent.iter('{%s}module' % NS['m'])})


def check_reactor(root, artifact, version):
    """Other modules see the runtime only in test scope, and declare it when they use quic.

    In a reactor build that stops before package, a module that depends on quic gets quic's
    unrelocated target/classes; the runtime is optional in quic, so the module needs its own
    test-scoped copy to run code that reaches the generated crypto. Any other scope would put the
    unrelocated runtime beside the relocated copy in the JARs those modules build.
    """
    group, name = artifact.split(':')
    found = {}
    for module in reactor_modules(root):
        if module == 'quic':
            continue
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', module):
            raise RuntimeError('Unexpected reactor module path: ' + repr(module))
        pom = ET.parse(Path(root) / module / 'pom.xml').getroot()
        direct = pom.findall('m:dependencies/m:dependency', NS)
        declared = [d for d in pom.iter('{%s}dependency' % NS['m'])
                    if d.findtext('m:groupId', namespaces=NS) == group
                    and d.findtext('m:artifactId', namespaces=NS) == name]
        uses_quic = any(d.findtext('m:groupId', namespaces=NS) == 'io.github.mahmoudimus'
                        and d.findtext('m:artifactId', namespaces=NS) == 'quic' for d in direct)
        if not declared and not uses_quic:
            continue
        if len(declared) != 1 or not uses_quic or not any(d is declared[0] for d in direct):
            raise RuntimeError(module + '/pom.xml must declare the runtime once, as a direct dependency, '
                               'exactly when it uses quic')
        tags = sorted(c.tag.split('}')[1] for c in declared[0])
        if (tags != ['artifactId', 'groupId', 'scope', 'version']
                or declared[0].findtext('m:scope', namespaces=NS) != 'test'
                or declared[0].findtext('m:version', namespaces=NS) != version):
            raise RuntimeError(module + "/pom.xml must declare the runtime in test scope only, at quic's version "
                               + str(version))
        found[module] = 'test'
    if not found:
        raise RuntimeError('No reactor module declares the test-scoped runtime')
    return found


def check_pom(root, pinned):
    found = pom_contract(root, pinned['artifact'])
    expected = {'createDependencyReducedPom': 'true', 'includes': [pinned['artifact']], 'artifactSet': ['includes'],
                'filters': [(pinned['artifact'], pinned['excludes'], ['artifact', 'excludes'])],
                'rules': [dict(r, tags=['pattern', 'shadedPattern']) for r in pinned['rules']],
                'plugin': pinned['plugin'], 'jar_plugin': pinned['jar_plugin']}
    for key, value in expected.items():
        if found[key] != value:
            raise RuntimeError('quic/pom.xml relocation differs from delivery.json: ' + key)
    found['reactor'] = check_reactor(root, pinned['artifact'], found['version'])
    return found


def entries(path):
    """Every JAR entry once, by name: bytes for files, None for directories."""
    try:
        with ZipFile(path) as jar:
            return jar_entries(jar)
    except (BadZipFile, zlib.error, EOFError) as error:
        raise RuntimeError('Unreadable JAR %s: %s' % (path, error)) from error


def jar_entries(jar):
    result = {}
    for item in jar.infolist():
        name = item.filename
        pure = PurePosixPath(name)
        if (not name or pure.is_absolute() or '..' in pure.parts or '\\' in name
                or item.external_attr >> 16 & 0o170000 == 0o120000):
            raise RuntimeError('Unsafe JAR entry: ' + repr(name))
        if name in result:
            raise RuntimeError('Duplicate JAR entry: ' + name)
        if re.fullmatch(r'META-INF/versions/[0-9]+/.+\.class', name):
            raise RuntimeError('Unexpected multi-release class: ' + name)
        if name.endswith('/'):
            if item.file_size:
                raise RuntimeError('Directory entry with content: ' + name)
            result[name] = None
        else:
            result[name] = jar.read(item)
    return result


def utf8_constants(data):
    """Every CONSTANT_Utf8 of a class file, by a full constant-pool walk."""
    if len(data) < 10 or data[:4] != b'\xca\xfe\xba\xbe':
        raise RuntimeError('Not a JVM class file')
    count = struct.unpack_from('>H', data, 8)[0]
    at, index, strings = 10, 1, []
    sizes = {3: 4, 4: 4, 5: 8, 6: 8, 7: 2, 8: 2, 9: 4, 10: 4, 11: 4, 12: 4, 15: 3, 16: 2, 17: 4, 18: 4, 19: 2, 20: 2}
    try:
        while index < count:
            tag = data[at]
            if tag == 1:
                length = struct.unpack_from('>H', data, at + 1)[0]
                strings.append(data[at + 3:at + 3 + length])
                if len(strings[-1]) != length:
                    raise RuntimeError('Truncated constant pool')
                at += 3 + length
            elif tag in sizes:
                at += 1 + sizes[tag]
            else:
                raise RuntimeError('Unknown constant-pool tag %d' % tag)
            index += 2 if tag in (5, 6) else 1
    except (IndexError, struct.error) as error:
        raise RuntimeError('Malformed constant pool') from error
    if at > len(data):
        raise RuntimeError('Truncated constant pool')
    return strings


def runtime_references(data, packages):
    """Constant-pool strings that name a runtime package as an internal name or a dotted class name."""
    alternatives = b'|'.join(re.escape(p.encode()) for p in packages)
    # Internal names stand alone or follow a non-name character; in descriptors and signatures
    # (Ldafny/Helpers; [Ldafny/X; (Ldafny/X;)V List<Ldafny/X;>) they follow that character and an L.
    internal = re.compile(rb'(?:^|[^\w$/])L?(?:' + alternatives + rb')/')
    dotted = re.compile(rb'^(?:' + alternatives + rb')\.[A-Za-z_$]')
    return sorted({s.decode('utf-8', 'replace') for s in utf8_constants(data) if internal.search(s) or dotted.match(s)})


def reshade_pom(pinned, coordinates, version):
    group, artifact = pinned['artifact'].split(':')
    shade = pinned['plugin'].split(':')
    jar = pinned['jar_plugin'].split(':')
    rules = ''.join('<relocation><pattern>%s</pattern><shadedPattern>%s</shadedPattern></relocation>' % (r['pattern'], r['shaded'])
                    for r in pinned['rules'])
    excludes = ''.join('<exclude>%s</exclude>' % e for e in pinned['excludes'])
    return f'''<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>{coordinates[0]}</groupId>
  <artifactId>{coordinates[1]}</artifactId>
  <version>{coordinates[2]}</version>
  <packaging>jar</packaging>
  <dependencies>
    <dependency>
      <groupId>{group}</groupId>
      <artifactId>{artifact}</artifactId>
      <version>{version}</version>
    </dependency>
  </dependencies>
  <build>
    <plugins>
      <plugin>
        <groupId>{jar[0]}</groupId><artifactId>{jar[1]}</artifactId><version>{jar[2]}</version>
        <!-- Reuse the pre-shade JAR placed in target/, never rebuild it: shade's input is that exact file. -->
        <configuration><forceCreation>false</forceCreation></configuration>
      </plugin>
      <plugin>
        <groupId>{shade[0]}</groupId><artifactId>{shade[1]}</artifactId><version>{shade[2]}</version>
        <executions>
          <execution>
            <id>{pinned['execution']}</id>
            <phase>package</phase>
            <goals><goal>shade</goal></goals>
            <configuration>
              <createDependencyReducedPom>false</createDependencyReducedPom>
              <artifactSet><includes><include>{pinned['artifact']}</include></includes></artifactSet>
              <filters><filter><artifact>{pinned['artifact']}</artifact><excludes>{excludes}</excludes></filter></filters>
              <relocations>{rules}</relocations>
            </configuration>
          </execution>
        </executions>
      </plugin>
    </plugins>
  </build>
</project>
'''


def coordinates(root):
    pom = ET.parse(Path(root) / 'quic/pom.xml').getroot()
    group = pom.findtext('m:groupId', namespaces=NS) or pom.findtext('m:parent/m:groupId', namespaces=NS)
    artifact = pom.findtext('m:artifactId', namespaces=NS)
    version = pom.findtext('m:version', namespaces=NS) or pom.findtext('m:parent/m:version', namespaces=NS)
    values = (group, artifact, version)
    if any(not isinstance(v, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', v) for v in values):
        raise RuntimeError('Unresolved quic coordinates')
    return values


def reshade(original_jar, runtime, version, pinned, work, maven, java_home, plugins, report):
    """Run the pinned relocation again over the exact pre-shade JAR and the frozen runtime.

    The fresh project resolves the runtime from a private head repository that holds only the
    frozen pinned JAR; the operator's repository is a read-only tail for the two Maven plugins.
    The pre-shade JAR is copied, unchanged, to the project's artifact path with a later mtime and
    an empty classes directory, so maven-jar-plugin finds it up to date and hands that exact file
    to shade. Shade keeps its input as original-<name>.jar; its bytes must equal the pre-shade JAR,
    which proves the jar plugin did not rebuild it.
    """
    project = work / 'project'
    head = work / 'repository'
    group, artifact = pinned['artifact'].split(':')
    folder = head.joinpath(*group.split('.'), artifact, version)
    folder.mkdir(parents=True)
    shutil.copyfile(runtime, folder / (artifact + '-' + version + '.jar'))
    (folder / (artifact + '-' + version + '.pom')).write_text(
        '<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
        '<groupId>%s</groupId><artifactId>%s</artifactId><version>%s</version></project>\n' % (group, artifact, version))
    (project / 'target/classes').mkdir(parents=True)
    coords = coordinates(delivery.ROOT)
    (project / 'pom.xml').write_text(reshade_pom(pinned, coords, version))
    jar = project / 'target' / (coords[1] + '-' + coords[2] + '.jar')
    shutil.copyfile(original_jar, jar)
    later = time.time() + 86400
    os.utime(jar, (later, later))
    environment = {k: v for k, v in os.environ.items() if k not in ('MAVEN_ARGS', 'MAVEN_OPTS')}
    environment['JAVA_HOME'] = str(java_home)
    # Only the two goals that make the JAR: no compiler, resources or tests run.
    command = [maven, '-B', '-o', '-Dmaven.repo.local=' + str(head), '-Dmaven.repo.local.tail=' + str(plugins),
               '-f', str(project / 'pom.xml'), pinned['jar_plugin'] + ':jar',
               pinned['plugin'] + ':shade@' + pinned['execution']]
    log = work / 'reshade.log'
    with log.open('w') as stream:
        status = subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT, env=environment,
                                cwd=project, timeout=1800).returncode
    report['commands'].append({'label': 'reshade', 'argv': command, 'exit': status, 'log_sha256': delivery.digest(log)})
    if status:
        raise RuntimeError('Pinned relocation could not run again: ' + log.read_text()[-3000:])
    if not jar.is_file():
        raise RuntimeError('Reshaded JAR missing: ' + str(jar))
    kept = jar.with_name('original-' + jar.name)
    if not kept.is_file() or delivery.digest(kept) != delivery.digest(original_jar):
        raise RuntimeError('Reshade did not relocate the exact pre-shade JAR (maven-jar-plugin rebuilt it)')
    text = log.read_text()
    if 'Including ' + pinned['artifact'] + ':jar:' + version + ' in the shaded jar.' not in text:
        raise RuntimeError('Reshade did not include the pinned runtime')
    if delivery.digest(folder / (artifact + '-' + version + '.jar')) != delivery.digest(runtime):
        raise RuntimeError('Reshade runtime changed')
    return jar


def check(classes, original_jar, jar, runtime, java_home, output, maven='mvn', plugins=None):
    classes, original_jar, jar, runtime, java_home = (Path(p).resolve(strict=True)
                                                      for p in (classes, original_jar, jar, runtime, java_home))
    if len({original_jar, jar, runtime}) != 3:
        raise RuntimeError('Shipped, pre-shade and runtime JARs must be distinct files')
    plugins = Path(plugins if plugins is not None else Path.home() / '.m2/repository').resolve(strict=True)
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    receipt = output / 'receipt.json'
    report = {'schema': SCHEMA, 'status': 'incomplete',
              'scope': 'Shipped quic JAR identity: the pinned relocation of the pre-shade library entries and the '
                       'pinned Maven Dafny runtime. maven-shade-plugin/ASM correctness is trusted; no new theorem.',
              'comparison': COMPARISON, 'commands': []}
    receipt.write_text(json.dumps(report, indent=2) + '\n')
    tool = Path(__file__).resolve()
    try:
        manifest_path = delivery.HERE / 'delivery.json'
        manifest = json.loads(manifest_path.read_text())
        pinned = contract(manifest)
        report['relocation'] = pinned
        report['pom'] = check_pom(delivery.ROOT, pinned)
        paths = {'jar': jar, 'original_jar': original_jar, 'runtime': runtime, 'manifest': manifest_path,
                 'quic_pom': delivery.ROOT / 'quic/pom.xml', 'root_pom': delivery.ROOT / 'pom.xml', 'tool': tool,
                 'delivery_tool': delivery.HERE / 'delivery.py'}
        report['inputs_before'] = {name: delivery.digest(path) for name, path in paths.items()}
        report['classes_before'] = delivery.file_map(classes)
        runtime_classes = delivery.check_runtime(runtime, manifest)
        frozen_runtime = output / 'runtime.jar'
        shutil.copyfile(runtime, frozen_runtime)
        delivery.check_runtime(frozen_runtime, manifest)

        original = entries(original_jar)
        shipped = entries(jar)
        runtime_entries = entries(frozen_runtime)
        library = {n: d for n, d in original.items() if d is not None and n != MANIFEST and not n.startswith(MAVEN_METADATA)}
        if {n: hashlib.sha256(d).hexdigest() for n, d in library.items()} != report['classes_before']:
            target = pinned['target'].replace('.', '/') + '/'
            if any(n.startswith(target) for n in library) and not any(n.startswith(target) for n in report['classes_before']):
                raise RuntimeError('Pre-shade JAR already holds the relocated runtime: it is a shaded JAR, '
                                   'not the JAR built from the classes directory')
            raise RuntimeError('Pre-shade JAR differs from the classes directory')
        if delivery.jar_class_map(original_jar, ['']) != {n: s for n, s in report['classes_before'].items() if n.endswith('.class')}:
            raise RuntimeError('Pre-shade JAR class identities differ from the classes directory')

        # Step 5: structure, independently of Maven.
        rules = pinned['rules']
        packages = [r['pattern'].replace('.', '/') for r in rules]
        runtime_files = {n: d for n, d in runtime_entries.items() if d is not None}
        excluded = set(pinned['excludes'])
        moved = {}
        for name, data in runtime_files.items():
            if name in excluded:
                continue
            target = relocated_name(name, rules)
            if target is None:
                raise RuntimeError('Runtime entry outside the relocated packages: ' + name)
            moved[target] = name
        if set(n for n in runtime_classes) != set(moved.values()):
            raise RuntimeError('Runtime class inventory differs from its relocated entries')
        leaked = sorted(n for n in shipped if any(n == p + '/' or n.startswith(p + '/') for p in packages))
        if leaked:
            raise RuntimeError('Shipped JAR keeps unrelocated runtime entries: ' + ', '.join(leaked[:5]))
        files = {n for n, d in shipped.items() if d is not None}
        if files != set(library) | {MANIFEST} | {n for n in original if n.startswith(MAVEN_METADATA) and original[n] is not None} | set(moved):
            raise RuntimeError('Shipped JAR entry set is not the pre-shade entries plus the relocated runtime')
        rewritten, unchanged = {}, {}
        for name in sorted(files):
            data = shipped[name]
            if not name.endswith('.class'):
                continue
            if delivery.class_owner(data) + '.class' != name:
                raise RuntimeError('Shipped class namespace/owner mismatch: ' + name)
            references = runtime_references(data, packages)
            if references:
                raise RuntimeError('Shipped class names an unrelocated runtime package: ' + name + ' ' + references[0])
            if name in library:
                before = runtime_references(library[name], packages)
                if before:
                    if data == library[name]:
                        raise RuntimeError('Library class kept its runtime references: ' + name)
                    rewritten[name] = hashlib.sha256(data).hexdigest()
                elif data != library[name]:
                    raise RuntimeError('Library class without runtime references changed: ' + name)
                else:
                    unchanged[name] = hashlib.sha256(data).hexdigest()
        for name in (MANIFEST,):
            if shipped.get(name) != original.get(name):
                raise RuntimeError('Shipped manifest differs from the pre-shade manifest')

        # Step 4: the same pinned relocation, again, and exact comparison of every entry.
        reshaded_jar = reshade(original_jar, frozen_runtime, manifest['runtime']['coordinate'].rsplit(':', 1)[1], pinned, output / 'reshade', maven, java_home, plugins, report)
        expected = entries(reshaded_jar)
        if set(shipped) != set(expected):
            missing = sorted(set(expected) - set(shipped))
            extra = sorted(set(shipped) - set(expected))
            raise RuntimeError('Shipped JAR entry set differs from the pinned relocation: missing %s extra %s'
                               % (missing[:5], extra[:5]))
        differing = sorted(n for n in shipped if shipped[n] != expected[n])
        if differing:
            raise RuntimeError('Shipped JAR bytes differ from the pinned relocation: %d entries, first %s'
                               % (len(differing), differing[0]))
        # Entry contents agree; the file must too, so no byte of ZIP structure is left unchecked.
        if delivery.digest(jar) != delivery.digest(reshaded_jar):
            raise RuntimeError('Shipped JAR file differs from the pinned relocation outside entry contents '
                               '(entry order, timestamps, attributes, extra fields, comment or bytes between records)')

        report['inputs_after'] = {name: delivery.digest(path) for name, path in paths.items()}
        report['classes_after'] = delivery.file_map(classes)
        delivery.check_runtime(runtime, manifest)
        delivery.check_runtime(frozen_runtime, manifest)
        if report['inputs_before'] != report['inputs_after'] or report['classes_before'] != report['classes_after']:
            raise RuntimeError('Inputs changed during the relocation check')
        shipped_classes = {n: hashlib.sha256(d).hexdigest() for n, d in shipped.items() if d is not None and n.endswith('.class')}
        report.update({
            'jar_sha256': report['inputs_before']['jar'], 'original_jar_sha256': report['inputs_before']['original_jar'],
            'runtime_sha256': report['inputs_before']['runtime'], 'manifest_sha256': report['inputs_before']['manifest'],
            'reshaded_jar_sha256': delivery.digest(reshaded_jar),
            'counts': {'entries': len(shipped), 'files': len(files), 'shipped_classes': len(shipped_classes),
                       'library_classes': sum(n.endswith('.class') for n in library),
                       'rewritten_library_classes': len(rewritten), 'unchanged_library_classes': len(unchanged),
                       'relocated_runtime_classes': sum(n.endswith('.class') for n in moved)},
            'relocated_runtime': {n: hashlib.sha256(shipped[n]).hexdigest() for n in sorted(moved)},
            'runtime_origin': {n: moved[n] for n in sorted(moved)},
            'rewritten_library_classes': rewritten,
            'classes': shipped_classes,
        })
        del report['classes_before'], report['classes_after']
        report['classes_tree_sha256'] = delivery.json_digest(delivery.file_map(classes))
        report['status'] = 'complete'
    except BaseException as error:
        report['status'] = 'failed'
        report['error'] = str(error)
        raise
    finally:
        receipt.write_text(json.dumps(report, indent=2) + '\n')
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('mode', choices=('check',))
    parser.add_argument('--classes', type=Path, default=delivery.ROOT / 'quic/target/classes')
    parser.add_argument('--jar', type=Path, help='shipped quic JAR (default: the declared Maven artifact)')
    parser.add_argument('--original-jar', type=Path, help='pre-shade JAR (default: original-<shipped name>)')
    parser.add_argument('--runtime', type=Path, required=True, help='pinned Maven Dafny runtime JAR')
    parser.add_argument('--java-home', type=Path, required=True, help='JDK that runs Maven for the second relocation')
    parser.add_argument('--maven', default='mvn')
    parser.add_argument('--maven-repository', type=Path, default=Path.home() / '.m2/repository',
                        help='local repository that holds maven-jar-plugin and maven-shade-plugin (read only)')
    parser.add_argument('--output', type=Path, required=True, help='fresh report directory')
    args = parser.parse_args()
    jar = args.jar or delivery.maven_jar(delivery.ROOT)
    original = args.original_jar or jar.with_name('original-' + jar.name)
    print(check(args.classes, original, jar, args.runtime, args.java_home, args.output, args.maven, args.maven_repository))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError, BadZipFile, zlib.error) as error:
        print('Relocation rejected: ' + str(error), file=sys.stderr)
        raise SystemExit(1)
