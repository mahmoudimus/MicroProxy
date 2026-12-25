import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import native_image

A = {'type': 'org.microproxy.A', 'methods': [{'name': 'run', 'parameterTypes': ['int']}], 'fields': [{'name': 'x'}]}
CALL = {'returnType': 'jint', 'parameterTypes': ['jint']}


class Metadata(unittest.TestCase):
    def test_what_is_not_told_is_missing(self):
        traced = {'reflection': [A], 'resources': [{'glob': 'org/microproxy/lib/a.star'}], 'foreign': {'downcalls': [CALL]}}
        self.assertEqual(['downcall', 'field', 'method', 'resource', 'type'], [f[0] for f in native_image.missing(traced, {})])
        self.assertEqual([], native_image.missing(traced, traced))
        self.assertEqual([], native_image.missing(
            traced, {'reflection': [{'type': 'org.microproxy.A', 'allDeclaredMethods': True, 'fields': [{'name': 'x'}]}]},
            {'resources': [{'glob': 'org/microproxy/lib/**'}], 'foreign': {'downcalls': [CALL]}}))
        # Another method of the same name, and another file beside the folder, are other things
        self.assertEqual(1, len(native_image.missing(
            {'reflection': [{'type': 'org.microproxy.A', 'methods': [{'name': 'run', 'parameterTypes': []}]}]}, {'reflection': [A]})))
        self.assertEqual(1, len(native_image.missing({'resources': [{'glob': 'org/microproxy/library'}]},
                                                     {'resources': [{'glob': 'org/microproxy/lib/**'}]})))

    def test_the_jdks_own_classes_are_left_out(self):
        document = {'reflection': [A, {'type': 'sun.security.provider.SHA'}, {'type': 'java.lang.foreign.Arena'},
                                   {'type': {'proxy': ['java.util.Map', 'java.io.Closeable']}}],
                    'resources': [{'glob': 'org/microproxy/a'}, {'module': 'java.base', 'glob': 'x'}, {'bundle': 'b'}],
                    'foreign': {'downcalls': [CALL]}}
        ours = native_image.only_ours(document)
        self.assertEqual(['org.microproxy.A', 'java.lang.foreign.Arena'], [e['type'] for e in ours['reflection']])
        self.assertEqual([{'glob': 'org/microproxy/a'}], ours['resources'])
        self.assertEqual([CALL], ours['foreign']['downcalls'])

    def test_a_proxy_of_an_interface_of_ours_counts(self):
        proxy = {'type': {'proxy': ['java.lang.AutoCloseable', 'org.microproxy.annot.X']}}
        traced = native_image.only_ours({'reflection': [proxy]})
        self.assertEqual([proxy], traced['reflection'])
        self.assertEqual(1, len(native_image.missing(traced, {'reflection': [A]})))
        self.assertEqual([], native_image.missing(traced, native_image.merged([{'reflection': [A]}, traced])))
        with tempfile.TemporaryDirectory() as folder:
            jar = Path(folder) / 'a.jar'
            zipfile.ZipFile(jar, 'w').close()
            self.assertEqual(['org.microproxy.annot.X'], native_image.stale(jar, traced))

    def test_merging_loses_nothing_and_reads_back(self):
        other = {'reflection': [{'type': 'org.microproxy.A', 'fields': [{'name': 'y'}]}, {'type': 'org.microproxy.B'}]}
        both = native_image.merged([{'reflection': [A]}, other, other])
        self.assertEqual(both, json.loads(native_image.text(both)))
        self.assertEqual([], native_image.missing({'reflection': [A]}, both))
        self.assertEqual([], native_image.missing(other, both))
        self.assertEqual(2, len(both['reflection']))

    def test_a_class_that_is_gone_is_named(self):
        with tempfile.TemporaryDirectory() as folder:
            jar = Path(folder) / 'a.jar'
            with zipfile.ZipFile(jar, 'w') as files:
                files.writestr('org/microproxy/A.class', '')
            names = {'reflection': [A, {'type': 'org.microproxy.B$1'}, {'type': 'java.lang.foreign.Arena'}]}
            self.assertEqual(['org.microproxy.B$1'], native_image.stale(jar, names))

    def test_the_launchers_options_are_known(self):
        options = native_image.launcher_options()
        self.assertGreater(len(options), 200)
        self.assertTrue({'--port', '--mitm', '--otel'} <= options)
        left_out = [name for names in native_image.LEFT_OUT.values() for name in names]
        self.assertEqual([], [name for name in left_out if name not in options], 'no longer there')
        self.assertEqual(len(left_out), len(set(left_out)))
        # A new option shows up as not given
        *_, (_, unknown) = native_image.gaps(options - {'--mitm', '--help'})
        self.assertEqual({'--mitm'}, unknown)


if __name__ == '__main__':
    unittest.main()
