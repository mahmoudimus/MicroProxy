"""The image wrapper must reject unsupported inputs before simulator setup."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


WRAPPER = Path(__file__).with_name("run_endpoint.sh")


class WrapperContractTest(unittest.TestCase):
    def test_unsupported_inputs_need_no_setup_certificates_or_network(self):
        for role, case in [("client", "unknown-case"), ("server", "unknown-case"),
                           ("unknown-role", "handshake"), ("server", "keyupdate"),
                           ("client", "versionnegotiation")]:
            with self.subTest(role=role, case=case):
                env = dict(os.environ, ROLE=role, TESTCASE=case)
                env.pop("MICROPROXY_INTEROP_SKIP_SETUP", None)
                result = subprocess.run(["bash", str(WRAPPER)], env=env,
                                        capture_output=True, text=True, timeout=5)
                self.assertEqual(127, result.returncode, result.stderr)
                self.assertEqual("", result.stdout)
                self.assertEqual("", result.stderr)

    def test_connection_migration_reaches_the_endpoint_in_both_roles(self):
        # A stand-in java echoes its arguments, so only the wrapper's case gate is exercised.
        with tempfile.TemporaryDirectory() as directory:
            java = Path(directory, "java")
            java.write_text('#!/usr/bin/env bash\necho "java $*"\n')
            java.chmod(0o755)
            for role in ("client", "server"):
                with self.subTest(role=role):
                    env = dict(os.environ, ROLE=role, TESTCASE="connectionmigration",
                               MICROPROXY_INTEROP_SKIP_SETUP="1",
                               PATH=directory + os.pathsep + os.environ.get("PATH", ""))
                    result = subprocess.run(["bash", str(WRAPPER)], env=env,
                                            capture_output=True, text=True, timeout=5)
                    self.assertEqual(0, result.returncode, result.stderr)
                    self.assertIn("java --enable-native-access=ALL-UNNAMED -Xms16m -Xmx512m -jar /opt/microproxy/quic-interop.jar",
                                  result.stdout)

    def test_v2_reaches_the_endpoint_in_both_roles(self):
        # The runner sends TESTCASE=v2 to both endpoints; the stand-in java shows the wrapper starts the endpoint.
        with tempfile.TemporaryDirectory() as directory:
            java = Path(directory, "java")
            java.write_text('#!/usr/bin/env bash\necho "java $*"\n')
            java.chmod(0o755)
            for role in ("client", "server"):
                with self.subTest(role=role):
                    env = dict(os.environ, ROLE=role, TESTCASE="v2", MICROPROXY_INTEROP_SKIP_SETUP="1",
                               PATH=directory + os.pathsep + os.environ.get("PATH", ""))
                    result = subprocess.run(["bash", str(WRAPPER)], env=env,
                                            capture_output=True, text=True, timeout=5)
                    self.assertEqual(0, result.returncode, result.stderr)
                    self.assertIn("java --enable-native-access=ALL-UNNAMED -Xms16m -Xmx512m -jar /opt/microproxy/quic-interop.jar",
                                  result.stdout)

    def test_ecn_reaches_the_endpoint_in_both_roles(self):
        # The runner sends TESTCASE=ecn to both endpoints; native access is enabled for the FFM ECN socket.
        with tempfile.TemporaryDirectory() as directory:
            java = Path(directory, "java")
            java.write_text('#!/usr/bin/env bash\necho "java $*"\n')
            java.chmod(0o755)
            for role in ("client", "server"):
                with self.subTest(role=role):
                    env = dict(os.environ, ROLE=role, TESTCASE="ecn", MICROPROXY_INTEROP_SKIP_SETUP="1",
                               PATH=directory + os.pathsep + os.environ.get("PATH", ""))
                    result = subprocess.run(["bash", str(WRAPPER)], env=env,
                                            capture_output=True, text=True, timeout=5)
                    self.assertEqual(0, result.returncode, result.stderr)
                    self.assertIn("java --enable-native-access=ALL-UNNAMED -Xms16m -Xmx512m -jar /opt/microproxy/quic-interop.jar",
                                  result.stdout)


if __name__ == "__main__":
    unittest.main()
