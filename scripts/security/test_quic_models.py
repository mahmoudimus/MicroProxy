"""Fail-closed tests for the QUIC protocol model runner; no network or TLC required."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import check_quic_models
from check_quic_models import classify, declared_invariants, load_manifest, main

PASS_OUTPUT = ("Model checking completed. No error has been found.\n"
               "4840516 states generated, 1382412 distinct states found, 0 states left on queue.\n"
               "The depth of the complete state graph search is 12.\n")
COUNTEREXAMPLE_OUTPUT = ("Error: Invariant ChosenIsAuthenticated is violated.\n"
                         "Error: The behavior up to this point is:\nState 1: <Initial predicate>\n"
                         "323284 states generated, 136161 distinct states found, 97984 states left on queue.\n"
                         "The depth of the complete state graph search is 5.\n")
SAFE = {"module": "formal/tla/M.tla", "config": "formal/tla/M-safe.cfg", "expect": "pass"}
WEAK = {"module": "formal/tla/M.tla", "config": "formal/tla/M-weak.cfg", "expect": "counterexample",
        "invariant": "ChosenIsAuthenticated"}
CFG = "SPECIFICATION Spec\nCONSTANTS\n    Check = TRUE\nINVARIANTS\n    TypeOK\n    ChosenIsAuthenticated\n"


class QuicModelManifestTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "formal/tla").mkdir(parents=True)
        (self.root / "formal/tla/M.tla").write_text("---- MODULE M ----\n====\n")
        for name in ("M-safe.cfg", "M-weak.cfg"):
            (self.root / "formal/tla" / name).write_text(CFG)

    def manifest(self, cases, **overrides):
        document = {"schema": "microproxy.quic-models/1", "scope": "design model", "cases": cases}
        document.update(overrides)
        path = self.root / "manifest.json"
        path.write_text(json.dumps(document))
        return path

    def test_accepts_a_model_with_positive_and_negative_controls(self):
        self.assertEqual([SAFE, WEAK], load_manifest(self.manifest([SAFE, WEAK]), self.root))

    def test_rejects_a_model_without_a_negative_control(self):
        with self.assertRaisesRegex(ValueError, "lacks a negative control"):
            load_manifest(self.manifest([SAFE]), self.root)

    def test_rejects_a_model_without_a_positive_control(self):
        with self.assertRaisesRegex(ValueError, "lacks a positive control"):
            load_manifest(self.manifest([WEAK]), self.root)

    def test_controls_are_required_per_model_not_per_manifest(self):
        (self.root / "formal/tla/N.tla").write_text("---- MODULE N ----\n====\n")
        (self.root / "formal/tla/N-safe.cfg").write_text(CFG)
        other = dict(SAFE, module="formal/tla/N.tla", config="formal/tla/N-safe.cfg")
        with self.assertRaisesRegex(ValueError, "N.tla lacks a negative control"):
            load_manifest(self.manifest([SAFE, WEAK, other]), self.root)

    def test_counterexample_must_name_an_invariant_the_config_checks(self):
        for case in (dict(WEAK, invariant="NotChecked"), {k: v for k, v in WEAK.items() if k != "invariant"}):
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, "must name an invariant"):
                load_manifest(self.manifest([SAFE, case]), self.root)

    def test_pass_case_may_not_name_an_expected_violation(self):
        with self.assertRaisesRegex(ValueError, "names no expected invariant"):
            load_manifest(self.manifest([dict(SAFE, invariant="TypeOK"), WEAK]), self.root)

    def test_config_without_invariants_is_rejected(self):
        (self.root / "formal/tla/M-safe.cfg").write_text("SPECIFICATION Spec\n")
        with self.assertRaisesRegex(ValueError, "checks no invariant"):
            load_manifest(self.manifest([SAFE, WEAK]), self.root)

    def test_rejects_unknown_expectation_schema_and_fields(self):
        with self.assertRaisesRegex(ValueError, "expect must be"):
            load_manifest(self.manifest([dict(SAFE, expect="fail"), WEAK]), self.root)
        with self.assertRaisesRegex(ValueError, "schema"):
            load_manifest(self.manifest([SAFE, WEAK], schema="other/1"), self.root)
        with self.assertRaisesRegex(ValueError, "scope"):
            load_manifest(self.manifest([SAFE, WEAK], scope=" "), self.root)
        with self.assertRaisesRegex(ValueError, "Unknown"):
            load_manifest(self.manifest([dict(SAFE, workers=4), WEAK]), self.root)
        with self.assertRaisesRegex(ValueError, "no cases"):
            load_manifest(self.manifest([]), self.root)

    def test_rejects_missing_and_escaping_paths(self):
        (self.root / "outside.tla").write_text("---- MODULE outside ----\n====\n")
        for case in (dict(SAFE, config="formal/tla/Missing.cfg"), dict(SAFE, module="outside.tla"),
                     dict(SAFE, module="formal/tla/../../outside.tla")):
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, "existing file under formal/tla"):
                load_manifest(self.manifest([case, WEAK]), self.root)

    def test_rejects_a_duplicate_config(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            load_manifest(self.manifest([SAFE, WEAK, SAFE]), self.root)

    def test_minimum_distinct_states_must_be_positive(self):
        for minimum in (0, -1, "1", 1.5):
            with self.subTest(minimum=minimum), self.assertRaisesRegex(ValueError, "min_distinct_states"):
                load_manifest(self.manifest([dict(SAFE, min_distinct_states=minimum), WEAK]), self.root)

    def test_committed_manifest_is_valid(self):
        cases = load_manifest(check_quic_models.ROOT / check_quic_models.MANIFEST)
        modules = {case["module"] for case in cases}
        self.assertIn("formal/tla/VersionSelection.tla", modules)
        weak = [case for case in cases if case["config"].endswith("VersionSelection-weak.cfg")]
        self.assertEqual("counterexample", weak[0]["expect"])
        safe = [case for case in cases if case["config"].endswith("VersionSelection-safe.cfg")]
        self.assertEqual("pass", safe[0]["expect"])


class QuicModelResultTest(unittest.TestCase):
    def test_complete_pass_and_named_counterexample_are_accepted(self):
        summary = classify(SAFE, 0, PASS_OUTPUT)
        self.assertEqual((1382412, 0, 12), (summary["distinct_states"], summary["states_left_on_queue"],
                                            summary["depth"]))
        self.assertEqual(136161, classify(WEAK, 12, COUNTEREXAMPLE_OUTPUT)["distinct_states"])

    def test_vacuous_or_incomplete_pass_output_is_rejected(self):
        for code, text in (
            (0, ""),
            (0, "Model checking completed. No error has been found.\n"),
            (0, PASS_OUTPUT.replace("Model checking completed. No error has been found.\n", "")),
            (0, PASS_OUTPUT.replace(", 0 states left on queue", ", 7 states left on queue")),
            (0, PASS_OUTPUT.replace("1382412 distinct", "0 distinct")),
            (1, PASS_OUTPUT),
            (-9, PASS_OUTPUT),
            (0, "Error: Invariant TypeOK is violated.\n" + PASS_OUTPUT),
        ):
            with self.subTest(code=code, text=text[:60]), self.assertRaises(RuntimeError):
                classify(SAFE, code, text)

    def test_expected_counterexample_that_passes_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "configuration passed"):
            classify(WEAK, 0, PASS_OUTPUT)
        with self.assertRaisesRegex(RuntimeError, "configuration passed"):
            classify(WEAK, 12, PASS_OUTPUT)

    def test_counterexample_requires_exit_twelve_named_invariant_and_trace(self):
        for code, text in (
            (1, COUNTEREXAMPLE_OUTPUT),
            (-9, COUNTEREXAMPLE_OUTPUT),
            (11, COUNTEREXAMPLE_OUTPUT),
            (12, COUNTEREXAMPLE_OUTPUT.replace("ChosenIsAuthenticated", "TypeOK")),
            (12, COUNTEREXAMPLE_OUTPUT.replace("Error: The behavior up to this point is:\n", "")),
            (12, "Error: Invariant TypeOK is violated.\n" + COUNTEREXAMPLE_OUTPUT),
            (12, "Error: Invariant ChosenIsAuthenticated is violated.\n"),
        ):
            with self.subTest(code=code, text=text[:60]), self.assertRaises(RuntimeError):
                classify(WEAK, code, text)

    def test_distinct_state_count_must_be_positive(self):
        with self.assertRaisesRegex(RuntimeError, "no distinct states"):
            classify(WEAK, 12, COUNTEREXAMPLE_OUTPUT.replace("136161 distinct", "0 distinct"))
        with self.assertRaisesRegex(RuntimeError, "no distinct states"):
            classify(SAFE, 0, PASS_OUTPUT.replace("1382412 distinct", "0 distinct"))

    def test_pass_below_reviewed_minimum_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "fewer than the reviewed"):
            classify(dict(SAFE, min_distinct_states=2_000_000), 0, PASS_OUTPUT)

    def test_declared_invariants_reads_only_invariant_sections(self):
        text = ("SPECIFICATION Spec \\* TypeOK here is a comment\nCONSTANTS\n    Check = TRUE\n"
                "INVARIANT TypeOK\nINVARIANTS\n    A\n    B \\* trailing\nPROPERTY Live\n")
        self.assertEqual(["TypeOK", "A", "B"], declared_invariants(text))


class QuicModelRunnerTest(unittest.TestCase):
    def test_missing_or_corrupt_tlc_is_rejected_and_old_report_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output, cache = root / "out", root / "cache"
            output.mkdir()
            cache.mkdir()
            (output / "report.json").write_text('{"old_success":true}')
            with self.assertRaisesRegex(RuntimeError, "TLC jar missing"):
                main(["--cache", str(cache), "--output", str(output)])
            self.assertFalse((output / "report.json").exists(), "A failed run must not retain a success report")
            (cache / "tla2tools-1.7.4.jar").write_bytes(b"not the pinned jar")
            with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
                main(["--cache", str(cache), "--output", str(output)])

    def test_unexpected_tlc_result_fails_the_run(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "out"

            def tlc(command, **kwargs):
                kwargs["stdout"].write(PASS_OUTPUT)  # every case passes, so negative controls fail
                return subprocess.CompletedProcess(command, 0)

            with patch("check_quic_models.digest", side_effect=lambda path: "pinned"), \
                    patch("check_quic_models.tool_paths",
                          return_value=({"tlc": {"sha256": "pinned"}}, None, None, Path(__file__))), \
                    patch("check_quic_models.subprocess.run", side_effect=tlc):
                with self.assertRaisesRegex(RuntimeError, "Expected counterexample was not found"):
                    main(["--output", str(output)])
            self.assertFalse((output / "report.json").exists())


if __name__ == "__main__":
    unittest.main()
