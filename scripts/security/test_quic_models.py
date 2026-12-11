"""Fail-closed tests for the QUIC protocol model runner; no network or TLC required."""
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import check_quic_models
from check_quic_models import (case_name, classify, declared_invariants, declared_properties, load_manifest, main,
                               mutated_module)

PASS_OUTPUT = ("Model checking completed. No error has been found.\n"
               "  Estimates of the probability that TLC did not check all reachable states\n"
               "  because two distinct states had the same fingerprint:\n"
               "  calculated (optimistic):  val = 3.7E-7\n"
               "  based on the actual fingerprints:  val = 4.9E-7\n"
               "5684176 states generated, 1685108 distinct states found, 0 states left on queue.\n"
               "The depth of the complete state graph search is 12.\n")
COUNTEREXAMPLE_OUTPUT = ("Error: Invariant ChosenIsAuthenticated is violated.\n"
                         "Error: The behavior up to this point is:\nState 1: <Initial predicate>\n"
                         "323284 states generated, 136161 distinct states found, 97984 states left on queue.\n"
                         "The depth of the complete state graph search is 5.\n")
SAFE = {"module": "formal/tla/M.tla", "config": "formal/tla/M-safe.cfg", "expect": "pass"}
WEAK = {"module": "formal/tla/M.tla", "config": "formal/tla/M-weak.cfg", "expect": "counterexample",
        "invariant": "ChosenIsAuthenticated"}
CFG = "SPECIFICATION Spec\nCONSTANTS\n    Check = TRUE\nINVARIANTS\n    TypeOK\n    ChosenIsAuthenticated\n"
MODULE = "---- MODULE M ----\nGuard == x = 1 /\\ y = 2\n====\n"
MUTANT = dict(WEAK, config="formal/tla/M-safe.cfg", name="M-mutant-no-y",
              mutation=[{"replace": " /\\ y = 2", "with": ""}])
LIVE_CFG = "SPECIFICATION LiveSpec\nINVARIANTS\n    TypeOK\nPROPERTY\n    EventuallyDone\n"
LIVE = {"module": "formal/tla/M.tla", "config": "formal/tla/M-live.cfg", "expect": "counterexample",
        "property": "EventuallyDone"}
LIVE_PASS_OUTPUT = PASS_OUTPUT.replace(
    "Model checking completed.",
    "Checking temporal properties for the complete state space with 1685108 total distinct states at "
    "(2026-12-11 02:23:41)\nFinished checking temporal properties in 16s\nModel checking completed.")
# TLC 2.19 prints this when the checked properties form more than one tableau branch: two
# PROPERTIES, or one property that is a conjunction of leads-to formulas.
BRANCHES_PASS_OUTPUT = LIVE_PASS_OUTPUT.replace(
    "Checking temporal properties", "Checking 2 branches of temporal properties")
TEMPORAL_OUTPUT = ("Checking temporal properties for the complete state space with 3 total distinct states\n"
                   "Error: Temporal properties were violated.\n"
                   "Error: The following behavior constitutes a counter-example:\nState 1: <Initial predicate>\n"
                   "State 2: Stuttering\n6 states generated, 3 distinct states found, 0 states left on queue.\n")


class QuicModelManifestTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "formal/tla").mkdir(parents=True)
        (self.root / "formal/tla/M.tla").write_text(MODULE)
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

    def test_accepts_a_mutation_case_and_applies_it_to_a_copy(self):
        self.assertEqual([SAFE, WEAK, MUTANT], load_manifest(self.manifest([SAFE, WEAK, MUTANT]), self.root))
        self.assertEqual("---- MODULE M ----\nGuard == x = 1\n====\n", mutated_module(MUTANT, self.root))
        self.assertEqual(MODULE, (self.root / "formal/tla/M.tla").read_text())
        self.assertEqual(MODULE, mutated_module(SAFE, self.root))

    def test_a_mutation_counts_as_a_negative_control(self):
        self.assertEqual([SAFE, MUTANT], load_manifest(self.manifest([SAFE, MUTANT]), self.root))

    def test_rejects_a_mutation_whose_text_is_absent_or_ambiguous(self):
        for module in ("---- MODULE M ----\nGuard == x = 1\n====\n",
                       "---- MODULE M ----\nGuard == x = 1 /\\ y = 2 /\\ y = 2\n====\n"):
            (self.root / "formal/tla/M.tla").write_text(module)
            with self.subTest(module=module), self.assertRaisesRegex(ValueError, "exactly once"):
                load_manifest(self.manifest([SAFE, WEAK, MUTANT]), self.root)

    def test_rejects_a_malformed_mutation_case(self):
        step = {"replace": " /\\ y = 2", "with": ""}
        for case, message in (
            (dict(MUTANT, expect="pass", invariant=None), "must expect a counterexample"),
            ({k: v for k, v in MUTANT.items() if k != "name"}, "needs a name"),
            (dict(MUTANT, name="../escape"), "letters, digits"),
            (dict(MUTANT, mutation=[]), "non-empty list"),
            (dict(MUTANT, mutation=step), "non-empty list"),
            (dict(MUTANT, mutation=[dict(step, replace="")]), "non-empty replace"),
            (dict(MUTANT, mutation=[dict(step, extra="x")]), "non-empty replace"),
            (dict(MUTANT, mutation=[dict(step, **{"with": step["replace"]})]), "different with"),
            (dict(MUTANT, mutation=[{"replace": " /\\ y = 2"}]), "non-empty replace"),
        ):
            if case.get("invariant") is None:
                case = {k: v for k, v in case.items() if k != "invariant"}
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, message):
                load_manifest(self.manifest([SAFE, WEAK, case]), self.root)

    def test_rejects_a_duplicate_case_name(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            load_manifest(self.manifest([SAFE, WEAK, MUTANT, MUTANT]), self.root)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            load_manifest(self.manifest([SAFE, WEAK, dict(MUTANT, name="M-safe")]), self.root)

    def test_accepts_a_temporal_counterexample_whose_config_checks_only_that_property(self):
        (self.root / "formal/tla/M-live.cfg").write_text(LIVE_CFG)
        self.assertEqual([SAFE, LIVE], load_manifest(self.manifest([SAFE, LIVE]), self.root))

    def test_rejects_a_temporal_counterexample_tlc_could_not_attribute(self):
        # TLC does not name the violated property, so the config must check exactly the expected one
        for cfg in ("SPECIFICATION LiveSpec\nINVARIANT TypeOK\n",
                    "SPECIFICATION LiveSpec\nINVARIANT TypeOK\nPROPERTY Other\n",
                    LIVE_CFG + "PROPERTIES Other\n"):
            (self.root / "formal/tla/M-live.cfg").write_text(cfg)
            with self.subTest(cfg=cfg), self.assertRaisesRegex(ValueError, "exactly its property"):
                load_manifest(self.manifest([SAFE, LIVE]), self.root)
        (self.root / "formal/tla/M-live.cfg").write_text(LIVE_CFG)
        with self.assertRaisesRegex(ValueError, "exactly its property"):
            load_manifest(self.manifest([SAFE, dict(LIVE, property=["EventuallyDone"])]), self.root)

    def test_rejects_a_case_naming_both_an_invariant_and_a_property(self):
        (self.root / "formal/tla/M-live.cfg").write_text(LIVE_CFG)
        with self.assertRaisesRegex(ValueError, "not both"):
            load_manifest(self.manifest([SAFE, dict(LIVE, invariant="TypeOK")]), self.root)

    def test_pass_case_may_not_name_an_expected_property_violation(self):
        with self.assertRaisesRegex(ValueError, "names no expected invariant"):
            load_manifest(self.manifest([dict(SAFE, property="EventuallyDone"), WEAK]), self.root)

    def test_committed_manifest_is_valid(self):
        cases = load_manifest(check_quic_models.ROOT / check_quic_models.MANIFEST)
        modules = {case["module"] for case in cases}
        self.assertIn("formal/tla/VersionSelection.tla", modules)
        weak = [case for case in cases if case["config"].endswith("VersionSelection-weak.cfg")]
        self.assertEqual("counterexample", weak[0]["expect"])
        safe = [case for case in cases if case["config"].endswith("VersionSelection-safe.cfg")]
        self.assertEqual("pass", safe[0]["expect"])

    def test_committed_manifest_refutes_each_modeled_client_guard(self):
        # Each RFC rule the README credits the model with must be needed by the safe configuration:
        # dropping it from a copy of the module must produce a named counterexample.
        cases = load_manifest(check_quic_models.ROOT / check_quic_models.MANIFEST)
        mutants = {case["name"]: case for case in cases
                   if "mutation" in case and case["module"].endswith("VersionSelection.tla")}
        expected = {
            "VersionSelection-mutant-vn-lists-original": ("original \\notin m.vs", "VnNeedsEarlyForgery"),
            "VersionSelection-mutant-vn-after-packet": ("~cGotPacket /\\ ~cActedOnVn", "VnNeedsEarlyForgery"),
            "VersionSelection-mutant-vn-twice": ("~cActedOnVn /\\ original", "TypeOK"),
            "VersionSelection-mutant-retry-any-version": ("m.ver = cChosen", "RetryAnswersOwnFlight"),
            "VersionSelection-mutant-switch-unoffered": ("m.ver \\in cOffer", "TypeOK"),
            "VersionSelection-mutant-server-no-chosen-check": ("m.chosen # m.ver", "NoDowngrade"),
        }
        self.assertEqual(set(expected), set(mutants))
        for name, (guard, invariant) in expected.items():
            case = mutants[name]
            with self.subTest(name=name):
                self.assertTrue(case["config"].endswith("VersionSelection-safe.cfg"))
                self.assertEqual(invariant, case["invariant"])
                original = (check_quic_models.ROOT / case["module"]).read_text()
                self.assertIn(guard, original)
                self.assertNotIn(guard, mutated_module(case))

    def test_committed_partial_reset_cases(self):
        # The safe configuration checks the liveness property under the fair specification; the
        # unsafe sender that frees the reliable prefix is refuted both as safety and as liveness.
        cases = load_manifest(check_quic_models.ROOT / check_quic_models.MANIFEST)
        mine = {case_name(case): case for case in cases if case["module"] == "formal/tla/PartialReset.tla"}
        root = check_quic_models.ROOT
        safe = (root / "formal/tla/PartialReset-safe.cfg").read_text()
        self.assertEqual("pass", mine["PartialReset-safe"]["expect"])
        self.assertIn("SPECIFICATION LiveSpec", safe)
        self.assertIn("EarlyRelease = FALSE", safe)
        self.assertEqual(["EventuallyClosed"], declared_properties(safe))
        for invariant in ("NoPrematureEOF", "PrefixDeliveredBeforeReset", "PrefixRecoverable",
                          "ReceiverCanFinish", "SenderBounded", "ReceiverBounded", "NoProtocolError"):
            self.assertIn(invariant, declared_invariants(safe))
        for name, expected in (("PartialReset-early-release", ("invariant", "PrefixRecoverable")),
                               ("PartialReset-early-release-liveness", ("property", "EventuallyClosed"))):
            with self.subTest(name=name):
                self.assertEqual(expected[1], mine[name][expected[0]])
                self.assertIn("EarlyRelease = TRUE", (root / mine[name]["config"]).read_text())
        mutants = {name: case for name, case in mine.items() if "mutation" in case}
        # name: (text of the rule the mutant deletes or weakens, invariant or property, expected violation)
        prefix, invariant, prop = "PartialReset-mutant-", "invariant", "property"
        expected = {
            "reset-before-prefix": ("rRel # None /\\ rRead >= rRel", invariant, "PrefixDeliveredBeforeReset"),
            "reset-as-eof": ("rApp' = \"reset\"", invariant, "NoPrematureEOF"),
            "receiver-raises-reliable-size": ("Min(rRel, r)", invariant, "ReceiverCanFinish"),
            "sender-raises-reliable-size": ("r < sRel", invariant, "PrefixRecoverable"),
            "sender-keeps-past-reliable": ("{o \\in buf : o < r}", invariant, "SenderBounded"),
            "reset-ack-any-size": ("/\\ r = sRel", invariant, "ReceiverCanFinish"),
            "final-size-ignores-reliable": ("Max(sSentHigh, r)", invariant, "NoProtocolError"),
            "final-size-is-reliable": ("Max(sSentHigh, r)", invariant, "NoProtocolError"),
            "receiver-keeps-past-reliable": ("(rRel = None \\/ o < rRel)", invariant, "ReceiverBounded"),
            "stop-sending-ignored": ("/\\ Live /\\ rApp = \"stopped\"", prop, "EventuallyClosed"),
            "reset-retransmission-unfair": ("WF_vars(RetransmitReset)", prop, "EventuallyClosed"),
        }
        expected = {prefix + name: value for name, value in expected.items()}
        self.assertEqual(set(expected), set(mutants))
        original = (root / "formal/tla/PartialReset.tla").read_text()
        for name, (guard, kind, target) in expected.items():
            case = mutants[name]
            with self.subTest(name=name):
                self.assertTrue(case["config"].endswith("PartialReset-safe.cfg"))
                self.assertEqual(target, case[kind])
                self.assertIn(guard, original)
                self.assertNotIn(guard, mutated_module(case))

    def test_readme_mutation_tables_match_the_manifest(self):
        # Each "Case (`<Module>-mutant-...`)" table in the README lists exactly the committed mutants
        # of that module, each with the invariant or property it must violate (exit 13 for a property).
        root = check_quic_models.ROOT
        cases = load_manifest(root / check_quic_models.MANIFEST)
        lines = (root / "formal/tla/README.md").read_text().splitlines()
        header = re.compile(r"^\| Case \(`(\w+)-mutant-\.\.\.`\) \|")
        row = re.compile(r"^\| `([a-z0-9-]+)` \| (.+) \| `(\w+)`(.*) \|$")
        tables = [(index, match.group(1)) for index, line in enumerate(lines) if (match := header.match(line))]
        self.assertEqual(["VersionSelection", "PartialReset"], [module for _, module in tables])
        for start, module in tables:
            with self.subTest(module=module):
                listed = {}
                for line in lines[start + 2:]:
                    if not line.startswith("|"):
                        break
                    match = row.match(line)
                    self.assertIsNotNone(match, line)
                    listed[f"{module}-mutant-{match.group(1)}"] = (match.group(3), match.group(4))
                mutants = {case["name"]: case for case in cases
                           if "mutation" in case and case["module"] == f"formal/tla/{module}.tla"}
                self.assertEqual(set(mutants), set(listed))
                for name, (target, rest) in listed.items():
                    case = mutants[name]
                    self.assertEqual(case.get("invariant", case.get("property")), target, name)
                    self.assertEqual("property" in case, "(exit 13)" in rest, name)


    def test_readme_java_columns_name_the_commit_they_read(self):
        # A "Rule | Model | Java" table records the Java read at one commit. Its header must name that commit,
        # the one the paragraph below the table gives, rather than claim to describe the current main.
        lines = (check_quic_models.ROOT / "formal/tla/README.md").read_text().splitlines()
        header = re.compile(r"^\| Rule \| Model \| Java (.+) \|$")
        tables = [(index, match.group(1)) for index, line in enumerate(lines) if (match := header.match(line))]
        self.assertEqual(2, len(tables))
        for index, label in tables:
            with self.subTest(line=index + 1):
                named = re.fullmatch(r"at `([0-9a-f]{8,40})`", label)
                self.assertIsNotNone(named, f"Java column header {label!r} does not name a commit")
                end = next(i for i in range(index + 2, len(lines)) if not lines[i].startswith("|"))
                below = " ".join(lines[end:end + 4])
                read = re.search(r"The Java column records the code read at (?:commit )?([0-9a-f]{8,40})", below)
                self.assertIsNotNone(read, below)
                self.assertEqual(read.group(1), named.group(1))


class QuicModelResultTest(unittest.TestCase):
    def test_complete_pass_and_named_counterexample_are_accepted(self):
        summary = classify(SAFE, 0, PASS_OUTPUT)
        self.assertEqual((1685108, 0, 12), (summary["distinct_states"], summary["states_left_on_queue"],
                                            summary["depth"]))
        self.assertEqual(136161, classify(WEAK, 12, COUNTEREXAMPLE_OUTPUT)["distinct_states"])

    def test_pass_records_tlc_fingerprint_collision_estimates_verbatim(self):
        summary = classify(SAFE, 0, PASS_OUTPUT)
        self.assertEqual(("3.7E-7", "4.9E-7"), (summary["fingerprint_collision_calculated"],
                                                summary["fingerprint_collision_observed"]))
        counterexample = classify(WEAK, 12, COUNTEREXAMPLE_OUTPUT)
        self.assertIsNone(counterexample["fingerprint_collision_calculated"])
        self.assertIsNone(counterexample["fingerprint_collision_observed"])

    def test_mutation_case_is_named_and_reports_its_mutation(self):
        summary = classify(MUTANT, 12, COUNTEREXAMPLE_OUTPUT)
        self.assertEqual("M-mutant-no-y", summary["case"])
        self.assertEqual(MUTANT["mutation"], summary["mutation"])

    def test_vacuous_or_incomplete_pass_output_is_rejected(self):
        for code, text in (
            (0, ""),
            (0, "Model checking completed. No error has been found.\n"),
            (0, PASS_OUTPUT.replace("Model checking completed. No error has been found.\n", "")),
            (0, PASS_OUTPUT.replace(", 0 states left on queue", ", 7 states left on queue")),
            (0, PASS_OUTPUT.replace("1685108 distinct", "0 distinct")),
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
            classify(SAFE, 0, PASS_OUTPUT.replace("1685108 distinct", "0 distinct"))

    def test_pass_below_reviewed_minimum_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "fewer than the reviewed"):
            classify(dict(SAFE, min_distinct_states=2_000_000), 0, PASS_OUTPUT)

    def test_temporal_counterexample_is_accepted_and_reported(self):
        summary = classify(LIVE, 13, TEMPORAL_OUTPUT)
        self.assertEqual(("EventuallyDone", None, 3), (summary["property"], summary["invariant"],
                                                       summary["distinct_states"]))

    def test_temporal_counterexample_requires_exit_thirteen_violation_and_trace(self):
        for code, text in (
            (12, TEMPORAL_OUTPUT),
            (1, TEMPORAL_OUTPUT),
            (-9, TEMPORAL_OUTPUT),
            (13, TEMPORAL_OUTPUT.replace("Error: Temporal properties were violated.\n", "")),
            (13, TEMPORAL_OUTPUT.replace("Error: The following behavior constitutes a counter-example:\n", "")),
            (13, "Error: Invariant TypeOK is violated.\n" + TEMPORAL_OUTPUT),
            (13, COUNTEREXAMPLE_OUTPUT),
        ):
            with self.subTest(code=code, text=text[:60]), self.assertRaises(RuntimeError):
                classify(LIVE, code, text)
        with self.assertRaisesRegex(RuntimeError, "configuration passed"):
            classify(LIVE, 0, LIVE_PASS_OUTPUT)

    def test_pass_with_properties_requires_a_complete_temporal_check(self):
        summary = classify(SAFE, 0, LIVE_PASS_OUTPUT, ["EventuallyDone"])
        self.assertEqual(1685108, summary["distinct_states"])
        for text in (PASS_OUTPUT,
                     LIVE_PASS_OUTPUT.replace("for the complete state space", "for the current state space")):
            with self.subTest(text=text[:80]), self.assertRaisesRegex(RuntimeError, "temporal properties"):
                classify(SAFE, 0, text, ["EventuallyDone"])
        self.assertEqual(1685108, classify(SAFE, 0, PASS_OUTPUT, [])["distinct_states"])

    def test_pass_accepts_a_complete_temporal_check_over_several_branches(self):
        self.assertIn("Checking 2 branches of temporal properties for the complete", BRANCHES_PASS_OUTPUT)
        summary = classify(SAFE, 0, BRANCHES_PASS_OUTPUT, ["P1", "P2"])
        self.assertEqual(1685108, summary["distinct_states"])
        violated = "Error: Temporal properties were violated.\nModel checking completed."
        for text in (BRANCHES_PASS_OUTPUT.replace("for the complete state space", "for the current state space"),
                     BRANCHES_PASS_OUTPUT.replace("2 branches of ", "2 branches "),
                     BRANCHES_PASS_OUTPUT.replace("Model checking completed.", violated)):
            with self.subTest(text=text[:80]), self.assertRaisesRegex(RuntimeError, "temporal properties"):
                classify(SAFE, 0, text, ["P1", "P2"])

    def test_declared_properties_reads_only_property_sections(self):
        text = ("SPECIFICATION LiveSpec \\* Live in a comment\nINVARIANTS\n    TypeOK\nPROPERTY Live\n"
                "PROPERTIES\n    A \\* trailing\n    B\nCONSTANTS\n    C = 1\n")
        self.assertEqual(["Live", "A", "B"], declared_properties(text))
        self.assertEqual(["TypeOK"], declared_invariants(text))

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

    def test_mutation_case_runs_tlc_on_a_mutated_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "formal/tla").mkdir(parents=True)
            (root / "formal/tla/M.tla").write_text(MODULE)
            for name in ("M-safe.cfg", "M-weak.cfg"):
                (root / "formal/tla" / name).write_text(CFG)
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({"schema": "microproxy.quic-models/1", "scope": "design model",
                                            "cases": [SAFE, WEAK, MUTANT]}))
            output, commands = root / "out", []

            def tlc(command, **kwargs):
                commands.append(command)
                module = Path(command[-1])
                if module.parent.name == "mutant-M-mutant-no-y":
                    self.assertEqual("---- MODULE M ----\nGuard == x = 1\n====\n", module.read_text())
                    self.assertEqual(CFG, (module.parent / "M-safe.cfg").read_text())
                    self.assertEqual(str(module.parent / "M-safe.cfg"), command[command.index("-config") + 1])
                passes = module.parent.name == "tla" and command[-2].endswith("M-safe.cfg")
                kwargs["stdout"].write(PASS_OUTPUT if passes else COUNTEREXAMPLE_OUTPUT)
                return subprocess.CompletedProcess(command, 0 if passes else 12)

            with patch.object(check_quic_models, "ROOT", root), \
                    patch("check_quic_models.digest", side_effect=lambda path: "pinned"), \
                    patch("check_quic_models.tool_paths",
                          return_value=({"tlc": {"sha256": "pinned"}}, None, None, Path(__file__))), \
                    patch("check_quic_models.subprocess.run", side_effect=tlc), \
                    patch("check_quic_models.subprocess.check_output", return_value="java 21"):
                main(["--manifest", str(manifest), "--output", str(output)])
            self.assertEqual(3, len(commands))
            self.assertEqual("mutant-M-mutant-no-y", Path(commands[2][-1]).parent.name)
            self.assertEqual(MODULE, (root / "formal/tla/M.tla").read_text(), "the committed module is untouched")
            report = json.loads((output / "report.json").read_text())
            self.assertEqual(["M-safe", "M-weak", "M-mutant-no-y"], [case["case"] for case in report["cases"]])
            self.assertTrue((output / "M-mutant-no-y.log").is_file())

    def test_mutant_that_survives_fails_the_run(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "formal/tla").mkdir(parents=True)
            (root / "formal/tla/M.tla").write_text(MODULE)
            for name in ("M-safe.cfg", "M-weak.cfg"):
                (root / "formal/tla" / name).write_text(CFG)
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({"schema": "microproxy.quic-models/1", "scope": "design model",
                                            "cases": [SAFE, MUTANT]}))

            def tlc(command, **kwargs):
                kwargs["stdout"].write(PASS_OUTPUT)  # the safe configuration still passes with the guard gone
                return subprocess.CompletedProcess(command, 0)

            with patch.object(check_quic_models, "ROOT", root), \
                    patch("check_quic_models.digest", side_effect=lambda path: "pinned"), \
                    patch("check_quic_models.tool_paths",
                          return_value=({"tlc": {"sha256": "pinned"}}, None, None, Path(__file__))), \
                    patch("check_quic_models.subprocess.run", side_effect=tlc):
                with self.assertRaisesRegex(RuntimeError, "configuration passed: M-mutant-no-y"):
                    main(["--manifest", str(manifest), "--output", str(root / "out")])


if __name__ == "__main__":
    unittest.main()
