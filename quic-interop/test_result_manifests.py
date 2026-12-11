"""Recorded runner manifests keep the reference schema and claim only what their records show."""

from collections import Counter
import json
from pathlib import Path
import re
import unittest

RESULTS = Path(__file__).with_name("results")
REFERENCE = RESULTS / "2026-10-28.json"
RUNNER_RESULTS = {"succeeded", "failed", "unsupported"}
# Attempts that did not measure the endpoint pair. They must be recorded as "invalid", never as a runner result.
INVALIDATING_CAUSES = {"harness_interference_concurrent_runner"}
SHA256 = re.compile(r"[0-9a-f]{64}")
# A manifest that records only some runner cases (its "case_scope") need not carry the full-matrix fields of the
# reference (Maven run, 0-RTT sizes, aioquic image identity, bring-up history); it must still carry these, pin every
# peer image by digest and record results only for the cases in its scope.
CASE_SCOPED_KEYS = ("schema", "date", "scope", "source_commit", "image", "image_digest", "jar_sha256", "runner_commit",
                    "runs", "passed_test_role_pairs")


def load(path):
    return json.loads(path.read_text())


def manifests():
    found = sorted(RESULTS.glob("*.json"))
    if REFERENCE not in found:
        raise AssertionError(f"missing reference manifest {REFERENCE}")
    return found


def run_lists(manifest):
    return [manifest.get(key, []) for key in ("runs", "diagnostic_runs", "repetition_runs")]


def condition(run):
    return run.get("condition", "baseline")


class ResultManifestTest(unittest.TestCase):
    def assert_shape(self, reference, value, where):
        """value has every key of reference, recursively, with the same JSON type. Extra keys are allowed."""
        self.assertIs(type(reference), type(value), f"{where}: {type(value).__name__}, "
                      f"reference has {type(reference).__name__}")
        if isinstance(reference, dict):
            for key, item in reference.items():
                if key not in value:
                    self.fail(f"{where}.{key} is missing")
                self.assert_shape(item, value[key], f"{where}.{key}")
        elif isinstance(reference, list) and reference:
            for index, item in enumerate(value):
                self.assert_shape(reference[0], item, f"{where}[{index}]")

    def test_every_manifest_keeps_the_reference_keys_and_types(self):
        reference = load(REFERENCE)
        for path in manifests():
            manifest = load(path)
            with self.subTest(manifest=path.name):
                if "case_scope" not in manifest:
                    self.assert_shape(reference, manifest, "$")
                    continue
                self.assert_shape({k: reference[k] for k in CASE_SCOPED_KEYS}, manifest, "$")
                self.assertIsInstance(manifest["case_scope"], list)
                self.assertTrue(manifest["case_scope"], "an empty case_scope records nothing")
                self.assertIn("simulator", manifest["peer_images"])
                for name, image in manifest["peer_images"].items():
                    self.assertRegex(image, r"@sha256:[0-9a-f]{64}$", f"peer image {name} is not pinned")
                for runs in run_lists(manifest):
                    for run in runs:
                        for result in run["results"]:
                            self.assertIn(result["name"], manifest["case_scope"],
                                          f"{run['name']} records a case outside the manifest's case_scope")

    def test_case_scoped_manifest_still_needs_its_core_keys_and_scope(self):
        case = load(RESULTS / "2026-12-11-connectionmigration.json")
        reference = load(REFERENCE)
        core = {k: reference[k] for k in CASE_SCOPED_KEYS}
        dropped = dict(case)
        del dropped["jar_sha256"]
        with self.assertRaises(AssertionError):
            self.assert_shape(core, dropped, "$")
        self.assertNotIn("maven_java21", case)
        with self.assertRaises(AssertionError):
            self.assert_shape(reference, case, "$")

    def test_shape_check_rejects_a_dropped_key_and_a_null_object(self):
        reference = load(REFERENCE)
        dropped = dict(reference)
        del dropped["zero_rtt_client_payload_bytes"]
        with self.assertRaises(AssertionError):
            self.assert_shape(reference, dropped, "$")
        nulled = dict(reference, maven_java21=None)
        with self.assertRaises(AssertionError):
            self.assert_shape(reference, nulled, "$")

    def test_results_label_invalid_attempts_and_counts_exclude_them(self):
        for path in manifests():
            manifest = load(path)
            invalidating = INVALIDATING_CAUSES | set(manifest.get("invalid_result_causes", []))
            with self.subTest(manifest=path.name):
                for runs in run_lists(manifest):
                    for run in runs:
                        for result in run["results"]:
                            where = f"{run['name']}/{result['name']}"
                            if result["result"] == "invalid":
                                self.assertIn(result.get("cause"), invalidating, where)
                                self.assertIn(result.get("runner_result"), RUNNER_RESULTS, where)
                            else:
                                self.assertIn(result["result"], RUNNER_RESULTS, where)
                                self.assertNotIn(result.get("cause"), invalidating,
                                                 f"{where} counts an invalid attempt as {result['result']}")
                counts = Counter(r["result"] for run in manifest["runs"] for r in run["results"])
                self.assertEqual(counts["succeeded"], manifest["passed_test_role_pairs"])
                if "baseline_result_counts" in manifest:
                    self.assertEqual(dict(counts), manifest["baseline_result_counts"])

    def test_repetition_summary_matches_the_recorded_attempts(self):
        for path in manifests():
            manifest = load(path)
            if "repetition_summary" not in manifest:
                continue
            tally = {}
            for runs in run_lists(manifest):
                for run in runs:
                    for result in run["results"]:
                        key = (condition(run), run["name"], result["name"])
                        tally.setdefault(key, Counter())[result["result"]] += 1
            for entry in manifest["repetition_summary"]:
                key = (entry["condition"], entry["run"], entry["test"])
                with self.subTest(manifest=path.name, case=key):
                    seen = tally[key]
                    for label in ("succeeded", "failed", "unsupported", "invalid"):
                        self.assertEqual(seen[label], entry.get(label, 0), f"{key} {label}")
                    self.assertEqual(sum(seen.values()), entry["attempts"])
                    self.assertEqual(entry["attempts"] - seen["invalid"], entry["valid_attempts"])

    def test_every_failed_or_invalid_result_is_repeated_or_explicitly_exempt(self):
        for path in manifests():
            manifest = load(path)
            if "repetition_summary" not in manifest:
                continue
            with self.subTest(manifest=path.name):
                repeated = {(e["condition"], e["run"], e["test"]) for e in manifest["repetition_summary"]}
                causes = {}
                unrepeated = set()
                for runs in (manifest["runs"], manifest.get("diagnostic_runs", [])):
                    for run in runs:
                        for result in run["results"]:
                            key = (condition(run), run["name"], result["name"])
                            causes[key] = result.get("cause")
                            if result["result"] in ("failed", "invalid") and key not in repeated:
                                unrepeated.add(key)
                exempt = set()
                for exemption in manifest.get("repetition_exemptions", []):
                    self.assertTrue(exemption["reason"].strip())
                    self.assertIn(exemption["cause"], manifest["repetition_policy"],
                                  "the policy text must name each exempted cause")
                    for case in exemption["cases"]:
                        run, test = case.split("/")
                        key = (exemption["condition"], run, test)
                        self.assertEqual(exemption["cause"], causes.get(key), case)
                        exempt.add(key)
                self.assertEqual(sorted(unrepeated), sorted(exempt))

    def test_runner_invocation_does_not_credit_n_with_unhiding_failures(self):
        # At the pinned runner (a1004d4) the failure-to-unsupported rewrite needs more than one server or client
        # (interop.py _postprocess_results), and run.py already exempts a lone server and client. With one pair per
        # invocation -n therefore changes nothing; a manifest must not say it prevents hidden failures.
        for path in manifests():
            manifest = load(path)
            text = manifest.get("runner_invocation")
            if text is None:
                continue
            with self.subTest(manifest=path.name):
                for run in manifest["runs"]:
                    self.assertEqual(1, len(run["servers"]))
                    self.assertEqual(1, len(run["clients"]))
                self.assertNotRegex(text, r"(?i)-n (disables|prevents|stops)")
                self.assertNotRegex(text, r"(?i)\bhid(e|den)\b")
                if " -n " in text:
                    self.assertIn("default", text)

    def test_raw_evidence_names_verified_copies_outside_scratch(self):
        for path in manifests():
            evidence = load(path).get("raw_evidence")
            if evidence is None:
                continue
            with self.subTest(manifest=path.name):
                self.assertRegex(evidence.get("archive_sha256", ""), SHA256)
                self.assertIsInstance(evidence.get("archive_bytes"), int)
                self.assertGreater(evidence["archive_bytes"], 0)
                self.assertTrue(evidence.get("retention", "").strip(), "retention is not stated")
                copies = evidence.get("copies", [])
                self.assertGreaterEqual(len({c["host"] for c in copies}), 2, "copies on two hosts")
                for copy in copies:
                    self.assertNotRegex(copy["path"], r"(^|/)tmp/", "scratch tmp folders are not retention")
                    self.assertEqual(evidence["archive_sha256"], copy["sha256_checked"])
                    self.assertEqual(evidence["archive_bytes"], copy["bytes_checked"])


if __name__ == "__main__":
    unittest.main()
