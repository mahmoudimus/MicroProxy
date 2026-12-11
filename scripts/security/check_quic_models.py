#!/usr/bin/env python3
"""Run the bounded QUIC protocol TLC models listed in formal/tla/quic-models.json.

Every listed module needs at least one configuration TLC must pass and at least one it must
refute with a named invariant or temporal property, so a model whose properties cannot fail is
rejected. A mutation case deletes or weakens one rule of the module (an exact text replacement in
a copy) and must be refuted too, so a modeled rule that no property depends on is caught. TLC is
the checksum-pinned jar install_formal_tools.py caches; this runner never downloads it.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

from install_formal_tools import digest, tool_paths

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = "formal/tla/quic-models.json"
SCHEMA = "microproxy.quic-models/1"
EXPECTATIONS = {"pass", "counterexample"}
TLC_COUNTEREXAMPLE_EXIT = 12
TLC_LIVENESS_EXIT = 13
TLC_TIMEOUT_SECONDS = 1800
COMPLETED = "Model checking completed. No error has been found."
TRACE = "The behavior up to this point is:"
TEMPORAL_VIOLATED = "Error: Temporal properties were violated."
TEMPORAL_TRACE = "Error: The following behavior constitutes a counter-example:"
# TLC prints "Checking N branches of temporal properties ..." when the properties form several tableaux.
TEMPORAL_COMPLETE = re.compile(r"^Checking (?:\d+ branches of )?temporal properties for the complete state "
                               r"space with \d+ total distinct states", re.MULTILINE)
SUMMARY = re.compile(r"^(\d+) states generated, (\d+) distinct states found, (\d+) states left on queue\.$",
                     re.MULTILINE)
DEPTH = re.compile(r"^The depth of the complete state graph search is (\d+)\.$", re.MULTILINE)
VIOLATED = re.compile(r"^Error: Invariant (\w+) is violated\.$", re.MULTILINE)
COLLISION_CALCULATED = re.compile(r"^\s*calculated \(optimistic\):\s+val = (\S+)$", re.MULTILINE)
COLLISION_OBSERVED = re.compile(r"^\s*based on the actual fingerprints:\s+val = (\S+)$", re.MULTILINE)
CASE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
CFG_SECTION = re.compile(r"^\s*(INVARIANTS?|SPECIFICATION|CONSTANTS?|INIT|NEXT|PROPERTY|PROPERTIES|"
                         r"CONSTRAINTS?|ACTION_CONSTRAINTS?|SYMMETRY|VIEW|CHECK_DEADLOCK|POSTCONDITION|"
                         r"ALIAS)\b(.*)$")


def declared_names(cfg_text, sections):
    """The names a TLC configuration file lists under the given section keywords."""
    names, section = [], None
    for line in cfg_text.splitlines():
        line = line.split("\\*", 1)[0]
        match = CFG_SECTION.match(line)
        if match:
            section, line = match.group(1), match.group(2)
        if section in sections:
            names.extend(re.findall(r"\w+", line))
    return names


def declared_invariants(cfg_text):
    """The invariant names a TLC configuration file checks."""
    return declared_names(cfg_text, {"INVARIANT", "INVARIANTS"})


def declared_properties(cfg_text):
    """The temporal property names a TLC configuration file checks."""
    return declared_names(cfg_text, {"PROPERTY", "PROPERTIES"})


def case_name(case):
    """A case's report and log name: its name field, else its configuration file's stem."""
    return case.get("name") or Path(case["config"]).stem


def check_mutation(case, root):
    """Validates a mutation case: a counterexample case whose replacements each match the module once."""
    mutation = case["mutation"]
    if case.get("expect") != "counterexample":
        raise ValueError(f"A mutation case must expect a counterexample: {case_name(case)}")
    if not isinstance(case.get("name"), str) or not CASE_NAME.match(case["name"]):
        raise ValueError(f"A mutation case needs a name of letters, digits, - and _: {case['config']}")
    if not isinstance(mutation, list) or not mutation:
        raise ValueError(f"A mutation must be a non-empty list of replacements: {case['name']}")
    text = (Path(root) / case["module"]).read_text()
    for step in mutation:
        if not isinstance(step, dict) or set(step) != {"replace", "with"} or \
                not all(isinstance(step[key], str) for key in step) or not step["replace"] or \
                step["replace"] == step["with"]:
            raise ValueError(f"A mutation step needs a non-empty replace and a different with: {case['name']}")
        if text.count(step["replace"]) != 1:
            raise ValueError(f"Mutation text must occur exactly once in {case['module']}: {case['name']}")
        text = text.replace(step["replace"], step["with"])
    return text


def mutated_module(case, root=ROOT):
    """The module text a case checks: the committed module, with the case's mutation applied."""
    if "mutation" not in case:
        return (Path(root) / case["module"]).read_text()
    return check_mutation(case, root)


def load_manifest(path, root=ROOT):
    """Validates the manifest; returns its cases. Raises ValueError naming the first defect."""
    try:
        manifest = json.loads(Path(path).read_text())
    except json.JSONDecodeError as error:
        raise ValueError(f"QUIC model manifest is not JSON: {error}") from error
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA:
        raise ValueError(f"QUIC model manifest schema must be {SCHEMA}")
    if not isinstance(manifest.get("scope"), str) or not manifest["scope"].strip():
        raise ValueError("QUIC model manifest needs a scope statement")
    cases = manifest.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("QUIC model manifest lists no cases")
    tla_root = (Path(root) / "formal/tla").resolve()
    seen, controls = set(), {}
    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("Each QUIC model case must be an object")
        unknown = set(case) - {"module", "config", "expect", "invariant", "property", "min_distinct_states",
                               "name", "mutation"}
        if unknown:
            raise ValueError(f"Unknown QUIC model case fields: {sorted(unknown)}")
        for key in ("module", "config"):
            value = case.get(key)
            if not isinstance(value, str):
                raise ValueError(f"QUIC model case needs a {key} path")
            resolved = (Path(root) / value).resolve()
            if not resolved.is_relative_to(tla_root) or not resolved.is_file():
                raise ValueError(f"QUIC model {key} must be an existing file under formal/tla: {value}")
        if not case["module"].endswith(".tla") or not case["config"].endswith(".cfg"):
            raise ValueError(f"QUIC model case needs a .tla module and a .cfg config: {case['config']}")
        if "name" in case and (not isinstance(case["name"], str) or not CASE_NAME.match(case["name"])):
            raise ValueError(f"A case name must be letters, digits, - and _: {case['config']}")
        if "mutation" in case:
            check_mutation(case, root)
        if case_name(case) in seen:
            raise ValueError(f"Duplicate QUIC model case or config: {case_name(case)}")
        seen.add(case_name(case))
        expect = case.get("expect")
        if expect not in EXPECTATIONS:
            raise ValueError(f"QUIC model case expect must be pass or counterexample: {case['config']}")
        minimum = case.get("min_distinct_states", 1)
        if type(minimum) is not int or minimum < 1:
            raise ValueError(f"min_distinct_states must be a positive integer: {case['config']}")
        cfg_text = (Path(root) / case["config"]).read_text()
        declared = declared_invariants(cfg_text)
        if not declared:
            raise ValueError(f"QUIC model config checks no invariant: {case['config']}")
        if expect == "counterexample":
            if "property" in case:
                # TLC does not name the temporal property a behavior violates, so the
                # configuration must check exactly the one the case expects to be violated.
                if "invariant" in case:
                    raise ValueError(f"A counterexample case names an invariant or a property, not both: "
                                     f"{case['config']}")
                if not isinstance(case["property"], str) or declared_properties(cfg_text) != [case["property"]]:
                    raise ValueError(f"A temporal counterexample case needs a config that checks exactly its "
                                     f"property: {case['config']}")
            elif not isinstance(case.get("invariant"), str) or case["invariant"] not in declared:
                raise ValueError(f"Counterexample case must name an invariant its config checks: {case['config']}")
        elif "invariant" in case or "property" in case:
            raise ValueError(f"A pass case names no expected invariant violation: {case['config']}")
        controls.setdefault(case["module"], set()).add(expect)
    for module, kinds in sorted(controls.items()):
        if kinds != EXPECTATIONS:
            missing = "negative" if "counterexample" not in kinds else "positive"
            raise ValueError(f"Model {module} lacks a {missing} control: it needs both a pass and a "
                             "counterexample configuration")
    return cases


def classify(case, returncode, text, properties=()):
    """Checks one TLC result against its expectation; returns its summary or raises RuntimeError.

    properties are the temporal properties the case's configuration checks: a pass must show that
    TLC checked them over the complete state space.
    """
    name = case_name(case)
    summaries = SUMMARY.findall(text)
    if not summaries:
        raise RuntimeError(f"Incomplete TLC output, no state summary: {name}")
    generated, distinct, queued = (int(value) for value in summaries[-1])
    if distinct <= 0:
        raise RuntimeError(f"Vacuous TLC result, no distinct states: {name}")
    violated = VIOLATED.findall(text)
    if case["expect"] == "pass":
        if returncode != 0:
            raise RuntimeError(f"TLC exit {returncode} for a configuration that must pass: {name}")
        if COMPLETED not in text or violated or queued != 0:
            raise RuntimeError(f"Incomplete/vacuous TLC result: {name}")
        if distinct < case.get("min_distinct_states", 1):
            raise RuntimeError(f"TLC explored {distinct} distinct states, fewer than the reviewed "
                               f"{case['min_distinct_states']}: {name}")
        if properties and (TEMPORAL_VIOLATED in text or not TEMPORAL_COMPLETE.search(text)):
            raise RuntimeError(f"TLC did not check the temporal properties {list(properties)} over the "
                               f"complete state space: {name}")
    elif "property" in case:
        if returncode == 0 or COMPLETED in text:
            raise RuntimeError(f"Expected counterexample was not found; the configuration passed: {name}")
        if returncode != TLC_LIVENESS_EXIT:
            raise RuntimeError(f"TLC exit {returncode} is not a temporal counterexample: {name}")
        if violated or TEMPORAL_VIOLATED not in text or TEMPORAL_TRACE not in text:
            raise RuntimeError(f"TLC negative control did not find its expected {case['property']} "
                               f"counterexample (violated invariants: {violated}): {name}")
    else:
        if returncode == 0 or COMPLETED in text:
            raise RuntimeError(f"Expected counterexample was not found; the configuration passed: {name}")
        if returncode != TLC_COUNTEREXAMPLE_EXIT:
            raise RuntimeError(f"TLC exit {returncode} is not a counterexample: {name}")
        if violated != [case["invariant"]] or TRACE not in text:
            raise RuntimeError(f"TLC negative control did not find its expected {case['invariant']} "
                               f"counterexample (violated: {violated}): {name}")
    depth = DEPTH.findall(text)
    calculated, observed = COLLISION_CALCULATED.findall(text), COLLISION_OBSERVED.findall(text)
    result = {"case": name, "module": case["module"], "config": case["config"], "expect": case["expect"],
              "invariant": case.get("invariant"), "property": case.get("property"),
              "states_generated": generated, "distinct_states": distinct,
              "states_left_on_queue": queued, "depth": int(depth[-1]) if depth else None,
              # TLC's fingerprint-collision estimates, verbatim; it prints them only for a complete search
              "fingerprint_collision_calculated": calculated[-1] if calculated else None,
              "fingerprint_collision_observed": observed[-1] if observed else None}
    if "mutation" in case:
        result["mutation"] = case["mutation"]
    return result


def snapshot(cases, root=ROOT):
    paths = {path for case in cases for path in (case["module"], case["config"])}
    return {path: digest(Path(root) / path) for path in sorted(paths)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=Path(os.environ.get(
        "MICROPROXY_FORMAL_CACHE", Path.home() / ".cache/microproxy-formal")))
    parser.add_argument("--manifest", type=Path, default=ROOT / MANIFEST)
    parser.add_argument("--output", type=Path, default=ROOT / "target/formal-security/quic-models")
    args = parser.parse_args(argv)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    # A failed run must never leave a previous success report beside refreshed logs.
    (output / "report.json").unlink(missing_ok=True)
    (output / "report.partial").unlink(missing_ok=True)
    started = datetime.now(timezone.utc).isoformat()
    cases = load_manifest(args.manifest, ROOT)
    tools, _, _, tlc = tool_paths(args.cache.expanduser().resolve())
    if not tlc.is_file() or digest(tlc) != tools["tlc"]["sha256"]:
        raise RuntimeError("TLC jar missing or checksum mismatch; run install_formal_tools.py")
    models = snapshot(cases, ROOT)
    java = Path(os.environ["JAVA_HOME"]) / "bin/java" if "JAVA_HOME" in os.environ else Path("java")
    report = {"schema": SCHEMA, "started_utc": started, "tlc_sha256": tools["tlc"]["sha256"],
              "model_sha256": models, "cases": []}
    for case in cases:
        name = case_name(case)
        log, states = output / (name + ".log"), output / ("states-" + name)
        shutil.rmtree(states, ignore_errors=True)
        module, config = ROOT / case["module"], ROOT / case["config"]
        if "mutation" in case:
            # TLC needs the module's own file name; the copy lives beside its configuration
            mutant = output / ("mutant-" + name)
            shutil.rmtree(mutant, ignore_errors=True)
            mutant.mkdir()
            module, config = mutant / module.name, mutant / config.name
            module.write_text(mutated_module(case, ROOT))
            shutil.copyfile(ROOT / case["config"], config)
        command = [java, "-XX:+UseParallelGC", "-Xmx2g", "-cp", tlc, "tlc2.TLC", "-workers", "1", "-seed", "1",
                   "-fp", "0", "-metadir", states, "-config", config, module]
        with log.open("w") as stream:
            completed = subprocess.run([str(part) for part in command], cwd=ROOT, stdout=stream,
                                       stderr=subprocess.STDOUT, timeout=TLC_TIMEOUT_SECONDS)
        result = classify(case, completed.returncode, log.read_text(),
                          declared_properties((ROOT / case["config"]).read_text()))
        result["log_sha256"] = digest(log)
        report["cases"].append(result)
        print(f"TLC checked: {name} ({case['expect']}"
              + (f" {case['invariant']}" if case.get("invariant") else "")
              + (f" {case['property']}" if case.get("property") else "")
              + f"; {result['distinct_states']} distinct states)", flush=True)
    if snapshot(cases, ROOT) != models:
        raise RuntimeError("A QUIC model changed during the run")
    report["java_runtime"] = subprocess.check_output([str(java), "--version"], text=True).strip()
    report["completed_utc"] = datetime.now(timezone.utc).isoformat()
    partial = output / "report.partial"
    partial.write_text(json.dumps(report, indent=2) + "\n")
    partial.replace(output / "report.json")
    print(f"QUIC protocol models checked; scope and limits: formal/tla/README.md. Evidence: {output}")


if __name__ == "__main__":
    main()
