"""Meta-test of gate C5.1: does the R5 relation oracle have teeth against defects in the R5 CIRCUIT itself?
(Methodology: a gate that has never been seen to fail is not yet evidence.)

Each mutation deliberately breaks ONE line of a private copy of the shared R5 circuit template, compiles that copy with circom (--O2, like the real circuit), and runs checks 1 to 3 (the witness
calculator checks) AND check 8 (the structural check of the constraint system) of gates/gate_c5_1_r5_relation_oracle_against_the_sealed_identifier_circuit.py (the very same functions that the
gate runs) against the compiled mutant. The gate must FAIL, and in the check that is named for the mutation. A mutation that survives means the gate cannot see that kind of circuit defect,
and the gate must be strengthened (never the mutation weakened). The copy WITHOUT any change (the baseline) must pass, otherwise a failure could come from the copy or the build route itself
and would prove nothing.

The real circuit, the installed parameters and the real build directory are never touched: the private copies and their compile output live in build/scratch_r5_circuit_mutants/<name>/.
Usage:  .venv312/bin/python tools/mutation_checks_of_the_r5_circuit_for_gate_c5_1.py [--only NAME ...] [--parallel N]
Writes evidence/phase_c5_1_gate_mutation_checks.json (only when every mutation was selected and all were caught as expected), with the SHA-256 of every file of the frozen snapshot that the run
tested (`frozen_snapshot_sha256_by_relative_path`, so that the report tool can say whether the record is CURRENT: DECISIONS F73).
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Set

TOOLS_DIRECTORY = Path(__file__).resolve().parent
PROJECT_ROOT = TOOLS_DIRECTORY.parent
sys.path.insert(0, str(TOOLS_DIRECTORY))
sys.path.insert(0, str(PROJECT_ROOT / "python"))
import dev_toolchain as toolchain  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP  # noqa: E402

SHARED_TEMPLATE_RELATIVE_PATH = "circuits/shared/airs_sealed_identifier_for_disclosure_agent.circom"
MAIN_FILE_RELATIVE_PATH = "recipes/r5-sealed-identifier-for-disclosure-agent/circuit/r5_sealed_identifier_for_disclosure_agent_tree_depth_20.circom"
GATE_FILE_PATH = PROJECT_ROOT / "gates" / "gate_c5_1_r5_relation_oracle_against_the_sealed_identifier_circuit.py"
DIRECTORY_FOR_THE_MUTANT_BUILDS = toolchain.BUILD_DIRECTORY / "scratch_r5_circuit_mutants"
RESULT_LINE_PREFIX = "MUTANT_RUN_RESULT "
NAME_OF_THE_UNCHANGED_COPY = "BASELINE_unchanged_copy"
SECONDS_AFTER_WHICH_ONE_MUTANT_RUN_IS_CALLED_HUNG = 1800
BASE8_X_DECIMAL_TEXT = str(BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP[0])
BASE8_Y_DECIMAL_TEXT = str(BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP[1])


class CircuitMutation(NamedTuple):
  name: str
  what_real_defect_it_stands_for: str
  exact_old_text_that_appears_once: str
  new_text: str
  checks_in_which_the_gate_must_fail: Set[int]


MUTATIONS_OF_THE_R5_CIRCUIT: List[CircuitMutation] = [
  CircuitMutation(
    "identifier_is_not_bound_into_the_list_entry", "an entry that does not commit to the identifier: the publisher's binding of the identifier is lost and an agent could seal any identifier",
    "  sealed_entry_hash.inputs[2] <== identifier_as_field_element;\n", "  sealed_entry_hash.inputs[2] <== 0;  // MUTATION\n", {1}),
  CircuitMutation(
    "sealed_entry_uses_the_label_of_the_plain_list_entry", "label confusion between R1 and R5: an R1 list entry could be taken for a sealed entry",
    "  sealed_entry_hash.inputs[0] <== airs_hash_label_sealed_entry();\n", "  sealed_entry_hash.inputs[0] <== airs_hash_label_list_entry();  // MUTATION\n", {1}),
  CircuitMutation(
    "list_leaf_is_the_plain_enrollment_commitment", "the circuit accepts R1-style entries and ignores the identifier (label confusion between recipes, RC-13)",
    "  path_to_root.leaf <== sealed_entry_hash.out;\n", "  path_to_root.leaf <== enrollment_commitment_hash.out;  // MUTATION\n", {1}),
  CircuitMutation(
    "enrollment_commitment_uses_the_wrong_label", "the commitment is not the R1 list entry: the publisher's commitment (made for any list kind) is not the one that the circuit derives",
    "  enrollment_commitment_hash.inputs[0] <== airs_hash_label_list_entry();\n", "  enrollment_commitment_hash.inputs[0] <== airs_hash_label_scoped_nickname();  // MUTATION\n", {1}),
  CircuitMutation(
    "sibling_hashes_are_ignored", "the path is not folded: any list root can be claimed for any entry",
    "    path_to_root.sibling_hashes[level] <== sibling_hashes[level];\n", "    path_to_root.sibling_hashes[level] <== 0;  // MUTATION\n", {1}),
  CircuitMutation(
    "nickname_ignores_the_scope", "one nickname for every service: nicknames of different services are linkable",
    "  nickname_hash.inputs[1] <== scope;\n", "  nickname_hash.inputs[1] <== 0;  // MUTATION\n", {1}),
  CircuitMutation(
    "nickname_ignores_the_secret", "the nickname does not depend on the agent: everybody has the same nickname at a service",
    "  nickname_hash.inputs[2] <== secret;\n", "  nickname_hash.inputs[2] <== 0;  // MUTATION\n", {1}),
  CircuitMutation(
    "box_ephemeral_key_is_the_agents_own_key", "R is made from the agent's secret instead of the fresh r: every box of an agent carries the same R (linkable) and the box and R no longer agree",
    "  box_ephemeral_public_key_x <== derive_ephemeral_public_key.public_key_x;\n", "  box_ephemeral_public_key_x <== derive_agent_public_key.public_key_x;  // MUTATION\n", {1}),
  CircuitMutation(
    "shared_point_uses_the_agents_secret_instead_of_r", "the shared point is made with another scalar than R: the Disclosure Agent works out S = d * R and gets another point, so no box could ever be opened",
    "  ephemeral_secret_in_bits.in <== ephemeral_secret;\n", "  ephemeral_secret_in_bits.in <== secret;  // MUTATION\n", {1}),
  CircuitMutation(
    "shared_point_is_made_with_a_fixed_key_instead_of_the_policy_key", "the box is sealed to a key that the circuit fixes, not to the key of the public input: the policy key means nothing",
    "  diffie_hellman_point.p[0] <== disclosure_agent_public_key_x;\n", "  diffie_hellman_point.p[0] <== " + BASE8_X_DECIMAL_TEXT + ";  // MUTATION\n", {1}),
  CircuitMutation(
    "box_key_ignores_the_second_coordinate_of_the_shared_point", "the box key depends on half of the shared point: a weaker key than the design says",
    "  box_key_hash.inputs[2] <== diffie_hellman_point.out[1];\n", "  box_key_hash.inputs[2] <== 0;  // MUTATION\n", {1}),
  CircuitMutation(
    "box_key_uses_the_label_of_the_stream", "label confusion inside the box: the key and the mask are made with one label",
    "  box_key_hash.inputs[0] <== airs_hash_label_seal_key();\n", "  box_key_hash.inputs[0] <== airs_hash_label_seal_stream();  // MUTATION\n", {1}),
  CircuitMutation(
    "mask_does_not_depend_on_the_box_key", "the mask is one constant for every box: anybody who knows one (identifier, box) pair can open every box",
    "  box_stream_hash.inputs[1] <== box_key_hash.out;\n", "  box_stream_hash.inputs[1] <== 0;  // MUTATION\n", {1}),
  CircuitMutation(
    "box_holds_the_identifier_in_the_clear", "the identifier is published as the box: the seal seals nothing",
    "  box_masked_identifier <== identifier_as_field_element + box_stream_hash.out;\n", "  box_masked_identifier <== identifier_as_field_element;  // MUTATION\n", {1}),
  CircuitMutation(
    "box_does_not_hold_the_identifier", "the box holds only the mask: the Disclosure Agent can never recover the identifier",
    "  box_masked_identifier <== identifier_as_field_element + box_stream_hash.out;\n", "  box_masked_identifier <== box_stream_hash.out;  // MUTATION\n", {1}),
  CircuitMutation(
    "key_is_not_checked_to_be_on_the_curve", "a key off the curve is accepted: circomlib's EscalarMulAny then computes a point on no curve and the proof means nothing",
    "  disclosure_agent_key_is_on_the_curve.x <== disclosure_agent_public_key_x;\n  disclosure_agent_key_is_on_the_curve.y <== disclosure_agent_public_key_y;\n",
    "  disclosure_agent_key_is_on_the_curve.x <== " + BASE8_X_DECIMAL_TEXT + ";  // MUTATION\n  disclosure_agent_key_is_on_the_curve.y <== " + BASE8_Y_DECIMAL_TEXT + ";  // MUTATION\n", {3}),
  CircuitMutation(
    "key_with_x_zero_is_not_refused", "the neutral point is accepted as the key: circomlib's EscalarMulAny replaces x = 0 by a fixed point, the shared point is then R itself, which is published: anybody could open the box",
    "  disclosure_agent_key_x_is_zero.out === 0;\n", "  // MUTATION: no requirement that x is not 0\n", {3}),
  CircuitMutation(
    "challenge_is_not_bound_into_the_proof", "the challenge is a public input that no constraint uses: a proof made for one challenge verifies for every other (a replay); only the structural check can see it",
    "  signal challenge_squared_that_only_binds_the_public_input;\n  challenge_squared_that_only_binds_the_public_input <== challenge * challenge;\n",
    "  // MUTATION: the challenge is not used by any constraint\n", {8}),
]


def load_the_gate_module() -> Any:
  specification = importlib.util.spec_from_file_location("gate_c5_1_under_mutation_testing", GATE_FILE_PATH)
  module = importlib.util.module_from_spec(specification)
  specification.loader.exec_module(module)
  return module


def build_the_mutant_and_return_its_compiled_files(mutation: CircuitMutation) -> Dict[str, Any]:
  working_directory = DIRECTORY_FOR_THE_MUTANT_BUILDS / mutation.name
  if working_directory.exists():
    shutil.rmtree(working_directory)
  source_directory = working_directory / "source"
  source_directory.mkdir(parents=True)
  template_text = (PROJECT_ROOT / SHARED_TEMPLATE_RELATIVE_PATH).read_text(encoding="utf-8")
  occurrences = template_text.count(mutation.exact_old_text_that_appears_once)
  if occurrences != 1:
    raise SystemExit(f"mutation {mutation.name}: the text to replace appears {occurrences} times in {SHARED_TEMPLATE_RELATIVE_PATH} (the circuit changed? update the mutation); it must appear exactly once")
  (source_directory / Path(SHARED_TEMPLATE_RELATIVE_PATH).name).write_text(template_text.replace(mutation.exact_old_text_that_appears_once, mutation.new_text, 1), encoding="utf-8")
  main_source_path = source_directory / Path(MAIN_FILE_RELATIVE_PATH).name
  shutil.copy2(PROJECT_ROOT / MAIN_FILE_RELATIVE_PATH, main_source_path)
  return toolchain.compile_circuit_with_circom2(main_source_path, working_directory / "compiled", f"r5_mutant_{mutation.name}"[:60], extra_circom_flags=["--O2"])


def run_one_mutant_in_this_process_and_print_the_result_line(name_of_the_mutation: str) -> None:
  mutation = next(item for item in [CircuitMutation(NAME_OF_THE_UNCHANGED_COPY, "no change at all", "pragma circom 2.0.0;", "pragma circom 2.0.0;", set())] + MUTATIONS_OF_THE_R5_CIRCUIT
                  if item.name == name_of_the_mutation)
  started = time.monotonic()
  compiled = build_the_mutant_and_return_its_compiled_files(mutation)
  seconds_of_the_build = time.monotonic() - started
  gate = load_the_gate_module()
  try:
    gate.run_the_circuit_checks_1_to_3(Path(compiled["wasm_path"]), random.Random(gate.RANDOM_SEED), {}, 8)
    gate.run_the_structural_check_8_every_wire_is_pinned_except_the_reviewed_one(Path(compiled["wasm_path"]), Path(compiled["r1cs_path"]), {}, 8)
  except BaseException as problem:  # any failure of a check is the gate doing its job
    print(RESULT_LINE_PREFIX + json.dumps({"failed_check": gate.CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW, "error_type": type(problem).__name__, "message": str(problem)[:500],
                                          "seconds_of_the_build": round(seconds_of_the_build, 1), "seconds_in_total": round(time.monotonic() - started, 1)}), flush=True)
    return
  print(RESULT_LINE_PREFIX + json.dumps({"failed_check": None, "seconds_of_the_build": round(seconds_of_the_build, 1), "seconds_in_total": round(time.monotonic() - started, 1)}), flush=True)


def start_a_worker_process_for_one_mutant(name_of_the_mutation: str) -> subprocess.Popen:
  log_path = DIRECTORY_FOR_THE_MUTANT_BUILDS / f"worker_log_of_{name_of_the_mutation}.txt"
  DIRECTORY_FOR_THE_MUTANT_BUILDS.mkdir(parents=True, exist_ok=True)
  log_file = open(log_path, "w", encoding="utf-8")
  return subprocess.Popen([sys.executable, "-u", str(Path(__file__).resolve()), "--worker", name_of_the_mutation], stdout=log_file, stderr=subprocess.STDOUT, cwd=str(PROJECT_ROOT))


def read_the_result_of_a_finished_worker(name_of_the_mutation: str) -> Dict[str, Any]:
  log_text = (DIRECTORY_FOR_THE_MUTANT_BUILDS / f"worker_log_of_{name_of_the_mutation}.txt").read_text(encoding="utf-8")
  result_lines = [line for line in log_text.splitlines() if line.startswith(RESULT_LINE_PREFIX)]
  if len(result_lines) != 1:
    return {"outcome": "could_not_run", "log_tail": log_text[-1500:]}
  report = json.loads(result_lines[0][len(RESULT_LINE_PREFIX):])
  report["outcome"] = "all_checks_passed" if report["failed_check"] is None else "a_check_failed"
  return report


def take_the_hashes_of_the_files_that_this_run_tests() -> Dict[str, str]:
  """The evidence describes the project's files as they are when the run starts (tools/report_which_mutation_evidence_still_describes_the_current_files.py compares them with the files later).
  Added on 2026-12-19 (DECISIONS F73): this tool wrote no hashes before, so the report said NO RECORD for its record (the known gap of F52, "to be fixed in Phase 8"). The same two functions of the
  machinery of the phase 2 tool do the work here as in tools/mutation_checks_of_the_level_b_circuits_for_gate_c6_2.py. The import is inside the function on purpose: the worker processes of a run
  (--worker) start this file again and do not need the machinery."""
  import mutation_checks_of_the_phase_2_gates as the_machinery_of_the_gate_mutation_checks
  snapshot_root = the_machinery_of_the_gate_mutation_checks.take_one_frozen_snapshot_of_the_project_for_this_run(GATE_FILE_PATH.name)
  try:
    return the_machinery_of_the_gate_mutation_checks.compute_the_sha256_of_every_file_of_the_frozen_snapshot_by_relative_path(snapshot_root)
  finally:
    shutil.rmtree(snapshot_root, ignore_errors=True)


def main() -> None:
  parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  parser.add_argument("--only", nargs="*", default=None, help="names of the mutations to run (default: all)")
  parser.add_argument("--parallel", type=int, default=4, help="how many mutants are built and checked at the same time")
  parser.add_argument("--worker", default=None, help="internal: run one mutant (or the baseline) in this process")
  arguments = parser.parse_args()
  if arguments.worker is not None:
    run_one_mutant_in_this_process_and_print_the_result_line(arguments.worker)
    return
  selected = [mutation for mutation in MUTATIONS_OF_THE_R5_CIRCUIT if arguments.only is None or mutation.name in arguments.only]
  if arguments.only is not None and len(selected) != len(set(arguments.only)):
    raise SystemExit("unknown mutation name(s) in --only: " + ", ".join(sorted(set(arguments.only) - {mutation.name for mutation in MUTATIONS_OF_THE_R5_CIRCUIT})))
  hashes_of_the_files_that_this_run_tests = take_the_hashes_of_the_files_that_this_run_tests() if arguments.only is None else {}
  evidence: Dict[str, Any] = {"written_by": "mutation_checks_of_the_r5_circuit_for_gate_c5_1", "gate": GATE_FILE_PATH.name, "checks_run_against_each_copy": [1, 2, 3, 8], "mutations": []}
  problems: List[str] = []

  print(f"BASELINE: the unchanged copy must pass checks 1-3 and 8 of {GATE_FILE_PATH.name} ...", flush=True)
  baseline_process = start_a_worker_process_for_one_mutant(NAME_OF_THE_UNCHANGED_COPY)
  baseline_process.wait(timeout=SECONDS_AFTER_WHICH_ONE_MUTANT_RUN_IS_CALLED_HUNG)
  baseline = read_the_result_of_a_finished_worker(NAME_OF_THE_UNCHANGED_COPY)
  evidence["baseline"] = baseline
  print(f"  baseline: {baseline['outcome']}", flush=True)
  if baseline["outcome"] != "all_checks_passed":
    print(json.dumps(baseline, indent=2))
    raise SystemExit("the baseline copy does not pass: a failure of a mutant would prove nothing; fix this first")

  pending = list(selected)
  running: Dict[str, subprocess.Popen] = {}
  started_at: Dict[str, float] = {}
  finished_reports: Dict[str, Dict[str, Any]] = {}
  while pending or running:
    while pending and len(running) < arguments.parallel:
      mutation = pending.pop(0)
      running[mutation.name] = start_a_worker_process_for_one_mutant(mutation.name)
      started_at[mutation.name] = time.monotonic()
    for name in list(running):
      process = running[name]
      if process.poll() is not None:
        finished_reports[name] = read_the_result_of_a_finished_worker(name)
        del running[name]
      elif time.monotonic() - started_at[name] > SECONDS_AFTER_WHICH_ONE_MUTANT_RUN_IS_CALLED_HUNG:
        process.kill()
        finished_reports[name] = {"outcome": "hung"}
        del running[name]
    time.sleep(1.0)

  for mutation in selected:
    report = finished_reports[mutation.name]
    if report["outcome"] == "a_check_failed" and report["failed_check"] in mutation.checks_in_which_the_gate_must_fail:
      verdict = "CAUGHT"
    elif report["outcome"] == "a_check_failed":
      verdict = f"CAUGHT_BUT_IN_AN_UNEXPECTED_CHECK ({report['failed_check']}; expected {sorted(mutation.checks_in_which_the_gate_must_fail)})"
      problems.append(f"{mutation.name}: failed in check {report['failed_check']} but the expectation was {sorted(mutation.checks_in_which_the_gate_must_fail)}: {report['message'][:200]}")
    elif report["outcome"] == "all_checks_passed":
      verdict = "SURVIVED (the gate cannot see this defect)"
      problems.append(f"{mutation.name}: SURVIVED -- checks 1 to 3 and 8 passed against the broken circuit")
    else:
      verdict = f"NOT_CLEAN ({report['outcome']})"
      problems.append(f"{mutation.name}: {report['outcome']}: {json.dumps(report)[:600]}")
    print(f"  {mutation.name}: {verdict}", flush=True)
    if report["outcome"] == "a_check_failed":
      print(f"      stands for: {mutation.what_real_defect_it_stands_for}", flush=True)
      print(f"      first failure: check {report['failed_check']}: {report['error_type']}: {report['message'][:260]}", flush=True)
    evidence["mutations"].append({"name": mutation.name, "stands_for": mutation.what_real_defect_it_stands_for, "expected_failing_checks": sorted(mutation.checks_in_which_the_gate_must_fail),
                                  "verdict": verdict, "report": report})
  if problems:
    print("PROBLEMS:", flush=True)
    for problem in problems:
      print("  - " + problem, flush=True)
    raise SystemExit(1)
  if arguments.only is None:
    evidence["frozen_snapshot_sha256_by_relative_path"] = hashes_of_the_files_that_this_run_tests
    artifact_path = toolchain.write_evidence_json("phase_c5_1_gate_mutation_checks", evidence)
    print(f"all {len(selected)} planted circuit defects were caught as expected; wrote {artifact_path}")
  else:
    print(f"the {len(selected)} selected planted circuit defects were caught as expected (partial run: no evidence file written)")


if __name__ == "__main__":
  main()
