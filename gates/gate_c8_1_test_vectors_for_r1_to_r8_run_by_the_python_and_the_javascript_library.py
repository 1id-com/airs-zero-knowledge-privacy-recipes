"""Phase 8 gate C8.1 TEST VECTORS FOR R1 TO R8, RUN BY THE PYTHON LIBRARY AND BY THE JAVASCRIPT LIBRARY (contract rows RC-04, RC-11, RC-15).

RUN PRECONDITIONS: the eight files vectors/r[1-8]-*.json exist (they are made ONCE by tools/generate_test_vectors_for_recipes_r1_to_r8.py and are then frozen; this gate never
makes them: Groth16 proofs are random), the project virtualenv, Node with the project's node_modules, the parameter sets under parameters/.

Components under test: the eight vector files, the two runners (tools/run_test_vectors_with_the_python_library.py and tools/run_test_vectors_with_the_javascript_library.mjs) and,
through them, the public verify functions of both libraries for R1, R2, R3, R4, R5 and R8, the function operations of R1 to R7 and the proofs inside the files.

Independent oracles: (a) the expected verdict of every case was written BY HAND from the meaning of the codes of spec/error_codes.json; this gate does not recompute it and never takes
it from either library; (b) the coverage minimums below are typed here from the gate text of PHASE_GATES.md; (c) the verification key hash is recomputed here with hashlib from the bundled
parameters/<directory>/verification_key.json; (d) the secret rules are the release tool's one list (tools/release_to_github_directory.py SECRET_RULES).

Checks (all GATED):
  1. every file exists, is strict JSON (no member name twice, no NaN or Infinity), has the right format member, names the recipe of its file name, names the right parameters
     directory and the SHA-256 of that directory's verification key (R6 and R7 have none), is labelled test data and contains no secret-looking text.
  2. coverage: every file has accepted and refused cases; the counts of refused cases and of distinct refusal reasons reach the minimums; every reason is a code of
     spec/error_codes.json; an accepted case names no reason; every presentation recipe has a replay case; case names are unique in a sequence; R6 and R7 have at least 3 refused inputs.
  3. the JAVASCRIPT runner (which runs on its own with Node; about 11 s) finds 0 mismatches and its report has exactly the cases that this gate counted in the files.
  4. the PYTHON runner (about 96 s) finds 0 mismatches and its report has exactly those cases.
  5. the two runners gave the same verdict for every case (compared member by member, except the measured seconds).
  6. negative controls: (a) one changed expected value (R6) is reported by BOTH runners as exactly that case with exit status 1, while the unchanged twin passes; (b) one changed refusal reason (R1)
     likewise; (c) the proof of ANOTHER recipe put into an accepted R1 case likewise; (d) a file that is not a vector file makes both runners exit with status 2; (e) check 1 and check 2
     each refuse planted damage (a wrong key hash, a private key block, a token prefix, a duplicate member name, NaN, another recipe name, too few refused cases, too few reasons,
     an unknown reason, an accepted case with a reason, a case name twice, no replay case) and accept the real files; (f) the comparison of check 5 refuses six planted differences between
     the two reports (a verdict member changed, a member added, the last case missing, two cases swapped, another expectation, a report that does not say it is from the JavaScript runner)
     and accepts reports that differ only in the measured seconds.

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_8_gates.py through tools/mutation_checks_of_the_phase_2_gates.py) runs them against
private copies of the libraries with one planted defect each. Each real run of a runner is made once, by the first check that needs it; the JavaScript runner is check 3 and the Python
runner check 4 so that a planted defect in the JavaScript library is found after about 11 s, not after the 96 s of the Python runner.

Artifact: evidence/phase_c8_1_test_vectors_run_by_both_libraries.json
Approximate runtime: about 3 minutes (the pure-Python verification of the real proofs dominates: about 96 s; the JavaScript runner needs about 11 s; the negative controls about 50 s).
"""
import atexit
import copy
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import release_to_github_directory as release_tool  # noqa: E402  (its SECRET_RULES are this project's one list of secret patterns)

VECTOR_FILE_FORMAT_TEXT = "airs-zkpr-test-vectors-v1"
PYTHON_RUNNER_PATH = PROJECT_ROOT / "tools" / "run_test_vectors_with_the_python_library.py"
JAVASCRIPT_RUNNER_PATH = PROJECT_ROOT / "tools" / "run_test_vectors_with_the_javascript_library.mjs"
VECTORS_DIRECTORY = PROJECT_ROOT / "vectors"
ERROR_CODES_PATH = PROJECT_ROOT / "spec" / "error_codes.json"
NOT_A_VECTOR_FILE_PATH = VECTORS_DIRECTORY / "frozen_specification_snapshot_for_release_0_1_0.json"
NAME_OF_THE_VERDICT_MEMBER_THAT_IS_NOT_COMPARED = "seconds_taken_not_compared"

# file stem (= recipe directory) -> (parameters directory or None, minimum refused cases, minimum distinct refusal reasons); typed from the gate text of PHASE_GATES.md (C8.1).
# R6 and R7 have no proof and no presentation: their minimum is 3 refused FUNCTION inputs (the second number), and they need no reasons.
COVERAGE_TABLE_BY_FILE_STEM: Dict[str, Tuple[Optional[str], int, int]] = {
  "r1-scoped-nickname-presentation": ("r1-scoped-nickname-presentation", 20, 10),
  "r2-list-membership-property-proof": ("r2-list-membership-property-proof", 10, 6),
  "r3-one-participation-per-hardware-unit": ("r1-scoped-nickname-presentation", 10, 6),
  "r4-speed-limit-numbered-tickets": ("r4-speed-limit-numbered-tickets", 8, 6),
  "r5-sealed-identifier-for-disclosure-agent": ("r5-sealed-identifier-for-disclosure-agent", 8, 6),
  "r6-rotating-presence-tags": (None, 3, 0),
  "r7-person-fact-bound-to-agent-nickname": (None, 3, 0),
  "r8-invisible-reputation-presentation": ("r8-invisible-reputation-16-marks", 10, 8),
}
FILE_STEMS_WITHOUT_PRESENTATION_VECTORS = ("r6-rotating-presence-tags", "r7-person-fact-bound-to-agent-nickname")
PREFIX_OF_THE_FILE_STEMS_THAT_GATE_C6_6_COVERS = "r1-level-b-"
REASONS_THAT_SAY_THAT_A_REPLAY_WAS_REFUSED = ("challenge_already_used", "speed_limit_ticket_already_used", "participation_already_recorded")

# set by the mutation driver (a run against a copy must not share scratch files with the real gate); made on first use otherwise
SCRATCH_DIRECTORY: Optional[Path] = None
# what the first check that needs it makes, once: the documents, the counts and the results of the real runs of both runners
STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT: Dict[str, Any] = {}


def require(condition: Any, message: str) -> None:
  if not condition:
    raise AssertionError(message)


def get_the_scratch_directory() -> Path:
  global SCRATCH_DIRECTORY
  if SCRATCH_DIRECTORY is None:
    SCRATCH_DIRECTORY = Path(tempfile.mkdtemp(prefix="airs_zkpr_c8_1_"))
    atexit.register(shutil.rmtree, str(SCRATCH_DIRECTORY), True)
  SCRATCH_DIRECTORY.mkdir(parents=True, exist_ok=True)
  return SCRATCH_DIRECTORY


def read_strict_json_text(text: str, description: str) -> Any:
  """JSON with no member name twice and no NaN, Infinity or -Infinity (Python's json accepts both by default)."""
  def refuse_a_member_name_that_occurs_twice(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    names = [name for name, _ in pairs]
    require(len(set(names)) == len(names), f"{description}: an object has the same member name twice")
    return dict(pairs)

  def refuse_a_constant_that_is_not_a_number(constant_text: str) -> Any:
    raise AssertionError(f"{description}: the JSON constant {constant_text} is not allowed")

  return json.loads(text, object_pairs_hook=refuse_a_member_name_that_occurs_twice, parse_constant=refuse_a_constant_that_is_not_a_number)


def find_the_names_of_the_secret_rules_that_match(file_bytes: bytes) -> List[str]:
  return [rule_name for rule_name, expression in release_tool.SECRET_RULES if expression.search(file_bytes)]


def check_that_one_vector_file_is_well_formed_and_belongs_to_its_recipe_or_raise(file_stem: str, file_bytes: bytes) -> Dict[str, Any]:
  secret_rule_names = find_the_names_of_the_secret_rules_that_match(file_bytes)
  require(not secret_rule_names, f"{file_stem}: the file matches the secret rule(s) {secret_rule_names} (names only; the text is not printed)")
  document = read_strict_json_text(file_bytes.decode("utf-8"), file_stem)
  require(isinstance(document, dict), f"{file_stem}: the top level is not an object")
  require(document.get("vector_file_format") == VECTOR_FILE_FORMAT_TEXT, f"{file_stem}: vector_file_format is {document.get('vector_file_format')!r}, not {VECTOR_FILE_FORMAT_TEXT!r}")
  require(document.get("recipe_directory") == file_stem, f"{file_stem}: recipe_directory is {document.get('recipe_directory')!r}, not the recipe of the file name")
  expected_parameters_directory = COVERAGE_TABLE_BY_FILE_STEM[file_stem][0]
  require(document.get("parameters_directory") == expected_parameters_directory, f"{file_stem}: parameters_directory is {document.get('parameters_directory')!r}, not {expected_parameters_directory!r}")
  if expected_parameters_directory is None:
    require(document.get("verification_key_sha256_hexadecimal") is None, f"{file_stem}: a recipe without proof must name no verification key")
  else:
    bundled_key_bytes = (PROJECT_ROOT / "parameters" / expected_parameters_directory / "verification_key.json").read_bytes()
    bundled_key_hash = hashlib.sha256(bundled_key_bytes).hexdigest()
    require(document.get("verification_key_sha256_hexadecimal") == bundled_key_hash,
            f"{file_stem}: the verification key hash of the file is {document.get('verification_key_sha256_hexadecimal')!r}, the bundled key's is {bundled_key_hash}")
  for member_name in ("recipe_name", "description", "test_data_warning", "function_vectors"):
    require(member_name in document, f"{file_stem}: the member {member_name} is missing")
  require("TEST" in str(document["test_data_warning"]).upper(), f"{file_stem}: test_data_warning does not say that the secrets are test data")
  require(isinstance(document["function_vectors"], list), f"{file_stem}: function_vectors is not a list")
  if file_stem in FILE_STEMS_WITHOUT_PRESENTATION_VECTORS:
    require("presentation_vectors" not in document, f"{file_stem}: this recipe has no presentation, so the file must not have the member presentation_vectors")
  else:
    require(isinstance(document.get("presentation_vectors"), dict), f"{file_stem}: presentation_vectors is missing or is not an object")
  return document


def count_and_check_the_cases_of_one_vector_document_or_raise(file_stem: str, document: Dict[str, Any], known_error_codes: List[str]) -> Dict[str, Any]:
  """Counts the cases of the file and refuses a case that is not in the format; every number it returns is the gate's OWN count (the runners' reports are compared with it)."""
  refused_function_inputs = 0
  accepted_function_inputs = 0
  names_of_function_vectors = set()
  for vector in document["function_vectors"]:
    for member_name in ("name", "batch_command", "operation", "expected"):
      require(member_name in vector, f"{file_stem}: a function vector lacks the member {member_name}")
    key_of_the_vector = (vector["batch_command"], vector["name"])
    require(key_of_the_vector not in names_of_function_vectors, f"{file_stem}: the function vector {key_of_the_vector} occurs twice")
    names_of_function_vectors.add(key_of_the_vector)
    require(isinstance(vector["expected"].get("ok"), bool), f"{file_stem}: the expected outcome of {vector['name']!r} has no boolean ok")
    if vector["expected"]["ok"]:
      accepted_function_inputs += 1
      require("value" in vector["expected"], f"{file_stem}: the function vector {vector['name']!r} expects ok but names no value")
    else:
      refused_function_inputs += 1
  accepted_presentation_cases = 0
  refused_presentation_cases = 0
  distinct_refusal_reasons = set()
  number_of_sequences = 0
  if document.get("presentation_vectors") is not None:
    verifier_world = document["presentation_vectors"].get("verifier_world")
    require(isinstance(verifier_world, dict) and isinstance(verifier_world.get("options"), dict), f"{file_stem}: the verifier world or its options are missing")
    sequences = document["presentation_vectors"].get("sequences")
    require(isinstance(sequences, list) and sequences, f"{file_stem}: there are no sequences")
    names_of_sequences = set()
    for sequence in sequences:
      number_of_sequences += 1
      require(sequence["name"] not in names_of_sequences, f"{file_stem}: the sequence {sequence['name']!r} occurs twice")
      names_of_sequences.add(sequence["name"])
      require(isinstance(sequence["cases"], list) and sequence["cases"], f"{file_stem}: the sequence {sequence['name']!r} has no cases")
      names_of_cases_in_this_sequence = set()
      for case in sequence["cases"]:
        for member_name in ("name", "presentation", "expected_challenge", "expected"):
          require(member_name in case, f"{file_stem}: a case of the sequence {sequence['name']!r} lacks the member {member_name}")
        require(case["name"] not in names_of_cases_in_this_sequence, f"{file_stem}: the case {case['name']!r} occurs twice in the sequence {sequence['name']!r}")
        names_of_cases_in_this_sequence.add(case["name"])
        expected_verdict = case["expected"]
        require(isinstance(expected_verdict.get("is_valid"), bool), f"{file_stem}: the case {case['name']!r} has no boolean is_valid")
        if expected_verdict["is_valid"]:
          require(expected_verdict.get("reason_for_rejection") is None, f"{file_stem}: the accepted case {case['name']!r} names a reason")
          accepted_presentation_cases += 1
        else:
          reason = expected_verdict.get("reason_for_rejection")
          require(reason in known_error_codes, f"{file_stem}: the case {case['name']!r} expects the reason {reason!r}, which is not a code of spec/error_codes.json")
          distinct_refusal_reasons.add(reason)
          refused_presentation_cases += 1
  return {
    "function_vectors": len(document["function_vectors"]), "refused_function_inputs": refused_function_inputs, "accepted_function_inputs": accepted_function_inputs,
    "presentation_sequences": number_of_sequences, "accepted_presentation_cases": accepted_presentation_cases, "refused_presentation_cases": refused_presentation_cases,
    "distinct_refusal_reasons": sorted(distinct_refusal_reasons),
    "total_cases_the_runners_must_run": len(document["function_vectors"]) + accepted_presentation_cases + refused_presentation_cases}


def check_the_coverage_minimums_of_one_vector_file_or_raise(file_stem: str, counts: Dict[str, Any]) -> None:
  _, minimum_refused, minimum_reasons = COVERAGE_TABLE_BY_FILE_STEM[file_stem]
  if file_stem in FILE_STEMS_WITHOUT_PRESENTATION_VECTORS:
    require(counts["refused_function_inputs"] >= minimum_refused, f"{file_stem}: {counts['refused_function_inputs']} refused inputs, at least {minimum_refused} are required")
    require(counts["accepted_function_inputs"] >= 1, f"{file_stem}: no accepted input")
    return
  require(counts["accepted_presentation_cases"] >= 1, f"{file_stem}: no accepted presentation case")
  require(counts["refused_presentation_cases"] >= minimum_refused, f"{file_stem}: {counts['refused_presentation_cases']} refused cases, at least {minimum_refused} are required")
  require(len(counts["distinct_refusal_reasons"]) >= minimum_reasons, f"{file_stem}: {len(counts['distinct_refusal_reasons'])} distinct reasons, at least {minimum_reasons} are required")
  require(any(reason in counts["distinct_refusal_reasons"] for reason in REASONS_THAT_SAY_THAT_A_REPLAY_WAS_REFUSED), f"{file_stem}: no case in which a replay is refused")


def run_the_named_runners_together_on_files(file_paths: List[Path], work_directory: Path, label: str, timeout_seconds: float,
                                            languages: Tuple[str, ...] = ("python", "javascript")) -> Dict[str, Dict[str, Any]]:
  """Starts the named runners (the Python runner and/or the JavaScript runner) together (their output goes to files, never to pipes that could fill) and returns what each did."""
  runner_command_by_language = {
    "python": [sys.executable, "-u", str(PYTHON_RUNNER_PATH)] + [str(path) for path in file_paths] + ["--report-file", str(work_directory / f"{label}_report_python.json")],
    "javascript": [toolchain.NODE_EXECUTABLE, str(JAVASCRIPT_RUNNER_PATH)] + [str(path) for path in file_paths] + ["--report-file", str(work_directory / f"{label}_report_javascript.json")]}
  runner_command_by_language = {language: command_words for language, command_words in runner_command_by_language.items() if language in languages}
  started_at = time.monotonic()
  processes = {}
  for language, command_words in runner_command_by_language.items():
    standard_output_file = open(work_directory / f"{label}_stdout_{language}.txt", "wb")
    standard_error_file = open(work_directory / f"{label}_stderr_{language}.txt", "wb")
    processes[language] = (subprocess.Popen(command_words, cwd=str(PROJECT_ROOT), stdout=standard_output_file, stderr=standard_error_file), standard_output_file, standard_error_file, time.monotonic())
  seconds_taken_by_language: Dict[str, float] = {}
  while len(seconds_taken_by_language) < len(processes):
    for language, (process, _, _, language_started_at) in processes.items():
      if language not in seconds_taken_by_language and process.poll() is not None:
        seconds_taken_by_language[language] = round(time.monotonic() - language_started_at, 1)  # each runner's own time, not the time at which this loop got to it
    if time.monotonic() - started_at > timeout_seconds:
      for process, _, _, _ in processes.values():
        if process.poll() is None:
          process.kill()
          process.wait()
      for _, standard_output_file, standard_error_file, _ in processes.values():
        standard_output_file.close()
        standard_error_file.close()
      raise AssertionError(f"a runner did not finish within {timeout_seconds:.0f} s ({label}); the ones that had not finished were killed")
    time.sleep(0.2)
  results: Dict[str, Dict[str, Any]] = {}
  for language, (process, standard_output_file, standard_error_file, _) in processes.items():
    standard_output_file.close()
    standard_error_file.close()
    standard_output_text = (work_directory / f"{label}_stdout_{language}.txt").read_text(encoding="utf-8", errors="replace")
    standard_error_text = (work_directory / f"{label}_stderr_{language}.txt").read_text(encoding="utf-8", errors="replace")
    report_path = work_directory / f"{label}_report_{language}.json"
    report = json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else None
    results[language] = {"exit_status": process.returncode, "standard_output": standard_output_text, "standard_error": standard_error_text, "report": report, "seconds": seconds_taken_by_language[language]}
  return results


def read_the_summary_line_of_a_runner(standard_output: str, language_word: str) -> Tuple[int, int]:
  """The last line of a runner is `VECTORS (<language> library): N cases, M mismatches` -> (N, M)."""
  lines = [line for line in standard_output.splitlines() if line.strip()]
  require(lines, f"the {language_word} runner printed nothing")
  matched = re.match(r"^VECTORS \(" + re.escape(language_word) + r" library\): (\d+) cases, (\d+) mismatches$", lines[-1])
  require(matched, f"the last line of the {language_word} runner is not its summary line: {lines[-1][:200]!r}")
  return int(matched.group(1)), int(matched.group(2))


def names_of_the_cases_that_a_report_says_did_not_match(report: Dict[str, Any]) -> List[str]:
  return [f"{case['file']} / {case['sequence']} / {case['case']}" for case in report["cases"] if not case["matches_the_expectation"]]


def verdict_without_the_seconds(verdict: Dict[str, Any]) -> Dict[str, Any]:
  return {member_name: value for member_name, value in verdict.items() if member_name != NAME_OF_THE_VERDICT_MEMBER_THAT_IS_NOT_COMPARED}


def compare_the_reports_of_the_two_runners_or_raise(python_report: Dict[str, Any], javascript_report: Dict[str, Any]) -> int:
  require(python_report["runner"] == "python" and javascript_report["runner"] == "javascript", "the reports do not say which runner made them")
  require(len(python_report["cases"]) == len(javascript_report["cases"]),
          f"the Python runner ran {len(python_report['cases'])} cases and the JavaScript runner {len(javascript_report['cases'])}")
  for position, (python_case, javascript_case) in enumerate(zip(python_report["cases"], javascript_report["cases"])):
    key_of_the_python_case = (python_case["kind"], python_case["file"], python_case["sequence"], python_case["case"])
    key_of_the_javascript_case = (javascript_case["kind"], javascript_case["file"], javascript_case["sequence"], javascript_case["case"])
    require(key_of_the_python_case == key_of_the_javascript_case, f"case {position}: the runners ran different cases: {key_of_the_python_case} against {key_of_the_javascript_case}")
    require(python_case["expected"] == javascript_case["expected"], f"{key_of_the_python_case}: the runners read different expectations")
    python_verdict = verdict_without_the_seconds(python_case["verdict"])
    javascript_verdict = verdict_without_the_seconds(javascript_case["verdict"])
    require(python_verdict == javascript_verdict, f"{key_of_the_python_case}: the two libraries gave different verdicts: Python {json.dumps(python_verdict)[:300]} JavaScript {json.dumps(javascript_verdict)[:300]}")
  return len(python_report["cases"])


def write_a_vector_file(directory: Path, file_stem: str, document: Dict[str, Any]) -> Path:
  directory.mkdir(parents=True, exist_ok=True)
  path = directory / f"{file_stem}.json"
  path.write_text(json.dumps(document, sort_keys=True), encoding="utf-8")
  return path


def run_a_negative_control_on_one_small_vector_file(label: str, file_stem: str, changed_document: Dict[str, Any], unchanged_document: Dict[str, Any], name_of_the_one_case_that_must_be_reported: str,
                                                    work_directory: Path) -> Dict[str, Any]:
  """The unchanged twin must pass in both runners (exit 0); the changed file must make BOTH runners exit with status 1 and report exactly the one case that was changed."""
  twin_path = write_a_vector_file(work_directory / f"{label}_twin", file_stem, unchanged_document)
  changed_path = write_a_vector_file(work_directory / f"{label}_changed", file_stem, changed_document)
  twin_results = run_the_named_runners_together_on_files([twin_path], work_directory, f"{label}_twin", 600)
  changed_results = run_the_named_runners_together_on_files([changed_path], work_directory, f"{label}_changed", 600)
  for language, language_word in (("python", "Python"), ("javascript", "JavaScript")):
    twin = twin_results[language]
    require(twin["exit_status"] == 0, f"negative control {label}: the UNCHANGED twin file made the {language} runner exit with status {twin['exit_status']}: {twin['standard_output'][-400:]} {twin['standard_error'][-400:]}")
    _, twin_mismatches = read_the_summary_line_of_a_runner(twin["standard_output"], language_word)
    require(twin_mismatches == 0, f"negative control {label}: the unchanged twin has {twin_mismatches} mismatches in the {language} runner")
    changed = changed_results[language]
    require(changed["exit_status"] == 1, f"negative control {label}: the changed file made the {language} runner exit with status {changed['exit_status']}, not 1: {changed['standard_error'][-300:]}")
    _, changed_mismatches = read_the_summary_line_of_a_runner(changed["standard_output"], language_word)
    reported = names_of_the_cases_that_a_report_says_did_not_match(changed["report"])
    require(changed_mismatches == 1 and len(reported) == 1, f"negative control {label}: the {language} runner reports {changed_mismatches} mismatches ({reported}), exactly 1 was planted")
    require(name_of_the_one_case_that_must_be_reported in reported[0], f"negative control {label}: the {language} runner reports {reported[0]!r}, not the planted case {name_of_the_one_case_that_must_be_reported!r}")
  print(f"      {label}: the unchanged twin passes in both runners; the changed file is reported by both as exactly {name_of_the_one_case_that_must_be_reported!r} (exit 1)")
  return {"label": label, "reported_case": name_of_the_one_case_that_must_be_reported}


def find_cases_of_a_presentation_document(document: Dict[str, Any]) -> List[Tuple[str, Dict[str, Any]]]:
  return [(sequence["name"], case) for sequence in document["presentation_vectors"]["sequences"] for case in sequence["cases"]]


def make_a_one_sequence_vector_document_from(document: Dict[str, Any], sequence_name: str, cases: List[Dict[str, Any]]) -> Dict[str, Any]:
  """A small copy of a vector document: the same verifier world, no function vectors, one sequence of the given cases (deep copies: the real document is never touched)."""
  small_document = copy.deepcopy(document)
  small_document["function_vectors"] = []
  small_document["presentation_vectors"]["sequences"] = [{"name": sequence_name, "cases": copy.deepcopy(cases)}]
  return small_document


def expect_a_refusal(description: str, action: Any) -> None:
  try:
    action()
  except AssertionError as expected_refusal:
    print(f"      {description}: refused ({str(expected_refusal)[:90]}...)")
    return
  raise AssertionError(f"negative control failed: {description} was accepted")


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# what the checks share: made once, by the first check that needs it

def get_the_known_error_codes() -> List[str]:
  if "known_error_codes" not in STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT:
    codes = [entry["code"] for entry in read_strict_json_text(ERROR_CODES_PATH.read_text(encoding="utf-8"), "spec/error_codes.json")["codes"]]
    require(len(codes) >= 30, "spec/error_codes.json has suspiciously few codes")
    STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["known_error_codes"] = codes
  return STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["known_error_codes"]


def get_the_documents_of_the_eight_files(print_what_is_found: bool = False) -> Dict[str, Dict[str, Any]]:
  if "documents" not in STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT:
    documents: Dict[str, Dict[str, Any]] = {}
    for file_stem in COVERAGE_TABLE_BY_FILE_STEM:
      file_path = VECTORS_DIRECTORY / f"{file_stem}.json"
      require(file_path.is_file(), f"the vector file {file_path} does not exist")
      documents[file_stem] = check_that_one_vector_file_is_well_formed_and_belongs_to_its_recipe_or_raise(file_stem, file_path.read_bytes())
      if print_what_is_found:
        print(f"      {file_stem}.json: {file_path.stat().st_size} bytes, format and recipe right, key hash {documents[file_stem]['verification_key_sha256_hexadecimal']}")
    # The two Level B files (r1-level-b-*.json, RC-24) are covered by gate C6.6, which has its own coverage table: they are not "files that this gate does not know".
    extra_vector_files = sorted(path.name for path in VECTORS_DIRECTORY.glob("r[0-9]*-*.json") if path.stem not in COVERAGE_TABLE_BY_FILE_STEM and not path.stem.startswith(PREFIX_OF_THE_FILE_STEMS_THAT_GATE_C6_6_COVERS))
    require(not extra_vector_files, f"vectors/ holds recipe files that this gate does not know: {extra_vector_files}")
    STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["documents"] = documents
  return STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["documents"]


def get_the_counts_of_the_eight_files(print_what_is_found: bool = False) -> Dict[str, Dict[str, Any]]:
  if "counts" not in STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT:
    counts_by_file_stem: Dict[str, Dict[str, Any]] = {}
    for file_stem, document in get_the_documents_of_the_eight_files().items():
      counts_by_file_stem[file_stem] = count_and_check_the_cases_of_one_vector_document_or_raise(file_stem, document, get_the_known_error_codes())
      check_the_coverage_minimums_of_one_vector_file_or_raise(file_stem, counts_by_file_stem[file_stem])
      counts = counts_by_file_stem[file_stem]
      if print_what_is_found:
        print(f"      {file_stem}: {counts['function_vectors']} function vectors ({counts['refused_function_inputs']} refused); {counts['accepted_presentation_cases']} accepted and "
              f"{counts['refused_presentation_cases']} refused presentation cases in {counts['presentation_sequences']} sequences; {len(counts['distinct_refusal_reasons'])} distinct reasons")
    STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["counts"] = counts_by_file_stem
  return STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["counts"]


def get_the_total_number_of_cases_that_each_runner_must_run() -> int:
  return sum(counts["total_cases_the_runners_must_run"] for counts in get_the_counts_of_the_eight_files().values())


def get_the_result_of_the_real_run_of_one_runner(language: str) -> Dict[str, Any]:
  """One runner on the eight real files, once. The JavaScript runner is the check that comes first because it takes about 11 s; the Python runner (about 96 s: it verifies every proof with
  the pure-Python verifier) comes after it, so that the mutation meta-test of a defect in the JavaScript library does not have to wait for the Python runner."""
  state_key = f"real_result_of_the_{language}_runner"
  if state_key not in STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT:
    all_file_paths = [VECTORS_DIRECTORY / f"{file_stem}.json" for file_stem in COVERAGE_TABLE_BY_FILE_STEM]
    STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT[state_key] = run_the_named_runners_together_on_files(all_file_paths, get_the_scratch_directory(), f"real_{language}", 3600, (language,))[language]
  return STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT[state_key]


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# the six checks

def run_check_1_the_files_are_well_formed_and_belong_to_their_recipes(evidence: Dict[str, Any]) -> None:
  print("[1/6] every file exists, is strict JSON, belongs to its recipe, names the bundled verification key and holds no secret-looking text ...")
  documents = get_the_documents_of_the_eight_files(print_what_is_found=True)
  evidence["verification_key_hashes"] = {file_stem: document["verification_key_sha256_hexadecimal"] for file_stem, document in documents.items()}
  print("      PASS")


def run_check_2_coverage(evidence: Dict[str, Any]) -> None:
  print("[2/6] coverage: accepted and refused cases, distinct reasons, replay cases, unique names, reasons that are codes of spec/error_codes.json ...")
  counts_by_file_stem = get_the_counts_of_the_eight_files(print_what_is_found=True)
  evidence["counts_by_file"] = counts_by_file_stem
  evidence["total_cases"] = get_the_total_number_of_cases_that_each_runner_must_run()
  print(f"      {evidence['total_cases']} cases in all")
  print("      PASS")


def check_the_real_run_of_one_runner_or_raise(language: str, language_word: str, evidence: Dict[str, Any]) -> None:
  result = get_the_result_of_the_real_run_of_one_runner(language)
  total_cases = get_the_total_number_of_cases_that_each_runner_must_run()
  require(result["exit_status"] == 0, f"the {language} runner exited with status {result['exit_status']}: {result['standard_output'][-1500:]} {result['standard_error'][-500:]}")
  number_of_cases, number_of_mismatches = read_the_summary_line_of_a_runner(result["standard_output"], language_word)
  require(number_of_mismatches == 0, f"the {language} runner found {number_of_mismatches} mismatches")
  require(number_of_cases == total_cases, f"the {language} runner ran {number_of_cases} cases, the files hold {total_cases}")
  report_cases = result["report"]["cases"]
  require(len(report_cases) == total_cases and all(case["matches_the_expectation"] for case in report_cases), f"the {language} runner's report is not complete and matching")
  for file_stem, counts in get_the_counts_of_the_eight_files().items():
    number_in_report = sum(1 for case in report_cases if case["file"] == file_stem)
    require(number_in_report == counts["total_cases_the_runners_must_run"], f"{file_stem}: the {language} runner reports {number_in_report} cases, the file holds {counts['total_cases_the_runners_must_run']}")
  evidence[f"{language}_runner_seconds"] = result["seconds"]
  print(f"      the {language_word} library: {number_of_cases} cases, 0 mismatches, {result['seconds']} s")


def run_check_3_the_javascript_library_gives_every_expected_verdict(evidence: Dict[str, Any]) -> None:
  print("[3/6] the JavaScript library runs the eight files (it runs on its own with Node; about 11 s) ...")
  check_the_real_run_of_one_runner_or_raise("javascript", "JavaScript", evidence)
  print("      PASS")


def run_check_4_the_python_library_gives_every_expected_verdict(evidence: Dict[str, Any]) -> None:
  print("[4/6] the Python library runs the eight files (every proof is verified by the pure-Python verifier; about 96 s) ...")
  check_the_real_run_of_one_runner_or_raise("python", "Python", evidence)
  print("      PASS")


def run_check_5_the_two_runners_gave_the_same_verdict_for_every_case(evidence: Dict[str, Any]) -> None:
  print("[5/6] the two runners gave the same verdict for every case ...")
  number_compared = compare_the_reports_of_the_two_runners_or_raise(get_the_result_of_the_real_run_of_one_runner("python")["report"], get_the_result_of_the_real_run_of_one_runner("javascript")["report"])
  evidence["cases_compared_between_the_two_runners"] = number_compared
  print(f"      {number_compared} cases compared member by member (the measured seconds are the only member left out)")
  print("      PASS")


def run_the_planted_damage_controls_on_the_checks_of_the_files(documents: Dict[str, Dict[str, Any]], known_error_codes: List[str]) -> None:
  """Check 1 and check 2 must refuse each planted damage and accept the real file."""
  r2_stem = "r2-list-membership-property-proof"
  r2_bytes = (VECTORS_DIRECTORY / f"{r2_stem}.json").read_bytes()
  r2_document = documents[r2_stem]
  private_key_block_text = "-----BEGIN " + "PRIVATE " + "KEY-----"  # assembled from pieces: this gate file must not contain a full match of a secret rule
  token_text = "gh" + "p_" + "A" * 36

  def with_member_changed(member_name: str, new_value: Any) -> bytes:
    damaged = copy.deepcopy(r2_document)
    damaged[member_name] = new_value
    return json.dumps(damaged, sort_keys=True).encode("utf-8")

  key_hash = r2_document["verification_key_sha256_hexadecimal"]
  expect_a_refusal("a verification key hash with one digit changed", lambda: check_that_one_vector_file_is_well_formed_and_belongs_to_its_recipe_or_raise(
    r2_stem, with_member_changed("verification_key_sha256_hexadecimal", ("1" if key_hash[0] != "1" else "2") + key_hash[1:])))
  expect_a_refusal("a file with a private key block in its description", lambda: check_that_one_vector_file_is_well_formed_and_belongs_to_its_recipe_or_raise(
    r2_stem, with_member_changed("description", private_key_block_text)))
  expect_a_refusal("a file with a token prefix in its description", lambda: check_that_one_vector_file_is_well_formed_and_belongs_to_its_recipe_or_raise(
    r2_stem, with_member_changed("description", token_text)))
  expect_a_refusal("a file that is the file of another recipe", lambda: check_that_one_vector_file_is_well_formed_and_belongs_to_its_recipe_or_raise(
    r2_stem, with_member_changed("recipe_directory", "r1-scoped-nickname-presentation")))
  expect_a_refusal("a file with another format name", lambda: check_that_one_vector_file_is_well_formed_and_belongs_to_its_recipe_or_raise(
    r2_stem, with_member_changed("vector_file_format", "airs-zkpr-test-vectors-v0")))
  expect_a_refusal("a file with a member name twice", lambda: check_that_one_vector_file_is_well_formed_and_belongs_to_its_recipe_or_raise(
    r2_stem, r2_bytes.replace(b'"description":', b'"recipe_name": "twice", "description":', 1)))
  expect_a_refusal("a file with NaN as a number", lambda: check_that_one_vector_file_is_well_formed_and_belongs_to_its_recipe_or_raise(
    r2_stem, r2_bytes.replace(b'"description":', b'"not_a_number": NaN, "description":', 1)))
  expect_a_refusal("a file that does not say that its secrets are test data", lambda: check_that_one_vector_file_is_well_formed_and_belongs_to_its_recipe_or_raise(
    r2_stem, with_member_changed("test_data_warning", "nothing to see here")))
  check_that_one_vector_file_is_well_formed_and_belongs_to_its_recipe_or_raise(r2_stem, r2_bytes)

  def with_cases_changed(change: Any) -> Dict[str, Any]:
    damaged = copy.deepcopy(r2_document)
    change(damaged)
    return damaged

  def drop_the_refused_cases_down_to_two(damaged: Dict[str, Any]) -> None:
    kept_refused = 0
    for sequence in damaged["presentation_vectors"]["sequences"]:
      kept_cases = []
      for case in sequence["cases"]:
        if case["expected"]["is_valid"] or kept_refused < 2:
          kept_refused += 0 if case["expected"]["is_valid"] else 1
          kept_cases.append(case)
      sequence["cases"] = kept_cases
    damaged["presentation_vectors"]["sequences"] = [sequence for sequence in damaged["presentation_vectors"]["sequences"] if sequence["cases"]]

  def give_every_refused_case_the_same_reason(damaged: Dict[str, Any]) -> None:
    for _, case in find_cases_of_a_presentation_document(damaged):
      if not case["expected"]["is_valid"]:
        case["expected"]["reason_for_rejection"] = "proof_invalid"

  def give_one_refused_case_a_reason_that_is_no_code(damaged: Dict[str, Any]) -> None:
    next(case for _, case in find_cases_of_a_presentation_document(damaged) if not case["expected"]["is_valid"])["expected"]["reason_for_rejection"] = "the_proof_is_bad"

  def give_one_accepted_case_a_reason(damaged: Dict[str, Any]) -> None:
    next(case for _, case in find_cases_of_a_presentation_document(damaged) if case["expected"]["is_valid"])["expected"]["reason_for_rejection"] = "proof_invalid"

  def give_one_case_the_name_of_another_in_its_sequence(damaged: Dict[str, Any]) -> None:
    sequence = next(sequence for sequence in damaged["presentation_vectors"]["sequences"] if len(sequence["cases"]) >= 2)
    sequence["cases"][1]["name"] = sequence["cases"][0]["name"]

  def remove_every_replay_refusal(damaged: Dict[str, Any]) -> None:
    for _, case in find_cases_of_a_presentation_document(damaged):
      if case["expected"].get("reason_for_rejection") in REASONS_THAT_SAY_THAT_A_REPLAY_WAS_REFUSED:
        case["expected"]["reason_for_rejection"] = "proof_invalid"

  for description, change, must_be_refused_by_the_counting_of_check_2 in (
      ("a file with only two refused cases", drop_the_refused_cases_down_to_two, False),
      ("a file whose refused cases all name one reason", give_every_refused_case_the_same_reason, False),
      ("a refused case that names a reason that is no error code", give_one_refused_case_a_reason_that_is_no_code, True),
      ("an accepted case that names a reason", give_one_accepted_case_a_reason, True),
      ("a case name twice in one sequence", give_one_case_the_name_of_another_in_its_sequence, True),
      ("a file without a case in which a replay is refused", remove_every_replay_refusal, False)):
    damaged_document = with_cases_changed(change)
    if must_be_refused_by_the_counting_of_check_2:
      expect_a_refusal(description, lambda: count_and_check_the_cases_of_one_vector_document_or_raise(r2_stem, damaged_document, known_error_codes))
    else:
      counts_of_the_damaged_document = count_and_check_the_cases_of_one_vector_document_or_raise(r2_stem, damaged_document, known_error_codes)
      expect_a_refusal(description, lambda: check_the_coverage_minimums_of_one_vector_file_or_raise(r2_stem, counts_of_the_damaged_document))
  check_the_coverage_minimums_of_one_vector_file_or_raise(r2_stem, count_and_check_the_cases_of_one_vector_document_or_raise(r2_stem, r2_document, known_error_codes))
  r6_damaged = copy.deepcopy(documents["r6-rotating-presence-tags"])
  r6_damaged["function_vectors"] = [vector for vector in r6_damaged["function_vectors"] if vector["expected"]["ok"]]
  r6_damaged_counts = count_and_check_the_cases_of_one_vector_document_or_raise("r6-rotating-presence-tags", r6_damaged, known_error_codes)
  expect_a_refusal("an R6 file without any refused input", lambda: check_the_coverage_minimums_of_one_vector_file_or_raise("r6-rotating-presence-tags", r6_damaged_counts))
  print("      the real files pass checks 1 and 2 after every planted damage was refused")


def run_check_6_negative_controls(evidence: Dict[str, Any]) -> None:
  print("[6/6] negative controls ...")
  documents = get_the_documents_of_the_eight_files()
  work_directory = get_the_scratch_directory()
  negative_control_records: List[Dict[str, Any]] = []
  # (a) R6: one expected tag changed
  r6_unchanged = documents["r6-rotating-presence-tags"]
  r6_changed = copy.deepcopy(r6_unchanged)
  position_of_the_changed_vector = next(position for position, vector in enumerate(r6_changed["function_vectors"]) if vector["expected"]["ok"] and isinstance(vector["expected"]["value"], str))
  original_value = r6_changed["function_vectors"][position_of_the_changed_vector]["expected"]["value"]
  r6_changed["function_vectors"][position_of_the_changed_vector]["expected"]["value"] = ("1" if original_value[0] != "1" else "2") + original_value[1:]
  negative_control_records.append(run_a_negative_control_on_one_small_vector_file(
    "one_expected_value_changed_in_r6", "r6-rotating-presence-tags", r6_changed, r6_unchanged, r6_changed["function_vectors"][position_of_the_changed_vector]["name"], work_directory))
  # (b) R1: the refusal reason of an early-refused case changed
  r1_document = documents["r1-scoped-nickname-presentation"]
  early_refusal_reasons = ("presentation_not_an_object", "presentation_wrong_recipe", "presentation_field_missing")
  early_cases = [case for _, case in find_cases_of_a_presentation_document(r1_document) if case["expected"].get("reason_for_rejection") in early_refusal_reasons][:3]
  require(len(early_cases) == 3, "R1 has fewer than 3 cases that are refused by the first checks")
  r1_small_unchanged = make_a_one_sequence_vector_document_from(r1_document, "three cases that are refused by the first checks", early_cases)
  r1_small_changed = copy.deepcopy(r1_small_unchanged)
  r1_small_changed["presentation_vectors"]["sequences"][0]["cases"][0]["expected"]["reason_for_rejection"] = "proof_invalid"
  negative_control_records.append(run_a_negative_control_on_one_small_vector_file(
    "one_refusal_reason_changed_in_r1", "r1-scoped-nickname-presentation", r1_small_changed, r1_small_unchanged, early_cases[0]["name"], work_directory))
  # (c) R1: the proof of another recipe (R2) put into an accepted case
  accepted_r1_case = next(case for _, case in find_cases_of_a_presentation_document(r1_document) if case["expected"]["is_valid"])
  accepted_r2_case = next(case for _, case in find_cases_of_a_presentation_document(documents["r2-list-membership-property-proof"]) if case["expected"]["is_valid"])
  r1_with_the_proof_of_r2_unchanged = make_a_one_sequence_vector_document_from(r1_document, "one accepted case", [accepted_r1_case])
  r1_with_the_proof_of_r2_changed = copy.deepcopy(r1_with_the_proof_of_r2_unchanged)
  r1_with_the_proof_of_r2_changed["presentation_vectors"]["sequences"][0]["cases"][0]["presentation"]["proof"] = copy.deepcopy(accepted_r2_case["presentation"]["proof"])
  require(r1_with_the_proof_of_r2_changed["presentation_vectors"]["sequences"][0]["cases"][0]["presentation"]["proof"] != accepted_r1_case["presentation"]["proof"], "the proofs of R1 and R2 are equal (planted change is void)")
  negative_control_records.append(run_a_negative_control_on_one_small_vector_file(
    "the_proof_of_another_recipe_in_an_accepted_r1_case", "r1-scoped-nickname-presentation", r1_with_the_proof_of_r2_changed, r1_with_the_proof_of_r2_unchanged, accepted_r1_case["name"], work_directory))
  # (d) a file that is not a vector file: both runners exit with status 2 (they do not run zero cases and report success)
  not_a_vector_results = run_the_named_runners_together_on_files([NOT_A_VECTOR_FILE_PATH], work_directory, "not_a_vector_file", 300)
  for language in ("python", "javascript"):
    require(not_a_vector_results[language]["exit_status"] == 2, f"a file that is not a vector file made the {language} runner exit with status {not_a_vector_results[language]['exit_status']}, not 2")
  print("      a file that is not a vector file (the frozen specification snapshot) makes both runners exit with status 2")
  negative_control_records.append({"label": "not_a_vector_file_gives_exit_2_in_both_runners"})
  # (e) damage to the files themselves
  run_the_planted_damage_controls_on_the_checks_of_the_files(documents, get_the_known_error_codes())
  negative_control_records.append({"label": "planted_damage_to_the_files_is_refused_by_checks_1_and_2"})
  # (f) the comparison of the two reports (check 5) must refuse every planted difference between the two runners and accept the one difference that is meant to be allowed (the seconds)
  python_report = get_the_result_of_the_real_run_of_one_runner("python")["report"]
  javascript_report = get_the_result_of_the_real_run_of_one_runner("javascript")["report"]
  compare_the_reports_of_the_two_runners_or_raise(python_report, javascript_report)

  def with_the_javascript_report_changed(change: Any) -> Dict[str, Any]:
    changed_report = copy.deepcopy(javascript_report)
    change(changed_report)
    return changed_report

  def change_the_value_of_one_member_that_the_javascript_library_gave(changed_report: Dict[str, Any]) -> None:
    for report_case in changed_report["cases"]:
      for member_name in report_case["verdict"]:
        if member_name != NAME_OF_THE_VERDICT_MEMBER_THAT_IS_NOT_COMPARED:
          report_case["verdict"][member_name] = "a value that only the JavaScript library gave"
          return
    raise AssertionError("no verdict has a member that is compared: the planted change is void")

  def add_a_member_that_only_the_javascript_library_gave(changed_report: Dict[str, Any]) -> None:
    changed_report["cases"][0]["verdict"]["a_member_that_only_the_javascript_library_gave"] = 1

  def drop_the_last_case_of_the_javascript_report(changed_report: Dict[str, Any]) -> None:
    changed_report["cases"].pop()

  def swap_the_first_two_cases_of_the_javascript_report(changed_report: Dict[str, Any]) -> None:
    changed_report["cases"][0], changed_report["cases"][1] = changed_report["cases"][1], changed_report["cases"][0]

  def change_what_the_javascript_runner_read_as_the_expectation(changed_report: Dict[str, Any]) -> None:
    changed_report["cases"][0]["expected"] = {"is_valid": not changed_report["cases"][0]["expected"].get("is_valid", False)}

  def label_the_javascript_report_as_the_python_runner(changed_report: Dict[str, Any]) -> None:
    changed_report["runner"] = "python"

  for description, change in (
      ("a verdict member changed in the JavaScript report", change_the_value_of_one_member_that_the_javascript_library_gave),
      ("a verdict member added in the JavaScript report", add_a_member_that_only_the_javascript_library_gave),
      ("the last case missing from the JavaScript report", drop_the_last_case_of_the_javascript_report),
      ("the first two cases swapped in the JavaScript report", swap_the_first_two_cases_of_the_javascript_report),
      ("another expectation in the JavaScript report", change_what_the_javascript_runner_read_as_the_expectation),
      ("two reports that both say they are from the Python runner", label_the_javascript_report_as_the_python_runner)):
    changed_javascript_report = with_the_javascript_report_changed(change)
    expect_a_refusal(description, lambda: compare_the_reports_of_the_two_runners_or_raise(python_report, changed_javascript_report))

  def change_the_seconds_of_every_case_of_the_javascript_report(changed_report: Dict[str, Any]) -> None:
    for report_case in changed_report["cases"]:
      report_case["verdict"][NAME_OF_THE_VERDICT_MEMBER_THAT_IS_NOT_COMPARED] = 123456.0

  compare_the_reports_of_the_two_runners_or_raise(python_report, with_the_javascript_report_changed(change_the_seconds_of_every_case_of_the_javascript_report))
  print("      the comparison of the two reports refused six planted differences and accepted different seconds")
  negative_control_records.append({"label": "the_comparison_of_the_two_reports_refuses_planted_differences_and_accepts_different_seconds"})
  evidence["negative_controls"] = negative_control_records
  print("      PASS")


NUMBER_OF_CHECKS = 6
# The checks in order, as the mutation meta-test runs them (each is called with the evidence dictionary only).
CHECKS = [
  ("the files are well formed and belong to their recipes", run_check_1_the_files_are_well_formed_and_belong_to_their_recipes),
  ("coverage", run_check_2_coverage),
  ("the JavaScript library gives every expected verdict", run_check_3_the_javascript_library_gives_every_expected_verdict),
  ("the Python library gives every expected verdict", run_check_4_the_python_library_gives_every_expected_verdict),
  ("the two runners gave the same verdict for every case", run_check_5_the_two_runners_gave_the_same_verdict_for_every_case),
  ("negative controls", run_check_6_negative_controls)]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("NUMBER_OF_CHECKS must be the number of checks in CHECKS")


def main() -> None:
  started_at = time.monotonic()
  print("=== Phase 8 gate C8.1: TEST VECTORS FOR R1 TO R8 RUN BY BOTH LIBRARIES ===")
  evidence: Dict[str, Any] = {"written_by_gate": Path(__file__).name}
  for _description, check in CHECKS:
    check(evidence)
  evidence["gate_seconds"] = round(time.monotonic() - started_at, 1)
  toolchain.write_evidence_json("phase_c8_1_test_vectors_run_by_both_libraries", evidence)
  print()
  print(f"=== ALL PHASE 8 TEST VECTOR (C8.1) CHECKS PASS === ({evidence['gate_seconds']} s)")


if __name__ == "__main__":
  main()
