"""Phase 6 gate C6.6 LEVEL B TEST VECTORS RUN BY BOTH LIBRARIES (contract rows RC-04, RC-11, RC-24; the format of vectors/README.md and gate C8.1).

RUN PRECONDITIONS: the two files vectors/r1-level-b-rsa-2048-hardware-key.json and vectors/r1-level-b-p256-hardware-key.json exist (they are made ONCE by tools/generate_test_vectors_for_level_b.py and are
then frozen; this gate never makes them: Groth16 proofs are random and a real P-256 proof takes about four minutes), the project virtualenv, Node with the project's node_modules, the Level B
parameter sets under parameters/ (the verification keys only are needed here).

Components under test: the two vector files, the two runners (tools/run_test_vectors_with_the_python_library.py and tools/run_test_vectors_with_the_javascript_library.mjs; the generic parts of this gate
are the text of the same functions of gate C8.1, copied below because a gate must stand alone) and, through them, the public verify function of Level B in both libraries, the Level B function operations (limbs, signed message, digest, key hashes,
leaves, signature verdicts, key and signature readers) and the proofs inside the files.

Independent oracles: (a) the expected verdict of every case was written BY HAND (in the maker) from the meaning of the codes of spec/error_codes.json; this gate does not recompute it and never takes it from
either library; (b) the coverage minimums below are typed here from the gate text of PHASE_GATES.md (C6.5, C6.6); (c) the verification key hash is recomputed with hashlib from the bundled
parameters/<directory>/verification_key.json; (d) EVERY ACCEPTED PRESENTATION IS VERIFIED A THIRD WAY, by `snarkjs groth16 verify` (the reference implementation, a program that is neither of our libraries)
with the nine public signals that this gate works out ITSELF from the presentation, from the specification (spec/protocol_conventions.json: public_signal_names, signed_message_prefix_text,
digest_limbs, string_to_field) and from hashlib: so a vector file whose accepted proofs are not proofs for the challenge that the case names cannot pass; (e) the secret rules are the release tool's one list.

Checks (all GATED):
  1. both files exist, are strict JSON (no member name twice, no NaN or Infinity), have the right format, the one Level B recipe directory, the recipe name of their key type, the parameters directory of
     their file name and the SHA-256 of that directory's verification key, are labelled test data and contain no secret-looking text; the verifier world of each file names its key type, and every sequence and
     every function vector carries the key type in its name (so that the two files never share a case name).
  2. coverage: accepted and refused presentation cases, at least 20 refused with at least 10 distinct reasons, the reasons that Level B must show (a presentation of the other recipe, a proof for another challenge,
     a replay, another scope, ...), every reason a code of spec/error_codes.json, a replay case, unique names, at least 30 function vectors with at least 10 refused or negative ones, a proof made by each library;
     and (d) above: every distinct accepted proof passes `snarkjs groth16 verify` with the public signals worked out here.
  3. the JAVASCRIPT runner finds 0 mismatches on both files and its report has exactly the cases that this gate counted (about 3 s).
  4. the PYTHON runner finds 0 mismatches and its report has exactly those cases (about 30 s).
  5. the two runners gave the same verdict for every case (compared member by member, except the measured seconds).
  6. negative controls: (a) one changed refusal reason is reported by BOTH runners as exactly that case with exit status 1, the unchanged twin passes; (b) the proof of the OTHER key type put into an accepted case likewise;
     (c) one changed expected value of a function vector likewise; (d) checks 1 and 2 refuse planted damage (a wrong key hash, another recipe directory, another key type in the verifier world, a sequence and a function
     vector without the key type in the name, a private key block, a token prefix, a member name twice, NaN, too few refused cases, too few reasons, a missing Level B reason, an unknown reason, an accepted case with
     a reason, a case name twice, no replay case, no negative function vector) and accept the real files; (e) the independent snarkjs statement refuses a presentation whose challenge, nickname or list root was changed
     and accepts the real one; (f) the comparison of check 5 refuses planted differences between the two reports and accepts different seconds.

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_6_gates.py) runs them against private copies of the libraries with one planted defect each.

Artifact: evidence/phase_c6_6_level_b_test_vectors_run_by_both_libraries.json
Approximate runtime: about 1 minute (measured 54.1 s for 326 cases in the evidence file of 2026-12-16: the Python runner 32.4 s, the JavaScript runner 3.0 s, the rest is the independent snarkjs checks and the negative controls; this line used to say 271 cases and 52.5 s).
"""
import atexit
import copy
import hashlib
import json
import re
import subprocess
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402

import release_to_github_directory as release_tool  # noqa: E402  (its SECRET_RULES are this project's one list of secret patterns)

PYTHON_RUNNER_PATH = PROJECT_ROOT / "tools" / "run_test_vectors_with_the_python_library.py"
JAVASCRIPT_RUNNER_PATH = PROJECT_ROOT / "tools" / "run_test_vectors_with_the_javascript_library.mjs"
ERROR_CODES_PATH = PROJECT_ROOT / "spec" / "error_codes.json"
NAME_OF_THE_VERDICT_MEMBER_THAT_IS_NOT_COMPARED = "seconds_taken_not_compared"

VECTORS_DIRECTORY = PROJECT_ROOT / "vectors"
VECTOR_FILE_FORMAT_TEXT = "airs-zkpr-test-vectors-v1"
SPECIFICATION_CONVENTIONS_PATH = PROJECT_ROOT / "spec" / "protocol_conventions.json"
NAME_OF_THE_RECIPE_DIRECTORY_OF_BOTH_LEVEL_B_RECIPES = "r1-level-b-hardware-key-for-the-scoped-nickname"
NAME_OF_THE_VERIFY_FUNCTION = "verify_scoped_nickname_with_hardware_key_presentation"
# file stem (= parameters directory) -> (key type name, recipe name of the key type, recipe name of the OTHER key type); typed from the gate text of PHASE_GATES.md (C6.2, C6.5, C6.6) and DECISIONS F55
FACTS_BY_FILE_STEM: Dict[str, Tuple[str, str, str]] = {
  "r1-level-b-rsa-2048-hardware-key": ("rsa_2048", "scoped-nickname-with-rsa-2048-hardware-key-presentation", "scoped-nickname-with-p256-hardware-key-presentation"),
  "r1-level-b-p256-hardware-key": ("p256", "scoped-nickname-with-p256-hardware-key-presentation", "scoped-nickname-with-rsa-2048-hardware-key-presentation"),
}
MINIMUM_REFUSED_PRESENTATION_CASES = 20
MINIMUM_DISTINCT_REFUSAL_REASONS = 10
MINIMUM_FUNCTION_VECTORS = 30
MINIMUM_NEGATIVE_FUNCTION_VECTORS = 10
# the reasons that a Level B file must show (typed from the gate text of C6.5: wrong challenge, wrong scope, replay, a presentation of another recipe, the digest of another challenge)
REASONS_THAT_EVERY_LEVEL_B_FILE_MUST_SHOW = ("presentation_wrong_recipe", "proof_invalid", "challenge_mismatch", "scope_mismatch", "challenge_already_used", "root_not_trusted")
REASONS_THAT_SAY_THAT_A_REPLAY_WAS_REFUSED = ("challenge_already_used", "speed_limit_ticket_already_used", "participation_already_recorded")
NUMBER_OF_BITS_PER_DIGEST_LIMB = 43
NUMBER_OF_DIGEST_LIMBS = 6

# set by the mutation driver (a run against a copy must not share scratch files with the real gate); made on first use otherwise
SCRATCH_DIRECTORY: Optional[Path] = None
# what the first check that needs it makes, once: the documents, the counts and the results of the real runs of both runners
STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT: Dict[str, Any] = {}


def get_the_scratch_directory() -> Path:
  global SCRATCH_DIRECTORY
  if SCRATCH_DIRECTORY is None:
    SCRATCH_DIRECTORY = Path(tempfile.mkdtemp(prefix="airs_zkpr_c6_6_"))
    atexit.register(shutil.rmtree, str(SCRATCH_DIRECTORY), True)
  SCRATCH_DIRECTORY.mkdir(parents=True, exist_ok=True)
  return SCRATCH_DIRECTORY


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# the generic parts (strict JSON, the runners' start and summary line, report comparison, one-case negative controls): the text of the same functions of gate C8.1, copied so that this gate
# stands alone (the mutation meta-test runs a gate in a private copy of the project that holds no other gate)

def require(condition: Any, message: str) -> None:
  if not condition:
    raise AssertionError(message)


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
# what this gate works out itself (the independent oracle of the statement of a proof)

def read_the_specification_conventions() -> Dict[str, Any]:
  if "conventions" not in STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT:
    STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["conventions"] = read_strict_json_text(SPECIFICATION_CONVENTIONS_PATH.read_text(encoding="utf-8"), "spec/protocol_conventions.json")
  return STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["conventions"]


def work_out_the_scope_field_element_of_a_scope_text(scope_text: str) -> int:
  """spec/protocol_conventions.json string_to_field: the first 31 octets of SHA-256(prefix text, purpose, 0x00, UTF-8 text), as a big-endian integer; the purpose of a scope is "scope"."""
  prefix_text = read_the_specification_conventions()["string_to_field"]["prefix_text"]
  digest = hashlib.sha256(prefix_text.encode("ascii") + b"scope" + b"\x00" + scope_text.encode("utf-8")).digest()
  return int.from_bytes(digest[:31], "big")


def work_out_the_six_digest_limbs_of_a_challenge(challenge_wire_text: str) -> List[int]:
  """The signed message is the prefix text of the specification, one zero octet and the challenge as 32 octets big-endian; the digest is its SHA-256; the limbs are 43 bits, little-endian."""
  prefix_text = read_the_specification_conventions()["level_b"]["signed_message_prefix_text"]
  digest = hashlib.sha256(prefix_text.encode("ascii") + b"\x00" + int(challenge_wire_text, 16).to_bytes(32, "big")).digest()
  digest_as_a_number = int.from_bytes(digest, "big")
  mask = (1 << NUMBER_OF_BITS_PER_DIGEST_LIMB) - 1
  return [(digest_as_a_number >> (NUMBER_OF_BITS_PER_DIGEST_LIMB * position)) & mask for position in range(NUMBER_OF_DIGEST_LIMBS)]


def work_out_the_nine_public_signals_of_a_presentation(presentation: Dict[str, Any], challenge_wire_text: str) -> List[str]:
  """In the order of spec/protocol_conventions.json level_b.public_signal_names: list_root, nickname, scope, challenge_digest_limb_0 to 5, as decimal texts."""
  names = read_the_specification_conventions()["level_b"]["public_signal_names"]
  require(names == ["list_root", "nickname", "scope"] + [f"challenge_digest_limb_{position}" for position in range(NUMBER_OF_DIGEST_LIMBS)], f"the public signal names of the specification are not the ones this gate knows: {names}")
  limbs = work_out_the_six_digest_limbs_of_a_challenge(challenge_wire_text)
  return [str(int(presentation["list_root"], 16)), str(int(presentation["nickname"], 16)), str(work_out_the_scope_field_element_of_a_scope_text(presentation["scope"]))] + [str(limb) for limb in limbs]


def verify_a_proof_with_snarkjs_for_the_public_signals_or_report(file_stem: str, proof_text: str, public_signals: List[str], label: str) -> bool:
  import base64
  directory = get_the_scratch_directory() / "snarkjs"
  directory.mkdir(parents=True, exist_ok=True)
  proof_path, public_signals_path = directory / f"{label}_proof.json", directory / f"{label}_public.json"
  proof_path.write_text(json.dumps(json.loads(base64.b64decode(proof_text))), encoding="utf-8")
  public_signals_path.write_text(json.dumps(public_signals), encoding="utf-8")
  verdict = toolchain.verify_with_snarkjs(PROJECT_ROOT / "parameters" / file_stem / "verification_key.json", public_signals_path, proof_path, label)
  return bool(verdict["verdict_is_valid"])


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# the checks of one file (shared by the real files and the planted-damage controls)

def check_that_one_level_b_file_is_well_formed_and_belongs_to_its_recipe_or_raise(file_stem: str, file_bytes: bytes) -> Dict[str, Any]:
  key_type_name, recipe_name, _ = FACTS_BY_FILE_STEM[file_stem]
  secret_rule_names = find_the_names_of_the_secret_rules_that_match(file_bytes)
  require(not secret_rule_names, f"{file_stem}: the file matches the secret rule(s) {secret_rule_names} (names only; the text is not printed)")
  document = read_strict_json_text(file_bytes.decode("utf-8"), file_stem)
  require(isinstance(document, dict), f"{file_stem}: the top level is not an object")
  require(document.get("vector_file_format") == VECTOR_FILE_FORMAT_TEXT, f"{file_stem}: vector_file_format is {document.get('vector_file_format')!r}, not {VECTOR_FILE_FORMAT_TEXT!r}")
  require(document.get("recipe_directory") == NAME_OF_THE_RECIPE_DIRECTORY_OF_BOTH_LEVEL_B_RECIPES,
          f"{file_stem}: recipe_directory is {document.get('recipe_directory')!r}, not {NAME_OF_THE_RECIPE_DIRECTORY_OF_BOTH_LEVEL_B_RECIPES!r}")
  require(document.get("recipe_name") == recipe_name, f"{file_stem}: recipe_name is {document.get('recipe_name')!r}, not {recipe_name!r}")
  require(document.get("parameters_directory") == file_stem, f"{file_stem}: parameters_directory is {document.get('parameters_directory')!r}, not the directory of the file name")
  bundled_key_hash = hashlib.sha256((PROJECT_ROOT / "parameters" / file_stem / "verification_key.json").read_bytes()).hexdigest()
  require(document.get("verification_key_sha256_hexadecimal") == bundled_key_hash,
          f"{file_stem}: the verification key hash of the file is {document.get('verification_key_sha256_hexadecimal')!r}, the bundled key's is {bundled_key_hash}")
  for member_name in ("description", "test_data_warning", "function_vectors", "presentation_vectors"):
    require(member_name in document, f"{file_stem}: the member {member_name} is missing")
  require("TEST" in str(document["test_data_warning"]).upper(), f"{file_stem}: test_data_warning does not say that the secrets are test data")
  require(isinstance(document["function_vectors"], list), f"{file_stem}: function_vectors is not a list")
  presentation_vectors = document["presentation_vectors"]
  require(isinstance(presentation_vectors, dict) and presentation_vectors.get("verify_function") == NAME_OF_THE_VERIFY_FUNCTION,
          f"{file_stem}: presentation_vectors does not name the verify function {NAME_OF_THE_VERIFY_FUNCTION!r}")
  verifier_options = presentation_vectors.get("verifier_world", {}).get("options")
  require(isinstance(verifier_options, dict) and verifier_options.get("hardware_key_type_name") == key_type_name,
          f"{file_stem}: the verifier world does not name the key type {key_type_name!r} (it names {None if not isinstance(verifier_options, dict) else verifier_options.get('hardware_key_type_name')!r})")
  name_prefix = f"[{key_type_name}] "
  for sequence in presentation_vectors.get("sequences", []):
    require(str(sequence.get("name", "")).startswith(name_prefix), f"{file_stem}: the sequence {sequence.get('name')!r} does not start with {name_prefix!r}")
  for function_vector in document["function_vectors"]:
    require(str(function_vector.get("name", "")).startswith(name_prefix), f"{file_stem}: the function vector {function_vector.get('name')!r} does not start with {name_prefix!r}")
  return document


def count_and_check_the_cases_of_one_level_b_file_or_raise(file_stem: str, document: Dict[str, Any], known_error_codes: List[str]) -> Dict[str, Any]:
  counts = count_and_check_the_cases_of_one_vector_document_or_raise(file_stem, document, known_error_codes)
  negative_function_vectors = 0
  for function_vector in document["function_vectors"]:
    expected = function_vector["expected"]
    if expected["ok"] is False or expected["value"] is False or (isinstance(expected["value"], dict) and "refused_with_reason" in expected["value"]):
      negative_function_vectors += 1
  counts["negative_function_vectors"] = negative_function_vectors
  names_of_cases = [case["name"] for _, case in find_cases_of_a_presentation_document(document)]
  counts["accepted_case_made_by_the_python_library"] = any("made by the python library" in name for name in names_of_cases)
  counts["accepted_case_made_by_the_javascript_library"] = any("made by the javascript library" in name for name in names_of_cases)
  return counts


def check_the_coverage_minimums_of_one_level_b_file_or_raise(file_stem: str, counts: Dict[str, Any]) -> None:
  require(counts["accepted_presentation_cases"] >= 1, f"{file_stem}: no accepted presentation case")
  require(counts["refused_presentation_cases"] >= MINIMUM_REFUSED_PRESENTATION_CASES, f"{file_stem}: {counts['refused_presentation_cases']} refused cases, at least {MINIMUM_REFUSED_PRESENTATION_CASES} are required")
  require(len(counts["distinct_refusal_reasons"]) >= MINIMUM_DISTINCT_REFUSAL_REASONS, f"{file_stem}: {len(counts['distinct_refusal_reasons'])} distinct reasons, at least {MINIMUM_DISTINCT_REFUSAL_REASONS} are required")
  missing_reasons = [reason for reason in REASONS_THAT_EVERY_LEVEL_B_FILE_MUST_SHOW if reason not in counts["distinct_refusal_reasons"]]
  require(not missing_reasons, f"{file_stem}: the file shows no case with the reason(s) {missing_reasons}")
  require(any(reason in counts["distinct_refusal_reasons"] for reason in REASONS_THAT_SAY_THAT_A_REPLAY_WAS_REFUSED), f"{file_stem}: no case in which a replay is refused")
  require(counts["function_vectors"] >= MINIMUM_FUNCTION_VECTORS, f"{file_stem}: {counts['function_vectors']} function vectors, at least {MINIMUM_FUNCTION_VECTORS} are required")
  require(counts["negative_function_vectors"] >= MINIMUM_NEGATIVE_FUNCTION_VECTORS,
          f"{file_stem}: {counts['negative_function_vectors']} refused or negative function vectors, at least {MINIMUM_NEGATIVE_FUNCTION_VECTORS} are required")
  require(counts["accepted_function_inputs"] >= 1, f"{file_stem}: no accepted function input")
  require(counts["accepted_case_made_by_the_python_library"], f"{file_stem}: no accepted case whose proof the Python library made")
  require(counts["accepted_case_made_by_the_javascript_library"], f"{file_stem}: no accepted case whose proof the JavaScript library made")


def list_the_distinct_accepted_presentations_with_their_challenges(document: Dict[str, Any]) -> List[Tuple[str, Dict[str, Any], str]]:
  """(name of the first case that holds it, presentation, challenge the verifier sent) for every distinct accepted proof."""
  found: List[Tuple[str, Dict[str, Any], str]] = []
  seen_keys = set()
  for _, case in find_cases_of_a_presentation_document(document):
    if case["expected"]["is_valid"] and isinstance(case["presentation"], dict):
      key = (case["presentation"]["proof"], case["expected_challenge"])
      if key not in seen_keys:
        seen_keys.add(key)
        found.append((case["name"], case["presentation"], case["expected_challenge"]))
  return found


def check_that_every_accepted_proof_passes_snarkjs_for_the_public_signals_worked_out_here_or_raise(file_stem: str, document: Dict[str, Any]) -> int:
  accepted_presentations = list_the_distinct_accepted_presentations_with_their_challenges(document)
  require(len(accepted_presentations) >= 3, f"{file_stem}: fewer than 3 distinct accepted proofs ({len(accepted_presentations)})")
  for position, (case_name, presentation, challenge) in enumerate(accepted_presentations):
    require(presentation["challenge"] == challenge, f"{file_stem}: the accepted case {case_name!r} has a challenge member that is not the challenge the verifier sent")
    ok = verify_a_proof_with_snarkjs_for_the_public_signals_or_report(file_stem, presentation["proof"], work_out_the_nine_public_signals_of_a_presentation(presentation, challenge), f"{file_stem}_{position}")
    require(ok, f"{file_stem}: `snarkjs groth16 verify` does not accept the proof of the accepted case {case_name!r} for the nine public signals that this gate worked out from the presentation, the specification and hashlib")
  return len(accepted_presentations)


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# what the checks share: made once, by the first check that needs it

def get_the_known_error_codes() -> List[str]:
  if "known_error_codes" not in STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT:
    codes = [entry["code"] for entry in read_strict_json_text(ERROR_CODES_PATH.read_text(encoding="utf-8"), "spec/error_codes.json")["codes"]]
    require(len(codes) >= 30, "spec/error_codes.json has suspiciously few codes")
    STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["known_error_codes"] = codes
  return STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["known_error_codes"]


def get_the_documents_of_the_two_files(print_what_is_found: bool = False) -> Dict[str, Dict[str, Any]]:
  if "documents" not in STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT:
    documents: Dict[str, Dict[str, Any]] = {}
    for file_stem in FACTS_BY_FILE_STEM:
      file_path = VECTORS_DIRECTORY / f"{file_stem}.json"
      require(file_path.is_file(), f"the vector file {file_path} does not exist")
      documents[file_stem] = check_that_one_level_b_file_is_well_formed_and_belongs_to_its_recipe_or_raise(file_stem, file_path.read_bytes())
      if print_what_is_found:
        print(f"      {file_stem}.json: {file_path.stat().st_size} bytes, format and recipe right, key hash {documents[file_stem]['verification_key_sha256_hexadecimal']}")
    extra_files = sorted(path.name for path in VECTORS_DIRECTORY.glob("r1-level-b-*.json") if path.stem not in FACTS_BY_FILE_STEM)
    require(not extra_files, f"vectors/ holds Level B files that this gate does not know: {extra_files}")
    STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["documents"] = documents
  return STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["documents"]


def get_the_counts_of_the_two_files(print_what_is_found: bool = False) -> Dict[str, Dict[str, Any]]:
  if "counts" not in STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT:
    counts_by_file_stem: Dict[str, Dict[str, Any]] = {}
    for file_stem, document in get_the_documents_of_the_two_files().items():
      counts_by_file_stem[file_stem] = count_and_check_the_cases_of_one_level_b_file_or_raise(file_stem, document, get_the_known_error_codes())
      check_the_coverage_minimums_of_one_level_b_file_or_raise(file_stem, counts_by_file_stem[file_stem])
      counts = counts_by_file_stem[file_stem]
      if print_what_is_found:
        print(f"      {file_stem}: {counts['function_vectors']} function vectors ({counts['negative_function_vectors']} refused or negative); {counts['accepted_presentation_cases']} accepted and "
              f"{counts['refused_presentation_cases']} refused presentation cases in {counts['presentation_sequences']} sequences; {len(counts['distinct_refusal_reasons'])} distinct reasons")
    STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["counts"] = counts_by_file_stem
  return STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["counts"]


def get_the_total_number_of_cases_that_each_runner_must_run() -> int:
  return sum(counts["total_cases_the_runners_must_run"] for counts in get_the_counts_of_the_two_files().values())


def get_the_result_of_the_real_run_of_one_runner(language: str) -> Dict[str, Any]:
  """One runner on the two real files, once. The JavaScript runner is the check that comes first because it takes about 3 s; the Python runner (about 30 s) comes after it."""
  state_key = f"real_result_of_the_{language}_runner"
  if state_key not in STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT:
    all_file_paths = [VECTORS_DIRECTORY / f"{file_stem}.json" for file_stem in FACTS_BY_FILE_STEM]
    STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT[state_key] = run_the_named_runners_together_on_files(all_file_paths, get_the_scratch_directory(), f"real_{language}", 3600, (language,))[language]
  return STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT[state_key]


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# the six checks

def run_check_1_the_files_are_well_formed_and_belong_to_their_recipes(evidence: Dict[str, Any]) -> None:
  print("[1/6] both files exist, are strict JSON, belong to the Level B recipes, name the bundled verification keys and hold no secret-looking text ...")
  documents = get_the_documents_of_the_two_files(print_what_is_found=True)
  evidence["verification_key_hashes"] = {file_stem: document["verification_key_sha256_hexadecimal"] for file_stem, document in documents.items()}
  print("      PASS")


def run_check_2_coverage_and_the_independent_statement_of_every_accepted_proof(evidence: Dict[str, Any]) -> None:
  print("[2/6] coverage, and every accepted proof passes `snarkjs groth16 verify` for the nine public signals that this gate works out itself ...")
  counts_by_file_stem = get_the_counts_of_the_two_files(print_what_is_found=True)
  evidence["counts_by_file"] = counts_by_file_stem
  evidence["total_cases"] = get_the_total_number_of_cases_that_each_runner_must_run()
  print(f"      {evidence['total_cases']} cases in all")
  evidence["distinct_accepted_proofs_verified_by_snarkjs"] = {}
  for file_stem, document in get_the_documents_of_the_two_files().items():
    number_of_proofs = check_that_every_accepted_proof_passes_snarkjs_for_the_public_signals_worked_out_here_or_raise(file_stem, document)
    evidence["distinct_accepted_proofs_verified_by_snarkjs"][file_stem] = number_of_proofs
    print(f"      {file_stem}: {number_of_proofs} distinct accepted proofs are accepted by snarkjs for the public signals worked out here")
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
  evidence[f"{language}_runner_seconds"] = result["seconds"]
  print(f"      the {language_word} library: {number_of_cases} cases, 0 mismatches, {result['seconds']} s")


def run_check_3_the_javascript_library_gives_every_expected_verdict(evidence: Dict[str, Any]) -> None:
  print("[3/6] the JavaScript library runs the two files (it runs on its own with Node; about 3 s) ...")
  check_the_real_run_of_one_runner_or_raise("javascript", "JavaScript", evidence)
  print("      PASS")


def run_check_4_the_python_library_gives_every_expected_verdict(evidence: Dict[str, Any]) -> None:
  print("[4/6] the Python library runs the two files (every proof is verified by the pure-Python verifier; about 30 s) ...")
  check_the_real_run_of_one_runner_or_raise("python", "Python", evidence)
  print("      PASS")


def run_check_5_the_two_runners_gave_the_same_verdict_for_every_case(evidence: Dict[str, Any]) -> None:
  print("[5/6] the two runners gave the same verdict for every case ...")
  number_compared = compare_the_reports_of_the_two_runners_or_raise(get_the_result_of_the_real_run_of_one_runner("python")["report"], get_the_result_of_the_real_run_of_one_runner("javascript")["report"])
  evidence["cases_compared_between_the_two_runners"] = number_compared
  print(f"      {number_compared} cases compared member by member (the measured seconds are the only member left out)")
  print("      PASS")


def run_the_planted_damage_controls_on_the_checks_of_the_files(documents: Dict[str, Dict[str, Any]], known_error_codes: List[str]) -> None:
  """Checks 1 and 2 must refuse each planted damage and accept the real files."""
  rsa_stem = "r1-level-b-rsa-2048-hardware-key"
  rsa_bytes = (VECTORS_DIRECTORY / f"{rsa_stem}.json").read_bytes()
  rsa_document = documents[rsa_stem]
  private_key_block_text = "-----BEGIN " + "PRIVATE " + "KEY-----"  # assembled from pieces: this gate file must not contain a full match of a secret rule
  token_text = "gh" + "p_" + "A" * 36

  def with_member_changed(member_name: str, new_value: Any) -> bytes:
    damaged = copy.deepcopy(rsa_document)
    damaged[member_name] = new_value
    return json.dumps(damaged, sort_keys=True).encode("utf-8")

  def expect_check_1_to_refuse(description: str, damaged_bytes: bytes) -> None:
    expect_a_refusal(description, lambda: check_that_one_level_b_file_is_well_formed_and_belongs_to_its_recipe_or_raise(rsa_stem, damaged_bytes))

  key_hash = rsa_document["verification_key_sha256_hexadecimal"]
  expect_check_1_to_refuse("a verification key hash with one digit changed", with_member_changed("verification_key_sha256_hexadecimal", ("1" if key_hash[0] != "1" else "2") + key_hash[1:]))
  expect_check_1_to_refuse("a file with a private key block in its description", with_member_changed("description", private_key_block_text))
  expect_check_1_to_refuse("a file with a token prefix in its description", with_member_changed("description", token_text))
  expect_check_1_to_refuse("a file that names the recipe directory of R1", with_member_changed("recipe_directory", "r1-scoped-nickname-presentation"))
  expect_check_1_to_refuse("a file that names the recipe of the other key type", with_member_changed("recipe_name", "scoped-nickname-with-p256-hardware-key-presentation"))
  expect_check_1_to_refuse("a file that names the parameters of the other key type", with_member_changed("parameters_directory", "r1-level-b-p256-hardware-key"))
  expect_check_1_to_refuse("a file with another format name", with_member_changed("vector_file_format", "airs-zkpr-test-vectors-v0"))
  expect_check_1_to_refuse("a file that does not say that its secrets are test data", with_member_changed("test_data_warning", "nothing to see here"))
  expect_check_1_to_refuse("a file with a member name twice", rsa_bytes.replace(b'"description":', b'"recipe_name": "twice", "description":', 1))
  expect_check_1_to_refuse("a file with NaN as a number", rsa_bytes.replace(b'"description":', b'"not_a_number": NaN, "description":', 1))
  verifier_world_of_the_other_type = copy.deepcopy(rsa_document)
  verifier_world_of_the_other_type["presentation_vectors"]["verifier_world"]["options"]["hardware_key_type_name"] = "p256"
  expect_check_1_to_refuse("a verifier world that names the other key type", json.dumps(verifier_world_of_the_other_type, sort_keys=True).encode("utf-8"))
  sequence_without_the_prefix = copy.deepcopy(rsa_document)
  sequence_without_the_prefix["presentation_vectors"]["sequences"][0]["name"] = "a sequence without the key type"
  expect_check_1_to_refuse("a sequence name without the key type", json.dumps(sequence_without_the_prefix, sort_keys=True).encode("utf-8"))
  function_vector_without_the_prefix = copy.deepcopy(rsa_document)
  function_vector_without_the_prefix["function_vectors"][0]["name"] = "a function vector without the key type"
  expect_check_1_to_refuse("a function vector name without the key type", json.dumps(function_vector_without_the_prefix, sort_keys=True).encode("utf-8"))
  check_that_one_level_b_file_is_well_formed_and_belongs_to_its_recipe_or_raise(rsa_stem, rsa_bytes)

  def with_cases_changed(change: Any) -> Dict[str, Any]:
    damaged = copy.deepcopy(rsa_document)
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

  def give_every_wrong_recipe_case_another_reason(damaged: Dict[str, Any]) -> None:
    for _, case in find_cases_of_a_presentation_document(damaged):
      if case["expected"].get("reason_for_rejection") == "presentation_wrong_recipe":
        case["expected"]["reason_for_rejection"] = "presentation_field_malformed"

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
        case["expected"]["reason_for_rejection"] = "root_not_trusted"

  def keep_only_positive_function_vectors_and_pad_them_to_the_minimum_count(damaged: Dict[str, Any]) -> None:
    # padded with renamed copies, so that it is the minimum of NEGATIVE vectors (and not the minimum count) that must refuse the file
    positive_vectors = [vector for vector in damaged["function_vectors"] if vector["expected"]["ok"] and vector["expected"]["value"] is not False
                        and not (isinstance(vector["expected"]["value"], dict) and "refused_with_reason" in vector["expected"]["value"])]
    padded_vectors = list(positive_vectors)
    for copy_number in range(MINIMUM_FUNCTION_VECTORS):
      copied_vector = copy.deepcopy(positive_vectors[copy_number % len(positive_vectors)])
      copied_vector["name"] = f"{copied_vector['name']} (copy {copy_number})"
      padded_vectors.append(copied_vector)
    damaged["function_vectors"] = padded_vectors

  def keep_only_five_function_vectors(damaged: Dict[str, Any]) -> None:
    damaged["function_vectors"] = damaged["function_vectors"][:5]

  def rename_the_javascript_case(damaged: Dict[str, Any]) -> None:
    for _, case in find_cases_of_a_presentation_document(damaged):
      case["name"] = case["name"].replace("made by the javascript library", "made by another library")

  for description, change, must_be_refused_by_the_counting_of_check_2 in (
      ("a file with only two refused cases", drop_the_refused_cases_down_to_two, False),
      ("a file whose refused cases all name one reason", give_every_refused_case_the_same_reason, False),
      ("a file with no case whose reason is presentation_wrong_recipe", give_every_wrong_recipe_case_another_reason, False),
      ("a refused case that names a reason that is no error code", give_one_refused_case_a_reason_that_is_no_code, True),
      ("an accepted case that names a reason", give_one_accepted_case_a_reason, True),
      ("a case name twice in one sequence", give_one_case_the_name_of_another_in_its_sequence, True),
      ("a file without a case in which a replay is refused", remove_every_replay_refusal, False),
      ("a file whose function vectors are all positive (enough of them)", keep_only_positive_function_vectors_and_pad_them_to_the_minimum_count, False),
      ("a file with only five function vectors", keep_only_five_function_vectors, False),
      ("a file with no accepted case that the JavaScript library made", rename_the_javascript_case, False)):
    damaged_document = with_cases_changed(change)
    if must_be_refused_by_the_counting_of_check_2:
      expect_a_refusal(description, lambda: count_and_check_the_cases_of_one_level_b_file_or_raise(rsa_stem, damaged_document, known_error_codes))
    else:
      counts_of_the_damaged_document = count_and_check_the_cases_of_one_level_b_file_or_raise(rsa_stem, damaged_document, known_error_codes)
      expect_a_refusal(description, lambda: check_the_coverage_minimums_of_one_level_b_file_or_raise(rsa_stem, counts_of_the_damaged_document))
  check_the_coverage_minimums_of_one_level_b_file_or_raise(rsa_stem, count_and_check_the_cases_of_one_level_b_file_or_raise(rsa_stem, rsa_document, known_error_codes))
  print("      the real files pass checks 1 and 2 after every planted damage was refused")


def run_the_planted_damage_controls_on_the_independent_statement(documents: Dict[str, Dict[str, Any]]) -> None:
  """The snarkjs statement of check 2 must accept the real proof and refuse a changed challenge, nickname, list root or scope (so that it is not a check that cannot fail)."""
  rsa_stem = "r1-level-b-rsa-2048-hardware-key"
  case_name, presentation, challenge = list_the_distinct_accepted_presentations_with_their_challenges(documents[rsa_stem])[0]
  other_case_name, other_presentation, other_challenge = list_the_distinct_accepted_presentations_with_their_challenges(documents[rsa_stem])[1]
  require(other_challenge != challenge, "two accepted proofs with the same challenge: the planted change is void")
  real_signals = work_out_the_nine_public_signals_of_a_presentation(presentation, challenge)
  require(verify_a_proof_with_snarkjs_for_the_public_signals_or_report(rsa_stem, presentation["proof"], real_signals, "control_real"), "the independent statement refused the real accepted proof")
  signals_of_another_challenge = work_out_the_nine_public_signals_of_a_presentation(presentation, other_challenge)
  signals_with_a_changed_nickname = [real_signals[0], str(int(real_signals[1]) + 1)] + real_signals[2:]
  signals_with_a_changed_list_root = [str(int(real_signals[0]) + 1)] + real_signals[1:]
  signals_of_another_scope = real_signals[:2] + [str(work_out_the_scope_field_element_of_a_scope_text("airs-ticket-v1|https://other-shop.example|2026-12"))] + real_signals[3:]
  signals_with_the_last_limb_changed = real_signals[:-1] + [str(int(real_signals[-1]) + 1)]
  for description, signals in (("the digest limbs of ANOTHER challenge", signals_of_another_challenge), ("a nickname plus one", signals_with_a_changed_nickname), ("a list root plus one", signals_with_a_changed_list_root),
                               ("the field element of another scope", signals_of_another_scope), ("the last digest limb plus one", signals_with_the_last_limb_changed)):
    accepted = verify_a_proof_with_snarkjs_for_the_public_signals_or_report(rsa_stem, presentation["proof"], signals, "control_damaged")
    require(not accepted, f"negative control failed: `snarkjs groth16 verify` accepted the proof of {case_name!r} for {description}")
    print(f"      the independent statement refuses the proof of {case_name!r} for {description}")
  print(f"      and accepts it for the statement that this gate works out from the presentation, the specification and hashlib (the challenge of {other_case_name!r} was used only as 'another challenge')")


def run_check_6_negative_controls(evidence: Dict[str, Any]) -> None:
  print("[6/6] negative controls ...")
  documents = get_the_documents_of_the_two_files()
  work_directory = get_the_scratch_directory()
  negative_control_records: List[Dict[str, Any]] = []
  rsa_stem, p256_stem = "r1-level-b-rsa-2048-hardware-key", "r1-level-b-p256-hardware-key"
  rsa_document, p256_document = documents[rsa_stem], documents[p256_stem]
  # (a) the refusal reason of an early-refused case changed (in the P-256 file, whose real run is the slowest to make)
  early_refusal_reasons = ("presentation_not_an_object", "presentation_wrong_recipe", "presentation_field_missing")
  early_cases = [case for _, case in find_cases_of_a_presentation_document(p256_document) if case["expected"].get("reason_for_rejection") in early_refusal_reasons][:3]
  require(len(early_cases) == 3, "the P-256 file has fewer than 3 cases that are refused by the first checks")
  unchanged_small = make_a_one_sequence_vector_document_from(p256_document, "[p256] three cases that are refused by the first checks", early_cases)
  changed_small = copy.deepcopy(unchanged_small)
  changed_small["presentation_vectors"]["sequences"][0]["cases"][0]["expected"]["reason_for_rejection"] = "proof_invalid"
  negative_control_records.append(run_a_negative_control_on_one_small_vector_file("one_refusal_reason_changed_in_the_p256_file", p256_stem, changed_small, unchanged_small, early_cases[0]["name"], work_directory))
  # (b) the proof of the OTHER key type put into an accepted case of the RSA file
  accepted_rsa_case = next(case for _, case in find_cases_of_a_presentation_document(rsa_document) if case["expected"]["is_valid"])
  accepted_p256_case = next(case for _, case in find_cases_of_a_presentation_document(p256_document) if case["expected"]["is_valid"])
  unchanged_with_a_proof = make_a_one_sequence_vector_document_from(rsa_document, "[rsa_2048] one accepted case", [accepted_rsa_case])
  changed_with_a_proof = copy.deepcopy(unchanged_with_a_proof)
  changed_with_a_proof["presentation_vectors"]["sequences"][0]["cases"][0]["presentation"]["proof"] = copy.deepcopy(accepted_p256_case["presentation"]["proof"])
  require(changed_with_a_proof["presentation_vectors"]["sequences"][0]["cases"][0]["presentation"]["proof"] != accepted_rsa_case["presentation"]["proof"], "the proofs of both key types are equal (planted change is void)")
  negative_control_records.append(run_a_negative_control_on_one_small_vector_file(
    "the_proof_of_the_other_key_type_in_an_accepted_rsa_case", rsa_stem, changed_with_a_proof, unchanged_with_a_proof, accepted_rsa_case["name"], work_directory))
  # (c) one expected value of a function vector changed (a key hash)
  function_vector_position = next(position for position, vector in enumerate(rsa_document["function_vectors"]) if vector["expected"]["ok"] and isinstance(vector["expected"].get("value"), str) and "key hash" in vector["name"])
  unchanged_functions = copy.deepcopy(rsa_document)
  unchanged_functions["presentation_vectors"]["sequences"] = [{"name": "[rsa_2048] one accepted case", "cases": [copy.deepcopy(accepted_rsa_case)]}]
  unchanged_functions["function_vectors"] = [copy.deepcopy(rsa_document["function_vectors"][function_vector_position])]
  changed_functions = copy.deepcopy(unchanged_functions)
  original_value = changed_functions["function_vectors"][0]["expected"]["value"]
  changed_functions["function_vectors"][0]["expected"]["value"] = ("1" if original_value[0] != "1" else "2") + original_value[1:]
  negative_control_records.append(run_a_negative_control_on_one_small_vector_file(
    "one_key_hash_changed_in_the_rsa_file", rsa_stem, changed_functions, unchanged_functions, changed_functions["function_vectors"][0]["name"], work_directory))
  # (d) damage to the files themselves
  run_the_planted_damage_controls_on_the_checks_of_the_files(documents, get_the_known_error_codes())
  negative_control_records.append({"label": "planted_damage_to_the_files_is_refused_by_checks_1_and_2"})
  # (e) the independent statement
  run_the_planted_damage_controls_on_the_independent_statement(documents)
  negative_control_records.append({"label": "the_independent_snarkjs_statement_refuses_a_changed_challenge_nickname_list_root_scope_and_limb"})
  # (f) the comparison of the two reports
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

  def drop_the_last_case_of_the_javascript_report(changed_report: Dict[str, Any]) -> None:
    changed_report["cases"].pop()

  def swap_the_first_two_cases_of_the_javascript_report(changed_report: Dict[str, Any]) -> None:
    changed_report["cases"][0], changed_report["cases"][1] = changed_report["cases"][1], changed_report["cases"][0]

  for description, change in (("a verdict member changed in the JavaScript report", change_the_value_of_one_member_that_the_javascript_library_gave),
                              ("the last case missing from the JavaScript report", drop_the_last_case_of_the_javascript_report),
                              ("the first two cases swapped in the JavaScript report", swap_the_first_two_cases_of_the_javascript_report)):
    changed_javascript_report = with_the_javascript_report_changed(change)
    expect_a_refusal(description, lambda: compare_the_reports_of_the_two_runners_or_raise(python_report, changed_javascript_report))

  def change_the_seconds_of_every_case_of_the_javascript_report(changed_report: Dict[str, Any]) -> None:
    for report_case in changed_report["cases"]:
      report_case["verdict"][NAME_OF_THE_VERDICT_MEMBER_THAT_IS_NOT_COMPARED] = 123456.0

  compare_the_reports_of_the_two_runners_or_raise(python_report, with_the_javascript_report_changed(change_the_seconds_of_every_case_of_the_javascript_report))
  print("      the comparison of the two reports refused three planted differences and accepted different seconds")
  negative_control_records.append({"label": "the_comparison_of_the_two_reports_refuses_planted_differences_and_accepts_different_seconds"})
  evidence["negative_controls"] = negative_control_records
  print("      PASS")


NUMBER_OF_CHECKS = 6
# The checks in order, as the mutation meta-test runs them (each is called with the evidence dictionary only).
CHECKS = [
  ("the files are well formed and belong to their recipes", run_check_1_the_files_are_well_formed_and_belong_to_their_recipes),
  ("coverage and the independent statement of every accepted proof", run_check_2_coverage_and_the_independent_statement_of_every_accepted_proof),
  ("the JavaScript library gives every expected verdict", run_check_3_the_javascript_library_gives_every_expected_verdict),
  ("the Python library gives every expected verdict", run_check_4_the_python_library_gives_every_expected_verdict),
  ("the two runners gave the same verdict for every case", run_check_5_the_two_runners_gave_the_same_verdict_for_every_case),
  ("negative controls", run_check_6_negative_controls)]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("NUMBER_OF_CHECKS must be the number of checks in CHECKS")


def main() -> None:
  started_at = time.monotonic()
  print("=== Phase 6 gate C6.6: LEVEL B TEST VECTORS RUN BY BOTH LIBRARIES ===")
  evidence: Dict[str, Any] = {"written_by_gate": Path(__file__).name}
  for _description, check in CHECKS:
    check(evidence)
  evidence["gate_seconds"] = round(time.monotonic() - started_at, 1)
  toolchain.write_evidence_json("phase_c6_6_level_b_test_vectors_run_by_both_libraries", evidence)
  print()
  print(f"=== ALL PHASE 6 LEVEL B TEST VECTOR (C6.6) CHECKS PASS === ({evidence['gate_seconds']} s)")


if __name__ == "__main__":
  main()
