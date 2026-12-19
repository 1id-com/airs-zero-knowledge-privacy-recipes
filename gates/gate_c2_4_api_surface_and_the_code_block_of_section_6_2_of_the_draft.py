"""Phase 2 gate C2.4 API SURFACE (contract RC-07) -- the function the draft shows exists in both languages with the exact options and result, and the code block of Section 6.2 of the
draft, extracted from the draft's XML and executed UNCHANGED, drives the real library through a real accept / replay / change of audience / expired root.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); the proving files of R1 (in a checkout of the release, `make parameters` fetches any that are missing).
The draft XML is ../draft-drake-agent-identity-privacy-00.xml (read only) when it is beside the repository; a checkout of the release does not have it, and then the gate reads the stored
copy of the block, vectors/draft_section_6_2_code_block_snapshot.json (written from the XML by tools/write_the_snapshot_of_the_section_6_2_code_block_of_the_draft.py). No network.

Checks -- GATED vs REPORTED:
  1. Python surface: GATED -- `verify_scoped_nickname_presentation` is importable from the package root; its parameters include exactly the seven options of RC-07; every parameter is
     keyword-only; the four options without a sensible default (presentation, relying_party_origin, expected_challenge, trusted_signed_list_roots) have none; every extra parameter is
     optional; the result type has the fields `is_valid, reason_for_rejection, nickname` and nothing else.
  2. JavaScript surface: GATED -- the same, observed by calling the function with a Proxy that records which options it reads (nothing is parsed from source text); the result of a
     refusal has exactly the keys `is_valid, reason_for_rejection, nickname`; the Python and JavaScript option sets are identical.
  3. the Section 6.2 code block: GATED -- extracted from the draft XML (exactly one block calls the function; the text is checked to be unchanged by the run), or, when the draft is not
     beside the repository, taken from the stored copy (whose own SHA-256 must match; when the draft IS beside the repository, its block must equal the stored copy) and executed inside an
     async function that supplies only what the draft's prose says the service has (the request body, the challenge it sent, the cached roots, `reject`, `remember_agent_by_nickname`).
     (a) a valid presentation is accepted and the service remembers exactly the nickname the agent's own computation gives; (b) the same request replayed is refused
     (`challenge_already_used`); (c) a presentation made for another origin ("change its audience") is refused (`scope_mismatch`); (d) a presentation against an expired root is refused
     (`root_too_old`); (e) a presentation with a changed list root is refused (`root_not_trusted`). The Python verifier gives the same verdicts for the same five requests.
  4. negative controls: GATED -- the extractor raises when the block is absent or ambiguous; the source of the block raises when the stored copy was altered, when the draft's block differs
     from the stored copy, and when there is neither a draft nor a stored copy, and returns the stored copy when only that is there; the surface checker flags a function with a missing
     option; the block with a different origin is refused with `scope_mismatch` (so the block really drives the library and is not decorative).

Artifact: evidence/phase_c2_4_api_surface.json
Approximate runtime: 1-2 minutes (6 proofs at about 3 s, a few verifications).
"""
import copy
import hashlib
import inspect
import json
import re
import subprocess
import sys
import tempfile
import time
import typing
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase2_gate_helpers as helpers  # noqa: E402
import phase2_test_world_builder as world_builder  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BN254_SCALAR_FIELD_PRIME  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_scoped_nickname  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (convert_origin_and_period_text_to_scope_field_element,  # noqa: E402
                                                                                         encode_field_element_as_wire_text)

DRAFT_XML_PATH = PROJECT_ROOT.parent / "draft-drake-agent-identity-privacy-00.xml"
STORED_COPY_OF_THE_SECTION_6_2_CODE_BLOCK_PATH = PROJECT_ROOT / "vectors" / "draft_section_6_2_code_block_snapshot.json"
STORED_COPY_FORMAT_NAME = "airs-zkpr-draft-section-6-2-code-block-snapshot-v1"
JAVASCRIPT_PACKAGE_ENTRY_URI = (PROJECT_ROOT / "javascript" / "src" / "index.mjs").as_uri()
JAVASCRIPT_ENGINES_URI = (PROJECT_ROOT / "javascript" / "src" / "engines" / "snarkjs_groth16_engines.mjs").as_uri()
HARNESS_PATH = PROJECT_ROOT / "build" / "gate_c2_4_section_6_2_harness.mjs"
# The seven options of RC-07 (hand-written from the contract), and the three further optional ones that the implementation offers for testing and for engines.
CONTRACT_OPTIONS_OF_THE_VERIFY_FUNCTION = ("presentation", "relying_party_origin", "nickname_period", "expected_challenge", "trusted_signed_list_roots", "maximum_root_age_in_seconds", "minimum_list_size")
OPTIONS_WITHOUT_ANY_DEFAULT = ("presentation", "relying_party_origin", "expected_challenge", "trusted_signed_list_roots")
CONTRACT_RESULT_FIELDS = ("is_valid", "reason_for_rejection", "nickname")


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def require_that(condition, description):
  if not condition:
    raise AssertionError(description)


# -------------------------------------------------------------------------------------------------------------------------------------------------- the code block
def extract_the_section_6_2_code_block(draft_xml_text: str) -> str:
  """The text of the one <sourcecode type="javascript"> block that calls verify_scoped_nickname_presentation. Raises unless there is exactly one."""
  blocks = re.findall(r'<sourcecode type="javascript">\s*<!\[CDATA\[(.*?)\]\]></sourcecode>', draft_xml_text, flags=re.S)
  matching_blocks = [block for block in blocks if "verify_scoped_nickname_presentation(" in block]
  if len(matching_blocks) != 1:
    raise AssertionError(f"expected exactly one JavaScript code block that calls verify_scoped_nickname_presentation, found {len(matching_blocks)} (of {len(blocks)} JavaScript blocks)")
  return matching_blocks[0].strip("\n")


def obtain_the_section_6_2_code_block_from_the_draft_or_else_from_the_stored_copy(draft_xml_path: Path, stored_copy_path: Path) -> Tuple[str, str]:
  """(block text, where it came from). The stored copy must be intact (its own SHA-256 matches its text). When the draft's XML exists, its block is the one returned and it must equal the stored
  copy: a stored copy that has fallen behind the draft would otherwise let the release test an older block than the draft shows. Raises AssertionError in every other case."""
  require_that(stored_copy_path.is_file(), f"there is no stored copy of the code block at {stored_copy_path} (tools/write_the_snapshot_of_the_section_6_2_code_block_of_the_draft.py writes it)")
  stored_copy = json.loads(stored_copy_path.read_text(encoding="utf-8"))
  require_that(stored_copy.get("snapshot_format") == STORED_COPY_FORMAT_NAME, f"the stored copy has the format {stored_copy.get('snapshot_format')!r}, not {STORED_COPY_FORMAT_NAME!r}")
  stored_block_text = stored_copy.get("code_block_text")
  require_that(isinstance(stored_block_text, str) and stored_block_text != "", "the stored copy has no code block text")
  require_that(hashlib.sha256(stored_block_text.encode("utf-8")).hexdigest() == stored_copy.get("code_block_sha256"),
               "the text of the stored copy does not match its own SHA-256: the file was changed by hand")
  if not draft_xml_path.is_file():
    return stored_block_text, f"the stored copy {stored_copy_path.name} (the draft is not beside this checkout)"
  block_of_the_draft = extract_the_section_6_2_code_block(draft_xml_path.read_text(encoding="utf-8"))
  require_that(block_of_the_draft == stored_block_text,
               f"the code block of Section 6.2 in {draft_xml_path.name} differs from the stored copy {stored_copy_path.name}: run tools/write_the_snapshot_of_the_section_6_2_code_block_of_the_draft.py")
  return block_of_the_draft, f"the draft's XML {draft_xml_path.name} (equal to the stored copy)"


def read_string_constant_of_the_block(block_text: str, option_name: str) -> str:
  matches = re.findall(rf'{option_name}:\s*"([^"]*)"', block_text)
  require_that(len(matches) == 1, f"the code block must set {option_name} to one string constant")
  return matches[0]


HARNESS_TEMPLATE = '''// GENERATED by gate C2.4; never edited by hand. The code block between the markers is the text of the draft's Section 6.2, unchanged.
import { readFileSync } from "node:fs";
import { verify_scoped_nickname_presentation, trust_signed_list_roots } from "__PACKAGE_ENTRY_URI__";
import { shut_down_the_worker_threads_that_snarkjs_keeps_for_proving } from "__ENGINES_URI__";

const request = JSON.parse(readFileSync(0, "utf8"));
const rejected_reasons = [];
const remembered_nicknames = [];
function reject(reason_for_rejection) { rejected_reasons.push(reason_for_rejection); return { rejected_with: reason_for_rejection }; }
function remember_agent_by_nickname(nickname) { remembered_nicknames.push(nickname); }

async function handle_one_request(request_body_json, challenge_sent_to_this_agent, roots_cached_from_the_publisher) {
// ---- begin: the draft's code block, unchanged
__CODE_BLOCK__
// ---- end: the draft's code block
}

try {
  const roots = trust_signed_list_roots(request.root_records, request.publisher_public_keys_hexadecimal);
  const reports = [];
  for (const one_request of request.requests) {
    const remembered_before = remembered_nicknames.length;
    const returned = await handle_one_request(one_request.presentation, one_request.challenge, roots);
    reports.push({ name: one_request.name, returned: returned === undefined ? null : returned, remembered: remembered_nicknames.slice(remembered_before) });
  }
  process.stdout.write(JSON.stringify({ ok: true, reports }));
} catch (problem) {
  process.stdout.write(JSON.stringify({ ok: false, message: String(problem && problem.stack ? problem.stack : problem).slice(0, 1500) }));
} finally {
  await shut_down_the_worker_threads_that_snarkjs_keeps_for_proving();
}
'''


def run_code_block_in_javascript(block_text: str, root_records: List[Dict[str, Any]], publisher_keys: List[str], requests: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
  harness_text = HARNESS_TEMPLATE.replace("__PACKAGE_ENTRY_URI__", JAVASCRIPT_PACKAGE_ENTRY_URI).replace("__ENGINES_URI__", JAVASCRIPT_ENGINES_URI).replace("__CODE_BLOCK__", block_text)
  require_that(block_text in harness_text, "the harness does not contain the code block unchanged")
  HARNESS_PATH.parent.mkdir(parents=True, exist_ok=True)
  HARNESS_PATH.write_text(harness_text)
  completed = subprocess.run(["node", str(HARNESS_PATH)], input=json.dumps({"root_records": root_records, "publisher_public_keys_hexadecimal": publisher_keys, "requests": requests}),
                             capture_output=True, text=True, timeout=600, cwd=PROJECT_ROOT)
  if completed.returncode != 0 or not completed.stdout.strip():
    raise AssertionError(f"the code-block harness failed (exit {completed.returncode}): {completed.stderr[-800:]}")
  reply = json.loads(completed.stdout)
  if reply["ok"] is not True:
    raise AssertionError(f"the code block raised an exception in JavaScript: {reply['message']}")
  return reply["reports"]


# ------------------------------------------------------------------------------------------------------------------------------------------------------- surfaces
def check_python_surface(function, description: str) -> Dict[str, Any]:
  """Raises unless the function has the RC-07 surface. Returns what was observed."""
  signature = inspect.signature(function)
  parameters = signature.parameters
  for option_name in CONTRACT_OPTIONS_OF_THE_VERIFY_FUNCTION:
    require_that(option_name in parameters, f"{description}: the option {option_name} is missing")
  for parameter in parameters.values():
    require_that(parameter.kind == inspect.Parameter.KEYWORD_ONLY, f"{description}: parameter {parameter.name} is not keyword-only")
    if parameter.name in OPTIONS_WITHOUT_ANY_DEFAULT:
      require_that(parameter.default is inspect.Parameter.empty, f"{description}: {parameter.name} has a default value, it must be required")
    else:
      require_that(parameter.default is not inspect.Parameter.empty, f"{description}: the extra or defaulted parameter {parameter.name} has no default, it must be optional")
  return {"parameter_names": list(parameters.keys()), "defaults": {name: parameter.default for name, parameter in parameters.items() if parameter.default is not inspect.Parameter.empty
                                                                    and isinstance(parameter.default, (int, str, type(None)))}}


def inspect_javascript_surface() -> Dict[str, Any]:
  script = f'''
import {{ verify_scoped_nickname_presentation, create_scoped_nickname_presentation }} from "{JAVASCRIPT_PACKAGE_ENTRY_URI}";
import {{ shut_down_the_worker_threads_that_snarkjs_keeps_for_proving }} from "{JAVASCRIPT_ENGINES_URI}";
async function names_read_by(function_under_test) {{
  const names = [];
  const recording_proxy = new Proxy({{}}, {{ get(_target, key) {{ if (typeof key === "string") {{ names.push(key); }} return undefined; }} }});
  let outcome = null;
  try {{ outcome = await function_under_test(recording_proxy); }} catch (problem) {{ outcome = {{ threw: String(problem && problem.name) }}; }}
  return {{ names, outcome }};
}}
const verify_report = await names_read_by(verify_scoped_nickname_presentation);
const create_report = await names_read_by(create_scoped_nickname_presentation);
process.stdout.write(JSON.stringify({{ verify_option_names_in_order_read: verify_report.names, verify_outcome_when_given_nothing: verify_report.outcome,
                                       create_option_names_in_order_read: create_report.names, verify_function_is_async: verify_scoped_nickname_presentation.constructor.name === "AsyncFunction" }}));
await shut_down_the_worker_threads_that_snarkjs_keeps_for_proving();
'''
  completed = subprocess.run(["node", "--input-type=module", "-e", script], capture_output=True, text=True, timeout=300, cwd=PROJECT_ROOT)
  if completed.returncode != 0 or not completed.stdout.strip():
    raise AssertionError(f"inspecting the JavaScript surface failed (exit {completed.returncode}): {completed.stderr[-800:]}")
  return json.loads(completed.stdout)


def main():
  check_count = 4
  evidence: Dict[str, Any] = {"written_by_gate": "gate_c2_4_api_surface_and_the_code_block_of_section_6_2_of_the_draft"}

  # ------------------------------------------------------------------------------------------------------------------------------------------------- 1
  print_check_banner(1, check_count, "Python surface of verify_scoped_nickname_presentation (RC-07)")
  import airs_zero_knowledge_privacy_recipes as package  # noqa: E402
  python_function = package.verify_scoped_nickname_presentation
  python_surface = check_python_surface(python_function, "Python verify_scoped_nickname_presentation")
  require_that(python_surface["defaults"].get("maximum_root_age_in_seconds") == 86400 and python_surface["defaults"].get("minimum_list_size") == 100,
               f"the documented defaults 86400 and 100 are not the signature's defaults: {python_surface['defaults']}")
  result_type = typing.get_type_hints(python_function)["return"]
  result_fields = tuple(result_type._fields)
  require_that(result_fields == CONTRACT_RESULT_FIELDS, f"the result type has the fields {result_fields}, the contract says {CONTRACT_RESULT_FIELDS}")
  python_extra_options = [name for name in python_surface["parameter_names"] if name not in CONTRACT_OPTIONS_OF_THE_VERIFY_FUNCTION]
  print(f"      options: {', '.join(python_surface['parameter_names'])}")
  print(f"      the seven contract options are all present and keyword-only; the optional extras are {python_extra_options}; result fields {result_fields}")
  evidence["python_surface"] = {"parameter_names": python_surface["parameter_names"], "extras": python_extra_options, "result_fields": list(result_fields), "defaults": python_surface["defaults"]}
  print("      PASS")

  # ------------------------------------------------------------------------------------------------------------------------------------------------- 2
  print_check_banner(2, check_count, "JavaScript surface, observed through a recording Proxy")
  javascript_surface = inspect_javascript_surface()
  javascript_option_names = javascript_surface["verify_option_names_in_order_read"]
  for option_name in CONTRACT_OPTIONS_OF_THE_VERIFY_FUNCTION:
    require_that(option_name in javascript_option_names, f"the JavaScript function does not read the option {option_name}: it reads {javascript_option_names}")
  require_that(set(javascript_option_names) == set(python_surface["parameter_names"]), f"the Python and JavaScript option sets differ: Python {python_surface['parameter_names']}, JavaScript {javascript_option_names}")
  require_that(len(javascript_option_names) == len(set(javascript_option_names)), "the JavaScript function reads one option twice")
  nothing_outcome = javascript_surface["verify_outcome_when_given_nothing"]
  require_that(sorted(nothing_outcome.keys()) == sorted(CONTRACT_RESULT_FIELDS), f"the JavaScript result has the keys {sorted(nothing_outcome.keys())}, the contract says {sorted(CONTRACT_RESULT_FIELDS)}")
  require_that(nothing_outcome["is_valid"] is False and nothing_outcome["nickname"] is None and nothing_outcome["reason_for_rejection"] == "presentation_not_an_object",
               f"given no options the function should refuse with presentation_not_an_object, it returned {nothing_outcome}")
  require_that(javascript_surface["verify_function_is_async"] is True, "the JavaScript verify function is not async: the draft awaits it")
  print(f"      options read: {', '.join(javascript_option_names)}; refusal result keys {list(nothing_outcome.keys())}; the function is async; the option sets of the two languages are identical")
  evidence["javascript_surface"] = {"option_names_read": javascript_option_names, "result_keys": list(nothing_outcome.keys())}
  print("      PASS")

  # ------------------------------------------------------------------------------------------------------------------------------------------------- 3
  print_check_banner(3, check_count, "the code block of Section 6.2 of the draft, extracted and executed unchanged")
  code_block, where_the_block_came_from = obtain_the_section_6_2_code_block_from_the_draft_or_else_from_the_stored_copy(DRAFT_XML_PATH, STORED_COPY_OF_THE_SECTION_6_2_CODE_BLOCK_PATH)
  origin = read_string_constant_of_the_block(code_block, "relying_party_origin")
  period = read_string_constant_of_the_block(code_block, "nickname_period")
  require_that("maximum_root_age_in_seconds: 86400" in code_block and "minimum_list_size: 100" in code_block, "the block no longer shows maximum_root_age_in_seconds 86400 and minimum_list_size 100")
  print(f"      took {len(code_block.splitlines())} lines from {where_the_block_came_from}; the block sets relying_party_origin={origin!r} and nickname_period={period!r}")
  now = int(time.time())
  fresh_world = world_builder.build_test_world("c2_4_fresh", 100, "airs-test-list", 1, now - 60, seed_text="phase2_c2_4_fresh")
  # a second list with another content (so another root) whose record is older than the maximum age: a service with a stale cache trusts both records
  expired_world = world_builder.build_test_world("c2_4_expired", 100, "airs-test-list", 1, now - 2 * 86400, seed_text="phase2_c2_4_expired")
  require_that(fresh_world.signed_root_record["root"] != expired_world.signed_root_record["root"], "the two worlds must have different roots")
  member_secret = fresh_world.secrets_by_position[11]
  expected_nickname = encode_field_element_as_wire_text(compute_scoped_nickname(convert_origin_and_period_text_to_scope_field_element(origin, period), member_secret))
  both_publisher_keys = [fresh_world.publisher_public_key_hexadecimal, expired_world.publisher_public_key_hexadecimal]

  def make_presentation(world, relying_party_origin, now_for_the_prover):
    challenge = helpers.make_fresh_challenge_wire_text()
    presentation, _ = helpers.create_presentation_in_python("scoped-nickname-presentation", {
      "secret_scalar": world.secrets_by_position[11], "published_list_text": world.published_list_text, "signed_root_record": world.signed_root_record,
      "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal], "relying_party_origin": relying_party_origin, "nickname_period": period,
      "challenge": challenge, "minimum_list_size": 100, "maximum_root_age_in_seconds": 86400, "now_unix_seconds": now_for_the_prover})
    return presentation, challenge

  good_presentation, good_challenge = make_presentation(fresh_world, origin, None)
  other_audience_presentation, other_audience_challenge = make_presentation(fresh_world, "https://other-shop.example", None)
  expired_presentation, expired_challenge = make_presentation(expired_world, origin, expired_world.issued_at + 10)
  changed_root_presentation, changed_root_challenge = make_presentation(fresh_world, origin, None)
  changed_root_presentation["list_root"] = encode_field_element_as_wire_text((int(changed_root_presentation["list_root"], 16) + 1) % BN254_SCALAR_FIELD_PRIME)
  both_records = [fresh_world.signed_root_record, expired_world.signed_root_record]
  requests = [
    {"name": "a valid presentation", "presentation": good_presentation, "challenge": good_challenge, "expected": (None, [expected_nickname])},
    {"name": "the same request replayed", "presentation": copy.deepcopy(good_presentation), "challenge": good_challenge, "expected": ("challenge_already_used", [])},
    {"name": "a presentation made for another origin (change its audience)", "presentation": other_audience_presentation, "challenge": other_audience_challenge, "expected": ("scope_mismatch", [])},
    {"name": "a presentation against an expired root", "presentation": expired_presentation, "challenge": expired_challenge, "expected": ("root_too_old", [])},
    {"name": "a presentation with a changed list root", "presentation": changed_root_presentation, "challenge": changed_root_challenge, "expected": ("root_not_trusted", [])},
  ]
  # the two worlds have different roots for the same list name and the fresh one is newer: the verifier trusts both records, as a service with a stale cache would
  javascript_reports = run_code_block_in_javascript(code_block, both_records, both_publisher_keys,
                                                    [{key: value for key, value in request.items() if key != "expected"} for request in requests])
  verdicts = []
  for request, report in zip(requests, javascript_reports):
    expected_reason, expected_remembered = request["expected"]
    actual_reason = report["returned"]["rejected_with"] if report["returned"] is not None else None
    require_that(actual_reason == expected_reason, f"JavaScript, {request['name']}: expected reason {expected_reason!r}, the block rejected with {actual_reason!r}")
    require_that(report["remembered"] == expected_remembered, f"JavaScript, {request['name']}: expected remembered nicknames {expected_remembered}, got {report['remembered']}")
    verdicts.append({"request": request["name"], "javascript_reason": actual_reason})
  print("      JavaScript (the block, unchanged): " + "; ".join(f"{verdict['request']} -> {verdict['javascript_reason'] or 'accepted and remembered'}" for verdict in verdicts))
  # the Python verifier gives the same verdicts for the same five requests (each presentation was made once; the registry is fresh per language)
  python_cases = [{"name": request["name"], "presentation": request["presentation"], "expected_challenge": request["challenge"]} for request in requests]
  python_outcomes = helpers.verify_cases_in_python("scoped-nickname-presentation", {"relying_party_origin": origin, "nickname_period": period, "maximum_root_age_in_seconds": 86400,
                                                                                   "minimum_list_size": 100, "now_unix_seconds": now},
                                                   python_cases, both_records, both_publisher_keys, use_one_registry_for_all_cases=True)
  for request, outcome in zip(requests, python_outcomes):
    expected_reason, expected_remembered = request["expected"]
    require_that(outcome["result"]["reason_for_rejection"] == expected_reason, f"Python, {request['name']}: expected {expected_reason!r}, got {outcome['result']}")
    if expected_reason is None:
      require_that(outcome["result"]["nickname"] == expected_nickname, "Python accepted the valid presentation with another nickname than the agent's own computation")
  print("      the Python verifier returns the same five verdicts")
  evidence["section_6_2_block"] = {"lines": len(code_block.splitlines()), "verdicts": verdicts, "origin_in_block": origin, "period_in_block": period, "block_came_from": where_the_block_came_from}
  print("      PASS")

  # ------------------------------------------------------------------------------------------------------------------------------------------------- 4
  print_check_banner(4, check_count, "negative controls")
  for broken_text, description in (("<sourcecode type=\"javascript\"><![CDATA[ nothing here ]]></sourcecode>", "a draft without the block"),
                                   ("<sourcecode type=\"javascript\"><![CDATA[ verify_scoped_nickname_presentation( ]]></sourcecode><sourcecode type=\"javascript\"><![CDATA[ verify_scoped_nickname_presentation( ]]></sourcecode>",
                                    "a draft with two blocks")):
    try:
      extract_the_section_6_2_code_block(broken_text)
    except AssertionError:
      print(f"      the extractor raises for {description}")
    else:
      raise AssertionError(f"NEGATIVE CONTROL FAILED: the extractor accepted {description}")

  # the source of the block: the stored copy altered by hand, a draft whose block differs from the stored copy, a damaged format, no stored copy at all; and the two accepted situations
  with tempfile.TemporaryDirectory() as temporary_directory_text:
    temporary_directory = Path(temporary_directory_text)
    intact_stored_copy = json.loads(STORED_COPY_OF_THE_SECTION_6_2_CODE_BLOCK_PATH.read_text(encoding="utf-8"))
    path_of_an_intact_stored_copy = temporary_directory / "intact_stored_copy.json"
    path_of_an_intact_stored_copy.write_text(json.dumps(intact_stored_copy), encoding="utf-8")
    path_of_a_draft_that_does_not_exist = temporary_directory / "no_such_draft.xml"

    def write_a_draft_whose_block_is(block_text: str, file_name: str) -> Path:
      draft_path = temporary_directory / file_name
      draft_path.write_text('<rfc><sourcecode type="javascript"><![CDATA[\n' + block_text + '\n]]></sourcecode></rfc>', encoding="utf-8")
      return draft_path

    def require_the_source_of_the_block_to_refuse(draft_path: Path, stored_copy_path: Path, text_that_the_message_must_contain: str, description: str) -> None:
      try:
        obtain_the_section_6_2_code_block_from_the_draft_or_else_from_the_stored_copy(draft_path, stored_copy_path)
      except AssertionError as refusal:
        require_that(text_that_the_message_must_contain in str(refusal), f"NEGATIVE CONTROL FAILED: for {description} the refusal does not say {text_that_the_message_must_contain!r}: {refusal}")
        print(f"      the source of the block refuses {description}")
      else:
        raise AssertionError(f"NEGATIVE CONTROL FAILED: the source of the block accepted {description}")

    altered_text_with_the_old_hash = dict(intact_stored_copy, code_block_text=intact_stored_copy["code_block_text"].replace("86400", "99999"))
    require_that(altered_text_with_the_old_hash["code_block_text"] != intact_stored_copy["code_block_text"], "the altered control copy was not changed")
    path_of_the_altered_copy = temporary_directory / "altered_stored_copy.json"
    path_of_the_altered_copy.write_text(json.dumps(altered_text_with_the_old_hash), encoding="utf-8")
    require_the_source_of_the_block_to_refuse(path_of_a_draft_that_does_not_exist, path_of_the_altered_copy, "does not match its own SHA-256", "a stored copy whose text was changed by hand")
    path_of_the_copy_with_a_wrong_format = temporary_directory / "stored_copy_with_a_wrong_format.json"
    path_of_the_copy_with_a_wrong_format.write_text(json.dumps(dict(intact_stored_copy, snapshot_format="something-else")), encoding="utf-8")
    require_the_source_of_the_block_to_refuse(path_of_a_draft_that_does_not_exist, path_of_the_copy_with_a_wrong_format, "not 'airs-zkpr-draft-section-6-2-code-block-snapshot-v1'", "a stored copy with another format name")
    require_the_source_of_the_block_to_refuse(path_of_a_draft_that_does_not_exist, temporary_directory / "no_such_stored_copy.json", "there is no stored copy", "a missing stored copy")
    draft_whose_block_differs = write_a_draft_whose_block_is("await verify_scoped_nickname_presentation({ minimum_list_size: 100 });", "draft_whose_block_differs.xml")
    require_the_source_of_the_block_to_refuse(draft_whose_block_differs, path_of_an_intact_stored_copy, "differs from the stored copy", "a draft whose block differs from the stored copy")
    draft_whose_block_is_the_stored_one = write_a_draft_whose_block_is(intact_stored_copy["code_block_text"], "draft_whose_block_equals_the_stored_copy.xml")
    block_from_the_equal_draft, source_of_the_equal_draft = obtain_the_section_6_2_code_block_from_the_draft_or_else_from_the_stored_copy(draft_whose_block_is_the_stored_one, path_of_an_intact_stored_copy)
    require_that(block_from_the_equal_draft == intact_stored_copy["code_block_text"] and "equal to the stored copy" in source_of_the_equal_draft,
                 f"a draft whose block equals the stored copy should give that block: {source_of_the_equal_draft!r}")
    block_from_the_stored_copy_alone, source_of_the_stored_copy_alone = obtain_the_section_6_2_code_block_from_the_draft_or_else_from_the_stored_copy(path_of_a_draft_that_does_not_exist, path_of_an_intact_stored_copy)
    require_that(block_from_the_stored_copy_alone == intact_stored_copy["code_block_text"] and "the draft is not beside this checkout" in source_of_the_stored_copy_alone,
                 f"without a draft the stored copy should be the source: {source_of_the_stored_copy_alone!r}")
    print("      the source of the block returns the block when the draft equals the stored copy, and the stored copy when there is no draft")

  def function_without_the_minimum_list_size_option(*, presentation, relying_party_origin, nickname_period="", expected_challenge, trusted_signed_list_roots, maximum_root_age_in_seconds=86400):
    return None

  def function_with_a_required_extra_option(*, presentation, relying_party_origin, nickname_period="", expected_challenge, trusted_signed_list_roots, maximum_root_age_in_seconds=86400,
                                            minimum_list_size=100, an_extra_option_that_must_be_given):
    return None

  for planted_function, description in ((function_without_the_minimum_list_size_option, "a function without minimum_list_size"),
                                        (function_with_a_required_extra_option, "a function with a required extra option")):
    try:
      check_python_surface(planted_function, description)
    except AssertionError:
      print(f"      the surface checker raises for {description}")
    else:
      raise AssertionError(f"NEGATIVE CONTROL FAILED: the surface checker accepted {description}")
  block_for_another_origin = code_block.replace(f'"{origin}"', '"https://a-different-service.example"')
  require_that(block_for_another_origin != code_block, "the control block was not changed")
  control_reports = run_code_block_in_javascript(block_for_another_origin, both_records, both_publisher_keys,
                                                 [{"name": "the valid presentation to a block that names another origin", "presentation": good_presentation, "challenge": good_challenge}])
  require_that(control_reports[0]["returned"] is not None and control_reports[0]["returned"]["rejected_with"] == "scope_mismatch",
               f"the block with another origin should refuse an origin-bound presentation with scope_mismatch: {control_reports[0]}")
  print("      the same block with another origin in it refuses a presentation made for the first origin (scope_mismatch): the block drives the library")
  print("      PASS")

  evidence_path = toolchain.write_evidence_json("phase_c2_4_api_surface", evidence)
  print(f"      wrote {evidence_path}")
  print("\n=== ALL PHASE 2 API SURFACE (C2.4) CHECKS PASS ===")


if __name__ == "__main__":
  main()
