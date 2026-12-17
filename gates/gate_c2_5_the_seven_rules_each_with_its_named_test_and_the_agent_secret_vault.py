"""Phase 2 gate C2.5 THE SEVEN RULES -- one named test for each of the seven rules of the draft (Section 6.1) that this library can enforce, in BOTH languages, plus the agent's
per-list secret vault (rules 5 and 7). Contract RC-08, RC-09, RC-19, RC-20, RC-21.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`). No network.

The seven rules (draft Section 6.1; the numbering below is the draft's):
  rule 1  The scope comes from the authenticated connection: no API takes a scope from a verifier; the verifier recomputes it from ITS OWN origin and period.
  rule 2  A fresh challenge is accepted once, recorded in the same step as the decision: simultaneous presentations of one challenge -> exactly one accepted.
  rule 3  There must be enough company: minimum list size 100 by default, in the prover AND the verifier.
  rule 4  Use the newest root, accept a short window: default 86400 s; the agent proves against the newest trusted root it holds.
  rule 5  One secret per list: two lists give two unrelated secrets and commitments (the agent's vault).
  rule 6  Keep only what the decision needs: this is the Relying Party's own behaviour; the library's part is checked as "the library keeps only the challenge".
  rule 7  Protect the secret: sealed at rest, fails closed, and the secret is not in files, logs, error texts, process arguments or the worker's environment.

The expectations below are written HERE, by hand, from the meaning of the specification; none of them is copied from a library's output.

Checks -- GATED vs REPORTED:
  1. rule 1 scope from authentication: GATED -- no create/verify parameter of either library is called or contains "scope"; the scope member of a presentation is exactly the text
     "airs-ticket-v1|<origin>|<period>"; two origins give two nicknames; a presentation for another origin is refused with scope_mismatch, and with the scope member rewritten to this
     verifier's scope it is refused with proof_invalid, by both verifiers.
  2. rule 2 challenge accepted once: GATED -- 50 simultaneous presentations (two agents, 25 copies each) of ONE challenge: exactly one accepted, 49 challenge_already_used, in Python
     (threads) and JavaScript; the registry itself hands out exactly one True per challenge under 32 threads; a refused (invalid proof) presentation does not consume the challenge
     (spy registry: zero calls before the proof verifies), by both; negative control: a planted check-then-record registry is caught.
  3. rule 3 enough company: GATED -- a 99-member list is refused by the prover and the verifier of both languages by default (list_too_small) and accepted when 99 is configured.
  4. rule 4 newest root, short window: GATED -- the defaults are 86400 s in both languages (boundary accepted, one second more refused); the newest-root helper of both languages
     picks the newest record of the list and ignores a forged newer one and a record of another list; a presentation made from it carries the newest root; an old root combined with
     a newer list is refused; a stale root is refused by the prover; an older root inside the window is accepted while a newer one is trusted.
  5. rule 5 one secret per list: GATED -- 200 lists give 200 distinct secrets and commitments; the same list in another vault gives another secret (also with the same key file);
     both languages read each other's files.
  6. rule 6 (Relying Party's own behaviour): GATED -- the library's registry keeps only the challenge of an accepted presentation (not the nickname, proof or list).
  7. rule 7 protect the secret: GATED -- sealed files hold no form of the secret; owner-only permissions; wrong key, tampered file, other list's file, moved file, group-readable
     key all FAIL CLOSED in both languages and leave the file unchanged; no secret in repr, exception or prover error texts; none in the prover worker's arguments or environment;
     none in files written while proving; the library has no logging calls (only the worker's two reply writes); negative controls: a planted plaintext backend and planted leaks
     are caught by the scanners.

Artifact: evidence/phase_c2_5_the_seven_rules.json
Approximate runtime: 6-10 minutes (50 simultaneous Python verifications are ~60 s of pure-Python pairing arithmetic; 8 proofs).
"""
import base64
import concurrent.futures
import copy
import hashlib
import inspect
import json
import os
import re
import shutil
import stat
import sys
import threading
import time
import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase2_gate_helpers as helpers  # noqa: E402
import phase2_test_world_builder as world_builder  # noqa: E402
import airs_zero_knowledge_privacy_recipes as library  # noqa: E402
from airs_zero_knowledge_privacy_recipes.agent.per_list_secret_vault import PerListSecretVault, compute_sealed_file_name_for_list  # noqa: E402
from airs_zero_knowledge_privacy_recipes.agent.secret_sealing_backends import (SealedSecretCannotBeOpened, SecretSealingBackend,  # noqa: E402
                                                                               SoftwareKeyFileSealingBackend)
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_scoped_nickname  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (convert_origin_and_period_text_to_scope_field_element,  # noqa: E402
                                                                                         encode_field_element_as_wire_text)
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import (create_signed_root_record, select_newest_signed_root_record_of_a_list,  # noqa: E402
                                                                          trust_signed_list_roots)
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import (SingleUseChallengeRegistry,  # noqa: E402
                                                                                    SingleUseChallengeRegistryHeldInProcessMemory)
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated  # noqa: E402
from airs_zero_knowledge_privacy_recipes.proving.proof_engine_interfaces import (Groth16ProofVerificationEngine,  # noqa: E402
                                                                                 Groth16ProofVerificationOutcome)

RECIPE_NAME = "scoped-nickname-presentation"
LIST_NAME = "airs-test-list"
ORIGIN = "https://shop.example"
OTHER_ORIGIN = "https://other-shop.example"
PERIOD = "2026-12"
WORLD_ISSUED_AT = 1800000000
NOW = WORLD_ISSUED_AT + 100
SCRATCH_DIRECTORY = PROJECT_ROOT / "build" / "scratch_c2_5"


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def require_that(condition, description_of_what_must_hold, details=""):
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold} {details}".strip())


def require_outcome(description, outcome_result, expected_reason):
  """expected_reason None means the presentation must be accepted."""
  actual_reason = outcome_result["reason_for_rejection"]
  if expected_reason is None:
    require_that(outcome_result["is_valid"] is True and actual_reason is None, f"{description}: expected ACCEPTED, got {outcome_result}")
  else:
    require_that(outcome_result["is_valid"] is False and actual_reason == expected_reason and outcome_result.get("nickname") is None,
                 f"{description}: expected refusal with reason {expected_reason!r}, got {outcome_result}")


def refusal_reason_of_a_prover_call_in_python(recipe_options):
  """Calls the Python prover; returns the reason code of PresentationCannotBeCreated, or the string 'CREATED' if a presentation was made."""
  try:
    helpers.create_presentation_in_python(RECIPE_NAME, recipe_options)
  except PresentationCannotBeCreated as refusal:
    return refusal.reason_code
  return "CREATED"


def refusal_reason_of_a_prover_call_in_javascript(recipe_options):
  presentation, reply, _seconds = helpers.create_presentation_in_javascript(RECIPE_NAME, recipe_options)
  if presentation is not None:
    return "CREATED"
  require_that(reply.get("error_name") == "PresentationCannotBeCreated", f"the JavaScript prover failed with something other than a refusal: {reply}")
  return reply["reason_code"]


# ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# What the scanners look for (rule 7)

def forms_of_a_secret_scalar(secret_scalar):
  raw_octets = secret_scalar.to_bytes(32, "big")
  return {
    "decimal text": str(secret_scalar).encode("ascii"),
    "hexadecimal text, lower case, without leading zeros": format(secret_scalar, "x").encode("ascii"),
    "hexadecimal text, lower case, 64 digits": format(secret_scalar, "064x").encode("ascii"),
    "hexadecimal text, upper case, without leading zeros": format(secret_scalar, "X").encode("ascii"),
    "hexadecimal text, upper case, 64 digits": format(secret_scalar, "064X").encode("ascii"),
    "32 raw octets, big endian": raw_octets,
    "32 raw octets, little endian": raw_octets[::-1],
    "standard base64 of the big endian octets": base64.b64encode(raw_octets),
    "standard base64 of the little endian octets": base64.b64encode(raw_octets[::-1]),
    "url-safe base64 of the big endian octets": base64.urlsafe_b64encode(raw_octets),
  }


def names_of_secret_forms_found_in(secret_scalar, data_octets):
  return [form_name for form_name, form_octets in forms_of_a_secret_scalar(secret_scalar).items() if form_octets in data_octets]


def require_no_secret_form_in(secret_scalar, data_octets, description_of_the_place):
  found = names_of_secret_forms_found_in(secret_scalar, data_octets)
  require_that(not found, f"{description_of_the_place} contains the secret", f"(forms found: {found})")


def list_all_descendant_process_ids(root_process_id):
  """Reads /proc: the parent of every process is field 4 of /proc/<pid>/stat (after the last ')' of the command name)."""
  parent_by_process = {}
  for entry in os.listdir("/proc"):
    if entry.isdigit():
      try:
        stat_text = Path(f"/proc/{entry}/stat").read_text()
        parent_by_process[int(entry)] = int(stat_text[stat_text.rindex(")") + 2:].split()[1])
      except (OSError, ValueError):
        continue
  descendants = []
  frontier = [root_process_id]
  while frontier:
    current = frontier.pop()
    for process_id, parent in parent_by_process.items():
      if parent == current and process_id not in descendants:
        descendants.append(process_id)
        frontier.append(process_id)
  return descendants


def read_command_line_and_environment_octets_of_a_process(process_id):
  command_line = Path(f"/proc/{process_id}/cmdline").read_bytes()
  environment = Path(f"/proc/{process_id}/environ").read_bytes()
  return command_line, environment


def find_files_modified_since(directories, since_unix_seconds, excluded_directories):
  found = []
  for directory in directories:
    for current_directory, subdirectory_names, file_names in os.walk(directory):
      subdirectory_names[:] = [name for name in subdirectory_names if str(Path(current_directory) / name) not in excluded_directories]
      for file_name in file_names:
        path = Path(current_directory) / file_name
        try:
          information = path.lstat()
        except OSError:
          continue
        if stat.S_ISREG(information.st_mode) and information.st_mtime >= since_unix_seconds and information.st_size < 64 * 1024 * 1024:
          found.append(path)
  return found


def names_of_files_containing_the_secret(secret_scalar, paths):
  hits = []
  for path in paths:
    try:
      content = path.read_bytes()
    except OSError:
      continue
    if names_of_secret_forms_found_in(secret_scalar, content):
      hits.append(str(path))
  return hits


# ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# Rule 2 helpers

def run_simultaneous_python_verifications(verify_function, presentations_to_start_at_once, expected_challenge, roots, registry, engine=None):
  """Starts one thread per presentation; all threads leave a barrier together. Returns the normalised results in the order of `presentations_to_start_at_once`."""
  barrier = threading.Barrier(len(presentations_to_start_at_once))

  def one_attempt(presentation):
    barrier.wait()
    options = {"presentation": presentation, "relying_party_origin": ORIGIN, "nickname_period": PERIOD, "expected_challenge": expected_challenge, "trusted_signed_list_roots": roots,
               "challenge_registry": registry, "now_unix_seconds": NOW}
    if engine is not None:
      options["groth16_verification_engine"] = engine
    return helpers.normalise_python_result(verify_function(**options))

  with concurrent.futures.ThreadPoolExecutor(max_workers=len(presentations_to_start_at_once)) as executor:
    futures = [executor.submit(one_attempt, presentation) for presentation in presentations_to_start_at_once]
    return [future.result() for future in futures]


def count_outcomes(results):
  accepted = sum(1 for result in results if result["is_valid"] is True)
  already_used = sum(1 for result in results if result["is_valid"] is False and result["reason_for_rejection"] == "challenge_already_used")
  return accepted, already_used


def require_exactly_one_accepted_and_the_rest_already_used(description, results):
  accepted, already_used = count_outcomes(results)
  require_that(accepted == 1 and already_used == len(results) - 1,
               f"{description}: expected exactly 1 accepted and {len(results) - 1} challenge_already_used", f"(got {accepted} accepted, {already_used} already used, others "
               f"{[result for result in results if result['is_valid'] is False and result['reason_for_rejection'] != 'challenge_already_used'][:3]})")


class PlantedEngineThatAcceptsEveryProof(Groth16ProofVerificationEngine):
  """NEGATIVE-CONTROL APPARATUS ONLY (never shipped): lets the 50-thread check run in a moment, so a deliberately broken registry can be caught."""

  def verify_groth16_proof_given_in_snarkjs_json_form(self, verification_key, proof, public_signals):
    return Groth16ProofVerificationOutcome(True, None)


class PlantedCheckThenRecordChallengeRegistry(SingleUseChallengeRegistry):
  """NEGATIVE-CONTROL APPARATUS ONLY: a registry whose check and record are NOT one atomic step (a pause between them lets simultaneous callers all pass the check)."""

  def __init__(self):
    self._recorded = set()

  def try_to_record_this_challenge_as_accepted_exactly_once(self, challenge_wire_text):
    was_recorded_before = challenge_wire_text in self._recorded
    time.sleep(0.02)
    self._recorded.add(challenge_wire_text)
    return not was_recorded_before


class SpyingChallengeRegistry(SingleUseChallengeRegistry):
  """Passes every call to a real in-memory registry and remembers the calls: shows WHEN the verifier consults the registry."""

  def __init__(self):
    self.recorded_calls = []
    self._real_registry = SingleUseChallengeRegistryHeldInProcessMemory()

  def try_to_record_this_challenge_as_accepted_exactly_once(self, challenge_wire_text):
    self.recorded_calls.append(challenge_wire_text)
    return self._real_registry.try_to_record_this_challenge_as_accepted_exactly_once(challenge_wire_text)


# ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# JavaScript snippets (run by phase2_gate_helpers.run_javascript_snippet)

JAVASCRIPT_PARAMETER_LIST_SNIPPET = r'''
import { readFileSync } from "node:fs";
import * as library from "{{LIBRARY_SOURCE_URL}}/index.mjs";
JSON.parse(readFileSync(0, "utf8"));
function extract_parameter_list_text(function_source_text) {
  const first_parenthesis_index = function_source_text.indexOf("(");
  let depth = 0;
  for (let index = first_parenthesis_index; index < function_source_text.length; index += 1) {
    const character = function_source_text[index];
    if (character === "(") { depth += 1; }
    if (character === ")") {
      depth -= 1;
      if (depth === 0) { return function_source_text.slice(first_parenthesis_index + 1, index); }
    }
  }
  return null;
}
const parameter_list_text_by_function_name = {};
for (const [exported_name, exported_value] of Object.entries(library)) {
  if (typeof exported_value === "function" && /^[a-z]/.test(exported_name)) {
    parameter_list_text_by_function_name[exported_name] = extract_parameter_list_text(Function.prototype.toString.call(exported_value));
  }
}
process.stdout.write(JSON.stringify({ ok: true, parameter_list_text_by_function_name }));
'''

JAVASCRIPT_SPY_REGISTRY_SNIPPET = r'''
import { readFileSync } from "node:fs";
import { verify_scoped_nickname_presentation, trust_signed_list_roots, SingleUseChallengeRegistryHeldInProcessMemory } from "{{LIBRARY_SOURCE_URL}}/index.mjs";
import { shut_down_the_worker_threads_that_snarkjs_keeps_for_proving } from "{{LIBRARY_SOURCE_URL}}/engines/snarkjs_groth16_engines.mjs";
const request = JSON.parse(readFileSync(0, "utf8"));
const real_registry = new SingleUseChallengeRegistryHeldInProcessMemory();
const recorded_calls = [];
const spy_registry = {
  try_to_record_this_challenge_as_accepted_exactly_once(challenge_wire_text) {
    recorded_calls.push(challenge_wire_text);
    return real_registry.try_to_record_this_challenge_as_accepted_exactly_once(challenge_wire_text);
  }
};
const roots = trust_signed_list_roots(request.trusted_signed_list_root_records, request.trusted_publisher_public_keys_hexadecimal);
const common_options = { relying_party_origin: request.origin, nickname_period: request.period, expected_challenge: request.challenge, trusted_signed_list_roots: roots,
                         challenge_registry: spy_registry, now_unix_seconds: request.now };
const refused = await verify_scoped_nickname_presentation({ ...common_options, presentation: request.invalid_proof_presentation });
const calls_after_the_refused_presentation = recorded_calls.length;
const accepted = await verify_scoped_nickname_presentation({ ...common_options, presentation: request.valid_presentation });
const calls_after_the_accepted_presentation = recorded_calls.length;
const accepted_challenge_keys = [...real_registry._forget_at_unix_seconds_by_accepted_challenge.keys()].map((key) => key.toString(10));
await shut_down_the_worker_threads_that_snarkjs_keeps_for_proving(); // without this Node never exits: snarkjs keeps worker threads after the first verification
process.stdout.write(JSON.stringify({ ok: true, refused_is_valid: refused.is_valid, refused_reason: refused.reason_for_rejection, accepted_is_valid: accepted.is_valid,
                                      accepted_reason: accepted.reason_for_rejection, calls_after_the_refused_presentation, calls_after_the_accepted_presentation,
                                      accepted_challenge_keys, result_member_names: Object.keys(accepted).sort() }));
'''

JAVASCRIPT_REGISTRY_STRESS_SNIPPET = r'''
import { readFileSync } from "node:fs";
import { SingleUseChallengeRegistryHeldInProcessMemory, generate_fresh_challenge_wire_text } from "{{LIBRARY_SOURCE_URL}}/index.mjs";
const request = JSON.parse(readFileSync(0, "utf8"));
const registry = new SingleUseChallengeRegistryHeldInProcessMemory();
const challenges = Array.from({ length: request.number_of_challenges }, () => generate_fresh_challenge_wire_text());
const true_counts = new Map(challenges.map((challenge) => [challenge, 0]));
const attempts = [];
for (const challenge of challenges) {
  for (let attempt = 0; attempt < request.attempts_per_challenge; attempt += 1) {
    attempts.push(Promise.resolve().then(() => { if (registry.try_to_record_this_challenge_as_accepted_exactly_once(challenge)) { true_counts.set(challenge, true_counts.get(challenge) + 1); } }));
  }
}
await Promise.all(attempts);
const counts = [...true_counts.values()];
process.stdout.write(JSON.stringify({ ok: true, number_of_challenges: challenges.length, all_exactly_one: counts.every((count) => count === 1), remembered: registry.number_of_challenges_currently_remembered() }));
'''

JAVASCRIPT_NEWEST_ROOT_SNIPPET = r'''
import { readFileSync } from "node:fs";
import { select_newest_signed_root_record_of_a_list } from "{{LIBRARY_SOURCE_URL}}/index.mjs";
const request = JSON.parse(readFileSync(0, "utf8"));
const chosen_record = select_newest_signed_root_record_of_a_list(request.records, request.list_name, request.trusted_publisher_public_keys_hexadecimal);
process.stdout.write(JSON.stringify({ ok: true, index_of_the_chosen_record: chosen_record === null ? null : request.records.indexOf(chosen_record) }));
'''

JAVASCRIPT_VAULT_SNIPPET = r'''
import { readFileSync } from "node:fs";
import { PerListSecretVault, SoftwareKeyFileSealingBackend } from "{{LIBRARY_SOURCE_URL}}/index.mjs";
const request = JSON.parse(readFileSync(0, "utf8"));
const outcomes = [];
for (const attempt of request.attempts) {
  try {
    const vault = new PerListSecretVault(attempt.vault_directory, new SoftwareKeyFileSealingBackend(attempt.key_file_path));
    const commitment_wire_texts = attempt.list_names.map((list_name) => vault.get_commitment_wire_text_for_list(list_name));
    const extra = {};
    if (attempt.also_list_names_with_a_secret === true) { extra.list_names_with_a_secret = vault.list_names_with_a_secret(); }
    if (attempt.also_forget_list_name !== undefined) { extra.forgotten = vault.forget_secret_for_list(attempt.also_forget_list_name); }
    outcomes.push({ name: attempt.name, ok: true, commitment_wire_texts, ...extra, representation: String(vault) });
  } catch (problem) {
    outcomes.push({ name: attempt.name, ok: false, error_name: problem && problem.name ? problem.name : "Error", message: String(problem && problem.message ? problem.message : problem) });
  }
}
process.stdout.write(JSON.stringify({ ok: true, outcomes }));
'''


# ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# Check 1: rule 1

def test_rule_1_scope_comes_from_the_authenticated_origin(main_world, evidence):
  evidence_rule = {}
  # (a) no parameter of any public create/verify function is a scope
  python_parameter_names = {}
  for public_name in sorted(set(library._PUBLIC_FUNCTIONS_BY_NAME) | set(library._PUBLIC_NAMES_FROM_SHARED_MODULES)):
    value = getattr(library, public_name)
    if inspect.isfunction(value) and re.match(r"^(create|verify)_", public_name):
      python_parameter_names[public_name] = list(inspect.signature(value).parameters)
  javascript_reply = helpers.run_javascript_snippet(JAVASCRIPT_PARAMETER_LIST_SNIPPET, {})
  javascript_parameter_texts = {name: text for name, text in javascript_reply["parameter_list_text_by_function_name"].items() if re.match(r"^(create|verify)_", name)}
  require_that(len(python_parameter_names) >= 10, "the Python API scan found fewer than the ten R1/R2/R3/R4/R8 create/verify functions", str(sorted(python_parameter_names)))
  require_that(sorted(python_parameter_names) == sorted(javascript_parameter_texts), "the two libraries export different create/verify functions",
               f"{sorted(python_parameter_names)} versus {sorted(javascript_parameter_texts)}")
  # R2 proves membership of a list and shows no nickname, so it has no origin or scope at all; R1, R3, R4 (Speed Limit, added in phase 3), R8 (Invisible Reputation, added in phase 4) and
  # R5 (Break-Glass Seal, added in phase 5) and the hardware-key variant of R1 (Level B, added in phase 6: `create_`/`verify_scoped_nickname_with_hardware_key_presentation`) take the verifier's
  # own origin (and nothing called a scope): the original obligation (no parameter is a scope; the origin is present exactly where a nickname or a ticket scope is made) is unchanged, only the
  # inventory grew (six functions, then eight, then ten, then twelve). Found by the final regression of milestone 4: the count had not been updated when Level B added its two functions.
  functions_that_take_an_origin = [name for name in python_parameter_names if "list_membership_property" not in name]
  require_that(len(functions_that_take_an_origin) == 12, "expected twelve R1/R3/R4/R5/R8/Level B create/verify functions that take an origin", str(functions_that_take_an_origin))
  require_that({"create_scoped_nickname_with_hardware_key_presentation", "verify_scoped_nickname_with_hardware_key_presentation"} <= set(functions_that_take_an_origin),
               "the two Level B hardware-key functions of R1 are among the functions that take an origin", str(functions_that_take_an_origin))
  for function_name, parameter_names in python_parameter_names.items():
    require_that(not any("scope" in parameter_name.lower() for parameter_name in parameter_names), f"Python {function_name} has a parameter that is a scope", str(parameter_names))
    require_that(("relying_party_origin" in parameter_names) == (function_name in functions_that_take_an_origin), f"Python {function_name}: unexpected presence or absence of relying_party_origin",
                 str(parameter_names))
  for function_name, parameter_text in javascript_parameter_texts.items():
    require_that("scope" not in parameter_text.lower(), f"JavaScript {function_name} has a parameter that is a scope", parameter_text)
    require_that(("relying_party_origin" in parameter_text) == (function_name in functions_that_take_an_origin), f"JavaScript {function_name}: unexpected presence or absence of relying_party_origin",
                 parameter_text)
  print(f"      no parameter of {len(python_parameter_names)} Python and {len(javascript_parameter_texts)} JavaScript create/verify functions contains 'scope'; "
        "the twelve R1/R3/R4/R5/R8/Level B functions take relying_party_origin, the two R2 functions take no origin at all")
  evidence_rule["functions_scanned"] = sorted(python_parameter_names)

  # (b) the scope member is the text derived from the origin and the period, and two origins give two nicknames
  secret = main_world.secrets_by_position[3]
  prover_options = {"secret_scalar": secret, "published_list_text": main_world.published_list_text, "signed_root_record": main_world.signed_root_record,
                    "trusted_publisher_public_keys_hexadecimal": [main_world.publisher_public_key_hexadecimal], "nickname_period": PERIOD, "now_unix_seconds": NOW}
  challenge_for_origin = helpers.make_fresh_challenge_wire_text()
  challenge_for_other_origin = helpers.make_fresh_challenge_wire_text()
  presentation_for_origin, _ = helpers.create_presentation_in_python(RECIPE_NAME, dict(prover_options, relying_party_origin=ORIGIN, challenge=challenge_for_origin))
  presentation_for_other_origin, reply, _ = helpers.create_presentation_in_javascript(RECIPE_NAME, dict(prover_options, relying_party_origin=OTHER_ORIGIN,
                                                                                                          challenge=challenge_for_other_origin))
  require_that(presentation_for_other_origin is not None, "the JavaScript prover refused a valid request", str(reply))
  require_that(presentation_for_origin["scope"] == f"airs-ticket-v1|{ORIGIN}|{PERIOD}", "the scope member of the Python presentation is not the hand-written text",
               presentation_for_origin["scope"])
  require_that(presentation_for_other_origin["scope"] == f"airs-ticket-v1|{OTHER_ORIGIN}|{PERIOD}", "the scope member of the JavaScript presentation is not the hand-written text",
               presentation_for_other_origin["scope"])
  expected_nickname_at_origin = encode_field_element_as_wire_text(compute_scoped_nickname(convert_origin_and_period_text_to_scope_field_element(ORIGIN, PERIOD), secret))
  expected_nickname_at_other_origin = encode_field_element_as_wire_text(
    compute_scoped_nickname(convert_origin_and_period_text_to_scope_field_element(OTHER_ORIGIN, PERIOD), secret))
  require_that(presentation_for_origin["nickname"] == expected_nickname_at_origin and presentation_for_other_origin["nickname"] == expected_nickname_at_other_origin,
               "a nickname differs from the one computed from the secret and the scope")
  require_that(expected_nickname_at_origin != expected_nickname_at_other_origin, "the same agent has the same nickname at two origins")
  print("      scope members are exactly 'airs-ticket-v1|<origin>|<period>'; the same secret has two different nicknames at the two origins")

  # (c) the verifier recomputes the scope from its own origin: a presentation for another origin is refused, and rewriting its scope member does not help
  rewritten = copy.deepcopy(presentation_for_other_origin)
  rewritten["scope"] = presentation_for_origin["scope"]
  records, keys = [main_world.signed_root_record], [main_world.publisher_public_key_hexadecimal]
  verifier_options = {"relying_party_origin": ORIGIN, "nickname_period": PERIOD, "now_unix_seconds": NOW}
  cases = [{"name": "presentation made for the other origin", "presentation": presentation_for_other_origin, "expected_challenge": challenge_for_other_origin},
           {"name": "same presentation with its scope member rewritten to this verifier's scope", "presentation": rewritten, "expected_challenge": challenge_for_other_origin},
           {"name": "control: the presentation made for this origin", "presentation": presentation_for_origin, "expected_challenge": challenge_for_origin}]
  expected_reasons = ["scope_mismatch", "proof_invalid", None]
  for language_name, outcomes in (("Python", helpers.verify_cases_in_python(RECIPE_NAME, verifier_options, cases, records, keys)),
                                  ("JavaScript", helpers.verify_cases_in_javascript(RECIPE_NAME, verifier_options, cases, records, keys))):
    for one_case, outcome, expected_reason in zip(cases, outcomes, expected_reasons):
      require_outcome(f"{language_name} verifier, {one_case['name']}", outcome["result"], expected_reason)
  print("      both verifiers: other origin -> scope_mismatch; its scope member rewritten to ours -> proof_invalid (the proof does not fit the scope we compute); own origin -> accepted")
  return evidence_rule


# ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# Check 2: rule 2

def test_rule_2_a_challenge_is_accepted_once(main_world, evidence):
  evidence_rule = {}
  secret_a, secret_b = main_world.secrets_by_position[5], main_world.secrets_by_position[8]
  challenge = helpers.make_fresh_challenge_wire_text()
  prover_options = {"published_list_text": main_world.published_list_text, "signed_root_record": main_world.signed_root_record,
                    "trusted_publisher_public_keys_hexadecimal": [main_world.publisher_public_key_hexadecimal], "relying_party_origin": ORIGIN, "nickname_period": PERIOD,
                    "challenge": challenge, "now_unix_seconds": NOW}
  presentation_a, _ = helpers.create_presentation_in_python(RECIPE_NAME, dict(prover_options, secret_scalar=secret_a))
  presentation_b, reply, _ = helpers.create_presentation_in_javascript(RECIPE_NAME, dict(prover_options, secret_scalar=secret_b))
  require_that(presentation_b is not None, "the JavaScript prover refused a valid request", str(reply))
  records, keys = [main_world.signed_root_record], [main_world.publisher_public_key_hexadecimal]
  roots = trust_signed_list_roots(records, keys)
  module = helpers.load_python_recipe_module(RECIPE_NAME)
  verify_function = module.verify_scoped_nickname_presentation

  # (a) 50 simultaneous presentations of ONE challenge by two agents, the real proof verification, Python threads
  started = time.monotonic()
  fifty_presentations = [presentation_a] * 25 + [presentation_b] * 25
  python_results = run_simultaneous_python_verifications(verify_function, fifty_presentations, challenge, roots, SingleUseChallengeRegistryHeldInProcessMemory())
  require_exactly_one_accepted_and_the_rest_already_used("Python, 50 simultaneous verifications with the real proof check", python_results)
  python_seconds = time.monotonic() - started
  print(f"      Python: 50 threads, two agents answering one challenge: exactly 1 accepted, 49 challenge_already_used ({python_seconds:.0f} s)")
  # (b) the same in JavaScript (50 verifications started together; the registry call of each is synchronous)
  cases = [{"name": f"attempt {index}", "presentation": presentation_a if index % 2 == 0 else presentation_b, "expected_challenge": challenge} for index in range(50)]
  javascript_outcomes = helpers.verify_cases_in_javascript(RECIPE_NAME, {"relying_party_origin": ORIGIN, "nickname_period": PERIOD, "now_unix_seconds": NOW}, cases, records, keys,
                                                           run_all_cases_at_the_same_time=True, use_one_registry_for_all_cases=True)
  require_exactly_one_accepted_and_the_rest_already_used("JavaScript, 50 simultaneous verifications", [outcome["result"] for outcome in javascript_outcomes])
  print("      JavaScript: 50 verifications started together: exactly 1 accepted, 49 challenge_already_used")
  evidence_rule["simultaneous_presentations_each_language"] = 50

  # (c) the registry itself: exactly one True per challenge under 32 threads (Python) and many interleaved tasks (JavaScript)
  registry = SingleUseChallengeRegistryHeldInProcessMemory()
  challenges = [helpers.make_fresh_challenge_wire_text() for _ in range(300)]
  true_counts = {challenge_text: 0 for challenge_text in challenges}
  counts_lock = threading.Lock()
  barrier = threading.Barrier(32)

  def hammer_registry():
    barrier.wait()
    for challenge_text in challenges:
      if registry.try_to_record_this_challenge_as_accepted_exactly_once(challenge_text):
        with counts_lock:
          true_counts[challenge_text] += 1

  with concurrent.futures.ThreadPoolExecutor(max_workers=32) as executor:
    for future in [executor.submit(hammer_registry) for _ in range(32)]:
      future.result()
  require_that(all(count == 1 for count in true_counts.values()), "the Python registry gave a challenge more or less than one True", str(sorted(set(true_counts.values()))))
  javascript_stress = helpers.run_javascript_snippet(JAVASCRIPT_REGISTRY_STRESS_SNIPPET, {"number_of_challenges": 300, "attempts_per_challenge": 32})
  require_that(javascript_stress["all_exactly_one"] is True and javascript_stress["remembered"] == 300, "the JavaScript registry gave a challenge more or less than one true", str(javascript_stress))
  print("      the registries themselves: 300 challenges x 32 simultaneous callers: exactly one True per challenge, in both languages")

  # (d) a refused presentation does not consume the challenge; the registry is consulted only after the proof has verified (spy registry)
  tampered = copy.deepcopy(presentation_a)
  tampered["nickname"] = encode_field_element_as_wire_text((int(presentation_a["nickname"], 16) + 1) % (2 ** 253))
  spy = SpyingChallengeRegistry()
  common = {"relying_party_origin": ORIGIN, "nickname_period": PERIOD, "expected_challenge": challenge, "trusted_signed_list_roots": roots, "challenge_registry": spy, "now_unix_seconds": NOW}
  refused = helpers.normalise_python_result(verify_function(presentation=tampered, **common))
  calls_after_refusal = len(spy.recorded_calls)
  accepted = helpers.normalise_python_result(verify_function(presentation=presentation_a, **common))
  require_that(refused["is_valid"] is False and refused["reason_for_rejection"] == "proof_invalid", "Python: the tampered presentation was not refused with proof_invalid", str(refused))
  require_that(calls_after_refusal == 0, "Python: the registry was consulted before the proof had verified", f"({calls_after_refusal} calls)")
  require_that(accepted["is_valid"] is True and spy.recorded_calls == [challenge], "Python: the valid presentation after a refused one was not accepted with exactly one registry call", str(accepted))
  spy_reply = helpers.run_javascript_snippet(JAVASCRIPT_SPY_REGISTRY_SNIPPET, {
    "trusted_signed_list_root_records": records, "trusted_publisher_public_keys_hexadecimal": keys, "origin": ORIGIN, "period": PERIOD, "challenge": challenge, "now": NOW,
    "invalid_proof_presentation": tampered, "valid_presentation": presentation_a})
  require_that(spy_reply["refused_is_valid"] is False and spy_reply["refused_reason"] == "proof_invalid", "JavaScript: the tampered presentation was not refused with proof_invalid", str(spy_reply))
  require_that(spy_reply["calls_after_the_refused_presentation"] == 0, "JavaScript: the registry was consulted before the proof had verified", str(spy_reply))
  require_that(spy_reply["accepted_is_valid"] is True and spy_reply["calls_after_the_accepted_presentation"] == 1, "JavaScript: the valid presentation after a refused one was not accepted with one call", str(spy_reply))
  print("      both languages: a presentation refused for its proof makes ZERO registry calls (the challenge is not consumed); the next valid one is accepted with one call")
  evidence_rule["spy_registry_calls_after_refusal"] = {"python": calls_after_refusal, "javascript": spy_reply["calls_after_the_refused_presentation"]}

  # (e) negative control: a registry whose check and record are separate steps is caught by the same check (stub proof engine so that the 50 threads run in a moment)
  stub_engine = PlantedEngineThatAcceptsEveryProof()
  control_results = run_simultaneous_python_verifications(verify_function, [presentation_a] * 50, challenge, roots, PlantedCheckThenRecordChallengeRegistry(), engine=stub_engine)
  control_accepted, _ = count_outcomes(control_results)
  require_that(control_accepted > 1, "negative control failed: the planted non-atomic registry was not caught (it accepted at most one)", f"(accepted {control_accepted})")
  try:
    require_exactly_one_accepted_and_the_rest_already_used("control", control_results)
  except AssertionError:
    print(f"      negative control: a planted check-then-record registry accepted {control_accepted} of 50 and the check raises, as it must")
  else:
    raise AssertionError("negative control failed: the exactly-one check accepted the planted registry")
  real_with_stub = run_simultaneous_python_verifications(verify_function, [presentation_a] * 50, challenge, roots, SingleUseChallengeRegistryHeldInProcessMemory(), engine=stub_engine)
  require_exactly_one_accepted_and_the_rest_already_used("the real registry with the stub engine (the control's twin)", real_with_stub)
  print("      the control's twin (real registry, same stub engine): exactly 1 accepted")
  evidence_rule["planted_non_atomic_registry_accepted_of_50"] = control_accepted
  return evidence_rule


# ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# Check 3: rule 3

def test_rule_3_there_must_be_enough_company(evidence):
  evidence_rule = {}
  world_99 = world_builder.build_test_world("c2_5_members_99", 99, LIST_NAME, 1, WORLD_ISSUED_AT, 20, seed_text="phase2_c2_5_members_99")
  records, keys = [world_99.signed_root_record], [world_99.publisher_public_key_hexadecimal]
  secret = world_99.secrets_by_position[7]
  prover_options = {"secret_scalar": secret, "published_list_text": world_99.published_list_text, "signed_root_record": world_99.signed_root_record,
                    "trusted_publisher_public_keys_hexadecimal": keys, "relying_party_origin": ORIGIN, "nickname_period": PERIOD, "now_unix_seconds": NOW}
  challenge = helpers.make_fresh_challenge_wire_text()
  # the provers refuse by default
  require_that(refusal_reason_of_a_prover_call_in_python(dict(prover_options, challenge=challenge)) == "list_too_small", "the Python prover did not refuse a 99-member list by default")
  require_that(refusal_reason_of_a_prover_call_in_javascript(dict(prover_options, challenge=challenge)) == "list_too_small", "the JavaScript prover did not refuse a 99-member list by default")
  print("      both provers refuse a 99-member list by default: list_too_small")
  # ... and accept it when 99 is configured
  presentation_python, _ = helpers.create_presentation_in_python(RECIPE_NAME, dict(prover_options, challenge=challenge, minimum_list_size=99))
  challenge_two = helpers.make_fresh_challenge_wire_text()
  presentation_javascript, reply, _ = helpers.create_presentation_in_javascript(RECIPE_NAME, dict(prover_options, challenge=challenge_two, minimum_list_size=99))
  require_that(presentation_javascript is not None, "the JavaScript prover refused a 99-member list although 99 was configured", str(reply))
  cases = [{"name": "made by Python", "presentation": presentation_python, "expected_challenge": challenge},
           {"name": "made by JavaScript", "presentation": presentation_javascript, "expected_challenge": challenge_two}]
  verifier_options = {"relying_party_origin": ORIGIN, "nickname_period": PERIOD, "now_unix_seconds": NOW}
  for language_name, run in (("Python", helpers.verify_cases_in_python), ("JavaScript", helpers.verify_cases_in_javascript)):
    by_default = run(RECIPE_NAME, verifier_options, cases, records, keys, use_one_registry_for_all_cases=False)
    for one_case, outcome in zip(cases, by_default):
      require_outcome(f"{language_name} verifier by default, presentation {one_case['name']}", outcome["result"], "list_too_small")
    configured = run(RECIPE_NAME, dict(verifier_options, minimum_list_size=99), cases, records, keys, use_one_registry_for_all_cases=False)
    for one_case, outcome in zip(cases, configured):
      require_outcome(f"{language_name} verifier with minimum 99, presentation {one_case['name']}", outcome["result"], None)
  print("      both verifiers: by default both presentations of the 99-member list are refused (list_too_small); with minimum_list_size=99 both are accepted")
  # a minimum that is not a positive integer is a programming error, not a way to switch the rule off
  for bad_minimum in (0, -1):
    try:
      helpers.verify_cases_in_python(RECIPE_NAME, dict(verifier_options, minimum_list_size=bad_minimum), cases[:1], records, keys)
    except ValueError:
      pass
    else:
      raise AssertionError(f"the Python verifier accepted minimum_list_size={bad_minimum}")
    reply = helpers.run_javascript_driver({"command": "verify_presentations", "recipe": RECIPE_NAME, "trusted_signed_list_root_records": records,
                                           "trusted_publisher_public_keys_hexadecimal": keys, "pass_the_records_unverified_as_the_trusted_roots": False,
                                           "options": dict(verifier_options, minimum_list_size=bad_minimum), "cases": [{"name": "c", "presentation": presentation_python,
                                                                                                                          "expected_challenge": challenge}],
                                           "run_all_cases_at_the_same_time": False, "use_one_registry_for_all_cases": False})
    require_that(reply.get("ok") is not True, f"the JavaScript verifier accepted minimum_list_size={bad_minimum}", str(reply)[:300])
  print("      minimum_list_size of 0 or -1 is refused as an error by both verifiers (the rule cannot be switched off by accident)")
  evidence_rule["list_sizes_tested"] = [99]
  return evidence_rule


# ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# Check 4: rule 4

def test_rule_4_newest_root_and_short_window(main_world, evidence):
  evidence_rule = {}
  secret = main_world.secrets_by_position[4]
  publisher_key = main_world.publisher_public_key_hexadecimal
  keys = [publisher_key]
  # the second version of the list: the same 100 members plus one more, signed by the same publisher an hour later
  world_newer = world_builder.build_test_world("c2_5_newer", 101, LIST_NAME, 2, WORLD_ISSUED_AT + 3600, 20, seed_text="phase2_main")
  require_that(world_newer.publisher_public_key_hexadecimal == publisher_key and world_newer.secrets_by_position[:100] == main_world.secrets_by_position,
               "the newer world does not extend the main world (same seed text expected)")
  require_that(world_newer.signed_root_record["root"] != main_world.signed_root_record["root"], "the two versions have the same root")
  forged_newer = create_signed_root_record(hashlib.sha256(b"c2_5 untrusted publisher").hexdigest(), LIST_NAME, 3, 101, WORLD_ISSUED_AT + 7200, 20, int(world_newer.signed_root_record["root"], 16))
  other_list_record = create_signed_root_record(world_newer.publisher_signing_seed_hexadecimal, "airs-other-list", 9, 150, WORLD_ISSUED_AT + 9000, 20, int(world_newer.signed_root_record["root"], 16))
  records = [main_world.signed_root_record, world_newer.signed_root_record, forged_newer, other_list_record]

  # (a) the defaults
  default_age = inspect.signature(module_of_r1().verify_scoped_nickname_presentation).parameters["maximum_root_age_in_seconds"].default
  require_that(default_age == 86400, "the Python verifier's default maximum root age is not 86400", str(default_age))
  challenge = helpers.make_fresh_challenge_wire_text()
  prover_options = {"secret_scalar": secret, "published_list_text": main_world.published_list_text, "signed_root_record": main_world.signed_root_record,
                    "trusted_publisher_public_keys_hexadecimal": keys, "relying_party_origin": ORIGIN, "nickname_period": PERIOD, "challenge": challenge, "now_unix_seconds": NOW}
  presentation_old_root, _ = helpers.create_presentation_in_python(RECIPE_NAME, prover_options)
  base_options = {"relying_party_origin": ORIGIN, "nickname_period": PERIOD}
  one_case = [{"name": "old root", "presentation": presentation_old_root, "expected_challenge": challenge}]
  for language_name, run in (("Python", helpers.verify_cases_in_python), ("JavaScript", helpers.verify_cases_in_javascript)):
    just_beyond = run(RECIPE_NAME, dict(base_options, now_unix_seconds=WORLD_ISSUED_AT + 86401), one_case, [main_world.signed_root_record], keys, use_one_registry_for_all_cases=False)
    require_outcome(f"{language_name} verifier by default, root one second older than 86400", just_beyond[0]["result"], "root_too_old")
    at_boundary = run(RECIPE_NAME, dict(base_options, now_unix_seconds=WORLD_ISSUED_AT + 86400), one_case, [main_world.signed_root_record], keys, use_one_registry_for_all_cases=False)
    require_outcome(f"{language_name} verifier by default, root exactly 86400 s old", at_boundary[0]["result"], None)
  print("      both verifiers, no option given: a root 86400 s old is accepted, 86401 s old is refused (root_too_old)")

  # (b) the helper picks the newest, ignores forged and foreign records
  python_choice = select_newest_signed_root_record_of_a_list(records, LIST_NAME, keys)
  require_that(python_choice is world_newer.signed_root_record, "the Python helper did not pick the newest trusted record of the list", str(python_choice))
  javascript_choice = helpers.run_javascript_snippet(JAVASCRIPT_NEWEST_ROOT_SNIPPET, {"records": records, "list_name": LIST_NAME, "trusted_publisher_public_keys_hexadecimal": keys})
  require_that(javascript_choice["index_of_the_chosen_record"] == 1, "the JavaScript helper did not pick the newest trusted record of the list", str(javascript_choice))
  require_that(select_newest_signed_root_record_of_a_list(records, "airs-no-such-list", keys) is None, "the Python helper chose a record of a list that has none")
  require_that(select_newest_signed_root_record_of_a_list(records, LIST_NAME, ["00" * 32]) is None, "the Python helper chose a record whose publisher is not trusted")
  require_that(helpers.run_javascript_snippet(JAVASCRIPT_NEWEST_ROOT_SNIPPET, {"records": records, "list_name": "airs-no-such-list", "trusted_publisher_public_keys_hexadecimal": keys})
               ["index_of_the_chosen_record"] is None, "the JavaScript helper chose a record of a list that has none")
  print("      both helpers: of [v1, v2, a forged newer v3 signed by an untrusted key, a record of another list] the newest TRUSTED record of the list (v2) is chosen; none for an unknown list or key")

  # (c) a presentation made from the chosen record carries the newest root; an old root with a newer list is refused
  chosen = python_choice
  newest_challenge = helpers.make_fresh_challenge_wire_text()
  newest_options = dict(prover_options, signed_root_record=chosen, published_list_text=world_newer.published_list_text, challenge=newest_challenge, now_unix_seconds=WORLD_ISSUED_AT + 3700)
  presentation_newest, _ = helpers.create_presentation_in_python(RECIPE_NAME, newest_options)
  require_that(presentation_newest["list_root"] == world_newer.signed_root_record["root"], "the presentation does not carry the newest root", presentation_newest["list_root"])
  presentation_newest_js, reply, _ = helpers.create_presentation_in_javascript(RECIPE_NAME, dict(newest_options, challenge=helpers.make_fresh_challenge_wire_text()))
  require_that(presentation_newest_js is not None and presentation_newest_js["list_root"] == world_newer.signed_root_record["root"], "the JavaScript presentation does not carry the newest root", str(reply))
  mismatch_options = dict(newest_options, signed_root_record=main_world.signed_root_record)
  require_that(refusal_reason_of_a_prover_call_in_python(mismatch_options) == "published_list_does_not_match_signed_root", "the Python prover accepted the old record with the newer list")
  require_that(refusal_reason_of_a_prover_call_in_javascript(mismatch_options) == "published_list_does_not_match_signed_root", "the JavaScript prover accepted the old record with the newer list")
  print("      the presentations made from the chosen record carry the newest root (both provers); the old record combined with the newer list is refused (published_list_does_not_match_signed_root)")

  # (d) the prover refuses a stale record, both languages; the verifier accepts the older root inside the window while a newer one is trusted
  stale_options = dict(prover_options, now_unix_seconds=WORLD_ISSUED_AT + 86401)
  require_that(refusal_reason_of_a_prover_call_in_python(stale_options) == "signed_root_too_old", "the Python prover did not refuse a stale root")
  require_that(refusal_reason_of_a_prover_call_in_javascript(stale_options) == "signed_root_too_old", "the JavaScript prover did not refuse a stale root")
  both_roots = [main_world.signed_root_record, world_newer.signed_root_record]
  window_case = [{"name": "old root inside the window", "presentation": presentation_old_root, "expected_challenge": challenge}]
  stale_case = window_case
  for language_name, run in (("Python", helpers.verify_cases_in_python), ("JavaScript", helpers.verify_cases_in_javascript)):
    inside = run(RECIPE_NAME, dict(base_options, now_unix_seconds=WORLD_ISSUED_AT + 3700), window_case, both_roots, keys, use_one_registry_for_all_cases=False)
    require_outcome(f"{language_name} verifier, old root inside the window while the newer root is trusted", inside[0]["result"], None)
    outside = run(RECIPE_NAME, dict(base_options, now_unix_seconds=WORLD_ISSUED_AT + 86401), stale_case, both_roots, keys, use_one_registry_for_all_cases=False)
    require_outcome(f"{language_name} verifier, old root beyond the window although the newer root is trusted", outside[0]["result"], "root_too_old")
  print("      both provers refuse a root older than 86400 s (signed_root_too_old); both verifiers accept the older root inside the window and refuse it beyond, even with the newer root trusted")
  evidence_rule["default_maximum_root_age_in_seconds"] = 86400
  return evidence_rule


def module_of_r1():
  return helpers.load_python_recipe_module(RECIPE_NAME)


# ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# Checks 5 to 7: the vault

def build_python_vault(directory_name, key_file_name):
  return PerListSecretVault(SCRATCH_DIRECTORY / directory_name, SoftwareKeyFileSealingBackend(SCRATCH_DIRECTORY / "keys" / key_file_name))


def run_javascript_vault_attempts(attempts):
  reply = helpers.run_javascript_snippet(JAVASCRIPT_VAULT_SNIPPET, {"attempts": attempts})
  return {outcome["name"]: outcome for outcome in reply["outcomes"]}


def test_rule_5_one_secret_per_list(evidence):
  evidence_rule = {}
  vault_a = build_python_vault("vault_a", "key_a.hex")
  list_names = [f"gate-list-{index:04d}" for index in range(200)]
  secrets = [vault_a.get_or_create_secret_scalar_for_list(name) for name in list_names]
  commitments = [vault_a.get_commitment_for_list(name) for name in list_names]
  require_that(len(set(secrets)) == 200 and len(set(commitments)) == 200, "200 lists did not give 200 distinct secrets and commitments")
  require_that(all(1 <= secret < BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L for secret in secrets), "a secret is not canonical")
  print("      200 lists in one vault: 200 distinct canonical secrets and 200 distinct commitments")
  # the secrets are not derived from the list name and the key: another vault with the SAME key file gives other secrets for the same names
  vault_b_same_key = PerListSecretVault(SCRATCH_DIRECTORY / "vault_b", SoftwareKeyFileSealingBackend(SCRATCH_DIRECTORY / "keys" / "key_a.hex"))
  vault_c_other_key = build_python_vault("vault_c", "key_c.hex")
  for name, secret in zip(list_names[:20], secrets[:20]):
    require_that(vault_b_same_key.get_or_create_secret_scalar_for_list(name) != secret, "the same list name and the same key file gave the same secret in another vault", name)
    require_that(vault_c_other_key.get_or_create_secret_scalar_for_list(name) != secret, "the same list name in a vault with another key gave the same secret", name)
  print("      the same 20 list names in another vault (same key file, and another key file): other secrets every time (secrets are random, not derived from names or keys)")
  # stable across restarts
  reopened = build_python_vault("vault_a", "key_a.hex")
  require_that([reopened.get_or_create_secret_scalar_for_list(name) for name in list_names[:5]] == secrets[:5], "the secrets changed after reopening the vault")
  require_that(sorted(reopened.list_names_with_a_secret()) == list_names, "list_names_with_a_secret is not the 200 names")
  # both languages read and write each other's files
  javascript_outcomes = run_javascript_vault_attempts([
    {"name": "javascript reads the python vault", "vault_directory": str(SCRATCH_DIRECTORY / "vault_a"), "key_file_path": str(SCRATCH_DIRECTORY / "keys" / "key_a.hex"),
     "list_names": list_names[:5], "also_list_names_with_a_secret": True},
    {"name": "javascript creates its own", "vault_directory": str(SCRATCH_DIRECTORY / "vault_js"), "key_file_path": str(SCRATCH_DIRECTORY / "keys" / "key_js.hex"),
     "list_names": ["js-list-one", "js-list-two", "js-list-three"]}])
  reading = javascript_outcomes["javascript reads the python vault"]
  require_that(reading["ok"] is True and reading["commitment_wire_texts"] == [encode_field_element_as_wire_text(value) for value in commitments[:5]],
               "JavaScript did not derive the commitments of the secrets the Python vault made", str(reading)[:300])
  require_that(sorted(reading["list_names_with_a_secret"]) == list_names, "JavaScript lists other names than Python")
  created = javascript_outcomes["javascript creates its own"]
  require_that(created["ok"] is True and len(set(created["commitment_wire_texts"])) == 3, "JavaScript did not make 3 distinct commitments", str(created)[:300])
  python_reads_javascript = PerListSecretVault(SCRATCH_DIRECTORY / "vault_js", SoftwareKeyFileSealingBackend(SCRATCH_DIRECTORY / "keys" / "key_js.hex"))
  require_that([python_reads_javascript.get_commitment_wire_text_for_list(name) for name in ("js-list-one", "js-list-two", "js-list-three")] == created["commitment_wire_texts"],
               "Python did not read what the JavaScript vault wrote")
  print("      the JavaScript vault reads the Python vault's 5 commitments and lists its 200 names; the Python vault reads what the JavaScript vault made for 3 lists")
  evidence_rule["lists_tested"] = 200
  return evidence_rule


def test_rule_6_the_library_keeps_only_the_challenge(main_world, evidence):
  secret = main_world.secrets_by_position[11]
  challenge = helpers.make_fresh_challenge_wire_text()
  options = {"secret_scalar": secret, "published_list_text": main_world.published_list_text, "signed_root_record": main_world.signed_root_record,
             "trusted_publisher_public_keys_hexadecimal": [main_world.publisher_public_key_hexadecimal], "relying_party_origin": ORIGIN, "nickname_period": PERIOD,
             "challenge": challenge, "now_unix_seconds": NOW}
  presentation, _ = helpers.create_presentation_in_python(RECIPE_NAME, options)
  registry = SingleUseChallengeRegistryHeldInProcessMemory()
  result = module_of_r1().verify_scoped_nickname_presentation(presentation=presentation, relying_party_origin=ORIGIN, nickname_period=PERIOD, expected_challenge=challenge,
                                                              trusted_signed_list_roots=trust_signed_list_roots([main_world.signed_root_record], [main_world.publisher_public_key_hexadecimal]),
                                                              challenge_registry=registry, now_unix_seconds=NOW)
  require_that(result.is_valid is True, "the presentation was not accepted")
  require_that(sorted(result._fields) == ["is_valid", "nickname", "reason_for_rejection"], "the verification result has members besides the decision, the nickname and the reason", str(result._fields))
  kept = registry._forget_at_unix_seconds_by_accepted_challenge
  require_that(len(kept) == 1 and list(kept.keys()) == [int(challenge, 16)], "the Python registry keeps something other than the one accepted challenge", str(list(kept.keys())))
  registry_attribute_names = sorted(vars(registry))
  require_that(registry_attribute_names == sorted(["_remember_seconds", "_maximum_remembered", "_clock", "_lock", "_forget_at_unix_seconds_by_accepted_challenge"]),
               "the Python registry has state besides the challenge memory", str(registry_attribute_names))
  tampered = copy.deepcopy(presentation)
  tampered["nickname"] = encode_field_element_as_wire_text((int(presentation["nickname"], 16) + 1) % (2 ** 253))
  javascript_reply = helpers.run_javascript_snippet(JAVASCRIPT_SPY_REGISTRY_SNIPPET, {
    "trusted_signed_list_root_records": [main_world.signed_root_record], "trusted_publisher_public_keys_hexadecimal": [main_world.publisher_public_key_hexadecimal], "origin": ORIGIN,
    "period": PERIOD, "challenge": challenge, "now": NOW, "invalid_proof_presentation": tampered, "valid_presentation": presentation})
  require_that(javascript_reply["accepted_is_valid"] is True, "JavaScript did not accept the valid presentation", str(javascript_reply)[:300])
  require_that(javascript_reply["accepted_challenge_keys"] == [str(int(challenge, 16))] and sorted(javascript_reply["result_member_names"]) == ["is_valid", "nickname", "reason_for_rejection"],
               "the JavaScript registry or result holds more than the challenge and the decision", str(javascript_reply)[:300])
  print("      an accepted presentation leaves exactly one thing in each registry: its challenge (not the nickname, the proof or the list); the result holds the decision, the nickname and the reason only")
  return {"remembered_items_after_one_acceptance": 1}


def make_variants_of_one_sealed_file(base_directory, base_key_path, list_name):
  """Builds one directory per way a sealed file can be wrong. Returns a list of dictionaries (variant_name, vault_directory, key_file_path, list_name_to_open, file_name); the valid
  control comes first. In every variant the file stands under the name that belongs to `list_name_to_open`, as a vault that was tampered with would hold it."""
  source_document = json.loads((base_directory / compute_sealed_file_name_for_list(list_name)).read_text())
  other_list_name = list_name + "-other"
  variants = []

  def new_variant(variant_name, mutate_document=None, key_path=None, open_list_name=None):
    list_name_to_open = open_list_name or list_name
    directory = SCRATCH_DIRECTORY / "variants" / variant_name.replace(" ", "_").replace("'", "")
    shutil.rmtree(directory, ignore_errors=True)
    directory.mkdir(parents=True)
    os.chmod(directory, 0o700)
    mutated = mutate_document(copy.deepcopy(source_document)) if mutate_document is not None else copy.deepcopy(source_document)
    file_name = compute_sealed_file_name_for_list(list_name_to_open)
    (directory / file_name).write_text(mutated if isinstance(mutated, str) else json.dumps(mutated, indent=1) + "\n")
    os.chmod(directory / file_name, 0o600)
    variants.append({"variant_name": variant_name, "vault_directory": directory, "key_file_path": key_path or base_key_path, "list_name_to_open": list_name_to_open, "file_name": file_name})

  def flip_a_base64_character(text):
    replacement = "A" if text[10] != "A" else "B"
    return text[:10] + replacement + text[11:]

  new_variant("control unchanged")
  other_key_path = SCRATCH_DIRECTORY / "keys" / "key_other_for_variants.hex"
  other_key_path.parent.mkdir(parents=True, exist_ok=True)
  if not other_key_path.exists():
    SoftwareKeyFileSealingBackend(other_key_path)
  new_variant("wrong key", key_path=other_key_path)
  new_variant("changed ciphertext", lambda document: dict(document, ciphertext_and_tag_base64=flip_a_base64_character(document["ciphertext_and_tag_base64"])))
  new_variant("changed nonce", lambda document: dict(document, nonce_base64=flip_a_base64_character(document["nonce_base64"])))
  new_variant("list name member changed", lambda document: dict(document, list_name=other_list_name))
  new_variant("file of another list copied under this list's file name", open_list_name=other_list_name)
  new_variant("file of another list copied under this list's file name and its list name member edited", lambda document: dict(document, list_name=other_list_name), open_list_name=other_list_name)
  new_variant("backend identifier changed", lambda document: dict(document, sealing_backend="tpm2-sealed-v1"))
  new_variant("format changed", lambda document: dict(document, format="airs-zkpr-sealed-secret-v2"))
  new_variant("extra member added", lambda document: dict(document, extra="x"))
  new_variant("member removed", lambda document: {key: value for key, value in document.items() if key != "nonce_base64"})
  new_variant("truncated file", lambda document: json.dumps(document)[:60])
  new_variant("ciphertext too short", lambda document: dict(document, ciphertext_and_tag_base64=document["ciphertext_and_tag_base64"][:20]))
  return variants


class ChildProcessInspector:
  """Polls /proc every 20 ms while its block runs and remembers the command line and the environment of every process below this one (the prover worker, the JavaScript driver)
  so that they can be searched afterwards: a secret passed in an argument or an environment variable would be visible there."""

  def __enter__(self):
    self.observations = {}
    self._stop_requested = threading.Event()
    self._poller = threading.Thread(target=self._poll, daemon=True)
    self._poller.start()
    return self

  def _poll(self):
    while not self._stop_requested.is_set():
      for process_id in list_all_descendant_process_ids(os.getpid()):
        if process_id not in self.observations:
          try:
            self.observations[process_id] = read_command_line_and_environment_octets_of_a_process(process_id)
          except OSError:
            continue
      self._stop_requested.wait(0.02)

  def __exit__(self, exception_type, exception, trace):
    self._stop_requested.set()
    self._poller.join(timeout=5)
    return False


OUTPUT_CALL_PATTERN_OF_THE_LIBRARY_SCAN = re.compile(r"\bprint\(|\blogging\b|console\.|process\.std(out|err)\.write|sys\.std(out|err)\.write|warnings\.warn")
RELATIVE_PATH_OF_THE_PROVER_WORKER_WHOSE_TWO_REPLIES_ARE_THE_ONLY_OUTPUT_OF_THE_LIBRARY_ITSELF = "python/airs_zero_knowledge_privacy_recipes/proving/node_worker/groth16_prover_worker_for_python.mjs"
RELATIVE_PATH_OF_THE_REFERENCE_SERVICE_PROGRAM_WHOSE_FOUR_REVIEWED_STATEMENTS_ARE_ALLOWED = "python/airs_zero_knowledge_privacy_recipes/reference_service/run_the_reference_service.py"
# The reference service (added in Phase 4, DECISIONS F48) is a stand-alone SERVER PROGRAM: its main() is run by an operator, nothing that an agent or a Relying Party embeds calls it, and it has to tell
# its operator that it is listening, that it stopped, that its command line was wrong, and the class and the places (never the message) of an unexpected error. These four statements were
# reviewed one by one: none can carry a secret (their texts are public URLs, a count, a class name, file names, line numbers and function names). They are matched by their exact TEXT, not by line number:
# changing one of them, or adding a fifth anywhere in the service, fails this scan until it is reviewed again. This gate was written before the service existed and its first full run after the
# service was added failed on exactly these lines (the final validation of milestone 2); the obligation "the library does not print" is kept for every other file, and what the service really writes
# to its standard output and error is searched for every kind of secret at run time by gate C4.6 check 8, with a scanner that is shown to find each kind when it is planted.
REVIEWED_OUTPUT_STATEMENTS_OF_THE_REFERENCE_SERVICE_PROGRAM = (
  'print(f"unexpected error {type(unexpected_problem).__name__} at {places}", file=sys.stderr, flush=True)',
  'print("the public base URL has no host name and no --audience was given", file=sys.stderr)',
  'print(f"LISTENING {service.listening_base_url} (public {arguments.public_base_url}); demonstration agents enrolled at this start: {service.number_of_demonstration_agents_enrolled_at_this_start}", flush=True)',
  'print("STOPPED", flush=True)',
)


def read_the_lines_of_every_library_source_file_by_relative_path():
  lines_by_relative_path = {}
  for pattern in ("python/**/*.py", "python/**/*.mjs", "recipes/**/*.py", "recipes/**/*.mjs", "javascript/src/**/*.mjs"):
    for path in sorted(PROJECT_ROOT.glob(pattern)):
      if "node_modules" in path.parts or "__pycache__" in path.parts:
        continue
      lines_by_relative_path[str(path.relative_to(PROJECT_ROOT))] = path.read_text(encoding="utf-8").splitlines()
  return lines_by_relative_path


def find_the_output_calls_of_the_library_and_those_of_them_that_are_not_allowed(lines_by_relative_path):
  """Returns (every match as 'path:line', the matches that are not allowed). Allowed: any match in the prover worker (the caller requires exactly two of them), and in the reference service
  program only a line whose stripped text is exactly one of the reviewed statements."""
  every_match = []
  matches_that_are_not_allowed = []
  for relative_path, lines in lines_by_relative_path.items():
    for line_number, line in enumerate(lines, start=1):
      if not OUTPUT_CALL_PATTERN_OF_THE_LIBRARY_SCAN.search(line):
        continue
      match = f"{relative_path}:{line_number}"
      every_match.append(match)
      is_the_prover_worker = relative_path == RELATIVE_PATH_OF_THE_PROVER_WORKER_WHOSE_TWO_REPLIES_ARE_THE_ONLY_OUTPUT_OF_THE_LIBRARY_ITSELF
      is_a_reviewed_statement_of_the_reference_service_program = (relative_path == RELATIVE_PATH_OF_THE_REFERENCE_SERVICE_PROGRAM_WHOSE_FOUR_REVIEWED_STATEMENTS_ARE_ALLOWED
                                                                  and line.strip() in REVIEWED_OUTPUT_STATEMENTS_OF_THE_REFERENCE_SERVICE_PROGRAM)
      if not (is_the_prover_worker or is_a_reviewed_statement_of_the_reference_service_program):
        matches_that_are_not_allowed.append(match)
  return every_match, matches_that_are_not_allowed


def test_rule_7_protect_the_secret(main_world, evidence):
  evidence_rule = {}
  start_time = time.time()
  list_name = "gate-sealing-list"
  vault_directory = SCRATCH_DIRECTORY / "vault_seal"
  key_path = SCRATCH_DIRECTORY / "keys" / "key_seal.hex"
  vault = PerListSecretVault(vault_directory, SoftwareKeyFileSealingBackend(key_path))
  secret = vault.get_or_create_secret_scalar_for_list(list_name)
  sealed_path = vault_directory / compute_sealed_file_name_for_list(list_name)

  # (a) what the sealed file and the objects look like
  sealed_bytes = sealed_path.read_bytes()
  require_no_secret_form_in(secret, sealed_bytes, "the sealed file")
  document = json.loads(sealed_bytes)
  require_that(sorted(document) == ["ciphertext_and_tag_base64", "format", "list_name", "nonce_base64", "sealing_backend"], "the sealed file has unexpected members", str(sorted(document)))
  require_that(stat.S_IMODE(sealed_path.stat().st_mode) == 0o600, "the sealed file is not owner-only", oct(sealed_path.stat().st_mode))
  require_that(stat.S_IMODE(key_path.stat().st_mode) == 0o600, "the key file is not owner-only", oct(key_path.stat().st_mode))
  require_that(stat.S_IMODE(vault_directory.stat().st_mode) == 0o700, "the vault directory is not owner-only", oct(vault_directory.stat().st_mode))
  key_forms_text = key_path.read_text().strip()
  for representation in (repr(vault), str(vault), repr(vault._sealing_backend) if hasattr(vault, "_sealing_backend") else ""):
    require_no_secret_form_in(secret, representation.encode("utf-8"), "a repr of the vault or its backend")
    require_that(key_forms_text not in representation, "a repr of the vault or its backend contains the key")
  print(f"      sealed file: members {sorted(document)}, no form of the secret in it ({len(forms_of_a_secret_scalar(secret))} forms searched), owner-only file, directory and key file; reprs hold neither secret nor key")

  # (b) every way of being wrong fails closed, in both languages, and leaves the file unchanged
  variants = make_variants_of_one_sealed_file(vault_directory, key_path, list_name)
  python_results = {}
  collected_error_texts = []
  for variant in variants:
    directory = variant["vault_directory"]
    files_before = {path.name: path.read_bytes() for path in directory.iterdir()}
    try:
      opened = PerListSecretVault(directory, SoftwareKeyFileSealingBackend(variant["key_file_path"])).get_or_create_secret_scalar_for_list(variant["list_name_to_open"])
      python_results[variant["variant_name"]] = ("opened", opened)
    except SealedSecretCannotBeOpened as problem:
      python_results[variant["variant_name"]] = ("refused", str(problem))
      collected_error_texts.append(str(problem))
      collected_error_texts.append("".join(traceback.format_exception(type(problem), problem, problem.__traceback__)))
    files_after = {path.name: path.read_bytes() for path in directory.iterdir()}
    require_that(files_before == files_after, f"Python changed or created files while handling the variant {variant['variant_name']!r}", f"({sorted(files_before)} -> {sorted(files_after)})")
  require_that(python_results["control unchanged"] == ("opened", secret), "the control variant did not open to the secret")
  for variant in variants[1:]:
    require_that(python_results[variant["variant_name"]][0] == "refused", f"Python opened the variant {variant['variant_name']!r}, which must fail closed",
                 str(python_results[variant["variant_name"]][0]))
  javascript_outcomes = run_javascript_vault_attempts([{"name": variant["variant_name"], "vault_directory": str(variant["vault_directory"]), "key_file_path": str(variant["key_file_path"]),
                                                        "list_names": [variant["list_name_to_open"]]} for variant in variants])
  expected_commitment = encode_field_element_as_wire_text(vault.get_commitment_for_list(list_name))
  require_that(javascript_outcomes["control unchanged"]["ok"] is True and javascript_outcomes["control unchanged"]["commitment_wire_texts"] == [expected_commitment],
               "JavaScript did not open the control variant to the same commitment", str(javascript_outcomes["control unchanged"]))
  for variant in variants[1:]:
    outcome = javascript_outcomes[variant["variant_name"]]
    require_that(outcome["ok"] is False and outcome["error_name"] == "SealedSecretCannotBeOpened", f"JavaScript did not fail closed on the variant {variant['variant_name']!r}",
                 str(outcome)[:300])
    collected_error_texts.append(outcome["message"])
  for variant in variants:
    names_now = sorted(path.name for path in variant["vault_directory"].iterdir())
    require_that(names_now == [variant["file_name"]], f"the file set of the variant {variant['variant_name']!r} changed after JavaScript tried it", str(names_now))
  for error_text in collected_error_texts:
    require_no_secret_form_in(secret, error_text.encode("utf-8"), "an error text of the vault")
    require_that(key_forms_text not in error_text, "an error text of the vault contains the key")
  print(f"      {len(variants) - 1} wrong variants (wrong key, changed ciphertext/nonce/list name/format/backend, files of another list, extra or missing member, truncated, too short): "
        "all refused by Python and JavaScript with SealedSecretCannotBeOpened, no file changed or created, no secret or key in any error text")
  # a key file that other users can read is refused
  readable_key_path = SCRATCH_DIRECTORY / "keys" / "key_world_readable.hex"
  readable_key_path.write_text("ab" * 32 + "\n")
  os.chmod(readable_key_path, 0o644)
  try:
    SoftwareKeyFileSealingBackend(readable_key_path)
  except SealedSecretCannotBeOpened:
    pass
  else:
    raise AssertionError("Python accepted a key file that other users can read")
  js_readable = run_javascript_vault_attempts([{"name": "readable key", "vault_directory": str(SCRATCH_DIRECTORY / "vault_readable"), "key_file_path": str(readable_key_path), "list_names": ["x"]}])
  require_that(js_readable["readable key"]["ok"] is False and js_readable["readable key"]["error_name"] == "SealedSecretCannotBeOpened", "JavaScript accepted a key file that other users can read",
               str(js_readable))
  print("      a key file readable by other users is refused by both languages")
  evidence_rule["variants_refused"] = len(variants) - 1

  # (c) the prover: error texts, worker arguments and environment, files written while proving
  prover_secret = main_world.secrets_by_position[13]
  options = {"secret_scalar": prover_secret, "published_list_text": main_world.published_list_text, "signed_root_record": main_world.signed_root_record,
             "trusted_publisher_public_keys_hexadecimal": [main_world.publisher_public_key_hexadecimal], "relying_party_origin": ORIGIN, "nickname_period": PERIOD,
             "challenge": helpers.make_fresh_challenge_wire_text(), "now_unix_seconds": NOW}
  with ChildProcessInspector() as inspector:
    presentation, _ = helpers.create_presentation_in_python(RECIPE_NAME, options)
    presentation_from_javascript, reply, _ = helpers.create_presentation_in_javascript(RECIPE_NAME, dict(options, challenge=helpers.make_fresh_challenge_wire_text()))
  require_that(presentation_from_javascript is not None, "the JavaScript prover refused a valid request", str(reply)[:300])
  require_no_secret_form_in(prover_secret, json.dumps(presentation).encode("utf-8"), "the Python presentation")
  require_no_secret_form_in(prover_secret, json.dumps(presentation_from_javascript).encode("utf-8"), "the JavaScript presentation")
  not_on_the_list_secret = 123456789123456789123456789123456789
  texts = []
  for refused_options in (dict(options, secret_scalar=not_on_the_list_secret), dict(options, secret_scalar=prover_secret, relying_party_origin="shop.example/path")):
    try:
      helpers.create_presentation_in_python(RECIPE_NAME, dict(refused_options, challenge=helpers.make_fresh_challenge_wire_text()))
    except PresentationCannotBeCreated as problem:
      texts.append(str(problem))
      texts.append(repr(problem))
      texts.append("".join(traceback.format_exception(type(problem), problem, problem.__traceback__)))
  require_that(len(texts) == 6, "the two refused prover calls did not both raise PresentationCannotBeCreated", str(len(texts)))
  js_replies = [helpers.create_presentation_in_javascript(RECIPE_NAME, dict(refused, challenge=helpers.make_fresh_challenge_wire_text()))[1]
                for refused in (dict(options, secret_scalar=not_on_the_list_secret), dict(options, secret_scalar=prover_secret, relying_party_origin="shop.example/path"))]
  for reply in js_replies:
    require_that(reply.get("ok") is False, "a refused JavaScript prover call did not fail", str(reply)[:200])
    texts.append(json.dumps(reply))
  for text in texts:
    require_no_secret_form_in(not_on_the_list_secret, text.encode("utf-8"), "an error text of a prover")
    require_no_secret_form_in(prover_secret, text.encode("utf-8"), "an error text of a prover")
  print("      six Python and two JavaScript prover error texts (message, repr, traceback, reply) hold no form of the secret")
  names_of_observed_programs = []
  for process_id, (command_line, environment) in inspector.observations.items():
    require_no_secret_form_in(prover_secret, command_line, f"the command line of process {process_id}")
    require_no_secret_form_in(prover_secret, environment, f"the environment of process {process_id}")
    names_of_observed_programs.append(command_line.replace(b"\0", b" ").decode("utf-8", "replace"))  # the FULL command line: the script name is far behind a long path
  shortened_names_for_messages = [name[-110:] for name in names_of_observed_programs]
  require_that(any("groth16_prover_worker_for_python.mjs" in name for name in names_of_observed_programs),
               "the Python prover's worker process was never observed (the check would prove nothing)", str(shortened_names_for_messages))
  require_that(any("node_recipe_driver_for_the_javascript_library_gates.mjs" in name for name in names_of_observed_programs),
               "the JavaScript prover's process was never observed (the check would prove nothing)", str(shortened_names_for_messages))
  print(f"      {len(inspector.observations)} child processes seen while proving (the Python prover's worker, the JavaScript prover): no form of the secret in their arguments or environment")
  excluded = {str(PROJECT_ROOT / "build" / "test_worlds"), str(SCRATCH_DIRECTORY), str(PROJECT_ROOT / "build" / "scratch_javascript_snippets")}
  directories_to_scan = [Path("/tmp"), Path("/dev/shm"), PROJECT_ROOT / "build"]
  modified_files = find_files_modified_since([directory for directory in directories_to_scan if directory.is_dir()], start_time, excluded)
  hits = names_of_files_containing_the_secret(prover_secret, modified_files) + names_of_files_containing_the_secret(not_on_the_list_secret, modified_files)
  require_that(not hits, "files written while proving contain a secret", str(hits))
  print(f"      {len(modified_files)} files written under /tmp, /dev/shm and build/ since the check began (proving in both languages): none holds the secret")
  evidence_rule["files_scanned_for_leaks"] = len(modified_files)

  # (d) the library has no logging or printing calls except the worker's two replies and the four reviewed statements of the reference service program
  lines_of_the_library_by_relative_path = read_the_lines_of_every_library_source_file_by_relative_path()
  matches, matches_that_are_not_allowed = find_the_output_calls_of_the_library_and_those_of_them_that_are_not_allowed(lines_of_the_library_by_relative_path)
  require_that(not matches_that_are_not_allowed, "the library writes output outside the prover worker's two replies and the four reviewed statements of the reference service program", str(matches_that_are_not_allowed))
  matches_in_the_prover_worker = [match for match in matches if match.split(":")[0] == RELATIVE_PATH_OF_THE_PROVER_WORKER_WHOSE_TWO_REPLIES_ARE_THE_ONLY_OUTPUT_OF_THE_LIBRARY_ITSELF]
  require_that(len(matches_in_the_prover_worker) == 2, "the prover worker does not have exactly two output calls (its two replies)", str(matches_in_the_prover_worker))
  texts_of_the_output_statements_found_in_the_reference_service_program = sorted(
    line.strip() for line in lines_of_the_library_by_relative_path[RELATIVE_PATH_OF_THE_REFERENCE_SERVICE_PROGRAM_WHOSE_FOUR_REVIEWED_STATEMENTS_ARE_ALLOWED] if OUTPUT_CALL_PATTERN_OF_THE_LIBRARY_SCAN.search(line))
  require_that(texts_of_the_output_statements_found_in_the_reference_service_program == sorted(REVIEWED_OUTPUT_STATEMENTS_OF_THE_REFERENCE_SERVICE_PROGRAM),
               "the output statements of the reference service program are not exactly the four reviewed ones (each once)", str(texts_of_the_output_statements_found_in_the_reference_service_program))
  print(f"      no logging or printing call in the library code; the only output calls are the prover worker's two replies and the four reviewed statements of the reference service's own program ({matches})")
  evidence_rule["output_calls_of_the_library"] = {"prover_worker_replies": len(matches_in_the_prover_worker), "reviewed_statements_of_the_reference_service_program": len(texts_of_the_output_statements_found_in_the_reference_service_program),
                                                  "all_matches": matches}
  return evidence_rule


def run_negative_controls_for_the_scanners(main_world):
  # a planted backend that "seals" by encoding the secret in base64 (no encryption) must be caught by the sealed-file scan
  class PlantedPlaintextBackend(SecretSealingBackend):
    @property
    def sealing_backend_identifier_text(self):
      return "planted-plaintext-v0"

    def seal_secret_octets_for_list(self, list_name, secret_octets):
      return {"nonce_base64": base64.b64encode(b"0" * 12).decode("ascii"), "ciphertext_and_tag_base64": base64.b64encode(bytes(secret_octets)).decode("ascii")}

    def unseal_secret_octets_for_list(self, list_name, backend_members):
      return base64.b64decode(backend_members["ciphertext_and_tag_base64"])

  planted_vault = PerListSecretVault(SCRATCH_DIRECTORY / "vault_planted", PlantedPlaintextBackend())
  planted_secret = planted_vault.get_or_create_secret_scalar_for_list("planted-list")
  planted_bytes = (SCRATCH_DIRECTORY / "vault_planted" / compute_sealed_file_name_for_list("planted-list")).read_bytes()
  require_that(names_of_secret_forms_found_in(planted_secret, planted_bytes) != [], "negative control failed: a planted plaintext backend was not caught by the scanner")
  try:
    require_no_secret_form_in(planted_secret, planted_bytes, "the planted sealed file")
  except AssertionError:
    print("      negative control: a planted backend that stores the secret in base64 is caught by the sealed-file scan")
  else:
    raise AssertionError("negative control failed: the scan accepted a planted plaintext backend")
  # a secret placed in an environment block, in a command line and in a file is found by the scanners
  secret = main_world.secrets_by_position[0]
  require_that(names_of_secret_forms_found_in(secret, b"A=1\0SECRET=" + str(secret).encode() + b"\0") != [], "negative control failed: the scanner missed a decimal secret in an environment block")
  require_that(names_of_secret_forms_found_in(secret, b"--key " + format(secret, "x").encode()) != [], "negative control failed: the scanner missed a hexadecimal secret in a command line")
  require_that(names_of_secret_forms_found_in(secret, b"xx" + secret.to_bytes(32, "big") + b"yy") != [], "negative control failed: the scanner missed raw secret octets")
  require_that(names_of_secret_forms_found_in(secret, b"nothing to see here") == [], "negative control failed: the scanner reports a secret in unrelated text")
  planted_file = SCRATCH_DIRECTORY / "planted_leak.tmp"
  planted_file.write_bytes(b"debug: secret=" + str(secret).encode())
  require_that(names_of_files_containing_the_secret(secret, [planted_file]) == [str(planted_file)], "negative control failed: the file scanner missed a planted leak")
  print("      negative controls: the scanners find a secret in an environment block, a command line, raw octets and a file, and stay silent on unrelated text")
  # a function with a scope parameter would be caught by the API scan
  def create_planted_presentation(secret_scalar, scope_text):
    return None
  require_that(any("scope" in name.lower() for name in inspect.signature(create_planted_presentation).parameters), "negative control failed: a planted scope parameter was not seen")
  print("      negative control: the parameter scan sees a planted 'scope_text' parameter")
  # the output scan of rule 7 (d): the real library is clean, and each planted output call is found
  real_lines = read_the_lines_of_every_library_source_file_by_relative_path()
  require_that(find_the_output_calls_of_the_library_and_those_of_them_that_are_not_allowed(real_lines)[1] == [], "negative control failed: the output scan reports the real library as having output calls that are not allowed")
  agent_file_path = sorted(path for path in real_lines if path.startswith("python/airs_zero_knowledge_privacy_recipes/agent/"))[0]
  javascript_file_path = sorted(path for path in real_lines if path.startswith("javascript/src/"))[0]
  service_program_path = RELATIVE_PATH_OF_THE_REFERENCE_SERVICE_PROGRAM_WHOSE_FOUR_REVIEWED_STATEMENTS_ARE_ALLOWED
  stopped_line_index = next(index for index, line in enumerate(real_lines[service_program_path]) if line.strip() == 'print("STOPPED", flush=True)')
  planted_variants = {
    "a print of a secret in the agent's Python code": {agent_file_path: real_lines[agent_file_path] + ["  print(secret_scalar)"]},
    "a console.log in the JavaScript library": {javascript_file_path: real_lines[javascript_file_path] + ["console.log(secret_scalar);"]},
    "a fifth print in the reference service program": {service_program_path: real_lines[service_program_path] + ["  print(arguments)"]},
    "a reviewed statement of the reference service program changed (it now prints a variable)": {
      service_program_path: real_lines[service_program_path][:stopped_line_index] + ['  print(f"STOPPED {arguments}", flush=True)'] + real_lines[service_program_path][stopped_line_index + 1:]},
    "a logging call in the reference service program": {service_program_path: real_lines[service_program_path] + ["  logging.info(arguments)"]},
  }
  for description, changed_files in planted_variants.items():
    planted_library = dict(real_lines)
    planted_library.update(changed_files)
    require_that(len(find_the_output_calls_of_the_library_and_those_of_them_that_are_not_allowed(planted_library)[1]) == 1, f"negative control failed: the output scan did not find exactly one unreviewed output call in: {description}")
  print(f"      negative controls: the output scan is clean on the real library and finds each of {len(planted_variants)} planted output calls (including a changed and a fifth statement of the reference service program)")


def main():
  check_count = 8
  evidence: Dict[str, Any] = {"written_by_gate": "gate_c2_5_the_seven_rules_each_with_its_named_test_and_the_agent_secret_vault"}
  shutil.rmtree(SCRATCH_DIRECTORY, ignore_errors=True)
  SCRATCH_DIRECTORY.mkdir(parents=True)
  main_world = world_builder.load_or_build_test_world("phase2_main", 100, LIST_NAME, 1, WORLD_ISSUED_AT)

  print_check_banner(1, check_count, "rule 1 the scope comes from the authenticated origin")
  evidence["rule_1"] = test_rule_1_scope_comes_from_the_authenticated_origin(main_world, evidence)
  print("      PASS")
  print_check_banner(2, check_count, "rule 2 a challenge is accepted once, recorded in the same step as the decision")
  evidence["rule_2"] = test_rule_2_a_challenge_is_accepted_once(main_world, evidence)
  print("      PASS")
  print_check_banner(3, check_count, "rule 3 there must be enough company (minimum list size)")
  evidence["rule_3"] = test_rule_3_there_must_be_enough_company(evidence)
  print("      PASS")
  print_check_banner(4, check_count, "rule 4 use the newest root, accept a short window")
  evidence["rule_4"] = test_rule_4_newest_root_and_short_window(main_world, evidence)
  print("      PASS")
  print_check_banner(5, check_count, "rule 5 one secret per list (the agent's vault)")
  evidence["rule_5"] = test_rule_5_one_secret_per_list(evidence)
  print("      PASS")
  print_check_banner(6, check_count, "rule 6 (the Relying Party's own behaviour): the library keeps only the challenge")
  evidence["rule_6"] = test_rule_6_the_library_keeps_only_the_challenge(main_world, evidence)
  print("      PASS")
  print_check_banner(7, check_count, "rule 7 protect the secret")
  evidence["rule_7"] = test_rule_7_protect_the_secret(main_world, evidence)
  print("      PASS")
  print_check_banner(8, check_count, "negative controls for the scanners")
  run_negative_controls_for_the_scanners(main_world)
  print("      PASS")

  artifact_path = toolchain.write_evidence_json("phase_c2_5_the_seven_rules", evidence)
  require_that(artifact_path.is_file() and artifact_path.stat().st_size > 0, f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE 2 SEVEN RULES (C2.5) CHECKS PASS ===")


if __name__ == "__main__":
  main()
