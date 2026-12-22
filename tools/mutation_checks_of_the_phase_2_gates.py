"""Meta-test of the Phase 2 gates: do they have teeth? (Methodology: a gate that has never been seen to fail is not yet evidence.)

Each mutation deliberately breaks ONE behaviour of a private copy of the library (or of a recipe module) and the first checks of a gate are run against that copy. The gate must
FAIL, and in the check that is named for that mutation. A mutation that survives means the gate cannot see that kind of defect, and the gate must be strengthened (never the
mutation weakened).

The copy WITHOUT any mutation (the baseline) must pass, otherwise a failure could come from the copy itself and would prove nothing.
The real project is never touched: python/, tools/, recipes/, javascript/, spec/, circuits/ and the one gate are REAL COPIES inside a fresh temporary directory (a mutation is refused unless
the file it changes lies inside that directory); every other top-level entry is a symlink to the project's own and is only read.
The copies are made from ONE frozen snapshot of those directories taken when the run starts (removed when the run ends), so the project may be edited while a long run is in progress
and the run still tests the project as it was at its start.
EXCEPTION, for a gate that compiles circuits (gate C4.0 runs tools/verify_circuit_parameters.py, which does): the circom2 compiler is WebAssembly under WASI, and a WASI program cannot open a file
that it reaches through a symbolic link that leads out of its working tree (found 2026-12-15: the baseline copy failed with "Could not open file" for every include). Such a gate is marked
`the_gate_compiles_circuits_so_the_copy_needs_a_compile_tree_without_links_out_of_it`; its copies then also hold REAL copies of node_modules/circomlib and a REAL, empty
build/circuits_for_parameter_verification (every other entry of node_modules/ and build/ stays a link: node and Python follow links without trouble). Each such copy therefore compiles for itself.

Usage:  .venv312/bin/python tools/mutation_checks_of_the_phase_2_gates.py --gate c2_6|c2_7 [--only NAME ...]
Writes evidence/phase_<gate>_gate_mutation_checks.json (only when every mutation of the gate was selected and all were caught as expected).
"""
from __future__ import annotations

import argparse
import atexit
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Set, Tuple

TOOLS_DIRECTORY = Path(__file__).resolve().parent
PROJECT_ROOT = TOOLS_DIRECTORY.parent
sys.path.insert(0, str(TOOLS_DIRECTORY))
import dev_toolchain as toolchain  # noqa: E402

LIBRARY = "python/airs_zero_knowledge_privacy_recipes/"
RESULT_LINE_PREFIX = "MUTATION_RUN_RESULT "
SECONDS_AFTER_WHICH_A_RUN_AGAINST_ONE_COPY_IS_CALLED_HUNG = 900

DRIVER_SOURCE_TEXT = '''
import importlib.util, json, sys
from pathlib import Path
gate_path, number_of_checks_to_run, scratch_directory = sys.argv[1], int(sys.argv[2]), Path(sys.argv[3])
spec = importlib.util.spec_from_file_location("gate_under_mutation", gate_path)
gate = importlib.util.module_from_spec(spec)
sys.modules["gate_under_mutation"] = gate  # the recipe of the importlib documentation: a gate with a `@dataclasses.dataclass` (postponed annotations) looks its own module up in sys.modules (found 2026-12-17 by the first run of the entries of gate C8.8: AttributeError 'NoneType' object has no attribute '__dict__')
spec.loader.exec_module(gate)
scratch_directory.mkdir(parents=True, exist_ok=True)
if hasattr(gate, "SCRATCH_DIRECTORY"):
  gate.SCRATCH_DIRECTORY = scratch_directory  # a run against a copy must not share scratch files with the real gate
evidence = {}
shared_material = gate.build_shared_material() if hasattr(gate, "build_shared_material") else None
for index, (description, check) in enumerate(gate.CHECKS[:number_of_checks_to_run], start=1):
  try:
    if shared_material is None:
      check(evidence)
    else:
      check(evidence, shared_material)
  except BaseException as problem:  # any failure of a check is the gate doing its job
    print()  # the result line must start a line: a mutant can leave a line unfinished (the helper's answer, written without a line end, to this standard output: found 2026-12-17)
    print("''' + RESULT_LINE_PREFIX + '''" + json.dumps({"failed_check": index, "error_type": type(problem).__name__, "message": str(problem)[:500]}))
    sys.exit(0)
print()  # the same
print("''' + RESULT_LINE_PREFIX + '''" + json.dumps({"failed_check": None}))
'''


class Mutation(NamedTuple):
  name: str
  what_real_defect_it_stands_for: str
  file_relative_to_the_project_root: str
  exact_old_text_that_appears_once: str
  new_text: str
  checks_in_which_the_gate_must_fail: Set[int]
  # (old text that appears once in the SAME file, new text) pairs applied after the first one: for a defect that is two coordinated changes (used by the phase 3 tool)
  additional_replacements_in_the_same_file: Tuple[Tuple[str, str], ...] = ()


class GateUnderMutationTesting(NamedTuple):
  gate_file_name: str
  number_of_checks_to_run_against_each_copy: int
  evidence_file_stem: str
  mutations: List[Mutation]
  the_gate_compiles_circuits_so_the_copy_needs_a_compile_tree_without_links_out_of_it: bool = False  # True for gate C4.0 only: see the paragraph EXCEPTION in this file's docstring
  # A gate whose own honest run is longer than the default (gate C6.8 makes three real P-256 proofs and takes about 16 minutes alone) needs a longer limit: with the default the baseline of
  # the first run of the entries of gate C6.8 was called "hung" at 900.1 s (2026-12-16 11:42Z) although it was only slow. The limit only protects against a gate that never ends; it never
  # makes a check easier to pass (every check of the gate must still pass in the baseline and the planted defect must still be caught in the named check).
  seconds_after_which_a_run_against_one_copy_of_this_gate_is_called_hung: int = SECONDS_AFTER_WHICH_A_RUN_AGAINST_ONE_COPY_IS_CALLED_HUNG
  # Added 2026-12-19 (DECISIONS F77). The provenance pages of parameters/ are written by tools/build_circuit_parameters.py FROM the receipts of gate C2.10 (evidence/phase_c2_10_ptau_chain_verification_receipts.json),
  # and a gate that compares a page with what the tool renders (C6.3 check 4, C8.6 check 5) reads that file through the copy's evidence/, which is empty on purpose (a gate must not read or write the results of
  # the real one): the baseline of such a gate then fails ("the page is not what the tool renders") although nothing is wrong. The files named here are REAL COPIES (never links, so that nothing can write into
  # the real file) of evidence files that are INPUTS of what the gate judges, made into the copy's evidence/ before the run. Empty for every gate that does not render a page.
  names_of_the_evidence_files_that_the_copy_holds_as_real_copies_because_the_gate_renders_a_provenance_page_from_them: Tuple[str, ...] = ()


MUTATIONS_OF_THE_LIST_PUBLISHER_GATE_C2_6: List[Mutation] = [
  Mutation(
    "request_signature_never_verified", "a publisher that trusts a bearer token without checking the proof-of-possession signature of the request",
    LIBRARY + "publisher/enrollment_request_authentication.py",
    "    vendored_request_signature_profile.verify_request(method, absolute_target_uri, headers, bytes(body_octets), credential.confirmation_jwk, record_signature_nonce_and_report_if_already_seen,\n"
    "                                                      now=now_unix_seconds)\n",
    "    pass  # MUTATION\n", {4}),
  Mutation(
    "request_replay_not_detected", "a nonce table that never reports a repeat, so a captured request can be replayed",
    LIBRARY + "publisher/list_publisher_core.py",
    "      except sqlite3.IntegrityError:\n        return True\n      return False\n",
    "      except sqlite3.IntegrityError:\n        return False  # MUTATION\n      return False\n", {4}),
  Mutation(
    "target_uri_taken_from_the_host_header", "signature checked against whatever Host the caller sends instead of the configured public URL",
    LIBRARY + "publisher/list_publisher_wsgi_application.py",
    '    absolute_target_uri = self._public_base_url + environ.get("PATH_INFO", "")\n',
    '    absolute_target_uri = "http://" + environ.get("HTTP_HOST", "") + environ.get("PATH_INFO", "")  # MUTATION\n', {4}),
  Mutation(
    "tier_of_the_binding_ignored", "any authenticated agent qualifies for any list (claim inflation, virtual agents on sovereign-only lists)",
    LIBRARY + "publisher/list_publisher_core.py",
    "      if credential.trust_tier not in definition.qualifying_trust_tiers:\n",
    "      if False:  # MUTATION\n", {2}),
  Mutation(
    "identifier_may_enroll_twice", "no check that an identifier already has a live entry (the unique index then fails with an internal error instead of a refusal)",
    LIBRARY + "publisher/list_publisher_core.py",
    '      if connection.execute("SELECT 1 FROM entries WHERE list_name = ? AND canonical_identifier = ? AND removed_in_version IS NULL",\n'
    "                            (list_name, credential.canonical_identifier)).fetchone() is not None:\n"
    '        raise EnrollmentRefused("identifier_already_has_an_entry", "this identifier already has an entry on this list")\n',
    "      pass  # MUTATION\n", {3}),
  Mutation(
    "write_transactions_not_immediate", "check-then-act without taking the database write lock first: two processes can both pass the checks",
    LIBRARY + "publisher/list_publisher_core.py",
    '      connection.execute("BEGIN IMMEDIATE")\n',
    '      connection.execute("BEGIN")  # MUTATION\n', {3}),
  Mutation(
    "token_audience_not_checked", "a token issued for another service is accepted (token passed on / confused deputy)",
    LIBRARY + "publisher/agent_credential_validation.py",
    "  if not (isinstance(accepted_audiences, list) and all(isinstance(item, str) for item in accepted_audiences) and expected_audience in accepted_audiences):\n",
    "  if False:  # MUTATION\n", {5}),
  Mutation(
    "token_expiry_not_checked", "an expired token is accepted",
    LIBRARY + "publisher/agent_credential_validation.py",
    "  if now_unix_seconds - allowed_clock_skew_in_seconds >= expires_at:\n",
    "  if False:  # MUTATION\n", {5}),
  Mutation(
    "log_chain_always_restarts_from_the_empty_hash", "a public log whose entries do not commit to the entry before them (history can be rewritten unnoticed)",
    LIBRARY + "publisher/list_publisher_core.py",
    '    previous_hash = EMPTY_LOG_HASH_HEXADECIMAL if last is None else last["entry_hash"]\n',
    "    previous_hash = EMPTY_LOG_HASH_HEXADECIMAL  # MUTATION\n", {7}),
  Mutation(
    "removed_entries_stay_live_when_a_version_is_rebuilt", "versions rebuilt from the private table ignore removals, so the list file no longer matches the signed root",
    LIBRARY + "publisher/list_publisher_core.py",
    '      is_live = row["removed_in_version"] is None or row["removed_in_version"] > list_version\n',
    "      is_live = True  # MUTATION\n", {8, 10}),
  Mutation(
    "old_versions_are_served_as_the_current_version", "the published list of an old version is answered with the current list",
    LIBRARY + "publisher/list_publisher_core.py",
    '      requested_version = row["current_version"] if list_version is None else list_version\n',
    '      requested_version = row["current_version"]  # MUTATION\n', {1}),
  Mutation(
    "tier_lookups_run_while_the_write_lock_is_held", "a slow or re-entrant authority lookup inside the write lock (stalls every join; deadlocks when the lookup writes)",
    LIBRARY + "publisher/list_publisher_core.py",
    "    identifiers_to_remove = [identifier for identifier in identifiers_with_a_live_entry\n"
    "                             if current_trust_tier_of_identifier_or_none_when_not_operational(identifier) not in definition.qualifying_trust_tiers]\n",
    "    with self._write_lock:  # MUTATION\n"
    "      identifiers_to_remove = [identifier for identifier in identifiers_with_a_live_entry\n"
    "                               if current_trust_tier_of_identifier_or_none_when_not_operational(identifier) not in definition.qualifying_trust_tiers]\n", {10}),
  Mutation(
    "internal_error_answer_shows_the_exception_text", "an unexpected failure shows its own text to the caller (can carry private details)",
    LIBRARY + "publisher/list_publisher_wsgi_application.py",
    '      return self._error_answer(start_response, 500, "internal_error", "the publisher could not handle the request")\n',
    '      return self._error_answer(start_response, 500, "internal_error", "the publisher could not handle the request: " + str(unexpected_problem))  # MUTATION\n', {9}),
  Mutation(
    "client_accepts_a_signed_record_of_another_list", "a client that does not check which list a validly signed record is about (a record of an easy list passed off for a strict one)",
    LIBRARY + "clients/list_publisher_http_client.py",
    '    if record.get("list_name") != expected_list_name:\n      raise ListPublisherAnswerNotTrusted("a signed root record names another list than the one asked for")\n',
    "    pass  # MUTATION\n", {11}),
  Mutation(
    "client_does_not_verify_the_publisher_signature", "a client that believes any record, whoever signed it",
    LIBRARY + "clients/list_publisher_http_client.py",
    "    try:\n      verify_signed_root_record_against_trusted_publisher_keys(record, self._trusted_publisher_public_keys_hexadecimal)\n"
    "    except SignedRootRecordError as problem:\n      raise ListPublisherAnswerNotTrusted(f\"a signed root record does not verify against the trusted publisher keys: {problem}\") from None\n",
    "    pass  # MUTATION\n", {11}),
  Mutation(
    "list_roots_cache_reports_a_failure_for_ever", "a roots cache that still reports the failure of an earlier refresh after a later refresh has worked (added after gate C4.3 found it in the marks cache)",
    LIBRARY + "clients/list_publisher_http_client.py",
    "    self.last_refresh_failure_text = None  # the publisher answered and every record was trusted: an earlier failure no longer describes this cache (gate C2.6 check 11 asserts it)\n",
    "    pass  # MUTATION\n", {11}),
]

R3_RECIPE_FILE = "recipes/r3-one-participation-per-hardware-unit/python/one_participation_per_hardware_unit.py"
CORE_PRESENTATIONS_FILE = LIBRARY + "presentations/list_membership_presentations.py"

MUTATIONS_OF_THE_R2_AND_R3_GATE_C2_7: List[Mutation] = [
  Mutation(
    "second_participation_of_a_unit_is_accepted", "the verifier records the participation but ignores the answer, so a unit can take part again and again",
    R3_RECIPE_FILE,
    "  if not registry.try_to_record_this_participation_exactly_once(scope_text, verified.nickname_wire_text):\n"
    '    return OneParticipationVerificationResult(False, "participation_already_recorded", None)\n',
    "  registry.try_to_record_this_participation_exactly_once(scope_text, verified.nickname_wire_text)  # MUTATION: the answer is ignored\n", {5}),
  Mutation(
    "challenge_is_spent_before_the_proof_is_checked", "an attacker can burn someone else's challenge (and a failed attempt leaves a trace) by sending a damaged proof first",
    CORE_PRESENTATIONS_FILE,
    "  reject_unless_groth16_proof_verifies(\n"
    "    get_default_groth16_verification_engine() if groth16_verification_engine is None else groth16_verification_engine, load_bundled_verification_key(recipe_definition), proof,\n"
    "    build_public_signal_decimal_texts_in_circuit_order(recipe_definition, public_values))\n"
    "  registry = DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS if challenge_registry is None else challenge_registry  # `is None`: an empty custom registry is still the caller's registry\n"
    "  if not registry.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)):\n"
    '    raise PresentationRejectedWithReasonCode("challenge_already_used")\n',
    "  registry = DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS if challenge_registry is None else challenge_registry  # MUTATION: the challenge is spent first\n"
    "  if not registry.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)):\n"
    '    raise PresentationRejectedWithReasonCode("challenge_already_used")\n'
    "  reject_unless_groth16_proof_verifies(\n"
    "    get_default_groth16_verification_engine() if groth16_verification_engine is None else groth16_verification_engine, load_bundled_verification_key(recipe_definition), proof,\n"
    "    build_public_signal_decimal_texts_in_circuit_order(recipe_definition, public_values))\n", {5}),
  Mutation(
    "falsy_caller_registry_replaced_by_the_default", "the defect found while writing the gate: `registry or DEFAULT` ignores a caller's registry that is falsy while empty",
    CORE_PRESENTATIONS_FILE,
    "  registry = DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS if challenge_registry is None else challenge_registry  # `is None`: an empty custom registry is still the caller's registry\n",
    "  registry = challenge_registry or DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS  # MUTATION\n", {9}),
  Mutation(
    "scope_in_the_presentation_not_compared_with_the_verifiers_own", "a presentation made for another campaign or origin is not recognised as such (it is refused later for a different reason or accepted)",
    LIBRARY + "presentations/list_membership_presentations.py",
    '  if has_scope and presentation["scope"] != expected_scope_text:\n    raise PresentationRejectedWithReasonCode("scope_mismatch")\n',
    "  pass  # MUTATION\n", {5}),
  Mutation(
    "replayed_challenge_is_not_refused", "the verifier records the challenge but ignores the answer, so an accepted presentation can be replayed",
    CORE_PRESENTATIONS_FILE,
    '    raise PresentationRejectedWithReasonCode("challenge_already_used")\n  return VerifiedListMembershipPresentation(',
    '    pass  # MUTATION\n  return VerifiedListMembershipPresentation(', {4}),
  Mutation(
    "r2_list_member_shows_the_entry", "an R2 presentation whose `list` member is replaced by a value derived from the secret (the entry)",
    CORE_PRESENTATIONS_FILE,
    '  presentation: Dict[str, Any] = {"format": PRESENTATION_FORMAT_TEXT, "recipe": recipe_definition.recipe_name, "list": trusted_root.list_name,\n',
    '  presentation: Dict[str, Any] = {"format": PRESENTATION_FORMAT_TEXT, "recipe": recipe_definition.recipe_name, "list": encode_field_element_as_wire_text(entry) if not has_scope else trusted_root.list_name,  # MUTATION\n', {1}),
]

COMMON_VERIFICATION_STEPS_FILE = LIBRARY + "presentations/common_presentation_verification_steps.py"
JAVASCRIPT_COMMON_VERIFICATION_STEPS_FILE = "javascript/src/presentations/common_presentation_verification_steps.mjs"
JAVASCRIPT_PRESENTATIONS_FILE = "javascript/src/presentations/list_membership_presentations.mjs"

MUTATIONS_OF_THE_DEPTH_PINNING_GATE_C2_9: List[Mutation] = [
  Mutation(
    "python_verifier_does_not_compare_the_depth", "a signed record that says another tree depth is used for the depth-20 circuits",
    COMMON_VERIFICATION_STEPS_FILE,
    '  if any(item.tree_depth != expected_tree_depth for item in newest_matching_roots):\n    raise PresentationRejectedWithReasonCode("root_depth_mismatch")\n',
    "  pass  # MUTATION\n", {2}),
  Mutation(
    "javascript_verifier_does_not_compare_the_depth", "the same defect in the JavaScript verifier only (the languages then disagree)",
    JAVASCRIPT_COMMON_VERIFICATION_STEPS_FILE,
    '  if (newest_matching_roots.some((item) => item.tree_depth !== expected_tree_depth)) { throw new PresentationRejectedWithReasonCode("root_depth_mismatch"); }\n',
    "  // MUTATION: no depth comparison\n", {2}),
  Mutation(
    "python_verifier_judges_the_size_before_the_depth", "the list size is reported before the depth, so a record that is wrong in both ways is described by the less important reason",
    COMMON_VERIFICATION_STEPS_FILE,
    '  if any(item.tree_depth != expected_tree_depth for item in newest_matching_roots):\n    raise PresentationRejectedWithReasonCode("root_depth_mismatch")\n'
    "  if newest_matching_root.entry_count < minimum_list_size:\n    raise PresentationRejectedWithReasonCode(\"list_too_small\")\n",
    "  if newest_matching_root.entry_count < minimum_list_size:\n    raise PresentationRejectedWithReasonCode(\"list_too_small\")  # MUTATION: before the depth\n"
    '  if any(item.tree_depth != expected_tree_depth for item in newest_matching_roots):\n    raise PresentationRejectedWithReasonCode("root_depth_mismatch")\n', {2}),
  Mutation(
    "python_verifier_uses_the_first_record_of_the_newest_time", "the defect that gate C2.9 itself found: of two records of the same newest time the first one met decides, so the outcome depends on the order of the trusted set",
    COMMON_VERIFICATION_STEPS_FILE,
    "  newest_matching_root = min(newest_matching_roots, key=lambda item: (item.entry_count, item.list_version, item.publisher_public_key_hexadecimal))\n",
    "  newest_matching_root = newest_matching_roots[0]  # MUTATION: the first one met\n", {4}),
  Mutation(
    "python_verifier_takes_the_oldest_record_instead_of_the_newest", "an old record (for example one with another depth) overrides the newest one",
    COMMON_VERIFICATION_STEPS_FILE,
    "  newest_issued_at = max(item.issued_at for item in matching_roots)\n",
    "  newest_issued_at = min(item.issued_at for item in matching_roots)  # MUTATION\n", {4}),
  Mutation(
    "python_prover_does_not_compare_the_depth", "an agent builds a 20-step path against a record that says another depth",
    CORE_PRESENTATIONS_FILE,
    '  if trusted_root.tree_depth != recipe_definition.tree_depth:\n    raise PresentationCannotBeCreated("root_depth_mismatch", "the signed root record is for a tree of a different depth than this recipe\'s circuit")\n',
    "  pass  # MUTATION\n", {5}),
  Mutation(
    "javascript_prover_does_not_compare_the_depth", "the same defect in the JavaScript prover only",
    JAVASCRIPT_PRESENTATIONS_FILE,
    '  if (trusted_root.tree_depth !== recipe_definition.tree_depth) { throw new PresentationCannotBeCreated("root_depth_mismatch", "the signed root record is for a tree of a different depth than this recipe\'s circuit"); }\n',
    "  // MUTATION: no depth comparison\n", {5}),
]

GATES: Dict[str, GateUnderMutationTesting] = {
  "c2_6": GateUnderMutationTesting("gate_c2_6_the_list_publisher_enrollment_roots_log_removal_and_the_end_to_end_flow.py", 12, "phase_c2_6_gate_mutation_checks", MUTATIONS_OF_THE_LIST_PUBLISHER_GATE_C2_6),
  "c2_7": GateUnderMutationTesting("gate_c2_7_r2_shows_no_nickname_and_r3_admits_one_participation_per_unit_and_campaign.py", 9, "phase_c2_7_gate_mutation_checks", MUTATIONS_OF_THE_R2_AND_R3_GATE_C2_7),
  "c2_9": GateUnderMutationTesting("gate_c2_9_depth_pinning_in_the_verifiers_and_the_provers_of_both_languages.py", 6, "phase_c2_9_gate_mutation_checks", MUTATIONS_OF_THE_DEPTH_PINNING_GATE_C2_9),
}


# The directories that every private copy holds as REAL copies (a mutation changes a file in one of them); every other top-level entry of the project is a symlink to the real one.
NAMES_OF_THE_DIRECTORIES_THAT_EVERY_COPY_HOLDS_AS_REAL_COPIES = ("python", "tools", "recipes", "javascript", "spec", "circuits")

# The subdirectories of evidence/ that hold FROZEN INPUTS of a gate (not results of one): linked, read only, into the otherwise empty evidence/ of every copy.
NAMES_OF_THE_EVIDENCE_SUBDIRECTORIES_THAT_ARE_FROZEN_INPUTS_OF_GATES = ("level_b_hardware_key_records", "level_b_identity_signer_records")

# The evidence FILES that tools/build_circuit_parameters.py renders the provenance pages of parameters/ from (DECISIONS F77; see the last field of GateUnderMutationTesting): a gate that compares a page with what that
# tool renders (C6.3 check 4, C8.6 check 5) gets them as REAL copies in the copy's evidence/.
NAMES_OF_THE_EVIDENCE_FILES_THAT_THE_PROVENANCE_PAGES_ARE_RENDERED_FROM = ("phase_c2_10_ptau_chain_verification_receipts.json",)

# Where the private copies of a run are made FROM. It is the project itself until main() has taken ONE frozen snapshot at the start of the run: from then on the copies of every
# mutation (and the baseline) come from that snapshot, so that the project can be worked on (library, tools, spec, the gate) while a run of 30 minutes or more is in progress, and the run
# still tests exactly the project as it was when the run began. (Entries that are only symlinked -- parameters, node_modules, evidence -- are not part of the snapshot. circuits/ became a real
# copy on 2026-12-15, when gate C4.0 needed to compile in a copy: the compiler cannot read through a link; it is small, and a change to a circuit now makes mutation evidence stale, as it should.)
SOURCE_ROOT_OF_THE_COPIES_OF_THIS_RUN = PROJECT_ROOT


def take_one_frozen_snapshot_of_the_project_for_this_run(gate_file_name: str) -> Path:
  snapshot_root = Path(tempfile.mkdtemp(prefix="airs_zkpr_gate_mutation_snapshot_"))
  ignore_bytecode = shutil.ignore_patterns("__pycache__", "*.pyc")
  for real_copy_name in NAMES_OF_THE_DIRECTORIES_THAT_EVERY_COPY_HOLDS_AS_REAL_COPIES:
    shutil.copytree(PROJECT_ROOT / real_copy_name, snapshot_root / real_copy_name, ignore=ignore_bytecode)
  (snapshot_root / "gates").mkdir()
  shutil.copy2(PROJECT_ROOT / "gates" / gate_file_name, snapshot_root / "gates" / gate_file_name)
  return snapshot_root


def compute_the_sha256_of_every_file_of_the_frozen_snapshot_by_relative_path(snapshot_root: Path) -> Dict[str, str]:
  """Written into the evidence of a complete run: the evidence describes exactly these files. tools/report_which_mutation_evidence_still_describes_the_current_files.py compares them
  with the project's files later (an edit made after a run started is not covered by that run, and nothing else records which edits those were)."""
  return {path.relative_to(snapshot_root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(snapshot_root.rglob("*")) if path.is_file()}


def make_the_compile_tree_of_a_copy_free_of_links_that_lead_out_of_it(copy_root: Path) -> None:
  """For a gate that compiles circuits (see the EXCEPTION paragraph of the docstring): node_modules/ becomes a real directory that holds a REAL copy of circomlib (about 4 MB; the circuits
  include it) and links to every other entry, and build/ becomes a real directory that holds a REAL, EMPTY circuits_for_parameter_verification (the compiler's outputs of this copy) and
  links to every other entry (the artifacts that the gates only read, and the folders of the logs). Both were links to the project's own directories until now."""
  for name_of_the_entry_that_was_a_link in ("node_modules", "build"):
    (copy_root / name_of_the_entry_that_was_a_link).unlink()
    (copy_root / name_of_the_entry_that_was_a_link).mkdir()
  for entry in (PROJECT_ROOT / "node_modules").iterdir():
    if entry.name == "circomlib":
      shutil.copytree(entry, copy_root / "node_modules" / "circomlib")
    else:
      os.symlink(entry, copy_root / "node_modules" / entry.name)
  for entry in (PROJECT_ROOT / "build").iterdir():
    if entry.name != "circuits_for_parameter_verification":
      os.symlink(entry, copy_root / "build" / entry.name)
  (copy_root / "build" / "circuits_for_parameter_verification").mkdir()


def copy_the_parts_of_the_project_that_a_run_needs_into_a_fresh_directory(
    gate_file_name: str, the_copy_needs_a_compile_tree_without_links_out_of_it: bool = False, names_of_the_evidence_files_to_copy_as_real_copies: Tuple[str, ...] = ()) -> Path:
  copy_root = Path(tempfile.mkdtemp(prefix="airs_zkpr_gate_mutation_"))
  ignore_bytecode = shutil.ignore_patterns("__pycache__", "*.pyc")
  for real_copy_name in NAMES_OF_THE_DIRECTORIES_THAT_EVERY_COPY_HOLDS_AS_REAL_COPIES:
    shutil.copytree(SOURCE_ROOT_OF_THE_COPIES_OF_THIS_RUN / real_copy_name, copy_root / real_copy_name, ignore=ignore_bytecode)
  (copy_root / "gates").mkdir()
  shutil.copy2(SOURCE_ROOT_OF_THE_COPIES_OF_THIS_RUN / "gates" / gate_file_name, copy_root / "gates" / gate_file_name)
  (copy_root / "evidence").mkdir()
  # evidence/ of a copy is empty so that a gate cannot write into (or read the results of) the real one; the subdirectories below are not results but FROZEN INPUTS of a gate (records made once with a
  # real device, gates C6.7 and C6.9), so they are linked in, read only, like parameters/ and vectors/ (they are not part of the frozen snapshot, so an edit of one is not detected by the report tool)
  for name_of_an_evidence_subdirectory_that_is_an_input_of_a_gate in NAMES_OF_THE_EVIDENCE_SUBDIRECTORIES_THAT_ARE_FROZEN_INPUTS_OF_GATES:
    if (PROJECT_ROOT / "evidence" / name_of_an_evidence_subdirectory_that_is_an_input_of_a_gate).is_dir():
      os.symlink(PROJECT_ROOT / "evidence" / name_of_an_evidence_subdirectory_that_is_an_input_of_a_gate, copy_root / "evidence" / name_of_an_evidence_subdirectory_that_is_an_input_of_a_gate)
  for name_of_an_evidence_file_to_copy in names_of_the_evidence_files_to_copy_as_real_copies:  # see the field of GateUnderMutationTesting that names them (a real copy, never a link: nothing can write into the real file)
    path_of_the_real_evidence_file_that_the_copy_holds_a_real_copy_of = PROJECT_ROOT / "evidence" / name_of_an_evidence_file_to_copy
    if not path_of_the_real_evidence_file_that_the_copy_holds_a_real_copy_of.is_file():
      raise SystemExit(f"the gate needs the evidence file {name_of_an_evidence_file_to_copy} in every copy, and {path_of_the_real_evidence_file_that_the_copy_holds_a_real_copy_of} does not exist")
    shutil.copy2(path_of_the_real_evidence_file_that_the_copy_holds_a_real_copy_of, copy_root / "evidence" / name_of_an_evidence_file_to_copy)
  for entry in PROJECT_ROOT.iterdir():
    if entry.name in NAMES_OF_THE_DIRECTORIES_THAT_EVERY_COPY_HOLDS_AS_REAL_COPIES + ("gates", "evidence", ".git") or entry.name.startswith(".venv"):
      continue
    os.symlink(entry, copy_root / entry.name)
  if the_copy_needs_a_compile_tree_without_links_out_of_it:
    make_the_compile_tree_of_a_copy_free_of_links_that_lead_out_of_it(copy_root)
  (copy_root / "driver_that_runs_the_first_checks_of_a_gate.py").write_text(DRIVER_SOURCE_TEXT, encoding="utf-8")
  return copy_root


def run_the_checks_against_a_copy_and_report(copy_root: Path, gate: GateUnderMutationTesting) -> Dict[str, Any]:
  environment = dict(os.environ)
  environment.pop("PYTHONPATH", None)
  environment["PYTHONDONTWRITEBYTECODE"] = "1"
  started = time.monotonic()
  # start_new_session=True: the driver leads a process group of its own, so that a run that is called hung can be ended WITH everything it started. Found 2026-12-17: `subprocess.run(timeout=...)` kills
  # only the driver; the Node session server that the driver had started kept running at 100 % of a processor for 2 h 10 min (its working folder had been deleted long before) after a mutant that
  # loops without end in JavaScript was called hung.
  driver_process = subprocess.Popen([sys.executable, "-u", str(copy_root / "driver_that_runs_the_first_checks_of_a_gate.py"), str(copy_root / "gates" / gate.gate_file_name),
                                     str(gate.number_of_checks_to_run_against_each_copy), str(copy_root / "scratch_of_the_mutation_run")],
                                    cwd=str(copy_root), env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                    # errors="replace": a MUTANT can make the gate's output hold octets that are not UTF-8 (found 2026-12-17 by the first run of the mutants of gate C6.9: the mutant that left the output of a
                                    # helper unread sent the helper's invalid octets to the driver's own standard output, and the strict decoding aborted the whole entry after 32 of 80 mutants). The driver's result
                                    # line is plain ASCII JSON, so replacing an undecodable octet in the rest of the text changes no verdict.
                                    errors="replace", start_new_session=True)
  try:
    standard_output_text, standard_error_text = driver_process.communicate(timeout=gate.seconds_after_which_a_run_against_one_copy_of_this_gate_is_called_hung)
  except subprocess.TimeoutExpired:
    try:
      os.killpg(driver_process.pid, signal.SIGKILL)
    except ProcessLookupError:
      pass
    driver_process.communicate()
    return {"outcome": "hung", "seconds": round(time.monotonic() - started, 1)}
  result_lines = [line for line in standard_output_text.splitlines() if line.startswith(RESULT_LINE_PREFIX)]
  if len(result_lines) != 1:
    return {"outcome": "could_not_run", "seconds": round(time.monotonic() - started, 1), "standard_error_tail": standard_error_text[-1500:], "standard_output_tail": standard_output_text[-800:]}
  report = json.loads(result_lines[0][len(RESULT_LINE_PREFIX):])
  report["outcome"] = "all_checks_passed" if report["failed_check"] is None else "a_check_failed"
  report["seconds"] = round(time.monotonic() - started, 1)
  return report


def apply_the_mutation_to_a_copy(copy_root: Path, mutation: Mutation) -> None:
  target_path = copy_root / mutation.file_relative_to_the_project_root
  resolved_target = target_path.resolve()
  if copy_root.resolve() not in resolved_target.parents:
    raise SystemExit(f"mutation {mutation.name}: REFUSED -- {target_path} resolves to {resolved_target}, which lies outside the private copy; the real project must never be changed")
  mutated_text = target_path.read_text(encoding="utf-8")
  for old_text, new_text in ((mutation.exact_old_text_that_appears_once, mutation.new_text), *mutation.additional_replacements_in_the_same_file):
    occurrences = mutated_text.count(old_text)
    if occurrences != 1:
      raise SystemExit(f"mutation {mutation.name}: the text to replace appears {occurrences} times in {target_path.name} (the code changed? update the mutation); it must appear exactly once")
    mutated_text = mutated_text.replace(old_text, new_text, 1)
  target_path.write_text(mutated_text, encoding="utf-8")


def main() -> None:
  parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  parser.add_argument("--gate", required=True, choices=sorted(GATES.keys()))
  parser.add_argument("--only", nargs="*", default=None, help="names of the mutations to run (default: all)")
  arguments = parser.parse_args()
  gate = GATES[arguments.gate]
  # one frozen snapshot of the project for the whole run (see SOURCE_ROOT_OF_THE_COPIES_OF_THIS_RUN); removed when the run ends, however it ends
  global SOURCE_ROOT_OF_THE_COPIES_OF_THIS_RUN
  frozen_snapshot_root = take_one_frozen_snapshot_of_the_project_for_this_run(gate.gate_file_name)
  atexit.register(shutil.rmtree, frozen_snapshot_root, True)
  SOURCE_ROOT_OF_THE_COPIES_OF_THIS_RUN = frozen_snapshot_root
  selected = [mutation for mutation in gate.mutations if arguments.only is None or mutation.name in arguments.only]
  if arguments.only is not None and len(selected) != len(set(arguments.only)):
    raise SystemExit("unknown mutation name(s) in --only: " + ", ".join(sorted(set(arguments.only) - {mutation.name for mutation in gate.mutations})))
  # the tool that was started (this file, or tools/mutation_checks_of_the_phase_3_gates.py which reuses these functions)
  evidence: Dict[str, Any] = {"written_by": Path(sys.argv[0]).stem, "gate": gate.gate_file_name, "checks_run_against_each_copy": gate.number_of_checks_to_run_against_each_copy, "mutations": [],
                              "frozen_snapshot_sha256_by_relative_path": compute_the_sha256_of_every_file_of_the_frozen_snapshot_by_relative_path(frozen_snapshot_root)}
  problems: List[str] = []

  print(f"BASELINE: the unmutated copy must pass checks 1-{gate.number_of_checks_to_run_against_each_copy} of {gate.gate_file_name} ...", flush=True)
  baseline_root = copy_the_parts_of_the_project_that_a_run_needs_into_a_fresh_directory(
    gate.gate_file_name, gate.the_gate_compiles_circuits_so_the_copy_needs_a_compile_tree_without_links_out_of_it,
    gate.names_of_the_evidence_files_that_the_copy_holds_as_real_copies_because_the_gate_renders_a_provenance_page_from_them)
  try:
    baseline = run_the_checks_against_a_copy_and_report(baseline_root, gate)
  finally:
    shutil.rmtree(baseline_root, ignore_errors=True)
  evidence["baseline"] = baseline
  print(f"  baseline: {baseline['outcome']} in {baseline['seconds']} s", flush=True)
  if baseline["outcome"] != "all_checks_passed":
    print(json.dumps(baseline, indent=2))
    raise SystemExit("the baseline copy does not pass: a failure of a mutant would prove nothing; fix this first")

  for mutation in selected:
    copy_root = copy_the_parts_of_the_project_that_a_run_needs_into_a_fresh_directory(
      gate.gate_file_name, gate.the_gate_compiles_circuits_so_the_copy_needs_a_compile_tree_without_links_out_of_it,
      gate.names_of_the_evidence_files_that_the_copy_holds_as_real_copies_because_the_gate_renders_a_provenance_page_from_them)
    try:
      apply_the_mutation_to_a_copy(copy_root, mutation)
      report = run_the_checks_against_a_copy_and_report(copy_root, gate)
    finally:
      shutil.rmtree(copy_root, ignore_errors=True)
    if report["outcome"] == "a_check_failed" and report["failed_check"] in mutation.checks_in_which_the_gate_must_fail:
      verdict = "CAUGHT"
    elif report["outcome"] == "a_check_failed":
      verdict = f"CAUGHT_BUT_IN_AN_UNEXPECTED_CHECK ({report['failed_check']}; expected {sorted(mutation.checks_in_which_the_gate_must_fail)})"
      problems.append(f"{mutation.name}: failed in check {report['failed_check']} but the expectation was {sorted(mutation.checks_in_which_the_gate_must_fail)}: {report['message'][:200]}")
    elif report["outcome"] == "all_checks_passed":
      verdict = "SURVIVED (the gate cannot see this defect)"
      problems.append(f"{mutation.name}: SURVIVED -- every check passed against the broken copy")
    else:
      verdict = f"NOT_CLEAN ({report['outcome']})"
      problems.append(f"{mutation.name}: {report['outcome']}: {json.dumps(report)[:600]}")
    print(f"  {mutation.name}: {verdict} [{report['seconds']} s]", flush=True)
    if report["outcome"] == "a_check_failed":
      print(f"      stands for: {mutation.what_real_defect_it_stands_for}", flush=True)
      print(f"      first failure: check {report['failed_check']}: {report['error_type']}: {report['message'][:260]}", flush=True)
    evidence["mutations"].append({"name": mutation.name, "stands_for": mutation.what_real_defect_it_stands_for, "expected_failing_checks": sorted(mutation.checks_in_which_the_gate_must_fail),
                                  "verdict": verdict, "report": report})

  if problems:
    print()
    print("MUTATION CHECKS FAILED:")
    for problem in problems:
      print("  - " + problem)
    raise SystemExit(1)
  if arguments.only is None:
    artifact_path = toolchain.write_evidence_json(gate.evidence_file_stem, evidence)
    print(f"  wrote {artifact_path}")
  print()
  print(f"=== ALL {len(selected)} MUTATIONS WERE CAUGHT BY GATE {arguments.gate.upper()} (CHECKS 1-{gate.number_of_checks_to_run_against_each_copy}) ===")


if __name__ == "__main__":
  main()
