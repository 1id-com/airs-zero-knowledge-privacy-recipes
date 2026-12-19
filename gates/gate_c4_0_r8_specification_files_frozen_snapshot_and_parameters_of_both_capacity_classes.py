"""Phase 4 gate C4.0 R8 SPECIFICATION AND PARAMETERS (builder's addition) -- the files that DEFINE recipe R8 say what the design (DECISIONS F40-F46) says, they are frozen for release
0.1.0, and the parameters of both capacity classes are built and verified.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`): check 4 needs the proving keys and the prepared powers of tau
files (downloaded and prepared on demand by tools/dev_toolchain.py; this gate itself never goes to the network except through that tool).

Checks -- every one GATED:
  1. The specification files (spec/*.json, read directly by this gate, not through the library) hold, for BOTH capacity classes (16 and 64 marks), exactly the facts written in this gate as
     EXPECTED_...: the two recipe entries (number 8, directory, circuit and parameters directory names, tree depth 20, marks tree depth 4 and 6, the 14 public signals in the order of the
     circuit, the 12 presentation members); the conventions of R8 (8 trusted issuer slots, 8 weight bits, the capacity classes); the mark (member names in the order of the draft's Appendix A,
     signed text format, algorithm, withdrawal), the marks list and the signed marks root (format texts, members, algorithm; not the format of an agents list); the label of the mark leaf;
     the refusal codes of R8 (each once in the registry, each once in the verification order, in the order the design gives) and the rule that the registry and the order name the same codes.
     The library's own recipe loader returns the same values. The comparison has TEETH: eight copies of the specification, each with ONE change, are each reported (and the real files are not).
  2. The frozen snapshot of the specification (vectors/frozen_specification_snapshot_for_release_0_1_0.json): the real files raise no problem; the snapshot FREEZES R4 and R8 (their recipe
     leaves, labels and codes are in it, so changing them later is reported); with TEETH: a changed frozen value, a removed recipe, a removed error code and a changed label text are each
     reported, a mere ADDITION (a new label, a new key) is not.
  3. The parameter records of both classes say what was built (constraint counts 21,534 and 66,466 as measured by prototype P-1.6 with the issuer-0 guard, 14 public signals, the main source,
     the development-only warning), the installed files have the recorded sizes, the ignore rule of DECISIONS F46 keeps the big proving keys out of git while the records, verification
     keys, provenance pages and WebAssembly files are not ignored, and the release manifest leaves the proving keys out and takes the rest (checked with teeth on texts).
  4. `tools/verify_circuit_parameters.py` passes for both R8 sets: 8 OK lines each (3 installed file hashes, the circuit recompiled from the source tree has the recorded constraint file,
     the verification key derived from the proving key, the powers of tau BLAKE2b-512, `ZKey Ok!`, exactly one phase-2 contribution), no FAIL, no SKIP. This is the slow check (minutes),
     so the mutants of tools/mutation_checks_of_the_phase_4_gates.py that are caught in checks 1-3 cost seconds.
  5. The parameter verification tool has TEETH (a gate that has never been seen to fail is not yet evidence; C2.10 shows the teeth of the powers of tau verification only). On scratch copies
     of the 16-mark set the tool's function `verify_one_parameter_directory` reports the damage that was done and does not report as failed what was not touched: (a) one bit of the proving key
     flipped; (b) one number of the verification key changed; (c) a wrong recorded hash of the constraint file; (d) a proving key with one flipped bit whose record was ALSO updated to match
     (only the cryptographic `ZKey Ok!` step can see this); (e) a valid proving key with a SECOND, unrecorded phase-2 contribution whose record and verification key were also updated to match
     (only the step "exactly one contribution" can see this). For each case the steps that must fail and the steps that must still pass are written in this gate, not taken from the tool.
     Slow (cases d and e run `zkey verify`). The mutation tool switches off ONE step of the tool at a time and this check must fail (it is the check in which those mutants must be caught).

Artifact: evidence/phase_c4_0_r8_specification_and_parameters.json
Approximate runtime: about 15 s for checks 1-3; checks 4 and 5 take 10-30 minutes on a shared machine (they recompile circuits and verify proving keys).
"""
from __future__ import annotations

import contextlib
import copy
import fnmatch
import io
import json
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, NamedTuple, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import freeze_specification_snapshot as snapshot_tool  # noqa: E402
import release_to_github_directory as release_tool  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import get_recipe_definition  # noqa: E402

NUMBER_OF_CHECKS = 5
SPECIFICATION_DIRECTORY = PROJECT_ROOT / "spec"

# ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# WHAT THE DESIGN SAYS (DECISIONS F40-F46; the draft's Section 5.8 and Appendices A and B), written here independently of the specification files that are checked against it.
NUMBER_OF_PUBLIC_SIGNALS_OF_EACH_R8_CIRCUIT = 14
EXPECTED_PUBLIC_SIGNAL_ORDER_OF_BOTH_R8_CIRCUITS: Tuple[str, ...] = (
  ("list_root", "ticket", "scope", "challenge", "marks_root") + tuple(f"trusted_issuer_{slot}" for slot in range(8)) + ("refuse_at",))
EXPECTED_PRESENTATION_MEMBER_NAMES_OF_BOTH_R8_RECIPES: Tuple[str, ...] = (
  "format", "recipe", "list", "list_root", "marks_list", "marks_root", "trusted_issuers", "refuse_at", "scope", "challenge", "ticket", "proof")
EXPECTED_DIRECTORY_NAME_OF_THE_R8_RECIPES = "r8-invisible-reputation-presentation"
EXPECTED_MEMBER_NAMES_OF_A_MARK: Tuple[str, ...] = ("ticket", "scope", "challenge", "weight", "reason", "issuer", "expires", "signature")  # the order of the draft's Appendix A
EXPECTED_MEMBER_NAMES_OF_A_WITHDRAWAL: Tuple[str, ...] = ("mark_digest", "issuer", "withdrawn_at", "signature")
EXPECTED_MEMBER_NAMES_OF_A_PUBLISHED_MARKS_LIST: Tuple[str, ...] = ("format", "list_name", "list_version", "marks")
EXPECTED_FIELDS_OF_A_SIGNED_MARKS_ROOT_IN_SIGNED_ORDER: Tuple[str, ...] = ("list_name", "list_version", "mark_count", "issued_at", "tree_depth", "root", "publisher_public_key")
EXPECTED_REFUSAL_CODES_OF_R8_IN_THE_ORDER_THE_DESIGN_GIVES_THEM: Tuple[str, ...] = (
  "reputation_period_invalid", "trusted_issuers_mismatch", "refuse_at_mismatch", "marks_list_mismatch", "marks_roots_not_verified", "marks_root_not_trusted", "marks_root_too_old",
  "marks_root_issued_in_the_future", "marks_root_depth_mismatch")
EXPECTED_CODES_OF_THE_OTHER_RECIPES_THAT_R8_SHARES_IN_THE_ORDER_THE_DESIGN_GIVES_THEM: Tuple[str, ...] = (
  "presentation_wrong_recipe", "presentation_field_missing", "presentation_field_malformed", "scope_mismatch", "challenge_mismatch", "roots_not_verified", "root_not_trusted", "root_too_old",
  "root_issued_in_the_future", "root_depth_mismatch", "list_too_small", "proof_malformed", "proof_invalid", "challenge_already_used")


class ExpectedCapacityClassOfRecipeR8(NamedTuple):
  recipe_name: str
  mark_capacity: int
  marks_tree_depth: int
  parameters_directory_name: str
  circuit_name: str
  constraint_count: int  # measured by prototype P-1.6 with the issuer-0 guard (DECISIONS F8 and F40)


EXPECTED_CAPACITY_CLASSES_OF_RECIPE_R8: Tuple[ExpectedCapacityClassOfRecipeR8, ...] = (
  ExpectedCapacityClassOfRecipeR8("invisible-reputation-16-marks", 16, 4, "r8-invisible-reputation-16-marks", "r8_invisible_reputation_16_marks_list_tree_depth_20", 21534),
  ExpectedCapacityClassOfRecipeR8("invisible-reputation-64-marks", 64, 6, "r8-invisible-reputation-64-marks", "r8_invisible_reputation_64_marks_list_tree_depth_20", 66466))
EXPECTED_NAME_AND_TEXT_OF_THE_LABEL_OF_THE_MARK_LEAF = ("mark_leaf", "airs-zkpr-v1/mark-leaf")
# What the ignore rule of DECISIONS F46 must cover, and what it must not.
EXPECTED_GIT_IGNORE_RULE_FOR_THE_BIG_R8_PROVING_KEYS = "/parameters/r8-*/*.zkey"
# ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------


def require_that(condition: Any, description_of_what_must_hold: str, details: str = "") -> None:
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold} {details}".strip())


def print_check_banner(check_index: int, check_count: int, description: str) -> None:
  print(f"[{check_index}/{check_count}] {description} ...")


def read_json_file(path: Path) -> Any:
  return json.loads(path.read_text(encoding="utf-8"))


def list_the_differences_between_a_specification_directory_and_the_design_of_recipe_r8(specification_directory: Path) -> List[str]:
  """The whole of check 1, as a function of the directory it reads, so that the TEETH controls can hand it a damaged copy. Returns the differences found (empty when there are none)."""
  differences: List[str] = []
  recipes_file = read_json_file(specification_directory / "recipes_circuits_and_presentation_formats.json")
  conventions_file = read_json_file(specification_directory / "protocol_conventions.json")
  codes_file = read_json_file(specification_directory / "error_codes.json")
  labels_file = read_json_file(specification_directory / "hash_domain_separation_labels.json")
  recipes = recipes_file.get("recipes", {})

  def expect_equal(description: str, found: Any, expected: Any) -> None:
    if found != expected:
      differences.append(f"{description}: found {found!r}, the design says {expected!r}")

  # --- the two recipe entries
  names_of_recipes_numbered_8 = sorted(name for name, entry in recipes.items() if entry.get("recipe_number") == 8)
  expect_equal("the recipes that carry the number 8", names_of_recipes_numbered_8, sorted(item.recipe_name for item in EXPECTED_CAPACITY_CLASSES_OF_RECIPE_R8))
  for expected_class in EXPECTED_CAPACITY_CLASSES_OF_RECIPE_R8:
    entry = recipes.get(expected_class.recipe_name, {})
    prefix = f"recipe {expected_class.recipe_name}"
    expect_equal(f"{prefix}: directory", entry.get("directory"), EXPECTED_DIRECTORY_NAME_OF_THE_R8_RECIPES)
    expect_equal(f"{prefix}: circuit_name", entry.get("circuit_name"), expected_class.circuit_name)
    expect_equal(f"{prefix}: parameters_directory", entry.get("parameters_directory"), expected_class.parameters_directory_name)
    expect_equal(f"{prefix}: tree_depth (the list of agents)", entry.get("tree_depth"), 20)
    expect_equal(f"{prefix}: marks_tree_depth", entry.get("marks_tree_depth"), expected_class.marks_tree_depth)
    expect_equal(f"{prefix}: public_signal_order", tuple(entry.get("public_signal_order", ())), EXPECTED_PUBLIC_SIGNAL_ORDER_OF_BOTH_R8_CIRCUITS)
    expect_equal(f"{prefix}: presentation_members", tuple(entry.get("presentation_members", ())), EXPECTED_PRESENTATION_MEMBER_NAMES_OF_BOTH_R8_RECIPES)
    expect_equal(f"{prefix}: 2 to the power of marks_tree_depth is the mark capacity", 2 ** int(entry.get("marks_tree_depth", 0)), expected_class.mark_capacity)
  expect_equal("the number of public signals of the R8 circuits", len(EXPECTED_PUBLIC_SIGNAL_ORDER_OF_BOTH_R8_CIRCUITS), NUMBER_OF_PUBLIC_SIGNALS_OF_EACH_R8_CIRCUIT)

  # --- the conventions of R8, the mark, the marks list, the signed marks root
  reputation = conventions_file.get("reputation", {})
  expect_equal("reputation.number_of_trusted_issuer_slots", reputation.get("number_of_trusted_issuer_slots"), 8)
  expect_equal("reputation.weight_bit_count", reputation.get("weight_bit_count"), 8)
  expect_equal("reputation.capacity_classes",
               [(item.get("mark_capacity"), item.get("marks_tree_depth"), item.get("recipe_name")) for item in reputation.get("capacity_classes", [])],
               [(item.mark_capacity, item.marks_tree_depth, item.recipe_name) for item in EXPECTED_CAPACITY_CLASSES_OF_RECIPE_R8])
  mark = conventions_file.get("mark", {})
  expect_equal("mark.member_names", tuple(mark.get("member_names", ())), EXPECTED_MEMBER_NAMES_OF_A_MARK)
  expect_equal("mark.signed_text_format_text", mark.get("signed_text_format_text"), "airs-zkpr-mark-v1")
  expect_equal("mark.signature_algorithm starts with the words 'ECDSA over the curve P-256 with SHA-256'", str(mark.get("signature_algorithm", "")).startswith("ECDSA over the curve P-256 with SHA-256"), True)
  withdrawal = mark.get("withdrawal", {})
  withdrawal = json.loads(withdrawal) if isinstance(withdrawal, str) else withdrawal
  expect_equal("mark.withdrawal.member_names", tuple(withdrawal.get("member_names", ())), EXPECTED_MEMBER_NAMES_OF_A_WITHDRAWAL)
  expect_equal("mark.withdrawal.signed_text_format_text", withdrawal.get("signed_text_format_text"), "airs-zkpr-mark-withdrawal-v1")
  reason_catalogue = mark.get("reason_catalogue", {})
  reason_catalogue = json.loads(reason_catalogue) if isinstance(reason_catalogue, str) else reason_catalogue
  expect_equal("mark.reason_catalogue.bad", sorted(reason_catalogue.get("bad", [])), sorted(["payment-fraud", "abuse-of-service", "spam", "violated-terms", "chargeback"]))
  expect_equal("mark.reason_catalogue.good", sorted(reason_catalogue.get("good", [])), sorted(["completed-transaction", "good-standing"]))
  marks_list = conventions_file.get("marks_list", {})
  expect_equal("marks_list.format_text", marks_list.get("format_text"), "airs-zkpr-published-marks-list-v1")
  expect_equal("marks_list.member_names", tuple(marks_list.get("member_names", ())), EXPECTED_MEMBER_NAMES_OF_A_PUBLISHED_MARKS_LIST)
  signed_marks_root = conventions_file.get("signed_marks_root_record", {})
  expect_equal("signed_marks_root_record.format_text", signed_marks_root.get("format_text"), "airs-zkpr-signed-marks-root-v1")
  expect_equal("signed_marks_root_record.fields_in_signed_order", tuple(signed_marks_root.get("fields_in_signed_order", ())), EXPECTED_FIELDS_OF_A_SIGNED_MARKS_ROOT_IN_SIGNED_ORDER)
  expect_equal("signed_marks_root_record.signature_algorithm starts with the word 'Ed25519'", str(signed_marks_root.get("signature_algorithm", "")).startswith("Ed25519"), True)
  signed_list_root_format_text = conventions_file.get("signed_root_record", {}).get("format_text")
  if signed_list_root_format_text is None:
    differences.append("signed_root_record.format_text (the format of the signed root of a list of AGENTS) is missing, so it cannot be told apart from the signed marks root")
  elif signed_list_root_format_text == signed_marks_root.get("format_text"):
    differences.append("the signed marks root has the same format text as the signed root of a list of agents: a signature on one could be offered as the other")
  label_by_name = {item.get("name"): item.get("label_text") for item in labels_file.get("labels", [])}
  expect_equal("the label of the mark leaf", (EXPECTED_NAME_AND_TEXT_OF_THE_LABEL_OF_THE_MARK_LEAF[0], label_by_name.get(EXPECTED_NAME_AND_TEXT_OF_THE_LABEL_OF_THE_MARK_LEAF[0])),
               EXPECTED_NAME_AND_TEXT_OF_THE_LABEL_OF_THE_MARK_LEAF)
  expect_equal("the number of distinct label texts equals the number of labels (no two labels share a text)", len(set(label_by_name.values())), len(label_by_name))

  # --- the refusal codes
  names_in_the_registry = [item.get("code") for item in codes_file.get("codes", [])]
  verification_order = list(codes_file.get("verification_order", []))
  expect_equal("the registry has no code twice", len(set(names_in_the_registry)), len(names_in_the_registry))
  expect_equal("the verification order has no code twice", len(set(verification_order)), len(verification_order))
  expect_equal("the registry and the verification order name the same codes", sorted(names_in_the_registry), sorted(verification_order))
  for code in EXPECTED_REFUSAL_CODES_OF_R8_IN_THE_ORDER_THE_DESIGN_GIVES_THEM + EXPECTED_CODES_OF_THE_OTHER_RECIPES_THAT_R8_SHARES_IN_THE_ORDER_THE_DESIGN_GIVES_THEM:
    if code not in names_in_the_registry:
      differences.append(f"the code {code!r} that R8 can give is not in the registry")
  the_r8_chain_of_checks = [code for code in verification_order if code in set(EXPECTED_REFUSAL_CODES_OF_R8_IN_THE_ORDER_THE_DESIGN_GIVES_THEM) | set(EXPECTED_CODES_OF_THE_OTHER_RECIPES_THAT_R8_SHARES_IN_THE_ORDER_THE_DESIGN_GIVES_THEM)]
  expected_chain_of_checks = [
    "presentation_wrong_recipe", "presentation_field_missing", "presentation_field_malformed", "reputation_period_invalid", "scope_mismatch", "challenge_mismatch", "trusted_issuers_mismatch",
    "refuse_at_mismatch", "marks_list_mismatch", "roots_not_verified", "root_not_trusted", "root_too_old", "root_issued_in_the_future", "root_depth_mismatch", "list_too_small",
    "marks_roots_not_verified", "marks_root_not_trusted", "marks_root_too_old", "marks_root_issued_in_the_future", "marks_root_depth_mismatch", "proof_malformed", "proof_invalid",
    "challenge_already_used"]
  expect_equal("the order in which a verifier of R8 runs its checks (the codes of R8 and of the checks it shares, in the order of the specification)", the_r8_chain_of_checks, expected_chain_of_checks)
  return differences


def make_a_copy_of_the_specification_directory_in(destination_directory: Path) -> Path:
  copy_directory = destination_directory / "spec"
  shutil.copytree(SPECIFICATION_DIRECTORY, copy_directory)
  return copy_directory


def rewrite_one_json_file_of_a_specification_copy(copy_directory: Path, file_name: str, change_the_loaded_value: Callable[[Any], None]) -> None:
  path = copy_directory / file_name
  value = json.loads(path.read_text(encoding="utf-8"))
  change_the_loaded_value(value)
  path.write_text(json.dumps(value, indent=1) + "\n", encoding="utf-8")


def swap_two_public_signal_names_of_the_16_mark_recipe(value: Any) -> None:
  order = value["recipes"]["invisible-reputation-16-marks"]["public_signal_order"]
  order[5], order[6] = order[6], order[5]


def change_the_marks_tree_depth_of_the_64_mark_recipe(value: Any) -> None:
  value["recipes"]["invisible-reputation-64-marks"]["marks_tree_depth"] = 7


def point_the_64_mark_recipe_at_the_parameters_of_the_16_mark_recipe(value: Any) -> None:
  value["recipes"]["invisible-reputation-64-marks"]["parameters_directory"] = "r8-invisible-reputation-16-marks"


def drop_the_ticket_member_from_the_presentation_of_the_16_mark_recipe(value: Any) -> None:
  value["recipes"]["invisible-reputation-16-marks"]["presentation_members"].remove("ticket")


def reorder_the_members_of_a_mark(value: Any) -> None:
  names = value["mark"]["member_names"]
  names[0], names[1] = names[1], names[0]


def give_the_signed_marks_root_the_format_text_of_a_signed_root_of_a_list_of_agents(value: Any) -> None:
  value["signed_marks_root_record"]["format_text"] = value["signed_root_record"]["format_text"]


def remove_a_refusal_code_of_r8_from_the_verification_order(value: Any) -> None:
  value["verification_order"].remove("marks_root_depth_mismatch")


def change_the_text_of_the_label_of_the_mark_leaf(value: Any) -> None:
  for item in value["labels"]:
    if item["name"] == "mark_leaf":
      item["label_text"] = "airs-zkpr-v1/mark-leaf-changed"


# (description of the damage, the file that is damaged, the damage); each must be reported by the comparison of check 1
DAMAGED_COPIES_OF_THE_SPECIFICATION_FOR_THE_TEETH_OF_CHECK_1: List[Tuple[str, str, Callable[[Any], None]]] = [
  ("two public signals of the 16-mark circuit swapped", "recipes_circuits_and_presentation_formats.json", swap_two_public_signal_names_of_the_16_mark_recipe),
  ("the marks tree depth of the 64-mark recipe changed", "recipes_circuits_and_presentation_formats.json", change_the_marks_tree_depth_of_the_64_mark_recipe),
  ("the 64-mark recipe points at the parameters of the 16-mark recipe", "recipes_circuits_and_presentation_formats.json", point_the_64_mark_recipe_at_the_parameters_of_the_16_mark_recipe),
  ("the ticket member is missing from the presentation of the 16-mark recipe", "recipes_circuits_and_presentation_formats.json", drop_the_ticket_member_from_the_presentation_of_the_16_mark_recipe),
  ("the first two members of a mark swapped", "protocol_conventions.json", reorder_the_members_of_a_mark),
  ("the signed marks root has the format text of a signed root of a list of agents", "protocol_conventions.json", give_the_signed_marks_root_the_format_text_of_a_signed_root_of_a_list_of_agents),
  ("a refusal code of R8 is missing from the verification order", "error_codes.json", remove_a_refusal_code_of_r8_from_the_verification_order),
  ("the text of the label of the mark leaf changed", "hash_domain_separation_labels.json", change_the_text_of_the_label_of_the_mark_leaf)]


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ check 1
def check_1_the_specification_files_say_what_the_design_says_for_both_capacity_classes(evidence: Dict[str, Any]) -> None:
  differences = list_the_differences_between_a_specification_directory_and_the_design_of_recipe_r8(SPECIFICATION_DIRECTORY)
  require_that(not differences, "the specification files differ from the design of recipe R8", json.dumps(differences, indent=1))
  for expected_class in EXPECTED_CAPACITY_CLASSES_OF_RECIPE_R8:
    loaded = get_recipe_definition(expected_class.recipe_name)
    require_that((loaded.recipe_number, loaded.directory_name, loaded.circuit_name, loaded.parameters_directory_name, loaded.tree_depth, loaded.marks_tree_depth)
                 == (8, EXPECTED_DIRECTORY_NAME_OF_THE_R8_RECIPES, expected_class.circuit_name, expected_class.parameters_directory_name, 20, expected_class.marks_tree_depth),
                 f"the library's recipe loader gives other values than the specification for {expected_class.recipe_name}", str(loaded))
    require_that(loaded.public_signal_order == EXPECTED_PUBLIC_SIGNAL_ORDER_OF_BOTH_R8_CIRCUITS and loaded.presentation_member_names == EXPECTED_PRESENTATION_MEMBER_NAMES_OF_BOTH_R8_RECIPES,
                 f"the library's recipe loader gives other signals or members than the specification for {expected_class.recipe_name}")
  damaged_copies_that_were_reported: List[str] = []
  with tempfile.TemporaryDirectory(prefix="airs_zkpr_c4_0_") as temporary_directory_name:
    for index, (description, file_name, damage) in enumerate(DAMAGED_COPIES_OF_THE_SPECIFICATION_FOR_THE_TEETH_OF_CHECK_1):
      copy_directory = make_a_copy_of_the_specification_directory_in(Path(temporary_directory_name) / f"damaged_{index}")
      rewrite_one_json_file_of_a_specification_copy(copy_directory, file_name, damage)
      differences_of_the_copy = list_the_differences_between_a_specification_directory_and_the_design_of_recipe_r8(copy_directory)
      require_that(differences_of_the_copy, f"control: the comparison did not report the damaged copy ({description})")
      damaged_copies_that_were_reported.append(description)
    # a copy that is only REWRITTEN (the same values, another layout) is not reported: the comparison reads values and not bytes
    undamaged_copy_directory = make_a_copy_of_the_specification_directory_in(Path(temporary_directory_name) / "rewritten_only")
    for file_name in ("recipes_circuits_and_presentation_formats.json", "protocol_conventions.json", "error_codes.json", "hash_domain_separation_labels.json"):
      rewrite_one_json_file_of_a_specification_copy(undamaged_copy_directory, file_name, lambda value: None)
    require_that(not list_the_differences_between_a_specification_directory_and_the_design_of_recipe_r8(undamaged_copy_directory),
                 "control: a copy with the same values in another layout was reported")
  evidence["differences_of_the_real_files"] = 0
  evidence["damaged_copies_that_were_reported"] = damaged_copies_that_were_reported
  print("      both R8 recipes (16 and 64 marks), the 14 public signals in circuit order, the 12 presentation members, the conventions, the mark, the marks list, the signed marks root, the mark-leaf label")
  print(f"      and the {len(EXPECTED_REFUSAL_CODES_OF_R8_IN_THE_ORDER_THE_DESIGN_GIVES_THEM)} refusal codes of R8 in their order equal the design; the library's recipe loader agrees; {len(damaged_copies_that_were_reported)} damaged copies are each reported, a rewritten copy is not")


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ check 2
def list_the_problems_of_a_specification_copy_against_the_frozen_snapshot(copy_directory: Path) -> List[str]:
  return snapshot_tool.list_problems_comparing_frozen_snapshot_to_specification_directory(snapshot_tool.load_frozen_snapshot(), copy_directory)


def change_the_allowed_clock_skew_that_no_r8_expectation_names(value: Any) -> None:
  value["allowed_clock_skew_in_seconds"] = 301  # a frozen value of the formats file that no R8 expectation of check 1 names: only the snapshot can see this change


def remove_the_64_mark_recipe(value: Any) -> None:
  del value["recipes"]["invisible-reputation-64-marks"]


def remove_the_error_code_refuse_at_mismatch(value: Any) -> None:
  value["codes"] = [item for item in value["codes"] if item["code"] != "refuse_at_mismatch"]


def add_a_new_label(value: Any) -> None:
  value["labels"].append({"name": "zz_label_added_after_the_freeze", "label_text": "airs-zkpr-v1/zz-label-added-after-the-freeze", "used_in": "a gate control"})


def add_a_new_convention_key(value: Any) -> None:
  value["zz_convention_added_after_the_freeze"] = {"meaning": "a gate control"}


def add_a_new_recipe_to_the_formats_file(value: Any) -> None:
  value["recipes"]["zz-recipe-added-after-the-freeze"] = copy.deepcopy(value["recipes"]["invisible-reputation-16-marks"])


def check_2_the_frozen_snapshot_freezes_r4_and_r8_and_has_teeth(evidence: Dict[str, Any]) -> None:
  snapshot = snapshot_tool.load_frozen_snapshot()
  problems = list_the_problems_of_a_specification_copy_against_the_frozen_snapshot(SPECIFICATION_DIRECTORY)
  require_that(not problems, "the specification files differ from the frozen snapshot (a change, not an addition, of a frozen value)", json.dumps(problems, indent=1))
  recipe_leaves = snapshot["recipes_formats_leaves_by_path"]
  names_of_labels_in_the_snapshot = set(snapshot["labels_by_name"])
  names_of_codes_in_the_snapshot = set(snapshot["error_code_names"])
  for expected_class in EXPECTED_CAPACITY_CLASSES_OF_RECIPE_R8:
    prefix = f"/recipes/{expected_class.recipe_name}/"
    require_that(recipe_leaves.get(prefix + "marks_tree_depth") == expected_class.marks_tree_depth and recipe_leaves.get(prefix + "circuit_name") == expected_class.circuit_name
                 and recipe_leaves.get(prefix + "parameters_directory") == expected_class.parameters_directory_name,
                 f"the snapshot does not freeze the recipe {expected_class.recipe_name} (the deliberate refresh with `tools/freeze_specification_snapshot.py --write` is missing)",
                 str({key: value for key, value in recipe_leaves.items() if key.startswith(prefix)}))
    require_that([recipe_leaves.get(f"{prefix}public_signal_order[{position}]") for position in range(NUMBER_OF_PUBLIC_SIGNALS_OF_EACH_R8_CIRCUIT)] == list(EXPECTED_PUBLIC_SIGNAL_ORDER_OF_BOTH_R8_CIRCUITS),
                 f"the snapshot does not freeze the public signals of {expected_class.recipe_name} in order")
  require_that(any(key.startswith("/recipes/speed-limit-numbered-tickets/") for key in recipe_leaves), "the snapshot does not freeze recipe R4 (speed-limit-numbered-tickets)")
  require_that(EXPECTED_NAME_AND_TEXT_OF_THE_LABEL_OF_THE_MARK_LEAF[0] in names_of_labels_in_the_snapshot and {"rate_epoch", "rate_x", "rate_entry", "rate_key", "rate_slope", "rate_ticket"} <= names_of_labels_in_the_snapshot,
               "the snapshot does not hold the labels of R4 and R8", str(sorted(names_of_labels_in_the_snapshot)))
  require_that(set(EXPECTED_REFUSAL_CODES_OF_R8_IN_THE_ORDER_THE_DESIGN_GIVES_THEM) <= names_of_codes_in_the_snapshot, "the snapshot does not hold every refusal code of R8")
  require_that(any(key.startswith("/reputation/") for key in snapshot["protocol_conventions_leaves_by_path"]) and any(key.startswith("/speed_limit/") for key in snapshot["protocol_conventions_leaves_by_path"])
               and any(key.startswith("/mark/") for key in snapshot["protocol_conventions_leaves_by_path"]), "the snapshot does not freeze the conventions of R4 and R8")
  problems_found_in_damaged_copies: Dict[str, List[str]] = {}
  with tempfile.TemporaryDirectory(prefix="airs_zkpr_c4_0_") as temporary_directory_name:
    for description, file_name, damage in (
        ("a frozen value of the formats file changed", "recipes_circuits_and_presentation_formats.json", change_the_allowed_clock_skew_that_no_r8_expectation_names),
        ("the 64-mark recipe removed", "recipes_circuits_and_presentation_formats.json", remove_the_64_mark_recipe),
        ("the error code refuse_at_mismatch removed", "error_codes.json", remove_the_error_code_refuse_at_mismatch),
        ("the text of the label of the mark leaf changed", "hash_domain_separation_labels.json", change_the_text_of_the_label_of_the_mark_leaf),
        ("the marks tree depth of the 64-mark recipe changed", "recipes_circuits_and_presentation_formats.json", change_the_marks_tree_depth_of_the_64_mark_recipe)):
      copy_directory = make_a_copy_of_the_specification_directory_in(Path(temporary_directory_name) / f"damaged_{len(problems_found_in_damaged_copies)}")
      rewrite_one_json_file_of_a_specification_copy(copy_directory, file_name, damage)
      problems_of_the_copy = list_the_problems_of_a_specification_copy_against_the_frozen_snapshot(copy_directory)
      require_that(problems_of_the_copy, f"control: the frozen snapshot did not report the damaged copy ({description})")
      problems_found_in_damaged_copies[description] = problems_of_the_copy
    for description, file_name, addition in (
        ("a new label", "hash_domain_separation_labels.json", add_a_new_label),
        ("a new convention key", "protocol_conventions.json", add_a_new_convention_key),
        ("a new recipe", "recipes_circuits_and_presentation_formats.json", add_a_new_recipe_to_the_formats_file)):
      copy_directory = make_a_copy_of_the_specification_directory_in(Path(temporary_directory_name) / f"addition_{description.replace(' ', '_')}")
      rewrite_one_json_file_of_a_specification_copy(copy_directory, file_name, addition)
      problems_of_the_copy = list_the_problems_of_a_specification_copy_against_the_frozen_snapshot(copy_directory)
      require_that(not problems_of_the_copy, f"control: a mere addition ({description}) was reported although additions are allowed", json.dumps(problems_of_the_copy))
  evidence["frozen_recipe_leaves"] = len(recipe_leaves)
  evidence["frozen_labels"] = len(names_of_labels_in_the_snapshot)
  evidence["frozen_error_codes"] = len(names_of_codes_in_the_snapshot)
  evidence["problems_reported_for_each_damaged_copy"] = {description: len(problems) for description, problems in problems_found_in_damaged_copies.items()}
  print(f"      the real files raise no problem against the snapshot; the snapshot freezes R4 and R8 ({len(recipe_leaves)} recipe leaves, {len(names_of_labels_in_the_snapshot)} labels, {len(names_of_codes_in_the_snapshot)} error codes);")
  print("      a changed frozen value, a removed recipe, a removed code and a changed label are each reported; a new label, a new convention key and a new recipe are not")


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ check 3
def convert_a_git_ignore_rule_to_the_path_patterns_it_means(rule_text: str) -> str:
  """The ONE rule shape this gate understands: an anchored pattern such as `/parameters/r8-*/*.zkey` (a leading slash anchors it at the top of the project)."""
  require_that(rule_text.startswith("/") and "**" not in rule_text and "!" not in rule_text, "the ignore rule has a shape that this gate does not understand", rule_text)
  return rule_text[1:]


def list_the_problems_of_the_ignore_rule_and_the_release_manifest(git_ignore_text: str, manifest: Dict[str, Any], zkey_paths: Sequence[str], other_parameter_paths: Sequence[str]) -> List[str]:
  problems: List[str] = []
  rule_lines = [line.strip() for line in git_ignore_text.splitlines() if line.strip() == EXPECTED_GIT_IGNORE_RULE_FOR_THE_BIG_R8_PROVING_KEYS]
  if len(rule_lines) != 1:
    problems.append(f"the rule {EXPECTED_GIT_IGNORE_RULE_FOR_THE_BIG_R8_PROVING_KEYS!r} must appear exactly once in .gitignore (found {len(rule_lines)} times)")
  else:
    pattern = convert_a_git_ignore_rule_to_the_path_patterns_it_means(rule_lines[0])
    for path in zkey_paths:
      if not fnmatch.fnmatchcase(path, pattern):
        problems.append(f"the ignore rule does not cover the proving key {path}")
    for path in other_parameter_paths:
      if fnmatch.fnmatchcase(path, pattern):
        problems.append(f"the ignore rule also hides {path}, which must stay in git")
  include_expressions = [release_tool.convert_glob_pattern_to_regular_expression(pattern) for pattern in manifest.get("include", [])]
  exclude_expressions = [release_tool.convert_glob_pattern_to_regular_expression(pattern) for pattern in manifest.get("exclude", [])]
  for path in zkey_paths:
    if not any(expression.match(path) for expression in exclude_expressions):
      problems.append(f"the release manifest does not leave out the proving key {path}")
  for path in other_parameter_paths:
    if not any(expression.match(path) for expression in include_expressions) or any(expression.match(path) for expression in exclude_expressions):
      problems.append(f"the release manifest does not take {path}")
  return problems


def make_a_copy_of_the_manifest_without_the_exclude_patterns_that_cover_any_of_these_paths(manifest: Dict[str, Any], paths_that_must_stop_being_left_out: Sequence[str]) -> Dict[str, Any]:
  """The damaged manifest of the control "a release manifest that does not leave the proving keys out". Found 2026-12-17 (DECISIONS F61): the manifest no longer has the one pattern `**/*.zkey`
  (it names the keys that are fetched: `parameters/r8-*/*.zkey` and the Level B patterns), so the control cannot remove a fixed pattern; it removes every pattern that covers a proving key of R8, whatever
  its shape, and the damaged manifest then really keeps the keys."""
  expressions_by_pattern = [(pattern, release_tool.convert_glob_pattern_to_regular_expression(pattern)) for pattern in manifest["exclude"]]
  return {**manifest, "exclude": [pattern for pattern, expression in expressions_by_pattern if not any(expression.match(path) for path in paths_that_must_stop_being_left_out)]}


def check_3_the_parameter_records_the_ignore_rule_and_the_release_manifest(evidence: Dict[str, Any]) -> None:
  records_by_directory_name: Dict[str, Any] = {}
  zkey_paths: List[str] = []
  other_parameter_paths: List[str] = []
  for expected_class in EXPECTED_CAPACITY_CLASSES_OF_RECIPE_R8:
    directory = PROJECT_ROOT / "parameters" / expected_class.parameters_directory_name
    require_that(directory.is_dir(), f"the parameters directory {directory} does not exist (run `make parameters`)")
    record = read_json_file(directory / "parameter_files_record.json")
    records_by_directory_name[expected_class.parameters_directory_name] = record
    require_that(record["circuit_name"] == expected_class.circuit_name and record["parameters_directory"] == expected_class.parameters_directory_name,
                 f"{expected_class.parameters_directory_name}: the record names another circuit or directory", json.dumps({key: record[key] for key in ("circuit_name", "parameters_directory")}))
    require_that(record["constraint_count"] == expected_class.constraint_count, f"{expected_class.parameters_directory_name}: constraint count",
                 f"recorded {record['constraint_count']}, measured by P-1.6: {expected_class.constraint_count}")
    require_that(record["public_input_count"] + record["output_count"] == NUMBER_OF_PUBLIC_SIGNALS_OF_EACH_R8_CIRCUIT,
                 f"{expected_class.parameters_directory_name}: the circuit must have {NUMBER_OF_PUBLIC_SIGNALS_OF_EACH_R8_CIRCUIT} public signals", f"{record['public_input_count']} inputs and {record['output_count']} outputs")
    require_that(record["main_source"] == f"recipes/{EXPECTED_DIRECTORY_NAME_OF_THE_R8_RECIPES}/circuit/{expected_class.circuit_name}.circom" and (PROJECT_ROOT / record["main_source"]).is_file(),
                 f"{expected_class.parameters_directory_name}: the main source of the circuit is not where the design puts it", record["main_source"])
    require_that(record["setup_kind"].startswith("DEVELOPMENT ONLY, NOT A CEREMONY"), f"{expected_class.parameters_directory_name}: the record must say DEVELOPMENT ONLY, NOT A CEREMONY", record["setup_kind"])
    require_that(re.fullmatch(r"[0-9a-f]{64}", record["r1cs_sha256"]) is not None, f"{expected_class.parameters_directory_name}: r1cs_sha256 is not a SHA-256")
    provenance_text = (directory / "PROVENANCE.md").read_text(encoding="utf-8")
    require_that("DEVELOPMENT ONLY, NOT A CEREMONY" in provenance_text, f"{expected_class.parameters_directory_name}/PROVENANCE.md does not carry the development-only warning")
    for file_name, recorded_bytes in record["installed_file_bytes"].items():
      require_that((directory / file_name).is_file() and (directory / file_name).stat().st_size == recorded_bytes,
                   f"{expected_class.parameters_directory_name}/{file_name}: the size on disk is not the recorded size", f"recorded {recorded_bytes}")
    for file_name in sorted(record["installed_files_sha256"]) + ["parameter_files_record.json", "PROVENANCE.md"]:
      relative_path = f"parameters/{expected_class.parameters_directory_name}/{file_name}"
      (zkey_paths if file_name.endswith(".zkey") else other_parameter_paths).append(relative_path)
  require_that(len(zkey_paths) == 2, "each capacity class must have exactly one proving key", str(zkey_paths))
  git_ignore_text = (PROJECT_ROOT / ".gitignore").read_text(encoding="utf-8")
  manifest = read_json_file(PROJECT_ROOT / "release" / "release_manifest.json")
  problems = list_the_problems_of_the_ignore_rule_and_the_release_manifest(git_ignore_text, manifest, zkey_paths, other_parameter_paths)
  require_that(not problems, "the ignore rule or the release manifest does not treat the R8 parameter files as DECISIONS F46 says", json.dumps(problems, indent=1))
  # TEETH on texts: a .gitignore without the rule, with the rule twice, with a rule that is too wide; a manifest that does not leave the proving keys out, one that leaves out too much
  too_wide_rule = git_ignore_text.replace(EXPECTED_GIT_IGNORE_RULE_FOR_THE_BIG_R8_PROVING_KEYS, "/parameters/r8-*/*")
  manifest_that_keeps_the_proving_keys = make_a_copy_of_the_manifest_without_the_exclude_patterns_that_cover_any_of_these_paths(manifest, zkey_paths)
  require_that(manifest_that_keeps_the_proving_keys["exclude"] != manifest["exclude"], "control: the damaged manifest is the real manifest (no exclude pattern covers a proving key of R8)")
  manifest_that_leaves_out_all_parameters = {**manifest, "include": [pattern for pattern in manifest["include"] if pattern != "parameters/**"]}
  for description, damaged_ignore_text, damaged_manifest in (
      ("a .gitignore without the rule", git_ignore_text.replace(EXPECTED_GIT_IGNORE_RULE_FOR_THE_BIG_R8_PROVING_KEYS + "\n", ""), manifest),
      ("a .gitignore with the rule twice", git_ignore_text + EXPECTED_GIT_IGNORE_RULE_FOR_THE_BIG_R8_PROVING_KEYS + "\n", manifest),
      ("a .gitignore whose rule also hides the records", too_wide_rule, manifest),
      ("a release manifest that does not leave the proving keys out", git_ignore_text, manifest_that_keeps_the_proving_keys),
      ("a release manifest that takes no parameter files", git_ignore_text, manifest_that_leaves_out_all_parameters)):
    require_that(list_the_problems_of_the_ignore_rule_and_the_release_manifest(damaged_ignore_text, damaged_manifest, zkey_paths, other_parameter_paths),
                 f"control: the check did not report {description}")
  # when this directory is inside a git work tree, git itself must agree with the rule
  work_tree_probe = subprocess.run(["git", "rev-parse", "--is-inside-work-tree"], cwd=PROJECT_ROOT, capture_output=True, text=True)
  git_was_asked = work_tree_probe.returncode == 0 and work_tree_probe.stdout.strip() == "true"
  if git_was_asked:
    for path in zkey_paths:
      require_that(subprocess.run(["git", "check-ignore", "-q", path], cwd=PROJECT_ROOT).returncode == 0, f"git does not ignore the proving key {path}")
    for path in other_parameter_paths:
      require_that(subprocess.run(["git", "check-ignore", "-q", path], cwd=PROJECT_ROOT).returncode == 1, f"git ignores {path}, which must stay in git")
  evidence["constraint_counts"] = {name: record["constraint_count"] for name, record in records_by_directory_name.items()}
  evidence["installed_file_bytes"] = {name: record["installed_file_bytes"] for name, record in records_by_directory_name.items()}
  evidence["git_was_asked_as_well"] = git_was_asked
  print("      both records: 21,534 and 66,466 constraints (as measured by P-1.6), 14 public signals, main sources in place, DEVELOPMENT ONLY, sizes on disk equal the records;")
  print(f"      .gitignore holds the rule {EXPECTED_GIT_IGNORE_RULE_FOR_THE_BIG_R8_PROVING_KEYS} once and it hides the two proving keys and nothing else; the release manifest leaves the keys out and takes the rest"
        + ("; git agrees" if git_was_asked else "; (not inside a git work tree: git was not asked)"))


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ check 4
def check_4_the_parameter_verification_tool_passes_for_both_capacity_classes(evidence: Dict[str, Any]) -> None:
  names = [item.parameters_directory_name for item in EXPECTED_CAPACITY_CLASSES_OF_RECIPE_R8]
  started = time.monotonic()
  completed = subprocess.run([sys.executable, "-u", str(PROJECT_ROOT / "tools" / "verify_circuit_parameters.py")] + names, cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=7200)
  output_lines = completed.stdout.splitlines()
  ok_lines = [line for line in output_lines if line.startswith("OK  ")]
  bad_lines = [line for line in output_lines if line.startswith("FAIL") or line.startswith("SKIP")]
  require_that(completed.returncode == 0 and not bad_lines, "tools/verify_circuit_parameters.py did not pass for the R8 sets", f"exit {completed.returncode}; lines {bad_lines}; stderr tail {completed.stderr[-500:]!r}")
  require_that(len(ok_lines) == 8 * len(names), "the number of OK lines is not 8 per parameter set (a check that does not run is not a check that passes)", f"{len(ok_lines)} lines: {ok_lines}")
  require_that(output_lines[-1] == f"CHECKED {len(names)} parameter sets; failures: 0", "the tool's last line is not the expected summary", output_lines[-1])
  for expected_class in EXPECTED_CAPACITY_CLASSES_OF_RECIPE_R8:
    lines_of_the_set = [line for line in ok_lines if f" {expected_class.parameters_directory_name}: " in line]
    require_that(len(lines_of_the_set) == 8, f"{expected_class.parameters_directory_name} must have exactly 8 OK lines", str(lines_of_the_set))
    require_that(any(f"{expected_class.constraint_count} constraints" in line for line in lines_of_the_set), f"{expected_class.parameters_directory_name}: the recompiled circuit does not have {expected_class.constraint_count} constraints",
                 str(lines_of_the_set))
  evidence["ok_lines"] = ok_lines
  evidence["seconds"] = round(time.monotonic() - started, 1)
  print(f"      tools/verify_circuit_parameters.py: {len(ok_lines)} OK lines (8 per set: file hashes x3, recompiled constraint file, derived verification key, powers of tau BLAKE2b-512, `ZKey Ok!`, exactly one contribution) in {time.monotonic() - started:.0f} s")


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ check 5
# The steps of tools/verify_circuit_parameters.py, each named by a fragment of the text the tool prints for it (`OK  <set>: <text>` or `FAIL <set>: <text>`). They are written here from the tool's own
# description (its header, contract RC-10), so that a step that is renamed or dropped in the tool is noticed by this gate (the tool must print exactly one line for each).
STEP_THE_SHA_256_OF_THE_PROVING_KEY_EQUALS_THE_RECORD = ".zkey equals the record"
STEP_THE_SHA_256_OF_THE_WEBASSEMBLY_FILE_EQUALS_THE_RECORD = ".wasm equals the record"
STEP_THE_SHA_256_OF_THE_VERIFICATION_KEY_EQUALS_THE_RECORD = "SHA-256 of verification_key.json equals the record"
STEP_THE_RECOMPILED_CIRCUIT_HAS_THE_RECORDED_CONSTRAINT_FILE = "the circuit recompiled from the source tree has the recorded constraint file"
STEP_THE_VERIFICATION_KEY_EQUALS_THE_ONE_DERIVED_FROM_THE_PROVING_KEY = "verification_key.json equals the key derived from the proving key"
STEP_THE_DOWNLOADED_POWERS_OF_TAU_HAS_THE_RECORDED_HASH = "the downloaded powers of tau file has the recorded BLAKE2b-512"
STEP_ZKEY_VERIFY_REPORTS_ZKEY_OK = "snarkjs zkey verify reports ZKey Ok!"
STEP_THE_PROVING_KEY_HAS_EXACTLY_ONE_RECORDED_CONTRIBUTION = "the proving key has exactly one phase-2 contribution"
STEPS_THAT_DO_NOT_NEED_THE_POWERS_OF_TAU_CHECK = (
  STEP_THE_SHA_256_OF_THE_PROVING_KEY_EQUALS_THE_RECORD, STEP_THE_SHA_256_OF_THE_WEBASSEMBLY_FILE_EQUALS_THE_RECORD, STEP_THE_SHA_256_OF_THE_VERIFICATION_KEY_EQUALS_THE_RECORD,
  STEP_THE_RECOMPILED_CIRCUIT_HAS_THE_RECORDED_CONSTRAINT_FILE, STEP_THE_VERIFICATION_KEY_EQUALS_THE_ONE_DERIVED_FROM_THE_PROVING_KEY)
STEPS_OF_THE_POWERS_OF_TAU_CHECK = (
  STEP_THE_DOWNLOADED_POWERS_OF_TAU_HAS_THE_RECORDED_HASH, STEP_ZKEY_VERIFY_REPORTS_ZKEY_OK, STEP_THE_PROVING_KEY_HAS_EXACTLY_ONE_RECORDED_CONTRIBUTION)


class DamagedCopyOfAParameterSetThatTheToolMustNotPass(NamedTuple):
  case_name: str
  what_was_done_to_the_copy: str
  damage_the_copy_and_update_its_record_as_the_case_says: Callable[[Path, Dict[str, Any]], None]  # (directory of the copy, its record): may rewrite files of the copy and the record
  the_powers_of_tau_check_is_run: bool  # False: the tool is called with skip_powers_of_tau_check (the case needs no `zkey verify`)
  steps_that_must_be_reported_as_failed: Tuple[str, ...]
  steps_that_must_be_reported_ok: Tuple[str, ...]  # what the damage did not touch (a tool that fails everything would pass the cases above, so the untouched steps are checked too)


def write_the_record_of_a_parameter_set_copy(directory: Path, record: Dict[str, Any]) -> None:
  (directory / "parameter_files_record.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def flip_one_bit_in_the_middle_of_a_file(path: Path) -> None:
  octets = bytearray(path.read_bytes())
  octets[len(octets) // 2] ^= 0x01
  path.write_bytes(bytes(octets))


def make_the_record_hold_the_current_sha256_of_these_installed_files_of_a_copy(directory: Path, record: Dict[str, Any], installed_file_names: Sequence[str]) -> None:
  for file_name in installed_file_names:
    record["installed_files_sha256"][file_name] = toolchain.sha256_hex_of_file(directory / file_name)
  write_the_record_of_a_parameter_set_copy(directory, record)


def damage_by_flipping_one_bit_of_the_proving_key(directory: Path, record: Dict[str, Any]) -> None:
  flip_one_bit_in_the_middle_of_a_file(directory / f"{record['circuit_name']}.zkey")


def damage_by_changing_one_number_of_the_verification_key(directory: Path, record: Dict[str, Any]) -> None:
  verification_key_path = directory / "verification_key.json"
  verification_key = json.loads(verification_key_path.read_text(encoding="utf-8"))
  verification_key["vk_alpha_1"][0] = str(int(verification_key["vk_alpha_1"][0]) + 1)
  verification_key_path.write_text(json.dumps(verification_key, indent=1), encoding="utf-8")


def damage_by_recording_a_wrong_hash_of_the_constraint_file(directory: Path, record: Dict[str, Any]) -> None:
  record["r1cs_sha256"] = "0" * 64
  write_the_record_of_a_parameter_set_copy(directory, record)


def damage_by_flipping_one_bit_of_the_proving_key_and_recording_the_new_hash_of_the_proving_key(directory: Path, record: Dict[str, Any]) -> None:
  proving_key_file_name = f"{record['circuit_name']}.zkey"
  flip_one_bit_in_the_middle_of_a_file(directory / proving_key_file_name)
  make_the_record_hold_the_current_sha256_of_these_installed_files_of_a_copy(directory, record, [proving_key_file_name])


def damage_by_adding_a_second_unrecorded_contribution_and_recording_the_new_proving_key_and_verification_key(directory: Path, record: Dict[str, Any]) -> None:
  proving_key_file_name = f"{record['circuit_name']}.zkey"
  proving_key_with_a_second_contribution_path = directory / "the_proving_key_with_a_second_contribution.zkey"
  contribution = toolchain.run_snarkjs_under_guardrails(
    ["zkey", "contribute", str(directory / proving_key_file_name), str(proving_key_with_a_second_contribution_path), "--name=an unrecorded second contribution made by gate C4.0", f"-e={secrets.token_hex(32)}"],
    "c4_0_make_a_second_unrecorded_contribution", wall_clock_timeout_seconds=1800.0)
  require_that(contribution.exit_code_of_the_guard == 0 and proving_key_with_a_second_contribution_path.is_file(), "this gate could not make the second contribution that the second-contribution case needs", contribution.read_captured_standard_error_text()[-300:])
  proving_key_with_a_second_contribution_path.replace(directory / proving_key_file_name)
  derivation = toolchain.run_snarkjs_under_guardrails(
    ["zkey", "export", "verificationkey", str(directory / proving_key_file_name), str(directory / "verification_key.json")], "c4_0_derive_the_key_after_a_second_contribution")
  require_that(derivation.exit_code_of_the_guard == 0, "this gate could not derive the verification key that the second-contribution case needs", derivation.read_captured_standard_error_text()[-300:])
  make_the_record_hold_the_current_sha256_of_these_installed_files_of_a_copy(directory, record, [proving_key_file_name, "verification_key.json"])


DAMAGED_COPIES_OF_THE_SMALLER_R8_PARAMETER_SET: Tuple[DamagedCopyOfAParameterSetThatTheToolMustNotPass, ...] = (
  DamagedCopyOfAParameterSetThatTheToolMustNotPass(
    "one_bit_of_the_proving_key_flipped", "one bit in the middle of the proving key flipped (the record unchanged)", damage_by_flipping_one_bit_of_the_proving_key, False,
    (STEP_THE_SHA_256_OF_THE_PROVING_KEY_EQUALS_THE_RECORD,),
    (STEP_THE_SHA_256_OF_THE_WEBASSEMBLY_FILE_EQUALS_THE_RECORD, STEP_THE_SHA_256_OF_THE_VERIFICATION_KEY_EQUALS_THE_RECORD, STEP_THE_RECOMPILED_CIRCUIT_HAS_THE_RECORDED_CONSTRAINT_FILE,
     STEP_THE_VERIFICATION_KEY_EQUALS_THE_ONE_DERIVED_FROM_THE_PROVING_KEY)),
  DamagedCopyOfAParameterSetThatTheToolMustNotPass(
    "one_number_of_the_verification_key_changed", "one number of the verification key changed (the record unchanged)", damage_by_changing_one_number_of_the_verification_key, False,
    (STEP_THE_SHA_256_OF_THE_VERIFICATION_KEY_EQUALS_THE_RECORD, STEP_THE_VERIFICATION_KEY_EQUALS_THE_ONE_DERIVED_FROM_THE_PROVING_KEY),
    (STEP_THE_SHA_256_OF_THE_PROVING_KEY_EQUALS_THE_RECORD, STEP_THE_SHA_256_OF_THE_WEBASSEMBLY_FILE_EQUALS_THE_RECORD, STEP_THE_RECOMPILED_CIRCUIT_HAS_THE_RECORDED_CONSTRAINT_FILE)),
  DamagedCopyOfAParameterSetThatTheToolMustNotPass(
    "a_wrong_hash_of_the_constraint_file_recorded", "a wrong hash of the constraint file written in the record (no file changed)", damage_by_recording_a_wrong_hash_of_the_constraint_file, False,
    (STEP_THE_RECOMPILED_CIRCUIT_HAS_THE_RECORDED_CONSTRAINT_FILE,),
    (STEP_THE_SHA_256_OF_THE_PROVING_KEY_EQUALS_THE_RECORD, STEP_THE_SHA_256_OF_THE_WEBASSEMBLY_FILE_EQUALS_THE_RECORD, STEP_THE_SHA_256_OF_THE_VERIFICATION_KEY_EQUALS_THE_RECORD,
     STEP_THE_VERIFICATION_KEY_EQUALS_THE_ONE_DERIVED_FROM_THE_PROVING_KEY)),
  DamagedCopyOfAParameterSetThatTheToolMustNotPass(
    "proving_key_damaged_and_its_recorded_hash_updated_to_match", "one bit of the proving key flipped AND the record changed to hold the new hash (only the cryptographic check can see it)",
    damage_by_flipping_one_bit_of_the_proving_key_and_recording_the_new_hash_of_the_proving_key, True,
    (STEP_ZKEY_VERIFY_REPORTS_ZKEY_OK,),
    (STEP_THE_SHA_256_OF_THE_PROVING_KEY_EQUALS_THE_RECORD, STEP_THE_SHA_256_OF_THE_WEBASSEMBLY_FILE_EQUALS_THE_RECORD, STEP_THE_SHA_256_OF_THE_VERIFICATION_KEY_EQUALS_THE_RECORD,
     STEP_THE_RECOMPILED_CIRCUIT_HAS_THE_RECORDED_CONSTRAINT_FILE, STEP_THE_VERIFICATION_KEY_EQUALS_THE_ONE_DERIVED_FROM_THE_PROVING_KEY, STEP_THE_DOWNLOADED_POWERS_OF_TAU_HAS_THE_RECORDED_HASH)),
  DamagedCopyOfAParameterSetThatTheToolMustNotPass(
    "a_second_unrecorded_contribution_with_the_record_and_the_verification_key_updated_to_match", "a valid proving key with a second, unrecorded phase-2 contribution, the record and the verification key updated to match (only the count of contributions can see it)",
    damage_by_adding_a_second_unrecorded_contribution_and_recording_the_new_proving_key_and_verification_key, True,
    (STEP_THE_PROVING_KEY_HAS_EXACTLY_ONE_RECORDED_CONTRIBUTION,),
    (STEP_THE_SHA_256_OF_THE_PROVING_KEY_EQUALS_THE_RECORD, STEP_THE_SHA_256_OF_THE_WEBASSEMBLY_FILE_EQUALS_THE_RECORD, STEP_THE_SHA_256_OF_THE_VERIFICATION_KEY_EQUALS_THE_RECORD,
     STEP_THE_RECOMPILED_CIRCUIT_HAS_THE_RECORDED_CONSTRAINT_FILE, STEP_THE_VERIFICATION_KEY_EQUALS_THE_ONE_DERIVED_FROM_THE_PROVING_KEY, STEP_THE_DOWNLOADED_POWERS_OF_TAU_HAS_THE_RECORDED_HASH,
     STEP_ZKEY_VERIFY_REPORTS_ZKEY_OK)))


def find_the_one_line_that_reports_one_step_of_the_tool(lines_printed_by_the_tool: List[str], step_text_fragment: str) -> str:
  lines_of_the_step = [line for line in lines_printed_by_the_tool if step_text_fragment in line and (line.startswith("OK  ") or line.startswith("FAIL"))]
  require_that(len(lines_of_the_step) == 1, f"the tool printed {len(lines_of_the_step)} lines (not exactly one) for the step {step_text_fragment!r}", "\n".join(lines_printed_by_the_tool))
  return lines_of_the_step[0]


def check_5_the_parameter_verification_tool_reports_the_damage_that_it_says_it_reports(evidence: Dict[str, Any]) -> None:
  import verify_circuit_parameters as parameter_verification_tool  # noqa: E402  (imported here: this check is the only one that needs it, and it is the tool's function, not a copy of its logic, that is exercised)
  smaller_set_name = EXPECTED_CAPACITY_CLASSES_OF_RECIPE_R8[0].parameters_directory_name
  scratch_directory = PROJECT_ROOT / "build" / "scratch_gate_c4_0_damaged_copies_of_a_parameter_set"
  if scratch_directory.exists():
    shutil.rmtree(scratch_directory)
  evidence_of_the_cases: List[Dict[str, Any]] = []
  try:
    for case in DAMAGED_COPIES_OF_THE_SMALLER_R8_PARAMETER_SET:
      directory_of_the_copy = scratch_directory / case.case_name / smaller_set_name  # the copy keeps the name of the set: the tool prints it and names its compile folder after the circuit
      shutil.copytree(PROJECT_ROOT / "parameters" / smaller_set_name, directory_of_the_copy)
      record = json.loads((directory_of_the_copy / "parameter_files_record.json").read_text(encoding="utf-8"))
      case.damage_the_copy_and_update_its_record_as_the_case_says(directory_of_the_copy, record)
      started = time.monotonic()
      text_printed_by_the_tool = io.StringIO()
      with contextlib.redirect_stdout(text_printed_by_the_tool):
        failures_returned_by_the_tool = parameter_verification_tool.verify_one_parameter_directory(directory_of_the_copy, skip_powers_of_tau_check=not case.the_powers_of_tau_check_is_run)
      lines_printed_by_the_tool = text_printed_by_the_tool.getvalue().splitlines()
      failed_lines = [line for line in lines_printed_by_the_tool if line.startswith("FAIL")]
      require_that(len(failed_lines) == len(failures_returned_by_the_tool) and failures_returned_by_the_tool,
                   f"case {case.case_name}: the tool returned {len(failures_returned_by_the_tool)} failures and printed {len(failed_lines)} FAIL lines for a copy that is damaged ({case.what_was_done_to_the_copy})", "\n".join(lines_printed_by_the_tool))
      expected_number_of_step_lines = len(STEPS_THAT_DO_NOT_NEED_THE_POWERS_OF_TAU_CHECK) + (len(STEPS_OF_THE_POWERS_OF_TAU_CHECK) if case.the_powers_of_tau_check_is_run else 0)
      step_lines_in_the_order_printed = [line for line in lines_printed_by_the_tool if line.startswith("OK  ") or line.startswith("FAIL")]
      require_that(len(step_lines_in_the_order_printed) == expected_number_of_step_lines,
                   f"case {case.case_name}: the tool printed {len(step_lines_in_the_order_printed)} step lines, this gate knows {expected_number_of_step_lines} steps (a step was added or dropped in the tool: describe it here)", "\n".join(lines_printed_by_the_tool))
      for step_text_fragment in case.steps_that_must_be_reported_as_failed:
        line = find_the_one_line_that_reports_one_step_of_the_tool(lines_printed_by_the_tool, step_text_fragment)
        require_that(line.startswith("FAIL"), f"case {case.case_name}: the tool did not report as failed the step {step_text_fragment!r} although {case.what_was_done_to_the_copy}", line)
      for step_text_fragment in case.steps_that_must_be_reported_ok:
        line = find_the_one_line_that_reports_one_step_of_the_tool(lines_printed_by_the_tool, step_text_fragment)
        require_that(line.startswith("OK  "), f"case {case.case_name}: the tool reported as failed the step {step_text_fragment!r} that the damage did not touch ({case.what_was_done_to_the_copy})", line)
      seconds = round(time.monotonic() - started, 1)
      evidence_of_the_cases.append({"case": case.case_name, "what_was_done_to_the_copy": case.what_was_done_to_the_copy, "the_powers_of_tau_check_was_run": case.the_powers_of_tau_check_is_run,
                                    "steps_reported_as_failed": failed_lines, "number_of_steps_reported_ok": len(step_lines_in_the_order_printed) - len(failed_lines), "seconds": seconds})
      print(f"      case {case.case_name}: {case.what_was_done_to_the_copy}: {len(failed_lines)} step(s) reported as failed, the untouched steps OK ({seconds:.0f} s)")
      shutil.rmtree(scratch_directory / case.case_name)  # the copies are 26 MB each
  finally:
    shutil.rmtree(scratch_directory, ignore_errors=True)
  evidence["cases"] = evidence_of_the_cases


# The checks in their order, each as (description, function(evidence)). This gate has no shared material (every check reads the files itself), so it defines no build_shared_material():
# tools/mutation_checks_of_the_phase_2_gates.py (which runs the mutants of this gate) calls check(evidence) for a gate without that function and check(evidence, material) for a gate with it.
CHECKS = [
  ("the specification files say what the design says for both capacity classes (recipes, signals, members, conventions, mark, marks list, signed marks root, label, refusal codes and their order); "
   "the library's loader agrees; damaged copies are each reported",
   lambda evidence: check_1_the_specification_files_say_what_the_design_says_for_both_capacity_classes(evidence)),
  ("the frozen snapshot of the specification freezes R4 and R8, the real files raise no problem, a change or a removal is reported, an addition is not",
   lambda evidence: check_2_the_frozen_snapshot_freezes_r4_and_r8_and_has_teeth(evidence)),
  ("the parameter records of both classes (constraint counts, 14 public signals, sizes, development-only warning), the ignore rule that keeps the big proving keys out of git and the release manifest, with teeth",
   lambda evidence: check_3_the_parameter_records_the_ignore_rule_and_the_release_manifest(evidence)),
  ("tools/verify_circuit_parameters.py passes for both R8 sets (8 OK lines each, no FAIL, no SKIP): installed hashes, recompiled circuit, derived verification key, powers of tau, ZKey Ok!, one contribution",
   lambda evidence: check_4_the_parameter_verification_tool_passes_for_both_capacity_classes(evidence)),
  ("the parameter verification tool has teeth: on scratch copies of the 16-mark set it reports a flipped bit of the proving key, a changed verification key, a wrong recorded constraint hash, a damaged "
   "proving key whose record was updated (ZKey Ok! fails) and a second unrecorded contribution (the count fails), and still reports OK the steps that were not touched",
   lambda evidence: check_5_the_parameter_verification_tool_reports_the_damage_that_it_says_it_reports(evidence))]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("the list of checks and NUMBER_OF_CHECKS disagree")


def main() -> None:
  started = time.monotonic()
  evidence: Dict[str, Any] = {"checks": {}}
  for check_index, (description, check) in enumerate(CHECKS, start=1):
    print_check_banner(check_index, NUMBER_OF_CHECKS, description)
    evidence_of_this_check: Dict[str, Any] = {}
    check_started = time.monotonic()
    check(evidence_of_this_check)
    evidence_of_this_check["seconds"] = round(time.monotonic() - check_started, 1)
    evidence["checks"][str(check_index)] = evidence_of_this_check
    print(f"      PASS ({evidence_of_this_check['seconds']} s)")
  evidence["seconds_whole_gate"] = round(time.monotonic() - started, 1)
  toolchain.write_evidence_json("phase_c4_0_r8_specification_and_parameters", evidence)
  print(f"      whole gate {evidence['seconds_whole_gate']} s")
  print("\n=== ALL PHASE 4 R8 SPECIFICATION AND PARAMETERS (C4.0) CHECKS PASS ===")


if __name__ == "__main__":
  main()
