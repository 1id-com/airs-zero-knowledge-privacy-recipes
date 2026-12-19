"""Phase 5 gate C5.0 R5 SPECIFICATION AND PARAMETERS (builder's addition) -- the files that DEFINE recipe R5 "Break-Glass Seal" say what the design (DECISIONS F49) says, the identifier grammar
that they use is the grammar of draft-drake-agent-identity-registry-06 section 3.1, they are frozen for release 0.1.0, and the parameters of the R5 circuit are built and verified.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`): check 5 needs the proving key and the prepared powers of tau file
(downloaded and prepared on demand by tools/dev_toolchain.py; this gate itself never goes to the network except through that tool). The draft text is ../draft-drake-agent-identity-registry-06.txt
(a working-folder file: this gate runs in the working folder, never in the release copy).

Checks -- every one GATED:
  1. The specification files (spec/*.json, read directly by this gate, not through the library) hold exactly the facts written in this gate as EXPECTED_...: the recipe entry (number 5, directory,
     circuit and parameters directory names, tree depth 20, the 9 public signals in the order of the circuit, the 10 presentation members); the conventions of R5 (consonant alphabet, 4 groups
     of 5, namespace codes global 0 and test 1, the formulas of the identifier number, the entry, the box and the opening, the key rule, the public signal order, the presentation members, the
     experimental status); the three labels and their texts; the refusal code disclosure_agent_key_mismatch (once in the registry, once in the verification order, between challenge_mismatch and
     the checks of the root) and the order in which a verifier of R5 runs its checks. The library's own recipe loader returns the same values. The comparison has TEETH: eight copies of the
     specification, each with ONE change, are each reported (and a copy that is only rewritten in another layout is not).
  2. The grammar: the draft's own ABNF (section 3.1: namespace, canonical-id, group, consonant) is parsed HERE (the consonant alphabet from its hexadecimal ranges) and equals the alphabet, the
     number of groups, the group size and the namespaces of the specification and of the identifier module of the library (read through its own functions); the longest identifier of the grammar
     has 41 characters (global) and 39 (test); the comparison has TEETH: draft texts with one change (a range of the consonants, the group size, the number of groups, a namespace) are each reported.
  3. The frozen snapshot of the specification (vectors/frozen_specification_snapshot_for_release_0_1_0.json): the real files raise no problem; the snapshot FREEZES R5 (its recipe leaves, its
     conventions, its labels and its refusal code, so that changing them later is reported); with TEETH: a changed frozen value, a removed recipe, a removed error code, a changed label text and a
     changed namespace code are each reported, a mere ADDITION (a new label, a new key, a new recipe) is not.
  4. The parameter record of R5 says what was built (constraint count 11,102 as measured by prototype P-5.1, 9 public signals, the main source, the development-only warning), the installed files have
     the recorded sizes, the ignore rule of DECISIONS F46 (which keeps the big R8 proving keys out of git) does not hide any R5 file, and the release manifest TAKES the proving key along with the rest
     (DECISIONS F61, 2026-12-17: the key of R5 is 6.8 MB, small enough to ship; before F61 the manifest left every proving key out, and this gate asked for that).
  5. `tools/verify_circuit_parameters.py` passes for the R5 set: 8 OK lines (3 installed file hashes, the circuit recompiled from the source tree has the recorded constraint file, the verification key
     derived from the proving key, the powers of tau BLAKE2b-512, `ZKey Ok!`, exactly one phase-2 contribution), no FAIL, no SKIP. This is the slow check (minutes), so the mutants of
     tools/mutation_checks_of_the_phase_5_gates.py that are caught in checks 1-4 cost seconds. (The teeth of the tool itself are shown by gate C4.0 check 5; the tool is the same.)

Artifact: evidence/phase_c5_0_r5_specification_grammar_and_parameters.json
Approximate runtime: about 10 s for checks 1-4; check 5 takes 1-5 minutes (it recompiles the circuit and verifies the proving key).
"""
from __future__ import annotations

import copy
import fnmatch
import json
import re
import subprocess
import sys
import tempfile
import shutil
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import freeze_specification_snapshot as snapshot_tool  # noqa: E402
import release_to_github_directory as release_tool  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import get_recipe_definition  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.sealed_identifiers_and_boxes_for_the_disclosure_agent import (  # noqa: E402
  convert_canonical_identifier_text_to_identifier_number, convert_identifier_number_to_canonical_identifier_text)

NUMBER_OF_CHECKS = 5
SPECIFICATION_DIRECTORY = PROJECT_ROOT / "spec"
DRAFT_TEXT_FILE_NAME = "draft-drake-agent-identity-registry-06.txt"
# The draft lies next to the working folder (rfc/). A private copy of the project that the mutation tool makes (in a temporary directory) cannot see that folder, so there it is found through
# build/, where tools/mutation_checks_of_the_phase_5_gates.py puts a link to it before a run; the first file that exists is read, and a gate that finds neither fails.
DRAFT_TEXT_PATH_CANDIDATES = (PROJECT_ROOT.parent / DRAFT_TEXT_FILE_NAME, PROJECT_ROOT / "build" / DRAFT_TEXT_FILE_NAME)

# ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# WHAT THE DESIGN SAYS (DECISIONS F49; the draft's Section 5.5 and Appendix B; the draft registry-06 section 3.1), written here independently of the specification files that are checked against it.
EXPECTED_RECIPE_NAME = "sealed-identifier-for-disclosure-agent"
EXPECTED_RECIPE_NUMBER = 5
EXPECTED_DIRECTORY_NAME = "r5-sealed-identifier-for-disclosure-agent"
EXPECTED_PARAMETERS_DIRECTORY_NAME = "r5-sealed-identifier-for-disclosure-agent"
EXPECTED_CIRCUIT_NAME = "r5_sealed_identifier_for_disclosure_agent_tree_depth_20"
EXPECTED_TREE_DEPTH_OF_THE_LIST_OF_AGENTS = 20
EXPECTED_CONSTRAINT_COUNT = 11102  # measured by prototype P-5.1 and by gate C5.1 (the circuit with the sealed entry, the nickname, the key checks and the box)
EXPECTED_PUBLIC_SIGNAL_ORDER: Tuple[str, ...] = (
  "list_root", "nickname", "box_ephemeral_public_key_x", "box_ephemeral_public_key_y", "box_masked_identifier", "scope", "challenge", "disclosure_agent_public_key_x", "disclosure_agent_public_key_y")
EXPECTED_PRESENTATION_MEMBER_NAMES: Tuple[str, ...] = ("format", "recipe", "list", "list_root", "scope", "challenge", "nickname", "disclosure_agent_public_key", "box", "proof")
EXPECTED_CONSONANT_ALPHABET = "bcdfghjkmnpqrstvwxz"  # the 19 consonants (the draft's ABNF: b c d f g h j k m n p q r s t v w x z)
EXPECTED_NUMBER_OF_GROUPS = 4
EXPECTED_CONSONANTS_PER_GROUP = 5
EXPECTED_NAMESPACE_CODES = {"global": 0, "test": 1}
EXPECTED_NAME_AND_TEXT_OF_THE_LABELS_OF_R5: Dict[str, str] = {
  "sealed_entry": "airs-zkpr-v1/sealed-entry", "seal_key": "airs-zkpr-v1/seal-key", "seal_stream": "airs-zkpr-v1/seal-stream"}
EXPECTED_REFUSAL_CODE_OF_R5 = "disclosure_agent_key_mismatch"
EXPECTED_CHAIN_OF_CHECKS_OF_A_VERIFIER_OF_R5: Tuple[str, ...] = (
  "presentation_wrong_recipe", "presentation_field_missing", "presentation_field_malformed", "scope_mismatch", "challenge_mismatch", "disclosure_agent_key_mismatch", "roots_not_verified",
  "root_not_trusted", "root_too_old", "root_issued_in_the_future", "root_depth_mismatch", "list_too_small", "proof_malformed", "proof_invalid", "challenge_already_used")
EXPECTED_LONGEST_IDENTIFIER_LENGTH_BY_NAMESPACE = {"global": 41, "test": 39}
# What the ignore rule of DECISIONS F46 must not cover: no R5 file.
EXPECTED_GIT_IGNORE_RULE_FOR_THE_BIG_R8_PROVING_KEYS = "/parameters/r8-*/*.zkey"
# ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------


def require_that(condition: Any, description_of_what_must_hold: str, details: str = "") -> None:
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold} {details}".strip())


def print_check_banner(check_index: int, check_count: int, description: str) -> None:
  print(f"[{check_index}/{check_count}] {description} ...")


def read_json_file(path: Path) -> Any:
  return json.loads(path.read_text(encoding="utf-8"))


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ check 1
def list_the_differences_between_a_specification_directory_and_the_design_of_recipe_r5(specification_directory: Path) -> List[str]:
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

  # --- the recipe entry
  expect_equal("the recipes that carry the number 5", sorted(name for name, entry in recipes.items() if entry.get("recipe_number") == EXPECTED_RECIPE_NUMBER), [EXPECTED_RECIPE_NAME])
  entry = recipes.get(EXPECTED_RECIPE_NAME, {})
  prefix = f"recipe {EXPECTED_RECIPE_NAME}"
  expect_equal(f"{prefix}: directory", entry.get("directory"), EXPECTED_DIRECTORY_NAME)
  expect_equal(f"{prefix}: circuit_name", entry.get("circuit_name"), EXPECTED_CIRCUIT_NAME)
  expect_equal(f"{prefix}: parameters_directory", entry.get("parameters_directory"), EXPECTED_PARAMETERS_DIRECTORY_NAME)
  expect_equal(f"{prefix}: tree_depth", entry.get("tree_depth"), EXPECTED_TREE_DEPTH_OF_THE_LIST_OF_AGENTS)
  expect_equal(f"{prefix}: public_signal_order", tuple(entry.get("public_signal_order", ())), EXPECTED_PUBLIC_SIGNAL_ORDER)
  expect_equal(f"{prefix}: presentation_members", tuple(entry.get("presentation_members", ())), EXPECTED_PRESENTATION_MEMBER_NAMES)
  expect_equal(f"{prefix}: no marks tree (that is a member of recipe R8 only)", "marks_tree_depth" in entry, False)

  # --- the conventions of R5
  sealed = conventions_file.get("sealed_identifier", {})
  expect_equal("sealed_identifier.consonant_alphabet", sealed.get("consonant_alphabet"), EXPECTED_CONSONANT_ALPHABET)
  expect_equal("sealed_identifier.number_of_groups", sealed.get("number_of_groups"), EXPECTED_NUMBER_OF_GROUPS)
  expect_equal("sealed_identifier.consonants_per_group", sealed.get("consonants_per_group"), EXPECTED_CONSONANTS_PER_GROUP)
  expect_equal("sealed_identifier.namespace_codes", sealed.get("namespace_codes"), EXPECTED_NAMESPACE_CODES)
  for member_name, fragments_that_the_text_must_hold in (
      ("identifier_grammar", ("urn:aid:<namespace>:id-ccccc-ccccc-ccccc-ccccc", "global or test", "19 consonants", "41 characters", "a handle is NOT a canonical identifier")),
      ("reserved_namespace_codes", ("2 to 7", "reserved", "refused by the decoder")),
      ("identifier_number", ("v = 8 * N + namespace_code", "base 19", "b is 0", "z is 18")),
      ("identifier_number_range", ("0 <= v < 8 * 19^20", "2^88")),
      ("entry", ("entry = H(label sealed_entry, commitment, v)", "H(label list_entry, Ax, Ay)", "the agent cannot seal another identifier")),
      ("box", ("R = r * Base8", "1 <= r <= l - 1", "S = r * pk", "k = H(label seal_key, Sx, Sy)", "c = (v + H(label seal_stream, k))", "no authentication tag")),
      ("opening", ("S = d * R", "pk = d * Base8", "v = (c - H(label seal_stream, k))", "valid identifier number")),
      ("key_of_the_disclosure_agent", ("prime-order subgroup", "not the neutral point", "x = 0", "order 4 or 8", "the prover refuses any key that is not in the prime-order subgroup",
                                      "the verifier compares the key of the presentation with the key of its own policy")),
      ("presentation_members", ("[x, y]", "[R x, R y, c]")),
      ("status", ("experimental", "NOT prove the cryptographic strength of the box", "not been independently reviewed"))):
    text = sealed.get(member_name)
    if not isinstance(text, str):
      differences.append(f"sealed_identifier.{member_name} is missing or not a text")
      continue
    for fragment in fragments_that_the_text_must_hold:
      if fragment not in text:
        differences.append(f"sealed_identifier.{member_name} does not say {fragment!r}")
  expected_signal_text = ", ".join(EXPECTED_PUBLIC_SIGNAL_ORDER)
  if not str(sealed.get("public_signal_order", "")).startswith(expected_signal_text):
    differences.append(f"sealed_identifier.public_signal_order does not begin with the signals {expected_signal_text!r} in the order of the circuit")

  # --- the labels
  label_by_name = {item.get("name"): item.get("label_text") for item in labels_file.get("labels", [])}
  for name, text in EXPECTED_NAME_AND_TEXT_OF_THE_LABELS_OF_R5.items():
    expect_equal(f"the label {name}", label_by_name.get(name), text)
  expect_equal("the number of distinct label texts equals the number of labels (no two labels share a text)", len(set(label_by_name.values())), len(label_by_name))

  # --- the refusal code and the order of the checks
  names_in_the_registry = [item.get("code") for item in codes_file.get("codes", [])]
  verification_order = list(codes_file.get("verification_order", []))
  expect_equal("the registry has no code twice", len(set(names_in_the_registry)), len(names_in_the_registry))
  expect_equal("the verification order has no code twice", len(set(verification_order)), len(verification_order))
  expect_equal("the registry and the verification order name the same codes", sorted(names_in_the_registry), sorted(verification_order))
  expect_equal(f"the code {EXPECTED_REFUSAL_CODE_OF_R5} appears once in the registry", names_in_the_registry.count(EXPECTED_REFUSAL_CODE_OF_R5), 1)
  chain_of_r5 = [code for code in verification_order if code in set(EXPECTED_CHAIN_OF_CHECKS_OF_A_VERIFIER_OF_R5)]
  expect_equal("the order in which a verifier of R5 runs its checks (the codes of R5 and of the checks it shares, in the order of the specification)", tuple(chain_of_r5), EXPECTED_CHAIN_OF_CHECKS_OF_A_VERIFIER_OF_R5)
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


def swap_two_public_signal_names_of_the_r5_recipe(value: Any) -> None:
  order = value["recipes"][EXPECTED_RECIPE_NAME]["public_signal_order"]
  order[2], order[3] = order[3], order[2]


def drop_the_box_member_from_the_presentation_of_the_r5_recipe(value: Any) -> None:
  value["recipes"][EXPECTED_RECIPE_NAME]["presentation_members"].remove("box")


def change_the_namespace_code_of_test(value: Any) -> None:
  value["sealed_identifier"]["namespace_codes"]["test"] = 2


def change_the_number_of_groups(value: Any) -> None:
  value["sealed_identifier"]["number_of_groups"] = 3


def change_the_consonant_alphabet(value: Any) -> None:
  value["sealed_identifier"]["consonant_alphabet"] = "bcdfghjklmnpqrstvwxz"  # an l put in: a letter that the grammar does not have


def change_the_text_of_the_label_seal_key(value: Any) -> None:
  for item in value["labels"]:
    if item["name"] == "seal_key":
      item["label_text"] = "airs-zkpr-v1/seal-key-changed"


def move_the_key_mismatch_code_in_front_of_the_challenge_mismatch_code(value: Any) -> None:
  order = value["verification_order"]
  order.remove(EXPECTED_REFUSAL_CODE_OF_R5)
  order.insert(order.index("challenge_mismatch"), EXPECTED_REFUSAL_CODE_OF_R5)


def take_the_experimental_status_out_of_the_conventions_of_r5(value: Any) -> None:
  value["sealed_identifier"]["status"] = "stable"


# (description of the damage, the file that is damaged, the damage); each must be reported by the comparison of check 1
DAMAGED_COPIES_OF_THE_SPECIFICATION_FOR_THE_TEETH_OF_CHECK_1: List[Tuple[str, str, Callable[[Any], None]]] = [
  ("two public signals of the R5 circuit swapped", "recipes_circuits_and_presentation_formats.json", swap_two_public_signal_names_of_the_r5_recipe),
  ("the box member is missing from the presentation of the R5 recipe", "recipes_circuits_and_presentation_formats.json", drop_the_box_member_from_the_presentation_of_the_r5_recipe),
  ("the namespace code of test changed", "protocol_conventions.json", change_the_namespace_code_of_test),
  ("the number of groups of the identifier changed", "protocol_conventions.json", change_the_number_of_groups),
  ("a letter put into the consonant alphabet", "protocol_conventions.json", change_the_consonant_alphabet),
  ("the text of the label seal_key changed", "hash_domain_separation_labels.json", change_the_text_of_the_label_seal_key),
  ("the refusal code of R5 moved in front of challenge_mismatch", "error_codes.json", move_the_key_mismatch_code_in_front_of_the_challenge_mismatch_code),
  ("the experimental status of R5 taken out", "protocol_conventions.json", take_the_experimental_status_out_of_the_conventions_of_r5)]


def check_1_the_specification_files_say_what_the_design_says_for_r5(evidence: Dict[str, Any]) -> None:
  differences = list_the_differences_between_a_specification_directory_and_the_design_of_recipe_r5(SPECIFICATION_DIRECTORY)
  require_that(not differences, "the specification files differ from the design of recipe R5", json.dumps(differences, indent=1))
  loaded = get_recipe_definition(EXPECTED_RECIPE_NAME)
  require_that((loaded.recipe_number, loaded.directory_name, loaded.circuit_name, loaded.parameters_directory_name, loaded.tree_depth)
               == (EXPECTED_RECIPE_NUMBER, EXPECTED_DIRECTORY_NAME, EXPECTED_CIRCUIT_NAME, EXPECTED_PARAMETERS_DIRECTORY_NAME, EXPECTED_TREE_DEPTH_OF_THE_LIST_OF_AGENTS),
               "the library's recipe loader gives other values than the specification for R5", str(loaded))
  require_that(loaded.public_signal_order == EXPECTED_PUBLIC_SIGNAL_ORDER and loaded.presentation_member_names == EXPECTED_PRESENTATION_MEMBER_NAMES,
               "the library's recipe loader gives other signals or members than the specification for R5")
  damaged_copies_that_were_reported: List[str] = []
  with tempfile.TemporaryDirectory(prefix="airs_zkpr_c5_0_") as temporary_directory_name:
    for index, (description, file_name, damage) in enumerate(DAMAGED_COPIES_OF_THE_SPECIFICATION_FOR_THE_TEETH_OF_CHECK_1):
      copy_directory = make_a_copy_of_the_specification_directory_in(Path(temporary_directory_name) / f"damaged_{index}")
      rewrite_one_json_file_of_a_specification_copy(copy_directory, file_name, damage)
      require_that(list_the_differences_between_a_specification_directory_and_the_design_of_recipe_r5(copy_directory), f"control: the comparison did not report the damaged copy ({description})")
      damaged_copies_that_were_reported.append(description)
    # a copy that is only REWRITTEN (the same values, another layout) is not reported: the comparison reads values and not bytes
    undamaged_copy_directory = make_a_copy_of_the_specification_directory_in(Path(temporary_directory_name) / "rewritten_only")
    for file_name in ("recipes_circuits_and_presentation_formats.json", "protocol_conventions.json", "error_codes.json", "hash_domain_separation_labels.json"):
      rewrite_one_json_file_of_a_specification_copy(undamaged_copy_directory, file_name, lambda value: None)
    require_that(not list_the_differences_between_a_specification_directory_and_the_design_of_recipe_r5(undamaged_copy_directory), "control: a copy with the same values in another layout was reported")
  evidence["differences_of_the_real_files"] = 0
  evidence["damaged_copies_that_were_reported"] = damaged_copies_that_were_reported
  print("      the R5 recipe (9 public signals in circuit order, 10 presentation members), the conventions (alphabet, groups, namespace codes, the formulas, the key rule, the status), the three labels,")
  print(f"      the refusal code and the order of the checks equal the design; the library's recipe loader agrees; {len(damaged_copies_that_were_reported)} damaged copies are each reported, a rewritten copy is not")


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ check 2
def parse_the_consonant_alphabet_from_the_hexadecimal_ranges_of_the_draft_abnf(draft_text: str) -> str:
  """The draft's ABNF (registry-06 section 3.1): `consonant = %x62-64 / %x66-68 / ...` over several lines, up to the next rule. Each %xHH-HH is a range, each %xHH a single character."""
  match = re.search(r"^\s*consonant\s*=\s*((?:%x[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2})?\s*(?:/\s*)?)+)", draft_text, re.MULTILINE)
  if match is None:
    raise AssertionError("the draft has no ABNF rule `consonant = %x..`")
  characters: List[str] = []
  for token in re.findall(r"%x([0-9A-Fa-f]{2})(?:-([0-9A-Fa-f]{2}))?", match.group(1)):
    low = int(token[0], 16)
    high = int(token[1], 16) if token[1] else low
    characters.extend(chr(code) for code in range(low, high + 1))
  return "".join(characters)


def list_the_differences_between_the_draft_text_and_the_grammar_of_the_design(draft_text: str) -> List[str]:
  """Check 2 as a function of the draft text, so that the TEETH controls can hand it a damaged text."""
  differences: List[str] = []
  try:
    alphabet_of_the_draft = parse_the_consonant_alphabet_from_the_hexadecimal_ranges_of_the_draft_abnf(draft_text)
  except AssertionError as problem:
    return [str(problem)]
  if alphabet_of_the_draft != EXPECTED_CONSONANT_ALPHABET:
    differences.append(f"the consonants of the draft's ABNF are {alphabet_of_the_draft!r}, the design says {EXPECTED_CONSONANT_ALPHABET!r}")
  normalized_text = re.sub(r"\s+", " ", draft_text)
  for fragment in ('namespace = "global" / "test"', 'canonical-id = "id" 4("-" group)', "group = 5consonant", "; b c d f g h j k m n p q r s t v w x z"):
    if fragment not in normalized_text:
      differences.append(f"the draft's ABNF does not say {fragment!r}")
  return differences


def make_the_draft_texts_that_each_have_one_change_of_the_grammar(draft_text: str) -> List[Tuple[str, str]]:
  damaged: List[Tuple[str, str]] = []
  for description, old, new in (
      ("a range of the consonants changed (the r-t range now ends at u)", "%x70-74", "%x70-75"),
      ("the single consonant z removed", "%x76-78 / %x7A", "%x76-78"),
      ("the group size changed", "group        = 5consonant", "group        = 4consonant"),
      ("the number of groups changed", 'canonical-id = "id" 4("-" group)', 'canonical-id = "id" 3("-" group)'),
      ("the namespace test removed", 'namespace    = "global" / "test"', 'namespace    = "global"')):
    require_that(draft_text.count(old) == 1, f"control: the text {old!r} must appear exactly once in the draft so that it can be damaged", f"it appears {draft_text.count(old)} times")
    damaged.append((description, draft_text.replace(old, new, 1)))
  return damaged


def check_2_the_grammar_of_the_draft_equals_the_grammar_of_the_specification_and_the_library(evidence: Dict[str, Any]) -> None:
  existing_draft_text_paths = [path for path in DRAFT_TEXT_PATH_CANDIDATES if path.is_file()]
  require_that(existing_draft_text_paths, f"the draft text is not there (looked at {[str(path) for path in DRAFT_TEXT_PATH_CANDIDATES]}): this gate runs in the working folder, next to the draft")
  draft_text = existing_draft_text_paths[0].read_text(encoding="utf-8")
  differences = list_the_differences_between_the_draft_text_and_the_grammar_of_the_design(draft_text)
  require_that(not differences, "the draft's grammar differs from the design", json.dumps(differences, indent=1))
  alphabet_of_the_draft = parse_the_consonant_alphabet_from_the_hexadecimal_ranges_of_the_draft_abnf(draft_text)
  require_that(len(alphabet_of_the_draft) == 19, "the draft's alphabet must have 19 consonants", alphabet_of_the_draft)
  sealed = read_json_file(SPECIFICATION_DIRECTORY / "protocol_conventions.json")["sealed_identifier"]
  require_that((sealed["consonant_alphabet"], sealed["number_of_groups"], sealed["consonants_per_group"], sealed["namespace_codes"])
               == (alphabet_of_the_draft, EXPECTED_NUMBER_OF_GROUPS, EXPECTED_CONSONANTS_PER_GROUP, EXPECTED_NAMESPACE_CODES), "the grammar of the specification differs from the grammar of the draft")
  # the library's own identifier functions: the longest identifier of the grammar, the first and the last, and the namespaces
  longest_length_by_namespace: Dict[str, int] = {}
  for namespace in EXPECTED_NAMESPACE_CODES:
    for body_character in (alphabet_of_the_draft[0], alphabet_of_the_draft[-1]):
      identifier_text = f"urn:aid:{namespace}:id-" + "-".join(body_character * 5 for _ in range(4))
      number = convert_canonical_identifier_text_to_identifier_number(identifier_text)
      require_that(convert_identifier_number_to_canonical_identifier_text(number) == identifier_text, f"the library does not round-trip {identifier_text}")
      longest_length_by_namespace[namespace] = len(identifier_text)
  require_that(longest_length_by_namespace == EXPECTED_LONGEST_IDENTIFIER_LENGTH_BY_NAMESPACE, "the longest identifier of the grammar has other lengths than the design says", str(longest_length_by_namespace))
  # a namespace or a letter that the draft does not have is refused by the library
  for text_that_is_not_an_identifier in ("urn:aid:other:id-bcdfg-bcdfg-bcdfg-bcdfg", "urn:aid:global:id-bcdfl-bcdfg-bcdfg-bcdfg", "urn:aid:global:id-bcdf-bcdfg-bcdfg-bcdfg"):
    try:
      convert_canonical_identifier_text_to_identifier_number(text_that_is_not_an_identifier)
    except ValueError:
      continue
    raise AssertionError(f"the library accepted {text_that_is_not_an_identifier!r}, which is not a canonical identifier of the draft's grammar")
  damaged_texts_that_were_reported: List[str] = []
  for description, damaged_text in make_the_draft_texts_that_each_have_one_change_of_the_grammar(draft_text):
    require_that(list_the_differences_between_the_draft_text_and_the_grammar_of_the_design(damaged_text), f"control: the comparison did not report the damaged draft text ({description})")
    damaged_texts_that_were_reported.append(description)
  require_that(list_the_differences_between_the_draft_text_and_the_grammar_of_the_design(draft_text.replace("\n", "\r\n")) == [], "control: a draft text with another line ending was reported")
  evidence["alphabet_parsed_from_the_draft"] = alphabet_of_the_draft
  evidence["longest_identifier_length_by_namespace"] = longest_length_by_namespace
  evidence["damaged_draft_texts_that_were_reported"] = damaged_texts_that_were_reported
  print(f"      the consonants parsed from the draft's ABNF ranges are {alphabet_of_the_draft!r} (19), equal to the specification's; 4 groups of 5; namespaces global and test; the longest identifiers have")
  print(f"      {longest_length_by_namespace['global']} and {longest_length_by_namespace['test']} characters and the library round-trips them; {len(damaged_texts_that_were_reported)} damaged draft texts are each reported")


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ check 3
def list_the_problems_of_a_specification_copy_against_the_frozen_snapshot(copy_directory: Path) -> List[str]:
  return snapshot_tool.list_problems_comparing_frozen_snapshot_to_specification_directory(snapshot_tool.load_frozen_snapshot(), copy_directory)


def remove_the_r5_recipe(value: Any) -> None:
  del value["recipes"][EXPECTED_RECIPE_NAME]


def remove_the_error_code_disclosure_agent_key_mismatch(value: Any) -> None:
  value["codes"] = [item for item in value["codes"] if item["code"] != EXPECTED_REFUSAL_CODE_OF_R5]


def change_a_frozen_value_that_no_r5_expectation_names(value: Any) -> None:
  value["allowed_clock_skew_in_seconds"] = 301  # a frozen value of the formats file that no R5 expectation of check 1 names: only the snapshot can see this change


def add_a_new_label(value: Any) -> None:
  value["labels"].append({"name": "zz_label_added_after_the_freeze", "label_text": "airs-zkpr-v1/zz-label-added-after-the-freeze", "used_in": "a gate control"})


def add_a_new_convention_key_to_the_sealed_identifier_conventions(value: Any) -> None:
  value["sealed_identifier"]["zz_convention_added_after_the_freeze"] = {"meaning": "a gate control"}


def add_a_new_recipe_to_the_formats_file(value: Any) -> None:
  value["recipes"]["zz-recipe-added-after-the-freeze"] = copy.deepcopy(value["recipes"][EXPECTED_RECIPE_NAME])


def check_3_the_frozen_snapshot_freezes_r5_and_has_teeth(evidence: Dict[str, Any]) -> None:
  snapshot = snapshot_tool.load_frozen_snapshot()
  problems = list_the_problems_of_a_specification_copy_against_the_frozen_snapshot(SPECIFICATION_DIRECTORY)
  require_that(not problems, "the specification files differ from the frozen snapshot (a change, not an addition, of a frozen value)", json.dumps(problems, indent=1))
  recipe_leaves = snapshot["recipes_formats_leaves_by_path"]
  convention_leaves = snapshot["protocol_conventions_leaves_by_path"]
  prefix = f"/recipes/{EXPECTED_RECIPE_NAME}/"
  require_that(recipe_leaves.get(prefix + "recipe_number") == EXPECTED_RECIPE_NUMBER and recipe_leaves.get(prefix + "circuit_name") == EXPECTED_CIRCUIT_NAME
               and recipe_leaves.get(prefix + "parameters_directory") == EXPECTED_PARAMETERS_DIRECTORY_NAME,
               f"the snapshot does not freeze the recipe {EXPECTED_RECIPE_NAME} (the deliberate refresh with `tools/freeze_specification_snapshot.py --write` is missing)",
               str({key: value for key, value in recipe_leaves.items() if key.startswith(prefix)}))
  require_that([recipe_leaves.get(f"{prefix}public_signal_order[{position}]") for position in range(len(EXPECTED_PUBLIC_SIGNAL_ORDER))] == list(EXPECTED_PUBLIC_SIGNAL_ORDER),
               "the snapshot does not freeze the public signals of R5 in order")
  require_that([recipe_leaves.get(f"{prefix}presentation_members[{position}]") for position in range(len(EXPECTED_PRESENTATION_MEMBER_NAMES))] == list(EXPECTED_PRESENTATION_MEMBER_NAMES),
               "the snapshot does not freeze the presentation members of R5 in order")
  require_that(snapshot["labels_by_name"].get("sealed_entry") == EXPECTED_NAME_AND_TEXT_OF_THE_LABELS_OF_R5["sealed_entry"]
               and snapshot["labels_by_name"].get("seal_key") == EXPECTED_NAME_AND_TEXT_OF_THE_LABELS_OF_R5["seal_key"]
               and snapshot["labels_by_name"].get("seal_stream") == EXPECTED_NAME_AND_TEXT_OF_THE_LABELS_OF_R5["seal_stream"], "the snapshot does not hold the three labels of R5 with their texts")
  require_that(EXPECTED_REFUSAL_CODE_OF_R5 in snapshot["error_code_names"], "the snapshot does not hold the refusal code of R5")
  require_that(any(key.startswith("/sealed_identifier/") for key in convention_leaves), "the snapshot does not freeze the conventions of R5")
  require_that(convention_leaves.get("/sealed_identifier/consonant_alphabet") == EXPECTED_CONSONANT_ALPHABET and convention_leaves.get("/sealed_identifier/namespace_codes/global") == 0
               and convention_leaves.get("/sealed_identifier/namespace_codes/test") == 1 and convention_leaves.get("/sealed_identifier/number_of_groups") == EXPECTED_NUMBER_OF_GROUPS,
               "the snapshot does not freeze the alphabet, the namespace codes and the number of groups of the identifier")
  require_that(any(key.startswith("/recipes/speed-limit-numbered-tickets/") for key in recipe_leaves) and any(key.startswith("/recipes/invisible-reputation-16-marks/") for key in recipe_leaves),
               "the snapshot no longer freezes R4 and R8 (a refresh must keep what was frozen)")
  problems_found_in_damaged_copies: Dict[str, List[str]] = {}
  with tempfile.TemporaryDirectory(prefix="airs_zkpr_c5_0_") as temporary_directory_name:
    for description, file_name, damage in (
        ("a frozen value of the formats file changed", "recipes_circuits_and_presentation_formats.json", change_a_frozen_value_that_no_r5_expectation_names),
        ("the R5 recipe removed", "recipes_circuits_and_presentation_formats.json", remove_the_r5_recipe),
        ("two public signals of the R5 circuit swapped", "recipes_circuits_and_presentation_formats.json", swap_two_public_signal_names_of_the_r5_recipe),
        ("the error code disclosure_agent_key_mismatch removed", "error_codes.json", remove_the_error_code_disclosure_agent_key_mismatch),
        ("the text of the label seal_key changed", "hash_domain_separation_labels.json", change_the_text_of_the_label_seal_key),
        ("the namespace code of test changed", "protocol_conventions.json", change_the_namespace_code_of_test)):
      copy_directory = make_a_copy_of_the_specification_directory_in(Path(temporary_directory_name) / f"damaged_{len(problems_found_in_damaged_copies)}")
      rewrite_one_json_file_of_a_specification_copy(copy_directory, file_name, damage)
      problems_of_the_copy = list_the_problems_of_a_specification_copy_against_the_frozen_snapshot(copy_directory)
      require_that(problems_of_the_copy, f"control: the frozen snapshot did not report the damaged copy ({description})")
      problems_found_in_damaged_copies[description] = problems_of_the_copy
    for description, file_name, addition in (
        ("a new label", "hash_domain_separation_labels.json", add_a_new_label),
        ("a new convention key of R5", "protocol_conventions.json", add_a_new_convention_key_to_the_sealed_identifier_conventions),
        ("a new recipe", "recipes_circuits_and_presentation_formats.json", add_a_new_recipe_to_the_formats_file)):
      copy_directory = make_a_copy_of_the_specification_directory_in(Path(temporary_directory_name) / f"addition_{description.replace(' ', '_')}")
      rewrite_one_json_file_of_a_specification_copy(copy_directory, file_name, addition)
      problems_of_the_copy = list_the_problems_of_a_specification_copy_against_the_frozen_snapshot(copy_directory)
      require_that(not problems_of_the_copy, f"control: a mere addition ({description}) was reported although additions are allowed", json.dumps(problems_of_the_copy))
  evidence["frozen_recipe_leaves"] = len(recipe_leaves)
  evidence["frozen_convention_leaves"] = len(convention_leaves)
  evidence["frozen_labels"] = len(snapshot["labels_by_name"])
  evidence["frozen_error_codes"] = len(snapshot["error_code_names"])
  evidence["problems_reported_for_each_damaged_copy"] = {description: len(problems) for description, problems in problems_found_in_damaged_copies.items()}
  print(f"      the real files raise no problem against the snapshot; it freezes R5 ({len(recipe_leaves)} recipe leaves, {len(convention_leaves)} convention leaves, {len(snapshot['labels_by_name'])} labels,")
  print(f"      {len(snapshot['error_code_names'])} error codes) and still R4 and R8; a changed frozen value, a removed recipe, a swapped signal, a removed code, a changed label and a changed namespace code are each")
  print("      reported; a new label, a new convention key and a new recipe are not")


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ check 4
def convert_a_git_ignore_rule_to_the_path_pattern_it_means(rule_text: str) -> str:
  """The ONE rule shape this gate understands: an anchored pattern such as `/parameters/r8-*/*.zkey` (a leading slash anchors it at the top of the project)."""
  require_that(rule_text.startswith("/") and "**" not in rule_text and "!" not in rule_text, "the ignore rule has a shape that this gate does not understand", rule_text)
  return rule_text[1:]


def list_the_problems_of_the_ignore_rule_and_the_release_manifest_for_the_r5_files(git_ignore_text: str, manifest: Dict[str, Any], zkey_paths: Sequence[str], other_parameter_paths: Sequence[str]) -> List[str]:
  problems: List[str] = []
  rule_lines = [line.strip() for line in git_ignore_text.splitlines() if line.strip() == EXPECTED_GIT_IGNORE_RULE_FOR_THE_BIG_R8_PROVING_KEYS]
  if len(rule_lines) != 1:
    problems.append(f"the rule {EXPECTED_GIT_IGNORE_RULE_FOR_THE_BIG_R8_PROVING_KEYS!r} must appear exactly once in .gitignore (found {len(rule_lines)} times)")
  else:
    pattern = convert_a_git_ignore_rule_to_the_path_pattern_it_means(rule_lines[0])
    for path in list(zkey_paths) + list(other_parameter_paths):
      if fnmatch.fnmatchcase(path, pattern):
        problems.append(f"the ignore rule hides {path}, which must stay in git (only the big R8 proving keys are fetched rather than kept)")
  include_expressions = [release_tool.convert_glob_pattern_to_regular_expression(pattern) for pattern in manifest.get("include", [])]
  exclude_expressions = [release_tool.convert_glob_pattern_to_regular_expression(pattern) for pattern in manifest.get("exclude", [])]
  # DECISIONS F61: the proving key of R5 (6.8 MB) is copied to the release like the rest; only the big keys (R8, Level B) are fetched, and the manifest names those
  for path in list(zkey_paths) + list(other_parameter_paths):
    if not any(expression.match(path) for expression in include_expressions) or any(expression.match(path) for expression in exclude_expressions):
      problems.append(f"the release manifest does not take {path}")
  return problems


def check_4_the_parameter_record_the_ignore_rule_and_the_release_manifest(evidence: Dict[str, Any]) -> None:
  directory = PROJECT_ROOT / "parameters" / EXPECTED_PARAMETERS_DIRECTORY_NAME
  require_that(directory.is_dir(), f"the parameters directory {directory} does not exist (run `make parameters`)")
  record = read_json_file(directory / "parameter_files_record.json")
  require_that(record["circuit_name"] == EXPECTED_CIRCUIT_NAME and record["parameters_directory"] == EXPECTED_PARAMETERS_DIRECTORY_NAME, "the record names another circuit or directory",
               json.dumps({key: record[key] for key in ("circuit_name", "parameters_directory")}))
  require_that(record["constraint_count"] == EXPECTED_CONSTRAINT_COUNT, "the constraint count of R5", f"recorded {record['constraint_count']}, measured by P-5.1: {EXPECTED_CONSTRAINT_COUNT}")
  require_that(record["public_input_count"] + record["output_count"] == len(EXPECTED_PUBLIC_SIGNAL_ORDER),
               f"the circuit must have {len(EXPECTED_PUBLIC_SIGNAL_ORDER)} public signals", f"{record['public_input_count']} inputs and {record['output_count']} outputs")
  require_that(record["main_source"] == f"recipes/{EXPECTED_DIRECTORY_NAME}/circuit/{EXPECTED_CIRCUIT_NAME}.circom" and (PROJECT_ROOT / record["main_source"]).is_file(),
               "the main source of the circuit is not where the design puts it", record["main_source"])
  require_that(record["setup_kind"].startswith("DEVELOPMENT ONLY, NOT A CEREMONY"), "the record must say DEVELOPMENT ONLY, NOT A CEREMONY", record["setup_kind"])
  require_that(re.fullmatch(r"[0-9a-f]{64}", record["r1cs_sha256"]) is not None, "r1cs_sha256 is not a SHA-256")
  provenance_text = (directory / "PROVENANCE.md").read_text(encoding="utf-8")
  require_that("DEVELOPMENT ONLY, NOT A CEREMONY" in provenance_text, "PROVENANCE.md does not carry the development-only warning")
  zkey_paths: List[str] = []
  other_parameter_paths: List[str] = []
  for file_name, recorded_bytes in record["installed_file_bytes"].items():
    require_that((directory / file_name).is_file() and (directory / file_name).stat().st_size == recorded_bytes, f"{file_name}: the size on disk is not the recorded size", f"recorded {recorded_bytes}")
  for file_name in sorted(record["installed_files_sha256"]) + ["parameter_files_record.json", "PROVENANCE.md"]:
    relative_path = f"parameters/{EXPECTED_PARAMETERS_DIRECTORY_NAME}/{file_name}"
    (zkey_paths if file_name.endswith(".zkey") else other_parameter_paths).append(relative_path)
  require_that(len(zkey_paths) == 1, "R5 must have exactly one proving key", str(zkey_paths))
  git_ignore_text = (PROJECT_ROOT / ".gitignore").read_text(encoding="utf-8")
  manifest = read_json_file(PROJECT_ROOT / "release" / "release_manifest.json")
  problems = list_the_problems_of_the_ignore_rule_and_the_release_manifest_for_the_r5_files(git_ignore_text, manifest, zkey_paths, other_parameter_paths)
  require_that(not problems, "the ignore rule or the release manifest does not treat the R5 parameter files as DECISIONS F46 and F61 say", json.dumps(problems, indent=1))
  # TEETH on texts: a rule too wide that would hide the R5 files, a manifest that leaves the proving key out (it is copied since F61), a manifest that takes no parameter files
  rule_that_would_hide_every_proving_key = git_ignore_text.replace(EXPECTED_GIT_IGNORE_RULE_FOR_THE_BIG_R8_PROVING_KEYS, "/parameters/r*/*.zkey")
  manifest_that_leaves_the_proving_key_out = {**manifest, "exclude": list(manifest["exclude"]) + ["parameters/r5-*/*.zkey"]}
  manifest_that_leaves_out_all_parameters = {**manifest, "include": [pattern for pattern in manifest["include"] if pattern != "parameters/**"]}
  for description, damaged_ignore_text, damaged_manifest in (
      ("a .gitignore whose rule also hides the R5 proving key", rule_that_would_hide_every_proving_key, manifest),
      ("a release manifest that leaves the R5 proving key out", git_ignore_text, manifest_that_leaves_the_proving_key_out),
      ("a release manifest that takes no parameter files", git_ignore_text, manifest_that_leaves_out_all_parameters)):
    require_that(list_the_problems_of_the_ignore_rule_and_the_release_manifest_for_the_r5_files(damaged_ignore_text, damaged_manifest, zkey_paths, other_parameter_paths),
                 f"control: the check did not report {description}")
  # when this directory is inside a git work tree, git itself must agree: it hides no R5 file
  work_tree_probe = subprocess.run(["git", "rev-parse", "--is-inside-work-tree"], cwd=PROJECT_ROOT, capture_output=True, text=True)
  git_was_asked = work_tree_probe.returncode == 0 and work_tree_probe.stdout.strip() == "true"
  if git_was_asked:
    for path in zkey_paths + other_parameter_paths:
      require_that(subprocess.run(["git", "check-ignore", "-q", path], cwd=PROJECT_ROOT).returncode == 1, f"git ignores {path}, which must stay in git")
  evidence["constraint_count"] = record["constraint_count"]
  evidence["installed_file_bytes"] = record["installed_file_bytes"]
  evidence["git_was_asked_as_well"] = git_was_asked
  print(f"      the record: {record['constraint_count']} constraints (as measured by P-5.1), {len(EXPECTED_PUBLIC_SIGNAL_ORDER)} public signals, main source in place, DEVELOPMENT ONLY, sizes on disk equal the record;")
  print("      the ignore rule of F46 hides no R5 file" + ("; git agrees" if git_was_asked else "; (not inside a git work tree: git was not asked)") + "; the release manifest takes the proving key (F61) and the rest")


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ check 5
def check_5_the_parameter_verification_tool_passes_for_the_r5_set(evidence: Dict[str, Any]) -> None:
  started = time.monotonic()
  completed = subprocess.run([sys.executable, "-u", str(PROJECT_ROOT / "tools" / "verify_circuit_parameters.py"), EXPECTED_PARAMETERS_DIRECTORY_NAME], cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=7200)
  output_lines = completed.stdout.splitlines()
  ok_lines = [line for line in output_lines if line.startswith("OK  ")]
  bad_lines = [line for line in output_lines if line.startswith("FAIL") or line.startswith("SKIP")]
  require_that(completed.returncode == 0 and not bad_lines, "tools/verify_circuit_parameters.py did not pass for the R5 set", f"exit {completed.returncode}; lines {bad_lines}; stderr tail {completed.stderr[-500:]!r}")
  require_that(len(ok_lines) == 8, "the number of OK lines is not 8 (a check that does not run is not a check that passes)", f"{len(ok_lines)} lines: {ok_lines}")
  require_that(output_lines[-1] == "CHECKED 1 parameter sets; failures: 0", "the tool's last line is not the expected summary", output_lines[-1])
  require_that(any(f"{EXPECTED_CONSTRAINT_COUNT} constraints" in line for line in ok_lines), f"the recompiled circuit does not have {EXPECTED_CONSTRAINT_COUNT} constraints", str(ok_lines))
  evidence["ok_lines"] = ok_lines
  evidence["seconds"] = round(time.monotonic() - started, 1)
  print(f"      tools/verify_circuit_parameters.py: {len(ok_lines)} OK lines (file hashes x3, recompiled constraint file, derived verification key, powers of tau BLAKE2b-512, `ZKey Ok!`, exactly one contribution) in {time.monotonic() - started:.0f} s")


# The checks in their order, each as (description, function(evidence)). This gate has no shared material (every check reads the files itself), so it defines no build_shared_material():
# tools/mutation_checks_of_the_phase_2_gates.py (which runs the mutants of this gate) calls check(evidence) for a gate without that function.
CHECKS = [
  ("the specification files say what the design says for R5 (recipe, signals, members, conventions, labels, refusal code and the order of the checks); the library's loader agrees; damaged copies are each reported",
   lambda evidence: check_1_the_specification_files_say_what_the_design_says_for_r5(evidence)),
  ("the grammar of the draft (its ABNF, parsed here) equals the grammar of the specification and of the library, the longest identifiers have 41 and 39 characters; damaged draft texts are each reported",
   lambda evidence: check_2_the_grammar_of_the_draft_equals_the_grammar_of_the_specification_and_the_library(evidence)),
  ("the frozen snapshot of the specification freezes R5 (and still R4 and R8), the real files raise no problem, a change or a removal is reported, an addition is not",
   lambda evidence: check_3_the_frozen_snapshot_freezes_r5_and_has_teeth(evidence)),
  ("the parameter record of R5 (constraint count, 9 public signals, sizes, development-only warning), the ignore rule and the release manifest, with teeth",
   lambda evidence: check_4_the_parameter_record_the_ignore_rule_and_the_release_manifest(evidence)),
  ("tools/verify_circuit_parameters.py passes for the R5 set (8 OK lines, no FAIL, no SKIP): installed hashes, recompiled circuit, derived verification key, powers of tau, ZKey Ok!, one contribution",
   lambda evidence: check_5_the_parameter_verification_tool_passes_for_the_r5_set(evidence))]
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
  toolchain.write_evidence_json("phase_c5_0_r5_specification_grammar_and_parameters", evidence)
  print(f"      whole gate {evidence['seconds_whole_gate']} s")
  print("\n=== ALL PHASE 5 R5 SPECIFICATION, GRAMMAR AND PARAMETERS (C5.0) CHECKS PASS ===")


if __name__ == "__main__":
  main()
