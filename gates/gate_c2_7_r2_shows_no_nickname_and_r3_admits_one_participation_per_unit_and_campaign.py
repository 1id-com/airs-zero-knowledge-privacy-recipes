"""Phase 2 gate C2.7 R2 AND R3 -- the Club Card shows no nickname-derived value, and One Per Unit admits each unit once per campaign.
Contract RC-09 / RC-19 (R2 and R3 behaviour), the notes of draft Section 5.3 (the replacement gap), PHASE_GATES C2.7.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`). Localhost sockets only; no other network.

What is under test is the REAL library: the Python and the JavaScript provers and verifiers of R2 and R3 (real Groth16 proofs), the participation registries of both languages, and --
in check 8 -- the real List Publisher (HTTP, SQLite) and the agent secret vault. The expectations below are written HERE, by hand, from the meaning of the contract; the nicknames
that must come out are computed by the executable relation of Appendix B (the same oracle that gate C2.1 compared with the circuit), never copied from a library's answer.

Checks -- GATED vs REPORTED:
   1. R2 has no nickname at all: GATED -- a real R2 presentation has exactly the members format, recipe, list, list_root, challenge, proof; the circuit source declares no scope or
      nickname signal; the verification key has exactly 2 public values (list_root, challenge); each member is accounted for FIELD BY FIELD (written to the evidence).
   2. no secret-derived value in an R2 presentation: GATED -- the secret, the public key, the list entry and the R1/R3 nicknames the same unit would show (5 scopes), in every
      spelling (decimal, wire hex, bare hex), appear in no member and in no string of the decoded proof; the scanner is shown to see leaks (5 planted ones are found).
   3. R2 presentations cannot be linked by a field: GATED -- among presentations of 3 units (one made by the JavaScript prover), no member is a stable tag of a unit (equal for all of
      its presentations and different between units); the same challenge twice gives different proofs; the detector is shown to see a stable nickname and a deterministic proof.
   4. R2 verifies in both languages and says nothing about a nickname: GATED -- Python- and JavaScript-made presentations are accepted by both verifiers; the result has exactly
      is_valid and reason_for_rejection; a replayed challenge is refused by both.
   5. R3 admits each unit once per campaign: GATED -- 10 steps, in both verifiers: first participation accepted with the nickname the relation gives; the same unit again with a fresh
      challenge and a fresh proof refused (participation_already_recorded); another unit and the same unit in another campaign accepted with different nicknames; a presentation for
      another campaign or origin refused (scope_mismatch) and that refusal records nothing; a damaged proof refused and records nothing; a JavaScript-made presentation accepted by Python.
   6. simultaneous presentations of one unit: GATED -- 6 presentations released at the same moment (Python threads; JavaScript promises): exactly one accepted; a planted registry that
      checks and records in two steps lets several through (negative control); the registry contract (64 callers, 64 keys, no key ambiguity) holds in both languages.
   7. nicknames of different campaigns are unrelated in the oracle: GATED (in the sense of a guard against gross mistakes, NOT a proof of unlinkability, which rests on Poseidon) -- 100
      units x 4 scopes give 400 different nicknames, none equal to a secret, a public key coordinate or any value on the public list.
   8. R3 and the publisher: GATED -- the publisher admits one entry per identifier, so a unit cannot hold a second secret on the list and cannot show a second nickname; restoring the
      same secret from the vault gives the same nickname (refused as a duplicate); a replacement entry kept off the list gives no second nickname.  REPORTED, not gated: when the
      publisher DOES admit a replacement (after a removal) the same unit shows a different nickname and is accepted again -- the replacement gap of the draft's Section 5.3 Notes.

   9. registries passed by the caller are used even when they are falsy: GATED -- regression test for a defect found while writing this gate: `challenge_registry or DEFAULT` replaced a
      caller's registry that was falsy while empty (a class with __len__) by the process-wide default, so the caller's store stayed empty and "accepted once" was not enforced there; the
      Python verifier now uses `is None`; the JavaScript verifier uses `??` so a wrong non-object value (0, false) fails loudly instead of selecting the default.

Artifact: evidence/phase_c2_7_r2_and_r3.json
Approximate runtime: 3-5 minutes (about 23 real proofs, about 50 verifications).
"""
import base64
import concurrent.futures
import copy
import json
import re
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase2_gate_helpers as helpers  # noqa: E402
import phase2_test_world_builder as world_builder  # noqa: E402
import publisher_test_support as support  # noqa: E402
from airs_zero_knowledge_privacy_recipes.agent.per_list_secret_vault import PerListSecretVault, generate_fresh_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.agent.secret_sealing_backends import SoftwareKeyFileSealingBackend  # noqa: E402
from airs_zero_knowledge_privacy_recipes.clients import ListPublisherRefusedRequest  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import (compute_list_entry_from_public_key_point,  # noqa: E402
                                                                                           compute_scoped_nickname)
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (build_scope_string_from_origin_and_period_text,  # noqa: E402
                                                                                         convert_text_to_field_element_by_purpose, encode_field_element_as_wire_text)
from airs_zero_knowledge_privacy_recipes.core.published_list_files import parse_published_list_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import get_recipe_definition, load_bundled_verification_key  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import trust_signed_list_roots  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory  # noqa: E402
from airs_zero_knowledge_privacy_recipes.presentations.common_presentation_verification_steps import encode_snarkjs_proof_object_as_presentation_proof_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.list_publisher_core import ListDefinition  # noqa: E402

R2_RECIPE_NAME = "list-membership-property-proof"
R3_RECIPE_NAME = "one-participation-per-hardware-unit"
WORLD_ISSUED_AT = 1800000000
NOW_UNIX_SECONDS = WORLD_ISSUED_AT + 100
ORIGIN = "https://contest.example"
OTHER_ORIGIN = "https://other-contest.example"
CAMPAIGN_A = "spring-giveaway-2027"
CAMPAIGN_B = "summer-giveaway-2027"
SCRATCH_DIRECTORY = PROJECT_ROOT / "build" / "scratch_c2_7"
SPECIFICATION_DIRECTORY = PROJECT_ROOT / "spec"
SHARED_R2_CIRCUIT_SOURCE_PATH = PROJECT_ROOT / "circuits" / "shared" / "airs_list_membership_without_nickname.circom"


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def require_that(condition, description_of_what_must_hold, details=""):
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold} {details}".strip())


# ==========================================================================================================================================================================
# material shared by the checks (built once: real proofs are the expensive part)

class Material:
  """The test world (100 members), the hand-written units, every presentation the checks need, and the oracle."""

  def __init__(self):
    self.world = world_builder.load_or_build_test_world("phase2_main", 100, "airs-test-list", 1, WORLD_ISSUED_AT)
    self.trusted_keys = [self.world.publisher_public_key_hexadecimal]
    self.trusted_roots = trust_signed_list_roots([self.world.signed_root_record], self.trusted_keys)
    self.r2_module = helpers.load_python_recipe_module(R2_RECIPE_NAME)
    self.r3_module = helpers.load_python_recipe_module(R3_RECIPE_NAME)
    self.proving_seconds: List[float] = []
    self.challenges_made = 0
    self.r2_presentations_for_check_4: Optional[Dict[str, Tuple[Dict[str, Any], str]]] = None  # filled by check 3, used by check 4

  def secret_of(self, position: int) -> int:
    return self.world.secrets_by_position[position]

  def fresh_challenge(self) -> str:
    self.challenges_made += 1
    return helpers.make_fresh_challenge_wire_text()

  def common_creation_options(self, position: int, challenge: str) -> Dict[str, Any]:
    return {"secret_scalar": self.secret_of(position), "published_list_text": self.world.published_list_text, "signed_root_record": self.world.signed_root_record,
            "trusted_publisher_public_keys_hexadecimal": self.trusted_keys, "challenge": challenge, "now_unix_seconds": NOW_UNIX_SECONDS}

  def make_r2_in_python(self, position: int, challenge: str) -> Dict[str, Any]:
    presentation, seconds = helpers.create_presentation_in_python(R2_RECIPE_NAME, self.common_creation_options(position, challenge))
    self.proving_seconds.append(seconds)
    return presentation

  def make_r2_in_javascript(self, position: int, challenge: str) -> Dict[str, Any]:
    presentation, reply, seconds = helpers.create_presentation_in_javascript(R2_RECIPE_NAME, self.common_creation_options(position, challenge))
    require_that(presentation is not None, "the JavaScript prover refused an honest R2 presentation", json.dumps(reply)[:300])
    self.proving_seconds.append(seconds)
    return presentation

  def make_r3_in_python(self, position: int, origin: str, campaign: str, challenge: str) -> Dict[str, Any]:
    options = self.common_creation_options(position, challenge)
    options.update({"relying_party_origin": origin, "campaign_identifier": campaign})
    presentation, seconds = helpers.create_presentation_in_python(R3_RECIPE_NAME, options)
    self.proving_seconds.append(seconds)
    return presentation

  def make_r3_in_javascript(self, position: int, origin: str, campaign: str, challenge: str) -> Dict[str, Any]:
    options = self.common_creation_options(position, challenge)
    options.update({"relying_party_origin": origin, "campaign_identifier": campaign})
    presentation, reply, seconds = helpers.create_presentation_in_javascript(R3_RECIPE_NAME, options)
    require_that(presentation is not None, "the JavaScript prover refused an honest R3 presentation", json.dumps(reply)[:300])
    self.proving_seconds.append(seconds)
    return presentation


def public_key_point_and_entry_of_a_secret(secret: int) -> Tuple[Tuple[int, int], int]:
  point = derive_public_key_point_from_canonical_secret_scalar(secret)
  return (point[0], point[1]), compute_list_entry_from_public_key_point(point)


def oracle_nickname_wire_text(secret: int, origin: str, period_or_campaign: str) -> str:
  """The relation of Appendix B: nickname = H(label_scoped_nickname, scope, secret) with scope = string_to_field("scope", airs-ticket-v1|origin|period)."""
  scope_field_element = convert_text_to_field_element_by_purpose("scope", build_scope_string_from_origin_and_period_text(origin, period_or_campaign))
  return encode_field_element_as_wire_text(compute_scoped_nickname(scope_field_element, secret))


# ==========================================================================================================================================================================
# the field-by-field inspection (used by checks 2 and 3)

def every_spelling_of_a_field_element(value: int) -> List[str]:
  spellings = list(dict.fromkeys([str(value), encode_field_element_as_wire_text(value), format(value, "x").zfill(64), format(value, "x")]))
  require_that(all(len(spelling) >= 30 for spelling in spellings), "a spelling to search for is too short to be meaningful (false positives)", str(value))
  return spellings


def candidate_secret_derived_values_of_a_unit(secret: int) -> Dict[str, List[str]]:
  """Every value that a leak could show: the secret, the public key, the list entry, and the R1/R3 nickname of this unit in 5 scopes."""
  (public_key_x, public_key_y), entry = public_key_point_and_entry_of_a_secret(secret)
  candidates = {"the secret": every_spelling_of_a_field_element(secret), "the public key x": every_spelling_of_a_field_element(public_key_x),
                "the public key y": every_spelling_of_a_field_element(public_key_y), "the list entry": every_spelling_of_a_field_element(entry)}
  for origin, period in ((ORIGIN, "2026-12"), (ORIGIN, CAMPAIGN_A), (ORIGIN, CAMPAIGN_B), (OTHER_ORIGIN, CAMPAIGN_A), (ORIGIN, "")):
    nickname = convert_text_to_field_element_by_purpose("scope", build_scope_string_from_origin_and_period_text(origin, period))
    candidates[f"the nickname for {origin} / {period!r}"] = every_spelling_of_a_field_element(compute_scoped_nickname(nickname, secret))
  return candidates


def walk_the_strings_of_a_json_value(node: Any, path: str, found: List[Tuple[str, str]]) -> None:
  if isinstance(node, dict):
    for key in sorted(node.keys()):
      walk_the_strings_of_a_json_value(node[key], f"{path}.{key}", found)
  elif isinstance(node, list):
    for index, item in enumerate(node):
      walk_the_strings_of_a_json_value(item, f"{path}[{index}]", found)
  elif isinstance(node, str):
    found.append((path, node))


def list_every_text_of_a_presentation_with_its_location(presentation: Dict[str, Any]) -> List[Tuple[str, str]]:
  """The text of every member; for `proof` also its decoded JSON text and every string inside it (so a value hidden inside the proof object is found as well)."""
  texts: List[Tuple[str, str]] = []
  for member_name, value in presentation.items():
    texts.append((member_name, value if isinstance(value, str) else json.dumps(value, sort_keys=True)))
    if member_name == "proof" and isinstance(value, str):
      try:
        decoded_text = base64.b64decode(value, validate=True).decode("utf-8")
        texts.append(("proof (decoded JSON text)", decoded_text))
        walk_the_strings_of_a_json_value(json.loads(decoded_text), "proof", texts)
      except (ValueError, UnicodeDecodeError):
        texts.append(("proof (not decodable)", value))
  return texts


def find_secret_derived_values_in_a_presentation(presentation: Dict[str, Any], candidates_by_label: Dict[str, List[str]]) -> List[Tuple[str, str]]:
  leaks = []
  for location, text in list_every_text_of_a_presentation_with_its_location(presentation):
    lowered_text = text.lower()
    for label, spellings in candidates_by_label.items():
      if any(spelling.lower() in lowered_text for spelling in spellings):
        leaks.append((location, label))
  return leaks


def find_members_that_are_stable_tags_of_a_unit(presentations_by_unit: Dict[str, List[Dict[str, Any]]]) -> List[str]:
  """A member is a stable tag when every unit shows ONE value in all its presentations and the units show different values: whoever sees two presentations can then tell
  whether the same unit made them. (A value equal for ALL units, like the list name, tells nothing about a unit.)"""
  member_names = sorted({name for presentations in presentations_by_unit.values() for presentation in presentations for name in presentation})
  tags = []
  for member_name in member_names:
    one_value_per_unit: Dict[str, str] = {}
    constant_within_every_unit = True
    for unit_name, presentations in presentations_by_unit.items():
      values = {json.dumps(presentation.get(member_name), sort_keys=True) for presentation in presentations}
      if len(values) != 1:
        constant_within_every_unit = False
        break
      one_value_per_unit[unit_name] = next(iter(values))
    if constant_within_every_unit and len(set(one_value_per_unit.values())) > 1:
      tags.append(member_name)
  return tags


def decode_the_proof_object_of_a_presentation(presentation: Dict[str, Any]) -> Dict[str, Any]:
  return json.loads(base64.b64decode(presentation["proof"], validate=True).decode("utf-8"))


def replace_a_member(presentation: Dict[str, Any], member_name: str, new_value: Any) -> Dict[str, Any]:
  changed = copy.deepcopy(presentation)
  changed[member_name] = new_value
  return changed


def put_a_text_inside_the_proof_object(presentation: Dict[str, Any], text: str) -> Dict[str, Any]:
  proof_object = decode_the_proof_object_of_a_presentation(presentation)
  proof_object["pi_a"][0] = text
  return replace_a_member(presentation, "proof", base64.b64encode(json.dumps(proof_object, separators=(",", ":")).encode("utf-8")).decode("ascii"))


def damage_a_proof_but_keep_it_well_formed(presentation: Dict[str, Any]) -> Dict[str, Any]:
  """pi_c is replaced by a copy of pi_a: still two points of the right shape (so the proof is not 'malformed'), but the pairing equation cannot hold."""
  proof_object = decode_the_proof_object_of_a_presentation(presentation)
  proof_object["pi_c"] = list(proof_object["pi_a"])
  return replace_a_member(presentation, "proof", encode_snarkjs_proof_object_as_presentation_proof_text(proof_object))


# ==========================================================================================================================================================================
# 1. R2 has no nickname at all

R2_EXPECTED_MEMBER_NAMES_IN_ORDER = ["format", "recipe", "list", "list_root", "challenge", "proof"]


def strip_comments_from_circom_source(source_text: str) -> str:
  without_block_comments = re.sub(r"/\*.*?\*/", "", source_text, flags=re.DOTALL)
  return re.sub(r"//[^\n]*", "", without_block_comments)


def check_1_r2_has_no_nickname_at_all(evidence: Dict[str, Any], material: Material) -> None:
  world = material.world
  challenge = material.fresh_challenge()
  presentation = material.make_r2_in_python(5, challenge)
  require_that(list(presentation.keys()) == R2_EXPECTED_MEMBER_NAMES_IN_ORDER, "an R2 presentation must have exactly these members in this order", json.dumps(list(presentation.keys())))
  # field by field: what each member is, and why it is not secret-derived
  expectations_by_member = {
    "format": ("fixed text of the specification", presentation["format"] == "airs-zkpr-presentation-v1"),
    "recipe": ("fixed text naming this recipe", presentation["recipe"] == R2_RECIPE_NAME),
    "list": ("the public name of the list (the same for every member)", presentation["list"] == world.list_name),
    "list_root": ("the public signed root of that list (the same for every member)", presentation["list_root"] == world.signed_root_record["root"]),
    "challenge": ("the value the Relying Party chose for this one attempt", presentation["challenge"] == challenge),
    "proof": ("base64 of the Groth16 proof object (pi_a, pi_b, pi_c, protocol, curve): zero-knowledge, randomised by the prover", True)}
  table_for_the_evidence = {}
  for member_name in R2_EXPECTED_MEMBER_NAMES_IN_ORDER:
    meaning, holds = expectations_by_member[member_name]
    require_that(holds, f"R2 member {member_name!r} is not what its meaning says ({meaning})", str(presentation[member_name])[:120])
    table_for_the_evidence[member_name] = meaning
  proof_object = decode_the_proof_object_of_a_presentation(presentation)
  require_that(sorted(proof_object.keys()) == ["curve", "pi_a", "pi_b", "pi_c", "protocol"], "the proof object must have exactly pi_a, pi_b, pi_c, protocol and curve", json.dumps(sorted(proof_object.keys())))

  # the specification (read by hand-written paths, not through the library)
  recipes_specification = json.loads((SPECIFICATION_DIRECTORY / "recipes_circuits_and_presentation_formats.json").read_text(encoding="utf-8"))
  r2_entry = recipes_specification["recipes"][R2_RECIPE_NAME]
  require_that(r2_entry["public_signal_order"] == ["list_root", "challenge"] and r2_entry["presentation_members"] == R2_EXPECTED_MEMBER_NAMES_IN_ORDER,
               "the specification of R2 must name public values list_root and challenge only and the six presentation members", json.dumps(r2_entry))
  r1_entry = recipes_specification["recipes"]["scoped-nickname-presentation"]
  require_that("nickname" in r1_entry["presentation_members"] and "scope" in r1_entry["presentation_members"], "the control (R1) must have a nickname and a scope member")

  # the circuit source (comments and include lines removed: the shared file includes the R1 template file only for its generic templates) ...
  source_without_comments = re.sub(r'include\s+"[^"]*"\s*;', "", strip_comments_from_circom_source(SHARED_R2_CIRCUIT_SOURCE_PATH.read_text(encoding="utf-8")))
  declared_inputs = sorted(re.findall(r"signal\s+input\s+(\w+)", source_without_comments))
  declared_outputs = sorted(re.findall(r"signal\s+output\s+(\w+)", source_without_comments))
  require_that(declared_inputs == ["challenge", "leaf_index_bits", "secret", "sibling_hashes"] and declared_outputs == ["list_root"],
               "the R2 circuit must declare the inputs challenge, secret, sibling_hashes, leaf_index_bits and the one output list_root", f"{declared_inputs} {declared_outputs}")
  identifiers_mentioning_nickname_or_scope = sorted({identifier for identifier in re.findall(r"\w+", source_without_comments) if re.search(r"nickname|scope", identifier, flags=re.IGNORECASE)})
  require_that(identifiers_mentioning_nickname_or_scope == ["AirsListMembershipWithoutNickname"],
               "the only identifier of the R2 circuit (comments and include lines removed) that mentions a nickname or a scope must be the template's own name AirsListMembershipWithoutNickname",
               json.dumps(identifiers_mentioning_nickname_or_scope))
  require_that(re.search(r"component\s+main\s*\{\s*public\s*\[\s*challenge\s*\]\s*\}", (PROJECT_ROOT / "recipes" / "r2-list-membership-property-proof" / "circuit" /
               "r2_list_membership_property_proof_tree_depth_20.circom").read_text(encoding="utf-8")), "the main component of R2 must make exactly `challenge` a public input")
  # ... and the COMPILED circuit: the symbol file lists every signal of every component; R2 has none with 'nickname' or 'scope' in its name (R1, the control, has hundreds)
  def read_signal_names_of_a_compiled_circuit(circuit_name: str) -> List[str]:
    symbol_file_path = PROJECT_ROOT / "build" / "circuits" / circuit_name / f"{circuit_name}.sym"
    require_that(symbol_file_path.is_file(), f"the compiled circuit's symbol file is missing (run `make parameters`): {symbol_file_path}")
    return [line.rstrip("\n").split(",", 3)[3] for line in symbol_file_path.read_text(encoding="utf-8").splitlines() if line.count(",") >= 3]

  r2_signal_names = read_signal_names_of_a_compiled_circuit("r2_list_membership_property_proof_tree_depth_20")
  r1_signal_names = read_signal_names_of_a_compiled_circuit("r1_scoped_nickname_presentation_tree_depth_20")
  r2_signals_with_nickname_or_scope = [name for name in r2_signal_names if re.search(r"nickname|scope", name, flags=re.IGNORECASE)]
  r1_signals_with_nickname_or_scope = [name for name in r1_signal_names if re.search(r"nickname|scope", name, flags=re.IGNORECASE)]
  require_that(len(r2_signal_names) > 10000 and r2_signals_with_nickname_or_scope == [], "the compiled R2 circuit must have no signal with 'nickname' or 'scope' in its name",
               f"{len(r2_signal_names)} signals, {r2_signals_with_nickname_or_scope[:5]}")
  require_that("main.nickname" in r1_signal_names and "main.scope" in r1_signal_names and len(r1_signals_with_nickname_or_scope) > 100,
               "control: the compiled R1 circuit must have the signals main.nickname and main.scope (so that this search can find them)", str(len(r1_signals_with_nickname_or_scope)))
  top_level_signals_of_r2 = sorted({match.group(1) for match in (re.fullmatch(r"main\.(\w+)(?:\[\d+\])?", name) for name in r2_signal_names) if match})
  components_of_r2 = sorted({match.group(1) for match in (re.match(r"main\.(\w+)\.", name) for name in r2_signal_names) if match})
  require_that(top_level_signals_of_r2 == ["challenge", "challenge_squared_that_only_binds_the_public_input", "leaf_index_bits", "list_root", "secret", "sibling_hashes"] and
               components_of_r2 == ["derive_public_key", "entry_hash", "path_to_root"],
               "the compiled R2 circuit must have exactly these top-level signals and these components", json.dumps([top_level_signals_of_r2, components_of_r2]))
  verification_key = load_bundled_verification_key(get_recipe_definition(R2_RECIPE_NAME))
  require_that(verification_key["nPublic"] == 2 and len(verification_key["IC"]) == 3, "the R2 verification key must have exactly 2 public values (list_root, challenge)",
               f"nPublic={verification_key['nPublic']} IC={len(verification_key['IC'])}")
  r1_verification_key = load_bundled_verification_key(get_recipe_definition("scoped-nickname-presentation"))
  require_that(r1_verification_key["nPublic"] == 4, "control: the R1 verification key must have 4 public values (list_root, nickname, scope, challenge)", str(r1_verification_key["nPublic"]))
  print(f"      a real R2 presentation has exactly the members {', '.join(R2_EXPECTED_MEMBER_NAMES_IN_ORDER)}; each is accounted for (public list value, fixed text, the Relying Party's challenge, the proof)")
  print(f"      the circuit source declares the inputs challenge/secret/sibling_hashes/leaf_index_bits and ONE output list_root, no scope and no nickname; the compiled R2 circuit has {len(r2_signal_names)} signals and")
  print(f"      none of them has 'nickname' or 'scope' in its name (control: R1 has {len(r1_signals_with_nickname_or_scope)}); the verification key has 2 public values (R1: 4)")
  evidence["check_1"] = {"members_and_their_meaning": table_for_the_evidence, "circuit_inputs": declared_inputs, "circuit_outputs": declared_outputs, "compiled_r2_signals": len(r2_signal_names),
                         "compiled_r2_signals_with_nickname_or_scope": 0, "compiled_r1_signals_with_nickname_or_scope_for_comparison": len(r1_signals_with_nickname_or_scope),
                         "verification_key_public_values": verification_key["nPublic"], "r1_verification_key_public_values_for_comparison": r1_verification_key["nPublic"]}


# ==========================================================================================================================================================================
# 2. no secret-derived value in an R2 presentation

def check_2_no_secret_derived_value_in_an_r2_presentation(evidence: Dict[str, Any], material: Material) -> None:
  units = {"unit_at_position_5": 5, "unit_at_position_7": 7}
  presentations = {}
  for unit_name, position in units.items():
    presentations[unit_name] = material.make_r2_in_python(position, material.fresh_challenge())
  total_values_searched = 0
  for unit_name, position in units.items():
    candidates = candidate_secret_derived_values_of_a_unit(material.secret_of(position))
    total_values_searched += sum(len(spellings) for spellings in candidates.values())
    leaks = find_secret_derived_values_in_a_presentation(presentations[unit_name], candidates)
    require_that(leaks == [], f"{unit_name}: an R2 presentation shows a secret-derived value", json.dumps(leaks))
    # the other unit's values are not there either (nothing of any member leaks), and the locations that were searched really include the proof's strings
    other_name = [name for name in units if name != unit_name][0]
    other_leaks = find_secret_derived_values_in_a_presentation(presentations[unit_name], candidate_secret_derived_values_of_a_unit(material.secret_of(units[other_name])))
    require_that(other_leaks == [], f"{unit_name}: its presentation shows a value derived from the other unit's secret", json.dumps(other_leaks))
  locations = [location for location, _ in list_every_text_of_a_presentation_with_its_location(presentations["unit_at_position_5"])]
  require_that({"proof (decoded JSON text)", "proof.pi_a[0]", "proof.pi_b[1][0]", "proof.pi_c[1]", "proof.curve"} <= set(locations),
               "the scan must reach the strings inside the decoded proof object", json.dumps(locations))

  # negative controls: the scanner must find each planted leak (so that "nothing found" above means something)
  planted_unit_position = 5
  secret = material.secret_of(planted_unit_position)
  (public_key_x, _), entry = public_key_point_and_entry_of_a_secret(secret)
  nickname_wire_text = oracle_nickname_wire_text(secret, ORIGIN, CAMPAIGN_A)
  candidates = candidate_secret_derived_values_of_a_unit(secret)
  base_presentation = presentations["unit_at_position_5"]
  planted_cases = [
    ("an extra member named nickname", replace_a_member(base_presentation, "nickname", nickname_wire_text), "nickname", "the nickname for"),
    ("the list entry in list_root", replace_a_member(base_presentation, "list_root", encode_field_element_as_wire_text(entry)), "list_root", "the list entry"),
    ("the nickname in challenge", replace_a_member(base_presentation, "challenge", nickname_wire_text), "challenge", "the nickname for"),
    ("the public key x inside the proof object", put_a_text_inside_the_proof_object(base_presentation, str(public_key_x)), "proof.pi_a[0]", "the public key x"),
    ("the secret, bare hex, inside the list name", replace_a_member(base_presentation, "list", "club-" + format(secret, "x").zfill(64)), "list", "the secret")]
  for description, planted_presentation, expected_location, expected_label_prefix in planted_cases:
    leaks = find_secret_derived_values_in_a_presentation(planted_presentation, candidates)
    require_that(any(location == expected_location and label.startswith(expected_label_prefix) for location, label in leaks),
                 f"negative control: the scanner did not find the planted leak ({description})", json.dumps(leaks))
  print(f"      2 real presentations: none of {total_values_searched} searched spellings of the secret, the public key, the list entry and 5 nicknames (in every member and in every string of the decoded proof) appears")
  print(f"      negative control: the scanner finds each of {len(planted_cases)} planted leaks ({'; '.join(case[0] for case in planted_cases)})")
  evidence["check_2"] = {"spellings_searched_for_two_units": total_values_searched, "planted_leaks_found": len(planted_cases), "locations_scanned_per_presentation": len(locations)}


# ==========================================================================================================================================================================
# 3. R2 presentations cannot be linked by a field

def check_3_r2_presentations_cannot_be_linked_by_a_field(evidence: Dict[str, Any], material: Material) -> None:
  challenge_one, challenge_two, challenge_three, challenge_four = (material.fresh_challenge() for _ in range(4))
  unit_one_first = material.make_r2_in_python(5, challenge_one)
  unit_one_second = material.make_r2_in_python(5, challenge_two)
  unit_one_same_challenge_again = material.make_r2_in_python(5, challenge_one)
  unit_two = material.make_r2_in_python(7, challenge_three)
  unit_three_made_by_javascript = material.make_r2_in_javascript(9, challenge_four)
  presentations_by_unit = {"unit_1": [unit_one_first, unit_one_second, unit_one_same_challenge_again], "unit_2": [unit_two], "unit_3": [unit_three_made_by_javascript]}
  stable_tags = find_members_that_are_stable_tags_of_a_unit(presentations_by_unit)
  require_that(stable_tags == [], "an R2 member is a stable tag of a unit (whoever sees two presentations can tell whether one unit made them)", json.dumps(stable_tags))

  def members_with_equal_values(first: Dict[str, Any], second: Dict[str, Any]) -> List[str]:
    return [name for name in R2_EXPECTED_MEMBER_NAMES_IN_ORDER if first[name] == second[name]]

  public_members = ["format", "recipe", "list", "list_root"]
  require_that(members_with_equal_values(unit_one_first, unit_one_second) == public_members, "two presentations of one unit with different challenges may share only the public members",
               json.dumps(members_with_equal_values(unit_one_first, unit_one_second)))
  require_that(members_with_equal_values(unit_one_first, unit_two) == public_members and members_with_equal_values(unit_one_first, unit_three_made_by_javascript) == public_members,
               "presentations of different units (also one made by the JavaScript prover) may share only the public members")
  require_that(members_with_equal_values(unit_one_first, unit_one_same_challenge_again) == public_members + ["challenge"],
               "two presentations of one unit for the SAME challenge must differ in the proof (and only share the public members and the challenge)",
               json.dumps(members_with_equal_values(unit_one_first, unit_one_same_challenge_again)))
  first_proof, repeated_proof = decode_the_proof_object_of_a_presentation(unit_one_first), decode_the_proof_object_of_a_presentation(unit_one_same_challenge_again)
  for element_name in ("pi_a", "pi_b", "pi_c"):
    require_that(first_proof[element_name] != repeated_proof[element_name], f"the proof element {element_name} of two proofs for the same statement is identical: the prover did not randomise it")

  # negative controls for the detector
  def planted_r1_like_presentation(nickname: str, challenge: str, proof: str) -> Dict[str, Any]:
    return {"format": "airs-zkpr-presentation-v1", "recipe": "scoped-nickname-presentation", "list": "x", "list_root": "0x01", "scope": "airs-ticket-v1|https://a|b", "challenge": challenge,
            "nickname": nickname, "proof": proof}

  stable_nickname_control = {"unit_a": [planted_r1_like_presentation("0xaa", "0x01", "p1"), planted_r1_like_presentation("0xaa", "0x02", "p2")],
                             "unit_b": [planted_r1_like_presentation("0xbb", "0x03", "p3"), planted_r1_like_presentation("0xbb", "0x04", "p4")]}
  require_that(find_members_that_are_stable_tags_of_a_unit(stable_nickname_control) == ["nickname"], "negative control: the detector did not flag a nickname that is stable per unit")
  deterministic_proof_control = {"unit_a": [planted_r1_like_presentation("0xaa", "0x01", "PROOF-A"), planted_r1_like_presentation("0xbb", "0x02", "PROOF-A")],
                                 "unit_b": [planted_r1_like_presentation("0xcc", "0x03", "PROOF-B"), planted_r1_like_presentation("0xdd", "0x04", "PROOF-B")]}
  require_that(find_members_that_are_stable_tags_of_a_unit(deterministic_proof_control) == ["proof"], "negative control: the detector did not flag a proof that is a deterministic function of the unit")
  print("      5 presentations of 3 units (3 of unit 1, one made by the JavaScript prover for unit 3): no member is a stable tag of a unit; the only equal values are the public ones (format, recipe, list, list_root)")
  print("      the same unit with the same challenge twice: every proof element (pi_a, pi_b, pi_c) differs -- the prover randomises, so even an identical request leaves no repeated token")
  print("      negative controls: the detector flags a stable nickname and a deterministic proof")
  evidence["check_3"] = {"presentations": 5, "stable_tags_found": stable_tags, "members_equal_between_two_units": public_members}
  material.r2_presentations_for_check_4 = {"unit_one_first": (unit_one_first, challenge_one), "unit_one_second": (unit_one_second, challenge_two),
                                           "unit_one_same_challenge_again": (unit_one_same_challenge_again, challenge_one), "unit_two": (unit_two, challenge_three),
                                           "unit_three_made_by_javascript": (unit_three_made_by_javascript, challenge_four)}


# ==========================================================================================================================================================================
# 4. R2 verifies in both languages and says nothing about a nickname

def check_4_r2_verifies_in_both_languages(evidence: Dict[str, Any], material: Material) -> None:
  made = material.r2_presentations_for_check_4
  cases = [{"name": name, "presentation": presentation, "expected_challenge": challenge} for name, (presentation, challenge) in made.items()]
  options = {"now_unix_seconds": NOW_UNIX_SECONDS}
  expected_outcomes = {"unit_one_first": (True, None), "unit_one_second": (True, None), "unit_one_same_challenge_again": (False, "challenge_already_used"),
                       "unit_two": (True, None), "unit_three_made_by_javascript": (True, None)}
  python_outcomes = helpers.verify_cases_in_python(R2_RECIPE_NAME, options, cases, [material.world.signed_root_record], material.trusted_keys)
  javascript_outcomes = helpers.verify_cases_in_javascript(R2_RECIPE_NAME, options, cases, [material.world.signed_root_record], material.trusted_keys)
  for language, outcomes in (("Python", python_outcomes), ("JavaScript", javascript_outcomes)):
    for outcome in outcomes:
      expected = expected_outcomes[outcome["name"]]
      require_that((outcome["result"]["is_valid"], outcome["result"]["reason_for_rejection"]) == expected,
                   f"{language} verifier: {outcome['name']} must give {expected}", json.dumps(outcome["result"]))
      require_that(outcome["result"]["nickname"] is None, f"{language} verifier: an R2 result must carry no nickname", json.dumps(outcome["result"]))
  require_that(material.r2_module.ListMembershipVerificationResult._fields == ("is_valid", "reason_for_rejection"), "the Python R2 result must have exactly is_valid and reason_for_rejection",
               str(material.r2_module.ListMembershipVerificationResult._fields))
  for outcome in javascript_outcomes:
    require_that(outcome["member_names_of_the_raw_result"] == ["is_valid", "reason_for_rejection"], "the JavaScript R2 result must have exactly is_valid and reason_for_rejection",
                 json.dumps(outcome["member_names_of_the_raw_result"]))
  print(f"      {len(cases)} presentations (4 made by the Python prover, 1 by the JavaScript prover) verified by BOTH verifiers: 4 accepted, the repeated challenge refused (challenge_already_used) by both")
  print("      the result carries exactly is_valid and reason_for_rejection in both languages (R2 has no nickname to return)")
  evidence["check_4"] = {"cases": len(cases), "python_outcomes": [[o["name"], o["result"]["is_valid"], o["result"]["reason_for_rejection"]] for o in python_outcomes],
                         "javascript_outcomes": [[o["name"], o["result"]["is_valid"], o["result"]["reason_for_rejection"]] for o in javascript_outcomes]}


# ==========================================================================================================================================================================
# 5. R3 admits each unit once per campaign

UNIT_POSITIONS = {"unit_1": 11, "unit_2": 12, "unit_3": 13, "unit_4": 14, "unit_5": 15}


def check_5_r3_admits_each_unit_once_per_campaign(evidence: Dict[str, Any], material: Material) -> None:
  secrets = {name: material.secret_of(position) for name, position in UNIT_POSITIONS.items()}
  nickname = {}
  for unit_name, secret in secrets.items():
    nickname[(unit_name, CAMPAIGN_A)] = oracle_nickname_wire_text(secret, ORIGIN, CAMPAIGN_A)
    nickname[(unit_name, CAMPAIGN_B)] = oracle_nickname_wire_text(secret, ORIGIN, CAMPAIGN_B)

  challenges = {}
  presentations: Dict[str, Dict[str, Any]] = {}

  def make(name: str, unit_name: str, origin: str, campaign: str) -> None:
    challenges[name] = material.fresh_challenge()
    presentations[name] = material.make_r3_in_python(UNIT_POSITIONS[unit_name], origin, campaign, challenges[name])

  make("unit_1_in_A_first", "unit_1", ORIGIN, CAMPAIGN_A)
  make("unit_1_in_A_second", "unit_1", ORIGIN, CAMPAIGN_A)
  make("unit_2_in_A", "unit_2", ORIGIN, CAMPAIGN_A)
  make("unit_1_in_B", "unit_1", ORIGIN, CAMPAIGN_B)
  make("unit_3_in_A", "unit_3", ORIGIN, CAMPAIGN_A)
  make("unit_4_in_A", "unit_4", ORIGIN, CAMPAIGN_A)
  presentations["unit_4_in_A_damaged_proof"] = damage_a_proof_but_keep_it_well_formed(presentations["unit_4_in_A"])
  challenges["unit_4_in_A_damaged_proof"] = challenges["unit_4_in_A"]

  # nicknames in the presentations are the ones the relation gives (checked before any verifier is asked)
  for name, (unit_name, campaign) in {"unit_1_in_A_first": ("unit_1", CAMPAIGN_A), "unit_2_in_A": ("unit_2", CAMPAIGN_A), "unit_1_in_B": ("unit_1", CAMPAIGN_B),
                                      "unit_3_in_A": ("unit_3", CAMPAIGN_A), "unit_4_in_A": ("unit_4", CAMPAIGN_A)}.items():
    require_that(presentations[name]["nickname"] == nickname[(unit_name, campaign)], f"the nickname of {name} is not the one the relation of Appendix B gives",
                 f"{presentations[name]['nickname']} != {nickname[(unit_name, campaign)]}")
  require_that(presentations["unit_1_in_A_second"]["nickname"] == presentations["unit_1_in_A_first"]["nickname"], "the same unit shows the same nickname in the same campaign")
  require_that(presentations["unit_1_in_A_second"]["proof"] != presentations["unit_1_in_A_first"]["proof"], "a fresh proof must differ from the first one")

  # the steps: (description, presentation name, verifier origin, verifier campaign, expected is_valid, expected reason, expected nickname)
  steps = [
    ("unit 1 takes part in campaign A", "unit_1_in_A_first", ORIGIN, CAMPAIGN_A, True, None, nickname[("unit_1", CAMPAIGN_A)]),
    ("unit 1 again in A: a fresh challenge and a fresh proof, the same nickname", "unit_1_in_A_second", ORIGIN, CAMPAIGN_A, False, "participation_already_recorded", None),
    ("that refused presentation replayed: its challenge was spent", "unit_1_in_A_second", ORIGIN, CAMPAIGN_A, False, "challenge_already_used", None),
    ("unit 2 in A", "unit_2_in_A", ORIGIN, CAMPAIGN_A, True, None, nickname[("unit_2", CAMPAIGN_A)]),
    ("unit 1 in the OTHER campaign B (same origin)", "unit_1_in_B", ORIGIN, CAMPAIGN_B, True, None, nickname[("unit_1", CAMPAIGN_B)]),
    ("unit 3's presentation for A shown to the verifier of campaign B", "unit_3_in_A", ORIGIN, CAMPAIGN_B, False, "scope_mismatch", None),
    ("unit 3's presentation for A shown to another origin's verifier", "unit_3_in_A", OTHER_ORIGIN, CAMPAIGN_A, False, "scope_mismatch", None),
    ("unit 3's presentation for A shown to the right verifier: the two refusals recorded nothing", "unit_3_in_A", ORIGIN, CAMPAIGN_A, True, None, nickname[("unit_3", CAMPAIGN_A)]),
    ("unit 4's presentation with a damaged proof", "unit_4_in_A_damaged_proof", ORIGIN, CAMPAIGN_A, False, "proof_invalid", None),
    ("unit 4's genuine presentation (same challenge): the failed attempt recorded nothing", "unit_4_in_A", ORIGIN, CAMPAIGN_A, True, None, nickname[("unit_4", CAMPAIGN_A)])]
  expected_recorded_after_each_step = [1, 1, 1, 2, 3, 3, 3, 4, 4, 5]

  # --- Python
  challenge_registry = SingleUseChallengeRegistryHeldInProcessMemory()
  participation_registry = material.r3_module.ParticipationRegistryHeldInProcessMemory()
  for step_index, (description, presentation_name, origin, campaign, expected_valid, expected_reason, expected_nickname) in enumerate(steps):
    result = material.r3_module.verify_one_participation_presentation(
      presentation=presentations[presentation_name], relying_party_origin=origin, campaign_identifier=campaign, expected_challenge=challenges[presentation_name],
      trusted_signed_list_roots=material.trusted_roots, challenge_registry=challenge_registry, participation_registry=participation_registry, now_unix_seconds=NOW_UNIX_SECONDS)
    require_that((result.is_valid, result.reason_for_rejection, result.nickname) == (expected_valid, expected_reason, expected_nickname),
                 f"Python verifier, step {step_index + 1} ({description})", f"got {tuple(result)}")
    require_that(participation_registry.number_of_participations_currently_recorded() == expected_recorded_after_each_step[step_index],
                 f"Python verifier, step {step_index + 1} ({description}): the number of recorded participations is wrong",
                 f"{participation_registry.number_of_participations_currently_recorded()} != {expected_recorded_after_each_step[step_index]}")

  # --- JavaScript, the same steps through the real JavaScript verifier (cases differ in the origin and the campaign they are shown for)
  cases = [{"name": description, "presentation": presentations[presentation_name], "expected_challenge": challenges[presentation_name],
            "options_override": {"relying_party_origin": origin, "campaign_identifier": campaign}}
           for description, presentation_name, origin, campaign, _, _, _ in steps]
  javascript_outcomes = helpers.verify_cases_in_javascript(R3_RECIPE_NAME, {"now_unix_seconds": NOW_UNIX_SECONDS}, cases, [material.world.signed_root_record], material.trusted_keys,
                                                           use_a_participation_registry=True)
  require_that(len(javascript_outcomes) == len(steps), "the JavaScript driver must answer every step")
  for step_index, ((description, _, _, _, expected_valid, expected_reason, expected_nickname), outcome) in enumerate(zip(steps, javascript_outcomes)):
    require_that((outcome["result"]["is_valid"], outcome["result"]["reason_for_rejection"], outcome["result"]["nickname"]) == (expected_valid, expected_reason, expected_nickname),
                 f"JavaScript verifier, step {step_index + 1} ({description})", json.dumps(outcome["result"]))

  # --- a presentation made by the JavaScript prover is accepted by the Python verifier that already holds the five participations above
  challenge_by_javascript_prover = material.fresh_challenge()
  presentation_by_javascript_prover = material.make_r3_in_javascript(UNIT_POSITIONS["unit_2"], ORIGIN, CAMPAIGN_B, challenge_by_javascript_prover)
  require_that(presentation_by_javascript_prover["nickname"] == nickname[("unit_2", CAMPAIGN_B)], "the nickname made by the JavaScript prover is not the one the relation gives")
  result = material.r3_module.verify_one_participation_presentation(
    presentation=presentation_by_javascript_prover, relying_party_origin=ORIGIN, campaign_identifier=CAMPAIGN_B, expected_challenge=challenge_by_javascript_prover,
    trusted_signed_list_roots=material.trusted_roots, challenge_registry=challenge_registry, participation_registry=participation_registry, now_unix_seconds=NOW_UNIX_SECONDS)
  require_that((result.is_valid, result.reason_for_rejection, result.nickname) == (True, None, nickname[("unit_2", CAMPAIGN_B)]), "a JavaScript-made R3 presentation must be accepted by the Python verifier",
               str(tuple(result)))
  require_that(participation_registry.number_of_participations_currently_recorded() == 6, "six participations must now be recorded")
  all_nicknames = [nickname[key] for key in nickname]
  require_that(len(set(all_nicknames)) == len(all_nicknames), "the nicknames of 5 units in 2 campaigns must all differ")
  print(f"      {len(steps)} steps, identical outcomes in the Python and the JavaScript verifier: first participation accepted with the nickname the relation gives; the same unit again (fresh challenge, fresh proof)")
  print("      refused as participation_already_recorded; its replay refused as challenge_already_used; another unit and the same unit in campaign B accepted with different nicknames")
  print("      a presentation shown to the wrong campaign or origin is refused (scope_mismatch) and records nothing (it is accepted afterwards); a damaged proof (proof_invalid) records nothing either")
  print("      a presentation made by the JavaScript prover is accepted by the Python verifier; 6 participations recorded, 10 different nicknames for 5 units in 2 campaigns")
  evidence["check_5"] = {"steps": [[step[0], step[4], step[5]] for step in steps], "participations_recorded_in_python_at_the_end": 6, "nicknames_distinct": len(set(all_nicknames))}


# ==========================================================================================================================================================================
# 6. simultaneous presentations of one unit

class ParticipationRegistryWhoseCallersAreReleasedAtTheSameMoment:
  """Wraps a registry so that every caller waits until ALL callers have arrived and then they call it together (the hardest moment for an atomic check-and-record)."""

  def __init__(self, inner_registry: Any, number_of_simultaneous_callers: int):
    self._inner_registry = inner_registry
    self._barrier = threading.Barrier(number_of_simultaneous_callers, timeout=300)

  def try_to_record_this_participation_exactly_once(self, scope_text: str, nickname_wire_text: str) -> bool:
    self._barrier.wait()
    return self._inner_registry.try_to_record_this_participation_exactly_once(scope_text, nickname_wire_text)


class PlantedParticipationRegistryThatChecksAndRecordsInTwoSeparateSteps:
  """The classic mistake: look, then (after a gap in which others also look) write."""

  def __init__(self) -> None:
    self._recorded: set = set()

  def try_to_record_this_participation_exactly_once(self, scope_text: str, nickname_wire_text: str) -> bool:
    key = (scope_text, nickname_wire_text)
    was_recorded_before = key in self._recorded
    time.sleep(0.3)  # gate-only: the gap between the look and the write
    if was_recorded_before:
      return False
    self._recorded.add(key)
    return True


def run_simultaneous_python_verifications(material: Material, presentations_and_challenges: Sequence[Tuple[Dict[str, Any], str]], participation_registry: Any) -> List[Any]:
  challenge_registry = SingleUseChallengeRegistryHeldInProcessMemory()

  def verify_one(presentation_and_challenge: Tuple[Dict[str, Any], str]) -> Any:
    presentation, challenge = presentation_and_challenge
    return material.r3_module.verify_one_participation_presentation(
      presentation=presentation, relying_party_origin=ORIGIN, campaign_identifier=CAMPAIGN_A, expected_challenge=challenge, trusted_signed_list_roots=material.trusted_roots,
      challenge_registry=challenge_registry, participation_registry=participation_registry, now_unix_seconds=NOW_UNIX_SECONDS)

  with concurrent.futures.ThreadPoolExecutor(max_workers=len(presentations_and_challenges)) as pool:
    futures = [pool.submit(verify_one, item) for item in presentations_and_challenges]
    return [future.result(timeout=900) for future in futures]


def check_6_simultaneous_presentations_of_one_unit(evidence: Dict[str, Any], material: Material) -> None:
  number_of_presentations = 6
  presentations_and_challenges = []
  for _ in range(number_of_presentations):
    challenge = material.fresh_challenge()
    presentations_and_challenges.append((material.make_r3_in_python(UNIT_POSITIONS["unit_5"], ORIGIN, CAMPAIGN_A, challenge), challenge))
  expected_nickname = oracle_nickname_wire_text(material.secret_of(UNIT_POSITIONS["unit_5"]), ORIGIN, CAMPAIGN_A)
  require_that(len({challenge for _, challenge in presentations_and_challenges}) == number_of_presentations and len({p["proof"] for p, _ in presentations_and_challenges}) == number_of_presentations,
               "the 6 presentations must have different challenges and different proofs")

  # real registry, all callers released at the same moment
  real_registry = material.r3_module.ParticipationRegistryHeldInProcessMemory()
  results = run_simultaneous_python_verifications(material, presentations_and_challenges, ParticipationRegistryWhoseCallersAreReleasedAtTheSameMoment(real_registry, number_of_presentations))
  winners = [result for result in results if result.is_valid]
  require_that(len(winners) == 1 and winners[0].nickname == expected_nickname, "exactly one of 6 simultaneous presentations of one unit must be accepted (with the nickname the relation gives)",
               json.dumps([tuple(result) for result in results]))
  require_that(sorted(result.reason_for_rejection for result in results if not result.is_valid) == ["participation_already_recorded"] * (number_of_presentations - 1),
               "the other 5 must be refused with participation_already_recorded", json.dumps([tuple(result) for result in results]))
  require_that(real_registry.number_of_participations_currently_recorded() == 1, "one participation must be recorded")

  # negative control: the planted registry lets several through under the same harness
  planted_results = run_simultaneous_python_verifications(
    material, presentations_and_challenges, ParticipationRegistryWhoseCallersAreReleasedAtTheSameMoment(PlantedParticipationRegistryThatChecksAndRecordsInTwoSeparateSteps(), number_of_presentations))
  planted_winners = sum(1 for result in planted_results if result.is_valid)
  require_that(planted_winners > 1, "negative control: the planted check-then-record registry should have let several of 6 simultaneous presentations through, so this harness could not have caught it",
               str(planted_winners))

  # the same 6 presentations through the JavaScript verifier, all started at the same time (promises)
  cases = [{"name": f"presentation {index}", "presentation": presentation, "expected_challenge": challenge} for index, (presentation, challenge) in enumerate(presentations_and_challenges)]
  javascript_outcomes = helpers.verify_cases_in_javascript(
    R3_RECIPE_NAME, {"relying_party_origin": ORIGIN, "campaign_identifier": CAMPAIGN_A, "now_unix_seconds": NOW_UNIX_SECONDS}, cases, [material.world.signed_root_record], material.trusted_keys,
    run_all_cases_at_the_same_time=True, use_a_participation_registry=True)
  javascript_winners = [outcome for outcome in javascript_outcomes if outcome["result"]["is_valid"]]
  require_that(len(javascript_winners) == 1 and javascript_winners[0]["result"]["nickname"] == expected_nickname and
               sorted(outcome["result"]["reason_for_rejection"] for outcome in javascript_outcomes if not outcome["result"]["is_valid"]) == ["participation_already_recorded"] * 5,
               "the JavaScript verifier must accept exactly one of 6 simultaneous presentations of one unit", json.dumps([outcome["result"] for outcome in javascript_outcomes]))

  # the registry contract itself (Python): 64 callers released together on one key, 64 different keys, and no ambiguity between (scope, nickname) pairs
  same_key_registry = material.r3_module.ParticipationRegistryHeldInProcessMemory()
  gate_registry = ParticipationRegistryWhoseCallersAreReleasedAtTheSameMoment(same_key_registry, 64)
  with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
    answers = list(pool.map(lambda _: gate_registry.try_to_record_this_participation_exactly_once("airs-ticket-v1|https://a|b", "0x01"), range(64)))
  require_that(answers.count(True) == 1 and answers.count(False) == 63, "64 simultaneous callers with one key: exactly one True", f"{answers.count(True)} True")
  different_keys_registry = material.r3_module.ParticipationRegistryHeldInProcessMemory()
  with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
    answers = list(pool.map(lambda index: different_keys_registry.try_to_record_this_participation_exactly_once("airs-ticket-v1|https://a|b", f"0x{index + 1:064x}"), range(64)))
  require_that(answers.count(True) == 64 and different_keys_registry.number_of_participations_currently_recorded() == 64, "64 different keys: all recorded")
  ambiguity_registry = material.r3_module.ParticipationRegistryHeldInProcessMemory()
  require_that(ambiguity_registry.try_to_record_this_participation_exactly_once("a|b", "c") is True and ambiguity_registry.try_to_record_this_participation_exactly_once("a", "b|c") is True and
               ambiguity_registry.try_to_record_this_participation_exactly_once("a|b", "c") is False, "a registry key is the PAIR (scope, nickname): ('a|b','c') and ('a','b|c') are different keys")
  # ... and the same contract in JavaScript (promises released together; the pair is not a joined text)
  javascript_reply = helpers.run_javascript_snippet('''
import { readFileSync } from "node:fs";
import { ParticipationRegistryHeldInProcessMemory } from "{{LIBRARY_SOURCE_URL}}/../../recipes/r3-one-participation-per-hardware-unit/javascript/one_participation_per_hardware_unit.mjs";
import { shut_down_the_worker_threads_that_snarkjs_keeps_for_proving } from "{{LIBRARY_SOURCE_URL}}/engines/snarkjs_groth16_engines.mjs";
JSON.parse(readFileSync(0, "utf8"));
const same_key_registry = new ParticipationRegistryHeldInProcessMemory();
const same_key_answers = await Promise.all(Array.from({ length: 64 }, () => Promise.resolve().then(() => same_key_registry.try_to_record_this_participation_exactly_once("airs-ticket-v1|https://a|b", "0x01"))));
const different_keys_registry = new ParticipationRegistryHeldInProcessMemory();
const different_key_answers = await Promise.all(Array.from({ length: 64 }, (_, index) => Promise.resolve().then(() => different_keys_registry.try_to_record_this_participation_exactly_once("airs-ticket-v1|https://a|b", "0x" + String(index + 1).padStart(64, "0")))));
const ambiguity_registry = new ParticipationRegistryHeldInProcessMemory();
const ambiguity_answers = [ambiguity_registry.try_to_record_this_participation_exactly_once("a|b", "c"), ambiguity_registry.try_to_record_this_participation_exactly_once("a", "b|c"), ambiguity_registry.try_to_record_this_participation_exactly_once("a|b", "c")];
await shut_down_the_worker_threads_that_snarkjs_keeps_for_proving();
process.stdout.write(JSON.stringify({ same_key_true_count: same_key_answers.filter((answer) => answer === true).length, same_key_false_count: same_key_answers.filter((answer) => answer === false).length,
  different_keys_true_count: different_key_answers.filter((answer) => answer === true).length, different_keys_recorded: different_keys_registry.number_of_participations_currently_recorded(), ambiguity_answers }));
''', {})
  require_that(javascript_reply == {"same_key_true_count": 1, "same_key_false_count": 63, "different_keys_true_count": 64, "different_keys_recorded": 64, "ambiguity_answers": [True, True, False]},
               "the JavaScript participation registry must keep the same contract", json.dumps(javascript_reply))
  print(f"      6 presentations of one unit, 6 different challenges and proofs, all callers released at the same moment: exactly 1 accepted, 5 participation_already_recorded (Python threads and JavaScript promises)")
  print(f"      negative control: a planted registry that looks, waits and then writes let {planted_winners} of 6 through under the same harness")
  print("      the registry contract holds in both languages: 64 callers on one key -> one True; 64 keys -> 64 True; the key is the pair (scope, nickname), not a joined text")
  evidence["check_6"] = {"simultaneous_presentations": number_of_presentations, "real_registry_winners": len(winners), "planted_registry_winners": planted_winners, "javascript_winners": len(javascript_winners)}


# ==========================================================================================================================================================================
# 7. nicknames of different campaigns are unrelated in the oracle

def check_7_nicknames_of_different_campaigns_are_unrelated_in_the_oracle(evidence: Dict[str, Any], material: Material) -> None:
  scopes = [(ORIGIN, CAMPAIGN_A), (ORIGIN, CAMPAIGN_B), (OTHER_ORIGIN, CAMPAIGN_A), (ORIGIN, "")]
  published_list = parse_published_list_text(material.world.published_list_text)
  public_values_of_the_list = {entry for entry in published_list.entries if entry != 0}
  require_that(len(public_values_of_the_list) == 100, "the public list must have 100 entries to compare against", str(len(public_values_of_the_list)))
  all_nicknames = []
  for position, secret in enumerate(material.world.secrets_by_position):
    (public_key_x, public_key_y), entry = public_key_point_and_entry_of_a_secret(secret)
    require_that(entry in public_values_of_the_list, f"unit {position}: the entry computed from its secret is not on the public list")
    nicknames_of_this_unit = []
    for origin, period in scopes:
      nickname_value = int(oracle_nickname_wire_text(secret, origin, period), 16)
      nicknames_of_this_unit.append(nickname_value)
      require_that(nickname_value not in (secret, public_key_x, public_key_y) and nickname_value not in public_values_of_the_list and 0 < nickname_value,
                   f"unit {position}: a nickname equals the secret, a public key coordinate or a value on the public list (scope {origin} {period!r})")
    require_that(len(set(nicknames_of_this_unit)) == len(scopes), f"unit {position}: its nicknames in different scopes are not all different")
    all_nicknames.extend(nicknames_of_this_unit)
  require_that(len(set(all_nicknames)) == len(all_nicknames) == 100 * len(scopes), "the nicknames of 100 units in 4 scopes must all be different", f"{len(set(all_nicknames))} distinct of {len(all_nicknames)}")
  print(f"      100 units x {len(scopes)} scopes ({len(all_nicknames)} nicknames, computed with the relation of Appendix B): all different; none equals a secret, a public key coordinate or any of the 100 values on the public list")
  print("      (a guard against gross mistakes such as hashing the public entry or ignoring the scope; that nicknames of different scopes cannot be linked rests on the Poseidon assumption and is not proved here)")
  evidence["check_7"] = {"units": 100, "scopes": len(scopes), "nicknames": len(all_nicknames), "all_distinct": True}


# ==========================================================================================================================================================================
# 8. R3 and the publisher

def check_8_r3_and_the_publisher(evidence: Dict[str, Any], material: Material) -> None:
  scratch = SCRATCH_DIRECTORY / "check_8"
  shutil.rmtree(scratch, ignore_errors=True)
  scratch.mkdir(parents=True)
  list_name = "gate-c2-7-campaign-list"
  clock = support.ManualClock(WORLD_ISSUED_AT)
  registrar = support.LocalTestRegistrar()
  with support.RunningListPublisherService(registrar, clock) as service:
    service.publisher.create_list_if_absent(ListDefinition(list_name, ("sovereign", "portable"), 20, "a campaign list of the R3 test"))
    client = service.make_client()

    def enroll(identity: support.TestAgentIdentity, tier: str, commitment_wire_text: str):
      return client.enroll_commitment_in_list(
        list_name=list_name, commitment_wire_text=commitment_wire_text, access_token_text=registrar.issue_token_text(identity, tier, int(clock())), confirmation_jwk=identity.confirmation_jwk,
        sign_signature_base_with_confirmation_key=identity.sign_signature_base, now_unix_seconds_as_the_issuer_sees_it=int(clock()))

    # three agents join; the first one holds its secret in the vault (the second secret of agent 1 is a replacement that the publisher must not admit)
    vault_directory, key_path = scratch / "vault", scratch / "keys" / "vault_key.hex"
    vault = PerListSecretVault(vault_directory, SoftwareKeyFileSealingBackend(key_path))
    agent_one, agent_two, agent_three = (support.TestAgentIdentity(f"c2-7-agent-{index}") for index in (1, 2, 3))
    secret_of_agent_one = vault.get_or_create_secret_scalar_for_list(list_name)
    secret_of_agent_two, secret_of_agent_three, replacement_secret_of_agent_one = (generate_fresh_canonical_secret_scalar() for _ in range(3))

    def commitment_wire_text_of(secret: int) -> str:
      return encode_field_element_as_wire_text(public_key_point_and_entry_of_a_secret(secret)[1])

    require_that(vault.get_commitment_wire_text_for_list(list_name) == commitment_wire_text_of(secret_of_agent_one), "the vault's commitment must be the entry computed from its secret")
    enroll(agent_one, "sovereign", commitment_wire_text_of(secret_of_agent_one))
    clock.advance(10)
    enroll(agent_two, "portable", commitment_wire_text_of(secret_of_agent_two))
    clock.advance(10)
    enroll(agent_three, "sovereign", commitment_wire_text_of(secret_of_agent_three))
    clock.advance(10)
    # (a) one identifier, one entry: a second secret is refused
    try:
      enroll(agent_one, "sovereign", commitment_wire_text_of(replacement_secret_of_agent_one))
    except ListPublisherRefusedRequest as refusal:
      require_that((refusal.status_code, refusal.reason_code) == (409, "identifier_already_has_an_entry"), "a second commitment of one identifier must be refused with 409 identifier_already_has_an_entry",
                   f"{refusal.status_code} {refusal.reason_code}")
    else:
      raise AssertionError("the publisher accepted a second commitment for an identifier that has an entry")

    def newest_record_and_list_text() -> Tuple[Dict[str, Any], str]:
      return client.fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version(list_name)

    def r3_options(secret: int, challenge: str, record: Dict[str, Any], list_text: str) -> Dict[str, Any]:
      return {"secret_scalar": secret, "published_list_text": list_text, "signed_root_record": record, "trusted_publisher_public_keys_hexadecimal": [service.publisher_public_key_hexadecimal],
              "relying_party_origin": ORIGIN, "campaign_identifier": CAMPAIGN_A, "challenge": challenge, "minimum_list_size": 3, "now_unix_seconds": int(clock())}

    def verify_in_python(presentation: Dict[str, Any], challenge: str, record: Dict[str, Any], registries: Tuple[Any, Any]):
      return material.r3_module.verify_one_participation_presentation(
        presentation=presentation, relying_party_origin=ORIGIN, campaign_identifier=CAMPAIGN_A, expected_challenge=challenge,
        trusted_signed_list_roots=trust_signed_list_roots([record], [service.publisher_public_key_hexadecimal]), minimum_list_size=3, challenge_registry=registries[0],
        participation_registry=registries[1], now_unix_seconds=int(clock()))

    registries = (SingleUseChallengeRegistryHeldInProcessMemory(), material.r3_module.ParticipationRegistryHeldInProcessMemory())
    record, list_text = newest_record_and_list_text()
    require_that(record["entry_count"] == 3 and record["list_version"] == 4, "the list must hold the three agents (version 4)", json.dumps(record))
    # agent 1 takes part once; a second attempt (fresh challenge) is refused
    first_challenge, second_challenge = material.fresh_challenge(), material.fresh_challenge()
    first_presentation, _ = helpers.create_presentation_in_python(R3_RECIPE_NAME, r3_options(secret_of_agent_one, first_challenge, record, list_text))
    second_presentation, _ = helpers.create_presentation_in_python(R3_RECIPE_NAME, r3_options(secret_of_agent_one, second_challenge, record, list_text))
    nickname_of_agent_one = oracle_nickname_wire_text(secret_of_agent_one, ORIGIN, CAMPAIGN_A)
    result = verify_in_python(first_presentation, first_challenge, record, registries)
    require_that((result.is_valid, result.reason_for_rejection, result.nickname) == (True, None, nickname_of_agent_one), "agent 1's first participation must be accepted with the nickname the relation gives", str(tuple(result)))
    result = verify_in_python(second_presentation, second_challenge, record, registries)
    require_that((result.is_valid, result.reason_for_rejection) == (False, "participation_already_recorded"), "agent 1's second participation must be refused", str(tuple(result)))
    # (b) the replacement secret has no entry: the prover cannot make a presentation with it (no second nickname while the first entry stands)
    try:
      helpers.create_presentation_in_python(R3_RECIPE_NAME, r3_options(replacement_secret_of_agent_one, material.fresh_challenge(), record, list_text))
    except PresentationCannotBeCreated as refusal:
      require_that(refusal.reason_code == "entry_not_on_the_list", "the prover must refuse a secret that has no entry", refusal.reason_code)
    else:
      raise AssertionError("the prover made a presentation with a secret that has no entry on the list")
    # (c) restoring the SAME secret from a protected backup gives the same nickname: refused as a duplicate (the draft's first remedy)
    backup_directory = scratch / "backup"
    shutil.copytree(scratch / "vault", backup_directory / "vault")
    shutil.copytree(scratch / "keys", backup_directory / "keys")
    restored_vault = PerListSecretVault(backup_directory / "vault", SoftwareKeyFileSealingBackend(backup_directory / "keys" / "vault_key.hex"))
    restored_secret = restored_vault.get_or_create_secret_scalar_for_list(list_name)
    require_that(restored_secret == secret_of_agent_one, "a secret restored from a copy of the vault and its key must be the same secret")
    third_challenge = material.fresh_challenge()
    restored_presentation, _ = helpers.create_presentation_in_python(R3_RECIPE_NAME, r3_options(restored_secret, third_challenge, record, list_text))
    require_that(restored_presentation["nickname"] == nickname_of_agent_one, "the restored secret must show the same nickname as before")
    result = verify_in_python(restored_presentation, third_challenge, record, registries)
    require_that((result.is_valid, result.reason_for_rejection) == (False, "participation_already_recorded"), "the restored secret is the same unit and must be refused as a duplicate", str(tuple(result)))

    # (d) REPORTED, not gated: the replacement gap. The operator removes agent 1's entry and the publisher admits the replacement secret: the same unit is accepted again, with another nickname.
    service.publisher.remove_entry_of_identifier(list_name, agent_one.canonical_identifier, "the agent reported that it lost its secret")
    clock.advance(10)
    enroll(agent_one, "sovereign", commitment_wire_text_of(replacement_secret_of_agent_one))
    clock.advance(10)
    record_after_replacement, list_text_after_replacement = newest_record_and_list_text()
    fourth_challenge = material.fresh_challenge()
    replacement_presentation, _ = helpers.create_presentation_in_python(
      R3_RECIPE_NAME, r3_options(replacement_secret_of_agent_one, fourth_challenge, record_after_replacement, list_text_after_replacement))
    result = verify_in_python(replacement_presentation, fourth_challenge, record_after_replacement, registries)
    nickname_after_replacement = oracle_nickname_wire_text(replacement_secret_of_agent_one, ORIGIN, CAMPAIGN_A)
    require_that(nickname_after_replacement != nickname_of_agent_one, "the replacement secret must give another nickname")
    gap_is_open = (result.is_valid is True and result.nickname == nickname_after_replacement)
    require_that(gap_is_open or result.reason_for_rejection is not None, "the replacement outcome must be understood", str(tuple(result)))
  print("      one identifier, one entry: a second secret of agent 1 was refused by the publisher (409 identifier_already_has_an_entry); the prover cannot make a presentation with that second secret (entry_not_on_the_list)")
  print("      agent 1 took part once (nickname as the relation gives); a second attempt refused; restoring the SAME secret from a copy of the vault and its key gives the same nickname, refused as a duplicate")
  print(f"      REPORTED (not gated): after the operator removed agent 1's entry and the publisher admitted a replacement secret, the same unit was {'ACCEPTED AGAIN with another nickname' if gap_is_open else 'refused'}")
  print("      -- the replacement gap of the draft's Section 5.3 Notes: a campaign that needs strict counting must ask the publisher about its replacement policy (or keep replacement entries off the campaign list)")
  evidence["check_8"] = {"second_secret_of_an_identifier_refused": True, "restored_same_secret_refused_as_duplicate": True, "REPORTED_replacement_gap_accepted_again_with_another_nickname": gap_is_open,
                         "replacement_gap_note": "not gated: the library has no replacement-policy option yet (DECISIONS: recovery design is open); the draft says a campaign needing strict counting should ask the publisher about its replacement policy"}


# ==========================================================================================================================================================================

# ==========================================================================================================================================================================
# 9. registries passed by the caller are used even when they are falsy

class ChallengeRegistryThatIsFalsyWhileEmpty:
  """A perfectly ordinary registry class that happens to define __len__ (a database-backed one might): empty means falsy in Python."""

  def __init__(self) -> None:
    self.recorded: set = set()

  def __len__(self) -> int:
    return len(self.recorded)

  def try_to_record_this_challenge_as_accepted_exactly_once(self, challenge_wire_text: str) -> bool:
    if challenge_wire_text in self.recorded:
      return False
    self.recorded.add(challenge_wire_text)
    return True


class ParticipationRegistryThatIsFalsyWhileEmpty:
  def __init__(self) -> None:
    self.recorded: set = set()

  def __len__(self) -> int:
    return len(self.recorded)

  def try_to_record_this_participation_exactly_once(self, scope_text: str, nickname_wire_text: str) -> bool:
    key = (scope_text, nickname_wire_text)
    if key in self.recorded:
      return False
    self.recorded.add(key)
    return True


def check_9_registries_passed_by_the_caller_are_used_even_when_they_are_falsy(evidence: Dict[str, Any], material: Material) -> None:
  from airs_zero_knowledge_privacy_recipes.core import single_use_challenge_registry as challenge_registry_module
  campaign = "falsy-registry-regression-test"
  challenge = material.fresh_challenge()
  presentation = material.make_r3_in_python(UNIT_POSITIONS["unit_1"], ORIGIN, campaign, challenge)
  process_wide_challenges_before = challenge_registry_module.DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS.number_of_challenges_currently_remembered()
  process_wide_participations_before = material.r3_module.DEFAULT_PARTICIPATION_REGISTRY_FOR_THIS_PROCESS.number_of_participations_currently_recorded()
  callers_challenge_registry, callers_participation_registry = ChallengeRegistryThatIsFalsyWhileEmpty(), ParticipationRegistryThatIsFalsyWhileEmpty()
  require_that(not callers_challenge_registry and not callers_participation_registry, "the test registries must be falsy while empty (otherwise this test proves nothing)")
  result = material.r3_module.verify_one_participation_presentation(
    presentation=presentation, relying_party_origin=ORIGIN, campaign_identifier=campaign, expected_challenge=challenge, trusted_signed_list_roots=material.trusted_roots,
    challenge_registry=callers_challenge_registry, participation_registry=callers_participation_registry, now_unix_seconds=NOW_UNIX_SECONDS)
  require_that(result.is_valid, "the presentation must be accepted", str(tuple(result)))
  require_that(len(callers_challenge_registry) == 1 and len(callers_participation_registry) == 1,
               "the caller's own registries (falsy while empty) must be the ones that record the accepted challenge and participation",
               f"challenge registry holds {len(callers_challenge_registry)}, participation registry holds {len(callers_participation_registry)}")
  require_that(challenge_registry_module.DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS.number_of_challenges_currently_remembered() == process_wide_challenges_before and
               material.r3_module.DEFAULT_PARTICIPATION_REGISTRY_FOR_THIS_PROCESS.number_of_participations_currently_recorded() == process_wide_participations_before,
               "the process-wide default registries must not have been used although the caller passed its own")
  second_result = material.r3_module.verify_one_participation_presentation(
    presentation=presentation, relying_party_origin=ORIGIN, campaign_identifier=campaign, expected_challenge=challenge, trusted_signed_list_roots=material.trusted_roots,
    challenge_registry=callers_challenge_registry, participation_registry=callers_participation_registry, now_unix_seconds=NOW_UNIX_SECONDS)
  require_that((second_result.is_valid, second_result.reason_for_rejection) == (False, "challenge_already_used"), "the replay must be refused by the caller's own registry", str(tuple(second_result)))
  # JavaScript: a wrong non-object value (0, false) must fail loudly (a TypeError), not silently select the process-wide default; a correct pair is accepted
  javascript_reply = helpers.run_javascript_snippet('''
import { readFileSync } from "node:fs";
import { trust_signed_list_roots } from "{{LIBRARY_SOURCE_URL}}/core/signed_root_records.mjs";
import { SingleUseChallengeRegistryHeldInProcessMemory } from "{{LIBRARY_SOURCE_URL}}/core/single_use_challenge_registry.mjs";
import { shut_down_the_worker_threads_that_snarkjs_keeps_for_proving } from "{{LIBRARY_SOURCE_URL}}/engines/snarkjs_groth16_engines.mjs";
import { ParticipationRegistryHeldInProcessMemory, verify_one_participation_presentation } from "{{LIBRARY_SOURCE_URL}}/../../recipes/r3-one-participation-per-hardware-unit/javascript/one_participation_per_hardware_unit.mjs";
const request = JSON.parse(readFileSync(0, "utf8"));
const trusted_signed_list_roots = trust_signed_list_roots([request.signed_root_record], request.trusted_publisher_public_keys_hexadecimal);
const common = { presentation: request.presentation, relying_party_origin: request.relying_party_origin, campaign_identifier: request.campaign_identifier, expected_challenge: request.challenge,
  trusted_signed_list_roots, now_unix_seconds: request.now_unix_seconds };
async function attempt(extra_options) {
  try { return { returned: await verify_one_participation_presentation({ ...common, ...extra_options }) }; }
  catch (problem) { return { threw: problem.name }; }
}
const answers = {
  zero_as_the_challenge_registry: await attempt({ challenge_registry: 0, participation_registry: new ParticipationRegistryHeldInProcessMemory() }),
  false_as_the_participation_registry: await attempt({ challenge_registry: new SingleUseChallengeRegistryHeldInProcessMemory(), participation_registry: false }),
  a_proper_pair: await attempt({ challenge_registry: new SingleUseChallengeRegistryHeldInProcessMemory(), participation_registry: new ParticipationRegistryHeldInProcessMemory() })
};
await shut_down_the_worker_threads_that_snarkjs_keeps_for_proving();
process.stdout.write(JSON.stringify(answers));
''', {"signed_root_record": material.world.signed_root_record, "trusted_publisher_public_keys_hexadecimal": material.trusted_keys, "presentation": presentation,
       "relying_party_origin": ORIGIN, "campaign_identifier": campaign, "challenge": challenge, "now_unix_seconds": NOW_UNIX_SECONDS})
  require_that(javascript_reply["zero_as_the_challenge_registry"] == {"threw": "TypeError"} and javascript_reply["false_as_the_participation_registry"] == {"threw": "TypeError"},
               "the JavaScript verifier must fail loudly (TypeError) when a registry is a wrong non-object value such as 0 or false", json.dumps(javascript_reply))
  require_that(javascript_reply["a_proper_pair"] == {"returned": {"is_valid": True, "reason_for_rejection": None, "nickname": presentation["nickname"]}}, "the JavaScript verifier must accept with a proper pair of registries",
               json.dumps(javascript_reply))
  print("      Python: registries that are falsy while empty (a class with __len__) are used and fill up (1 challenge, 1 participation); the process-wide defaults stay untouched; the replay is refused by them")
  print("      JavaScript: 0 or false as a registry fails with a TypeError (it does not silently select the default); a proper pair accepts")
  print("      (before the fix, `challenge_registry or DEFAULT` and `participation_registry or DEFAULT` ignored such a registry: it stayed empty -- found while writing this gate and fixed in the library)")
  evidence["check_9"] = {"python_callers_registries_used_when_falsy": True, "javascript_wrong_non_object_registries_fail_loudly": True}


CHECKS = [
  ("R2 has no nickname at all (members, circuit source, verification key)", check_1_r2_has_no_nickname_at_all),
  ("no secret-derived value in an R2 presentation (scanner with planted leaks)", check_2_no_secret_derived_value_in_an_r2_presentation),
  ("R2 presentations cannot be linked by a field", check_3_r2_presentations_cannot_be_linked_by_a_field),
  ("R2 verifies in both languages and says nothing about a nickname", check_4_r2_verifies_in_both_languages),
  ("R3 admits each unit once per campaign (both verifiers)", check_5_r3_admits_each_unit_once_per_campaign),
  ("simultaneous presentations of one unit; the registry contract", check_6_simultaneous_presentations_of_one_unit),
  ("nicknames of different campaigns are unrelated in the oracle", check_7_nicknames_of_different_campaigns_are_unrelated_in_the_oracle),
  ("R3 and the publisher: one entry per identifier, restored secret, the replacement gap", check_8_r3_and_the_publisher),
  ("registries passed by the caller are used even when they are falsy (regression)", check_9_registries_passed_by_the_caller_are_used_even_when_they_are_falsy),
]


def build_shared_material():
  """The one shared world and the proofs made so far; the checks take it as their second argument. A function of its own so that the gate mutation tool
  (tools/mutation_checks_of_the_phase_2_gates.py) can run the same checks against a broken copy of the library."""
  return Material()


def main():
  check_count = len(CHECKS)
  evidence: Dict[str, Any] = {"written_by_gate": "gate_c2_7_r2_shows_no_nickname_and_r3_admits_one_participation_per_unit_and_campaign"}
  shutil.rmtree(SCRATCH_DIRECTORY, ignore_errors=True)
  SCRATCH_DIRECTORY.mkdir(parents=True)
  material = build_shared_material()
  for index, (description, check) in enumerate(CHECKS, start=1):
    print_check_banner(index, check_count, description)
    started = time.monotonic()
    check(evidence, material)
    print(f"      PASS ({time.monotonic() - started:.0f} s)")
  evidence["real_proofs_made_by_this_gate"] = len(material.proving_seconds)
  evidence["seconds_per_proof_median"] = sorted(material.proving_seconds)[len(material.proving_seconds) // 2]
  artifact_path = toolchain.write_evidence_json("phase_c2_7_r2_and_r3", evidence)
  require_that(artifact_path.is_file() and artifact_path.stat().st_size > 0, f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print(f"      real proofs made by this gate: {len(material.proving_seconds)} (median {evidence['seconds_per_proof_median']:.1f} s)")
  print()
  print("=== ALL PHASE 2 R2 AND R3 (C2.7) CHECKS PASS ===")


if __name__ == "__main__":
  main()
