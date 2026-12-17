"""Phase 6 gate C6.8 LEVEL B (THE HARDWARE KEY; EXPERIMENTAL): THE PROVER AND THE VERIFIER OF `scoped-nickname-with-p256-hardware-key-presentation` IN PYTHON AND JAVASCRIPT, WITH REAL
PROOFS, BOTH SIGNATURE FORMS AND THE P-256 REFUSALS (contract row RC-24, DECISIONS F55). Gate C6.5 does the same for RSA-2048 (the code that the two recipes share is tested there in more
depth); the P-256 CIRCUIT itself is tested against an independent model by gate C6.2.

RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python) with `cryptography`; the P-256 parameters built (`make parameters`: parameters/r1-level-b-p256-hardware-key;
the proving key is 1.26 GB, is not in git and takes about an hour to build). No network. Memory: each real proof needs about 10 GB for a few minutes; the gate makes one proof at a time.

Components under test: the PUBLIC functions `create_scoped_nickname_with_hardware_key_presentation` and `verify_scoped_nickname_with_hardware_key_presentation` of the Python package and of the
JavaScript package (the Python ones are called in this process, the JavaScript ones through tools/node_level_b_driver_for_the_javascript_gates.mjs, which only plumbs), with the real P-256
circuit, the real development parameters and real Groth16 proofs.

What this file writes itself (never taken from the libraries it tests): the signed message and its SHA-256 digest (from the specification text: prefix, one zero octet, the challenge as 32
octets big-endian); the formulas of the nickname, of the P-256 key hash (12 limbs of 43 bits) and of the Level B leaf (label texts read from spec/hash_domain_separation_labels.json); the
signature forms (IEEE P1363 and DER, written here from the ECDSA specifications, the DER of every case cross-checked with the `cryptography` package); the stand-in signers (the
`cryptography` package in Python, Node's own `crypto` in the driver, each signing the digest the way a device does); every expected reason code, typed by hand from spec/error_codes.json and
from the order of refusals that the module header of presentations/hardware_key_presentations.py documents.

Checks (all GATED):
  1. a REAL presentation made by the PYTHON prover (its signer returns an IEEE P1363 signature and is called exactly once, with the digest that this file computes itself) is accepted by the
     Python AND the JavaScript verifier; the nickname equals this file's formula.
  2. a REAL presentation made by the JAVASCRIPT prover for the same member and scope (its signer returns a DER signature) is accepted by both verifiers; both provers give the SAME nickname; the
     digest that the JavaScript signer was given equals this file's digest; the two presentations hold different proofs.
  3. the refusals of the prover: more than 40 cases, each in BOTH languages, each with the verdict typed here (the same first reason; no proof started (the engine of the case fails loudly
     when it is reached); the signer called exactly as often as typed here): the P-256 key readings (another curve, a private member, a short coordinate, a point off the curve, a coordinate
     that is not below the field prime, the point (0, 0), an RSA key, the MIRROR key (x, p - y) and the key of another member: TWO VALID BUT MISMATCHED KEYS), the signature forms (63, 65 and 0
     octets, a text, DER with a trailing octet or a needless leading zero, r or s equal to 0 or to the group order, r and s swapped, a signature over another message, a signature by another
     key), the controls that DO reach the engine (the HIGH form of s in both forms, DER), defects at once reported in the documented order, and a table that covers every reason code.
  4. the refusals of the verifier: more than 30 cases, each in BOTH languages with the same verdict typed here from the order of spec/error_codes.json, and the honest control accepted.
  5. TWO VALID BUT MISMATCHED KEYS: the entry was made from key K1 and the agent holds a valid key K2: the CIRCUIT itself refuses (the engine reports `witness_calculation_failed`, not a crash
     or a timeout) a witness with K1's key and K2's valid signature and one with K1's key and K1's signature over another message; and a REAL proof made with K2's key and K2's valid
     signature is a valid proof of ANOTHER list root (this file computes it), which both verifiers reject (proof_invalid when it is presented as the real root, root_not_trusted as its
     own root). (The prover refuses both mismatches before any proof: check 3.)
  6. what must not appear: no presentation, outcome or message holds a secret, a private scalar, a signature (the octets that the stand-in signers returned, and r and s of each, in any
     form), a key coordinate, a key hash, an entry or a leaf in any form (decimal, hexadecimal, base64, base64url); the message of a signer that fails is not repeated.
  7. negative controls: this file's digest (known answer), nickname, key hash and leaf formulas change with each of their inputs (all 12 key limbs included) and the leaf of the world's list
     equals them; the typed curve constants equal the `cryptography` package's; the hand-made DER equals the package's DER; the high form of s is a valid signature for the package; the scanner
     finds planted texts and nothing in clean text; the comparison of the two languages flags a planted difference.

The checks are listed in CHECKS, which is how a mutation meta-test (tools/mutation_checks_of_the_phase_6_gates.py) can run them against private copies of the libraries.

Artifact: evidence/phase_c6_8_level_b_prover_and_verifier_p256.json
Approximate runtime: about 16 minutes (measured 988.2 s on the shared machine, 2026-12-16: three real proofs, 212.5 s by the Python prover, 227.6 s by the JavaScript prover and 206.8 s for the proof of
another list root in check 5, two refused witnesses of about 3 minutes each, plus their verification; the rest are refusals).
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase2_test_world_builder as phase_two_test_world_builder  # noqa: E402
import phase6_gate_helpers as helpers  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, decode_dss_signature, encode_dss_signature  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core import poseidon_hash_over_bn254_scalar_field as project_poseidon  # noqa: E402  (proved against circomlibjs and the circuits by C1.2 and C2.1)
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BN254_SCALAR_FIELD_PRIME  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hardware_key_arithmetic_for_level_b import (  # noqa: E402
  P256_GROUP_ORDER_N, encode_a_hardware_public_key_as_a_json_web_key, make_an_rsa_2048_hardware_public_key_or_refuse)
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_list_entry_from_public_key_point  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (  # noqa: E402
  build_scope_string_from_origin_and_period_text, convert_text_to_field_element_by_purpose, encode_field_element_as_wire_text)
from airs_zero_knowledge_privacy_recipes.core.published_list_files import PublishedList  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import get_recipe_definition, load_bundled_verification_key, locate_proving_artifact_paths  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import create_signed_root_record, derive_public_key_hexadecimal_from_signing_seed_hexadecimal  # noqa: E402
from airs_zero_knowledge_privacy_recipes.presentations.hardware_key_presentations import build_the_hardware_key_part_of_the_circuit_input  # noqa: E402
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import get_default_groth16_verification_engine  # noqa: E402
from airs_zero_knowledge_privacy_recipes.proving.proof_engine_interfaces import CircuitArtifactPaths, ProofGenerationRefused  # noqa: E402

NAME_OF_THE_P256_KEY_TYPE = "p256"
NAME_OF_THE_OTHER_KEY_TYPE = "rsa_2048"
RECIPE_NAME_OF_THIS_GATE = "scoped-nickname-with-p256-hardware-key-presentation"
RECIPE_NAME_OF_THE_OTHER_KEY_TYPE = "scoped-nickname-with-rsa-2048-hardware-key-presentation"
RECIPE_NAME_OF_PLAIN_R1 = "scoped-nickname-presentation"
SIGNED_MESSAGE_PREFIX_TYPED_HERE = b"airs-zkpr-v1/level-b-challenge"
BITS_PER_LIMB_OF_A_P256_COORDINATE = 43
NUMBER_OF_LIMBS_OF_A_P256_COORDINATE = 6
BABY_JUBJUB_PRIME_ORDER_SUBGROUP_ORDER_TYPED_HERE = 2736030358979909402780800718157159386076813972158567259200215660948447373041  # EIP-2494; the secret must be below it
BN254_BASE_FIELD_PRIME_TYPED_HERE = 21888242871839275222246405745257275088696311157297823662689037894645226208583  # q; check 6 derives it from the curve parameter
BN254_CURVE_PARAMETER_X_TYPED_HERE = 4965661367192848881
P256_FIELD_PRIME_TYPED_HERE = (1 << 256) - (1 << 224) + (1 << 192) + (1 << 96) - 1  # FIPS 186-4 D.1.2.3
P256_CURVE_B_TYPED_HERE = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b  # FIPS 186-4 D.1.2.3 (a = -3)
P256_GROUP_ORDER_TYPED_HERE = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551  # FIPS 186-4 D.1.2.3
WORLD_NAME = "c6-8-p256-world"
LIST_NAME = "level-b-gate-list-p256"
NUMBER_OF_MEMBERS = 5
NUMBER_OF_MEMBERS_WITH_A_REAL_KEY = 5
MARKER_THAT_A_FAILING_SIGNER_PUTS_INTO_ITS_MESSAGE = "PIN 482915 for slot 9"
MINIMUM_BIT_LENGTH_OF_AN_R_OR_S_THAT_IS_SCANNED_FOR = 128
KNOWN_ANSWER_OF_THE_DIGEST_OF_CHALLENGE_ONE_HEXADECIMAL = "b0dcf099aabc6b9bf66cb5679cc0091ac324f49a2b536a3a16ac7bf080284b34"  # hashlib over the text above (also typed in gates C6.1 and C6.5)

REFUSED = "PresentationCannotBeCreated"
KEY_REFUSED = "HardwareKeyRefused"  # the key readers of both libraries raise this (the gate's helper reads the key before it calls the library function)
ENGINE_WAS_REACHED = "TheProofWasStartedAfterEveryCheckBeforeItPassed"

# every reason code that the PROVER can give for these inputs, typed from the module header of presentations/hardware_key_presentations.py
REASON_CODES_THAT_THE_PROVER_CASES_MUST_COVER = frozenset((
  "hardware_key_malformed", "hardware_key_wrong_type", "hardware_key_not_a_valid_p256_point", "scope_inputs_invalid", "challenge_invalid", "signed_root_not_trusted", "root_depth_mismatch",
  "signed_root_too_old", "published_list_malformed", "published_list_does_not_match_signed_root", "list_too_small", "secret_not_canonical", "hardware_key_does_not_match_the_entry",
  "hardware_signer_failed", "hardware_signature_malformed", "hardware_signature_does_not_verify"))
# the reasons of the verifier, from the verification order of spec/error_codes.json
REASON_CODES_THAT_THE_VERIFIER_CASES_MUST_COVER = frozenset((
  "presentation_not_an_object", "presentation_wrong_recipe", "presentation_field_missing", "presentation_field_malformed", "relying_party_origin_invalid", "nickname_period_invalid",
  "expected_challenge_invalid", "scope_mismatch", "challenge_mismatch", "roots_not_verified", "root_not_trusted", "root_too_old", "root_issued_in_the_future", "root_depth_mismatch",
  "list_too_small", "proof_malformed", "proof_invalid", "challenge_already_used"))
OTHER_PERIOD_TEXT = "2027-01"


# ------------------------------------------------------------------------------------------------------------------------------------ the gate's own formulas

def require(condition: bool, failure_description: str) -> None:
  if not condition:
    raise AssertionError(failure_description)


def print_check_banner(check_index: int, check_count: int, description: str) -> None:
  print(f"[{check_index}/{check_count}] {description} ...")


def label_value_of_a_label_name(label_name: str) -> int:
  label_entries = json.loads((PROJECT_ROOT / "spec" / "hash_domain_separation_labels.json").read_text(encoding="utf-8"))["labels"]
  label_text = next(entry["label_text"] for entry in label_entries if entry["name"] == label_name)
  return int.from_bytes(label_text.encode("ascii"), "big")


def poseidon_of(field_elements: List[int]) -> int:
  return project_poseidon.poseidon_hash_of_field_elements(field_elements)


def split_into_limbs(value: int, bits_per_limb: int, number_of_limbs: int) -> List[int]:
  return [(value >> (bits_per_limb * position)) & ((1 << bits_per_limb) - 1) for position in range(number_of_limbs)]


def oracle_digest_of_a_challenge(challenge_wire_text: str) -> bytes:
  return hashlib.sha256(SIGNED_MESSAGE_PREFIX_TYPED_HERE + b"\x00" + int(challenge_wire_text, 16).to_bytes(32, "big")).digest()


def oracle_digest_limbs_of_a_challenge(challenge_wire_text: str) -> List[int]:
  return split_into_limbs(int.from_bytes(oracle_digest_of_a_challenge(challenge_wire_text), "big"), BITS_PER_LIMB_OF_A_P256_COORDINATE, NUMBER_OF_LIMBS_OF_A_P256_COORDINATE)


def oracle_scope_field_element(period_text: str) -> int:
  return convert_text_to_field_element_by_purpose("scope", build_scope_string_from_origin_and_period_text(helpers.ORIGIN_OF_THE_RELYING_PARTY, period_text))


def oracle_nickname(scope_field_element: int, secret: int) -> int:
  return poseidon_of([label_value_of_a_label_name("scoped_nickname"), scope_field_element, secret])


def oracle_p256_key_hash(public_point_x: int, public_point_y: int) -> int:
  limbs_of_x = split_into_limbs(public_point_x, BITS_PER_LIMB_OF_A_P256_COORDINATE, NUMBER_OF_LIMBS_OF_A_P256_COORDINATE)
  limbs_of_y = split_into_limbs(public_point_y, BITS_PER_LIMB_OF_A_P256_COORDINATE, NUMBER_OF_LIMBS_OF_A_P256_COORDINATE)
  return poseidon_of([label_value_of_a_label_name("hardware_key")] + limbs_of_x + limbs_of_y)


def oracle_leaf(entry: int, key_hash: int) -> int:
  return poseidon_of([label_value_of_a_label_name("hardware_entry"), entry, key_hash])


def make_a_challenge_wire_text(seed_text: str) -> str:
  return "0x%064x" % (int.from_bytes(hashlib.sha256(seed_text.encode("utf-8")).digest(), "big") % (BN254_SCALAR_FIELD_PRIME - 1) + 1)


def encode_a_der_integer_octets(value: int, with_a_needless_leading_zero_octet: bool = False) -> bytes:
  """DER INTEGER of a non-negative number, minimal (a zero octet is added only when the top bit would otherwise make it negative); optionally one needless leading zero octet."""
  content = value.to_bytes((value.bit_length() + 8) // 8, "big")
  if with_a_needless_leading_zero_octet:
    content = b"\x00" + content
  return b"\x02" + bytes([len(content)]) + content


def encode_a_der_ecdsa_signature_the_gates_own_way(signature_r: int, signature_s: int, with_a_needless_leading_zero_octet_in_r: bool = False) -> bytes:
  body = encode_a_der_integer_octets(signature_r, with_a_needless_leading_zero_octet_in_r) + encode_a_der_integer_octets(signature_s)
  require(len(body) < 128, "the DER of an ECDSA P-256 signature always has a short-form length")
  return b"\x30" + bytes([len(body)]) + body


def encode_an_ieee_p1363_signature_the_gates_own_way(signature_r: int, signature_s: int) -> bytes:
  return signature_r.to_bytes(32, "big") + signature_s.to_bytes(32, "big")


# ---------------------------------------------------------------------------------------------------------------------------------- what is built once per run

class RunCache:
  """Everything that is expensive and shared by several checks, built on first use (so that a check can also run alone)."""
  world: Optional[helpers.LevelBTestWorld] = None
  python_made: Optional[Dict[str, Any]] = None
  javascript_made: Optional[Dict[str, Any]] = None
  refusal_cases_and_outcomes: Optional[Dict[str, Any]] = None
  verification_cases_and_outcomes: Optional[Dict[str, Any]] = None
  forged_proofs: Optional[Dict[str, Any]] = None


def get_the_world() -> helpers.LevelBTestWorld:
  if RunCache.world is None:
    RunCache.world = helpers.load_or_build_a_level_b_test_world(
      WORLD_NAME, NAME_OF_THE_P256_KEY_TYPE, NUMBER_OF_MEMBERS, NUMBER_OF_MEMBERS_WITH_A_REAL_KEY, LIST_NAME, 1, helpers.WORLD_CLOCK_UNIX_SECONDS - 100)
  return RunCache.world


def make_a_creation_case(world: helpers.LevelBTestWorld, name: str, member_position: int, challenge_of_the_base_options: str, engine: str, signature_form: str = "ieee_p1363",
                         **overrides: Any) -> Dict[str, Any]:
  """The base options are those of an honest creation by the member; `overrides` replace whole options (so `challenge=` replaces the base challenge)."""
  options = helpers.make_the_base_options_of_a_creation_case(world, member_position, challenge_of_the_base_options, engine, signature_form)
  options.update(overrides)
  return {"name": name, "hardware_key_type_name": NAME_OF_THE_P256_KEY_TYPE, "options": options}


def get_the_presentation_made_by_the_python_prover() -> Dict[str, Any]:
  if RunCache.python_made is None:
    world = get_the_world()
    challenge = make_a_challenge_wire_text("c6-8/python-made")
    recording_engine = helpers.ProofEngineThatRecordsTheCircuitInputsAndMakesTheRealProof()
    outcome = helpers.run_creation_cases_in_python(world, [make_a_creation_case(world, "python prover, member 0, IEEE P1363 signature", 0, challenge, "real", "ieee_p1363")], recording_engine)[0]
    RunCache.python_made = {"outcome": outcome, "challenge": challenge, "engine": recording_engine}
  return RunCache.python_made


def get_the_presentation_made_by_the_javascript_prover() -> Dict[str, Any]:
  if RunCache.javascript_made is None:
    world = get_the_world()
    challenge = make_a_challenge_wire_text("c6-8/javascript-made")
    outcomes = helpers.run_creation_cases_in_javascript(
      world, [make_a_creation_case(world, "javascript prover, member 0, DER signature", 0, challenge, "real", "der")], "c6_8_real_proof_by_the_javascript_prover")
    RunCache.javascript_made = {"outcome": outcomes[0], "challenge": challenge}
  return RunCache.javascript_made


def make_a_variant_of_the_list_text(world: helpers.LevelBTestWorld, kind_of_variant: str) -> str:
  document = json.loads(world.published_list_text)
  if kind_of_variant == "other_name":
    document["list_name"] = "other-list"
  elif kind_of_variant == "other_version":
    document["list_version"] = document["list_version"] + 1
  elif kind_of_variant == "one_entry_removed":
    document["entries"] = document["entries"][:-1]
  elif kind_of_variant == "two_entries_swapped":
    document["entries"][0], document["entries"][1] = document["entries"][1], document["entries"][0]
  else:
    raise ValueError(kind_of_variant)
  return json.dumps(document)


def make_a_signed_root_record_of_another_tree_depth(world: helpers.LevelBTestWorld, tree_depth: int) -> Dict[str, Any]:
  return create_signed_root_record(world.publisher_signing_seed_hexadecimal, world.list_name, world.list_version, NUMBER_OF_MEMBERS, world.issued_at, tree_depth, int(world.signed_root_record["root"], 16))


# ---------------------------------------------------------------------------------------------------------------------------------- verdicts and comparisons

def verdict_of_a_creation_outcome(outcome: Dict[str, Any]) -> Tuple[Any, Any, int]:
  if outcome["ok"]:
    return ("presentation_created", None, outcome["signer_call_count"])
  return (outcome["error_name"], outcome["reason_code"], outcome["signer_call_count"])


def verdict_of_a_verification_outcome(outcome: Dict[str, Any]) -> Tuple[str, Optional[str]]:
  if not outcome["ok"]:
    return ("exception", outcome["error_name"])
  if outcome["result"]["is_valid"]:
    return ("accepted", outcome["result"]["nickname"])
  return ("rejected", outcome["result"]["reason_for_rejection"])


def list_the_disagreements_between_two_lists_of_verdicts(first_verdicts: List[Any], second_verdicts: List[Any], names: List[str]) -> List[str]:
  if len(first_verdicts) != len(second_verdicts):
    return [f"the two languages answered {len(first_verdicts)} and {len(second_verdicts)} cases"]
  return [f"case {name!r}: {first!r} versus {second!r}" for name, first, second in zip(names, first_verdicts, second_verdicts) if first != second]


# ---------------------------------------------------------------------------------------------------------------------------------- the scanner for what must not appear

def make_the_forms_of_an_integer(value: int, octet_count: int) -> List[str]:
  octets = value.to_bytes(octet_count, "big")
  return [str(value), format(value, "x"), "0x" + octets.hex(), octets.hex(), base64.b64encode(octets).decode("ascii"), base64.urlsafe_b64encode(octets).decode("ascii").rstrip("=")]


def make_the_forms_of_octets(octets: bytes) -> List[str]:
  return make_the_forms_of_an_integer(int.from_bytes(octets, "big"), len(octets))


def scan_texts_for_forms_that_must_not_appear(texts_by_label: Dict[str, str], forbidden_forms_by_label: Dict[str, List[str]]) -> List[str]:
  findings = []
  for text_label, text in texts_by_label.items():
    for form_label, forms in forbidden_forms_by_label.items():
      if any(len(form) >= 12 and form in text for form in forms):
        findings.append(f"{text_label} contains a form of {form_label}")
  return findings


def make_the_forbidden_forms_of_the_world() -> Dict[str, List[str]]:
  """What no presentation, outcome or message may hold: the secrets, the private scalars, the key coordinates, the key hashes, the entries and the leaves of the members."""
  world = get_the_world()
  forbidden: Dict[str, List[str]] = {}
  for position in range(NUMBER_OF_MEMBERS):
    secret = world.secrets_by_position[position]
    forbidden[f"the secret of member {position}"] = make_the_forms_of_an_integer(secret, 32)
    public_key = helpers.read_the_library_public_key_of_a_member_of_a_world(world, position)
    forbidden[f"the x coordinate of member {position}"] = make_the_forms_of_an_integer(public_key.p256_public_point_x, 32)
    forbidden[f"the y coordinate of member {position}"] = make_the_forms_of_an_integer(public_key.p256_public_point_y, 32)
    key_hash = oracle_p256_key_hash(public_key.p256_public_point_x, public_key.p256_public_point_y)
    entry = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret))
    forbidden[f"the key hash of member {position}"] = make_the_forms_of_an_integer(key_hash, 32)
    forbidden[f"the entry of member {position}"] = make_the_forms_of_an_integer(entry, 32)
    forbidden[f"the leaf of member {position}"] = make_the_forms_of_an_integer(oracle_leaf(entry, key_hash), 32)
  for position in range(NUMBER_OF_MEMBERS_WITH_A_REAL_KEY):
    private_key = helpers.load_a_test_private_key_from_its_description(world.private_key_descriptions_of_the_first_members[position])
    forbidden[f"the private scalar of member {position}"] = make_the_forms_of_an_integer(private_key.private_numbers().private_value, 32)
  return forbidden


def make_the_forbidden_forms_of_the_signatures_that_the_signers_returned(signature_octets_in_hexadecimal: Sequence[str]) -> Dict[str, List[str]]:
  """Every signature that a stand-in signer returned (the outcomes record them): the octets in every form, and r and s of each in every form."""
  forbidden: Dict[str, List[str]] = {}
  for index, signature_hexadecimal in enumerate(signature_octets_in_hexadecimal):
    octets = bytes.fromhex(signature_hexadecimal)
    if len(octets) >= 12:
      forbidden[f"signature {index} as returned ({len(octets)} octets)"] = make_the_forms_of_octets(octets)
    try:
      signature_r, signature_s = (int.from_bytes(octets[:32], "big"), int.from_bytes(octets[32:], "big")) if len(octets) == 64 else decode_dss_signature(octets)
    except ValueError:
      continue  # octets that no signer of this gate would call a signature (the refusal cases): the whole octets are scanned above
    # a number far below 2^256 (the 0 and the 1 of the "r is 0" cases) has a form that is mostly zeros and is not a secret of anybody: only a number that has the size of a real r or s is scanned for
    if signature_r.bit_length() >= MINIMUM_BIT_LENGTH_OF_AN_R_OR_S_THAT_IS_SCANNED_FOR:
      forbidden[f"r of signature {index}"] = make_the_forms_of_an_integer(signature_r, 32)
    if signature_s.bit_length() >= MINIMUM_BIT_LENGTH_OF_AN_R_OR_S_THAT_IS_SCANNED_FOR:
      forbidden[f"s of signature {index}"] = make_the_forms_of_an_integer(signature_s, 32)
  return forbidden


def text_of_a_presentation_and_of_its_decoded_proof(presentation: Dict[str, Any]) -> str:
  return json.dumps(presentation, sort_keys=True) + "\n" + base64.b64decode(presentation["proof"]).decode("utf-8")


def text_of_an_outcome_without_its_presentation_and_its_own_record_of_signatures(outcome: Dict[str, Any]) -> str:
  return json.dumps({key: value for key, value in outcome.items() if key not in ("presentation", "signatures_returned_hexadecimal")}, sort_keys=True)


# ----------------------------------------------------------------------------------------------------------------------------------- verification of presentations

def make_a_verification_case(name: str, presentation: Any, expected_challenge: str, hardware_key_type_name_of_this_verifier: Optional[str] = None, verifier_kind: Optional[str] = None,
                             **overrides: Any) -> Dict[str, Any]:
  options = helpers.make_the_base_options_of_a_verification_case(expected_challenge)
  options.update(overrides)
  verification_case: Dict[str, Any] = {"name": name, "presentation": presentation, "options": options}
  if hardware_key_type_name_of_this_verifier is not None:
    verification_case["hardware_key_type_name"] = hardware_key_type_name_of_this_verifier
  if verifier_kind is not None:
    verification_case["verifier_kind"] = verifier_kind
  return verification_case


def verify_cases_in_both_languages(world: helpers.LevelBTestWorld, cases: List[Dict[str, Any]], label: str) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
  records = [world.signed_root_record]
  python_outcomes = helpers.run_verification_cases_in_python(world.publisher_public_key_hexadecimal, NAME_OF_THE_P256_KEY_TYPE, cases, records)
  javascript_outcomes = helpers.run_verification_cases_in_javascript(world.publisher_public_key_hexadecimal, NAME_OF_THE_P256_KEY_TYPE, cases, records, label)
  return python_outcomes, javascript_outcomes


def require_acceptance_in_both_languages_with_this_nickname(world: helpers.LevelBTestWorld, case: Dict[str, Any], expected_nickname_wire_text: str, label: str) -> None:
  python_outcomes, javascript_outcomes = verify_cases_in_both_languages(world, [case], label)
  require(verdict_of_a_verification_outcome(python_outcomes[0]) == ("accepted", expected_nickname_wire_text),
          f"{case['name']}: the Python verifier answered {python_outcomes[0]} instead of accepting with the nickname of this file's formula")
  require(verdict_of_a_verification_outcome(javascript_outcomes[0]) == ("accepted", expected_nickname_wire_text),
          f"{case['name']}: the JavaScript verifier answered {javascript_outcomes[0]} instead of accepting with the nickname of this file's formula")


# ============================================================================================================================================================== checks

NUMBER_OF_CHECKS = 7


def expected_nickname_wire_text_of_member_zero_at_the_period_of_the_gate() -> str:
  world = get_the_world()
  return encode_field_element_as_wire_text(oracle_nickname(oracle_scope_field_element(helpers.NICKNAME_PERIOD_TEXT), world.secrets_by_position[0]))


def run_check_1_a_real_presentation_by_the_python_prover_is_accepted_by_both_verifiers(evidence: Dict[str, Any]) -> None:
  print_check_banner(1, NUMBER_OF_CHECKS, "a REAL P-256 presentation by the Python prover (IEEE P1363 signature): its signer, its nickname, and acceptance by the Python and the JavaScript verifier")
  world = get_the_world()
  made = get_the_presentation_made_by_the_python_prover()
  outcome = made["outcome"]
  require(outcome["ok"] is True, f"the Python prover did not make a presentation: {json.dumps({key: value for key, value in outcome.items() if key != 'presentation'})[:600]}")
  require(outcome["signer_call_count"] == 1, f"the signer must be called exactly once, it was called {outcome['signer_call_count']} times")
  require(outcome["digests_received_hexadecimal"] == [oracle_digest_of_a_challenge(made["challenge"]).hex()], "the signer was not given the SHA-256 digest of the signed message of the challenge, as this file computes it")
  require(len(outcome["signatures_returned_hexadecimal"]) == 1 and len(outcome["signatures_returned_hexadecimal"][0]) == 128, "the signer must have returned one signature of 64 octets (IEEE P1363)")
  presentation = outcome["presentation"]
  expected_nickname = expected_nickname_wire_text_of_member_zero_at_the_period_of_the_gate()
  require(presentation["nickname"] == expected_nickname, "the nickname in the presentation is not the one that this file's formula gives")
  require(presentation["recipe"] == RECIPE_NAME_OF_THIS_GATE and presentation["list"] == world.list_name and presentation["list_root"] == world.signed_root_record["root"],
          "the recipe, the list or the root in the presentation is not the expected one")
  require(presentation["challenge"] == made["challenge"], "the challenge in the presentation is not the one that was asked for")
  case = make_a_verification_case("presentation of the Python prover", presentation, made["challenge"])
  require_acceptance_in_both_languages_with_this_nickname(world, case, expected_nickname, "c6_8_check_1_verify")
  evidence["check_1"] = {"seconds_for_the_real_proof_in_python": round(outcome["seconds"], 1), "nickname": expected_nickname, "list_root": presentation["list_root"]}
  print(f"      the real proof took {outcome['seconds']:.1f} s; accepted by both verifiers")
  print("      PASS")


def run_check_2_a_real_presentation_by_the_javascript_prover_and_the_same_nickname_in_both_languages(evidence: Dict[str, Any]) -> None:
  print_check_banner(2, NUMBER_OF_CHECKS, "a REAL P-256 presentation by the JavaScript prover (DER signature): both verifiers accept; one nickname per secret and scope in both languages")
  world = get_the_world()
  made_by_python = get_the_presentation_made_by_the_python_prover()
  made = get_the_presentation_made_by_the_javascript_prover()
  outcome = made["outcome"]
  require(outcome["ok"] is True, f"the JavaScript prover did not make the presentation: {json.dumps({key: value for key, value in outcome.items() if key != 'presentation'})[:600]}")
  require(outcome["signer_call_count"] == 1, "the JavaScript signer must be called exactly once")
  require(outcome["digests_received_hexadecimal"] == [oracle_digest_of_a_challenge(made["challenge"]).hex()], "the JavaScript signer was given another digest than this file's")
  require(len(outcome["signatures_returned_hexadecimal"]) == 1 and outcome["signatures_returned_hexadecimal"][0][:2] == "30", "the JavaScript signer must have returned one DER signature (a SEQUENCE: first octet 0x30)")
  expected_nickname = expected_nickname_wire_text_of_member_zero_at_the_period_of_the_gate()
  require(outcome["presentation"]["nickname"] == expected_nickname, "the JavaScript prover's nickname is not the one of this file's formula")
  require(outcome["presentation"]["nickname"] == made_by_python["outcome"]["presentation"]["nickname"], "the two provers gave different nicknames for the same secret and scope")
  require(outcome["presentation"]["proof"] != made_by_python["outcome"]["presentation"]["proof"], "the two presentations hold the same proof text (a proof is made with fresh randomness)")
  require_acceptance_in_both_languages_with_this_nickname(world, make_a_verification_case("presentation of the JavaScript prover", outcome["presentation"], made["challenge"]), expected_nickname, "c6_8_check_2_verify")
  evidence["check_2"] = {"seconds_for_the_real_proof_in_javascript": round(outcome["seconds"], 1)}
  print(f"      the real proof in JavaScript took {outcome['seconds']:.1f} s; accepted by both verifiers; the same nickname as the Python prover's")
  print("      PASS")


def sign_the_digest_of_a_member_the_gates_own_way(world: helpers.LevelBTestWorld, position: int, digest_octets: bytes) -> Tuple[int, int]:
  private_key = helpers.load_a_test_private_key_from_its_description(world.private_key_descriptions_of_the_first_members[position])
  return decode_dss_signature(private_key.sign(digest_octets, ec.ECDSA(Prehashed(hashes.SHA256()))))


def make_the_refusal_cases_of_the_prover(world: helpers.LevelBTestWorld, challenge: str) -> List[Tuple[Dict[str, Any], Tuple[Any, Any, int]]]:
  """(case, verdict typed here as (name of the exception, reason code, how often the signer is called)). Each case changes exactly what its name says."""
  digest = oracle_digest_of_a_challenge(challenge)
  signature_r, signature_s_as_made = sign_the_digest_of_a_member_the_gates_own_way(world, 0, digest)
  signature_s_low = min(signature_s_as_made, P256_GROUP_ORDER_TYPED_HERE - signature_s_as_made)
  signature_s_high = P256_GROUP_ORDER_TYPED_HERE - signature_s_low
  require(signature_s_low < signature_s_high, "the low form of s must be below the high form")
  signature_r_of_member_one, _unused_s_of_member_one = sign_the_digest_of_a_member_the_gates_own_way(world, 1, digest)
  require(signature_r_of_member_one != signature_r, "two signatures with the same r (a broken random source)")
  public_key_of_member_zero = helpers.read_the_library_public_key_of_a_member_of_a_world(world, 0)
  x_of_member_zero, y_of_member_zero = public_key_of_member_zero.p256_public_point_x, public_key_of_member_zero.p256_public_point_y
  json_web_key_of_member_zero = world.hardware_public_json_web_keys_by_position[0]
  json_web_key_of_member_one = world.hardware_public_json_web_keys_by_position[1]
  y_plus_one = (y_of_member_zero + 1) % P256_FIELD_PRIME_TYPED_HERE
  require((y_plus_one * y_plus_one - (x_of_member_zero ** 3 - 3 * x_of_member_zero + P256_CURVE_B_TYPED_HERE)) % P256_FIELD_PRIME_TYPED_HERE != 0, "the point (x, y + 1) must be off the curve for this case to mean anything")
  y_of_the_mirror_key = P256_FIELD_PRIME_TYPED_HERE - y_of_member_zero
  require((y_of_the_mirror_key ** 2 - (x_of_member_zero ** 3 - 3 * x_of_member_zero + P256_CURVE_B_TYPED_HERE)) % P256_FIELD_PRIME_TYPED_HERE == 0, "the mirror point (x, p - y) must be on the curve (a valid key)")
  mirror_key_is_another_key = y_of_the_mirror_key != y_of_member_zero
  require(mirror_key_is_another_key, "the mirror key must differ from the key")
  rsa_key_json_web_key = encode_a_hardware_public_key_as_a_json_web_key(make_an_rsa_2048_hardware_public_key_or_refuse(helpers.derive_a_filler_rsa_modulus_that_is_not_a_real_key_from_seed_text("c6-8/rsa")))
  seed_of_another_publisher = phase_two_test_world_builder.derive_test_publisher_signing_seed_hexadecimal("c6-8-another-publisher")
  public_key_of_another_publisher = derive_public_key_hexadecimal_from_signing_seed_hexadecimal(seed_of_another_publisher)
  signer_that_signs = {"behavior": "sign_the_digest", "signing_member_position": 0, "signature_form": "ieee_p1363"}

  def case(name: str, expected_verdict: Tuple[Any, Any, int], **overrides: Any) -> Tuple[Dict[str, Any], Tuple[Any, Any, int]]:
    return make_a_creation_case(world, name, 0, challenge, "must_never_be_called", **overrides), expected_verdict

  def signer_with(**members: Any) -> Dict[str, Any]:
    return dict(signer_that_signs, **members)

  def returns(octets: bytes) -> Dict[str, Any]:
    return signer_with(behavior="return_octets", octets_hexadecimal=octets.hex())

  def json_web_key_with(**members: Any) -> Dict[str, Any]:
    return {"mode": "json_web_key", "json_web_key": dict(json_web_key_of_member_zero, **members)}

  def encode_a_coordinate(value: int) -> str:
    return helpers.encode_an_integer_as_unpadded_base64url_text(value, 32)

  der_low = encode_a_der_ecdsa_signature_the_gates_own_way(signature_r, signature_s_low)
  return [
    case("honest control: every check passes, so the engine is reached", (ENGINE_WAS_REACHED, None, 1)),
    case("honest control with a DER signature from the signer", (ENGINE_WAS_REACHED, None, 1), signer=signer_with(signature_form="der")),
    case("the HIGH form of s as IEEE P1363 octets (a valid signature: the circuit does not require a low s)", (ENGINE_WAS_REACHED, None, 1),
         signer=returns(encode_an_ieee_p1363_signature_the_gates_own_way(signature_r, signature_s_high))),
    case("the HIGH form of s as DER octets", (ENGINE_WAS_REACHED, None, 1), signer=returns(encode_a_der_ecdsa_signature_the_gates_own_way(signature_r, signature_s_high))),
    case("the low form of s as DER octets", (ENGINE_WAS_REACHED, None, 1), signer=returns(der_low)),
    case("no hardware key", (REFUSED, "hardware_key_malformed", 0), hardware_public_key={"mode": "none"}),
    case("a plain object instead of a key object", (REFUSED, "hardware_key_malformed", 0), hardware_public_key={"mode": "plain_object"}),
    case("an RSA key (read as an RSA key) handed to the P-256 recipe", (REFUSED, "hardware_key_wrong_type", 0),
         hardware_public_key={"mode": "json_web_key", "key_type_name": NAME_OF_THE_OTHER_KEY_TYPE, "json_web_key": rsa_key_json_web_key}),
    case("an RSA JSON Web Key read as a P-256 key", (KEY_REFUSED, "hardware_key_wrong_type", 0), hardware_public_key={"mode": "json_web_key", "json_web_key": rsa_key_json_web_key}),
    case("a key of the curve P-384 (crv changed)", (KEY_REFUSED, "hardware_key_wrong_type", 0), hardware_public_key=json_web_key_with(crv="P-384")),
    case("a JSON Web Key that carries the private member d", (KEY_REFUSED, "hardware_key_malformed", 0), hardware_public_key=json_web_key_with(d=encode_a_coordinate(5))),
    case("x with 42 characters instead of 43", (KEY_REFUSED, "hardware_key_malformed", 0), hardware_public_key=json_web_key_with(x=json_web_key_of_member_zero["x"][:-1])),
    case("y plus one (not on the curve)", (KEY_REFUSED, "hardware_key_not_a_valid_p256_point", 0), hardware_public_key=json_web_key_with(y=encode_a_coordinate(y_plus_one))),
    case("x equal to the field prime p (not below p)", (KEY_REFUSED, "hardware_key_not_a_valid_p256_point", 0), hardware_public_key=json_web_key_with(x=encode_a_coordinate(P256_FIELD_PRIME_TYPED_HERE))),
    case("the point (0, 0)", (KEY_REFUSED, "hardware_key_not_a_valid_p256_point", 0), hardware_public_key=json_web_key_with(x=encode_a_coordinate(0), y=encode_a_coordinate(0))),
    case("the MIRROR key (x, p - y): a valid key that is not the key of the entry", (REFUSED, "hardware_key_does_not_match_the_entry", 0), hardware_public_key=json_web_key_with(y=encode_a_coordinate(y_of_the_mirror_key))),
    case("the key of another member passed as the enrolled key", (REFUSED, "hardware_key_does_not_match_the_entry", 0), hardware_public_key={"mode": "json_web_key", "json_web_key": json_web_key_of_member_one}),
    case("the secret of another member with this member's key", (REFUSED, "hardware_key_does_not_match_the_entry", 0), secret_scalar_decimal_text=str(world.secrets_by_position[1])),
    case("origin without a scheme", (REFUSED, "scope_inputs_invalid", 0), relying_party_origin="shop.example"),
    case("period with a bar", (REFUSED, "scope_inputs_invalid", 0), nickname_period="2026|12"),
    case("challenge that is not a wire text", (REFUSED, "challenge_invalid", 0), challenge="not a challenge"),
    case("challenge zero", (REFUSED, "challenge_invalid", 0), challenge="0x" + "00" * 32),
    case("challenge not below the field prime", (REFUSED, "challenge_invalid", 0), challenge="0x" + "ff" * 32),
    case("no trusted publisher key", (REFUSED, "signed_root_not_trusted", 0), trusted_publisher_public_keys_hexadecimal=[]),
    case("only another publisher's key is trusted", (REFUSED, "signed_root_not_trusted", 0), trusted_publisher_public_keys_hexadecimal=[public_key_of_another_publisher]),
    case("a signed root for a tree of depth 16", (REFUSED, "root_depth_mismatch", 0), signed_root_record=make_a_signed_root_record_of_another_tree_depth(world, 16)),
    case("a signed root older than the maximum root age", (REFUSED, "signed_root_too_old", 0), now_unix_seconds=world.issued_at + helpers.MAXIMUM_ROOT_AGE_IN_SECONDS_OF_THE_GATES + 1),
    case("a list text that is not a list", (REFUSED, "published_list_malformed", 0), published_list_text="this is not a list"),
    case("a list with another name", (REFUSED, "published_list_does_not_match_signed_root", 0), published_list_text=make_a_variant_of_the_list_text(world, "other_name")),
    case("a list with two entries swapped (another root)", (REFUSED, "published_list_does_not_match_signed_root", 0), published_list_text=make_a_variant_of_the_list_text(world, "two_entries_swapped")),
    case("minimum list size above the entry count", (REFUSED, "list_too_small", 0), minimum_list_size=NUMBER_OF_MEMBERS + 1),
    case("secret zero", (REFUSED, "secret_not_canonical", 0), secret_scalar_decimal_text="0"),
    case("secret equal to the subgroup order", (REFUSED, "secret_not_canonical", 0), secret_scalar_decimal_text=str(BABY_JUBJUB_PRIME_ORDER_SUBGROUP_ORDER_TYPED_HERE)),
    case("the signer fails with a message that holds a PIN", (REFUSED, "hardware_signer_failed", 1), signer=signer_with(behavior="throw_an_error", error_message_text=MARKER_THAT_A_FAILING_SIGNER_PUTS_INTO_ITS_MESSAGE)),
    case("the signer returns 63 octets", (REFUSED, "hardware_signature_malformed", 1), signer=returns(b"\xab" * 63)),
    case("the signer returns 65 octets", (REFUSED, "hardware_signature_malformed", 1), signer=returns(b"\xab" * 65)),
    case("the signer returns no octets", (REFUSED, "hardware_signature_malformed", 1), signer=returns(b"")),
    case("the signer returns a text", (REFUSED, "hardware_signature_malformed", 1), signer=signer_with(behavior="return_a_text")),
    case("a DER signature with one trailing octet", (REFUSED, "hardware_signature_malformed", 1), signer=returns(der_low + b"\x00")),
    case("a DER signature whose r has a needless leading zero octet", (REFUSED, "hardware_signature_malformed", 1),
         signer=returns(encode_a_der_ecdsa_signature_the_gates_own_way(signature_r, signature_s_low, with_a_needless_leading_zero_octet_in_r=True))),
    case("256 octets of 0xff (the size of an RSA-2048 signature)", (REFUSED, "hardware_signature_malformed", 1), signer=returns(b"\xff" * 256)),
    case("r is 0", (REFUSED, "hardware_signature_does_not_verify", 1), signer=returns(encode_an_ieee_p1363_signature_the_gates_own_way(0, signature_s_low))),
    case("s is 0", (REFUSED, "hardware_signature_does_not_verify", 1), signer=returns(encode_an_ieee_p1363_signature_the_gates_own_way(signature_r, 0))),
    case("r is the group order n", (REFUSED, "hardware_signature_does_not_verify", 1), signer=returns(encode_an_ieee_p1363_signature_the_gates_own_way(P256_GROUP_ORDER_TYPED_HERE, signature_s_low))),
    case("s is the group order n", (REFUSED, "hardware_signature_does_not_verify", 1), signer=returns(encode_an_ieee_p1363_signature_the_gates_own_way(signature_r, P256_GROUP_ORDER_TYPED_HERE))),
    case("r and s swapped", (REFUSED, "hardware_signature_does_not_verify", 1), signer=returns(encode_an_ieee_p1363_signature_the_gates_own_way(signature_s_low, signature_r))),
    case("a signature over another message", (REFUSED, "hardware_signature_does_not_verify", 1), signer=signer_with(behavior="sign_the_digest_of_another_message", other_message_text="another message")),
    case("a valid signature by another key (member 1)", (REFUSED, "hardware_signature_does_not_verify", 1), signer=signer_with(signing_member_position=1)),
    case("two defects: a key of the wrong type and an invalid challenge", (REFUSED, "hardware_key_wrong_type", 0), challenge="nope",
         hardware_public_key={"mode": "json_web_key", "key_type_name": NAME_OF_THE_OTHER_KEY_TYPE, "json_web_key": rsa_key_json_web_key}),
    case("two defects: an invalid scope and an untrusted root", (REFUSED, "scope_inputs_invalid", 0), relying_party_origin="shop.example", trusted_publisher_public_keys_hexadecimal=[]),
    case("two defects: a list too small and a secret zero", (REFUSED, "list_too_small", 0), minimum_list_size=NUMBER_OF_MEMBERS + 1, secret_scalar_decimal_text="0"),
    case("two defects: the key of another member and a signer that would fail", (REFUSED, "hardware_key_does_not_match_the_entry", 0),
         hardware_public_key={"mode": "json_web_key", "json_web_key": json_web_key_of_member_one}, signer=signer_with(behavior="throw_an_error", error_message_text="x")),
    case("two defects: a malformed signature and the key of another member", (REFUSED, "hardware_key_does_not_match_the_entry", 0),
         hardware_public_key={"mode": "json_web_key", "json_web_key": json_web_key_of_member_one}, signer=returns(b"\xab" * 63)),
    case("the minimum list size given as a text", ("TypeError", None, 0), minimum_list_size="2"),
    case("the signer is not a function", ("TypeError", None, 0), signer_is_not_a_function=True),
  ]


def get_the_refusal_cases_and_their_outcomes() -> Dict[str, Any]:
  if RunCache.refusal_cases_and_outcomes is None:
    world = get_the_world()
    challenge = make_a_challenge_wire_text("c6-8/refusals")
    cases_and_verdicts = make_the_refusal_cases_of_the_prover(world, challenge)
    cases = [case for case, _verdict in cases_and_verdicts]
    python_outcomes = helpers.run_creation_cases_in_python(world, cases)
    javascript_outcomes = helpers.run_creation_cases_in_javascript(world, cases, "c6_8_refusals_of_the_javascript_prover", node_heap_megabytes=4000, wall_clock_timeout_seconds=900.0)
    RunCache.refusal_cases_and_outcomes = {
      "challenge": challenge, "cases": cases, "expected_verdicts": [verdict for _case, verdict in cases_and_verdicts], "python_outcomes": python_outcomes, "javascript_outcomes": javascript_outcomes}
  return RunCache.refusal_cases_and_outcomes


def run_check_3_the_refusals_of_the_prover_in_both_languages(evidence: Dict[str, Any]) -> None:
  print_check_banner(3, NUMBER_OF_CHECKS, "the refusals of the prover: more than 40 cases in both languages, the P-256 keys and signature forms, the signer, the order, the engine that must not be reached")
  data = get_the_refusal_cases_and_their_outcomes()
  names = [case["name"] for case in data["cases"]]
  require(len(names) > 40, f"the case table must hold more than 40 cases, it holds {len(names)}")
  require(len(set(names)) == len(names), "the case names must be unique")
  problems = []
  for language_name, outcomes in (("Python", data["python_outcomes"]), ("JavaScript", data["javascript_outcomes"])):
    for name, expected_verdict, outcome in zip(names, data["expected_verdicts"], outcomes):
      require(outcome["name"] == name, "the outcomes are not in the order of the cases")
      actual_verdict = verdict_of_a_creation_outcome(outcome)
      if actual_verdict != expected_verdict:
        problems.append(f"{language_name}: case {name!r}: expected {expected_verdict!r}, got {actual_verdict!r} ({outcome.get('message')!r})")
      if outcome["signer_call_count"] > 0:
        require(outcome["digests_received_hexadecimal"] == [oracle_digest_of_a_challenge(data["challenge"]).hex()] * outcome["signer_call_count"],
                f"{language_name}: case {name!r}: the signer was not given the digest of this file's formula")
  require(not problems, "the prover's verdict is not the typed one:\n  " + "\n  ".join(problems))
  disagreements = list_the_disagreements_between_two_lists_of_verdicts(
    [verdict_of_a_creation_outcome(outcome) for outcome in data["python_outcomes"]], [verdict_of_a_creation_outcome(outcome) for outcome in data["javascript_outcomes"]], names)
  require(not disagreements, "the two languages disagree: " + "; ".join(disagreements))
  reason_codes_in_the_table = {reason_code for _name, reason_code, _calls in data["expected_verdicts"] if reason_code is not None}
  require(reason_codes_in_the_table == REASON_CODES_THAT_THE_PROVER_CASES_MUST_COVER,
          f"the case table covers {sorted(reason_codes_in_the_table)}; the typed list is {sorted(REASON_CODES_THAT_THE_PROVER_CASES_MUST_COVER)}")
  names_of_the_cases_that_reach_the_engine = [name for name, verdict in zip(names, data["expected_verdicts"]) if verdict[0] == ENGINE_WAS_REACHED]
  require(len(names_of_the_cases_that_reach_the_engine) == 5 and names_of_the_cases_that_reach_the_engine[0].startswith("honest control"),
          f"exactly the five controls (honest, DER, the high form of s in both forms, the low form as DER) reach the engine: {names_of_the_cases_that_reach_the_engine}")
  evidence["check_3"] = {"number_of_cases": len(names), "reason_codes_covered": sorted(reason_codes_in_the_table), "cases_that_reach_the_engine": names_of_the_cases_that_reach_the_engine}
  print(f"      {len(names)} cases, {len(reason_codes_in_the_table)} reason codes; Python and JavaScript agree on all; the 5 controls (the high form of s and DER included) reach the engine in both")
  print("      PASS")


def swap_two_members_of_a_presentation_proof(presentation: Dict[str, Any], first_member_name: str, second_member_name: str) -> Dict[str, Any]:
  changed = copy.deepcopy(presentation)
  proof = json.loads(base64.b64decode(changed["proof"]))
  proof[first_member_name], proof[second_member_name] = proof[second_member_name], proof[first_member_name]
  changed["proof"] = base64.b64encode(json.dumps(proof, separators=(",", ":")).encode("utf-8")).decode("ascii")
  return changed


def make_the_verification_cases(world: helpers.LevelBTestWorld, presentation: Dict[str, Any], challenge: str, other_challenge: str) -> List[Tuple[Dict[str, Any], Tuple[str, Optional[str]]]]:
  """(case, verdict typed here as ("accepted", nickname) or ("rejected", reason) or ("exception", name))."""
  nickname = presentation["nickname"]
  root_as_a_number = int(world.signed_root_record["root"], 16)

  def changed(**members: Any) -> Dict[str, Any]:
    result = copy.deepcopy(presentation)
    result.update(members)
    return result

  def without(member_name: str) -> Dict[str, Any]:
    result = copy.deepcopy(presentation)
    del result[member_name]
    return result

  def with_a_coordinate_changed() -> Dict[str, Any]:
    result = copy.deepcopy(presentation)
    proof = json.loads(base64.b64decode(result["proof"]))
    proof["pi_a"][0] = str((int(proof["pi_a"][0]) + 1) % BN254_BASE_FIELD_PRIME_TYPED_HERE)
    result["proof"] = base64.b64encode(json.dumps(proof, separators=(",", ":")).encode("utf-8")).decode("ascii")
    return result

  def with_a_proof_member_removed() -> Dict[str, Any]:
    result = copy.deepcopy(presentation)
    proof = json.loads(base64.b64decode(result["proof"]))
    del proof["protocol"]
    result["proof"] = base64.b64encode(json.dumps(proof, separators=(",", ":")).encode("utf-8")).decode("ascii")
    return result

  def case(name: str, expected_verdict: Tuple[str, Optional[str]], presentation_to_verify: Any = None, expected_challenge: Optional[str] = None, **overrides: Any) -> Tuple[Dict[str, Any], Tuple[str, Optional[str]]]:
    return make_a_verification_case(name, presentation if presentation_to_verify is None else presentation_to_verify, challenge if expected_challenge is None else expected_challenge, **overrides), expected_verdict

  return [
    case("honest control", ("accepted", nickname)),
    case("a text instead of an object", ("rejected", "presentation_not_an_object"), presentation_to_verify="a text"),
    case("the recipe of plain R1", ("rejected", "presentation_wrong_recipe"), changed(recipe=RECIPE_NAME_OF_PLAIN_R1)),
    case("the recipe of the RSA-2048 key type", ("rejected", "presentation_wrong_recipe"), changed(recipe=RECIPE_NAME_OF_THE_OTHER_KEY_TYPE)),
    case("a verifier configured for the RSA-2048 key type", ("rejected", "presentation_wrong_recipe"), hardware_key_type_name_of_this_verifier="rsa_2048"),
    case("the verifier of the ordinary recipe R1 (a Level B presentation shown as an R1 presentation)", ("rejected", "presentation_wrong_recipe"), verifier_kind="plain_r1"),
    case("the challenge member is missing", ("rejected", "presentation_field_missing"), without("challenge")),
    case("an extra member", ("rejected", "presentation_field_malformed"), changed(hardware_key="x")),
    case("another presentation format", ("rejected", "presentation_field_malformed"), changed(format="airs-zkpr-presentation-v2")),
    case("a list name that does not match the pattern", ("rejected", "presentation_field_malformed"), changed(list="Bad Name!")),
    case("a nickname that is not canonical wire text", ("rejected", "presentation_field_malformed"), changed(nickname="0x12")),
    case("the service's origin is invalid", ("rejected", "relying_party_origin_invalid"), relying_party_origin="shop.example"),
    case("the service's period is invalid", ("rejected", "nickname_period_invalid"), nickname_period="2026|12"),
    case("the service's expected challenge is invalid", ("rejected", "expected_challenge_invalid"), expected_challenge="nope"),
    case("the service is at another period", ("rejected", "scope_mismatch"), nickname_period=OTHER_PERIOD_TEXT),
    case("the service expects another challenge", ("rejected", "challenge_mismatch"), expected_challenge=other_challenge),
    case("roots that were not made by trust_signed_list_roots", ("rejected", "roots_not_verified"), roots_are_records_that_were_not_made_by_trust_signed_list_roots=True),
    case("no trusted root at all", ("rejected", "root_not_trusted"), trusted_signed_list_root_records=[]),
    case("another list root in the presentation", ("rejected", "root_not_trusted"), changed(list_root=encode_field_element_as_wire_text(root_as_a_number + 1))),
    case("another list name in the presentation", ("rejected", "root_not_trusted"), changed(list="other-list")),
    case("a root older than the maximum root age", ("rejected", "root_too_old"), now_unix_seconds=world.issued_at + helpers.MAXIMUM_ROOT_AGE_IN_SECONDS_OF_THE_GATES + 1),
    case("a root issued in the future beyond the clock skew", ("rejected", "root_issued_in_the_future"), now_unix_seconds=world.issued_at - 301),
    case("the trusted root is for a tree of depth 16", ("rejected", "root_depth_mismatch"), trusted_signed_list_root_records=[make_a_signed_root_record_of_another_tree_depth(world, 16)]),
    case("the minimum list size is above the entry count", ("rejected", "list_too_small"), minimum_list_size=NUMBER_OF_MEMBERS + 1),
    case("a proof that is not base64", ("rejected", "proof_malformed"), changed(proof="not base64!")),
    case("a proof object without its protocol member", ("rejected", "proof_malformed"), with_a_proof_member_removed()),
    case("a proof with the points pi_a and pi_c swapped", ("rejected", "proof_invalid"), swap_two_members_of_a_presentation_proof(presentation, "pi_a", "pi_c")),
    case("a proof with one coordinate changed", ("rejected", "proof_invalid"), with_a_coordinate_changed()),
    case("another valid nickname in the presentation", ("rejected", "proof_invalid"), changed(nickname=encode_field_element_as_wire_text(int(nickname, 16) + 1))),
    case("the proof of one challenge under another challenge that the service expects", ("rejected", "proof_invalid"), changed(challenge=other_challenge), expected_challenge=other_challenge),
    case("the first use of the challenge", ("accepted", nickname), registry_name="replay"),
    case("the second use of the same challenge", ("rejected", "challenge_already_used"), registry_name="replay"),
    case("the minimum list size given as a text", ("exception", "TypeError"), minimum_list_size="2"),
  ]


def get_the_verification_cases_and_their_outcomes() -> Dict[str, Any]:
  if RunCache.verification_cases_and_outcomes is None:
    world = get_the_world()
    made = get_the_presentation_made_by_the_python_prover()
    other_challenge = make_a_challenge_wire_text("c6-8/another-challenge-for-the-verifier")
    cases_and_verdicts = make_the_verification_cases(world, made["outcome"]["presentation"], made["challenge"], other_challenge)
    cases = [case for case, _verdict in cases_and_verdicts]
    python_outcomes, javascript_outcomes = verify_cases_in_both_languages(world, cases, "c6_8_verification_refusals")
    RunCache.verification_cases_and_outcomes = {
      "cases": cases, "expected_verdicts": [verdict for _case, verdict in cases_and_verdicts], "python_outcomes": python_outcomes, "javascript_outcomes": javascript_outcomes}
  return RunCache.verification_cases_and_outcomes


def run_check_4_the_refusals_of_the_verifier_in_both_languages(evidence: Dict[str, Any]) -> None:
  print_check_banner(4, NUMBER_OF_CHECKS, "the refusals of the verifier: more than 30 cases in both languages, in the order of spec/error_codes.json, and the honest control")
  data = get_the_verification_cases_and_their_outcomes()
  names = [case["name"] for case in data["cases"]]
  require(len(names) > 30, f"the case table must hold more than 30 cases, it holds {len(names)}")
  require(len(set(names)) == len(names), "the case names must be unique")
  problems = []
  for language_name, outcomes in (("Python", data["python_outcomes"]), ("JavaScript", data["javascript_outcomes"])):
    for name, expected_verdict, outcome in zip(names, data["expected_verdicts"], outcomes):
      require(outcome["name"] == name, "the outcomes are not in the order of the cases")
      actual_verdict = verdict_of_a_verification_outcome(outcome)
      if actual_verdict != expected_verdict:
        problems.append(f"{language_name}: case {name!r}: expected {expected_verdict!r}, got {actual_verdict!r} ({outcome})")
  require(not problems, "the verifier's verdict is not the typed one:\n  " + "\n  ".join(problems)[:6000])
  disagreements = list_the_disagreements_between_two_lists_of_verdicts(
    [verdict_of_a_verification_outcome(outcome) for outcome in data["python_outcomes"]], [verdict_of_a_verification_outcome(outcome) for outcome in data["javascript_outcomes"]], names)
  require(not disagreements, "the two languages disagree: " + "; ".join(disagreements))
  reasons_in_the_table = {verdict[1] for verdict in data["expected_verdicts"] if verdict[0] == "rejected"}
  require(reasons_in_the_table == REASON_CODES_THAT_THE_VERIFIER_CASES_MUST_COVER,
          f"the case table covers {sorted(reasons_in_the_table)}; the typed list is {sorted(REASON_CODES_THAT_THE_VERIFIER_CASES_MUST_COVER)}")
  evidence["check_4"] = {"number_of_cases": len(names), "reason_codes_covered": sorted(reasons_in_the_table)}
  print(f"      {len(names)} cases, {len(reasons_in_the_table)} reason codes; Python and JavaScript agree on all")
  print("      PASS")


def get_the_forged_proofs() -> Dict[str, Any]:
  """A REAL proof made with K2's key and K2's valid signature (the circuit accepts it: it proves membership of ANOTHER leaf), and the witnesses that the circuit must refuse."""
  if RunCache.forged_proofs is None:
    world = get_the_world()
    made = get_the_presentation_made_by_the_python_prover()
    recipe_definition = get_recipe_definition(RECIPE_NAME_OF_THIS_GATE)
    recorded_circuit_input = made["engine"].circuit_inputs_of_every_call[0]
    digest = oracle_digest_of_a_challenge(made["challenge"])
    key_of_member_zero = helpers.read_the_library_public_key_of_a_member_of_a_world(world, 0)
    key_of_member_one = helpers.read_the_library_public_key_of_a_member_of_a_world(world, 1)
    r_of_member_one, s_of_member_one = sign_the_digest_of_a_member_the_gates_own_way(world, 1, digest)
    signature_by_member_one = encode_an_ieee_p1363_signature_the_gates_own_way(r_of_member_one, s_of_member_one)
    r_of_member_zero_over_another_message, s_of_member_zero_over_another_message = sign_the_digest_of_a_member_the_gates_own_way(world, 0, hashlib.sha256(b"another message").digest())
    signature_by_member_zero_over_another_message = encode_an_ieee_p1363_signature_the_gates_own_way(r_of_member_zero_over_another_message, s_of_member_zero_over_another_message)
    wasm_path, zkey_path = locate_proving_artifact_paths(recipe_definition)
    artifact_paths = CircuitArtifactPaths(wasm_path, zkey_path)
    real_engine = made["engine"].real_engine_that_makes_the_proofs
    refusals_of_the_circuit: Dict[str, Any] = {}
    for refused_name, key_of_the_witness, signature_of_the_witness in (
        ("K1's key with K2's valid signature", key_of_member_zero, signature_by_member_one),
        ("K1's key with K1's signature over another message", key_of_member_zero, signature_by_member_zero_over_another_message)):
      witness_input = dict(recorded_circuit_input)
      witness_input.update(build_the_hardware_key_part_of_the_circuit_input(key_of_the_witness, signature_of_the_witness))
      try:
        real_engine.generate_groth16_proof_from_circuit_input(artifact_paths, witness_input)
        refusals_of_the_circuit[refused_name] = None
      except ProofGenerationRefused as problem:
        # the engine's error_kind tells "no witness exists" (witness_calculation_failed: a circuit assertion failed) from a crash or a timeout, which would refuse for another reason
        refusals_of_the_circuit[refused_name] = problem.error_kind
      except Exception as problem:  # noqa: BLE001 (any other failure is recorded under its name and fails the check below)
        refusals_of_the_circuit[refused_name] = f"another_failure:{type(problem).__name__}"
    forged_input = dict(recorded_circuit_input)
    forged_input.update(build_the_hardware_key_part_of_the_circuit_input(key_of_member_one, signature_by_member_one))
    started = time.time()
    forged_result = real_engine.generate_groth16_proof_from_circuit_input(artifact_paths, forged_input)
    seconds_for_the_forged_proof = time.time() - started
    RunCache.forged_proofs = {
      "recipe_definition": recipe_definition, "refusals_of_the_circuit": refusals_of_the_circuit, "forged_result": forged_result, "seconds_for_the_forged_proof": seconds_for_the_forged_proof,
      "key_of_member_one": key_of_member_one}
  return RunCache.forged_proofs


def run_check_5_two_valid_but_mismatched_keys(evidence: Dict[str, Any]) -> None:
  print_check_banner(5, NUMBER_OF_CHECKS, "two valid but mismatched keys: the circuit refuses them, and a real proof of another root is rejected by both verifiers")
  world = get_the_world()
  made = get_the_presentation_made_by_the_python_prover()
  refusal_data = get_the_refusal_cases_and_their_outcomes()
  names = [case["name"] for case in refusal_data["cases"]]
  for case_name in ("the key of another member passed as the enrolled key", "a valid signature by another key (member 1)", "the MIRROR key (x, p - y): a valid key that is not the key of the entry"):
    index = names.index(case_name)
    for outcomes in (refusal_data["python_outcomes"], refusal_data["javascript_outcomes"]):
      outcome = outcomes[index]
      require(outcome["ok"] is False and outcome["error_name"] == REFUSED, f"{case_name}: the prover must refuse before any proof: {outcome}")
  forged = get_the_forged_proofs()
  for refused_name, error_kind in forged["refusals_of_the_circuit"].items():
    require(error_kind == "witness_calculation_failed",
            f"the circuit must have no witness for {refused_name} (the engine's error kind must be witness_calculation_failed: the signature must be by the key that the leaf commits to); the engine said: {error_kind}")
  result = forged["forged_result"]
  signals = [str(text) for text in result.public_signals_as_decimal_strings]
  real_presentation = made["outcome"]["presentation"]
  entries_of_the_list = [int(text, 16) for text in json.loads(world.published_list_text)["entries"]]
  entry_of_member_zero = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(world.secrets_by_position[0]))
  key_of_member_one = forged["key_of_member_one"]
  leaf_of_the_forged_statement = oracle_leaf(entry_of_member_zero, oracle_p256_key_hash(key_of_member_one.p256_public_point_x, key_of_member_one.p256_public_point_y))
  root_of_the_forged_statement = PublishedList(world.list_name, world.list_version, [leaf_of_the_forged_statement] + entries_of_the_list[1:]).build_merkle_tree(world.tree_depth).root
  real_root = int(world.signed_root_record["root"], 16)
  require(root_of_the_forged_statement != real_root, "the forged statement must be about another root")
  expected_signals = [str(root_of_the_forged_statement), str(int(real_presentation["nickname"], 16)), str(oracle_scope_field_element(helpers.NICKNAME_PERIOD_TEXT))] + [
    str(limb) for limb in oracle_digest_limbs_of_a_challenge(made["challenge"])]
  require(signals == expected_signals, f"the public signals of the forged proof are not the ones that this file computes: {signals} versus {expected_signals}")
  verdict_of_the_engine = get_default_groth16_verification_engine().verify_groth16_proof_given_in_snarkjs_json_form(
    load_bundled_verification_key(forged["recipe_definition"]), result.proof_in_snarkjs_json_form, signals)
  require(verdict_of_the_engine.proof_is_valid_for_this_verification_key_and_these_public_signals,
          "the forged proof must be a VALID proof of its own statement (otherwise its rejection below proves nothing)")
  from airs_zero_knowledge_privacy_recipes.presentations.common_presentation_verification_steps import encode_snarkjs_proof_object_as_presentation_proof_text
  proof_text = encode_snarkjs_proof_object_as_presentation_proof_text(result.proof_in_snarkjs_json_form)
  forged_as_the_real_root = dict(real_presentation, proof=proof_text)
  forged_with_its_own_root = dict(real_presentation, proof=proof_text, list_root=encode_field_element_as_wire_text(root_of_the_forged_statement))
  cases = [make_a_verification_case("the forged proof shown as the root of the real list", forged_as_the_real_root, made["challenge"]),
           make_a_verification_case("the forged proof shown with its own root", forged_with_its_own_root, made["challenge"])]
  python_outcomes, javascript_outcomes = verify_cases_in_both_languages(world, cases, "c6_8_check_5_forged_proofs")
  for language_name, outcomes in (("Python", python_outcomes), ("JavaScript", javascript_outcomes)):
    require(verdict_of_a_verification_outcome(outcomes[0]) == ("rejected", "proof_invalid"), f"{language_name}: the forged proof shown as the real root must be proof_invalid: {outcomes[0]}")
    require(verdict_of_a_verification_outcome(outcomes[1]) == ("rejected", "root_not_trusted"), f"{language_name}: the forged proof shown with its own root must be root_not_trusted: {outcomes[1]}")
  evidence["check_5"] = {"refusals_of_the_circuit": forged["refusals_of_the_circuit"], "seconds_for_the_forged_proof": round(forged["seconds_for_the_forged_proof"], 1)}
  print(f"      the circuit has no witness for {len(forged['refusals_of_the_circuit'])} mismatches; the forged proof ({forged['seconds_for_the_forged_proof']:.1f} s) is valid for another root and rejected by both verifiers")
  print("      PASS")


def run_check_6_what_must_not_appear(evidence: Dict[str, Any]) -> None:
  print_check_banner(6, NUMBER_OF_CHECKS, "what must not appear: secrets, private scalars, signatures, key coordinates, key hashes, entries and leaves, and the message of a failing signer")
  made_by_python = get_the_presentation_made_by_the_python_prover()
  made_by_javascript = get_the_presentation_made_by_the_javascript_prover()
  refusal_data = get_the_refusal_cases_and_their_outcomes()
  verification_data = get_the_verification_cases_and_their_outcomes()
  forbidden = make_the_forbidden_forms_of_the_world()
  signatures_that_the_signers_returned: List[str] = list(made_by_python["outcome"]["signatures_returned_hexadecimal"]) + list(made_by_javascript["outcome"]["signatures_returned_hexadecimal"])
  # the signers' own record must be complete, or the scan below would silently scan for less than it should: every refusal case whose signer is called and returns octets leaves one record
  behaviors_of_a_signer_that_returns_octets = ("sign_the_digest", "sign_the_digest_of_another_message", "return_octets")
  number_of_records_that_each_language_must_hold = sum(
    1 for case, verdict in zip(refusal_data["cases"], refusal_data["expected_verdicts"]) if verdict[2] >= 1 and case["options"]["signer"]["behavior"] in behaviors_of_a_signer_that_returns_octets)
  require(number_of_records_that_each_language_must_hold >= 15, f"the case table must hold at least 15 cases whose signer returns octets, it holds {number_of_records_that_each_language_must_hold}")
  for language_name, outcomes in (("Python", refusal_data["python_outcomes"]), ("JavaScript", refusal_data["javascript_outcomes"])):
    number_of_records = sum(len(outcome["signatures_returned_hexadecimal"]) for outcome in outcomes)
    require(number_of_records == number_of_records_that_each_language_must_hold,
            f"the {language_name} signers returned octets {number_of_records_that_each_language_must_hold} times according to the case table, but {number_of_records} are recorded")
    for outcome in outcomes:
      signatures_that_the_signers_returned += list(outcome["signatures_returned_hexadecimal"])
  forbidden.update(make_the_forbidden_forms_of_the_signatures_that_the_signers_returned(sorted(set(signatures_that_the_signers_returned))))
  texts: Dict[str, str] = {
    "the presentation of the Python prover": text_of_a_presentation_and_of_its_decoded_proof(made_by_python["outcome"]["presentation"]),
    "the presentation of the JavaScript prover": text_of_a_presentation_and_of_its_decoded_proof(made_by_javascript["outcome"]["presentation"]),
    "the outcome of the Python prover": text_of_an_outcome_without_its_presentation_and_its_own_record_of_signatures(made_by_python["outcome"]),
    "the outcome of the JavaScript prover": text_of_an_outcome_without_its_presentation_and_its_own_record_of_signatures(made_by_javascript["outcome"])}
  for language_name, outcomes in (("Python", refusal_data["python_outcomes"]), ("JavaScript", refusal_data["javascript_outcomes"])):
    for outcome in outcomes:
      texts[f"{language_name} prover outcome {outcome['name']!r}"] = text_of_an_outcome_without_its_presentation_and_its_own_record_of_signatures(outcome)
  for language_name, outcomes in (("Python", verification_data["python_outcomes"]), ("JavaScript", verification_data["javascript_outcomes"])):
    for outcome in outcomes:
      texts[f"{language_name} verifier outcome {outcome['name']!r}"] = json.dumps(outcome, sort_keys=True)
  findings = scan_texts_for_forms_that_must_not_appear(texts, forbidden)
  require(not findings, "something that must not appear does appear:\n  " + "\n  ".join(findings[:20]))
  index_of_the_failing_signer = [case["name"] for case in refusal_data["cases"]].index("the signer fails with a message that holds a PIN")
  for outcomes in (refusal_data["python_outcomes"], refusal_data["javascript_outcomes"]):
    outcome = outcomes[index_of_the_failing_signer]
    require(outcome["reason_code"] == "hardware_signer_failed" and MARKER_THAT_A_FAILING_SIGNER_PUTS_INTO_ITS_MESSAGE not in json.dumps(outcome),
            f"the message of a failing signer must not be repeated: {outcome}")
  evidence["check_6"] = {"number_of_texts_scanned": len(texts), "number_of_forbidden_things": len(forbidden), "number_of_distinct_signatures_scanned_for": len(set(signatures_that_the_signers_returned))}
  print(f"      {len(texts)} texts scanned for {len(forbidden)} forbidden things in every form (including {len(set(signatures_that_the_signers_returned))} signatures that the signers returned): none found")
  print("      PASS")


def run_check_7_negative_controls_of_this_file(evidence: Dict[str, Any]) -> None:
  print_check_banner(7, NUMBER_OF_CHECKS, "negative controls: the formulas, the typed curve constants, the signature forms, the scanner and the comparison of the two languages must notice planted damage")
  require(oracle_digest_of_a_challenge("0x" + "%064x" % 1).hex() == KNOWN_ANSWER_OF_THE_DIGEST_OF_CHALLENGE_ONE_HEXADECIMAL, "this file's digest of the challenge 1 is not the known answer")
  challenge_one, challenge_two = "0x" + "%064x" % 1, "0x" + "%064x" % 2
  require(oracle_digest_of_a_challenge(challenge_one) != oracle_digest_of_a_challenge(challenge_two), "the digest must change with the challenge")
  curve_parameter = BN254_CURVE_PARAMETER_X_TYPED_HERE
  require(36 * curve_parameter ** 4 + 36 * curve_parameter ** 3 + 24 * curve_parameter ** 2 + 6 * curve_parameter + 1 == BN254_BASE_FIELD_PRIME_TYPED_HERE,
          "the base field prime typed in this file is not the one that the curve parameter gives")
  require(36 * curve_parameter ** 4 + 36 * curve_parameter ** 3 + 18 * curve_parameter ** 2 + 6 * curve_parameter + 1 == BN254_SCALAR_FIELD_PRIME,
          "the scalar field prime of the library is not the one that the curve parameter gives")
  # the typed constants of P-256 against the `cryptography` package (OpenSSL) and the library
  require(P256_GROUP_ORDER_TYPED_HERE == P256_GROUP_ORDER_N, "the group order typed in this file is not the library's")
  ec.derive_private_key(P256_GROUP_ORDER_TYPED_HERE - 1, ec.SECP256R1())
  try:
    ec.derive_private_key(P256_GROUP_ORDER_TYPED_HERE, ec.SECP256R1())
  except ValueError:
    pass
  else:
    raise AssertionError("the package accepted the group order as a private scalar: the order typed in this file is not the package's order")
  for index in range(8):
    numbers = ec.derive_private_key(index + 2, ec.SECP256R1()).public_key().public_numbers()
    require((numbers.y ** 2 - (numbers.x ** 3 - 3 * numbers.x + P256_CURVE_B_TYPED_HERE)) % P256_FIELD_PRIME_TYPED_HERE == 0 and numbers.x < P256_FIELD_PRIME_TYPED_HERE and numbers.y < P256_FIELD_PRIME_TYPED_HERE,
            "a point made by the package is not on the curve with the field prime and b typed in this file")
  # the formulas change with each of their inputs
  scope_a, scope_b = oracle_scope_field_element(helpers.NICKNAME_PERIOD_TEXT), oracle_scope_field_element(OTHER_PERIOD_TEXT)
  require(scope_a != scope_b, "the scope must change with the period")
  require(oracle_nickname(scope_a, 5) != oracle_nickname(scope_b, 5) and oracle_nickname(scope_a, 5) != oracle_nickname(scope_a, 6), "the nickname must change with the scope and with the secret")
  world = get_the_world()
  public_key = helpers.read_the_library_public_key_of_a_member_of_a_world(world, 0)
  x_of_the_key, y_of_the_key = public_key.p256_public_point_x, public_key.p256_public_point_y
  hash_of_the_key = oracle_p256_key_hash(x_of_the_key, y_of_the_key)
  for coordinate_name in ("x", "y"):
    for limb_position in range(NUMBER_OF_LIMBS_OF_A_P256_COORDINATE):
      flipped_bit = 1 << (BITS_PER_LIMB_OF_A_P256_COORDINATE * limb_position)
      damaged_hash = oracle_p256_key_hash(x_of_the_key ^ flipped_bit, y_of_the_key) if coordinate_name == "x" else oracle_p256_key_hash(x_of_the_key, y_of_the_key ^ flipped_bit)
      require(damaged_hash != hash_of_the_key, f"the key hash must change when a bit of limb {limb_position} of {coordinate_name} changes")
  require(oracle_p256_key_hash(y_of_the_key, x_of_the_key) != hash_of_the_key, "the key hash must change when the coordinates are swapped")
  require(oracle_leaf(1, hash_of_the_key) != oracle_leaf(2, hash_of_the_key) and oracle_leaf(1, hash_of_the_key) != oracle_leaf(1, hash_of_the_key + 1), "the leaf must change with the entry and with the key hash")
  # the leaves of the world's list (made by the library's publisher-side functions) equal this file's formulas
  entries_of_the_list = [int(text, 16) for text in json.loads(world.published_list_text)["entries"]]
  for position in range(NUMBER_OF_MEMBERS):
    key_of_the_member = helpers.read_the_library_public_key_of_a_member_of_a_world(world, position)
    entry = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(world.secrets_by_position[position]))
    require(entries_of_the_list[position] == oracle_leaf(entry, oracle_p256_key_hash(key_of_the_member.p256_public_point_x, key_of_the_member.p256_public_point_y)),
            f"the leaf of member {position} in the world's list is not the one that this file's formulas give")
  # the signature forms: the hand-made DER equals the package's DER, the high form of s is a valid signature for the package, a swapped or damaged one is not
  random_signatures_checked = 0
  for index in range(12):
    private_key = ec.derive_private_key(1000 + index, ec.SECP256R1())
    digest = oracle_digest_of_a_challenge("0x" + "%064x" % (index + 7))
    signature_r, signature_s = decode_dss_signature(private_key.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256()))))
    require(encode_a_der_ecdsa_signature_the_gates_own_way(signature_r, signature_s) == encode_dss_signature(signature_r, signature_s), "the hand-made DER is not the package's DER")
    signature_s_high = max(signature_s, P256_GROUP_ORDER_TYPED_HERE - signature_s)
    private_key.public_key().verify(encode_dss_signature(signature_r, signature_s_high), digest, ec.ECDSA(Prehashed(hashes.SHA256())))  # raises InvalidSignature if the high form were not valid
    try:
      private_key.public_key().verify(encode_dss_signature(signature_s, signature_r), digest, ec.ECDSA(Prehashed(hashes.SHA256())))
    except Exception:
      random_signatures_checked += 1
    else:
      raise AssertionError("the package accepted r and s swapped")
  require(random_signatures_checked == 12, "not every swapped signature was refused by the package")
  require(encode_a_der_ecdsa_signature_the_gates_own_way(1, 2) == bytes.fromhex("3006020101020102") and encode_a_der_ecdsa_signature_the_gates_own_way(0x80, 0x7f) == bytes.fromhex("30070202008002017f"),
          "the hand-made DER of small numbers is not the known DER")
  # the scanner and the comparison of the two languages
  secret_form_list = make_the_forms_of_an_integer(1234567890123456789012345678901234567890, 32)
  planted_texts = {"a decimal form": "x " + secret_form_list[0] + " y", "a hexadecimal form": "x " + secret_form_list[3] + " y", "a base64 form": "x " + secret_form_list[4] + " y", "a base64url form": "x " + secret_form_list[5] + " y"}
  for planted_label, planted_text in planted_texts.items():
    require(scan_texts_for_forms_that_must_not_appear({planted_label: planted_text}, {"the planted secret": secret_form_list}) != [], f"the scanner did not find {planted_label}")
  require(scan_texts_for_forms_that_must_not_appear({"clean": "nothing to see here 0123456789"}, {"the planted secret": secret_form_list}) == [], "the scanner reported something in a clean text")
  planted_signature = bytes(range(64))
  require(scan_texts_for_forms_that_must_not_appear({"planted": "x " + planted_signature.hex() + " y"}, make_the_forbidden_forms_of_the_signatures_that_the_signers_returned([planted_signature.hex()])) != [],
          "the scanner did not find a planted signature")
  require(scan_texts_for_forms_that_must_not_appear({"planted": "x " + str(int.from_bytes(planted_signature[32:], "big")) + " y"}, make_the_forbidden_forms_of_the_signatures_that_the_signers_returned([planted_signature.hex()])) != [],
          "the scanner did not find a planted s")
  verdicts = [("accepted", "0x1"), ("rejected", "proof_invalid")]
  require(list_the_disagreements_between_two_lists_of_verdicts(verdicts, list(verdicts), ["a", "b"]) == [], "equal verdicts must not be reported as a disagreement")
  require(len(list_the_disagreements_between_two_lists_of_verdicts(verdicts, [verdicts[0], ("rejected", "proof_malformed")], ["a", "b"])) == 1, "a planted difference between the languages was not flagged")
  require(len(list_the_disagreements_between_two_lists_of_verdicts(verdicts, verdicts[:1], ["a", "b"])) == 1, "a missing outcome was not flagged")
  evidence["check_7"] = {"negative_controls": "typed constants, 12 key limbs, 5 leaves, 12 signature forms, scanner, comparison"}
  print("      PASS")


CHECKS = [
  ("a_real_presentation_by_the_python_prover_is_accepted_by_both_verifiers", lambda evidence: run_check_1_a_real_presentation_by_the_python_prover_is_accepted_by_both_verifiers(evidence)),
  ("a_real_presentation_by_the_javascript_prover_and_the_same_nickname_in_both_languages",
   lambda evidence: run_check_2_a_real_presentation_by_the_javascript_prover_and_the_same_nickname_in_both_languages(evidence)),
  ("the_refusals_of_the_prover_in_both_languages", lambda evidence: run_check_3_the_refusals_of_the_prover_in_both_languages(evidence)),
  ("the_refusals_of_the_verifier_in_both_languages", lambda evidence: run_check_4_the_refusals_of_the_verifier_in_both_languages(evidence)),
  ("two_valid_but_mismatched_keys", lambda evidence: run_check_5_two_valid_but_mismatched_keys(evidence)),
  ("what_must_not_appear", lambda evidence: run_check_6_what_must_not_appear(evidence)),
  ("negative_controls_of_this_file", lambda evidence: run_check_7_negative_controls_of_this_file(evidence)),
]


def main() -> int:
  arguments = sys.argv[1:]
  selected_check_numbers = [int(argument) for argument in arguments[arguments.index("--only") + 1:] if argument.isdigit()] if "--only" in arguments else list(range(1, NUMBER_OF_CHECKS + 1))
  started = time.time()
  evidence: Dict[str, Any] = {"gate": "C6.8", "checks_run": selected_check_numbers}
  for check_number in selected_check_numbers:
    CHECKS[check_number - 1][1](evidence)
  evidence["seconds_whole_gate"] = round(time.time() - started, 1)
  if selected_check_numbers == list(range(1, NUMBER_OF_CHECKS + 1)):
    toolchain.write_evidence_json("phase_c6_8_level_b_prover_and_verifier_p256", evidence)
    print("=== ALL PHASE 6 LEVEL B P-256 PROVER AND VERIFIER (C6.8) CHECKS PASS ===")
  else:
    print(f"=== CHECKS {selected_check_numbers} OF GATE C6.8 PASS (partial run: no evidence file written) ===")
  return 0


if __name__ == "__main__":
  sys.exit(main())
