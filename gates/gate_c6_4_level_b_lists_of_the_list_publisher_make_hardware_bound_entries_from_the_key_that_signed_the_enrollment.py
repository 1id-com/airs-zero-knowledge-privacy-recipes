"""Phase 6 gate C6.4 LEVEL B (THE HARDWARE KEY; EXPERIMENTAL): THE LISTS OF THE LIST PUBLISHER (DECISIONS F55): a HARDWARE KEY list is a list whose entries the PUBLISHER makes from the
enrollment commitment and the hardware key of the access token that authenticated the enrollment, entry = H(label hardware_entry, commitment, H(pk)); a key that cannot be bound is
refused with a reason code and nothing is stored; nothing the publisher publishes holds the key; a list is at most one kind.

RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python) with `cryptography`; the RSA-2048 Level B parameters built (`make parameters`) for check 6. No network (a real
List Publisher and a real HTTP server on 127.0.0.1 are started and stopped here).

What this file writes itself (never taken from the library it tests): the key hashes of both key types and the leaf (labels read from spec/hash_domain_separation_labels.json; the
coordinates and the modulus come from the `cryptography` package, not from the library); the keys that must be refused (the gate builds each defect itself: another curve, a point
off the curve, 1024, 2047 and 3072 bit moduli, an even modulus, three exponents, padded and non-text members, private members); the old database of check 5 (an old schema made by SQL
from a database that the current library wrote, so the only thing taken from the library is the data); the scan for every form of a key.

Checks (all GATED):
  1. the leaf of a hardware key list: in the real publisher the published file of a P-256 list and of an RSA-2048 list holds, for each of 5 agents, H(hardware_entry, commitment, H(pk)) of
     THIS file's formula (pk = the key of the credential, the key that signs the agent's requests); the ordinary list of the same agents holds the commitments; the 25 pairs of a
     commitment and a key give 25 different leaves; the signed root is the root of the published file; removing an agent makes its leaf 0 in the next version and changes no other
     leaf, the file of the earlier version is unchanged, and a new agent gets the next position with its own leaf.
  2. the refusals at enrollment (the publisher's core, nothing stored): for the P-256 list 14 keys and for the RSA list 14 keys that cannot be bound are each refused with the reason code
     typed here (hardware_key_malformed, hardware_key_wrong_type, hardware_key_not_a_valid_p256_point, hardware_key_not_a_valid_rsa_2048_key), with nothing changed (the summary, the file,
     the log) and a message that does not repeat the key; an ORDINARY list takes every one of those credentials (a hardware key list is the only list that looks at the key); a key with
     the members kid, alg and use is accepted; the order of the rules (qualification, then the key, then an identifier or a commitment that is already on the list).
  3. a list is at most one kind: a hardware key list that is also sealed or a rate list is refused (ValueError), an unknown key type name is refused, creating a list that exists
     changes nothing (a list keeps its kind), the summary names the kind ("" for every other list), and over HTTP the listing says `hardware_key_type` for a hardware key list and for no other
     (the members of every other list's answer are those they always had).
  4. over a REAL HTTP server with the real signed enrollment flow (an access token of a test Registrar whose cnf.jwk is the hardware key, a request signed with that key under RFC 9421):
     agents of both key types enroll (201), the published leaves are this file's formula; a key of the wrong kind (an RSA key on the P-256 list and the reverse, an Ed25519 key), an RSA key of
     3072 bits are refused with a 403 whose body names the reason code and no key, as the raw answer and as the library's client reports it; the status table gives all four codes the
     status 403 (two of them cannot be reached by a request that a key can sign: a point off the curve and a private member are refused earlier, with a 401, which is pinned too); every public
     answer (the listing, the signed roots, every version of every file, the logs, every enrollment answer) is scanned for every form of every key and key hash and holds none.
  5. an old database: a database made before hardware key lists existed (the `lists` table without hardware_key_type_name and the `entries` table without hardware_key_hash) is opened by the
     current publisher, which adds each column once (a second opening adds nothing); the old list is an ordinary list whose published file, signed root and leaves are unchanged and which
     takes new agents as before; a hardware key list can then be made in the same database and its leaves are this file's formula; and an entry of a hardware key list that has lost its stored
     key hash is never published as an entry without a key (the publisher refuses to make the file).
  6. end to end with a REAL proof (RSA-2048): agents that enrolled over HTTP in a hardware key list make their list and signed root from the publisher's own answers into a Level B presentation
     (the recipe's own create function, the real proof), which the Python AND the JavaScript verifier accept, with the nickname of the formula of the library's recipe; a key that is
     not the key of the entry cannot make a presentation (hardware_key_does_not_match_the_entry).
  7. negative controls: this file's key hash and leaf formulas change with each of their inputs and with a swapped label; the scanner finds planted key material and nothing in clean text; the
     old-database transformation really removes both columns; the tables of refused keys cover exactly the four reason codes typed here and every refused key is in fact not accepted by the
     other kind of list as the same key (so a case cannot pass because of the wrong key type).

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_6_gates.py) runs them against private copies of the libraries with one planted defect each.

Artifact: evidence/phase_c6_4_level_b_publisher_hardware_key_lists.json
Approximate runtime: about 1 minute (one real proof of about 12 s and its verification; the rest is the real publisher, a real HTTP server and a few RSA keys).
"""
from __future__ import annotations

import atexit
import base64
import hashlib
import json
import random
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase2_test_world_builder as world_builder  # noqa: E402
import phase6_gate_helpers as helpers  # noqa: E402
import publisher_test_support as support  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa  # noqa: E402
from airs_zero_knowledge_privacy_recipes.clients.list_publisher_http_client import ListPublisherRefusedRequest, UrllibHttpTransport  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core import poseidon_hash_over_bn254_scalar_field as project_poseidon  # noqa: E402  (proved against circomlibjs and the circuits by C1.2 and C2.1)
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BN254_SCALAR_FIELD_PRIME  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hardware_key_arithmetic_for_level_b import read_a_hardware_public_key_from_a_json_web_key_or_refuse  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_list_entry_from_public_key_point  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (  # noqa: E402
  convert_origin_and_period_text_to_scope_field_element, encode_field_element_as_wire_text)
from airs_zero_knowledge_privacy_recipes.core.published_list_files import parse_published_list_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import trust_signed_list_root  # noqa: E402
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.agent_credential_validation import ValidatedAgentCredential  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.list_publisher_core import ENROLLMENT_REFUSAL_REASON_CODES, EnrollmentRefused, ListDefinition, ListPublisher  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.list_publisher_wsgi_application import HTTP_STATUS_CODE_BY_ENROLLMENT_REFUSAL_REASON  # noqa: E402
import airs_zero_knowledge_privacy_recipes as library  # noqa: E402

NUMBER_OF_CHECKS = 7
NAME_OF_THE_P256_KEY_TYPE = "p256"
NAME_OF_THE_RSA_KEY_TYPE = "rsa_2048"
CLOCK_UNIX_SECONDS = helpers.WORLD_CLOCK_UNIX_SECONDS
NAME_OF_THE_P256_LIST = "hardware-p256-list"
NAME_OF_THE_RSA_LIST = "hardware-rsa-list"
NAME_OF_THE_ORDINARY_LIST = "ordinary-demo-list"
BITS_PER_LIMB_OF_AN_RSA_MODULUS = 121
NUMBER_OF_LIMBS_OF_AN_RSA_MODULUS = 17
FOUR_REASON_CODES_OF_A_KEY_THAT_CANNOT_BE_BOUND = frozenset((
  "hardware_key_malformed", "hardware_key_wrong_type", "hardware_key_not_a_valid_p256_point", "hardware_key_not_a_valid_rsa_2048_key"))
THE_PRIME_OF_THE_P256_FIELD_WRITTEN_FROM_ITS_DEFINITION = 2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1  # FIPS 186-4 D.1.2.3
NUMBER_OF_AGENTS_PER_LIST = 5
WORLD_SEED_TEXT = "c6-4-the-publisher-binds-hardware-keys"


def require_that(condition: Any, description_of_what_must_hold: str, details: str = "") -> None:
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold}" + (f": {details}" if details else ""))


def print_check_banner(check_index: int, check_count: int, description: str) -> None:
  print(f"[{check_index}/{check_count}] {description} ...")


# ------------------------------------------------------------------------------------------------------------------------------------ what this file writes itself

def label_value_of_a_label_name(label_name: str) -> int:
  label_entries = json.loads((PROJECT_ROOT / "spec" / "hash_domain_separation_labels.json").read_text(encoding="utf-8"))["labels"]
  return int.from_bytes(next(entry["label_text"] for entry in label_entries if entry["name"] == label_name).encode("ascii"), "big")


def poseidon_of(field_elements: List[int]) -> int:
  return project_poseidon.poseidon_hash_of_field_elements(field_elements)


def split_into_limbs(value: int, bits_per_limb: int, number_of_limbs: int) -> List[int]:
  return [(value >> (bits_per_limb * position)) & ((1 << bits_per_limb) - 1) for position in range(number_of_limbs)]


def oracle_p256_key_hash(public_point_x: int, public_point_y: int, name_of_the_label: str = "hardware_key") -> int:
  return poseidon_of([label_value_of_a_label_name(name_of_the_label)] + split_into_limbs(public_point_x, 43, 6) + split_into_limbs(public_point_y, 43, 6))


def oracle_rsa_key_hash(modulus: int, name_of_the_label: str = "hardware_key_rsa") -> int:
  label = label_value_of_a_label_name(name_of_the_label)
  limbs = split_into_limbs(modulus, BITS_PER_LIMB_OF_AN_RSA_MODULUS, NUMBER_OF_LIMBS_OF_AN_RSA_MODULUS)
  return poseidon_of([label, poseidon_of([label] + limbs[:15]), limbs[15], limbs[16]])


def oracle_leaf(commitment: int, key_hash: int, name_of_the_label: str = "hardware_entry") -> int:
  return poseidon_of([label_value_of_a_label_name(name_of_the_label), commitment, key_hash])


def oracle_key_hash_of_a_private_key(private_key: Any) -> int:
  numbers = private_key.public_key().public_numbers()
  if isinstance(private_key, rsa.RSAPrivateKey):
    return oracle_rsa_key_hash(numbers.n)
  return oracle_p256_key_hash(numbers.x, numbers.y)


def encode_unpadded_base64url(octets: bytes) -> str:
  return base64.urlsafe_b64encode(octets).decode("ascii").rstrip("=")


def make_the_forms_of_an_integer(value: int, octet_count: int) -> List[str]:
  octets = value.to_bytes(octet_count, "big")
  return [str(value), format(value, "x"), "0x" + octets.hex(), octets.hex(), base64.b64encode(octets).decode("ascii"), encode_unpadded_base64url(octets)]


def scan_texts_for_forms(texts_by_label: Dict[str, str], forbidden_forms_by_label: Dict[str, List[str]]) -> List[str]:
  findings = []
  for text_label, text in texts_by_label.items():
    for form_label, forms in forbidden_forms_by_label.items():
      if any(len(form) >= 12 and form in text for form in forms):
        findings.append(f"{text_label} contains a form of {form_label}")
  return findings


def make_the_forbidden_forms_of_some_keys(private_keys: Sequence[Any], label_of_the_group: str) -> Dict[str, List[str]]:
  forbidden: Dict[str, List[str]] = {}
  for position, private_key in enumerate(private_keys):
    numbers = private_key.public_key().public_numbers()
    if isinstance(private_key, rsa.RSAPrivateKey):
      forbidden[f"the modulus of {label_of_the_group} key {position}"] = make_the_forms_of_an_integer(numbers.n, 256)
    else:
      forbidden[f"the x of {label_of_the_group} key {position}"] = make_the_forms_of_an_integer(numbers.x, 32)
      forbidden[f"the y of {label_of_the_group} key {position}"] = make_the_forms_of_an_integer(numbers.y, 32)
    forbidden[f"the key hash of {label_of_the_group} key {position}"] = make_the_forms_of_an_integer(oracle_key_hash_of_a_private_key(private_key), 32)
  return forbidden


# --------------------------------------------------------------------------------------------------------------------------------------------------- the world of the gate

class KeysCache:
  keys_by_type: Dict[str, List[Any]] = {}


NUMBER_OF_KEYS_MADE_OF_EACH_KEY_TYPE = 6  # always the same number: the world of keys is cached under one name, so asking for another count would meet the cached one


def get_the_hardware_private_keys(key_type_name: str, count: int) -> List[Any]:
  """Real keys (RSA keys are found by a deterministic search and cached with the test worlds); the same on every run."""
  require_that(1 <= count <= NUMBER_OF_KEYS_MADE_OF_EACH_KEY_TYPE, f"this gate makes {NUMBER_OF_KEYS_MADE_OF_EACH_KEY_TYPE} keys of each type, not {count}")
  if key_type_name not in KeysCache.keys_by_type:
    world = helpers.load_or_build_a_level_b_test_world(f"c6-4-keys-{key_type_name}", key_type_name, NUMBER_OF_KEYS_MADE_OF_EACH_KEY_TYPE, NUMBER_OF_KEYS_MADE_OF_EACH_KEY_TYPE,
                                                       "c6-4-keys-list", 1, CLOCK_UNIX_SECONDS)
    KeysCache.keys_by_type[key_type_name] = [helpers.load_a_test_private_key_from_its_description(description) for description in world.private_key_descriptions_of_the_first_members]
    require_that(len(KeysCache.keys_by_type[key_type_name]) == NUMBER_OF_KEYS_MADE_OF_EACH_KEY_TYPE, f"the world of {key_type_name} keys has {len(KeysCache.keys_by_type[key_type_name])} keys")
  return KeysCache.keys_by_type[key_type_name][:count]


def make_the_agents_of_one_key_type(key_type_name: str, count: int) -> List[helpers.TestAgentIdentityBoundToAHardwareKey]:
  return [helpers.TestAgentIdentityBoundToAHardwareKey(f"{WORLD_SEED_TEXT}/{key_type_name}/agent/{number}", private_key)
          for number, private_key in enumerate(get_the_hardware_private_keys(key_type_name, count))]


def make_the_commitment_of_an_agent(seed_text: str, agent_number: int) -> Tuple[int, int]:
  secret = world_builder.derive_test_secret_from_seed_text_and_index(WORLD_SEED_TEXT + "|" + seed_text, agent_number)
  return secret, compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret))


def make_a_credential(canonical_identifier: str, confirmation_jwk: Any, trust_tier: str = "sovereign", token_number: int = 0) -> ValidatedAgentCredential:
  return ValidatedAgentCredential(canonical_identifier, trust_tier, confirmation_jwk, f"token-{token_number}", "https://issuer.example", CLOCK_UNIX_SECONDS + 10 ** 6)


def make_a_fresh_publisher(directory_label: str) -> Tuple[ListPublisher, Path]:
  directory = Path(tempfile.mkdtemp(prefix=f"airs_zkpr_c6_4_{directory_label}_"))
  atexit.register(lambda: shutil.rmtree(directory, ignore_errors=True))
  publisher = ListPublisher(directory / "publisher.sqlite", world_builder.derive_test_publisher_signing_seed_hexadecimal(WORLD_SEED_TEXT), clock_returning_unix_seconds=lambda: CLOCK_UNIX_SECONDS)
  return publisher, directory


def make_the_three_lists(publisher: ListPublisher) -> None:
  require_that(publisher.create_list_if_absent(ListDefinition(NAME_OF_THE_P256_LIST, ("sovereign", "portable"), 20, "a P-256 hardware key list", None, False, NAME_OF_THE_P256_KEY_TYPE)),
               "the P-256 list could not be made")
  require_that(publisher.create_list_if_absent(ListDefinition(NAME_OF_THE_RSA_LIST, ("sovereign", "portable"), 20, "an RSA-2048 hardware key list", None, False, NAME_OF_THE_RSA_KEY_TYPE)),
               "the RSA list could not be made")
  require_that(publisher.create_list_if_absent(ListDefinition(NAME_OF_THE_ORDINARY_LIST, ("sovereign", "portable"), 20, "an ordinary list")), "the ordinary list could not be made")


def count_what_a_publisher_shows_of_a_list(publisher: ListPublisher, list_name: str) -> Tuple[int, int, int, str]:
  summary = [summary for summary in publisher.list_summaries() if summary.list_name == list_name][0]
  return summary.live_entry_count, summary.list_version, len(publisher.get_public_log_entries(list_name, 0)), publisher.get_published_list_text(list_name)


def write_a_raw_answer_as_text(response: Any) -> str:
  return f"{response.status_code}\n{json.dumps(dict(response.headers), sort_keys=True)}\n{response.body_octets.decode('utf-8', 'replace')}"


# ============================================================================================================================================================== check 1
def run_check_1_the_leaf_of_a_hardware_key_list(evidence: Dict[str, Any]) -> None:
  print_check_banner(1, NUMBER_OF_CHECKS, "the leaf of a hardware key list is H(hardware_entry, commitment, H(pk)) of this file's formula for both key types; the root; the removal")
  publisher, _ = make_a_fresh_publisher("leaves")
  make_the_three_lists(publisher)
  agents_by_type = {NAME_OF_THE_P256_KEY_TYPE: make_the_agents_of_one_key_type(NAME_OF_THE_P256_KEY_TYPE, NUMBER_OF_AGENTS_PER_LIST + 1),
                    NAME_OF_THE_RSA_KEY_TYPE: make_the_agents_of_one_key_type(NAME_OF_THE_RSA_KEY_TYPE, NUMBER_OF_AGENTS_PER_LIST + 1)}
  list_name_by_type = {NAME_OF_THE_P256_KEY_TYPE: NAME_OF_THE_P256_LIST, NAME_OF_THE_RSA_KEY_TYPE: NAME_OF_THE_RSA_LIST}
  commitments_by_type: Dict[str, List[int]] = {}
  for key_type_name, agents in agents_by_type.items():
    commitments_by_type[key_type_name] = []
    for agent_number, agent in enumerate(agents[:NUMBER_OF_AGENTS_PER_LIST]):
      _, commitment = make_the_commitment_of_an_agent(key_type_name, agent_number)
      commitments_by_type[key_type_name].append(commitment)
      outcome = publisher.enroll_commitment_for_authenticated_agent(
        list_name_by_type[key_type_name], encode_field_element_as_wire_text(commitment), make_a_credential(agent.canonical_identifier, agent.confirmation_jwk, token_number=agent_number))
      require_that(outcome.position == agent_number, f"{key_type_name} agent {agent_number} got the position {outcome.position}")
      if key_type_name == NAME_OF_THE_RSA_KEY_TYPE:
        publisher.enroll_commitment_for_authenticated_agent(
          NAME_OF_THE_ORDINARY_LIST, encode_field_element_as_wire_text(commitment), make_a_credential(agent.canonical_identifier, agent.confirmation_jwk, token_number=100 + agent_number))
  for key_type_name, agents in agents_by_type.items():
    published_file = parse_published_list_text(publisher.get_published_list_text(list_name_by_type[key_type_name]))
    require_that(len(published_file.entries) == NUMBER_OF_AGENTS_PER_LIST, f"the {key_type_name} list should have {NUMBER_OF_AGENTS_PER_LIST} entries")
    for agent_number, agent in enumerate(agents[:NUMBER_OF_AGENTS_PER_LIST]):
      expected_leaf = oracle_leaf(commitments_by_type[key_type_name][agent_number], oracle_key_hash_of_a_private_key(agent.proof_of_possession_private_key))
      require_that(published_file.entries[agent_number] == expected_leaf, f"the {key_type_name} leaf of agent {agent_number} is not H(hardware_entry, commitment, H(pk)) of this file's formula")
      require_that(published_file.entries[agent_number] != commitments_by_type[key_type_name][agent_number], f"the {key_type_name} leaf of agent {agent_number} is the commitment: the key is not part of it")
    every_combination = {oracle_leaf(commitment, oracle_key_hash_of_a_private_key(other.proof_of_possession_private_key))
                         for commitment in commitments_by_type[key_type_name] for other in agents[:NUMBER_OF_AGENTS_PER_LIST]}
    require_that(len(every_combination) == NUMBER_OF_AGENTS_PER_LIST ** 2, f"{NUMBER_OF_AGENTS_PER_LIST ** 2} pairs of a commitment and a {key_type_name} key gave {len(every_combination)} different leaves")
    tree = published_file.build_merkle_tree(20)
    trusted_root = trust_signed_list_root(publisher.get_current_signed_root_record(list_name_by_type[key_type_name]), [publisher.publisher_public_key_hexadecimal])
    require_that(trusted_root.root == tree.root, f"the signed root of the {key_type_name} list is not the root of its published file")
  ordinary_file = parse_published_list_text(publisher.get_published_list_text(NAME_OF_THE_ORDINARY_LIST))
  require_that(list(ordinary_file.entries) == commitments_by_type[NAME_OF_THE_RSA_KEY_TYPE], "the ordinary list of the same agents must hold the commitments")
  # removal and a new agent, for both kinds
  for key_type_name, agents in agents_by_type.items():
    list_name = list_name_by_type[key_type_name]
    version_before = publisher.get_current_signed_root_record(list_name)["list_version"]
    text_before = publisher.get_published_list_text(list_name)
    entries_before = parse_published_list_text(text_before).entries
    new_record = publisher.remove_entry_of_identifier(list_name, agents[2].canonical_identifier, "gate C6.4: the agent was removed")
    require_that(new_record is not None and new_record["list_version"] == version_before + 1, f"removing a {key_type_name} agent did not make the next version")
    entries_after = parse_published_list_text(publisher.get_published_list_text(list_name)).entries
    require_that(entries_after[2] == 0 and all(entries_after[position] == entries_before[position] for position in (0, 1, 3, 4)),
                 f"the removed {key_type_name} entry must become 0 and no other leaf may change")
    require_that(publisher.get_published_list_text(list_name, version_before) == text_before, f"the file of the earlier version of the {key_type_name} list changed")
    new_agent = agents[NUMBER_OF_AGENTS_PER_LIST]
    _, new_commitment = make_the_commitment_of_an_agent(key_type_name, NUMBER_OF_AGENTS_PER_LIST)
    outcome = publisher.enroll_commitment_for_authenticated_agent(
      list_name, encode_field_element_as_wire_text(new_commitment), make_a_credential(new_agent.canonical_identifier, new_agent.confirmation_jwk, token_number=200))
    require_that(outcome.position == NUMBER_OF_AGENTS_PER_LIST, f"the new {key_type_name} agent should get the position {NUMBER_OF_AGENTS_PER_LIST}, it got {outcome.position}")
    require_that(parse_published_list_text(publisher.get_published_list_text(list_name)).entries[NUMBER_OF_AGENTS_PER_LIST] == oracle_leaf(
      new_commitment, oracle_key_hash_of_a_private_key(new_agent.proof_of_possession_private_key)), f"the leaf of the new {key_type_name} agent is not this file's formula")
  print(f"      {NUMBER_OF_AGENTS_PER_LIST} P-256 agents and {NUMBER_OF_AGENTS_PER_LIST} RSA-2048 agents: every published leaf is this file's formula, 25 pairs give 25 leaves per kind, the roots are the roots of the files; "
        "removal gives leaf 0 and moves nothing; the ordinary list holds the commitments")
  evidence["check_1"] = {"agents_per_list": NUMBER_OF_AGENTS_PER_LIST, "key_types": [NAME_OF_THE_P256_KEY_TYPE, NAME_OF_THE_RSA_KEY_TYPE]}
  print("      PASS")


# ============================================================================================================================================================== check 2
def make_the_refused_keys_of_the_p256_list(private_key_to_start_from: ec.EllipticCurvePrivateKey) -> List[Tuple[str, Any, str]]:
  """(description, the cnf.jwk, the reason code typed here). Each defect is made here, from the `cryptography` package."""
  numbers = private_key_to_start_from.public_key().public_numbers()
  good = {"kty": "EC", "crv": "P-256", "x": encode_unpadded_base64url(numbers.x.to_bytes(32, "big")), "y": encode_unpadded_base64url(numbers.y.to_bytes(32, "big"))}
  rsa_numbers = get_the_hardware_private_keys(NAME_OF_THE_RSA_KEY_TYPE, 1)[0].public_key().public_numbers()
  p384_numbers = ec.generate_private_key(ec.SECP384R1()).public_key().public_numbers()
  ed25519_public = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()
  return [
    ("an RSA key", {"kty": "RSA", "n": encode_unpadded_base64url(rsa_numbers.n.to_bytes(256, "big")), "e": "AQAB"}, "hardware_key_wrong_type"),
    ("an EC key of the curve P-384", {"kty": "EC", "crv": "P-384", "x": encode_unpadded_base64url(p384_numbers.x.to_bytes(48, "big")), "y": encode_unpadded_base64url(p384_numbers.y.to_bytes(48, "big"))},
     "hardware_key_wrong_type"),
    ("an Ed25519 key", {"kty": "OKP", "crv": "Ed25519", "x": encode_unpadded_base64url(ed25519_public)}, "hardware_key_wrong_type"),
    ("an empty object", {}, "hardware_key_wrong_type"),
    ("no key at all", None, "hardware_key_malformed"),
    ("a P-256 key with the private member d", dict(good, d=encode_unpadded_base64url(b"\x01" * 32)), "hardware_key_malformed"),
    ("x one character short", dict(good, x=good["x"][:-1]), "hardware_key_malformed"),
    ("x with the padding character", dict(good, x=good["x"] + "="), "hardware_key_malformed"),
    ("x with a character that is not in the base64url alphabet", dict(good, x="+" + good["x"][1:]), "hardware_key_malformed"),
    ("x that is not a text", dict(good, x=12345), "hardware_key_malformed"),
    ("y missing", {member: value for member, value in good.items() if member != "y"}, "hardware_key_malformed"),
    ("a point that is not on the curve (y changed)", dict(good, y=encode_unpadded_base64url((numbers.y ^ 1).to_bytes(32, "big"))), "hardware_key_not_a_valid_p256_point"),
    ("the point (0, 0)", dict(good, x=encode_unpadded_base64url(bytes(32)), y=encode_unpadded_base64url(bytes(32))), "hardware_key_not_a_valid_p256_point"),
    ("x equal to the prime of the field", dict(good, x=encode_unpadded_base64url(THE_PRIME_OF_THE_P256_FIELD_WRITTEN_FROM_ITS_DEFINITION.to_bytes(32, "big"))),
     "hardware_key_not_a_valid_p256_point")]


def make_the_refused_keys_of_the_rsa_list(private_key_to_start_from: rsa.RSAPrivateKey, random_generator: random.Random) -> List[Tuple[str, Any, str]]:
  numbers = private_key_to_start_from.public_key().public_numbers()
  good = {"kty": "RSA", "n": encode_unpadded_base64url(numbers.n.to_bytes(256, "big")), "e": "AQAB"}
  p256_numbers = get_the_hardware_private_keys(NAME_OF_THE_P256_KEY_TYPE, 1)[0].public_key().public_numbers()
  ed25519_public = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()
  modulus_of_1024_bits = rsa.generate_private_key(65537, 1024).public_key().public_numbers().n
  modulus_of_3072_bits = rsa.generate_private_key(65537, 3072).public_key().public_numbers().n
  modulus_of_2047_bits = (1 << 2046) | random_generator.getrandbits(2046) | 1
  require_that(modulus_of_1024_bits.bit_length() == 1024 and modulus_of_3072_bits.bit_length() == 3072 and modulus_of_2047_bits.bit_length() == 2047, "the gate's own moduli have the wrong sizes")
  even_modulus_of_2048_bits = numbers.n - 1 if numbers.n % 2 == 1 else numbers.n
  require_that(even_modulus_of_2048_bits.bit_length() == 2048 and even_modulus_of_2048_bits % 2 == 0, "the gate's own even modulus is wrong")
  return [
    ("a P-256 key", {"kty": "EC", "crv": "P-256", "x": encode_unpadded_base64url(p256_numbers.x.to_bytes(32, "big")), "y": encode_unpadded_base64url(p256_numbers.y.to_bytes(32, "big"))},
     "hardware_key_wrong_type"),
    ("an Ed25519 key", {"kty": "OKP", "crv": "Ed25519", "x": encode_unpadded_base64url(ed25519_public)}, "hardware_key_wrong_type"),
    ("an empty object", {}, "hardware_key_wrong_type"),
    ("no key at all", None, "hardware_key_malformed"),
    ("an RSA key with the private member d", dict(good, d=encode_unpadded_base64url(b"\x01" * 256)), "hardware_key_malformed"),
    ("the exponent 3", dict(good, e="Aw"), "hardware_key_not_a_valid_rsa_2048_key"),
    ("the exponent 65539", dict(good, e="AQAD"), "hardware_key_not_a_valid_rsa_2048_key"),
    ("the exponent 65537 written with leading zero octets", dict(good, e="AAEAAQ"), "hardware_key_not_a_valid_rsa_2048_key"),
    ("a modulus of 1024 bits", dict(good, n=encode_unpadded_base64url(modulus_of_1024_bits.to_bytes(128, "big"))), "hardware_key_not_a_valid_rsa_2048_key"),
    ("a modulus of 3072 bits", dict(good, n=encode_unpadded_base64url(modulus_of_3072_bits.to_bytes(384, "big"))), "hardware_key_not_a_valid_rsa_2048_key"),
    ("a modulus of 2047 bits in 256 octets", dict(good, n=encode_unpadded_base64url(modulus_of_2047_bits.to_bytes(256, "big"))), "hardware_key_not_a_valid_rsa_2048_key"),
    ("an even modulus of 2048 bits", dict(good, n=encode_unpadded_base64url(even_modulus_of_2048_bits.to_bytes(256, "big"))), "hardware_key_not_a_valid_rsa_2048_key"),
    ("a modulus with the padding character", dict(good, n=good["n"] + "=="), "hardware_key_malformed"),
    ("a modulus that is not a text", dict(good, n=12345), "hardware_key_malformed")]


def run_check_2_the_refusals_at_enrollment(evidence: Dict[str, Any]) -> None:
  print_check_banner(2, NUMBER_OF_CHECKS, "a key that cannot be bound is refused with the typed reason code and nothing is stored; an ordinary list takes every such credential; the order of the rules")
  publisher, _ = make_a_fresh_publisher("refusals")
  make_the_three_lists(publisher)
  tables = {NAME_OF_THE_P256_LIST: make_the_refused_keys_of_the_p256_list(get_the_hardware_private_keys(NAME_OF_THE_P256_KEY_TYPE, 1)[0]),
            NAME_OF_THE_RSA_LIST: make_the_refused_keys_of_the_rsa_list(get_the_hardware_private_keys(NAME_OF_THE_RSA_KEY_TYPE, 1)[0], random.Random(20261216))}
  require_that(all(len(table) == 14 for table in tables.values()), "each table must hold 14 keys")
  commitment_counter = 0
  number_of_refusals = 0
  reasons_covered = set()
  for list_name, table in tables.items():
    state_before = count_what_a_publisher_shows_of_a_list(publisher, list_name)
    for description, json_web_key, expected_reason in table:
      commitment_counter += 1
      _, commitment = make_the_commitment_of_an_agent("refusals", commitment_counter)
      identifier = support.make_canonical_identifier_text_from_a_seed_text(f"{WORLD_SEED_TEXT}/refusal/{commitment_counter}")
      try:
        publisher.enroll_commitment_for_authenticated_agent(list_name, encode_field_element_as_wire_text(commitment), make_a_credential(identifier, json_web_key, token_number=commitment_counter))
      except EnrollmentRefused as refusal:
        require_that(refusal.reason_code == expected_reason, f"{list_name}: {description}: refused with {refusal.reason_code}, typed here: {expected_reason}")
        for member_value in (json_web_key.values() if isinstance(json_web_key, dict) else []):
          require_that(not (isinstance(member_value, str) and len(member_value) >= 12 and member_value in refusal.message), f"{list_name}: {description}: the message repeats a member of the key", refusal.message)
      else:
        raise AssertionError(f"{list_name}: {description}: a key that cannot be bound was enrolled")
      reasons_covered.add(expected_reason)
      number_of_refusals += 1
      require_that(count_what_a_publisher_shows_of_a_list(publisher, list_name) == state_before, f"{list_name}: {description}: a refused enrollment changed what the publisher shows")
      # the ordinary list takes the very same credential (it does not look at the key)
      publisher.enroll_commitment_for_authenticated_agent(NAME_OF_THE_ORDINARY_LIST, encode_field_element_as_wire_text(commitment), make_a_credential(identifier, json_web_key, token_number=1000 + commitment_counter))
  require_that(reasons_covered == FOUR_REASON_CODES_OF_A_KEY_THAT_CANNOT_BE_BOUND, f"the tables cover {sorted(reasons_covered)}; the typed list is {sorted(FOUR_REASON_CODES_OF_A_KEY_THAT_CANNOT_BE_BOUND)}")
  require_that(FOUR_REASON_CODES_OF_A_KEY_THAT_CANNOT_BE_BOUND <= set(ENROLLMENT_REFUSAL_REASON_CODES), "the four codes must be listed in ENROLLMENT_REFUSAL_REASON_CODES")
  require_that(len(publisher.get_published_list_text(NAME_OF_THE_ORDINARY_LIST)) > 0 and len(parse_published_list_text(publisher.get_published_list_text(NAME_OF_THE_ORDINARY_LIST)).entries) == number_of_refusals,
               "the ordinary list must hold one entry for each credential that the hardware key lists refused")
  # a key with extra members is accepted (a token's cnf.jwk may carry kid, alg and use)
  for key_type_name, list_name in ((NAME_OF_THE_P256_KEY_TYPE, NAME_OF_THE_P256_LIST), (NAME_OF_THE_RSA_KEY_TYPE, NAME_OF_THE_RSA_LIST)):
    agent = make_the_agents_of_one_key_type(key_type_name, 1)[0]
    commitment_counter += 1
    _, commitment = make_the_commitment_of_an_agent("refusals", commitment_counter)
    publisher.enroll_commitment_for_authenticated_agent(list_name, encode_field_element_as_wire_text(commitment),
                                                        make_a_credential(agent.canonical_identifier, dict(agent.confirmation_jwk, kid="key-1", alg="ES256" if key_type_name == NAME_OF_THE_P256_KEY_TYPE else "RS256", use="sig")))
    require_that(parse_published_list_text(publisher.get_published_list_text(list_name)).entries[-1] == oracle_leaf(commitment, oracle_key_hash_of_a_private_key(agent.proof_of_possession_private_key)),
                 f"a {key_type_name} key with the members kid, alg and use was not bound to its own leaf")
  # the order of the rules: the publisher checks the tier, then the key, then whether the identifier or the commitment is already on the list
  good_agent = make_the_agents_of_one_key_type(NAME_OF_THE_RSA_KEY_TYPE, 2)[1]
  wrong_type_jwk = tables[NAME_OF_THE_RSA_LIST][0][1]
  _, taken_commitment = make_the_commitment_of_an_agent("order", 1)
  publisher.enroll_commitment_for_authenticated_agent(NAME_OF_THE_RSA_LIST, encode_field_element_as_wire_text(taken_commitment), make_a_credential(good_agent.canonical_identifier, good_agent.confirmation_jwk, token_number=3000))
  _, other_commitment = make_the_commitment_of_an_agent("order", 2)
  def make_a_new_identifier(number: int) -> str:
    return support.make_canonical_identifier_text_from_a_seed_text(f"{WORLD_SEED_TEXT}/order/{number}")

  other_commitment_text, taken_commitment_text = encode_field_element_as_wire_text(other_commitment), encode_field_element_as_wire_text(taken_commitment)
  order_cases = [
    ("a tier that does not qualify and a key that cannot be bound", other_commitment_text, make_a_credential(make_a_new_identifier(1), wrong_type_jwk, trust_tier="declared"), "agent_does_not_qualify"),
    ("a key that cannot be bound and an identifier that is already on the list", other_commitment_text, make_a_credential(good_agent.canonical_identifier, wrong_type_jwk), "hardware_key_wrong_type"),
    ("a key that cannot be bound and a commitment that is already on the list", taken_commitment_text, make_a_credential(make_a_new_identifier(2), wrong_type_jwk), "hardware_key_wrong_type"),
    ("a good key and an identifier that is already on the list", other_commitment_text, make_a_credential(good_agent.canonical_identifier, good_agent.confirmation_jwk), "identifier_already_has_an_entry"),
    ("a good key and a commitment that is already on the list", taken_commitment_text, make_a_credential(make_a_new_identifier(3), good_agent.confirmation_jwk), "commitment_already_on_the_list"),
    ("a commitment that is not a field element and a key that cannot be bound", "0xzz", make_a_credential(make_a_new_identifier(4), wrong_type_jwk), "commitment_malformed")]
  for description, commitment_wire_text, credential, expected_reason in order_cases:
    try:
      publisher.enroll_commitment_for_authenticated_agent(NAME_OF_THE_RSA_LIST, commitment_wire_text, credential)
    except EnrollmentRefused as refusal:
      require_that(refusal.reason_code == expected_reason, f"{description}: refused with {refusal.reason_code}, typed here: {expected_reason}")
    else:
      raise AssertionError(f"{description}: the enrollment was not refused")
  print(f"      {number_of_refusals} keys that cannot be bound, each refused with its typed code ({len(reasons_covered)} codes) and nothing changed; the ordinary list took all {number_of_refusals} credentials; "
        f"{len(order_cases)} cases of the order of the rules")
  evidence["check_2"] = {"refused_keys": number_of_refusals, "reason_codes": sorted(reasons_covered), "order_cases": len(order_cases)}
  print("      PASS")


# ============================================================================================================================================================== check 3
def run_check_3_a_list_is_at_most_one_kind(evidence: Dict[str, Any]) -> None:
  print_check_banner(3, NUMBER_OF_CHECKS, "a list is at most one kind; the summary and the HTTP listing name the kind of a hardware key list and of no other")
  publisher, _ = make_a_fresh_publisher("kinds")
  tiers = ("sovereign",)
  for description, definition, expected_exception in (
      ("a hardware key list that is also sealed", ListDefinition("kind-a", tiers, 20, "", None, True, NAME_OF_THE_P256_KEY_TYPE), ValueError),
      ("a hardware key list that is also a rate list", ListDefinition("kind-b", tiers, 20, "", 3, False, NAME_OF_THE_RSA_KEY_TYPE), ValueError),
      ("an unknown key type name", ListDefinition("kind-c", tiers, 20, "", None, False, "ed25519"), ValueError),
      ("a key type name in upper case", ListDefinition("kind-d", tiers, 20, "", None, False, "P256"), ValueError),
      ("a key type name that is not a text", ListDefinition("kind-e", tiers, 20, "", None, False, 5), ValueError)):  # type: ignore[arg-type]
    try:
      publisher.create_list_if_absent(definition)
    except expected_exception:
      pass
    else:
      raise AssertionError(f"{description}: the definition was accepted")
  require_that(publisher.list_summaries() == [], "a refused definition made a list")
  require_that(publisher.create_list_if_absent(ListDefinition("kind-p256", tiers, 20, "a P-256 list", None, False, NAME_OF_THE_P256_KEY_TYPE)) is True, "the P-256 list could not be made")
  require_that(publisher.create_list_if_absent(ListDefinition("kind-rsa", tiers, 20, "an RSA list", None, False, NAME_OF_THE_RSA_KEY_TYPE)) is True, "the RSA list could not be made")
  require_that(publisher.create_list_if_absent(ListDefinition("kind-ordinary", tiers, 20, "an ordinary list")) is True, "the ordinary list could not be made")
  require_that(publisher.create_list_if_absent(ListDefinition("kind-sealed", tiers, 20, "a sealed list", None, True)) is True, "the sealed list could not be made")
  require_that(publisher.create_list_if_absent(ListDefinition("kind-rate", tiers, 20, "a rate list", 3)) is True, "the rate list could not be made")
  require_that(publisher.create_list_if_absent(ListDefinition("kind-p256", tiers, 20, "the same name again, as an RSA list", None, False, NAME_OF_THE_RSA_KEY_TYPE)) is False,
               "a second definition of an existing list must not make a list")
  require_that(publisher.create_list_if_absent(ListDefinition("kind-ordinary", tiers, 20, "the same name again, as a hardware key list", None, False, NAME_OF_THE_P256_KEY_TYPE)) is False,
               "a second definition of an existing list must not make a list")
  by_name = {summary.list_name: summary for summary in publisher.list_summaries()}
  require_that({name: summary.hardware_key_type_name for name, summary in by_name.items()} == {
    "kind-p256": NAME_OF_THE_P256_KEY_TYPE, "kind-rsa": NAME_OF_THE_RSA_KEY_TYPE, "kind-ordinary": "", "kind-sealed": "", "kind-rate": ""},
    "the summaries do not name the kinds as typed here (a list keeps its kind, whatever a second definition says)", json.dumps({name: summary.hardware_key_type_name for name, summary in by_name.items()}))
  require_that(by_name["kind-sealed"].sealed_identifiers is True and by_name["kind-rate"].ticket_limit_per_period == 3 and by_name["kind-p256"].sealed_identifiers is False, "another kind of list changed")
  # over HTTP
  registrar = support.LocalTestRegistrar()
  clock = support.ManualClock(CLOCK_UNIX_SECONDS)
  with support.RunningListPublisherService(registrar, clock, signing_seed_hexadecimal=world_builder.derive_test_publisher_signing_seed_hexadecimal(WORLD_SEED_TEXT + "|kinds-http")) as service:
    atexit.register(lambda: shutil.rmtree(service.directory, ignore_errors=True))
    for definition in (ListDefinition("kind-p256", tiers, 20, "a P-256 list", None, False, NAME_OF_THE_P256_KEY_TYPE), ListDefinition("kind-rsa", tiers, 20, "an RSA list", None, False, NAME_OF_THE_RSA_KEY_TYPE),
                       ListDefinition("kind-ordinary", tiers, 20, "an ordinary list"), ListDefinition("kind-sealed", tiers, 20, "a sealed list", None, True), ListDefinition("kind-rate", tiers, 20, "a rate list", 3)):
      service.publisher.create_list_if_absent(definition)
    listing = {entry["list_name"]: entry for entry in service.make_client().fetch_publisher_listing()["lists"]}
  members_of_an_ordinary_answer = sorted(["list_name", "list_version", "live_entry_count", "qualifying_trust_tiers", "tree_depth", "description", "current_signed_root_issued_at"])
  require_that(sorted(listing["kind-ordinary"].keys()) == members_of_an_ordinary_answer, "the listing of an ordinary list changed: it must have the members it always had", json.dumps(listing["kind-ordinary"]))
  require_that(listing["kind-p256"].get("hardware_key_type") == NAME_OF_THE_P256_KEY_TYPE and listing["kind-rsa"].get("hardware_key_type") == NAME_OF_THE_RSA_KEY_TYPE,
               "the listing does not name the key type of the hardware key lists", json.dumps([listing["kind-p256"], listing["kind-rsa"]]))
  for name in ("kind-ordinary", "kind-sealed", "kind-rate"):
    require_that("hardware_key_type" not in listing[name], f"the listing of {name} has a hardware_key_type member")
  require_that(sorted(set(listing["kind-p256"].keys()) - set(members_of_an_ordinary_answer)) == ["hardware_key_type"], "the listing of a hardware key list has other new members than hardware_key_type")
  print("      5 refused definitions (sealed, rate, unknown name, upper case, not a text); a second definition keeps the kind of an existing list; the summary and the HTTP listing name the kind of a "
        "hardware key list and of no other, and the answer for every other list has the members it always had")
  evidence["check_3"] = {"refused_definitions": 5}
  print("      PASS")


# ============================================================================================================================================================== check 4
class AgentIdentityWithAKeyOfAKindThatAHardwareKeyListMustRefuse(support.TestAgentIdentity):
  """An agent whose proof-of-possession key is a key that the request signature profile accepts (an Ed25519 key, an RSA key of any size) and a hardware key list must refuse: the
  library's own test identity for a hardware key refuses to be made from such a key, so the gate makes the JWK and the signature itself."""
  __test__ = False

  def __init__(self, seed_text: str, private_key: Any):
    self.canonical_identifier = support.make_canonical_identifier_text_from_a_seed_text(seed_text)
    self.proof_of_possession_private_key = private_key
    if isinstance(private_key, rsa.RSAPrivateKey):
      modulus = private_key.public_key().public_numbers().n
      self.confirmation_jwk = {"kty": "RSA", "n": encode_unpadded_base64url(modulus.to_bytes((modulus.bit_length() + 7) // 8, "big")), "e": "AQAB"}
    else:
      self.confirmation_jwk = {"kty": "OKP", "crv": "Ed25519", "x": encode_unpadded_base64url(private_key.public_key().public_bytes_raw())}

  def sign_signature_base(self, signature_base_octets: bytes) -> bytes:
    if isinstance(self.proof_of_possession_private_key, rsa.RSAPrivateKey):
      return self.proof_of_possession_private_key.sign(signature_base_octets, padding.PKCS1v15(), hashes.SHA256())
    return self.proof_of_possession_private_key.sign(signature_base_octets)


def run_check_4_over_a_real_http_server(evidence: Dict[str, Any]) -> None:
  print_check_banner(4, NUMBER_OF_CHECKS, "over HTTP with the real signed enrollment flow: both key types enroll, keys that cannot be bound get a 403 that names the code and no key, public answers hold no key")
  # Over HTTP only two of the four codes can be reached by an honest-looking request (a key of the wrong kind, an RSA key of another size): a key that is not on the curve cannot sign
  # the request and a private member is refused by the token validation first. The status table must still give all four the status 403 (the credential is not suitable for this list).
  for code in sorted(FOUR_REASON_CODES_OF_A_KEY_THAT_CANNOT_BE_BOUND):
    require_that(HTTP_STATUS_CODE_BY_ENROLLMENT_REFUSAL_REASON.get(code) == 403, f"the status table of the HTTP application must give {code} the status 403", str(HTTP_STATUS_CODE_BY_ENROLLMENT_REFUSAL_REASON.get(code)))
  registrar = support.LocalTestRegistrar()
  clock = support.ManualClock(CLOCK_UNIX_SECONDS)
  agents_by_type = {NAME_OF_THE_P256_KEY_TYPE: make_the_agents_of_one_key_type(NAME_OF_THE_P256_KEY_TYPE, 3), NAME_OF_THE_RSA_KEY_TYPE: make_the_agents_of_one_key_type(NAME_OF_THE_RSA_KEY_TYPE, 3)}
  list_name_by_type = {NAME_OF_THE_P256_KEY_TYPE: NAME_OF_THE_P256_LIST, NAME_OF_THE_RSA_KEY_TYPE: NAME_OF_THE_RSA_LIST}
  every_public_text: List[Tuple[str, str]] = []
  with support.RunningListPublisherService(registrar, clock, signing_seed_hexadecimal=world_builder.derive_test_publisher_signing_seed_hexadecimal(WORLD_SEED_TEXT + "|http")) as service:
    atexit.register(lambda: shutil.rmtree(service.directory, ignore_errors=True))
    make_the_three_lists(service.publisher)
    client = service.make_client()
    commitments_by_type: Dict[str, List[int]] = {}
    for key_type_name, agents in agents_by_type.items():
      commitments_by_type[key_type_name] = []
      for agent_number, agent in enumerate(agents):
        _, commitment = make_the_commitment_of_an_agent("http-" + key_type_name, agent_number)
        commitments_by_type[key_type_name].append(commitment)
        clock.advance(1)
        raw_request = support.build_signed_enrollment_request(
          base_url=service.base_url, identity=agent, access_token_text=registrar.issue_token_text(agent, "sovereign", clock.unix_seconds_now), list_name=list_name_by_type[key_type_name],
          commitment_wire_text=encode_field_element_as_wire_text(commitment), created_unix_seconds=clock.unix_seconds_now)
        response = support.send_a_raw_request(raw_request)
        require_that(response.status_code == 201, f"{key_type_name} agent {agent_number} could not enroll", f"{response.status_code} {response.body_octets.decode('utf-8', 'replace')}")
        every_public_text.append((f"the raw enrollment answer for {key_type_name} agent {agent_number}", write_a_raw_answer_as_text(response)))
    for key_type_name, agents in agents_by_type.items():
      expected_entries = [oracle_leaf(commitment, oracle_key_hash_of_a_private_key(agent.proof_of_possession_private_key)) for commitment, agent in zip(commitments_by_type[key_type_name], agents)]
      require_that(list(parse_published_list_text(client.fetch_published_list_text(list_name_by_type[key_type_name])).entries) == expected_entries,
                   f"over HTTP, the published leaves of the {key_type_name} list are not this file's formula")
    # keys that cannot be bound, over HTTP: each can sign the request (the profile accepts it), the publisher refuses the key
    refusing_identities = [
      ("an RSA key on the P-256 list", NAME_OF_THE_P256_LIST, make_the_agents_of_one_key_type(NAME_OF_THE_RSA_KEY_TYPE, 4)[3], "hardware_key_wrong_type"),
      ("a P-256 key on the RSA list", NAME_OF_THE_RSA_LIST, make_the_agents_of_one_key_type(NAME_OF_THE_P256_KEY_TYPE, 4)[3], "hardware_key_wrong_type"),
      ("an Ed25519 key on the P-256 list", NAME_OF_THE_P256_LIST, AgentIdentityWithAKeyOfAKindThatAHardwareKeyListMustRefuse(WORLD_SEED_TEXT + "/ed25519/1", ed25519.Ed25519PrivateKey.generate()),
       "hardware_key_wrong_type"),
      ("an Ed25519 key on the RSA list", NAME_OF_THE_RSA_LIST, AgentIdentityWithAKeyOfAKindThatAHardwareKeyListMustRefuse(WORLD_SEED_TEXT + "/ed25519/2", ed25519.Ed25519PrivateKey.generate()),
       "hardware_key_wrong_type"),
      ("an RSA key of 3072 bits on the RSA list", NAME_OF_THE_RSA_LIST, AgentIdentityWithAKeyOfAKindThatAHardwareKeyListMustRefuse(WORLD_SEED_TEXT + "/rsa-3072", rsa.generate_private_key(65537, 3072)),
       "hardware_key_not_a_valid_rsa_2048_key")]
    # (a token whose cnf.jwk carries a private member never reaches the list: the token validation rejects it first; that is the publisher's earlier rule, not a Level B rule)
    forbidden_forms = dict(make_the_forbidden_forms_of_some_keys(get_the_hardware_private_keys(NAME_OF_THE_P256_KEY_TYPE, 6), "P-256"))
    forbidden_forms.update(make_the_forbidden_forms_of_some_keys(get_the_hardware_private_keys(NAME_OF_THE_RSA_KEY_TYPE, 6), "RSA"))
    state_before = {list_name: count_what_a_publisher_shows_of_a_list(service.publisher, list_name) for list_name in list_name_by_type.values()}
    for description, list_name, identity, expected_reason in refusing_identities:
      clock.advance(1)
      _, commitment = make_the_commitment_of_an_agent("http-refused", len(every_public_text))
      raw_request = support.build_signed_enrollment_request(
        base_url=service.base_url, identity=identity, access_token_text=registrar.issue_token_text(identity, "sovereign", clock.unix_seconds_now), list_name=list_name,
        commitment_wire_text=encode_field_element_as_wire_text(commitment), created_unix_seconds=clock.unix_seconds_now)
      response = support.send_a_raw_request(raw_request)
      body_text = response.body_octets.decode("utf-8", "replace")
      require_that(response.status_code == 403 and json.loads(body_text).get("error") == expected_reason, f"{description}: expected a 403 with {expected_reason}", f"{response.status_code} {body_text}")
      require_that(not scan_texts_for_forms({description: body_text}, {"the key": [str(identity.confirmation_jwk.get(member)) for member in ("n", "x", "y") if isinstance(identity.confirmation_jwk.get(member), str)]}),
                   f"{description}: the refusal repeats the key", body_text)
      every_public_text.append((f"the refusal of {description}", write_a_raw_answer_as_text(response)))
      clock.advance(1)  # another second: the library's client gets another token and another request signature than the raw request above
      try:
        client.enroll_commitment_in_list(list_name=list_name, commitment_wire_text=encode_field_element_as_wire_text(commitment), access_token_text=registrar.issue_token_text(
          identity, "sovereign", clock.unix_seconds_now), confirmation_jwk=identity.confirmation_jwk, sign_signature_base_with_confirmation_key=identity.sign_signature_base,
          now_unix_seconds_as_the_issuer_sees_it=clock.unix_seconds_now)
      except ListPublisherRefusedRequest as refused:
        require_that((refused.status_code, refused.reason_code) == (403, expected_reason), f"{description}: the library's client reports {refused.status_code} {refused.reason_code}")
      else:
        raise AssertionError(f"{description}: the library's client did not report the refusal")
    # a confirmation key that cannot be used at all never reaches the list: the authentication of the request refuses it first (401, observed 2026-12-16: `request_signature_invalid` for a
    # point off the curve and `token_confirmation_key_invalid` for a private member), and nothing is stored
    agent_whose_token_gets_an_unusable_key = make_the_agents_of_one_key_type(NAME_OF_THE_P256_KEY_TYPE, 5)[4]
    numbers_of_the_key_of_that_agent = agent_whose_token_gets_an_unusable_key.proof_of_possession_private_key.public_key().public_numbers()
    for description, unusable_json_web_key in (
        ("a confirmation key that is a point off the curve", dict(agent_whose_token_gets_an_unusable_key.confirmation_jwk, y=encode_unpadded_base64url((numbers_of_the_key_of_that_agent.y ^ 1).to_bytes(32, "big")))),
        ("a confirmation key with a private member", dict(agent_whose_token_gets_an_unusable_key.confirmation_jwk, d=encode_unpadded_base64url(b"\x02" * 32)))):
      clock.advance(1)
      _, commitment = make_the_commitment_of_an_agent("http-unusable", clock.unix_seconds_now)
      raw_request = support.build_signed_enrollment_request(
        base_url=service.base_url, identity=agent_whose_token_gets_an_unusable_key, list_name=NAME_OF_THE_P256_LIST, commitment_wire_text=encode_field_element_as_wire_text(commitment),
        access_token_text=registrar.issue_token_text(agent_whose_token_gets_an_unusable_key, "sovereign", clock.unix_seconds_now, confirmation_jwk=unusable_json_web_key), created_unix_seconds=clock.unix_seconds_now)
      response = support.send_a_raw_request(raw_request)
      require_that(response.status_code == 401, f"{description}: the authentication of the request must refuse it (401) before the list is asked", f"{response.status_code} {response.body_octets.decode('utf-8', 'replace')}")
      every_public_text.append((f"the refusal of {description}", write_a_raw_answer_as_text(response)))
    require_that({list_name: count_what_a_publisher_shows_of_a_list(service.publisher, list_name) for list_name in list_name_by_type.values()} == state_before,
                 "a refused enrollment over HTTP changed what the publisher shows")
    transport = UrllibHttpTransport(allow_plain_http_for_testing=True)

    def fetch_a_raw_public_answer_as_text(path_and_query: str) -> str:
      return write_a_raw_answer_as_text(transport.send_request("GET", service.base_url + "/airs-zkpr/v1" + path_and_query, {"Accept": "application/json"}, None))

    every_public_text.append(("the listing", fetch_a_raw_public_answer_as_text("/lists")))
    for list_name in (NAME_OF_THE_P256_LIST, NAME_OF_THE_RSA_LIST):
      every_public_text.append((f"the current signed root of {list_name}", fetch_a_raw_public_answer_as_text(f"/signed-roots?list={list_name}")))
      every_public_text.append((f"every signed root of {list_name}", fetch_a_raw_public_answer_as_text(f"/signed-roots?list={list_name}&issued_after=0")))
      every_public_text.append((f"the log of {list_name}", fetch_a_raw_public_answer_as_text(f"/log?list={list_name}&after=0")))
      newest_version = client.fetch_signed_root_records(list_name)[0]["list_version"]
      for version in range(1, newest_version + 1):
        every_public_text.append((f"version {version} of the published file of {list_name}", fetch_a_raw_public_answer_as_text(f"/published-list?list={list_name}&version={version}")))
    findings = scan_texts_for_forms(dict(every_public_text), forbidden_forms)
    require_that(not findings, "a public answer of the publisher holds a form of a key or a key hash", json.dumps(findings[:10], indent=1))
  print(f"      6 agents of both key types enrolled over HTTP (201; the leaves are this file's formula); {len(refusing_identities)} keys that cannot be bound got a 403 with the typed code and nothing changed, "
        f"as the raw answer and as the library's client reports it; {len(every_public_text)} public answers hold none of the {len(forbidden_forms)} scanned key and key hash forms")
  evidence["check_4"] = {"agents_enrolled": 6, "refusals": len(refusing_identities), "public_answers_scanned": len(every_public_text), "forbidden_things_scanned": len(forbidden_forms)}
  print("      PASS")


# ============================================================================================================================================================== check 5
def make_an_old_database_by_taking_the_level_b_columns_out(database_path: Path) -> None:
  """The `lists` table without hardware_key_type_name and the `entries` table without hardware_key_hash, as they were before hardware key lists existed, made by SQL from the data that the
  current library wrote (the other tables did not change; the unique indexes are dropped with the old tables and made again when the publisher opens the database)."""
  connection = sqlite3.connect(str(database_path), isolation_level=None)
  try:
    connection.executescript("""
      CREATE TABLE lists_in_the_old_schema (
        list_name TEXT PRIMARY KEY, tree_depth INTEGER NOT NULL, qualifying_trust_tiers_json TEXT NOT NULL, description_text TEXT NOT NULL, current_version INTEGER NOT NULL,
        ticket_limit_per_period INTEGER, sealed_identifiers INTEGER);
      INSERT INTO lists_in_the_old_schema SELECT list_name, tree_depth, qualifying_trust_tiers_json, description_text, current_version, ticket_limit_per_period, sealed_identifiers FROM lists;
      DROP TABLE lists;
      ALTER TABLE lists_in_the_old_schema RENAME TO lists;
      CREATE TABLE entries_in_the_old_schema (
        list_name TEXT NOT NULL, position INTEGER NOT NULL, commitment TEXT NOT NULL, canonical_identifier TEXT NOT NULL, enrolled_in_version INTEGER NOT NULL, removed_in_version INTEGER,
        removal_reason TEXT, PRIMARY KEY (list_name, position));
      INSERT INTO entries_in_the_old_schema SELECT list_name, position, commitment, canonical_identifier, enrolled_in_version, removed_in_version, removal_reason FROM entries;
      DROP TABLE entries;
      ALTER TABLE entries_in_the_old_schema RENAME TO entries;
    """)
  finally:
    connection.close()


def read_the_column_names_of_a_table(database_path: Path, table_name: str) -> List[str]:
  connection = sqlite3.connect(str(database_path))
  try:
    return [row[1] for row in connection.execute(f"PRAGMA table_info({table_name})").fetchall()]
  finally:
    connection.close()


def run_check_5_an_old_database(evidence: Dict[str, Any]) -> None:
  print_check_banner(5, NUMBER_OF_CHECKS, "a database made before hardware key lists existed is opened, migrated once, and its list stays an ordinary list; a hardware key list can then be made in it")
  publisher, directory = make_a_fresh_publisher("old-database")
  publisher.create_list_if_absent(ListDefinition("old-list", ("sovereign",), 20, "a list made before hardware key lists existed"))
  commitments = []
  old_agents = make_the_agents_of_one_key_type(NAME_OF_THE_RSA_KEY_TYPE, 4)
  for agent_number in range(3):
    _, commitment = make_the_commitment_of_an_agent("old-database", agent_number)
    commitments.append(commitment)
    publisher.enroll_commitment_for_authenticated_agent("old-list", encode_field_element_as_wire_text(commitment), make_a_credential(old_agents[agent_number].canonical_identifier, old_agents[agent_number].confirmation_jwk, token_number=agent_number))
  text_before = publisher.get_published_list_text("old-list")
  record_before = publisher.get_current_signed_root_record("old-list")
  database_path = directory / "publisher.sqlite"
  make_an_old_database_by_taking_the_level_b_columns_out(database_path)
  lists_columns_before = read_the_column_names_of_a_table(database_path, "lists")
  entries_columns_before = read_the_column_names_of_a_table(database_path, "entries")
  require_that("hardware_key_type_name" not in lists_columns_before and "hardware_key_hash" not in entries_columns_before, "the old database still has a Level B column", f"{lists_columns_before} {entries_columns_before}")
  seed = world_builder.derive_test_publisher_signing_seed_hexadecimal(WORLD_SEED_TEXT)
  reopened = ListPublisher(database_path, seed, clock_returning_unix_seconds=lambda: CLOCK_UNIX_SECONDS)
  lists_columns_after = read_the_column_names_of_a_table(database_path, "lists")
  entries_columns_after = read_the_column_names_of_a_table(database_path, "entries")
  require_that(lists_columns_after.count("hardware_key_type_name") == 1 and entries_columns_after.count("hardware_key_hash") == 1, "the migration did not add each column exactly once", f"{lists_columns_after} {entries_columns_after}")
  require_that(reopened.get_published_list_text("old-list") == text_before, "the published file of the old list changed after the migration")
  require_that(reopened.get_current_signed_root_record("old-list") == record_before, "the current signed root of the old list changed after the migration")
  require_that(list(parse_published_list_text(text_before).entries) == commitments, "the leaves of the old list are not the commitments")
  summary = reopened.list_summaries()[0]
  require_that(summary.hardware_key_type_name == "" and summary.sealed_identifiers is False and summary.ticket_limit_per_period is None, "the old list is not an ordinary list after the migration", str(summary))
  ListPublisher(database_path, seed, clock_returning_unix_seconds=lambda: CLOCK_UNIX_SECONDS)
  require_that(read_the_column_names_of_a_table(database_path, "lists") == lists_columns_after and read_the_column_names_of_a_table(database_path, "entries") == entries_columns_after, "a second opening changed the columns")
  # the migrated database takes a hardware key list, and the old list takes new agents as before
  require_that(reopened.create_list_if_absent(ListDefinition(NAME_OF_THE_RSA_LIST, ("sovereign",), 20, "hardware key list in an old database", None, False, NAME_OF_THE_RSA_KEY_TYPE)) is True,
               "the hardware key list could not be made in the migrated database")
  _, new_commitment = make_the_commitment_of_an_agent("old-database", 10)
  new_agent = old_agents[3]
  reopened.enroll_commitment_for_authenticated_agent("old-list", encode_field_element_as_wire_text(new_commitment), make_a_credential(new_agent.canonical_identifier, new_agent.confirmation_jwk, token_number=20))
  reopened.enroll_commitment_for_authenticated_agent(NAME_OF_THE_RSA_LIST, encode_field_element_as_wire_text(new_commitment), make_a_credential(new_agent.canonical_identifier, new_agent.confirmation_jwk, token_number=21))
  require_that(list(parse_published_list_text(reopened.get_published_list_text("old-list")).entries) == commitments + [new_commitment], "the old list did not take a new agent as before")
  require_that(list(parse_published_list_text(reopened.get_published_list_text(NAME_OF_THE_RSA_LIST)).entries) == [oracle_leaf(new_commitment, oracle_key_hash_of_a_private_key(new_agent.proof_of_possession_private_key))],
               "the hardware key list of the migrated database has another leaf than this file's formula")
  # a damaged record: an entry of a hardware key list that has lost its stored key hash is never published as an entry without the key: the publisher refuses to make the file
  connection = sqlite3.connect(str(database_path), isolation_level=None)
  try:
    connection.execute("UPDATE entries SET hardware_key_hash = NULL WHERE list_name = ?", (NAME_OF_THE_RSA_LIST,))
  finally:
    connection.close()
  try:
    published_text_of_a_damaged_list = reopened.get_published_list_text(NAME_OF_THE_RSA_LIST)
  except RuntimeError:
    pass
  else:
    raise AssertionError("an entry of a hardware key list without its stored key hash was published", str(published_text_of_a_damaged_list)[:300])
  print(f"      the old schema ({len(lists_columns_before)} columns in lists, {len(entries_columns_before)} in entries) is migrated once (a second opening changes nothing); the old list keeps its file, its signed root and its leaves; "
        "a hardware key list can then be made in the same database")
  evidence["check_5"] = {"lists_columns_before": lists_columns_before, "lists_columns_after": lists_columns_after, "entries_columns_before": entries_columns_before, "entries_columns_after": entries_columns_after}
  print("      PASS")


# ============================================================================================================================================================== check 6
def make_a_challenge_wire_text(seed_text: str) -> str:
  return "0x%064x" % (int.from_bytes(hashlib.sha256(seed_text.encode("utf-8")).digest(), "big") % (BN254_SCALAR_FIELD_PRIME - 1) + 1)


def run_check_6_end_to_end_with_a_real_proof(evidence: Dict[str, Any]) -> None:
  print_check_banner(6, NUMBER_OF_CHECKS, "end to end over HTTP with a REAL proof (RSA-2048): the list and the root from the publisher make a Level B presentation that both verifiers accept")
  registrar = support.LocalTestRegistrar()
  clock = support.ManualClock(CLOCK_UNIX_SECONDS)
  agents = make_the_agents_of_one_key_type(NAME_OF_THE_RSA_KEY_TYPE, 4)
  secrets_and_commitments = [make_the_commitment_of_an_agent("end-to-end", agent_number) for agent_number in range(3)]
  challenge = make_a_challenge_wire_text("c6-4/end-to-end")
  with support.RunningListPublisherService(registrar, clock, signing_seed_hexadecimal=world_builder.derive_test_publisher_signing_seed_hexadecimal(WORLD_SEED_TEXT + "|end-to-end")) as service:
    atexit.register(lambda: shutil.rmtree(service.directory, ignore_errors=True))
    service.publisher.create_list_if_absent(ListDefinition(NAME_OF_THE_RSA_LIST, ("sovereign",), 20, "an RSA-2048 hardware key list", None, False, NAME_OF_THE_RSA_KEY_TYPE))
    client = service.make_client()
    for agent_number, agent in enumerate(agents[:3]):
      clock.advance(1)
      client.enroll_commitment_in_list(
        list_name=NAME_OF_THE_RSA_LIST, commitment_wire_text=encode_field_element_as_wire_text(secrets_and_commitments[agent_number][1]),
        access_token_text=registrar.issue_token_text(agent, "sovereign", clock.unix_seconds_now), confirmation_jwk=agent.confirmation_jwk,
        sign_signature_base_with_confirmation_key=agent.sign_signature_base, now_unix_seconds_as_the_issuer_sees_it=clock.unix_seconds_now)
    signed_root_record, published_list_text = client.fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version(NAME_OF_THE_RSA_LIST)
    publisher_public_key = service.publisher_public_key_hexadecimal
  agent_zero = agents[0]
  secret_zero = secrets_and_commitments[0][0]

  def create_a_presentation_in_python(secret: int, hardware_public_key_json_web_key: Dict[str, Any], hardware_signer: Any) -> Dict[str, Any]:
    return library.create_scoped_nickname_with_hardware_key_presentation(
      hardware_key_type_name=NAME_OF_THE_RSA_KEY_TYPE, secret_scalar=secret, hardware_public_key=read_a_hardware_public_key_from_a_json_web_key_or_refuse(hardware_public_key_json_web_key, NAME_OF_THE_RSA_KEY_TYPE),
      hardware_signer=hardware_signer, published_list_text=published_list_text, signed_root_record=signed_root_record, trusted_publisher_public_keys_hexadecimal=[publisher_public_key],
      relying_party_origin=helpers.ORIGIN_OF_THE_RELYING_PARTY, nickname_period=helpers.NICKNAME_PERIOD_TEXT, challenge=challenge, minimum_list_size=2,
      maximum_root_age_in_seconds=86400, now_unix_seconds=clock.unix_seconds_now)  # the library's own engine: a real Groth16 proof

  # a key that is not the key of the entry cannot make a presentation (before any proof is started: the engine is not even asked)
  other_key_agent = agents[3]
  try:
    library.create_scoped_nickname_with_hardware_key_presentation(
      hardware_key_type_name=NAME_OF_THE_RSA_KEY_TYPE, secret_scalar=secret_zero, hardware_public_key=read_a_hardware_public_key_from_a_json_web_key_or_refuse(other_key_agent.confirmation_jwk, NAME_OF_THE_RSA_KEY_TYPE),
      hardware_signer=helpers.make_a_software_stand_in_for_a_hardware_signer_that_signs_a_digest(other_key_agent.proof_of_possession_private_key), published_list_text=published_list_text,
      signed_root_record=signed_root_record, trusted_publisher_public_keys_hexadecimal=[publisher_public_key], relying_party_origin=helpers.ORIGIN_OF_THE_RELYING_PARTY,
      nickname_period=helpers.NICKNAME_PERIOD_TEXT, challenge=challenge, minimum_list_size=2, maximum_root_age_in_seconds=86400, now_unix_seconds=clock.unix_seconds_now,
      groth16_proof_generation_engine=helpers.ProofEngineThatMustNeverBeCalled())
  except PresentationCannotBeCreated as refusal:
    require_that(refusal.reason_code == "hardware_key_does_not_match_the_entry", "another key must be refused as hardware_key_does_not_match_the_entry", refusal.reason_code)
  else:
    raise AssertionError("a presentation was made with a key that is not the key of the entry")
  started = time.time()
  presentation = create_a_presentation_in_python(
    secret_zero, agent_zero.confirmation_jwk, helpers.make_a_software_stand_in_for_a_hardware_signer_that_signs_a_digest(agent_zero.proof_of_possession_private_key))
  seconds_for_the_proof = time.time() - started
  scope_field_element = convert_origin_and_period_text_to_scope_field_element(helpers.ORIGIN_OF_THE_RELYING_PARTY, helpers.NICKNAME_PERIOD_TEXT)
  expected_nickname = encode_field_element_as_wire_text(poseidon_of([label_value_of_a_label_name("scoped_nickname"), scope_field_element, secret_zero]))
  require_that(presentation["nickname"] == expected_nickname, "the nickname of the presentation is not the one of the formula")
  options = helpers.make_the_base_options_of_a_verification_case(challenge)
  options["now_unix_seconds"] = clock.unix_seconds_now
  cases = [{"name": "presentation made from the publisher's own answers", "presentation": presentation, "options": options}]
  python_outcome = helpers.run_verification_cases_in_python(publisher_public_key, NAME_OF_THE_RSA_KEY_TYPE, cases, [signed_root_record])[0]
  javascript_outcome = helpers.run_verification_cases_in_javascript(publisher_public_key, NAME_OF_THE_RSA_KEY_TYPE, cases, [signed_root_record], "c6_4_check_6_verify")[0]
  for language_name, outcome in (("Python", python_outcome), ("JavaScript", javascript_outcome)):
    require_that(outcome["ok"] is True and outcome["result"]["is_valid"] is True and outcome["result"]["nickname"] == expected_nickname,
                 f"the {language_name} verifier did not accept the presentation made from the publisher's own answers", json.dumps(outcome))
  evidence["check_6"] = {"seconds_for_the_real_proof": round(seconds_for_the_proof, 1), "entries_on_the_list": 3}
  print(f"      3 agents enrolled over HTTP; the presentation made from the publisher's list and signed root (real proof, {seconds_for_the_proof:.1f} s) is accepted by the Python and the JavaScript verifier; "
        "another key is refused before any proof")
  print("      PASS")


# ============================================================================================================================================================== check 7
def run_check_7_negative_controls(evidence: Dict[str, Any]) -> None:
  print_check_banner(7, NUMBER_OF_CHECKS, "negative controls: the formulas, the scanner, the old-database transformation and the tables of refused keys")
  p256_key, rsa_key = get_the_hardware_private_keys(NAME_OF_THE_P256_KEY_TYPE, 1)[0], get_the_hardware_private_keys(NAME_OF_THE_RSA_KEY_TYPE, 1)[0]
  p256_numbers, rsa_numbers = p256_key.public_key().public_numbers(), rsa_key.public_key().public_numbers()
  base_p256_hash = oracle_p256_key_hash(p256_numbers.x, p256_numbers.y)
  require_that(oracle_p256_key_hash(p256_numbers.y, p256_numbers.x) != base_p256_hash, "the P-256 key hash must change when the coordinates are swapped")
  require_that(oracle_p256_key_hash(p256_numbers.x ^ (1 << 43), p256_numbers.y) != base_p256_hash and oracle_p256_key_hash(p256_numbers.x, p256_numbers.y ^ 1) != base_p256_hash, "the P-256 key hash must change with a limb")
  require_that(oracle_p256_key_hash(p256_numbers.x, p256_numbers.y, "hardware_key_rsa") != base_p256_hash, "the P-256 key hash must change with the label")
  base_rsa_hash = oracle_rsa_key_hash(rsa_numbers.n)
  for limb_position in (0, 8, 14, 15, 16):
    require_that(oracle_rsa_key_hash(rsa_numbers.n ^ (1 << (BITS_PER_LIMB_OF_AN_RSA_MODULUS * limb_position))) != base_rsa_hash, f"the RSA key hash must change with limb {limb_position}")
  require_that(oracle_rsa_key_hash(rsa_numbers.n, "hardware_key") != base_rsa_hash, "the RSA key hash must change with the label")
  require_that(oracle_leaf(1, base_rsa_hash) != oracle_leaf(2, base_rsa_hash) and oracle_leaf(1, base_rsa_hash) != oracle_leaf(1, base_p256_hash) and oracle_leaf(1, base_rsa_hash, "hardware_key") != oracle_leaf(1, base_rsa_hash),
               "the leaf must change with the commitment, the key hash and the label")
  planted = make_the_forms_of_an_integer(rsa_numbers.n, 256)
  for planted_label, planted_text in (("a decimal form", "x " + planted[0] + " y"), ("a hexadecimal form", "x " + planted[3] + " y"), ("a base64 form", "x " + planted[4] + " y"), ("a base64url form", "x " + planted[5] + " y")):
    require_that(scan_texts_for_forms({planted_label: planted_text}, {"the planted modulus": planted}) != [], f"the scanner did not find {planted_label}")
  require_that(scan_texts_for_forms({"clean": "nothing to see 0123456789"}, {"the planted modulus": planted}) == [], "the scanner reported something in a clean text")
  publisher, directory = make_a_fresh_publisher("negative-control")
  make_the_three_lists(publisher)
  agent = make_the_agents_of_one_key_type(NAME_OF_THE_RSA_KEY_TYPE, 1)[0]
  publisher.enroll_commitment_for_authenticated_agent(NAME_OF_THE_RSA_LIST, encode_field_element_as_wire_text(make_the_commitment_of_an_agent("negative-control", 1)[1]), make_a_credential(agent.canonical_identifier, agent.confirmation_jwk))
  database_path = directory / "publisher.sqlite"
  require_that("hardware_key_type_name" in read_the_column_names_of_a_table(database_path, "lists") and "hardware_key_hash" in read_the_column_names_of_a_table(database_path, "entries"), "the current database lacks a column")
  make_an_old_database_by_taking_the_level_b_columns_out(database_path)
  require_that("hardware_key_type_name" not in read_the_column_names_of_a_table(database_path, "lists") and "hardware_key_hash" not in read_the_column_names_of_a_table(database_path, "entries"),
               "the old-database transformation did not remove both columns")
  p256_table = make_the_refused_keys_of_the_p256_list(p256_key)
  rsa_table = make_the_refused_keys_of_the_rsa_list(rsa_key, random.Random(1))
  require_that({reason for _description, _key, reason in p256_table + rsa_table} == FOUR_REASON_CODES_OF_A_KEY_THAT_CANNOT_BE_BOUND, "the two tables of refused keys do not cover the four typed reason codes")
  require_that(len({description for description, _key, _reason in p256_table}) == 14 and len({description for description, _key, _reason in rsa_table}) == 14, "the descriptions of the refused keys are not all different")
  # the keys that the tables start from are good keys of their types (so a case is refused for its own defect and not because its starting point was bad), and each defect is a defect
  # of the kind that the table says: a defect of a P-256 key is a defect only for a P-256 list (the RSA reader calls the same JWK a key of the wrong type)
  good_p256 = helpers.read_the_library_public_key_of_a_test_private_key(p256_key)
  good_rsa = helpers.read_the_library_public_key_of_a_test_private_key(rsa_key)
  require_that(good_p256.key_type_name == NAME_OF_THE_P256_KEY_TYPE and good_rsa.key_type_name == NAME_OF_THE_RSA_KEY_TYPE, "the keys that the tables start from have the wrong types")
  for table, own_type_name, other_type_name in ((p256_table, NAME_OF_THE_P256_KEY_TYPE, NAME_OF_THE_RSA_KEY_TYPE), (rsa_table, NAME_OF_THE_RSA_KEY_TYPE, NAME_OF_THE_P256_KEY_TYPE)):
    for description, json_web_key, reason in table:
      if reason == "hardware_key_wrong_type" or json_web_key is None:
        continue
      try:
        read_a_hardware_public_key_from_a_json_web_key_or_refuse(json_web_key, other_type_name)
      except Exception as problem:
        require_that(getattr(problem, "reason_code", None) == "hardware_key_wrong_type" or reason == "hardware_key_malformed",
                     f"{description}: a key of the type {own_type_name} with a defect must be called a key of the wrong type by the reader of the type {other_type_name}", repr(problem))
      else:
        raise AssertionError(f"{description}: the reader of the other key type accepted a key that is defective for its own type")
  evidence["check_7"] = {"negative_controls": 21}
  print("      PASS")


CHECKS = [
  ("the_leaf_of_a_hardware_key_list", lambda evidence: run_check_1_the_leaf_of_a_hardware_key_list(evidence)),
  ("the_refusals_at_enrollment", lambda evidence: run_check_2_the_refusals_at_enrollment(evidence)),
  ("a_list_is_at_most_one_kind", lambda evidence: run_check_3_a_list_is_at_most_one_kind(evidence)),
  ("over_a_real_http_server", lambda evidence: run_check_4_over_a_real_http_server(evidence)),
  ("an_old_database", lambda evidence: run_check_5_an_old_database(evidence)),
  ("end_to_end_with_a_real_proof", lambda evidence: run_check_6_end_to_end_with_a_real_proof(evidence)),
  ("negative_controls", lambda evidence: run_check_7_negative_controls(evidence)),
]


def main() -> int:
  started = time.time()
  evidence: Dict[str, Any] = {"gate": "C6.4", "checks_run": NUMBER_OF_CHECKS}
  for _name, run_check in CHECKS:
    run_check(evidence)
  evidence["seconds_whole_gate"] = round(time.time() - started, 1)
  toolchain.write_evidence_json("phase_c6_4_level_b_publisher_hardware_key_lists", evidence)
  print("=== ALL PHASE 6 LEVEL B PUBLISHER HARDWARE KEY LISTS (C6.4) CHECKS PASS ===")
  return 0


if __name__ == "__main__":
  sys.exit(main())
