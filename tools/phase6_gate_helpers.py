"""Shared building blocks of the Phase 6 (Level B, hardware key) gates, smoke tests and demonstrations. Development tooling, not part of the released library.

What is here, all for TESTS ONLY (every key and secret below is derived from a seed text that is not secret, so anyone can recompute it; never use any of them for anything real):
  * deterministic test hardware keys: a P-256 key from a seed text (the private scalar is a hash of the seed) and an RSA-2048 key from a seed text (two 1024-bit primes found by a
    hash-based search, so a run on another machine makes the same key; `cryptography` itself offers no seeded RSA key generation);
  * software STAND-INS for a hardware signer: a function from the 32-octet digest to signature octets, exactly the shape that the library asks for (a real TPM or YubiKey adapter has
    the same shape). The stand-in signs the digest as a pre-hashed value, which is what a device that is handed a digest does;
  * a cached TEST WORLD whose list entries are hardware-bound leaves (leaf = H(hardware_entry, entry, H(pk))), the way the publisher will make them, with a signed root and the
    descriptions of the private keys of the first few members, cached as JSON under build/test_worlds/ so that the Python gates and the JavaScript test drivers read the very same data.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils  # noqa: E402

import dev_toolchain as toolchain  # noqa: E402
import phase2_test_world_builder as phase_two_test_world_builder  # noqa: E402
import publisher_test_support  # noqa: E402
from airs_zero_knowledge_privacy_recipes.proving.proof_engine_interfaces import CircuitArtifactPaths, Groth16ProofAndPublicSignals, Groth16ProofGenerationEngine  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hardware_key_arithmetic_for_level_b import (  # noqa: E402
  HardwarePublicKeyForLevelB, NAME_OF_THE_P256_HARDWARE_KEY_TYPE, NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE, P256_GROUP_ORDER_N, RSA_MODULUS_BIT_LENGTH, RSA_PUBLIC_EXPONENT,
  compute_the_hardware_bound_list_leaf, compute_the_hardware_key_hash_of_a_key, encode_a_hardware_public_key_as_a_json_web_key, make_a_p256_hardware_public_key_or_refuse,
  make_an_rsa_2048_hardware_public_key_or_refuse)
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_list_entry_from_public_key_point  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.published_list_files import PublishedList, render_published_list_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import create_signed_root_record, derive_public_key_hexadecimal_from_signing_seed_hexadecimal  # noqa: E402

TEST_WORLD_CACHE_DIRECTORY = PROJECT_ROOT / "build" / "test_worlds"
WORLD_CLOCK_UNIX_SECONDS = 1_800_000_000          # the clock of the publisher and the verifiers of a world (a fixed time, so that every run is the same)
SMALL_MINIMUM_LIST_SIZE_FOR_THE_SMALL_WORLD = 2   # a small world has a handful of members, far fewer than the default minimum list size of the specification
NAMES_OF_THE_SIGNATURE_FORMS_OF_A_P256_STAND_IN = ("ieee_p1363", "der")


# ------------------------------------------------------------------------------------------------------------------------------- deterministic test keys

def _first_primes_below_two_thousand() -> List[int]:
  primes: List[int] = []
  for candidate in range(2, 2000):
    if all(candidate % prime != 0 for prime in primes if prime * prime <= candidate):
      primes.append(candidate)
  return primes


FIRST_PRIMES_FOR_TRIAL_DIVISION = _first_primes_below_two_thousand()


def is_probably_prime_by_trial_division_and_miller_rabin_with_fixed_bases(candidate: int) -> bool:
  """24 fixed prime bases: for a candidate that a hash made (not chosen by an attacker) the chance of a composite passing is negligible; fine for TEST keys."""
  if candidate < 2:
    return False
  for prime in FIRST_PRIMES_FOR_TRIAL_DIVISION:
    if candidate == prime:
      return True
    if candidate % prime == 0:
      return False
  odd_part, number_of_halvings = candidate - 1, 0
  while odd_part % 2 == 0:
    odd_part //= 2
    number_of_halvings += 1
  for base in FIRST_PRIMES_FOR_TRIAL_DIVISION[:24]:
    value = pow(base, odd_part, candidate)
    if value in (1, candidate - 1):
      continue
    for unused_round in range(number_of_halvings - 1):
      value = pow(value, 2, candidate)
      if value == candidate - 1:
        break
    else:
      return False
  return True


def derive_a_test_prime_of_exactly_the_given_bit_length_from_seed_text(seed_text: str, prime_label: str, bit_length: int) -> int:
  """The top TWO bits are set, so the product of two such primes has exactly twice the bit length; the prime is not congruent to 1 modulo 65537 (so that 65537 has an inverse)."""
  counter = 0
  while True:
    stream = b"".join(hashlib.sha256(f"airs-zkpr-test-rsa-prime/{seed_text}/{prime_label}/{counter}/{block}".encode("utf-8")).digest() for block in range(bit_length // 256 + 1))
    candidate = int.from_bytes(stream, "big") >> (8 * len(stream) - bit_length)
    candidate |= (1 << (bit_length - 1)) | (1 << (bit_length - 2)) | 1
    if (candidate - 1) % RSA_PUBLIC_EXPONENT != 0 and is_probably_prime_by_trial_division_and_miller_rabin_with_fixed_bases(candidate):
      return candidate
    counter += 1


def make_a_test_rsa_2048_private_key_from_its_two_primes(first_prime: int, second_prime: int) -> rsa.RSAPrivateKey:
  private_exponent = pow(RSA_PUBLIC_EXPONENT, -1, (first_prime - 1) * (second_prime - 1))
  return rsa.RSAPrivateNumbers(
    first_prime, second_prime, private_exponent, private_exponent % (first_prime - 1), private_exponent % (second_prime - 1), pow(second_prime, -1, first_prime),
    rsa.RSAPublicNumbers(RSA_PUBLIC_EXPONENT, first_prime * second_prime)).private_key()


def derive_a_test_rsa_2048_private_key_from_seed_text(seed_text: str) -> rsa.RSAPrivateKey:
  half_of_the_bit_length = RSA_MODULUS_BIT_LENGTH // 2
  first_prime = derive_a_test_prime_of_exactly_the_given_bit_length_from_seed_text(seed_text, "p", half_of_the_bit_length)
  second_prime = derive_a_test_prime_of_exactly_the_given_bit_length_from_seed_text(seed_text, "q", half_of_the_bit_length)
  return make_a_test_rsa_2048_private_key_from_its_two_primes(first_prime, second_prime)


def derive_a_test_p256_private_scalar_from_seed_text(seed_text: str) -> int:
  return int.from_bytes(hashlib.sha256(f"airs-zkpr-test-p256-scalar/{seed_text}".encode("utf-8")).digest(), "big") % (P256_GROUP_ORDER_N - 1) + 1


def derive_a_test_p256_private_key_from_seed_text(seed_text: str) -> ec.EllipticCurvePrivateKey:
  return ec.derive_private_key(derive_a_test_p256_private_scalar_from_seed_text(seed_text), ec.SECP256R1())


def read_the_library_public_key_of_a_test_private_key(private_key: Any) -> HardwarePublicKeyForLevelB:
  if isinstance(private_key, rsa.RSAPrivateKey):
    return make_an_rsa_2048_hardware_public_key_or_refuse(private_key.public_key().public_numbers().n, private_key.public_key().public_numbers().e)
  public_numbers = private_key.public_key().public_numbers()
  return make_a_p256_hardware_public_key_or_refuse(public_numbers.x, public_numbers.y)


def derive_a_filler_rsa_modulus_that_is_not_a_real_key_from_seed_text(seed_text: str) -> int:
  """An odd 2048-bit integer with the top bit set. NOT a product of primes: it only fills a list, where the key hash of a member is all that matters (the hash takes the integer)."""
  stream = b"".join(hashlib.sha256(f"airs-zkpr-test-rsa-filler-modulus/{seed_text}/{block}".encode("utf-8")).digest() for block in range(RSA_MODULUS_BIT_LENGTH // 256))
  return int.from_bytes(stream, "big") | (1 << (RSA_MODULUS_BIT_LENGTH - 1)) | 1


# ------------------------------------------------------------------------------------------------------------ software stand-ins for a hardware signer

def make_a_software_stand_in_for_a_hardware_signer_that_signs_a_digest(private_key: Any, signature_form: str = "ieee_p1363") -> Callable[[bytes], bytes]:
  """The function that the library asks for: digest (32 octets) in, signature octets out. P-256: `ieee_p1363` (64 octets, r then s) or `der`; RSA-2048: PKCS#1 v1.5 with the SHA-256
  DigestInfo (256 octets). The digest is signed as it is (pre-hashed), as a device that is handed a digest does."""
  if isinstance(private_key, rsa.RSAPrivateKey):
    def sign_the_digest_with_rsa_pkcs1_v1_5_over_the_given_sha256_digest(digest_octets: bytes) -> bytes:
      return private_key.sign(digest_octets, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
    return sign_the_digest_with_rsa_pkcs1_v1_5_over_the_given_sha256_digest
  if signature_form not in NAMES_OF_THE_SIGNATURE_FORMS_OF_A_P256_STAND_IN:
    raise ValueError(f"unknown signature form {signature_form!r}")

  def sign_the_digest_with_ecdsa_p256_over_the_given_sha256_digest(digest_octets: bytes) -> bytes:
    der_signature = private_key.sign(digest_octets, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    if signature_form == "der":
      return der_signature
    signature_r, signature_s = utils.decode_dss_signature(der_signature)
    return signature_r.to_bytes(32, "big") + signature_s.to_bytes(32, "big")
  return sign_the_digest_with_ecdsa_p256_over_the_given_sha256_digest


def encode_an_integer_as_unpadded_base64url_text(value: int, octet_count: Optional[int] = None) -> str:
  """Big-endian, no leading zero octets unless an exact length is asked for (an EC coordinate or scalar has the exact length of its field)."""
  length = octet_count if octet_count is not None else max(1, (value.bit_length() + 7) // 8)
  return base64.urlsafe_b64encode(value.to_bytes(length, "big")).rstrip(b"=").decode("ascii")


def describe_a_test_private_key_as_a_private_json_web_key(private_key: Any) -> Dict[str, str]:
  """The private JSON Web Key (RFC 7517/7518) of a TEST key, which the JavaScript gate driver hands to Node's own `crypto` to play the signer. Test data only."""
  if isinstance(private_key, rsa.RSAPrivateKey):
    numbers = private_key.private_numbers()
    return {"kty": "RSA", "n": encode_an_integer_as_unpadded_base64url_text(numbers.public_numbers.n), "e": encode_an_integer_as_unpadded_base64url_text(numbers.public_numbers.e),
            "d": encode_an_integer_as_unpadded_base64url_text(numbers.d), "p": encode_an_integer_as_unpadded_base64url_text(numbers.p),
            "q": encode_an_integer_as_unpadded_base64url_text(numbers.q), "dp": encode_an_integer_as_unpadded_base64url_text(numbers.dmp1),
            "dq": encode_an_integer_as_unpadded_base64url_text(numbers.dmq1), "qi": encode_an_integer_as_unpadded_base64url_text(numbers.iqmp)}
  numbers = private_key.private_numbers()
  return {"kty": "EC", "crv": "P-256", "x": encode_an_integer_as_unpadded_base64url_text(numbers.public_numbers.x, 32),
          "y": encode_an_integer_as_unpadded_base64url_text(numbers.public_numbers.y, 32), "d": encode_an_integer_as_unpadded_base64url_text(numbers.private_value, 32)}


# ---------------------------------------------------------------------------------------------------------------------------------------------- the world

class LevelBTestWorld(NamedTuple):
  """One list of hardware-bound entries, the secrets and public keys of its members, the private key descriptions of the FIRST members (the ones that can sign), and a signed root.
  `secrets_by_position[i]` and `hardware_public_json_web_keys_by_position[i]` belong to the entry at position i."""
  world_name: str
  hardware_key_type_name: str
  list_name: str
  list_version: int
  tree_depth: int
  issued_at: int
  secrets_by_position: Tuple[int, ...]
  hardware_public_json_web_keys_by_position: Tuple[Dict[str, Any], ...]
  private_key_descriptions_of_the_first_members: Tuple[Dict[str, str], ...]
  published_list_text: str
  signed_root_record: Dict[str, Any]
  publisher_signing_seed_hexadecimal: str
  publisher_public_key_hexadecimal: str


def describe_a_test_private_key_as_json_text_members(private_key: Any) -> Dict[str, str]:
  if isinstance(private_key, rsa.RSAPrivateKey):
    numbers = private_key.private_numbers()
    return {"kind": NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE, "first_prime_decimal": str(numbers.p), "second_prime_decimal": str(numbers.q)}
  return {"kind": NAME_OF_THE_P256_HARDWARE_KEY_TYPE, "private_scalar_decimal": str(private_key.private_numbers().private_value)}


def load_a_test_private_key_from_its_description(description: Dict[str, str]) -> Any:
  if description["kind"] == NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE:
    return make_a_test_rsa_2048_private_key_from_its_two_primes(int(description["first_prime_decimal"]), int(description["second_prime_decimal"]))
  return ec.derive_private_key(int(description["private_scalar_decimal"]), ec.SECP256R1())


def build_a_level_b_test_world(
    world_name: str, hardware_key_type_name: str, number_of_members: int, number_of_members_with_a_real_private_key: int, list_name: str, list_version: int, issued_at: int,
    tree_depth: int = 20) -> LevelBTestWorld:
  """Always builds from scratch (see load_or_build_a_level_b_test_world for the cached form). Members beyond the first `number_of_members_with_a_real_private_key` get a P-256 key
  that is real (cheap) or an RSA modulus that is only a filler (a real 2048-bit key costs a second or two to find); either way they are valid list members for the circuit."""
  if hardware_key_type_name not in (NAME_OF_THE_P256_HARDWARE_KEY_TYPE, NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE):
    raise ValueError(f"unknown hardware key type name {hardware_key_type_name!r}")
  secrets_by_position = tuple(phase_two_test_world_builder.derive_test_secret_from_seed_text_and_index(world_name, index) for index in range(number_of_members))
  public_keys: List[HardwarePublicKeyForLevelB] = []
  private_key_descriptions: List[Dict[str, str]] = []
  for index in range(number_of_members):
    seed_text_of_this_member = f"{world_name}/member/{index}"
    if hardware_key_type_name == NAME_OF_THE_P256_HARDWARE_KEY_TYPE:
      private_key = derive_a_test_p256_private_key_from_seed_text(seed_text_of_this_member)
      public_keys.append(read_the_library_public_key_of_a_test_private_key(private_key))
      if index < number_of_members_with_a_real_private_key:
        private_key_descriptions.append(describe_a_test_private_key_as_json_text_members(private_key))
    elif index < number_of_members_with_a_real_private_key:
      private_key = derive_a_test_rsa_2048_private_key_from_seed_text(seed_text_of_this_member)
      public_keys.append(read_the_library_public_key_of_a_test_private_key(private_key))
      private_key_descriptions.append(describe_a_test_private_key_as_json_text_members(private_key))
    else:
      public_keys.append(make_an_rsa_2048_hardware_public_key_or_refuse(derive_a_filler_rsa_modulus_that_is_not_a_real_key_from_seed_text(seed_text_of_this_member)))
  leaves = []
  for secret, public_key in zip(secrets_by_position, public_keys):
    entry = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret))
    leaves.append(compute_the_hardware_bound_list_leaf(entry, compute_the_hardware_key_hash_of_a_key(public_key)))
  published_list = PublishedList(list_name, list_version, leaves)
  tree = published_list.build_merkle_tree(tree_depth)
  signing_seed = phase_two_test_world_builder.derive_test_publisher_signing_seed_hexadecimal(world_name)
  signed_root_record = create_signed_root_record(signing_seed, list_name, list_version, published_list.number_of_live_entries, issued_at, tree_depth, tree.root)
  return LevelBTestWorld(
    world_name, hardware_key_type_name, list_name, list_version, tree_depth, issued_at, secrets_by_position,
    tuple(encode_a_hardware_public_key_as_a_json_web_key(public_key) for public_key in public_keys), tuple(private_key_descriptions),
    render_published_list_text(published_list), signed_root_record, signing_seed, derive_public_key_hexadecimal_from_signing_seed_hexadecimal(signing_seed))


def level_b_test_world_to_json_object(world: LevelBTestWorld) -> Dict[str, Any]:
  return {
    "world_name": world.world_name, "hardware_key_type_name": world.hardware_key_type_name, "list_name": world.list_name, "list_version": world.list_version,
    "tree_depth": world.tree_depth, "issued_at": world.issued_at, "secrets_by_position_as_decimal_text": [str(secret) for secret in world.secrets_by_position],
    "hardware_public_json_web_keys_by_position": list(world.hardware_public_json_web_keys_by_position),
    "private_key_descriptions_of_the_first_members": list(world.private_key_descriptions_of_the_first_members), "published_list_text": world.published_list_text,
    "signed_root_record": world.signed_root_record, "publisher_signing_seed_hexadecimal": world.publisher_signing_seed_hexadecimal,
    "publisher_public_key_hexadecimal": world.publisher_public_key_hexadecimal,
    "WARNING": "TEST DATA ONLY: every secret and every key of this world can be recomputed by anyone from the seed text; never use them for anything real."}


def level_b_test_world_from_json_object(document: Dict[str, Any]) -> LevelBTestWorld:
  return LevelBTestWorld(
    document["world_name"], document["hardware_key_type_name"], document["list_name"], int(document["list_version"]), int(document["tree_depth"]), int(document["issued_at"]),
    tuple(int(text) for text in document["secrets_by_position_as_decimal_text"]), tuple(document["hardware_public_json_web_keys_by_position"]),
    tuple(document["private_key_descriptions_of_the_first_members"]), document["published_list_text"], document["signed_root_record"],
    document["publisher_signing_seed_hexadecimal"], document["publisher_public_key_hexadecimal"])


def load_or_build_a_level_b_test_world(
    world_name: str, hardware_key_type_name: str, number_of_members: int, number_of_members_with_a_real_private_key: int, list_name: str, list_version: int, issued_at: int,
    tree_depth: int = 20) -> LevelBTestWorld:
  """The cache file name contains every parameter, so a world is reused only when it is exactly the requested one."""
  TEST_WORLD_CACHE_DIRECTORY.mkdir(parents=True, exist_ok=True)
  cache_path = TEST_WORLD_CACHE_DIRECTORY / (
    f"level_b__{world_name}__{hardware_key_type_name}__members_{number_of_members}__real_keys_{number_of_members_with_a_real_private_key}__version_{list_version}"
    f"__issued_{issued_at}__depth_{tree_depth}.json")
  if cache_path.is_file():
    world = level_b_test_world_from_json_object(json.loads(cache_path.read_text(encoding="utf-8")))
    if (world.world_name, world.hardware_key_type_name, world.list_name, world.list_version, world.issued_at, world.tree_depth, len(world.secrets_by_position),
        len(world.private_key_descriptions_of_the_first_members)) == (
        world_name, hardware_key_type_name, list_name, list_version, issued_at, tree_depth, number_of_members, number_of_members_with_a_real_private_key):
      return world
  world = build_a_level_b_test_world(world_name, hardware_key_type_name, number_of_members, number_of_members_with_a_real_private_key, list_name, list_version, issued_at, tree_depth)
  temporary_path = cache_path.with_suffix(".json.part")
  temporary_path.write_text(json.dumps(level_b_test_world_to_json_object(world), indent=1), encoding="utf-8")
  temporary_path.replace(cache_path)
  return world


# ----------------------------------------------------------------------------------------------------------------------- engines and the JavaScript driver

class TheProofWasStartedAfterEveryCheckBeforeItPassed(Exception):
  """What the engine below raises. The JavaScript driver raises an error of the same NAME, so that an input that passes every check before the proof gives a verdict that the two
  languages can be compared on."""


class ProofEngineThatMustNeverBeCalled(Groth16ProofGenerationEngine):
  """For a refusal that the prover must make BEFORE any proof is started: reaching this engine is the failure (and the name of the exception is the verdict of an honest control)."""

  def __init__(self) -> None:
    self.number_of_calls = 0

  def generate_groth16_proof_from_circuit_input(self, circuit_artifact_paths: CircuitArtifactPaths, circuit_input: Any) -> Groth16ProofAndPublicSignals:
    self.number_of_calls += 1
    raise TheProofWasStartedAfterEveryCheckBeforeItPassed("a proof was started for an input that the prover must refuse")


class ProofEngineThatRecordsTheCircuitInputsAndMakesTheRealProof(Groth16ProofGenerationEngine):
  """Wraps the library's real Level B engine and keeps every circuit input (test data: it holds the test secret) and every result."""

  def __init__(self) -> None:
    from airs_zero_knowledge_privacy_recipes.presentations.hardware_key_presentations import get_default_groth16_generation_engine_for_level_b
    self.real_engine_that_makes_the_proofs = get_default_groth16_generation_engine_for_level_b()  # public: a gate may hand it a hand-made circuit input (a forged witness)
    self.circuit_inputs_of_every_call: List[Dict[str, Any]] = []
    self.results_of_every_call: List[Groth16ProofAndPublicSignals] = []

  def generate_groth16_proof_from_circuit_input(self, circuit_artifact_paths: CircuitArtifactPaths, circuit_input: Any) -> Groth16ProofAndPublicSignals:
    self.circuit_inputs_of_every_call.append(dict(circuit_input))
    result = self.real_engine_that_makes_the_proofs.generate_groth16_proof_from_circuit_input(circuit_artifact_paths, circuit_input)
    self.results_of_every_call.append(result)
    return result


class ProofEngineThatAnswersWithTheGivenPublicSignalsAndNoRealProof(Groth16ProofGenerationEngine):
  """For the refusal "the engine's public signals differ from the relation" (gate C6.5): answers at once with the public signals that the case gives and with a proof object that is NOT a
  proof (the prover must refuse on the signals before it ever looks at the proof), so each signal position and the two wrong lengths can be tried without making any proof."""

  def __init__(self, public_signal_decimal_texts_to_answer_with: List[str]) -> None:
    self.public_signal_decimal_texts_to_answer_with = [str(text) for text in public_signal_decimal_texts_to_answer_with]

  def generate_groth16_proof_from_circuit_input(self, circuit_artifact_paths: CircuitArtifactPaths, circuit_input: Any) -> Groth16ProofAndPublicSignals:
    return Groth16ProofAndPublicSignals(proof_in_snarkjs_json_form={"this_is_not_a_proof": True}, public_signals_as_decimal_strings=list(self.public_signal_decimal_texts_to_answer_with))


def choose_the_python_engine_of_one_case(options_of_the_case: Dict[str, Any], engine_to_use_for_real_proofs: Any) -> Any:
  """The names are those of the JavaScript driver. An unknown name is an error, never a silent fall back to the real engine (a case that asks for another engine must not make a real proof)."""
  engine_name = options_of_the_case.get("engine", "real")
  if engine_name == "real":
    return engine_to_use_for_real_proofs
  if engine_name == "must_never_be_called":
    return ProofEngineThatMustNeverBeCalled()
  if engine_name == "returns_the_given_public_signals":
    return ProofEngineThatAnswersWithTheGivenPublicSignalsAndNoRealProof(options_of_the_case["public_signals_decimal_texts"])
  raise ValueError(f"unknown engine {engine_name!r} for a creation case of the gates")


LEVEL_B_JAVASCRIPT_DRIVER_PATH = PROJECT_ROOT / "tools" / "node_level_b_driver_for_the_javascript_gates.mjs"


def run_the_javascript_level_b_driver(request: Dict[str, Any], label: str, node_heap_megabytes: int = 8000, wall_clock_timeout_seconds: float = 3600.0,
                                      maximum_resident_memory_megabytes: int = 20000) -> Dict[str, Any]:
  """ONE request to the driver (a Node process started under the project's guardrails: thread cap, memory cap, time limit); returns the parsed reply. Real proofs are made inside."""
  result = toolchain.run_node_script_under_guardrails(
    LEVEL_B_JAVASCRIPT_DRIVER_PATH, [], label, wall_clock_timeout_seconds=wall_clock_timeout_seconds, maximum_resident_memory_megabytes=maximum_resident_memory_megabytes,
    standard_input_bytes=json.dumps(request).encode("utf-8"), node_heap_megabytes=node_heap_megabytes)
  toolchain.raise_unless_guarded_run_succeeded(result, f"the JavaScript Level B driver ({label})")
  return json.loads(result.read_captured_standard_output_text())


ONE_ID_IDENTITY_SIGNER_JAVASCRIPT_DRIVER_PATH = PROJECT_ROOT / "tools" / "node_one_id_identity_signer_driver_for_gate_c6_9.mjs"


def run_the_javascript_one_id_identity_signer_driver(request: Dict[str, Any], label: str, node_heap_megabytes: int = 8000, wall_clock_timeout_seconds: float = 3600.0,
                                                     maximum_resident_memory_megabytes: int = 20000) -> Dict[str, Any]:
  """ONE request to the driver of the 1id identity signer adapter (DECISIONS F58; gate C6.9), a Node process started under the same guardrails as the Level B driver above; returns the parsed reply.
  A real RSA proof (about 12 s) is made inside when the request is `create_a_presentation_through_the_adapter`."""
  result = toolchain.run_node_script_under_guardrails(
    ONE_ID_IDENTITY_SIGNER_JAVASCRIPT_DRIVER_PATH, [], label, wall_clock_timeout_seconds=wall_clock_timeout_seconds, maximum_resident_memory_megabytes=maximum_resident_memory_megabytes,
    standard_input_bytes=json.dumps(request).encode("utf-8"), node_heap_megabytes=node_heap_megabytes)
  toolchain.raise_unless_guarded_run_succeeded(result, f"the JavaScript 1id identity signer driver ({label})")
  return json.loads(result.read_captured_standard_output_text())


def read_the_library_public_key_of_a_member_of_a_world(world: LevelBTestWorld, position: int) -> HardwarePublicKeyForLevelB:
  from airs_zero_knowledge_privacy_recipes.core.hardware_key_arithmetic_for_level_b import read_a_hardware_public_key_from_a_json_web_key_or_refuse
  return read_a_hardware_public_key_from_a_json_web_key_or_refuse(world.hardware_public_json_web_keys_by_position[position], world.hardware_key_type_name)


def make_a_software_stand_in_for_the_hardware_signer_of_a_member_of_a_world(world: LevelBTestWorld, position: int, signature_form: str = "ieee_p1363") -> Callable[[bytes], bytes]:
  if position >= len(world.private_key_descriptions_of_the_first_members):
    raise ValueError("this member of the world has no real private key")
  return make_a_software_stand_in_for_a_hardware_signer_that_signs_a_digest(load_a_test_private_key_from_its_description(world.private_key_descriptions_of_the_first_members[position]), signature_form)


# ------------------------------------------------------------------------------------------------------------- agents for the List Publisher (gate C6.4)

class TestAgentIdentityBoundToAHardwareKey(publisher_test_support.TestAgentIdentity):
  """A test agent as the List Publisher sees it, whose proof-of-possession key (the `cnf.jwk` of its access token, the key that signs its requests under RFC 9421) IS the hardware key of
  Level B: a publisher that builds a hardware key list binds the entry to exactly this key. RSA keys sign with RSASSA-PKCS1-v1_5 and SHA-256, P-256 keys with ECDSA and SHA-256 as raw r||s
  (the two forms that the vendored request signature profile verifies). Everything about it is for tests only."""
  __test__ = False

  def __init__(self, seed_text: str, hardware_private_key: Any):
    self.canonical_identifier = publisher_test_support.make_canonical_identifier_text_from_a_seed_text(seed_text)
    self.proof_of_possession_private_key = hardware_private_key
    self.confirmation_jwk = encode_a_hardware_public_key_as_a_json_web_key(read_the_library_public_key_of_a_test_private_key(hardware_private_key))

  def sign_signature_base(self, signature_base_octets: bytes) -> bytes:
    if isinstance(self.proof_of_possession_private_key, rsa.RSAPrivateKey):
      return self.proof_of_possession_private_key.sign(signature_base_octets, padding.PKCS1v15(), hashes.SHA256())
    return publisher_test_support.sign_text_with_an_es256_private_key_returning_raw_r_and_s(self.proof_of_possession_private_key, signature_base_octets)


# ------------------------------------------------------------------------------------------------- the same cases in both languages (creation and verification)
# A CASE is plain JSON data, so that the very same case is run by the Python library here and by the JavaScript library in the driver, and the two outcomes can be compared.

ORIGIN_OF_THE_RELYING_PARTY = "https://shop.example"
NICKNAME_PERIOD_TEXT = "2026-12"
MAXIMUM_ROOT_AGE_IN_SECONDS_OF_THE_GATES = 86400
SIGNED_MESSAGE_PREFIX_TYPED_IN_THE_GATE_HELPERS = b"airs-zkpr-v1/level-b-challenge"


def compute_the_digest_of_the_signed_message_of_a_challenge_the_helpers_own_way(challenge_wire_text: str) -> bytes:
  """Written here from the specification text (prefix, one zero octet, the challenge as 32 octets big-endian, SHA-256); used to check what the library hands to the signer."""
  return hashlib.sha256(SIGNED_MESSAGE_PREFIX_TYPED_IN_THE_GATE_HELPERS + b"\x00" + int(challenge_wire_text, 16).to_bytes(32, "big")).digest()


def make_the_base_options_of_a_creation_case(world: LevelBTestWorld, member_position: int, challenge: str, engine: str = "must_never_be_called",
                                             signature_form: str = "ieee_p1363") -> Dict[str, Any]:
  return {
    "secret_scalar_decimal_text": str(world.secrets_by_position[member_position]),
    "hardware_public_key": {"mode": "json_web_key", "json_web_key": world.hardware_public_json_web_keys_by_position[member_position]},
    "signer": {"behavior": "sign_the_digest", "signing_member_position": member_position, "signature_form": signature_form},
    "published_list_text": world.published_list_text, "signed_root_record": world.signed_root_record,
    "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal], "relying_party_origin": ORIGIN_OF_THE_RELYING_PARTY, "nickname_period": NICKNAME_PERIOD_TEXT,
    "challenge": challenge, "minimum_list_size": SMALL_MINIMUM_LIST_SIZE_FOR_THE_SMALL_WORLD, "maximum_root_age_in_seconds": MAXIMUM_ROOT_AGE_IN_SECONDS_OF_THE_GATES,
    "now_unix_seconds": WORLD_CLOCK_UNIX_SECONDS, "engine": engine}


def make_the_base_options_of_a_verification_case(expected_challenge: str) -> Dict[str, Any]:
  return {
    "relying_party_origin": ORIGIN_OF_THE_RELYING_PARTY, "nickname_period": NICKNAME_PERIOD_TEXT, "expected_challenge": expected_challenge,
    "minimum_list_size": SMALL_MINIMUM_LIST_SIZE_FOR_THE_SMALL_WORLD, "maximum_root_age_in_seconds": MAXIMUM_ROOT_AGE_IN_SECONDS_OF_THE_GATES, "now_unix_seconds": WORLD_CLOCK_UNIX_SECONDS}


def add_the_private_json_web_keys_to_the_signer_specifications_for_the_javascript_driver(world: LevelBTestWorld, cases: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
  """The JavaScript driver builds its signer with Node's own crypto from a private JSON Web Key; the Python side builds its signer from the same key description."""
  prepared_cases = []
  for one_case in cases:
    prepared_case = json.loads(json.dumps(one_case))
    signer_specification = prepared_case["options"].get("signer")
    if signer_specification is not None and "signing_member_position" in signer_specification:
      signer_specification["private_json_web_key"] = describe_a_test_private_key_as_a_private_json_web_key(
        load_a_test_private_key_from_its_description(world.private_key_descriptions_of_the_first_members[signer_specification["signing_member_position"]]))
    prepared_cases.append(prepared_case)
  return prepared_cases


def build_the_python_stand_in_signer_of_one_case(world: LevelBTestWorld, signer_specification: Dict[str, Any], challenge_wire_text: str, signer_record: Dict[str, Any]) -> Callable[[bytes], Any]:
  """The Python twin of the signer of the JavaScript driver: the same behaviors, the same record (how often it was called and with which digests)."""
  signing_key = load_a_test_private_key_from_its_description(world.private_key_descriptions_of_the_first_members[signer_specification["signing_member_position"]])
  signs_a_digest = make_a_software_stand_in_for_a_hardware_signer_that_signs_a_digest(signing_key, signer_specification.get("signature_form", "ieee_p1363"))
  behavior = signer_specification["behavior"]

  def the_stand_in_signer(digest_octets: bytes) -> Any:
    signer_record["call_count"] += 1
    signer_record["digests_received_hexadecimal"].append(bytes(digest_octets).hex())
    signature_to_return = work_out_the_signature_to_return(digest_octets)
    if isinstance(signature_to_return, (bytes, bytearray)):
      # kept so that a gate can scan every output for the signature that this signer made (ECDSA signatures are not reproducible, so the gate cannot recompute them)
      signer_record["signatures_returned_hexadecimal"].append(bytes(signature_to_return).hex())
    return signature_to_return

  def work_out_the_signature_to_return(digest_octets: bytes) -> Any:
    if behavior == "throw_an_error":
      raise RuntimeError(signer_specification["error_message_text"])
    if behavior == "return_octets":
      return bytes.fromhex(signer_specification["octets_hexadecimal"])
    if behavior == "return_a_text":
      return "not octets"
    if behavior == "sign_the_digest_of_another_message":
      return signs_a_digest(hashlib.sha256(signer_specification["other_message_text"].encode("utf-8")).digest())
    if bytes(digest_octets) != compute_the_digest_of_the_signed_message_of_a_challenge_the_helpers_own_way(challenge_wire_text):
      raise RuntimeError("the digest that the signer was given is not the SHA-256 of the signed message of the challenge")
    if behavior == "sign_with_rsa_pss":
      return signing_key.sign(bytes(digest_octets), padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), utils.Prehashed(hashes.SHA256()))
    if behavior == "sign_the_digest_and_return_a_bytearray":
      return bytearray(signs_a_digest(bytes(digest_octets)))
    if behavior == "sign_the_digest":
      return signs_a_digest(bytes(digest_octets))
    raise ValueError(f"unknown signer behavior {behavior!r}")
  return the_stand_in_signer


def describe_an_exception_as_the_outcome_of_a_case(case_name: str, problem: BaseException, signer_record: Dict[str, Any]) -> Dict[str, Any]:
  return {"name": case_name, "ok": False, "error_name": type(problem).__name__, "reason_code": getattr(problem, "reason_code", None), "message": str(problem)[:400],
          "signer_call_count": signer_record["call_count"], "digests_received_hexadecimal": list(signer_record["digests_received_hexadecimal"]),
          "signatures_returned_hexadecimal": list(signer_record["signatures_returned_hexadecimal"])}


def run_creation_cases_in_python(world: LevelBTestWorld, cases: List[Dict[str, Any]], engine_to_use_for_real_proofs: Any = None) -> List[Dict[str, Any]]:
  import airs_zero_knowledge_privacy_recipes as library_package
  from airs_zero_knowledge_privacy_recipes.core.hardware_key_arithmetic_for_level_b import read_a_hardware_public_key_from_a_json_web_key_or_refuse
  outcomes = []
  for one_case in cases:
    options = one_case["options"]
    signer_record: Dict[str, Any] = {"call_count": 0, "digests_received_hexadecimal": [], "signatures_returned_hexadecimal": []}
    try:
      started = time.time()
      key_specification = options["hardware_public_key"]
      if key_specification["mode"] == "none":
        hardware_public_key: Any = None
      elif key_specification["mode"] == "plain_object":
        hardware_public_key = {"key_type_name": one_case["hardware_key_type_name"]}
      else:
        hardware_public_key = read_a_hardware_public_key_from_a_json_web_key_or_refuse(key_specification["json_web_key"], key_specification.get("key_type_name", one_case["hardware_key_type_name"]))
      hardware_signer: Any = "this text is not a function" if options.get("signer_is_not_a_function") is True else build_the_python_stand_in_signer_of_one_case(
        world, options["signer"], options["challenge"], signer_record)
      engine = choose_the_python_engine_of_one_case(options, engine_to_use_for_real_proofs)
      presentation = library_package.create_scoped_nickname_with_hardware_key_presentation(
        hardware_key_type_name=one_case["hardware_key_type_name"], secret_scalar=int(options["secret_scalar_decimal_text"]), hardware_public_key=hardware_public_key,
        hardware_signer=hardware_signer, published_list_text=options["published_list_text"], signed_root_record=options["signed_root_record"],
        trusted_publisher_public_keys_hexadecimal=options["trusted_publisher_public_keys_hexadecimal"], relying_party_origin=options["relying_party_origin"],
        nickname_period=options["nickname_period"], challenge=options["challenge"], minimum_list_size=options["minimum_list_size"],
        maximum_root_age_in_seconds=options["maximum_root_age_in_seconds"], now_unix_seconds=options["now_unix_seconds"], groth16_proof_generation_engine=engine)
      outcomes.append({"name": one_case["name"], "ok": True, "presentation": presentation, "seconds": time.time() - started, "signer_call_count": signer_record["call_count"],
                       "digests_received_hexadecimal": list(signer_record["digests_received_hexadecimal"]),
                       "signatures_returned_hexadecimal": list(signer_record["signatures_returned_hexadecimal"])})
    except Exception as problem:
      outcomes.append(describe_an_exception_as_the_outcome_of_a_case(one_case["name"], problem, signer_record))
  return outcomes


def run_creation_cases_in_javascript(world: LevelBTestWorld, cases: List[Dict[str, Any]], label: str, node_heap_megabytes: int = 8000, wall_clock_timeout_seconds: float = 3600.0) -> List[Dict[str, Any]]:
  request = {"command": "create_presentations", "cases": add_the_private_json_web_keys_to_the_signer_specifications_for_the_javascript_driver(world, cases)}
  return run_the_javascript_level_b_driver(request, label, node_heap_megabytes, wall_clock_timeout_seconds)["outcomes"]


def run_verification_cases_in_python(trusted_publisher_public_key_hexadecimal: str, hardware_key_type_name_of_the_verifier: str, cases: List[Dict[str, Any]],
                                     trusted_signed_list_root_records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
  import airs_zero_knowledge_privacy_recipes as library_package
  from airs_zero_knowledge_privacy_recipes.core.signed_root_records import trust_signed_list_roots
  from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory
  named_registries: Dict[str, Any] = {}
  outcomes = []
  for one_case in cases:
    options = one_case["options"]
    try:
      if "registry_name" in options:
        registry = named_registries.setdefault(options["registry_name"], SingleUseChallengeRegistryHeldInProcessMemory())
      else:
        registry = SingleUseChallengeRegistryHeldInProcessMemory()
      records = options.get("trusted_signed_list_root_records", trusted_signed_list_root_records)
      roots = records if options.get("roots_are_records_that_were_not_made_by_trust_signed_list_roots") is True else trust_signed_list_roots(records, [trusted_publisher_public_key_hexadecimal])
      arguments_common_to_both_verifiers = dict(
        presentation=one_case["presentation"], relying_party_origin=options["relying_party_origin"], nickname_period=options["nickname_period"],
        expected_challenge=options["expected_challenge"], trusted_signed_list_roots=roots, maximum_root_age_in_seconds=options["maximum_root_age_in_seconds"],
        minimum_list_size=options["minimum_list_size"], challenge_registry=registry, now_unix_seconds=options["now_unix_seconds"])
      if one_case.get("verifier_kind") == "plain_r1":
        # the verifier of the ORDINARY recipe R1, to which a Level B presentation is shown (it must say presentation_wrong_recipe)
        result = library_package.verify_scoped_nickname_presentation(**arguments_common_to_both_verifiers)
      else:
        result = library_package.verify_scoped_nickname_with_hardware_key_presentation(
          hardware_key_type_name=one_case.get("hardware_key_type_name", hardware_key_type_name_of_the_verifier), **arguments_common_to_both_verifiers)
      outcomes.append({"name": one_case["name"], "ok": True, "result": {"is_valid": result.is_valid, "reason_for_rejection": result.reason_for_rejection, "nickname": result.nickname}})
    except Exception as problem:
      outcomes.append({"name": one_case["name"], "ok": False, "error_name": type(problem).__name__, "message": str(problem)[:400]})
  return outcomes


def run_verification_cases_in_javascript(trusted_publisher_public_key_hexadecimal: str, hardware_key_type_name_of_the_verifier: str, cases: List[Dict[str, Any]],
                                         trusted_signed_list_root_records: List[Dict[str, Any]], label: str) -> List[Dict[str, Any]]:
  request = {"command": "verify_presentations", "trusted_signed_list_root_records": trusted_signed_list_root_records,
             "trusted_publisher_public_keys_hexadecimal": [trusted_publisher_public_key_hexadecimal],
             "cases": [dict(one_case, hardware_key_type_name=one_case.get("hardware_key_type_name", hardware_key_type_name_of_the_verifier)) for one_case in cases]}
  return run_the_javascript_level_b_driver(request, label)["outcomes"]
