"""Development tool (NOT released): runs the same batch of operations through the PYTHON library and through the JAVASCRIPT library, so that gates can
compare the two case by case (H0.4, C1.1 .. C1.6, later C2.x).

  python_side_result = run_batch_on_the_python_library(command, request_fields)
  javascript_side_result = run_batch_on_the_javascript_library(command, request_fields)

Both return a list with one entry per operation, each entry {"ok": True, "value": ...} or {"ok": False, "error_kind": "<exception class name>"}
(the dispatcher for the JavaScript side is tools/node_command_runner_for_the_javascript_library_core.mjs; the two dispatchers have the same commands).
Large integers travel as decimal strings, octet strings as lowercase hexadecimal. The functions called are the PUBLIC functions of each library; this
file contains no cryptography of its own. `compare_outcome_lists` reports every position at which the two sides disagree about accepting or about the value.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

from guarded_long_run import run_command_under_guardrails  # noqa: E402
import airs_zero_knowledge_privacy_recipes as library  # noqa: E402
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core import (  # noqa: E402
  baby_jubjub_embedded_curve_arithmetic as curve, bn254_field_and_baby_jubjub_constants as constants, hash_uses_with_domain_separation_labels as hash_uses,
  poseidon_hash_over_bn254_scalar_field as poseidon, poseidon_merkle_tree_with_fixed_depth as merkle, protocol_conventions_and_encodings as encodings,
  signed_root_records as signed_roots, specification_files_locator as specification_locator,
  speed_limit_seen_ticket_registries_of_the_relying_party as seen_ticket_registries, speed_limit_tickets_and_the_tripwire as tripwire)

JAVASCRIPT_RUNNER_PATH = PROJECT_ROOT / "tools" / "node_command_runner_for_the_javascript_library_core.mjs"
NODE_EXECUTABLE = "node"


_CANONICAL_DECIMAL_INTEGER_TEXT_PATTERN = re.compile(r"(0|-?[1-9][0-9]*)\Z")


def parse_decimal_integer_text(text: Any) -> int:
  """The only way an integer enters the dispatchers: a canonical decimal text, the same rule as in the JavaScript runner (Python's int() alone would accept
  underscores, a plus sign, spaces and leading zeros)."""
  if not isinstance(text, str) or _CANONICAL_DECIMAL_INTEGER_TEXT_PATTERN.match(text) is None:
    raise ValueError("not a canonical decimal integer text")
  return int(text)


def attempt_and_describe_the_outcome(operation_function: Callable[[], Any]) -> Dict[str, Any]:
  try:
    return {"ok": True, "value": operation_function()}
  except Exception as problem:  # noqa: BLE001 -- a refusal of any kind is an outcome to compare; the gates also count refusals of inputs that must be accepted
    return {"ok": False, "error_kind": type(problem).__name__}


def _point_texts(point) -> List[str]:
  return [str(point[0]), str(point[1])]


def _point_from_texts(texts) -> tuple:
  return (parse_decimal_integer_text(texts[0]), parse_decimal_integer_text(texts[1]))


def _octets(hexadecimal_text: str) -> bytes:
  return bytes.fromhex(hexadecimal_text)


def _python_derived_specification_values() -> Dict[str, Any]:
  specification_directory = specification_locator.find_specification_directory()
  sha256_by_name = {}
  for file_path in sorted(Path(specification_directory).glob("*.json")):
    sha256_by_name[file_path.name] = hashlib.sha256(specification_locator.read_specification_file_octets(file_path.name)).hexdigest()
  return {
    "specification_file_sha256_by_name": sha256_by_name,
    "label_field_elements_by_name": {name: str(value) for name, value in hash_uses.LABEL_FIELD_ELEMENTS_BY_NAME.items()},
    "constants": {
      "bn254_scalar_field_prime": str(constants.BN254_SCALAR_FIELD_PRIME), "baby_jubjub_a": str(constants.BABY_JUBJUB_COEFFICIENT_A),
      "baby_jubjub_d": str(constants.BABY_JUBJUB_COEFFICIENT_D), "baby_jubjub_full_group_order": str(constants.BABY_JUBJUB_FULL_GROUP_ORDER),
      "baby_jubjub_prime_subgroup_order_l": str(constants.BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L), "baby_jubjub_cofactor": str(constants.BABY_JUBJUB_COFACTOR),
      "baby_jubjub_base8": _point_texts(constants.BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP)},
    "protocol_identifier": encodings.PROTOCOL_IDENTIFIER}


def _python_poseidon_batch(request: Dict[str, Any]) -> List[Dict[str, Any]]:
  return [attempt_and_describe_the_outcome(lambda vector=vector: str(poseidon.poseidon_hash_of_field_elements([parse_decimal_integer_text(text) for text in vector]))) for vector in request["vectors"]]


def _python_baby_jubjub_batch(request: Dict[str, Any]) -> List[Dict[str, Any]]:
  def run_one(operation: Dict[str, Any]) -> Any:
    kind = operation["op"]
    if kind == "derive_public_key":
      return _point_texts(curve.derive_public_key_point_from_canonical_secret_scalar(parse_decimal_integer_text(operation["secret"])))
    if kind == "multiply_unreduced":
      return _point_texts(curve.multiply_baby_jubjub_point_by_unreduced_scalar(_point_from_texts(operation["point"]), parse_decimal_integer_text(operation["scalar"])))
    if kind == "add":
      return _point_texts(curve.add_two_baby_jubjub_points(_point_from_texts(operation["first"]), _point_from_texts(operation["second"])))
    if kind == "is_on_curve":
      return bool(curve.is_point_on_baby_jubjub_curve(_point_from_texts(operation["point"])))
    raise ValueError(f"unknown operation {kind}")
  return [attempt_and_describe_the_outcome(lambda operation=operation: run_one(operation)) for operation in request["operations"]]


def _python_hash_use_batch(request: Dict[str, Any]) -> List[Dict[str, Any]]:
  def run_one(operation: Dict[str, Any]) -> Any:
    kind = operation["op"]
    if kind == "list_entry":
      return str(hash_uses.compute_list_entry_from_public_key_point(curve.derive_public_key_point_from_canonical_secret_scalar(parse_decimal_integer_text(operation["secret"]))))
    if kind == "scoped_nickname":
      return str(hash_uses.compute_scoped_nickname(parse_decimal_integer_text(operation["scope"]), parse_decimal_integer_text(operation["secret"])))
    if kind == "interaction_ticket":
      return str(hash_uses.compute_interaction_ticket(parse_decimal_integer_text(operation["scope"]), parse_decimal_integer_text(operation["secret"]), parse_decimal_integer_text(operation["challenge"])))
    if kind == "mark_leaf":
      return str(hash_uses.compute_reputation_mark_leaf(
        parse_decimal_integer_text(operation["scope"]), parse_decimal_integer_text(operation["challenge"]), parse_decimal_integer_text(operation["ticket"]), parse_decimal_integer_text(operation["issuer"]), parse_decimal_integer_text(operation["weight"])))
    if kind == "tree_node":
      return str(hash_uses.compute_merkle_tree_node_from_children(parse_decimal_integer_text(operation["left"]), parse_decimal_integer_text(operation["right"])))
    if kind == "label_to_field":
      return str(hash_uses.convert_label_text_to_field_element(operation["text"]))
    raise ValueError(f"unknown operation {kind}")
  return [attempt_and_describe_the_outcome(lambda operation=operation: run_one(operation)) for operation in request["operations"]]


def _python_merkle_tree_batch(request: Dict[str, Any]) -> List[Dict[str, Any]]:
  def run_one(tree_case: Dict[str, Any]) -> Any:
    tree = merkle.PoseidonMerkleTreeWithFixedDepth(tree_case["depth"], [parse_decimal_integer_text(text) for text in tree_case["leaves"]])
    probes = []
    for leaf_index in tree_case["probe_indices"]:
      authentication_path = tree.authentication_path_for_leaf_index(leaf_index)
      recomputed_root = merkle.compute_merkle_root_from_leaf_and_authentication_path(tree.stored_levels_from_leaf_level_upwards[0][leaf_index], authentication_path)
      probes.append({
        "leaf_index": leaf_index, "sibling_hashes": [str(value) for value in authentication_path.sibling_hashes_from_leaf_level_upwards],
        "index_bits": list(authentication_path.leaf_index_bits_from_leaf_level_upwards), "recomputed_root": str(recomputed_root)})
    return {"root": str(tree.root), "probes": probes}
  return [attempt_and_describe_the_outcome(lambda tree_case=tree_case: run_one(tree_case)) for tree_case in request["cases"]]


def _python_merkle_path_check_batch(request: Dict[str, Any]) -> List[Dict[str, Any]]:
  def run_one(path_case: Dict[str, Any]) -> Any:
    path = merkle.MerkleAuthenticationPath([parse_decimal_integer_text(text) for text in path_case["sibling_hashes"]], list(path_case["index_bits"]))
    return str(merkle.compute_merkle_root_from_leaf_and_authentication_path(parse_decimal_integer_text(path_case["leaf"]), path))
  return [attempt_and_describe_the_outcome(lambda path_case=path_case: run_one(path_case)) for path_case in request["cases"]]


def _python_encoding_batch(request: Dict[str, Any]) -> List[Dict[str, Any]]:
  def run_one(operation: Dict[str, Any]) -> Any:
    kind = operation["op"]
    if kind == "string_to_field":
      return str(encodings.convert_text_to_field_element_by_purpose(operation["purpose"], operation["text"]))
    if kind == "canonicalize_origin":
      return encodings.canonicalize_origin_text(operation["text"])
    if kind == "scope_string":
      return encodings.build_scope_string_from_origin_and_period_text(operation["origin"], operation["period"])
    if kind == "scope_field":
      return str(encodings.convert_origin_and_period_text_to_scope_field_element(operation["origin"], operation["period"]))
    if kind == "decode_field_wire":
      return str(encodings.decode_field_element_from_wire_text(operation["text"]))
    if kind == "encode_field_wire":
      return encodings.encode_field_element_as_wire_text(parse_decimal_integer_text(operation["value"]))
    if kind == "decode_challenge":
      return str(encodings.decode_challenge_from_wire_text(operation["text"]))
    if kind == "split_scope":
      return list(encodings.split_scope_string_into_prefix_origin_and_period(operation["text"]))
    raise ValueError(f"unknown operation {kind}")
  return [attempt_and_describe_the_outcome(lambda operation=operation: run_one(operation)) for operation in request["operations"]]


def _python_signed_root_batch(request: Dict[str, Any]) -> List[Dict[str, Any]]:
  def run_one(operation: Dict[str, Any]) -> Any:
    kind = operation["op"]
    if kind == "derive_public_key":
      return signed_roots.derive_public_key_hexadecimal_from_signing_seed_hexadecimal(operation["seed_hex"])
    if kind == "create":
      return signed_roots.create_signed_root_record(
        operation["seed_hex"], operation["list_name"], operation["list_version"], operation["entry_count"], operation["issued_at"], operation["tree_depth"],
        parse_decimal_integer_text(operation["root"]))
    if kind == "signed_text":
      return signed_roots.compute_signed_text_octets_of_root_record_fields(operation["record"]).hex()
    if kind == "verify":
      signed_roots.verify_signed_root_record_against_trusted_publisher_keys(operation["record"], operation["trusted_keys"])
      return True
    if kind == "trust_one":
      trusted = signed_roots.trust_signed_list_root(operation["record"], operation["trusted_keys"])
      return {
        "list_name": trusted.list_name, "list_version": trusted.list_version, "entry_count": trusted.entry_count, "issued_at": trusted.issued_at,
        "tree_depth": trusted.tree_depth, "root": str(trusted.root), "publisher_public_key_hexadecimal": trusted.publisher_public_key_hexadecimal}
    if kind == "trust_many":
      return len(signed_roots.trust_signed_list_roots(operation["records"], operation["trusted_keys"]))
    if kind == "forge_trusted_root_without_the_trust_step":
      # Must raise TypeError: a TrustedSignedListRoot can be made only by the trust step. (Python cannot hide the module-private token from code that
      # goes looking for it; this guard stops accidental construction, which is the realistic risk.)
      for wrong_token in (None, "token", object()):
        try:
          signed_roots.TrustedSignedListRoot(wrong_token, "list", 1, 1, 1, 20, 1, "00")
        except TypeError:
          continue
        return "a forged trusted root was constructed"
      return "every forgery attempt was refused"
    if kind == "change_a_field_of_a_trusted_root":
      trusted = signed_roots.trust_signed_list_root(operation["record"], operation["trusted_keys"])
      outcomes = []
      for attempted_change in (lambda: setattr(trusted, "root", 5), lambda: delattr(trusted, "root"), lambda: setattr(trusted, "extra", 1)):
        try:
          attempted_change()
          outcomes.append("changed")
        except (AttributeError, TypeError):
          outcomes.append("refused")
      return {"outcomes": outcomes, "root_after_the_attempts": str(trusted.root), "is_frozen": True}
    raise ValueError(f"unknown operation {kind}")
  return [attempt_and_describe_the_outcome(lambda operation=operation: run_one(operation)) for operation in request["operations"]]


def _python_rotating_tag_batch(request: Dict[str, Any]) -> List[Dict[str, Any]]:
  rotating_tags_module = load_recipe_module("r6-rotating-presence-tags", "rotating_presence_tags")

  def run_one(operation: Dict[str, Any]) -> Any:
    kind = operation["op"]
    if kind == "tag":
      return library.derive_rotating_presence_tag_hexadecimal(_octets(operation["key_hex"]), parse_decimal_integer_text(operation["period"]))
    if kind == "recognize":
      matching_period = library.recognize_rotating_presence_tag_and_return_matching_period(
        operation["observed_tag"], _octets(operation["key_hex"]), parse_decimal_integer_text(operation["current_period"]),
        operation.get("periods_before", 1), operation.get("periods_after", 1))
      return None if matching_period is None else str(matching_period)
    if kind == "hmac_sha256":
      return rotating_tags_module.compute_hmac_sha256_octets(_octets(operation["key_hex"]), _octets(operation["message_hex"])).hex()
    raise ValueError(f"unknown operation {kind}")
  return [attempt_and_describe_the_outcome(lambda operation=operation: run_one(operation)) for operation in request["operations"]]


def _python_bound_fact_batch(request: Dict[str, Any]) -> List[Dict[str, Any]]:
  def run_one(operation: Dict[str, Any]) -> Any:
    kind = operation["op"]
    if kind == "binding":
      return library.compute_bound_fact_binding_hexadecimal(parse_decimal_integer_text(operation["challenge"]), parse_decimal_integer_text(operation["nickname"]))
    if kind == "check":
      return library.is_bound_fact_binding_correct_for_challenge_and_nickname(operation["binding"], parse_decimal_integer_text(operation["challenge"]), parse_decimal_integer_text(operation["nickname"]))
    raise ValueError(f"unknown operation {kind}")
  return [attempt_and_describe_the_outcome(lambda operation=operation: run_one(operation)) for operation in request["operations"]]


def _python_speed_limit_arithmetic_batch(request: Dict[str, Any]) -> List[Dict[str, Any]]:
  """R4: the hash uses, the conventions outside the circuit, the tripwire arithmetic and the seen-ticket registry's decisions. Field elements travel as decimal texts; the speed limit
  and the ticket place travel as JSON numbers (so that the type checks of both libraries are compared too)."""
  def run_one(operation: Dict[str, Any]) -> Any:
    kind = operation["op"]
    if kind == "rate_entry":
      return str(hash_uses.compute_speed_limit_list_entry_from_enrollment_commitment_and_limit(parse_decimal_integer_text(operation["commitment"]), parse_decimal_integer_text(operation["limit"])))
    if kind == "rate_epoch":
      return str(hash_uses.compute_speed_limit_epoch_from_scope_and_period(parse_decimal_integer_text(operation["scope"]), parse_decimal_integer_text(operation["period"])))
    if kind == "rate_x":
      return str(hash_uses.compute_speed_limit_line_point_from_challenge_and_request(parse_decimal_integer_text(operation["challenge"]), parse_decimal_integer_text(operation["request"])))
    if kind == "rate_key":
      return str(hash_uses.compute_speed_limit_agent_key_for_one_epoch(parse_decimal_integer_text(operation["secret"]), parse_decimal_integer_text(operation["epoch"])))
    if kind == "rate_slope":
      return str(hash_uses.compute_speed_limit_slope_of_one_ticket(parse_decimal_integer_text(operation["key"]), parse_decimal_integer_text(operation["place"])))
    if kind == "rate_ticket":
      return str(hash_uses.compute_speed_limit_ticket_from_slope(parse_decimal_integer_text(operation["slope"])))
    if kind == "rate_line_value":
      return str(hash_uses.compute_speed_limit_line_value(parse_decimal_integer_text(operation["key"]), parse_decimal_integer_text(operation["slope"]), parse_decimal_integer_text(operation["x"])))
    if kind == "epoch_from_texts":
      epoch = tripwire.derive_speed_limit_epoch_from_origin_and_period_text(operation["origin"], operation["period"])
      return [epoch.scope_text, str(epoch.scope_field_element), str(epoch.period_field_element), str(epoch.epoch_field_element)]
    if kind == "line_point_from_texts":
      return str(tripwire.derive_speed_limit_line_point_from_challenge_and_request_text(parse_decimal_integer_text(operation["challenge"]), operation["request_text"]))
    if kind == "ticket_and_line_value":
      ticket, line_value = tripwire.compute_speed_limit_ticket_and_line_value_of_one_use(
        parse_decimal_integer_text(operation["secret"]), parse_decimal_integer_text(operation["epoch"]), operation["place"], parse_decimal_integer_text(operation["x"]))
      return [str(ticket), str(line_value)]
    if kind == "book_identity":
      return str(tripwire.compute_the_book_identity_of_an_agent_for_one_epoch(parse_decimal_integer_text(operation["secret"]), parse_decimal_integer_text(operation["epoch"])))
    if kind == "recover_key":
      recovered = tripwire.recover_the_agent_key_from_two_points_of_one_ticket(
        parse_decimal_integer_text(operation["ticket"]), tuple(parse_decimal_integer_text(text) for text in operation["first_point"]),
        tuple(parse_decimal_integer_text(text) for text in operation["second_point"]))
      return [str(recovered.agent_key), str(recovered.slope_of_the_ticket)]
    if kind == "is_key_of_presentation":
      return bool(tripwire.presentation_was_made_with_this_recovered_agent_key(
        parse_decimal_integer_text(operation["key"]), parse_decimal_integer_text(operation["ticket"]), parse_decimal_integer_text(operation["x"]), parse_decimal_integer_text(operation["y"])))
    if kind == "valid_limit":
      return tripwire.raise_unless_valid_speed_limit(operation["value"])
    if kind == "valid_place":
      return tripwire.raise_unless_valid_ticket_place(operation["value"])
    if kind == "registry_sequence":
      # a fresh in-memory registry; every use is recorded in order; returns each outcome and, at the end, the recovered keys of every epoch that was used
      registry = seen_ticket_registries.SeenTicketRegistryHeldInProcessMemory()
      outcomes = []
      for use in operation["uses"]:
        outcome = registry.record_the_use_of_a_ticket_in_one_atomic_step(*[parse_decimal_integer_text(text) for text in use])
        outcomes.append([outcome.outcome_name, None if outcome.recovered_agent_key is None else str(outcome.recovered_agent_key)])
      epochs = sorted({parse_decimal_integer_text(use[0]) for use in operation["uses"]})
      result = {"outcomes": outcomes, "recovered_keys_by_epoch": {str(epoch): [str(key) for key in registry.list_the_recovered_agent_keys_of_one_epoch(epoch)] for epoch in epochs},
                "number_of_tickets_remembered": registry.number_of_tickets_currently_remembered(),
                "exported_records": registry.export_every_record_for_comparison_with_another_registry()}
      if "import_after_the_uses" in operation:
        # the records that ANOTHER registry (possibly of the other language) exported are imported now; the import reports the keys that were new to this registry
        newly_recovered = registry.import_the_records_of_another_registry_and_return_the_newly_recovered_keys(operation["import_after_the_uses"])
        result["newly_recovered_keys_by_the_import"] = [[str(epoch), str(key)] for epoch, key in newly_recovered]
        result["exported_records_after_the_import"] = registry.export_every_record_for_comparison_with_another_registry()
      return result
    raise ValueError(f"unknown operation {kind}")
  return [attempt_and_describe_the_outcome(lambda operation=operation: run_one(operation)) for operation in request["operations"]]


def _python_fresh_challenges(request: Dict[str, Any]) -> List[str]:
  return [str(encodings.generate_fresh_random_challenge_field_element()) for _ in range(request["count"])]


def _python_level_b_batch(request: Dict[str, Any]) -> List[Dict[str, Any]]:
  """Level B (the hardware key): the operations of core/hardware_key_arithmetic_for_level_b.py. A key travels as {"key_type": "p256", "x": dec, "y": dec} or
  {"key_type": "rsa_2048", "modulus": dec} and is built WITHOUT validation (so that the verification functions can be asked about invalid keys); a refusal of a
  reader is returned as the VALUE {"refused_with_reason": <code>} so that the reason code is compared too."""
  from airs_zero_knowledge_privacy_recipes.core import hardware_key_arithmetic_for_level_b as level_b

  def key_from_description(description: Dict[str, Any]):
    if description["key_type"] == level_b.NAME_OF_THE_P256_HARDWARE_KEY_TYPE:
      return level_b.HardwarePublicKeyForLevelB(description["key_type"], parse_decimal_integer_text(description["x"]), parse_decimal_integer_text(description["y"]), 0)
    return level_b.HardwarePublicKeyForLevelB(description["key_type"], 0, 0, parse_decimal_integer_text(description["modulus"]))

  def describe_key(key) -> Dict[str, Any]:
    return {"key_type": key.key_type_name, "x": str(key.p256_public_point_x), "y": str(key.p256_public_point_y), "modulus": str(key.rsa_modulus)}

  def run_one(operation: Dict[str, Any]) -> Any:
    kind = operation["op"]
    if kind == "split_limbs":
      return [str(limb) for limb in level_b.split_integer_into_little_endian_limbs(parse_decimal_integer_text(operation["value"]), operation["bits_per_limb"], operation["number_of_limbs"])]
    if kind == "signed_message":
      return level_b.compute_the_level_b_signed_message_octets(parse_decimal_integer_text(operation["challenge"])).hex()
    if kind == "digest":
      return level_b.compute_the_level_b_challenge_digest_octets(parse_decimal_integer_text(operation["challenge"])).hex()
    if kind == "digest_limbs":
      return [str(limb) for limb in level_b.compute_the_six_challenge_digest_limbs(parse_decimal_integer_text(operation["challenge"]))]
    if kind == "p256_point_valid":
      return level_b.is_a_valid_p256_public_key_point(parse_decimal_integer_text(operation["x"]), parse_decimal_integer_text(operation["y"]))
    if kind == "rsa_key_valid":
      return level_b.is_a_valid_rsa_2048_public_key(parse_decimal_integer_text(operation["modulus"]), parse_decimal_integer_text(operation["exponent"]))
    if kind == "p256_key_hash":
      return str(level_b.compute_the_p256_hardware_key_hash(parse_decimal_integer_text(operation["x"]), parse_decimal_integer_text(operation["y"])))
    if kind == "rsa_key_hash":
      return str(level_b.compute_the_rsa_2048_hardware_key_hash(parse_decimal_integer_text(operation["modulus"])))
    if kind == "key_hash_of_a_key":
      return str(level_b.compute_the_hardware_key_hash_of_a_key(key_from_description(operation["key"])))
    if kind == "leaf":
      return str(level_b.compute_the_hardware_bound_list_leaf(parse_decimal_integer_text(operation["entry"]), parse_decimal_integer_text(operation["key_hash"])))
    if kind == "p256_verify":
      return level_b.verify_a_p256_ecdsa_signature_over_a_digest(
        parse_decimal_integer_text(operation["x"]), parse_decimal_integer_text(operation["y"]), _octets(operation["digest_hex"]),
        parse_decimal_integer_text(operation["r"]), parse_decimal_integer_text(operation["s"]))
    if kind == "rsa_verify":
      return level_b.verify_an_rsassa_pkcs1_v1_5_sha256_signature_over_a_digest(
        parse_decimal_integer_text(operation["modulus"]), _octets(operation["digest_hex"]), parse_decimal_integer_text(operation["signature"]))
    if kind == "read_json_web_key":
      try:
        return describe_key(level_b.read_a_hardware_public_key_from_a_json_web_key_or_refuse(operation["jwk"], operation["key_type"]))
      except level_b.HardwareKeyRefused as refusal:
        return {"refused_with_reason": refusal.reason_code}
    if kind == "encode_json_web_key":
      return level_b.encode_a_hardware_public_key_as_a_json_web_key(key_from_description(operation["key"]))
    if kind == "read_ecdsa_signature":
      try:
        signature_r, signature_s = level_b.read_an_ecdsa_p256_signature_from_octets_or_refuse(_octets(operation["signature_hex"]))
        return {"r": str(signature_r), "s": str(signature_s)}
      except level_b.HardwareKeyRefused as refusal:
        return {"refused_with_reason": refusal.reason_code}
    if kind == "read_rsa_signature":
      try:
        return str(level_b.read_an_rsa_2048_signature_from_octets_or_refuse(_octets(operation["signature_hex"])))
      except level_b.HardwareKeyRefused as refusal:
        return {"refused_with_reason": refusal.reason_code}
    if kind == "verify_hardware_signature":
      return level_b.verify_a_hardware_signature_over_the_challenge_digest(key_from_description(operation["key"]), _octets(operation["digest_hex"]), _octets(operation["signature_hex"]))
    raise ValueError(f"unknown operation {kind}")
  return [attempt_and_describe_the_outcome(lambda operation=operation: run_one(operation)) for operation in request["operations"]]


_PYTHON_HANDLERS_BY_COMMAND_NAME: Dict[str, Callable[[Dict[str, Any]], Any]] = {
  "level_b_batch": _python_level_b_batch,
  "fresh_challenges": _python_fresh_challenges,
  "derived_specification_values": lambda request: _python_derived_specification_values(),
  "poseidon_batch": _python_poseidon_batch,
  "baby_jubjub_batch": _python_baby_jubjub_batch,
  "hash_use_batch": _python_hash_use_batch,
  "merkle_tree_batch": _python_merkle_tree_batch,
  "merkle_path_check_batch": _python_merkle_path_check_batch,
  "encoding_batch": _python_encoding_batch,
  "signed_root_batch": _python_signed_root_batch,
  "rotating_tag_batch": _python_rotating_tag_batch,
  "bound_fact_batch": _python_bound_fact_batch,
  "speed_limit_arithmetic_batch": _python_speed_limit_arithmetic_batch}


def run_batch_on_the_python_library(command: str, request_fields: Dict[str, Any]) -> Any:
  # The request goes through JSON text first, exactly as for the JavaScript side, so that both sides see the same value types (e.g. 3.0 stays a float).
  request = json.loads(json.dumps({"command": command, **request_fields}))
  return _PYTHON_HANDLERS_BY_COMMAND_NAME[command](request)


def run_batch_on_the_javascript_library(
    command: str, request_fields: Dict[str, Any], wall_clock_timeout_seconds: float = 600.0, extra_environment_variables: Optional[Dict[str, str]] = None) -> Any:
  request_text = json.dumps({"command": command, **request_fields})
  result = run_command_under_guardrails(
    [NODE_EXECUTABLE, str(JAVASCRIPT_RUNNER_PATH)], f"javascript_core_runner_{command}", PROJECT_ROOT, wall_clock_timeout_seconds=wall_clock_timeout_seconds,
    no_cpu_progress_stall_seconds=120.0, input_bytes_for_standard_input=request_text.encode("utf-8"), extra_environment_variables=extra_environment_variables)
  if result.exit_code_of_the_guard != 0:
    raise AssertionError(
      f"the JavaScript runner failed for {command}: guard exit {result.exit_code_of_the_guard}, command exit {result.exit_code_of_the_command}, "
      f"{result.failure_mode_name}; stderr tail: {result.read_captured_standard_error_text()[-600:]}")
  return json.loads(result.read_captured_standard_output_text())["result"]


def compare_outcome_lists(python_outcomes: List[Dict[str, Any]], javascript_outcomes: List[Dict[str, Any]], maximum_disagreements_to_describe: int = 5) -> Dict[str, Any]:
  """Positions at which the two sides differ in accepting/refusing, or in the value when both accepted."""
  if len(python_outcomes) != len(javascript_outcomes):
    raise AssertionError(f"the sides returned different numbers of outcomes: {len(python_outcomes)} vs {len(javascript_outcomes)}")
  disagreements = []
  both_accepted = both_refused = 0
  for position, (python_outcome, javascript_outcome) in enumerate(zip(python_outcomes, javascript_outcomes)):
    if python_outcome["ok"] != javascript_outcome["ok"]:
      disagreements.append({"position": position, "kind": "one side refused and the other accepted", "python": python_outcome, "javascript": javascript_outcome})
    elif python_outcome["ok"]:
      both_accepted += 1
      if python_outcome["value"] != javascript_outcome["value"]:
        disagreements.append({"position": position, "kind": "both accepted, values differ", "python": python_outcome, "javascript": javascript_outcome})
    else:
      both_refused += 1
  return {
    "total": len(python_outcomes), "both_accepted": both_accepted, "both_refused": both_refused, "disagreement_count": len(disagreements),
    "first_disagreements": disagreements[:maximum_disagreements_to_describe]}
