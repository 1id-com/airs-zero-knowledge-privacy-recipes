"""The recipes' uses of H, each with its own fixed label as the first input (draft Appendix B; spec/hash_domain_separation_labels.json)."""
from __future__ import annotations

from typing import Dict, Tuple

from .bn254_field_and_baby_jubjub_constants import BN254_SCALAR_FIELD_PRIME
from .poseidon_hash_over_bn254_scalar_field import poseidon_hash_of_field_elements, raise_unless_canonical_field_element
from .specification_files_locator import load_specification_json_file


def convert_label_text_to_field_element(label_text: str) -> int:
  encoded_octets = label_text.encode("ascii")
  if not (1 <= len(encoded_octets) <= 31):
    raise ValueError(f"label text must be 1..31 ASCII octets: {label_text!r}")
  return int.from_bytes(encoded_octets, "big")


def _load_label_field_elements_by_name() -> Dict[str, int]:
  specification = load_specification_json_file("hash_domain_separation_labels.json")
  label_field_elements_by_name = {}
  for label in specification["labels"]:
    if label["name"] in label_field_elements_by_name:
      raise AssertionError(f"specification error: duplicate label name {label['name']}")
    label_field_elements_by_name[label["name"]] = convert_label_text_to_field_element(label["label_text"])
  if len(set(label_field_elements_by_name.values())) != len(label_field_elements_by_name):
    raise AssertionError("specification error: two labels have the same value")
  return label_field_elements_by_name


LABEL_FIELD_ELEMENTS_BY_NAME = _load_label_field_elements_by_name()
LABEL_FOR_LIST_ENTRY = LABEL_FIELD_ELEMENTS_BY_NAME["list_entry"]
LABEL_FOR_TREE_NODE = LABEL_FIELD_ELEMENTS_BY_NAME["tree_node"]
LABEL_FOR_SCOPED_NICKNAME = LABEL_FIELD_ELEMENTS_BY_NAME["scoped_nickname"]
LABEL_FOR_INTERACTION_TICKET = LABEL_FIELD_ELEMENTS_BY_NAME["interaction_ticket"]
LABEL_FOR_MARK_LEAF = LABEL_FIELD_ELEMENTS_BY_NAME["mark_leaf"]
LABEL_FOR_RATE_EPOCH = LABEL_FIELD_ELEMENTS_BY_NAME["rate_epoch"]
LABEL_FOR_RATE_X = LABEL_FIELD_ELEMENTS_BY_NAME["rate_x"]
LABEL_FOR_RATE_ENTRY = LABEL_FIELD_ELEMENTS_BY_NAME["rate_entry"]
LABEL_FOR_RATE_KEY = LABEL_FIELD_ELEMENTS_BY_NAME["rate_key"]
LABEL_FOR_RATE_SLOPE = LABEL_FIELD_ELEMENTS_BY_NAME["rate_slope"]
LABEL_FOR_RATE_TICKET = LABEL_FIELD_ELEMENTS_BY_NAME["rate_ticket"]
LABEL_FOR_SEALED_ENTRY = LABEL_FIELD_ELEMENTS_BY_NAME["sealed_entry"]
LABEL_FOR_SEAL_KEY = LABEL_FIELD_ELEMENTS_BY_NAME["seal_key"]
LABEL_FOR_SEAL_STREAM = LABEL_FIELD_ELEMENTS_BY_NAME["seal_stream"]


def compute_list_entry_from_public_key_point(public_key_point: Tuple[int, int]) -> int:
  """entry = H(label, Ax, Ay) where (Ax, Ay) = P(secret)."""
  return poseidon_hash_of_field_elements([LABEL_FOR_LIST_ENTRY, public_key_point[0], public_key_point[1]])


def compute_merkle_tree_node_from_children(left_child: int, right_child: int) -> int:
  """node = H(label, left, right) for every internal node of every tree."""
  return poseidon_hash_of_field_elements([LABEL_FOR_TREE_NODE, left_child, right_child])


def compute_scoped_nickname(scope_field_element: int, secret_scalar: int) -> int:
  """nickname = H(label, scope, secret) (R1, R2, R3)."""
  raise_unless_canonical_field_element(scope_field_element, "scope")
  raise_unless_canonical_field_element(secret_scalar, "secret")
  return poseidon_hash_of_field_elements([LABEL_FOR_SCOPED_NICKNAME, scope_field_element, secret_scalar])


def compute_interaction_ticket(scope_field_element: int, secret_scalar: int, challenge_field_element: int) -> int:
  """ticket = H(label, scope, secret, challenge) (R8); the same function gives the ticket each mark must match: H(label, scope_m, secret, challenge_m)."""
  raise_unless_canonical_field_element(scope_field_element, "scope")
  raise_unless_canonical_field_element(secret_scalar, "secret")
  raise_unless_canonical_field_element(challenge_field_element, "challenge")
  return poseidon_hash_of_field_elements([LABEL_FOR_INTERACTION_TICKET, scope_field_element, secret_scalar, challenge_field_element])


def compute_reputation_mark_leaf(
    mark_scope: int, mark_challenge: int, mark_ticket: int, mark_issuer: int, mark_weight: int) -> int:
  """leaf = H(label, scope_m, challenge_m, ticket_m, issuer_m, weight_m); a padding mark has all five fields 0."""
  fields = (mark_scope, mark_challenge, mark_ticket, mark_issuer, mark_weight)
  for position, value in enumerate(fields):
    raise_unless_canonical_field_element(value, f"mark field {position}")
  return poseidon_hash_of_field_elements([LABEL_FOR_MARK_LEAF, *fields])


# ----------------------------------------------------------------------------------------------------------------- R4 "Speed Limit" (spec/protocol_conventions.json, speed_limit)

def compute_speed_limit_list_entry_from_enrollment_commitment_and_limit(enrollment_commitment: int, limit: int) -> int:
  """entry = H(label rate_entry, commitment, limit): the leaf of a speed limit list (one list for each limit). The commitment is the R1 list entry H(label list_entry, Ax, Ay)."""
  raise_unless_canonical_field_element(enrollment_commitment, "commitment")
  raise_unless_canonical_field_element(limit, "limit")
  return poseidon_hash_of_field_elements([LABEL_FOR_RATE_ENTRY, enrollment_commitment, limit])


def compute_speed_limit_epoch_from_scope_and_period(scope_field_element: int, period_field_element: int) -> int:
  """e = H(label rate_epoch, scope, period): the public number that names one scope and one period (made outside the circuit)."""
  raise_unless_canonical_field_element(scope_field_element, "scope")
  raise_unless_canonical_field_element(period_field_element, "period")
  return poseidon_hash_of_field_elements([LABEL_FOR_RATE_EPOCH, scope_field_element, period_field_element])


def compute_speed_limit_line_point_from_challenge_and_request(challenge_field_element: int, request_field_element: int) -> int:
  """x = H(label rate_x, challenge, request). The result can be 0 only with the chance of about 1 in 2^253; the caller (the verifier or the agent) must refuse such a value."""
  raise_unless_canonical_field_element(challenge_field_element, "challenge")
  raise_unless_canonical_field_element(request_field_element, "request")
  return poseidon_hash_of_field_elements([LABEL_FOR_RATE_X, challenge_field_element, request_field_element])


def compute_speed_limit_agent_key_for_one_epoch(secret_scalar: int, epoch_field_element: int) -> int:
  """k = H(label rate_key, secret, e): the key of one agent for one scope and one period."""
  raise_unless_canonical_field_element(secret_scalar, "secret")
  raise_unless_canonical_field_element(epoch_field_element, "epoch")
  return poseidon_hash_of_field_elements([LABEL_FOR_RATE_KEY, secret_scalar, epoch_field_element])


def compute_speed_limit_slope_of_one_ticket(agent_key: int, ticket_place: int) -> int:
  """a1 = H(label rate_slope, k, n): a separate slope for each ticket."""
  raise_unless_canonical_field_element(agent_key, "agent key")
  raise_unless_canonical_field_element(ticket_place, "ticket place")
  return poseidon_hash_of_field_elements([LABEL_FOR_RATE_SLOPE, agent_key, ticket_place])


def compute_speed_limit_ticket_from_slope(slope: int) -> int:
  """ticket = H(label rate_ticket, a1)."""
  raise_unless_canonical_field_element(slope, "slope")
  return poseidon_hash_of_field_elements([LABEL_FOR_RATE_TICKET, slope])


def compute_speed_limit_line_value(agent_key: int, slope: int, line_point: int) -> int:
  """y = k + a1 * x modulo the field prime (the tripwire line through the key)."""
  raise_unless_canonical_field_element(agent_key, "agent key")
  raise_unless_canonical_field_element(slope, "slope")
  raise_unless_canonical_field_element(line_point, "line point")
  return (agent_key + slope * line_point) % BN254_SCALAR_FIELD_PRIME


# ------------------------------------------------------------------------------------------------------------ R5 "Break-Glass Seal" (spec/protocol_conventions.json, sealed_identifier)

def compute_sealed_list_entry_from_enrollment_commitment_and_identifier_number(enrollment_commitment: int, identifier_number: int) -> int:
  """entry = H(label sealed_entry, commitment, v): the leaf of a sealed-identifier list. The commitment is the R1 list entry H(label list_entry, Ax, Ay); v is the canonical identifier as a number
  (core/sealed_identifiers_and_boxes_for_the_disclosure_agent.py). The list publisher makes it from the commitment the agent enrolled and the identifier of the validated access token."""
  raise_unless_canonical_field_element(enrollment_commitment, "commitment")
  raise_unless_canonical_field_element(identifier_number, "identifier number")
  return poseidon_hash_of_field_elements([LABEL_FOR_SEALED_ENTRY, enrollment_commitment, identifier_number])
