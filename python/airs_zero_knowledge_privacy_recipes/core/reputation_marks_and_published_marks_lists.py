"""Marks and marks lists of recipe R8 "Invisible Reputation" (draft Section 5.8 and Appendix A and B; contracts RC-22 and RC-23; decisions F40 to F43).

A MARK is the signed note that a relying party (the issuer) sends to the Mark Publisher about one of its own visits: "this ticket counts this much, for this reason, until this date".
Its members are exactly those of the draft's Appendix A: ticket, scope, challenge, weight, reason, issuer, expires, signature. The signature (ECDSA P-256, see
core/mark_signatures_and_issuer_key_directories.py) covers every other member, in the fixed-order text of `signed_text_of_a_mark` (spec/protocol_conventions.json, section `mark`).

A MARKS LIST is what the Mark Publisher publishes: the marks, as received, and nothing else (no agent identifier, no account). Its Merkle tree has exactly 2^marks_tree_depth leaves: the
leaf of each mark in list order, then padding leaves (the leaf of the padding mark, whose five numbers are all 0) up to the capacity of the circuit. The leaf commits only to the five numbers
that the circuit uses (scope_m, challenge_m, ticket_m, issuer_m, weight_m); reason, expiry and signature are published so that anyone can check each mark.

Everything here is pure computation: no clock is read (callers pass `now_unix_seconds`), no file or network is touched.
"""
from __future__ import annotations

import base64
import binascii
import datetime
import hashlib
import json
import re
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

from .bn254_field_and_baby_jubjub_constants import BN254_SCALAR_FIELD_PRIME
from .hash_uses_with_domain_separation_labels import compute_interaction_ticket, compute_merkle_tree_node_from_children, compute_reputation_mark_leaf
from .protocol_conventions_and_encodings import (PROTOCOL_CONVENTIONS, build_scope_string_from_origin_and_period_text, canonicalize_origin_text,
                                                 convert_text_to_field_element_by_purpose, decode_field_element_from_wire_text, encode_field_element_as_wire_text,
                                                 split_scope_string_into_prefix_origin_and_period)

_REPUTATION_SPECIFICATION = PROTOCOL_CONVENTIONS["reputation"]
_MARK_SPECIFICATION = PROTOCOL_CONVENTIONS["mark"]
_MARKS_LIST_SPECIFICATION = PROTOCOL_CONVENTIONS["marks_list"]

NUMBER_OF_TRUSTED_ISSUER_SLOTS_OF_THE_CIRCUIT: int = int(_REPUTATION_SPECIFICATION["number_of_trusted_issuer_slots"])
WEIGHT_BIT_COUNT_OF_THE_CIRCUIT: int = int(_REPUTATION_SPECIFICATION["weight_bit_count"])
MAXIMUM_WEIGHT_OF_ONE_MARK: int = (1 << WEIGHT_BIT_COUNT_OF_THE_CIRCUIT) - 1
MARK_SIGNED_TEXT_FORMAT_TEXT: str = _MARK_SPECIFICATION["signed_text_format_text"]
MARK_MEMBER_NAMES_IN_PRESENTATION_ORDER: Tuple[str, ...] = tuple(_MARK_SPECIFICATION["member_names"])
MARK_MEMBER_NAMES_THAT_THE_SIGNATURE_COVERS_IN_SIGNED_ORDER: Tuple[str, ...] = tuple(name for name in MARK_MEMBER_NAMES_IN_PRESENTATION_ORDER if name != "signature")
REASONS_OF_MARKS_ON_THE_BAD_LIST: Tuple[str, ...] = tuple(_MARK_SPECIFICATION["reason_catalogue"]["bad"])
REASONS_OF_MARKS_ON_THE_GOOD_LIST: Tuple[str, ...] = tuple(_MARK_SPECIFICATION["reason_catalogue"]["good"])
PUBLISHED_MARKS_LIST_FORMAT_TEXT: str = _MARKS_LIST_SPECIFICATION["format_text"]
PUBLISHED_MARKS_LIST_MEMBER_NAMES: Tuple[str, ...] = tuple(_MARKS_LIST_SPECIFICATION["member_names"])
MARKS_LIST_NAME_PATTERN = re.compile(PROTOCOL_CONVENTIONS["signed_root_record"]["list_name_pattern"].replace("^", "", 1).replace("$", "", 1) + r"\Z")

LIST_KIND_BAD = "bad"
LIST_KIND_GOOD = "good"
_MAXIMUM_SAFE_INTEGER = 9007199254740991
_EXPIRES_DATE_PATTERN = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})\Z")
_BASE64_STANDARD_WITH_PADDING_PATTERN = re.compile(r"[A-Za-z0-9+/]+={0,2}\Z")
_MAXIMUM_DER_SIGNATURE_OCTETS_OF_ECDSA_P256 = 72
_REASON_PATTERN = re.compile(r"[a-z][a-z0-9-]{0,39}\Z")


class MarkError(Exception):
  """A mark, a withdrawal or a marks list is not acceptable (the message says why; it never contains a secret)."""


class ReputationMark(NamedTuple):
  """One mark exactly as it travels and is published. `ticket` and `challenge` are field elements (wire form only at the edges); the texts are already canonical."""
  ticket: int
  scope_text: str
  challenge: int
  weight: int
  reason: str
  issuer_text: str
  expires_date_text: str
  signature_base64_text: str


# ----------------------------------------------------------------------------------------------------------------------------------------------------- reasons and the list of a reason

def decide_which_list_a_reason_belongs_to(reason: str) -> str:
  """"bad" or "good" according to the catalogue; raises MarkError for a reason that is in neither."""
  if reason in REASONS_OF_MARKS_ON_THE_BAD_LIST:
    return LIST_KIND_BAD
  if reason in REASONS_OF_MARKS_ON_THE_GOOD_LIST:
    return LIST_KIND_GOOD
  raise MarkError("the reason is not in the catalogue of reasons")


# ----------------------------------------------------------------------------------------------------------------------------------------------------- expiry

def convert_expires_date_text_to_unix_seconds_of_midnight_utc(expires_date_text: str) -> int:
  """The instant (seconds since 1970-01-01T00:00:00Z) at which a mark with this `expires` date stops counting: 00:00:00 UTC of that date. Raises MarkError for anything that is not a real date from
  1970-01-01 to 9999-12-31 written YYYY-MM-DD."""
  match = _EXPIRES_DATE_PATTERN.match(expires_date_text) if isinstance(expires_date_text, str) else None
  if match is None:
    raise MarkError("expires must be a date written YYYY-MM-DD")
  year, month, day = int(match.group(1)), int(match.group(2)), int(match.group(3))
  if year < 1970:
    raise MarkError("expires must not be before 1970-01-01")
  try:
    calendar_date = datetime.date(year, month, day)
  except ValueError:
    raise MarkError("expires is not a real calendar date") from None
  return int((datetime.datetime(calendar_date.year, calendar_date.month, calendar_date.day, tzinfo=datetime.timezone.utc)).timestamp())


def mark_counts_at_this_moment(mark: ReputationMark, now_unix_seconds: int) -> bool:
  """True while now is strictly before the start of the `expires` date (UTC): the mark of the draft's example "expires": "2027-12-16" counts until 2027-12-15T23:59:59Z."""
  return now_unix_seconds < convert_expires_date_text_to_unix_seconds_of_midnight_utc(mark.expires_date_text)


# ----------------------------------------------------------------------------------------------------------------------------------------------------- the signed text and the identity

def signed_text_of_a_mark(mark: ReputationMark) -> bytes:
  """The octets that the issuer signs: the format line, then one line `name=value` for every member except the signature, in the fixed order of the specification, each line ended by a line feed."""
  member_values = {"ticket": encode_field_element_as_wire_text(mark.ticket), "scope": mark.scope_text, "challenge": encode_field_element_as_wire_text(mark.challenge),
                   "weight": str(mark.weight), "reason": mark.reason, "issuer": mark.issuer_text, "expires": mark.expires_date_text}
  lines = [MARK_SIGNED_TEXT_FORMAT_TEXT] + [f"{name}={member_values[name]}" for name in MARK_MEMBER_NAMES_THAT_THE_SIGNATURE_COVERS_IN_SIGNED_ORDER]
  return ("\n".join(lines) + "\n").encode("utf-8")


def compute_identity_of_a_mark_as_sha256_hexadecimal_of_its_signed_text(mark: ReputationMark) -> str:
  """The identity of a mark for duplicates, withdrawals and replays. It is the digest of what was SIGNED, never of the signature bytes: an ECDSA signature can be replaced by another valid one
  without the issuer's help, the signed text cannot."""
  return hashlib.sha256(signed_text_of_a_mark(mark)).hexdigest()


# ----------------------------------------------------------------------------------------------------------------------------------------------------- strict reading of a mark

def _require_whole_number_member(member_value: Any, member_name: str, smallest: int, largest: int) -> int:
  if isinstance(member_value, bool) or not isinstance(member_value, (int, float)) or (isinstance(member_value, float) and not member_value.is_integer()):
    raise MarkError(f"{member_name} must be a whole number")
  whole_number = int(member_value)
  if not (smallest <= whole_number <= largest):
    raise MarkError(f"{member_name} must be a whole number from {smallest} to {largest}")
  return whole_number


def check_that_text_is_a_canonical_scope_string_and_return_its_origin(scope_text: Any) -> str:
  """The scope text must be exactly what `build_scope_string_from_origin_and_period_text` makes (canonical origin, allowed period); returns the origin it names."""
  if not isinstance(scope_text, str):
    raise MarkError("scope must be a text")
  try:
    _prefix, origin_text, period_text = split_scope_string_into_prefix_origin_and_period(scope_text)
    if build_scope_string_from_origin_and_period_text(origin_text, period_text) != scope_text:
      raise ValueError("the scope string is not in canonical form")
  except (ValueError, TypeError):
    raise MarkError("scope is not a canonical scope string (airs-ticket-v1|<canonical origin>|<period>)") from None
  return origin_text


def parse_one_reputation_mark_from_a_json_value_strictly(json_value: Any) -> ReputationMark:
  """Exactly the eight members of the draft's Appendix A, each in canonical form, and nothing else. Does NOT check the signature and does not apply any publisher policy
  (weight of at least 1, expiry in the future, issuer is the scope's origin): those belong to the Mark Publisher and to the audit."""
  if not isinstance(json_value, dict) or set(json_value.keys()) != set(MARK_MEMBER_NAMES_IN_PRESENTATION_ORDER):
    raise MarkError("a mark must be an object with exactly the members " + ", ".join(MARK_MEMBER_NAMES_IN_PRESENTATION_ORDER))
  try:
    ticket = decode_field_element_from_wire_text(json_value["ticket"], "ticket")
    challenge = decode_field_element_from_wire_text(json_value["challenge"], "challenge")
  except (ValueError, TypeError) as problem:
    raise MarkError(str(problem)) from None
  if ticket == 0 or challenge == 0:
    raise MarkError("ticket and challenge must not be 0 (0 is the value of a padding mark)")
  check_that_text_is_a_canonical_scope_string_and_return_its_origin(json_value["scope"])
  weight = _require_whole_number_member(json_value["weight"], "weight", 0, MAXIMUM_WEIGHT_OF_ONE_MARK)
  reason = json_value["reason"]
  if not isinstance(reason, str) or _REASON_PATTERN.match(reason) is None:
    raise MarkError("reason must be a short lowercase word with hyphens")
  decide_which_list_a_reason_belongs_to(reason)
  issuer_text = json_value["issuer"]
  try:
    if not isinstance(issuer_text, str) or canonicalize_origin_text(issuer_text) != issuer_text:
      raise ValueError("not canonical")
  except (ValueError, TypeError):
    raise MarkError("issuer must be a canonical origin (scheme://host[:port], lowercase)") from None
  expires_date_text = json_value["expires"]
  convert_expires_date_text_to_unix_seconds_of_midnight_utc(expires_date_text)
  signature_base64_text = json_value["signature"]
  if not isinstance(signature_base64_text, str) or len(signature_base64_text) > 4 * _MAXIMUM_DER_SIGNATURE_OCTETS_OF_ECDSA_P256 // 3 + 4 or _BASE64_STANDARD_WITH_PADDING_PATTERN.match(signature_base64_text) is None:
    raise MarkError("signature must be standard base64 text with padding")
  try:
    signature_octets = base64.b64decode(signature_base64_text, validate=True)
  except (binascii.Error, ValueError):
    raise MarkError("signature must be standard base64 text with padding") from None
  if not (8 <= len(signature_octets) <= _MAXIMUM_DER_SIGNATURE_OCTETS_OF_ECDSA_P256) or base64.b64encode(signature_octets).decode("ascii") != signature_base64_text:
    raise MarkError("signature is not a DER-encoded ECDSA P-256 signature of a plausible length in canonical base64")
  return ReputationMark(ticket, json_value["scope"], challenge, weight, reason, issuer_text, expires_date_text, signature_base64_text)


def render_one_reputation_mark_as_a_json_object(mark: ReputationMark) -> Dict[str, Any]:
  """The members in the order of the draft's Appendix A."""
  member_values = {"ticket": encode_field_element_as_wire_text(mark.ticket), "scope": mark.scope_text, "challenge": encode_field_element_as_wire_text(mark.challenge),
                   "weight": mark.weight, "reason": mark.reason, "issuer": mark.issuer_text, "expires": mark.expires_date_text, "signature": mark.signature_base64_text}
  return {name: member_values[name] for name in MARK_MEMBER_NAMES_IN_PRESENTATION_ORDER}


# ----------------------------------------------------------------------------------------------------------------------------------------------------- the numbers of a mark in the circuit

class MarkNumbersAsTheCircuitReadsThem(NamedTuple):
  scope_field_element: int
  challenge_field_element: int
  ticket_field_element: int
  issuer_field_element: int
  weight: int


def convert_issuer_origin_text_to_issuer_field_element(issuer_origin_text: str) -> int:
  """issuer number = string_to_field(purpose issuer, the canonical origin of the issuer). 0 is never an issuer (decisions F17 and F40)."""
  issuer_field_element = convert_text_to_field_element_by_purpose("issuer", issuer_origin_text)
  if issuer_field_element == 0:
    raise MarkError("an issuer cannot have the number 0 (the value of padding)")
  return issuer_field_element


def convert_mark_to_the_numbers_the_circuit_reads(mark: ReputationMark) -> MarkNumbersAsTheCircuitReadsThem:
  return MarkNumbersAsTheCircuitReadsThem(
    convert_text_to_field_element_by_purpose("scope", mark.scope_text), mark.challenge, mark.ticket, convert_issuer_origin_text_to_issuer_field_element(mark.issuer_text), mark.weight)


PADDING_MARK_NUMBERS = MarkNumbersAsTheCircuitReadsThem(0, 0, 0, 0, 0)


def compute_leaf_of_the_numbers_of_a_mark(numbers: MarkNumbersAsTheCircuitReadsThem) -> int:
  return compute_reputation_mark_leaf(numbers.scope_field_element, numbers.challenge_field_element, numbers.ticket_field_element, numbers.issuer_field_element, numbers.weight)


def compute_leaf_of_a_mark(mark: ReputationMark) -> int:
  return compute_leaf_of_the_numbers_of_a_mark(convert_mark_to_the_numbers_the_circuit_reads(mark))


def compute_the_padding_leaf() -> int:
  """The leaf of every unused position of a marks tree: the leaf of the padding mark (all five numbers 0). It is NOT 0 (a tree whose empty positions were 0 would be a different tree)."""
  return compute_leaf_of_the_numbers_of_a_mark(PADDING_MARK_NUMBERS)


# ----------------------------------------------------------------------------------------------------------------------------------------------------- the marks tree

def compute_root_of_a_complete_marks_tree_from_its_leaves(leaves: Sequence[int], marks_tree_depth: int) -> int:
  """The root of the tree of exactly 2^marks_tree_depth leaves given in list order; node = H(label tree_node, left, right)."""
  if not (isinstance(marks_tree_depth, int) and 1 <= marks_tree_depth <= 20):
    raise ValueError("marks_tree_depth must be an integer from 1 to 20")
  if len(leaves) != (1 << marks_tree_depth):
    raise ValueError("a marks tree needs exactly 2^marks_tree_depth leaves")
  level = list(leaves)
  while len(level) > 1:
    level = [compute_merkle_tree_node_from_children(level[position], level[position + 1]) for position in range(0, len(level), 2)]
  return level[0]


def build_the_leaves_of_a_marks_tree_with_padding(marks: Sequence[ReputationMark], marks_tree_depth: int) -> List[int]:
  """The leaf of each mark in list order, then padding leaves; raises MarkError when there are more marks than the tree has places."""
  capacity = 1 << marks_tree_depth
  if len(marks) > capacity:
    raise MarkError(f"the list holds {len(marks)} marks, more than the {capacity} places of a tree of depth {marks_tree_depth}")
  padding_leaf = compute_the_padding_leaf()
  return [compute_leaf_of_a_mark(mark) for mark in marks] + [padding_leaf] * (capacity - len(marks))


def compute_root_of_the_marks_tree_of_marks(marks: Sequence[ReputationMark], marks_tree_depth: int) -> int:
  return compute_root_of_a_complete_marks_tree_from_its_leaves(build_the_leaves_of_a_marks_tree_with_padding(marks, marks_tree_depth), marks_tree_depth)


# ----------------------------------------------------------------------------------------------------------------------------------------------------- the published marks list file

class PublishedMarksList:
  """An immutable published marks list: the name, the version and the marks in list order."""

  __slots__ = ("list_name", "list_version", "marks")

  def __init__(self, list_name: str, list_version: int, marks: Sequence[ReputationMark]):
    if not (isinstance(list_name, str) and MARKS_LIST_NAME_PATTERN.match(list_name)):
      raise MarkError("list_name does not match the list name pattern of the specification")
    if not (type(list_version) is int and 0 <= list_version <= _MAXIMUM_SAFE_INTEGER):
      raise MarkError("list_version must be an integer from 0 to 9007199254740991")
    object.__setattr__(self, "list_name", list_name)
    object.__setattr__(self, "list_version", list_version)
    object.__setattr__(self, "marks", tuple(marks))

  def __setattr__(self, name, value):
    raise AttributeError("a PublishedMarksList cannot be changed")

  def __delattr__(self, name):
    raise AttributeError("a PublishedMarksList cannot be changed")


def render_published_marks_list_text(published_marks_list: PublishedMarksList) -> str:
  """The file text the Mark Publisher serves: compact JSON, the members in the order of the format description, one object per mark in the order of Appendix A."""
  document = {"format": PUBLISHED_MARKS_LIST_FORMAT_TEXT, "list_name": published_marks_list.list_name, "list_version": published_marks_list.list_version,
              "marks": [render_one_reputation_mark_as_a_json_object(mark) for mark in published_marks_list.marks]}
  return json.dumps(document, separators=(",", ":")) + "\n"


def parse_published_marks_list_text(text: str) -> PublishedMarksList:
  if not isinstance(text, str):
    raise MarkError("the published marks list must be given as text")
  try:
    document = json.loads(text)
  except ValueError:
    raise MarkError("the published marks list is not valid JSON") from None
  if not isinstance(document, dict) or set(document.keys()) != set(PUBLISHED_MARKS_LIST_MEMBER_NAMES):
    raise MarkError("the published marks list must be a JSON object with exactly the members " + ", ".join(PUBLISHED_MARKS_LIST_MEMBER_NAMES))
  if document["format"] != PUBLISHED_MARKS_LIST_FORMAT_TEXT:
    raise MarkError("the published marks list has an unknown format text")
  list_version = document["list_version"]
  if isinstance(list_version, float) and list_version.is_integer():
    list_version = int(list_version)
  if not isinstance(document["marks"], list):
    raise MarkError("marks must be a list")
  return PublishedMarksList(document["list_name"], list_version, [parse_one_reputation_mark_from_a_json_value_strictly(item) for item in document["marks"]])


# ----------------------------------------------------------------------------------------------------------------------------------------------------- the agent's side: which marks are mine

def convert_trusted_issuer_origins_to_the_padded_issuer_numbers_of_the_circuit(trusted_issuer_origin_texts: Sequence[str]) -> Tuple[int, ...]:
  """The verifier's own list of trusted issuers as the public input of the circuit: canonical origins turned into issuer numbers, then 0 for every unused slot. More issuers than slots,
  a repeated issuer, a text that is not a canonical origin and an issuer number of 0 are errors (ValueError) because they are mistakes of the one who sets the policy."""
  if isinstance(trusted_issuer_origin_texts, (str, bytes)) or not isinstance(trusted_issuer_origin_texts, (list, tuple)):
    raise TypeError("trusted issuers must be a list of origins")
  if len(trusted_issuer_origin_texts) > NUMBER_OF_TRUSTED_ISSUER_SLOTS_OF_THE_CIRCUIT:
    raise ValueError(f"at most {NUMBER_OF_TRUSTED_ISSUER_SLOTS_OF_THE_CIRCUIT} trusted issuers fit in the circuit")
  issuer_numbers: List[int] = []
  for origin_text in trusted_issuer_origin_texts:
    if not isinstance(origin_text, str):
      raise TypeError("each trusted issuer must be a text")
    canonical_origin_text = canonicalize_origin_text(origin_text)
    if canonical_origin_text != origin_text:
      raise ValueError(f"trusted issuer {origin_text!r} is not in canonical form (expected {canonical_origin_text!r})")
    issuer_number = convert_text_to_field_element_by_purpose("issuer", canonical_origin_text)
    if issuer_number == 0 or issuer_number in issuer_numbers:
      raise ValueError("a trusted issuer must not repeat and its number must not be 0")
    issuer_numbers.append(issuer_number)
  return tuple(issuer_numbers) + (0,) * (NUMBER_OF_TRUSTED_ISSUER_SLOTS_OF_THE_CIRCUIT - len(issuer_numbers))


def mark_is_owned_by_the_holder_of_this_secret(numbers: MarkNumbersAsTheCircuitReadsThem, secret_scalar: int) -> bool:
  """H(label ticket, scope_m, secret, challenge_m) = ticket_m: only the holder of the secret can tell which marks are its own."""
  if numbers.ticket_field_element == 0:
    return False
  return compute_interaction_ticket(numbers.scope_field_element, secret_scalar, numbers.challenge_field_element) == numbers.ticket_field_element


def mark_counts_for_the_holder_of_this_secret_under_this_policy(numbers: MarkNumbersAsTheCircuitReadsThem, secret_scalar: int, padded_issuer_numbers: Sequence[int]) -> bool:
  """The relation of Appendix B for one mark: it is the agent's AND its issuer is a real issuer (not 0) AND the issuer is one of the trusted issuers."""
  return (numbers.issuer_field_element != 0 and numbers.issuer_field_element in padded_issuer_numbers and mark_is_owned_by_the_holder_of_this_secret(numbers, secret_scalar))


def compute_total_weight_of_the_marks_that_count(marks_numbers: Sequence[MarkNumbersAsTheCircuitReadsThem], secret_scalar: int, padded_issuer_numbers: Sequence[int]) -> int:
  return sum(numbers.weight for numbers in marks_numbers if mark_counts_for_the_holder_of_this_secret_under_this_policy(numbers, secret_scalar, padded_issuer_numbers))


def find_the_marks_of_a_list_that_are_owned_by_the_holder_of_this_secret(published_marks_list: PublishedMarksList, secret_scalar: int) -> List[ReputationMark]:
  """The agent's own marks on a list (whatever their issuer): "the agent can work out which marks are its own, so it can see why it is being refused"."""
  return [mark for mark in published_marks_list.marks if mark_is_owned_by_the_holder_of_this_secret(convert_mark_to_the_numbers_the_circuit_reads(mark), secret_scalar)]


def compute_the_largest_refuse_at_that_the_circuit_accepts(marks_tree_depth: int) -> int:
  """refuse_at is range-checked to weight_bit_count + marks_tree_depth + 1 bits and the total is below 2^(weight_bit_count + marks_tree_depth); the policy range is 1 up to this value."""
  return (1 << (WEIGHT_BIT_COUNT_OF_THE_CIRCUIT + marks_tree_depth)) - 1
