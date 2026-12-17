"""R13 Private Allowance (draft Section 5.13): a quota, a budget or credit that an agent receives once and spends in pieces, so that the mint (the grantor) cannot follow the spending.

THE DESIGN (Chaum-style denominations over the blind RSA signatures of RFC 9474)
  The mint holds one RSA-2048 key for each denomination (default 1, 2, 4, 8, 16). A TOKEN is a signature of the mint under the key of its denomination on a message that the mint never
  saw: the mint signs a BLINDED message, the agent unblinds the answer, and what the agent holds is an ordinary RSASSA-PSS signature (RSABSSA-SHA384-PSS-Randomized, the building block of the
  Privacy Pass architecture of RFC 9576; every token verifies with any RSASSA-PSS verifier).
  GRANT. An agent that shows an R3 presentation (one real zero-knowledge proof of this repository; one grant for each hardware unit and period: the second attempt shows the same nickname
  and is refused) asks for blind signatures on tokens whose denominations add up to the amount of the grant. The mint issues a fresh challenge for each attempt
  (`issue_a_fresh_challenge_for_one_grant`, spent at once); the presentation's challenge covers that value AND the request, so it is good for this request only.
  SPEND. To spend s the agent hands over tokens worth at least s (denomination, the serial the mint never saw, the signature) together with blinded messages for the change, and receives the
  change as fresh blind signatures. The mint records the NULLIFIER of every token it accepts (a hash of the denomination and the signed message): a spent token is refused for ever, also a
  copy made before the first spend. An identical request that is repeated (the answer was lost) gets the same answer again, which only the agent can unblind.

WHAT THIS COMPOSITION DOES NOT DO (draft Table 3; shown by tests in gate C7.5): the mint SEES the denominations of every spend, so a pattern of amounts can identify an agent; the zero-knowledge
credit tokens of the Anonymous Credit Tokens draft hide even that and are NOT built (no maintained implementation to link). Unlinkability of a spend from its grant is the property of blind
signatures; this repository checks that no value of the grant appears in the spend log and that the blinded messages differ from the serials, and does not prove unlinkability. Timing and network
addresses can link a spend to a grant outside the protocol. The mint's keys are generated and held by the operator (no hardware module here).

A reason code names the FIRST check that failed (cheap structural checks first).
"""
from __future__ import annotations

import hashlib
import secrets
import struct
import threading
import time
from typing import Any, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from cryptography.hazmat.primitives.asymmetric import rsa

from airs_zero_knowledge_privacy_recipes.core.challenges_that_cover_the_message_of_a_composition import derive_a_challenge_wire_text_that_covers_the_message_of_a_composition
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (
  decode_lowercase_hexadecimal_text_of_exact_octet_count, encode_field_element_as_wire_text, generate_fresh_random_challenge_field_element)
from airs_zero_knowledge_privacy_recipes.core.rsa_blind_signatures_of_rfc_9474 import (
  BlindSignatureRefused, blind_a_prepared_message_for_the_mint, finalize_a_blind_signature_or_refuse, look_up_a_rsabssa_variant_or_refuse, prepare_a_message_for_blind_signing,
  sign_a_blinded_message_with_the_mint_key, verify_a_finished_rsabssa_signature)
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module

ONE_PARTICIPATION_RECIPE = load_recipe_module("r3-one-participation-per-hardware-unit", "one_participation_per_hardware_unit")

COMPOSITION_NAME_FOR_CHALLENGES = "private-allowance"
RSABSSA_VARIANT_NAME = "RSABSSA-SHA384-PSS-Randomized"
TOKEN_LABEL_TEXT = "airs-zkpr-v1/allowance-token"
NULLIFIER_LABEL_TEXT = "airs-zkpr-v1/allowance-nullifier"
GRANT_REQUEST_LABEL_TEXT = "airs-zkpr-v1/allowance-grant-request"
SPEND_REQUEST_LABEL_TEXT = "airs-zkpr-v1/allowance-spend-request"
DEFAULT_DENOMINATIONS = (1, 2, 4, 8, 16)
SERIAL_OCTET_COUNT = 32
MESSAGE_PREFIX_OCTET_COUNT = 32
MAXIMUM_TOKENS_OR_CHANGE_PIECES_IN_ONE_REQUEST = 64
MAXIMUM_OCTETS_OF_A_MEMO = 200
MAXIMUM_DENOMINATION = 65535
MAXIMUM_AMOUNT = 2 ** 31 - 1
DEFAULT_PERIOD_TEXT_MAXIMUM_OCTETS = 40


class AllowanceRefused(Exception):
  """An input is malformed or an operation was refused. `reason_code` is a short stable word; messages never contain a key, a serial or a blinding factor."""

  def __init__(self, reason_code: str, safe_message: str) -> None:
    super().__init__(f"{reason_code}: {safe_message}")
    self.reason_code = reason_code
    self.safe_message = safe_message


def _refuse(reason_code: str, safe_message: str) -> AllowanceRefused:
  return AllowanceRefused(reason_code, safe_message)


class DenominationKeyOfTheMint:
  """The mint's RSA key for one denomination. The private exponent is the mint's secret: `repr` and `__reduce__` never show it."""

  def __init__(self, denomination: int, modulus_n: int, public_exponent_e: int, private_exponent_d: int) -> None:
    self.denomination = denomination
    self.modulus_n = modulus_n
    self.public_exponent_e = public_exponent_e
    self._private_exponent_d = private_exponent_d

  def __repr__(self) -> str:
    return f"DenominationKeyOfTheMint(denomination={self.denomination}, modulus_bits={self.modulus_n.bit_length()})"

  def __reduce__(self) -> Any:
    raise TypeError("a denomination key holds a secret and is not serialized")

  def sign_a_blinded_message(self, blinded_message_octets: bytes) -> bytes:
    return sign_a_blinded_message_with_the_mint_key(modulus_n=self.modulus_n, public_exponent_e=self.public_exponent_e, private_exponent_d=self._private_exponent_d,
                                                    blinded_message_octets=blinded_message_octets)


def generate_a_denomination_key_of_2048_bits_for_the_mint(denomination: int) -> DenominationKeyOfTheMint:
  """A fresh RSA-2048 key (public exponent 65537) for one denomination."""
  private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
  numbers = private_key.private_numbers()
  return DenominationKeyOfTheMint(denomination, numbers.public_numbers.n, numbers.public_numbers.e, numbers.d)


def _pack_length_prefixed(octets: bytes, length_octet_count: int = 2) -> bytes:
  return len(octets).to_bytes(length_octet_count, "big") + octets


def _is_a_whole_number_in_range(value: Any, lowest: int, highest: int) -> bool:
  return isinstance(value, int) and not isinstance(value, bool) and lowest <= value <= highest


def _decode_hexadecimal_of_exact_length_or_refuse(text: Any, octet_count: int, reason_code: str) -> bytes:
  try:
    return decode_lowercase_hexadecimal_text_of_exact_octet_count(text, octet_count, "a request field")
  except ValueError as problem:
    raise _refuse(reason_code, "a field is not lowercase hexadecimal of the right length") from problem


def compute_the_signed_message_octets_of_a_token(mint_identifier: str, denomination: int, serial_octets: bytes) -> bytes:
  """What the mint's blind signature is about: label || 0x00 || identifier length (1) || mint identifier (ASCII) || denomination (2, big-endian) || serial (32). The prefix that makes the
  signature randomized (RFC 9474 Section 4.1) is put in front of this by the signing variant."""
  identifier_octets = mint_identifier.encode("ascii")
  return TOKEN_LABEL_TEXT.encode("ascii") + b"\x00" + struct.pack(">B", len(identifier_octets)) + identifier_octets + struct.pack(">H", denomination) + bytes(serial_octets)


def compute_the_nullifier_hexadecimal_of_a_token(denomination: int, prepared_message_octets: bytes) -> str:
  """The record that a token was spent: SHA-256 of label || 0x00 || denomination (2) || the prepared (randomized) message."""
  return hashlib.sha256(NULLIFIER_LABEL_TEXT.encode("ascii") + b"\x00" + struct.pack(">H", denomination) + bytes(prepared_message_octets)).hexdigest()


def decompose_an_amount_into_denominations(amount: int, denominations: Sequence[int] = DEFAULT_DENOMINATIONS) -> List[int]:
  """Greedy, largest first: 21 gives [16, 4, 1]; 40 gives [16, 16, 8]. Refuses an amount that the denominations cannot make."""
  if not _is_a_whole_number_in_range(amount, 0, MAXIMUM_AMOUNT):
    raise _refuse("amount_invalid", "an amount is a whole number")
  remaining = amount
  pieces: List[int] = []
  for denomination in sorted(denominations, reverse=True):
    while remaining >= denomination:
      pieces.append(denomination)
      remaining -= denomination
      # Stop at the limit while the list is still short. The largest amount that passes the range test (2 ** 31 - 1) needs 134 million pieces of 16: building that list first took 11 seconds and
      # 1.6 GB in Python (and ended the process in JavaScript). The reason code is the same as that of an amount that the denominations cannot make, so what a caller sees does not change
      # (found by reading while the mutation checks of gate C7.5 were written; check 1 of that gate refuses 2 ** 31 - 1 within two seconds).
      if len(pieces) > MAXIMUM_TOKENS_OR_CHANGE_PIECES_IN_ONE_REQUEST:
        raise _refuse("amount_invalid", "this amount needs more pieces than one request may hold")
  if remaining != 0:
    raise _refuse("amount_invalid", "the denominations cannot make this amount")
  return pieces


# ------------------------------------------------------------------------------------------------------------------------------------------ the requests

def _require_a_well_formed_period_text(period_text: Any) -> str:
  if not isinstance(period_text, str) or not period_text or len(period_text.encode("utf-8", "replace")) > DEFAULT_PERIOD_TEXT_MAXIMUM_OCTETS or "|" in period_text or any(
      ord(character) < 0x20 or ord(character) == 0x7F for character in period_text):
    raise _refuse("grant_request_malformed", "a period is a short text without | and control characters")
  try:
    period_text.encode("utf-8")
  except UnicodeEncodeError as problem:
    raise _refuse("grant_request_malformed", "a period is well-formed Unicode") from problem
  return period_text


def _require_a_well_formed_grant_request(grant_request: Any) -> None:
  if not (isinstance(grant_request, dict) and set(grant_request.keys()) == {"period", "blinded_messages"}):
    raise _refuse("grant_request_malformed", "a grant request has exactly the fields period and blinded_messages")
  _require_a_well_formed_period_text(grant_request["period"])
  pieces = grant_request["blinded_messages"]
  if not (isinstance(pieces, list) and 1 <= len(pieces) <= MAXIMUM_TOKENS_OR_CHANGE_PIECES_IN_ONE_REQUEST):
    raise _refuse("grant_request_malformed", "blinded_messages is a list of 1 to the maximum number of pieces")
  for piece in pieces:
    _require_a_well_formed_blinded_piece(piece, "grant_request_malformed")


def _require_a_well_formed_blinded_piece(piece: Any, reason_code: str) -> None:
  if not (isinstance(piece, dict) and set(piece.keys()) == {"denomination", "blinded_message_hexadecimal"}):
    raise _refuse(reason_code, "a blinded piece has exactly the fields denomination and blinded_message_hexadecimal")
  if not _is_a_whole_number_in_range(piece["denomination"], 1, MAXIMUM_DENOMINATION):
    raise _refuse(reason_code, "a denomination is a whole number from 1 to 65535")
  if not isinstance(piece["blinded_message_hexadecimal"], str) or len(piece["blinded_message_hexadecimal"]) > 2 * 1024:
    raise _refuse(reason_code, "a blinded message is hexadecimal text of limited length")


def _require_a_well_formed_spend_request(spend_request: Any) -> None:
  if not (isinstance(spend_request, dict) and set(spend_request.keys()) == {"amount", "memo", "tokens", "change"}):
    raise _refuse("spend_request_malformed", "a spend request has exactly the fields amount, memo, tokens and change")
  if not _is_a_whole_number_in_range(spend_request["amount"], 1, MAXIMUM_AMOUNT):
    raise _refuse("spend_request_malformed", "the amount is a whole number of at least 1")
  memo = spend_request["memo"]
  if not isinstance(memo, str) or len(memo.encode("utf-8", "replace")) > MAXIMUM_OCTETS_OF_A_MEMO:
    raise _refuse("spend_request_malformed", "the memo is a text of limited length")
  try:
    memo.encode("utf-8")
  except UnicodeEncodeError as problem:
    raise _refuse("spend_request_malformed", "the memo is well-formed Unicode") from problem
  tokens = spend_request["tokens"]
  change = spend_request["change"]
  if not (isinstance(tokens, list) and 1 <= len(tokens) <= MAXIMUM_TOKENS_OR_CHANGE_PIECES_IN_ONE_REQUEST):
    raise _refuse("spend_request_malformed", "tokens is a list of 1 to the maximum number of tokens")
  if not (isinstance(change, list) and len(change) <= MAXIMUM_TOKENS_OR_CHANGE_PIECES_IN_ONE_REQUEST):
    raise _refuse("spend_request_malformed", "change is a list of at most the maximum number of pieces")
  for token in tokens:
    if not (isinstance(token, dict) and set(token.keys()) == {"denomination", "message_prefix_hexadecimal", "serial_hexadecimal", "signature_hexadecimal"}):
      raise _refuse("spend_request_malformed", "a token has exactly the fields denomination, message_prefix_hexadecimal, serial_hexadecimal and signature_hexadecimal")
    if not _is_a_whole_number_in_range(token["denomination"], 1, MAXIMUM_DENOMINATION):
      raise _refuse("spend_request_malformed", "a denomination is a whole number from 1 to 65535")
    for field_name in ("message_prefix_hexadecimal", "serial_hexadecimal", "signature_hexadecimal"):
      if not isinstance(token[field_name], str) or len(token[field_name]) > 2 * 1024:
        raise _refuse("spend_request_malformed", "a token field is hexadecimal text of limited length")
  for piece in change:
    _require_a_well_formed_blinded_piece(piece, "spend_request_malformed")


def compute_the_digest_octets_of_a_grant_request(grant_request: Any) -> bytes:
  """What the grant presentation's challenge covers: SHA-256 over the label, the period and every blinded piece in the order given."""
  _require_a_well_formed_grant_request(grant_request)
  pieces = [GRANT_REQUEST_LABEL_TEXT.encode("ascii"), b"\x00", _pack_length_prefixed(grant_request["period"].encode("utf-8"), 1), struct.pack(">H", len(grant_request["blinded_messages"]))]
  for piece in grant_request["blinded_messages"]:
    pieces += [struct.pack(">H", piece["denomination"]), _pack_length_prefixed(piece["blinded_message_hexadecimal"].encode("ascii"))]
  return hashlib.sha256(b"".join(pieces)).digest()


def compute_the_digest_octets_of_a_spend_request(spend_request: Any) -> bytes:
  """The identity of a spend request (the mint answers an identical repeat with the same answer)."""
  _require_a_well_formed_spend_request(spend_request)
  pieces = [SPEND_REQUEST_LABEL_TEXT.encode("ascii"), b"\x00", struct.pack(">I", spend_request["amount"]), _pack_length_prefixed(spend_request["memo"].encode("utf-8")),
            struct.pack(">H", len(spend_request["tokens"]))]
  for token in spend_request["tokens"]:
    pieces += [struct.pack(">H", token["denomination"]), _pack_length_prefixed(token["message_prefix_hexadecimal"].encode("ascii")), _pack_length_prefixed(token["serial_hexadecimal"].encode("ascii")),
               _pack_length_prefixed(token["signature_hexadecimal"].encode("ascii"))]
  pieces.append(struct.pack(">H", len(spend_request["change"])))
  for piece in spend_request["change"]:
    pieces += [struct.pack(">H", piece["denomination"]), _pack_length_prefixed(piece["blinded_message_hexadecimal"].encode("ascii"))]
  return hashlib.sha256(b"".join(pieces)).digest()


def make_the_challenge_that_covers_a_grant_request(fresh_challenge_wire_text_of_the_mint: str, grant_request: Any) -> str:
  return derive_a_challenge_wire_text_that_covers_the_message_of_a_composition(COMPOSITION_NAME_FOR_CHALLENGES, fresh_challenge_wire_text_of_the_mint,
                                                                               b"grant\x00" + compute_the_digest_octets_of_a_grant_request(grant_request))


def make_the_campaign_identifier_of_a_grant(period_text: str) -> str:
  """The R3 campaign: one grant for each hardware unit and period."""
  return "allowance-" + _require_a_well_formed_period_text(period_text)


# ------------------------------------------------------------------------------------------------------------------------------------------ the mint

class GrantVerdict(NamedTuple):
  """is_granted: the blind signatures are released. reason_code: None, else the first failed check (a reason of the R3 verifier or one of this module). blind_signatures_hexadecimal: in the
  order of the request's pieces."""
  is_granted: bool
  reason_code: Optional[str]
  blind_signatures_hexadecimal: Optional[List[str]]


class SpendVerdict(NamedTuple):
  """is_accepted: the tokens are now spent and the change is signed. change_blind_signatures_hexadecimal: in the order of the request's change pieces (empty when the change is zero)."""
  is_accepted: bool
  reason_code: Optional[str]
  change_blind_signatures_hexadecimal: Optional[List[str]]


class AllowanceMint:
  """The grantor. Thread-safe: the check of the nullifiers, their recording and the signing of the change happen under one lock (two simultaneous spends of one token: exactly one wins)."""

  def __init__(self, *, mint_identifier: str, mint_origin: str, denomination_keys: Mapping[int, DenominationKeyOfTheMint], grant_amount_for_each_unit_and_period: int) -> None:
    if not isinstance(mint_identifier, str) or not (1 <= len(mint_identifier) <= 60) or not mint_identifier.isascii() or not all(
        character.islower() or character.isdigit() or character == "-" for character in mint_identifier):
      raise _refuse("mint_malformed", "the mint identifier is 1 to 60 lowercase ASCII letters, digits and hyphens")
    if not denomination_keys or any(key.denomination != denomination for denomination, key in denomination_keys.items()):
      raise _refuse("mint_malformed", "the mint needs a key for each denomination, filed under that denomination")
    # A grant amount that no wallet could ever receive (zero, not a whole number, or not made of the mint's denominations) is a mistake of the operator, found here and not at every grant (gate C7.5 check 8).
    if not _is_a_whole_number_in_range(grant_amount_for_each_unit_and_period, 1, MAXIMUM_AMOUNT):
      raise _refuse("mint_malformed", "the grant amount is a whole number of at least 1")
    try:
      decompose_an_amount_into_denominations(grant_amount_for_each_unit_and_period, sorted(denomination_keys))
    except AllowanceRefused:
      raise _refuse("mint_malformed", "the grant amount cannot be made from the denominations of the mint") from None
    self.mint_identifier = mint_identifier
    self.mint_origin = mint_origin
    self._variant = look_up_a_rsabssa_variant_or_refuse(RSABSSA_VARIANT_NAME)
    self._keys_by_denomination: Dict[int, DenominationKeyOfTheMint] = dict(denomination_keys)
    self.grant_amount_for_each_unit_and_period = grant_amount_for_each_unit_and_period
    self._lock = threading.Lock()
    self._outstanding_fresh_challenges: set = set()
    self._spent_nullifiers_hexadecimal: set = set()
    self._answers_by_spend_request_digest: Dict[str, List[str]] = {}
    self.spend_log: List[Dict[str, Any]] = []
    self.grant_log: List[Dict[str, Any]] = []

  def __repr__(self) -> str:
    return f"AllowanceMint(mint_identifier={self.mint_identifier!r}, denominations={sorted(self._keys_by_denomination)})"

  def get_the_public_keys_by_denomination(self) -> Dict[int, Tuple[int, int]]:
    """{denomination: (modulus n, public exponent e)}: what wallets and verifiers need."""
    return {denomination: (key.modulus_n, key.public_exponent_e) for denomination, key in self._keys_by_denomination.items()}

  def issue_a_fresh_challenge_for_one_grant(self) -> str:
    """One fresh challenge for each grant attempt (it is remembered and works once). The agent's presentation answers a challenge that covers this value and its own request."""
    fresh_challenge = encode_field_element_as_wire_text(generate_fresh_random_challenge_field_element())
    with self._lock:
      self._outstanding_fresh_challenges.add(fresh_challenge)
    return fresh_challenge

  def _decode_a_blinded_piece_or_refuse(self, piece: Mapping[str, Any], reason_code_when_unknown: str, reason_code_when_malformed: str) -> Tuple[DenominationKeyOfTheMint, bytes]:
    key = self._keys_by_denomination.get(piece["denomination"])
    if key is None:
      raise _refuse(reason_code_when_unknown, "the mint has no key for this denomination")
    modulus_octet_count = (key.modulus_n.bit_length() + 7) // 8
    blinded = _decode_hexadecimal_of_exact_length_or_refuse(piece["blinded_message_hexadecimal"], modulus_octet_count, reason_code_when_malformed)
    if int.from_bytes(blinded, "big") >= key.modulus_n:
      raise _refuse(reason_code_when_malformed, "a blinded message is not below the modulus")
    return key, blinded

  def grant_an_allowance(self, *, grant_request: Any, presentation: Any, fresh_challenge_wire_text_of_the_mint: str, trusted_signed_list_roots: Any, participation_registry: Any,
                         challenge_registry: Any = None, now_unix_seconds: Optional[int] = None, groth16_verification_engine: Any = None) -> GrantVerdict:
    """Order of the checks: the request is well formed, the denominations are known and add up to the grant amount, the fresh challenge was issued by this mint and is unspent (it is spent now),
    then the R3 presentation (its challenge covers the fresh challenge and THIS request; one grant for each unit and period), and only then are the blinded messages signed."""
    try:
      _require_a_well_formed_grant_request(grant_request)
      decoded_pieces = [self._decode_a_blinded_piece_or_refuse(piece, "denomination_unknown", "grant_request_malformed") for piece in grant_request["blinded_messages"]]
      if sum(piece["denomination"] for piece in grant_request["blinded_messages"]) != self.grant_amount_for_each_unit_and_period:
        return GrantVerdict(False, "grant_amount_wrong", None)
      # The fresh challenge must be one that THIS mint issued and has not yet taken back (it is taken back now, whatever the outcome of the presentation): a mint that took the "fresh" challenge from
      # the client's message would let the client prepare presentations long before it asks (gate C7.5 check 4; the same rule as the collectors of R9, R11 and R12).
      with self._lock:
        challenge_was_issued = isinstance(fresh_challenge_wire_text_of_the_mint, str) and fresh_challenge_wire_text_of_the_mint in self._outstanding_fresh_challenges
        if challenge_was_issued:
          self._outstanding_fresh_challenges.discard(fresh_challenge_wire_text_of_the_mint)
      if not challenge_was_issued:
        return GrantVerdict(False, "fresh_challenge_unknown", None)
      expected_challenge = make_the_challenge_that_covers_a_grant_request(fresh_challenge_wire_text_of_the_mint, grant_request)
      campaign_identifier = make_the_campaign_identifier_of_a_grant(grant_request["period"])
    except AllowanceRefused as problem:
      return GrantVerdict(False, problem.reason_code, None)
    result = ONE_PARTICIPATION_RECIPE.verify_one_participation_presentation(
      presentation=presentation, relying_party_origin=self.mint_origin, campaign_identifier=campaign_identifier, expected_challenge=expected_challenge,
      trusted_signed_list_roots=trusted_signed_list_roots, challenge_registry=challenge_registry, participation_registry=participation_registry, now_unix_seconds=now_unix_seconds,
      groth16_verification_engine=groth16_verification_engine)
    if not result.is_valid:
      return GrantVerdict(False, result.reason_for_rejection, None)
    signatures = [key.sign_a_blinded_message(blinded).hex() for key, blinded in decoded_pieces]
    with self._lock:
      self.grant_log.append({"period": grant_request["period"], "granted_amount": self.grant_amount_for_each_unit_and_period, "granted_at_unix_seconds": int(time.time()), "piece_count": len(signatures)})
    return GrantVerdict(True, None, signatures)

  def spend_tokens(self, spend_request: Any) -> SpendVerdict:
    """Order of the checks: the request is well formed; an identical repeat of an accepted request gets its answer again; the denominations are known; no token twice in one request;
    every signature verifies under the key of the token's denomination; no token is spent already; the amount is positive and covered; the change adds up (tokens - amount = change).
    Then, under one lock, the nullifiers are recorded and the change is signed."""
    try:
      _require_a_well_formed_spend_request(spend_request)
      request_digest_hexadecimal = compute_the_digest_octets_of_a_spend_request(spend_request).hex()
      with self._lock:
        remembered_answer = self._answers_by_spend_request_digest.get(request_digest_hexadecimal)
      if remembered_answer is not None:
        return SpendVerdict(True, None, list(remembered_answer))
      nullifiers_in_this_request: List[str] = []
      total_value_of_the_tokens = 0
      for token in spend_request["tokens"]:
        key = self._keys_by_denomination.get(token["denomination"])
        if key is None:
          raise _refuse("token_denomination_unknown", "the mint has no key for the denomination of a token")
        modulus_octet_count = (key.modulus_n.bit_length() + 7) // 8
        message_prefix = _decode_hexadecimal_of_exact_length_or_refuse(token["message_prefix_hexadecimal"], MESSAGE_PREFIX_OCTET_COUNT, "spend_request_malformed")
        serial = _decode_hexadecimal_of_exact_length_or_refuse(token["serial_hexadecimal"], SERIAL_OCTET_COUNT, "spend_request_malformed")
        signature = _decode_hexadecimal_of_exact_length_or_refuse(token["signature_hexadecimal"], modulus_octet_count, "spend_request_malformed")
        prepared_message = message_prefix + compute_the_signed_message_octets_of_a_token(self.mint_identifier, token["denomination"], serial)
        nullifier = compute_the_nullifier_hexadecimal_of_a_token(token["denomination"], prepared_message)
        if nullifier in nullifiers_in_this_request:
          raise _refuse("token_repeated_in_one_request", "the same token is listed twice")
        if not verify_a_finished_rsabssa_signature(modulus_n=key.modulus_n, public_exponent_e=key.public_exponent_e, variant=self._variant, prepared_message_octets=prepared_message,
                                                   signature_octets=signature):
          raise _refuse("token_signature_invalid", "the signature of a token does not verify under the mint's key of its denomination")
        nullifiers_in_this_request.append(nullifier)
        total_value_of_the_tokens += token["denomination"]
      with self._lock:
        if any(nullifier in self._spent_nullifiers_hexadecimal for nullifier in nullifiers_in_this_request):
          raise _refuse("token_already_spent", "a token of this request was spent before")
        if total_value_of_the_tokens < spend_request["amount"]:
          raise _refuse("amount_exceeds_tokens", "the tokens are worth less than the amount")
        change_pieces = [self._decode_a_blinded_piece_or_refuse(piece, "change_denomination_unknown", "spend_request_malformed") for piece in spend_request["change"]]
        if sum(piece["denomination"] for piece in spend_request["change"]) != total_value_of_the_tokens - spend_request["amount"]:
          raise _refuse("change_does_not_add_up", "the change is not the value of the tokens minus the amount")
        change_signatures = [key.sign_a_blinded_message(blinded).hex() for key, blinded in change_pieces]
        self._spent_nullifiers_hexadecimal.update(nullifiers_in_this_request)
        self._answers_by_spend_request_digest[request_digest_hexadecimal] = list(change_signatures)
        self.spend_log.append({"request_digest_hexadecimal": request_digest_hexadecimal, "amount": spend_request["amount"], "memo": spend_request["memo"],
                               "denominations_of_the_tokens": [token["denomination"] for token in spend_request["tokens"]],
                               "denominations_of_the_change": [piece["denomination"] for piece in spend_request["change"]], "nullifiers_hexadecimal": list(nullifiers_in_this_request),
                               "serials_hexadecimal": [token["serial_hexadecimal"] for token in spend_request["tokens"]], "accepted_at_unix_seconds": int(time.time())})
        return SpendVerdict(True, None, change_signatures)
    except AllowanceRefused as problem:
      return SpendVerdict(False, problem.reason_code, None)
    except BlindSignatureRefused as problem:
      return SpendVerdict(False, "signing_failure" if problem.reason_code == "signing_failure" else "spend_request_malformed", None)


# ------------------------------------------------------------------------------------------------------------------------------------------ the wallet (the agent's side)

class _PendingPiece:
  """One blinded message that waits for the mint's answer: the denomination, the prepared message and the blinding inverse (a SECRET)."""

  def __init__(self, denomination: int, serial_octets: bytes, prepared_message_octets: bytes, message_prefix_octets: bytes, inverse_of_the_blinding_factor: int) -> None:
    self.denomination = denomination
    self.serial_octets = serial_octets
    self.prepared_message_octets = prepared_message_octets
    self.message_prefix_octets = message_prefix_octets
    self._inverse_of_the_blinding_factor = inverse_of_the_blinding_factor

  def __repr__(self) -> str:
    return f"_PendingPiece(denomination={self.denomination})"

  def take_the_inverse_of_the_blinding_factor(self) -> int:
    return self._inverse_of_the_blinding_factor


class PendingRequest:
  """The wallet's memory of a request that waits for an answer (for a spend also the tokens that leave the wallet when the answer comes)."""

  def __init__(self, request: Dict[str, Any], pieces: List[_PendingPiece], tokens_given_away: List[Dict[str, Any]]) -> None:
    self.request = request
    self.pieces = pieces
    self.tokens_given_away = tokens_given_away
    # True once the wallet has accepted an answer to this request: an answer that arrives twice (the mint repeats its answer to an identical request) must not be counted twice.
    self.is_finished = False

  def __repr__(self) -> str:
    return f"PendingRequest(piece_count={len(self.pieces)})"


class AllowanceWallet:
  """The agent's tokens. The tokens are bearer instruments (whoever holds one can spend it): keep the wallet where you keep a key. `repr` shows the balance only."""

  def __init__(self, *, mint_identifier: str, public_keys_by_denomination: Mapping[int, Tuple[int, int]]) -> None:
    self.mint_identifier = mint_identifier
    self._variant = look_up_a_rsabssa_variant_or_refuse(RSABSSA_VARIANT_NAME)
    self._public_keys_by_denomination = dict(public_keys_by_denomination)
    self._tokens: List[Dict[str, Any]] = []

  def __repr__(self) -> str:
    return f"AllowanceWallet(balance={self.balance})"

  @property
  def balance(self) -> int:
    return sum(token["denomination"] for token in self._tokens)

  @property
  def number_of_tokens(self) -> int:
    return len(self._tokens)

  def _blind_pieces(self, denominations: Sequence[int], serials_for_test_vectors: Optional[Sequence[bytes]] = None) -> Tuple[List[_PendingPiece], List[Dict[str, Any]]]:
    pending: List[_PendingPiece] = []
    blinded_pieces: List[Dict[str, Any]] = []
    for position, denomination in enumerate(denominations):
      if denomination not in self._public_keys_by_denomination:
        raise _refuse("denomination_unknown", "the mint has no key for this denomination")
      modulus_n, public_exponent_e = self._public_keys_by_denomination[denomination]
      serial = secrets.token_bytes(SERIAL_OCTET_COUNT) if serials_for_test_vectors is None else bytes(serials_for_test_vectors[position])
      message = compute_the_signed_message_octets_of_a_token(self.mint_identifier, denomination, serial)
      prepared = prepare_a_message_for_blind_signing(self._variant, message)
      blinded = blind_a_prepared_message_for_the_mint(modulus_n=modulus_n, public_exponent_e=public_exponent_e, variant=self._variant, prepared_message_octets=prepared)
      pending.append(_PendingPiece(denomination, serial, prepared, prepared[:MESSAGE_PREFIX_OCTET_COUNT], blinded.inverse_of_the_blinding_factor))
      blinded_pieces.append({"denomination": denomination, "blinded_message_hexadecimal": blinded.blinded_message_octets.hex()})
    return pending, blinded_pieces

  def make_a_grant_request(self, *, amount: int, period_text: str) -> PendingRequest:
    """Blinds one message for each denomination of the amount (largest first). An amount of zero is refused here: a grant request without a piece is malformed (gate C7.5 check 8)."""
    if not _is_a_whole_number_in_range(amount, 1, MAXIMUM_AMOUNT):
      raise _refuse("amount_invalid", "an amount is a whole number of at least 1")
    pending, blinded_pieces = self._blind_pieces(decompose_an_amount_into_denominations(amount, sorted(self._public_keys_by_denomination)))
    return PendingRequest({"period": _require_a_well_formed_period_text(period_text), "blinded_messages": blinded_pieces}, pending, [])

  def _finish_the_pieces(self, pending_pieces: Sequence[_PendingPiece], blind_signatures_hexadecimal: Any) -> List[Dict[str, Any]]:
    if not (isinstance(blind_signatures_hexadecimal, list) and len(blind_signatures_hexadecimal) == len(pending_pieces)):
      raise _refuse("answer_malformed", "the mint's answer has one blind signature for each piece")
    finished: List[Dict[str, Any]] = []
    for piece, blind_signature_hexadecimal in zip(pending_pieces, blind_signatures_hexadecimal):
      modulus_n, public_exponent_e = self._public_keys_by_denomination[piece.denomination]
      modulus_octet_count = (modulus_n.bit_length() + 7) // 8
      blind_signature = _decode_hexadecimal_of_exact_length_or_refuse(blind_signature_hexadecimal, modulus_octet_count, "answer_malformed")
      try:
        signature = finalize_a_blind_signature_or_refuse(modulus_n=modulus_n, public_exponent_e=public_exponent_e, variant=self._variant, prepared_message_octets=piece.prepared_message_octets,
                                                         blind_signature_octets=blind_signature, inverse_of_the_blinding_factor=piece.take_the_inverse_of_the_blinding_factor())
      except BlindSignatureRefused as problem:
        raise _refuse("answer_invalid", "a blind signature of the mint does not unblind to a valid signature") from problem
      finished.append({"denomination": piece.denomination, "message_prefix_hexadecimal": piece.message_prefix_octets.hex(), "serial_hexadecimal": piece.serial_octets.hex(),
                       "signature_hexadecimal": signature.hex()})
    return finished

  def accept_the_answer_to_a_grant(self, pending_request: PendingRequest, blind_signatures_hexadecimal: Any) -> int:
    """Unblinds every signature (each must verify) and keeps the tokens. Nothing is kept when one fails. Returns the new balance. An answer is accepted once for each request."""
    if pending_request.is_finished:
      raise _refuse("request_already_finished", "the answer to this request was accepted before")
    finished = self._finish_the_pieces(pending_request.pieces, blind_signatures_hexadecimal)
    self._tokens.extend(finished)
    pending_request.is_finished = True
    return self.balance

  def make_a_spend_request(self, *, amount: int, memo: str) -> PendingRequest:
    """Takes tokens (smallest denominations first) until they are worth at least the amount and blinds fresh tokens for the change."""
    if not _is_a_whole_number_in_range(amount, 1, MAXIMUM_AMOUNT):
      raise _refuse("amount_invalid", "an amount is a whole number of at least 1")
    if amount > self.balance:
      raise _refuse("balance_too_low", "the wallet holds less than this amount")
    chosen: List[Dict[str, Any]] = []
    chosen_value = 0
    for token in sorted(self._tokens, key=lambda candidate: candidate["denomination"]):
      if chosen_value >= amount:
        break
      chosen.append(token)
      chosen_value += token["denomination"]
    pending, change_pieces = self._blind_pieces(decompose_an_amount_into_denominations(chosen_value - amount, sorted(self._public_keys_by_denomination)))
    request = {"amount": amount, "memo": memo, "tokens": [dict(token) for token in chosen], "change": change_pieces}
    return PendingRequest(request, pending, chosen)

  def accept_the_answer_to_a_spend(self, pending_request: PendingRequest, change_blind_signatures_hexadecimal: Any) -> int:
    """The tokens that were handed over leave the wallet and the change tokens arrive. Returns the new balance. An answer is accepted once for each request."""
    if pending_request.is_finished:
      raise _refuse("request_already_finished", "the answer to this request was accepted before")
    finished = self._finish_the_pieces(pending_request.pieces, change_blind_signatures_hexadecimal)
    given_away = {(token["serial_hexadecimal"], token["denomination"]) for token in pending_request.tokens_given_away}
    self._tokens = [token for token in self._tokens if (token["serial_hexadecimal"], token["denomination"]) not in given_away]
    self._tokens.extend(finished)
    pending_request.is_finished = True
    return self.balance

  def list_the_tokens_for_a_copy_test(self) -> List[Dict[str, Any]]:
    """Copies of the held tokens (a test of the double-spend rule makes a copy before the first spend). A token is a bearer instrument: never log or print the result."""
    return [dict(token) for token in self._tokens]


def make_a_grant_presentation(*, secret_scalar: int, published_list_text: str, signed_root_record: Dict[str, Any], trusted_publisher_public_keys_hexadecimal: Sequence[str],
                              mint_origin: str, grant_request: Any, fresh_challenge_wire_text_of_the_mint: str, now_unix_seconds: Optional[int] = None,
                              groth16_proof_generation_engine: Any = None) -> Dict[str, Any]:
  """Agent side: the real R3 presentation (one participation for each hardware unit and period) whose challenge covers the grant request."""
  return ONE_PARTICIPATION_RECIPE.create_one_participation_presentation(
    secret_scalar=secret_scalar, published_list_text=published_list_text, signed_root_record=signed_root_record,
    trusted_publisher_public_keys_hexadecimal=trusted_publisher_public_keys_hexadecimal, relying_party_origin=mint_origin,
    campaign_identifier=make_the_campaign_identifier_of_a_grant(grant_request["period"]),
    challenge=make_the_challenge_that_covers_a_grant_request(fresh_challenge_wire_text_of_the_mint, grant_request), now_unix_seconds=now_unix_seconds,
    groth16_proof_generation_engine=groth16_proof_generation_engine)
