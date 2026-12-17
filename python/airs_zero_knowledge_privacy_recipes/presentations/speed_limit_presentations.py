"""The prover and verifier cores of recipe R4 "Speed Limit" (draft Section 5.4, Appendix B; contract RC-13 and RC-25): numbered tickets with a self-revealing tripwire.

The recipe module in recipes/r4-speed-limit-numbered-tickets/ is a thin wrapper around these two functions (it names the options and the result).

PROVER (agent side). Rule 1: the scope and the epoch are derived HERE from the origin the agent has authenticated and a period text; nothing in this module accepts them from the party that
asks for the proof. The line point x is worked out HERE from the relying party's challenge and the request text, exactly as the verifier works it out. Rule 3 and rule 4 as in
presentations/list_membership_presentations.py. The ticket place is RESERVED in the agent's ticket book BEFORE the proof is made (RC-25): a place that was used for one x is never used for
another x, because two points of one ticket reveal the agent's key. An attempt that fails after the reservation has used its place up.
VERIFIER (relying party side): the order of the checks is spec/error_codes.json "verification_order"; the public signals are built from the verifier's OWN values (its origin and period, its own
challenge and request, its own limit and the root of its own trusted set). A presentation is accepted only when the proof is valid, the agent is not one whose key was recovered, the challenge
is unused and the ticket was not used before (the last two are recorded in the same step as the decision).

This file keeps its own copy of the root-and-list checks of `create_list_membership_presentation` instead of sharing them: the mutation checks of gates C2.6 to C2.9 are anchored to the exact text
of that function, and R4 needs a different order of work (the ticket place must be reserved after the path is found and before the proof is made).
"""
from __future__ import annotations

import time
from typing import Any, Dict, Mapping, NamedTuple, Optional, Sequence

from ..agent.speed_limit_ticket_books_that_reserve_each_place_before_proving import (SpeedLimitTicketBook, TicketBookIsUsedUp, TicketPlaceWasNeverReservedInThisBook,
                                                                                     TicketPlaceWasReservedForAnotherLinePoint)
from ..core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar
from ..core.hash_uses_with_domain_separation_labels import (compute_list_entry_from_public_key_point,
                                                            compute_speed_limit_list_entry_from_enrollment_commitment_and_limit)
from ..core.protocol_conventions_and_encodings import (build_scope_string_from_origin_and_period_text, canonicalize_origin_text, convert_text_to_field_element_by_purpose,
                                                       decode_challenge_from_wire_text, encode_field_element_as_wire_text)
from ..core.published_list_files import PublishedList, PublishedListError, parse_published_list_text
from ..core.recipe_definitions_and_circuit_parameter_files import (PRESENTATION_FORMAT_TEXT, RecipeDefinition, load_bundled_verification_key,
                                                                   locate_proving_artifact_paths)
from ..core.signed_root_records import SignedRootRecordError, TrustedSignedListRoot, trust_signed_list_root
from ..core.single_use_challenge_registry import DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS, SingleUseChallengeRegistry
from ..core.speed_limit_seen_ticket_registries_of_the_relying_party import (DEFAULT_SEEN_TICKET_REGISTRY_FOR_THIS_PROCESS, OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED,
                                                                            SeenTicketRegistry)
from ..core.speed_limit_tickets_and_the_tripwire import (SpeedLimitLinePointIsZero, compute_speed_limit_ticket_and_line_value_of_one_use,
                                                         compute_the_book_identity_of_an_agent_for_one_epoch, derive_speed_limit_epoch_from_origin_and_period_text,
                                                         derive_speed_limit_line_point_from_challenge_and_request_text, raise_unless_valid_speed_limit)
from ..proving.proof_engine_interfaces import CircuitArtifactPaths, Groth16ProofGenerationEngine, Groth16ProofVerificationEngine
from .common_presentation_verification_steps import (PresentationRejectedWithReasonCode, build_public_signal_decimal_texts_in_circuit_order, decode_expected_challenge_or_reject,
                                                     decode_proof_text_into_snarkjs_proof_object_or_reject, decode_wire_field_element_member_or_reject,
                                                     encode_snarkjs_proof_object_as_presentation_proof_text, reject_unless_groth16_proof_verifies,
                                                     reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members,
                                                     select_newest_trusted_root_of_the_presented_list_or_reject)
from .list_membership_presentations import (PresentationCannotBeCreated, get_default_groth16_generation_engine, get_default_groth16_verification_engine,
                                            require_non_negative_integer_option)


class SpeedLimitPresentationRejected(PresentationRejectedWithReasonCode):
  """A rejection of a speed-limit presentation. `recovered_agent_key` is set (a field element) only for `speed_limit_ticket_already_used` when this very presentation was the second point
  of one ticket and so recovered the key of the agent for this scope and period."""

  def __init__(self, reason_code: str, recovered_agent_key: Optional[int] = None):
    super().__init__(reason_code)
    self.recovered_agent_key = recovered_agent_key


class VerifiedSpeedLimitPresentation(NamedTuple):
  """What a successful verification yields: the ticket in wire form (the relying party has recorded it as used)."""
  ticket_wire_text: str


# ----------------------------------------------------------------------------------------------------------------------------------------------- prover

def create_speed_limit_presentation(
    recipe_definition: RecipeDefinition, *, secret_scalar: int, published_list_text: str, signed_root_record: Mapping[str, Any],
    trusted_publisher_public_keys_hexadecimal: Sequence[str], relying_party_origin: str, period_text: str, request_text: str, challenge: str, ticket_limit_per_period: int,
    ticket_book: SpeedLimitTicketBook, ticket_place_of_an_earlier_attempt_to_repeat_exactly: Optional[int], minimum_list_size: int, maximum_root_age_in_seconds: int,
    now_unix_seconds: Optional[int], groth16_proof_generation_engine: Optional[Groth16ProofGenerationEngine]) -> Dict[str, Any]:
  raise_unless_valid_speed_limit(ticket_limit_per_period)
  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1)
  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0)
  now = int(time.time()) if now_unix_seconds is None else require_non_negative_integer_option("now_unix_seconds", now_unix_seconds, 0)
  if not isinstance(ticket_book, SpeedLimitTicketBook):
    raise TypeError("ticket_book must be a SpeedLimitTicketBook: the agent's durable record of the ticket places it has reserved (there is deliberately no default)")
  if ticket_place_of_an_earlier_attempt_to_repeat_exactly is not None:
    require_non_negative_integer_option("ticket_place_of_an_earlier_attempt_to_repeat_exactly", ticket_place_of_an_earlier_attempt_to_repeat_exactly, 0)

  try:
    epoch = derive_speed_limit_epoch_from_origin_and_period_text(relying_party_origin, period_text)
  except (ValueError, TypeError):
    raise PresentationCannotBeCreated("scope_inputs_invalid", "the relying party origin or the period text does not satisfy the scope rules") from None
  try:
    challenge_field_element = decode_challenge_from_wire_text(challenge)
  except (ValueError, TypeError):
    raise PresentationCannotBeCreated("challenge_invalid", "the challenge is not a canonical nonzero field element in wire form") from None
  try:
    line_point = derive_speed_limit_line_point_from_challenge_and_request_text(challenge_field_element, request_text)
  except SpeedLimitLinePointIsZero:
    raise PresentationCannotBeCreated("line_point_is_zero", "the line point of this challenge and request is 0: the relying party must send another challenge") from None
  except (ValueError, TypeError):
    raise PresentationCannotBeCreated("request_text_invalid", "the request text is not well-formed Unicode text") from None
  try:
    trusted_root = trust_signed_list_root(dict(signed_root_record), trusted_publisher_public_keys_hexadecimal)
  except (SignedRootRecordError, TypeError, ValueError, KeyError):
    raise PresentationCannotBeCreated("signed_root_not_trusted", "the signed root record is malformed or not signed by a publisher key that this agent trusts") from None
  if trusted_root.tree_depth != recipe_definition.tree_depth:
    raise PresentationCannotBeCreated("root_depth_mismatch", "the signed root record is for a tree of a different depth than this recipe's circuit")
  if now - trusted_root.issued_at > maximum_root_age_in_seconds:
    raise PresentationCannotBeCreated("signed_root_too_old", "the signed root is older than the maximum root age; fetch the publisher's newest root")
  try:
    published_list: PublishedList = parse_published_list_text(published_list_text)
  except PublishedListError as problem:
    raise PresentationCannotBeCreated("published_list_malformed", str(problem)) from None
  if published_list.list_name != trusted_root.list_name or published_list.list_version != trusted_root.list_version:
    raise PresentationCannotBeCreated("published_list_does_not_match_signed_root", "the list name or version differs from the signed root's")
  if published_list.number_of_live_entries != trusted_root.entry_count:
    raise PresentationCannotBeCreated("published_list_does_not_match_signed_root", "the number of live entries differs from the signed root's entry count")
  if trusted_root.entry_count < minimum_list_size:
    raise PresentationCannotBeCreated("list_too_small", "the list has fewer entries than minimum_list_size: too few members to hide among")
  tree = published_list.build_merkle_tree(recipe_definition.tree_depth)
  if tree.root != trusted_root.root:
    raise PresentationCannotBeCreated("published_list_does_not_match_signed_root", "the root computed from the list differs from the signed root")
  try:
    enrollment_commitment = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret_scalar))
  except (ValueError, TypeError):
    raise PresentationCannotBeCreated("secret_not_canonical", "the secret is not an integer from 1 to l - 1") from None
  position = published_list.position_of_entry_or_none(compute_speed_limit_list_entry_from_enrollment_commitment_and_limit(enrollment_commitment, ticket_limit_per_period))
  if position is None:
    raise PresentationCannotBeCreated("entry_not_on_the_list", "this secret's entry for this limit is not on the list (the agent is not on it, or the list was made for another limit)")
  path = tree.authentication_path_for_leaf_index(position)

  # RC-25: the place is reserved BEFORE anything is proved or sent, and a place is only ever used with the one line point that it was reserved for.
  book_identity = compute_the_book_identity_of_an_agent_for_one_epoch(secret_scalar, epoch.epoch_field_element)
  try:
    if ticket_place_of_an_earlier_attempt_to_repeat_exactly is None:
      ticket_place = ticket_book.reserve_the_next_ticket_place_for_one_line_point_before_proving(book_identity, ticket_limit_per_period, line_point)
    else:
      ticket_place = ticket_place_of_an_earlier_attempt_to_repeat_exactly
      if ticket_place >= ticket_limit_per_period:
        raise PresentationCannotBeCreated("ticket_place_outside_the_book", "the ticket place is not below the limit")
      ticket_book.confirm_that_this_ticket_place_was_reserved_for_this_same_line_point(book_identity, ticket_place, line_point)
  except TicketBookIsUsedUp:
    raise PresentationCannotBeCreated("ticket_book_used_up", "every ticket of this book has been used or reserved for this scope and period") from None
  except TicketPlaceWasReservedForAnotherLinePoint:
    raise PresentationCannotBeCreated("ticket_place_belongs_to_another_request",
                                      "that place was reserved for a request with another line point; using it again would reveal the agent's key") from None
  except TicketPlaceWasNeverReservedInThisBook:
    raise PresentationCannotBeCreated("ticket_place_was_never_reserved", "that place was not reserved by an earlier attempt, so there is nothing to repeat exactly") from None

  ticket, line_value = compute_speed_limit_ticket_and_line_value_of_one_use(secret_scalar, epoch.epoch_field_element, ticket_place, line_point)
  circuit_input: Dict[str, Any] = {
    "epoch": str(epoch.epoch_field_element), "line_point": str(line_point), "limit": str(ticket_limit_per_period), "secret": str(secret_scalar), "ticket_place": str(ticket_place),
    "sibling_hashes": [str(value) for value in path.sibling_hashes_from_leaf_level_upwards],
    "leaf_index_bits": [str(bit) for bit in path.leaf_index_bits_from_leaf_level_upwards]}
  expected_public_values: Dict[str, int] = {"list_root": trusted_root.root, "ticket": ticket, "line_value": line_value, "epoch": epoch.epoch_field_element,
                                            "line_point": line_point, "limit": ticket_limit_per_period}
  wasm_path, zkey_path = locate_proving_artifact_paths(recipe_definition)
  # `is None`, never truthiness: an engine the caller passes in must be used even if its class happens to be falsy
  engine = get_default_groth16_generation_engine() if groth16_proof_generation_engine is None else groth16_proof_generation_engine
  proof_and_public_signals = engine.generate_groth16_proof_from_circuit_input(CircuitArtifactPaths(wasm_path, zkey_path), circuit_input)
  expected_public_signal_texts = build_public_signal_decimal_texts_in_circuit_order(recipe_definition, expected_public_values)
  if [str(text) for text in proof_and_public_signals.public_signals_as_decimal_strings] != expected_public_signal_texts:
    # The circuit and this library disagree about the relation: a bug or mismatched parameters. Never hand out such a presentation (the reserved place stays used up).
    raise PresentationCannotBeCreated("circuit_outputs_differ_from_the_relation", "the proof's public signals differ from the values computed by the library")

  presentation: Dict[str, Any] = {
    "format": PRESENTATION_FORMAT_TEXT, "recipe": recipe_definition.recipe_name, "list": trusted_root.list_name, "list_root": encode_field_element_as_wire_text(trusted_root.root),
    "scope": epoch.scope_text, "period": period_text, "challenge": encode_field_element_as_wire_text(challenge_field_element), "ticket": encode_field_element_as_wire_text(ticket),
    "line_value": encode_field_element_as_wire_text(line_value),
    "proof": encode_snarkjs_proof_object_as_presentation_proof_text(proof_and_public_signals.proof_in_snarkjs_json_form)}
  return {member_name: presentation[member_name] for member_name in recipe_definition.presentation_member_names}


# -------------------------------------------------------------------------------------------------------------------------------------------- verifier

def verify_speed_limit_presentation_or_reject(
    recipe_definition: RecipeDefinition, *, presentation: Any, relying_party_origin: Any, period_text: Any, request_text: Any, expected_challenge: Any, ticket_limit_per_period: int,
    trusted_signed_list_roots: Any, maximum_root_age_in_seconds: int, minimum_list_size: int, challenge_registry: Optional[SingleUseChallengeRegistry],
    seen_ticket_registry: Optional[SeenTicketRegistry], now_unix_seconds: Optional[int],
    groth16_verification_engine: Optional[Groth16ProofVerificationEngine]) -> VerifiedSpeedLimitPresentation:
  """Raises PresentationRejectedWithReasonCode (the first failing check of spec/error_codes.json "verification_order") or returns what the proof established."""
  raise_unless_valid_speed_limit(ticket_limit_per_period)
  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1)
  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0)
  now = int(time.time()) if now_unix_seconds is None else require_non_negative_integer_option("now_unix_seconds", now_unix_seconds, 0)

  reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members(presentation, recipe_definition)
  if not isinstance(presentation["period"], str):
    raise PresentationRejectedWithReasonCode("presentation_field_malformed")
  presented_list_root = decode_wire_field_element_member_or_reject(presentation, "list_root")
  presented_challenge = decode_wire_field_element_member_or_reject(presentation, "challenge")
  presented_ticket = decode_wire_field_element_member_or_reject(presentation, "ticket")
  presented_line_value = decode_wire_field_element_member_or_reject(presentation, "line_value")

  try:
    canonical_origin = canonicalize_origin_text(relying_party_origin)
  except (ValueError, TypeError):
    raise PresentationRejectedWithReasonCode("relying_party_origin_invalid") from None
  try:
    build_scope_string_from_origin_and_period_text(canonical_origin, period_text)  # validates the period text (the result is not used here)
  except (ValueError, TypeError):
    raise PresentationRejectedWithReasonCode("speed_limit_period_invalid") from None
  try:
    convert_text_to_field_element_by_purpose("request", request_text)  # validates the request text (the result is not used here)
  except (ValueError, TypeError):
    raise PresentationRejectedWithReasonCode("speed_limit_request_invalid") from None
  expected_challenge_field_element = decode_expected_challenge_or_reject(expected_challenge)
  try:
    expected_line_point = derive_speed_limit_line_point_from_challenge_and_request_text(expected_challenge_field_element, request_text)
  except SpeedLimitLinePointIsZero:
    raise PresentationRejectedWithReasonCode("speed_limit_line_point_is_zero") from None
  expected_epoch = derive_speed_limit_epoch_from_origin_and_period_text(canonical_origin, period_text)
  if presentation["scope"] != expected_epoch.scope_text:
    raise PresentationRejectedWithReasonCode("scope_mismatch")
  if presentation["period"] != period_text:
    raise PresentationRejectedWithReasonCode("speed_limit_period_mismatch")
  if presented_challenge != expected_challenge_field_element:
    raise PresentationRejectedWithReasonCode("challenge_mismatch")
  trusted_root: TrustedSignedListRoot = select_newest_trusted_root_of_the_presented_list_or_reject(
    presentation["list"], presented_list_root, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size, recipe_definition.tree_depth, now)
  proof = decode_proof_text_into_snarkjs_proof_object_or_reject(presentation["proof"])
  public_values: Dict[str, int] = {"list_root": trusted_root.root, "ticket": presented_ticket, "line_value": presented_line_value, "epoch": expected_epoch.epoch_field_element,
                                   "line_point": expected_line_point, "limit": ticket_limit_per_period}
  reject_unless_groth16_proof_verifies(
    get_default_groth16_verification_engine() if groth16_verification_engine is None else groth16_verification_engine, load_bundled_verification_key(recipe_definition), proof,
    build_public_signal_decimal_texts_in_circuit_order(recipe_definition, public_values))
  seen_tickets = DEFAULT_SEEN_TICKET_REGISTRY_FOR_THIS_PROCESS if seen_ticket_registry is None else seen_ticket_registry  # `is None`: an empty custom registry is still the caller's
  if seen_tickets.presentation_belongs_to_an_agent_whose_key_was_recovered(expected_epoch.epoch_field_element, presented_ticket, expected_line_point, presented_line_value):
    raise PresentationRejectedWithReasonCode("speed_limit_agent_banned_for_this_period")
  challenges = DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS if challenge_registry is None else challenge_registry
  if not challenges.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)):
    raise PresentationRejectedWithReasonCode("challenge_already_used")
  recording_outcome = seen_tickets.record_the_use_of_a_ticket_in_one_atomic_step(expected_epoch.epoch_field_element, presented_ticket, expected_line_point, presented_line_value)
  if recording_outcome.outcome_name != OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED:
    raise SpeedLimitPresentationRejected("speed_limit_ticket_already_used", recording_outcome.recovered_agent_key)
  return VerifiedSpeedLimitPresentation(encode_field_element_as_wire_text(presented_ticket))
