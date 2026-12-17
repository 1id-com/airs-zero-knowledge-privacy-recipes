// R3 One Participation Per Hardware Unit (draft Section 5.3). Mirror of the Python module of the same name.
//
// R3 is R1 with a campaign in the scope slot: every list entry belongs to one hardware unit (one per canonical identifier, enforced by the list publisher), so the nickname
// H(label_scoped_nickname, scope, secret) is the same for every attempt by that unit in that campaign. The relying party records each accepted nickname EXACTLY ONCE: a second
// presentation by the same unit (even with a fresh challenge and a fresh proof) shows the same nickname and is refused. Two different campaigns give unrelated nicknames.
//
// R3 uses R1's circuit and parameters unchanged. The two functions are thin wrappers around javascript/src/presentations/list_membership_presentations.mjs; this file adds the registry.
import {
  DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, DEFAULT_MINIMUM_LIST_SIZE, build_scope_string_from_origin_and_period_text } from "../../../javascript/src/core/protocol_conventions_and_encodings.mjs";
import { get_recipe_definition } from "../../../javascript/src/core/recipe_definitions_and_circuit_parameter_files.mjs";
import { PresentationRejectedWithReasonCode } from "../../../javascript/src/presentations/common_presentation_verification_steps.mjs";
import {
  PresentationCannotBeCreated, create_list_membership_presentation, verify_list_membership_presentation_or_reject } from "../../../javascript/src/presentations/list_membership_presentations.mjs";

export { PresentationCannotBeCreated };
export const RECIPE_DEFINITION = get_recipe_definition("one-participation-per-hardware-unit");

export class ParticipationRegistryHeldInProcessMemory {
  // Where a relying party remembers which nicknames have already taken part in a campaign (for tests, demonstrations and single-process services; forgets everything when the
  // process ends). Another implementation, for example one backed by a database, needs the same method and must make the check and the recording ONE atomic step (for example
  // a unique index): two simultaneous presentations by the same unit must not both be accepted. The method may return a Promise.
  constructor() {
    this._recorded_participations = new Set();
  }

  try_to_record_this_participation_exactly_once(scope_text, nickname_wire_text) {
    // true if this (campaign scope, nickname) was NOT recorded before and is now recorded; false if it was recorded before.
    const key = JSON.stringify([scope_text, nickname_wire_text]);
    if (this._recorded_participations.has(key)) { return false; }
    this._recorded_participations.add(key);
    return true;
  }

  number_of_participations_currently_recorded() {
    return this._recorded_participations.size;
  }
}

export const DEFAULT_PARTICIPATION_REGISTRY_FOR_THIS_PROCESS = new ParticipationRegistryHeldInProcessMemory();

export async function create_one_participation_presentation({
  secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin, campaign_identifier, challenge,
  minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE, maximum_root_age_in_seconds = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, now_unix_seconds = undefined, groth16_proof_generation_engine = undefined }) {
  // Agent side. The campaign identifier takes the place of R1's period text (it must not contain | or control characters).
  return create_list_membership_presentation(RECIPE_DEFINITION, {
    secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin, nickname_period: campaign_identifier, challenge,
    minimum_list_size, maximum_root_age_in_seconds, now_unix_seconds, groth16_proof_generation_engine });
}

export async function verify_one_participation_presentation({
  presentation, relying_party_origin, campaign_identifier, expected_challenge, trusted_signed_list_roots, maximum_root_age_in_seconds = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS,
  minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE, challenge_registry = undefined, participation_registry = undefined, now_unix_seconds = undefined, groth16_verification_engine = undefined }) {
  // Relying party side. Returns { is_valid, reason_for_rejection, nickname }. On success the unit's participation in this campaign is recorded: a second presentation by the same
  // unit is refused with `participation_already_recorded`.
  let verified;
  try {
    verified = await verify_list_membership_presentation_or_reject(RECIPE_DEFINITION, {
      presentation, relying_party_origin, nickname_period: campaign_identifier, expected_challenge, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size,
      challenge_registry, now_unix_seconds, groth16_verification_engine });
  } catch (problem) {
    if (problem instanceof PresentationRejectedWithReasonCode) { return { is_valid: false, reason_for_rejection: problem.reason_code, nickname: null }; }
    throw problem;
  }
  const registry = participation_registry ?? DEFAULT_PARTICIPATION_REGISTRY_FOR_THIS_PROCESS;
  const scope_text = build_scope_string_from_origin_and_period_text(relying_party_origin, campaign_identifier); // valid: the verification above derived the same scope
  if (!(await registry.try_to_record_this_participation_exactly_once(scope_text, verified.nickname_wire_text))) {
    return { is_valid: false, reason_for_rejection: "participation_already_recorded", nickname: null };
  }
  return { is_valid: true, reason_for_rejection: null, nickname: verified.nickname_wire_text };
}
