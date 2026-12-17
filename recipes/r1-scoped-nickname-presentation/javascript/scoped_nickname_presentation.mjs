// R1 Scoped Nickname Presentation (draft Section 5.1, Appendix B "Scoped Nickname (R1)"). Mirror of the Python module of the same name.
//
// The agent proves, without revealing which entry is its own, that its secret belongs to one entry of a published list, and shows a nickname that only this service (and period)
// can compute: nickname = H(label_scoped_nickname, scope, secret). The same agent gets the same nickname from the same service in the same period and an unrelated one elsewhere.
//
//   const outcome = await verify_scoped_nickname_presentation({ presentation: body, relying_party_origin: "https://shop.example", nickname_period: "2026-12",
//                                                               expected_challenge: challenge_sent_to_this_agent, trusted_signed_list_roots: roots });
//   if (!outcome.is_valid) { return reject(outcome.reason_for_rejection); }
//   remember_agent_by_nickname(outcome.nickname);
//
// The two functions are thin wrappers around javascript/src/presentations/list_membership_presentations.mjs (shared with R2 and R3); this file names the options and the result.
import { DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, DEFAULT_MINIMUM_LIST_SIZE } from "../../../javascript/src/core/protocol_conventions_and_encodings.mjs";
import { get_recipe_definition } from "../../../javascript/src/core/recipe_definitions_and_circuit_parameter_files.mjs";
import { PresentationRejectedWithReasonCode } from "../../../javascript/src/presentations/common_presentation_verification_steps.mjs";
import {
  PresentationCannotBeCreated, create_list_membership_presentation, verify_list_membership_presentation_or_reject } from "../../../javascript/src/presentations/list_membership_presentations.mjs";

export { PresentationCannotBeCreated };
export const RECIPE_DEFINITION = get_recipe_definition("scoped-nickname-presentation");

export async function create_scoped_nickname_presentation({
  secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin, nickname_period = "", challenge,
  minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE, maximum_root_age_in_seconds = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, now_unix_seconds = undefined, groth16_proof_generation_engine = undefined }) {
  // Agent side. `relying_party_origin` must be the origin the agent itself has authenticated (rule 1); `challenge` is the wire text the service sent for this attempt.
  // Throws PresentationCannotBeCreated (with a reason_code) rather than produce a presentation that no honest verifier would accept.
  return create_list_membership_presentation(RECIPE_DEFINITION, {
    secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin, nickname_period, challenge,
    minimum_list_size, maximum_root_age_in_seconds, now_unix_seconds, groth16_proof_generation_engine });
}

export async function verify_scoped_nickname_presentation({
  presentation, relying_party_origin, nickname_period = "", expected_challenge, trusted_signed_list_roots, maximum_root_age_in_seconds = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS,
  minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE, challenge_registry = undefined, now_unix_seconds = undefined, groth16_verification_engine = undefined }) {
  // Relying party side. `relying_party_origin` and `nickname_period` are the service's OWN values (rule 1: a scope is never taken from the presentation or the presenter).
  // `trusted_signed_list_roots` are values produced by trust_signed_list_root(s) (rules 4 and 5). The first failing check decides the reason (spec/error_codes.json).
  // Returns { is_valid, reason_for_rejection, nickname }: is_valid is true only when every check passed (and the challenge has now been spent); reason_for_rejection is a code of
  // spec/error_codes.json when is_valid is false, else null; nickname is the wire text of the agent's nickname at this service and period, only when is_valid.
  try {
    const verified = await verify_list_membership_presentation_or_reject(RECIPE_DEFINITION, {
      presentation, relying_party_origin, nickname_period, expected_challenge, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size,
      challenge_registry, now_unix_seconds, groth16_verification_engine });
    return { is_valid: true, reason_for_rejection: null, nickname: verified.nickname_wire_text };
  } catch (problem) {
    if (problem instanceof PresentationRejectedWithReasonCode) { return { is_valid: false, reason_for_rejection: problem.reason_code, nickname: null }; }
    throw problem;
  }
}
