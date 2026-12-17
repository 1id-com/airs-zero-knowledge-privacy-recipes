// R2 List Membership Property Proof (draft Section 5.2, Appendix B "List Membership (R2)"). Mirror of the Python module of the same name.
//
// The agent proves that its secret belongs to one entry of a published list, and nothing else: there is NO nickname and NO scope in this recipe, so two services cannot even link
// a visitor by a nickname. A fresh challenge binds the proof to this one attempt. Use it for "show your club card" gates, where the service only needs to know "on the list".
//
// The two functions are thin wrappers around javascript/src/presentations/list_membership_presentations.mjs (shared with R1 and R3); this file names the options and the result.
import { DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, DEFAULT_MINIMUM_LIST_SIZE } from "../../../javascript/src/core/protocol_conventions_and_encodings.mjs";
import { get_recipe_definition } from "../../../javascript/src/core/recipe_definitions_and_circuit_parameter_files.mjs";
import { PresentationRejectedWithReasonCode } from "../../../javascript/src/presentations/common_presentation_verification_steps.mjs";
import {
  PresentationCannotBeCreated, create_list_membership_presentation, verify_list_membership_presentation_or_reject } from "../../../javascript/src/presentations/list_membership_presentations.mjs";

export { PresentationCannotBeCreated };
export const RECIPE_DEFINITION = get_recipe_definition("list-membership-property-proof");

export async function create_list_membership_property_presentation({
  secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, challenge, minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE,
  maximum_root_age_in_seconds = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, now_unix_seconds = undefined, groth16_proof_generation_engine = undefined }) {
  // Agent side. Throws PresentationCannotBeCreated (with a reason_code) rather than produce a presentation that no honest verifier would accept.
  return create_list_membership_presentation(RECIPE_DEFINITION, {
    secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin: null, nickname_period: "", challenge,
    minimum_list_size, maximum_root_age_in_seconds, now_unix_seconds, groth16_proof_generation_engine });
}

export async function verify_list_membership_property_presentation({
  presentation, expected_challenge, trusted_signed_list_roots, maximum_root_age_in_seconds = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE,
  challenge_registry = undefined, now_unix_seconds = undefined, groth16_verification_engine = undefined }) {
  // Relying party side. Returns { is_valid, reason_for_rejection }: is_valid is true only when every check passed (and the challenge has now been spent);
  // reason_for_rejection is a code of spec/error_codes.json when is_valid is false, else null. The first failing check decides the reason.
  try {
    await verify_list_membership_presentation_or_reject(RECIPE_DEFINITION, {
      presentation, relying_party_origin: null, nickname_period: "", expected_challenge, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size,
      challenge_registry, now_unix_seconds, groth16_verification_engine });
    return { is_valid: true, reason_for_rejection: null };
  } catch (problem) {
    if (problem instanceof PresentationRejectedWithReasonCode) { return { is_valid: false, reason_for_rejection: problem.reason_code }; }
    throw problem;
  }
}
