// R5 Break-Glass Seal (EXPERIMENTAL; draft Section 5.5, Appendix B "Break-Glass Seal (R5)"). Mirror of the Python module of the same name.
//
// The agent proves, as in R1, that it is on a published list under a scoped nickname, and adds a BOX in which its canonical identifier is sealed for the Disclosure Agent named by the
// relying party's published policy. The relying party and everybody else see only the nickname and a box that they cannot open; a Disclosure Agent that is built to open a box only on a
// request that its own rules allow (a court order, a safety rule), and to log every request in a chain, can open it. R5 is EXPERIMENTAL: the box construction is not independently reviewed.
//
//   // the relying party, for each attempt (the key is the one in its OWN published policy; it is never read from the presentation):
//   const result = await verify_sealed_identifier_presentation({ presentation: body, relying_party_origin: "https://shop.example", nickname_period: "2026-12", expected_challenge: challenge,
//                                                                disclosure_agent_public_key: POLICY_KEY, trusted_signed_list_roots: roots });
//   if (!result.is_valid) { refuse(result.reason_for_rejection); }
//   keep(result.nickname, result.box);          // the box goes to the Disclosure Agent only on a request that the agent's rules allow
//
//   // the agent (the list is a sealed-identifier list: its entries were made by the publisher from the commitment and the agent's canonical identifier):
//   const body = await create_sealed_identifier_presentation({ secret_scalar, canonical_identifier_text: "urn:aid:global:id-...", published_list_text, signed_root_record,
//                                                              trusted_publisher_public_keys_hexadecimal, relying_party_origin: "https://shop.example", nickname_period: "2026-12",
//                                                              challenge, disclosure_agent_public_key: POLICY_KEY });
//
// The two functions are thin wrappers around javascript/src/presentations/sealed_identifier_presentations.mjs; this file names the options and the result.
import { DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, DEFAULT_MINIMUM_LIST_SIZE } from "../../../javascript/src/core/protocol_conventions_and_encodings.mjs";
import { get_recipe_definition } from "../../../javascript/src/core/recipe_definitions_and_circuit_parameter_files.mjs";
import { PresentationRejectedWithReasonCode } from "../../../javascript/src/presentations/common_presentation_verification_steps.mjs";
import { PresentationCannotBeCreated } from "../../../javascript/src/presentations/list_membership_presentations.mjs";
import {
  create_sealed_identifier_presentation as create_the_sealed_identifier_presentation_in_the_core, verify_sealed_identifier_presentation_or_reject }
  from "../../../javascript/src/presentations/sealed_identifier_presentations.mjs";

export { PresentationCannotBeCreated };
export const RECIPE_DEFINITION = get_recipe_definition("sealed-identifier-for-disclosure-agent");

export async function create_sealed_identifier_presentation({
  secret_scalar, canonical_identifier_text, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin, nickname_period = "", challenge,
  disclosure_agent_public_key, minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE, maximum_root_age_in_seconds = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, now_unix_seconds = undefined,
  groth16_proof_generation_engine = undefined, ephemeral_secret_scalar_for_tests_only = undefined }) {
  // Agent side. `relying_party_origin` must be the origin the agent itself has authenticated (rule 1); `challenge` is the wire text the service sent for this attempt;
  // `disclosure_agent_public_key` is the [x, y] (bigints) of the key in the relying party's policy (the verifier compares it with its own copy); `canonical_identifier_text` is the agent's own
  // identifier (the one the list publisher bound into the agent's entry). The box randomness is drawn afresh for every presentation; `ephemeral_secret_scalar_for_tests_only` exists for
  // tests and must never be given in production. Throws PresentationCannotBeCreated (with a reason_code) rather than produce a presentation that no honest verifier would accept.
  return create_the_sealed_identifier_presentation_in_the_core(RECIPE_DEFINITION, {
    secret_scalar, canonical_identifier_text, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin, nickname_period, challenge,
    disclosure_agent_public_key, minimum_list_size, maximum_root_age_in_seconds, now_unix_seconds, groth16_proof_generation_engine, ephemeral_secret_scalar_for_tests_only });
}

export async function verify_sealed_identifier_presentation({
  presentation, relying_party_origin, nickname_period = "", expected_challenge, disclosure_agent_public_key, trusted_signed_list_roots,
  maximum_root_age_in_seconds = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE, challenge_registry = undefined, now_unix_seconds = undefined,
  groth16_verification_engine = undefined }) {
  // Relying party side. `relying_party_origin`, `nickname_period`, `expected_challenge` and `disclosure_agent_public_key` are the service's OWN values (rule 1: nothing the presenter says
  // decides them; a box made for another key is `disclosure_agent_key_mismatch`). `trusted_signed_list_roots` are values produced by trust_signed_list_root(s) (rules 4 and 5).
  // The first failing check decides the reason (spec/error_codes.json). A `disclosure_agent_public_key` that is not acceptable throws a RangeError (your configuration error).
  // Returns { is_valid, reason_for_rejection, nickname, box }: nickname (wire text) and box ([R x, R y, c] in wire form) are set only when is_valid.
  let verified;
  try {
    verified = await verify_sealed_identifier_presentation_or_reject(RECIPE_DEFINITION, {
      presentation, relying_party_origin, nickname_period, expected_challenge, disclosure_agent_public_key_of_this_verifiers_policy: disclosure_agent_public_key, trusted_signed_list_roots,
      maximum_root_age_in_seconds, minimum_list_size, challenge_registry, now_unix_seconds, groth16_verification_engine });
  } catch (problem) {
    if (problem instanceof PresentationRejectedWithReasonCode) { return { is_valid: false, reason_for_rejection: problem.reason_code, nickname: null, box: null }; }
    throw problem;
  }
  return { is_valid: true, reason_for_rejection: null, nickname: verified.nickname_wire_text, box: verified.box_wire_texts };
}
