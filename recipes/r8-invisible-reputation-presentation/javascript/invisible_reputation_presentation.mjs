// R8 Invisible Reputation: a refusal list that the refused cannot be traced through (draft Section 5.8, Appendix A and B). Mirror of the Python module of the same name.
//
// Relying parties (the issuers) leave signed MARKS against the tickets of visits that went wrong; a Mark Publisher publishes them without any agent identifier. An agent that wants to be
// served proves, without showing which marks are its own, that the marks which ARE its own and come from an issuer the service trusts add up to LESS than the weight at which the service
// refuses. Nothing else is shown: not the marks, not the total, not which issuers marked the agent. The service decides its own policy (its trusted issuers and its refusal weight) and the
// agent cannot change it.
//
//   // the relying party, for each visit (the draft's step 4: shop B):
//   const challenge = generate_fresh_challenge_wire_text();                       // sent to the agent
//   const result = await verify_invisible_reputation_presentation({
//     presentation: body, relying_party_origin: "https://shop-b.example", period_text: "2026-12", expected_challenge: challenge,
//     trusted_issuers: ["https://shop-a.example", "https://shop-c.example"], refuse_at: 3, marks_list_name: "https://registrar.example/marks/bad",
//     trusted_signed_list_roots: list_roots, trusted_signed_marks_roots: marks_roots });
//   if (!result.is_valid) { refuse(result.reason_for_rejection); }
//   keep(result.ticket, result.scope, result.challenge);                          // all that is needed to mark this visit later (rule 6: and nothing else)
//
//   // the agent:
//   const body = await create_invisible_reputation_presentation({
//     secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, published_marks_list_text, signed_marks_root_record,
//     trusted_mark_publisher_public_keys_hexadecimal, relying_party_origin: "https://shop-b.example", period_text: "2026-12", challenge,
//     trusted_issuers: ["https://shop-a.example", "https://shop-c.example"], refuse_at: 3 });
//
// `mark_capacity` (16 or 64) selects the circuit: the marks list of a Mark Publisher holds at most that many marks (16 by default). When the agent's own marks reach `refuse_at` it is told
// so (PresentationCannotBeCreated, reason_code `agent_marks_reach_the_refusal_weight`), because no proof of that policy exists; the marks that are its own are found with
// `find_the_marks_of_a_list_that_are_owned_by_the_holder_of_this_secret`. The two functions are thin wrappers around javascript/src/presentations/invisible_reputation_presentations.mjs.
import {
  DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, DEFAULT_MINIMUM_LIST_SIZE } from "../../../javascript/src/core/protocol_conventions_and_encodings.mjs";
import { get_recipe_definition } from "../../../javascript/src/core/recipe_definitions_and_circuit_parameter_files.mjs";
import { PresentationRejectedWithReasonCode } from "../../../javascript/src/presentations/common_presentation_verification_steps.mjs";
import {
  create_invisible_reputation_presentation as create_the_invisible_reputation_presentation_in_the_core, verify_invisible_reputation_presentation_or_reject }
  from "../../../javascript/src/presentations/invisible_reputation_presentations.mjs";
import { PresentationCannotBeCreated } from "../../../javascript/src/presentations/list_membership_presentations.mjs";

export { PresentationCannotBeCreated };
export const DEFAULT_MARK_CAPACITY = 16;
const RECIPE_DEFINITIONS_BY_MARK_CAPACITY = new Map([
  [16, get_recipe_definition("invisible-reputation-16-marks")],
  [64, get_recipe_definition("invisible-reputation-64-marks")]]);

function recipe_definition_of_this_mark_capacity(mark_capacity) {
  if (typeof mark_capacity !== "number" || !RECIPE_DEFINITIONS_BY_MARK_CAPACITY.has(mark_capacity)) {
    throw new RangeError("mark_capacity must be one of " + [...RECIPE_DEFINITIONS_BY_MARK_CAPACITY.keys()].sort((left, right) => left - right).join(", "));
  }
  return RECIPE_DEFINITIONS_BY_MARK_CAPACITY.get(mark_capacity);
}

export async function create_invisible_reputation_presentation({
  secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, published_marks_list_text, signed_marks_root_record,
  trusted_mark_publisher_public_keys_hexadecimal, relying_party_origin, period_text = "", challenge, trusted_issuers, refuse_at, mark_capacity = DEFAULT_MARK_CAPACITY,
  minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE, maximum_root_age_in_seconds = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, now_unix_seconds = undefined, groth16_proof_generation_engine = undefined }) {
  // Agent side. `relying_party_origin` must be the origin the agent itself has authenticated (rule 1); `challenge` is the wire text the service sent for this visit; `trusted_issuers`
  // (at most 8 canonical origins) and `refuse_at` are the service's policy (it publishes them, and checks that the presentation repeats them). Throws PresentationCannotBeCreated (with a
  // reason_code) rather than produce a presentation that no honest verifier would accept.
  return create_the_invisible_reputation_presentation_in_the_core(recipe_definition_of_this_mark_capacity(mark_capacity), {
    secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, published_marks_list_text, signed_marks_root_record,
    trusted_mark_publisher_public_keys_hexadecimal, relying_party_origin, period_text, challenge, trusted_issuers, refuse_at, minimum_list_size, maximum_root_age_in_seconds, now_unix_seconds,
    groth16_proof_generation_engine });
}

export async function verify_invisible_reputation_presentation({
  presentation, relying_party_origin, period_text = "", expected_challenge, trusted_issuers, refuse_at, marks_list_name, trusted_signed_list_roots, trusted_signed_marks_roots,
  mark_capacity = DEFAULT_MARK_CAPACITY, maximum_root_age_in_seconds = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE, challenge_registry = undefined,
  now_unix_seconds = undefined, groth16_verification_engine = undefined }) {
  // Relying party side. `relying_party_origin`, `period_text`, `expected_challenge`, `trusted_issuers`, `refuse_at` and `marks_list_name` are the service's OWN values (rule 1: nothing the
  // presenter says decides them). `trusted_signed_list_roots` come from trust_signed_list_root(s) and `trusted_signed_marks_roots` from trust_signed_marks_root(s) (rules 4 and 5). The first
  // failing check decides the reason (spec/error_codes.json). On success the challenge is spent (single use) and the ticket, scope and challenge of the visit are returned.
  // Returns { is_valid, reason_for_rejection, ticket, scope, challenge }.
  let verified;
  try {
    verified = await verify_invisible_reputation_presentation_or_reject(recipe_definition_of_this_mark_capacity(mark_capacity), {
      presentation, relying_party_origin, period_text, expected_challenge, trusted_issuers, refuse_at, marks_list_name, trusted_signed_list_roots, trusted_signed_marks_roots,
      maximum_root_age_in_seconds, minimum_list_size, challenge_registry, now_unix_seconds, groth16_verification_engine });
  } catch (problem) {
    if (problem instanceof PresentationRejectedWithReasonCode) {
      return { is_valid: false, reason_for_rejection: problem.reason_code, ticket: null, scope: null, challenge: null };
    }
    throw problem;
  }
  return { is_valid: true, reason_for_rejection: null, ticket: verified.ticket_wire_text, scope: verified.scope_text, challenge: verified.challenge_wire_text };
}
