// R1 Scoped Nickname Presentation with a hardware key (Level B; draft Section 3.1 and Appendix B, "The hardware key (Level B), for any recipe built on a secret"). EXPERIMENTAL.
// Mirror of the Python module of the same name; see its header for the full description.
//
// The same presentation as R1, and in addition the agent proves that the entry on the list is bound to a HARDWARE KEY and that this key has just signed the service's challenge.
// Two key types: "p256" and "rsa_2048".
//
//   // agent side: the signer is the application's or the device's (async or plain) function from the 32-octet digest to the signature octets
//   const presentation = await create_scoped_nickname_with_hardware_key_presentation({
//     hardware_key_type_name: "p256", secret_scalar, hardware_public_key, hardware_signer: device_signs_this_digest, published_list_text, signed_root_record: newest_signed_root,
//     trusted_publisher_public_keys_hexadecimal: [publisher_key], relying_party_origin: "https://shop.example", challenge });
//   // relying party side
//   const outcome = await verify_scoped_nickname_with_hardware_key_presentation({
//     hardware_key_type_name: "p256", presentation: body, relying_party_origin: "https://shop.example", nickname_period: "2026-12", expected_challenge: challenge_sent_to_this_agent,
//     trusted_signed_list_roots: roots });
//   if (!outcome.is_valid) { return reject(outcome.reason_for_rejection); }
//
// A P-256 proof needs a Node process with a large heap (for example `node --max-old-space-size=12000`); a short-lived script calls
// shut_down_the_worker_threads_that_snarkjs_keeps_for_proving() (javascript/src/engines/snarkjs_groth16_engines.mjs) after its last proof so that Node can exit by itself.
import { NAME_OF_THE_P256_HARDWARE_KEY_TYPE, NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE } from "../../../javascript/src/core/hardware_key_arithmetic_for_level_b.mjs";
import { DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, DEFAULT_MINIMUM_LIST_SIZE } from "../../../javascript/src/core/protocol_conventions_and_encodings.mjs";
import { get_recipe_definition } from "../../../javascript/src/core/recipe_definitions_and_circuit_parameter_files.mjs";
import { PresentationRejectedWithReasonCode } from "../../../javascript/src/presentations/common_presentation_verification_steps.mjs";
import { create_hardware_key_presentation, verify_hardware_key_presentation_or_reject } from "../../../javascript/src/presentations/hardware_key_presentations.mjs";
import { PresentationCannotBeCreated } from "../../../javascript/src/presentations/list_membership_presentations.mjs";

export { PresentationCannotBeCreated };
export const RECIPE_DEFINITIONS_BY_HARDWARE_KEY_TYPE_NAME = Object.freeze({
  [NAME_OF_THE_P256_HARDWARE_KEY_TYPE]: get_recipe_definition("scoped-nickname-with-p256-hardware-key-presentation"),
  [NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE]: get_recipe_definition("scoped-nickname-with-rsa-2048-hardware-key-presentation"),
});

export function read_the_recipe_definition_of_a_hardware_key_type_name(hardware_key_type_name) {
  // An unknown name is the application's own configuration error, not something a presentation can cause: it throws instead of rejecting.
  if (typeof hardware_key_type_name !== "string" || !Object.prototype.hasOwnProperty.call(RECIPE_DEFINITIONS_BY_HARDWARE_KEY_TYPE_NAME, hardware_key_type_name)) {
    throw new RangeError(`hardware_key_type_name must be one of ${JSON.stringify(Object.keys(RECIPE_DEFINITIONS_BY_HARDWARE_KEY_TYPE_NAME).sort())}`);
  }
  return RECIPE_DEFINITIONS_BY_HARDWARE_KEY_TYPE_NAME[hardware_key_type_name];
}

export async function create_scoped_nickname_with_hardware_key_presentation({
  hardware_key_type_name, secret_scalar, hardware_public_key, hardware_signer, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin,
  nickname_period = "", challenge, minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE, maximum_root_age_in_seconds = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, now_unix_seconds = undefined,
  groth16_proof_generation_engine = undefined }) {
  // Agent side. `relying_party_origin` must be the origin the agent itself has authenticated (rule 1); `challenge` is the wire text the service sent for this attempt.
  // `hardware_signer(digest_octets)` is called once, after every refusal that needs no device, and returns the signature octets (P-256: 64 octets r||s or a DER signature; RSA-2048:
  // 256 octets, PKCS#1 v1.5 over the SHA-256 digest). Throws PresentationCannotBeCreated (with a reason_code) rather than produce a presentation that no honest verifier would accept.
  return create_hardware_key_presentation(read_the_recipe_definition_of_a_hardware_key_type_name(hardware_key_type_name), {
    secret_scalar, hardware_public_key, hardware_signer, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin, nickname_period,
    challenge, minimum_list_size, maximum_root_age_in_seconds, now_unix_seconds, groth16_proof_generation_engine });
}

export async function verify_scoped_nickname_with_hardware_key_presentation({
  hardware_key_type_name, presentation, relying_party_origin, nickname_period = "", expected_challenge, trusted_signed_list_roots,
  maximum_root_age_in_seconds = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE, challenge_registry = undefined, now_unix_seconds = undefined,
  groth16_verification_engine = undefined }) {
  // Relying party side. `hardware_key_type_name` is the key type of the lists that this service accepts (a presentation of the other recipe is rejected). `relying_party_origin` and
  // `nickname_period` are the service's OWN values (rule 1: a scope is never taken from the presentation or the presenter). `trusted_signed_list_roots` are values produced by
  // trust_signed_list_root(s) (rules 4 and 5). The first failing check decides the reason (spec/error_codes.json).
  // Returns { is_valid, reason_for_rejection, nickname }: is_valid is true only when every check passed (and the challenge has now been spent).
  const recipe_definition = read_the_recipe_definition_of_a_hardware_key_type_name(hardware_key_type_name);
  try {
    const verified = await verify_hardware_key_presentation_or_reject(recipe_definition, {
      presentation, relying_party_origin, nickname_period, expected_challenge, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size,
      challenge_registry, now_unix_seconds, groth16_verification_engine });
    return { is_valid: true, reason_for_rejection: null, nickname: verified.nickname_wire_text };
  } catch (problem) {
    if (problem instanceof PresentationRejectedWithReasonCode) { return { is_valid: false, reason_for_rejection: problem.reason_code, nickname: null }; }
    throw problem;
  }
}
