// The LIBRARY-FACING half of the 1id identity signer adapter for Level B (DECISIONS F58; gate C6.9). Mirror of python/airs_zero_knowledge_privacy_recipes/agent/level_b_signers_that_use_the_one_id_identity_signer.py:
// see it for the full explanation. In short: it reads the identity's PUBLIC key from the leaf (the first certificate) of the identity's certificate chain and refuses a key that Level B cannot use before
// anything is signed; and it makes the `hardware_signer` of ONE Level B presentation: a function that signs only the digest of the Level B message of its own challenge, asks the 1id identity signer exactly
// once (handing it the MESSAGE, because the 1id signers hash inside), checks the signature under the identity's public key and only then returns it. No private key is read here and no network is used.
import { X509Certificate, createHash } from "node:crypto";
import {
  NAME_OF_THE_P256_HARDWARE_KEY_TYPE, NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE, NAMES_OF_THE_HARDWARE_KEY_TYPES, RSA_PUBLIC_EXPONENT, compute_the_level_b_signed_message_octets,
  read_a_hardware_public_key_from_a_json_web_key_or_refuse, verify_a_hardware_signature_over_the_challenge_digest,
} from "../core/hardware_key_arithmetic_for_level_b.mjs";
import { decode_challenge_from_wire_text } from "../core/protocol_conventions_and_encodings.mjs";
import {
  MessageSignatureOfTheOneIdIdentityKey, NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_HELPER_BINARY, OneIdIdentitySignerRefused, find_the_one_id_helper_binary_that_is_installed_in_the_credentials_directory,
  make_a_message_signer_that_starts_the_one_id_helper_binary, read_the_public_identity_facts_from_the_one_id_credentials_file,
} from "./one_id_identity_message_signers.mjs";

// The short names of the signature schemes (as the 1id SDKs name them) that each Level B key type can have: RSASSA-PKCS1-v1_5 with SHA-256, and ECDSA over P-256 with SHA-256.
export const NAMES_OF_THE_SIGNATURE_SCHEME_BY_LEVEL_B_KEY_TYPE = Object.freeze({ [NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE]: "RS256", [NAME_OF_THE_P256_HARDWARE_KEY_TYPE]: "ES256" });
const PEM_BEGIN_MARKER_OF_A_CERTIFICATE = "-----BEGIN CERTIFICATE-----";
const PEM_END_MARKER_OF_A_CERTIFICATE = "-----END CERTIFICATE-----";

// ------------------------------------------------------------------------------------------------------------------------------------ the identity's public key

function read_the_leaf_of_one_certificate_chain_text_or_refuse(name_of_the_chain, chain_pem_text) {
  if (typeof chain_pem_text !== "string") { throw new OneIdIdentitySignerRefused("identity_certificate_chain_cannot_be_read", "a certificate chain is not a PEM text"); }
  const start_position = chain_pem_text.indexOf(PEM_BEGIN_MARKER_OF_A_CERTIFICATE);
  const end_position = chain_pem_text.indexOf(PEM_END_MARKER_OF_A_CERTIFICATE);
  if (start_position < 0 || end_position < start_position) { throw new OneIdIdentitySignerRefused("identity_certificate_chain_cannot_be_read", "a certificate chain has no PEM certificate"); }
  let leaf_certificate;
  let public_key;
  let public_key_info_in_der_form;
  try {
    // the leaf is the FIRST certificate of the chain (the rule of the 1id SDKs)
    leaf_certificate = new X509Certificate(chain_pem_text.slice(start_position, end_position + PEM_END_MARKER_OF_A_CERTIFICATE.length));
    public_key = leaf_certificate.publicKey;
    public_key_info_in_der_form = public_key.export({ type: "spki", format: "der" });
  } catch (problem) {
    throw new OneIdIdentitySignerRefused("identity_certificate_chain_cannot_be_read", "the first certificate of a chain cannot be parsed");
  }
  const subject_lines = String(leaf_certificate.subject).split("\n");
  const common_name_line = subject_lines.find((line) => line.startsWith("CN="));
  let hardware_public_key = null;
  let description = `key of the kind ${public_key.asymmetricKeyType}`;
  const key_details = public_key.asymmetricKeyDetails || {};
  if (public_key.asymmetricKeyType === "rsa") {
    description = `RSA key of ${key_details.modulusLength} bits with the public exponent ${key_details.publicExponent}`;
    if (key_details.modulusLength === 2048 && key_details.publicExponent === RSA_PUBLIC_EXPONENT) {
      hardware_public_key = read_a_hardware_public_key_from_a_json_web_key_or_refuse(public_key.export({ format: "jwk" }), NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE);
    }
  } else if (public_key.asymmetricKeyType === "ec") {
    description = `EC key of the curve ${key_details.namedCurve}`;
    if (key_details.namedCurve === "prime256v1") {
      hardware_public_key = read_a_hardware_public_key_from_a_json_web_key_or_refuse(public_key.export({ format: "jwk" }), NAME_OF_THE_P256_HARDWARE_KEY_TYPE);
    }
  }
  return {
    name_of_the_certificate_chain: name_of_the_chain, public_key_info_in_der_form, hardware_public_key_or_null_when_level_b_cannot_use_the_key: hardware_public_key,
    description_of_the_key_for_a_refusal: description, subject_common_name: common_name_line === undefined ? null : common_name_line.slice(3),
    sha256_hexadecimal_of_the_certificate: createHash("sha256").update(leaf_certificate.raw).digest("hex") };
}

export function read_the_level_b_public_key_of_the_one_id_identity_or_refuse(certificate_chain_pem_texts_by_name, name_of_the_chain_to_use) {
  // The public key of the leaf certificate of the identity's chain (see the Python function of this name for the rules): more than one DISTINCT leaf key and no chain named is
  // `identity_key_is_ambiguous`; a key that Level B cannot use is `identity_key_type_is_not_supported_by_level_b`; nothing has been signed at that point.
  // (an array is an object in JavaScript but not a mapping: the Python function refuses a list, so this one refuses an array the same way; gate C6.9 compares the two)
  if (certificate_chain_pem_texts_by_name === null || typeof certificate_chain_pem_texts_by_name !== "object" || Array.isArray(certificate_chain_pem_texts_by_name) || Object.keys(certificate_chain_pem_texts_by_name).length === 0) {
    throw new OneIdIdentitySignerRefused("no_identity_certificate_chain_is_stored", "the credentials hold no identity certificate chain, so the identity's public key is not known");
  }
  const has_a_chain_name = name_of_the_chain_to_use !== undefined && name_of_the_chain_to_use !== null;
  if (has_a_chain_name && !Object.hasOwn(certificate_chain_pem_texts_by_name, name_of_the_chain_to_use)) {
    throw new OneIdIdentitySignerRefused("named_certificate_chain_does_not_exist", "there is no certificate chain with the name that was asked for");
  }
  const names_of_the_chains_to_read = has_a_chain_name ? [name_of_the_chain_to_use] : Object.keys(certificate_chain_pem_texts_by_name).sort();
  const readings = names_of_the_chains_to_read.map((name) => read_the_leaf_of_one_certificate_chain_text_or_refuse(name, certificate_chain_pem_texts_by_name[name]));
  const distinct_readings = [];
  for (const reading of readings) {
    if (distinct_readings.every((kept) => Buffer.compare(reading.public_key_info_in_der_form, kept.public_key_info_in_der_form) !== 0)) { distinct_readings.push(reading); }
  }
  if (distinct_readings.length > 1) {
    throw new OneIdIdentitySignerRefused("identity_key_is_ambiguous", `the certificate chains hold ${distinct_readings.length} different leaf keys; name the chain to use`);
  }
  const chosen = distinct_readings[0];
  if (chosen.hardware_public_key_or_null_when_level_b_cannot_use_the_key === null) {
    throw new OneIdIdentitySignerRefused("identity_key_type_is_not_supported_by_level_b",
      `the leaf key of the identity is a ${chosen.description_of_the_key_for_a_refusal}; Level B takes RSA-2048 (exponent 65537) and P-256`);
  }
  return Object.freeze({
    hardware_public_key: chosen.hardware_public_key_or_null_when_level_b_cannot_use_the_key, name_of_the_certificate_chain: chosen.name_of_the_certificate_chain,
    leaf_certificate_subject_common_name: chosen.subject_common_name, sha256_hexadecimal_of_the_leaf_certificate_in_der_form: chosen.sha256_hexadecimal_of_the_certificate });
}

// ------------------------------------------------------------------------------------------------------------------------------------------- the digest signer

export function make_a_level_b_digest_signer_for_one_challenge_that_asks_the_one_id_identity_signer(message_signer, hardware_public_key, challenge) {
  // The `hardware_signer` of ONE Level B presentation (see the Python class of the same job): called by the prover with the 32-octet digest of the Level B message of the challenge, it refuses any
  // digest but that one (the 1id signer is not asked), refuses a second use, asks the 1id signer to sign the MESSAGE, checks the signature scheme and the signature under the identity's public key, and
  // only then returns the signature octets. The function carries `number_of_times_the_one_id_identity_signer_was_asked`, `reason_code_of_the_last_refusal` and
  // `record_of_the_signature_that_was_returned` as read-only properties. `challenge` is the wire text that is also given to the recipe function.
  if (typeof message_signer !== "function") { throw new TypeError("message_signer must be a function from the message octets to a MessageSignatureOfTheOneIdIdentityKey"); }
  if (hardware_public_key === null || typeof hardware_public_key !== "object" || !NAMES_OF_THE_HARDWARE_KEY_TYPES.includes(hardware_public_key.key_type_name)) {
    throw new TypeError("hardware_public_key must be a hardware public key of Level B");
  }
  let challenge_field_element;
  try {
    challenge_field_element = decode_challenge_from_wire_text(challenge);
  } catch (problem) {
    throw new OneIdIdentitySignerRefused("challenge_is_not_a_canonical_nonzero_field_element_in_wire_form", "the challenge is not in the wire form of a canonical nonzero field element");
  }
  const message_octets_of_this_challenge = compute_the_level_b_signed_message_octets(challenge_field_element);
  const digest_octets_of_this_challenge = createHash("sha256").update(message_octets_of_this_challenge).digest();
  const state = { number_of_times_the_one_id_identity_signer_was_asked: 0, reason_code_of_the_last_refusal: null, record_of_the_signature_that_was_returned: null };

  async function sign_once_after_every_check_or_refuse(digest_octets) {
    if (!(digest_octets instanceof Uint8Array)) { throw new OneIdIdentitySignerRefused("digest_is_not_a_bytes_value", "the digest that the prover hands to the signer is not a Buffer or a Uint8Array"); }
    if (Buffer.compare(Buffer.from(digest_octets), digest_octets_of_this_challenge) !== 0) {
      throw new OneIdIdentitySignerRefused("digest_is_not_the_level_b_digest_of_this_challenge",
        "this signer signs the Level B message of its own challenge only; the 1id identity signer was not asked");
    }
    if (state.number_of_times_the_one_id_identity_signer_was_asked >= 1) {
      throw new OneIdIdentitySignerRefused("this_digest_signer_signs_only_once", "this signer has already asked the 1id identity signer; make a new one for a new challenge");
    }
    state.number_of_times_the_one_id_identity_signer_was_asked += 1;
    const message_signature = await message_signer(Buffer.from(message_octets_of_this_challenge));
    if (!(message_signature instanceof MessageSignatureOfTheOneIdIdentityKey)) {
      throw new OneIdIdentitySignerRefused("message_signer_returned_something_else", "the message signer did not return a MessageSignatureOfTheOneIdIdentityKey");
    }
    const expected_scheme_short_name = NAMES_OF_THE_SIGNATURE_SCHEME_BY_LEVEL_B_KEY_TYPE[hardware_public_key.key_type_name];
    const reported_scheme_short_name = message_signature.signature_scheme_short_name_or_none_when_not_reported;
    if (reported_scheme_short_name !== null && reported_scheme_short_name !== expected_scheme_short_name) {
      throw new OneIdIdentitySignerRefused("signature_scheme_does_not_match_the_identity_key_type", `the 1id signer reported the scheme '${reported_scheme_short_name}' but the key needs '${expected_scheme_short_name}'`);
    }
    if (!verify_a_hardware_signature_over_the_challenge_digest(hardware_public_key, digest_octets_of_this_challenge, message_signature.signature_octets)) {
      throw new OneIdIdentitySignerRefused("identity_signature_does_not_verify_under_the_identity_public_key", "the signature of the 1id signer is not valid for the identity's public key on this challenge");
    }
    state.record_of_the_signature_that_was_returned = message_signature;
    return message_signature.signature_octets;
  }

  async function sign_the_level_b_digest_of_this_challenge_once(digest_octets) {
    try {
      return await sign_once_after_every_check_or_refuse(digest_octets);
    } catch (problem) {
      if (problem instanceof OneIdIdentitySignerRefused) { state.reason_code_of_the_last_refusal = problem.reason_code; }
      throw problem;
    }
  }
  for (const property_name of Object.keys(state)) {
    Object.defineProperty(sign_the_level_b_digest_of_this_challenge_once, property_name, { get() { return state[property_name]; }, enumerable: true });
  }
  Object.defineProperty(sign_the_level_b_digest_of_this_challenge_once, "message_octets_of_this_challenge", { value: Buffer.from(message_octets_of_this_challenge), enumerable: true });
  Object.defineProperty(sign_the_level_b_digest_of_this_challenge_once, "digest_octets_of_this_challenge", { value: Buffer.from(digest_octets_of_this_challenge), enumerable: true });
  return sign_the_level_b_digest_of_this_challenge_once;
}

export function make_the_hardware_key_arguments_of_a_level_b_presentation_from_the_one_id_identity_of_this_machine(challenge, options = {}) {
  // One call for an agent (the JavaScript package has the helper route only): reads the identity's public facts (no secret), takes the leaf key of its certificate chain and makes the signer of this
  // challenge. `options`: route_name ("helper", the default), helper_binary_path (default: the one that the SDK installed in the credentials directory), signing_device_type ("tpm" or "piv"; default: the
  // identity's enrolled device), piv_serial_number, credentials_directory, name_of_the_chain_to_use, expected_helper_sha256_hexadecimal.
  const { route_name = NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_HELPER_BINARY, helper_binary_path, signing_device_type, piv_serial_number, credentials_directory, name_of_the_chain_to_use, expected_helper_sha256_hexadecimal } = options;
  if (route_name !== NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_HELPER_BINARY) {
    throw new OneIdIdentitySignerRefused("route_name_is_unknown", "the JavaScript package has the route `helper` only (the route `sdk` is in the Python package)");
  }
  const facts = read_the_public_identity_facts_from_the_one_id_credentials_file(credentials_directory);
  const public_key_reading = read_the_level_b_public_key_of_the_one_id_identity_or_refuse(facts.certificate_chain_pem_texts_by_name, name_of_the_chain_to_use);
  const chosen_helper_binary_path = helper_binary_path !== undefined ? helper_binary_path : find_the_one_id_helper_binary_that_is_installed_in_the_credentials_directory(credentials_directory);
  const chosen_device_type = signing_device_type !== undefined ? signing_device_type : (facts.local_signing_device_type || "tpm");
  const message_signer = make_a_message_signer_that_starts_the_one_id_helper_binary({
    helper_binary_path: chosen_helper_binary_path, signing_device_type: chosen_device_type, piv_serial_number, expected_helper_sha256_hexadecimal });
  const hardware_signer = make_a_level_b_digest_signer_for_one_challenge_that_asks_the_one_id_identity_signer(message_signer, public_key_reading.hardware_public_key, challenge);
  return Object.freeze({
    hardware_key_type_name: public_key_reading.hardware_public_key.key_type_name, hardware_public_key: public_key_reading.hardware_public_key, hardware_signer,
    public_key_reading, agent_identity_urn: facts.agent_identity_urn });
}
