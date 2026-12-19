// The sealing backend that seals an agent's per-list secrets to THE KEY THAT SIGNS THE AGENT'S 1ID IDENTITY (DECISIONS F63; contract RC-16; gate C8.8; the human's answer to Q5). Mirror of
// python/airs_zero_knowledge_privacy_recipes/agent/one_id_identity_signature_sealing_backend.py: see it for the full explanation.
//
// In short: to seal the secret of list L a fresh salt of 32 octets is drawn; the identity key signs the message `label || 0x00 || list name || 0x00 || salt`; the sealing key is HKDF-SHA-256 of the
// signature; the secret is sealed with AES-256-GCM under it. RSASSA-PKCS1-v1_5 is deterministic, so the same message gives the same signature on every later call and the key can be derived again. The
// sealed file holds the salt, the nonce, the ciphertext and the SHA-256 of the identity's public key, and NO signature and NO key. A key whose signatures are not deterministic (ECDSA: the P-256 keys of a
// YubiKey PIV slot and of the Secure Enclave) cannot seal this way: it is refused when the backend is made, and the backend also asks the signer TWICE when it seals and refuses unless both answers are
// the same, valid signature.
//
// The vault of this library is synchronous, so the message signer that this backend takes is a SYNCHRONOUS function from the message octets to a MessageSignatureOfTheOneIdIdentityKey (for the helper
// program: `make_a_message_signer_that_starts_the_one_id_helper_binary_and_waits_for_the_answer`). It is asked only for the sealing message of a list: nothing here lets a caller choose the message.
// Nothing in this file prints, logs or throws a secret, a signature or a key.
import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes } from "node:crypto";
import { NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE, NAMES_OF_THE_HARDWARE_KEY_TYPES, RSA_PUBLIC_EXPONENT, verify_a_hardware_signature_over_the_challenge_digest } from "../core/hardware_key_arithmetic_for_level_b.mjs";
import { PROTOCOL_CONVENTIONS } from "../core/protocol_conventions_and_encodings.mjs";
import { read_the_level_b_public_key_of_the_one_id_identity_or_refuse } from "./level_b_signers_that_use_the_one_id_identity_signer.mjs";
import {
  MessageSignatureOfTheOneIdIdentityKey, NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_HELPER_BINARY, OneIdIdentitySignerRefused, find_the_one_id_helper_binary_that_is_installed_in_the_credentials_directory,
  make_a_message_signer_that_starts_the_one_id_helper_binary_and_waits_for_the_answer, read_the_public_identity_facts_from_the_one_id_credentials_file,
} from "./one_id_identity_message_signers.mjs";
import { require_valid_list_name } from "./per_list_secret_vault.mjs";
import {
  SECRET_PLAINTEXT_OCTETS, SealedSecretCannotBeOpened, SecretSealingBackend, build_associated_data_octets_binding_a_sealed_secret_to_its_backend_and_list, decode_standard_base64_text_strictly,
} from "./secret_sealing_backends.mjs";

const BACKEND_SPECIFICATION = PROTOCOL_CONVENTIONS.agent_secret_vault.one_id_identity_signature_backend;
export const ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER = BACKEND_SPECIFICATION.identifier;
const SEALING_MESSAGE_LABEL_OCTETS_FOLLOWED_BY_ONE_ZERO_OCTET = Buffer.concat([Buffer.from(BACKEND_SPECIFICATION.sealing_message_label_text, "utf8"), Buffer.from([0])]);
export const SALT_OCTETS = Number(BACKEND_SPECIFICATION.salt_octets);
const SEALING_KEY_OCTETS = Number(BACKEND_SPECIFICATION.key_octets);
const NONCE_OCTETS = Number(BACKEND_SPECIFICATION.nonce_octets);
const TAG_OCTETS = Number(BACKEND_SPECIFICATION.tag_octets);
export const NAME_OF_THE_SIGNATURE_SCHEME_THAT_SEALS = "RS256";
export const NAMES_OF_THE_MEMBERS_THAT_THIS_BACKEND_WRITES = Object.freeze(["ciphertext_and_tag_base64", "identity_public_key_sha256_hexadecimal", "nonce_base64", "salt_base64"]);
const PATTERN_OF_A_SHA256_HEXADECIMAL_TEXT = /^[0-9a-f]{64}$/;
// DER of the AlgorithmIdentifier of rsaEncryption: SEQUENCE { OBJECT IDENTIFIER 1.2.840.113549.1.1.1, NULL } (RFC 8017 appendix A.1).
const DER_OCTETS_OF_THE_ALGORITHM_IDENTIFIER_OF_RSA_ENCRYPTION = Buffer.from("300d06092a864886f70d0101010500", "hex");

export class OneIdIdentitySealingRefused extends SealedSecretCannotBeOpened {
  // This backend refuses to seal or to open, for a named reason. `reason_code` is a short stable word; the message never contains a secret, a signature or a key. It is a SealedSecretCannotBeOpened, so
  // code that catches the vault's one error for an unopenable file catches this too; the reason codes of a signer that refused (OneIdIdentitySignerRefused) are passed on unchanged.
  constructor(reason_code, safe_message) {
    super(`${reason_code}: ${safe_message}`);
    this.name = "OneIdIdentitySealingRefused";
    this.reason_code = reason_code;
    this.safe_message = safe_message;
  }
}

// ------------------------------------------------------------------------------------------------------------------------------------------- the public key hash

function encode_one_der_element(tag_octet, content_octets) {
  const length = content_octets.length;
  let length_octets;
  if (length < 0x80) {
    length_octets = Buffer.from([length]);
  } else {
    let hexadecimal_length = length.toString(16);
    if (hexadecimal_length.length % 2 === 1) { hexadecimal_length = "0" + hexadecimal_length; }
    const length_as_octets = Buffer.from(hexadecimal_length, "hex");
    length_octets = Buffer.concat([Buffer.from([0x80 | length_as_octets.length]), length_as_octets]);
  }
  return Buffer.concat([Buffer.from([tag_octet]), length_octets, content_octets]);
}

function encode_a_non_negative_bigint_as_a_der_integer(value) {
  let hexadecimal_text = value.toString(16);
  if (hexadecimal_text.length % 2 === 1) { hexadecimal_text = "0" + hexadecimal_text; }
  let octets = Buffer.from(hexadecimal_text, "hex");
  if ((octets[0] & 0x80) !== 0) { octets = Buffer.concat([Buffer.from([0]), octets]); }
  return encode_one_der_element(0x02, octets);
}

export function encode_an_rsa_public_key_as_der_subject_public_key_info(modulus, public_exponent) {
  // The DER SubjectPublicKeyInfo of an RSA public key (RFC 5280 section 4.1.2.7 with the RSAPublicKey of RFC 8017 appendix A.1.1): the octets that `openssl rsa -pubin -outform DER` writes. Both arguments are BigInts.
  const rsa_public_key_octets = encode_one_der_element(0x30, Buffer.concat([encode_a_non_negative_bigint_as_a_der_integer(modulus), encode_a_non_negative_bigint_as_a_der_integer(public_exponent)]));
  return encode_one_der_element(0x30, Buffer.concat([DER_OCTETS_OF_THE_ALGORITHM_IDENTIFIER_OF_RSA_ENCRYPTION, encode_one_der_element(0x03, Buffer.concat([Buffer.from([0]), rsa_public_key_octets]))]));
}

export function compute_the_sha256_hexadecimal_of_the_der_public_key_of_an_rsa_2048_identity_key(identity_public_key) {
  return createHash("sha256").update(encode_an_rsa_public_key_as_der_subject_public_key_info(identity_public_key.rsa_modulus, RSA_PUBLIC_EXPONENT)).digest("hex");
}

export function build_the_sealing_message_octets_of_a_list(list_name, salt_octets) {
  // `label || 0x00 || list name || 0x00 || salt` (spec agent_secret_vault.one_id_identity_signature_backend.sealing_message).
  return Buffer.concat([SEALING_MESSAGE_LABEL_OCTETS_FOLLOWED_BY_ONE_ZERO_OCTET, Buffer.from(require_valid_list_name(list_name), "utf8"), Buffer.from([0]), Buffer.from(salt_octets)]);
}

export function derive_the_sealing_key_octets_from_a_signature(signature_octets, salt_octets, list_name) {
  // HKDF-SHA-256 (RFC 5869): input key material = the signature, salt = the salt, info = the associated data of the vault for this backend and list.
  const associated_data = build_associated_data_octets_binding_a_sealed_secret_to_its_backend_and_list(ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER, list_name);
  return Buffer.from(hkdfSync("sha256", Buffer.from(signature_octets), Buffer.from(salt_octets), associated_data, SEALING_KEY_OCTETS));
}

// ------------------------------------------------------------------------------------------------------------------------------------------------ the backend

export class OneIdIdentitySignatureSealingBackend extends SecretSealingBackend {
  // Seals to the identity key through a message signer (see the file's text). `message_signer` is a SYNCHRONOUS function from the message octets to a MessageSignatureOfTheOneIdIdentityKey;
  // `identity_public_key` is the identity's RSA-2048 public key (a hardware public key of Level B). A key of another type is refused here, before anything is signed.
  #message_signer;
  #identity_public_key;
  #identity_public_key_sha256_hexadecimal;

  constructor(message_signer, identity_public_key) {
    super();
    if (typeof message_signer !== "function") { throw new TypeError("message_signer must be a synchronous function from the message octets to a MessageSignatureOfTheOneIdIdentityKey"); }
    if (identity_public_key === null || typeof identity_public_key !== "object" || !NAMES_OF_THE_HARDWARE_KEY_TYPES.includes(identity_public_key.key_type_name)) {
      throw new TypeError("identity_public_key must be a hardware public key of Level B");
    }
    if (identity_public_key.key_type_name !== NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE) {
      throw new OneIdIdentitySealingRefused("identity_key_type_cannot_seal", "only an RSA-2048 identity key signs deterministically; use the software key file backend on this machine");
    }
    this.#message_signer = message_signer;
    this.#identity_public_key = identity_public_key;
    this.#identity_public_key_sha256_hexadecimal = compute_the_sha256_hexadecimal_of_the_der_public_key_of_an_rsa_2048_identity_key(identity_public_key);
  }

  toString() { return `OneIdIdentitySignatureSealingBackend(identity_public_key_sha256_hexadecimal=${JSON.stringify(this.#identity_public_key_sha256_hexadecimal)})`; }

  get sealing_backend_identifier_text() { return ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER; }

  get identity_public_key_sha256_hexadecimal() { return this.#identity_public_key_sha256_hexadecimal; }

  #ask_the_message_signer_to_sign_the_sealing_message(sealing_message_octets) {
    let message_signature;
    try {
      message_signature = this.#message_signer(Buffer.from(sealing_message_octets));
    } catch (problem) {
      if (problem instanceof OneIdIdentitySignerRefused) { throw new OneIdIdentitySealingRefused(problem.reason_code, problem.safe_message); }
      // a signer of the caller's own: only the class name is kept, the message of an error can name a path or a device
      throw new OneIdIdentitySealingRefused("message_signer_raised_an_exception", `the message signer raised ${problem !== null && typeof problem === "object" && typeof problem.name === "string" ? problem.name : typeof problem}`);
    }
    if (message_signature instanceof Promise) {
      message_signature.catch(() => {}); // the answer is not read, so a rejection must not become an unhandled one
      throw new OneIdIdentitySealingRefused("message_signer_is_not_synchronous", "the message signer returned a Promise, but the vault is synchronous: use a signer that waits for the answer");
    }
    if (!(message_signature instanceof MessageSignatureOfTheOneIdIdentityKey)) {
      throw new OneIdIdentitySealingRefused("message_signer_returned_something_else", "the message signer did not return a MessageSignatureOfTheOneIdIdentityKey");
    }
    return message_signature;
  }

  #refuse_unless_the_signature_is_valid_for_the_identity_key_and_the_message(message_signature, sealing_message_octets) {
    const reported_scheme_short_name = message_signature.signature_scheme_short_name_or_none_when_not_reported;
    if (reported_scheme_short_name !== null && reported_scheme_short_name !== NAME_OF_THE_SIGNATURE_SCHEME_THAT_SEALS) {
      throw new OneIdIdentitySealingRefused("signature_scheme_does_not_match_the_identity_key_type",
        `the 1id signer reported the scheme '${reported_scheme_short_name}' but sealing needs '${NAME_OF_THE_SIGNATURE_SCHEME_THAT_SEALS}' (RSASSA-PKCS1-v1_5 with SHA-256)`);
    }
    if (!verify_a_hardware_signature_over_the_challenge_digest(this.#identity_public_key, createHash("sha256").update(sealing_message_octets).digest(), message_signature.signature_octets)) {
      throw new OneIdIdentitySealingRefused("identity_signature_does_not_verify_under_the_identity_public_key", "the signature of the 1id signer is not valid for the identity's public key on the sealing message");
    }
    return Buffer.from(message_signature.signature_octets);
  }

  seal_secret_octets_for_list(list_name, secret_octets) {
    if (!(secret_octets instanceof Uint8Array && secret_octets.length === SECRET_PLAINTEXT_OCTETS)) { throw new RangeError(`the secret must be exactly ${SECRET_PLAINTEXT_OCTETS} octets`); }
    const salt_octets = randomBytes(SALT_OCTETS);
    const sealing_message_octets = build_the_sealing_message_octets_of_a_list(list_name, salt_octets);
    const first_answer = this.#ask_the_message_signer_to_sign_the_sealing_message(sealing_message_octets);
    const second_answer = this.#ask_the_message_signer_to_sign_the_sealing_message(sealing_message_octets);
    if (Buffer.compare(Buffer.from(first_answer.signature_octets), Buffer.from(second_answer.signature_octets)) !== 0) {
      throw new OneIdIdentitySealingRefused("identity_signer_does_not_sign_deterministically", "two signatures over the same sealing message differ, so the key could not be derived again; use the software key file backend");
    }
    const signature_octets = this.#refuse_unless_the_signature_is_valid_for_the_identity_key_and_the_message(first_answer, sealing_message_octets);
    const sealing_key_octets = derive_the_sealing_key_octets_from_a_signature(signature_octets, salt_octets, list_name);
    const nonce_octets = randomBytes(NONCE_OCTETS);
    const cipher = createCipheriv("aes-256-gcm", sealing_key_octets, nonce_octets, { authTagLength: TAG_OCTETS });
    cipher.setAAD(build_associated_data_octets_binding_a_sealed_secret_to_its_backend_and_list(ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER, list_name));
    const ciphertext_and_tag_octets = Buffer.concat([cipher.update(Buffer.from(secret_octets)), cipher.final(), cipher.getAuthTag()]);
    return {
      identity_public_key_sha256_hexadecimal: this.#identity_public_key_sha256_hexadecimal, salt_base64: salt_octets.toString("base64"),
      nonce_base64: nonce_octets.toString("base64"), ciphertext_and_tag_base64: ciphertext_and_tag_octets.toString("base64") };
  }

  unseal_secret_octets_for_list(list_name, backend_members) {
    const member_names = Object.keys(backend_members).sort();
    if (member_names.length !== NAMES_OF_THE_MEMBERS_THAT_THIS_BACKEND_WRITES.length || member_names.some((member_name, position) => member_name !== NAMES_OF_THE_MEMBERS_THAT_THIS_BACKEND_WRITES[position])) {
      throw new SealedSecretCannotBeOpened("the sealed file has other members than this backend writes");
    }
    const recorded_key_hash = backend_members.identity_public_key_sha256_hexadecimal;
    if (typeof recorded_key_hash !== "string" || !PATTERN_OF_A_SHA256_HEXADECIMAL_TEXT.test(recorded_key_hash)) {
      throw new SealedSecretCannotBeOpened("identity_public_key_sha256_hexadecimal is not 64 lowercase hexadecimal digits");
    }
    const salt_octets = decode_standard_base64_text_strictly(backend_members.salt_base64, "salt_base64");
    const nonce_octets = decode_standard_base64_text_strictly(backend_members.nonce_base64, "nonce_base64");
    const ciphertext_and_tag_octets = decode_standard_base64_text_strictly(backend_members.ciphertext_and_tag_base64, "ciphertext_and_tag_base64");
    if (salt_octets.length !== SALT_OCTETS || nonce_octets.length !== NONCE_OCTETS || ciphertext_and_tag_octets.length !== SECRET_PLAINTEXT_OCTETS + TAG_OCTETS) {
      throw new SealedSecretCannotBeOpened("the salt, the nonce or the ciphertext has the wrong length");
    }
    if (recorded_key_hash !== this.#identity_public_key_sha256_hexadecimal) {
      // refused BEFORE the signer is asked: a file for another identity key cannot be opened by this one, and asking a TPM would only cost a signature
      throw new OneIdIdentitySealingRefused("sealed_file_was_made_for_another_identity_key", "the sealed file names another identity public key than the one of this backend; the signer was not asked");
    }
    const sealing_message_octets = build_the_sealing_message_octets_of_a_list(list_name, salt_octets);
    const signature_octets = this.#refuse_unless_the_signature_is_valid_for_the_identity_key_and_the_message(this.#ask_the_message_signer_to_sign_the_sealing_message(sealing_message_octets), sealing_message_octets);
    const sealing_key_octets = derive_the_sealing_key_octets_from_a_signature(signature_octets, salt_octets, list_name);
    const decipher = createDecipheriv("aes-256-gcm", sealing_key_octets, nonce_octets, { authTagLength: TAG_OCTETS });
    decipher.setAAD(build_associated_data_octets_binding_a_sealed_secret_to_its_backend_and_list(ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER, list_name));
    decipher.setAuthTag(ciphertext_and_tag_octets.subarray(SECRET_PLAINTEXT_OCTETS));
    try {
      return Buffer.concat([decipher.update(ciphertext_and_tag_octets.subarray(0, SECRET_PLAINTEXT_OCTETS)), decipher.final()]);
    } catch (_problem) {
      throw new SealedSecretCannotBeOpened("the sealed secret does not open: another key, a changed file, or a file made for another list");
    }
  }
}

// ------------------------------------------------------------------------------------------------------------------------------------- one call for an agent

export function make_the_vault_sealing_backend_from_the_one_id_identity_of_this_machine(options = {}) {
  // One call for an agent (the JavaScript package has the helper route only): reads the identity's public facts (no secret), takes the leaf key of its certificate chain and makes the backend with a
  // synchronous message signer that starts the helper program. `options`: route_name ("helper", the default), helper_binary_path (default: the one that the SDK installed in the credentials directory),
  // signing_device_type ("tpm" or "piv"; default: the identity's enrolled device), piv_serial_number, credentials_directory, name_of_the_chain_to_use, expected_helper_sha256_hexadecimal,
  // timeout_seconds (the time that the helper has to answer; default: that of the helper route, 120 s: a PIN prompt of the device needs a human).
  // Throws OneIdIdentitySignerRefused (no identity, no helper, ...) or OneIdIdentitySealingRefused (the identity's key cannot seal: it is not an RSA-2048 key).
  const { route_name = NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_HELPER_BINARY, helper_binary_path, signing_device_type, piv_serial_number, credentials_directory, name_of_the_chain_to_use, expected_helper_sha256_hexadecimal, timeout_seconds } = options;
  if (route_name !== NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_HELPER_BINARY) {
    throw new OneIdIdentitySignerRefused("route_name_is_unknown", "the JavaScript package has the route `helper` only (the route `sdk` is in the Python package)");
  }
  const facts = read_the_public_identity_facts_from_the_one_id_credentials_file(credentials_directory);
  let public_key_reading;
  try {
    public_key_reading = read_the_level_b_public_key_of_the_one_id_identity_or_refuse(facts.certificate_chain_pem_texts_by_name, name_of_the_chain_to_use);
  } catch (problem) {
    if (problem instanceof OneIdIdentitySignerRefused && problem.reason_code === "identity_key_type_is_not_supported_by_level_b") {
      throw new OneIdIdentitySealingRefused("identity_key_type_cannot_seal", "the leaf key of the identity is not an RSA-2048 key, and only such a key signs deterministically; use the software key file backend on this machine");
    }
    throw problem;
  }
  const chosen_helper_binary_path = helper_binary_path !== undefined ? helper_binary_path : find_the_one_id_helper_binary_that_is_installed_in_the_credentials_directory(credentials_directory);
  const chosen_device_type = signing_device_type !== undefined ? signing_device_type : (facts.local_signing_device_type || "tpm");
  const time_limit_options = timeout_seconds === undefined ? {} : { timeout_seconds };
  const message_signer = make_a_message_signer_that_starts_the_one_id_helper_binary_and_waits_for_the_answer({
    helper_binary_path: chosen_helper_binary_path, signing_device_type: chosen_device_type, piv_serial_number, expected_helper_sha256_hexadecimal, ...time_limit_options });
  return new OneIdIdentitySignatureSealingBackend(message_signer, public_key_reading.hardware_public_key);
}
