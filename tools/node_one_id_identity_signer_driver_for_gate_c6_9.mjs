// Development tool (NOT released): lets a Python gate or maker run the JavaScript half of the 1id identity signer adapter for Level B (DECISIONS F58; gate C6.9) through the REAL public functions of
// the JavaScript library, so that the two languages can be compared case by case. This file is plumbing only: it decodes the request, builds the MESSAGE SIGNER that the case asks for, calls the
// library functions under test and encodes the outcome. It contains no cryptography of the library under test; its stand-in message signers (kinds "software_key" and "octets") use Node's own
// `crypto.sign` only to play the part of a device that signs a message, exactly as the Python gate plays it with the `cryptography` package.
//
// Protocol: ONE JSON request on standard input ({ "command": ..., ... }), ONE JSON reply on standard output. Test data only.
//
//   "create_a_presentation_through_the_adapter"  { "case": { "name", "hardware_key_type_name", "secret_scalar_decimal_text", "certificate_chain_pem_texts_by_name", "name_of_the_chain_to_use" (optional),
//                         "message_signer": { "kind": "replay", "message_hexadecimal", "signature_hexadecimal", "signature_scheme_short_name_or_null", "algorithm_text_or_null", "route_name",
//                                             "local_signing_device_type", "public_facts" }
//                                          | { "kind": "helper_binary", "helper_binary_path", "signing_device_type", "piv_serial_number" (optional), "expected_helper_sha256_hexadecimal" (optional) },
//                         "published_list_text", "signed_root_record", "trusted_publisher_public_keys_hexadecimal", "relying_party_origin", "nickname_period", "challenge",
//                         "minimum_list_size", "maximum_root_age_in_seconds", "now_unix_seconds" } }
//       -> { "outcome": { "name", "ok": true, "presentation", "seconds", "number_of_times_the_one_id_identity_signer_was_asked", "messages_given_to_the_message_signer_hexadecimal",
//                         "name_of_the_certificate_chain", "leaf_certificate_subject_common_name", "sha256_hexadecimal_of_the_leaf_certificate_in_der_form" }
//                      | { "name", "ok": false, "error_name", "reason_code", "message", "number_of_times_the_one_id_identity_signer_was_asked", "messages_given_to_the_message_signer_hexadecimal" } }
//          ("replay": the message signer returns the recorded signature for exactly the recorded message and raises for any other; "helper_binary": the real JavaScript helper route, started against
//           the program that the case names)
//
//   "exercise_the_adapter"  { "cases": [ { "name", "kind", ... } ] }   (no proof is made by any of these cases)
//       -> { "outcomes": [ { "name", "ok": true, ... } | { "name", "ok": false, "error_name", "reason_code", "helper_error_code", "message", "is_a_refusal_of_the_adapter", ... } ] }
//       kinds: "read_the_public_key" { certificate_chain_pem_texts_by_name, name_of_the_chain_to_use }
//              "digest_signer" { certificate_chain_pem_texts_by_name, name_of_the_chain_to_use, challenge, message_signer, calls: [ { digest_kind: "hexadecimal"|"text"|"number", digest_hexadecimal } ] }
//              "sign_through_the_helper" { helper_binary_path, signing_device_type, piv_serial_number, timeout_seconds, expected_helper_sha256_hexadecimal, message_hexadecimal }
//              "build_the_command_line" { helper_binary_path, signing_device_type, piv_serial_number, message_hexadecimal }
//              "read_the_public_facts" { credentials_directory }
//              "find_the_credentials_directory" { operating_system_name (optional), environment_variables, home_directory, pretend_that_process_platform_of_node_is (optional) }
//              "read_the_limits_and_timeouts_of_the_device_facing_module" {}   (the four exported numbers of the device-facing module)
//              "decide_the_device_type" { hsm_key_reference, trust_tier, key_algorithm, has_a_software_private_key }
//              "find_the_helper_in_the_credentials_directory" { credentials_directory }
//              "read_the_version_report" { helper_binary_path, timeout_seconds }
//              "make_the_arguments_and_sign_once" { challenge, options }
//       message signers: the two of the first command, and "software_key" { private_key_pem, scheme_to_report, signature_format, message_to_sign_instead_hexadecimal, algorithm_text_to_report,
//       flip_one_bit_of_the_signature },
//       "octets" { signature_hexadecimal, scheme_to_report }, "plain_object" (returns an object that is not a MessageSignatureOfTheOneIdIdentityKey), "throws" { error_text }
import { createPrivateKey, sign as sign_with_the_node_crypto_module } from "node:crypto";
import { readFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { shut_down_the_worker_threads_that_snarkjs_keeps_for_proving } from "../javascript/src/engines/snarkjs_groth16_engines.mjs";
import {
  MessageSignatureOfTheOneIdIdentityKey, OneIdIdentitySignerRefused, create_scoped_nickname_with_hardware_key_presentation, encode_a_hardware_public_key_as_a_json_web_key,
  make_a_level_b_digest_signer_for_one_challenge_that_asks_the_one_id_identity_signer, make_a_message_signer_that_starts_the_one_id_helper_binary,
  make_the_hardware_key_arguments_of_a_level_b_presentation_from_the_one_id_identity_of_this_machine, read_the_level_b_public_key_of_the_one_id_identity_or_refuse,
  read_the_public_identity_facts_from_the_one_id_credentials_file,
} from "../javascript/src/index.mjs";
import {
  MAXIMUM_OCTETS_OF_A_MESSAGE_THAT_THIS_ADAPTER_ASKS_THE_ONE_ID_SIGNER_TO_SIGN, MAXIMUM_OCTETS_OF_A_SIGNATURE_THAT_THIS_ADAPTER_ACCEPTS_FROM_THE_ONE_ID_SIGNER,
  SECONDS_THAT_THE_ONE_ID_HELPER_BINARY_MAY_TAKE_TO_REPORT_ITS_VERSION, SECONDS_THAT_THE_ONE_ID_HELPER_BINARY_MAY_TAKE_TO_SIGN_ONE_MESSAGE,
  build_the_command_line_of_the_one_id_helper_sign_command, compute_the_sha256_hexadecimal_of_a_file, decide_the_local_signing_device_type_by_the_rule_of_the_one_id_sdk, find_the_one_id_credentials_directory_of_this_machine,
  find_the_one_id_helper_binary_that_is_installed_in_the_credentials_directory, read_the_version_report_of_the_one_id_helper_binary, sign_a_message_with_the_one_id_identity_key_through_the_helper_binary,
} from "../javascript/src/agent/one_id_identity_message_signers.mjs";

function build_the_message_signer_of_one_case(message_signer_spec, record_of_the_messages) {
  if (message_signer_spec.kind === "replay") {
    return async (message_octets) => {
      const message_hexadecimal = Buffer.from(message_octets).toString("hex");
      record_of_the_messages.push(message_hexadecimal);
      if (message_hexadecimal !== message_signer_spec.message_hexadecimal) { throw new Error("the replay message signer was asked to sign a message that is not the recorded one"); }
      return new MessageSignatureOfTheOneIdIdentityKey(
        Buffer.from(message_signer_spec.signature_hexadecimal, "hex"), message_signer_spec.signature_scheme_short_name_or_null, message_signer_spec.algorithm_text_or_null,
        message_signer_spec.route_name, message_signer_spec.local_signing_device_type, message_signer_spec.public_facts);
    };
  }
  if (message_signer_spec.kind === "helper_binary") {
    const real_message_signer = make_a_message_signer_that_starts_the_one_id_helper_binary({
      helper_binary_path: message_signer_spec.helper_binary_path, signing_device_type: message_signer_spec.signing_device_type, piv_serial_number: message_signer_spec.piv_serial_number,
      expected_helper_sha256_hexadecimal: message_signer_spec.expected_helper_sha256_hexadecimal });
    return async (message_octets) => {
      record_of_the_messages.push(Buffer.from(message_octets).toString("hex"));
      return await real_message_signer(message_octets);
    };
  }
  if (message_signer_spec.kind === "software_key") {
    // a stand-in for a device: signs the message (or, for a planted defect of the device, another message) with a private key that the case holds, RSASSA-PKCS1-v1_5 or ECDSA, both with SHA-256
    return async (message_octets) => {
      record_of_the_messages.push(Buffer.from(message_octets).toString("hex"));
      const octets_to_sign = message_signer_spec.message_to_sign_instead_hexadecimal === undefined || message_signer_spec.message_to_sign_instead_hexadecimal === null
        ? Buffer.from(message_octets) : Buffer.from(message_signer_spec.message_to_sign_instead_hexadecimal, "hex");
      const private_key = createPrivateKey(message_signer_spec.private_key_pem);
      const signature_octets = private_key.asymmetricKeyType === "ec"
        ? sign_with_the_node_crypto_module("sha256", octets_to_sign, { key: private_key, dsaEncoding: message_signer_spec.signature_format === "der" ? "der" : "ieee-p1363" })
        : sign_with_the_node_crypto_module("sha256", octets_to_sign, private_key);
      if (message_signer_spec.flip_one_bit_of_the_signature === true) { signature_octets[signature_octets.length - 1] ^= 1; }
      return new MessageSignatureOfTheOneIdIdentityKey(
        signature_octets, message_signer_spec.scheme_to_report === undefined ? null : message_signer_spec.scheme_to_report,
        message_signer_spec.algorithm_text_to_report === undefined ? null : message_signer_spec.algorithm_text_to_report, "stand_in_for_a_device", "software", {});
    };
  }
  if (message_signer_spec.kind === "octets") {
    return async (message_octets) => {
      record_of_the_messages.push(Buffer.from(message_octets).toString("hex"));
      return new MessageSignatureOfTheOneIdIdentityKey(
        Buffer.from(message_signer_spec.signature_hexadecimal, "hex"), message_signer_spec.scheme_to_report === undefined ? null : message_signer_spec.scheme_to_report, null, "stand_in_for_a_device", "software", {});
    };
  }
  if (message_signer_spec.kind === "plain_object") {
    return async (message_octets) => {
      record_of_the_messages.push(Buffer.from(message_octets).toString("hex"));
      return { signature_octets: Buffer.alloc(256, 1) };
    };
  }
  if (message_signer_spec.kind === "throws") {
    return async (message_octets) => {
      record_of_the_messages.push(Buffer.from(message_octets).toString("hex"));
      throw new Error(message_signer_spec.error_text);
    };
  }
  throw new RangeError(`unknown message signer kind ${message_signer_spec.kind}`);
}

async function create_a_presentation_through_the_adapter(request) {
  const one_case = request.case;
  const messages_given_to_the_message_signer_hexadecimal = [];
  let digest_signer = null;
  try {
    const started = performance.now();
    const public_key_reading = read_the_level_b_public_key_of_the_one_id_identity_or_refuse(one_case.certificate_chain_pem_texts_by_name, one_case.name_of_the_chain_to_use);
    digest_signer = make_a_level_b_digest_signer_for_one_challenge_that_asks_the_one_id_identity_signer(
      build_the_message_signer_of_one_case(one_case.message_signer, messages_given_to_the_message_signer_hexadecimal), public_key_reading.hardware_public_key, one_case.challenge);
    const presentation = await create_scoped_nickname_with_hardware_key_presentation({
      hardware_key_type_name: one_case.hardware_key_type_name, secret_scalar: BigInt(one_case.secret_scalar_decimal_text), hardware_public_key: public_key_reading.hardware_public_key,
      hardware_signer: digest_signer, published_list_text: one_case.published_list_text, signed_root_record: one_case.signed_root_record,
      trusted_publisher_public_keys_hexadecimal: one_case.trusted_publisher_public_keys_hexadecimal, relying_party_origin: one_case.relying_party_origin, nickname_period: one_case.nickname_period,
      challenge: one_case.challenge, minimum_list_size: one_case.minimum_list_size, maximum_root_age_in_seconds: one_case.maximum_root_age_in_seconds, now_unix_seconds: one_case.now_unix_seconds });
    return {
      name: one_case.name, ok: true, presentation, seconds: (performance.now() - started) / 1000, number_of_times_the_one_id_identity_signer_was_asked: digest_signer.number_of_times_the_one_id_identity_signer_was_asked,
      messages_given_to_the_message_signer_hexadecimal, name_of_the_certificate_chain: public_key_reading.name_of_the_certificate_chain,
      leaf_certificate_subject_common_name: public_key_reading.leaf_certificate_subject_common_name,
      sha256_hexadecimal_of_the_leaf_certificate_in_der_form: public_key_reading.sha256_hexadecimal_of_the_leaf_certificate_in_der_form };
  } catch (problem) {
    return {
      name: one_case.name, ok: false, error_name: problem && problem.name ? problem.name : "Error", reason_code: problem && problem.reason_code ? problem.reason_code : null,
      message: String(problem && problem.message ? problem.message : problem).slice(0, 400), is_a_refusal_of_the_adapter: problem instanceof OneIdIdentitySignerRefused,
      number_of_times_the_one_id_identity_signer_was_asked: digest_signer === null ? 0 : digest_signer.number_of_times_the_one_id_identity_signer_was_asked, messages_given_to_the_message_signer_hexadecimal };
  }
}

// ------------------------------------------------------------------------------------------------------------------------------------------------- cases without a proof

function describe_a_failure_of_one_case(case_name, problem, more_members) {
  return {
    name: case_name, ok: false, error_name: problem && problem.name ? problem.name : "Error", reason_code: problem && problem.reason_code ? problem.reason_code : null,
    helper_error_code: problem && problem.helper_error_code ? problem.helper_error_code : null, message: String(problem && problem.message ? problem.message : problem).slice(0, 400),
    is_a_refusal_of_the_adapter: problem instanceof OneIdIdentitySignerRefused, ...more_members };
}

function describe_a_message_signature(message_signature) {
  return {
    signature_hexadecimal: Buffer.from(message_signature.signature_octets).toString("hex"), signature_scheme_short_name: message_signature.signature_scheme_short_name_or_none_when_not_reported,
    algorithm_text: message_signature.algorithm_text_as_reported_by_the_signer_or_none, route_name: message_signature.route_name, local_signing_device_type: message_signature.local_signing_device_type,
    public_facts: message_signature.public_facts_reported_by_the_signer };
}

async function exercise_one_digest_signer_case(one_case) {
  const messages_given_to_the_message_signer_hexadecimal = [];
  let digest_signer = null;
  try {
    const public_key_reading = read_the_level_b_public_key_of_the_one_id_identity_or_refuse(one_case.certificate_chain_pem_texts_by_name, one_case.name_of_the_chain_to_use);
    digest_signer = make_a_level_b_digest_signer_for_one_challenge_that_asks_the_one_id_identity_signer(
      build_the_message_signer_of_one_case(one_case.message_signer, messages_given_to_the_message_signer_hexadecimal), public_key_reading.hardware_public_key, one_case.challenge);
  } catch (problem) {
    return describe_a_failure_of_one_case(one_case.name, problem, { number_of_times_the_one_id_identity_signer_was_asked: 0, messages_given_to_the_message_signer_hexadecimal });
  }
  const outcomes_of_the_calls = [];
  for (const one_call of one_case.calls) {
    let digest_to_hand_over;
    if (one_call.digest_kind === "text") {
      digest_to_hand_over = "a text is not a digest";
    } else if (one_call.digest_kind === "number") {
      digest_to_hand_over = 42;
    } else {
      digest_to_hand_over = Buffer.from(one_call.digest_hexadecimal, "hex");
    }
    try {
      const signature_octets = await digest_signer(digest_to_hand_over);
      outcomes_of_the_calls.push({ ok: true, signature_hexadecimal: Buffer.from(signature_octets).toString("hex") });
    } catch (problem) {
      outcomes_of_the_calls.push(describe_a_failure_of_one_case(one_case.name, problem, {}));
    }
  }
  return {
    name: one_case.name, ok: true, calls: outcomes_of_the_calls, number_of_times_the_one_id_identity_signer_was_asked: digest_signer.number_of_times_the_one_id_identity_signer_was_asked,
    reason_code_of_the_last_refusal: digest_signer.reason_code_of_the_last_refusal, messages_given_to_the_message_signer_hexadecimal,
    message_octets_of_this_challenge_hexadecimal: Buffer.from(digest_signer.message_octets_of_this_challenge).toString("hex"),
    digest_octets_of_this_challenge_hexadecimal: Buffer.from(digest_signer.digest_octets_of_this_challenge).toString("hex"),
    record_of_the_signature_that_was_returned: digest_signer.record_of_the_signature_that_was_returned === null ? null : describe_a_message_signature(digest_signer.record_of_the_signature_that_was_returned) };
}

async function exercise_one_case_of_the_adapter(one_case) {
  try {
    if (one_case.kind === "read_the_public_key") {
      const public_key_reading = read_the_level_b_public_key_of_the_one_id_identity_or_refuse(one_case.certificate_chain_pem_texts_by_name, one_case.name_of_the_chain_to_use);
      return {
        name: one_case.name, ok: true, key_type_name: public_key_reading.hardware_public_key.key_type_name, json_web_key: encode_a_hardware_public_key_as_a_json_web_key(public_key_reading.hardware_public_key),
        name_of_the_certificate_chain: public_key_reading.name_of_the_certificate_chain, leaf_certificate_subject_common_name: public_key_reading.leaf_certificate_subject_common_name,
        sha256_hexadecimal_of_the_leaf_certificate_in_der_form: public_key_reading.sha256_hexadecimal_of_the_leaf_certificate_in_der_form };
    }
    if (one_case.kind === "digest_signer") {
      return await exercise_one_digest_signer_case(one_case);
    }
    if (one_case.kind === "sign_through_the_helper") {
      const options = { helper_binary_path: one_case.helper_binary_path, signing_device_type: one_case.signing_device_type, piv_serial_number: one_case.piv_serial_number,
                        expected_helper_sha256_hexadecimal: one_case.expected_helper_sha256_hexadecimal };
      if (one_case.timeout_seconds !== undefined && one_case.timeout_seconds !== null) { options.timeout_seconds = one_case.timeout_seconds; }
      const message_signature = await sign_a_message_with_the_one_id_identity_key_through_the_helper_binary(Buffer.from(one_case.message_hexadecimal, "hex"), options);
      return { name: one_case.name, ok: true, ...describe_a_message_signature(message_signature) };
    }
    if (one_case.kind === "build_the_command_line") {
      // `message_kind: "text"` hands over a text where octets are expected (the same text in the Python twin of this case): the guard of the adapter that refuses it has no other way to be reached from a case.
      const message_to_hand_over = one_case.message_kind === "text" ? "a text is not a message" : Buffer.from(one_case.message_hexadecimal, "hex");
      return {
        name: one_case.name, ok: true,
        command_line: build_the_command_line_of_the_one_id_helper_sign_command(one_case.helper_binary_path, message_to_hand_over, one_case.signing_device_type, one_case.piv_serial_number) };
    }
    if (one_case.kind === "hash_a_file") {
      return { name: one_case.name, ok: true, sha256_hexadecimal: compute_the_sha256_hexadecimal_of_a_file(one_case.file_path) };
    }
    if (one_case.kind === "read_the_public_facts") {
      return { name: one_case.name, ok: true, facts: read_the_public_identity_facts_from_the_one_id_credentials_file(one_case.credentials_directory) };
    }
    if (one_case.kind === "find_the_credentials_directory") {
      // A case may name no operating system (the adapter then asks `os.platform()`, which reads `process.platform`) and may PRETEND what Node reports: this gate cannot run on Windows, where Node says "win32"
      // and Python says "Windows". The pretended value is restored whatever happens. (The Python twin of this case patches `platform.system`.)
      const name_that_node_is_pretended_to_report = one_case.pretend_that_process_platform_of_node_is;
      const original_descriptor_of_the_platform_of_node = Object.getOwnPropertyDescriptor(process, "platform");
      if (name_that_node_is_pretended_to_report !== undefined && name_that_node_is_pretended_to_report !== null) {
        Object.defineProperty(process, "platform", { value: name_that_node_is_pretended_to_report, configurable: true, enumerable: true, writable: false });
      }
      try {
        return {
          name: one_case.name, ok: true,
          directory_text: find_the_one_id_credentials_directory_of_this_machine({
            operating_system_name: one_case.operating_system_name, environment_variables: one_case.environment_variables, home_directory: one_case.home_directory }) };
      } finally {
        Object.defineProperty(process, "platform", original_descriptor_of_the_platform_of_node);
      }
    }
    if (one_case.kind === "read_the_limits_and_timeouts_of_the_device_facing_module") {
      return {
        name: one_case.name, ok: true, limits: {
          seconds_that_the_helper_may_take_to_sign_one_message: SECONDS_THAT_THE_ONE_ID_HELPER_BINARY_MAY_TAKE_TO_SIGN_ONE_MESSAGE,
          seconds_that_the_helper_may_take_to_report_its_version: SECONDS_THAT_THE_ONE_ID_HELPER_BINARY_MAY_TAKE_TO_REPORT_ITS_VERSION,
          maximum_octets_of_a_message: MAXIMUM_OCTETS_OF_A_MESSAGE_THAT_THIS_ADAPTER_ASKS_THE_ONE_ID_SIGNER_TO_SIGN,
          maximum_octets_of_a_signature: MAXIMUM_OCTETS_OF_A_SIGNATURE_THAT_THIS_ADAPTER_ACCEPTS_FROM_THE_ONE_ID_SIGNER } };
    }
    if (one_case.kind === "decide_the_device_type") {
      return {
        name: one_case.name, ok: true,
        device_type: decide_the_local_signing_device_type_by_the_rule_of_the_one_id_sdk(one_case.hsm_key_reference, one_case.trust_tier, one_case.key_algorithm, one_case.has_a_software_private_key) };
    }
    if (one_case.kind === "find_the_helper_in_the_credentials_directory") {
      return { name: one_case.name, ok: true, helper_binary_path: find_the_one_id_helper_binary_that_is_installed_in_the_credentials_directory(one_case.credentials_directory) };
    }
    if (one_case.kind === "read_the_version_report") {
      return { name: one_case.name, ok: true, report: await read_the_version_report_of_the_one_id_helper_binary(one_case.helper_binary_path, one_case.timeout_seconds) };
    }
    if (one_case.kind === "make_the_arguments_and_sign_once") {
      const arguments_of_the_presentation = make_the_hardware_key_arguments_of_a_level_b_presentation_from_the_one_id_identity_of_this_machine(one_case.challenge, one_case.options);
      const signature_octets = await arguments_of_the_presentation.hardware_signer(Buffer.from(arguments_of_the_presentation.hardware_signer.digest_octets_of_this_challenge));
      return {
        name: one_case.name, ok: true, hardware_key_type_name: arguments_of_the_presentation.hardware_key_type_name, agent_identity_urn: arguments_of_the_presentation.agent_identity_urn,
        json_web_key: encode_a_hardware_public_key_as_a_json_web_key(arguments_of_the_presentation.hardware_public_key), signature_hexadecimal: Buffer.from(signature_octets).toString("hex"),
        number_of_times_the_one_id_identity_signer_was_asked: arguments_of_the_presentation.hardware_signer.number_of_times_the_one_id_identity_signer_was_asked,
        record_of_the_signature_that_was_returned: describe_a_message_signature(arguments_of_the_presentation.hardware_signer.record_of_the_signature_that_was_returned) };
    }
    throw new RangeError(`unknown kind of case ${one_case.kind}`);
  } catch (problem) {
    return describe_a_failure_of_one_case(one_case.name, problem, {});
  }
}

const request = JSON.parse(readFileSync(0, "utf8"));
let reply;
if (request.command === "create_a_presentation_through_the_adapter") {
  reply = { command: request.command, outcome: await create_a_presentation_through_the_adapter(request) };
} else if (request.command === "exercise_the_adapter") {
  const outcomes = [];
  for (const one_case of request.cases) {
    // Every outcome says which language made it, and gate C6.9 requires "javascript" here: without this member nothing in an outcome says who made it, so a run of the cases whose outcomes are those
    // of the Python adapters handed over in place of these would meet every expectation (the mutation meta-test of the gate plants exactly that).
    outcomes.push({ ...(await exercise_one_case_of_the_adapter(one_case)), produced_by: "javascript" });
  }
  reply = { command: request.command, outcomes };
} else {
  process.stderr.write(`unknown command ${JSON.stringify(request.command)}\n`);
  process.exit(2);
}
process.stdout.write(JSON.stringify(reply));
await shut_down_the_worker_threads_that_snarkjs_keeps_for_proving();
