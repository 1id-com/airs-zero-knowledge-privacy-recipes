// Development tool (NOT released): lets a Python gate run the JavaScript implementation of Level B (R1 with a hardware key) -- the two public recipe functions -- through the REAL public
// functions of the JavaScript library, so that the two languages can be compared case by case (gates C6.5 and C6.8). This file is plumbing only: it decodes the request, builds the
// SOFTWARE STAND-IN for the hardware signer that the case asks for, calls the library function under test and encodes the outcome. It contains no cryptography of its own beyond what the
// stand-in signer needs (Node's own `crypto` signs; the library under test never does).
//
// Protocol: ONE JSON request on standard input ({ "command": ..., ... }), ONE JSON reply on standard output. Test data only: the request holds a test world's secrets and the private
// JSON Web Key of a test key. Large integers travel as canonical decimal texts.
//
//   "create_presentations"  { "cases": [ { "name", "hardware_key_type_name", "options": { "secret_scalar_decimal_text", "hardware_public_key": { "mode": "json_web_key", "json_web_key": {...} } | { "mode": "none" }
//                             | { "mode": "plain_object" }, "signer": { "behavior", "private_json_web_key", "signature_form", "other_message_text", "octets_hexadecimal", "error_message_text" },
//                             "signer_is_not_a_function" (true: a text is passed as the signer), "published_list_text", "signed_root_record", "trusted_publisher_public_keys_hexadecimal",
//                             "relying_party_origin", "nickname_period", "challenge", "minimum_list_size", "maximum_root_age_in_seconds", "now_unix_seconds",
//                             "engine" ("real" | "must_never_be_called" | "tamper_with_public_signal_number:<n>" | "returns_the_given_public_signals", which answers at once with
//                             "public_signals_decimal_texts" (a list of decimal texts) and no real proof) } }, ... ] }
//       -> { "outcomes": [ { "name", "ok": true, "presentation", "seconds", "signer_call_count", "digests_received_hexadecimal", "signatures_returned_hexadecimal" }
//                         | { "name", "ok": false, "error_name", "reason_code", "message", "signer_call_count", "digests_received_hexadecimal", "signatures_returned_hexadecimal" }, ... ] }
//          (real proofs, one after the other; "signatures_returned_hexadecimal" lists the octets that the stand-in signer returned, so that a gate can scan every output for them)
//       signer behaviors: sign_the_digest (checks that the digest it is given is the SHA-256 of the signed message of the case's challenge, then signs); sign_the_digest_of_another_message;
//       sign_with_rsa_pss (the right message, the wrong scheme); return_octets (octets_hexadecimal, as they are); return_a_text; throw_an_error (error_message_text).
//   "verify_presentations"  { "trusted_signed_list_root_records", "trusted_publisher_public_keys_hexadecimal", "cases": [ { "name", "hardware_key_type_name", "verifier_kind" (absent: the Level B
//                             verifier; "plain_r1": the verifier of the ordinary recipe R1), "presentation", "options": {
//                             "relying_party_origin", "nickname_period", "expected_challenge", "minimum_list_size", "maximum_root_age_in_seconds", "now_unix_seconds", "registry_name",
//                             "trusted_signed_list_root_records", "roots_are_records_that_were_not_made_by_trust_signed_list_roots" } }, ... ] }
//       -> { "outcomes": [ { "name", "ok": true, "result": {is_valid, reason_for_rejection, nickname} } | { "name", "ok": false, "error_name", "message" }, ... ] }
import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { BN254_SCALAR_FIELD_PRIME } from "../javascript/src/core/bn254_field_and_baby_jubjub_constants.mjs";
import { compute_the_level_b_signed_message_octets, read_a_hardware_public_key_from_a_json_web_key_or_refuse } from "../javascript/src/core/hardware_key_arithmetic_for_level_b.mjs";
import { decode_challenge_from_wire_text } from "../javascript/src/core/protocol_conventions_and_encodings.mjs";
import { trust_signed_list_roots } from "../javascript/src/core/signed_root_records.mjs";
import { SingleUseChallengeRegistryHeldInProcessMemory } from "../javascript/src/core/single_use_challenge_registry.mjs";
import { shut_down_the_worker_threads_that_snarkjs_keeps_for_proving } from "../javascript/src/engines/snarkjs_groth16_engines.mjs";
import { get_default_groth16_generation_engine } from "../javascript/src/presentations/list_membership_presentations.mjs";
import { create_scoped_nickname_with_hardware_key_presentation, verify_scoped_nickname_presentation, verify_scoped_nickname_with_hardware_key_presentation } from "../javascript/src/index.mjs";

function describe_the_failure_of_one_case(name, problem, signer_record) {
  return {
    name, ok: false, error_name: problem && problem.name ? problem.name : "Error", reason_code: problem && problem.reason_code ? problem.reason_code : null,
    message: String(problem && problem.message ? problem.message : problem).slice(0, 400), signer_call_count: signer_record.call_count, digests_received_hexadecimal: signer_record.digests_received_hexadecimal,
    signatures_returned_hexadecimal: signer_record.signatures_returned_hexadecimal };
}

// ----------------------------------------------------------------------------------------------------------------------------- the stand-in signers

function build_the_stand_in_signer_of_one_case(signer_spec, hardware_key_type_name, challenge_text, signer_record) {
  const private_key = signer_spec.private_json_web_key === undefined ? undefined : crypto.createPrivateKey({ format: "jwk", key: signer_spec.private_json_web_key });
  const p256_signature_encoding = signer_spec.signature_form === "der" ? "der" : "ieee-p1363";
  const sign_a_message = (message_octets, use_pss_instead_of_pkcs1_v1_5) => {
    if (hardware_key_type_name === "rsa_2048") {
      return use_pss_instead_of_pkcs1_v1_5
        ? crypto.sign("sha256", message_octets, { key: private_key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 })
        : crypto.sign("sha256", message_octets, private_key);
    }
    return crypto.sign("sha256", message_octets, { key: private_key, dsaEncoding: p256_signature_encoding });
  };
  const work_out_the_signature_to_return = async (digest_octets) => {
    if (signer_spec.behavior === "throw_an_error") { throw new Error(signer_spec.error_message_text); }
    if (signer_spec.behavior === "return_octets") { return Buffer.from(signer_spec.octets_hexadecimal, "hex"); }
    if (signer_spec.behavior === "return_a_text") { return "not octets"; }
    if (signer_spec.behavior === "sign_the_digest_of_another_message") { return sign_a_message(Buffer.from(signer_spec.other_message_text, "utf8"), false); }
    const signed_message_of_this_challenge = compute_the_level_b_signed_message_octets(decode_challenge_from_wire_text(challenge_text));
    if (!crypto.createHash("sha256").update(signed_message_of_this_challenge).digest().equals(Buffer.from(digest_octets))) {
      throw new Error("the digest that the signer was given is not the SHA-256 of the signed message of the challenge");
    }
    if (signer_spec.behavior === "sign_with_rsa_pss") { return sign_a_message(signed_message_of_this_challenge, true); }
    if (signer_spec.behavior === "sign_the_digest") { return sign_a_message(signed_message_of_this_challenge, false); }
    throw new RangeError(`unknown signer behavior ${signer_spec.behavior}`);
  };
  return async (digest_octets) => {
    signer_record.call_count += 1;
    signer_record.digests_received_hexadecimal.push(Buffer.from(digest_octets).toString("hex"));
    const signature_to_return = await work_out_the_signature_to_return(digest_octets);
    if (Buffer.isBuffer(signature_to_return)) {
      // kept so that a gate can scan every output for the signature that this signer made (ECDSA signatures are not reproducible, so the gate cannot recompute them)
      signer_record.signatures_returned_hexadecimal.push(signature_to_return.toString("hex"));
    }
    return signature_to_return;
  };
}

// ------------------------------------------------------------------------------------------------------------------------------------ the engines

class TheProofWasStartedAfterEveryCheckBeforeItPassed extends Error {
  // The same name as in the Python gates, so that the verdicts of the two languages are comparable: an input that passes every check before the proof ends in this name.
  constructor(message) {
    super(message);
    this.name = "TheProofWasStartedAfterEveryCheckBeforeItPassed";
  }
}

class EngineThatMustNeverBeCalledForTheGates {
  async generate_groth16_proof_from_circuit_input() {
    throw new TheProofWasStartedAfterEveryCheckBeforeItPassed("a proof was started for an input that the prover must refuse");
  }
}

// For the refusal "the engine's public signals differ from the relation" (gate C6.5): answers at once with the public signals that the case gives and with a proof object that is NOT a proof
// (the prover must refuse on the signals before it ever looks at the proof), so the nine signal positions and the two wrong lengths can be tried without making any proof.
class EngineThatAnswersWithTheGivenPublicSignalsAndNoRealProofForTheGates {
  constructor(public_signal_decimal_texts_to_answer_with) {
    this._public_signal_decimal_texts_to_answer_with = public_signal_decimal_texts_to_answer_with.map((text) => String(text));
  }

  async generate_groth16_proof_from_circuit_input() {
    return { proof_in_snarkjs_json_form: { this_is_not_a_proof: true }, public_signals_as_decimal_strings: this._public_signal_decimal_texts_to_answer_with.slice() };
  }
}

class EngineThatChangesOnePublicSignalOfTheRealProofForTheGates {
  constructor(index_of_the_public_signal_to_change) {
    this._real_engine = get_default_groth16_generation_engine();
    this._index_of_the_public_signal_to_change = index_of_the_public_signal_to_change;
  }

  async generate_groth16_proof_from_circuit_input(circuit_artifact_paths, circuit_input) {
    const real_result = await this._real_engine.generate_groth16_proof_from_circuit_input(circuit_artifact_paths, circuit_input);
    const public_signal_texts = real_result.public_signals_as_decimal_strings.map((text) => String(text));
    public_signal_texts[this._index_of_the_public_signal_to_change] = ((BigInt(public_signal_texts[this._index_of_the_public_signal_to_change]) + 1n) % BN254_SCALAR_FIELD_PRIME).toString();
    return { proof_in_snarkjs_json_form: real_result.proof_in_snarkjs_json_form, public_signals_as_decimal_strings: public_signal_texts };
  }
}

function choose_the_engine_of_one_case(engine_name, options_of_the_case) {
  if (engine_name === undefined || engine_name === "real") { return undefined; }
  if (engine_name === "must_never_be_called") { return new EngineThatMustNeverBeCalledForTheGates(); }
  if (engine_name === "returns_the_given_public_signals") { return new EngineThatAnswersWithTheGivenPublicSignalsAndNoRealProofForTheGates(options_of_the_case.public_signals_decimal_texts); }
  const tamper_prefix = "tamper_with_public_signal_number:";
  if (typeof engine_name === "string" && engine_name.startsWith(tamper_prefix)) { return new EngineThatChangesOnePublicSignalOfTheRealProofForTheGates(Number(engine_name.slice(tamper_prefix.length))); }
  throw new RangeError(`unknown engine ${engine_name}`);
}

// --------------------------------------------------------------------------------------------------------------------------------------- commands

function build_the_hardware_public_key_argument_of_one_case(key_spec, hardware_key_type_name) {
  if (key_spec.mode === "none") { return null; }
  if (key_spec.mode === "plain_object") { return { key_type_name: hardware_key_type_name }; }
  return read_a_hardware_public_key_from_a_json_web_key_or_refuse(key_spec.json_web_key, key_spec.key_type_name === undefined ? hardware_key_type_name : key_spec.key_type_name);
}

async function create_the_presentations_of_the_cases(request) {
  const outcomes = [];
  for (const one_case of request.cases) {
    const options = one_case.options;
    const signer_record = { call_count: 0, digests_received_hexadecimal: [], signatures_returned_hexadecimal: [] };
    try {
      const started = performance.now();
      const hardware_signer = options.signer_is_not_a_function === true ? "this text is not a function" : build_the_stand_in_signer_of_one_case(options.signer, one_case.hardware_key_type_name, options.challenge, signer_record);
      const presentation = await create_scoped_nickname_with_hardware_key_presentation({
        hardware_key_type_name: one_case.hardware_key_type_name, secret_scalar: BigInt(options.secret_scalar_decimal_text),
        hardware_public_key: build_the_hardware_public_key_argument_of_one_case(options.hardware_public_key, one_case.hardware_key_type_name), hardware_signer,
        published_list_text: options.published_list_text, signed_root_record: options.signed_root_record,
        trusted_publisher_public_keys_hexadecimal: options.trusted_publisher_public_keys_hexadecimal, relying_party_origin: options.relying_party_origin,
        nickname_period: options.nickname_period, challenge: options.challenge, minimum_list_size: options.minimum_list_size, maximum_root_age_in_seconds: options.maximum_root_age_in_seconds,
        now_unix_seconds: options.now_unix_seconds, groth16_proof_generation_engine: choose_the_engine_of_one_case(options.engine, options) });
      outcomes.push({ name: one_case.name, ok: true, presentation, seconds: (performance.now() - started) / 1000, signer_call_count: signer_record.call_count,
                      digests_received_hexadecimal: signer_record.digests_received_hexadecimal, signatures_returned_hexadecimal: signer_record.signatures_returned_hexadecimal });
    } catch (problem) {
      outcomes.push(describe_the_failure_of_one_case(one_case.name, problem, signer_record));
    }
  }
  return outcomes;
}

async function verify_the_presentations_of_the_cases(request) {
  const named_registries = new Map();
  const outcomes = [];
  const no_signer = { call_count: 0, digests_received_hexadecimal: [], signatures_returned_hexadecimal: [] };
  for (const one_case of request.cases) {
    const options = one_case.options;
    try {
      let registry;
      if (options.registry_name === undefined) {
        registry = new SingleUseChallengeRegistryHeldInProcessMemory();
      } else {
        if (!named_registries.has(options.registry_name)) { named_registries.set(options.registry_name, new SingleUseChallengeRegistryHeldInProcessMemory()); }
        registry = named_registries.get(options.registry_name);
      }
      const records = options.trusted_signed_list_root_records === undefined ? request.trusted_signed_list_root_records : options.trusted_signed_list_root_records;
      const arguments_common_to_both_verifiers = {
        presentation: one_case.presentation, relying_party_origin: options.relying_party_origin, nickname_period: options.nickname_period, expected_challenge: options.expected_challenge,
        trusted_signed_list_roots: options.roots_are_records_that_were_not_made_by_trust_signed_list_roots === true ? records : trust_signed_list_roots(records, request.trusted_publisher_public_keys_hexadecimal),
        minimum_list_size: options.minimum_list_size, maximum_root_age_in_seconds: options.maximum_root_age_in_seconds, challenge_registry: registry, now_unix_seconds: options.now_unix_seconds };
      // "plain_r1": the verifier of the ORDINARY recipe R1, to which a Level B presentation is shown (it must say presentation_wrong_recipe)
      const result = one_case.verifier_kind === "plain_r1"
        ? await verify_scoped_nickname_presentation(arguments_common_to_both_verifiers)
        : await verify_scoped_nickname_with_hardware_key_presentation({ hardware_key_type_name: one_case.hardware_key_type_name, ...arguments_common_to_both_verifiers });
      outcomes.push({ name: one_case.name, ok: true, result });
    } catch (problem) {
      outcomes.push(describe_the_failure_of_one_case(one_case.name, problem, no_signer));
    }
  }
  return outcomes;
}

const request = JSON.parse(readFileSync(0, "utf8"));
let outcomes;
if (request.command === "create_presentations") {
  outcomes = await create_the_presentations_of_the_cases(request);
} else if (request.command === "verify_presentations") {
  outcomes = await verify_the_presentations_of_the_cases(request);
} else {
  process.stderr.write(`unknown command ${JSON.stringify(request.command)}\n`);
  process.exit(2);
}
process.stdout.write(JSON.stringify({ command: request.command, outcomes }));
await shut_down_the_worker_threads_that_snarkjs_keeps_for_proving();
