// Development tool (NOT released): lets a Python gate run the JavaScript implementation of recipe R5 "Break-Glass Seal" -- the identifier numbers, the boxes, the key shares and the two public
// recipe functions -- through the REAL public functions of the JavaScript library, so that the two languages can be compared case by case (gate C5.4). This file is plumbing only: it decodes
// the request, calls the library function under test and encodes the outcome. It contains no cryptography of its own.
//
// Protocol: ONE JSON request on standard input ({ "command": ..., ... }), ONE JSON reply on standard output. Test data only: the request may hold a test world's secrets.
// Large integers travel as canonical decimal texts (no sign except a leading minus, no leading zeros, no spaces, no empty text: Number and BigInt conversions would accept more than
// that, and such differences belong to the harness, not to the libraries); a point is a pair of such texts; octet strings are not used here.
//
//   "core_operations"       { "operations": [ { "op": <name>, ...arguments... }, ... ] }
//       -> { "outcomes": [ { "ok": true, "value": ... } | { "ok": false, "error_kind": "<class name of what was thrown>" }, ... ] }, one per operation, in order. A call that the library refuses is an
//          outcome, not the end of the batch. The operations (an argument called "text" or "raw_value" is passed on EXACTLY as the JSON gave it, whatever its type):
//          identifier_to_number {text}; number_to_identifier {number}; sealed_entry {commitment, number}; seal_box {number, key, ephemeral};
//          open_box_with_secret {box, secret}; open_box_from_shared_point {box, shared_point}; accepts_key_for_sealing {point}; accepts_ephemeral_key_for_opening {point};
//          box_to_wire {box}; wire_to_box {raw_value}; shamir_split {secret, threshold, parties, coefficients}; lagrange {indexes}; shamir_combine {shares};
//          partial_opening {ephemeral_public_key, share}; combine_partials {partials}; share_as_shown_to_a_log {index, scalar}
//   "create_presentations"  { "cases": [ { "name", "options": { "secret_scalar_decimal_text", "canonical_identifier_text", "published_list_text", "signed_root_record",
//                             "trusted_publisher_public_keys_hexadecimal", "relying_party_origin", "nickname_period", "challenge", "disclosure_agent_public_key_decimal_texts",
//                             "minimum_list_size", "maximum_root_age_in_seconds", "now_unix_seconds", "ephemeral_secret_scalar_decimal_text",
//                             "engine_that_must_never_be_called" (true: the case gets an engine that throws if a proof is started), "tamper_with_public_signal_number" (n: the case gets a
//                             REAL proof with public signal n changed by one) } }, ... ] }
//       -> { "outcomes": [ { "name", "ok": true, "presentation", "seconds" } | { "name", "ok": false, "error_name", "reason_code", "message" }, ... ] }   (real proofs, one after the other)
//   "verify_presentations"  { "trusted_signed_list_root_records", "trusted_publisher_public_keys_hexadecimal", "cases": [ { "name", "presentation", "options": { "relying_party_origin",
//                             "nickname_period", "expected_challenge", "disclosure_agent_public_key_decimal_texts", "minimum_list_size", "maximum_root_age_in_seconds", "now_unix_seconds",
//                             "registry_name", "trusted_signed_list_root_records", "roots_are_records_that_were_not_made_by_trust_signed_list_roots" (true: the raw records are passed as
//                             the trusted roots: the verifier's mistake that gives roots_not_verified) } }, ... ] }
//       -> { "outcomes": [ { "name", "ok": true, "result": {is_valid, reason_for_rejection, nickname, box} } | { "name", "ok": false, "error_name", "message" }, ... ] }
//          Every case is judged at a challenge registry of its own unless it names one in "registry_name" (named registries live for the rest of the request).
import { readFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { inspect } from "node:util";
import { SingleUseChallengeRegistryHeldInProcessMemory } from "../javascript/src/core/single_use_challenge_registry.mjs";
import { BN254_SCALAR_FIELD_PRIME } from "../javascript/src/core/bn254_field_and_baby_jubjub_constants.mjs";
import { get_default_groth16_generation_engine } from "../javascript/src/presentations/list_membership_presentations.mjs";
import { trust_signed_list_roots } from "../javascript/src/core/signed_root_records.mjs";
import { compute_sealed_list_entry_from_enrollment_commitment_and_identifier_number } from "../javascript/src/core/hash_uses_with_domain_separation_labels.mjs";
import {
  compute_the_box_that_seals_an_identifier_number_to_the_disclosure_agent_key, convert_box_to_wire_texts, convert_canonical_identifier_text_to_identifier_number,
  convert_identifier_number_to_canonical_identifier_text, convert_wire_texts_to_box, open_the_box_from_the_shared_point_of_the_disclosure_agent,
  open_the_box_with_the_disclosure_agent_secret_scalar, raise_unless_box_ephemeral_public_key_is_acceptable_for_opening, raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing,
  SealedIdentifierBox } from "../javascript/src/core/sealed_identifiers_and_boxes_for_the_disclosure_agent.mjs";
import {
  PartialOpeningPointOfOneKeyShare, ShamirShareOfTheDisclosureAgentSecret, combine_partial_openings_into_the_shared_point_of_the_box,
  combine_shamir_shares_into_the_secret_for_the_key_ceremony_or_tests_only, compute_lagrange_coefficients_at_zero_modulo_the_order, compute_the_partial_opening_of_a_box_with_one_key_share,
  split_the_secret_into_shamir_shares_for_a_threshold_of_parties } from "../javascript/src/disclosure/shamir_shares_of_the_disclosure_agent_secret_with_partial_box_openings.mjs";
import { shut_down_the_worker_threads_that_snarkjs_keeps_for_proving } from "../javascript/src/engines/snarkjs_groth16_engines.mjs";
import { create_sealed_identifier_presentation, verify_sealed_identifier_presentation } from "../javascript/src/index.mjs";

const CANONICAL_DECIMAL_INTEGER_TEXT_PATTERN = /^(0|-?[1-9][0-9]*)$/;

function parse_decimal_integer_text(text) {
  if (typeof text !== "string" || !CANONICAL_DECIMAL_INTEGER_TEXT_PATTERN.test(text)) { throw new RangeError("not a canonical decimal integer text"); }
  return BigInt(text);
}

function parse_point_of_decimal_texts(texts) {
  if (!Array.isArray(texts) || texts.length !== 2) { throw new RangeError("a point is a pair of decimal texts"); }
  return texts.map(parse_decimal_integer_text);
}

function point_as_decimal_texts(point) { return point.map((coordinate) => coordinate.toString()); }

function parse_box_of_decimal_texts(texts) {
  if (!Array.isArray(texts) || texts.length !== 3) { throw new RangeError("a box is three decimal texts"); }
  const [ephemeral_x, ephemeral_y, masked_identifier_number] = texts.map(parse_decimal_integer_text);
  return new SealedIdentifierBox([ephemeral_x, ephemeral_y], masked_identifier_number);
}

function box_as_decimal_texts(box) {
  return [box.ephemeral_public_key[0].toString(), box.ephemeral_public_key[1].toString(), box.masked_identifier_number.toString()];
}

function parse_share_of_decimal_texts(pair) {
  if (!Array.isArray(pair) || pair.length !== 2) { throw new RangeError("a share is a pair of decimal texts"); }
  return new ShamirShareOfTheDisclosureAgentSecret(parse_decimal_integer_text(pair[0]), parse_decimal_integer_text(pair[1]));
}

function describe_the_failure_of_one_operation(problem) {
  return { ok: false, error_kind: problem && problem.name ? problem.name : "Error" };
}

const CORE_OPERATIONS_BY_NAME = {
  identifier_to_number: (operation) => convert_canonical_identifier_text_to_identifier_number(operation.text).toString(),
  number_to_identifier: (operation) => convert_identifier_number_to_canonical_identifier_text(parse_decimal_integer_text(operation.number)),
  sealed_entry: (operation) => compute_sealed_list_entry_from_enrollment_commitment_and_identifier_number(parse_decimal_integer_text(operation.commitment), parse_decimal_integer_text(operation.number)).toString(),
  seal_box: (operation) => box_as_decimal_texts(compute_the_box_that_seals_an_identifier_number_to_the_disclosure_agent_key(
    parse_decimal_integer_text(operation.number), parse_point_of_decimal_texts(operation.key), parse_decimal_integer_text(operation.ephemeral))),
  open_box_with_secret: (operation) => open_the_box_with_the_disclosure_agent_secret_scalar(parse_box_of_decimal_texts(operation.box), parse_decimal_integer_text(operation.secret)).toString(),
  open_box_from_shared_point: (operation) => open_the_box_from_the_shared_point_of_the_disclosure_agent(parse_box_of_decimal_texts(operation.box), parse_point_of_decimal_texts(operation.shared_point)).toString(),
  accepts_key_for_sealing: (operation) => { raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing(parse_point_of_decimal_texts(operation.point)); return true; },
  accepts_ephemeral_key_for_opening: (operation) => { raise_unless_box_ephemeral_public_key_is_acceptable_for_opening(parse_point_of_decimal_texts(operation.point)); return true; },
  box_to_wire: (operation) => convert_box_to_wire_texts(parse_box_of_decimal_texts(operation.box)),
  wire_to_box: (operation) => box_as_decimal_texts(convert_wire_texts_to_box(operation.raw_value)),
  shamir_split: (operation) => {
    const coefficients_to_hand_out = operation.coefficients.map(parse_decimal_integer_text);
    let next_coefficient_number = 0;
    const shares = split_the_secret_into_shamir_shares_for_a_threshold_of_parties(
      parse_decimal_integer_text(operation.secret), operation.threshold, operation.parties, () => { const coefficient = coefficients_to_hand_out[next_coefficient_number]; next_coefficient_number += 1; return coefficient; });
    return shares.map((share) => [share.index.toString(), share.share_scalar.toString()]);
  },
  lagrange: (operation) => compute_lagrange_coefficients_at_zero_modulo_the_order(operation.indexes.map(parse_decimal_integer_text)).map((coefficient) => coefficient.toString()),
  shamir_combine: (operation) => combine_shamir_shares_into_the_secret_for_the_key_ceremony_or_tests_only(operation.shares.map(parse_share_of_decimal_texts)).toString(),
  partial_opening: (operation) => {
    const partial = compute_the_partial_opening_of_a_box_with_one_key_share(parse_point_of_decimal_texts(operation.ephemeral_public_key), parse_share_of_decimal_texts(operation.share));
    return [partial.index.toString(), point_as_decimal_texts(partial.partial_opening_point)];
  },
  combine_partials: (operation) => point_as_decimal_texts(combine_partial_openings_into_the_shared_point_of_the_box(
    operation.partials.map((pair) => new PartialOpeningPointOfOneKeyShare(parse_decimal_integer_text(pair[0]), parse_point_of_decimal_texts(pair[1]))))),
  share_as_shown_to_a_log: (operation) => {
    // what a log line, a string conversion, a JSON dump and the console view (util.inspect, which console.log uses, for the share itself, for an object that holds it and for an array that
    // holds it) show of a share: none of it may contain the scalar
    const share = parse_share_of_decimal_texts([operation.index, operation.scalar]);
    return [String(share), JSON.stringify(share), `${share}`, inspect(share), inspect({ the_share_held_by_an_object: share }), inspect([share], { depth: null })];
  }
};

function run_the_core_operations(request) {
  return request.operations.map((operation) => {
    const run_this_operation = CORE_OPERATIONS_BY_NAME[operation.op];
    if (run_this_operation === undefined) { throw new RangeError(`unknown operation ${operation.op}`); }
    try {
      return { ok: true, value: run_this_operation(operation) };
    } catch (problem) {
      return describe_the_failure_of_one_operation(problem);
    }
  });
}

function describe_the_failure_of_one_case(name, problem) {
  return { name, ok: false, error_name: problem && problem.name ? problem.name : "Error", reason_code: problem && problem.reason_code ? problem.reason_code : null,
           message: String(problem && problem.message ? problem.message : problem).slice(0, 400) };
}

// Two engines for the gates (the Python gates have the same two): the first fails loudly when a proof is started for an input that the prover must refuse before any proof (the
// error it throws is NOT a PresentationCannotBeCreated, so a prover that reaches it gives another outcome than the reason code that the gate lists); the second makes a REAL proof and
// then changes one public signal, as a circuit and a library that disagree about the relation would.
// The first engine throws an error with a NAME of its own: an input that passes every check before the proof ends in this name, which is the verdict that a gate lists by hand for its honest
// control and for the edges of the rules (the same name is raised by the Python gate's engine, so that the two verdicts are comparable).
class TheProofWasStartedAfterEveryCheckBeforeItPassed extends Error {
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

function choose_the_engine_of_one_case(options) {
  if (options.engine_that_must_never_be_called === true) { return new EngineThatMustNeverBeCalledForTheGates(); }
  if (options.tamper_with_public_signal_number !== undefined) { return new EngineThatChangesOnePublicSignalOfTheRealProofForTheGates(options.tamper_with_public_signal_number); }
  return undefined;
}

async function create_the_presentations_of_the_cases(request) {
  const outcomes = [];
  for (const one_case of request.cases) {
    const options = one_case.options;
    try {
      const started = performance.now();
      const presentation = await create_sealed_identifier_presentation({
        groth16_proof_generation_engine: choose_the_engine_of_one_case(options),
        secret_scalar: parse_decimal_integer_text(options.secret_scalar_decimal_text), canonical_identifier_text: options.canonical_identifier_text,
        published_list_text: options.published_list_text, signed_root_record: options.signed_root_record,
        trusted_publisher_public_keys_hexadecimal: options.trusted_publisher_public_keys_hexadecimal, relying_party_origin: options.relying_party_origin,
        nickname_period: options.nickname_period, challenge: options.challenge, disclosure_agent_public_key: options.disclosure_agent_public_key_decimal_texts.map(parse_decimal_integer_text),
        minimum_list_size: options.minimum_list_size, maximum_root_age_in_seconds: options.maximum_root_age_in_seconds, now_unix_seconds: options.now_unix_seconds,
        ephemeral_secret_scalar_for_tests_only: options.ephemeral_secret_scalar_decimal_text === undefined ? undefined : parse_decimal_integer_text(options.ephemeral_secret_scalar_decimal_text) });
      outcomes.push({ name: one_case.name, ok: true, presentation, seconds: (performance.now() - started) / 1000 });
    } catch (problem) {
      outcomes.push(describe_the_failure_of_one_case(one_case.name, problem));
    }
  }
  return outcomes;
}

async function verify_the_presentations_of_the_cases(request) {
  const named_registries = new Map();
  const outcomes = [];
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
      const result = await verify_sealed_identifier_presentation({
        presentation: one_case.presentation, relying_party_origin: options.relying_party_origin, nickname_period: options.nickname_period, expected_challenge: options.expected_challenge,
        disclosure_agent_public_key: options.disclosure_agent_public_key_decimal_texts.map(parse_decimal_integer_text),
        // "roots_are_records_that_were_not_made_by_trust_signed_list_roots": the verifier's mistake of passing the raw records as its trusted roots (reason roots_not_verified)
        trusted_signed_list_roots: options.roots_are_records_that_were_not_made_by_trust_signed_list_roots === true ? records : trust_signed_list_roots(records, request.trusted_publisher_public_keys_hexadecimal),
        minimum_list_size: options.minimum_list_size, maximum_root_age_in_seconds: options.maximum_root_age_in_seconds, challenge_registry: registry, now_unix_seconds: options.now_unix_seconds });
      outcomes.push({ name: one_case.name, ok: true, result });
    } catch (problem) {
      outcomes.push(describe_the_failure_of_one_case(one_case.name, problem));
    }
  }
  return outcomes;
}

const request = JSON.parse(readFileSync(0, "utf8"));
let outcomes;
if (request.command === "core_operations") {
  outcomes = run_the_core_operations(request);
} else if (request.command === "create_presentations") {
  outcomes = await create_the_presentations_of_the_cases(request);
} else if (request.command === "verify_presentations") {
  outcomes = await verify_the_presentations_of_the_cases(request);
} else {
  process.stderr.write(`unknown command ${JSON.stringify(request.command)}\n`);
  process.exit(2);
}
process.stdout.write(JSON.stringify({ command: request.command, outcomes }));
await shut_down_the_worker_threads_that_snarkjs_keeps_for_proving();
