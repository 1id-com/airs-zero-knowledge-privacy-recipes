// Development tool (NOT released): lets the Python gates drive the JavaScript library's PUBLIC functions with batches of inputs and read back the
// results, so that the two implementations can be compared case by case (gates H0.4, C1.1 .. C1.6, later C2.x).
//
// It reads ONE JSON request from standard input and writes ONE JSON reply to standard output. This file is plumbing only: it decodes the
// request, calls the library function under test, and encodes the outcome. It contains no cryptography of its own.
//
// Every operation outcome is either {"ok":true,"value":...} or {"ok":false,"error_kind":"<name of the exception class>"}. The gates compare WHETHER a
// call was refused, and the value when it was accepted; the wording of error messages is not compared (it differs by language).
// Large integers travel as decimal strings; octet strings as lowercase hexadecimal.
import fs from "node:fs";
import {
  find_specification_directory, read_specification_file_octets
} from "../javascript/src/core/specification_files_locator.mjs";
import {
  BN254_SCALAR_FIELD_PRIME, BABY_JUBJUB_COEFFICIENT_A, BABY_JUBJUB_COEFFICIENT_D, BABY_JUBJUB_FULL_GROUP_ORDER, BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L,
  BABY_JUBJUB_COFACTOR, BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP
} from "../javascript/src/core/bn254_field_and_baby_jubjub_constants.mjs";
import { poseidon_hash_of_field_elements } from "../javascript/src/core/poseidon_hash_over_bn254_scalar_field.mjs";
import {
  add_two_baby_jubjub_points, derive_public_key_point_from_canonical_secret_scalar, is_point_on_baby_jubjub_curve, multiply_baby_jubjub_point_by_unreduced_scalar
} from "../javascript/src/core/baby_jubjub_embedded_curve_arithmetic.mjs";
import {
  LABEL_FIELD_ELEMENTS_BY_NAME, compute_interaction_ticket, compute_list_entry_from_public_key_point, compute_merkle_tree_node_from_children,
  compute_reputation_mark_leaf, compute_scoped_nickname, convert_label_text_to_field_element
} from "../javascript/src/core/hash_uses_with_domain_separation_labels.mjs";
import {
  PoseidonMerkleTreeWithFixedDepth, compute_merkle_root_from_leaf_and_authentication_path
} from "../javascript/src/core/poseidon_merkle_tree_with_fixed_depth.mjs";
import {
  PROTOCOL_CONVENTIONS, build_scope_string_from_origin_and_period_text, canonicalize_origin_text, convert_origin_and_period_text_to_scope_field_element,
  convert_text_to_field_element_by_purpose, decode_challenge_from_wire_text, decode_field_element_from_wire_text, encode_field_element_as_wire_text,
  generate_fresh_random_challenge_field_element, split_scope_string_into_prefix_origin_and_period
} from "../javascript/src/core/protocol_conventions_and_encodings.mjs";
import {
  TrustedSignedListRoot, create_signed_root_record, derive_public_key_hexadecimal_from_signing_seed_hexadecimal, trust_signed_list_roots, trust_signed_list_root,
  verify_signed_root_record_against_trusted_publisher_keys, compute_signed_text_octets_of_root_record_fields
} from "../javascript/src/core/signed_root_records.mjs";
import {
  compute_hmac_sha256_octets, derive_rotating_presence_tag_hexadecimal, recognize_rotating_presence_tag_and_return_matching_period
} from "../recipes/r6-rotating-presence-tags/javascript/rotating_presence_tags.mjs";
import {
  compute_bound_fact_binding_hexadecimal, is_bound_fact_binding_correct_for_challenge_and_nickname
} from "../recipes/r7-person-fact-bound-to-agent-nickname/javascript/bound_fact_binding.mjs";
import {
  compute_speed_limit_agent_key_for_one_epoch, compute_speed_limit_epoch_from_scope_and_period, compute_speed_limit_line_point_from_challenge_and_request,
  compute_speed_limit_line_value, compute_speed_limit_list_entry_from_enrollment_commitment_and_limit, compute_speed_limit_slope_of_one_ticket, compute_speed_limit_ticket_from_slope
} from "../javascript/src/core/hash_uses_with_domain_separation_labels.mjs";
import { SeenTicketRegistryHeldInProcessMemory } from "../javascript/src/core/speed_limit_seen_ticket_registries_of_the_relying_party.mjs";
import {
  compute_speed_limit_ticket_and_line_value_of_one_use, compute_the_book_identity_of_an_agent_for_one_epoch, derive_speed_limit_epoch_from_origin_and_period_text,
  derive_speed_limit_line_point_from_challenge_and_request_text, presentation_was_made_with_this_recovered_agent_key, raise_unless_valid_speed_limit, raise_unless_valid_ticket_place,
  recover_the_agent_key_from_two_points_of_one_ticket
} from "../javascript/src/core/speed_limit_tickets_and_the_tripwire.mjs";
import * as level_b from "../javascript/src/core/hardware_key_arithmetic_for_level_b.mjs";
import { createHash } from "node:crypto";

const CANONICAL_DECIMAL_INTEGER_TEXT_PATTERN = /^(0|-?[1-9][0-9]*)$/;

function parse_decimal_integer_text(text) {
  // The only way an integer enters this runner: a canonical decimal text (no sign except a leading minus, no leading zeros, no spaces, no empty text), because
  // BigInt() alone would accept things like "" (zero) and " 5 " that Python's int() treats differently; such differences belong to the harness, not to the libraries.
  if (typeof text !== "string" || !CANONICAL_DECIMAL_INTEGER_TEXT_PATTERN.test(text)) { throw new RangeError("not a canonical decimal integer text"); }
  return BigInt(text);
}

function attempt_and_describe_the_outcome(operation_function) {
  try {
    return { ok: true, value: operation_function() };
  } catch (problem) {
    return { ok: false, error_kind: problem && problem.constructor ? problem.constructor.name : "UnknownError" };
  }
}

function decimal_text_of(value) { return value.toString(); }
function point_as_decimal_texts(point) { return [decimal_text_of(point[0]), decimal_text_of(point[1])]; }
function point_from_decimal_texts(texts) { return [parse_decimal_integer_text(texts[0]), parse_decimal_integer_text(texts[1])]; }
function octets_from_hexadecimal_text(hexadecimal_text) { return new Uint8Array(Buffer.from(hexadecimal_text, "hex")); }
function hexadecimal_text_of_octets(octets) { return Buffer.from(octets).toString("hex"); }
function sha256_hexadecimal_of_octets(octets) { return createHash("sha256").update(octets).digest("hex"); }

function handle_derived_specification_values() {
  const specification_directory = find_specification_directory();
  const specification_file_sha256_by_name = {};
  for (const file_name of fs.readdirSync(specification_directory).filter((name) => name.endsWith(".json")).sort()) {
    specification_file_sha256_by_name[file_name] = sha256_hexadecimal_of_octets(read_specification_file_octets(file_name));
  }
  const label_field_elements_by_name = {};
  for (const [name, value] of Object.entries(LABEL_FIELD_ELEMENTS_BY_NAME)) { label_field_elements_by_name[name] = decimal_text_of(value); }
  return {
    specification_file_sha256_by_name,
    label_field_elements_by_name,
    constants: {
      bn254_scalar_field_prime: decimal_text_of(BN254_SCALAR_FIELD_PRIME),
      baby_jubjub_a: decimal_text_of(BABY_JUBJUB_COEFFICIENT_A),
      baby_jubjub_d: decimal_text_of(BABY_JUBJUB_COEFFICIENT_D),
      baby_jubjub_full_group_order: decimal_text_of(BABY_JUBJUB_FULL_GROUP_ORDER),
      baby_jubjub_prime_subgroup_order_l: decimal_text_of(BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L),
      baby_jubjub_cofactor: decimal_text_of(BABY_JUBJUB_COFACTOR),
      baby_jubjub_base8: point_as_decimal_texts(BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP)
    },
    protocol_identifier: PROTOCOL_CONVENTIONS.protocol_identifier
  };
}

function handle_poseidon_batch(request) {
  return request.vectors.map((vector) => attempt_and_describe_the_outcome(() => decimal_text_of(poseidon_hash_of_field_elements(vector.map(parse_decimal_integer_text)))));
}

function handle_baby_jubjub_batch(request) {
  return request.operations.map((operation) => attempt_and_describe_the_outcome(() => {
    if (operation.op === "derive_public_key") { return point_as_decimal_texts(derive_public_key_point_from_canonical_secret_scalar(parse_decimal_integer_text(operation.secret))); }
    if (operation.op === "multiply_unreduced") {
      return point_as_decimal_texts(multiply_baby_jubjub_point_by_unreduced_scalar(point_from_decimal_texts(operation.point), parse_decimal_integer_text(operation.scalar)));
    }
    if (operation.op === "add") { return point_as_decimal_texts(add_two_baby_jubjub_points(point_from_decimal_texts(operation.first), point_from_decimal_texts(operation.second))); }
    if (operation.op === "is_on_curve") { return is_point_on_baby_jubjub_curve(point_from_decimal_texts(operation.point)); }
    throw new RangeError(`unknown operation ${operation.op}`);
  }));
}

function handle_hash_use_batch(request) {
  return request.operations.map((operation) => attempt_and_describe_the_outcome(() => {
    if (operation.op === "list_entry") { return decimal_text_of(compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(parse_decimal_integer_text(operation.secret)))); }
    if (operation.op === "scoped_nickname") { return decimal_text_of(compute_scoped_nickname(parse_decimal_integer_text(operation.scope), parse_decimal_integer_text(operation.secret))); }
    if (operation.op === "interaction_ticket") { return decimal_text_of(compute_interaction_ticket(parse_decimal_integer_text(operation.scope), parse_decimal_integer_text(operation.secret), parse_decimal_integer_text(operation.challenge))); }
    if (operation.op === "mark_leaf") {
      return decimal_text_of(compute_reputation_mark_leaf(parse_decimal_integer_text(operation.scope), parse_decimal_integer_text(operation.challenge), parse_decimal_integer_text(operation.ticket), parse_decimal_integer_text(operation.issuer), parse_decimal_integer_text(operation.weight)));
    }
    if (operation.op === "tree_node") { return decimal_text_of(compute_merkle_tree_node_from_children(parse_decimal_integer_text(operation.left), parse_decimal_integer_text(operation.right))); }
    if (operation.op === "label_to_field") { return decimal_text_of(convert_label_text_to_field_element(operation.text)); }
    throw new RangeError(`unknown operation ${operation.op}`);
  }));
}

function handle_merkle_tree_batch(request) {
  return request.cases.map((tree_case) => attempt_and_describe_the_outcome(() => {
    const tree = new PoseidonMerkleTreeWithFixedDepth(tree_case.depth, tree_case.leaves.map(parse_decimal_integer_text));
    const probes = tree_case.probe_indices.map((leaf_index) => {
      const authentication_path = tree.authentication_path_for_leaf_index(leaf_index);
      const recomputed_root = compute_merkle_root_from_leaf_and_authentication_path(tree.stored_levels_from_leaf_level_upwards[0][leaf_index], authentication_path);
      return {
        leaf_index,
        sibling_hashes: authentication_path.sibling_hashes_from_leaf_level_upwards.map(decimal_text_of),
        index_bits: authentication_path.leaf_index_bits_from_leaf_level_upwards,
        recomputed_root: decimal_text_of(recomputed_root)
      };
    });
    return { root: decimal_text_of(tree.root), probes };
  }));
}

function handle_merkle_path_check_batch(request) {
  return request.cases.map((path_case) => attempt_and_describe_the_outcome(() => decimal_text_of(compute_merkle_root_from_leaf_and_authentication_path(
    parse_decimal_integer_text(path_case.leaf),
    { sibling_hashes_from_leaf_level_upwards: path_case.sibling_hashes.map(parse_decimal_integer_text), leaf_index_bits_from_leaf_level_upwards: path_case.index_bits }))));
}

function handle_encoding_batch(request) {
  return request.operations.map((operation) => attempt_and_describe_the_outcome(() => {
    if (operation.op === "string_to_field") { return decimal_text_of(convert_text_to_field_element_by_purpose(operation.purpose, operation.text)); }
    if (operation.op === "canonicalize_origin") { return canonicalize_origin_text(operation.text); }
    if (operation.op === "scope_string") { return build_scope_string_from_origin_and_period_text(operation.origin, operation.period); }
    if (operation.op === "scope_field") { return decimal_text_of(convert_origin_and_period_text_to_scope_field_element(operation.origin, operation.period)); }
    if (operation.op === "decode_field_wire") { return decimal_text_of(decode_field_element_from_wire_text(operation.text)); }
    if (operation.op === "encode_field_wire") { return encode_field_element_as_wire_text(parse_decimal_integer_text(operation.value)); }
    if (operation.op === "decode_challenge") { return decimal_text_of(decode_challenge_from_wire_text(operation.text)); }
    if (operation.op === "split_scope") { return split_scope_string_into_prefix_origin_and_period(operation.text); }
    throw new RangeError(`unknown operation ${operation.op}`);
  }));
}

function handle_signed_root_batch(request) {
  return request.operations.map((operation) => attempt_and_describe_the_outcome(() => {
    if (operation.op === "derive_public_key") { return derive_public_key_hexadecimal_from_signing_seed_hexadecimal(operation.seed_hex); }
    if (operation.op === "create") {
      return create_signed_root_record(
        operation.seed_hex, operation.list_name, operation.list_version, operation.entry_count, operation.issued_at, operation.tree_depth, parse_decimal_integer_text(operation.root));
    }
    if (operation.op === "signed_text") { return hexadecimal_text_of_octets(compute_signed_text_octets_of_root_record_fields(operation.record)); }
    if (operation.op === "verify") { verify_signed_root_record_against_trusted_publisher_keys(operation.record, operation.trusted_keys); return true; }
    if (operation.op === "trust_one") {
      const trusted = trust_signed_list_root(operation.record, operation.trusted_keys);
      return { list_name: trusted.list_name, list_version: trusted.list_version, entry_count: trusted.entry_count, issued_at: trusted.issued_at, tree_depth: trusted.tree_depth,
               root: decimal_text_of(trusted.root), publisher_public_key_hexadecimal: trusted.publisher_public_key_hexadecimal };
    }
    if (operation.op === "trust_many") { return trust_signed_list_roots(operation.records, operation.trusted_keys).length; }
    if (operation.op === "forge_trusted_root_without_the_trust_step") {
      // Must throw: a TrustedSignedListRoot can be made only by the trust step. Tried with no token, a wrong string, and a fresh Symbol.
      for (const wrong_token of [undefined, null, "token", Symbol("not the token")]) {
        let was_refused = false;
        try { new TrustedSignedListRoot(wrong_token, "list", 1, 1, 1, 20, 1n, "00"); } catch (problem) { was_refused = problem instanceof TypeError; }
        if (!was_refused) { return "a forged trusted root was constructed"; }
      }
      return "every forgery attempt was refused";
    }
    if (operation.op === "change_a_field_of_a_trusted_root") {
      const trusted = trust_signed_list_root(operation.record, operation.trusted_keys);
      const outcomes = [];
      for (const attempted_change of [() => { trusted.root = 5n; }, () => { delete trusted.root; }, () => { trusted.extra = 1; }]) {
        try { attempted_change(); outcomes.push("changed"); } catch (problem) { outcomes.push(problem instanceof TypeError ? "refused" : "other error"); }
      }
      return { outcomes, root_after_the_attempts: decimal_text_of(trusted.root), is_frozen: Object.isFrozen(trusted) };
    }
    throw new RangeError(`unknown operation ${operation.op}`);
  }));
}

function handle_rotating_tag_batch(request) {
  return request.operations.map((operation) => attempt_and_describe_the_outcome(() => {
    if (operation.op === "tag") { return derive_rotating_presence_tag_hexadecimal(octets_from_hexadecimal_text(operation.key_hex), parse_decimal_integer_text(operation.period)); }
    if (operation.op === "recognize") {
      const matching_period = recognize_rotating_presence_tag_and_return_matching_period(
        operation.observed_tag, octets_from_hexadecimal_text(operation.key_hex), parse_decimal_integer_text(operation.current_period), operation.periods_before, operation.periods_after);
      return matching_period === null ? null : decimal_text_of(matching_period);
    }
    if (operation.op === "hmac_sha256") { return hexadecimal_text_of_octets(compute_hmac_sha256_octets(octets_from_hexadecimal_text(operation.key_hex), octets_from_hexadecimal_text(operation.message_hex))); }
    throw new RangeError(`unknown operation ${operation.op}`);
  }));
}

function handle_bound_fact_batch(request) {
  return request.operations.map((operation) => attempt_and_describe_the_outcome(() => {
    if (operation.op === "binding") { return compute_bound_fact_binding_hexadecimal(parse_decimal_integer_text(operation.challenge), parse_decimal_integer_text(operation.nickname)); }
    if (operation.op === "check") { return is_bound_fact_binding_correct_for_challenge_and_nickname(operation.binding, parse_decimal_integer_text(operation.challenge), parse_decimal_integer_text(operation.nickname)); }
    throw new RangeError(`unknown operation ${operation.op}`);
  }));
}

function handle_speed_limit_arithmetic_batch(request) {
  // R4: the same operations as the Python dispatcher. Field elements travel as decimal texts; the speed limit and the ticket place travel as JSON numbers.
  return request.operations.map((operation) => attempt_and_describe_the_outcome(() => {
    const field = (name) => parse_decimal_integer_text(operation[name]);
    if (operation.op === "rate_entry") { return decimal_text_of(compute_speed_limit_list_entry_from_enrollment_commitment_and_limit(field("commitment"), field("limit"))); }
    if (operation.op === "rate_epoch") { return decimal_text_of(compute_speed_limit_epoch_from_scope_and_period(field("scope"), field("period"))); }
    if (operation.op === "rate_x") { return decimal_text_of(compute_speed_limit_line_point_from_challenge_and_request(field("challenge"), field("request"))); }
    if (operation.op === "rate_key") { return decimal_text_of(compute_speed_limit_agent_key_for_one_epoch(field("secret"), field("epoch"))); }
    if (operation.op === "rate_slope") { return decimal_text_of(compute_speed_limit_slope_of_one_ticket(field("key"), field("place"))); }
    if (operation.op === "rate_ticket") { return decimal_text_of(compute_speed_limit_ticket_from_slope(field("slope"))); }
    if (operation.op === "rate_line_value") { return decimal_text_of(compute_speed_limit_line_value(field("key"), field("slope"), field("x"))); }
    if (operation.op === "epoch_from_texts") {
      const epoch = derive_speed_limit_epoch_from_origin_and_period_text(operation.origin, operation.period);
      return [epoch.scope_text, decimal_text_of(epoch.scope_field_element), decimal_text_of(epoch.period_field_element), decimal_text_of(epoch.epoch_field_element)];
    }
    if (operation.op === "line_point_from_texts") { return decimal_text_of(derive_speed_limit_line_point_from_challenge_and_request_text(field("challenge"), operation.request_text)); }
    if (operation.op === "ticket_and_line_value") {
      const [ticket, line_value] = compute_speed_limit_ticket_and_line_value_of_one_use(field("secret"), field("epoch"), operation.place, field("x"));
      return [decimal_text_of(ticket), decimal_text_of(line_value)];
    }
    if (operation.op === "book_identity") { return decimal_text_of(compute_the_book_identity_of_an_agent_for_one_epoch(field("secret"), field("epoch"))); }
    if (operation.op === "recover_key") {
      const recovered = recover_the_agent_key_from_two_points_of_one_ticket(field("ticket"), operation.first_point.map(parse_decimal_integer_text), operation.second_point.map(parse_decimal_integer_text));
      return [decimal_text_of(recovered.agent_key), decimal_text_of(recovered.slope_of_the_ticket)];
    }
    if (operation.op === "is_key_of_presentation") { return presentation_was_made_with_this_recovered_agent_key(field("key"), field("ticket"), field("x"), field("y")); }
    if (operation.op === "valid_limit") { return raise_unless_valid_speed_limit(operation.value); }
    if (operation.op === "valid_place") { return raise_unless_valid_ticket_place(operation.value); }
    if (operation.op === "registry_sequence") {
      const registry = new SeenTicketRegistryHeldInProcessMemory();
      const outcomes = operation.uses.map((use) => {
        const outcome = registry.record_the_use_of_a_ticket_in_one_atomic_step(...use.map(parse_decimal_integer_text));
        return [outcome.outcome_name, outcome.recovered_agent_key === null ? null : decimal_text_of(outcome.recovered_agent_key)];
      });
      const epochs = [...new Set(operation.uses.map((use) => use[0]))].map(parse_decimal_integer_text).sort((first, second) => (first < second ? -1 : first > second ? 1 : 0));
      const recovered_keys_by_epoch = {};
      for (const epoch of epochs) { recovered_keys_by_epoch[decimal_text_of(epoch)] = registry.list_the_recovered_agent_keys_of_one_epoch(epoch).map(decimal_text_of); }
      const result = { outcomes, recovered_keys_by_epoch, number_of_tickets_remembered: registry.number_of_tickets_currently_remembered(),
                       exported_records: registry.export_every_record_for_comparison_with_another_registry() };
      if (Object.prototype.hasOwnProperty.call(operation, "import_after_the_uses")) {
        // the records that ANOTHER registry (possibly of the other language) exported are imported now; the import reports the keys that were new to this registry
        const newly_recovered = registry.import_the_records_of_another_registry_and_return_the_newly_recovered_keys(operation.import_after_the_uses);
        result.newly_recovered_keys_by_the_import = newly_recovered.map(([epoch, key]) => [decimal_text_of(epoch), decimal_text_of(key)]);
        result.exported_records_after_the_import = registry.export_every_record_for_comparison_with_another_registry();
      }
      return result;
    }
    throw new RangeError(`unknown operation ${operation.op}`);
  }));
}

function handle_fresh_challenges(request) {
  const challenges = [];
  for (let counter = 0; counter < request.count; counter++) { challenges.push(decimal_text_of(generate_fresh_random_challenge_field_element())); }
  return challenges;
}

function handle_level_b_batch(request) {
  // Level B (the hardware key): the same operations as the Python dispatcher (_python_level_b_batch); see there for the shapes. A key is built WITHOUT validation;
  // a refusal of a reader is returned as the VALUE {"refused_with_reason": code} so that the reason code is compared too.
  function key_from_description(description) {
    if (description.key_type === level_b.NAME_OF_THE_P256_HARDWARE_KEY_TYPE) {
      return { key_type_name: description.key_type, p256_public_point_x: parse_decimal_integer_text(description.x), p256_public_point_y: parse_decimal_integer_text(description.y), rsa_modulus: 0n };
    }
    return { key_type_name: description.key_type, p256_public_point_x: 0n, p256_public_point_y: 0n, rsa_modulus: parse_decimal_integer_text(description.modulus) };
  }
  function describe_key(key) {
    return {
      key_type: key.key_type_name, x: decimal_text_of(key.p256_public_point_x), y: decimal_text_of(key.p256_public_point_y), modulus: decimal_text_of(key.rsa_modulus) };
  }
  function value_or_refusal_reason(read_function) {
    try { return read_function(); } catch (problem) {
      if (problem instanceof level_b.HardwareKeyRefused) { return { refused_with_reason: problem.reason_code }; }
      throw problem;
    }
  }
  return request.operations.map((operation) => attempt_and_describe_the_outcome(() => {
    const number = (name) => parse_decimal_integer_text(operation[name]);
    if (operation.op === "split_limbs") { return level_b.split_integer_into_little_endian_limbs(number("value"), operation.bits_per_limb, operation.number_of_limbs).map(decimal_text_of); }
    if (operation.op === "signed_message") { return hexadecimal_text_of_octets(level_b.compute_the_level_b_signed_message_octets(number("challenge"))); }
    if (operation.op === "digest") { return hexadecimal_text_of_octets(level_b.compute_the_level_b_challenge_digest_octets(number("challenge"))); }
    if (operation.op === "digest_limbs") { return level_b.compute_the_six_challenge_digest_limbs(number("challenge")).map(decimal_text_of); }
    if (operation.op === "p256_point_valid") { return level_b.is_a_valid_p256_public_key_point(number("x"), number("y")); }
    if (operation.op === "rsa_key_valid") { return level_b.is_a_valid_rsa_2048_public_key(number("modulus"), number("exponent")); }
    if (operation.op === "p256_key_hash") { return decimal_text_of(level_b.compute_the_p256_hardware_key_hash(number("x"), number("y"))); }
    if (operation.op === "rsa_key_hash") { return decimal_text_of(level_b.compute_the_rsa_2048_hardware_key_hash(number("modulus"))); }
    if (operation.op === "key_hash_of_a_key") { return decimal_text_of(level_b.compute_the_hardware_key_hash_of_a_key(key_from_description(operation.key))); }
    if (operation.op === "leaf") { return decimal_text_of(level_b.compute_the_hardware_bound_list_leaf(number("entry"), number("key_hash"))); }
    if (operation.op === "p256_verify") {
      return level_b.verify_a_p256_ecdsa_signature_over_a_digest(number("x"), number("y"), octets_from_hexadecimal_text(operation.digest_hex), number("r"), number("s"));
    }
    if (operation.op === "rsa_verify") { return level_b.verify_an_rsassa_pkcs1_v1_5_sha256_signature_over_a_digest(number("modulus"), octets_from_hexadecimal_text(operation.digest_hex), number("signature")); }
    if (operation.op === "read_json_web_key") {
      return value_or_refusal_reason(() => describe_key(level_b.read_a_hardware_public_key_from_a_json_web_key_or_refuse(operation.jwk, operation.key_type)));
    }
    if (operation.op === "encode_json_web_key") { return level_b.encode_a_hardware_public_key_as_a_json_web_key(key_from_description(operation.key)); }
    if (operation.op === "read_ecdsa_signature") {
      return value_or_refusal_reason(() => {
        const [signature_r, signature_s] = level_b.read_an_ecdsa_p256_signature_from_octets_or_refuse(octets_from_hexadecimal_text(operation.signature_hex));
        return { r: decimal_text_of(signature_r), s: decimal_text_of(signature_s) };
      });
    }
    if (operation.op === "read_rsa_signature") {
      return value_or_refusal_reason(() => decimal_text_of(level_b.read_an_rsa_2048_signature_from_octets_or_refuse(octets_from_hexadecimal_text(operation.signature_hex))));
    }
    if (operation.op === "verify_hardware_signature") {
      return level_b.verify_a_hardware_signature_over_the_challenge_digest(key_from_description(operation.key), octets_from_hexadecimal_text(operation.digest_hex), octets_from_hexadecimal_text(operation.signature_hex));
    }
    throw new RangeError(`unknown operation ${operation.op}`);
  }));
}

const HANDLERS_BY_COMMAND_NAME = {
  level_b_batch: handle_level_b_batch,
  fresh_challenges: handle_fresh_challenges,
  derived_specification_values: handle_derived_specification_values,
  poseidon_batch: handle_poseidon_batch,
  baby_jubjub_batch: handle_baby_jubjub_batch,
  hash_use_batch: handle_hash_use_batch,
  merkle_tree_batch: handle_merkle_tree_batch,
  merkle_path_check_batch: handle_merkle_path_check_batch,
  encoding_batch: handle_encoding_batch,
  signed_root_batch: handle_signed_root_batch,
  rotating_tag_batch: handle_rotating_tag_batch,
  bound_fact_batch: handle_bound_fact_batch,
  speed_limit_arithmetic_batch: handle_speed_limit_arithmetic_batch
};

const request = JSON.parse(fs.readFileSync(0, "utf8"));
const handler = HANDLERS_BY_COMMAND_NAME[request.command];
if (handler === undefined) {
  process.stderr.write(`unknown command ${JSON.stringify(request.command)}; known: ${Object.keys(HANDLERS_BY_COMMAND_NAME).join(", ")}\n`);
  process.exit(2);
}
process.stdout.write(JSON.stringify({ command: request.command, result: handler(request) }));
